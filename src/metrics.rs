//! Background poller for llama.cpp `/metrics` and a robust Prometheus parser.
//!
//! The poller refreshes a shared [`MetricsSnapshot`] every `METRICS_POLL_MS`.
//! Request handlers read the snapshot lock-free on the hot path. When metrics
//! are unavailable the snapshot is marked `available = false` and the proxy
//! fails open (forwards directly) per AGENTS.md §4.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::{BalancerAlgo, UpstreamConfig};
use crate::error::Error;
use crate::logging;

/// A point-in-time view of llama.cpp load.
#[derive(Debug, Clone, Copy, Default)]
pub struct MetricsSnapshot {
    /// `llamacpp:requests_processing`
    pub processing: u32,
    /// `llamacpp:requests_deferred`
    pub deferred: u32,
    /// Whether the last poll succeeded.
    pub available: bool,
    /// When the snapshot was last refreshed.
    pub last_updated: Option<Instant>,
}

/// Shared handle to the metrics snapshot.
pub type MetricsShared = Arc<RwLock<MetricsSnapshot>>;

/// Acquire a read guard, recovering from (unlikely) lock poisoning.
pub fn read_snapshot(shared: &MetricsShared) -> RwLockReadGuard<'_, MetricsSnapshot> {
    shared.read().unwrap_or_else(PoisonError::into_inner)
}

/// Acquire a write guard, recovering from (unlikely) lock poisoning.
pub fn write_snapshot(shared: &MetricsShared) -> RwLockWriteGuard<'_, MetricsSnapshot> {
    shared.write().unwrap_or_else(PoisonError::into_inner)
}

/// A single upstream endpoint together with its live metrics snapshot.
#[derive(Debug)]
pub struct Upstream {
    /// Host (IP or hostname).
    pub host: String,
    /// Port.
    pub port: u16,
    /// Live load snapshot, refreshed by the poller thread.
    pub metrics: MetricsShared,
    /// Number of requests currently in flight to this upstream (used by the
    /// least-connections balancer).
    active: AtomicUsize,
}

/// A pool of upstream endpoints with capacity-aware selection.
///
/// Each upstream carries its own [`MetricsSnapshot`], refreshed by a dedicated
/// poller thread. [`UpstreamPool::pick`] returns an upstream that still has
/// spare capacity, chosen according to the configured [`BalancerAlgo`]
/// (round-robin or least-connections), so requests avoid overloaded upstreams.
#[derive(Debug)]
pub struct UpstreamPool {
    upstreams: Vec<Upstream>,
    rr: AtomicUsize,
    nparallel: u32,
    algo: BalancerAlgo,
}

impl UpstreamPool {
    /// Build a pool from the configured upstreams. Each gets a fresh (initially
    /// unavailable) snapshot.
    pub fn new(configs: Vec<UpstreamConfig>, nparallel: u32, algo: BalancerAlgo) -> Self {
        let upstreams = configs
            .into_iter()
            .map(|c| Upstream {
                host: c.host,
                port: c.port,
                metrics: Arc::new(RwLock::new(MetricsSnapshot::default())),
                active: AtomicUsize::new(0),
            })
            .collect();
        UpstreamPool {
            upstreams,
            rr: AtomicUsize::new(0),
            nparallel,
            algo,
        }
    }

    /// The upstream at `idx` (caller must ensure `idx < len()`).
    pub fn get(&self, idx: usize) -> &Upstream {
        &self.upstreams[idx]
    }

    /// Mark a request as in flight to upstream `idx` (least-connections
    /// bookkeeping). Pair with [`UpstreamPool::end`].
    pub fn begin(&self, idx: usize) {
        self.upstreams[idx].active.fetch_add(1, Ordering::Relaxed);
    }

    /// Mark a request as completed for upstream `idx`.
    ///
    /// Saturating: a `begin`/`end` imbalance can never underflow the counter.
    pub fn end(&self, idx: usize) {
        let active = &self.upstreams[idx].active;
        let mut cur = active.load(Ordering::Relaxed);
        while cur > 0 {
            match active.compare_exchange_weak(cur, cur - 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return,
                Err(next) => cur = next,
            }
        }
    }

    /// Select an upstream with spare capacity per the configured algorithm.
    ///
    /// Returns `None` only when every upstream is reporting full load
    /// (`processing + deferred >= nparallel`); an unavailable snapshot is
    /// treated as having capacity (fail-open).
    pub fn pick(&self) -> Option<usize> {
        let n = self.upstreams.len();
        if n == 0 {
            return None;
        }
        let start = self.rr.fetch_add(1, Ordering::Relaxed) % n;
        let chosen = match self.algo {
            BalancerAlgo::RoundRobin => self.pick_round_robin(n, start),
            BalancerAlgo::LeastConnections => self.pick_least_connections(n, start),
        };
        if let Some(idx) = chosen {
            // Continue the rotation just past the chosen upstream so the next
            // request starts where this one left off (also the least-connections
            // tie-break starting point).
            self.rr.store((idx + 1) % n, Ordering::Relaxed);
        }
        chosen
    }

    /// Round-robin: the first upstream with spare capacity, starting at `start`.
    fn pick_round_robin(&self, n: usize, start: usize) -> Option<usize> {
        (0..n)
            .find(|&i| self.has_capacity((start + i) % n))
            .map(|i| (start + i) % n)
    }

    /// Least-connections: the upstream with the fewest in-flight requests among
    /// those with spare capacity; ties resolved by scan order from `start`.
    fn pick_least_connections(&self, n: usize, start: usize) -> Option<usize> {
        let mut best: Option<usize> = None;
        let mut best_active = usize::MAX;
        for i in 0..n {
            let idx = (start + i) % n;
            if !self.has_capacity(idx) {
                continue;
            }
            let active = self.upstreams[idx].active.load(Ordering::Relaxed);
            if active < best_active {
                best_active = active;
                best = Some(idx);
            }
        }
        best
    }

    /// Whether upstream `idx` can take another request (metrics gate; an
    /// unavailable snapshot is treated as having capacity — fail-open).
    fn has_capacity(&self, idx: usize) -> bool {
        let g = read_snapshot(&self.upstreams[idx].metrics);
        !g.available || g.processing.saturating_add(g.deferred) < self.nparallel
    }
}

/// Parse Prometheus text, returning `(requests_processing, requests_deferred)`.
///
/// Robust to format drift: matches metric names by normalizing `:` to `_` and
/// stripping labels; ignores `# HELP` / `# TYPE` comments and unknown metrics.
pub fn parse_metrics(text: &str) -> (u32, u32) {
    let mut processing: u32 = 0;
    let mut deferred: u32 = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(name), Some(value)) = (parts.next(), parts.next()) else {
            continue;
        };
        let name = name.split('{').next().unwrap_or(name).replace(':', "_");
        let value: f64 = match value.parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        match name.as_str() {
            "llamacpp_requests_processing" => processing = gauge_to_u32(value),
            "llamacpp_requests_deferred" => deferred = gauge_to_u32(value),
            _ => {}
        }
    }
    (processing, deferred)
}

/// Convert a Prometheus gauge value to a bounded `u32` (out-of-range → 0).
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn gauge_to_u32(value: f64) -> u32 {
    if value.is_finite() && value >= 0.0 && value <= f64::from(u32::MAX) {
        value as u32
    } else {
        0
    }
}

/// Fetch and parse `/metrics` from an upstream with a 2 s timeout.
pub fn fetch_metrics(host: &str, port: u16) -> Result<(u32, u32), Error> {
    let host_port = format!("{host}:{port}");
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| Error::Metrics(format!("resolve {host_port}: {e}")))?
        .next()
        .ok_or_else(|| Error::Metrics(format!("no address for {host_port}")))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| Error::Metrics(format!("connect: {e}")))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| Error::Metrics(format!("set_read_timeout: {e}")))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| Error::Metrics(format!("set_write_timeout: {e}")))?;

    let req = format!(
        "GET /metrics HTTP/1.1\r\nHost: {host_port}\r\nAccept: text/plain\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| Error::Metrics(format!("write: {e}")))?;

    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .map_err(|e| Error::Metrics(format!("read: {e}")))?;
    let text = String::from_utf8_lossy(&buf);
    let body = extract_body(&text);
    Ok(parse_metrics(&body))
}

/// Extract the HTTP response body, de-chunking if `Transfer-Encoding: chunked`.
fn extract_body(response: &str) -> String {
    let Some(header_end) = response.find("\r\n\r\n") else {
        return String::new();
    };
    let header_part = &response[..header_end];
    let raw_body = &response[header_end + 4..];
    let is_chunked = header_part
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    if is_chunked {
        dechunk(raw_body)
    } else {
        raw_body.to_string()
    }
}

/// Minimal chunked-body decoder (best-effort; the metrics parser is tolerant).
fn dechunk(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some(first_nl) = rest.find('\n') {
        let size_line = rest[..first_nl].trim().trim_end_matches('\r');
        let size_part = size_line.split(';').next().unwrap_or(size_line);
        let Ok(size) = u64::from_str_radix(size_part.trim(), 16) else {
            break;
        };
        let data_start = first_nl + 1;
        if size == 0 {
            break;
        }
        let Ok(size) = usize::try_from(size) else {
            break;
        };
        let data_end = data_start + size;
        if data_end > rest.len() {
            break;
        }
        out.push_str(&rest[data_start..data_end]);
        // skip the trailing CRLF after the chunk data
        rest = if rest.len() > data_end + 2 {
            &rest[data_end + 2..]
        } else {
            break;
        };
    }
    out
}

/// Spawn a metrics poller thread for a single upstream. Performs an immediate
/// initial fetch, then refreshes every `poll_ms` milliseconds until `shutdown`
/// is set.
pub fn start_poller(
    host: String,
    port: u16,
    shared: MetricsShared,
    poll_ms: u64,
    shutdown: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        loop {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            match fetch_metrics(&host, port) {
                Ok((processing, deferred)) => {
                    let mut s = write_snapshot(&shared);
                    s.processing = processing;
                    s.deferred = deferred;
                    s.available = true;
                    s.last_updated = Some(Instant::now());
                }
                Err(e) => {
                    // Fail-open: log and mark unavailable so requests forward directly.
                    logging::warn(&format!(
                        "metrics poll failed ({host}:{port}, fail-open): {e}"
                    ));
                    let mut s = write_snapshot(&shared);
                    s.available = false;
                }
            }
            thread::sleep(Duration::from_millis(poll_ms));
        }
    })
}

/// Spawn one poller thread per upstream in the pool.
pub fn start_pollers(
    pool: &UpstreamPool,
    poll_ms: u64,
    shutdown: &Arc<AtomicBool>,
) -> Vec<JoinHandle<()>> {
    pool.upstreams
        .iter()
        .map(|up| {
            start_poller(
                up.host.clone(),
                up.port,
                up.metrics.clone(),
                poll_ms,
                shutdown.clone(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn parses_standard_gauges() {
        let text = "\
# HELP llamacpp_requests_processing Number of requests being processed.
# TYPE llamacpp_requests_processing gauge
llamacpp:requests_processing 3
# HELP llamacpp_requests_deferred Number of deferred requests.
# TYPE llamacpp_requests_deferred gauge
llamacpp:requests_deferred 1
llamacpp:some_other_metric 99
";
        assert_eq!(parse_metrics(text), (3, 1));
    }

    #[test]
    fn parses_underscore_variant() {
        let text = "llamacpp_requests_processing 5\nllamacpp_requests_deferred 2\n";
        assert_eq!(parse_metrics(text), (5, 2));
    }

    #[test]
    fn ignores_unknown_and_comments() {
        let text = "# just a comment\nfoo_bar 1\nllamacpp:requests_processing 7\n";
        assert_eq!(parse_metrics(text), (7, 0));
    }

    #[test]
    fn handles_labels_and_floats() {
        let text =
            "llamacpp_requests_processing{model=\"x\"} 2.0\nllamacpp_requests_deferred 0.0\n";
        assert_eq!(parse_metrics(text), (2, 0));
    }

    #[test]
    fn empty_gives_zero() {
        assert_eq!(parse_metrics(""), (0, 0));
    }

    #[test]
    fn extract_body_plain() {
        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(extract_body(resp), "hello");
    }

    #[test]
    fn extract_body_chunked() {
        let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(extract_body(resp), "hello");
    }

    #[test]
    fn snapshot_default_unavailable() {
        let s = MetricsSnapshot::default();
        assert!(!s.available);
        assert_eq!(s.processing, 0);
        assert_eq!(s.deferred, 0);
    }

    #[test]
    fn mpsc_channel_smoke() {
        let (tx, rx) = mpsc::channel::<u32>();
        tx.send(1).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(1)), Ok(1));
    }

    fn pool_with(count: usize, nparallel: u32) -> UpstreamPool {
        pool_with_algo(count, nparallel, BalancerAlgo::RoundRobin)
    }

    fn pool_with_algo(count: usize, nparallel: u32, algo: BalancerAlgo) -> UpstreamPool {
        let configs = (0..count)
            .map(|i| UpstreamConfig {
                host: "127.0.0.1".to_string(),
                port: u16::try_from(8000 + i).unwrap(),
            })
            .collect();
        UpstreamPool::new(configs, nparallel, algo)
    }

    /// Bump upstream `idx`'s in-flight count to `n`.
    fn set_active(pool: &UpstreamPool, idx: usize, n: usize) {
        for _ in 0..n {
            pool.begin(idx);
        }
    }

    /// Set an upstream's snapshot to (processing, deferred, available).
    fn set_load(pool: &UpstreamPool, idx: usize, processing: u32, deferred: u32, available: bool) {
        let mut s = write_snapshot(&pool.get(idx).metrics);
        s.processing = processing;
        s.deferred = deferred;
        s.available = available;
    }

    #[test]
    fn pick_round_robin_when_all_have_capacity() {
        let pool = pool_with(3, 4);
        for i in 0..3 {
            set_load(&pool, i, 0, 0, true);
        }
        // All have capacity; expect a clean rotation 0,1,2,0,1,2.
        let picks: Vec<usize> = (0..6).map(|_| pool.pick().unwrap()).collect();
        assert_eq!(picks, vec![0, 1, 2, 0, 1, 2]);
    }

    #[test]
    fn pick_skips_full_upstream() {
        let pool = pool_with(3, 2);
        set_load(&pool, 0, 2, 0, true); // full
        set_load(&pool, 1, 0, 0, true);
        set_load(&pool, 2, 0, 0, true);
        // Upstream 0 is full; picks should only be 1 or 2, both used.
        let picks: Vec<usize> = (0..8).map(|_| pool.pick().unwrap()).collect();
        assert!(!picks.contains(&0));
        assert!(picks.contains(&1));
        assert!(picks.contains(&2));
    }

    #[test]
    fn pick_none_when_all_full() {
        let pool = pool_with(2, 1);
        set_load(&pool, 0, 1, 0, true);
        set_load(&pool, 1, 0, 1, true);
        assert_eq!(pool.pick(), None);
    }

    #[test]
    fn pick_treats_unavailable_as_capacity() {
        let pool = pool_with(2, 1);
        // Both unavailable (fail-open) → both selectable.
        set_load(&pool, 0, 99, 99, false);
        set_load(&pool, 1, 99, 99, false);
        assert!(pool.pick().is_some());
    }

    #[test]
    fn pick_empty_pool_is_none() {
        let pool = pool_with(0, 4);
        assert_eq!(pool.pick(), None);
    }

    #[test]
    fn least_connections_picks_least_loaded() {
        let pool = pool_with_algo(2, 4, BalancerAlgo::LeastConnections);
        set_load(&pool, 0, 0, 0, true);
        set_load(&pool, 1, 0, 0, true);
        set_active(&pool, 0, 5);
        set_active(&pool, 1, 2);
        // Both have capacity; upstream 1 has fewer in-flight requests.
        assert_eq!(pool.pick(), Some(1));
    }

    #[test]
    fn least_connections_skips_full_upstream() {
        let pool = pool_with_algo(2, 1, BalancerAlgo::LeastConnections);
        set_load(&pool, 0, 1, 0, true); // full
        set_load(&pool, 1, 0, 0, true);
        set_active(&pool, 1, 10); // heavily loaded but the only one with capacity
        assert_eq!(pool.pick(), Some(1));
    }

    #[test]
    fn least_connections_none_when_all_full() {
        let pool = pool_with_algo(2, 1, BalancerAlgo::LeastConnections);
        set_load(&pool, 0, 1, 0, true);
        set_load(&pool, 1, 0, 1, true);
        assert_eq!(pool.pick(), None);
    }

    #[test]
    fn least_connections_tie_prefers_cursor_start() {
        let pool = pool_with_algo(3, 4, BalancerAlgo::LeastConnections);
        for i in 0..3 {
            set_load(&pool, i, 0, 0, true);
        }
        // All equal load; the first pick starts at cursor 0.
        assert_eq!(pool.pick(), Some(0));
    }

    #[test]
    fn begin_end_affects_selection() {
        let pool = pool_with_algo(2, 4, BalancerAlgo::LeastConnections);
        set_load(&pool, 0, 0, 0, true);
        set_load(&pool, 1, 0, 0, true);
        pool.begin(0);
        pool.begin(0);
        // upstream 0 now has 2 in-flight, upstream 1 has 0 → pick 1.
        assert_eq!(pool.pick(), Some(1));
        pool.end(0);
        pool.end(0);
        // back to equal load → next pick (cursor now at 0) returns 0.
        assert_eq!(pool.pick(), Some(0));
    }
}
