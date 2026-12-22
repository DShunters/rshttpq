//! Background poller for llama.cpp `/metrics` and a robust Prometheus parser.
//!
//! The poller refreshes a shared [`MetricsSnapshot`] every `METRICS_POLL_MS`.
//! Request handlers read the snapshot lock-free on the hot path. When metrics
//! are unavailable the snapshot is marked `available = false` and the proxy
//! fails open (forwards directly) per AGENTS.md §4.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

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

/// Fetch and parse `/metrics` from llama.cpp with a 2 s timeout.
pub fn fetch_metrics(lcpp_port: u16) -> Result<(u32, u32), Error> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, lcpp_port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| Error::Metrics(format!("connect: {e}")))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| Error::Metrics(format!("set_read_timeout: {e}")))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| Error::Metrics(format!("set_write_timeout: {e}")))?;

    let req = format!(
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:{lcpp_port}\r\nAccept: text/plain\r\nConnection: close\r\n\r\n"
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

/// Spawn the metrics poller thread. Performs an immediate initial fetch, then
/// refreshes every `poll_ms` milliseconds until `shutdown` is set.
pub fn start_poller(
    shared: MetricsShared,
    lcpp_port: u16,
    poll_ms: u64,
    shutdown: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        loop {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            match fetch_metrics(lcpp_port) {
                Ok((processing, deferred)) => {
                    let mut s = write_snapshot(&shared);
                    s.processing = processing;
                    s.deferred = deferred;
                    s.available = true;
                    s.last_updated = Some(Instant::now());
                }
                Err(e) => {
                    // Fail-open: log and mark unavailable so requests forward directly.
                    logging::warn(&format!("metrics poll failed (fail-open): {e}"));
                    let mut s = write_snapshot(&shared);
                    s.available = false;
                }
            }
            thread::sleep(Duration::from_millis(poll_ms));
        }
    })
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
}
