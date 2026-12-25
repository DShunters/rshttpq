//! rshttpq — a synchronous HTTP/1.1 reverse-proxy with a request queue for
//! llama.cpp, implemented in pure `std` (no external crates).
//!
//! See AGENTS.md for the full specification. This module wires together the
//! configuration, the accept loop, the metrics poller, the FIFO queue, the
//! write-ahead log, and the dispatcher.

#![deny(unsafe_code)]

mod config;
mod error;
mod http;
mod logging;
mod metrics;
mod proxy;
mod queue;
mod wal;

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use config::{Config, UpstreamConfig};
use error::Error;
use http::{Reader, Request, method_allowed, parse_request, write_error_response};
use metrics::{UpstreamPool, start_pollers};
use proxy::forward_and_stream;
use queue::{DispatchOutcome, Queue, QueueShared, QueuedRequest, lock_queue};
use wal::{Wal, replay};

/// Shared state handed to every worker thread.
#[derive(Clone)]
struct Shared {
    config: Config,
    queue: QueueShared,
    pool: Arc<UpstreamPool>,
    wal: Option<Arc<Mutex<Wal>>>,
    connections: Arc<AtomicUsize>,
}

/// RAII guard that decrements the active-connection counter on drop.
struct ConnCountGuard {
    connections: Arc<AtomicUsize>,
}

impl Drop for ConnCountGuard {
    fn drop(&mut self) {
        self.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Create a connected-but-useless TCP stream for restored (post-restart)
/// requests, which have no live client to stream a response to. The peer end
/// is closed immediately, so writes to the stream fail gracefully and the
/// dispatcher's response is discarded (results go to the audit log).
fn dummy_client_stream() -> Option<TcpStream> {
    let listener = TcpListener::bind("127.0.0.1:0").ok()?;
    let addr = listener.local_addr().ok()?;
    let stream = TcpStream::connect(addr).ok()?;
    // Drop the listener: the unaccepted peer connection is reset, so the
    // stream's writes will fail once the socket buffer fills.
    Some(stream)
}

fn main() {
    let cfg = match Config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration error: {e}");
            std::process::exit(1);
        }
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    if let Err(e) = run(&cfg, &shutdown) {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}

fn run(cfg: &Config, shutdown: &Arc<AtomicBool>) -> Result<(), Error> {
    let queue: QueueShared = Arc::new(Mutex::new(Queue::new(
        cfg.queue_max_requests,
        cfg.queue_max_bytes,
        Duration::from_secs(cfg.queue_ttl_secs),
    )));

    let wal: Option<Arc<Mutex<Wal>>> = if cfg.persistent {
        let dir = PathBuf::from(&cfg.wal_dir);
        let replayed = replay(&dir)?;
        logging::info(&format!(
            "wal replay: {} records, {} restored requests, next_lsn={}",
            replayed.record_count,
            replayed.restored.len(),
            replayed.next_lsn
        ));
        // Restore pending requests into the RAM queue. After a restart there is
        // no live client connection, so each restored request carries a dummy
        // stream and a dropped channel; the dispatcher forwards them in the
        // background and the results go to the audit log.
        {
            let mut q = lock_queue(&queue);
            q.set_next_id(replayed.next_id);
            for (id, req) in &replayed.restored {
                let Some(stream) = dummy_client_stream() else {
                    logging::warn(&format!(
                        "could not create dummy socket for restored request {id}"
                    ));
                    continue;
                };
                let (tx, _rx) = mpsc::channel::<DispatchOutcome>();
                let item = QueuedRequest {
                    id: *id,
                    lsn: None,
                    enqueued_at: Instant::now(),
                    method: req.method.clone(),
                    path: req.path.clone(),
                    version: req.version,
                    headers: req.headers.clone(),
                    body: req.body.clone(),
                    stream,
                    tx,
                };
                q.push(item);
            }
        }
        let w = Wal::open_with(&dir, &replayed)?;
        Some(Arc::new(Mutex::new(w)))
    } else {
        None
    };

    let pool = Arc::new(UpstreamPool::new(
        cfg.upstreams.clone(),
        cfg.lcpp_nparallel,
        cfg.balancer_algo,
    ));
    let _pollers = start_pollers(&pool, cfg.metrics_poll_ms, shutdown);

    let connections = Arc::new(AtomicUsize::new(0));
    let shared = Shared {
        config: cfg.clone(),
        queue: queue.clone(),
        pool: pool.clone(),
        wal: wal.clone(),
        connections: connections.clone(),
    };

    let dispatcher_shared = shared.clone();
    let dispatcher_shutdown = shutdown.clone();
    let _dispatcher =
        std::thread::spawn(move || dispatcher_loop(&dispatcher_shared, &dispatcher_shutdown));

    let bind_addr = format!("{}:{}", cfg.proxy_bind, cfg.proxy_port);
    let listener = TcpListener::bind(&bind_addr).map_err(Error::Io)?;
    let upstream_list: Vec<String> = cfg
        .upstreams
        .iter()
        .map(UpstreamConfig::host_port)
        .collect();
    logging::info(&format!(
        "proxy listening on {bind_addr} (upstreams: {}, balancer: {})",
        upstream_list.join(", "),
        cfg.balancer_algo.name()
    ));

    for stream in listener.incoming() {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let Ok(mut stream) = stream else {
            logging::warn("accept failed");
            continue;
        };
        let peer = stream.peer_addr().ok();
        let shared = shared.clone();
        let count = shared.connections.fetch_add(1, Ordering::Relaxed);
        if count >= shared.config.max_concurrent_connections {
            shared.connections.fetch_sub(1, Ordering::Relaxed);
            let _ = write_error_response(&mut stream, 503, "Service Unavailable");
            logging::warn("connection limit reached; rejecting with 503");
            continue;
        }
        std::thread::spawn(move || handle_connection(&shared, stream, peer));
    }

    Ok(())
}

/// Handle a single client connection, servicing requests over keep-alive until
/// the client (or a timeout) closes it.
fn handle_connection(shared: &Shared, mut stream: TcpStream, peer: Option<SocketAddr>) {
    let _guard = ConnCountGuard {
        connections: shared.connections.clone(),
    };

    let client_addr = peer.map_or_else(|| "unknown".to_string(), |p| p.to_string());

    // OWASP A01: enforce the client CIDR allow-list when configured.
    if !shared.config.proxy_allowed_cidrs.is_empty() {
        let allowed = peer.is_some_and(|p| {
            shared
                .config
                .proxy_allowed_cidrs
                .iter()
                .any(|c| c.contains(p.ip()))
        });
        if !allowed {
            let _ = write_error_response(&mut stream, 403, "Forbidden");
            logging::audit(&[
                ("client", &client_addr),
                ("status", "403"),
                ("reason", "not-allowed"),
            ]);
            return;
        }
    }

    let idle_timeout = Duration::from_secs(shared.config.client_idle_timeout_secs);
    let total_timeout = Duration::from_secs(shared.config.client_total_timeout_secs);
    let max_body = shared.config.max_body_bytes;

    let mut reader = Reader::new(stream);
    // The socket read timeout doubles as the idle timeout between requests.
    let _ = reader.get_mut().set_read_timeout(Some(idle_timeout));
    let start = Instant::now();

    loop {
        match parse_request(&mut reader, max_body) {
            Ok(req) => {
                let Some(next) =
                    process_request(shared, reader, &req, &client_addr, &start, total_timeout)
                else {
                    return;
                };
                reader = next;
                if start.elapsed() > total_timeout {
                    return;
                }
            }
            Err(e) => match e.status() {
                Some(status) => {
                    let _ = write_error_response(reader.get_mut(), status, e.reason());
                    logging::audit(&[
                        ("client", &client_addr),
                        ("status", &status.to_string()),
                        ("reason", e.reason()),
                    ]);
                    return;
                }
                // Eof / I/O error (including idle timeout): close quietly.
                None => return,
            },
        }
    }
}

/// Process one parsed request: either forward directly or enqueue and wait.
///
/// Returns `Some(reader)` to continue the keep-alive loop, or `None` to close
/// the connection.
fn process_request(
    shared: &Shared,
    mut reader: Reader<TcpStream>,
    req: &Request,
    client_addr: &str,
    start: &Instant,
    total_timeout: Duration,
) -> Option<Reader<TcpStream>> {
    if !method_allowed(&req.method) {
        let _ = write_error_response(reader.get_mut(), 405, "Method Not Allowed");
        audit_request(client_addr, &req.method, &req.path, None, None, 405, start);
        return None;
    }

    // Round-robin pick an upstream with spare capacity. If none has capacity
    // (and we can move the stream into the queue), enqueue and wait.
    let picked = shared.pool.pick();
    let should_queue = picked.is_none()
        // If the client pipelined further data we cannot safely move the
        // stream into the queue, so fall back to direct forwarding.
        && !reader.has_pending();

    if should_queue {
        enqueue_and_wait(shared, reader, req, client_addr, start, total_timeout)
    } else {
        let idx = picked.unwrap_or(0);
        let upstream = shared.pool.get(idx);
        shared.pool.begin(idx);
        let mut response_started = false;
        let outcome = forward_and_stream(
            req,
            reader.get_mut(),
            &upstream.host,
            upstream.port,
            &mut response_started,
        );
        shared.pool.end(idx);
        match outcome {
            Ok(keep_alive) => {
                audit_request(client_addr, &req.method, &req.path, None, None, 200, start);
                if keep_alive { Some(reader) } else { None }
            }
            Err(e) => {
                if !response_started {
                    let _ = write_error_response(reader.get_mut(), 502, "Bad Gateway");
                }
                logging::error(&format!("direct forward failed: {e}"));
                audit_request(client_addr, &req.method, &req.path, None, None, 502, start);
                None
            }
        }
    }
}

/// Enqueue a request (RAM + WAL) and wait for the dispatcher to service it.
#[allow(clippy::too_many_lines)]
fn enqueue_and_wait(
    shared: &Shared,
    mut reader: Reader<TcpStream>,
    req: &Request,
    client_addr: &str,
    start: &Instant,
    total_timeout: Duration,
) -> Option<Reader<TcpStream>> {
    let body_len = req.body.len() as u64;
    {
        let q = lock_queue(&shared.queue);
        if !q.would_fit(body_len) {
            let _ = write_error_response(reader.get_mut(), 503, "Service Unavailable");
            audit_request(client_addr, &req.method, &req.path, None, None, 503, start);
            return None;
        }
    }

    let stream = reader.into_inner();
    let (tx, rx) = mpsc::channel::<DispatchOutcome>();

    let id;
    let mut lsn: Option<u64> = None;
    {
        let mut q = lock_queue(&shared.queue);
        id = q.allocate_id();
        if let Some(wal) = &shared.wal {
            match wal
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .write_enqueue(id, req)
            {
                Ok(l) => lsn = Some(l),
                Err(e) => logging::error(&format!("wal enqueue failed: {e}")),
            }
        }
        let item = QueuedRequest {
            id,
            lsn,
            enqueued_at: Instant::now(),
            method: req.method.clone(),
            path: req.path.clone(),
            version: req.version,
            headers: req.headers.clone(),
            body: req.body.clone(),
            stream,
            tx,
        };
        q.push(item);
    }
    logging::audit(&[
        ("client", client_addr),
        ("event", "enqueued"),
        ("queue_id", &id.to_string()),
        ("method", &req.method),
        ("path", &req.path),
    ]);

    match rx.recv_timeout(total_timeout) {
        Ok(DispatchOutcome::Done { keep_alive, stream }) => {
            audit_request(
                client_addr,
                &req.method,
                &req.path,
                Some(id),
                lsn,
                200,
                start,
            );
            if keep_alive {
                Some(Reader::new(stream))
            } else {
                None
            }
        }
        Ok(DispatchOutcome::Timeout) => {
            // The dispatcher already wrote a 504 to the client.
            audit_request(
                client_addr,
                &req.method,
                &req.path,
                Some(id),
                lsn,
                504,
                start,
            );
            None
        }
        Ok(DispatchOutcome::Failed) | Err(mpsc::RecvTimeoutError::Disconnected) => {
            audit_request(
                client_addr,
                &req.method,
                &req.path,
                Some(id),
                lsn,
                502,
                start,
            );
            None
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // Client-side total timeout. If we still own the request (the
            // dispatcher has not popped it) we write the 504 ourselves.
            let mut q = lock_queue(&shared.queue);
            if let Some(mut item) = q.remove_by_id(id) {
                let _ = write_error_response(&mut item.stream, 504, "Gateway Timeout");
            }
            audit_request(
                client_addr,
                &req.method,
                &req.path,
                Some(id),
                lsn,
                504,
                start,
            );
            None
        }
    }
}

/// The dispatcher loop: expire TTL-expired requests, then forward the FIFO
/// head whenever llama.cpp has capacity.
fn dispatcher_loop(shared: &Shared, shutdown: &Arc<AtomicBool>) {
    let interval = Duration::from_millis(shared.config.metrics_poll_ms.max(10));
    let mut last_metrics_log = Instant::now();
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        // 1. Expire requests that have waited longer than the TTL.
        let expired = {
            let mut q = lock_queue(&shared.queue);
            q.expire()
        };
        for mut item in expired {
            let _ = write_error_response(&mut item.stream, 504, "Gateway Timeout");
            let _ = item.tx.send(DispatchOutcome::Timeout);
            logging::audit(&[
                ("event", "expired"),
                ("queue_id", &item.id.to_string()),
                ("method", &item.method),
                ("path", &item.path),
                ("status", "504"),
            ]);
        }

        // 2. Dispatch the head to an upstream with capacity (round-robin).
        //    Only consult the pool (and advance the round-robin cursor) when a
        //    request is actually queued, so the dispatcher does not desync the
        //    cursor shared with the direct path.
        let has_pending = {
            let q = lock_queue(&shared.queue);
            !q.is_empty()
        };
        if has_pending {
            if let Some(idx) = shared.pool.pick() {
                let item = {
                    let mut q = lock_queue(&shared.queue);
                    q.pop_front()
                };
                if let Some(item) = item {
                    dispatch_one(shared, item, idx);
                }
            }
        }

        // 3. Periodic queue-depth metric (OWASP A09); only while non-empty.
        if last_metrics_log.elapsed() >= Duration::from_secs(5) {
            last_metrics_log = Instant::now();
            let q = lock_queue(&shared.queue);
            if !q.is_empty() {
                logging::info(&format!(
                    "queue depth={} bytes={}",
                    q.len(),
                    q.total_bytes()
                ));
            }
        }

        std::thread::sleep(interval);
    }
}

/// Forward a single queued request to the chosen upstream and report the
/// outcome.
fn dispatch_one(shared: &Shared, mut item: QueuedRequest, upstream_idx: usize) {
    let req = item.to_request();
    let upstream = shared.pool.get(upstream_idx);
    shared.pool.begin(upstream_idx);
    let mut response_started = false;
    let outcome = forward_and_stream(
        &req,
        &mut item.stream,
        &upstream.host,
        upstream.port,
        &mut response_started,
    );
    shared.pool.end(upstream_idx);
    let keep_alive = match outcome {
        Ok(ka) => ka,
        Err(e) => {
            if !response_started {
                let _ = write_error_response(&mut item.stream, 502, "Bad Gateway");
            }
            logging::error(&format!("dispatch {} failed: {}", item.id, e));
            let _ = item.tx.send(DispatchOutcome::Failed);
            return;
        }
    };

    // Mark the request dispatched in the WAL. The truncation point is the LSN
    // of the new FIFO head (the oldest still-pending request).
    if let Some(wal) = &shared.wal {
        let min_pending_lsn = {
            let q = lock_queue(&shared.queue);
            q.peek_front().and_then(|f| f.lsn)
        };
        if let Err(e) = wal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write_dispatched(item.id, min_pending_lsn)
        {
            logging::error(&format!("wal dispatched failed: {e}"));
        }
    }

    let _ = item.tx.send(DispatchOutcome::Done {
        keep_alive,
        stream: item.stream,
    });
    logging::audit(&[
        ("event", "dispatched"),
        ("queue_id", &item.id.to_string()),
        ("method", &item.method),
        ("path", &item.path),
        ("status", "200"),
    ]);
}

/// Emit a structured audit record for a completed request (OWASP A09).
fn audit_request(
    client: &str,
    method: &str,
    path: &str,
    queue_id: Option<u64>,
    lsn: Option<u64>,
    status: u16,
    start: &Instant,
) {
    let status_s = status.to_string();
    let latency_s = u64::try_from(start.elapsed().as_millis())
        .unwrap_or(u64::MAX)
        .to_string();
    let queue_id_s = queue_id.map(|qid| qid.to_string());
    let lsn_s = lsn.map(|l| l.to_string());
    let mut fields: Vec<(&str, &str)> = vec![
        ("client", client),
        ("method", method),
        ("path", path),
        ("status", &status_s),
        ("latency_ms", &latency_s),
    ];
    if let Some(s) = &queue_id_s {
        fields.push(("queue_id", s));
    }
    if let Some(s) = &lsn_s {
        fields.push(("lsn", s));
    }
    logging::audit(&fields);
}

#[cfg(test)]
mod integration {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use crate::config::{BalancerAlgo, UpstreamConfig};

    /// Find a free TCP port on loopback.
    fn free_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        l.local_addr().expect("local addr").port()
    }

    /// Wait until a TCP port on loopback accepts connections.
    fn wait_for_port(port: u16, timeout: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// A mock llama.cpp server: `/metrics` reports the current `processing`
    /// value; any other path is echoed back.
    struct Mock {
        port: u16,
    }

    fn start_mock(processing: Arc<AtomicU32>, non_metrics: Arc<AtomicUsize>) -> Mock {
        let port = free_port();
        let listener = TcpListener::bind(format!("127.0.0.1:{port}")).expect("bind mock");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    continue;
                };
                let _ = handle_mock_conn(&mut stream, &processing, &non_metrics);
            }
        });
        Mock { port }
    }

    fn handle_mock_conn(
        stream: &mut TcpStream,
        processing: &Arc<AtomicU32>,
        non_metrics: &Arc<AtomicUsize>,
    ) -> std::io::Result<()> {
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 65536 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let first_line = text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        // Ignore bare/garbage connections (e.g. a health-check that opens and
        // closes the socket without sending a request line).
        let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
            return Ok(());
        };
        if method != "GET" && method != "POST" {
            return Ok(());
        }
        let body = if path == "/metrics" {
            let p = processing.load(Ordering::Relaxed);
            format!(
                "# HELP llamacpp_requests_processing n\n\
                 # TYPE llamacpp_requests_processing gauge\n\
                 llamacpp:requests_processing {p}\n\
                 llamacpp:requests_deferred 0\n"
            )
        } else {
            non_metrics.fetch_add(1, Ordering::Relaxed);
            format!("echo:{path}")
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes())?;
        stream.flush()?;
        Ok(())
    }

    /// A base config for tests; override fields as needed.
    fn base_config(proxy_port: u16, lcpp_port: u16) -> Config {
        Config {
            persistent: false,
            upstreams: vec![UpstreamConfig {
                host: "127.0.0.1".to_string(),
                port: lcpp_port,
            }],
            balancer_algo: BalancerAlgo::RoundRobin,
            lcpp_nparallel: 4,
            proxy_port,
            proxy_bind: "127.0.0.1".into(),
            wal_dir: "./wal".into(),
            queue_max_requests: 1024,
            queue_max_bytes: 268_435_456,
            queue_ttl_secs: 300,
            metrics_poll_ms: 50,
            max_body_bytes: 16_777_216,
            client_idle_timeout_secs: 60,
            client_total_timeout_secs: 30,
            max_concurrent_connections: 256,
            proxy_allowed_cidrs: Vec::new(),
        }
    }

    /// Start the proxy in a background thread; return its shutdown flag.
    fn start_proxy(cfg: Config) -> Arc<AtomicBool> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let sh = shutdown.clone();
        std::thread::spawn(move || {
            let _ = run(&cfg, &sh);
        });
        shutdown
    }

    /// Read a complete HTTP/1.1 response (status, headers, body) from
    /// `stream`, using the `Content-Length` header to delimit the body.
    fn read_full_response(stream: &mut TcpStream) -> String {
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 1_000_000 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        let Some(header_end) = text.find("\r\n\r\n") else {
            return text;
        };
        let header_part = &text[..header_end];
        let content_length = header_part
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if !name.trim().eq_ignore_ascii_case("content-length") {
                    return None;
                }
                value.trim().parse::<usize>().ok()
            })
            .unwrap_or(0);
        let body_start = header_end + 4;
        while buf.len() < body_start + content_length {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    /// Connect, send a request, and read the full response.
    fn send_and_read(proxy_port: u16, req: &str) -> String {
        let mut stream = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        stream.write_all(req.as_bytes()).expect("write");
        stream.flush().expect("flush");
        read_full_response(&mut stream)
    }

    /// Connect and send a request, keeping the stream open for later reading.
    fn send_and_hold(proxy_port: u16, req: &str) -> TcpStream {
        let mut stream = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        stream.write_all(req.as_bytes()).expect("write");
        stream.flush().expect("flush");
        stream
    }

    #[test]
    fn direct_path_forwards_to_upstream() {
        let processing = Arc::new(AtomicU32::new(0));
        let non_metrics = Arc::new(AtomicUsize::new(0));
        let mock = start_mock(processing.clone(), non_metrics.clone());
        assert!(wait_for_port(mock.port, Duration::from_secs(3)));
        let proxy_port = free_port();
        let cfg = base_config(proxy_port, mock.port);
        let shutdown = start_proxy(cfg);
        assert!(wait_for_port(proxy_port, Duration::from_secs(3)));
        std::thread::sleep(Duration::from_millis(300));

        let resp = send_and_read(proxy_port, "GET /direct HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 200"), "resp: {resp}");
        assert!(resp.contains("echo:/direct"), "resp: {resp}");
        assert_eq!(non_metrics.load(Ordering::Relaxed), 1);
        shutdown.store(true, Ordering::Relaxed);
    }

    #[test]
    fn round_robin_distributes_across_upstreams() {
        let p1 = Arc::new(AtomicU32::new(0));
        let n1 = Arc::new(AtomicUsize::new(0));
        let mock1 = start_mock(p1.clone(), n1.clone());
        let p2 = Arc::new(AtomicU32::new(0));
        let n2 = Arc::new(AtomicUsize::new(0));
        let mock2 = start_mock(p2.clone(), n2.clone());
        assert!(wait_for_port(mock1.port, Duration::from_secs(3)));
        assert!(wait_for_port(mock2.port, Duration::from_secs(3)));

        let proxy_port = free_port();
        let mut cfg = base_config(proxy_port, mock1.port);
        cfg.upstreams.push(UpstreamConfig {
            host: "127.0.0.1".to_string(),
            port: mock2.port,
        });
        let shutdown = start_proxy(cfg);
        assert!(wait_for_port(proxy_port, Duration::from_secs(3)));
        std::thread::sleep(Duration::from_millis(300));

        for i in 0..8 {
            let resp = send_and_read(
                proxy_port,
                &format!("GET /rr{i} HTTP/1.1\r\nHost: x\r\n\r\n"),
            );
            assert!(resp.starts_with("HTTP/1.1 200"), "resp: {resp}");
        }
        let total = n1.load(Ordering::Relaxed) + n2.load(Ordering::Relaxed);
        assert_eq!(total, 8, "all requests forwarded, got {total}");
        // Round-robin should reach both upstreams.
        assert!(n1.load(Ordering::Relaxed) > 0, "upstream 1 got no requests");
        assert!(n2.load(Ordering::Relaxed) > 0, "upstream 2 got no requests");
        shutdown.store(true, Ordering::Relaxed);
    }

    #[test]
    fn queued_request_dispatched_after_slot_frees() {
        let processing = Arc::new(AtomicU32::new(4)); // at capacity (nparallel=4)
        let non_metrics = Arc::new(AtomicUsize::new(0));
        let mock = start_mock(processing.clone(), non_metrics.clone());
        assert!(wait_for_port(mock.port, Duration::from_secs(3)));
        let proxy_port = free_port();
        let cfg = base_config(proxy_port, mock.port);
        let shutdown = start_proxy(cfg);
        assert!(wait_for_port(proxy_port, Duration::from_secs(3)));
        std::thread::sleep(Duration::from_millis(300));

        let mut stream = send_and_hold(proxy_port, "GET /queued HTTP/1.1\r\nHost: x\r\n\r\n");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            non_metrics.load(Ordering::Relaxed),
            0,
            "should still be queued"
        );

        processing.store(0, Ordering::Relaxed); // free a slot
        let resp = read_full_response(&mut stream);
        assert!(resp.starts_with("HTTP/1.1 200"), "resp: {resp}");
        assert!(resp.contains("echo:/queued"), "resp: {resp}");
        assert_eq!(non_metrics.load(Ordering::Relaxed), 1);
        shutdown.store(true, Ordering::Relaxed);
    }

    #[test]
    fn queue_overflow_returns_503() {
        let processing = Arc::new(AtomicU32::new(1)); // at capacity (nparallel=1)
        let non_metrics = Arc::new(AtomicUsize::new(0));
        let mock = start_mock(processing.clone(), non_metrics.clone());
        assert!(wait_for_port(mock.port, Duration::from_secs(3)));
        let proxy_port = free_port();
        let mut cfg = base_config(proxy_port, mock.port);
        cfg.lcpp_nparallel = 1;
        cfg.queue_max_requests = 1;
        let shutdown = start_proxy(cfg);
        assert!(wait_for_port(proxy_port, Duration::from_secs(3)));
        std::thread::sleep(Duration::from_millis(300));

        // First request fills the queue (held, not dispatched: no capacity).
        let _held = send_and_hold(proxy_port, "GET /one HTTP/1.1\r\nHost: x\r\n\r\n");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(non_metrics.load(Ordering::Relaxed), 0);

        // Second request: queue full -> 503.
        let resp = send_and_read(proxy_port, "GET /two HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 503"), "resp: {resp}");
        shutdown.store(true, Ordering::Relaxed);
    }

    #[test]
    fn queue_ttl_expiry_returns_504() {
        let processing = Arc::new(AtomicU32::new(1)); // at capacity (nparallel=1)
        let non_metrics = Arc::new(AtomicUsize::new(0));
        let mock = start_mock(processing.clone(), non_metrics.clone());
        assert!(wait_for_port(mock.port, Duration::from_secs(3)));
        let proxy_port = free_port();
        let mut cfg = base_config(proxy_port, mock.port);
        cfg.lcpp_nparallel = 1;
        cfg.queue_ttl_secs = 1;
        let shutdown = start_proxy(cfg);
        assert!(wait_for_port(proxy_port, Duration::from_secs(3)));
        std::thread::sleep(Duration::from_millis(300));

        let mut stream = send_and_hold(proxy_port, "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
        // The dispatcher expires the request after the 1 s TTL and writes 504.
        let resp = read_full_response(&mut stream);
        assert!(resp.starts_with("HTTP/1.1 504"), "resp: {resp}");
        assert_eq!(non_metrics.load(Ordering::Relaxed), 0, "never forwarded");
        shutdown.store(true, Ordering::Relaxed);
    }

    static WAL_DIR_COUNTER: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn wal_restart_restores_and_dispatches_once() {
        let dir: PathBuf = std::env::temp_dir().join(format!(
            "rshttpq-wal-it-{}-{}",
            std::process::id(),
            WAL_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let processing = Arc::new(AtomicU32::new(1)); // at capacity (nparallel=1)
        let non_metrics = Arc::new(AtomicUsize::new(0));
        let mock = start_mock(processing.clone(), non_metrics.clone());
        assert!(wait_for_port(mock.port, Duration::from_secs(3)));

        // Proxy 1: enqueue a request (stays queued: no capacity), WAL'd.
        let proxy_port1 = free_port();
        let mut cfg1 = base_config(proxy_port1, mock.port);
        cfg1.lcpp_nparallel = 1;
        cfg1.persistent = true;
        cfg1.wal_dir = dir.to_string_lossy().to_string();
        let shutdown1 = start_proxy(cfg1);
        assert!(wait_for_port(proxy_port1, Duration::from_secs(3)));
        std::thread::sleep(Duration::from_millis(300));

        let _held = send_and_hold(proxy_port1, "GET /persist HTTP/1.1\r\nHost: x\r\n\r\n");
        std::thread::sleep(Duration::from_millis(300)); // let the WAL record fsync
        assert_eq!(non_metrics.load(Ordering::Relaxed), 0);

        // "Crash" proxy 1.
        shutdown1.store(true, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(300));

        // Proxy 2 (restart) replays the WAL and restores the request.
        let proxy_port2 = free_port();
        let mut cfg2 = base_config(proxy_port2, mock.port);
        cfg2.lcpp_nparallel = 1;
        cfg2.persistent = true;
        cfg2.wal_dir = dir.to_string_lossy().to_string();
        let shutdown2 = start_proxy(cfg2);
        assert!(wait_for_port(proxy_port2, Duration::from_secs(3)));
        std::thread::sleep(Duration::from_millis(300));

        // Free capacity; the restored request is dispatched exactly once.
        processing.store(0, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            non_metrics.load(Ordering::Relaxed),
            1,
            "restored request dispatched exactly once"
        );

        shutdown2.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
