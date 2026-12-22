//! Global FIFO request queue (RAM) with count/byte bounds and a TTL.
//!
//! Shared as `Arc<Mutex<Queue>>`. Critical sections are short (no socket I/O
//! while locked). Each element carries the held client connection and a
//! channel the dispatcher uses to hand the response back.

use std::collections::VecDeque;
use std::net::TcpStream;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::http::HttpVersion;

/// Result the dispatcher sends back to the connection handler after it has
/// written a response (success or error) to the held client connection. On
/// success the client stream is returned so the handler can continue
/// (keep-alive); on timeout/failure the dispatcher closes the connection.
#[derive(Debug)]
pub enum DispatchOutcome {
    /// The request was dispatched and the response streamed to the client.
    Done { keep_alive: bool, stream: TcpStream },
    /// The request timed out in the queue; a 504 was written to the client.
    Timeout,
    /// The dispatch failed (upstream error); the connection is closed.
    Failed,
}

/// A request waiting to be dispatched to llama.cpp.
#[derive(Debug)]
pub struct QueuedRequest {
    /// Monotonic request id (assigned by the queue).
    pub id: u64,
    /// WAL log sequence number, if persistent mode is on.
    pub lsn: Option<u64>,
    /// When the request entered the queue (for TTL).
    pub enqueued_at: Instant,
    pub method: String,
    pub path: String,
    pub version: HttpVersion,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The held client connection.
    pub stream: TcpStream,
    /// Channel to send the [`DispatchOutcome`] back to the connection handler.
    pub tx: std::sync::mpsc::Sender<DispatchOutcome>,
}

impl QueuedRequest {
    /// Rebuild the [`Request`] for forwarding to the upstream.
    pub fn to_request(&self) -> crate::http::Request {
        crate::http::Request {
            method: self.method.clone(),
            path: self.path.clone(),
            version: self.version,
            headers: self.headers.clone(),
            body: self.body.clone(),
        }
    }
}

/// The FIFO queue with bounds and TTL.
pub struct Queue {
    deque: VecDeque<QueuedRequest>,
    next_id: u64,
    total_bytes: u64,
    max_requests: usize,
    max_bytes: u64,
    ttl: Duration,
}

impl Queue {
    /// Create a queue with the given bounds and TTL.
    pub fn new(max_requests: usize, max_bytes: u64, ttl: Duration) -> Self {
        Queue {
            deque: VecDeque::new(),
            next_id: 1,
            total_bytes: 0,
            max_requests,
            max_bytes,
            ttl,
        }
    }

    /// Number of queued requests.
    pub fn len(&self) -> usize {
        self.deque.len()
    }

    /// True if the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.deque.is_empty()
    }

    /// Total queued body bytes.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Assign and return the next request id.
    pub fn allocate_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    /// Set the id counter (used after WAL replay to continue past the max).
    pub fn set_next_id(&mut self, id: u64) {
        self.next_id = id;
    }

    /// Whether a new request of `body_len` bytes would fit within the bounds.
    pub fn would_fit(&self, body_len: u64) -> bool {
        self.deque.len() < self.max_requests && self.total_bytes + body_len <= self.max_bytes
    }

    /// Push a request to the back of the queue.
    ///
    /// Callers should check [`Queue::would_fit`] first; this does not re-check
    /// bounds (it is used after the WAL record is durably written).
    pub fn push(&mut self, item: QueuedRequest) {
        self.total_bytes = self.total_bytes.saturating_add(item.body.len() as u64);
        self.deque.push_back(item);
    }

    /// Remove and return the head of the queue (FIFO dispatch).
    pub fn pop_front(&mut self) -> Option<QueuedRequest> {
        let item = self.deque.pop_front()?;
        self.total_bytes = self.total_bytes.saturating_sub(item.body.len() as u64);
        Some(item)
    }

    /// Peek at the head without removing it.
    pub fn peek_front(&self) -> Option<&QueuedRequest> {
        self.deque.front()
    }

    /// Remove and return the request with the given id (used on client timeout).
    pub fn remove_by_id(&mut self, id: u64) -> Option<QueuedRequest> {
        let pos = self.deque.iter().position(|q| q.id == id)?;
        let item = self.deque.remove(pos)?;
        self.total_bytes = self.total_bytes.saturating_sub(item.body.len() as u64);
        Some(item)
    }

    /// Remove and return all TTL-expired requests (always at the FIFO front).
    pub fn expire(&mut self) -> Vec<QueuedRequest> {
        let mut expired = Vec::new();
        while let Some(front) = self.deque.front() {
            if front.enqueued_at.elapsed() >= self.ttl {
                if let Some(item) = self.deque.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(item.body.len() as u64);
                    expired.push(item);
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        expired
    }
}

/// Shared handle to the global queue.
pub type QueueShared = Arc<Mutex<Queue>>;

/// Acquire the queue lock, recovering from (unlikely) poisoning.
pub fn lock_queue(q: &QueueShared) -> MutexGuard<'_, Queue> {
    q.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    /// A connected-but-unused socket for queue items (the tests never write to it).
    fn dummy_stream() -> TcpStream {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        TcpStream::connect(addr).expect("connect")
    }

    fn make_item(id: u64, body_len: usize) -> QueuedRequest {
        let (tx, _rx) = mpsc::channel::<DispatchOutcome>();
        QueuedRequest {
            id,
            lsn: None,
            enqueued_at: Instant::now(),
            method: "GET".into(),
            path: "/".into(),
            version: HttpVersion::Http11,
            headers: Vec::new(),
            body: vec![0u8; body_len],
            stream: dummy_stream(),
            tx,
        }
    }

    #[test]
    fn fifo_order() {
        let mut q = Queue::new(10, 1024, Duration::from_secs(60));
        q.push(make_item(1, 1));
        q.push(make_item(2, 1));
        q.push(make_item(3, 1));
        assert_eq!(q.pop_front().unwrap().id, 1);
        assert_eq!(q.pop_front().unwrap().id, 2);
        assert_eq!(q.pop_front().unwrap().id, 3);
        assert!(q.pop_front().is_none());
    }

    #[test]
    fn bounds_would_fit() {
        let mut q = Queue::new(2, 100, Duration::from_secs(60));
        assert!(q.would_fit(50));
        q.push(make_item(1, 60));
        assert!(!q.would_fit(60)); // would exceed 100 bytes
        assert!(q.would_fit(40)); // 60 + 40 <= 100
        q.push(make_item(2, 40));
        assert!(!q.would_fit(0)); // count limit (2) reached
    }

    #[test]
    fn total_bytes_tracked() {
        let mut q = Queue::new(10, 1000, Duration::from_secs(60));
        q.push(make_item(1, 10));
        q.push(make_item(2, 20));
        assert_eq!(q.total_bytes(), 30);
        q.pop_front();
        assert_eq!(q.total_bytes(), 20);
    }

    #[test]
    fn remove_by_id() {
        let mut q = Queue::new(10, 1000, Duration::from_secs(60));
        q.push(make_item(1, 1));
        q.push(make_item(2, 1));
        q.push(make_item(3, 1));
        let removed = q.remove_by_id(2).unwrap();
        assert_eq!(removed.id, 2);
        assert_eq!(q.len(), 2);
        assert!(q.remove_by_id(99).is_none());
    }

    #[test]
    fn expire_removes_old_front() {
        let mut q = Queue::new(10, 1000, Duration::from_millis(20));
        q.push(make_item(1, 1));
        std::thread::sleep(Duration::from_millis(30));
        q.push(make_item(2, 1));
        let expired = q.expire();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].id, 1);
        assert_eq!(q.len(), 1);
        assert_eq!(q.peek_front().unwrap().id, 2);
    }

    #[test]
    fn ids_are_monotonic() {
        let mut q = Queue::new(10, 1000, Duration::from_secs(60));
        assert_eq!(q.allocate_id(), 1);
        assert_eq!(q.allocate_id(), 2);
        q.set_next_id(100);
        assert_eq!(q.allocate_id(), 100);
    }
}
