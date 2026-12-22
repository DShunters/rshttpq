//! HTTP/1.1 request parsing, limits, chunked decoding, and response formatting.
//!
//! Implements the anti-smuggling and CRLF-injection defenses from AGENTS.md §7
//! (RFC 9110-9112). All parsing is bounds-checked and length-limited.

use std::fmt;
use std::io::{self, Read};

/// Maximum request-line length in bytes.
pub const MAX_REQUEST_LINE: usize = 8 * 1024;
/// Maximum number of headers.
pub const MAX_HEADERS: usize = 100;
/// Maximum length of a single header (name + value) in bytes.
pub const MAX_HEADER_SIZE: usize = 8 * 1024;
/// Maximum total size of all headers in bytes.
pub const MAX_HEADERS_TOTAL: usize = 64 * 1024;
/// Maximum request-target (path) length in bytes.
pub const MAX_PATH: usize = 8 * 1024;

/// HTTP protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    Http10,
    Http11,
}

/// A fully parsed HTTP request (headers + body materialized in memory).
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    /// Request target (path + optional query).
    pub path: String,
    pub version: HttpVersion,
    /// Parsed headers as (name, value) pairs, in original order.
    pub headers: Vec<(String, String)>,
    /// Decoded request body (chunked input is de-chunked here).
    pub body: Vec<u8>,
}

impl Request {
    /// Look up the first value of a (case-insensitive) header, if present.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Client-facing parse failure, carrying an HTTP status (when applicable).
#[derive(Debug)]
pub enum ParseError {
    /// Generic bad request with a specific reason.
    BadRequest(&'static str),
    /// Request line exceeded [`MAX_REQUEST_LINE`].
    RequestLineTooLarge,
    /// A single header exceeded [`MAX_HEADER_SIZE`].
    HeaderTooLarge,
    /// More than [`MAX_HEADERS`] headers.
    TooManyHeaders,
    /// Total header size exceeded [`MAX_HEADERS_TOTAL`].
    HeadersTooLarge,
    /// Request target exceeded [`MAX_PATH`].
    PathTooLarge,
    /// Body exceeded the configured maximum.
    BodyTooLarge,
    /// Both `Content-Length` and `Transfer-Encoding` present (smuggling).
    Smuggling,
    /// Unsupported HTTP version (e.g. HTTP/2, HTTP/3).
    UnsupportedVersion,
    /// Connection closed before the request was complete.
    Eof,
    /// Underlying I/O error.
    Io(io::Error),
}

impl ParseError {
    /// HTTP status to return to the client, or `None` if the connection is
    /// already broken (no response can/should be sent).
    pub fn status(&self) -> Option<u16> {
        match self {
            ParseError::Eof | ParseError::Io(_) => None,
            ParseError::RequestLineTooLarge | ParseError::PathTooLarge => Some(414),
            ParseError::HeaderTooLarge
            | ParseError::TooManyHeaders
            | ParseError::HeadersTooLarge => Some(431),
            ParseError::BodyTooLarge => Some(413),
            _ => Some(400),
        }
    }

    /// Human-readable reason phrase for the error response.
    pub fn reason(&self) -> &'static str {
        match self {
            ParseError::BadRequest(msg) => msg,
            ParseError::RequestLineTooLarge | ParseError::PathTooLarge => "Request-URI Too Long",
            ParseError::HeaderTooLarge => "Header Field Too Large",
            ParseError::TooManyHeaders => "Too Many Headers",
            ParseError::HeadersTooLarge => "Header Fields Too Large",
            ParseError::BodyTooLarge => "Payload Too Large",
            ParseError::Smuggling => "Bad Request",
            ParseError::UnsupportedVersion => "Unsupported HTTP Version",
            ParseError::Eof => "Connection Closed",
            ParseError::Io(_) => "I/O Error",
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "parse error: {}", self.reason())
    }
}

impl std::error::Error for ParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ParseError::Io(e) => Some(e),
            _ => None,
        }
    }
}

fn eof_to_parse(e: io::Error) -> ParseError {
    if e.kind() == io::ErrorKind::UnexpectedEof || e.kind() == io::ErrorKind::ConnectionAborted {
        ParseError::Eof
    } else {
        ParseError::Io(e)
    }
}

/// A small buffered reader with a cursor, used to read a request without
/// over-reading past the body (so keep-alive can read the next request).
pub struct Reader<R: Read> {
    inner: R,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
}

impl<R: Read> Reader<R> {
    /// Wrap `inner` with an 8 KiB read buffer.
    pub fn new(inner: R) -> Self {
        Reader {
            inner,
            buf: vec![0u8; 8192],
            pos: 0,
            end: 0,
        }
    }

    /// Mutable access to the underlying stream (for writing responses).
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Consume the reader and return the underlying stream. Any buffered but
    /// unread bytes are discarded (safe for the enqueue path, where the client
    /// is waiting for a response and has not pipelined further data).
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// True if the buffer holds unread bytes (e.g. a pipelined next request).
    pub fn has_pending(&self) -> bool {
        self.pos < self.end
    }

    fn fill(&mut self) -> io::Result<()> {
        debug_assert!(self.pos >= self.end);
        self.end = self.inner.read(&mut self.buf)?;
        self.pos = 0;
        Ok(())
    }

    fn read_byte(&mut self) -> io::Result<u8> {
        if self.pos >= self.end {
            self.fill()?;
            if self.end == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    /// Read exactly `n` bytes, appending them to `dest`.
    fn read_into(&mut self, dest: &mut Vec<u8>, n: usize) -> io::Result<()> {
        let start = dest.len();
        dest.resize(start + n, 0);
        let mut filled = 0;
        while filled < n {
            if self.pos >= self.end {
                self.fill()?;
                if self.end == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            let avail = self.end - self.pos;
            let k = avail.min(n - filled);
            dest[start + filled..start + filled + k]
                .copy_from_slice(&self.buf[self.pos..self.pos + k]);
            self.pos += k;
            filled += k;
        }
        Ok(())
    }

    /// Read a line (up to and including `\n`), enforcing a byte limit. The
    /// trailing CRLF is stripped.
    fn read_line_limited(&mut self, limit: usize) -> Result<Vec<u8>, ParseError> {
        let mut out = Vec::new();
        loop {
            let b = self.read_byte().map_err(eof_to_parse)?;
            out.push(b);
            if out.len() > limit {
                return Err(ParseError::HeaderTooLarge);
            }
            if b == b'\n' {
                break;
            }
        }
        if out.last() == Some(&b'\n') {
            out.pop();
        }
        if out.last() == Some(&b'\r') {
            out.pop();
        }
        Ok(out)
    }
}

/// Parse a complete HTTP request (request line, headers, body) from `reader`.
///
/// `max_body` bounds the decoded body size (bytes).
pub fn parse_request<R: Read>(
    reader: &mut Reader<R>,
    max_body: u64,
) -> Result<Request, ParseError> {
    // --- Request line ---
    let line = reader.read_line_limited(MAX_REQUEST_LINE)?;
    if line.len() > MAX_REQUEST_LINE {
        return Err(ParseError::RequestLineTooLarge);
    }
    let line_str = std::str::from_utf8(&line)
        .map_err(|_| ParseError::BadRequest("invalid request line encoding"))?;
    let mut parts = line_str.splitn(3, ' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() || version.is_empty() {
        return Err(ParseError::BadRequest("malformed request line"));
    }
    if target.len() > MAX_PATH {
        return Err(ParseError::PathTooLarge);
    }
    let http_version = match version {
        "HTTP/1.1" => HttpVersion::Http11,
        "HTTP/1.0" => HttpVersion::Http10,
        _ => return Err(ParseError::UnsupportedVersion),
    };

    // --- Headers ---
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total_header_bytes: usize = 0;
    loop {
        let line = reader.read_line_limited(MAX_HEADER_SIZE)?;
        if line.is_empty() {
            break; // blank line: end of headers
        }
        if headers.len() >= MAX_HEADERS {
            return Err(ParseError::TooManyHeaders);
        }
        total_header_bytes += line.len();
        if total_header_bytes > MAX_HEADERS_TOTAL {
            return Err(ParseError::HeadersTooLarge);
        }
        let (name, value) = parse_header_line(&line)?;
        headers.push((name, value));
    }

    // --- Body framing ---
    let content_length = parse_content_length(&headers)?;
    let is_chunked = has_chunked_transfer_encoding(&headers);
    if content_length.is_some() && is_chunked {
        return Err(ParseError::Smuggling);
    }

    let body = if is_chunked {
        decode_chunked(reader, max_body)?
    } else if let Some(len) = content_length {
        if len > max_body {
            return Err(ParseError::BodyTooLarge);
        }
        let Ok(len) = usize::try_from(len) else {
            return Err(ParseError::BodyTooLarge);
        };
        let mut body = Vec::with_capacity(len);
        reader.read_into(&mut body, len).map_err(eof_to_parse)?;
        body
    } else {
        Vec::new()
    };

    Ok(Request {
        method: method.to_string(),
        path: target.to_string(),
        version: http_version,
        headers,
        body,
    })
}

/// Parse a single `Name: value` header line into validated (name, value).
fn parse_header_line(line: &[u8]) -> Result<(String, String), ParseError> {
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(ParseError::BadRequest("malformed header line"))?;
    let name_bytes = &line[..colon];
    let value_bytes = &line[colon + 1..];
    if name_bytes.is_empty() {
        return Err(ParseError::BadRequest("empty header name"));
    }
    if !bytes_are_valid_header(name_bytes) || !bytes_are_valid_header(value_bytes) {
        return Err(ParseError::BadRequest("header contains invalid characters"));
    }
    let name = std::str::from_utf8(name_bytes)
        .ok()
        .map(str::to_string)
        .ok_or(ParseError::BadRequest("invalid header name encoding"))?;
    let value = std::str::from_utf8(value_bytes)
        .ok()
        .map(|s| s.trim().to_string())
        .ok_or(ParseError::BadRequest("invalid header value encoding"))?;
    Ok((name, value))
}

/// A header byte is valid if it is a tab, printable ASCII, or non-ASCII.
/// NUL, CR, LF, other C0 controls, and DEL are rejected (CRLF-injection defense).
fn bytes_are_valid_header(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b == 0x09 || (0x20..=0x7e).contains(&b) || b >= 0x80)
}

/// Extract a single, consistent `Content-Length` value, if present.
fn parse_content_length(headers: &[(String, String)]) -> Result<Option<u64>, ParseError> {
    let mut value: Option<u64> = None;
    for (name, val) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            let v: u64 = val
                .trim()
                .parse()
                .map_err(|_| ParseError::BadRequest("invalid Content-Length"))?;
            match value {
                None => value = Some(v),
                Some(prev) if prev != v => {
                    return Err(ParseError::BadRequest("conflicting Content-Length headers"));
                }
                Some(_) => {}
            }
        }
    }
    Ok(value)
}

/// True if any `Transfer-Encoding` header indicates `chunked`.
pub fn has_chunked_transfer_encoding(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, val)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
    })
}

/// Decode a `Transfer-Encoding: chunked` body into a contiguous buffer.
fn decode_chunked<R: Read>(reader: &mut Reader<R>, max_body: u64) -> Result<Vec<u8>, ParseError> {
    let mut body = Vec::new();
    loop {
        let size_line = reader.read_line_limited(MAX_REQUEST_LINE)?;
        if size_line.is_empty() {
            return Err(ParseError::BadRequest("empty chunk size line"));
        }
        // Chunk size is hex, possibly followed by `;extensions`.
        let size_part = size_line
            .split(|&b| b == b';')
            .next()
            .unwrap_or(&size_line[..]);
        let size_str = std::str::from_utf8(size_part)
            .map_err(|_| ParseError::BadRequest("invalid chunk size encoding"))?;
        let size = u64::from_str_radix(size_str.trim(), 16)
            .map_err(|_| ParseError::BadRequest("invalid chunk size"))?;

        if size == 0 {
            // Consume optional trailers up to the terminating blank line.
            loop {
                let trailer = reader.read_line_limited(MAX_HEADER_SIZE)?;
                if trailer.is_empty() {
                    break;
                }
            }
            break;
        }

        if body.len() as u64 + size > max_body {
            return Err(ParseError::BodyTooLarge);
        }
        let Ok(size) = usize::try_from(size) else {
            return Err(ParseError::BodyTooLarge);
        };
        reader.read_into(&mut body, size).map_err(eof_to_parse)?;
        // Each chunk is terminated by CRLF.
        let cr = reader.read_byte().map_err(eof_to_parse)?;
        let lf = reader.read_byte().map_err(eof_to_parse)?;
        if cr != b'\r' || lf != b'\n' {
            return Err(ParseError::BadRequest("malformed chunked encoding"));
        }
    }
    Ok(body)
}

/// Hop-by-hop header names that must not be forwarded as-is (RFC 9110 §7.6.1).
pub const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
];

/// True if the header name is hop-by-hop.
pub fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.iter().any(|h| h.eq_ignore_ascii_case(name))
}

/// Methods the proxy is allowed to forward (AGENTS.md §5).
pub const ALLOWED_METHODS: &[&str] = &["GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE"];

/// True if the method is in the allow-list.
pub fn method_allowed(method: &str) -> bool {
    ALLOWED_METHODS.contains(&method)
}

/// Build the request bytes to send to the upstream.
///
/// Hop-by-hop headers are removed, `Transfer-Encoding` is dropped and
/// `Content-Length` recomputed (the body is always a materialized buffer), and
/// `Host` is rewritten to the upstream authority.
pub fn encode_upstream_request(req: &Request, upstream_host: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + req.body.len());
    out.extend_from_slice(req.method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(req.path.as_bytes());
    out.push(b' ');
    out.extend_from_slice(b"HTTP/1.1\r\n");

    for (name, value) in &req.headers {
        if is_hop_by_hop(name) {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            continue; // rewritten below
        }
        if name.eq_ignore_ascii_case("content-length") {
            continue; // recomputed below
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Host: ");
    out.extend_from_slice(upstream_host.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(b"Content-Length: ");
    out.extend_from_slice(req.body.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\n");
    // `Connection: close` keeps upstream handling simple (no pooling).
    out.extend_from_slice(b"Connection: close\r\n");
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&req.body);
    out
}

/// Format a minimal error response body (no stack traces; OWASP A09).
pub fn error_body(status: u16, reason: &str) -> Vec<u8> {
    format!(
        "<!doctype html><html><head><title>{status} {reason}</title></head><body><h1>{status} {reason}</h1><p>The proxy could not fulfil the request.</p></body></html>"
    )
    .into_bytes()
}

/// Write a complete error response to `w`, with security headers.
///
/// Returns `true` if the connection may be kept alive.
pub fn write_error_response<W: io::Write>(
    w: &mut W,
    status: u16,
    reason: &str,
) -> io::Result<bool> {
    let body = error_body(status, reason);
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(status.to_string().as_bytes());
    out.extend_from_slice(reason.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(b"Content-Type: text/html; charset=utf-8\r\n");
    out.extend_from_slice(b"Content-Length: ");
    out.extend_from_slice(body.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(b"X-Content-Type-Options: nosniff\r\n");
    out.extend_from_slice(b"Cache-Control: no-store\r\n");
    out.extend_from_slice(b"Connection: close\r\n");
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&body);
    w.write_all(&out)?;
    w.flush()?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(bytes: &[u8], max_body: u64) -> Result<Request, ParseError> {
        let mut r = Reader::new(bytes);
        parse_request(&mut r, max_body)
    }

    #[test]
    fn parses_simple_get() {
        let req = parse(b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n", 1024).unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/metrics");
        assert_eq!(req.version, HttpVersion::Http11);
        assert_eq!(req.header("host"), Some("x"));
        assert_eq!(req.body.len(), 0);
    }

    #[test]
    fn parses_body_with_content_length() {
        let body = b"hello";
        let req = parse(
            b"POST /v1/completions HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello",
            1024,
        )
        .unwrap();
        assert_eq!(req.body, body);
    }

    #[test]
    fn decodes_chunked_body() {
        // "hello, world!" split into chunks.
        let raw = b"POST /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n7\r\n, world\r\n0\r\n\r\n";
        let req = parse(raw, 1024).unwrap();
        assert_eq!(req.body, b"hello, world");
    }

    #[test]
    fn chunked_with_trailers() {
        let raw = b"POST /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Trail: 1\r\n\r\n";
        let req = parse(raw, 1024).unwrap();
        assert_eq!(req.body, b"abc");
    }

    #[test]
    fn rejects_cl_and_te_together() {
        let raw = b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(matches!(parse(raw, 1024), Err(ParseError::Smuggling)));
    }

    #[test]
    fn rejects_crlf_in_header_value() {
        // A bare CR inside a header value must be rejected.
        let raw = b"GET / HTTP/1.1\r\nHost: x\r\nX-Evil: ab\rCD\r\n\r\n";
        assert!(matches!(parse(raw, 1024), Err(ParseError::BadRequest(_))));
    }

    #[test]
    fn rejects_nul_in_header() {
        let raw = b"GET / HTTP/1.1\r\nHost: x\r\nX-Evil: a\x00b\r\n\r\n";
        assert!(matches!(parse(raw, 1024), Err(ParseError::BadRequest(_))));
    }

    #[test]
    fn rejects_oversized_request_line() {
        let mut line = Vec::from(b"GET ");
        line.extend(std::iter::repeat_n(b'a', MAX_REQUEST_LINE + 10));
        line.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        let err = parse(&line, 1024).unwrap_err();
        assert!(matches!(
            err,
            ParseError::HeaderTooLarge | ParseError::RequestLineTooLarge
        ));
    }

    #[test]
    fn rejects_too_many_headers() {
        let mut raw = Vec::from(b"GET / HTTP/1.1\r\n");
        for i in 0..=MAX_HEADERS {
            raw.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
        }
        raw.extend_from_slice(b"\r\n");
        assert!(matches!(parse(&raw, 1024), Err(ParseError::TooManyHeaders)));
    }

    #[test]
    fn rejects_oversized_body() {
        let raw = b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n0123456789";
        assert!(matches!(parse(raw, 5), Err(ParseError::BodyTooLarge)));
    }

    #[test]
    fn rejects_http2() {
        let raw = b"GET / HTTP/2\r\nHost: x\r\n\r\n";
        assert!(matches!(
            parse(raw, 1024),
            Err(ParseError::UnsupportedVersion)
        ));
    }

    #[test]
    fn accepts_http10() {
        let req = parse(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n", 1024).unwrap();
        assert_eq!(req.version, HttpVersion::Http10);
    }

    #[test]
    fn rejects_conflicting_content_length() {
        let raw =
            b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc";
        assert!(matches!(parse(raw, 1024), Err(ParseError::BadRequest(_))));
    }

    #[test]
    fn hop_by_hop_detection() {
        assert!(is_hop_by_hop("Connection"));
        assert!(is_hop_by_hop("transfer-encoding"));
        assert!(!is_hop_by_hop("Content-Type"));
    }

    #[test]
    fn method_allow_list() {
        assert!(method_allowed("GET"));
        assert!(method_allowed("POST"));
        assert!(!method_allowed("PATCH"));
        assert!(!method_allowed("FOO"));
    }

    #[test]
    fn upstream_encoding_rewrites_host_and_cl() {
        let req = Request {
            method: "POST".into(),
            path: "/v1/completions".into(),
            version: HttpVersion::Http11,
            headers: vec![
                ("host".into(), "evil.example".into()),
                ("content-type".into(), "application/json".into()),
                ("connection".into(), "keep-alive".into()),
                ("transfer-encoding".into(), "chunked".into()),
            ],
            body: b"abc".to_vec(),
        };
        let bytes = encode_upstream_request(&req, "127.0.0.1:8080");
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with("POST /v1/completions HTTP/1.1\r\n"));
        assert!(text.contains("Host: 127.0.0.1:8080\r\n"));
        assert!(!text.contains("evil.example"));
        assert!(text.contains("Content-Length: 3\r\n"));
        assert!(!text.to_ascii_lowercase().contains("transfer-encoding"));
        assert!(!text.to_ascii_lowercase().contains("keep-alive"));
        assert!(text.ends_with("abc"));
    }
}
