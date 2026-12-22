//! Forward a request to the llama.cpp upstream and stream the response back to
//! the client, recomputing hop-by-hop framing per direction.

use std::io::{BufRead, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::error::Error;
use crate::http::{
    HttpVersion, Request, encode_upstream_request, has_chunked_transfer_encoding, is_hop_by_hop,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(60);
const BUF_SIZE: usize = 64 * 1024;

/// Forward `req` to the upstream and stream the response to `client`.
///
/// Returns `Ok(keep_alive)` on success. If the upstream fails before the
/// response is started, returns `Err` with `*response_started` left `false` so
/// the caller can emit a 502.
pub fn forward_and_stream(
    req: &Request,
    client: &mut TcpStream,
    lcpp_port: u16,
    response_started: &mut bool,
) -> Result<bool, Error> {
    let host = format!("127.0.0.1:{lcpp_port}");
    let addr = format!("127.0.0.1:{lcpp_port}");
    let socket_addr = addr
        .to_socket_addrs()
        .map_err(|e| Error::Upstream(format!("resolve upstream: {e}")))?
        .next()
        .ok_or_else(|| Error::Upstream("no upstream address".into()))?;

    let mut upstream = TcpStream::connect_timeout(&socket_addr, CONNECT_TIMEOUT)
        .map_err(|e| Error::Upstream(format!("connect upstream: {e}")))?;
    upstream.set_read_timeout(Some(UPSTREAM_IO_TIMEOUT)).ok();
    upstream.set_write_timeout(Some(UPSTREAM_IO_TIMEOUT)).ok();

    let req_bytes = encode_upstream_request(req, &host);
    upstream
        .write_all(&req_bytes)
        .map_err(|e| Error::Upstream(format!("write upstream: {e}")))?;
    upstream.flush().ok();

    let mut reader = std::io::BufReader::new(upstream);

    let status_line = read_line(&mut reader)?;
    let (status, reason) = parse_status_line(&status_line)?;

    let mut headers = Vec::new();
    loop {
        let line = read_line(&mut reader)?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if !name.is_empty() {
                headers.push((name.to_string(), value.to_string()));
            }
        }
    }

    let content_length = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok());
    let chunked = has_chunked_transfer_encoding(&headers);
    let connection_close = headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("connection") && v.trim().eq_ignore_ascii_case("close")
    });

    let has_body =
        req.method != "HEAD" && status != 204 && status != 304 && !(100..200).contains(&status);

    // Rewrite headers for the client: drop hop-by-hop, recompute framing.
    let mut out_headers: Vec<(&str, &str)> = headers
        .iter()
        .filter(|(n, _)| !is_hop_by_hop(n))
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    if has_body {
        if chunked || (content_length.is_none() && connection_close) {
            out_headers.retain(|(n, _)| !n.eq_ignore_ascii_case("content-length"));
            out_headers.push(("Transfer-Encoding", "chunked"));
        } else {
            out_headers.retain(|(n, _)| !n.eq_ignore_ascii_case("transfer-encoding"));
        }
    }

    write_status_line(client, status, &reason)?;
    for (name, value) in &out_headers {
        write_header_line(client, name, value)?;
    }
    client.write_all(b"\r\n")?;
    client.flush()?;
    *response_started = true;

    if has_body {
        if chunked {
            stream_chunked(&mut reader, client)?;
        } else if let Some(len) = content_length {
            stream_len(&mut reader, client, len)?;
        } else {
            stream_until_close(&mut reader, client)?;
        }
    }

    let client_wants_close = req
        .header("connection")
        .is_some_and(|v| v.split(',').any(|c| c.trim().eq_ignore_ascii_case("close")));
    let keep_alive = req.version == HttpVersion::Http11 && !client_wants_close;
    Ok(keep_alive)
}

fn read_line(reader: &mut std::io::BufReader<TcpStream>) -> Result<String, Error> {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| Error::Upstream(format!("read line: {e}")))?;
    if n == 0 {
        return Ok(String::new());
    }
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

fn parse_status_line(line: &str) -> Result<(u16, String), Error> {
    let mut parts = line.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| Error::Upstream("empty status line".into()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(Error::Upstream(format!("unexpected version: {version}")));
    }
    let status = parts
        .next()
        .ok_or_else(|| Error::Upstream("missing status code".into()))?;
    let status: u16 = status
        .parse()
        .map_err(|_| Error::Upstream(format!("bad status code: {status}")))?;
    let reason = parts.next().unwrap_or("").to_string();
    Ok((status, reason))
}

fn parse_chunk_size(line: &str) -> Result<u64, Error> {
    let size_str = line.split(';').next().unwrap_or("").trim();
    u64::from_str_radix(size_str, 16)
        .map_err(|_| Error::Upstream(format!("bad chunk size: {line}")))
}

fn drain_trailers(reader: &mut std::io::BufReader<TcpStream>) -> Result<(), Error> {
    loop {
        let line = read_line(reader)?;
        if line.is_empty() {
            break;
        }
    }
    Ok(())
}

fn write_status_line(client: &mut TcpStream, status: u16, reason: &str) -> Result<(), Error> {
    let reason = if reason.is_empty() {
        default_reason(status)
    } else {
        reason
    };
    client
        .write_all(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes())
        .map_err(|e| Error::Upstream(format!("write status: {e}")))?;
    Ok(())
}

fn write_header_line(client: &mut TcpStream, name: &str, value: &str) -> Result<(), Error> {
    client
        .write_all(format!("{name}: {value}\r\n").as_bytes())
        .map_err(|e| Error::Upstream(format!("write header: {e}")))?;
    Ok(())
}

fn default_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Unknown",
    }
}

/// Stream a chunked upstream body to the client, re-chunking with bounded
/// memory.
fn stream_chunked(
    reader: &mut std::io::BufReader<TcpStream>,
    client: &mut TcpStream,
) -> Result<(), Error> {
    loop {
        let line = read_line(reader)?;
        let size = parse_chunk_size(&line)?;
        if size == 0 {
            drain_trailers(reader)?;
            break;
        }
        client
            .write_all(format!("{size:X}\r\n").as_bytes())
            .map_err(|e| Error::Upstream(format!("write chunk size: {e}")))?;
        let mut remaining = size;
        let mut buf = vec![0u8; BUF_SIZE];
        while remaining > 0 {
            let to_read = usize::try_from(remaining).map_or(buf.len(), |r| r.min(buf.len()));
            let n = reader
                .read(&mut buf[..to_read])
                .map_err(|e| Error::Upstream(format!("read chunk: {e}")))?;
            if n == 0 {
                return Err(Error::Upstream("unexpected EOF in chunk".into()));
            }
            client
                .write_all(&buf[..n])
                .map_err(|e| Error::Upstream(format!("write chunk: {e}")))?;
            remaining -= n as u64;
        }
        client
            .write_all(b"\r\n")
            .map_err(|e| Error::Upstream(format!("write chunk crlf: {e}")))?;
        client.flush().ok();
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| Error::Upstream(format!("read chunk terminator: {e}")))?;
    }
    client
        .write_all(b"0\r\n\r\n")
        .map_err(|e| Error::Upstream(format!("write final chunk: {e}")))?;
    client
        .flush()
        .map_err(|e| Error::Upstream(format!("flush: {e}")))?;
    Ok(())
}

/// Stream a fixed-length upstream body to the client.
fn stream_len(
    reader: &mut std::io::BufReader<TcpStream>,
    client: &mut TcpStream,
    len: u64,
) -> Result<(), Error> {
    let mut remaining = len;
    let mut buf = vec![0u8; BUF_SIZE];
    while remaining > 0 {
        let to_read = usize::try_from(remaining).map_or(buf.len(), |r| r.min(buf.len()));
        let n = reader
            .read(&mut buf[..to_read])
            .map_err(|e| Error::Upstream(format!("read body: {e}")))?;
        if n == 0 {
            return Err(Error::Upstream("unexpected EOF in body".into()));
        }
        client
            .write_all(&buf[..n])
            .map_err(|e| Error::Upstream(format!("write body: {e}")))?;
        client.flush().ok();
        remaining -= n as u64;
    }
    Ok(())
}

/// Stream a body delimited by connection close to the client.
fn stream_until_close(
    reader: &mut std::io::BufReader<TcpStream>,
    client: &mut TcpStream,
) -> Result<(), Error> {
    let mut buf = vec![0u8; BUF_SIZE];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| Error::Upstream(format!("read body: {e}")))?;
        if n == 0 {
            break;
        }
        client
            .write_all(&buf[..n])
            .map_err(|e| Error::Upstream(format!("write body: {e}")))?;
        client.flush().ok();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_line_parsing() {
        assert_eq!(
            parse_status_line("HTTP/1.1 200 OK").unwrap(),
            (200, "OK".to_string())
        );
        assert_eq!(
            parse_status_line("HTTP/1.1 404 Not Found").unwrap(),
            (404, "Not Found".to_string())
        );
        assert!(parse_status_line("HTTP/2 200 OK").is_err());
        assert!(parse_status_line("").is_err());
    }

    #[test]
    fn chunk_size_parsing() {
        assert_eq!(parse_chunk_size("a").unwrap(), 10);
        assert_eq!(parse_chunk_size("0").unwrap(), 0);
        assert_eq!(parse_chunk_size("1f;ext=1").unwrap(), 31);
        assert!(parse_chunk_size("xyz").is_err());
    }

    #[test]
    fn default_reasons() {
        assert_eq!(default_reason(200), "OK");
        assert_eq!(default_reason(502), "Bad Gateway");
        assert_eq!(default_reason(999), "Unknown");
    }
}
