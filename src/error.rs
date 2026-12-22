//! Crate-wide error type.
//!
//! A hand-rolled [`Error`] enum that implements [`std::fmt::Display`] and
//! [`std::error::Error`] (analogous to `thiserror`, without the crate).
//! All fallible internal code returns `Result<_, Error>` and uses `?`.
//! Client-facing HTTP parse failures are represented separately in
//! [`crate::http::ParseError`] so they can carry an HTTP status code.

use std::error::Error as StdError;
use std::fmt;

/// Crate-wide error type.
#[derive(Debug)]
pub enum Error {
    /// Underlying I/O failure (socket, file, ...).
    Io(std::io::Error),
    /// Configuration is missing or invalid (startup, fail-fast).
    Config(String),
    /// A CIDR allow-list entry could not be parsed.
    Cidr(String),
    /// WAL read/write/replay failure.
    Wal(String),
    /// Metrics poller / parse failure (non-fatal, logged).
    Metrics(String),
    /// Upstream (llama.cpp) connection or response failure.
    Upstream(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "i/o error: {e}"),
            Error::Config(msg) => write!(f, "configuration error: {msg}"),
            Error::Cidr(msg) => write!(f, "invalid CIDR: {msg}"),
            Error::Wal(msg) => write!(f, "wal error: {msg}"),
            Error::Metrics(msg) => write!(f, "metrics error: {msg}"),
            Error::Upstream(msg) => write!(f, "upstream error: {msg}"),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_nonempty() {
        let e = Error::Config("missing LCPP_PORT".to_string());
        assert_ne!(e.to_string(), "");
        let io = Error::Io(std::io::Error::other("x"));
        assert!(io.to_string().contains("i/o error"));
        // source() is populated only for Io.
        assert!(io.source().is_some());
        assert!(e.source().is_none());
    }
}
