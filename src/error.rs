//! Error type shared by every module.

use std::fmt;

/// All errors that `windig` can produce.
#[derive(Debug)]
pub enum Error {
    /// Bad command line usage.
    Usage(String),
    /// Malformed DNS data (wire format or presentation format).
    Proto(String),
    /// Underlying I/O failure.
    Io(std::io::Error),
    /// No answer within the configured time / tries.
    Timeout,
    /// TLS handshake or certificate problem.
    Tls(String),
    /// DNS-over-HTTPS transport problem.
    Http(String),
    /// A server name could not be resolved.
    Resolve(String),
    /// A failure while talking to a specific server.
    Comm {
        /// `ip#port` of the server.
        server: String,
        /// Underlying failure.
        source: Box<Error>,
    },
}

/// Convenience alias.
pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(m) => write!(f, "{m}"),
            Error::Proto(m) => write!(f, "protocol error: {m}"),
            Error::Io(e) => write!(f, "{}", io_message(e)),
            Error::Timeout => write!(f, "timed out"),
            Error::Tls(m) => write!(f, "TLS error: {m}"),
            Error::Http(m) => write!(f, "DoH error: {m}"),
            Error::Resolve(m) => write!(f, "couldn't resolve server '{m}'"),
            Error::Comm { server, source } => {
                write!(f, "communications error to {server}: {source}")
            }
        }
    }
}

fn io_message(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => "connection refused".to_string(),
        ConnectionReset => "connection reset by peer".to_string(),
        TimedOut | WouldBlock => "connection timed out".to_string(),
        NetworkUnreachable | HostUnreachable => format!("network unreachable ({e})"),
        _ => e.to_string(),
    }
}

impl Error {
    /// `true` for failures that mean "the server never answered" (timeout, refused, unreachable, TLS/HTTP).
    pub fn is_unreachable(&self) -> bool {
        match self {
            Error::Timeout | Error::Io(_) | Error::Tls(_) | Error::Http(_) => true,
            Error::Comm { source, .. } => source.is_unreachable(),
            _ => false,
        }
    }

    /// The innermost error (looks through [`Error::Comm`]).
    pub fn root(&self) -> &Error {
        match self {
            Error::Comm { source, .. } => source.root(),
            e => e,
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
