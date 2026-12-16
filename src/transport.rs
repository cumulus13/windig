//! Wire transports: UDP, TCP, DNS-over-TLS (RFC 7858) and DNS-over-HTTPS (RFC 8484).

use crate::error::{Error, Result};
use crate::servers::Upstream;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How a query travels to the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// Plain UDP.
    Udp,
    /// Plain TCP.
    Tcp,
    /// DNS over TLS (port 853).
    Tls,
    /// DNS over HTTPS (port 443, HTTP/1.1).
    Https,
}

impl Transport {
    /// Default port for the transport.
    pub fn default_port(self) -> u16 {
        match self {
            Transport::Udp | Transport::Tcp => 53,
            Transport::Tls => 853,
            Transport::Https => 443,
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Transport::Udp => "UDP",
            Transport::Tcp => "TCP",
            Transport::Tls => "TLS",
            Transport::Https => "HTTPS",
        })
    }
}

/// Network-level knobs shared by all transports.
#[derive(Clone, Debug, Default)]
pub struct NetOpts {
    /// Local source address (`-b`).
    pub bind: Option<IpAddr>,
    /// Expected TLS server name (`+tls-hostname`).
    pub tls_hostname: Option<String>,
    /// PEM file with the CA certificates to trust (`+tls-ca=file`); default: bundled Mozilla roots.
    pub tls_ca: Option<String>,
    /// Client certificate chain, PEM (`+tls-certfile`).
    pub tls_cert: Option<String>,
    /// Client private key, PEM (`+tls-keyfile`).
    pub tls_key: Option<String>,
    /// DoH request path override (`+https=/path`).
    pub https_path: Option<String>,
}

/// A bidirectional byte stream (TCP or TLS).
pub trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// Send `query` and return the raw response bytes.
pub fn exchange(
    up: &Upstream,
    transport: Transport,
    query: &[u8],
    timeout: Duration,
    net: &NetOpts,
) -> Result<Vec<u8>> {
    match transport {
        Transport::Udp => udp(up.socket_addr(transport), query, timeout, net),
        Transport::Tcp | Transport::Tls => {
            let mut s = open_stream(up, transport, timeout, net)?;
            write_frame(&mut s, query)?;
            read_frame(&mut s)
        }
        Transport::Https => doh(up, up.socket_addr(transport), query, timeout, net),
    }
}

/// Connect a TCP or TLS stream.
pub fn open_stream(
    up: &Upstream,
    transport: Transport,
    timeout: Duration,
    net: &NetOpts,
) -> Result<Box<dyn Stream>> {
    let addr = up.socket_addr(transport);
    match transport {
        Transport::Tcp => Ok(Box::new(tcp_connect(addr, timeout, net)?)),
        Transport::Tls => Ok(Box::new(tls_stream(up, addr, timeout, b"dot", net)?)),
        _ => Err(Error::Usage("only TCP and TLS carry zone transfers".into())),
    }
}

fn tcp_connect(addr: SocketAddr, timeout: Duration, net: &NetOpts) -> Result<TcpStream> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if let Some(b) = net.bind {
        if b.is_ipv4() != addr.is_ipv4() {
            return Err(Error::Usage(
                "-b address family does not match the server".into(),
            ));
        }
        sock.bind(&SocketAddr::new(b, 0).into())?;
    }
    sock.connect_timeout(&addr.into(), timeout)?;
    let s: TcpStream = sock.into();
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.set_nodelay(true).ok();
    Ok(s)
}

fn udp(addr: SocketAddr, query: &[u8], timeout: Duration, net: &NetOpts) -> Result<Vec<u8>> {
    let local = match net.bind {
        Some(b) if b.is_ipv4() == addr.is_ipv4() => SocketAddr::new(b, 0),
        Some(_) => {
            return Err(Error::Usage(
                "-b address family does not match the server".into(),
            ))
        }
        None if addr.is_ipv4() => "0.0.0.0:0".parse().expect("static address"),
        None => "[::]:0".parse().expect("static address"),
    };
    let sock = UdpSocket::bind(local)?;
    sock.connect(addr)?;
    sock.send(query)?;
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 65_535];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::Timeout);
        }
        sock.set_read_timeout(Some(left))?;
        match sock.recv(&mut buf) {
            Ok(n) => {
                // Accept only well-formed responses to *our* query.
                if n >= 12 && buf[0..2] == query[0..2] && buf[2] & 0x80 != 0 {
                    return Ok(buf[..n].to_vec());
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(Error::Timeout)
            }
            // Windows reports an ICMP "port unreachable" as WSAECONNRESET on recv.
            Err(e) if e.kind() == ErrorKind::ConnectionReset => {
                return Err(Error::Io(std::io::Error::new(
                    ErrorKind::ConnectionRefused,
                    "connection refused (ICMP port unreachable)",
                )))
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Write a message with the RFC 1035 §4.2.2 two-byte length prefix.
pub fn write_frame<S: Write + ?Sized>(s: &mut S, query: &[u8]) -> Result<()> {
    let mut msg = Vec::with_capacity(query.len() + 2);
    msg.extend_from_slice(&(query.len() as u16).to_be_bytes());
    msg.extend_from_slice(query);
    s.write_all(&msg).map_err(map_timeout)?;
    s.flush().map_err(map_timeout)
}

/// Read one length-prefixed message.
pub fn read_frame<S: Read + ?Sized>(s: &mut S) -> Result<Vec<u8>> {
    let mut len = [0u8; 2];
    s.read_exact(&mut len).map_err(map_timeout)?;
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut buf).map_err(map_timeout)?;
    Ok(buf)
}

fn map_timeout(e: std::io::Error) -> Error {
    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
        Error::Timeout
    } else {
        Error::Io(e)
    }
}

type TlsStream = StreamOwned<ClientConnection, TcpStream>;

fn tls_stream(
    up: &Upstream,
    addr: SocketAddr,
    timeout: Duration,
    alpn: &[u8],
    net: &NetOpts,
) -> Result<TlsStream> {
    // ring is deprecated upstream only because it lacks post-quantum key exchange; it keeps the
    // build toolchain-free on Windows (no NASM/CMake) and is fine for DNS transport security.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let roots = match &net.tls_ca {
        Some(path) => {
            let mut store = RootCertStore::empty();
            let mut n = 0;
            for cert in CertificateDer::pem_file_iter(path)
                .map_err(|e| Error::Tls(format!("cannot read CA file '{path}': {e}")))?
            {
                let cert =
                    cert.map_err(|e| Error::Tls(format!("bad certificate in '{path}': {e}")))?;
                store
                    .add(cert)
                    .map_err(|e| Error::Tls(format!("bad CA certificate in '{path}': {e}")))?;
                n += 1;
            }
            if n == 0 {
                return Err(Error::Tls(format!("no certificates found in '{path}'")));
            }
            store
        }
        None => RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        },
    };
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Tls(e.to_string()))?
        .with_root_certificates(roots);
    let mut cfg = match (&net.tls_cert, &net.tls_key) {
        (Some(c), Some(k)) => {
            let chain = CertificateDer::pem_file_iter(c)
                .map_err(|e| Error::Tls(format!("cannot read client certificate '{c}': {e}")))?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| Error::Tls(format!("bad client certificate '{c}': {e}")))?;
            let key = PrivateKeyDer::from_pem_file(k)
                .map_err(|e| Error::Tls(format!("cannot read client key '{k}': {e}")))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| Error::Tls(e.to_string()))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(Error::Usage(
                "+tls-certfile and +tls-keyfile must be used together".into(),
            ))
        }
    };
    cfg.alpn_protocols = vec![alpn.to_vec()];

    let host = net
        .tls_hostname
        .clone()
        .unwrap_or_else(|| up.tls_name.clone());
    let name = ServerName::try_from(host.clone())
        .map_err(|_| Error::Tls(format!("invalid TLS server name '{host}'")))?;
    let conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| Error::Tls(e.to_string()))?;
    let tcp = tcp_connect(addr, timeout, net)?;
    Ok(StreamOwned::new(conn, tcp))
}

fn doh(
    up: &Upstream,
    addr: SocketAddr,
    query: &[u8],
    timeout: Duration,
    net: &NetOpts,
) -> Result<Vec<u8>> {
    let mut s = tls_stream(up, addr, timeout, b"http/1.1", net)?;
    let host = net
        .tls_hostname
        .clone()
        .unwrap_or_else(|| up.tls_name.clone());
    let path = net
        .https_path
        .clone()
        .unwrap_or_else(|| up.doh_path.clone());
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: windig/{}\r\nAccept: application/dns-message\r\n\
         Content-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        crate::VERSION,
        query.len()
    );
    let mut payload = req.into_bytes();
    payload.extend_from_slice(query);
    s.write_all(&payload).map_err(map_timeout)?;
    s.flush().map_err(map_timeout)?;

    let mut data = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&tmp[..n]);
                if data.len() > 4 * 1024 * 1024 {
                    return Err(Error::Http("response too large".into()));
                }
            }
            // Many servers close without TLS close_notify; treat as EOF.
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(map_timeout(e)),
        }
    }
    parse_http_response(&data)
}

fn parse_http_response(data: &[u8]) -> Result<Vec<u8>> {
    let split = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::Http("incomplete HTTP response".into()))?;
    let head = String::from_utf8_lossy(&data[..split]).to_string();
    let body = &data[split + 4..];
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(Error::Http(format!("server answered '{status_line}'")));
    }
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for l in lines {
        let l = l.to_ascii_lowercase();
        if let Some(v) = l.strip_prefix("transfer-encoding:") {
            chunked = v.contains("chunked");
        } else if let Some(v) = l.strip_prefix("content-length:") {
            content_length = v.trim().parse().ok();
        }
    }
    if chunked {
        return dechunk(body);
    }
    Ok(match content_length {
        Some(n) if n <= body.len() => body[..n].to_vec(),
        _ => body.to_vec(),
    })
}

fn dechunk(mut body: &[u8]) -> Result<Vec<u8>> {
    let bad = || Error::Http("malformed chunked body".into());
    let mut out = Vec::new();
    loop {
        let eol = body.windows(2).position(|w| w == b"\r\n").ok_or_else(bad)?;
        let size_str = String::from_utf8_lossy(&body[..eol]);
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| bad())?;
        body = &body[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size {
            return Err(bad());
        }
        out.extend_from_slice(&body[..size]);
        body = body.get(size + 2..).ok_or_else(bad)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_content_length() {
        let r = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\nabcEXTRA";
        assert_eq!(parse_http_response(r).unwrap(), b"abc");
    }

    #[test]
    fn http_chunked() {
        let r = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(r).unwrap(), b"abcde");
    }

    #[test]
    fn http_error_status() {
        assert!(parse_http_response(b"HTTP/1.1 400 Bad Request\r\n\r\n").is_err());
    }
}
