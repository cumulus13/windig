//! Locating resolvers: `@server` parsing, system DNS discovery, root hints.

use crate::error::{Error, Result};
use crate::transport::Transport;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

/// Address family restriction (`-4` / `-6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Family {
    /// No restriction.
    #[default]
    Any,
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
}

/// A resolver the query is sent to.
#[derive(Clone, Debug)]
pub struct Upstream {
    /// IP address.
    pub ip: IpAddr,
    /// Explicit port, if given (`@1.1.1.1#5353`, `-p`).
    pub port: Option<u16>,
    /// Name used for TLS SNI / certificate validation and the HTTP `Host` header.
    pub tls_name: String,
    /// Request path for DoH.
    pub doh_path: String,
    /// Transport implied by the spec (`https://…`, `tls://…`).
    pub transport_hint: Option<Transport>,
    /// Name to show in output (host as typed).
    pub display_host: String,
}

impl Upstream {
    /// Build from a plain IP address.
    pub fn from_ip(ip: IpAddr) -> Upstream {
        Upstream {
            ip,
            port: None,
            tls_name: ip.to_string(),
            doh_path: "/dns-query".into(),
            transport_hint: None,
            display_host: ip.to_string(),
        }
    }

    /// Socket address for `transport` (falls back to its default port).
    pub fn socket_addr(&self, transport: Transport) -> SocketAddr {
        SocketAddr::new(
            self.ip,
            self.port.unwrap_or_else(|| transport.default_port()),
        )
    }
}

/// Built-in aliases usable as `@cloudflare`, `@google`, ...
const PRESETS: &[(&str, &str, &str)] = &[
    ("cloudflare", "1.1.1.1", "cloudflare-dns.com"),
    ("google", "8.8.8.8", "dns.google"),
    ("quad9", "9.9.9.9", "dns.quad9.net"),
    ("adguard", "94.140.14.14", "dns.adguard-dns.com"),
];

/// Parse a server specification (without the leading `@` is fine too).
///
/// Accepted forms: `1.1.1.1`, `1.1.1.1#5353`, `[2606:4700::1111]:53`,
/// `dns.google`, `cloudflare`, `tls://1.1.1.1`, `https://dns.google/dns-query`.
pub fn parse_server(spec: &str, default_port: Option<u16>, family: Family) -> Result<Upstream> {
    let s = spec.trim().trim_start_matches('@');
    if s.is_empty() {
        return Err(Error::Usage("empty server name after '@'".into()));
    }
    if let Some((_, ip, host)) = PRESETS.iter().find(|(n, _, _)| n.eq_ignore_ascii_case(s)) {
        let mut u = Upstream::from_ip(ip.parse().expect("static preset"));
        u.tls_name = (*host).to_string();
        u.display_host = (*host).to_string();
        u.port = default_port;
        return Ok(u);
    }

    let (hint, rest) = if let Some(r) = s.strip_prefix("https://") {
        (Some(Transport::Https), r)
    } else if let Some(r) = s
        .strip_prefix("tls://")
        .or_else(|| s.strip_prefix("dot://"))
    {
        (Some(Transport::Tls), r)
    } else if let Some(r) = s.strip_prefix("tcp://") {
        (Some(Transport::Tcp), r)
    } else if let Some(r) = s.strip_prefix("udp://") {
        (Some(Transport::Udp), r)
    } else {
        (None, s)
    };

    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/dns-query".to_string()),
    };

    // host / port splitting: "host#port", "[v6]:port", "host:port", bare v6.
    let (host, port): (String, Option<u16>) = if let Some((h, p)) = authority.rsplit_once('#') {
        (h.trim_matches(['[', ']']).to_string(), Some(parse_port(p)?))
    } else if let Some(stripped) = authority.strip_prefix('[') {
        let (h, tail) = stripped
            .split_once(']')
            .ok_or_else(|| Error::Usage(format!("bad server '{spec}'")))?;
        let p = match tail.strip_prefix(':') {
            Some(p) => Some(parse_port(p)?),
            None => None,
        };
        (h.to_string(), p)
    } else if authority.matches(':').count() == 1 {
        let (h, p) = authority.split_once(':').unwrap_or((authority, ""));
        (h.to_string(), Some(parse_port(p)?))
    } else {
        (authority.to_string(), None)
    };
    if host.is_empty() {
        return Err(Error::Usage(format!("bad server '{spec}'")));
    }

    let ip = match host.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => resolve_host(&host, family)?,
    };
    Ok(Upstream {
        ip,
        port: port.or(default_port),
        tls_name: host.clone(),
        doh_path: path,
        transport_hint: hint,
        display_host: host,
    })
}

fn parse_port(p: &str) -> Result<u16> {
    p.parse::<u16>()
        .map_err(|_| Error::Usage(format!("invalid port '{p}'")))
}

/// Resolve a host name using the operating system resolver.
pub fn resolve_host(host: &str, family: Family) -> Result<IpAddr> {
    let addrs: Vec<IpAddr> = (host, 0)
        .to_socket_addrs()
        .map_err(|_| Error::Resolve(host.to_string()))?
        .map(|a| a.ip())
        .collect();
    pick(&addrs, family).ok_or_else(|| Error::Resolve(host.to_string()))
}

/// Choose an address honoring `family` (IPv4 preferred when unrestricted).
pub fn pick(addrs: &[IpAddr], family: Family) -> Option<IpAddr> {
    let v4 = addrs.iter().find(|a| a.is_ipv4()).copied();
    let v6 = addrs.iter().find(|a| a.is_ipv6()).copied();
    match family {
        Family::V4 => v4,
        Family::V6 => v6,
        Family::Any => v4.or(v6),
    }
}

/// DNS servers configured on this machine, most relevant first.
pub fn system_servers() -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for ip in platform_servers() {
        let site_local = matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xFFC0) == 0xFEC0);
        if !ip.is_unspecified() && !site_local && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

#[cfg(windows)]
fn platform_servers() -> Vec<IpAddr> {
    let mut adapters = match ipconfig::get_adapters() {
        Ok(a) => a,
        Err(_) => return Vec::new(),
    };
    // Adapters with a default gateway are the ones actually carrying traffic.
    adapters.sort_by_key(|a| a.gateways().is_empty());
    let mut v = Vec::new();
    for a in adapters
        .iter()
        .filter(|a| a.oper_status() == ipconfig::OperStatus::IfOperStatusUp)
    {
        v.extend(a.dns_servers().iter().copied());
    }
    v
}

#[cfg(not(windows))]
fn platform_servers() -> Vec<IpAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    parse_resolv_conf(&text)
}

/// Extract `nameserver` entries from resolv.conf text.
pub fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let rest = l.strip_prefix("nameserver")?;
            let tok = rest.split_whitespace().next()?;
            // strip an IPv6 zone id such as fe80::1%eth0
            tok.split('%').next()?.parse::<IpAddr>().ok()
        })
        .collect()
}

/// Public fallbacks used when no system resolver can be found.
pub fn fallback_servers() -> Vec<IpAddr> {
    vec![
        "1.1.1.1".parse().expect("static"),
        "8.8.8.8".parse().expect("static"),
    ]
}

/// A root name server.
pub struct RootHint {
    /// Host name.
    pub name: &'static str,
    /// IPv4 address.
    pub v4: &'static str,
    /// IPv6 address.
    pub v6: &'static str,
}

/// The 13 root servers (IANA root hints).
pub const ROOT_HINTS: &[RootHint] = &[
    RootHint {
        name: "a.root-servers.net.",
        v4: "198.41.0.4",
        v6: "2001:503:ba3e::2:30",
    },
    RootHint {
        name: "b.root-servers.net.",
        v4: "170.247.170.2",
        v6: "2801:1b8:10::b",
    },
    RootHint {
        name: "c.root-servers.net.",
        v4: "192.33.4.12",
        v6: "2001:500:2::c",
    },
    RootHint {
        name: "d.root-servers.net.",
        v4: "199.7.91.13",
        v6: "2001:500:2d::d",
    },
    RootHint {
        name: "e.root-servers.net.",
        v4: "192.203.230.10",
        v6: "2001:500:a8::e",
    },
    RootHint {
        name: "f.root-servers.net.",
        v4: "192.5.5.241",
        v6: "2001:500:2f::f",
    },
    RootHint {
        name: "g.root-servers.net.",
        v4: "192.112.36.4",
        v6: "2001:500:12::d0d",
    },
    RootHint {
        name: "h.root-servers.net.",
        v4: "198.97.190.53",
        v6: "2001:500:1::53",
    },
    RootHint {
        name: "i.root-servers.net.",
        v4: "192.36.148.17",
        v6: "2001:7fe::53",
    },
    RootHint {
        name: "j.root-servers.net.",
        v4: "192.58.128.30",
        v6: "2001:503:c27::2:30",
    },
    RootHint {
        name: "k.root-servers.net.",
        v4: "193.0.14.129",
        v6: "2001:7fd::1",
    },
    RootHint {
        name: "l.root-servers.net.",
        v4: "199.7.83.42",
        v6: "2001:500:9f::42",
    },
    RootHint {
        name: "m.root-servers.net.",
        v4: "202.12.27.33",
        v6: "2001:dc3::35",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_ip_and_port() {
        let u = parse_server("@8.8.8.8#5353", None, Family::Any).unwrap();
        assert_eq!(u.ip.to_string(), "8.8.8.8");
        assert_eq!(u.port, Some(5353));
        let u = parse_server("[2606:4700:4700::1111]:853", None, Family::Any).unwrap();
        assert!(u.ip.is_ipv6());
        assert_eq!(u.port, Some(853));
        let u = parse_server("2001:4860:4860::8888", None, Family::Any).unwrap();
        assert!(u.ip.is_ipv6());
        assert_eq!(u.port, None);
    }

    #[test]
    fn schemes_and_presets() {
        let u = parse_server("https://1.1.1.1/dns-query", None, Family::Any).unwrap();
        assert_eq!(u.transport_hint, Some(Transport::Https));
        assert_eq!(u.doh_path, "/dns-query");
        let u = parse_server("tls://9.9.9.9", None, Family::Any).unwrap();
        assert_eq!(u.transport_hint, Some(Transport::Tls));
        let u = parse_server("@google", Some(5300), Family::Any).unwrap();
        assert_eq!(u.tls_name, "dns.google");
        assert_eq!(u.port, Some(5300));
    }

    #[test]
    fn bad_specs() {
        assert!(parse_server("@", None, Family::Any).is_err());
        assert!(parse_server("1.1.1.1#abc", None, Family::Any).is_err());
    }

    #[test]
    fn resolv_conf() {
        let t =
            "# c\nsearch lan\nnameserver 192.168.1.1\nnameserver fe80::1%eth0\nnameserver bogus\n";
        let v = parse_resolv_conf(t);
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn root_hints_parse() {
        for r in ROOT_HINTS {
            r.v4.parse::<std::net::Ipv4Addr>().unwrap();
            r.v6.parse::<std::net::Ipv6Addr>().unwrap();
        }
    }
}
