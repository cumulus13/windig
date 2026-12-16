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

/// A DNS server found in the operating system configuration.
#[derive(Clone, Debug)]
pub struct Found {
    /// Address.
    pub ip: IpAddr,
    /// Where it was found (adapter name, `/etc/resolv.conf`, ...).
    pub source: String,
    /// The owning adapter is up (always `true` outside Windows).
    pub up: bool,
    /// The owning adapter has a default gateway.
    pub gateway: bool,
}

/// Everything learned about the system DNS configuration.
#[derive(Clone, Debug, Default)]
pub struct SystemDns {
    /// Servers in priority order (duplicates and placeholders removed).
    pub servers: Vec<Found>,
    /// Everything the operating system reported, unfiltered (for `--servers`).
    pub all: Vec<Found>,
    /// DNS search suffixes.
    pub search: Vec<String>,
    /// Diagnostic messages (API failures, ...).
    pub notes: Vec<String>,
}

/// Discover the DNS configuration of this machine.
pub fn system_dns() -> SystemDns {
    let (raw, search, notes) = platform_dns();
    let reported = raw.clone();
    let mut all: Vec<Found> = Vec::new();
    for f in raw {
        let site_local = matches!(f.ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xFFC0) == 0xFEC0);
        if !f.ip.is_unspecified() && !site_local && !all.iter().any(|x| x.ip == f.ip) {
            all.push(f);
        }
    }
    // Prefer adapters that are up and carry a default route; adapters that are down are a last resort
    // (stale VPN / virtual NIC entries).
    let any_up = all.iter().any(|f| f.up);
    let mut servers: Vec<Found> = all.into_iter().filter(|f| f.up || !any_up).collect();
    servers.sort_by_key(|f| (!f.up, !f.gateway));
    SystemDns {
        servers,
        all: reported,
        search,
        notes,
    }
}

/// DNS server addresses configured on this machine, most relevant first.
pub fn system_servers() -> Vec<IpAddr> {
    system_dns().servers.into_iter().map(|f| f.ip).collect()
}

#[cfg(windows)]
fn platform_dns() -> (Vec<Found>, Vec<String>, Vec<String>) {
    crate::winnet::discover()
}

#[cfg(not(windows))]
fn platform_dns() -> (Vec<Found>, Vec<String>, Vec<String>) {
    match std::fs::read_to_string("/etc/resolv.conf") {
        Ok(text) => {
            let servers = parse_resolv_conf(&text)
                .into_iter()
                .map(|ip| Found {
                    ip,
                    source: "/etc/resolv.conf".into(),
                    up: true,
                    gateway: true,
                })
                .collect();
            (servers, parse_resolv_search(&text), Vec::new())
        }
        Err(e) => (
            Vec::new(),
            Vec::new(),
            vec![format!("cannot read /etc/resolv.conf: {e}")],
        ),
    }
}

/// Extract `nameserver` entries from resolv.conf text.
pub fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("nameserver")?;
            let tok = rest.split_whitespace().next()?;
            // strip an IPv6 zone id such as fe80::1%eth0
            tok.split('%').next()?.parse::<IpAddr>().ok()
        })
        .collect()
}

/// Extract the `search` / `domain` suffixes from resolv.conf text.
pub fn parse_resolv_search(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if let Some(rest) = l
            .strip_prefix("search")
            .or_else(|| l.strip_prefix("domain"))
        {
            if rest.starts_with(char::is_whitespace) {
                out = rest.split_whitespace().map(String::from).collect();
            }
        }
    }
    out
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
