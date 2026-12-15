//! Iterative resolution from the root servers (`+trace`).

use crate::cli::Options;
use crate::error::{Error, Result};
use crate::message::Message;
use crate::name::Name;
use crate::query::{resolve, Outcome};
use crate::rdata::RData;
use crate::servers::{resolve_host, Family, Upstream, ROOT_HINTS};
use crate::transport::Transport;
use crate::types::RecordType;
use crate::util::random_u16;
use std::net::IpAddr;

/// What a step of the walk produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HopKind {
    /// The initial `. NS` priming query.
    Priming,
    /// A delegation to the next zone.
    Referral,
    /// The final answer.
    Answer,
    /// A CNAME was met; the walk restarts for its target.
    Alias,
    /// Authoritative "no such data".
    NoData,
    /// The server answered with an error code.
    Failure,
}

/// One server response during a trace.
#[derive(Debug)]
pub struct Hop {
    /// 0 is the priming query.
    pub index: usize,
    /// Classification.
    pub kind: HopKind,
    /// The exchange.
    pub outcome: Outcome,
}

type Servers = Vec<(String, IpAddr)>;

fn pick_family(all: Servers, family: Family) -> Servers {
    let want_v4 =
        family == Family::V4 || (family == Family::Any && all.iter().any(|(_, ip)| ip.is_ipv4()));
    all.into_iter()
        .filter(|(_, ip)| ip.is_ipv4() == want_v4)
        .collect()
}

fn root_servers(family: Family) -> Servers {
    let all: Servers = ROOT_HINTS
        .iter()
        .flat_map(|h| {
            [
                (
                    h.name.to_string(),
                    h.v4.parse::<IpAddr>().expect("static root hint"),
                ),
                (
                    h.name.to_string(),
                    h.v6.parse::<IpAddr>().expect("static root hint"),
                ),
            ]
        })
        .collect();
    pick_family(all, family)
}

/// Name servers named in `msg`, with addresses from glue (or the OS resolver).
fn delegation_servers(msg: &Message, family: Family) -> Servers {
    let mut out: Servers = Vec::new();
    let ns_names = msg
        .answers
        .iter()
        .chain(&msg.authority)
        .filter_map(|r| match &r.rdata {
            RData::Ns(n) if r.rtype == RecordType::NS => Some(n.clone()),
            _ => None,
        });
    for ns in ns_names {
        let mut found = false;
        for r in &msg.additional {
            if r.name.eq_ignore_case(&ns) {
                match &r.rdata {
                    RData::A(a) => {
                        out.push((ns.to_string(), IpAddr::V4(*a)));
                        found = true;
                    }
                    RData::Aaaa(a) => {
                        out.push((ns.to_string(), IpAddr::V6(*a)));
                        found = true;
                    }
                    _ => {}
                }
            }
        }
        if !found {
            if let Ok(ip) = resolve_host(ns.to_string().trim_end_matches('.'), family) {
                out.push((ns.to_string(), ip));
            }
        }
    }
    pick_family(out, family)
}

fn ask_any(opts: &Options, servers: &Servers, name: &Name, qtype: RecordType) -> Result<Outcome> {
    if servers.is_empty() {
        return Err(Error::Proto(
            "no usable name servers for the next step".into(),
        ));
    }
    let start = random_u16() as usize % servers.len();
    let mut last = Error::Timeout;
    for k in 0..servers.len().min(5) {
        let (host, ip) = &servers[(start + k) % servers.len()];
        let mut up = Upstream::from_ip(*ip);
        up.display_host = host.trim_end_matches('.').to_string();
        up.port = opts.port;
        match resolve(opts, &up, name, qtype, false) {
            Ok(o) => return Ok(o),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Walk the delegation chain for `name`/`qtype`, calling `on_hop` after every response.
pub fn run(
    opts: &Options,
    name: &Name,
    qtype: RecordType,
    mut on_hop: impl FnMut(&Hop),
) -> Result<()> {
    let mut o = opts.clone();
    o.tries = 1;
    o.transport = if opts.transport == Some(Transport::Tcp) {
        Some(Transport::Tcp)
    } else {
        None
    };

    let roots = root_servers(opts.family);
    let prime = ask_any(&o, &roots, &Name::root(), RecordType::NS)?;
    let mut servers = delegation_servers(&prime.response, opts.family);
    if servers.is_empty() {
        servers = roots.clone();
    }
    on_hop(&Hop {
        index: 0,
        kind: HopKind::Priming,
        outcome: prime,
    });

    let mut target = name.clone();
    let mut aliases = 0;
    for index in 1..=30 {
        let outcome = ask_any(&o, &servers, &target, qtype)?;
        let resp = &outcome.response;
        let kind;
        let mut next: Option<Servers> = None;
        let mut next_target: Option<Name> = None;

        if resp.rcode() != 0 {
            kind = HopKind::Failure;
        } else if resp
            .answers
            .iter()
            .any(|r| qtype == RecordType::ANY || r.rtype == qtype)
        {
            kind = HopKind::Answer;
        } else if let Some(cname) = last_cname(resp, &target) {
            if aliases >= 8 {
                return Err(Error::Proto("CNAME chain too long".into()));
            }
            aliases += 1;
            kind = HopKind::Alias;
            next_target = Some(cname);
            next = Some(roots.clone());
        } else if resp.authority.iter().any(|r| r.rtype == RecordType::NS)
            && resp.answers.is_empty()
        {
            let s = delegation_servers(resp, opts.family);
            if s.is_empty() {
                on_hop(&Hop {
                    index,
                    kind: HopKind::Failure,
                    outcome,
                });
                return Err(Error::Proto(
                    "delegation without reachable name servers".into(),
                ));
            }
            kind = HopKind::Referral;
            next = Some(s);
        } else {
            kind = HopKind::NoData;
        }

        on_hop(&Hop {
            index,
            kind,
            outcome,
        });
        match kind {
            HopKind::Answer | HopKind::NoData | HopKind::Failure => return Ok(()),
            _ => {
                if let Some(t) = next_target {
                    target = t;
                }
                if let Some(s) = next {
                    servers = s;
                }
            }
        }
    }
    Err(Error::Proto("trace exceeded 30 steps".into()))
}

/// Follow CNAMEs inside one answer section and return the final target if it
/// is not itself answered in this message.
fn last_cname(msg: &Message, start: &Name) -> Option<Name> {
    let mut cur = start.clone();
    let mut moved = false;
    for _ in 0..16 {
        let hop = msg.answers.iter().find_map(|r| match &r.rdata {
            RData::Cname(t) if r.name.eq_ignore_case(&cur) => Some(t.clone()),
            _ => None,
        });
        match hop {
            Some(t) => {
                cur = t;
                moved = true;
            }
            None => break,
        }
    }
    moved.then_some(cur)
}
