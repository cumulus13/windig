//! The query engine: retries, automatic TCP fallback, EDNS fallback, cookies, zone transfers.

use crate::cli::Options;
use crate::error::{Error, Result};
use crate::message::{build_query, EdnsOption, EdnsRequest, Message, QueryFlags, QuerySpec};
use crate::name::Name;
use crate::servers::Upstream;
use crate::transport::{self, Transport};
use crate::types::{RecordClass, RecordType};
use crate::util::{random_bytes, random_u16};
use std::time::{Duration, Instant, SystemTime};

/// Result of a successful exchange with one server.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// Queried name.
    pub qname: Name,
    /// Queried type.
    pub qtype: RecordType,
    /// Queried class.
    pub qclass: RecordClass,
    /// Server that answered.
    pub server: Upstream,
    /// Transport that finally carried the answer.
    pub transport: Transport,
    /// Round-trip time of the successful exchange.
    pub rtt: Duration,
    /// Decoded response.
    pub response: Message,
    /// The query as sent.
    pub query_wire: Vec<u8>,
    /// Size of the query that was sent.
    pub query_size: usize,
    /// Wall-clock time of the answer.
    pub when: SystemTime,
    /// UDP answer was truncated and the query was repeated over TCP.
    pub tcp_fallback: bool,
    /// Total number of datagrams / connections attempted.
    pub attempts: u32,
    /// EDNS was dropped because the server did not understand it.
    pub edns_dropped: bool,
}

/// Transport used for `up`: explicit flag > server spec > UDP.
pub fn effective_transport(opts: &Options, up: &Upstream) -> Transport {
    opts.transport
        .or(up.transport_hint)
        .unwrap_or(Transport::Udp)
}

fn server_label(up: &Upstream, t: Transport) -> String {
    format!("{}#{}", up.ip, up.port.unwrap_or_else(|| t.default_port()))
}

fn comm(up: &Upstream, t: Transport, e: Error) -> Error {
    match e {
        Error::Usage(_) | Error::Resolve(_) | Error::Comm { .. } => e,
        e => Error::Comm {
            server: server_label(up, t),
            source: Box::new(e),
        },
    }
}

fn edns_request(opts: &Options, cookie: Option<&[u8]>) -> EdnsRequest {
    let mut options = opts.edns_options.clone();
    if let Some(c) = cookie {
        options.push(EdnsOption {
            code: 10,
            data: c.to_vec(),
        });
    }
    EdnsRequest {
        udp_size: opts.bufsize,
        dnssec_ok: opts.dnssec,
        flags: opts.ednsflags,
        options,
        padding: opts.padding,
    }
}

fn flags(opts: &Options, rd: bool) -> QueryFlags {
    QueryFlags {
        rd,
        ad: opts.adflag,
        cd: opts.cdflag,
        aa: opts.aaflag,
        tc: opts.tcflag,
        ra: opts.raflag,
        z: opts.zflag,
        opcode: opts.opcode,
        header_only: opts.header_only,
    }
}

/// Query `up` for `name`/`qtype`.
pub fn resolve(
    opts: &Options,
    up: &Upstream,
    name: &Name,
    qtype: RecordType,
    rd: bool,
) -> Result<Outcome> {
    let initial = effective_transport(opts, up);
    let mut transport = initial;
    resolve_inner(opts, up, name, qtype, rd, &mut transport).map_err(|e| comm(up, transport, e))
}

fn resolve_inner(
    opts: &Options,
    up: &Upstream,
    name: &Name,
    qtype: RecordType,
    rd: bool,
    transport: &mut Transport,
) -> Result<Outcome> {
    if matches!(qtype, RecordType::AXFR | RecordType::IXFR) {
        return transfer(opts, up, name, qtype);
    }
    let net = opts.net();
    let mut use_edns = opts.edns;
    let (mut tcp_fallback, mut edns_dropped, mut attempts) = (false, false, 0u32);
    let timeout = Duration::from_secs(opts.timeout_secs);
    let mut cookie: Option<Vec<u8>> = opts
        .cookie
        .then(|| opts.cookie_value.clone().unwrap_or_else(|| random_bytes(8)));

    for _round in 0..4 {
        let id = opts.qid.unwrap_or_else(random_u16);
        let edns = use_edns.then(|| edns_request(opts, cookie.as_deref()));
        let query = build_query(&QuerySpec {
            id,
            name,
            qtype,
            qclass: opts.qclass,
            flags: flags(opts, rd),
            edns,
            ixfr_serial: None,
            tsig: opts.tsig.as_ref(),
        });

        let mut tries = 0;
        let (bytes, rtt) = loop {
            attempts += 1;
            let t0 = Instant::now();
            match transport::exchange(up, *transport, &query, timeout, &net) {
                Ok(b) => break (b, t0.elapsed()),
                Err(Error::Timeout) if tries + 1 < opts.tries => tries += 1,
                Err(e) => return Err(e),
            }
        };

        let msg = Message::from_wire(&bytes)?;
        if msg.header.id != id {
            return Err(Error::Proto("response ID does not match query".into()));
        }
        if !opts.header_only {
            if let Some(q) = msg.questions.first() {
                if !q.name.eq_ignore_case(name) || q.qtype != qtype {
                    return Err(Error::Proto(
                        "response question does not match query".into(),
                    ));
                }
            }
        }
        if msg.header.tc && *transport == Transport::Udp && !opts.ignore_tc {
            *transport = Transport::Tcp;
            tcp_fallback = true;
            continue;
        }
        let rc = msg.rcode();
        if rc == 23 && cookie.is_some() {
            // BADCOOKIE: retry once with the server cookie we were just given.
            if let Some(c) = msg
                .edns
                .as_ref()
                .and_then(|e| e.options.iter().find(|o| o.code == 10))
            {
                cookie = Some(c.data.clone());
                continue;
            }
        }
        if use_edns && matches!(rc, 1 | 4 | 16) && msg.edns.is_none() {
            // FORMERR / NOTIMP / BADVERS and no OPT echoed: server predates EDNS.
            use_edns = false;
            edns_dropped = true;
            continue;
        }
        return Ok(Outcome {
            qname: name.clone(),
            qtype,
            qclass: opts.qclass,
            server: up.clone(),
            transport: *transport,
            rtt,
            response: msg,
            query_size: query.len(),
            query_wire: query,
            when: SystemTime::now(),
            tcp_fallback,
            attempts,
            edns_dropped,
        });
    }
    Err(Error::Proto("too many protocol retries".into()))
}

/// AXFR / IXFR over TCP (or TLS with `+tls`). All messages of the transfer are merged into one [`Outcome`].
pub fn transfer(opts: &Options, up: &Upstream, name: &Name, qtype: RecordType) -> Result<Outcome> {
    let transport = match effective_transport(opts, up) {
        Transport::Tls => Transport::Tls,
        Transport::Https => {
            return Err(Error::Usage(
                "zone transfers are not available over DoH".into(),
            ))
        }
        _ => Transport::Tcp,
    };
    let net = opts.net();
    let timeout = Duration::from_secs(opts.timeout_secs);
    let id = opts.qid.unwrap_or_else(random_u16);
    let ixfr_serial = if qtype == RecordType::IXFR {
        Some(
            opts.ixfr_serial
                .ok_or_else(|| Error::Usage("IXFR needs a serial: use IXFR=<serial>".into()))?,
        )
    } else {
        None
    };
    let query = build_query(&QuerySpec {
        id,
        name,
        qtype,
        qclass: opts.qclass,
        flags: flags(opts, false),
        edns: opts.edns.then(|| edns_request(opts, None)),
        ixfr_serial,
        tsig: opts.tsig.as_ref(),
    });

    let t0 = Instant::now();
    let mut stream = transport::open_stream(up, transport, timeout, &net)?;
    transport::write_frame(&mut stream, &query)?;

    let mut merged: Option<Message> = None;
    let mut first_serial: Option<u32> = None;
    let (mut soa_seen, mut total, mut messages) = (0u32, 0usize, 0u32);
    loop {
        let bytes = transport::read_frame(&mut stream)?;
        let msg = Message::from_wire(&bytes)?;
        total += bytes.len();
        messages += 1;
        if msg.header.id != id {
            return Err(Error::Proto(
                "transfer message ID does not match query".into(),
            ));
        }
        let failed = msg.rcode() != 0 && merged.is_none();
        let mut done = failed;
        for r in &msg.answers {
            if let crate::rdata::RData::Soa { serial, .. } = &r.rdata {
                match first_serial {
                    None => {
                        first_serial = Some(*serial);
                        soa_seen = 1;
                    }
                    Some(s) if s == *serial => {
                        soa_seen += 1;
                        if soa_seen >= 2 {
                            done = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        // IXFR "up to date" reply: a single SOA and nothing else.
        if qtype == RecordType::IXFR && merged.is_none() && msg.answers.len() == 1 && soa_seen == 1
        {
            done = true;
        }
        match merged.as_mut() {
            None => merged = Some(msg),
            Some(m) => m.answers.extend(msg.answers),
        }
        if merged.as_ref().map(|m| m.answers.len()).unwrap_or(0) > 5_000_000 || messages > 200_000 {
            return Err(Error::Proto("zone transfer too large, aborting".into()));
        }
        if done {
            break;
        }
    }
    let mut response = merged.ok_or_else(|| Error::Proto("empty zone transfer".into()))?;
    response.size = total;
    Ok(Outcome {
        qname: name.clone(),
        qtype,
        qclass: opts.qclass,
        server: up.clone(),
        transport,
        rtt: t0.elapsed(),
        response,
        query_size: query.len(),
        query_wire: query,
        when: SystemTime::now(),
        tcp_fallback: false,
        attempts: 1,
        edns_dropped: false,
    })
}

/// Try each server in order and return the first that answers.
pub fn resolve_first(
    opts: &Options,
    ups: &[Upstream],
    name: &Name,
    qtype: RecordType,
    rd: bool,
) -> Result<Outcome> {
    let mut last = Error::Timeout;
    for (i, u) in ups.iter().enumerate() {
        match resolve(opts, u, name, qtype, rd) {
            Ok(o) if o.response.rcode() == 2 && !opts.fail && i + 1 < ups.len() => {
                last = Error::Proto("SERVFAIL".into())
            }
            Ok(o) => return Ok(o),
            Err(e) => last = e,
        }
    }
    Err(last)
}
