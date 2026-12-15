//! The query engine: retries, automatic TCP fallback, EDNS fallback.

use crate::cli::Options;
use crate::error::{Error, Result};
use crate::message::{build_query, EdnsRequest, Message, QueryFlags};
use crate::name::Name;
use crate::servers::Upstream;
use crate::transport::{self, Transport};
use crate::types::{RecordClass, RecordType};
use crate::util::random_u16;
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

/// Query `up` for `name`/`qtype`.
pub fn resolve(
    opts: &Options,
    up: &Upstream,
    name: &Name,
    qtype: RecordType,
    rd: bool,
) -> Result<Outcome> {
    let mut transport = effective_transport(opts, up);
    let mut use_edns = opts.edns;
    let (mut tcp_fallback, mut edns_dropped, mut attempts) = (false, false, 0u32);
    let timeout = Duration::from_secs(opts.timeout_secs);

    for _round in 0..3 {
        let id = random_u16();
        let edns = use_edns.then_some(EdnsRequest {
            udp_size: opts.bufsize,
            dnssec_ok: opts.dnssec,
            nsid: opts.nsid,
        });
        let query = build_query(
            id,
            name,
            qtype,
            opts.qclass,
            QueryFlags {
                rd,
                ad: opts.adflag,
                cd: opts.cdflag,
            },
            edns,
        );

        let mut tries = 0;
        let (bytes, rtt) = loop {
            attempts += 1;
            let t0 = Instant::now();
            match transport::exchange(up, transport, &query, timeout) {
                Ok(b) => break (b, t0.elapsed()),
                Err(Error::Timeout) if tries + 1 < opts.tries => tries += 1,
                Err(e) => return Err(e),
            }
        };

        let msg = Message::from_wire(&bytes)?;
        if msg.header.id != id {
            return Err(Error::Proto("response ID does not match query".into()));
        }
        if let Some(q) = msg.questions.first() {
            if !q.name.eq_ignore_case(name) || q.qtype != qtype {
                return Err(Error::Proto(
                    "response question does not match query".into(),
                ));
            }
        }
        if msg.header.tc && transport == Transport::Udp && !opts.ignore_tc {
            transport = Transport::Tcp;
            tcp_fallback = true;
            continue;
        }
        let rc = msg.rcode();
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
            transport,
            rtt,
            response: msg,
            query_size: query.len(),
            when: SystemTime::now(),
            tcp_fallback,
            attempts,
            edns_dropped,
        });
    }
    Err(Error::Proto("too many protocol retries".into()))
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
    for u in ups {
        match resolve(opts, u, name, qtype, rd) {
            Ok(o) => return Ok(o),
            Err(e) => last = e,
        }
    }
    Err(last)
}
