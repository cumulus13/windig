//! Rendering of responses: colorful dig-style text, `+short` and JSON.

use crate::cli::Options;
use crate::message::{Message, Record};
use crate::query::Outcome;
use crate::rdata::RData;
use crate::style::Style;
use crate::trace::{Hop, HopKind};
use crate::types::*;
use crate::util::*;
use serde_json::{json, Value};

/// Turns [`Outcome`]s into text or JSON according to the [`Options`].
pub struct Renderer<'a> {
    /// Options (which sections to show, TTL format, ...).
    pub opts: &'a Options,
    /// Color / emoji settings.
    pub st: Style,
}

fn type_color(t: RecordType) -> &'static str {
    match t {
        RecordType::A | RecordType::AAAA => "32",
        RecordType::CNAME | RecordType::DNAME | RecordType::PTR => "35",
        RecordType::NS => "34",
        RecordType::MX | RecordType::SRV => "33",
        RecordType::TXT | RecordType::SPF => "36",
        RecordType::SOA => "37",
        RecordType::DS
        | RecordType::DNSKEY
        | RecordType::RRSIG
        | RecordType::NSEC
        | RecordType::NSEC3
        | RecordType::NSEC3PARAM
        | RecordType::CDS
        | RecordType::CDNSKEY => "95",
        RecordType::CAA
        | RecordType::HTTPS
        | RecordType::SVCB
        | RecordType::TLSA
        | RecordType::SSHFP => "93",
        _ => "39",
    }
}

impl<'a> Renderer<'a> {
    // ---- building blocks ----------------------------------------------------

    fn status_badge(&self, m: &Message) -> String {
        let code = m.rcode();
        let name = rcode_name(code);
        let (emoji, paint): (&str, fn(&Style, String) -> String) = match code {
            0 => ("✅", |s, t| s.green(t)),
            3 => ("❌", |s, t| s.red(t)),
            2 => ("💥", |s, t| s.red(t)),
            5 => ("🚫", |s, t| s.red(t)),
            _ => ("⚠️", |s, t| s.yellow(t)),
        };
        let tail = if self.st.emoji {
            format!(" {emoji}")
        } else {
            String::new()
        };
        paint(&self.st, format!("{name}{tail}"))
    }

    fn table(&self, recs: &[Record]) -> String {
        struct Row {
            name: String,
            ttl: String,
            class: String,
            ty: String,
            data: String,
            ann: Option<String>,
            color: &'static str,
        }
        let st = self.st;
        let rows: Vec<Row> = recs
            .iter()
            .map(|r| Row {
                name: r.name.to_string(),
                ttl: if self.opts.ttl_units {
                    human_duration(r.ttl as u64)
                } else {
                    r.ttl.to_string()
                },
                class: r.class.to_string(),
                ty: r.rtype.to_string(),
                data: r.rdata.to_text(),
                ann: r.rdata.annotation(),
                color: type_color(r.rtype),
            })
            .collect();
        let w = |f: fn(&Row) -> usize| rows.iter().map(f).max().unwrap_or(0);
        let wn = w(|r| r.name.chars().count()).clamp(4, 45);
        let wt = w(|r| r.ttl.len());
        let wc = w(|r| r.class.len());
        let wy = w(|r| r.ty.len());
        let mut out = String::new();
        for r in &rows {
            out.push_str(&format!(
                "{} {} {} {} {}",
                st.paint("1;36", format!("{:<wn$}", r.name)),
                st.yellow(format!("{:>wt$}", r.ttl)),
                st.dim(format!("{:<wc$}", r.class)),
                st.paint(r.color, format!("{:<wy$}", r.ty)),
                st.paint(r.color, &r.data)
            ));
            if let Some(a) = &r.ann {
                out.push_str(&format!("  {}", st.dim(format!("; {a}"))));
            }
            out.push('\n');
        }
        out
    }

    fn section(&self, out: &mut String, emoji: &str, title: &str, color: &str, recs: &[Record]) {
        if recs.is_empty() {
            return;
        }
        if self.opts.show.comments {
            out.push_str(&self.st.paint(
                &format!("1;{color}"),
                format!(";; {}{title} SECTION:", self.st.em(emoji)),
            ));
            out.push('\n');
        }
        out.push_str(&self.table(recs));
        out.push('\n');
    }

    fn opt_section(&self, m: &Message, out: &mut String) {
        let Some(e) = &m.edns else { return };
        let st = self.st;
        out.push_str(&st.paint("1;35", format!(";; {}OPT PSEUDOSECTION:", st.em("🧩"))));
        out.push('\n');
        out.push_str(&st.dim(format!(
            "; EDNS: version: {}, flags:{}; udp: {}",
            e.version,
            if e.dnssec_ok { " do" } else { "" },
            e.udp_size
        )));
        out.push('\n');
        if let Some(n) = e.nsid() {
            let printable = n.iter().all(|b| (0x20..0x7F).contains(b));
            let txt = if printable {
                format!(" (\"{}\")", String::from_utf8_lossy(n))
            } else {
                String::new()
            };
            out.push_str(&st.cyan(format!("; NSID: {}{txt}", hex_lower(n))));
            out.push('\n');
        }
        for (code, text) in e.extended_errors() {
            let extra = if text.is_empty() {
                String::new()
            } else {
                format!(": {text}")
            };
            out.push_str(&st.yellow(format!("; EDE: {code} ({}){extra}", ede_name(code))));
            out.push('\n');
        }
        out.push('\n');
    }

    fn insights(&self, o: &Outcome) -> Vec<String> {
        let m = &o.response;
        let mut v = Vec::new();
        let qt = o.qtype;
        match m.rcode() {
            3 => {
                let mut s = "Domain does not exist (NXDOMAIN).".to_string();
                if let Some(ttl) = negative_ttl(m) {
                    s.push_str(&format!(" Negative answer is cached for {}.", human_duration(ttl as u64)));
                }
                v.push(s);
            }
            2 => v.push(
                "Server failure. Often a broken delegation or DNSSEC validation error - retry with +cd, or ask another resolver."
                    .into(),
            ),
            5 => v.push("Query refused - the server will not answer you (recursion disabled or ACL).".into()),
            0 if m.answers.is_empty() && m.header.qr && !m.partial => {
                v.push(format!("NODATA: the name exists but has no {qt} records."));
            }
            _ => {}
        }
        if let Some(chain) = cname_chain(m, &o.qname) {
            v.push(format!("CNAME chain: {chain}"));
        }
        if !m.answers.is_empty() {
            let min = m.answers.iter().map(|r| r.ttl).min().unwrap_or(0);
            v.push(format!(
                "{} answer record(s), lowest TTL {}.",
                m.answers.len(),
                human_duration(min as u64)
            ));
        }
        if m.header.ad {
            v.push("DNSSEC: the resolver validated this answer (AD flag set).".into());
        } else if o.response.edns.as_ref().is_some_and(|e| e.dnssec_ok) && !m.answers.is_empty() {
            v.push(
                "DNSSEC: records were requested but the answer is not marked authenticated.".into(),
            );
        }
        if m.header.aa {
            v.push("Authoritative answer (aa).".into());
        }
        if self.opts.recurse && !m.header.ra && !m.header.aa {
            v.push("The server does not offer recursion (ra not set).".into());
        }
        if o.tcp_fallback {
            v.push(
                "The UDP response was truncated; the query was repeated over TCP automatically."
                    .into(),
            );
        }
        if o.edns_dropped {
            v.push("The server does not understand EDNS; the query was retried without it.".into());
        }
        if m.partial {
            v.push("The response was truncated and could only be partially decoded.".into());
        }
        v
    }

    fn server_label(&self, o: &Outcome) -> String {
        let port = o.server.port.unwrap_or_else(|| o.transport.default_port());
        let host = &o.server.display_host;
        let ip = o.server.ip;
        format!("{ip}#{port}({host})")
    }

    // ---- public renderers ---------------------------------------------------

    /// Full colorful output (the default view).
    pub fn render(&self, o: &Outcome) -> String {
        let (st, sh, m) = (self.st, &self.opts.show, &o.response);
        let mut out = String::new();
        if sh.cmd {
            out.push_str(&st.dim(format!(
                "; <<>> windig {} <<>> {}",
                crate::VERSION,
                self.opts.cmdline
            )));
            out.push('\n');
        }
        if sh.comments {
            out.push_str(&format!(
                "{} {} {} {} {}\n",
                st.bold(format!(";; {}Query:", st.em("🔎"))),
                st.paint("1;36", o.qname.clone()),
                st.dim(o.qclass),
                st.paint(type_color(o.qtype), o.qtype),
                st.dim(format!("via {} → {}", o.transport, self.server_label(o)))
            ));
            out.push_str(&format!(
                ";; {}->>HEADER<<- opcode: {}, status: {}, id: {}\n",
                st.em("📨"),
                opcode_name(m.header.opcode),
                self.status_badge(m),
                m.header.id
            ));
            out.push_str(&format!(
                ";; {}flags: {}; QUERY: {}, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}\n\n",
                st.em("🚩"),
                st.yellow(m.header.flag_string()),
                m.questions.len(),
                m.answers.len(),
                m.authority.len(),
                m.additional.len() + usize::from(m.edns.is_some())
            ));
            self.opt_section(m, &mut out);
        }
        if sh.question && sh.comments && !m.questions.is_empty() {
            out.push_str(&st.paint("1;34", format!(";; {}QUESTION SECTION:", st.em("❓"))));
            out.push('\n');
            for q in &m.questions {
                out.push_str(&st.dim(format!(
                    ";{:<30} {} {}",
                    q.name.to_string(),
                    q.qclass,
                    q.qtype
                )));
                out.push('\n');
            }
            out.push('\n');
        }
        if sh.answer {
            self.section(&mut out, "✅", "ANSWER", "32", &m.answers);
        }
        if sh.authority {
            self.section(&mut out, "🏛️", "AUTHORITY", "33", &m.authority);
        }
        if sh.additional {
            self.section(&mut out, "➕", "ADDITIONAL", "36", &m.additional);
        }
        if sh.comments {
            let notes = self.insights(o);
            if !notes.is_empty() {
                out.push_str(&st.paint("1;33", format!(";; {}NOTES:", st.em("💡"))));
                out.push('\n');
                for n in notes {
                    out.push_str(&format!("{} {n}\n", st.dim(";")));
                }
                out.push('\n');
            }
        }
        if sh.stats {
            out.push_str(&self.stats(o));
        }
        out
    }

    fn stats(&self, o: &Outcome) -> String {
        let st = self.st;
        let ms = o.rtt.as_secs_f64() * 1000.0;
        let q = if ms < 10.0 {
            format!("{ms:.1}")
        } else {
            format!("{ms:.0}")
        };
        let speed = if !st.emoji {
            ""
        } else if ms < 50.0 {
            " 🚀"
        } else if ms < 250.0 {
            " 👍"
        } else {
            " 🐢"
        };
        let mut s = String::new();
        s.push_str(&format!(
            ";; {}Query time: {} msec{speed}\n",
            st.em("⏱️"),
            st.bold(q)
        ));
        s.push_str(&format!(
            ";; {}SERVER: {} ({}){}\n",
            st.em("🖧"),
            st.cyan(self.server_label(o)),
            o.transport,
            if o.tcp_fallback {
                " [fell back from UDP]"
            } else {
                ""
            }
        ));
        s.push_str(&format!(";; {}WHEN: {}\n", st.em("🕒"), fmt_when(o.when)));
        s.push_str(&format!(
            ";; {}MSG SIZE  sent: {}  rcvd: {}\n",
            st.em("📏"),
            o.query_size,
            o.response.size
        ));
        s
    }

    /// `+short`: answer data only.
    pub fn render_short(&self, o: &Outcome) -> String {
        let mut s = String::new();
        for r in &o.response.answers {
            s.push_str(&r.rdata.to_text());
            s.push('\n');
        }
        s
    }

    /// Compact view of one `+trace` step.
    pub fn render_hop(&self, h: &Hop) -> String {
        let (st, o) = (self.st, &h.outcome);
        let m = &o.response;
        let mut out = String::new();
        let (emoji, title, color) = match h.kind {
            HopKind::Priming => ("🌍", "root name servers".to_string(), "1;34"),
            HopKind::Referral => ("➡️", format!("delegation for {}", referral_zone(m)), "1;33"),
            HopKind::Answer => ("✅", "answer".to_string(), "1;32"),
            HopKind::Alias => (
                "🔀",
                "alias - restarting at the root for the CNAME target".to_string(),
                "1;35",
            ),
            HopKind::NoData => ("🕳️", "no data".to_string(), "1;33"),
            HopKind::Failure => ("💥", format!("error: {}", rcode_name(m.rcode())), "1;31"),
        };
        out.push_str(&st.paint(
            color,
            format!(";; {}Step {}: {title}", st.em(emoji), h.index),
        ));
        out.push('\n');
        let mut recs: Vec<Record> = m.answers.clone();
        if h.kind != HopKind::Answer || recs.is_empty() {
            recs.extend(m.authority.iter().cloned());
        }
        out.push_str(&self.table(&recs));
        let ms = o.rtt.as_secs_f64() * 1000.0;
        out.push_str(&st.dim(format!(
            ";; {}Received {} bytes from {} in {ms:.0} ms{}\n\n",
            st.em("📡"),
            m.size,
            self.server_label(o),
            if m.header.aa { " (authoritative)" } else { "" }
        )));
        out
    }

    /// Machine-readable representation.
    pub fn json(&self, o: &Outcome) -> Value {
        let m = &o.response;
        let rec = |r: &Record| {
            json!({
                "name": r.name.to_string(),
                "type": r.rtype.to_string(),
                "class": r.class.to_string(),
                "ttl": r.ttl,
                "data": r.rdata.to_text(),
            })
        };
        let edns = m.edns.as_ref().map(|e| {
            json!({
                "version": e.version,
                "udp_size": e.udp_size,
                "dnssec_ok": e.dnssec_ok,
                "nsid": e.nsid().map(hex_lower),
                "extended_errors": e.extended_errors().iter()
                    .map(|(c, t)| json!({"code": c, "name": ede_name(*c), "text": t}))
                    .collect::<Vec<_>>(),
            })
        });
        json!({
            "query": { "name": o.qname.to_string(), "type": o.qtype.to_string(), "class": o.qclass.to_string() },
            "server": {
                "address": o.server.ip.to_string(),
                "port": o.server.port.unwrap_or_else(|| o.transport.default_port()),
                "host": o.server.display_host,
                "transport": o.transport.to_string(),
            },
            "status": rcode_name(m.rcode()),
            "rcode": m.rcode(),
            "id": m.header.id,
            "opcode": opcode_name(m.header.opcode),
            "flags": {
                "qr": m.header.qr, "aa": m.header.aa, "tc": m.header.tc, "rd": m.header.rd,
                "ra": m.header.ra, "ad": m.header.ad, "cd": m.header.cd,
            },
            "question": m.questions.iter().map(|q| json!({
                "name": q.name.to_string(), "type": q.qtype.to_string(), "class": q.qclass.to_string()
            })).collect::<Vec<_>>(),
            "answer": m.answers.iter().map(rec).collect::<Vec<_>>(),
            "authority": m.authority.iter().map(rec).collect::<Vec<_>>(),
            "additional": m.additional.iter().map(rec).collect::<Vec<_>>(),
            "edns": edns,
            "stats": {
                "query_time_ms": (o.rtt.as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                "msg_size": m.size,
                "query_size": o.query_size,
                "when_utc": fmt_when(o.when),
                "tcp_fallback": o.tcp_fallback,
                "attempts": o.attempts,
            },
        })
    }
}

fn negative_ttl(m: &Message) -> Option<u32> {
    m.authority.iter().find_map(|r| match &r.rdata {
        RData::Soa { minimum, .. } => Some(r.ttl.min(*minimum)),
        _ => None,
    })
}

fn cname_chain(m: &Message, start: &crate::name::Name) -> Option<String> {
    let mut cur = start.clone();
    let mut parts = vec![cur.to_string()];
    for _ in 0..16 {
        let next = m.answers.iter().find_map(|r| match &r.rdata {
            RData::Cname(t) if r.name.eq_ignore_case(&cur) => Some(t.clone()),
            _ => None,
        });
        match next {
            Some(t) => {
                parts.push(t.to_string());
                cur = t;
            }
            None => break,
        }
    }
    (parts.len() > 1).then(|| parts.join(" → "))
}

fn referral_zone(m: &Message) -> String {
    m.authority
        .iter()
        .find(|r| r.rtype == RecordType::NS)
        .map(|r| r.name.to_string())
        .unwrap_or_else(|| ".".into())
}
