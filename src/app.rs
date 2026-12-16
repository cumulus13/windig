//! Orchestration: turns parsed [`Options`] into queries and printed output.

use crate::cli::{self, Action, ColorChoice, Options, Target};
use crate::error::{Error, Result};
use crate::name::Name;
use crate::output::{to_yaml, Renderer};
use crate::platform;
use crate::query::{self, Outcome};
use crate::rdata::RData;
use crate::servers::{self, Family, Upstream};
use crate::style::Style;
use crate::trace::{self, HopKind};
use crate::types::{rcode_name, RecordType};
use serde_json::Value;
use std::io::{IsTerminal, Write};

/// Write to stdout, ignoring broken pipes (`windig ... | head`).
pub fn emit(s: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(s.as_bytes());
    let _ = out.flush();
}

/// Exit code: an answer (any RCODE) was received.
pub const EXIT_OK: i32 = 0;
/// Exit code: usage error.
pub const EXIT_USAGE: i32 = 1;
/// Exit code: no server replied.
pub const EXIT_NO_REPLY: i32 = 9;

/// Run a parsed invocation and return the process exit code.
pub fn execute(opts: Options) -> i32 {
    let vt = platform::enable_ansi();
    if opts.list_servers {
        return list_servers(make_style(&opts, vt));
    }
    match opts.batch_file.clone() {
        Some(path) => batch(&opts, &path, vt),
        None => run_one(&opts, vt),
    }
}

fn make_style(opts: &Options, vt: bool) -> Style {
    let tty = std::io::stdout().is_terminal();
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let force = std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0");
    let dumb = std::env::var("TERM").map(|t| t == "dumb").unwrap_or(false);
    let color = match opts.color {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => !no_color && ((tty && vt && !dumb) || force),
    };
    let emoji = opts
        .emoji
        .unwrap_or(color && std::env::var_os("WINDIG_NO_EMOJI").is_none());
    Style { color, emoji }
}

fn err_line(st: Style, msg: impl std::fmt::Display) {
    eprintln!("{}", st.red(format!(";; {}{msg}", st.em("❗"))));
}

/// Print a failure the way dig does, with a hint where one helps.
fn report_error(st: Style, e: &Error) {
    err_line(st, e);
    if let Error::Comm { server, source } = e {
        if let Error::Io(io) = source.root() {
            if io.kind() == std::io::ErrorKind::ConnectionRefused
                && (server.starts_with("127.") || server.starts_with("::1"))
            {
                eprintln!("{}", st.dim("; nothing is listening on that local address - is your local DNS resolver running?"));
            }
        }
    }
}

fn list_servers(st: Style) -> i32 {
    let d = servers::system_dns();
    let mut s = String::new();
    s.push_str(&st.bold(format!("{}System DNS configuration\n", st.em("🖧"))));
    if d.servers.is_empty() {
        s.push_str(&st.red("  no usable DNS server found\n"));
    }
    for (i, f) in d.servers.iter().enumerate() {
        s.push_str(&format!(
            "  {} {:<40} {}{}{}\n",
            st.dim(format!("{}.", i + 1)),
            st.cyan(f.ip),
            st.dim(&f.source),
            if f.up { "" } else { " [adapter down]" },
            if f.gateway { " [default route]" } else { "" }
        ));
    }
    if d.search.is_empty() {
        s.push_str(&st.dim("  search list: (none)\n"));
    } else {
        s.push_str(&format!("  search list: {}\n", d.search.join(", ")));
    }
    let dropped: Vec<_> = d
        .all
        .iter()
        .filter(|f| !d.servers.iter().any(|x| x.ip == f.ip))
        .collect();
    if !dropped.is_empty() {
        s.push_str(&st.dim("  ignored:\n"));
        for f in dropped {
            s.push_str(&st.dim(format!(
                "    {} ({}{})\n",
                f.ip,
                f.source,
                if f.up { "" } else { ", adapter down" }
            )));
        }
    }
    for n in &d.notes {
        s.push_str(&st.yellow(format!("  note: {n}\n")));
    }
    emit(&s);
    EXIT_OK
}

fn batch(opts: &Options, path: &str, vt: bool) -> i32 {
    let st = make_style(opts, vt);
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            err_line(st, format!("cannot read '{path}': {e}"));
            return EXIT_USAGE;
        }
    };
    let mut code = EXIT_OK;
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut args = opts.base_args.clone();
        args.extend(line.split_whitespace().map(String::from));
        match cli::parse(&args) {
            Ok(Action::Run(o)) if o.batch_file.is_none() => {
                let c = run_one(&o, vt);
                if c != EXIT_OK {
                    code = c;
                }
            }
            Ok(Action::Run(_)) => {
                err_line(st, format!("{path}:{}: nested -f is not allowed", n + 1))
            }
            Ok(_) => {}
            Err(e) => {
                err_line(st, format!("{path}:{}: {e}", n + 1));
                code = EXIT_USAGE;
            }
        }
    }
    code
}

fn build_upstreams(opts: &Options, st: Style) -> Result<(Vec<Upstream>, bool)> {
    if !opts.servers.is_empty() {
        let ups = opts
            .servers
            .iter()
            .map(|s| servers::parse_server(s, opts.port, opts.family))
            .collect::<Result<Vec<_>>>()?;
        return Ok((ups, true));
    }
    let keep = |ip: &std::net::IpAddr| match opts.family {
        Family::Any => true,
        Family::V4 => ip.is_ipv4(),
        Family::V6 => ip.is_ipv6(),
    };
    let mut ips: Vec<_> = servers::system_servers().into_iter().filter(keep).collect();
    if ips.is_empty() {
        if !opts.short && !opts.json && !opts.yaml {
            eprintln!(
                "{}",
                st.yellow(format!(
                    ";; {}no system DNS server found, falling back to 1.1.1.1 / 8.8.8.8 (run `windig --servers` for details)",
                    st.em("⚠️")
                ))
            );
        }
        ips = servers::fallback_servers()
            .into_iter()
            .filter(keep)
            .collect();
    }
    if ips.is_empty() {
        return Err(Error::Usage(
            "no DNS server available for the requested address family".into(),
        ));
    }
    let ups = ips
        .into_iter()
        .map(|ip| {
            let mut u = Upstream::from_ip(ip);
            u.port = opts.port;
            u
        })
        .collect();
    Ok((ups, false))
}

/// Collects output while queries run.
struct Printer<'a> {
    opts: &'a Options,
    r: Renderer<'a>,
    st: Style,
    structured: Vec<Value>,
    printed: usize,
    answered: bool,
}

impl Printer<'_> {
    fn show(&mut self, o: &Outcome) {
        self.answered = true;
        let mut o = o.clone();
        if self.opts.onesoa && o.qtype == RecordType::AXFR {
            let a = &mut o.response.answers;
            if a.len() > 1 && matches!(a.last().map(|r| &r.rdata), Some(RData::Soa { .. })) {
                a.pop();
            }
        }
        if self.opts.json || self.opts.yaml {
            self.structured.push(self.r.json(&o));
        } else if self.opts.short {
            emit(&self.r.render_short(&o));
            if o.response.answers.is_empty() {
                eprintln!(
                    "{}",
                    self.st
                        .dim(format!("; status: {}", rcode_name(o.response.rcode())))
                );
            }
        } else {
            if self.printed > 0 {
                emit("\n");
            }
            emit(&self.r.render(&o));
        }
        self.printed += 1;
    }

    fn finish(&mut self) {
        if self.structured.is_empty() {
            return;
        }
        if self.opts.yaml {
            for v in &self.structured {
                emit(&to_yaml(v));
            }
        } else {
            let v = if self.structured.len() == 1 {
                self.structured.remove(0)
            } else {
                Value::Array(std::mem::take(&mut self.structured))
            };
            emit(&format!(
                "{}\n",
                serde_json::to_string_pretty(&v).unwrap_or_default()
            ));
        }
    }
}

/// Names to try for a target, honoring `+search`, `+ndots` and `+domain`.
fn candidates(opts: &Options, target: &Target) -> Result<Vec<Name>> {
    match target {
        Target::Root => Ok(vec![Name::root()]),
        Target::Reverse(ip) => Ok(vec![Name::reverse(*ip)]),
        Target::Name(s) => {
            if !opts.search || s.ends_with('.') {
                return Ok(vec![Name::parse(s)?]);
            }
            let suffixes: Vec<String> = match &opts.domain {
                Some(d) => vec![d.clone()],
                None => servers::system_dns().search,
            };
            let with: Vec<Name> = suffixes
                .iter()
                .filter_map(|suf| Name::parse(&format!("{s}.{}", suf.trim_matches('.'))).ok())
                .collect();
            let bare = Name::parse(s)?;
            let dots = s.matches('.').count();
            Ok(if dots >= opts.ndots {
                std::iter::once(bare).chain(with).collect()
            } else {
                with.into_iter().chain(std::iter::once(bare)).collect()
            })
        }
    }
}

fn query_servers(
    opts: &Options,
    ups: &[Upstream],
    explicit: bool,
    name: &Name,
    qtype: RecordType,
) -> Vec<(Option<usize>, Result<Outcome>)> {
    if explicit && ups.len() > 1 {
        let results: Vec<Result<Outcome>> = std::thread::scope(|s| {
            let handles: Vec<_> = ups
                .iter()
                .map(|u| s.spawn(move || query::resolve(opts, u, name, qtype, opts.recurse)))
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(Error::Proto("worker thread failed".into())))
                })
                .collect()
        });
        results
            .into_iter()
            .enumerate()
            .map(|(i, r)| (Some(i), r))
            .collect()
    } else {
        vec![(
            None,
            query::resolve_first(opts, ups, name, qtype, opts.recurse),
        )]
    }
}

fn nssearch(opts: &Options, ups: &[Upstream], name: &Name, st: Style) -> bool {
    let soa = match query::resolve_first(opts, ups, name, RecordType::SOA, true) {
        Ok(o) => o,
        Err(e) => {
            report_error(st, &e);
            return false;
        }
    };
    let zone = soa
        .response
        .answers
        .iter()
        .chain(&soa.response.authority)
        .find(|r| r.rtype == RecordType::SOA)
        .map(|r| r.name.clone())
        .unwrap_or_else(|| name.clone());
    let ns = match query::resolve_first(opts, ups, &zone, RecordType::NS, true) {
        Ok(o) => o,
        Err(e) => {
            report_error(st, &e);
            return false;
        }
    };
    let names: Vec<Name> = ns
        .response
        .answers
        .iter()
        .filter_map(|r| match &r.rdata {
            RData::Ns(n) => Some(n.clone()),
            _ => None,
        })
        .collect();
    if names.is_empty() {
        err_line(st, format!("no NS records for {zone}"));
        return false;
    }
    emit(&format!(
        "{}\n",
        st.bold(format!(";; {}Authoritative servers of {zone}", st.em("🔎")))
    ));
    let mut local = opts.clone();
    local.tries = 1;
    let mut any = false;
    for n in names {
        let host = n.to_string();
        let host = host.trim_end_matches('.');
        let ip = match servers::resolve_host(host, opts.family) {
            Ok(ip) => ip,
            Err(_) => {
                err_line(st, format!("couldn't get address for '{host}'"));
                continue;
            }
        };
        let mut up = Upstream::from_ip(ip);
        up.display_host = host.to_string();
        up.port = opts.port;
        match query::resolve(&local, &up, &zone, RecordType::SOA, false) {
            Ok(o) => {
                any = true;
                if let Some(RData::Soa {
                    mname,
                    rname,
                    serial,
                    ..
                }) = o
                    .response
                    .answers
                    .iter()
                    .map(|r| &r.rdata)
                    .find(|d| matches!(d, RData::Soa { .. }))
                {
                    emit(&format!(
                        "{} {} {} {} {}\n",
                        st.magenta("SOA"),
                        st.cyan(mname),
                        rname,
                        st.green(serial),
                        st.dim(format!(
                            "from server {host} ({ip}) in {:.0} ms",
                            o.rtt.as_secs_f64() * 1000.0
                        ))
                    ));
                } else {
                    emit(&format!(
                        "{}\n",
                        st.yellow(format!(
                            "{host} ({ip}) answered without a SOA ({})",
                            rcode_name(o.response.rcode())
                        ))
                    ));
                }
            }
            Err(e) => err_line(st, format!("{host} ({ip}): {e}")),
        }
    }
    any
}

fn run_one(opts: &Options, vt: bool) -> i32 {
    let st = make_style(opts, vt);
    let mut p = Printer {
        opts,
        r: Renderer { opts, st },
        st,
        structured: Vec::new(),
        printed: 0,
        answered: false,
    };

    let (ups, explicit) = match build_upstreams(opts, st) {
        Ok(x) => x,
        Err(e) => {
            err_line(st, e);
            return EXIT_USAGE;
        }
    };
    let mut failed_unreachable = false;

    for q in &opts.queries {
        let names = match candidates(opts, &q.target) {
            Ok(n) => n,
            Err(e) => {
                err_line(st, e);
                return EXIT_USAGE;
            }
        };
        for qtype in q.types.iter().copied() {
            if opts.nssearch {
                if nssearch(opts, &ups, &names[names.len() - 1], st) {
                    p.answered = true;
                }
                continue;
            }
            if opts.trace {
                let name = &names[0];
                let res = trace::run(opts, name, qtype, |hop| {
                    p.answered = true;
                    if opts.json || opts.yaml {
                        p.structured.push(p.r.json(&hop.outcome));
                    } else if opts.short {
                        if hop.kind == HopKind::Answer {
                            emit(&p.r.render_short(&hop.outcome));
                        }
                    } else {
                        emit(&p.r.render_hop(hop));
                    }
                });
                if let Err(e) = res {
                    report_error(st, &e);
                    failed_unreachable |= e.is_unreachable();
                }
                continue;
            }
            for (idx, name) in names.iter().enumerate() {
                let results = query_servers(opts, &ups, explicit, name, qtype);
                let last = idx + 1 == names.len();
                let all_nx = names.len() > 1
                    && results
                        .iter()
                        .all(|(_, r)| matches!(r, Ok(o) if o.response.rcode() == 3));
                if all_nx && !last && !opts.showsearch {
                    continue;
                }
                for (i, res) in results {
                    match res {
                        Ok(o) => p.show(&o),
                        Err(e) => {
                            match i {
                                Some(i) if !matches!(e, Error::Comm { .. }) => err_line(
                                    st,
                                    format!("{} ({}): {e}", ups[i].display_host, ups[i].ip),
                                ),
                                _ => report_error(st, &e),
                            }
                            failed_unreachable |= e.is_unreachable();
                        }
                    }
                }
                if !all_nx || last {
                    break;
                }
            }
        }
    }
    p.finish();
    if p.answered {
        EXIT_OK
    } else {
        if failed_unreachable {
            err_line(st, "no servers could be reached");
        }
        EXIT_NO_REPLY
    }
}
