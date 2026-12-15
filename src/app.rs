//! Orchestration: turns parsed [`Options`] into queries and printed output.

use crate::cli::{self, Action, ColorChoice, Options};
use crate::error::{Error, Result};
use crate::name::Name;
use crate::output::Renderer;
use crate::platform;
use crate::query::{self, Outcome};
use crate::servers::{self, Family, Upstream};
use crate::style::Style;
use crate::trace::{self, HopKind};
use crate::types::RecordType;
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
        if !opts.short && !opts.json {
            eprintln!(
                "{}",
                st.yellow(format!(
                    ";; {}no system DNS server found, falling back to 1.1.1.1 / 8.8.8.8",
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

fn run_one(opts: &Options, vt: bool) -> i32 {
    let st = make_style(opts, vt);
    let r = Renderer { opts, st };

    let name = match (&opts.reverse, &opts.name) {
        (Some(ip), _) => Name::reverse(*ip),
        (None, Some(n)) => match Name::parse(n) {
            Ok(n) => n,
            Err(e) => {
                err_line(st, e);
                return EXIT_USAGE;
            }
        },
        (None, None) => Name::root(),
    };
    let (ups, explicit) = match build_upstreams(opts, st) {
        Ok(x) => x,
        Err(e) => {
            err_line(st, e);
            return EXIT_USAGE;
        }
    };

    let mut json_values: Vec<Value> = Vec::new();
    let mut answered = false;
    let mut printed = 0usize;
    let show = |o: &Outcome, json_values: &mut Vec<Value>, printed: &mut usize| {
        if opts.json {
            json_values.push(r.json(o));
        } else if opts.short {
            emit(&r.render_short(o));
            if o.response.answers.is_empty() {
                eprintln!(
                    "{}",
                    st.dim(format!(
                        "; status: {}",
                        crate::types::rcode_name(o.response.rcode())
                    ))
                );
            }
        } else {
            if *printed > 0 {
                emit("\n");
            }
            emit(&r.render(o));
        }
        *printed += 1;
    };

    for qtype in opts.qtypes.iter().copied() {
        if opts.trace {
            let res = trace::run(opts, &name, qtype, |hop| {
                answered = true;
                if opts.json {
                    json_values.push(r.json(&hop.outcome));
                } else if opts.short {
                    if hop.kind == HopKind::Answer {
                        emit(&r.render_short(&hop.outcome));
                    }
                } else {
                    emit(&r.render_hop(hop));
                }
            });
            if let Err(e) = res {
                err_line(st, e);
            }
            continue;
        }

        if explicit && ups.len() > 1 {
            let results: Vec<Result<Outcome>> = std::thread::scope(|s| {
                let handles: Vec<_> = ups
                    .iter()
                    .map(|u| {
                        let name = &name;
                        s.spawn(move || query::resolve(opts, u, name, qtype, opts.recurse))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err(Error::Proto("worker thread failed".into())))
                    })
                    .collect()
            });
            for (u, res) in ups.iter().zip(results) {
                match res {
                    Ok(o) => {
                        answered = true;
                        show(&o, &mut json_values, &mut printed);
                    }
                    Err(e) => err_line(st, format!("{} ({}): {e}", u.display_host, u.ip)),
                }
            }
        } else {
            match query::resolve_first(opts, &ups, &name, qtype, opts.recurse) {
                Ok(o) => {
                    answered = true;
                    show(&o, &mut json_values, &mut printed);
                }
                Err(e) => err_line(st, e),
            }
        }
    }

    if opts.json && !json_values.is_empty() {
        let v = if json_values.len() == 1 {
            json_values.remove(0)
        } else {
            Value::Array(json_values)
        };
        emit(&format!(
            "{}\n",
            serde_json::to_string_pretty(&v).unwrap_or_default()
        ));
    }
    if answered {
        EXIT_OK
    } else {
        EXIT_NO_REPLY
    }
}

/// Convenience used by tests and `main`: query type list defaults are in [`cli::parse`].
pub fn default_type() -> RecordType {
    RecordType::A
}
