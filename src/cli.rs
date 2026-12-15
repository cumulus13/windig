//! dig-compatible command line parsing.
//!
//! ```text
//! windig [@server] [name] [type] [class] [-4|-6] [-p port] [-x addr] [-f file] [+options]
//! ```

use crate::error::{Error, Result};
use crate::servers::Family;
use crate::transport::Transport;
use crate::types::{RecordClass, RecordType};
use std::net::IpAddr;

/// Help text for `-h` / `--help`.
pub const HELP: &str = "\
windig - a modern, colorful `dig` for Windows, Linux and macOS

USAGE:
    windig [@server] [name] [type ...] [class] [options]

ARGUMENTS:
    @server         Resolver: IP, host, ip#port, [v6]:port, tls://host, https://host/path,
                    or a preset: @cloudflare @google @quad9 @adguard. Repeat to query several.
                    Default: the system DNS servers.
    name            Name to look up. Omitted = root (`. NS`). Unicode names are converted to punycode.
    type            A (default), AAAA, MX, TXT, NS, SOA, CNAME, PTR, SRV, CAA, DS, DNSKEY, RRSIG,
                    NSEC, NSEC3, HTTPS, SVCB, TLSA, SSHFP, NAPTR, ANY, TYPE<n> ... (several allowed)
    class           IN (default), CH, HS

OPTIONS:
    -4 / -6         Use IPv4 / IPv6 only
    -p <port>       Port (default 53, 853 for TLS, 443 for HTTPS)
    -t <type>       Query type             -c <class>   Query class
    -q <name>       Query name             -x <addr>    Reverse lookup (PTR)
    -f <file>       Batch mode: one query (same syntax as the command line) per line
    -h, --help      Show this help         -V, -v, --version   Show version

QUERY OPTIONS (prefix with `no` to disable, e.g. +norecurse):
    +short          Print only the answer data           +json        Machine readable JSON
    +trace          Iterate from the root servers        +dnssec      Request DNSSEC records (DO bit)
    +tcp  +tls  +https   Transport (default UDP, TCP is used automatically when truncated)
    +recurse        Recursion desired (default on)       +adflag +cdflag   AD / CD header bits
    +edns[=0]       Send EDNS0 (default on)              +bufsize=N   EDNS UDP size (default 1232)
    +nsid           Request the server identifier        +ignore      Do not retry over TCP on truncation
    +time=N         Per-try timeout in seconds (def. 5)  +tries=N     Attempts per server (def. 3)
    +ttlunits       Show TTLs as 1h30m                   +color / +nocolor    Force / disable colors
    +emoji / +noemoji    Force / disable emoji
    +[no]cmd +[no]comments +[no]question +[no]answer +[no]authority +[no]additional +[no]stats
    +all / +noall   Enable / disable every section (except +cmd)

Long forms: --short --json --trace --tcp --tls --https --dnssec --color --no-color --emoji --no-emoji

ENVIRONMENT:
    NO_COLOR, CLICOLOR_FORCE, WINDIG_NO_EMOJI

EXIT CODES:
    0 answer received   1 usage error   9 no reply from any server   10 internal error

EXAMPLES:
    windig example.com
    windig @1.1.1.1 example.com MX +short
    windig example.com A AAAA +dnssec
    windig -x 8.8.8.8
    windig @cloudflare +tls example.com
    windig +trace +nocomments www.example.org
    windig @8.8.8.8 @1.1.1.1 example.com +stats
";

/// Color behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorChoice {
    /// Decide from the terminal and environment.
    Auto,
    /// Always colorize.
    Always,
    /// Never colorize.
    Never,
}

/// Which parts of the response are printed.
#[derive(Clone, Copy, Debug)]
#[allow(missing_docs)]
pub struct Show {
    pub cmd: bool,
    pub comments: bool,
    pub question: bool,
    pub answer: bool,
    pub authority: bool,
    pub additional: bool,
    pub stats: bool,
}

impl Default for Show {
    fn default() -> Self {
        Show {
            cmd: false,
            comments: true,
            question: true,
            answer: true,
            authority: true,
            additional: true,
            stats: true,
        }
    }
}

/// Fully parsed invocation.
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub struct Options {
    pub name: Option<String>,
    pub qtypes: Vec<RecordType>,
    pub qclass: RecordClass,
    pub servers: Vec<String>,
    pub port: Option<u16>,
    pub family: Family,
    pub reverse: Option<IpAddr>,
    pub batch_file: Option<String>,
    /// Tokens of the command line except `-f <file>` (inherited by batch lines).
    pub base_args: Vec<String>,
    /// Command line as typed (shown by `+cmd`).
    pub cmdline: String,
    pub transport: Option<Transport>,
    pub timeout_secs: u64,
    pub tries: u32,
    pub recurse: bool,
    pub adflag: bool,
    pub cdflag: bool,
    pub edns: bool,
    pub bufsize: u16,
    pub dnssec: bool,
    pub nsid: bool,
    pub ignore_tc: bool,
    pub trace: bool,
    pub short: bool,
    pub json: bool,
    pub show: Show,
    pub color: ColorChoice,
    pub emoji: Option<bool>,
    pub ttl_units: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            name: None,
            qtypes: Vec::new(),
            qclass: RecordClass::IN,
            servers: Vec::new(),
            port: None,
            family: Family::Any,
            reverse: None,
            batch_file: None,
            base_args: Vec::new(),
            cmdline: String::new(),
            transport: None,
            timeout_secs: 5,
            tries: 3,
            recurse: true,
            adflag: false,
            cdflag: false,
            edns: true,
            bufsize: 1232,
            dnssec: false,
            nsid: false,
            ignore_tc: false,
            trace: false,
            short: false,
            json: false,
            show: Show::default(),
            color: ColorChoice::Auto,
            emoji: None,
            ttl_units: false,
        }
    }
}

/// What the program should do.
#[derive(Debug)]
pub enum Action {
    /// Execute queries.
    Run(Box<Options>),
    /// Print help.
    Help,
    /// Print the version.
    Version,
}

fn usage(msg: impl Into<String>) -> Error {
    Error::Usage(msg.into())
}

fn num<T: std::str::FromStr>(key: &str, val: Option<&str>) -> Result<T> {
    val.ok_or_else(|| usage(format!("+{key} needs a value (+{key}=N)")))?
        .parse::<T>()
        .map_err(|_| usage(format!("invalid value for +{key}")))
}

fn set_transport(o: &mut Options, t: Transport, on: bool) {
    if on {
        o.transport = Some(t);
    } else if o.transport == Some(t) {
        o.transport = None;
    }
}

fn apply_plus(o: &mut Options, tok: &str) -> Result<()> {
    let (key, val) = match tok.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (tok, None),
    };
    let (on, key) = match key.strip_prefix("no") {
        Some(k) if !k.is_empty() => (false, k),
        _ => (true, key),
    };
    match key {
        "short" => o.short = on,
        "json" => o.json = on,
        "trace" => o.trace = on,
        "tcp" | "vc" => set_transport(o, Transport::Tcp, on),
        "tls" | "dot" => set_transport(o, Transport::Tls, on),
        "https" | "doh" => set_transport(o, Transport::Https, on),
        "ignore" => o.ignore_tc = on,
        "recurse" | "rd" => o.recurse = on,
        "adflag" | "ad" => o.adflag = on,
        "cdflag" | "cd" => o.cdflag = on,
        "dnssec" => o.dnssec = on,
        "nsid" => o.nsid = on,
        "edns" => {
            if let Some(v) = val {
                if v.parse::<u8>()
                    .map_err(|_| usage("invalid value for +edns"))?
                    != 0
                {
                    return Err(usage("only EDNS version 0 is supported"));
                }
            }
            o.edns = on;
        }
        "bufsize" => o.bufsize = num::<u16>(key, val)?.max(512),
        "time" | "timeout" => {
            let n: u64 = num(key, val)?;
            if n == 0 {
                return Err(usage("+time must be at least 1"));
            }
            o.timeout_secs = n;
        }
        "tries" => {
            let n: u32 = num(key, val)?;
            if n == 0 {
                return Err(usage("+tries must be at least 1"));
            }
            o.tries = n;
        }
        "retry" => o.tries = num::<u32>(key, val)?.saturating_add(1),
        "comments" => o.show.comments = on,
        "question" => o.show.question = on,
        "answer" => o.show.answer = on,
        "authority" => o.show.authority = on,
        "additional" => o.show.additional = on,
        "stats" => o.show.stats = on,
        "cmd" => o.show.cmd = on,
        "all" => {
            let cmd = o.show.cmd;
            o.show = Show {
                cmd,
                comments: on,
                question: on,
                answer: on,
                authority: on,
                additional: on,
                stats: on,
            };
        }
        "ttlunits" => o.ttl_units = on,
        "color" | "colour" => {
            o.color = if on {
                ColorChoice::Always
            } else {
                ColorChoice::Never
            }
        }
        "emoji" => o.emoji = Some(on),
        _ => return Err(usage(format!("Invalid option: +{tok}"))),
    }
    Ok(())
}

fn long_option(s: &str) -> Option<&'static str> {
    Some(match s {
        "--short" => "short",
        "--json" => "json",
        "--trace" => "trace",
        "--tcp" => "tcp",
        "--tls" => "tls",
        "--https" => "https",
        "--dnssec" => "dnssec",
        "--color" => "color",
        "--no-color" => "nocolor",
        "--emoji" => "emoji",
        "--no-emoji" => "noemoji",
        _ => return None,
    })
}

/// Parse the arguments (without the program name).
pub fn parse(args: &[String]) -> Result<Action> {
    let mut o = Options {
        cmdline: args.join(" "),
        ..Default::default()
    };
    let mut positional: Vec<String> = Vec::new();
    let mut name_from_q: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => return Ok(Action::Help),
            "-V" | "-v" | "--version" => return Ok(Action::Version),
            "-4" => o.family = Family::V4,
            "-6" => o.family = Family::V6,
            s if s.starts_with('@') => o.servers.push(s.to_string()),
            s if s.starts_with('+') => apply_plus(&mut o, &s[1..])?,
            s if s.starts_with("--") => match long_option(s) {
                Some(k) => apply_plus(&mut o, k)?,
                None => return Err(usage(format!("Invalid option: {s}"))),
            },
            s if s.starts_with('-') && s.len() > 1 => {
                let flag = s.as_bytes()[1] as char;
                if !matches!(flag, 't' | 'c' | 'p' | 'q' | 'x' | 'f') {
                    return Err(usage(format!("Invalid option: {s}")));
                }
                let inline = &s[2..];
                let value = if inline.is_empty() {
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| usage(format!("option -{flag} needs a value")))?
                } else {
                    inline.to_string()
                };
                match flag {
                    't' => {
                        let t = RecordType::parse(&value)
                            .ok_or_else(|| usage(format!("unknown type '{value}'")))?;
                        o.qtypes.push(t);
                    }
                    'c' => {
                        o.qclass = RecordClass::parse(&value)
                            .ok_or_else(|| usage(format!("unknown class '{value}'")))?
                    }
                    'p' => {
                        o.port = Some(
                            value
                                .parse()
                                .map_err(|_| usage(format!("invalid port '{value}'")))?,
                        )
                    }
                    'q' => name_from_q = Some(value),
                    'x' => {
                        o.reverse = Some(
                            value
                                .parse()
                                .map_err(|_| usage(format!("invalid IP address '{value}'")))?,
                        )
                    }
                    'f' => o.batch_file = Some(value),
                    _ => unreachable!(),
                }
            }
            _ => positional.push(a.to_string()),
        }
        i += 1;
    }

    // Rebuild base_args: all tokens except "-f <file>" / "-ffile".
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
            continue;
        }
        if a == "-f" {
            skip = true;
            continue;
        }
        if a.starts_with("-f") && a.len() > 2 {
            continue;
        }
        o.base_args.push(a.clone());
    }

    o.name = name_from_q;
    for tok in positional {
        if o.name.is_none() && o.reverse.is_none() {
            o.name = Some(tok);
        } else if let Some(t) = RecordType::parse(&tok) {
            o.qtypes.push(t);
        } else if let Some(c) = RecordClass::parse(&tok) {
            o.qclass = c;
        } else {
            return Err(usage(format!("unrecognized argument '{tok}'")));
        }
    }
    if o.qtypes.is_empty() {
        o.qtypes.push(if o.reverse.is_some() {
            RecordType::PTR
        } else if o.name.is_none() {
            RecordType::NS
        } else {
            RecordType::A
        });
    }
    if o.dnssec || o.nsid {
        o.edns = true; // both need an OPT record
    }
    Ok(Action::Run(Box::new(o)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Options {
        let args: Vec<String> = s.split_whitespace().map(String::from).collect();
        match parse(&args).unwrap() {
            Action::Run(o) => *o,
            _ => panic!("expected run"),
        }
    }

    #[test]
    fn basic() {
        let o = p("@1.1.1.1 example.com MX +short");
        assert_eq!(o.servers, vec!["@1.1.1.1"]);
        assert_eq!(o.name.as_deref(), Some("example.com"));
        assert_eq!(o.qtypes, vec![RecordType::MX]);
        assert!(o.short);
    }

    #[test]
    fn defaults() {
        assert_eq!(p("example.com").qtypes, vec![RecordType::A]);
        assert_eq!(p("").qtypes, vec![RecordType::NS]);
        let o = p("-x 8.8.4.4");
        assert_eq!(o.qtypes, vec![RecordType::PTR]);
        assert!(o.reverse.is_some());
    }

    #[test]
    fn multiple_types_and_class() {
        let o = p("example.com A AAAA TXT CH");
        assert_eq!(o.qtypes.len(), 3);
        assert_eq!(o.qclass, RecordClass::CH);
    }

    #[test]
    fn negation_and_values() {
        let o = p("example.com +norecurse +time=2 +tries=1 +bufsize=4096 +noall +answer");
        assert!(!o.recurse);
        assert_eq!((o.timeout_secs, o.tries, o.bufsize), (2, 1, 4096));
        assert!(o.show.answer && !o.show.stats && !o.show.comments);
    }

    #[test]
    fn transports() {
        assert_eq!(p("example.com +tls").transport, Some(Transport::Tls));
        assert_eq!(p("example.com +tcp +notcp").transport, None);
        assert_eq!(p("example.com --https").transport, Some(Transport::Https));
    }

    #[test]
    fn attached_flag_values() {
        let o = p("-tMX -p5353 example.com");
        assert_eq!(o.qtypes, vec![RecordType::MX]);
        assert_eq!(o.port, Some(5353));
    }

    #[test]
    fn dnssec_forces_edns() {
        let o = p("example.com +noedns +dnssec");
        assert!(o.edns);
    }

    #[test]
    fn errors() {
        for bad in [
            "example.com +bogus",
            "example.com -z",
            "example.com +time=0",
            "example.com notatype",
            "-x nope",
        ] {
            let args: Vec<String> = bad.split_whitespace().map(String::from).collect();
            assert!(parse(&args).is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn batch_base_args() {
        let o = p("+short -f list.txt @9.9.9.9");
        assert_eq!(o.batch_file.as_deref(), Some("list.txt"));
        assert_eq!(o.base_args, vec!["+short", "@9.9.9.9"]);
    }

    #[test]
    fn help_and_version() {
        assert!(matches!(parse(&["-h".into()]).unwrap(), Action::Help));
        assert!(matches!(parse(&["-V".into()]).unwrap(), Action::Version));
    }
}
