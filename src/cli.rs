//! dig-compatible command line parsing.
//!
//! ```text
//! windig [@server ...] [name [type ...] [class]] ... [-4|-6] [-p port] [-x addr] [-f file] [+options]
//! ```

use crate::error::{Error, Result};
use crate::message::EdnsOption;
use crate::servers::Family;
use crate::transport::{NetOpts, Transport};
use crate::tsig::TsigKey;
use crate::types::{RecordClass, RecordType};
use crate::util::hex_decode;
use std::net::IpAddr;

/// Help text for `-h` / `--help`.
pub const HELP: &str = "\
windig - a modern, colorful `dig` for Windows, Linux and macOS

USAGE:
    windig [@server ...] [name [type ...] [class]] ... [options]

ARGUMENTS:
    @server         IP, host, ip#port, [v6]:port, tls://host, https://host/path, tcp://, udp://, or a
                    preset: @cloudflare @google @quad9 @adguard. Several servers are queried in parallel.
                    Default: the system DNS servers (see --servers).
    name            Name to look up (several allowed). None = root. Unicode is converted to punycode.
    type            A (default), AAAA, MX, TXT, NS, SOA, CNAME, PTR, SRV, CAA, DS, DNSKEY, RRSIG, NSEC,
                    NSEC3, HTTPS, SVCB, TLSA, SSHFP, NAPTR, ANY, AXFR, IXFR=<serial>, TYPE<n> ...
    class           IN (default), CH, HS

OPTIONS:
    -4 / -6             IPv4 / IPv6 only             -p <port>     Port
    -t <type>           Query type                   -c <class>    Query class
    -q <name>           Query name                   -x <addr>     Reverse lookup
    -b <addr>           Source address               -f <file>     Batch file (one query per line)
    -y [hmac:]name:key  TSIG key (sha1/256/384/512)  -k <file>     TSIG key file (BIND format)
    -r -u -i -d -m <x>  Accepted and ignored (dig compatibility)
    --servers           Show the DNS servers / search list detected on this machine and exit
    -h, --help          This help                    -V, -v, --version   Version

QUERY OPTIONS (prefix with `no` to disable, e.g. +norecurse):
  Transport:
    +tcp +vc  +tls +dot  +https[=/path] +doh   +ignore (no TCP retry on truncation)
    +time=N / +timeout=N (def. 5)   +tries=N (def. 3)   +retry=N (tries = N+1)
    +tls-hostname=NAME  +tls-ca=FILE  +tls-certfile=FILE  +tls-keyfile=FILE
  Header:
    +recurse +rd  +aaflag  +adflag  +cdflag  +raflag  +tcflag  +zflag  +opcode=N  +qid=N  +header-only
  EDNS / DNSSEC:
    +edns[=0]  +bufsize=N  +dnssec  +ednsflags=N  +ednsopt=CODE[:HEX]  +nsid  +subnet=ADDR[/LEN]
    +cookie[=HEX]  +expire  +keepalive  +padding=N
  Name search:
    +search  +ndots=N  +domain=NAME  +showsearch  +nssearch (query every authoritative server for the SOA)
  Zone transfer:
    -t AXFR / -t IXFR=<serial> (TCP or +tls)   +onesoa (print the SOA once)
  Output:
    +short  +json  +yaml  +trace  +identify  +qr  +cmd  +comments  +question  +answer  +authority
    +additional  +stats  +all / +noall  +multiline  +split=N  +ttlid  +ttlunits  +cl  +crypto
    +rrcomments  +unknownformat  +color  +emoji  +fail (stop at SERVFAIL; +nofail tries the next server)
  Accepted and ignored: +besteffort +defname +idnin +idnout +keepopen +mapped +showbadcookie
                        +sigchase +ednsnegotiation

Long forms: --short --json --yaml --trace --tcp --tls --https --dnssec --color --no-color --emoji --no-emoji

ENVIRONMENT:  NO_COLOR, CLICOLOR_FORCE, WINDIG_NO_EMOJI
EXIT CODES:   0 answer received   1 usage error   9 no reply from any server   10 internal error

EXAMPLES:
    windig example.com
    windig @1.1.1.1 example.com MX +short
    windig example.com A AAAA +dnssec +multiline
    windig -x 8.8.8.8
    windig @cloudflare +tls example.com
    windig +trace +nocomments www.example.org
    windig @ns1.example.com example.com AXFR -y hmac-sha256:key:c2VjcmV0
    windig +nssearch example.com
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

/// What a lookup asks about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A domain name as typed.
    Name(String),
    /// Reverse lookup of an address.
    Reverse(IpAddr),
    /// The root (`.`).
    Root,
}

/// One lookup: a target and its record types.
#[derive(Clone, Debug)]
pub struct NameQuery {
    /// What to look up.
    pub target: Target,
    /// Types given right after the name (empty = defaults).
    pub types: Vec<RecordType>,
}

/// Fully parsed invocation.
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub struct Options {
    pub queries: Vec<NameQuery>,
    pub default_types: Vec<RecordType>,
    pub qclass: RecordClass,
    pub servers: Vec<String>,
    pub port: Option<u16>,
    pub family: Family,
    pub batch_file: Option<String>,
    /// Tokens of the command line except `-f <file>` (inherited by batch lines).
    pub base_args: Vec<String>,
    /// Command line as typed (shown by `+cmd`).
    pub cmdline: String,
    pub transport: Option<Transport>,
    pub timeout_secs: u64,
    pub tries: u32,
    pub recurse: bool,
    pub aaflag: bool,
    pub adflag: bool,
    pub cdflag: bool,
    pub raflag: bool,
    pub tcflag: bool,
    pub zflag: bool,
    pub opcode: u8,
    pub qid: Option<u16>,
    pub header_only: bool,
    pub edns: bool,
    pub bufsize: u16,
    pub dnssec: bool,
    pub ednsflags: u16,
    pub edns_options: Vec<EdnsOption>,
    pub cookie: bool,
    pub cookie_value: Option<Vec<u8>>,
    pub padding: u16,
    pub ignore_tc: bool,
    pub trace: bool,
    pub search: bool,
    pub ndots: usize,
    pub domain: Option<String>,
    pub showsearch: bool,
    pub nssearch: bool,
    pub onesoa: bool,
    pub fail: bool,
    pub short: bool,
    pub json: bool,
    pub yaml: bool,
    pub identify: bool,
    pub qr: bool,
    pub multiline: bool,
    pub split: usize,
    pub ttlid: bool,
    pub ttl_units: bool,
    pub cl: bool,
    pub crypto: bool,
    pub rrcomments: bool,
    pub unknownformat: bool,
    pub show: Show,
    pub color: ColorChoice,
    pub emoji: Option<bool>,
    pub bind: Option<IpAddr>,
    pub tls_hostname: Option<String>,
    pub tls_ca: Option<String>,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub https_path: Option<String>,
    pub tsig: Option<TsigKey>,
    pub ixfr_serial: Option<u32>,
    pub list_servers: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            queries: Vec::new(),
            default_types: Vec::new(),
            qclass: RecordClass::IN,
            servers: Vec::new(),
            port: None,
            family: Family::Any,
            batch_file: None,
            base_args: Vec::new(),
            cmdline: String::new(),
            transport: None,
            timeout_secs: 5,
            tries: 3,
            recurse: true,
            aaflag: false,
            adflag: false,
            cdflag: false,
            raflag: false,
            tcflag: false,
            zflag: false,
            opcode: 0,
            qid: None,
            header_only: false,
            edns: true,
            bufsize: 1232,
            dnssec: false,
            ednsflags: 0,
            edns_options: Vec::new(),
            cookie: false,
            cookie_value: None,
            padding: 0,
            ignore_tc: false,
            trace: false,
            search: false,
            ndots: 1,
            domain: None,
            showsearch: false,
            nssearch: false,
            onesoa: false,
            fail: true,
            short: false,
            json: false,
            yaml: false,
            identify: false,
            qr: false,
            multiline: false,
            split: 0,
            ttlid: true,
            ttl_units: false,
            cl: true,
            crypto: true,
            rrcomments: true,
            unknownformat: false,
            show: Show::default(),
            color: ColorChoice::Auto,
            emoji: None,
            bind: None,
            tls_hostname: None,
            tls_ca: None,
            tls_cert: None,
            tls_key: None,
            https_path: None,
            tsig: None,
            ixfr_serial: None,
            list_servers: false,
        }
    }
}

impl Options {
    /// Network-level settings for the transport layer.
    pub fn net(&self) -> NetOpts {
        NetOpts {
            bind: self.bind,
            tls_hostname: self.tls_hostname.clone(),
            tls_ca: self.tls_ca.clone(),
            tls_cert: self.tls_cert.clone(),
            tls_key: self.tls_key.clone(),
            https_path: self.https_path.clone(),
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
    let v = val.ok_or_else(|| usage(format!("+{key} needs a value (+{key}=N)")))?;
    let parsed = if let Some(h) = v.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok().map(|n| n.to_string())
    } else {
        None
    };
    parsed
        .as_deref()
        .unwrap_or(v)
        .parse::<T>()
        .map_err(|_| usage(format!("invalid value '{v}' for +{key}")))
}

fn text(key: &str, val: Option<&str>) -> Result<String> {
    val.filter(|v| !v.is_empty())
        .map(String::from)
        .ok_or_else(|| usage(format!("+{key} needs a value (+{key}=VALUE)")))
}

fn set_transport(o: &mut Options, t: Transport, on: bool) {
    if on {
        o.transport = Some(t);
    } else if o.transport == Some(t) {
        o.transport = None;
    }
}

fn set_edns_option(o: &mut Options, code: u16, data: Option<Vec<u8>>) {
    o.edns_options.retain(|x| x.code != code);
    if let Some(data) = data {
        o.edns_options.push(EdnsOption { code, data });
    }
}

/// EDNS client subnet option payload (RFC 7871) for `addr[/len]`.
pub fn subnet_option(spec: &str) -> Result<Vec<u8>> {
    let (addr, len) = match spec.split_once('/') {
        Some((a, l)) => (
            a,
            Some(
                l.parse::<u8>()
                    .map_err(|_| usage("invalid +subnet prefix length"))?,
            ),
        ),
        None => (spec, None),
    };
    if addr == "0" {
        return Ok(vec![0, 0, 0, 0]);
    }
    let ip: IpAddr = addr.parse().map_err(|_| usage("invalid +subnet address"))?;
    let (family, octets, max, default): (u16, Vec<u8>, u8, u8) = match ip {
        IpAddr::V4(a) => (1, a.octets().to_vec(), 32, 24),
        IpAddr::V6(a) => (2, a.octets().to_vec(), 128, 56),
    };
    let len = len.unwrap_or(default);
    if len > max {
        return Err(usage("+subnet prefix length too large"));
    }
    let nbytes = usize::from(len).div_ceil(8);
    let mut addr_bytes = octets[..nbytes].to_vec();
    if len % 8 != 0 {
        if let Some(last) = addr_bytes.last_mut() {
            *last &= 0xFFu8 << (8 - len % 8);
        }
    }
    let mut out = family.to_be_bytes().to_vec();
    out.push(len);
    out.push(0);
    out.extend(addr_bytes);
    Ok(out)
}

const IGNORED: &[&str] = &[
    "besteffort",
    "defname",
    "idnin",
    "idnout",
    "keepopen",
    "mapped",
    "showbadcookie",
    "sigchase",
    "ednsnegotiation",
    "topdown",
    "trusted-key",
    "dscp",
];

fn apply_plus(o: &mut Options, tok: &str) -> Result<()> {
    let (key, val) = match tok.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (tok, None),
    };
    // `+nsid` / `+nssearch` merely start with "n"; everything else starting with "no" is a negation.
    let (on, key) = if key == "nsid" || key == "nssearch" {
        (true, key)
    } else {
        match key.strip_prefix("no") {
            Some(k) if !k.is_empty() => (false, k),
            _ => (true, key),
        }
    };
    match key {
        "short" => o.short = on,
        "json" => o.json = on,
        "yaml" => o.yaml = on,
        "trace" => o.trace = on,
        "tcp" | "vc" => set_transport(o, Transport::Tcp, on),
        "tls" | "dot" => set_transport(o, Transport::Tls, on),
        "https" | "doh" => {
            set_transport(o, Transport::Https, on);
            o.https_path = if on {
                val.filter(|v| !v.is_empty()).map(String::from)
            } else {
                None
            };
        }
        "ignore" => o.ignore_tc = on,
        "recurse" | "rd" | "rdflag" => o.recurse = on,
        "aaflag" | "aa" => o.aaflag = on,
        "adflag" | "ad" => o.adflag = on,
        "cdflag" | "cd" => o.cdflag = on,
        "raflag" => o.raflag = on,
        "tcflag" => o.tcflag = on,
        "zflag" => o.zflag = on,
        "header-only" => o.header_only = on,
        "opcode" => {
            let n: u8 = num(key, val)?;
            if n > 15 {
                return Err(usage("+opcode must be 0-15"));
            }
            o.opcode = n;
        }
        "qid" => o.qid = Some(num(key, val)?),
        "dnssec" => o.dnssec = on,
        "nsid" => set_edns_option(o, 3, on.then(Vec::new)),
        "expire" => set_edns_option(o, 9, on.then(Vec::new)),
        "keepalive" => set_edns_option(o, 11, on.then(Vec::new)),
        "subnet" => {
            if on {
                set_edns_option(o, 8, Some(subnet_option(&text(key, val)?)?));
            } else {
                set_edns_option(o, 8, None);
            }
        }
        "cookie" => {
            o.cookie = on;
            o.cookie_value = match (on, val) {
                (true, Some(v)) if !v.is_empty() => {
                    Some(hex_decode(v).ok_or_else(|| usage("+cookie value must be hex"))?)
                }
                _ => None,
            };
        }
        "ednsflags" => o.ednsflags = num::<u16>(key, val)? & 0x7FFF,
        "ednsopt" => {
            let spec = text(key, val)?;
            let (code, data) = spec.split_once(':').unwrap_or((spec.as_str(), ""));
            let code: u16 = code
                .parse()
                .map_err(|_| usage("+ednsopt code must be a number"))?;
            let data = hex_decode(data).ok_or_else(|| usage("+ednsopt value must be hex"))?;
            set_edns_option(o, code, on.then_some(data));
        }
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
        "padding" => {
            o.padding = if on {
                num(key, val.or(Some("128")))?
            } else {
                0
            }
        }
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
        "search" => o.search = on,
        "ndots" => o.ndots = num(key, val)?,
        "domain" => o.domain = on.then(|| text(key, val)).transpose()?,
        "showsearch" => {
            o.showsearch = on;
            if on {
                o.search = true;
            }
        }
        "nssearch" => o.nssearch = on,
        "onesoa" => o.onesoa = on,
        "fail" => o.fail = on,
        "identify" => o.identify = on,
        "qr" => o.qr = on,
        "multiline" => o.multiline = on,
        "split" => o.split = num(key, val)?,
        "ttlid" => o.ttlid = on,
        "ttlunits" => o.ttl_units = on,
        "cl" => o.cl = on,
        "crypto" => o.crypto = on,
        "rrcomments" => o.rrcomments = on,
        "unknownformat" => o.unknownformat = on,
        "tls-hostname" => o.tls_hostname = on.then(|| text(key, val)).transpose()?,
        "tls-ca" => o.tls_ca = on.then(|| text(key, val)).transpose()?,
        "tls-certfile" => o.tls_cert = on.then(|| text(key, val)).transpose()?,
        "tls-keyfile" => o.tls_key = on.then(|| text(key, val)).transpose()?,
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
        "color" | "colour" => {
            o.color = if on {
                ColorChoice::Always
            } else {
                ColorChoice::Never
            }
        }
        "emoji" => o.emoji = Some(on),
        k if IGNORED.contains(&k) => {}
        _ => return Err(usage(format!("Invalid option: +{tok}"))),
    }
    Ok(())
}

fn long_option(s: &str) -> Option<&'static str> {
    Some(match s {
        "--short" => "short",
        "--json" => "json",
        "--yaml" => "yaml",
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

fn parse_type_token(tok: &str, ixfr: &mut Option<u32>) -> Option<RecordType> {
    if let Some((t, n)) = tok.split_once('=') {
        if t.eq_ignore_ascii_case("ixfr") {
            *ixfr = Some(n.parse().ok()?);
            return Some(RecordType::IXFR);
        }
        return None;
    }
    RecordType::parse(tok)
}

/// Parse the arguments (without the program name).
pub fn parse(args: &[String]) -> Result<Action> {
    let mut o = Options {
        cmdline: args.join(" "),
        ..Default::default()
    };
    let mut positional: Vec<String> = Vec::new();
    let mut explicit_names: Vec<String> = Vec::new();
    let mut reverse: Vec<IpAddr> = Vec::new();
    let mut ixfr: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => return Ok(Action::Help),
            "-V" | "-v" | "--version" => return Ok(Action::Version),
            "--servers" => o.list_servers = true,
            "-4" => o.family = Family::V4,
            "-6" => o.family = Family::V6,
            "-r" | "-u" | "-i" | "-d" => {}
            s if s.starts_with('@') => o.servers.push(s.to_string()),
            s if s.starts_with('+') => apply_plus(&mut o, &s[1..])?,
            s if s.starts_with("--") => match long_option(s) {
                Some(k) => apply_plus(&mut o, k)?,
                None => return Err(usage(format!("Invalid option: {s}"))),
            },
            s if s.starts_with('-') && s.len() > 1 => {
                let flag = s.as_bytes()[1] as char;
                if !matches!(
                    flag,
                    't' | 'c' | 'p' | 'q' | 'x' | 'f' | 'b' | 'k' | 'y' | 'm'
                ) {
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
                        let t = parse_type_token(&value, &mut ixfr)
                            .ok_or_else(|| usage(format!("unknown type '{value}'")))?;
                        o.default_types.push(t);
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
                    'q' => explicit_names.push(value),
                    'x' => reverse.push(
                        value
                            .parse()
                            .map_err(|_| usage(format!("invalid IP address '{value}'")))?,
                    ),
                    'f' => o.batch_file = Some(value),
                    'b' => {
                        let host = value
                            .split('#')
                            .next()
                            .unwrap_or("")
                            .trim_matches(['[', ']']);
                        o.bind = Some(
                            host.parse()
                                .map_err(|_| usage(format!("invalid source address '{value}'")))?,
                        );
                    }
                    'k' => o.tsig = Some(TsigKey::from_file(&value)?),
                    'y' => o.tsig = Some(TsigKey::parse_arg(&value)?),
                    _ => {} // -m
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

    for n in explicit_names {
        o.queries.push(NameQuery {
            target: Target::Name(n),
            types: Vec::new(),
        });
    }
    for ip in reverse {
        o.queries.push(NameQuery {
            target: Target::Reverse(ip),
            types: Vec::new(),
        });
    }
    for tok in positional {
        if o.queries.is_empty() {
            o.queries.push(NameQuery {
                target: Target::Name(tok),
                types: Vec::new(),
            });
        } else if let Some(t) = parse_type_token(&tok, &mut ixfr) {
            if let Some(q) = o.queries.last_mut() {
                q.types.push(t);
            }
        } else if let Some(c) = RecordClass::parse(&tok) {
            o.qclass = c;
        } else if tok.contains('.') || tok == "." {
            o.queries.push(NameQuery {
                target: Target::Name(tok),
                types: Vec::new(),
            });
        } else {
            // o.queries.push(NameQuery {
            //     target: Target::Name(tok),
            //     types: Vec::new(),
            // });
            return Err(usage(format!("unknown type or class '{tok}'")));
        }
    }
    
    if o.queries.is_empty() {
        o.queries.push(NameQuery {
            target: Target::Root,
            types: Vec::new(),
        });
    }
    let default_types = o.default_types.clone();
    for q in &mut o.queries {
        if q.types.is_empty() {
            q.types = if !default_types.is_empty() {
                default_types.clone()
            } else {
                vec![match q.target {
                    Target::Reverse(_) => RecordType::PTR,
                    Target::Root => RecordType::NS,
                    Target::Name(_) => RecordType::A,
                }]
            };
        }
    }
    o.ixfr_serial = ixfr;
    if o.multiline && o.split == 0 {
        o.split = 56;
    }
    if o.dnssec || !o.edns_options.is_empty() || o.cookie || o.padding > 0 || o.ednsflags != 0 {
        o.edns = true; // all of these need an OPT record
    }
    if o.tls_cert.is_some() != o.tls_key.is_some() {
        return Err(usage(
            "+tls-certfile and +tls-keyfile must be used together",
        ));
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

    fn name(o: &Options, i: usize) -> String {
        match &o.queries[i].target {
            Target::Name(n) => n.clone(),
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn basic() {
        let o = p("@1.1.1.1 example.com MX +short");
        assert_eq!(o.servers, vec!["@1.1.1.1"]);
        assert_eq!(name(&o, 0), "example.com");
        assert_eq!(o.queries[0].types, vec![RecordType::MX]);
        assert!(o.short);
    }

    #[test]
    fn defaults() {
        assert_eq!(p("example.com").queries[0].types, vec![RecordType::A]);
        let root = p("");
        assert_eq!(root.queries[0].target, Target::Root);
        assert_eq!(root.queries[0].types, vec![RecordType::NS]);
        let o = p("-x 8.8.4.4");
        assert_eq!(o.queries[0].types, vec![RecordType::PTR]);
        assert!(matches!(o.queries[0].target, Target::Reverse(_)));
    }

    #[test]
    fn multiple_names_types_and_class() {
        let o = p("example.com A AAAA TXT example.net MX CH");
        assert_eq!(o.queries.len(), 2);
        assert_eq!(o.queries[0].types.len(), 3);
        assert_eq!(o.queries[1].types, vec![RecordType::MX]);
        assert_eq!(o.qclass, RecordClass::CH);
        let o = p("-t MX a.example b.example");
        assert!(o.queries.iter().all(|q| q.types == vec![RecordType::MX]));
    }

    #[test]
    fn negation_and_values() {
        let o = p("example.com +norecurse +time=2 +tries=1 +bufsize=4096 +noall +answer");
        assert!(!o.recurse);
        assert_eq!((o.timeout_secs, o.tries, o.bufsize), (2, 1, 4096));
        assert!(o.show.answer && !o.show.stats && !o.show.comments);
    }

    #[test]
    fn nsid_and_nssearch_are_not_negations() {
        let o = p("example.com +nsid +nssearch");
        assert!(o.edns_options.iter().any(|x| x.code == 3));
        assert!(o.nssearch);
        let o = p("example.com +nsid +nonsid");
        assert!(o.edns_options.is_empty());
    }

    #[test]
    fn transports() {
        assert_eq!(p("example.com +tls").transport, Some(Transport::Tls));
        assert_eq!(p("example.com +tcp +notcp").transport, None);
        let o = p("example.com +https=/x");
        assert_eq!(o.transport, Some(Transport::Https));
        assert_eq!(o.https_path.as_deref(), Some("/x"));
    }

    #[test]
    fn edns_extras() {
        let o = p("example.com +subnet=192.0.2.77/24 +cookie +padding=64 +ednsopt=65001:abcd +ednsflags=0x10");
        let sub = o.edns_options.iter().find(|x| x.code == 8).unwrap();
        assert_eq!(sub.data, vec![0, 1, 24, 0, 192, 0, 2]);
        assert!(o.cookie && o.padding == 64 && o.edns);
        assert_eq!(
            o.edns_options
                .iter()
                .find(|x| x.code == 65001)
                .unwrap()
                .data,
            vec![0xAB, 0xCD]
        );
        assert_eq!(o.ednsflags, 0x10);
        assert_eq!(subnet_option("2001:db8::/33").unwrap().len(), 4 + 5);
        assert!(subnet_option("1.2.3.4/40").is_err());
    }

    #[test]
    fn attached_flag_values() {
        let o = p("-tMX -p5353 example.com");
        assert_eq!(o.default_types, vec![RecordType::MX]);
        assert_eq!(o.port, Some(5353));
    }

    #[test]
    fn ixfr_and_axfr() {
        let o = p("example.com IXFR=2024010101");
        assert_eq!(o.queries[0].types, vec![RecordType::IXFR]);
        assert_eq!(o.ixfr_serial, Some(2024010101));
        assert_eq!(
            p("example.com AXFR").queries[0].types,
            vec![RecordType::AXFR]
        );
    }

    #[test]
    fn multiline_implies_split() {
        assert_eq!(p("example.com +multiline").split, 56);
        assert_eq!(p("example.com +multiline +split=20").split, 20);
    }

    #[test]
    fn tsig_and_bind() {
        let o = p("example.com -y hmac-sha256:k:c2VjcmV0 -b 127.0.0.1#0");
        assert!(o.tsig.is_some());
        assert_eq!(o.bind, Some("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn dnssec_forces_edns() {
        assert!(p("example.com +noedns +dnssec").edns);
    }

    #[test]
    fn errors() {
        for bad in [
            "example.com +bogus",
            "example.com -z",
            "example.com +time=0",
            "-x nope",
            "example.com +subnet=nonsense",
            "example.com +cookie=zz",
            "example.com +tls-certfile=a.pem",
            "example.com -y md5:k:c2VjcmV0",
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
