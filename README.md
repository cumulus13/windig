# windig 🔎

[![CI](https://github.com/cumulus13/windig/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/cumulus13/windig/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/windig.svg)](https://crates.io/crates/windig)
[![docs.rs](https://img.shields.io/docsrs/windig)](https://docs.rs/windig)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A modern, colorful and complete `dig` for Windows** (Linux and macOS work too).
Windows ships `nslookup` but no `dig`; `windig` fills that gap with a single static `.exe`,
the familiar `dig` syntax, and a lot more detail in the output.

- 🪟 **Windows first** – discovers the real system DNS servers through the IP Helper API (`windig --servers` shows what it found), enables ANSI colors and UTF-8 in
  `cmd.exe` / PowerShell / Windows Terminal, copes with Windows' ICMP-unreachable quirk on UDP.
- 🎨 **Beautiful output** – colored record table, emoji section headers, status badges, human readable TTLs,
  and a *NOTES* block that explains what happened (NXDOMAIN cache time, NODATA, CNAME chain, AD flag, TCP fallback, ...).
- 📡 **Every transport** – UDP, TCP, **DNS-over-TLS** (`+tls`) and **DNS-over-HTTPS** (`+https`); UDP automatically
  falls back to TCP when the answer is truncated.
- 🔐 **DNSSEC aware** – `+dnssec`, DS / DNSKEY / RRSIG / NSEC / NSEC3 rendering, key tags, KSK/ZSK hints and
  signature validity ("expires in 12d").
- 🧭 **`+trace`** – iterative resolution from the root servers with a step-by-step view of every delegation.
- 🧩 **EDNS(0)** – `+nsid`, `+subnet`, `+cookie`, `+padding`, `+ednsopt`, Extended DNS Errors (RFC 8914) decoded to names.
- 📦 **Zone transfers & TSIG** – `AXFR`, `IXFR=<serial>`, `-y hmac:name:key`.
- 🤖 **Script friendly** – `+short`, `+json`, stable exit codes, `NO_COLOR` support, no output decoration when piped.
- 🛡️ **Robust** – hand-written wire codec that never panics on hostile input (fuzz-style tests), bounded compression
  pointer following, retries, EDNS fallback for old servers, parallel multi-server queries.
- 🌍 **IDN** – `windig münchen.de` just works (converted to punycode).

## Install

```powershell
# from crates.io
cargo install windig

# or download windig-vX.Y.Z-x86_64-pc-windows-msvc.zip from the GitHub releases page,
# unzip it and put windig.exe somewhere on your PATH
```

Prefer typing `dig`? Create an alias:

```powershell
# PowerShell profile
Set-Alias dig windig
# cmd.exe
doskey dig=windig $*
```

Pre-built binaries (with SHA-256 checksums) are published for Windows x64, Linux x64 (glibc and musl) and arm64,
and macOS arm64 and x64.

## Quick start

```text
windig example.com                       # A record via the system resolver
windig example.com MX TXT                # several types in one go
windig @1.1.1.1 example.com AAAA +short  # only the answer data
windig @cloudflare +tls example.com      # DNS-over-TLS using a built-in preset
windig @https://dns.google/dns-query example.com +https
windig -x 8.8.8.8                        # reverse lookup
windig example.com +dnssec               # include RRSIG records and show their validity
windig +trace www.example.org            # walk the delegation chain from the root
windig @8.8.8.8 @1.1.1.1 example.com     # query both resolvers in parallel
windig example.com +json | jq .answer
windig -f queries.txt +short             # batch mode
windig @ns1.example.com example.com AXFR -y hmac-sha256:key:c2VjcmV0
windig +nssearch example.com             # SOA serial from every authoritative server
windig example.com +subnet=203.0.113.0/24 +cookie +multiline
windig --servers                         # what DNS servers does windig see on this machine?
```

### What the output looks like

```text
;; 🔎 Query: example.com. IN MX via UDP → 1.1.1.1#53(1.1.1.1)
;; 📨 ->>HEADER<<- opcode: QUERY, status: NOERROR ✅, id: 40705
;; 🚩 flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; 🧩 OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232

;; ❓ QUESTION SECTION:
;example.com.                   IN MX

;; ✅ ANSWER SECTION:
example.com. 3600 IN MX 10 mail.example.com.

;; 💡 NOTES:
; 1 answer record(s), lowest TTL 1h.

;; ⏱️ Query time: 12 msec 🚀
;; 🖧 SERVER: 1.1.1.1#53(1.1.1.1) (UDP)
;; 🕒 WHEN: Tue Dec 15 14:03:22 UTC 2026
;; 📏 MSG SIZE  sent: 40  rcvd: 74
```

In a terminal this is fully colored (names cyan, addresses green, MX yellow, NS blue, TXT cyan, DNSSEC records magenta, ...).
Colors and emoji switch off automatically when the output is piped.

## Documentation

| Document | Contents |
|----------|----------|
| [docs/USAGE.md](docs/USAGE.md) | Complete reference: syntax, every option, server specifications, transports, output sections, JSON schema, exit codes, recipes |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Module layout, query pipeline, design decisions, how to extend |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [docs.rs/windig](https://docs.rs/windig) | API documentation of the library crate |

`windig --help` prints a condensed reference.

## Differences from ISC `dig`

`windig` follows dig's command line (`@server`, several names/types, `+options`, `-x -f -p -b -k -y -4 -6`) and exit
codes, but is not a byte-for-byte clone:

- The default view is redesigned (colors, emoji, NOTES); `+short` output matches dig's.
- Supported dig features include: AXFR/IXFR, TSIG signing, `+trace`, `+nssearch`, `+search`, `+multiline`, `+split`,
  `+subnet`, `+cookie`, `+padding`, `+qr`, `+yaml`, DoT/DoH with CA/client-certificate options and many more
  (see [docs/USAGE.md](docs/USAGE.md) for the complete table).
- Not implemented: TSIG *verification* of responses, `-k` key files in the legacy `.private` format, HMAC-MD5 and
  HMAC-SHA224, `+http-plain`/`+https-get`, `+sigchase`, `+dscp`, local time zones (output is UTC).
- Accepted and ignored for script compatibility: `+besteffort +defname +idnin +idnout +keepopen +mapped +showbadcookie
  +sigchase +ednsnegotiation`.
- Extras: `+json`, presets, parallel multi-server queries, EDE decoding, IDN input, `--servers` diagnostics.
- Certificates are **always** validated for DoT/DoH (dig does so only with `+tls-ca`); use `+tls-ca=FILE` for private CAs.

## Using it as a library

The crate also exposes its DNS codec and query engine (`cargo run --example lookup -- example.com 1.1.1.1`):

```rust
use windig::name::Name;
use windig::servers::Upstream;
use windig::types::RecordType;
use windig::{cli, query};

fn main() -> windig::error::Result<()> {
    let mut args = std::env::args().skip(1);
    let host = args.next().unwrap_or_else(|| "example.com".into());
    let server = args.next().unwrap_or_else(|| "1.1.1.1".into());

    let opts = match cli::parse(std::slice::from_ref(&host))? {
        cli::Action::Run(o) => *o,
        _ => unreachable!(),
    };
    let upstream = Upstream::from_ip(server.parse().expect("server must be an IP address"));
    let out = query::resolve(&opts, &upstream, &Name::parse(&host)?, RecordType::A, true)?;
    for r in &out.response.answers {
        println!("{} {} {}", r.name, r.rtype, r.rdata.to_text());
    }
    Ok(())
}
```

## Building from source

```text
git clone https://github.com/cumulus13/windig
cd windig
cargo build --release          # target/release/windig(.exe)
cargo test                     # unit + CLI tests (no network needed)
cargo clippy --all-targets -- -D warnings
```

Requirements: a current stable Rust toolchain. On Windows the MSVC toolchain (Visual Studio Build Tools) is needed
to build the `ring` crypto dependency; nothing else (no NASM, no CMake).

## Releasing (maintainers)

1. Update `version` in `Cargo.toml` and `CHANGELOG.md`; commit `Cargo.lock`.
2. Add the repository secret `CARGO_REGISTRY_TOKEN` (crates.io → Account Settings → API Tokens).
3. `git tag v0.1.0 && git push origin v0.1.0`.

The *Release* workflow verifies that the tag matches `Cargo.toml`, builds and tests all targets, creates the GitHub
release with archives plus `SHA256SUMS.txt`, and finally runs `cargo publish`. Tags containing a `-` (for example
`v0.2.0-rc.1`) create a pre-release and skip crates.io.

CI runs on pushes and pull requests to `master`. Note on macOS runners: `macos-13` was retired on 2025-12-04;
`macos-latest` is Apple Silicon (arm64) and the Intel runner is `macos-15-intel`, so both architectures are covered.

## Security

`windig` parses untrusted network data. The decoder is memory-safe Rust, bounds-checked, and limits compression
pointer jumps and name lengths. DoT/DoH validate certificates against the bundled Mozilla root store
(`webpki-roots`). Report vulnerabilities privately through GitHub Security Advisories.

## License

[MIT](LICENSE) © Hadi Cahyadi

## 👤 Author
        
[Hadi Cahyadi](mailto:cumulus13@gmail.com)
    

[![Buy Me a Coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/cumulus13)

[![Donate via Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/cumulus13)
 
[Support me on Patreon](https://www.patreon.com/cumulus13)
