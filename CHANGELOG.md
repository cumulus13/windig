# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/).

## [0.1.5] - 2026-12-15

### Fixed
- **Windows: system DNS servers were not detected** (fell back to 1.1.1.1/8.8.8.8). Detection is rewritten on top of
  `GetAdaptersAddresses` + `GetNetworkParams` (every adapter, gateway-aware, DNS suffix list, error reporting).
  New `windig --servers` shows exactly what was found, what was ignored and why.
- Error messages now follow dig: `;; communications error to 127.0.0.1#53: connection refused`, followed by
  `;; no servers could be reached` and a hint when a local resolver is not running.
- Fixed `+nonsid`; several names on one command line (`windig a.com MX b.com A`) now work.

### Added
- Zone transfers: `AXFR`, `IXFR=<serial>` (TCP or `+tls`), `+onesoa`.
- TSIG request signing: `-y [hmac:]name:key`, `-k keyfile` (sha1/256/384/512).
- Header: `+aaflag +raflag +tcflag +zflag +opcode=N +qid=N +header-only`.
- EDNS: `+subnet`, `+cookie[=hex]` (with BADCOOKIE retry), `+padding=N`, `+expire`, `+keepalive`, `+ednsopt`, `+ednsflags`;
  all options in responses are decoded in the OPT section.
- Search: `+search +ndots +domain +showsearch`, `+nssearch` (SOA from every authoritative server).
- TLS: `+tls-hostname +tls-ca=FILE +tls-certfile +tls-keyfile`, `+https=/path`, `-b` source address (UDP, TCP, TLS, DoH).
- Output: `+multiline`, `+split=N`, `+rrcomments`, `+ttlid`, `+cl`, `+crypto`, `+unknownformat`, `+identify`, `+qr`, `+yaml`,
  `+fail`; accepted-and-ignored compatibility options (`+besteffort +idnin +idnout +mapped ...`).

## [0.1.0] - 2026-12-15

### Added
- dig-compatible CLI: `@server`, `name`, `type`, `class`, `-4/-6`, `-p`, `-t`, `-c`, `-q`, `-x`, `-f` and `+options`.
- Transports: UDP (with automatic TCP fallback on truncation), TCP, DNS-over-TLS, DNS-over-HTTPS.
- Pure-Rust DNS wire codec with compression-pointer loop protection, tolerant of truncated responses.
- Typed rendering of A, AAAA, NS, CNAME, DNAME, PTR, MX, TXT/SPF, HINFO, SOA, SRV, NAPTR, CAA, DS/CDS,
  DNSKEY/CDNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, SSHFP, TLSA, SVCB/HTTPS and RFC 3597 unknown types.
- DNSSEC helpers: `+dnssec`, key tags, KSK/ZSK hints, RRSIG validity window.
- EDNS(0): `+bufsize`, `+nsid`, Extended DNS Errors (RFC 8914) decoding.
- `+trace` iterative resolution from the root servers, including CNAME restarts.
- Colored output with emoji, `+short`, `+json`, `+ttlunits`, per-section toggles, NOTES with diagnostics.
- Windows: system DNS discovery via the IP Helper API, ANSI/UTF-8 console setup, ICMP-unreachable handling.
- Multiple `@server`s are queried in parallel; presets `@cloudflare @google @quad9 @adguard`.
- Batch mode (`-f file`), IDN (punycode) support, GitHub Actions CI and release workflows.

## 👤 Author
        
[Hadi Cahyadi](mailto:cumulus13@gmail.com)
    

[![Buy Me a Coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/cumulus13)

[![Donate via Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/cumulus13)
 
[Support me on Patreon](https://www.patreon.com/cumulus13)
