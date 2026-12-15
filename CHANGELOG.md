# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/).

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