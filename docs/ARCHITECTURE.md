# Architecture

`windig` is a library crate (`src/lib.rs`) with a very thin binary (`src/main.rs`). Everything that talks DNS is
dependency-light and independent of the presentation layer, so it can be reused or tested in isolation.

```text
main.rs ─▶ cli::parse ─▶ app::execute ─▶ query::resolve ─▶ transport::exchange ─▶ network
                              │                 │
                              │                 └─▶ message (encode/decode) ─▶ rdata ─▶ name
                              ├─▶ trace::run     (iterative resolution, uses query::resolve)
                              └─▶ output::Renderer (text / short / JSON) ─▶ style
```

| Module | Responsibility |
|--------|----------------|
| `name` | Domain names: presentation parsing with escapes and IDNA (punycode), wire encode/decode with compression-pointer protection (jump limit, 255-byte limit), reverse names |
| `types` | Record type / class registries, rcode, opcode, EDE and DNSSEC algorithm names |
| `rdata` | Bounded `Reader`, typed RDATA enum, parsing for ~25 types, presentation formatting, annotations (key tags, RRSIG validity) |
| `message` | Header/question/record/EDNS structures, `Message::from_wire` (tolerates truncated TC messages), `build_query` |
| `transport` | UDP (ID/QR validation, Windows ICMP reset handling), TCP, DoT (rustls + webpki-roots), DoH (HTTP/1.1 over rustls, chunked decoding) |
| `servers` | `@server` grammar, presets, system resolver discovery (IP Helper API on Windows, `resolv.conf` elsewhere), root hints |
| `query` | Retry loop, TCP fallback on TC, EDNS fallback on FORMERR/NOTIMP/BADVERS, response validation |
| `trace` | Root priming, referral following, glue handling, CNAME restarts |
| `cli` | dig-style argument parser producing `Options` |
| `output` / `style` | Colored dig-like view, NOTES generation, `+short`, JSON; zero-dependency ANSI helper |
| `tsig` | TSIG request signing (HMAC via `ring`) |
| `winnet` | Windows only: `GetAdaptersAddresses` / `GetNetworkParams` discovery of DNS servers and suffixes |
| `platform` | Windows: enable virtual terminal processing and UTF-8 code page |
| `app` | Orchestration: style detection, parallel multi-server queries, batch mode, exit codes |

## Design decisions

* **Own wire codec instead of a DNS framework.** dig prints details (flags, raw TTLs, EDNS options, unknown types)
  that high-level resolvers hide. A ~700-line codec gives total control, a tiny dependency tree and fast builds.
* **Never panic on network data.** Every read is bounds-checked, name decoding limits jumps, RDATA that fails to
  parse degrades to the RFC 3597 representation, and a fuzz-style test mutates a valid response byte by byte.
* **Blocking I/O with `std::thread::scope`.** A CLI does not need an async runtime; parallel multi-server queries use
  scoped threads. This keeps startup instant and the binary small (≈1.9 MB stripped with LTO).
* **`ring` crypto provider.** Builds on Windows with only the MSVC toolchain (no NASM/CMake). Trust anchors come
  from `webpki-roots`, so behavior is identical on every OS.
* **Plain output when piped.** Color/emoji are decided once in `app::make_style`; renderers only see a `Style`.
* **Exit code 0 for any received answer**, like dig; use `+json`/`+short` to script on status.

## Testing

`cargo test` runs unit tests in every module (codec round trips, compression, malformed input, resolver parsing,
CLI grammar, HTTP framing) and black-box tests of the binary (`tests/cli.rs`). Nothing requires network access.
CI additionally builds on Windows, Linux and macOS (arm64 and Intel).

## Extending

* **New record type** – add a constant in `types::record_types!`, a variant plus parse/format arms in `rdata`.
* **New output flag** – add a field to `cli::Options`, handle it in `apply_plus`, consume it in `output`.
* **New transport** – add a `Transport` variant and an arm in `transport::exchange`.

## 👤 Author
        
[Hadi Cahyadi](mailto:cumulus13@gmail.com)
    

[![Buy Me a Coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/cumulus13)

[![Donate via Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/cumulus13)
 
[Support me on Patreon](https://www.patreon.com/cumulus13)
