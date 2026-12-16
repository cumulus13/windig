# windig usage reference

```text
windig [@server ...] [name] [type ...] [class] [-4|-6] [-p port] [-t type] [-c class] [-q name] [-x addr] [-f file] [+option ...]
```

Arguments may appear in any order. Anything starting with `@` is a server, anything starting with `+` is a query
option, and the first remaining word is the name. Words after the name are interpreted as record types (`A`, `MX`,
`TYPE65280`, ...) or a class (`IN`, `CH`, `HS`).

## 1. Names

* Trailing dot optional: `example.com` ≡ `example.com.`
* No name at all queries the root (`. NS`) like dig.
* Unicode names are converted with punycode: `windig bücher.example` → `xn--bcher-kva.example.`
* Escapes: `\.` (a literal dot inside a label), `\DDD` (decimal byte).
* `-x 192.0.2.1` / `-x 2001:db8::1` builds the `in-addr.arpa.` / `ip6.arpa.` name and defaults to type `PTR`.

## 2. Record types

`A AAAA NS CNAME SOA PTR HINFO MX TXT SPF SRV NAPTR DNAME DS CDS DNSKEY CDNSKEY RRSIG NSEC NSEC3 NSEC3PARAM SSHFP TLSA
SVCB HTTPS CAA ANY` and the generic `TYPE<number>`. Unknown types are shown in RFC 3597 form (`\# <len> <hex>`).
Several types may be given: `windig example.com A AAAA MX`.

Default type: `A` (`NS` for the root, `PTR` for `-x`).

## 3. Servers (`@server`)

| Form | Meaning |
|------|---------|
| *(none)* | System DNS servers (Windows: adapters that are up, those with a default gateway first; Linux/macOS: `/etc/resolv.conf`). Falls back to 1.1.1.1 / 8.8.8.8 with a warning if none are found. The next server is tried when one fails. |
| `@192.0.2.53`, `@2001:db8::53` | IP address |
| `@192.0.2.53#5353`, `@[2001:db8::53]:5353` | explicit port (also `-p`) |
| `@dns.example.net` | host name, resolved with the OS resolver (`-4`/`-6` select the family) |
| `@tls://1.1.1.1`, `@tls://dns.example.net` | DNS-over-TLS (implies `+tls`) |
| `@https://dns.google/dns-query` | DNS-over-HTTPS (implies `+https`) |
| `@tcp://…`, `@udp://…` | force plain TCP / UDP |
| `@cloudflare` `@google` `@quad9` `@adguard` | presets (IP plus the correct TLS name) |

Giving **several** `@server`s sends the query to all of them **in parallel** and prints each answer in order.
A failing server prints an error line to stderr and does not hide the others.

## 4. Options

Boolean options can be negated with a `no` prefix: `+norecurse`, `+nocolor`, …

### Transport and protocol

| Option | Default | Description |
|--------|---------|-------------|
| `+tcp` / `+vc` | off | Use TCP |
| `+tls` / `+dot` | off | DNS-over-TLS (port 853, ALPN `dot`) |
| `+https` / `+doh` | off | DNS-over-HTTPS (port 443, HTTP/1.1 POST, `application/dns-message`) |
| `+ignore` | off | Do not retry over TCP when a UDP response is truncated |
| `+time=N` | 5 | Seconds to wait per attempt |
| `+tries=N` | 3 | Attempts per server (`+retry=N` = N+1 tries) |
| `+recurse` / `+rd` | on | Recursion Desired bit |
| `+adflag` / `+cdflag` | off | Set the AD / CD bit in the query |
| `+edns[=0]` | on | Send an EDNS(0) OPT record; the resolver retries without it if the server answers FORMERR / NOTIMP / BADVERS |
| `+bufsize=N` | 1232 | Advertised UDP payload size (minimum 512) |
| `+dnssec` | off | Set the DO bit (implies `+edns`) |
| `+nsid` | off | Ask the server to identify itself (implies `+edns`) |
| `+trace` | off | Iterate from the root servers (see below) |

### Header, EDNS and security options

| Option | Description |
|--------|-------------|
| `+aaflag` `+raflag` `+tcflag` `+zflag` `+adflag` `+cdflag` `+rdflag` | Set the corresponding header bit in the query |
| `+opcode=N`, `+qid=N` | Opcode (0-15) / fixed message ID |
| `+header-only` | Send a query without a question section |
| `+ednsflags=N` | Extra EDNS flag bits (decimal or `0x..`) |
| `+ednsopt=CODE[:HEX]` | Arbitrary EDNS option |
| `+subnet=ADDR[/LEN]` | EDNS client subnet (RFC 7871); `+subnet=0` = "do not use my address" |
| `+cookie[=HEX]` | DNS cookie (RFC 7873); a BADCOOKIE answer is retried automatically with the server cookie |
| `+padding=N` | Pad the query to a multiple of N bytes (RFC 7830; default block 128) |
| `+expire`, `+keepalive` | EDNS EXPIRE / TCP-KEEPALIVE options |
| `-y [hmac:]name:secret`, `-k FILE` | Sign the query with TSIG (hmac-sha1/256/384/512, default sha256); BIND key file format for `-k`. Responses are not verified. |
| `-b ADDR` | Source address for UDP, TCP, TLS and DoH |
| `+tls-hostname=NAME` | Name to validate the certificate against (and DoH `Host`) |
| `+tls-ca=FILE` | Trust only the CA certificates in this PEM file (default: bundled Mozilla roots) |
| `+tls-certfile=FILE` `+tls-keyfile=FILE` | Client certificate for mutual TLS |
| `+https=/path` | DoH request path (default `/dns-query`) |

### Name search and zone transfers

| Option | Description |
|--------|-------------|
| `+search`, `+ndots=N`, `+domain=NAME`, `+showsearch` | Apply the system search list (Windows: DNS suffixes of active adapters; Unix: `search`/`domain`); NXDOMAIN moves on to the next candidate, `+showsearch` prints every attempt |
| `+nssearch` | Find the zone, then ask **every** authoritative server for its SOA serial and latency |
| `AXFR`, `IXFR=<serial>` | Zone transfer over TCP (or TLS with `+tls`); records of all messages are merged into one answer section |
| `+onesoa` | AXFR: print the SOA only once |

### Output

| Option | Default | Description |
|--------|---------|-------------|
| `+short` | off | Only the RDATA of the answer section, one per line (dig compatible); with `+identify` appends the server and time |
| `+json` / `+yaml` | off | One JSON document (array when several results) / the same structure as YAML |
| `+multiline` | off | dig style expanded SOA and wrapped keys/signatures (implies `+split=56`) |
| `+split=N` | 0 | Split long base64/hex fields into N-character chunks |
| `+qr` | off | Show the query that was sent |
| `+cl` `+ttlid` `+rrcomments` | on | Show the class / TTL columns / per-record comments |
| `+crypto` | on | `+nocrypto` hides keys, signatures and digests |
| `+unknownformat` | off | RFC 3597 `\\# len hex` for every record |
| `+fail` | on | Stop at SERVFAIL; `+nofail` tries the next server |
| `+cmd` | off | Print the `; <<>> windig … <<>> args` line |
| `+comments` | on | Headers, flags, OPT section, NOTES |
| `+question` `+answer` `+authority` `+additional` | on | Individual sections |
| `+stats` | on | Query time, server, time, message size |
| `+all` / `+noall` | – | Switch every section on / off (`+cmd` unchanged); options apply in order: `+noall +answer` |
| `+ttlunits` | off | TTLs as `1h30m` instead of seconds |
| `+color` / `+nocolor` | auto | Force / disable ANSI colors |
| `+emoji` / `+noemoji` | auto | Force / disable emoji |

Long aliases: `--short --json --trace --tcp --tls --https --dnssec --color --no-color --emoji --no-emoji`.

### Colors and emoji: when are they on?

* Colors are on when stdout is a terminal that supports ANSI (Windows Terminal, modern conhost, PowerShell 5.1+,
  every Unix terminal), unless `NO_COLOR` is set or `TERM=dumb`. `CLICOLOR_FORCE=1` or `+color` force them.
* Emoji follow the color setting. Set `WINDIG_NO_EMOJI=1` (or use `+noemoji`) if your console font lacks them.
* On Windows the console output code page is switched to UTF-8 so emoji render in `cmd.exe` as well.

## 5. Reading the default output

```text
;; 🔎 Query:            what was asked, over which transport, to whom
;; 📨 ->>HEADER<<-      opcode, status (colored badge), message id
;; 🚩 flags:            qr aa tc rd ra z ad cd + section counters
;; 🧩 OPT PSEUDOSECTION EDNS version/flags/UDP size, NSID, Extended DNS Errors
;; ❓ QUESTION / ✅ ANSWER / 🏛️ AUTHORITY / ➕ ADDITIONAL  record tables
;; 💡 NOTES:            plain-language findings
;; ⏱️ Query time … 📏 MSG SIZE
```

Record rows are `name  ttl  class  type  data` with aligned columns. Some records get a dim annotation, for example
`; KSK, key id = 20326, RSASHA256` for DNSKEY, `; valid, expires in 12d3h, ECDSAP256SHA256` for RRSIG or
`; negative-cache TTL 5m` for SOA.

NOTES can report: NXDOMAIN with negative cache time, NODATA, SERVFAIL/REFUSED hints, CNAME chain
(`a.example → b.example → c.example`), record count and lowest TTL, DNSSEC authenticated data (AD), authoritative
answers, missing recursion, automatic TCP fallback, EDNS fallback and partially decoded truncated messages.

Status badges: `NOERROR ✅`, `NXDOMAIN ❌`, `SERVFAIL 💥`, `REFUSED 🚫`, others `⚠️`.

## 6. `+trace`

`windig +trace www.example.org` starts with a priming query for the root NS set, then follows the referrals down to
the authoritative server, printing each step (*Step N: delegation for org.*, *answer*, …) together with the
responding server and latency. Queries are sent without the RD bit. CNAMEs encountered along the way restart the
walk for the alias target (max 8 aliases, 30 steps). IPv4 glue is preferred unless `-6` is given; name servers
without glue are resolved through the operating system.

## 7. JSON output

```json
{
  "query":  { "name": "example.com.", "type": "A", "class": "IN" },
  "server": { "address": "1.1.1.1", "port": 53, "host": "1.1.1.1", "transport": "UDP" },
  "status": "NOERROR", "rcode": 0, "id": 40705, "opcode": "QUERY",
  "flags":  { "qr": true, "aa": false, "tc": false, "rd": true, "ra": true, "ad": false, "cd": false },
  "question":   [ { "name": "example.com.", "type": "A", "class": "IN" } ],
  "answer":     [ { "name": "example.com.", "type": "A", "class": "IN", "ttl": 300, "data": "93.184.216.34" } ],
  "authority":  [], "additional": [],
  "edns": { "version": 0, "udp_size": 1232, "dnssec_ok": false, "nsid": null, "extended_errors": [] },
  "stats": { "query_time_ms": 12.41, "msg_size": 56, "query_size": 40,
             "when_utc": "Tue Dec 15 14:03:22 UTC 2026", "tcp_fallback": false, "attempts": 1 }
}
```

`data` uses the standard presentation format. With `+trace --json` every step is one element of the array.

## 8. Batch mode

`windig +short -f hosts.txt` reads one query per line using exactly the command-line syntax. Options given on the
command line apply to every line; empty lines and lines starting with `#` or `;` are ignored.

```text
# hosts.txt
example.com A
example.org MX
-x 9.9.9.9
```

## 9. Exit codes

| Code | Meaning |
|------|---------|
| 0 | A response was received (even NXDOMAIN, SERVFAIL, …) – check the status or use `+short`/`+json` to script |
| 1 | Usage error or invalid name/server |
| 9 | No server replied (timeout, refused, network error) |
| 10 | Internal error |

## 10. Recipes

```text
windig @1.1.1.1 version.bind CH TXT +nocomments       # server identity (if the server allows it)
windig example.com NS +short @a.gtld-servers.net      # ask a TLD server directly
windig example.com DNSKEY +dnssec +ttlunits           # inspect the zone keys
windig example.com +norecurse @ns1.example.com       # authoritative check without recursion
windig _sip._tcp.example.com SRV
windig example.com HTTPS                              # SVCB/HTTPS parameters (alpn, ipv4hint, ech, …)
windig blocked.example @9.9.9.9                       # EDE 15 (Blocked) is shown in the OPT section
windig example.com A +tls @tls://dns.quad9.net +stats
windig example.com +json | jq -r '.answer[].data'
```

## 11. Which DNS servers does windig use? (`--servers`)

```text
> windig --servers
🖧 System DNS configuration
  1. 192.168.1.1        adapter 'Wi-Fi' [default route]
  2. 1.1.1.1            GetNetworkParams [default route]
  search list: home.lan
  ignored:
    fec0:0:0:ffff::1 (adapter 'Ethernet', adapter down)
```

Adapters that are up and have a default route come first; adapters that are down are used only when nothing else exists;
IPv6 site-local placeholders (`fec0:0:0:ffff::*`) are dropped. If nothing is found, windig warns and falls back to
1.1.1.1 / 8.8.8.8. Please include the output of `windig --servers` in bug reports.

## 12. Troubleshooting

| Symptom | Fix |
|---------|-----|
| `connection timed out; no servers could be reached` | Firewall / VPN blocks UDP 53; try `+tcp`, `+tls` or `+https`, or another server |
| `communications error to X#53: connection refused` | Nothing listens on that address/port (UDP is reported via ICMP); for `127.0.0.1` start your local resolver or pick another server |
| Garbled emoji in an old console | `+noemoji`, or use Windows Terminal |
| `TLS error: …certificate…` | The server name must match its certificate: use `@tls://dns.example.net` rather than an IP for private resolvers |
| Colors missing in a pipe | Intended; use `+color` or `CLICOLOR_FORCE=1` |

## 👤 Author
        
[Hadi Cahyadi](mailto:cumulus13@gmail.com)
    

[![Buy Me a Coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/cumulus13)

[![Donate via Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/cumulus13)
 
[Support me on Patreon](https://www.patreon.com/cumulus13)
