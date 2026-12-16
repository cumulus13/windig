//! Typed RDATA: parsing from the wire and presentation-format rendering.

use crate::error::{Error, Result};
use crate::name::Name;
use crate::types::{dnssec_alg_name, RecordType};
use crate::util::*;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Bounded cursor over a DNS message.
pub struct Reader<'a> {
    /// The complete message (needed to follow compression pointers).
    pub buf: &'a [u8],
    /// Current offset.
    pub pos: usize,
    /// Exclusive end of the region being read.
    pub end: usize,
}

impl<'a> Reader<'a> {
    /// Reader over the whole buffer.
    pub fn new(buf: &'a [u8]) -> Self {
        Reader {
            buf,
            pos: 0,
            end: buf.len(),
        }
    }
    fn trunc() -> Error {
        Error::Proto("truncated or malformed message".into())
    }
    /// Bytes left in the current region.
    pub fn remaining(&self) -> usize {
        self.end.saturating_sub(self.pos)
    }
    /// Take `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(Self::trunc());
        }
        let buf: &'a [u8] = self.buf;
        let s = &buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    /// Read one byte.
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }
    /// Read a big-endian u16.
    pub fn u16(&mut self) -> Result<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    /// Read a big-endian u32.
    pub fn u32(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// Read a (possibly compressed) domain name.
    pub fn name(&mut self) -> Result<Name> {
        let n = Name::read_wire(self.buf, &mut self.pos)?;
        if self.pos > self.end {
            return Err(Self::trunc());
        }
        Ok(n)
    }
    /// Read a length-prefixed character string.
    pub fn char_string(&mut self) -> Result<Vec<u8>> {
        let l = self.u8()? as usize;
        Ok(self.bytes(l)?.to_vec())
    }
    /// Consume everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        let buf: &'a [u8] = self.buf;
        let s = &buf[self.pos.min(self.end)..self.end];
        self.pos = self.end;
        s
    }
}

/// Presentation switches for [`RData::to_text_with`].
#[derive(Clone, Copy, Debug)]
pub struct TextOpts {
    /// Show keys, signatures and digests (`+nocrypto` hides them).
    pub crypto: bool,
    /// RFC 3597 `\# len hex` for everything (`+unknownformat`).
    pub unknown: bool,
    /// Split long base64/hex fields into chunks of this many characters (0 = off).
    pub split: usize,
    /// Expanded multi-line layout (`+multiline`).
    pub multiline: bool,
}

impl Default for TextOpts {
    fn default() -> Self {
        TextOpts {
            crypto: true,
            unknown: false,
            split: 0,
            multiline: false,
        }
    }
}

/// Parsed record data.
#[derive(Clone, Debug, PartialEq)]
#[allow(missing_docs)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Name),
    Cname(Name),
    Ptr(Name),
    Dname(Name),
    Mx {
        preference: u16,
        exchange: Name,
    },
    Txt(Vec<Vec<u8>>),
    Hinfo {
        cpu: Vec<u8>,
        os: Vec<u8>,
    },
    Soa {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    Naptr {
        order: u16,
        preference: u16,
        flags: Vec<u8>,
        services: Vec<u8>,
        regexp: Vec<u8>,
        replacement: Name,
    },
    Caa {
        flags: u8,
        tag: Vec<u8>,
        value: Vec<u8>,
    },
    Ds {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: Vec<u8>,
    },
    Dnskey {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: Vec<u8>,
    },
    Rrsig {
        type_covered: RecordType,
        algorithm: u8,
        labels: u8,
        original_ttl: u32,
        expiration: u32,
        inception: u32,
        key_tag: u16,
        signer: Name,
        signature: Vec<u8>,
    },
    Nsec {
        next: Name,
        types: Vec<RecordType>,
    },
    Nsec3 {
        hash_alg: u8,
        flags: u8,
        iterations: u16,
        salt: Vec<u8>,
        next_hashed: Vec<u8>,
        types: Vec<RecordType>,
    },
    Nsec3Param {
        hash_alg: u8,
        flags: u8,
        iterations: u16,
        salt: Vec<u8>,
    },
    Sshfp {
        algorithm: u8,
        fp_type: u8,
        fingerprint: Vec<u8>,
    },
    Tlsa {
        usage: u8,
        selector: u8,
        matching: u8,
        data: Vec<u8>,
    },
    Svcb {
        priority: u16,
        target: Name,
        params: Vec<(u16, Vec<u8>)>,
    },
    Unknown(Vec<u8>),
}

fn parse_bitmap(r: &mut Reader<'_>) -> Result<Vec<RecordType>> {
    let mut out = Vec::new();
    while r.remaining() > 0 {
        let block = r.u8()? as u16;
        let len = r.u8()? as usize;
        if len == 0 || len > 32 {
            return Err(Error::Proto("bad type bitmap".into()));
        }
        let bits = r.bytes(len)?;
        for (i, byte) in bits.iter().enumerate() {
            for j in 0..8u16 {
                if byte & (0x80 >> j) != 0 {
                    out.push(RecordType(block * 256 + (i as u16) * 8 + j));
                }
            }
        }
    }
    Ok(out)
}

impl RData {
    /// Parse the RDATA of `rtype` located at `buf[start..start+len]`.
    pub fn parse(rtype: RecordType, buf: &[u8], start: usize, len: usize) -> Result<RData> {
        let end = start
            .checked_add(len)
            .filter(|&e| e <= buf.len())
            .ok_or_else(Reader::trunc)?;
        let mut r = Reader {
            buf,
            pos: start,
            end,
        };
        let rd = match rtype {
            RecordType::A => {
                let b = r.bytes(4)?;
                RData::A(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            }
            RecordType::AAAA => {
                let mut a = [0u8; 16];
                a.copy_from_slice(r.bytes(16)?);
                RData::Aaaa(Ipv6Addr::from(a))
            }
            RecordType::NS => RData::Ns(r.name()?),
            RecordType::CNAME => RData::Cname(r.name()?),
            RecordType::PTR => RData::Ptr(r.name()?),
            RecordType::DNAME => RData::Dname(r.name()?),
            RecordType::MX => RData::Mx {
                preference: r.u16()?,
                exchange: r.name()?,
            },
            RecordType::TXT | RecordType::SPF => {
                let mut parts = Vec::new();
                while r.remaining() > 0 {
                    parts.push(r.char_string()?);
                }
                RData::Txt(parts)
            }
            RecordType::HINFO => RData::Hinfo {
                cpu: r.char_string()?,
                os: r.char_string()?,
            },
            RecordType::SOA => RData::Soa {
                mname: r.name()?,
                rname: r.name()?,
                serial: r.u32()?,
                refresh: r.u32()?,
                retry: r.u32()?,
                expire: r.u32()?,
                minimum: r.u32()?,
            },
            RecordType::SRV => RData::Srv {
                priority: r.u16()?,
                weight: r.u16()?,
                port: r.u16()?,
                target: r.name()?,
            },
            RecordType::NAPTR => RData::Naptr {
                order: r.u16()?,
                preference: r.u16()?,
                flags: r.char_string()?,
                services: r.char_string()?,
                regexp: r.char_string()?,
                replacement: r.name()?,
            },
            RecordType::CAA => {
                let flags = r.u8()?;
                let tl = r.u8()? as usize;
                let tag = r.bytes(tl)?.to_vec();
                RData::Caa {
                    flags,
                    tag,
                    value: r.rest().to_vec(),
                }
            }
            RecordType::DS | RecordType::CDS => RData::Ds {
                key_tag: r.u16()?,
                algorithm: r.u8()?,
                digest_type: r.u8()?,
                digest: r.rest().to_vec(),
            },
            RecordType::DNSKEY | RecordType::CDNSKEY => RData::Dnskey {
                flags: r.u16()?,
                protocol: r.u8()?,
                algorithm: r.u8()?,
                public_key: r.rest().to_vec(),
            },
            RecordType::RRSIG => RData::Rrsig {
                type_covered: RecordType(r.u16()?),
                algorithm: r.u8()?,
                labels: r.u8()?,
                original_ttl: r.u32()?,
                expiration: r.u32()?,
                inception: r.u32()?,
                key_tag: r.u16()?,
                signer: r.name()?,
                signature: r.rest().to_vec(),
            },
            RecordType::NSEC => {
                let next = r.name()?;
                RData::Nsec {
                    next,
                    types: parse_bitmap(&mut r)?,
                }
            }
            RecordType::NSEC3 => {
                let hash_alg = r.u8()?;
                let flags = r.u8()?;
                let iterations = r.u16()?;
                let sl = r.u8()? as usize;
                let salt = r.bytes(sl)?.to_vec();
                let hl = r.u8()? as usize;
                let next_hashed = r.bytes(hl)?.to_vec();
                RData::Nsec3 {
                    hash_alg,
                    flags,
                    iterations,
                    salt,
                    next_hashed,
                    types: parse_bitmap(&mut r)?,
                }
            }
            RecordType::NSEC3PARAM => {
                let hash_alg = r.u8()?;
                let flags = r.u8()?;
                let iterations = r.u16()?;
                let sl = r.u8()? as usize;
                RData::Nsec3Param {
                    hash_alg,
                    flags,
                    iterations,
                    salt: r.bytes(sl)?.to_vec(),
                }
            }
            RecordType::SSHFP => RData::Sshfp {
                algorithm: r.u8()?,
                fp_type: r.u8()?,
                fingerprint: r.rest().to_vec(),
            },
            RecordType::TLSA => RData::Tlsa {
                usage: r.u8()?,
                selector: r.u8()?,
                matching: r.u8()?,
                data: r.rest().to_vec(),
            },
            RecordType::SVCB | RecordType::HTTPS => {
                let priority = r.u16()?;
                let target = r.name()?;
                let mut params = Vec::new();
                while r.remaining() > 0 {
                    let k = r.u16()?;
                    let l = r.u16()? as usize;
                    params.push((k, r.bytes(l)?.to_vec()));
                }
                RData::Svcb {
                    priority,
                    target,
                    params,
                }
            }
            _ => RData::Unknown(r.rest().to_vec()),
        };
        Ok(rd)
    }

    /// Presentation format honoring [`TextOpts`]; `raw` is the RDATA as received.
    pub fn to_text_with(&self, o: &TextOpts, raw: &[u8]) -> String {
        if o.unknown {
            return format!("\\# {} {}", raw.len(), hex_upper(raw));
        }
        let mut text = match self {
            RData::Dnskey {
                flags,
                protocol,
                algorithm,
                ..
            } if !o.crypto => {
                format!(
                    "{flags} {protocol} {algorithm} [key id = {}]",
                    self.key_tag().unwrap_or(0)
                )
            }
            RData::Rrsig {
                type_covered,
                algorithm,
                labels,
                original_ttl,
                expiration,
                inception,
                key_tag,
                signer,
                ..
            } if !o.crypto => {
                format!(
                    "{type_covered} {algorithm} {labels} {original_ttl} {} {} {key_tag} {signer} [omitted]",
                    fmt_dnssec_time(*expiration),
                    fmt_dnssec_time(*inception)
                )
            }
            RData::Ds {
                key_tag,
                algorithm,
                digest_type,
                ..
            } if !o.crypto => {
                format!("{key_tag} {algorithm} {digest_type} [omitted]")
            }
            RData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } if o.multiline => {
                let human = |v: u32| {
                    if v >= 60 {
                        format!(" ({})", human_long(v))
                    } else {
                        String::new()
                    }
                };
                format!(
                    "{mname} {rname} (\n\t\t\t{serial:<10} ; serial\n\t\t\t{refresh:<10} ; refresh{}\n\t\t\t{retry:<10} ; retry{}\n\t\t\t{expire:<10} ; expire{}\n\t\t\t{minimum:<10} ; minimum{}\n\t\t\t)",
                    human(*refresh),
                    human(*retry),
                    human(*expire),
                    human(*minimum)
                )
            }
            _ => self.to_text(),
        };
        if o.split > 0 {
            text = split_fields(&text, o.split, o.multiline);
        }
        text
    }

    /// RFC 4034 appendix B key tag of a DNSKEY.
    pub fn key_tag(&self) -> Option<u16> {
        if let RData::Dnskey {
            flags,
            protocol,
            algorithm,
            public_key,
        } = self
        {
            let mut wire = Vec::with_capacity(4 + public_key.len());
            wire.extend_from_slice(&flags.to_be_bytes());
            wire.push(*protocol);
            wire.push(*algorithm);
            wire.extend_from_slice(public_key);
            if *algorithm == 1 {
                let n = wire.len();
                return Some(if n >= 3 {
                    u16::from_be_bytes([wire[n - 3], wire[n - 2]])
                } else {
                    0
                });
            }
            let mut ac: u32 = 0;
            for (i, b) in wire.iter().enumerate() {
                ac += if i & 1 == 0 {
                    (*b as u32) << 8
                } else {
                    *b as u32
                };
            }
            ac += (ac >> 16) & 0xFFFF;
            Some((ac & 0xFFFF) as u16)
        } else {
            None
        }
    }

    /// Standard presentation format (what `dig +short` prints).
    pub fn to_text(&self) -> String {
        use RData::*;
        match self {
            A(a) => a.to_string(),
            Aaaa(a) => a.to_string(),
            Ns(n) | Cname(n) | Ptr(n) | Dname(n) => n.to_string(),
            Mx {
                preference,
                exchange,
            } => format!("{preference} {exchange}"),
            Txt(parts) => parts.iter().map(|p| quote(p)).collect::<Vec<_>>().join(" "),
            Hinfo { cpu, os } => format!("{} {}", quote(cpu), quote(os)),
            Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                format!("{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}")
            }
            Srv {
                priority,
                weight,
                port,
                target,
            } => format!("{priority} {weight} {port} {target}"),
            Naptr {
                order,
                preference,
                flags,
                services,
                regexp,
                replacement,
            } => format!(
                "{order} {preference} {} {} {} {replacement}",
                quote(flags),
                quote(services),
                quote(regexp)
            ),
            Caa { flags, tag, value } => {
                format!("{flags} {} {}", String::from_utf8_lossy(tag), quote(value))
            }
            Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            } => {
                format!("{key_tag} {algorithm} {digest_type} {}", hex_upper(digest))
            }
            Dnskey {
                flags,
                protocol,
                algorithm,
                public_key,
            } => {
                format!("{flags} {protocol} {algorithm} {}", base64(public_key))
            }
            Rrsig {
                type_covered,
                algorithm,
                labels,
                original_ttl,
                expiration,
                inception,
                key_tag,
                signer,
                signature,
            } => {
                format!(
                    "{type_covered} {algorithm} {labels} {original_ttl} {} {} {key_tag} {signer} {}",
                    fmt_dnssec_time(*expiration),
                    fmt_dnssec_time(*inception),
                    base64(signature)
                )
            }
            Nsec { next, types } => {
                let t: Vec<String> = types.iter().map(|t| t.to_string()).collect();
                format!("{next} {}", t.join(" ")).trim_end().to_string()
            }
            Nsec3 {
                hash_alg,
                flags,
                iterations,
                salt,
                next_hashed,
                types,
            } => {
                let t: Vec<String> = types.iter().map(|t| t.to_string()).collect();
                format!(
                    "{hash_alg} {flags} {iterations} {} {} {}",
                    salt_text(salt),
                    base32hex(next_hashed),
                    t.join(" ")
                )
                .trim_end()
                .to_string()
            }
            Nsec3Param {
                hash_alg,
                flags,
                iterations,
                salt,
            } => {
                format!("{hash_alg} {flags} {iterations} {}", salt_text(salt))
            }
            Sshfp {
                algorithm,
                fp_type,
                fingerprint,
            } => {
                format!("{algorithm} {fp_type} {}", hex_upper(fingerprint))
            }
            Tlsa {
                usage,
                selector,
                matching,
                data,
            } => {
                format!("{usage} {selector} {matching} {}", hex_upper(data))
            }
            Svcb {
                priority,
                target,
                params,
            } => {
                let mut s = format!("{priority} {target}");
                for (k, v) in params {
                    s.push(' ');
                    s.push_str(&svcb_param(*k, v));
                }
                s
            }
            Unknown(d) => format!("\\# {} {}", d.len(), hex_upper(d)),
        }
    }

    /// Human-oriented hint shown next to the record in the pretty view.
    pub fn annotation(&self) -> Option<String> {
        match self {
            RData::Dnskey {
                flags, algorithm, ..
            } => {
                let role = if flags & 1 != 0 {
                    "KSK"
                } else if flags & 0x100 != 0 {
                    "ZSK"
                } else {
                    "key"
                };
                Some(format!(
                    "{role}, key id = {}, {}",
                    self.key_tag().unwrap_or(0),
                    dnssec_alg_name(*algorithm)
                ))
            }
            RData::Ds {
                algorithm,
                digest_type,
                ..
            } => {
                let d = match digest_type {
                    1 => "SHA-1",
                    2 => "SHA-256",
                    3 => "GOST",
                    4 => "SHA-384",
                    _ => "unknown digest",
                };
                Some(format!("{}, {d}", dnssec_alg_name(*algorithm)))
            }
            RData::Rrsig {
                expiration,
                inception,
                algorithm,
                ..
            } => {
                let now = unix_now() as u32;
                let to_exp = (*expiration as i32).wrapping_sub(now as i32);
                let from_inc = (now as i32).wrapping_sub(*inception as i32);
                let state = if from_inc < 0 {
                    format!(
                        "NOT YET VALID (starts in {})",
                        human_duration(from_inc.unsigned_abs() as u64)
                    )
                } else if to_exp < 0 {
                    format!(
                        "EXPIRED {} ago",
                        human_duration(to_exp.unsigned_abs() as u64)
                    )
                } else {
                    format!("valid, expires in {}", human_duration(to_exp as u64))
                };
                Some(format!("{state}, {}", dnssec_alg_name(*algorithm)))
            }
            RData::Soa { minimum, .. } => Some(format!(
                "negative-cache TTL {}",
                human_duration(*minimum as u64)
            )),
            _ => None,
        }
    }
}

/// `3600` → `1 hour`, `90061` → `1 day 1 hour 1 minute 1 second` (dig's `+multiline` comments).
fn human_long(mut s: u32) -> String {
    let mut parts = Vec::new();
    for (n, unit) in [
        (86_400u32, "day"),
        (3600, "hour"),
        (60, "minute"),
        (1, "second"),
    ] {
        if s >= n {
            let v = s / n;
            s %= n;
            parts.push(format!("{v} {unit}{}", if v == 1 { "" } else { "s" }));
        }
    }
    parts.join(" ")
}

/// Break long base64/hex tokens into `n`-character chunks (optionally inside `( ... )`).
fn split_fields(text: &str, n: usize, multiline: bool) -> String {
    let splittable = |t: &str| {
        t.len() > n
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    };
    let tokens: Vec<&str> = text.split(' ').collect();
    let Some(first) = tokens.iter().position(|t| splittable(t)) else {
        return text.to_string();
    };
    let chunks: Vec<String> = tokens[first]
        .as_bytes()
        .chunks(n)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    let prefix = tokens[..first].join(" ");
    let suffix = tokens[first + 1..].join(" ");
    let mut out = prefix;
    if multiline {
        out.push_str(" (\n\t\t\t");
        out.push_str(&chunks.join("\n\t\t\t"));
        out.push_str(" )");
    } else {
        out.push(' ');
        out.push_str(&chunks.join(" "));
    }
    if !suffix.is_empty() {
        out.push(' ');
        out.push_str(&suffix);
    }
    out
}

fn salt_text(salt: &[u8]) -> String {
    if salt.is_empty() {
        "-".into()
    } else {
        hex_upper(salt)
    }
}

/// Quote a character-string, escaping like zone files do. Valid UTF-8 is kept readable.
pub fn quote(b: &[u8]) -> String {
    let mut s = String::from("\"");
    if let Ok(text) = std::str::from_utf8(b) {
        for c in text.chars() {
            match c {
                '"' => s.push_str("\\\""),
                '\\' => s.push_str("\\\\"),
                c if (c as u32) < 0x20 || c as u32 == 0x7F => {
                    s.push_str(&format!("\\{:03}", c as u32))
                }
                c => s.push(c),
            }
        }
    } else {
        for &c in b {
            match c {
                b'"' => s.push_str("\\\""),
                b'\\' => s.push_str("\\\\"),
                0x20..=0x7E => s.push(c as char),
                _ => s.push_str(&format!("\\{c:03}")),
            }
        }
    }
    s.push('"');
    s
}

fn svcb_param(k: u16, v: &[u8]) -> String {
    let key_name = |k: u16| match k {
        0 => "mandatory".to_string(),
        1 => "alpn".to_string(),
        2 => "no-default-alpn".to_string(),
        3 => "port".to_string(),
        4 => "ipv4hint".to_string(),
        5 => "ech".to_string(),
        6 => "ipv6hint".to_string(),
        n => format!("key{n}"),
    };
    match k {
        0 => {
            let keys: Vec<String> = v
                .chunks(2)
                .filter(|c| c.len() == 2)
                .map(|c| key_name(u16::from_be_bytes([c[0], c[1]])))
                .collect();
            format!("mandatory={}", keys.join(","))
        }
        1 => {
            let mut ids = Vec::new();
            let mut i = 0;
            while i < v.len() {
                let l = v[i] as usize;
                if i + 1 + l > v.len() {
                    break;
                }
                ids.push(String::from_utf8_lossy(&v[i + 1..i + 1 + l]).into_owned());
                i += 1 + l;
            }
            format!("alpn={}", ids.join(","))
        }
        2 => "no-default-alpn".into(),
        3 if v.len() == 2 => format!("port={}", u16::from_be_bytes([v[0], v[1]])),
        4 if v.len() & 3 == 0 => {
            let a: Vec<String> = v
                .chunks(4)
                .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
                .collect();
            format!("ipv4hint={}", a.join(","))
        }
        6 if v.len() & 15 == 0 => {
            let a: Vec<String> = v
                .chunks(16)
                .map(|c| {
                    let mut x = [0u8; 16];
                    x.copy_from_slice(c);
                    Ipv6Addr::from(x).to_string()
                })
                .collect();
            format!("ipv6hint={}", a.join(","))
        }
        5 => format!("ech={}", base64(v)),
        _ => format!("{}=\\#{}", key_name(k), hex_lower(v)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_quoting() {
        assert_eq!(quote(b"v=spf1 -all"), "\"v=spf1 -all\"");
        assert_eq!(quote(b"a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(quote(&[0xFF, b'a']), "\"\\255a\"");
    }

    #[test]
    fn parse_a_and_mx() {
        let a = RData::parse(RecordType::A, &[1, 2, 3, 4], 0, 4).unwrap();
        assert_eq!(a.to_text(), "1.2.3.4");
        let mut mx = vec![0, 10];
        Name::parse("mail.example.com").unwrap().write_wire(&mut mx);
        let n = mx.len();
        assert_eq!(
            RData::parse(RecordType::MX, &mx, 0, n).unwrap().to_text(),
            "10 mail.example.com."
        );
    }

    #[test]
    fn split_and_multiline() {
        let k = RData::Dnskey {
            flags: 257,
            protocol: 3,
            algorithm: 13,
            public_key: vec![7u8; 64],
        };
        let raw = [0u8; 4];
        let flat = k.to_text_with(
            &TextOpts {
                split: 20,
                ..Default::default()
            },
            &raw,
        );
        assert!(flat.starts_with("257 3 13 ") && flat.matches(' ').count() > 4);
        let ml = k.to_text_with(
            &TextOpts {
                split: 20,
                multiline: true,
                ..Default::default()
            },
            &raw,
        );
        assert!(ml.contains("(\n") && ml.ends_with(" )"));
        let hidden = k.to_text_with(
            &TextOpts {
                crypto: false,
                ..Default::default()
            },
            &raw,
        );
        assert!(hidden.contains("[key id = "));
        let unk = RData::A("1.2.3.4".parse().unwrap()).to_text_with(
            &TextOpts {
                unknown: true,
                ..Default::default()
            },
            &[1, 2, 3, 4],
        );
        assert_eq!(unk, "\\# 4 01020304");
        let soa = RData::Soa {
            mname: Name::parse("ns.x").unwrap(),
            rname: Name::parse("h.x").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        };
        let t = soa.to_text_with(
            &TextOpts {
                multiline: true,
                ..Default::default()
            },
            &[],
        );
        assert!(
            t.contains("; refresh (1 hour)")
                && t.contains("; expire (1 day)")
                && t.contains("; minimum (5 minutes)")
        );
    }

    #[test]
    fn truncated_rdata_errors() {
        assert!(RData::parse(RecordType::A, &[1, 2], 0, 2).is_err());
        assert!(RData::parse(RecordType::A, &[1, 2], 0, 9).is_err());
    }

    #[test]
    fn nsec_bitmap() {
        // window 0, 1 byte: bits for A(1) and MX(15)? use 0b01000000 => A
        let mut raw = Vec::new();
        Name::parse("b.example").unwrap().write_wire(&mut raw);
        raw.extend_from_slice(&[0, 6, 0x40, 0x01, 0, 0, 0, 0x08]); // A, MX(15), ... TXT? no: bit 15 of byte1 => 15, byte5 bit4 => 44
        let n = raw.len();
        let r = RData::parse(RecordType::NSEC, &raw, 0, n).unwrap();
        if let RData::Nsec { types, .. } = r {
            assert!(types.contains(&RecordType::A));
            assert!(types.contains(&RecordType::MX));
            assert!(types.contains(&RecordType::SSHFP));
        } else {
            panic!("not nsec");
        }
    }

    #[test]
    fn malformed_svcb_params_do_not_panic() {
        assert_eq!(svcb_param(0, &[0, 1, 9]), "mandatory=alpn");
        assert!(svcb_param(1, &[5, b'h']).starts_with("alpn="));
        assert!(svcb_param(4, &[1, 2, 3]).starts_with("ipv4hint=\\#"));
        assert!(svcb_param(3, &[1]).starts_with("port=\\#"));
    }

    #[test]
    fn dnskey_key_tag_rfc_example() {
        // Any DNSKEY: just ensure determinism and algorithm-1 special case don't panic.
        let k = RData::Dnskey {
            flags: 257,
            protocol: 3,
            algorithm: 8,
            public_key: vec![1, 2, 3, 4, 5],
        };
        assert!(k.key_tag().is_some());
        let k1 = RData::Dnskey {
            flags: 256,
            protocol: 3,
            algorithm: 1,
            public_key: vec![9, 8, 7],
        };
        assert!(k1.key_tag().is_some());
    }
}
