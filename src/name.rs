//! DNS domain names: parsing (with IDNA/punycode), wire encoding/decoding, display.

use crate::error::{Error, Result};
use std::fmt;
use std::net::IpAddr;

/// A fully-qualified domain name stored as a list of raw labels.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct Name {
    labels: Vec<Vec<u8>>,
}

impl Name {
    /// The root name (`.`).
    pub fn root() -> Self {
        Name { labels: Vec::new() }
    }

    /// `true` for the root.
    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    /// Raw labels, most specific first.
    pub fn labels(&self) -> &[Vec<u8>] {
        &self.labels
    }

    /// Length of the uncompressed wire form.
    pub fn wire_len(&self) -> usize {
        1 + self.labels.iter().map(|l| l.len() + 1).sum::<usize>()
    }

    /// Parse presentation format. Supports `\.`, `\\` and `\DDD` escapes,
    /// trailing dot, and Unicode labels (converted to `xn--` punycode).
    pub fn parse(input: &str) -> Result<Name> {
        let s = input.trim();
        if s.is_empty() || s == "." {
            return Ok(Name::root());
        }
        let bytes: Vec<char> = s.chars().collect();
        let mut labels: Vec<Vec<u8>> = Vec::new();
        let mut cur: Vec<u8> = Vec::new();
        let mut unicode = false;
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i];
            match c {
                '\\' => {
                    let d: String = bytes.iter().skip(i + 1).take(3).collect();
                    if d.len() == 3 && d.chars().all(|x| x.is_ascii_digit()) {
                        let v: u32 = d.parse().unwrap_or(256);
                        if v > 255 {
                            return Err(Error::Proto(format!("bad escape \\{d} in '{s}'")));
                        }
                        cur.push(v as u8);
                        i += 4;
                    } else if let Some(&n) = bytes.get(i + 1) {
                        if !n.is_ascii() {
                            return Err(Error::Proto(format!("bad escape in '{s}'")));
                        }
                        cur.push(n as u8);
                        i += 2;
                    } else {
                        return Err(Error::Proto(format!("dangling backslash in '{s}'")));
                    }
                }
                '.' => {
                    if cur.is_empty() {
                        return Err(Error::Proto(format!("empty label in '{s}'")));
                    }
                    labels.push(finish_label(std::mem::take(&mut cur), unicode)?);
                    unicode = false;
                    i += 1;
                }
                c => {
                    if c.is_ascii() {
                        cur.push(c as u8);
                    } else {
                        unicode = true;
                        let mut b = [0u8; 4];
                        cur.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
                    }
                    i += 1;
                }
            }
        }
        if !cur.is_empty() {
            labels.push(finish_label(cur, unicode)?);
        }
        let n = Name { labels };
        if n.wire_len() > 255 {
            return Err(Error::Proto(format!(
                "name too long ({} > 255 bytes)",
                n.wire_len()
            )));
        }
        Ok(n)
    }

    /// Append the uncompressed wire form.
    pub fn write_wire(&self, out: &mut Vec<u8>) {
        for l in &self.labels {
            out.push(l.len() as u8);
            out.extend_from_slice(l);
        }
        out.push(0);
    }

    /// Decode a (possibly compressed) name starting at `*pos`; on success
    /// `*pos` points just past the name's in-place encoding.
    pub fn read_wire(buf: &[u8], pos: &mut usize) -> Result<Name> {
        let trunc = || Error::Proto("truncated name".into());
        let mut labels = Vec::new();
        let mut cur = *pos;
        let mut jumped = false;
        let mut jumps = 0;
        let mut total = 1usize;
        loop {
            let len = *buf.get(cur).ok_or_else(trunc)? as usize;
            match len & 0xC0 {
                0x00 => {
                    cur += 1;
                    if len == 0 {
                        if !jumped {
                            *pos = cur;
                        }
                        break;
                    }
                    let lab = buf.get(cur..cur + len).ok_or_else(trunc)?;
                    total += len + 1;
                    if total > 255 {
                        return Err(Error::Proto("name exceeds 255 bytes".into()));
                    }
                    labels.push(lab.to_vec());
                    cur += len;
                }
                0xC0 => {
                    let b2 = *buf.get(cur + 1).ok_or_else(trunc)? as usize;
                    let ptr = ((len & 0x3F) << 8) | b2;
                    if !jumped {
                        *pos = cur + 2;
                        jumped = true;
                    }
                    jumps += 1;
                    if jumps > 126 || ptr >= buf.len() {
                        return Err(Error::Proto("bad compression pointer".into()));
                    }
                    cur = ptr;
                }
                _ => return Err(Error::Proto("unsupported label type".into())),
            }
        }
        Ok(Name { labels })
    }

    /// Case-insensitive comparison (DNS names compare ASCII case-insensitively).
    pub fn eq_ignore_case(&self, o: &Name) -> bool {
        self.labels.len() == o.labels.len()
            && self
                .labels
                .iter()
                .zip(&o.labels)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// ASCII-lowercased copy (canonical form for signatures).
    pub fn to_lowercase(&self) -> Name {
        Name {
            labels: self.labels.iter().map(|l| l.to_ascii_lowercase()).collect(),
        }
    }

    /// The parent name (`None` for the root).
    pub fn parent(&self) -> Option<Name> {
        if self.labels.is_empty() {
            None
        } else {
            Some(Name {
                labels: self.labels[1..].to_vec(),
            })
        }
    }

    /// `true` if `self` equals or lies below `parent`.
    pub fn is_subdomain_of(&self, parent: &Name) -> bool {
        let (a, b) = (self.labels.len(), parent.labels.len());
        a >= b
            && self.labels[a - b..]
                .iter()
                .zip(&parent.labels)
                .all(|(x, y)| x.eq_ignore_ascii_case(y))
    }

    /// `in-addr.arpa.` / `ip6.arpa.` name for reverse lookups.
    pub fn reverse(ip: IpAddr) -> Name {
        let s = match ip {
            IpAddr::V4(a) => {
                let o = a.octets();
                format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])
            }
            IpAddr::V6(a) => {
                let mut s = String::new();
                for b in a.octets().iter().rev() {
                    s.push_str(&format!("{:x}.{:x}.", b & 0xF, b >> 4));
                }
                s.push_str("ip6.arpa.");
                s
            }
        };
        Name::parse(&s).unwrap_or_default()
    }
}

fn finish_label(raw: Vec<u8>, unicode: bool) -> Result<Vec<u8>> {
    let label = if unicode {
        match String::from_utf8(raw.clone()) {
            Ok(s) => match punycode_encode(&s.to_lowercase()) {
                Some(p) => format!("xn--{p}").into_bytes(),
                None => {
                    return Err(Error::Proto(format!(
                        "cannot encode label '{s}' as punycode"
                    )))
                }
            },
            Err(_) => raw,
        }
    } else {
        raw
    };
    if label.len() > 63 {
        return Err(Error::Proto(format!(
            "label too long ({} > 63 bytes)",
            label.len()
        )));
    }
    Ok(label)
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.labels.is_empty() {
            return write!(f, ".");
        }
        for l in &self.labels {
            for &b in l {
                match b {
                    b'.' | b'\\' => write!(f, "\\{}", b as char)?,
                    0x21..=0x7E => write!(f, "{}", b as char)?,
                    _ => write!(f, "\\{b:03}")?,
                }
            }
            write!(f, ".")?;
        }
        Ok(())
    }
}

// ---- RFC 3492 punycode (encode only) --------------------------------------

fn punycode_encode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    let digit = |d: u32| -> char {
        if d < 26 {
            (b'a' + d as u8) as char
        } else {
            (b'0' + (d - 26) as u8) as char
        }
    };
    let adapt = |mut delta: u32, numpoints: u32, first: bool| -> u32 {
        delta = if first { delta / DAMP } else { delta / 2 };
        delta += delta / numpoints;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (BASE - TMIN + 1) * delta / (delta + SKEW)
    };
    let chars: Vec<u32> = input.chars().map(|c| c as u32).collect();
    let mut out: String = input.chars().filter(|c| c.is_ascii()).collect();
    let b = out.len() as u32;
    let mut h = b;
    if b > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias) = (128u32, 0u32, 72u32);
    while (h as usize) < chars.len() {
        let m = *chars.iter().filter(|&&c| c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(h + 1)?)?;
        n = m;
        for &c in &chars {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let (mut q, mut k) = (delta, BASE);
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, h + 1, h == b);
                delta = 0;
                h += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_display() {
        assert_eq!(
            Name::parse("Example.COM").unwrap().to_string(),
            "Example.COM."
        );
        assert_eq!(
            Name::parse("example.com.").unwrap().to_string(),
            "example.com."
        );
        assert_eq!(Name::parse(".").unwrap().to_string(), ".");
        assert!(Name::parse("a..b").is_err());
        assert!(Name::parse(&"a".repeat(64)).is_err());
    }

    #[test]
    fn escapes() {
        let n = Name::parse(r"a\.b.example").unwrap();
        assert_eq!(n.labels().len(), 2);
        assert_eq!(n.to_string(), r"a\.b.example.");
        assert_eq!(
            Name::parse(r"a\032b.test").unwrap().to_string(),
            r"a\032b.test."
        );
    }

    #[test]
    fn idna() {
        assert_eq!(
            Name::parse("bücher.example").unwrap().to_string(),
            "xn--bcher-kva.example."
        );
        assert_eq!(
            Name::parse("münchen.de").unwrap().to_string(),
            "xn--mnchen-3ya.de."
        );
    }

    #[test]
    fn wire_roundtrip_and_compression() {
        let n = Name::parse("www.example.com").unwrap();
        let mut w = Vec::new();
        n.write_wire(&mut w);
        let mut pos = 0;
        assert_eq!(Name::read_wire(&w, &mut pos).unwrap(), n);
        assert_eq!(pos, w.len());

        // "mail" + pointer to offset 4 ("example.com")
        let mut buf = vec![3, b'w', b'w', b'w'];
        let tail = buf.len();
        Name::parse("example.com").unwrap().write_wire(&mut buf);
        let start = buf.len();
        buf.extend_from_slice(&[4, b'm', b'a', b'i', b'l', 0xC0, tail as u8]);
        let mut pos = start;
        let m = Name::read_wire(&buf, &mut pos).unwrap();
        assert_eq!(m.to_string(), "mail.example.com.");
        assert_eq!(pos, buf.len());
    }

    #[test]
    fn pointer_loop_is_rejected() {
        let buf = vec![0xC0, 0x00];
        let mut pos = 0;
        assert!(Name::read_wire(&buf, &mut pos).is_err());
    }

    #[test]
    fn reverse_names() {
        assert_eq!(
            Name::reverse("8.8.4.4".parse().unwrap()).to_string(),
            "4.4.8.8.in-addr.arpa."
        );
        let v6 = Name::reverse("2001:db8::1".parse().unwrap()).to_string();
        assert!(v6.starts_with("1.0.0.0.") && v6.ends_with("8.b.d.0.1.0.0.2.ip6.arpa."));
    }

    #[test]
    fn subdomain() {
        let a = Name::parse("a.b.example.com").unwrap();
        assert!(a.is_subdomain_of(&Name::parse("EXAMPLE.com").unwrap()));
        assert!(!a.is_subdomain_of(&Name::parse("other.com").unwrap()));
        assert!(a.is_subdomain_of(&Name::root()));
    }
}
