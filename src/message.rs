//! DNS messages: encoding of queries and tolerant decoding of responses.

use crate::error::{Error, Result};
use crate::name::Name;
use crate::rdata::{RData, Reader};
use crate::types::{RecordClass, RecordType};

/// Message header (flags decoded).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Header {
    pub id: u16,
    pub qr: bool,
    pub opcode: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub z: bool,
    pub ad: bool,
    pub cd: bool,
    pub rcode: u8,
}

impl Header {
    /// Space separated flag mnemonics in dig order.
    pub fn flag_string(&self) -> String {
        let mut v = Vec::new();
        for (on, n) in [
            (self.qr, "qr"),
            (self.aa, "aa"),
            (self.tc, "tc"),
            (self.rd, "rd"),
            (self.ra, "ra"),
            (self.z, "z"),
            (self.ad, "ad"),
            (self.cd, "cd"),
        ] {
            if on {
                v.push(n);
            }
        }
        v.join(" ")
    }
}

/// A question.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Question {
    pub name: Name,
    pub qtype: RecordType,
    pub qclass: RecordClass,
}

/// A resource record.
#[derive(Clone, Debug, PartialEq)]
#[allow(missing_docs)]
pub struct Record {
    pub name: Name,
    pub rtype: RecordType,
    pub class: RecordClass,
    pub ttl: u32,
    pub rdata: RData,
}

/// One EDNS(0) option.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Vec<u8>,
}

/// The OPT pseudo-record, decoded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Edns {
    pub udp_size: u16,
    pub ext_rcode: u8,
    pub version: u8,
    pub dnssec_ok: bool,
    pub options: Vec<EdnsOption>,
}

impl Edns {
    /// Name Server Identifier (option 3), if present.
    pub fn nsid(&self) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|o| o.code == 3)
            .map(|o| o.data.as_slice())
    }

    /// Extended DNS Errors (option 15): `(info-code, extra text)`.
    pub fn extended_errors(&self) -> Vec<(u16, String)> {
        self.options
            .iter()
            .filter(|o| o.code == 15 && o.data.len() >= 2)
            .map(|o| {
                (
                    u16::from_be_bytes([o.data[0], o.data[1]]),
                    String::from_utf8_lossy(&o.data[2..]).into_owned(),
                )
            })
            .collect()
    }
}

/// A decoded DNS message.
#[derive(Clone, Debug, Default)]
#[allow(missing_docs)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
    pub edns: Option<Edns>,
    /// Size of the message on the wire.
    pub size: usize,
    /// `true` when parsing stopped early on a truncated (TC) message.
    pub partial: bool,
}

impl Message {
    /// Full 12-bit response code (EDNS extended bits included).
    pub fn rcode(&self) -> u16 {
        let ext = self.edns.as_ref().map(|e| e.ext_rcode as u16).unwrap_or(0);
        (ext << 4) | self.header.rcode as u16
    }

    /// Decode a message. Truncated (TC) messages yield what could be parsed.
    pub fn from_wire(buf: &[u8]) -> Result<Message> {
        let mut r = Reader::new(buf);
        if buf.len() < 12 {
            return Err(Error::Proto("message shorter than DNS header".into()));
        }
        let id = r.u16()?;
        let f = r.u16()?;
        let (qd, an, ns, ar) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
        let header = Header {
            id,
            qr: f & 0x8000 != 0,
            opcode: ((f >> 11) & 0xF) as u8,
            aa: f & 0x0400 != 0,
            tc: f & 0x0200 != 0,
            rd: f & 0x0100 != 0,
            ra: f & 0x0080 != 0,
            z: f & 0x0040 != 0,
            ad: f & 0x0020 != 0,
            cd: f & 0x0010 != 0,
            rcode: (f & 0xF) as u8,
        };
        let mut msg = Message {
            header,
            size: buf.len(),
            ..Default::default()
        };

        let result = (|| -> Result<()> {
            for _ in 0..qd {
                msg.questions.push(Question {
                    name: r.name()?,
                    qtype: RecordType(r.u16()?),
                    qclass: RecordClass(r.u16()?),
                });
            }
            for _ in 0..an {
                let rec = read_record(&mut r)?;
                msg.answers.push(rec);
            }
            for _ in 0..ns {
                let rec = read_record(&mut r)?;
                msg.authority.push(rec);
            }
            for _ in 0..ar {
                let rec = read_record(&mut r)?;
                if rec.rtype == RecordType::OPT {
                    msg.edns = Some(decode_opt(&rec));
                } else {
                    msg.additional.push(rec);
                }
            }
            Ok(())
        })();

        match result {
            Ok(()) => Ok(msg),
            Err(_) if msg.header.tc => {
                msg.partial = true;
                Ok(msg)
            }
            Err(e) => Err(e),
        }
    }
}

fn read_record(r: &mut Reader<'_>) -> Result<Record> {
    let name = r.name()?;
    let rtype = RecordType(r.u16()?);
    let class = r.u16()?;
    let ttl = r.u32()?;
    let rdlen = r.u16()? as usize;
    let start = r.pos;
    if start + rdlen > r.end {
        return Err(Error::Proto("RDATA exceeds message".into()));
    }
    let rdata = if rtype == RecordType::OPT {
        RData::Unknown(r.buf[start..start + rdlen].to_vec())
    } else {
        RData::parse(rtype, r.buf, start, rdlen)
            .unwrap_or_else(|_| RData::Unknown(r.buf[start..start + rdlen].to_vec()))
    };
    r.pos = start + rdlen;
    // For OPT the "class" carries the UDP size; keep it raw inside RecordClass.
    Ok(Record {
        name,
        rtype,
        class: RecordClass(class),
        ttl,
        rdata,
    })
}

fn decode_opt(rec: &Record) -> Edns {
    let mut e = Edns {
        udp_size: rec.class.0,
        ext_rcode: (rec.ttl >> 24) as u8,
        version: ((rec.ttl >> 16) & 0xFF) as u8,
        dnssec_ok: rec.ttl & 0x8000 != 0,
        options: Vec::new(),
    };
    if let RData::Unknown(raw) = &rec.rdata {
        let mut i = 0;
        while i + 4 <= raw.len() {
            let code = u16::from_be_bytes([raw[i], raw[i + 1]]);
            let len = u16::from_be_bytes([raw[i + 2], raw[i + 3]]) as usize;
            if i + 4 + len > raw.len() {
                break;
            }
            e.options.push(EdnsOption {
                code,
                data: raw[i + 4..i + 4 + len].to_vec(),
            });
            i += 4 + len;
        }
    }
    e
}

/// EDNS parameters to send with a query.
#[derive(Clone, Copy, Debug)]
pub struct EdnsRequest {
    /// Advertised UDP payload size.
    pub udp_size: u16,
    /// Set the DO (DNSSEC OK) bit.
    pub dnssec_ok: bool,
    /// Ask the server to identify itself.
    pub nsid: bool,
}

/// Flag bits of a query.
#[derive(Clone, Copy, Debug)]
pub struct QueryFlags {
    /// Recursion desired.
    pub rd: bool,
    /// Authentic data.
    pub ad: bool,
    /// Checking disabled.
    pub cd: bool,
}

/// Encode a single-question query.
pub fn build_query(
    id: u16,
    name: &Name,
    qtype: RecordType,
    qclass: RecordClass,
    flags: QueryFlags,
    edns: Option<EdnsRequest>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    let f: u16 =
        (u16::from(flags.rd) << 8) | (u16::from(flags.ad) << 5) | (u16::from(flags.cd) << 4);
    out.extend_from_slice(&f.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&u16::from(edns.is_some()).to_be_bytes());
    name.write_wire(&mut out);
    out.extend_from_slice(&qtype.0.to_be_bytes());
    out.extend_from_slice(&qclass.0.to_be_bytes());
    if let Some(e) = edns {
        out.push(0); // root owner name
        out.extend_from_slice(&RecordType::OPT.0.to_be_bytes());
        out.extend_from_slice(&e.udp_size.to_be_bytes());
        out.extend_from_slice(&[0, 0]); // ext rcode, version
        out.extend_from_slice(&(if e.dnssec_ok { 0x8000u16 } else { 0 }).to_be_bytes());
        if e.nsid {
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&[0, 3, 0, 0]);
        } else {
            out.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_response() -> Vec<u8> {
        // id=0xBEEF, qr rd ra, 1 question, 1 answer (A via compression pointer), 1 OPT
        let mut m = vec![0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 1];
        Name::parse("example.com").unwrap().write_wire(&mut m);
        m.extend_from_slice(&[0, 1, 0, 1]);
        m.extend_from_slice(&[
            0xC0, 12, 0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 4, 93, 184, 216, 34,
        ]);
        m.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0]);
        m
    }

    #[test]
    fn query_roundtrip() {
        let name = Name::parse("example.com").unwrap();
        let q = build_query(
            7,
            &name,
            RecordType::MX,
            RecordClass::IN,
            QueryFlags {
                rd: true,
                ad: false,
                cd: false,
            },
            Some(EdnsRequest {
                udp_size: 1232,
                dnssec_ok: true,
                nsid: true,
            }),
        );
        let m = Message::from_wire(&q).unwrap();
        assert_eq!(m.header.id, 7);
        assert!(m.header.rd && !m.header.qr);
        assert_eq!(m.questions[0].qtype, RecordType::MX);
        let e = m.edns.unwrap();
        assert!(e.dnssec_ok);
        assert_eq!(e.udp_size, 1232);
        assert!(e.nsid().is_some());
    }

    #[test]
    fn parses_response_with_compression_and_opt() {
        let m = Message::from_wire(&sample_response()).unwrap();
        assert_eq!(m.header.id, 0xBEEF);
        assert!(m.header.qr && m.header.rd && m.header.ra);
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].name.to_string(), "example.com.");
        assert_eq!(m.answers[0].ttl, 3600);
        assert_eq!(m.answers[0].rdata.to_text(), "93.184.216.34");
        let e = m.edns.unwrap();
        assert!(e.dnssec_ok);
        assert_eq!(e.udp_size, 1232);
        assert!(m.additional.is_empty());
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        assert!(Message::from_wire(&[1, 2, 3]).is_err());
        let mut bad = sample_response();
        bad.truncate(30);
        assert!(Message::from_wire(&bad).is_err());
        // Same truncation with TC set returns a partial message instead.
        bad[2] |= 0x02;
        assert!(Message::from_wire(&bad).unwrap().partial);
    }

    #[test]
    fn fuzz_like_inputs_never_panic() {
        let base = sample_response();
        for i in 0..base.len() {
            for v in [0u8, 0xFF, 0xC0, 0x3F] {
                let mut m = base.clone();
                m[i] = v;
                let _ = Message::from_wire(&m);
            }
        }
    }
}
