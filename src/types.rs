//! Record types, classes, response codes and other DNS registries.

use std::fmt;

/// A DNS RR type (e.g. `A`, `MX`). Unknown values print as `TYPE<n>`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct RecordType(pub u16);

macro_rules! record_types {
    ($( $konst:ident = $num:literal, $name:literal; )*) => {
        impl RecordType {
            $( #[doc = $name] pub const $konst: RecordType = RecordType($num); )*

            /// Mnemonic, if known.
            pub fn name(self) -> Option<&'static str> {
                match self.0 { $( $num => Some($name), )* _ => None }
            }

            /// Parse a mnemonic (`mx`) or the RFC 3597 form (`TYPE65280`).
            pub fn parse(s: &str) -> Option<RecordType> {
                let u = s.to_ascii_uppercase();
                match u.as_str() {
                    $( $name => Some(RecordType($num)), )*
                    _ => u.strip_prefix("TYPE").and_then(|n| n.parse::<u16>().ok()).map(RecordType),
                }
            }
        }
    };
}

record_types! {
    A = 1, "A"; NS = 2, "NS"; CNAME = 5, "CNAME"; SOA = 6, "SOA"; PTR = 12, "PTR";
    HINFO = 13, "HINFO"; MX = 15, "MX"; TXT = 16, "TXT"; AAAA = 28, "AAAA"; SRV = 33, "SRV";
    NAPTR = 35, "NAPTR"; DNAME = 39, "DNAME"; OPT = 41, "OPT"; DS = 43, "DS";
    SSHFP = 44, "SSHFP"; RRSIG = 46, "RRSIG"; NSEC = 47, "NSEC"; DNSKEY = 48, "DNSKEY";
    NSEC3 = 50, "NSEC3"; NSEC3PARAM = 51, "NSEC3PARAM"; TLSA = 52, "TLSA"; CDS = 59, "CDS";
    CDNSKEY = 60, "CDNSKEY"; SVCB = 64, "SVCB"; HTTPS = 65, "HTTPS"; SPF = 99, "SPF";
    IXFR = 251, "IXFR"; AXFR = 252, "AXFR"; ANY = 255, "ANY"; CAA = 257, "CAA";
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(n) => f.write_str(n),
            None => write!(f, "TYPE{}", self.0),
        }
    }
}

/// A DNS class (almost always `IN`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RecordClass(pub u16);

impl RecordClass {
    /// Internet.
    pub const IN: RecordClass = RecordClass(1);
    /// Chaos (used for `version.bind` style queries).
    pub const CH: RecordClass = RecordClass(3);

    /// Parse `IN`, `CH`, `HS`, `CLASS<n>`.
    pub fn parse(s: &str) -> Option<RecordClass> {
        match s.to_ascii_uppercase().as_str() {
            "IN" => Some(Self::IN),
            "CH" | "CHAOS" => Some(Self::CH),
            "HS" | "HESIOD" => Some(RecordClass(4)),
            u => u
                .strip_prefix("CLASS")
                .and_then(|n| n.parse::<u16>().ok())
                .map(RecordClass),
        }
    }
}

impl fmt::Display for RecordClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            1 => f.write_str("IN"),
            3 => f.write_str("CH"),
            4 => f.write_str("HS"),
            254 => f.write_str("NONE"),
            255 => f.write_str("ANY"),
            n => write!(f, "CLASS{n}"),
        }
    }
}

/// Response code mnemonic (extended 12-bit codes supported).
pub fn rcode_name(code: u16) -> String {
    match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        16 => "BADVERS",
        23 => "BADCOOKIE",
        n => return format!("RCODE{n}"),
    }
    .to_string()
}

/// Opcode mnemonic.
pub fn opcode_name(op: u8) -> String {
    match op {
        0 => "QUERY",
        1 => "IQUERY",
        2 => "STATUS",
        4 => "NOTIFY",
        5 => "UPDATE",
        n => return format!("RESERVED{n}"),
    }
    .to_string()
}

/// RFC 8914 Extended DNS Error names.
pub fn ede_name(code: u16) -> &'static str {
    match code {
        0 => "Other",
        1 => "Unsupported DNSKEY Algorithm",
        2 => "Unsupported DS Digest Type",
        3 => "Stale Answer",
        4 => "Forged Answer",
        5 => "DNSSEC Indeterminate",
        6 => "DNSSEC Bogus",
        7 => "Signature Expired",
        8 => "Signature Not Yet Valid",
        9 => "DNSKEY Missing",
        10 => "RRSIGs Missing",
        11 => "No Zone Key Bit Set",
        12 => "NSEC Missing",
        13 => "Cached Error",
        14 => "Not Ready",
        15 => "Blocked",
        16 => "Censored",
        17 => "Filtered",
        18 => "Prohibited",
        19 => "Stale NXDOMAIN Answer",
        20 => "Not Authoritative",
        21 => "Not Supported",
        22 => "No Reachable Authority",
        23 => "Network Error",
        24 => "Invalid Data",
        25 => "Signature Expired before Valid",
        26 => "Too Early",
        27 => "Unsupported NSEC3 Iterations Value",
        28 => "Unable to conform to policy",
        29 => "Synthesized",
        _ => "Unknown",
    }
}

/// DNSSEC algorithm mnemonic.
pub fn dnssec_alg_name(a: u8) -> &'static str {
    match a {
        1 => "RSAMD5",
        3 => "DSA",
        5 => "RSASHA1",
        6 => "DSA-NSEC3-SHA1",
        7 => "RSASHA1-NSEC3-SHA1",
        8 => "RSASHA256",
        10 => "RSASHA512",
        12 => "ECC-GOST",
        13 => "ECDSAP256SHA256",
        14 => "ECDSAP384SHA384",
        15 => "ED25519",
        16 => "ED448",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_parse_display() {
        assert_eq!(RecordType::parse("mx"), Some(RecordType::MX));
        assert_eq!(RecordType::parse("TYPE65280"), Some(RecordType(65280)));
        assert_eq!(RecordType(65280).to_string(), "TYPE65280");
        assert_eq!(RecordType::parse("bogus"), None);
        assert_eq!(RecordType::HTTPS.to_string(), "HTTPS");
    }

    #[test]
    fn class_parse() {
        assert_eq!(RecordClass::parse("ch"), Some(RecordClass::CH));
        assert_eq!(RecordClass::parse("IN"), Some(RecordClass::IN));
        assert_eq!(RecordClass::parse("nope"), None);
    }

    #[test]
    fn rcodes() {
        assert_eq!(rcode_name(3), "NXDOMAIN");
        assert_eq!(rcode_name(99), "RCODE99");
    }
}
