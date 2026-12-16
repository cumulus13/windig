//! TSIG (RFC 8945) request signing for authenticated queries and zone transfers.
//!
//! Only the *signing* side is implemented: responses are not verified.

use crate::error::{Error, Result};
use crate::name::Name;
use crate::util::base64_decode;
use ring::hmac;

/// A shared secret.
#[derive(Clone, Debug)]
pub struct TsigKey {
    /// Key name.
    pub name: Name,
    /// Algorithm name, e.g. `hmac-sha256`.
    pub algorithm: &'static str,
    secret: Vec<u8>,
}

fn algorithm(name: &str) -> Result<(&'static str, hmac::Algorithm)> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let n = n.strip_prefix("hmac-").unwrap_or(&n);
    Ok(match n {
        "sha1" => ("hmac-sha1", hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
        "sha256" => ("hmac-sha256", hmac::HMAC_SHA256),
        "sha384" => ("hmac-sha384", hmac::HMAC_SHA384),
        "sha512" => ("hmac-sha512", hmac::HMAC_SHA512),
        other => {
            return Err(Error::Usage(format!(
                "unsupported TSIG algorithm 'hmac-{other}' (use sha1/sha256/sha384/sha512)"
            )))
        }
    })
}

impl TsigKey {
    /// Parse `-y [hmac:]name:base64secret` (default algorithm `hmac-sha256`).
    pub fn parse_arg(s: &str) -> Result<TsigKey> {
        let parts: Vec<&str> = s.split(':').collect();
        let (alg, name, secret) = match parts.as_slice() {
            [n, k] => ("sha256", *n, *k),
            [a, n, k] => (*a, *n, *k),
            _ => return Err(Error::Usage("TSIG key must be [hmac:]name:secret".into())),
        };
        Self::new(alg, name, secret)
    }

    /// Read a BIND style key file: `key "name" { algorithm hmac-sha256; secret "..."; };`.
    pub fn from_file(path: &str) -> Result<TsigKey> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::Usage(format!("cannot read key file '{path}': {e}")))?;
        let grab = |after: &str| -> Option<String> {
            let i = text.find(after)? + after.len();
            let rest = text[i..].trim_start();
            let rest = rest
                .strip_prefix('"')
                .map(|r| (r, '"'))
                .unwrap_or((rest, ';'));
            let end = rest.0.find(rest.1)?;
            Some(rest.0[..end].trim().to_string())
        };
        let name = grab("key").ok_or_else(|| Error::Usage("key file: no key name".into()))?;
        let alg = grab("algorithm").ok_or_else(|| Error::Usage("key file: no algorithm".into()))?;
        let secret = grab("secret").ok_or_else(|| Error::Usage("key file: no secret".into()))?;
        Self::new(&alg, &name, &secret)
    }

    fn new(alg: &str, name: &str, secret: &str) -> Result<TsigKey> {
        let (algorithm, _) = algorithm(alg)?;
        let secret = base64_decode(secret)
            .ok_or_else(|| Error::Usage("TSIG secret is not valid base64".into()))?;
        Ok(TsigKey {
            name: Name::parse(name)?,
            algorithm,
            secret,
        })
    }
}

/// Append a TSIG record to `msg` (and bump ARCOUNT).
pub fn sign(msg: &mut Vec<u8>, key: &TsigKey, now: u64) {
    let (alg_name, alg) = algorithm(key.algorithm).expect("validated at construction");
    let alg_wire = {
        let mut v = Vec::new();
        Name::parse(alg_name).unwrap_or_default().write_wire(&mut v);
        v
    };
    let orig_id = [msg[0], msg[1]];
    let fudge: u16 = 300;
    let time48 = &now.to_be_bytes()[2..];

    let mut data = msg.clone();
    key.name.to_lowercase().write_wire(&mut data);
    data.extend_from_slice(&255u16.to_be_bytes()); // class ANY
    data.extend_from_slice(&0u32.to_be_bytes()); // ttl
    data.extend_from_slice(&alg_wire);
    data.extend_from_slice(time48);
    data.extend_from_slice(&fudge.to_be_bytes());
    data.extend_from_slice(&0u16.to_be_bytes()); // error
    data.extend_from_slice(&0u16.to_be_bytes()); // other len
    let mac = hmac::sign(&hmac::Key::new(alg, &key.secret), &data);
    let mac = mac.as_ref();

    let mut rdata = alg_wire;
    rdata.extend_from_slice(time48);
    rdata.extend_from_slice(&fudge.to_be_bytes());
    rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    rdata.extend_from_slice(mac);
    rdata.extend_from_slice(&orig_id);
    rdata.extend_from_slice(&0u16.to_be_bytes());
    rdata.extend_from_slice(&0u16.to_be_bytes());

    key.name.write_wire(msg);
    msg.extend_from_slice(&250u16.to_be_bytes());
    msg.extend_from_slice(&255u16.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    msg.extend_from_slice(&rdata);
    let ar = u16::from_be_bytes([msg[10], msg[11]]) + 1;
    msg[10..12].copy_from_slice(&ar.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_key_args() {
        let k = TsigKey::parse_arg("hmac-sha512:mykey:c2VjcmV0").unwrap();
        assert_eq!(k.algorithm, "hmac-sha512");
        assert_eq!(k.name.to_string(), "mykey.");
        assert_eq!(
            TsigKey::parse_arg("mykey:c2VjcmV0").unwrap().algorithm,
            "hmac-sha256"
        );
        assert!(TsigKey::parse_arg("md5:k:c2VjcmV0").is_err());
        assert!(TsigKey::parse_arg("justone").is_err());
        assert!(TsigKey::parse_arg("k:!!!").is_err());
    }

    #[test]
    fn signing_adds_a_record_and_is_deterministic() {
        let key = TsigKey::parse_arg("k:c2VjcmV0").unwrap();
        let mut a = vec![0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1];
        let before = a.len();
        let mut b = a.clone();
        sign(&mut a, &key, 1_700_000_000);
        sign(&mut b, &key, 1_700_000_000);
        assert_eq!(a, b);
        assert!(a.len() > before);
        assert_eq!(u16::from_be_bytes([a[10], a[11]]), 1);
        let m = crate::message::Message::from_wire(&a).unwrap();
        assert_eq!(m.additional.len(), 1);
        assert_eq!(m.additional[0].rtype.0, 250);
    }

    #[test]
    fn key_file() {
        let dir = std::env::temp_dir().join("windig-tsig-test.key");
        std::fs::write(
            &dir,
            "key \"tk\" {\n algorithm hmac-sha256;\n secret \"c2VjcmV0\";\n};\n",
        )
        .unwrap();
        let k = TsigKey::from_file(dir.to_str().unwrap()).unwrap();
        assert_eq!(k.name.to_string(), "tk.");
        assert_eq!(k.algorithm, "hmac-sha256");
        let _ = std::fs::remove_file(dir);
    }
}
