//! X.509 certificates: the subset needed for chain building and code signing policy.

use crate::crypto::{self, HashAlg, RsaKey};
use crate::der::{self, Result, Tlv, err};

pub const EKU_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
pub const EKU_TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
pub const EKU_ANY: &str = "2.5.29.37.0";
/// Windows Hardware Driver Verification (WHQL).
pub const EKU_WHQL: &str = "1.3.6.1.4.1.311.10.3.5";
/// Windows Hardware Driver Attested Verification.
pub const EKU_ATTESTED: &str = "1.3.6.1.4.1.311.10.3.5.1";
/// Windows System Component Verification (inbox code).
pub const EKU_SYSTEM: &str = "1.3.6.1.4.1.311.10.3.6";
/// Windows Hardware Driver Extended Verification.
pub const EKU_EXTENDED: &str = "1.3.6.1.4.1.311.10.3.39";
/// Lifetime Signing: the signature ends with the certificate, timestamps do not extend it.
pub const EKU_LIFETIME: &str = "1.3.6.1.4.1.311.10.3.13";

/// Extensions we understand or that do not change the outcome of a code signing check.
const KNOWN_EXTENSIONS: &[&str] = &[
    "2.5.29.14", "2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.31", "2.5.29.32", "2.5.29.35", "2.5.29.37",
    "1.3.6.1.5.5.7.1.1",
];

#[derive(Debug, Clone)]
pub struct Certificate {
    pub raw: Vec<u8>,
    tbs: (usize, usize),
    pub serial: Vec<u8>,
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    pub not_before: i64,
    pub not_after: i64,
    pub key: Option<RsaKey>,
    pub key_alg: String,
    pub sig_alg: String,
    pub signature: Vec<u8>,
    pub eku: Option<Vec<String>>,
    /// basicConstraints: (cA, pathLenConstraint).
    pub basic: Option<(bool, Option<u64>)>,
    /// keyUsage bit string (first byte holds digitalSignature=0x80 .. keyCertSign=0x04).
    pub key_usage: Option<Vec<u8>>,
    pub ski: Option<Vec<u8>>,
    pub aki: Option<Vec<u8>>,
    pub version: u64,
    /// Critical extensions we do not understand.
    pub unknown_critical: Vec<String>,
}

impl Certificate {
    pub fn parse(raw: &[u8]) -> Result<Certificate> {
        let outer = Tlv::parse_all(raw)?.expect(der::SEQUENCE)?;
        let mut r = outer.reader();
        let tbs = r.expect(der::SEQUENCE)?;
        let (sig_alg, _) = der::read_alg(&mut r)?;
        let signature = der::bit_string(r.expect(der::BIT_STRING)?.content)?.to_vec();
        r.finish()?;
        let tbs_off = tbs.raw.as_ptr() as usize - raw.as_ptr() as usize;

        let mut t = tbs.reader();
        let version = match t.optional(der::ctx(0))? {
            Some(v) => der::small_uint(Tlv::parse_all(v.content)?.expect(der::INTEGER)?.content)?,
            None => 0,
        };
        let serial = t.expect(der::INTEGER)?.content.to_vec();
        let (inner_alg, _) = der::read_alg(&mut t)?;
        if inner_alg != sig_alg {
            return err("certificate signature algorithms differ");
        }
        let issuer = t.expect(der::SEQUENCE)?.raw.to_vec();
        let validity = t.expect(der::SEQUENCE)?;
        let mut v = validity.reader();
        let not_before = der::time(&v.read()?)?;
        let not_after = der::time(&v.read()?)?;
        v.finish()?;
        let subject = t.expect(der::SEQUENCE)?.raw.to_vec();
        let spki = t.expect(der::SEQUENCE)?;
        let mut s = spki.reader();
        let (key_alg, _) = der::read_alg(&mut s)?;
        let bits = der::bit_string(s.expect(der::BIT_STRING)?.content)?;
        s.finish()?;
        let key = if key_alg == crypto::OID_RSA { Some(RsaKey::from_spki_bits(bits)?) } else { None };
        t.optional(der::ctx_prim(1))?;
        t.optional(der::ctx_prim(2))?;
        let mut cert = Certificate {
            raw: raw.to_vec(),
            tbs: (tbs_off, tbs.raw.len()),
            serial,
            issuer,
            subject,
            not_before,
            not_after,
            key,
            key_alg,
            sig_alg,
            signature,
            eku: None,
            basic: None,
            key_usage: None,
            ski: None,
            aki: None,
            version,
            unknown_critical: Vec::new(),
        };
        if let Some(ext) = t.optional(der::ctx(3))? {
            let list = Tlv::parse_all(ext.content)?.expect(der::SEQUENCE)?;
            let mut l = list.reader();
            let mut seen: Vec<String> = Vec::new();
            while !l.is_empty() {
                let e = l.expect(der::SEQUENCE)?;
                let mut er = e.reader();
                let oid = der::read_oid(&mut er)?;
                // RFC 5280 4.2: an extension must not appear more than once
                if seen.contains(&oid) {
                    return err(format!("duplicate certificate extension {oid}"));
                }
                seen.push(oid.clone());
                let critical = match er.optional(der::BOOLEAN)? {
                    Some(b) => der::boolean(&b)?,
                    None => false,
                };
                let val = er.expect(der::OCTET_STRING)?.content;
                er.finish()?;
                cert.extension(&oid, val)?;
                if critical && !KNOWN_EXTENSIONS.contains(&oid.as_str()) {
                    cert.unknown_critical.push(oid);
                }
            }
        }
        t.finish()?;
        Ok(cert)
    }

    fn extension(&mut self, oid: &str, val: &[u8]) -> Result<()> {
        match oid {
            "2.5.29.37" => {
                let seq = Tlv::parse_all(val)?.expect(der::SEQUENCE)?;
                let mut r = seq.reader();
                let mut v = Vec::new();
                while !r.is_empty() {
                    v.push(der::read_oid(&mut r)?);
                }
                self.eku = Some(v);
            }
            "2.5.29.19" => {
                let seq = Tlv::parse_all(val)?.expect(der::SEQUENCE)?;
                let mut r = seq.reader();
                let ca = match r.optional(der::BOOLEAN)? {
                    Some(b) => der::boolean(&b)?,
                    None => false,
                };
                let len = match r.optional(der::INTEGER)? {
                    Some(i) => Some(der::small_uint(i.content)?),
                    None => None,
                };
                r.finish()?;
                self.basic = Some((ca, len));
            }
            "2.5.29.15" => {
                let b = Tlv::parse_all(val)?.expect(der::BIT_STRING)?;
                // unused bits are allowed here; keep the bytes as they are
                self.key_usage = Some(b.content.get(1..).unwrap_or_default().to_vec());
            }
            "2.5.29.14" => self.ski = Some(Tlv::parse_all(val)?.expect(der::OCTET_STRING)?.content.to_vec()),
            "2.5.29.35" => {
                let seq = Tlv::parse_all(val)?.expect(der::SEQUENCE)?;
                let mut r = seq.reader();
                if let Some(k) = r.optional(der::ctx_prim(0))? {
                    self.aki = Some(k.content.to_vec());
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn tbs(&self) -> &[u8] {
        &self.raw[self.tbs.0..self.tbs.0 + self.tbs.1]
    }

    /// Verifies this certificate's signature with the issuer's key.
    pub fn signed_by(&self, issuer: &Certificate) -> Result<bool> {
        let Some(key) = &issuer.key else {
            return err(format!("issuer key algorithm {} is not supported", issuer.key_alg));
        };
        let alg = crypto::sig_hash(&self.sig_alg, None)?;
        Ok(key.verify(alg, &alg.digest(self.tbs()), &self.signature))
    }

    pub fn sig_hash(&self) -> Option<HashAlg> {
        crypto::sig_hash(&self.sig_alg, None).ok()
    }

    pub fn self_issued(&self) -> bool {
        self.subject == self.issuer
    }

    pub fn is_ca(&self) -> bool {
        match self.basic {
            Some((ca, _)) => ca,
            // no basicConstraints: not a CA (trusted roots are matched directly, never through this)
            None => false,
        }
    }

    /// keyUsage allows signing data (digitalSignature); no keyUsage extension means unrestricted.
    pub fn can_sign_data(&self) -> bool {
        match &self.key_usage {
            Some(k) => k.first().is_some_and(|b| b & 0x80 != 0),
            None => true,
        }
    }

    pub fn can_sign_certs(&self) -> bool {
        match &self.key_usage {
            Some(k) => k.first().is_some_and(|b| b & 0x04 != 0),
            None => true,
        }
    }

    pub fn has_eku(&self, oid: &str) -> bool {
        match &self.eku {
            Some(v) => v.iter().any(|e| e == oid || e == EKU_ANY),
            None => true,
        }
    }

    pub fn subject_cn(&self) -> String {
        name_attr(&self.subject, "2.5.4.3").unwrap_or_else(|| name_display(&self.subject))
    }

    pub fn issuer_cn(&self) -> String {
        name_attr(&self.issuer, "2.5.4.3").unwrap_or_else(|| name_display(&self.issuer))
    }

    pub fn subject_org(&self) -> Option<String> {
        name_attr(&self.subject, "2.5.4.10")
    }

    pub fn thumbprint(&self) -> String {
        hex::encode_upper(HashAlg::Sha1.digest(&self.raw))
    }
}

fn name_entries(name: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(seq) = Tlv::parse_all(name) else { return out };
    let mut r = seq.reader();
    while let Ok(set) = r.read() {
        let mut s = set.reader();
        while let Ok(atv) = s.read() {
            let mut a = atv.reader();
            let (Ok(oid), Ok(val)) = (der::read_oid(&mut a), a.read()) else { continue };
            if let Some(v) = der::string(&val) {
                out.push((oid, v));
            }
        }
    }
    out
}

/// Last value of an attribute in a DER Name.
pub fn name_attr(name: &[u8], oid: &str) -> Option<String> {
    name_entries(name).into_iter().rev().find(|(o, _)| o == oid).map(|(_, v)| v)
}

/// Short one-line form of a DER Name.
pub fn name_display(name: &[u8]) -> String {
    let short = |o: &str| match o {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "0.9.2342.19200300.100.1.25" => "DC",
        _ => "?",
    };
    name_entries(name).iter().map(|(o, v)| format!("{}={v}", short(o))).collect::<Vec<_>>().join(", ")
}
