//! Security catalogs (.cat): PKCS#7 signedData around a certificate trust list (CTL) whose
//! entries are the hashes of the member files.

use crate::cms::SignedData;
use crate::crypto::HashAlg;
use crate::der::{self, Result, Tlv, err};
use crate::verify::{Signature, TrustStore, verify_signed_data};
use serde::Serialize;
use std::collections::HashMap;

pub const OID_CTL: &str = "1.3.6.1.4.1.311.10.1";
pub const OID_CATALOG_LIST: &str = "1.3.6.1.4.1.311.12.1.1";
pub const OID_CATALOG_MEMBER_V2: &str = "1.3.6.1.4.1.311.12.1.3";
pub const OID_CAT_NAMEVALUE: &str = "1.3.6.1.4.1.311.12.2.1";
pub const OID_SPC_INDIRECT_DATA: &str = "1.3.6.1.4.1.311.2.1.4";
pub const OID_SPC_PE_IMAGE_DATA: &str = "1.3.6.1.4.1.311.2.1.15";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberKind {
    Pe,
    Flat,
}

#[derive(Debug, Clone, Serialize)]
pub struct Member {
    /// Hash as upper hex (the member tag).
    pub tag: String,
    pub alg: HashAlg,
    pub kind: MemberKind,
    /// "File" name/value attribute, informational only (membership is by hash).
    pub file: Option<String>,
    /// "OSAttr" name/value attribute (Windows versions the signature is meant for).
    pub os: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Catalog {
    pub this_update: i64,
    pub members: Vec<Member>,
    /// Catalog-level name/value attributes (OS, HWID, ...).
    pub attributes: Vec<(String, String)>,
    #[serde(skip)]
    index: HashMap<Vec<u8>, usize>,
}

impl Catalog {
    /// Member with this digest, if any.
    pub fn find(&self, digest: &[u8]) -> Option<&Member> {
        self.index.get(digest).map(|&i| &self.members[i])
    }

    pub fn algs(&self) -> Vec<HashAlg> {
        let mut v: Vec<HashAlg> = Vec::new();
        for m in &self.members {
            if !v.contains(&m.alg) {
                v.push(m.alg);
            }
        }
        v
    }
}

fn alg_for_len(n: usize) -> Result<HashAlg> {
    match n {
        20 => Ok(HashAlg::Sha1),
        32 => Ok(HashAlg::Sha256),
        48 => Ok(HashAlg::Sha384),
        64 => Ok(HashAlg::Sha512),
        _ => err(format!("member hash of {n} bytes")),
    }
}

/// CAT_NAMEVALUE: SEQUENCE { tag BMPString, flags INTEGER, value OCTET STRING (UTF-16LE) }.
fn name_value(t: &Tlv) -> Option<(String, String)> {
    let mut r = t.reader();
    let name = der::string(&r.read().ok()?)?;
    r.expect(der::INTEGER).ok()?;
    let value = der::utf16le(r.expect(der::OCTET_STRING).ok()?.content)?;
    Some((name, value))
}

/// SpcIndirectDataContent: (data type OID, DigestInfo algorithm, digest).
pub fn parse_indirect_data(t: &Tlv) -> Result<(String, HashAlg, Vec<u8>)> {
    let mut r = t.reader();
    let data = r.expect(der::SEQUENCE)?;
    let kind = der::read_oid(&mut data.reader())?;
    let di = r.expect(der::SEQUENCE)?;
    let mut dr = di.reader();
    let (alg, _) = der::read_alg(&mut dr)?;
    let digest = dr.expect(der::OCTET_STRING)?.content.to_vec();
    dr.finish()?;
    Ok((kind, HashAlg::from_oid(&alg)?, digest))
}

/// Parses the CTL (the content of the catalog's signedData).
pub fn parse_ctl(t: &Tlv) -> Result<Catalog> {
    let mut r = t.reader();
    r.optional(der::INTEGER)?;
    let usage = r.expect(der::SEQUENCE)?;
    let mut ur = usage.reader();
    let mut is_catalog = false;
    while !ur.is_empty() {
        is_catalog |= der::read_oid(&mut ur)? == OID_CATALOG_LIST;
    }
    if !is_catalog {
        return err("CTL is not a catalog list");
    }
    r.optional(der::OCTET_STRING)?;
    r.optional(der::INTEGER)?;
    let this_update = der::time(&r.read()?)?;
    if matches!(r.peek_tag(), Some(der::UTC_TIME | der::GENERALIZED_TIME)) {
        r.read()?;
    }
    // member list format: V1 tags are UTF-16 hex strings, V2 tags are the raw hash bytes
    let (subject_alg, _) = der::read_alg(&mut r)?;
    let v2 = subject_alg == OID_CATALOG_MEMBER_V2;
    let mut members = Vec::new();
    let mut index = HashMap::new();
    if let Some(list) = r.optional(der::SEQUENCE)? {
        let mut lr = list.reader();
        while !lr.is_empty() {
            let entry = lr.expect(der::SEQUENCE)?;
            let mut er = entry.reader();
            let id = er.expect(der::OCTET_STRING)?.content;
            let digest = if v2 {
                Some(id.to_vec())
            } else {
                // name-based tags (old catalogs) are not hashes and are skipped below
                // a hex-looking name is a digest only with a real hash length
                der::utf16le(id).and_then(|t| hex::decode(t).ok()).filter(|d| alg_for_len(d.len()).is_ok())
            };
            let mut file = None;
            let mut os = None;
            let mut indirect = None;
            if let Some(set) = er.optional(der::SET)? {
                for a in cms_attrs(set.content)? {
                    match a.0.as_str() {
                        OID_CAT_NAMEVALUE => {
                            for v in &a.1 {
                                match name_value(v) {
                                    Some((n, val)) if n.eq_ignore_ascii_case("File") => file = Some(val),
                                    Some((n, val)) if n.eq_ignore_ascii_case("OSAttr") => os = Some(val),
                                    _ => {}
                                }
                            }
                        }
                        OID_SPC_INDIRECT_DATA => {
                            if let Some(v) = a.1.first() {
                                indirect = Some(parse_indirect_data(v)?);
                            }
                        }
                        _ => {}
                    }
                }
            }
            er.finish()?;
            let Some(digest) = digest else { continue };
            let tag = hex::encode_upper(&digest);
            let (kind, alg) = match &indirect {
                Some((k, a, d)) => {
                    if *d != digest {
                        return err(format!("member {tag}: indirect data digest differs from the tag"));
                    }
                    (if k == OID_SPC_PE_IMAGE_DATA { MemberKind::Pe } else { MemberKind::Flat }, *a)
                }
                None => (MemberKind::Flat, alg_for_len(digest.len())?),
            };
            if alg_for_len(digest.len())? != alg {
                return err(format!("member {tag}: hash length does not fit {}", alg.name()));
            }
            index.insert(digest, members.len());
            members.push(Member { tag, alg, kind, file, os });
        }
    }
    let mut attributes = Vec::new();
    if let Some(ext) = r.optional(der::ctx(0))? {
        let list = Tlv::parse_all(ext.content)?.expect(der::SEQUENCE)?;
        let mut lr = list.reader();
        while !lr.is_empty() {
            let e = lr.expect(der::SEQUENCE)?;
            let mut er = e.reader();
            let oid = der::read_oid(&mut er)?;
            let critical = match er.optional(der::BOOLEAN)? {
                Some(b) => der::boolean(&b)?,
                None => false,
            };
            let v = er.expect(der::OCTET_STRING)?;
            er.finish()?;
            if oid == OID_CAT_NAMEVALUE {
                if let Ok(t) = Tlv::parse_all(v.content)
                    && let Some(nv) = name_value(&t)
                {
                    attributes.push(nv);
                }
            } else if critical {
                return err(format!("catalog has an unknown critical extension {oid}"));
            }
        }
    }
    r.finish()?;
    Ok(Catalog { this_update, members, attributes, index })
}

/// Attributes as (oid, values) without the borrow of cms::Attribute.
fn cms_attrs<'a>(content: &'a [u8]) -> Result<Vec<(String, Vec<Tlv<'a>>)>> {
    let mut r = der::Reader::new(content);
    let mut out = Vec::new();
    while !r.is_empty() {
        let a = r.expect(der::SEQUENCE)?;
        let mut ar = a.reader();
        let oid = der::read_oid(&mut ar)?;
        let set = ar.expect(der::SET)?;
        let mut sr = set.reader();
        let mut vals = Vec::new();
        while !sr.is_empty() {
            vals.push(sr.read()?);
        }
        out.push((oid, vals));
    }
    Ok(out)
}

/// Parses a catalog without checking its signature (for metadata of an already verified one).
pub fn parse_catalog_unverified(bytes: &[u8]) -> Result<Catalog> {
    let sd = SignedData::parse_content_info(bytes)?;
    let content = sd.content.ok_or_else(|| der::Error("catalog without content".into()))?.expect(der::SEQUENCE)?;
    parse_ctl(&content)
}

/// Parses a catalog and verifies its signature (driver purposes).
pub fn verify_catalog(bytes: &[u8], store: &TrustStore, now: i64, purposes: &[&str]) -> Result<(Catalog, Signature)> {
    let sd = SignedData::parse_content_info(bytes)?;
    let content = sd.content.ok_or_else(|| der::Error("catalog without content".into()))?.expect(der::SEQUENCE)?;
    let catalog = parse_ctl(&content)?;
    let sig = verify_signed_data(&sd, OID_CTL, purposes, store, now)?;
    Ok((catalog, sig))
}
