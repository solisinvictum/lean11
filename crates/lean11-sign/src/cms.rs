//! PKCS#7 / CMS SignedData as used by Authenticode, catalogs and RFC 3161 timestamps.

use crate::crypto::{self, HashAlg};
use crate::der::{self, Result, Tlv, err};
use crate::x509::Certificate;

pub const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
pub const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
pub const OID_COUNTER_SIGNATURE: &str = "1.2.840.113549.1.9.6";
pub const OID_RFC3161_COUNTER_SIGN: &str = "1.3.6.1.4.1.311.3.3.1";
pub const OID_NESTED_SIGNATURE: &str = "1.3.6.1.4.1.311.2.4.1";
pub const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";

#[derive(Debug, Clone)]
pub struct Attribute<'a> {
    pub oid: String,
    pub values: Vec<Tlv<'a>>,
}

fn read_attrs<'a>(content: &'a [u8]) -> Result<Vec<Attribute<'a>>> {
    let mut r = der::Reader::new(content);
    let mut out = Vec::new();
    while !r.is_empty() {
        let a = r.expect(der::SEQUENCE)?;
        let mut ar = a.reader();
        let oid = der::read_oid(&mut ar)?;
        let set = ar.expect(der::SET)?;
        ar.finish()?;
        let mut sr = set.reader();
        let mut values = Vec::new();
        while !sr.is_empty() {
            values.push(sr.read()?);
        }
        out.push(Attribute { oid, values });
    }
    Ok(out)
}

pub fn find_attr<'x, 'a>(attrs: &'x [Attribute<'a>], oid: &str) -> Option<&'x Attribute<'a>> {
    attrs.iter().find(|a| a.oid == oid)
}

#[derive(Debug, Clone)]
pub enum SignerId {
    IssuerSerial { issuer: Vec<u8>, serial: Vec<u8> },
    KeyId(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct SignerInfo<'a> {
    pub sid: SignerId,
    pub digest_alg: Result<HashAlg>,
    /// Raw `[0] IMPLICIT` signed attributes (tag 0xA0).
    pub signed_attrs_raw: Option<&'a [u8]>,
    pub signed_attrs: Vec<Attribute<'a>>,
    pub sig_alg: String,
    pub signature: &'a [u8],
    pub unsigned_attrs: Vec<Attribute<'a>>,
}

impl<'a> SignerInfo<'a> {
    pub fn parse(t: Tlv<'a>) -> Result<Self> {
        let mut r = t.expect(der::SEQUENCE)?.reader();
        r.expect(der::INTEGER)?;
        let sid = match r.peek_tag() {
            Some(der::SEQUENCE) => {
                let s = r.read()?;
                let mut sr = s.reader();
                let issuer = sr.expect(der::SEQUENCE)?.raw.to_vec();
                let serial = sr.expect(der::INTEGER)?.content.to_vec();
                sr.finish()?;
                SignerId::IssuerSerial { issuer, serial }
            }
            Some(t) if t == der::ctx_prim(0) => SignerId::KeyId(r.read()?.content.to_vec()),
            _ => return err("invalid signer identifier"),
        };
        let (dalg, _) = der::read_alg(&mut r)?;
        let signed = r.optional(der::ctx(0))?;
        let (sig_alg, _) = der::read_alg(&mut r)?;
        let signature = r.expect(der::OCTET_STRING)?.content;
        let unsigned = r.optional(der::ctx(1))?;
        r.finish()?;
        Ok(SignerInfo {
            sid,
            digest_alg: HashAlg::from_oid(&dalg),
            signed_attrs_raw: signed.map(|s| s.raw),
            signed_attrs: match signed {
                Some(s) => read_attrs(s.content)?,
                None => Vec::new(),
            },
            sig_alg,
            signature,
            unsigned_attrs: match unsigned {
                Some(u) => read_attrs(u.content)?,
                None => Vec::new(),
            },
        })
    }

    pub fn find_cert<'c>(&self, certs: &'c [Certificate]) -> Option<&'c Certificate> {
        certs.iter().find(|c| match &self.sid {
            SignerId::IssuerSerial { issuer, serial } => &c.issuer == issuer && &c.serial == serial,
            SignerId::KeyId(k) => c.ski.as_ref() == Some(k),
        })
    }

    /// Checks the signature over `content` (the eContent octets) with `cert`.
    /// `content_type` is compared with the contentType attribute when signed attributes exist.
    pub fn verify(&self, cert: &Certificate, content: &[u8], content_type: Option<&str>) -> Result<HashAlg> {
        self.verify_impl(cert, content, content_type, false)
    }

    /// `verify` for a legacy Authenticode countersignature (accepts the bare SHA-1 digest).
    pub fn verify_countersignature(&self, cert: &Certificate, content: &[u8]) -> Result<HashAlg> {
        self.verify_impl(cert, content, None, true)
    }

    fn verify_impl(&self, cert: &Certificate, content: &[u8], content_type: Option<&str>, legacy: bool) -> Result<HashAlg> {
        let alg = self.digest_alg.clone()?;
        let digest = alg.digest(content);
        let signed_digest = match self.signed_attrs_raw {
            Some(raw) => {
                let md = find_attr(&self.signed_attrs, OID_MESSAGE_DIGEST)
                    .and_then(|a| a.values.first())
                    .ok_or_else(|| der::Error("signed attributes without messageDigest".into()))?
                    .expect(der::OCTET_STRING)?;
                if md.content != digest.as_slice() {
                    return err("message digest does not match the signed content");
                }
                if let Some(ct) = content_type {
                    let attr = find_attr(&self.signed_attrs, OID_CONTENT_TYPE)
                        .and_then(|a| a.values.first())
                        .ok_or_else(|| der::Error("signed attributes without contentType".into()))?;
                    if der::oid_string(attr.expect(der::OID)?.content)? != ct {
                        return err("contentType attribute does not match the content");
                    }
                }
                // the signature covers the attributes encoded as SET OF, not as [0]
                let mut set = raw.to_vec();
                set[0] = der::SET;
                alg.digest(&set)
            }
            None => digest,
        };
        let Some(key) = &cert.key else {
            return err(format!("signer key algorithm {} is not supported", cert.key_alg));
        };
        let halg = crypto::sig_hash(&self.sig_alg, Some(alg))?;
        if halg != alg {
            return err("signature and digest algorithms differ");
        }
        let ok = if legacy {
            key.verify_legacy(alg, &signed_digest, self.signature)
        } else {
            key.verify(alg, &signed_digest, self.signature)
        };
        if !ok {
            return err("signature value is invalid");
        }
        Ok(alg)
    }
}

#[derive(Debug, Clone)]
pub struct SignedData<'a> {
    pub content_type: String,
    /// eContent element (OCTET STRING for CMS, SEQUENCE for Authenticode/catalogs), if present.
    pub content: Option<Tlv<'a>>,
    pub certs: Vec<Certificate>,
    pub signers: Vec<SignerInfo<'a>>,
}

impl<'a> SignedData<'a> {
    /// Parses a ContentInfo with signedData.
    pub fn parse_content_info(b: &'a [u8]) -> Result<Self> {
        Self::from_content_info(Tlv::parse_all(b)?)
    }

    pub fn from_content_info(t: Tlv<'a>) -> Result<Self> {
        let mut r = t.expect(der::SEQUENCE)?.reader();
        if der::read_oid(&mut r)? != OID_SIGNED_DATA {
            return err("content is not PKCS#7 signedData");
        }
        let explicit = r.expect(der::ctx(0))?;
        r.finish()?;
        Self::parse(Tlv::parse_all(explicit.content)?)
    }

    fn parse(t: Tlv<'a>) -> Result<Self> {
        let mut r = t.expect(der::SEQUENCE)?.reader();
        r.expect(der::INTEGER)?;
        r.expect(der::SET)?;
        let eci = r.expect(der::SEQUENCE)?;
        let mut er = eci.reader();
        let content_type = der::read_oid(&mut er)?;
        let content = match er.optional(der::ctx(0))? {
            Some(c) => Some(Tlv::parse_all(c.content)?),
            None => None,
        };
        er.finish()?;
        let mut certs = Vec::new();
        if let Some(c) = r.optional(der::ctx(0))? {
            let mut cr = c.reader();
            while !cr.is_empty() {
                let ct = cr.read()?;
                // other certificate formats (attribute certs, [n] choices) are skipped
                if ct.tag == der::SEQUENCE {
                    certs.push(Certificate::parse(ct.raw)?);
                }
            }
        }
        r.optional(der::ctx(1))?;
        let set = r.expect(der::SET)?;
        r.finish()?;
        let mut sr = set.reader();
        let mut signers = Vec::new();
        while !sr.is_empty() {
            signers.push(SignerInfo::parse(sr.read()?)?);
        }
        if signers.is_empty() {
            return err("signedData without signer");
        }
        Ok(SignedData { content_type, content, certs, signers })
    }

    /// The octets the messageDigest covers: OCTET STRING value or the SEQUENCE body.
    pub fn content_octets(&self) -> Result<&'a [u8]> {
        Ok(self.content.ok_or_else(|| der::Error("signedData without content".into()))?.content)
    }
}

/// TSTInfo of an RFC 3161 token.
#[derive(Debug, Clone)]
pub struct TstInfo {
    pub imprint_alg: HashAlg,
    pub imprint: Vec<u8>,
    pub gen_time: i64,
}

pub fn parse_tst_info(b: &[u8]) -> Result<TstInfo> {
    let mut r = Tlv::parse_all(b)?.expect(der::SEQUENCE)?.reader();
    r.expect(der::INTEGER)?;
    der::read_oid(&mut r)?;
    let mi = r.expect(der::SEQUENCE)?;
    let mut mr = mi.reader();
    let (alg, _) = der::read_alg(&mut mr)?;
    let imprint = mr.expect(der::OCTET_STRING)?.content.to_vec();
    mr.finish()?;
    r.expect(der::INTEGER)?;
    let gen_time = der::time(&r.expect(der::GENERALIZED_TIME)?)?;
    Ok(TstInfo { imprint_alg: HashAlg::from_oid(&alg)?, imprint, gen_time })
}
