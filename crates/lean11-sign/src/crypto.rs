//! Hash algorithms and RSA PKCS#1 v1.5 signature verification (public key only).

use crate::der::{self, Error, Result, err};
use num_bigint::BigUint;
use serde::Serialize;
use sha1::Digest;

pub const OID_SHA1: &str = "1.3.14.3.2.26";
pub const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
pub const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
pub const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
pub const OID_MD5: &str = "1.2.840.113549.2.5";
pub const OID_RSA: &str = "1.2.840.113549.1.1.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub fn from_oid(oid: &str) -> Result<Self> {
        match oid {
            OID_SHA1 => Ok(HashAlg::Sha1),
            OID_SHA256 => Ok(HashAlg::Sha256),
            OID_SHA384 => Ok(HashAlg::Sha384),
            OID_SHA512 => Ok(HashAlg::Sha512),
            OID_MD5 => err("MD5 is not accepted"),
            o => err(format!("unsupported digest algorithm {o}")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            HashAlg::Sha1 => "sha1",
            HashAlg::Sha256 => "sha256",
            HashAlg::Sha384 => "sha384",
            HashAlg::Sha512 => "sha512",
        }
    }

    pub fn weak(self) -> bool {
        self == HashAlg::Sha1
    }

    pub fn hasher(self) -> Hasher {
        match self {
            HashAlg::Sha1 => Hasher::Sha1(sha1::Sha1::new()),
            HashAlg::Sha256 => Hasher::Sha256(sha2::Sha256::new()),
            HashAlg::Sha384 => Hasher::Sha384(sha2::Sha384::new()),
            HashAlg::Sha512 => Hasher::Sha512(sha2::Sha512::new()),
        }
    }

    pub fn output_len(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
            HashAlg::Sha512 => 64,
        }
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let mut h = self.hasher();
        h.update(data);
        h.finish()
    }

    /// DER DigestInfo prefixes (with and without NULL parameters) for PKCS#1 v1.5.
    fn digest_info_prefixes(self) -> [&'static [u8]; 2] {
        match self {
            HashAlg::Sha1 => [
                &[0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14],
                &[0x30, 0x1f, 0x30, 0x07, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x04, 0x14],
            ],
            HashAlg::Sha256 => [
                &[0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20],
                &[0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20],
            ],
            HashAlg::Sha384 => [
                &[0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30],
                &[0x30, 0x3f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x04, 0x30],
            ],
            HashAlg::Sha512 => [
                &[0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40],
                &[0x30, 0x4f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x04, 0x40],
            ],
        }
    }
}

pub enum Hasher {
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
}

impl Hasher {
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Sha1(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
            Hasher::Sha384(h) => h.update(data),
            Hasher::Sha512(h) => h.update(data),
        }
    }

    pub fn finish(self) -> Vec<u8> {
        match self {
            Hasher::Sha1(h) => h.finalize().to_vec(),
            Hasher::Sha256(h) => h.finalize().to_vec(),
            Hasher::Sha384(h) => h.finalize().to_vec(),
            Hasher::Sha512(h) => h.finalize().to_vec(),
        }
    }
}

/// Hash algorithm of a signature algorithm OID. Plain rsaEncryption (as used in SignerInfo) takes
/// the digest algorithm given separately.
pub fn sig_hash(sig_oid: &str, digest: Option<HashAlg>) -> Result<HashAlg> {
    match sig_oid {
        "1.2.840.113549.1.1.5" => Ok(HashAlg::Sha1),
        "1.2.840.113549.1.1.11" => Ok(HashAlg::Sha256),
        "1.2.840.113549.1.1.12" => Ok(HashAlg::Sha384),
        "1.2.840.113549.1.1.13" => Ok(HashAlg::Sha512),
        "1.3.14.3.2.29" => Ok(HashAlg::Sha1), // sha1WithRSASignature (OIW)
        OID_RSA => digest.ok_or_else(|| Error("rsaEncryption without digest algorithm".into())),
        "1.2.840.113549.1.1.4" => err("md5WithRSAEncryption is not accepted"),
        "1.2.840.113549.1.1.10" => err("RSASSA-PSS is not supported"),
        o if o.starts_with("1.2.840.10045.4.") => err("ECDSA signatures are not supported"),
        o => err(format!("unsupported signature algorithm {o}")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaKey {
    pub n: Vec<u8>,
    pub e: Vec<u8>,
}

impl RsaKey {
    /// From the BIT STRING content of a SubjectPublicKeyInfo with rsaEncryption.
    pub fn from_spki_bits(bits: &[u8]) -> Result<Self> {
        let seq = der::Tlv::parse_all(bits)?.expect(der::SEQUENCE)?;
        let mut r = seq.reader();
        let n = der::uint_bytes(r.expect(der::INTEGER)?.content)?.to_vec();
        let e = der::uint_bytes(r.expect(der::INTEGER)?.content)?.to_vec();
        r.finish()?;
        if n.len() < 128 || n.len() > 2048 {
            return err("RSA modulus size out of range");
        }
        if e.len() > 8 || e.last().is_none_or(|x| x & 1 == 0) || e == [1] {
            return err("invalid RSA public exponent");
        }
        Ok(RsaKey { n, e })
    }

    pub fn bits(&self) -> usize {
        self.n.len() * 8 - self.n[0].leading_zeros() as usize
    }

    /// PKCS#1 v1.5 verification by re-encoding: EM must equal 00 01 FF.. 00 DigestInfo exactly.
    pub fn verify(&self, alg: HashAlg, digest: &[u8], sig: &[u8]) -> bool {
        self.verify_em(&alg.digest_info_prefixes(), alg, digest, sig)
    }

    /// Like `verify`, but for SHA-1 also accepts the bare digest without DigestInfo that old
    /// VeriSign timestamp signers produced (Windows accepts it). Only for legacy
    /// countersignatures.
    pub fn verify_legacy(&self, alg: HashAlg, digest: &[u8], sig: &[u8]) -> bool {
        if alg != HashAlg::Sha1 {
            return self.verify(alg, digest, sig);
        }
        let [a, b] = alg.digest_info_prefixes();
        self.verify_em(&[&[], a, b], alg, digest, sig)
    }

    fn verify_em(&self, prefixes: &[&[u8]], alg: HashAlg, digest: &[u8], sig: &[u8]) -> bool {
        let k = self.n.len();
        if digest.len() != alg.output_len() {
            return false;
        }
        if sig.len() > k || sig.is_empty() {
            return false;
        }
        let n = BigUint::from_bytes_be(&self.n);
        let s = BigUint::from_bytes_be(sig);
        if s >= n {
            return false;
        }
        let m = s.modpow(&BigUint::from_bytes_be(&self.e), &n).to_bytes_be();
        if m.len() > k {
            return false;
        }
        let mut em = vec![0u8; k - m.len()];
        em.extend_from_slice(&m);
        prefixes.iter().any(|prefix| {
            let t_len = prefix.len() + digest.len();
            if k < t_len + 11 {
                return false;
            }
            let mut want = Vec::with_capacity(k);
            want.push(0);
            want.push(1);
            want.resize(k - t_len - 1, 0xff);
            want.push(0);
            want.extend_from_slice(prefix);
            want.extend_from_slice(digest);
            want == em
        })
    }
}
