//! Chain building against the embedded Microsoft roots, timestamps and the signer check.

use crate::cms::{self, SignedData, SignerInfo};
use crate::crypto::HashAlg;
use crate::der::{self, Result, err};
use crate::x509::{self, Certificate};
use serde::Serialize;

const ROOTS: &[&[u8]] = &[
    include_bytes!("../roots/MicRooCerAut_2010-06-23.crt"),
    include_bytes!("../roots/MicRooCerAut2011_2011_03_22.crt"),
    include_bytes!("../roots/MicrosoftRootCert.crt"),
    include_bytes!("../roots/MicrosoftRootAuthority.crt"),
];

/// Public code-signing roots of the CAs hardware vendors sign their installers with (Sectigo:
/// Intel; DigiCert: NVIDIA, AMD). Sectigo R46 comes from the CA's AIA URL; its key is
/// cross-certified by USERTrust RSA (Mozilla bundle). The others are from the Mozilla bundle.
const PUBLIC_ROOTS: &[&[u8]] = &[
    include_bytes!("../roots/public/SectigoPublicCodeSigningRootR46.crt"),
    include_bytes!("../roots/public/USERTrust_RSA_Certification_Authority.crt"),
    include_bytes!("../roots/public/DigiCert_Trusted_Root_G4.crt"),
    include_bytes!("../roots/public/DigiCert_Assured_ID_Root_CA.crt"),
];

/// Root of the old kernel-mode cross-signing program (cross certificates for commercial CAs).
const CROSS_ROOTS: &[&[u8]] = &[include_bytes!("../roots/MicrosoftCodeVerifRoot.crt")];

/// Microsoft root certificates the checks trust (product roots of driver, inbox and timestamp
/// signatures). Other roots are reported, never trusted.
pub struct TrustStore {
    roots: Vec<Certificate>,
    /// Recognised for the report only (chains through them stay third party).
    cross: Vec<Certificate>,
}

impl TrustStore {
    pub fn microsoft() -> Self {
        let parse = |r: &&[u8]| Certificate::parse(r).expect("embedded root parses");
        TrustStore { roots: ROOTS.iter().map(parse).collect(), cross: CROSS_ROOTS.iter().map(parse).collect() }
    }

    /// Public code-signing roots instead of Microsoft's: a chain to one of them reports
    /// [`Trust::Microsoft`] (meaning "ends at an embedded root"). Used to anchor vendor
    /// installers, never for driver packages.
    pub fn public_code_signing() -> Self {
        let parse = |r: &&[u8]| Certificate::parse(r).expect("embedded root parses");
        TrustStore { roots: PUBLIC_ROOTS.iter().map(parse).collect(), cross: Vec::new() }
    }

    pub fn roots(&self) -> &[Certificate] {
        &self.roots
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Trust {
    /// Chain ends at an embedded Microsoft root.
    Microsoft,
    /// Cryptographically valid, but the chain ends at another root or is incomplete.
    ThirdParty,
}

#[derive(Debug, Clone, Serialize)]
pub struct Chain {
    /// Subject CNs from the signer up to the root.
    pub certs: Vec<String>,
    pub root: String,
    pub trust: Trust,
    pub notes: Vec<String>,
    pub weak: Vec<String>,
}

const MAX_DEPTH: usize = 8;
/// Signature checks one chain search may spend (crafted pools could branch at every level).
const SEARCH_BUDGET: u32 = 64;

fn time_ok(c: &Certificate, at: i64) -> bool {
    c.not_before <= at && at <= c.not_after
}

/// Builds a chain from `leaf` with the certificates in `pool`, checked at time `at`.
/// `purposes`: the leaf must have one of these EKUs; CAs with an EKU extension must allow one too.
pub fn build_chain(
    leaf: &Certificate,
    pool: &[Certificate],
    store: &TrustStore,
    at: i64,
    purposes: &[&str],
) -> Result<Chain> {
    if !leaf.unknown_critical.is_empty() {
        return err(format!("signer certificate has unknown critical extensions {:?}", leaf.unknown_critical));
    }
    if !purposes.iter().any(|p| leaf.has_eku(p)) {
        return err(format!(
            "signer certificate {} lacks the required key usage ({})",
            leaf.subject_cn(),
            purposes.join(", ")
        ));
    }
    if !leaf.can_sign_data() {
        return err(format!("signer certificate {} does not allow digital signatures (keyUsage)", leaf.subject_cn()));
    }
    if !time_ok(leaf, at) {
        return err(format!(
            "signer certificate {} not valid at {} (valid {} .. {})",
            leaf.subject_cn(),
            der::fmt_time(at),
            der::fmt_time(leaf.not_before),
            der::fmt_time(leaf.not_after)
        ));
    }
    let mut path = vec![leaf];
    let mut best: Option<Chain> = None;
    let mut last_err: Option<String> = None;
    let mut budget = SEARCH_BUDGET;
    // EKU chaining: only the purposes the leaf has, narrowed by every CA with an EKU extension
    let leaf_purposes: Vec<&str> = purposes.iter().copied().filter(|p| leaf.has_eku(p)).collect();
    walk(&mut path, pool, store, at, &leaf_purposes, &mut best, &mut last_err, &mut budget);
    if budget == 0 {
        return err("certificate chain search exceeded its budget");
    }
    let mut chain = match best {
        Some(c) => c,
        None => return err(last_err.unwrap_or_else(|| "no certificate chain".into())),
    };
    if let Some(a) = leaf.sig_hash().filter(|a| a.weak()) {
        chain.weak.push(format!("{} signed with {}", leaf.subject_cn(), a.name()));
    }
    Ok(chain)
}

fn finish(path: &[&Certificate], root: &Certificate, trust: Trust, notes: Vec<String>) -> Chain {
    let mut certs: Vec<String> = path.iter().map(|c| c.subject_cn()).collect();
    if !std::ptr::eq(*path.last().unwrap(), root) && path.last().unwrap().raw != root.raw {
        certs.push(root.subject_cn());
    }
    let mut weak = Vec::new();
    for c in path {
        if let Some(k) = &c.key
            && k.bits() < 2048
        {
            weak.push(format!("{} has a {}-bit RSA key", c.subject_cn(), k.bits()));
        }
    }
    // signatures below the root (the root's self-signature does not matter)
    for c in path.iter().skip(1) {
        if c.raw != root.raw
            && let Some(a) = c.sig_hash().filter(|a| a.weak())
        {
            weak.push(format!("{} signed with {}", c.subject_cn(), a.name()));
        }
    }
    Chain { certs, root: root.subject_cn(), trust, notes, weak }
}

fn better(new: &Chain, old: &Option<Chain>) -> bool {
    match old {
        None => true,
        Some(o) => o.trust != Trust::Microsoft && new.trust == Trust::Microsoft,
    }
}

#[allow(clippy::too_many_arguments)]
fn walk<'c>(
    path: &mut Vec<&'c Certificate>,
    pool: &'c [Certificate],
    store: &'c TrustStore,
    at: i64,
    purposes: &[&str],
    best: &mut Option<Chain>,
    last_err: &mut Option<String>,
    budget: &mut u32,
) {
    if *budget == 0 || matches!(best, Some(c) if c.trust == Trust::Microsoft) {
        return;
    }
    let cur = *path.last().unwrap();
    // the certificate itself is a trusted root
    if let Some(root) = store.roots.iter().find(|r| r.raw == cur.raw) {
        let c = finish(path, root, Trust::Microsoft, Vec::new());
        if better(&c, best) {
            *best = Some(c);
        }
        return;
    }
    for root in store.roots.iter().filter(|r| r.subject == cur.issuer) {
        match cur.signed_by(root) {
            Ok(true) if time_ok(root, at) => {
                let c = finish(path, root, Trust::Microsoft, Vec::new());
                if better(&c, best) {
                    *best = Some(c);
                }
                return;
            }
            Ok(true) => *last_err = Some(format!("root {} not valid at {}", root.subject_cn(), der::fmt_time(at))),
            Ok(false) => {
                *last_err = Some(format!("signature of {} by root {} is invalid", cur.subject_cn(), root.subject_cn()))
            }
            Err(e) => *last_err = Some(e.0),
        }
    }
    for cross in store.cross.iter().filter(|r| r.subject == cur.issuer) {
        if cur.signed_by(cross).unwrap_or(false) {
            if !time_ok(cross, at) {
                *last_err = Some(format!("root {} not valid at {}", cross.subject_cn(), der::fmt_time(at)));
                continue;
            }
            let note = format!(
                "kernel-mode cross-signing ({}): Windows 10 1607 and later load such kernel drivers only \
                 with Secure Boot off or when the signing certificate was issued before 2015-07-29",
                cross.subject_cn()
            );
            let c = finish(path, cross, Trust::ThirdParty, vec![note]);
            if better(&c, best) {
                *best = Some(c);
            }
            return;
        }
    }
    if cur.self_issued() && cur.signed_by(cur).unwrap_or(false) {
        let c = finish(path, cur, Trust::ThirdParty, vec![format!("root {} is not a Microsoft root", cur.subject_cn())]);
        if better(&c, best) {
            *best = Some(c);
        }
        return;
    }
    if path.len() >= MAX_DEPTH {
        *last_err = Some("certificate chain too long".into());
        return;
    }
    for cand in pool.iter().filter(|c| c.subject == cur.issuer) {
        if path.iter().any(|p| p.raw == cand.raw) {
            continue;
        }
        if let (Some(aki), Some(ski)) = (&cur.aki, &cand.ski)
            && aki != ski
        {
            continue;
        }
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        match cur.signed_by(cand) {
            Ok(true) => {}
            Ok(false) => {
                *last_err = Some(format!("signature of {} by {} is invalid", cur.subject_cn(), cand.subject_cn()));
                continue;
            }
            Err(e) => {
                *last_err = Some(e.0);
                continue;
            }
        }
        if !cand.is_ca() || !cand.can_sign_certs() {
            *last_err = Some(format!("{} is not a CA certificate", cand.subject_cn()));
            continue;
        }
        if !cand.unknown_critical.is_empty() {
            *last_err = Some(format!("{} has unknown critical extensions", cand.subject_cn()));
            continue;
        }
        if let Some((_, Some(len))) = cand.basic
            && (path.len() - 1) as u64 > len
        {
            *last_err = Some(format!("path length constraint of {} exceeded", cand.subject_cn()));
            continue;
        }
        let narrowed: Vec<&str> = if cand.eku.is_some() {
            purposes.iter().copied().filter(|p| cand.has_eku(p)).collect()
        } else {
            purposes.to_vec()
        };
        if narrowed.is_empty() {
            *last_err = Some(format!("CA {} does not allow the required key usage", cand.subject_cn()));
            continue;
        }
        if !time_ok(cand, at) {
            *last_err = Some(format!("{} not valid at {}", cand.subject_cn(), der::fmt_time(at)));
            continue;
        }
        path.push(cand);
        walk(path, pool, store, at, &narrowed, best, last_err, budget);
        path.pop();
    }
    // incomplete chain only when no certificate of the issuer exists at all; a known issuer
    // whose signature or constraints fail makes the chain invalid
    let issuer_known = store.roots.iter().chain(&store.cross).chain(pool).any(|c| c.subject == cur.issuer);
    if !issuer_known && best.is_none() {
        let mut c = finish(path, cur, Trust::ThirdParty, Vec::new());
        c.root = cur.issuer_cn();
        c.certs.push(cur.issuer_cn());
        c.notes.push(format!("issuer {} not included in the signature", cur.issuer_cn()));
        *best = Some(c);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TimestampKind {
    Rfc3161,
    Authenticode,
}

#[derive(Debug, Clone, Serialize)]
pub struct Timestamp {
    pub time: i64,
    pub time_text: String,
    pub kind: TimestampKind,
    pub signer: String,
    pub trust: Trust,
    pub digest: HashAlg,
}

/// Verifies the timestamp countersignature of `signer`, if there is one.
fn timestamp(signer: &SignerInfo, outer_certs: &[Certificate], store: &TrustStore) -> Result<Option<Timestamp>> {
    if let Some(attr) = cms::find_attr(&signer.unsigned_attrs, cms::OID_RFC3161_COUNTER_SIGN) {
        let token = attr.values.first().ok_or_else(|| der::Error("empty RFC 3161 attribute".into()))?;
        let sd = SignedData::from_content_info(*token)?;
        if sd.content_type != cms::OID_TST_INFO {
            return err("timestamp token does not contain TSTInfo");
        }
        let tst_der = sd.content.ok_or_else(|| der::Error("timestamp without TSTInfo".into()))?.expect(der::OCTET_STRING)?;
        let tst = cms::parse_tst_info(tst_der.content)?;
        if tst.imprint != tst.imprint_alg.digest(signer.signature) {
            return err("timestamp does not cover this signature");
        }
        if sd.signers.len() != 1 {
            return err(format!("timestamp has {} signers (expected one)", sd.signers.len()));
        }
        let ts = &sd.signers[0];
        let mut pool = sd.certs.clone();
        pool.extend(outer_certs.iter().cloned());
        let cert = ts.find_cert(&pool).ok_or_else(|| der::Error("timestamp signer certificate missing".into()))?;
        let digest = ts.verify(cert, tst_der.content, Some(cms::OID_TST_INFO))?;
        let chain = build_chain(cert, &pool, store, tst.gen_time, &[x509::EKU_TIME_STAMPING])?;
        return Ok(Some(Timestamp {
            time: tst.gen_time,
            time_text: der::fmt_time(tst.gen_time),
            kind: TimestampKind::Rfc3161,
            signer: cert.subject_cn(),
            trust: chain.trust,
            digest,
        }));
    }
    if let Some(attr) = cms::find_attr(&signer.unsigned_attrs, cms::OID_COUNTER_SIGNATURE) {
        let cs = SignerInfo::parse(*attr.values.first().ok_or_else(|| der::Error("empty countersignature".into()))?)?;
        let cert = cs.find_cert(outer_certs).ok_or_else(|| der::Error("timestamp signer certificate missing".into()))?;
        let digest = cs.verify_countersignature(cert, signer.signature)?;
        let t = cms::find_attr(&cs.signed_attrs, cms::OID_SIGNING_TIME)
            .and_then(|a| a.values.first())
            .ok_or_else(|| der::Error("countersignature without signing time".into()))?;
        let time = der::time(t)?;
        let chain = build_chain(cert, outer_certs, store, time, &[x509::EKU_TIME_STAMPING])?;
        return Ok(Some(Timestamp {
            time,
            time_text: der::fmt_time(time),
            kind: TimestampKind::Authenticode,
            signer: cert.subject_cn(),
            trust: chain.trust,
            digest,
        }));
    }
    Ok(None)
}

#[derive(Debug, Clone, Serialize)]
pub struct Signature {
    pub signer: String,
    pub signer_org: Option<String>,
    pub thumbprint: String,
    pub chain: Chain,
    pub eku: Vec<String>,
    pub digest: HashAlg,
    pub timestamp: Option<Timestamp>,
    /// Time the chain was checked at (timestamp or now).
    pub checked_at: String,
    pub weak: Vec<String>,
}

impl Signature {
    pub fn trust(&self) -> Trust {
        self.chain.trust
    }
}

/// Verifies the single signer of `sd` over its content.
pub fn verify_signed_data(
    sd: &SignedData,
    content_type: &str,
    purposes: &[&str],
    store: &TrustStore,
    now: i64,
) -> Result<Signature> {
    if sd.content_type != content_type {
        return err(format!("unexpected content type {}", sd.content_type));
    }
    if sd.signers.len() != 1 {
        return err(format!("{} signers (expected one)", sd.signers.len()));
    }
    let signer = &sd.signers[0];
    let cert = signer.find_cert(&sd.certs).ok_or_else(|| der::Error("signer certificate missing".into()))?;
    let digest = signer.verify(cert, sd.content_octets()?, Some(content_type))?;
    let ts = timestamp(signer, &sd.certs, store).map_err(|e| der::Error(format!("timestamp: {e}")))?;
    let lifetime = cert.eku.as_ref().is_some_and(|e| e.iter().any(|o| o == x509::EKU_LIFETIME));
    let at = match &ts {
        Some(t) if !lifetime => t.time,
        _ => now,
    };
    let mut chain = build_chain(cert, &sd.certs, store, at, purposes)?;
    // only a Microsoft timestamp authority may move a Microsoft chain back in time; otherwise
    // the chain has to be valid now (anyone can make a self-signed timestamp with any date)
    if let Some(t) = &ts
        && at != now
        && t.trust != Trust::Microsoft
        && chain.trust == Trust::Microsoft
        && !build_chain(cert, &sd.certs, store, now, purposes).is_ok_and(|c| c.trust == Trust::Microsoft)
    {
        chain.trust = Trust::ThirdParty;
        chain.notes.push(format!(
            "the Microsoft chain is valid only at the time of a timestamp by a non-Microsoft authority ({})",
            t.signer
        ));
    }
    let mut weak = chain.weak.clone();
    if digest.weak() {
        weak.push(format!("signature digest {}", digest.name()));
    }
    Ok(Signature {
        signer: cert.subject_cn(),
        signer_org: cert.subject_org(),
        thumbprint: cert.thumbprint(),
        eku: cert.eku.clone().unwrap_or_default(),
        digest,
        timestamp: ts,
        checked_at: der::fmt_time(at),
        weak,
        chain,
    })
}
