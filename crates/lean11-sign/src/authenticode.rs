//! Authenticode for PE files: image hash and embedded signatures (WIN_CERTIFICATE).

use crate::catalog::{OID_SPC_INDIRECT_DATA, OID_SPC_PE_IMAGE_DATA, parse_indirect_data};
use crate::cms::{self, SignedData};
use crate::crypto::HashAlg;
use crate::der::{self, Result, err};
use crate::verify::{Signature, TrustStore, verify_signed_data};

/// Offsets that the Authenticode image hash leaves out.
#[derive(Debug, Clone, Copy)]
struct PeLayout {
    checksum: usize,
    secdir: Option<usize>,
    /// Certificate table (file offset, size), validated to lie inside the file.
    certs: Option<(usize, usize)>,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

fn layout(b: &[u8]) -> Option<PeLayout> {
    if b.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = u32_at(b, 0x3c)? as usize;
    if b.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let opt = pe.checked_add(24)?;
    let opt_size = u16_at(b, pe.checked_add(20)?)? as usize;
    let (nrva_off, dirs) = match u16_at(b, opt)? {
        0x10b => (opt + 92, opt + 96),
        0x20b => (opt + 108, opt + 112),
        _ => return None,
    };
    let checksum = opt + 64;
    b.get(checksum..checksum + 4)?;
    let nrva = u32_at(b, nrva_off)? as usize;
    let secdir = dirs + 4 * 8;
    if nrva <= 4 || secdir + 8 > opt + opt_size || secdir + 8 > b.len() {
        return Some(PeLayout { checksum, secdir: None, certs: None });
    }
    let off = u32_at(b, secdir)? as usize;
    let size = u32_at(b, secdir + 4)? as usize;
    let certs = if off != 0 && size != 0 {
        let end = off.checked_add(size)?;
        // the certificate table is excluded from the hash: it must sit at the end of the file,
        // behind the headers and all section data, or bytes the loader maps could hide in it
        let nsec = u16_at(b, pe.checked_add(6)?)? as usize;
        let sec_table = opt.checked_add(opt_size)?;
        let mut data_end = sec_table.checked_add(nsec.checked_mul(40)?)?;
        // the loader maps SizeOfHeaders bytes from the file start, also past the section table
        data_end = data_end.max(u32_at(b, opt.checked_add(60)?)? as usize);
        for i in 0..nsec {
            let sh = sec_table + i * 40;
            let raw_size = u32_at(b, sh.checked_add(16)?)? as usize;
            let raw_ptr = u32_at(b, sh.checked_add(20)?)? as usize;
            if raw_size != 0 {
                data_end = data_end.max(raw_ptr.checked_add(raw_size)?);
            }
        }
        if off < secdir + 8 || off < data_end || end != b.len() {
            return None;
        }
        Some((off, size))
    } else {
        None
    };
    Some(PeLayout { checksum, secdir: Some(secdir), certs })
}

pub fn is_pe(b: &[u8]) -> bool {
    layout(b).is_some()
}

/// Authenticode image hash (None when `b` is not a well-formed PE). Hashes the file linearly
/// without the checksum, the security directory entry and the certificate table, like
/// WinVerifyTrust and CryptCATAdminCalcHashFromFileHandle.
pub fn pe_hash(b: &[u8], alg: HashAlg) -> Option<Vec<u8>> {
    let l = layout(b)?;
    let mut h = alg.hasher();
    h.update(&b[..l.checksum]);
    match l.secdir {
        Some(sd) => {
            h.update(&b[l.checksum + 4..sd]);
            match l.certs {
                Some((off, size)) => {
                    h.update(&b[sd + 8..off]);
                    h.update(&b[off + size..]);
                }
                None => h.update(&b[sd + 8..]),
            }
        }
        None => h.update(&b[l.checksum + 4..]),
    }
    Some(h.finish())
}

/// Catalog hash of a file: Authenticode hash for PE files, plain hash otherwise.
pub fn file_hash(b: &[u8], alg: HashAlg) -> Vec<u8> {
    pe_hash(b, alg).unwrap_or_else(|| alg.digest(b))
}

/// PKCS#7 blobs of the WIN_CERT_TYPE_PKCS_SIGNED_DATA entries in the certificate table.
fn embedded_blobs(b: &[u8]) -> Result<Vec<&[u8]>> {
    let Some(l) = layout(b) else { return err("not a PE file") };
    let Some((off, size)) = l.certs else { return Ok(Vec::new()) };
    let table = &b[off..off + size];
    let mut out = Vec::new();
    let mut p = 0usize;
    while p + 8 <= table.len() {
        let len = u32_at(table, p).unwrap_or(0) as usize;
        let rev = u16_at(table, p + 4).unwrap_or(0);
        let typ = u16_at(table, p + 6).unwrap_or(0);
        let end = p.checked_add(len);
        if len < 8 || end.is_none_or(|e| e > table.len()) {
            return err("malformed certificate table");
        }
        if typ == 2 && (rev == 0x200 || rev == 0x100) {
            let blob = &table[p + 8..p + len];
            // the blob may carry padding after the DER element
            let mut r = der::Reader::new(blob);
            out.push(r.read()?.raw);
        }
        let Some(next) = len.checked_add(7).map(|l| l & !7).and_then(|l| p.checked_add(l)) else {
            return err("malformed certificate table");
        };
        p = next;
        if out.len() > MAX_SIGNATURES {
            return err("too many embedded signatures");
        }
    }
    Ok(out)
}

/// Embedded signatures (primary plus nested) one PE may carry before it is rejected.
const MAX_SIGNATURES: usize = 16;

/// Image hashes per algorithm, computed once per file.
struct HashCache<'a> {
    b: &'a [u8],
    done: Vec<(HashAlg, Option<Vec<u8>>)>,
}

impl HashCache<'_> {
    fn get(&mut self, alg: HashAlg) -> Option<&[u8]> {
        let i = match self.done.iter().position(|(a, _)| *a == alg) {
            Some(i) => i,
            None => {
                self.done.push((alg, pe_hash(self.b, alg)));
                self.done.len() - 1
            }
        };
        self.done[i].1.as_deref()
    }
}

/// Verifies one Authenticode signedData against the image hash.
fn verify_blob(sd: &SignedData, hashes: &mut HashCache, store: &TrustStore, now: i64, purposes: &[&str]) -> Result<Signature> {
    let content = sd.content.ok_or_else(|| der::Error("signature without content".into()))?.expect(der::SEQUENCE)?;
    let (kind, alg, digest) = parse_indirect_data(&content)?;
    if kind != OID_SPC_PE_IMAGE_DATA {
        return err("signature is not for a PE image");
    }
    if hashes.get(alg) != Some(digest.as_slice()) {
        return err("image hash does not match the signature (file modified)");
    }
    verify_signed_data(sd, OID_SPC_INDIRECT_DATA, purposes, store, now)
}

/// Embedded signatures of a PE file (primary and nested), each verified. An empty result means
/// unsigned; per-signature errors are returned in place.
pub fn verify_pe(b: &[u8], store: &TrustStore, now: i64, purposes: &[&str]) -> Result<Vec<Result<Signature>>> {
    let mut out = Vec::new();
    let mut hashes = HashCache { b, done: Vec::new() };
    for blob in embedded_blobs(b)? {
        let sd = match SignedData::parse_content_info(blob) {
            Ok(sd) => sd,
            Err(e) => {
                out.push(Err(e));
                continue;
            }
        };
        out.push(verify_blob(&sd, &mut hashes, store, now, purposes));
        for s in &sd.signers {
            if let Some(a) = cms::find_attr(&s.unsigned_attrs, cms::OID_NESTED_SIGNATURE) {
                for v in &a.values {
                    if out.len() >= MAX_SIGNATURES {
                        return err("too many embedded signatures");
                    }
                    let r = SignedData::from_content_info(*v)
                        .and_then(|n| verify_blob(&n, &mut hashes, store, now, purposes));
                    out.push(r);
                }
            }
        }
    }
    Ok(out)
}
