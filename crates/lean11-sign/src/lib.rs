//! Signature checks for driver packages and installers without WinVerifyTrust: catalog PKCS#7
//! (CTL) and Authenticode, chains to the Microsoft roots, RFC 3161 and legacy timestamps.
//!
//! Not covered: revocation (CRL/OCSP), Windows' disallowed-certificate list and the code
//! integrity policies that decide what the kernel loads.

pub mod authenticode;
pub mod catalog;
pub mod cms;
pub mod crypto;
pub mod der;
pub mod verify;
pub mod x509;

use catalog::MemberKind;
use crypto::HashAlg;
use serde::Serialize;
use std::path::Path;
pub use verify::{Signature, Trust, TrustStore};

/// Key usages a driver catalog signer may have.
pub const DRIVER_PURPOSES: &[&str] =
    &[x509::EKU_CODE_SIGNING, x509::EKU_WHQL, x509::EKU_ATTESTED, x509::EKU_SYSTEM, x509::EKU_EXTENDED];
/// Usages that mark a signature from the Windows hardware program (WHQL, attestation, inbox).
pub const WINDOWS_DRIVER_EKUS: &[&str] = &[x509::EKU_WHQL, x509::EKU_ATTESTED, x509::EKU_SYSTEM, x509::EKU_EXTENDED];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// Catalog valid, chain to a Microsoft root, all files are members.
    SignedMicrosoft,
    /// Catalog valid and all files are members, but the root is not a Microsoft root.
    SignedThirdParty,
    /// No catalog.
    Unsigned,
    /// Catalog broken, signature invalid, or files that are not in the catalog.
    Invalid,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::SignedMicrosoft => "signed (Microsoft)",
            Status::SignedThirdParty => "signed (third party)",
            Status::Unsigned => "unsigned",
            Status::Invalid => "invalid signature",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileCheck {
    pub path: String,
    pub ok: bool,
    pub kind: Option<MemberKind>,
    pub alg: Option<HashAlg>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageReport {
    pub status: Status,
    pub reason: Option<String>,
    pub signature: Option<Signature>,
    /// Signer has a Windows hardware program usage (WHQL/attested/inbox).
    pub windows_driver_eku: bool,
    pub files: Vec<FileCheck>,
    pub weak: Vec<String>,
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// [`verify_package_with`] for files on disk.
pub fn verify_package(catalog: Option<&Path>, files: &[(String, &Path)], store: &TrustStore, now: i64) -> PackageReport {
    let names: Vec<String> = files.iter().map(|f| f.0.clone()).collect();
    let mut read = |name: &str| -> Result<Vec<u8>, String> {
        let p = if catalog.is_some_and(|c| c.to_string_lossy() == name) {
            catalog.unwrap()
        } else {
            files.iter().find(|f| f.0 == name).map(|f| f.1).ok_or_else(|| "unknown file".to_string())?
        };
        std::fs::read(p).map_err(|e| e.to_string())
    };
    let cat = catalog.map(|c| c.to_string_lossy().into_owned());
    verify_package_with(cat.as_deref(), &names, &mut read, store, now)
}

/// An OSAttr value (catalog level or of a checked member) that names Windows versions but none
/// of them 10.0 or later (format "2:6.1,2:6.2", platform 2 = Windows NT).
fn wrong_os<'a>(cat: &'a catalog::Catalog, members: &[&'a catalog::Member]) -> Option<String> {
    let global = cat.attributes.iter().filter(|(n, _)| n.eq_ignore_ascii_case("OSAttr")).map(|(_, v)| v);
    global.chain(members.iter().filter_map(|m| m.os.as_ref())).find(|os| !names_modern_windows(os)).cloned()
}

fn names_modern_windows(os: &str) -> bool {
    os.split(',').any(|v| {
        v.trim()
            .strip_prefix("2:")
            .and_then(|ver| ver.split('.').next())
            .and_then(|m| m.parse::<u32>().ok())
            .is_some_and(|m| m >= 10)
    })
}

/// Checks a driver package: catalog signature and catalog membership of every file. `files` are
/// the names of the INF and every file it references (not the catalog); `read` loads a file.
pub fn verify_package_with(
    catalog: Option<&str>,
    files: &[String],
    read: &mut dyn FnMut(&str) -> Result<Vec<u8>, String>,
    store: &TrustStore,
    now: i64,
) -> PackageReport {
    let mut rep = PackageReport {
        status: Status::Unsigned,
        reason: None,
        signature: None,
        windows_driver_eku: false,
        files: Vec::new(),
        weak: Vec::new(),
    };
    let Some(cat_name) = catalog else {
        rep.reason = Some("package has no catalog".into());
        return rep;
    };
    if files.is_empty() {
        rep.status = Status::Invalid;
        rep.reason = Some("no package files to check against the catalog".into());
        return rep;
    }
    let bytes = match read(cat_name) {
        Ok(b) => b,
        Err(e) => {
            rep.status = Status::Invalid;
            rep.reason = Some(format!("catalog unreadable: {e}"));
            return rep;
        }
    };
    let (cat, sig) = match catalog::verify_catalog(&bytes, store, now, DRIVER_PURPOSES) {
        Ok(x) => x,
        Err(e) => {
            rep.status = Status::Invalid;
            rep.reason = Some(format!("catalog: {e}"));
            return rep;
        }
    };
    rep.windows_driver_eku = sig.eku.iter().any(|e| WINDOWS_DRIVER_EKUS.contains(&e.as_str()));
    rep.weak = sig.weak.clone();
    let mut algs = cat.algs();
    algs.sort_by_key(|a| std::cmp::Reverse(*a as u8));
    let mut missing = 0usize;
    let mut sha1_only = false;
    let mut hit_members = Vec::new();
    for name in files {
        let data = match read(name) {
            Ok(d) => d,
            Err(e) => {
                missing += 1;
                rep.files.push(FileCheck {
                    path: name.clone(),
                    ok: false,
                    kind: None,
                    alg: None,
                    detail: Some(format!("unreadable: {e}")),
                });
                continue;
            }
        };
        let hit = algs.iter().find_map(|&a| cat.find(&authenticode::file_hash(&data, a)).map(|m| (a, m)));
        match hit {
            Some((a, m)) => {
                sha1_only |= a == HashAlg::Sha1;
                hit_members.push(m);
                rep.files.push(FileCheck { path: name.clone(), ok: true, kind: Some(m.kind), alg: Some(a), detail: None });
            }
            None => {
                missing += 1;
                rep.files.push(FileCheck {
                    path: name.clone(),
                    ok: false,
                    kind: None,
                    alg: None,
                    detail: Some("hash not in catalog (file modified or not part of the package)".into()),
                });
            }
        }
    }
    if sha1_only {
        rep.weak.push("file hashes in the catalog are sha1".into());
    }
    rep.status = match sig.trust() {
        Trust::Microsoft => Status::SignedMicrosoft,
        Trust::ThirdParty => Status::SignedThirdParty,
    };
    let wrong_os = wrong_os(&cat, &hit_members);
    if missing > 0 {
        rep.status = Status::Invalid;
        rep.reason = Some(format!("{missing} file(s) not covered by the catalog"));
    } else if sig.trust() == Trust::ThirdParty {
        rep.reason = sig.chain.notes.first().cloned();
    } else if let Some(os) = wrong_os {
        // WinVerifyTrust (DRIVER_ACTION_VERIFY) rejects such catalogs on Windows 10/11 with
        // ERROR_APP_WRONG_OS although the Microsoft signature itself is valid
        rep.status = Status::SignedThirdParty;
        rep.reason = Some(format!("catalog is signed for older Windows versions only (OSAttr {os}), not Windows 10/11"));
    }
    rep.signature = Some(sig);
    rep
}
