//! Signature checks against real catalogs (virtio-win 0.1.302) and manipulated copies.

use lean11_sign::cms::{self, SignedData};
use lean11_sign::der::{self, Tlv};
use lean11_sign::{PackageReport, Status, Trust, TrustStore, authenticode, catalog::MemberKind, verify_package_with};
use std::collections::HashMap;
use std::path::Path;

fn at(s: &str) -> i64 {
    der::time(&Tlv { tag: der::GENERALIZED_TIME, content: s.as_bytes(), raw: &[] }).unwrap()
}

fn now() -> i64 {
    at("20261217120000Z")
}

fn load(dir: &str) -> HashMap<String, Vec<u8>> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(dir);
    std::fs::read_dir(&base)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap())
        })
        .collect()
}

fn check(files: &HashMap<String, Vec<u8>>, cat: Option<&str>, members: &[&str], t: i64) -> PackageReport {
    let names: Vec<String> = members.iter().map(|s| s.to_string()).collect();
    let mut read = |n: &str| files.get(n).cloned().ok_or_else(|| "missing".to_string());
    verify_package_with(cat, &names, &mut read, &TrustStore::microsoft(), t)
}

fn pvpanic(files: &HashMap<String, Vec<u8>>) -> PackageReport {
    check(files, Some("pvpanic.cat"), &["pvpanic.inf", "pvpanic.sys"], now())
}

fn offset(buf: &[u8], part: &[u8]) -> usize {
    part.as_ptr() as usize - buf.as_ptr() as usize
}

fn find(buf: &[u8], needle: &[u8]) -> usize {
    buf.windows(needle.len()).position(|w| w == needle).unwrap()
}

#[test]
fn whql_package_is_microsoft_signed() {
    let f = load("pvpanic");
    let r = pvpanic(&f);
    assert_eq!(r.status, Status::SignedMicrosoft, "{:?}", r.reason);
    assert!(r.windows_driver_eku);
    assert!(r.weak.is_empty(), "{:?}", r.weak);
    assert!(r.files.iter().all(|x| x.ok));
    assert_eq!(r.files[1].kind, Some(MemberKind::Pe));
    assert_eq!(r.files[0].kind, Some(MemberKind::Flat));
    let s = r.signature.unwrap();
    assert_eq!(s.signer, "Microsoft Windows Hardware Compatibility Publisher");
    assert_eq!(s.chain.root, "Microsoft Root Certificate Authority 2010");
    assert_eq!(s.timestamp.unwrap().kind, lean11_sign::verify::TimestampKind::Rfc3161);
}

#[test]
fn timestamp_time_is_used_instead_of_now() {
    let f = load("pvpanic");
    // the signer certificate ends in 2027; the timestamp is from 2026
    let r = check(&f, Some("pvpanic.cat"), &["pvpanic.inf"], at("20341001000000Z"));
    assert_eq!(r.status, Status::SignedMicrosoft, "{:?}", r.reason);
    let r = check(&f, Some("pvpanic.cat"), &["pvpanic.inf"], at("20000101000000Z"));
    assert_eq!(r.status, Status::SignedMicrosoft, "{:?}", r.reason);
}

#[test]
fn modified_files_are_not_covered() {
    let mut f = load("pvpanic");
    let inf = f.get_mut("pvpanic.inf").unwrap();
    inf[100] ^= 1;
    let r = pvpanic(&f);
    assert_eq!(r.status, Status::Invalid);
    assert!(!r.files[0].ok && r.files[1].ok);

    let mut f = load("pvpanic");
    let sys = f.get_mut("pvpanic.sys").unwrap();
    let mid = sys.len() / 2;
    sys[mid] ^= 0x40;
    assert_eq!(pvpanic(&f).status, Status::Invalid);
}

#[test]
fn pe_checksum_is_not_hashed() {
    let mut f = load("pvpanic");
    let sys = f.get_mut("pvpanic.sys").unwrap();
    let pe = u32::from_le_bytes(sys[0x3c..0x40].try_into().unwrap()) as usize;
    sys[pe + 24 + 64] ^= 0xff;
    let r = pvpanic(&f);
    assert_eq!(r.status, Status::SignedMicrosoft, "{:?}", r.reason);
}

#[test]
fn foreign_file_and_missing_catalog() {
    let mut f = load("pvpanic");
    f.extend(load("viostor-xp"));
    let r = check(&f, Some("pvpanic.cat"), &["pvpanic.inf", "viostor.sys"], now());
    assert_eq!(r.status, Status::Invalid);
    let r = check(&f, None, &["pvpanic.inf"], now());
    assert_eq!(r.status, Status::Unsigned);
    let r = check(&f, Some("nope.cat"), &["pvpanic.inf"], now());
    assert_eq!(r.status, Status::Invalid);
}

fn with_cat(f: &HashMap<String, Vec<u8>>, cat: Vec<u8>) -> PackageReport {
    let mut f = f.clone();
    f.insert("pvpanic.cat".into(), cat);
    pvpanic(&f)
}

#[test]
fn manipulated_catalogs_fail() {
    let f = load("pvpanic");
    let cat = f["pvpanic.cat"].clone();
    let sd = SignedData::parse_content_info(&cat).unwrap();
    let content = sd.content.unwrap();

    // a byte inside the signed CTL (member list)
    let mut m = cat.clone();
    m[offset(&cat, content.content) + content.content.len() / 3] ^= 1;
    let r = with_cat(&f, m);
    assert_eq!(r.status, Status::Invalid);
    assert!(r.reason.as_deref().unwrap_or("").starts_with("catalog:"), "{:?}", r.reason);

    // the signature value
    let mut m = cat.clone();
    m[offset(&cat, sd.signers[0].signature) + 7] ^= 1;
    let r = with_cat(&f, m);
    assert!(r.reason.as_deref().unwrap_or("").contains("signature value is invalid"), "{:?}", r.reason);

    // a signed attribute
    let mut m = cat.clone();
    let attrs = sd.signers[0].signed_attrs_raw.unwrap();
    m[offset(&cat, attrs) + attrs.len() - 2] ^= 1;
    assert_eq!(with_cat(&f, m).status, Status::Invalid);

    // the RFC 3161 timestamp signature
    let tsa = cms::find_attr(&sd.signers[0].unsigned_attrs, cms::OID_RFC3161_COUNTER_SIGN).unwrap();
    let token = SignedData::from_content_info(tsa.values[0]).unwrap();
    let mut m = cat.clone();
    m[offset(&cat, token.signers[0].signature) + 3] ^= 1;
    let r = with_cat(&f, m);
    assert!(r.reason.as_deref().unwrap_or("").contains("timestamp"), "{:?}", r.reason);

    // the signature of the intermediate CA certificate
    let ca = sd.certs.iter().find(|c| c.subject_cn().contains("Third Party Component CA")).unwrap();
    let mut m = cat.clone();
    m[find(&cat, &ca.raw) + ca.raw.len() - 5] ^= 1;
    let r = with_cat(&f, m);
    assert_eq!(r.status, Status::Invalid, "{:?}", r.reason);
}

#[test]
fn damaged_catalogs_do_not_panic() {
    let f = load("pvpanic");
    let cat = f["pvpanic.cat"].clone();
    for len in [0, 1, 2, 10, 100, cat.len() / 2, cat.len() - 1] {
        assert_eq!(with_cat(&f, cat[..len].to_vec()).status, Status::Invalid);
    }
    let mut trailing = cat.clone();
    trailing.push(0);
    assert_eq!(with_cat(&f, trailing).status, Status::Invalid);
    for i in (0..cat.len()).step_by(53) {
        for x in [0x01u8, 0x80, 0xff] {
            let mut m = cat.clone();
            m[i] ^= x;
            let _ = with_cat(&f, m);
        }
    }
}

#[test]
fn cross_signed_legacy_package() {
    let f = load("viostor-xp");
    let r = check(&f, Some("viostor.cat"), &["viostor.inf", "viostor.sys"], now());
    assert_eq!(r.status, Status::SignedThirdParty, "{:?}", r.reason);
    assert!(r.reason.as_deref().unwrap().contains("cross-signing"));
    let s = r.signature.as_ref().unwrap();
    assert_eq!(s.chain.root, "Microsoft Code Verification Root");
    // VeriSign timestamp from 2012 with a bare SHA-1 digest in the RSA block
    assert_eq!(s.timestamp.as_ref().unwrap().kind, lean11_sign::verify::TimestampKind::Authenticode);
    assert!(!r.weak.is_empty());
    assert!(r.files.iter().all(|x| x.ok));
}

#[test]
fn self_signed_vendor_root() {
    let f = load("balloon-2k12");
    let r = check(&f, Some("balloon.cat"), &["balloon.sys"], now());
    assert_eq!(r.status, Status::SignedThirdParty, "{:?}", r.reason);
    assert_eq!(r.signature.unwrap().chain.root, "Red Hat Inc.");
    // virtio-win ships this INF with a hash that is not in its catalog (Windows agrees)
    let r = check(&f, Some("balloon.cat"), &["balloon.inf", "balloon.sys"], now());
    assert_eq!(r.status, Status::Invalid);
}

#[test]
fn catalog_for_old_windows_only_is_not_microsoft() {
    // WHQL catalog with OSAttr 2:6.0; WinVerifyTrust on Windows 11 says ERROR_APP_WRONG_OS
    let f = load("qxl-2k8r2");
    let r = check(&f, Some("qxl.cat"), &["qxl.inf"], now());
    assert_eq!(r.status, Status::SignedThirdParty, "{:?}", r.reason);
    assert!(r.reason.as_deref().unwrap().contains("OSAttr 2:6.0"));
    assert_eq!(r.signature.unwrap().chain.trust, Trust::Microsoft);
}

#[test]
fn empty_file_list_is_invalid() {
    let f = load("pvpanic");
    assert_eq!(check(&f, Some("pvpanic.cat"), &[], now()).status, Status::Invalid);
}

#[test]
fn impossible_dates_are_rejected() {
    let t = |s: &str| der::time(&Tlv { tag: der::GENERALIZED_TIME, content: s.as_bytes(), raw: &[] });
    assert!(t("20260231000000Z").is_err());
    assert!(t("20250229000000Z").is_err());
    assert!(t("20240229000000Z").is_ok());
    assert!(t("20260431000000Z").is_err());
}

#[test]
fn certificate_table_inside_the_image_is_rejected() {
    // a catalog-signed PE without certificate table: insert bytes at a section's raw data and
    // declare them as certificate table; the hash must not stay the same
    let sys = load("pvpanic").remove("pvpanic.sys").unwrap();
    let pe = u32::from_le_bytes(sys[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = pe + 24;
    let magic = u16::from_le_bytes(sys[opt..opt + 2].try_into().unwrap());
    let secdir = opt + if magic == 0x20b { 112 } else { 96 } + 4 * 8;
    let mut base = sys.clone();
    let (off, size) = (
        u32::from_le_bytes(base[secdir..secdir + 4].try_into().unwrap()) as usize,
        u32::from_le_bytes(base[secdir + 4..secdir + 8].try_into().unwrap()) as usize,
    );
    if off != 0 {
        // drop the embedded signature so the file looks like a catalog-only driver
        base.truncate(off);
        base[secdir..secdir + 8].fill(0);
        assert_eq!(off + size, sys.len());
    }
    let h = authenticode::pe_hash(&base, lean11_sign::crypto::HashAlg::Sha256).unwrap();
    let opt_size = u16::from_le_bytes(base[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let sh = opt + opt_size;
    let p = u32::from_le_bytes(base[sh + 20..sh + 24].try_into().unwrap()) as usize;
    let evil = vec![0xccu8; 64];
    let mut m = base[..p].to_vec();
    m.extend_from_slice(&evil);
    m.extend_from_slice(&base[p..]);
    m[secdir..secdir + 4].copy_from_slice(&(p as u32).to_le_bytes());
    m[secdir + 4..secdir + 8].copy_from_slice(&(evil.len() as u32).to_le_bytes());
    assert_ne!(authenticode::pe_hash(&m, lean11_sign::crypto::HashAlg::Sha256).as_deref(), Some(h.as_slice()));
    assert_ne!(authenticode::file_hash(&m, lean11_sign::crypto::HashAlg::Sha256), h);

    // a certificate table at the file end but inside SizeOfHeaders (bytes the loader maps) is refused
    let mut m = base.clone();
    let table = m.len();
    m.extend_from_slice(&[0u8; 64]);
    m[secdir..secdir + 4].copy_from_slice(&(table as u32).to_le_bytes());
    m[secdir + 4..secdir + 8].copy_from_slice(&64u32.to_le_bytes());
    assert!(authenticode::pe_hash(&m, lean11_sign::crypto::HashAlg::Sha256).is_some());
    m[opt + 60..opt + 64].copy_from_slice(&((table + 16) as u32).to_le_bytes());
    assert!(authenticode::pe_hash(&m, lean11_sign::crypto::HashAlg::Sha256).is_none());
}

#[test]
fn embedded_pe_signatures() {
    let store = TrustStore::microsoft();
    let sys = load("pvpanic").remove("pvpanic.sys").unwrap();
    let sigs = authenticode::verify_pe(&sys, &store, now(), lean11_sign::DRIVER_PURPOSES).unwrap();
    assert!(!sigs.is_empty());
    assert_eq!(sigs[0].as_ref().unwrap().trust(), Trust::Microsoft);

    let mut bad = sys.clone();
    bad[0x400 + 17] ^= 1;
    let sigs = authenticode::verify_pe(&bad, &store, now(), lean11_sign::DRIVER_PURPOSES).unwrap();
    assert!(!sigs.is_empty() && sigs.iter().all(|s| s.is_err()));

    let inf = load("pvpanic").remove("pvpanic.inf").unwrap();
    assert!(authenticode::verify_pe(&inf, &store, now(), lean11_sign::DRIVER_PURPOSES).is_err());
}
