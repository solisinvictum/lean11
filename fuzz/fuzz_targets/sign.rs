//! DER, X.509, PKCS#7/CMS, catalogs (CTL) and Authenticode on untrusted bytes.
#![no_main]
use lean11_sign::{TrustStore, authenticode, catalog, cms, x509};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static STORES: OnceLock<(TrustStore, TrustStore)> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let (ms, public) = STORES.get_or_init(|| (TrustStore::microsoft(), TrustStore::public_code_signing()));
    let now = 1_798_000_000;
    if let Ok(c) = x509::Certificate::parse(data) {
        let _ = (c.subject_cn(), c.issuer_cn(), c.subject_org(), c.thumbprint(), c.is_ca(), c.self_issued());
        let _ = c.signed_by(&c);
    }
    let _ = x509::name_display(data);
    if let Ok(sd) = cms::SignedData::parse_content_info(data) {
        let _ = sd.content_octets();
    }
    let _ = cms::parse_tst_info(data);
    let _ = catalog::parse_catalog_unverified(data);
    let _ = catalog::verify_catalog(data, ms, now, &[]);
    if authenticode::is_pe(data) {
        let _ = authenticode::pe_hash(data, lean11_sign::crypto::HashAlg::Sha256);
        let _ = authenticode::verify_pe(data, public, now, &[x509::EKU_CODE_SIGNING]);
    }
});
