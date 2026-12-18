//! ISO 9660 / Joliet reader (local virtio-win ISOs).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let p = format!("/dev/shm/lean11-fuzz-iso-{}", std::process::id());
    std::fs::write(&p, data).unwrap();
    if let Ok(r) = lean11_iso::Iso9660Reader::open(std::path::Path::new(&p)) {
        let _ = r.label();
        if let Ok(entries) = r.walk() {
            for e in entries.iter().take(32) {
                let _ = r.read_file(e);
            }
        }
    }
});
