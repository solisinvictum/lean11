//! Cabinet reader (driver packages and update payloads).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let p = format!("/dev/shm/lean11-fuzz-cab-{}", std::process::id());
    std::fs::write(&p, data).unwrap();
    if let Ok(c) = lean11_cab::Package::open(std::path::Path::new(&p)) {
        let names: Vec<String> = c.entries().iter().take(32).map(|e| e.name.clone()).collect();
        for n in names {
            let _ = c.read(&n);
        }
    }
});
