//! Driver input collection (zip, cab, 7z, 7z SFX) followed by the package scan and signature check.
#![no_main]
use lean11_core::drivers::{self, Arch, Limits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, body)) = data.split_first() else { return };
    let ext = ["zip", "cab", "7z", "exe"][(sel & 3) as usize];
    let dir = std::path::PathBuf::from(format!("/dev/shm/lean11-fuzz-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join(format!("in.{ext}"));
    std::fs::write(&input, body).unwrap();
    let limits = Limits { max_total: 64 << 20, max_file: 16 << 20, max_files: 2000, max_depth: 16, max_nesting: 3, max_ratio: 1000 };
    if let Ok(snap) = drivers::collect(&[input], &dir.join("job"), limits, &mut |_| {}) {
        let (mut pkgs, _) = drivers::scan(&snap, Arch::Amd64);
        drivers::check_signatures(&snap, &mut pkgs, 1_798_000_000);
    }
});
