//! Folders removed on a background thread (HL-313: the update's expanded payload, tens of thousands
//! of files, took ~130 s per image to remove on NTFS while the build waited).
//!
//! A folder is renamed first (a unique name next to it, so the old name is free at once), then
//! removed on its own thread. Whoever removes or reuses a tree that holds such a folder waits for it
//! with [`wait_below`]; the build waits for all of them with [`wait_all`].

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;

static PENDING: Mutex<Vec<(PathBuf, JoinHandle<()>)>> = Mutex::new(Vec::new());
static NEXT: AtomicUsize = AtomicUsize::new(0);

/// Removes `dir` in the background (in place when it cannot be renamed). The new name starts with
/// the old file name followed by `-del-`.
pub fn remove(dir: &Path) {
    if !dir.exists() {
        return;
    }
    let name = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let trash = dir.with_file_name(format!("{name}-del-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    if std::fs::rename(dir, &trash).is_err() {
        crate::update_apply::remove_tree_parallel(dir);
        return;
    }
    let t = trash.clone();
    let h = std::thread::spawn(lean11_wim::prio::background(move || crate::update_apply::remove_tree_parallel(&t)));
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).push((trash, h));
}

/// Waits for the background removals inside `dir` (or of `dir` itself).
pub fn wait_below(dir: &Path) {
    let mine: Vec<(PathBuf, JoinHandle<()>)> = {
        let mut p = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        let (mine, rest) = std::mem::take(&mut *p).into_iter().partition(|(t, _)| t.starts_with(dir));
        *p = rest;
        mine
    };
    for (_, h) in mine {
        let _ = h.join();
    }
}

/// Waits for every background removal.
pub fn wait_all() {
    let all = std::mem::take(&mut *PENDING.lock().unwrap_or_else(|e| e.into_inner()));
    for (_, h) in all {
        let _ = h.join();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn removes_in_background_and_frees_the_name() {
        let base = std::env::temp_dir().join(format!("bgrm-{}", std::process::id()));
        let dir = base.join(".work");
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        for i in 0..50 {
            std::fs::write(dir.join("a/b").join(format!("{i}")), b"x").unwrap();
        }
        super::remove(&dir);
        assert!(!dir.exists());
        std::fs::create_dir_all(&dir).unwrap();
        super::wait_below(&base);
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&base);
    }
}
