//! Decoded update manifests kept in memory instead of ~100k files (HL-313: on Windows writing them
//! took ~170 s and linking them into every further image's work directory ~300 s each).
//!
//! A directory registered here (a work directory's `lcu-xml`) is virtual: [`list`] names its files
//! and [`read_to_string`] returns their text without touching the disk. Unregistered directories
//! are read from the file system as before.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};

/// The files of a virtual directory: lower-case name -> (name, text).
pub type Files = Arc<HashMap<String, (String, Arc<str>)>>;

static DIRS: RwLock<Option<HashMap<PathBuf, Files>>> = RwLock::new(None);

/// Absolute form of `p` with `.` and `..` removed lexically (`plan/../lcu-xml` = `lcu-xml`).
fn norm(p: &Path) -> PathBuf {
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            _ => out.push(c),
        }
    }
    out
}

/// Makes `dir` a virtual directory holding `files`.
pub fn register(dir: &Path, files: Files) {
    DIRS.write().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).insert(norm(dir), files);
}

/// Removes every registration that holds `files` (the same map).
pub fn unregister(files: &Files) {
    if let Some(m) = DIRS.write().unwrap_or_else(|e| e.into_inner()).as_mut() {
        m.retain(|_, f| !Arc::ptr_eq(f, files));
    }
}

/// The directories registered with `files`.
pub fn dirs_of(files: &Files) -> Vec<PathBuf> {
    DIRS.read().unwrap_or_else(|e| e.into_inner()).as_ref().map(|m| m.iter().filter(|(_, f)| Arc::ptr_eq(f, files)).map(|(d, _)| d.clone()).collect()).unwrap_or_default()
}

fn files(dir: &Path) -> Option<Files> {
    let g = DIRS.read().unwrap_or_else(|e| e.into_inner());
    let m = g.as_ref()?;
    if m.is_empty() {
        return None;
    }
    m.get(&norm(dir)).cloned()
}

/// The files of `dir` as (lower-case name, path): the virtual ones, else the directory's entries
/// (none when it cannot be read).
pub fn list(dir: &Path) -> Vec<(String, PathBuf)> {
    if let Some(f) = files(dir) {
        return f.iter().map(|(k, (name, _))| (k.clone(), dir.join(name))).collect();
    }
    std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| (e.file_name().to_string_lossy().to_ascii_lowercase(), e.path())).collect()
}

/// `std::fs::read_to_string`, served from memory for files of a virtual directory.
pub fn read_to_string(p: &Path) -> std::io::Result<String> {
    if let (Some(dir), Some(name)) = (p.parent(), p.file_name())
        && let Some(f) = files(dir)
    {
        return match f.get(&name.to_string_lossy().to_ascii_lowercase()) {
            Some((_, x)) => Ok(x.to_string()),
            None => Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("{}: not among the decoded manifests", p.display()))),
        };
    }
    std::fs::read_to_string(p)
}

/// Writes the files of `files` into `dir` (kept work directories: the decoded manifests on disk).
pub fn write_out(files: &Files, dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for (name, x) in files.values() {
        std::fs::write(dir.join(name), x.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_dir_reads_from_memory() {
        let base = std::env::temp_dir().join(format!("lean11-mm-{}", std::process::id()));
        let dir = base.join("w/lcu-xml");
        let mut m = HashMap::new();
        m.insert("a.manifest".to_string(), ("A.manifest".to_string(), Arc::<str>::from("<x/>")));
        let f: Files = Arc::new(m);
        register(&dir, f.clone());
        let l = list(&base.join("w/plan/../lcu-xml"));
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].0, "a.manifest");
        assert_eq!(read_to_string(&l[0].1).unwrap(), "<x/>");
        assert_eq!(read_to_string(&dir.join("a.MANIFEST")).unwrap(), "<x/>");
        assert!(read_to_string(&dir.join("b.manifest")).is_err());
        assert_eq!(dirs_of(&f).len(), 1);
        unregister(&f);
        assert!(read_to_string(&dir.join("a.manifest")).is_err());
        assert!(list(&dir).is_empty());
    }
}
