//! Containers of Windows updates.
//!
//! An update package (`.msu` or `.cab`) is either a cabinet (MSZip or LZX) or, for current cumulative
//! updates, a WIM image ("content") holding the servicing stack CAB, a metadata WIM, the PSF payload and
//! its index (`express.psf.cix.xml`). [`Package`] reads both kinds by file name; [`psf`] turns PSF entries
//! into the delta files CBS stores in a component's `f\` / `n\` folder.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};

pub mod psf;

/// Largest buffer reserved up front for a member, whatever size its header claims.
const PREALLOC: u64 = 16 << 20;
pub mod sxs;

/// One file of a package.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub size: u64,
}

#[allow(clippy::large_enum_variant)] // one per opened package, never in bulk
enum Kind {
    /// Names as stored in the cabinet (with `\`), parallel to `entries`.
    Cab(Vec<String>),
    Wim { wim: lean11_wim::native::Wim, files: Vec<lean11_wim::native::FileEntry> },
}

/// An opened update package or nested container.
pub struct Package {
    path: PathBuf,
    kind: Kind,
    entries: Vec<Entry>,
    /// lower-case name ('/' separated) -> index into `entries` (and the kind's parallel list)
    index: std::collections::HashMap<String, usize>,
}

fn name_index(entries: &[Entry]) -> std::collections::HashMap<String, usize> {
    entries.iter().enumerate().map(|(i, e)| (e.name.to_ascii_lowercase(), i)).collect()
}

impl Package {
    pub fn open(path: &Path) -> Result<Self> {
        let mut magic = [0u8; 8];
        File::open(path).with_context(|| format!("cannot open {}", path.display()))?.read_exact(&mut magic).with_context(|| format!("{} is too short", path.display()))?;
        if &magic[..4] == b"MSCF" {
            let cab = cab::Cabinet::new(File::open(path)?).with_context(|| format!("{} is not a valid cabinet", path.display()))?;
            let (mut entries, mut raw) = (Vec::new(), Vec::new());
            for folder in cab.folder_entries() {
                for f in folder.file_entries() {
                    entries.push(Entry { name: f.name().replace('\\', "/"), size: f.uncompressed_size() as u64 });
                    raw.push(f.name().to_string());
                }
            }
            let index = name_index(&entries);
            return Ok(Package { path: path.to_path_buf(), kind: Kind::Cab(raw), entries, index });
        }
        if &magic[..5] == b"MSWIM" {
            let wim = lean11_wim::native::Wim::open(path)?;
            if wim.image_count() != 1 {
                bail!("{} holds {} images, an update package has one", path.display(), wim.image_count());
            }
            let files = lean11_wim::native::files(&wim, 1)?;
            let entries: Vec<Entry> = files.iter().map(|f| Entry { name: f.path.clone(), size: f.size }).collect();
            let index = name_index(&entries);
            return Ok(Package { path: path.to_path_buf(), kind: Kind::Wim { wim, files }, entries, index });
        }
        bail!("{} is neither a cabinet nor a WIM update package", path.display())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The entry with this name (case-insensitive, `/` or `\`).
    pub fn find(&self, name: &str) -> Option<&Entry> {
        self.position(name).map(|i| &self.entries[i])
    }

    fn position(&self, name: &str) -> Option<usize> {
        self.index.get(&name.replace('\\', "/").to_ascii_lowercase()).copied()
    }

    fn wim_file(&self, name: &str) -> Result<&lean11_wim::native::FileEntry> {
        let Kind::Wim { files, .. } = &self.kind else { unreachable!() };
        self.position(name).map(|i| &files[i]).ok_or_else(|| anyhow!("{} has no {name}", self.path.display()))
    }

    /// The whole content of a file.
    pub fn read(&self, name: &str) -> Result<Vec<u8>> {
        match &self.kind {
            Kind::Cab(raw) => {
                let i = self.position(name).ok_or_else(|| anyhow!("{} has no {name}", self.path.display()))?;
                let e = &self.entries[i];
                let mut cab = cab::Cabinet::new(File::open(&self.path)?)?;
                let r = cab.read_file(&raw[i])?;
                // the size is the header's claim: reserve at most PREALLOC, the rest grows with the data
                let mut out = Vec::with_capacity(e.size.min(PREALLOC) as usize);
                r.take(e.size).read_to_end(&mut out).with_context(|| format!("reading {name} from {}", self.path.display()))?;
                Ok(out)
            }
            Kind::Wim { wim, .. } => lean11_wim::native::read_file(&wim.view()?, self.wim_file(name)?),
        }
    }

    /// Part of a file. Inside a WIM package this reads only that part (the PSF is gigabytes).
    pub fn read_range(&self, name: &str, range: std::ops::Range<u64>) -> Result<Vec<u8>> {
        match &self.kind {
            Kind::Cab(_) => {
                let all = self.read(name)?;
                all.get(range.start as usize..range.end as usize).map(<[u8]>::to_vec).ok_or_else(|| anyhow!("{name}: range {range:?} beyond the file"))
            }
            Kind::Wim { wim, .. } => lean11_wim::native::read_file_range(&wim.view()?, self.wim_file(name)?, range),
        }
    }

    /// Extracts every file below `dir` (a WIM in one pass, solid resources decoded once).
    pub fn extract_all(&self, dir: &Path) -> Result<()> {
        match &self.kind {
            Kind::Wim { wim, .. } => lean11_wim::native::extract(wim, 1, dir, &mut |_| {}).map(|_| ()),
            Kind::Cab(raw) => {
                // one pass per folder: reading files one by one decompresses a solid folder from
                // its start every time (quadratic for express CABs with thousands of members)
                let mut cab = cab::Cabinet::new(File::open(&self.path)?)?;
                let pos_of: std::collections::HashMap<&str, usize> = raw.iter().enumerate().map(|(i, n)| (n.as_str(), i)).collect();
                let mut by_folder: std::collections::BTreeMap<u16, Vec<(u32, u32, usize)>> = Default::default();
                for folder in cab.folder_entries() {
                    for f in folder.file_entries() {
                        let i = *pos_of.get(f.name()).ok_or_else(|| anyhow!("{}: {} not indexed", self.path.display(), f.name()))?;
                        by_folder.entry(f.folder_index()).or_default().push((f.uncompressed_offset(), f.uncompressed_size(), i));
                    }
                }
                for (folder, mut files) in by_folder {
                    files.sort();
                    let mut r = cab.read_folder(folder as usize)?;
                    let mut pos = 0u64;
                    for (off, size, i) in files {
                        let e = &self.entries[i];
                        if e.name.split('/').any(|p| p == "..") || e.name.starts_with('/') {
                            bail!("{}: {} points outside the target directory", self.path.display(), e.name);
                        }
                        let dest = dir.join(&e.name);
                        if let Some(p) = dest.parent() {
                            std::fs::create_dir_all(p)?;
                        }
                        let (off, size) = (u64::from(off), u64::from(size));
                        if off < pos {
                            // overlapping entries (not written by makecab): read this one alone
                            self.extract(&e.name, &dest)?;
                            continue;
                        }
                        std::io::copy(&mut (&mut r).take(off - pos), &mut std::io::sink())?;
                        let mut data = Vec::with_capacity(size.min(PREALLOC) as usize);
                        (&mut r).take(size).read_to_end(&mut data)?;
                        if data.len() as u64 != size {
                            bail!("{}: {} is truncated", self.path.display(), e.name);
                        }
                        std::fs::write(&dest, &data).with_context(|| format!("writing {}", dest.display()))?;
                        pos = off + size;
                    }
                }
                Ok(())
            }
        }
    }

    /// Writes a file to `dest` (for nested containers that are opened by path).
    pub fn extract(&self, name: &str, dest: &Path) -> Result<()> {
        let data = self.read(name)?;
        std::fs::write(dest, data).with_context(|| format!("writing {}", dest.display()))
    }
}

/// Reads ranges of a PSF that lies as a plain file on disk.
pub struct PsfFile {
    file: File,
    len: u64,
}

impl PsfFile {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let len = file.metadata()?.len();
        Ok(PsfFile { file, len })
    }
    pub fn read_range(&mut self, range: std::ops::Range<u64>) -> Result<Vec<u8>> {
        if range.end > self.len || range.start > range.end {
            bail!("PSF range {range:?} beyond its {} bytes", self.len);
        }
        self.file.seek(SeekFrom::Start(range.start))?;
        let mut out = vec![0u8; (range.end - range.start) as usize];
        self.file.read_exact(&mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod extract_tests {
    /// Extracts the cabinet in L11_CAB (one pass per folder) to L11_CAB_OUT for a diff with cabextract.
    #[test]
    #[ignore]
    fn extract_all_cab() {
        let (Ok(cab), Ok(out)) = (std::env::var("L11_CAB"), std::env::var("L11_CAB_OUT")) else { return };
        let t = std::time::Instant::now();
        super::Package::open(std::path::Path::new(&cab)).unwrap().extract_all(std::path::Path::new(&out)).unwrap();
        eprintln!("extracted in {} ms", t.elapsed().as_millis());
    }
}
