//! Workspace: one image extracted into a directory, edited with ordinary file operations and
//! written back into its WIM. Replaces wimlib's FUSE mount.
//!
//! The original image metadata stays the source of truth. On commit the directory is compared
//! with it: deleted paths drop out; files keep their security descriptor, attributes, times,
//! short name and streams, and get a new content hash if they changed; new files and directories
//! inherit the parent's security descriptor. Unchanged blobs are copied without recompression.
//!
//! Limitations: renamed entries are stored as new entries (their WIM-only metadata such as the
//! security descriptor is not carried over); reparse points (junctions, symbolic links) are empty
//! placeholders that must stay unchanged. Callers serialize work on one WIM (the build job lock).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use sha1::{Digest, Sha1};
use wim_format::metadata::{Metadata, StreamType};
use wim_format::metadata_write::{OwnedDentry, OwnedMetadata};

use crate::native::{ATTR_DIRECTORY, ATTR_REPARSE_POINT, Extracted, NodeKind, Wim, extract, file_data_slot, pe, wim_name};
use crate::write::{Blob, BlobSrc, Codec, WimWriter, image_refs, sort_key};
use crate::{Compression, Log};

const ATTR_ARCHIVE: u32 = 0x20;

/// An image extracted for editing. Dropping it without `commit` discards the changes.
pub struct Workspace {
    pub dir: PathBuf,
    wim: PathBuf,
    index: u32,
    state: Option<Extracted>,
    writable: bool,
    /// (length, mtime, inode) of the WIM when it was extracted: commits of stale workspaces are refused
    source_id: (u64, i64, u64),
    /// explicit security descriptors of entries (lower-case relative path with `/`), see `set_security`
    security: HashMap<String, Vec<u8>>,
    /// SDDL descriptors resolved against a folder's final descriptor, see `set_security_sddl`
    security_sddl: HashMap<String, (String, String)>,
    /// WINDOWS/VERSION/SPBUILD to write instead of the registry's UBR, see `set_service_pack_build`
    spbuild: Option<u32>,
}

fn file_id(p: &Path) -> Result<(u64, i64, u64)> {
    let m = std::fs::metadata(p).with_context(|| format!("cannot inspect {}", p.display()))?;
    let s = crate::platform::stat_of(p, &m).with_context(|| format!("cannot inspect {}", p.display()))?;
    Ok((s.len, s.mtime_ns, s.ino))
}

/// Marker next to an extraction directory: only marked (or empty) directories are ever removed.
fn marker(dir: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(dir.file_name().unwrap_or_default());
    name.push(".lean11-workspace");
    dir.with_file_name(name)
}

impl Workspace {
    pub fn rw(wim: &Path, index: u32, dir: &Path, log: Log) -> Result<Self> {
        Self::open(wim, index, dir, true, log)
    }

    pub fn ro(wim: &Path, index: u32, dir: &Path, log: Log) -> Result<Self> {
        Self::open(wim, index, dir, false, log)
    }

    fn open(wim: &Path, index: u32, dir: &Path, writable: bool, log: Log) -> Result<Self> {
        release_stale(wim, dir, log)?;
        let w = Wim::open(wim)?;
        let source_id = file_id(wim)?;
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(marker(dir), wim.as_os_str().as_encoded_bytes())?;
        let state = match extract(&w, index, dir, log) {
            Ok(s) => s,
            Err(e) => {
                let _ = std::fs::remove_dir_all(dir);
                let _ = std::fs::remove_file(marker(dir));
                return Err(e);
            }
        };
        Ok(Workspace { dir: dir.to_path_buf(), wim: wim.to_path_buf(), index, state: Some(state), writable, source_id, security: HashMap::new(), security_sddl: HashMap::new(), spbuild: None })
    }

    /// Gives the entry `rel` (`/` separators, any case) this self-relative security descriptor on commit
    /// (new and existing entries; a hard link group takes it for all its names). Entries created
    /// without one inherit from their folder (crate::filesd::inherit).
    pub fn set_security(&mut self, rel: &str, sd: Vec<u8>) {
        self.security.insert(rel.replace('\\', "/").trim_start_matches('/').to_lowercase(), sd);
    }

    /// Gives the entry `rel` the descriptor of `sddl` as created in the folder `parent` (relative path):
    /// its inheritable ACEs join an unprotected DACL/SACL (crate::filesd::from_sddl with the folder's
    /// final descriptor). Wins over `set_security` for the same entry.
    pub fn set_security_sddl(&mut self, rel: &str, sddl: &str, parent: &str) {
        let k = |r: &str| r.replace('\\', "/").trim_start_matches('/').trim_end_matches('/').to_lowercase();
        self.security_sddl.insert(k(rel), (sddl.to_string(), k(parent)));
    }

    /// Security descriptor of the entry `rel` (`/` or `\\` separators, any case) as extracted, before
    /// any change of this workspace; None when the image has no such entry or it has none.
    pub fn original_security(&self, rel: &str) -> Result<Option<Vec<u8>>> {
        let state = self.state.as_ref().ok_or_else(|| anyhow!("workspace already closed"))?;
        let meta = Metadata::parse(&state.metadata).map_err(pe)?;
        let om = OwnedMetadata::from_metadata(&meta).map_err(pe)?;
        let mut n = 0usize;
        for part in rel.split(['/', '\\']).filter(|p| !p.is_empty()) {
            let want = part.to_lowercase();
            let mut next = None;
            for &c in &om.nodes[n].children {
                if wim_name(&om.nodes[c].name)?.to_lowercase() == want {
                    next = Some(c);
                    break;
                }
            }
            match next {
                Some(c) => n = c,
                None => return Ok(None),
            }
        }
        Ok(om.security_descriptors.get(om.nodes[n].security_id as usize).cloned())
    }

    /// The image revision (WINDOWS/VERSION/SPBUILD) to record on commit. Without it the registry's UBR is
    /// taken; WinPE images (WinRE, boot.wim) keep UBR 1 and take the revision of their Safe OS update.
    pub fn set_service_pack_build(&mut self, rev: u32) {
        self.spbuild = Some(rev);
    }

    /// Path of a file inside the image, `rel` with `/` separators.
    pub fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel.trim_start_matches('/'))
    }

    /// Writes the changes into the WIM (a new file replacing it), then removes the directory.
    pub fn commit(mut self, log: Log) -> Result<()> {
        if !self.writable {
            bail!("the workspace of {} is read-only", self.wim.display());
        }
        if file_id(&self.wim)? != self.source_id {
            bail!("{} changed after this workspace was extracted; the commit is refused", self.wim.display());
        }
        let state = self.state.take().ok_or_else(|| anyhow!("workspace already closed"))?;
        commit_image(&self.wim, self.index, &self.dir, &state, &self.security, &self.security_sddl, self.spbuild, log)?;
        remove_dir(&self.dir, log)
    }

    /// Writes the changes into the WIM like `commit`, then keeps the directory as a workspace of the
    /// committed image instead of extracting it again for the next edit (HL-313).
    pub fn commit_keep(mut self, log: Log) -> Result<Workspace> {
        if !self.writable {
            bail!("the workspace of {} is read-only", self.wim.display());
        }
        if file_id(&self.wim)? != self.source_id {
            bail!("{} changed after this workspace was extracted; the commit is refused", self.wim.display());
        }
        let state = self.state.take().ok_or_else(|| anyhow!("workspace already closed"))?;
        let raw = commit_image(&self.wim, self.index, &self.dir, &state, &self.security, &self.security_sddl, self.spbuild, log)?;
        drop(state);
        let source_id = file_id(&self.wim)?;
        // (on failure self drops with no state: the directory goes as after a commit)
        let state = match crate::native::adopt(raw, &self.dir) {
            Ok(s) => s,
            Err(e) => {
                remove_dir(&self.dir, log)?;
                return Err(e);
            }
        };
        log(&format!("keeping {} for the next edit", self.dir.display()));
        Ok(Workspace {
            dir: std::mem::take(&mut self.dir),
            wim: std::mem::take(&mut self.wim),
            index: self.index,
            state: Some(state),
            writable: true,
            source_id,
            security: HashMap::new(),
            security_sddl: HashMap::new(),
            // (an explicit revision applies to one commit; set it again before the next)
            spbuild: None,
        })
    }

    /// Whether this is a writable workspace of image `index` of `wim` and nothing wrote that WIM since
    /// its extraction or last commit.
    pub fn is_current(&self, wim: &Path, index: u32) -> bool {
        self.writable && self.state.is_some() && self.index == index && self.wim == wim && file_id(wim).is_ok_and(|id| id == self.source_id)
    }

    pub fn discard(mut self, log: Log) -> Result<()> {
        self.state = None;
        remove_dir(&self.dir, log)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if self.state.is_some() {
            let _ = std::fs::remove_dir_all(&self.dir);
            let _ = std::fs::remove_file(marker(&self.dir));
        }
    }
}

fn remove_dir(dir: &Path, log: Log) -> Result<()> {
    log(&format!("removing {}", dir.display()));
    std::fs::remove_dir_all(dir).with_context(|| format!("cannot remove {}", dir.display()))?;
    let _ = std::fs::remove_file(marker(dir));
    Ok(())
}

/// Cleans up after an interrupted run: a leftover wimlib mount is released, a leftover extraction
/// directory and partial commit file are removed. The WIM itself is unchanged.
pub fn release_stale(wim: &Path, dir: &Path, log: Log) -> Result<()> {
    // leftovers of the wimlib fallback (mounts of older versions, staging directories)
    crate::release_stale_fuse(wim, dir, log)?;
    if dir.symlink_metadata().is_ok() {
        let empty = std::fs::read_dir(dir).map(|mut d| d.next().is_none()).unwrap_or(false);
        if !empty && !marker(dir).exists() {
            bail!("{} exists and is not a lean11 workspace; remove it or choose another directory", dir.display());
        }
        log(&format!("removing a leftover workspace {} (interrupted run)", dir.display()));
        std::fs::remove_dir_all(dir).with_context(|| format!("cannot remove {}", dir.display()))?;
    }
    let _ = std::fs::remove_file(marker(dir));
    // partial commits of interrupted runs (the caller holds the job lock)
    if let (Some(parent), Some(name)) = (wim.parent().filter(|p| p.is_dir()), wim.file_name()) {
        let prefix = format!("{}.lean11-commit", name.to_string_lossy());
        for e in std::fs::read_dir(parent)?.flatten() {
            if e.file_name().to_string_lossy().starts_with(&prefix) && e.path().is_file() {
                log(&format!("removing a partial commit {}", e.path().display()));
                std::fs::remove_file(e.path())?;
            }
        }
    }
    Ok(())
}

fn commit_tmp(wim: &Path) -> PathBuf {
    let mut name = wim.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".lean11-commit-{}", std::process::id()));
    wim.with_file_name(name)
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn filetime(secs: i64, nsec: i64) -> u64 {
    (secs * 10_000_000 + nsec / 100 + 116_444_736_000_000_000).max(0) as u64
}

/// The output compression of an existing archive.
pub fn codec_of(w: &Wim) -> Codec {
    let h = w.header();
    let solid = w.lookup().resources.iter().any(|r| r.solid);
    let kind = if h.flags & 2 == 0 {
        wim_format::Compression::None
    } else if h.flags & 0x80000 != 0 {
        wim_format::Compression::Lzms
    } else if h.flags & 0x40000 != 0 {
        wim_format::Compression::Lzx
    } else {
        wim_format::Compression::Xpress
    };
    if solid {
        return Codec::of(Compression::Recovery);
    }
    Codec { kind, chunk: h.chunk_size, solid: false, level: lean11_codecs::DEFAULT_LEVEL }
}

/// Directory, file and byte counts as wimlib keeps them in the XML data.
pub fn image_stats(meta: &Metadata<'_>, size_of: &dyn Fn(&[u8; 20]) -> u64) -> (u64, u64, u64, u64) {
    let (mut dirs, mut files, mut total, mut hard) = (0u64, 0u64, 0u64, 0u64);
    let mut seen_inode = HashSet::new();
    for i in 1..meta.nodes.len() {
        let n = &meta.nodes[i];
        let Some(e) = meta.inode_entry(i) else { continue };
        if e.attributes & (ATTR_DIRECTORY | ATTR_REPARSE_POINT) == ATTR_DIRECTORY {
            dirs += 1;
        } else {
            files += 1;
        }
        let first = seen_inode.insert(n.inode);
        // Exclude the reparse payload itself. The entry may also carry ordinary unnamed data.
        for s in e.streams.iter().filter(|s| s.kind != StreamType::ReparsePoint) {
            if s.hash != [0; 20] {
                let sz = size_of(&s.hash);
                total += sz;
                if !first {
                    hard += sz;
                }
            }
        }
    }
    (dirs, files, total, hard)
}

struct Walk<'a> {
    state: &'a Extracted,
    om: OwnedMetadata,
    n0: usize,
    /// file nodes to hash: node, absolute path
    /// (node, path, mtime of the file as walked)
    todo: Vec<(usize, PathBuf, i64)>,
    /// file node → (device, inode) on disk
    ino: HashMap<usize, (u64, u64)>,
    new_nodes: usize,
    deleted: usize,
    root: &'a Path,
    /// explicit descriptors (lower-case relative path)
    plan: &'a HashMap<String, Vec<u8>>,
    /// folder → its entries with their stat, listed ahead (`prelist`)
    listed: HashMap<PathBuf, Listing>,
    /// descriptor bytes → security id
    sd_ids: HashMap<Vec<u8>, u32>,
    /// nodes that got an explicit descriptor
    explicit: HashSet<usize>,
}

const ATTR_NOT_CONTENT_INDEXED: u32 = 0x2000;

impl Walk<'_> {
    fn intern(&mut self, sd: Vec<u8>) -> u32 {
        if let Some(&id) = self.sd_ids.get(&sd) {
            return id;
        }
        let id = self.om.security_descriptors.len() as u32;
        self.om.security_descriptors.push(sd.clone());
        self.sd_ids.insert(sd, id);
        id
    }

    fn rel_key(&self, p: &Path) -> String {
        p.strip_prefix(self.root).unwrap_or(p).to_string_lossy().replace('\\', "/").to_lowercase()
    }

    /// Security id of a new entry under `parent`: the explicit descriptor, else inherited.
    fn new_sd(&mut self, parent: usize, idx: usize, p: &Path, dir: bool) -> Result<u32> {
        if let Some(sd) = self.plan.get(&self.rel_key(p)).cloned() {
            self.explicit.insert(idx);
            return Ok(self.intern(sd));
        }
        let pid = self.om.nodes[parent].security_id;
        match self.om.security_descriptors.get(pid as usize) {
            Some(psd) => {
                let sd = crate::filesd::inherit(psd, dir).with_context(|| format!("security descriptor of the folder of {}", p.display()))?;
                Ok(self.intern(sd))
            }
            // (a folder without descriptor: the new entry has none either)
            None => Ok(pid),
        }
    }

    /// An existing entry with an explicit descriptor.
    fn existing_sd(&mut self, node: usize, p: &Path) {
        if let Some(sd) = self.plan.get(&self.rel_key(p)).cloned() {
            self.explicit.insert(node);
            let id = self.intern(sd);
            self.om.nodes[node].security_id = id;
        }
    }
}

impl Walk<'_> {
    fn dir(&mut self, node: usize, path: &Path) -> Result<()> {
        let mut orig: HashMap<String, usize> = HashMap::new();
        if node < self.n0 {
            for &c in &self.om.nodes[node].children {
                orig.insert(wim_name(&self.om.nodes[c].name)?, c);
            }
        }
        let before = self.om.nodes[node].children.len();
        // (listed ahead on several threads; a folder the listing missed is read here, with its error)
        let mut entries = match self.listed.remove(path) {
            Some(l) => l,
            None => list_dir(path)?,
        };
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut lower = HashSet::new();
        for (name, _, _) in &entries {
            if !lower.insert(name.to_lowercase()) {
                bail!("{}: {name} differs from another name only in case; Windows cannot hold both", path.display());
            }
        }
        let mut children = Vec::with_capacity(entries.len());
        let mut kept = 0;
        let mut added = 0usize;
        for (name, md, st) in entries {
            let p = path.join(&name);
            let ft = md.file_type();
            if !(ft.is_file() || ft.is_dir()) {
                bail!("{}: unsupported file type (symbolic links and special files cannot be stored)", p.display());
            }
            let old = orig.get(&name).copied();
            match old.map(|c| (c, self.state.nodes[c].kind)) {
                Some((c, NodeKind::Reparse)) if ft.is_dir() == (self.om.nodes[c].attributes & ATTR_DIRECTORY != 0) => {
                    // placeholders cannot carry edits: refuse instead of silently keeping the original
                    let s = &self.state.nodes[c];
                    let unchanged = (st.dev, st.ino) == (s.dev, s.ino)
                        && if ft.is_dir() { std::fs::read_dir(&p)?.next().is_none() } else { st.len == 0 && st.mtime_ns == s.mtime_ns };
                    if !unchanged {
                        bail!("{} is a reparse point (junction or symbolic link) in the image and cannot be edited", p.display());
                    }
                    kept += 1;
                    children.push(c);
                }
                Some((c, NodeKind::Dir)) if ft.is_dir() => {
                    kept += 1;
                    children.push(c);
                    self.existing_sd(c, &p);
                    self.dir(c, &p)?;
                }
                Some((c, NodeKind::File)) if ft.is_file() => {
                    kept += 1;
                    children.push(c);
                    self.existing_sd(c, &p);
                    let s = &self.state.nodes[c];
                    self.ino.insert(c, (st.dev, st.ino));
                    if (st.dev, st.ino) != (s.dev, s.ino) || st.len != s.size || st.mtime_ns != s.mtime_ns || st.ctime_ns != s.ctime_ns {
                        self.todo.push((c, p, st.mtime_ns));
                    }
                }
                _ => {
                    // (folders pass "not content indexed" on to new entries, like NTFS)
                    let nci = self.om.nodes[node].attributes & ATTR_NOT_CONTENT_INDEXED;
                    let mut d = OwnedDentry::new(utf16(&name), nci | if ft.is_dir() { ATTR_DIRECTORY } else { ATTR_ARCHIVE });
                    let idx = self.om.nodes.len();
                    d.security_id = self.new_sd(node, idx, &p, ft.is_dir())?;
                    let t = filetime(st.mtime_ns.div_euclid(1_000_000_000), st.mtime_ns.rem_euclid(1_000_000_000));
                    d.creation_time = t;
                    d.last_write_time = t;
                    d.last_access_time = t;
                    self.om.nodes.push(d);
                    self.new_nodes += 1;
                    added += 1;
                    children.push(idx);
                    if ft.is_dir() {
                        self.dir(idx, &p)?;
                    } else {
                        self.ino.insert(idx, (st.dev, st.ino));
                        self.todo.push((idx, p, st.mtime_ns));
                    }
                }
            }
        }
        self.deleted += before - kept;
        // an existing folder whose entries were added or removed gets the edit's time as its last
        // write time, like NTFS: Cryptographic Services compares CatRoot's time with catroot2's
        // catalog database and only syncs the catalogs an update added when the folder is newer
        // (24H2 RTM image: CatRoot stayed older than catdb, no sync, system files without
        // publisher, UserOOBEBroker elevation prompt)
        if node < self.n0 && (added > 0 || kept < before) {
            let st = crate::platform::stat(path).with_context(|| format!("cannot inspect {}", path.display()))?;
            let t = filetime(st.mtime_ns.div_euclid(1_000_000_000), st.mtime_ns.rem_euclid(1_000_000_000));
            if t > self.om.nodes[node].last_write_time {
                self.om.nodes[node].last_write_time = t;
            }
        }
        self.om.nodes[node].children = children;
        Ok(())
    }
}

/// A folder's entries: name, the entry's metadata (file type) and its stat.
type Listing = Vec<(String, std::fs::Metadata, crate::platform::Stat)>;

/// The entries of one folder with their stat.
fn list_dir(path: &Path) -> Result<Listing> {
    let mut entries = Vec::new();
    for e in std::fs::read_dir(path).with_context(|| format!("cannot read {}", path.display()))? {
        let e = e?;
        let name = e.file_name().into_string().map_err(|n| anyhow!("{}: file name {n:?} is not UTF-8", path.display()))?;
        // (the entry's own metadata: no extra open on Windows; size and times come from stat_of,
        // a directory entry's copy is stale for hard links on NTFS)
        let md = e.metadata()?;
        let p = path.join(&name);
        let st = crate::platform::stat_of(&p, &md).with_context(|| format!("cannot inspect {}", p.display()))?;
        entries.push((name, md, st));
    }
    Ok(entries)
}

/// Lists every folder below `dir` (not following reparse points) on several threads: first the
/// folders' names one depth at a time (no open per entry), then the entries' stat spread over all
/// threads entry by entry. stat_of opens every entry on Windows: 181 s on one thread for install.wim
/// on NTFS, and with whole folders per thread the big ones (System32, WinSxS\Manifests with tens of
/// thousands of entries) still ran on one thread each (~100 s, HL-313). Folders that fail are left
/// out (the walk reads them itself and reports the error).
fn prelist(dir: &Path) -> HashMap<PathBuf, Listing> {
    let workers = (2 * crate::write::threads(false)).max(2);
    /// Runs `f` on the indices 0..n over the workers.
    fn par<T: Send>(workers: usize, n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<(usize, T)> {
        let next = AtomicUsize::new(0);
        std::thread::scope(|sc| {
            let hs: Vec<_> = (0..workers.min(n))
                .map(|_| {
                    sc.spawn(crate::prio::inherit(|| {
                        let mut got = Vec::new();
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            if i >= n {
                                break got;
                            }
                            got.push((i, f(i)));
                        }
                    }))
                })
                .collect();
            hs.into_iter().flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e))).collect()
        })
    }
    /// A folder's entries without stat: name and the entry's metadata (file type).
    fn names(path: &Path) -> Result<Vec<(String, std::fs::Metadata)>> {
        let mut entries = Vec::new();
        for e in std::fs::read_dir(path).with_context(|| format!("cannot read {}", path.display()))? {
            let e = e?;
            let name = e.file_name().into_string().map_err(|n| anyhow!("{}: file name {n:?} is not UTF-8", path.display()))?;
            entries.push((name, e.metadata()?));
        }
        Ok(entries)
    }
    let mut folders: Vec<(PathBuf, Vec<(String, std::fs::Metadata)>)> = Vec::new();
    let mut level = vec![dir.to_path_buf()];
    while !level.is_empty() {
        let mut sub = Vec::new();
        let mut got = par(workers, level.len(), |i| names(&level[i]).ok());
        got.sort_by_key(|(i, _)| *i);
        for (i, l) in got {
            let Some(l) = l else { continue };
            sub.extend(l.iter().filter(|(_, md)| md.file_type().is_dir()).map(|(n, _)| level[i].join(n)));
            folders.push((level[i].clone(), l));
        }
        level = sub;
    }
    // every entry's stat; a folder with an entry that fails is left out
    let flat: Vec<(usize, usize)> = folders.iter().enumerate().flat_map(|(f, (_, l))| (0..l.len()).map(move |e| (f, e))).collect();
    let stats = par(workers, flat.len(), |i| {
        let (f, e) = flat[i];
        let (d, l) = &folders[f];
        crate::platform::stat_of(&d.join(&l[e].0), &l[e].1).ok()
    });
    let mut st: Vec<Vec<Option<crate::platform::Stat>>> = folders.iter().map(|(_, l)| vec![None; l.len()]).collect();
    for (i, s) in stats {
        let (f, e) = flat[i];
        st[f][e] = s;
    }
    let mut out = HashMap::new();
    for ((d, l), s) in folders.into_iter().zip(st) {
        if s.iter().all(Option::is_some) {
            out.insert(d, l.into_iter().zip(s).map(|((n, md), s)| (n, md, s.unwrap())).collect());
        }
    }
    out
}

/// SHA-1 and size of a file, read in 1 MiB pieces: `io::copy`'s 8 KiB reads were ~50 reads per
/// file on NTFS, each waiting on the disk once the update's files left the cache (HL-313).
fn hash_file(p: &Path) -> Result<([u8; 20], u64)> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::custom_flags(&mut o, windows_sys::Win32::Storage::FileSystem::FILE_FLAG_SEQUENTIAL_SCAN);
    let mut f = o.open(p).with_context(|| format!("cannot read {}", p.display()))?;
    let mut h = Sha1::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = match std::io::Read::read(&mut f, &mut buf) {
            Ok(0) => break,
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", p.display())),
        };
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((if n == 0 { [0; 20] } else { h.finalize().into() }, n))
}

/// Rebuilds image `index` of `wim_path` from the edited directory.
#[allow(clippy::too_many_arguments)]
pub fn commit_image(
    wim_path: &Path,
    index: u32,
    dir: &Path,
    state: &Extracted,
    plan: &HashMap<String, Vec<u8>>,
    sddl_plan: &HashMap<String, (String, String)>,
    spbuild: Option<u32>,
    log: Log,
) -> Result<Vec<u8>> {
    let mut t = std::time::Instant::now();
    let src = Wim::open(wim_path)?;
    let meta = Metadata::parse(&state.metadata).map_err(pe)?;
    let om = OwnedMetadata::from_metadata(&meta).map_err(pe)?;
    let n0 = om.nodes.len();
    let sd_ids = om.security_descriptors.iter().enumerate().map(|(i, sd)| (sd.clone(), i as u32)).collect();
    let listed = prelist(dir);
    let mut w = Walk { state, om, n0, todo: Vec::new(), ino: HashMap::new(), new_nodes: 0, deleted: 0, root: dir, plan, sd_ids, explicit: HashSet::new(), listed };
    w.dir(0, dir)?;
    log(&format!("Commit: {} changed or new files, {} new entries, {} entries removed", w.todo.len(), w.new_nodes, w.deleted));
    crate::timing(&mut t, "commit: walk");

    // hash changed and new files in parallel, each file on disk once: the names of one hard link
    // group share their content (an update links most of its files into two or more folders)
    let mut first_of: HashMap<(u64, u64), usize> = HashMap::new();
    let rep: Vec<usize> = w.todo.iter().enumerate().map(|(i, (node, _, _))| match w.ino.get(node) {
        Some(&k) => *first_of.entry(k).or_insert(i),
        None => i,
    }).collect();
    let uniq: Vec<usize> = (0..rep.len()).filter(|&i| rep[i] == i).collect();
    log::debug!(target: "lean11_timing", "commit: {} files to hash, {} distinct on disk", rep.len(), uniq.len());
    let next = AtomicUsize::new(0);
    #[allow(clippy::type_complexity)] // per file: (SHA-1, size) once hashed
    let hashes: Mutex<Vec<Option<Result<([u8; 20], u64)>>>> = Mutex::new((0..w.todo.len()).map(|_| None).collect());
    let todo = &w.todo;
    std::thread::scope(|s| {
        // (twice the cores: the reads wait on the disk, not the CPU)
        for _ in 0..(2 * crate::write::threads(false)).min(uniq.len().max(1)) {
            s.spawn(crate::prio::inherit(|| {
                loop {
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&i) = uniq.get(k) else { return };
                    let r = hash_file(&todo[i].1);
                    hashes.lock().unwrap()[i] = Some(r);
                }
            }));
        }
    });
    let mut hashes = hashes.into_inner().unwrap();
    for i in 0..rep.len() {
        if rep[i] != i {
            hashes[i] = Some(match &hashes[rep[i]] {
                Some(Ok(v)) => Ok(*v),
                Some(Err(e)) => Err(anyhow!("{e:#}")),
                None => Err(anyhow!("{} was not hashed", todo[rep[i]].1.display())),
            });
        }
    }
    let mut new_blobs: HashMap<[u8; 20], (PathBuf, u64)> = HashMap::new();
    // descriptors relative to a folder: resolved now that every folder has its final descriptor
    if !sddl_plan.is_empty() {
        let mut want: HashSet<&str> = HashSet::new();
        for (k, (_, p)) in sddl_plan {
            want.insert(k.as_str());
            want.insert(p.as_str());
        }
        let mut idx: HashMap<String, usize> = HashMap::new();
        let mut stack: Vec<(usize, String)> = vec![(0, String::new())];
        while let Some((n, path)) = stack.pop() {
            if want.contains(path.as_str()) {
                idx.insert(path.clone(), n);
            }
            for &c in &w.om.nodes[n].children {
                let name = wim_name(&w.om.nodes[c].name)?.to_lowercase();
                let p = if path.is_empty() { name } else { format!("{path}/{name}") };
                // (only folders on the way to a wanted path are walked further below)
                stack.push((c, p));
            }
        }
        let mut n_ok = 0usize;
        for (k, (sddl, p)) in sddl_plan {
            let (Some(&node), Some(&parent)) = (idx.get(k), idx.get(p)) else { continue };
            let psd = w.om.security_descriptors.get(w.om.nodes[parent].security_id as usize).cloned();
            let isdir = w.om.nodes[node].attributes & ATTR_DIRECTORY != 0;
            let sd = crate::filesd::from_sddl(sddl, isdir, psd.as_deref()).with_context(|| format!("security descriptor of {k}"))?;
            let id = w.intern(sd);
            w.om.nodes[node].security_id = id;
            w.explicit.insert(node);
            n_ok += 1;
        }
        if n_ok < sddl_plan.len() {
            log(&format!("Commit: {} folder-relative security descriptors for paths that are not in the image", sddl_plan.len() - n_ok));
        }
    }
    let explicit = std::mem::take(&mut w.explicit);
    // original files whose content changed (a new hard link alone changes ctime, not content)
    let mut changed: HashSet<usize> = HashSet::new();
    if explicit.len() < plan.len() {
        log(&format!("Commit: {} explicit security descriptors for paths that are not in the image", plan.len() - explicit.len()));
    }
    let mut om = w.om;
    crate::timing(&mut t, "commit: hash");
    for ((node, p, mtime_ns), r) in w.todo.iter().zip(hashes) {
        let (hash, size) = r.ok_or_else(|| anyhow!("{} was not hashed", p.display()))??;
        let d = &mut om.nodes[*node];
        let slot = if *node < n0 {
            let entry = meta.inode_entry(*node).ok_or_else(|| anyhow!("missing inode entry"))?;
            file_data_slot(entry).with_context(|| format!("reading streams of {}", p.display()))?
        } else {
            0
        };
        let stored_hash = if slot == 0 { &mut d.main_hash } else { &mut d.extra_streams[slot - 1].hash };
        let content_changed = *stored_hash != hash;
        *stored_hash = hash;
        if *node < n0 && content_changed {
            changed.insert(*node);
            d.last_write_time = filetime(mtime_ns.div_euclid(1_000_000_000), mtime_ns.rem_euclid(1_000_000_000));
        }
        if hash != [0; 20] && src.lookup().find(&hash).is_none() {
            new_blobs.entry(hash).or_insert_with(|| (p.clone(), size));
        }
    }

    // hard link groups follow the directory: one group per inode on disk
    let max_id = om.nodes.iter().filter(|d| d.attributes & ATTR_REPARSE_POINT == 0).map(|d| d.inode_union).max().unwrap_or(0);
    let mut fresh = max_id;
    let mut groups: BTreeMap<(u64, u64), Vec<usize>> = BTreeMap::new();
    for (&node, &ino) in &w.ino {
        groups.entry(ino).or_default().push(node);
    }
    let mut groups: Vec<Vec<usize>> = groups.into_values().map(|mut g| {
        g.sort_unstable();
        g
    }).collect();
    groups.sort_unstable_by_key(|g| g[0]);
    let mut claimed = HashSet::new();
    for g in &groups {
        let rep = g[0];
        let orig_id = if rep < n0 { om.nodes[rep].inode_union } else { 0 };
        let id = if orig_id != 0 && claimed.insert(orig_id) {
            orig_id
        } else if g.len() > 1 {
            fresh += 1;
            fresh
        } else {
            0
        };
        let r = om.nodes[rep].clone();
        // one descriptor per link group: an explicit one wins
        // a new name of an unchanged existing file (a hard link added to it) keeps that file's
        // descriptor; otherwise an explicit one wins
        let unchanged = g.iter().copied().find(|n| *n < n0 && !changed.contains(n));
        let mut ex = g.iter().filter(|n| explicit.contains(n)).map(|&n| om.nodes[n].security_id);
        let sd = match unchanged {
            Some(u) => om.nodes[u].security_id,
            None => ex.next().unwrap_or(r.security_id),
        };
        if unchanged.is_none() && ex.any(|x| x != sd) {
            bail!("hard links of one file got different security descriptors (first name: {})", wim_name(&om.nodes[rep].name).unwrap_or_default());
        }
        for &n in g {
            om.nodes[n].security_id = sd;
            let d = &mut om.nodes[n];
            d.inode_union = id;
            if n != rep {
                d.attributes = r.attributes;
                d.security_id = sd;
                d.creation_time = r.creation_time;
                d.last_access_time = r.last_access_time;
                d.last_write_time = r.last_write_time;
                d.main_hash = r.main_hash;
                d.extra_streams = r.extra_streams.clone();
            }
        }
    }

    // keep only reachable nodes
    let mut map = vec![usize::MAX; om.nodes.len()];
    let mut order = Vec::new();
    let mut stack = vec![0usize];
    while let Some(i) = stack.pop() {
        map[i] = order.len();
        order.push(i);
        stack.extend(om.nodes[i].children.iter().rev().copied());
    }
    let mut nodes = Vec::with_capacity(order.len());
    for &i in &order {
        let mut d = std::mem::replace(&mut om.nodes[i], OwnedDentry::new(Vec::new(), 0));
        d.children = d.children.iter().map(|&c| map[c]).collect();
        nodes.push(d);
    }
    let new = OwnedMetadata { security_descriptors: std::mem::take(&mut om.security_descriptors), nodes };
    let new_raw = new.encode().map_err(pe).context("cannot encode the edited image metadata")?;

    // all images of the archive, the edited one replaced
    let mut raws = Vec::new();
    for i in 1..=src.image_count() {
        raws.push(if i == index { new_raw.clone() } else { src.metadata(i)? });
    }
    let mut refs = HashMap::new();
    for raw in &raws {
        image_refs(&Metadata::parse(raw).map_err(pe)?, &mut refs);
    }
    let mut blobs = Vec::with_capacity(refs.len());
    for (hash, (n, name)) in refs {
        let (size, s) = match (src.lookup().find(&hash), new_blobs.get(&hash)) {
            (Some(lb), _) => (lb.size, BlobSrc::Wim(0)),
            (None, Some((p, size))) => (*size, BlobSrc::File(p.clone())),
            (None, None) => bail!("content of {name} is missing"),
        };
        blobs.push(Blob { hash, size, src: s, refs: n, sort_key: sort_key(&name) });
    }
    let sizes: HashMap<[u8; 20], u64> = blobs.iter().map(|b| (b.hash, b.size)).collect();
    let size_of = |h: &[u8; 20]| sizes.get(h).copied().or_else(|| src.lookup().find(h).map(|b| b.size)).unwrap_or(0);
    let mut xml = src.xml()?;
    let (od, of, ot, oh) = image_stats(&meta, &size_of);
    let (dirs, files, total, hard) = image_stats(&Metadata::parse(&new_raw).map_err(pe)?, &size_of);
    let get = |k: &str| xml.get_property(index as i32, k).map(str::to_owned).unwrap_or_default();
    log(&format!(
        "Image stats: directories {od} -> {dirs}, files {of} -> {files}, bytes {ot} -> {total}, hard link bytes {oh} -> {hard} (recorded {}/{}/{}/{})",
        get("DIRCOUNT"),
        get("FILECOUNT"),
        get("TOTALBYTES"),
        get("HARDLINKBYTES")
    ));
    let now = filetime(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64, 0);
    for (k, v) in [
        ("DIRCOUNT", dirs.to_string()),
        ("FILECOUNT", files.to_string()),
        ("TOTALBYTES", total.to_string()),
        ("HARDLINKBYTES", hard.to_string()),
        ("LASTMODIFICATIONTIME/HIGHPART", format!("0x{:08X}", now >> 32)),
        ("LASTMODIFICATIONTIME/LOWPART", format!("0x{:08X}", now & 0xFFFF_FFFF)),
    ] {
        xml.set_property(index as i32, k, Some(&v)).map_err(pe)?;
    }
    // the Windows version as the image's registry has it (wimgapi reads it at capture: an
    // integrated update raises the revision, WINDOWS/VERSION/SPBUILD)
    if let Some(sw) = crate::resolve_ci(dir, "Windows/System32/config/SOFTWARE")
        && let Ok(h) = lean11_hive::Hive::open(&sw, false)
    {
        let cv = "Microsoft\\Windows NT\\CurrentVersion";
        let build = h.get(cv, "CurrentBuildNumber").ok().flatten().and_then(|d| d.as_string());
        let ubr = h.get(cv, "UBR").ok().flatten().and_then(|d| d.as_dword());
        if let (Some(b), Some(u)) = (build, ubr) {
            let u = spbuild.unwrap_or(u);
            for (k, v) in [("WINDOWS/VERSION/BUILD", b.trim_end_matches('\0').to_string()), ("WINDOWS/VERSION/SPBUILD", u.to_string())] {
                let old = xml.get_property(index as i32, k).map(str::to_owned).unwrap_or_default();
                // a revision is never lowered (WinPE images keep UBR 1 below their real revision)
                let lower = k.ends_with("SPBUILD") && spbuild.is_none() && old.parse::<u32>().is_ok_and(|o| u < o);
                if !old.is_empty() && old != v && !lower {
                    log(&format!("Image version: {k} {old} -> {v}"));
                    xml.set_property(index as i32, k, Some(&v)).map_err(pe)?;
                }
            }
        }
    }

    crate::timing(&mut t, "commit: metadata");
    let codec = codec_of(&src);
    // an uncompressed archive (lean11's working image) is appended to: rewriting it copied all of
    // its ~18 GiB and needed that much space again (HL-313). Compressed archives are rewritten, so
    // the media's own WIMs keep the compact layout without unreferenced data.
    let append = codec.kind == wim_format::Compression::None
        && !codec.solid
        && src.header().total_parts == 1
        && src.lookup().resources.iter().all(|r| !r.solid && r.header.flags & 4 == 0);
    if append {
        log(&format!("Writing {} ({} new blobs, appended)", wim_path.display(), new_blobs.len()));
        let old_len = std::fs::metadata(wim_path)?.len();
        let mut old_header = [0u8; wim_format::HEADER_SIZE];
        {
            use crate::platform::ReadExactAt as _;
            File::open(wim_path)?.read_exact_at(&mut old_header, 0)?;
        }
        let sources = [&src];
        let r = (|| {
            let mut wr = WimWriter::append_to(wim_path, codec, &sources)?;
            let (mut keep, new): (Vec<Blob>, Vec<Blob>) = blobs.into_iter().partition(|b| matches!(b.src, BlobSrc::Wim(0)));
            // (the blob list comes from a hash map: a stable blob table order)
            keep.sort_unstable_by_key(|b| b.hash);
            for b in &keep {
                wr.keep_blob(b)?;
            }
            wr.write_blobs(new, log)?;
            for raw in &raws {
                wr.add_metadata(raw)?;
            }
            wr.finish(xml, src.header().boot_index, false)
        })();
        if let Err(e) = r {
            // appending never touches the old archive's bytes, only its header: put that back (a
            // failed header write may have changed part of it) and drop what was appended
            use std::io::{Seek as _, Write as _};
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(wim_path) {
                let _ = f.seek(std::io::SeekFrom::Start(0)).and_then(|_| f.write_all(&old_header));
                let _ = f.set_len(old_len);
                let _ = f.sync_all();
            }
            return Err(e);
        }
        return Ok(new_raw);
    }
    let tmp = commit_tmp(wim_path);
    let _ = std::fs::remove_file(&tmp);
    log(&format!("Writing {} ({} new blobs, {:?})", wim_path.display(), new_blobs.len(), codec.kind));
    let sources = [&src];
    let r = (|| {
        let mut wr = WimWriter::create(&tmp, codec, &sources)?;
        wr.write_blobs(blobs, log)?;
        for raw in &raws {
            wr.add_metadata(raw)?;
        }
        wr.finish(xml, src.header().boot_index, true)
    })();
    if let Err(e) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(src);
    std::fs::rename(&tmp, wim_path).with_context(|| format!("cannot replace {}", wim_path.display()))?;
    Ok(new_raw)
}
