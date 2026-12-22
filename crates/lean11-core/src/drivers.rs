//! Third-party driver packages (#18), step 1: collecting.
//!
//! Inputs (folders, INF files, ZIP/CAB/7z archives and 7z self-extractors) are copied into a private
//! job folder. Every name is checked and rejected (never "cleaned"): absolute paths, `..`, drive
//! letters, UNC, alternate data streams, links, reserved device names and names that collide after
//! case folding and Unicode normalization. Sizes, file counts, depth and archive nesting are capped.
//! Self-extractors are only read as archives, never run. Every copied byte is hashed into a
//! manifest; later steps (signature check, import) verify the files against it, so the bytes that
//! were checked are the bytes that get imported.
//!
//! The scan then picks the INFs that are PnP packages for the image architecture and whose
//! referenced files (`SourceDisksFiles`, catalog) are present inside the package folder.

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// Version of the collection and selection rules; part of cache and resume keys.
pub const POLICY_VERSION: u32 = 1;

/// Caps for one collection job.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// All files together (inputs and extracted).
    pub max_total: u64,
    /// One file.
    pub max_file: u64,
    pub max_files: usize,
    /// Path components below the job root.
    pub max_depth: usize,
    /// Archives inside archives (an input archive is level 1).
    pub max_nesting: usize,
    /// Uncompressed : compressed size of one archive member (only checked above 64 MiB).
    pub max_ratio: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_total: 32 << 30, max_file: 8 << 30, max_files: 200_000, max_depth: 32, max_nesting: 3, max_ratio: 1000 }
    }
}

/// One file in the job folder.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileRec {
    pub size: u64,
    pub sha256: String,
}

/// Where a top-level input came from.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Source {
    pub input: PathBuf,
    /// Folder below the job's `src` folder.
    pub dir: String,
    pub kind: String,
    /// sha256 of the input when it is a single file.
    pub sha256: Option<String>,
}

/// The collected files: relative paths ('/'-separated, below `<job>/src`) with their hashes.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    pub policy: u32,
    pub root: PathBuf,
    pub sources: Vec<Source>,
    pub files: BTreeMap<String, FileRec>,
    /// Notes for the report (archives opened, EXEs that are no archives, ...).
    pub notes: Vec<String>,
}

impl Snapshot {
    pub fn path(&self, rel: &str) -> PathBuf {
        let mut p = self.root.clone();
        for c in rel.split('/') {
            p.push(c);
        }
        p
    }

    /// Reads a file and checks it against the manifest.
    pub fn read_verified(&self, rel: &str) -> Result<Vec<u8>> {
        let rec = self.files.get(rel).ok_or_else(|| anyhow!("{rel} is not part of the driver snapshot"))?;
        if rec.size > MAX_VERIFY_FILE {
            bail!("{rel}: {} bytes is more than the {} bytes a driver file may have for the signature check", rec.size, MAX_VERIFY_FILE);
        }
        let f = File::open(self.path(rel)).with_context(|| format!("reading {rel}"))?;
        // never allocate more than the manifest size, even if the file grew after collection
        let mut data = Vec::with_capacity(rec.size as usize);
        f.take(rec.size + 1).read_to_end(&mut data).with_context(|| format!("reading {rel}"))?;
        if data.len() as u64 != rec.size || hex::encode(Sha256::digest(&data)) != rec.sha256 {
            bail!("{rel} changed after it was collected");
        }
        Ok(data)
    }

    /// Re-hashes every file (before the import).
    pub fn verify_all(&self) -> Result<()> {
        for rel in self.files.keys() {
            let p = self.path(rel);
            let (size, sha) = hash_file(&p)?;
            let rec = &self.files[rel];
            if size != rec.size || sha != rec.sha256 {
                bail!("{rel} changed after it was collected");
            }
        }
        Ok(())
    }

    /// Writes `manifest.json` next to the `src` folder.
    pub fn save(&self) -> Result<()> {
        let dir = self.root.parent().ok_or_else(|| anyhow!("snapshot root has no parent"))?;
        let path = dir.join("manifest.json");
        // never follow or replace something that appeared in the job folder
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&path).with_context(|| format!("creating {}", path.display()))?;
        f.write_all(&serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

fn hash_file(p: &Path) -> Result<(u64, String)> {
    let mut f = File::open(p).with_context(|| format!("reading {}", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((n, hex::encode(h.finalize())))
}

const RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "conin$", "conout$", "com0", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "com¹", "com²", "com³",
    "lpt0", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9", "lpt¹", "lpt²", "lpt³",
];

/// Checks one path component; Windows-invalid or ambiguous names are rejected.
pub fn check_component(c: &str) -> Result<()> {
    if c.is_empty() {
        bail!("empty path component (absolute path, UNC path or doubled separator)");
    }
    if c == "." || c == ".." {
        bail!("relative component {c:?}");
    }
    if c.len() > 255 {
        bail!("name longer than 255 bytes");
    }
    if let Some(ch) = c.chars().find(|&ch| (ch as u32) < 0x20 || ch == '\u{7f}' || "<>:\"|?*/\\".contains(ch)) {
        bail!("character {ch:?} is not allowed (drive letter, stream or device syntax)");
    }
    if c.ends_with('.') || c.ends_with(' ') {
        bail!("name ends with a dot or blank (Windows strips it)");
    }
    let stem = c.split('.').next().unwrap_or("").trim_end().to_lowercase();
    if RESERVED.contains(&stem.as_str()) {
        bail!("reserved device name");
    }
    Ok(())
}

/// Splits a path from an archive or INF (`/` or `\` separators) into checked components. Absolute
/// paths, drive letters and UNC paths are rejected, not stripped.
pub fn checked_components(name: &str) -> Result<Vec<String>> {
    let parts: Vec<&str> = name.split(['/', '\\']).collect();
    let mut out = Vec::with_capacity(parts.len());
    for (i, p) in parts.iter().enumerate() {
        // a trailing separator marks a directory entry
        if p.is_empty() && i == parts.len() - 1 && i > 0 {
            continue;
        }
        check_component(p).with_context(|| format!("path {name:?}"))?;
        out.push(p.to_string());
    }
    if out.is_empty() {
        bail!("empty path");
    }
    Ok(out)
}

/// Key under which two names count as the same file (case folding + compatibility normalization).
fn fold(rel: &str) -> String {
    rel.nfkc().collect::<String>().to_lowercase()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ArchiveKind {
    Zip,
    Cab,
    SevenZip,
    /// 7z self-extractor: archive starts at the offset.
    Sfx(u64),
}

const SEVENZ_SIG: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];

fn ext_of(name: &str) -> String {
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Archive type of a collected file, by extension and magic. `Ok(None)` = no archive;
/// an `.exe` that is no 7z self-extractor is reported through `notes`.
fn archive_kind(path: &Path, name: &str) -> Result<Option<ArchiveKind>> {
    let ext = ext_of(name);
    if !matches!(ext.as_str(), "zip" | "cab" | "7z" | "exe") {
        return Ok(None);
    }
    let mut f = File::open(path)?;
    let mut magic = [0u8; 8];
    let n = f.read(&mut magic)?;
    let m = &magic[..n];
    if m.starts_with(b"PK\x03\x04") || m.starts_with(b"PK\x05\x06") {
        return Ok(Some(ArchiveKind::Zip));
    }
    if m.starts_with(b"MSCF") {
        return Ok(Some(ArchiveKind::Cab));
    }
    if m.starts_with(&SEVENZ_SIG) {
        return Ok(Some(ArchiveKind::SevenZip));
    }
    if m.starts_with(b"MZ") {
        return Ok(find_sfx(&mut f)?.map(ArchiveKind::Sfx));
    }
    Ok(None)
}

/// Checks a ZIP's end record before the central directory is parsed: the zip crate holds every
/// entry of it in memory, so a huge entry count must be refused up front. Unknown layouts are
/// left to the parser.
fn zip_preflight(path: &Path, max_entries: usize) -> Result<()> {
    let mut f = File::open(path)?;
    let len = f.seek(SeekFrom::End(0))?;
    let tail_len = len.min(22 + 0xFFFF + 20);
    let mut tail = vec![0u8; tail_len as usize];
    f.seek(SeekFrom::Start(len - tail_len))?;
    f.read_exact(&mut tail)?;
    let Some(eocd) = (0..tail.len().saturating_sub(21)).rev().find(|&i| tail[i..i + 4] == *b"PK\x05\x06") else {
        return Ok(());
    };
    let u16_at = |o: usize| u16::from_le_bytes([tail[o], tail[o + 1]]) as u64;
    let u32_at = |o: usize| u32::from_le_bytes(tail[o..o + 4].try_into().unwrap()) as u64;
    let (mut entries, mut cd_size) = (u16_at(eocd + 10), u32_at(eocd + 12));
    if (entries == 0xFFFF || cd_size == 0xFFFF_FFFF) && eocd >= 20 && tail[eocd - 20..eocd - 16] == *b"PK\x06\x07" {
        // ZIP64: the locator points at the ZIP64 end record with 64-bit counts
        let rec = u64::from_le_bytes(tail[eocd - 12..eocd - 4].try_into().unwrap());
        let mut r = [0u8; 56];
        if rec + 56 <= len {
            f.seek(SeekFrom::Start(rec))?;
            f.read_exact(&mut r)?;
            if r[..4] == *b"PK\x06\x06" {
                entries = u64::from_le_bytes(r[32..40].try_into().unwrap());
                cd_size = u64::from_le_bytes(r[40..48].try_into().unwrap());
            }
        }
    }
    if entries > max_entries as u64 {
        bail!("more than {max_entries} entries");
    }
    // a central directory record is 46 bytes plus name, extra field and comment (each < 64 KiB)
    if cd_size > max_entries as u64 * 1024 + (1 << 20) || cd_size > len {
        bail!("implausible central directory ({cd_size} bytes)");
    }
    Ok(())
}

/// Offset of a 7z archive appended to a PE (7-Zip SFX modules put it right after the image,
/// aligned or not). Only the PE overlay is searched, and only a signature whose start header
/// CRC is valid counts.
fn find_sfx(f: &mut File) -> Result<Option<u64>> {
    let len = f.seek(SeekFrom::End(0))?;
    let overlay = pe_overlay_start(f)?.unwrap_or(0);
    if overlay >= len {
        return Ok(None);
    }
    // the signature is near the start of the overlay; search the first 4 MiB of it
    let window = (len - overlay).min(4 << 20) as usize;
    let mut buf = vec![0u8; window];
    f.seek(SeekFrom::Start(overlay))?;
    f.read_exact(&mut buf)?;
    let mut i = 0;
    while i + 32 <= buf.len() {
        if buf[i..i + 6] == SEVENZ_SIG {
            let hdr = &buf[i + 12..i + 32];
            let crc = u32::from_le_bytes(buf[i + 8..i + 12].try_into().unwrap());
            if crc32(hdr) == crc {
                return Ok(Some(overlay + i as u64));
            }
        }
        i += 1;
    }
    Ok(None)
}

/// End of the last PE section in the file (start of the overlay).
fn pe_overlay_start(f: &mut File) -> Result<Option<u64>> {
    let mut hdr = vec![0u8; 4096];
    f.seek(SeekFrom::Start(0))?;
    let n = f.read(&mut hdr)?;
    hdr.truncate(n);
    let u16at = |o: usize| hdr.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32at = |o: usize| hdr.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64);
    let Some(pe) = u32at(0x3c).map(|v| v as usize) else { return Ok(None) };
    if hdr.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Ok(None);
    }
    let (Some(nsec), Some(opt)) = (u16at(pe + 6), u16at(pe + 20)) else { return Ok(None) };
    let table = pe + 24 + opt;
    let mut end = 0u64;
    for s in 0..nsec {
        let o = table + s * 40;
        let (Some(raw_size), Some(raw_ptr)) = (u32at(o + 16), u32at(o + 20)) else { return Ok(None) };
        end = end.max(raw_ptr + raw_size);
    }
    Ok(Some(end))
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// A reader that starts at `off` of the inner file (7z self-extractors).
struct Offset<R> {
    inner: R,
    off: u64,
}

impl<R: Read> Read for Offset<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<R: Seek> Seek for Offset<R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let p = match pos {
            SeekFrom::Start(p) => self.inner.seek(SeekFrom::Start(self.off + p))?,
            other => self.inner.seek(other)?,
        };
        if p < self.off {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before the archive start"));
        }
        Ok(p - self.off)
    }
}

/// Largest file read into memory for the signature check (INF, catalog, referenced files).
const MAX_VERIFY_FILE: u64 = 1 << 30;

/// Collection state for one job.
struct Collector<'a> {
    limits: Limits,
    root: PathBuf,
    files: BTreeMap<String, FileRec>,
    folded: HashSet<String>,
    dirs: HashSet<String>,
    total: u64,
    /// Folders visited in input folders (counted against max_files).
    dirs_seen: usize,
    notes: Vec<String>,
    /// Inputs given as single files (snapshot paths).
    direct: HashSet<String>,
    log: &'a mut dyn FnMut(&str),
}

impl Collector<'_> {
    /// One budget for files and folders of the whole job (folders from archives included).
    fn check_entries(&self) -> Result<()> {
        if self.files.len() + self.dirs.len() + self.dirs_seen > self.limits.max_files {
            bail!("driver input has more than {} files and folders", self.limits.max_files);
        }
        Ok(())
    }

    /// Registers a new relative path; fails on depth or collisions. Creates the parent folders.
    fn claim(&mut self, rel_parts: &[String]) -> Result<PathBuf> {
        if rel_parts.len() > self.limits.max_depth {
            bail!("{}: deeper than {} folders", rel_parts.join("/"), self.limits.max_depth);
        }
        if self.files.len() >= self.limits.max_files {
            bail!("more than {} files", self.limits.max_files);
        }
        let rel = rel_parts.join("/");
        // every parent prefix must not be a file, and the name must not be a known folder
        for i in 1..rel_parts.len() {
            let pre = fold(&rel_parts[..i].join("/"));
            if self.folded.contains(&pre) {
                bail!("{rel}: a parent folder collides with a file");
            }
        }
        let key = fold(&rel);
        if !self.folded.insert(key.clone()) || self.dirs.contains(&key) {
            bail!("{rel}: two entries with the same name (after case folding and Unicode normalization)");
        }
        for i in 1..rel_parts.len() {
            self.dirs.insert(fold(&rel_parts[..i].join("/")));
        }
        self.check_entries()?;
        let mut p = self.root.clone();
        for c in rel_parts {
            p.push(c);
        }
        if let Some(parent) = p.parent() {
            create_private_dir_all(parent)?;
        }
        Ok(p)
    }

    /// Writes one file from a reader (create-new, never overwriting), hashing and counting.
    fn write_from(&mut self, rel_parts: &[String], r: &mut dyn Read, expected: Option<u64>) -> Result<()> {
        let rel = rel_parts.join("/");
        let dest = self.claim(rel_parts)?;
        let mut out = fs::OpenOptions::new().write(true).create_new(true).open(&dest).with_context(|| format!("creating {}", dest.display()))?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut n = 0u64;
        loop {
            let k = r.read(&mut buf).with_context(|| format!("reading {rel}"))?;
            if k == 0 {
                break;
            }
            n += k as u64;
            if let Some(e) = expected
                && n > e
            {
                bail!("{rel}: more data than the {e} bytes the archive declares");
            }
            if n > self.limits.max_file {
                bail!("{rel}: larger than {} bytes", self.limits.max_file);
            }
            if self.total + n > self.limits.max_total {
                bail!("driver input larger than {} bytes in total", self.limits.max_total);
            }
            h.update(&buf[..k]);
            out.write_all(&buf[..k])?;
        }
        if let Some(e) = expected
            && e != n
        {
            bail!("{rel}: {n} bytes, archive says {e}");
        }
        out.flush()?;
        self.total += n;
        self.files.insert(rel, FileRec { size: n, sha256: hex::encode(h.finalize()) });
        Ok(())
    }

    fn check_ratio(&self, name: &str, size: u64, packed: u64) -> Result<()> {
        if size > (64 << 20) && size / packed.max(1) > self.limits.max_ratio {
            bail!("{name}: compression ratio above {}:1 (archive bomb?)", self.limits.max_ratio);
        }
        Ok(())
    }

    /// Copies a user folder recursively. Links and reparse points are rejected.
    /// `disp` is the path shown in messages (`src` may be a handle path below /proc).
    fn copy_dir(&mut self, src: &Path, disp: &Path, rel: &[String], depth: usize) -> Result<()> {
        self.dirs_seen += 1;
        if self.dirs_seen + self.files.len() > self.limits.max_files {
            bail!("{}: more than {} files and folders", disp.display(), self.limits.max_files);
        }
        // Linux: list through a handle opened without following links, so a folder swapped for a
        // link after the check cannot redirect the walk (paths below run through the handle too)
        #[cfg(target_os = "linux")]
        let (_dir, src_buf) = {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;
            let d = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
                .open(src)
                .with_context(|| format!("opening {} (links are not followed)", disp.display()))?;
            let p = PathBuf::from(format!("/proc/self/fd/{}", d.as_raw_fd()));
            (d, p)
        };
        #[cfg(target_os = "linux")]
        let listed: &Path = if src_buf.is_dir() { &src_buf } else { src };
        #[cfg(not(target_os = "linux"))]
        let listed: &Path = src;
        let mut entries: Vec<_> = fs::read_dir(listed).with_context(|| format!("reading {}", disp.display()))?.collect::<std::io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let shown = disp.join(e.file_name());
            let name = e.file_name();
            let name = name.to_str().ok_or_else(|| anyhow!("{}: name is not valid Unicode", shown.display()))?.to_string();
            check_component(&name).with_context(|| format!("{}", shown.display()))?;
            let md = fs::symlink_metadata(e.path())?;
            if is_link(&md) {
                bail!("{}: links and reparse points are not followed", shown.display());
            }
            let mut r = rel.to_vec();
            r.push(name);
            if md.is_dir() {
                if depth + 1 > self.limits.max_depth {
                    bail!("{}: deeper than {} folders", shown.display(), self.limits.max_depth);
                }
                self.copy_dir(&e.path(), &shown, &r, depth + 1)?;
            } else if md.is_file() {
                let mut f = open_regular_nofollow(&e.path()).with_context(|| format!("{}", shown.display()))?;
                self.write_from(&r, &mut f, None)?;
            } else {
                bail!("{}: not a regular file", shown.display());
            }
        }
        Ok(())
    }

    /// Opens archives among the files below `prefix` (recursively, up to the nesting limit).
    /// Members land in `<archive name>~x/` next to the archive.
    fn expand(&mut self, prefix: &str, level: usize) -> Result<()> {
        // range query: a full scan per archive would be quadratic in the number of archives
        let cands: Vec<String> =
            self.files.range(prefix.to_string()..).map(|(k, _)| k).take_while(|k| k.starts_with(prefix)).cloned().collect();
        for rel in cands {
            let path = self.path(&rel);
            let name = rel.rsplit('/').next().unwrap_or(&rel).to_string();
            let kind = match archive_kind(&path, &name)? {
                Some(k) => k,
                None => {
                    // EXEs inside a package folder are package files; only a directly given one gets a hint
                    if ext_of(&name) == "exe" && level == 1 && rel.matches('/').count() == 1 && self.direct.contains(&rel) {
                        self.notes.push(format!("{rel}: EXE is no 7z self-extractor; pass it as --installer or extract it yourself"));
                    }
                    continue;
                }
            };
            if level > self.limits.max_nesting {
                bail!("{rel}: archives nested deeper than {} levels", self.limits.max_nesting);
            }
            let mut base: Vec<String> = rel.split('/').map(String::from).collect();
            let last = base.pop().unwrap();
            base.push(format!("{last}~x"));
            let out_prefix = format!("{}/", base.join("/"));
            (self.log)(&format!("drivers: opening {rel}"));
            match kind {
                ArchiveKind::Zip => self.extract_zip(&path, &base)?,
                ArchiveKind::Cab => self.extract_cab(&path, &base)?,
                ArchiveKind::SevenZip => self.extract_7z(File::open(&path)?, &base)?,
                ArchiveKind::Sfx(off) => self.extract_7z(Offset { inner: File::open(&path)?, off }, &base)?,
            }
            self.notes.push(format!("{rel}: opened as {}", match kind {
                ArchiveKind::Zip => "ZIP",
                ArchiveKind::Cab => "CAB",
                ArchiveKind::SevenZip => "7z",
                ArchiveKind::Sfx(_) => "7z self-extractor (not run)",
            }));
            self.expand(&out_prefix, level + 1)?;
        }
        Ok(())
    }

    fn path(&self, rel: &str) -> PathBuf {
        let mut p = self.root.clone();
        for c in rel.split('/') {
            p.push(c);
        }
        p
    }

    fn member_parts(base: &[String], name: &str) -> Result<Vec<String>> {
        let mut parts = base.to_vec();
        parts.extend(checked_components(name)?);
        Ok(parts)
    }

    fn mkdir_member(&mut self, base: &[String], name: &str) -> Result<()> {
        let parts = Self::member_parts(base, name)?;
        if parts.len() > self.limits.max_depth {
            bail!("{name}: deeper than {} folders", self.limits.max_depth);
        }
        let key = fold(&parts.join("/"));
        if self.folded.contains(&key) {
            bail!("{name}: folder collides with a file");
        }
        for i in 1..=parts.len() {
            self.dirs.insert(fold(&parts[..i].join("/")));
        }
        self.check_entries()?;
        let mut p = self.root.clone();
        for c in &parts {
            p.push(c);
        }
        create_private_dir_all(&p)
    }

    fn extract_zip(&mut self, path: &Path, base: &[String]) -> Result<()> {
        zip_preflight(path, self.limits.max_files).with_context(|| path.display().to_string())?;
        let mut z = zip::ZipArchive::new(File::open(path)?).with_context(|| format!("{}: not a readable ZIP", path.display()))?;
        if z.len() > self.limits.max_files {
            bail!("{}: more than {} entries", path.display(), self.limits.max_files);
        }
        for i in 0..z.len() {
            let mut f = z.by_index(i)?;
            let name = String::from_utf8(f.name_raw().to_vec()).map_err(|_| anyhow!("{}: entry {i} has a non-UTF-8 name", path.display()))?;
            if f.encrypted() {
                bail!("{}: {name} is encrypted", path.display());
            }
            if f.is_symlink() || f.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
                bail!("{}: {name} is a link", path.display());
            }
            if f.is_dir() {
                self.mkdir_member(base, &name)?;
                continue;
            }
            self.check_ratio(&name, f.size(), f.compressed_size())?;
            let parts = Self::member_parts(base, &name).with_context(|| path.display().to_string())?;
            let size = f.size();
            self.write_from(&parts, &mut f, Some(size))?;
        }
        Ok(())
    }

    fn extract_cab(&mut self, path: &Path, base: &[String]) -> Result<()> {
        let mut cab = cab::Cabinet::new(File::open(path)?).with_context(|| format!("{}: not a readable CAB", path.display()))?;
        // (no ratio check: the compressed size per member is unknown; size and count limits apply)
        let mut by_folder: BTreeMap<usize, Vec<(u32, u32, String)>> = BTreeMap::new();
        for (fi, folder) in cab.folder_entries().enumerate() {
            for f in folder.file_entries() {
                by_folder.entry(fi).or_default().push((f.uncompressed_offset(), f.uncompressed_size(), f.name().to_string()));
            }
        }
        let count: usize = by_folder.values().map(Vec::len).sum();
        if count > self.limits.max_files {
            bail!("{}: more than {} entries", path.display(), self.limits.max_files);
        }
        for (folder, mut files) in by_folder {
            files.sort();
            let mut r = cab.read_folder(folder)?;
            let mut pos = 0u64;
            for (off, size, name) in files {
                let (off, size) = (off as u64, size as u64);
                if off < pos {
                    bail!("{}: overlapping entries", path.display());
                }
                // gaps are decompressed too: they count against the total
                let gap = off - pos;
                if self.total + gap > self.limits.max_total {
                    bail!("{}: gaps between entries exceed the size limit", path.display());
                }
                std::io::copy(&mut (&mut r).take(gap), &mut std::io::sink())?;
                self.total += gap;
                let parts = Self::member_parts(base, &name).with_context(|| path.display().to_string())?;
                self.write_from(&parts, &mut (&mut r).take(size), Some(size))?;
                pos = off + size;
            }
        }
        Ok(())
    }

    fn extract_7z<R: Read + Seek>(&mut self, src: R, base: &[String]) -> Result<()> {
        use sevenz_rust2::{ArchiveReader, EntryDecision, Password};
        // 64 MiB per decoder dictionary/model and for the header
        let mut ar = ArchiveReader::new_with_memory_limit(src, Password::empty(), 64 * 1024).map_err(|e| anyhow!("not a readable 7z archive: {e}"))?;
        let n = ar.archive().files.len();
        if n > self.limits.max_files {
            bail!("7z archive with more than {} entries", self.limits.max_files);
        }
        let mut err: Option<anyhow::Error> = None;
        let res = ar.for_each_entries_with_decision(|e, r| {
            let step = (|| -> Result<()> {
                if e.is_anti_item {
                    bail!("{}: anti-item", e.name);
                }
                // FILE_ATTRIBUTE_REPARSE_POINT, or a unix symlink mode in the high word
                if e.has_windows_attributes && (e.windows_attributes & 0x400 != 0 || (e.windows_attributes & 0x8000 != 0 && (e.windows_attributes >> 16) & 0o170000 == 0o120000)) {
                    bail!("{} is a link", e.name);
                }
                if e.is_directory {
                    return self.mkdir_member(base, &e.name);
                }
                self.check_ratio(&e.name, e.size, e.compressed_size.max(1))?;
                let parts = Self::member_parts(base, &e.name)?;
                self.write_from(&parts, r, Some(e.size))
            })();
            match step {
                Ok(()) => Ok(EntryDecision::Continue),
                Err(x) => {
                    err = Some(x);
                    Ok(EntryDecision::Stop)
                }
            }
        });
        if let Some(e) = err {
            return Err(e);
        }
        res.map_err(|e| anyhow!("7z: {e}"))
    }
}

/// Opens a regular file without following a link in the last component and checks the opened
/// handle (closes the gap between a metadata check and the open).
fn open_regular_nofollow(p: &Path) -> Result<File> {
    let mut o = fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: open the link itself, which the check below rejects
        o.custom_flags(0x0020_0000);
    }
    let f = o.open(p).with_context(|| format!("opening {} (links are not followed)", p.display()))?;
    let md = f.metadata()?;
    if !md.is_file() || is_link(&md) {
        bail!("{}: not a regular file", p.display());
    }
    Ok(f)
}

#[cfg(unix)]
fn is_link(md: &fs::Metadata) -> bool {
    md.file_type().is_symlink()
}

#[cfg(windows)]
fn is_link(md: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    md.file_type().is_symlink() || md.file_attributes() & 0x400 != 0
}

/// Creates one new folder (fails if it exists) readable only by the current user.
fn create_private_dir(p: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(p)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(p)?;
    Ok(())
}

/// Creates folders readable only by the current user (0700 on Unix; on Windows the job lives below
/// the user's profile or work folder and inherits its ACL).
fn create_private_dir_all(p: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(p).with_context(|| format!("creating {}", p.display()))
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(p).with_context(|| format!("creating {}", p.display()))
    }
}

/// Collects `inputs` into `job` (a new folder; its parent must exist): folders recursively,
/// single files, archives opened. Returns the snapshot (also saved as `job/manifest.json`).
pub fn collect(inputs: &[PathBuf], job: &Path, limits: Limits, log: &mut dyn FnMut(&str)) -> Result<Snapshot> {
    // created atomically by us, so nobody else can own it or have put anything into it
    create_private_dir(job).with_context(|| format!("{}: the job folder must not exist yet", job.display()))?;
    let root = job.join("src");
    create_private_dir(&root)?;
    let mut c = Collector { limits, root: root.clone(), files: BTreeMap::new(), folded: HashSet::new(), dirs: HashSet::new(), total: 0, dirs_seen: 0, notes: Vec::new(), direct: HashSet::new(), log };
    let mut sources = Vec::new();
    for (i, input) in inputs.iter().enumerate() {
        // a link given directly on the command line is the user's choice: follow it once
        let md = fs::metadata(input).with_context(|| format!("{}", input.display()))?;
        let dir = format!("{:02}", i + 1);
        let before = c.files.len();
        if md.is_dir() {
            // resolve the user-given link once; below it nothing is followed
            let real = fs::canonicalize(input).with_context(|| format!("{}", input.display()))?;
            c.copy_dir(&real, input, std::slice::from_ref(&dir), 1)?;
            sources.push(Source { input: input.clone(), dir: dir.clone(), kind: "folder".into(), sha256: None });
        } else if md.is_file() {
            let name = input.file_name().and_then(|n| n.to_str()).ok_or_else(|| anyhow!("{}: name is not valid Unicode", input.display()))?.to_string();
            check_component(&name).with_context(|| format!("{}", input.display()))?;
            let parts = vec![dir.clone(), name.clone()];
            let mut f = File::open(input)?;
            // check the opened file itself, not the path checked before
            if !f.metadata()?.is_file() {
                bail!("{}: not a regular file", input.display());
            }
            c.write_from(&parts, &mut f, None)?;
            c.direct.insert(parts.join("/"));
            let sha = c.files[&parts.join("/")].sha256.clone();
            sources.push(Source { input: input.clone(), dir: dir.clone(), kind: ext_of(&name), sha256: Some(sha) });
        } else {
            bail!("{}: not a file or folder", input.display());
        }
        c.expand(&format!("{dir}/"), 1)?;
        (c.log)(&format!("drivers: {} -> {} files", input.display(), c.files.len() - before));
    }
    let snap = Snapshot { policy: POLICY_VERSION, root, sources, files: c.files, notes: c.notes };
    snap.save()?;
    Ok(snap)
}

/// Image architecture as used in INF decorations and folder names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Arch {
    Amd64,
    Arm64,
}

impl Arch {
    pub fn parse(s: &str) -> Result<Arch> {
        match s.to_ascii_lowercase().as_str() {
            "amd64" | "x64" | "x86_64" => Ok(Arch::Amd64),
            "arm64" | "aarch64" => Ok(Arch::Arm64),
            _ => bail!("unknown architecture {s:?} (amd64 or arm64)"),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Arch::Amd64 => "amd64",
            Arch::Arm64 => "arm64",
        }
    }
    fn pe_machine(self) -> u16 {
        match self {
            Arch::Amd64 => 0x8664,
            Arch::Arm64 => 0xAA64,
        }
    }
}

/// A driver package chosen for the image.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Package {
    /// INF path in the snapshot.
    pub inf: String,
    /// Package folder (INF's folder) in the snapshot; empty for the root.
    pub dir: String,
    pub class: String,
    pub class_guid: String,
    pub provider: String,
    pub driver_ver: String,
    /// Catalog path in the snapshot.
    pub catalog: Option<String>,
    /// Device lines in the models sections for this architecture.
    pub devices: usize,
    /// Referenced files (snapshot paths), INF and catalog not included.
    pub files: Vec<String>,
    pub warnings: Vec<String>,
    /// Signature check result (see [`check_signatures`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<lean11_sign::PackageReport>,
}

/// Checks catalog signature and catalog membership of the INF and every referenced file.
/// Files are read through the snapshot manifest, so a file changed after collection fails.
pub fn check_signatures(snap: &Snapshot, pkgs: &mut [Package], now: i64) {
    let store = lean11_sign::TrustStore::microsoft();
    // packages may share files; bound the total re-reading (several INFs over one big binary are normal)
    let snap_total: u64 = snap.files.values().map(|r| r.size).sum();
    let mut budget = snap_total.saturating_mul(8).saturating_add(4 << 30);
    for p in pkgs.iter_mut() {
        let mut names = vec![p.inf.clone()];
        names.extend(p.files.iter().cloned());
        let mut read = |rel: &str| {
            let size = snap.files.get(rel).map_or(0, |r| r.size);
            if size > budget {
                return Err("signature check read budget exhausted (too many packages share large files)".to_string());
            }
            budget -= size;
            snap.read_verified(rel).map_err(|e| format!("{e:#}"))
        };
        p.signature = Some(lean11_sign::verify_package_with(p.catalog.as_deref(), &names, &mut read, &store, now));
    }
}

/// An INF that was not chosen.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Skipped {
    pub inf: String,
    pub reason: String,
}

/// Picks the driver packages for `arch` from the snapshot.
pub fn scan(snap: &Snapshot, arch: Arch) -> (Vec<Package>, Vec<Skipped>) {
    let lower: HashMap<String, String> = snap.files.keys().map(|k| (k.to_lowercase(), k.clone())).collect();
    let mut seen: HashMap<String, String> = HashMap::new();
    // PE machine per file: many INFs may reference the same large binary
    let mut machines: HashMap<String, Option<u16>> = HashMap::new();
    let mut pkgs = Vec::new();
    let mut skipped = Vec::new();
    for (rel, rec) in &snap.files {
        if ext_of(rel) != "inf" {
            continue;
        }
        match inspect(snap, rel, arch, &lower, &mut machines) {
            Ok(p) => {
                // the same package twice (identical INF, catalog and files under the same names)
                let mut h = Sha256::new();
                h.update(rec.sha256.as_bytes());
                for f in p.catalog.iter().chain(&p.files) {
                    h.update(f.rsplit('/').next().unwrap_or(f).to_lowercase().as_bytes());
                    h.update(snap.files[f].sha256.as_bytes());
                }
                let digest = hex::encode(h.finalize());
                if let Some(first) = seen.get(&digest) {
                    skipped.push(Skipped { inf: rel.clone(), reason: format!("same package as {first}") });
                    continue;
                }
                seen.insert(digest, rel.clone());
                pkgs.push(p);
            }
            Err(e) => skipped.push(Skipped { inf: rel.clone(), reason: format!("{e:#}") }),
        }
    }
    (pkgs, skipped)
}

/// Whether a models decoration (`NTamd64`, `NTamd64.10.0...22000`, `NTarm64.10.0.1`) targets `arch`.
fn decoration_matches(dec: &str, arch: Arch) -> bool {
    let first = dec.split('.').next().unwrap_or("");
    first.eq_ignore_ascii_case(&format!("nt{}", arch.name()))
}

fn inspect(snap: &Snapshot, rel: &str, arch: Arch, lower: &HashMap<String, String>, machines: &mut HashMap<String, Option<u16>>) -> Result<Package> {
    let raw = snap.read_verified(rel)?;
    let inf = crate::inf::Inf::from_bytes(&raw);
    let strings = inf.strings();
    let sig = inf.version_value("Signature").map(|s| crate::inf::subst(s, &strings)).unwrap_or_default();
    if !sig.eq_ignore_ascii_case("$Windows NT$") && !sig.eq_ignore_ascii_case("$Chicago$") {
        bail!("no INF signature ($Windows NT$)");
    }
    let manufacturer = inf.section("Manufacturer").ok_or_else(|| anyhow!("no [Manufacturer] section (not a PnP driver package)"))?;
    let mut devices = 0usize;
    let mut any_arch = false;
    for line in manufacturer {
        let Some(base) = line.fields.first().map(|f| crate::inf::subst(f, &strings)) else { continue };
        for dec in line.fields.iter().skip(1).map(|d| crate::inf::subst(d, &strings)) {
            if !decoration_matches(dec.trim(), arch) {
                continue;
            }
            let sect = format!("{}.{}", base.trim(), dec.trim());
            let models = inf.section(&sect).ok_or_else(|| anyhow!("models section [{sect}] is missing"))?;
            any_arch = true;
            devices += models.iter().filter(|l| l.fields.len() >= 2).count();
        }
    }
    if !any_arch {
        bail!("no models for {}", arch.name());
    }
    let dir = rel.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
    let in_dir = |parts: &[String]| -> String { if dir.is_empty() { parts.join("/") } else { format!("{dir}/{}", parts.join("/")) } };
    let mut warnings = Vec::new();

    // source media: decorated sections first, undecorated as fallback (per key)
    let dsuffix = format!("NT{}", arch.name());
    let merged = |name: &str| -> BTreeMap<String, Vec<String>> {
        let mut m = BTreeMap::new();
        for sect in [name.to_string(), format!("{name}.{dsuffix}")] {
            for l in inf.section(&sect).unwrap_or_default() {
                if let Some(k) = &l.key {
                    m.insert(crate::inf::subst(k, &strings).to_lowercase(), l.fields.iter().map(|f| crate::inf::subst(f, &strings)).collect());
                }
            }
        }
        m
    };
    let disks = merged("SourceDisksNames");
    let files_sect = merged("SourceDisksFiles");
    let mut files = Vec::new();
    for (fname, fields) in &files_sect {
        let disk = fields.first().map(|d| d.trim().to_string()).unwrap_or_default();
        let disk_path = disks.get(&disk.to_lowercase()).and_then(|d| d.get(3)).cloned().unwrap_or_default();
        let sub = fields.get(1).cloned().unwrap_or_default();
        let mut parts = Vec::new();
        for piece in [disk_path.as_str(), sub.as_str()] {
            // "\" or "\x64": relative to the package root
            let t = piece.trim().trim_start_matches(['\\', '/']).trim_end_matches(['\\', '/']);
            if t.is_empty() || t == "." {
                continue;
            }
            parts.extend(checked_components(t).with_context(|| format!("source path of {fname}"))?);
        }
        parts.extend(checked_components(fname).with_context(|| "SourceDisksFiles entry")?);
        let want = in_dir(&parts);
        let Some(actual) = lower.get(&want.to_lowercase()) else {
            bail!("file {} is missing", parts.join("\\"));
        };
        files.push(actual.clone());
    }
    files.sort();
    files.dedup();

    // the kernel-mode binaries must match the image (user-mode files may be 32-bit WoW64 parts)
    for f in &files {
        if ext_of(f) == "sys" {
            let machine = match machines.get(f) {
                Some(m) => *m,
                None => {
                    let m = pe_machine(&snap.read_verified(f)?);
                    machines.insert(f.clone(), m);
                    m
                }
            };
            match machine {
                Some(m) if m == arch.pe_machine() => {}
                Some(m) => bail!("{} is built for machine {m:#06x}, not {}", f.rsplit('/').next().unwrap_or(f), arch.name()),
                None => bail!("{} is not a PE file", f.rsplit('/').next().unwrap_or(f)),
            }
        }
    }

    let cat_name = [format!("CatalogFile.NT{}", arch.name()), "CatalogFile.NT".into(), "CatalogFile".into()]
        .iter()
        .find_map(|k| inf.version_value(k).map(|v| crate::inf::subst(v, &strings)))
        .filter(|v| !v.trim().is_empty());
    let catalog = match cat_name {
        Some(c) => {
            check_component(c.trim()).with_context(|| format!("catalog name {c:?}"))?;
            match lower.get(&in_dir(&[c.trim().to_string()]).to_lowercase()) {
                Some(a) => Some(a.clone()),
                None => {
                    warnings.push(format!("catalog {c} is missing: package is unsigned"));
                    None
                }
            }
        }
        None => {
            warnings.push("no CatalogFile: package is unsigned".into());
            None
        }
    };
    if files.is_empty() {
        warnings.push("references no files (INF-only package)".into());
    }
    // HKLM writes that reach beyond the device (boot/logon hooks, class filters, autoruns);
    // reported, not blocked: DISM applies them as well
    let mut seen = std::collections::HashSet::new();
    for name in inf.section_names() {
        for rs in inf.directive_values(&name, "AddReg") {
            if !seen.insert(rs.to_ascii_lowercase()) {
                continue;
            }
            for l in inf.section(&rs).unwrap_or_default() {
                let f = |i: usize| l.fields.get(i).map(|v| crate::inf::subst(v, &strings).trim().to_string()).unwrap_or_default();
                let r = f(0).to_ascii_uppercase();
                if r != "HKLM" && r != "HKEY_LOCAL_MACHINE" {
                    continue;
                }
                let (key, value) = (f(1), f(2));
                if let Some(why) = crate::driver_import::sensitive_reg("ControlSet001", &key, &value) {
                    warnings.push(format!("AddReg [{rs}] writes HKLM\\{key}\\{value} ({why})"));
                }
            }
        }
    }
    // a DriverVer date far in the future outranks every other driver for the same device
    if let Some(year) = driver_ver_year(&inf, &strings) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let this_year = 1970 + (now / 31_556_952) as u32;
        if year > this_year + 1 {
            warnings.push(format!("DriverVer date {year} lies in the future: ranks above other drivers for the same devices"));
        }
    }
    let ver = |k: &str| inf.version_value(k).map(|v| crate::inf::subst(v, &strings)).unwrap_or_default();
    // DriverVer = date, version (two fields)
    let driver_ver = inf
        .section("Version")
        .and_then(|s| s.iter().find(|l| l.key.as_deref().is_some_and(|k| k.eq_ignore_ascii_case("DriverVer"))))
        .map(|l| l.fields.iter().map(|f| crate::inf::subst(f, &strings).trim().to_string()).collect::<Vec<_>>().join(","))
        .unwrap_or_default();
    Ok(Package {
        inf: rel.to_string(),
        dir,
        class: ver("Class"),
        class_guid: ver("ClassGuid"),
        provider: ver("Provider"),
        driver_ver,
        catalog,
        devices,
        files,
        warnings,
        signature: None,
    })
}

/// The year of the DriverVer date (mm/dd/yyyy).
fn driver_ver_year(inf: &crate::inf::Inf, strings: &std::collections::HashMap<String, String>) -> Option<u32> {
    let l = inf.section("Version")?.iter().find(|l| l.key.as_deref().is_some_and(|k| k.eq_ignore_ascii_case("DriverVer")))?;
    let date = crate::inf::subst(l.fields.first()?, strings);
    date.trim().rsplit('/').next()?.trim().parse().ok()
}

/// Text from driver packages for terminal output: control characters (C0, C1, DEL, line breaks)
/// are shown as `\u{..}` so names and INF values cannot forge lines or send escape sequences.
pub fn printable(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            out.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// COFF machine of a PE image.
pub fn pe_machine(data: &[u8]) -> Option<u16> {
    let pe = u32::from_le_bytes(data.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if data.get(pe..pe + 4)? != b"PE\0\0" || !data.starts_with(b"MZ") {
        return None;
    }
    Some(u16::from_le_bytes(data.get(pe + 4..pe + 6)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("lean11-drv-test-{name}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn components_rejected() {
        for bad in ["/etc/passwd", "\\\\server\\share\\x", "C:\\x", "a/../b", "a/./b", "x.inf:stream", "con.inf", "LPT1", "a\u{1}b", "dir/name. ", "a//b", "COM¹.sys"] {
            assert!(checked_components(bad).is_err(), "{bad} accepted");
        }
        assert_eq!(checked_components("amd64\\viostor.inf").unwrap(), vec!["amd64", "viostor.inf"]);
        assert_eq!(checked_components("dir/").unwrap(), vec!["dir"]);
    }

    fn zip_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default();
            for (n, d) in entries {
                w.start_file(*n, o).unwrap();
                w.write_all(d).unwrap();
            }
            w.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn folders_count_against_the_file_limit() {
        let d = tmp("dirs");
        let input = d.join("in");
        for i in 0..5 {
            fs::create_dir_all(input.join(format!("d{i}"))).unwrap();
        }
        let l = Limits { max_files: 3, ..Limits::default() };
        assert!(collect(std::slice::from_ref(&input), &d.join("job"), l, &mut |_| {}).is_err());
        assert!(collect(&[input], &d.join("job2"), Limits::default(), &mut |_| {}).is_ok());
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn archive_folders_count_against_the_job_limit() {
        let d = tmp("zdirs");
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            for i in 0..6 {
                w.add_directory(format!("d{i}/"), zip::write::SimpleFileOptions::default()).unwrap();
            }
            w.finish().unwrap();
        }
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("dirs.zip"), buf.into_inner()).unwrap();
        // six entries fit the per-archive limit of 8, but with their folders the job has more than 6
        let l = Limits { max_files: 6, ..Limits::default() };
        let e = collect(&[d.join("dirs.zip")], &d.join("job"), l, &mut |_| {}).unwrap_err();
        assert!(format!("{e:#}").contains("files and folders"), "{e:#}");
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn zip_entry_count_is_checked_before_parsing() {
        let d = tmp("zcount");
        fs::create_dir_all(&d).unwrap();
        let mut z = zip_with(&[("a.inf", b"x")]);
        let n = z.len();
        // end record: claim 60000 entries
        z[n - 22 + 8..n - 22 + 12].copy_from_slice(&[0x60, 0xEA, 0x60, 0xEA]);
        fs::write(d.join("big.zip"), &z).unwrap();
        let e = zip_preflight(&d.join("big.zip"), 1000).unwrap_err();
        assert!(e.to_string().contains("more than 1000 entries"), "{e}");
        fs::write(d.join("ok.zip"), zip_with(&[("a.inf", b"x")])).unwrap();
        zip_preflight(&d.join("ok.zip"), 1000).unwrap();
        fs::remove_dir_all(&d).ok();
    }

    #[cfg(unix)]
    #[test]
    fn links_below_an_input_are_refused_but_the_input_link_is_followed() {
        let d = tmp("links");
        let real = d.join("real");
        fs::create_dir_all(real.join("sub")).unwrap();
        fs::write(real.join("sub/a.inf"), b"x").unwrap();
        std::os::unix::fs::symlink(&real, d.join("link")).unwrap();
        let s = collect(&[d.join("link")], &d.join("job"), Limits::default(), &mut |_| {}).unwrap();
        assert!(s.files.contains_key("01/sub/a.inf"), "{:?}", s.files.keys().collect::<Vec<_>>());
        std::os::unix::fs::symlink("/etc", real.join("etc")).unwrap();
        let e = collect(&[real], &d.join("job2"), Limits::default(), &mut |_| {}).unwrap_err();
        assert!(format!("{e:#}").contains("links"), "{e:#}");
        assert!(!format!("{e:#}").contains("/proc/"), "{e:#}");
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn grown_file_is_not_read_beyond_its_manifest_size() {
        let d = tmp("grow");
        fs::write(d.join("a.inf"), b"abc").unwrap();
        let s = collect(&[d.join("a.inf")], &d.join("job"), Limits::default(), &mut |_| {}).unwrap();
        let rel = s.files.keys().next().unwrap().clone();
        assert_eq!(s.read_verified(&rel).unwrap(), b"abc");
        fs::write(s.path(&rel), vec![b'x'; 1 << 20]).unwrap();
        assert!(s.read_verified(&rel).is_err());
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn zip_slip_and_collisions_rejected() {
        for (case, entries) in [
            ("slip", vec![("../evil.inf", b"x" as &[u8])]),
            ("abs", vec![("/evil.inf", b"x" as &[u8])]),
            ("case", vec![("A.inf", b"x" as &[u8]), ("a.INF", b"y")]),
            ("nfkc", vec![("ﬁle.inf", b"x" as &[u8]), ("file.inf", b"y")]),
            ("ads", vec![("x.inf:zone", b"x" as &[u8])]),
        ] {
            let d = tmp(case);
            let z = d.join("pkg.zip");
            fs::write(&z, zip_with(&entries)).unwrap();
            let r = collect(&[z], &d.join("job"), Limits::default(), &mut |_| {});
            assert!(r.is_err(), "{case} accepted");
            fs::remove_dir_all(&d).ok();
        }
    }

    #[test]
    fn job_folder_must_be_new() {
        let d = tmp("newjob");
        let src = d.join("in");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(d.join("job")).unwrap();
        assert!(collect(&[src], &d.join("job"), Limits::default(), &mut |_| {}).is_err());
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn printable_escapes_controls() {
        assert_eq!(printable("A\u{1b}]2;x\u{7}\nB\u{202e}"), "A\\u{1b}]2;x\\u{7}\\u{a}B\\u{202e}");
    }

    #[test]
    fn limits_enforced() {
        let d = tmp("limits");
        let z = d.join("pkg.zip");
        fs::write(&z, zip_with(&[("a.bin", &[0u8; 5000]), ("b.bin", &[0u8; 10])])).unwrap();
        let l = Limits { max_file: 4096, ..Limits::default() };
        assert!(collect(std::slice::from_ref(&z), &d.join("j1"), l, &mut |_| {}).is_err());
        let l = Limits { max_files: 2, ..Limits::default() };
        assert!(collect(std::slice::from_ref(&z), &d.join("j2"), l, &mut |_| {}).is_err());
        assert!(collect(std::slice::from_ref(&z), &d.join("j3"), Limits::default(), &mut |_| {}).is_ok());
        fs::remove_dir_all(&d).ok();
    }

    #[cfg(unix)]
    #[test]
    fn links_in_folders_rejected() {
        let d = tmp("link");
        let src = d.join("in");
        fs::create_dir_all(&src).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", src.join("x.inf")).unwrap();
        assert!(collect(&[src], &d.join("job"), Limits::default(), &mut |_| {}).is_err());
        fs::remove_dir_all(&d).ok();
    }

    fn fake_pe(machine: u16) -> Vec<u8> {
        let mut v = vec![0u8; 0x200];
        v[0..2].copy_from_slice(b"MZ");
        v[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        v[0x80..0x84].copy_from_slice(b"PE\0\0");
        v[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        v
    }

    const INF: &str = "[Version]\nSignature=\"$WINDOWS NT$\"\nClass=SCSIAdapter\nClassGuid={4D36E97B-E325-11CE-BFC1-08002BE10318}\nProvider=%P%\nDriverVer=08/28/2026,100.101.104.30200\nCatalogFile=viostor.cat\n\n[SourceDisksNames]\n1 = %D%,,,\"\"\n\n[SourceDisksFiles]\nviostor.sys = 1,,\n\n[Manufacturer]\n%P% = VS, NTamd64.10.0...16299, NTarm64.10.0...16299\n\n[VS.NTamd64.10.0...16299]\n%Dev% = I, PCI\\VEN_1AF4&DEV_1001\n%Dev% = I, PCI\\VEN_1AF4&DEV_1042\n\n[VS.NTarm64.10.0...16299]\n%Dev% = I, PCI\\VEN_1AF4&DEV_1001\n\n[Strings]\nP=\"Red Hat, Inc.\"\nD=\"disk\"\nDev=\"VirtIO SCSI\"\n";

    #[test]
    fn scan_picks_arch_and_checks_files() {
        let d = tmp("scan");
        let src = d.join("in");
        fs::create_dir_all(src.join("amd64")).unwrap();
        fs::create_dir_all(src.join("arm64")).unwrap();
        fs::create_dir_all(src.join("broken")).unwrap();
        fs::write(src.join("amd64/viostor.inf"), INF).unwrap();
        fs::write(src.join("amd64/viostor.sys"), fake_pe(0x8664)).unwrap();
        fs::write(src.join("amd64/viostor.cat"), b"cat").unwrap();
        fs::write(src.join("arm64/viostor.inf"), INF.replace("viostor.cat", "viostor.cat ")).unwrap();
        fs::write(src.join("arm64/viostor.sys"), fake_pe(0xAA64)).unwrap();
        fs::write(src.join("broken/viostor.inf"), INF).unwrap();
        fs::write(src.join("readme.inf"), "[Version]\nSignature=\"$Windows NT$\"\n[DefaultInstall]\n").unwrap();
        let snap = collect(&[src], &d.join("job"), Limits::default(), &mut |_| {}).unwrap();
        let (p, s) = scan(&snap, Arch::Amd64);
        assert_eq!(p.len(), 1, "{s:?}");
        assert_eq!(p[0].inf, "01/amd64/viostor.inf");
        assert_eq!(p[0].devices, 2);
        assert_eq!(p[0].files, vec!["01/amd64/viostor.sys"]);
        assert_eq!(p[0].catalog.as_deref(), Some("01/amd64/viostor.cat"));
        assert_eq!(p[0].provider, "Red Hat, Inc.");
        assert_eq!(p[0].driver_ver, "08/28/2026,100.101.104.30200");
        // arm64 package: sys is arm64 -> rejected for amd64; broken: viostor.sys missing; readme: no Manufacturer
        assert_eq!(s.len(), 3, "{s:?}");
        let (p, _) = scan(&snap, Arch::Arm64);
        assert!(p.iter().all(|x| x.inf != "01/amd64/viostor.inf"));
        assert!(p.iter().any(|x| x.inf == "01/arm64/viostor.inf" && x.catalog.is_none() && !x.warnings.is_empty()));
        // tampering after collection is detected
        fs::write(snap.path("01/amd64/viostor.sys"), fake_pe(0x14c)).unwrap();
        assert!(snap.verify_all().is_err());
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn source_path_traversal_rejected() {
        let d = tmp("srcpath");
        let src = d.join("in");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("x.inf"), INF.replace("1 = %D%,,,\"\"", "1 = %D%,,,\"..\\..\\Windows\"")).unwrap();
        fs::write(src.join("x.inf.bak"), b"").unwrap();
        let snap = collect(&[src], &d.join("job"), Limits::default(), &mut |_| {}).unwrap();
        let (p, s) = scan(&snap, Arch::Amd64);
        assert!(p.is_empty());
        assert!(s[0].reason.contains("relative component"), "{s:?}");
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn hooks_and_future_dates_warned() {
        let d = tmp("hooks");
        let src = d.join("in");
        fs::create_dir_all(&src).unwrap();
        let inf = INF.replace("DriverVer=08/28/2026", "DriverVer=12/31/2099").replace(
            "[VS.NTamd64.10.0...16299]",
            "[I]\nAddReg=R\n[R]\nHKLM,SYSTEM\\CurrentControlSet\\Control\\Session Manager,BootExecute,0x00010000,\"evil\"\nHKLM,SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E967-E325-11CE-BFC1-08002BE10318},UpperFilters,0x00010000,evil\nHKLM,SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E967-E325-11CE-BFC1-08002BE10318}\\0000,DriverDesc,,x\nHKLM,Software\\Microsoft\\Windows\\CurrentVersion\\Run,evil,,x.exe\n[VS.NTamd64.10.0...16299]",
        );
        fs::write(src.join("viostor.inf"), inf).unwrap();
        fs::write(src.join("viostor.sys"), fake_pe(0x8664)).unwrap();
        fs::write(src.join("viostor.cat"), b"cat").unwrap();
        let snap = collect(&[src], &d.join("job"), Limits::default(), &mut |_| {}).unwrap();
        let (p, s) = scan(&snap, Arch::Amd64);
        assert!(s.is_empty(), "{s:?}");
        let w = &p[0].warnings;
        assert!(w.iter().any(|x| x.contains("BootExecute") && x.contains("Session Manager")), "{w:?}");
        assert!(w.iter().any(|x| x.contains("class filter")), "{w:?}");
        assert!(w.iter().any(|x| x.contains("autorun")), "{w:?}");
        assert!(!w.iter().any(|x| x.contains("DriverDesc")), "{w:?}");
        assert!(w.iter().any(|x| x.contains("2099")), "{w:?}");
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn sfx_offset_found() {
        // minimal PE whose overlay holds an empty 7z archive
        let mut pe = fake_pe(0x14c);
        // one section: raw ptr 0x200, size 0
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0u16.to_le_bytes());
        let sec = 0x80 + 24;
        pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        let mut sz = Vec::new();
        sz.extend_from_slice(&SEVENZ_SIG);
        sz.extend_from_slice(&[0, 4]);
        let hdr = [0u8; 20];
        sz.extend_from_slice(&crc32(&hdr).to_le_bytes());
        sz.extend_from_slice(&hdr);
        pe.extend_from_slice(&sz);
        let d = tmp("sfx");
        let p = d.join("setup.exe");
        fs::write(&p, &pe).unwrap();
        assert_eq!(archive_kind(&p, "setup.exe").unwrap(), Some(ArchiveKind::Sfx(0x200)));
        fs::write(&p, fake_pe(0x14c)).unwrap();
        assert_eq!(archive_kind(&p, "setup.exe").unwrap(), None);
        fs::remove_dir_all(&d).ok();
    }
}
