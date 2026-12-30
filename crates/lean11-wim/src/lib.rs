//! WIM/ESD handling. The native implementation (`native`, `write`, `workspace`) is the default;
//! `LEAN11_WIMLIB=1` switches back to wimlib's command line tool (`wimlib-imagex`, package `wimtools`)
//! with FUSE mounts, kept as a fallback and test oracle until the native path is fully verified.
//!
//! wimlib's mount call runs a FUSE main loop (and daemonizes), which does not fit a multithreaded
//! Rust process, so the fallback runs the tool as a child process.

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};

pub mod filesd;
pub mod native;
pub mod platform;
pub mod prio;
pub mod split;
pub mod workspace;
pub mod write;

/// Logs the time since `start` for profiling (HL-313), like lean11-core's timing module: target
/// `lean11_timing` at debug level.
pub(crate) fn timing(start: &mut std::time::Instant, label: &str) {
    let t = std::thread::current();
    let who = t.name().filter(|n| *n != "main").map(|n| format!("[{n}] ")).unwrap_or_default();
    log::debug!(target: "lean11_timing", "time {:>8.1} s  {who}wim: {label}", start.elapsed().as_secs_f64());
    *start = std::time::Instant::now();
}

pub const TOOL: &str = "wimlib-imagex";

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ImageInfo {
    pub index: u32,
    pub name: String,
    pub description: String,
    pub display_name: String,
    pub edition_id: String,
    pub installation_type: String,
    pub architecture: String,
    pub product_type: String,
    pub build: String,
    pub service_pack_build: String,
    pub major: String,
    pub minor: String,
    pub default_language: String,
    pub languages: String,
    pub total_bytes: u64,
}

impl ImageInfo {
    /// "10.0.26300.9457"
    pub fn version(&self) -> String {
        format!("{}.{}.{}.{}", self.major, self.minor, self.build, self.service_pack_build)
    }
    /// "x64" / "arm64" / "x86"
    pub fn arch(&self) -> &str {
        match self.architecture.as_str() {
            "x86_64" => "x64",
            "ARM64" | "arm64" => "arm64",
            "x86" => "x86",
            other => other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Compression {
    /// LZMS solid ("recovery", install.esd)
    Recovery,
    /// LZX, high effort ("maximum")
    Maximum,
    /// XPRESS ("fast")
    Fast,
    /// LZX default effort (working images)
    Lzx,
    /// Uncompressed (working image between Export and Compress: no LZX encode at commit, no decode
    /// when mounting or compressing; HL-313)
    Stored,
}

impl Compression {
    fn args(self) -> Vec<String> {
        let mut v: Vec<String> = self.base_args().iter().map(|s| s.to_string()).collect();
        v.push(format!("--threads={}", threads_for(self)));
        v
    }

    fn base_args(self) -> Vec<&'static str> {
        match self {
            Compression::Recovery => vec!["--solid", "--compress=LZMS"],
            Compression::Maximum => vec!["--compress=maximum"],
            Compression::Fast => vec!["--compress=fast"],
            Compression::Lzx => vec!["--compress=LZX"],
            Compression::Stored => vec!["--compress=none"],
        }
    }
    pub fn file_name(self) -> &'static str {
        if self == Compression::Recovery { "install.esd" } else { "install.wim" }
    }
}

/// Compressor threads: LZMS solid needs roughly 0.6 GiB per thread, so cap by available memory
/// (build hosts and desktops are shared) and leave headroom. `LEAN11_THREADS` overrides.
pub fn threads_for(c: Compression) -> usize {
    if let Some(n) = std::env::var("LEAN11_THREADS").ok().and_then(|v| v.parse().ok()) {
        return n;
    }
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let avail_gib = platform::available_memory().map(|b| b as f64 / (1u64 << 30) as f64).unwrap_or(8.0);
    // GiB per compressor thread: the native writer asks the compressor (LZMS solid: 64 MiB chunk with
    // its match finder); wimlib's LZMS needs about 0.65
    let per = if native() {
        write::thread_memory(write::Codec::of(c)) as f64 / (1u64 << 30) as f64
    } else if c == Compression::Recovery {
        0.65
    } else {
        0.15
    };
    let by_mem = ((avail_gib * 0.5) / per).floor() as usize;
    // (no fixed cap: every core helps the compressors, memory is the limit; HL-313)
    cpus.min(by_mem).max(1)
}

/// Progress/output line callback.
pub type Log<'a> = &'a mut dyn FnMut(&str);

fn run(args: &[&std::ffi::OsStr], log: Log) -> Result<String> {
    let mut cmd = Command::new(TOOL);
    cmd.args(args).env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // own process group: a terminal Ctrl+C asks the build to stop at the next stage boundary and must
    // not kill an export or commit half way
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let shown: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    log(&format!("$ {TOOL} {}", shown.join(" ")));
    let mut child = cmd.spawn().with_context(|| format!("cannot run {TOOL} (install the wimtools package)"))?;
    let mut stderr = child.stderr.take().unwrap();
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let mut out = String::new();
    // wimlib redraws progress with \r: split on both
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut buf = Vec::new();
    let mut last_tenth: i32 = -1;
    loop {
        buf.clear();
        let mut byte = [0u8; 1];
        let mut got = false;
        while reader.read(&mut byte)? == 1 {
            got = true;
            if byte[0] == b'\n' || byte[0] == b'\r' {
                break;
            }
            buf.push(byte[0]);
        }
        if !got {
            break;
        }
        let line = String::from_utf8_lossy(&buf).trim_end().to_string();
        if line.is_empty() {
            continue;
        }
        out.push_str(&line);
        out.push('\n');
        // collapse progress redraws: report every 10 %
        if let Some(pct) = progress_percent(&line) {
            let tenth = pct / 10;
            if tenth != last_tenth {
                last_tenth = tenth;
                log(&line);
            }
        } else {
            last_tenth = -1;
            log(&line);
        }
    }
    let status = child.wait()?;
    let err = err_thread.join().unwrap_or_default();
    for l in err.lines().filter(|l| !l.trim().is_empty()) {
        log(l);
    }
    if !status.success() {
        bail!("{TOOL} {} failed ({status}): {}", shown.first().map(String::as_str).unwrap_or(""), err.trim());
    }
    Ok(out)
}

fn progress_percent(line: &str) -> Option<i32> {
    let open = line.rfind('(')?;
    let rest = &line[open + 1..];
    let end = rest.find('%')?;
    rest[..end].trim().parse().ok()
}

macro_rules! os {
    ($($a:expr),* $(,)?) => { [$(std::ffi::OsStr::new($a)),*] };
}

/// True unless `LEAN11_WIMLIB=1` selects the wimlib fallback.
pub fn native() -> bool {
    std::env::var("LEAN11_WIMLIB").map_or(true, |v| v.is_empty() || v == "0")
}

/// Lists the images of a WIM/ESD.
pub fn info(wim: &Path) -> Result<Vec<ImageInfo>> {
    if native() {
        // validates header, blob table and metadata descriptors like `wimlib-imagex info`;
        // the XML is normalized by wim-format before the field parser reads it
        let w = native::Wim::open(wim)?;
        let images = parse_xml(&w.xml()?.to_xml().map_err(native::pe)?);
        if images.len() != w.image_count() as usize {
            bail!("{}: XML data lists {} images, the archive has {}", wim.display(), images.len(), w.image_count());
        }
        return Ok(images);
    }
    let out = run(&os![ "info", wim.as_os_str()], &mut |_| {})?;
    Ok(parse_info(&out))
}

pub fn parse_info(text: &str) -> Vec<ImageInfo> {
    let mut images = Vec::new();
    let mut cur: Option<ImageInfo> = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim().to_string());
        if k == "Index" {
            if let Some(c) = cur.take() {
                images.push(c);
            }
            cur = Some(ImageInfo { index: v.parse().unwrap_or(0), ..Default::default() });
            continue;
        }
        let Some(c) = cur.as_mut() else { continue };
        match k {
            "Name" => c.name = v,
            "Description" => c.description = v,
            "Display Name" => c.display_name = v,
            "Edition ID" => c.edition_id = v,
            "Installation Type" => c.installation_type = v,
            "Architecture" => c.architecture = v,
            "Product Type" => c.product_type = v,
            "Build" => c.build = v,
            "Service Pack Build" => c.service_pack_build = v,
            "Major Version" => c.major = v,
            "Minor Version" => c.minor = v,
            "Default Language" => c.default_language = v,
            "Languages" => c.languages = v,
            "Total Bytes" => c.total_bytes = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    if let Some(c) = cur {
        images.push(c);
    }
    images
}

/// Reads image information straight from a WIM/ESD header and its XML resource, without wimlib.
/// `read(offset, len)` returns bytes of the WIM file (works on a file inside an ISO).
pub fn info_from_header(read: &mut dyn FnMut(u64, usize) -> Result<Vec<u8>>) -> Result<Vec<ImageInfo>> {
    let h = read(0, 208)?;
    if h.len() < 208 || &h[..8] != b"MSWIM\0\0\0" {
        bail!("not a WIM file");
    }
    let size = u64::from_le_bytes([h[72], h[73], h[74], h[75], h[76], h[77], h[78], 0]);
    let offset = u64::from_le_bytes(h[80..88].try_into()?);
    if size == 0 || size > 64 << 20 {
        bail!("WIM has no usable XML data");
    }
    let xml = read(offset, size as usize)?;
    let units: Vec<u16> = xml.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
    Ok(parse_xml(String::from_utf16_lossy(&units).trim_start_matches('\u{feff}')))
}

fn tag<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let start = s.find(&open)? + open.len();
    let end = s[start..].find(&format!("</{name}>"))? + start;
    Some(&s[start..end])
}

pub fn parse_xml(xml: &str) -> Vec<ImageInfo> {
    let mut out = Vec::new();
    for part in xml.split("<IMAGE INDEX=\"").skip(1) {
        let index = part.split('"').next().and_then(|i| i.parse().ok()).unwrap_or(0);
        let body = part.split("</IMAGE>").next().unwrap_or("");
        let t = |n: &str| tag(body, n).unwrap_or("").trim().to_string();
        let windows = tag(body, "WINDOWS").unwrap_or("");
        let w = |n: &str| tag(windows, n).unwrap_or("").trim().to_string();
        let version = tag(windows, "VERSION").unwrap_or("");
        let v = |n: &str| tag(version, n).unwrap_or("").trim().to_string();
        let arch = match w("ARCH").as_str() {
            "9" => "x86_64",
            "12" => "ARM64",
            "0" => "x86",
            other => other,
        }
        .to_string();
        let langs = tag(windows, "LANGUAGES").unwrap_or("");
        out.push(ImageInfo {
            index,
            name: t("NAME"),
            description: t("DESCRIPTION"),
            display_name: t("DISPLAYNAME"),
            edition_id: w("EDITIONID"),
            installation_type: w("INSTALLATIONTYPE"),
            architecture: arch,
            product_type: w("PRODUCTTYPE"),
            build: v("BUILD"),
            service_pack_build: v("SPBUILD"),
            major: v("MAJOR"),
            minor: v("MINOR"),
            default_language: tag(langs, "DEFAULT").unwrap_or("").trim().to_string(),
            languages: tag(langs, "LANGUAGE").unwrap_or("").trim().to_string(),
            total_bytes: t("TOTALBYTES").parse().unwrap_or(0),
        });
    }
    out
}

/// Exports one image into a new WIM (the native writer refuses an existing `dest`).
pub fn export(src: &Path, index: u32, dest: &Path, compression: Compression, log: Log) -> Result<()> {
    export_level(src, index, dest, compression, None, log)
}

/// `export` with another compression level than the codec's default (1-100; lower is faster and larger).
pub fn export_level(src: &Path, index: u32, dest: &Path, compression: Compression, level: Option<u32>, log: Log) -> Result<()> {
    if native() {
        return write::export_images_level(src, &[index], dest, compression, level, log);
    }
    let idx = index.to_string();
    let mut args = os!["export", src.as_os_str(), &idx, dest.as_os_str()].to_vec();
    let mut comp = compression.args();
    if let Some(l) = level {
        if !(1..=100).contains(&l) {
            bail!("compression level {l} is not in 1-100");
        }
        // wimlib-imagex takes --compress=TYPE:LEVEL
        let kind = match compression {
            Compression::Recovery => "LZMS",
            Compression::Maximum | Compression::Lzx => "LZX",
            Compression::Fast => "XPRESS",
            Compression::Stored => "none",
        };
        for a in comp.iter_mut().filter(|a| a.starts_with("--compress=")) {
            *a = format!("--compress={kind}:{l}");
        }
    }
    args.extend(comp.iter().map(std::ffi::OsStr::new));
    args.push(std::ffi::OsStr::new("--check"));
    run(&args, log).map(|_| ())
}

/// Exports every image of `src` to a fresh `dest` (rebuild without leftover data; the boot index is kept).
pub fn export_all(src: &Path, dest: &Path, compression: Compression, log: Log) -> Result<()> {
    if native() {
        return write::export_images(src, &[], dest, compression, log);
    }
    let mut args = os!["export", src.as_os_str(), "all", dest.as_os_str()].to_vec();
    let comp = compression.args();
    args.extend(comp.iter().map(std::ffi::OsStr::new));
    run(&args, log).map(|_| ())
}

/// True if `dir` is a mount point (from /proc/self/mountinfo).
pub fn is_mountpoint(dir: &Path) -> bool {
    let Ok(want) = std::fs::canonicalize(dir).or_else(|_| std::path::absolute(dir)) else { return false };
    let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else { return false };
    info.lines().filter_map(|l| l.split(' ').nth(4)).any(|m| {
        // mountinfo escapes blanks and backslashes as octal (\040)
        let mut out = String::new();
        let mut it = m.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\\' {
                let oct: String = it.by_ref().take(3).collect();
                out.push(u8::from_str_radix(&oct, 8).map(char::from).unwrap_or('?'));
            } else {
                out.push(c);
            }
        }
        Path::new(&out) == want
    })
}

/// `wimlib-imagex unmount` can return before the FUSE mount is gone; wait for it (up to 10 s), then
/// detach lazily so nothing deletes through a still mounted directory.
fn wait_released(dir: &Path, log: Log) -> Result<()> {
    for _ in 0..50 {
        if !is_mountpoint(dir) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    log(&format!("{} is still mounted after unmount; detaching it", dir.display()));
    let st = Command::new("fusermount").arg("-uz").arg(dir).status();
    if !st.is_ok_and(|s| s.success()) && is_mountpoint(dir) {
        bail!("{} is still mounted", dir.display());
    }
    Ok(())
}

/// Cleans up after an interrupted build: a mount of a previous (killed) run is discarded, a dead FUSE
/// mount is detached, and wimlib's leftover staging directories next to the WIM are removed. The WIM
/// itself is unchanged because nothing was committed.
pub fn release_stale(wim: &Path, dir: &Path, log: Log) -> Result<()> {
    if native() {
        return workspace::release_stale(wim, dir, log);
    }
    release_stale_fuse(wim, dir, log)
}

/// FUSE part of `release_stale` (also used by the native workspace for mounts of older versions).
pub fn release_stale_fuse(wim: &Path, dir: &Path, log: Log) -> Result<()> {
    let dead = std::fs::read_dir(dir).is_err() && dir.symlink_metadata().is_ok();
    if is_mountpoint(dir) || dead {
        log(&format!("discarding a leftover mount at {} (interrupted run)", dir.display()));
        if run(&os!["unmount", dir.as_os_str()], log).is_err() || is_mountpoint(dir) {
            let st = Command::new("fusermount").arg("-uz").arg(dir).status();
            if !st.is_ok_and(|s| s.success()) && is_mountpoint(dir) {
                bail!("cannot release the leftover mount at {}", dir.display());
            }
        }
    }
    if let (Some(parent), Some(name)) = (wim.parent().filter(|p| p.is_dir()), wim.file_name()) {
        let prefix = format!("{}.staging", name.to_string_lossy());
        for e in std::fs::read_dir(parent)?.flatten() {
            if e.file_name().to_string_lossy().starts_with(&prefix) && e.path().is_dir() {
                log(&format!("removing leftover staging directory {}", e.path().display()));
                std::fs::remove_dir_all(e.path())?;
            }
        }
    }
    Ok(())
}

/// An editable image: a native workspace (extracted directory) or, with `LEAN11_WIMLIB=1`, a wimlib
/// FUSE mount. Dropping it without `commit` discards changes.
pub struct Mount {
    pub dir: PathBuf,
    inner: MountKind,
}

#[allow(clippy::large_enum_variant)] // one per mount
enum MountKind {
    Native(workspace::Workspace),
    Fuse(FuseMount),
}

impl Mount {
    pub fn rw(wim: &Path, index: u32, dir: &Path, log: Log) -> Result<Self> {
        let inner = if native() { MountKind::Native(workspace::Workspace::rw(wim, index, dir, log)?) } else { MountKind::Fuse(FuseMount::rw(wim, index, dir, log)?) };
        Ok(Mount { dir: dir.to_path_buf(), inner })
    }

    pub fn ro(wim: &Path, index: u32, dir: &Path, log: Log) -> Result<Self> {
        let inner = if native() { MountKind::Native(workspace::Workspace::ro(wim, index, dir, log)?) } else { MountKind::Fuse(FuseMount::ro(wim, index, dir, log)?) };
        Ok(Mount { dir: dir.to_path_buf(), inner })
    }

    /// Writes the changes into the WIM and releases the directory.
    /// Explicit security descriptor of an entry for the commit (native workspace only; the FUSE
    /// fallback keeps wimlib's behaviour and returns false).
    pub fn set_security(&mut self, rel: &str, sd: Vec<u8>) -> bool {
        match &mut self.inner {
            MountKind::Native(w) => {
                w.set_security(rel, sd);
                true
            }
            MountKind::Fuse(_) => false,
        }
    }

    /// Folder-relative SDDL descriptor of an entry (native workspace only), see
    /// `Workspace::set_security_sddl`.
    pub fn set_security_sddl(&mut self, rel: &str, sddl: &str, parent: &str) -> bool {
        match &mut self.inner {
            MountKind::Native(w) => {
                w.set_security_sddl(rel, sddl, parent);
                true
            }
            MountKind::Fuse(_) => false,
        }
    }

    /// Image revision to record on commit (native workspace only), see `Workspace::set_service_pack_build`.
    pub fn set_service_pack_build(&mut self, rev: u32) {
        if let MountKind::Native(w) = &mut self.inner {
            w.set_service_pack_build(rev);
        }
    }

    /// Security descriptor of an entry as extracted (native workspace only; None with FUSE).
    pub fn original_security(&self, rel: &str) -> Result<Option<Vec<u8>>> {
        match &self.inner {
            MountKind::Native(w) => w.original_security(rel),
            MountKind::Fuse(_) => Ok(None),
        }
    }

    pub fn commit(self, log: Log) -> Result<()> {
        match self.inner {
            MountKind::Native(w) => w.commit(log),
            MountKind::Fuse(m) => m.commit(log),
        }
    }

    /// Writes the changes into the WIM like `commit` and keeps the directory as a mount of the committed
    /// image for the next edit (native workspace; the FUSE fallback commits and returns None).
    pub fn commit_keep(self, log: Log) -> Result<Option<Mount>> {
        let Mount { dir, inner } = self;
        match inner {
            MountKind::Native(w) => Ok(Some(Mount { dir, inner: MountKind::Native(w.commit_keep(log)?) })),
            MountKind::Fuse(m) => m.commit(log).map(|()| None),
        }
    }

    /// Whether this is a writable mount of image `index` of `wim` that nothing changed behind its back
    /// (native workspace only).
    pub fn is_current(&self, wim: &Path, index: u32) -> bool {
        match &self.inner {
            MountKind::Native(w) => w.is_current(wim, index),
            MountKind::Fuse(_) => false,
        }
    }

    pub fn discard(self, log: Log) -> Result<()> {
        match self.inner {
            MountKind::Native(w) => w.discard(log),
            MountKind::Fuse(m) => m.discard(log),
        }
    }

    /// Path of a file inside the image, `rel` with `/` separators.
    pub fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel.trim_start_matches('/'))
    }
}

/// A FUSE mount of one image through wimlib. Dropping it without `commit` discards changes.
pub struct FuseMount {
    pub dir: PathBuf,
    active: bool,
}

impl FuseMount {
    pub fn rw(wim: &Path, index: u32, dir: &Path, log: Log) -> Result<Self> {
        release_stale_fuse(wim, dir, log)?;
        std::fs::create_dir_all(dir)?;
        if std::fs::read_dir(dir)?.next().is_some() {
            bail!("mount directory {} is not empty", dir.display());
        }
        let idx = index.to_string();
        run(&os!["mountrw", wim.as_os_str(), &idx, dir.as_os_str()], log)?;
        Ok(FuseMount { dir: dir.to_path_buf(), active: true })
    }

    pub fn ro(wim: &Path, index: u32, dir: &Path, log: Log) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let idx = index.to_string();
        run(&os!["mount", wim.as_os_str(), &idx, dir.as_os_str()], log)?;
        Ok(FuseMount { dir: dir.to_path_buf(), active: true })
    }

    /// Unmounts and writes the changes into the WIM.
    pub fn commit(mut self, log: Log) -> Result<()> {
        // make sure nothing in this process holds files open
        run(&os!["unmount", self.dir.as_os_str(), "--commit", "--check"], log)?;
        self.active = false;
        wait_released(&self.dir, log)
    }

    pub fn discard(mut self, log: Log) -> Result<()> {
        run(&os!["unmount", self.dir.as_os_str()], log)?;
        self.active = false;
        wait_released(&self.dir, log)
    }
}

impl Drop for FuseMount {
    fn drop(&mut self) {
        if self.active {
            let _ = run(&os!["unmount", self.dir.as_os_str(), "--force"], &mut |_| {});
        }
    }
}

/// Finds a path inside a mounted image case-insensitively (Windows semantics). Returns the real path.
/// A symbolic link below `root` (an image mounted with wimlib shows link reparse points as links) or a
/// `..` part counts as not found: lean11 never reads or writes through a link of a foreign image.
pub fn resolve_ci(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut cur = root.to_path_buf();
    for part in rel.split(['/', '\\']).filter(|p| !p.is_empty() && *p != ".") {
        cur = step_ci(&cur, part).ok()??;
    }
    Some(cur)
}

/// `resolve_ci` for many lookups in a tree that does not change meanwhile: each folder is listed
/// once (a name that is not there as written is found in the listing, the first match in folder
/// order like `step_ci`; links are not followed).
#[derive(Default)]
pub struct CiCache {
    dirs: std::cell::RefCell<std::collections::HashMap<PathBuf, Option<CiListing>>>,
}

/// A folder's entries: lower-cased name -> (path, is a link; None when its type is unreadable).
type CiListing = std::collections::HashMap<String, (PathBuf, Option<bool>)>;

impl CiCache {
    pub fn resolve(&self, root: &Path, rel: &str) -> Option<PathBuf> {
        let mut cur = root.to_path_buf();
        for part in rel.split(['/', '\\']).filter(|p| !p.is_empty() && *p != ".") {
            cur = self.step(&cur, part)?;
        }
        Some(cur)
    }

    fn step(&self, dir: &Path, part: &str) -> Option<PathBuf> {
        if part == ".." {
            return None;
        }
        let direct = dir.join(part);
        match direct.symlink_metadata() {
            Ok(m) => return (!m.file_type().is_symlink()).then_some(direct),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        let mut dirs = self.dirs.borrow_mut();
        let listing = dirs.entry(dir.to_path_buf()).or_insert_with(|| {
            let mut m: CiListing = std::collections::HashMap::new();
            // (an unreadable entry hides only itself, not the whole folder)
            for e in std::fs::read_dir(dir).ok()?.flatten() {
                let link = e.file_type().ok().map(|t| t.is_symlink());
                // (a readable entry replaces an unreadable one of the same name)
                match m.entry(e.file_name().to_string_lossy().to_ascii_lowercase()) {
                    std::collections::hash_map::Entry::Occupied(mut o) if o.get().1.is_none() && link.is_some() => {
                        o.insert((e.path(), link));
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {}
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert((e.path(), link));
                    }
                }
            }
            Some(m)
        });
        let (p, link) = listing.as_ref()?.get(&part.to_ascii_lowercase())?;
        (*link == Some(false)).then(|| p.clone())
    }
}

/// Like `resolve_ci` for a folder the user gave (a media folder as source), where links are the
/// user's own (e.g. a linked install.wim): they are followed.
pub fn resolve_ci_user(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut cur = root.to_path_buf();
    for part in rel.split(['/', '\\']).filter(|p| !p.is_empty()) {
        let direct = cur.join(part);
        if direct.symlink_metadata().is_ok() {
            cur = direct;
            continue;
        }
        let found = std::fs::read_dir(&cur).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(part))?;
        cur = found.path();
    }
    Some(cur)
}

/// Like `resolve_ci`, for a path that is written: the existing part is resolved case-insensitively,
/// the missing rest is appended as given. Fails on a symbolic link or `..` below `root`, so a write
/// cannot leave the image through a link in it.
pub fn resolve_or_new(root: &Path, rel: &str) -> Result<PathBuf> {
    let mut cur = root.to_path_buf();
    let mut missing = false;
    for part in rel.split(['/', '\\']).filter(|p| !p.is_empty() && *p != ".") {
        if missing {
            if part == ".." {
                bail!("{rel}: '..' is not allowed in an image path");
            }
            cur.push(part);
            continue;
        }
        match step_ci(&cur, part)? {
            Some(next) => cur = next,
            None => {
                missing = true;
                cur.push(part);
            }
        }
    }
    Ok(cur)
}

/// One path part below `dir`: the entry (exact name first, else any letter case), `None` when absent,
/// an error for `..`, a symbolic link or a file system error (never "absent" for an entry that could
/// not be inspected, so a write cannot go through an unchecked link).
fn step_ci(dir: &Path, part: &str) -> Result<Option<PathBuf>> {
    if part == ".." {
        bail!("'..' is not allowed in an image path");
    }
    let direct = dir.join(part);
    let found = match direct.symlink_metadata() {
        Ok(m) => Some((direct, m)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut hit = None;
            for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
                let e = e.with_context(|| format!("reading {}", dir.display()))?;
                if e.file_name().to_string_lossy().eq_ignore_ascii_case(part) {
                    let m = e.path().symlink_metadata().with_context(|| format!("reading {}", e.path().display()))?;
                    hit = Some((e.path(), m));
                    break;
                }
            }
            hit
        }
        Err(e) => return Err(anyhow::Error::from(e).context(format!("reading {}", direct.display()))),
    };
    match found {
        Some((p, m)) if m.file_type().is_symlink() => bail!("{} is a symbolic link; lean11 does not follow links in an image", p.display()),
        Some((p, _)) => Ok(Some(p)),
        None => Ok(None),
    }
}

/// Picks an image: by index ("5"), exact name ("Windows 11 Pro") or edition id ("Professional").
/// Without a selection: Professional if present, else the first image.
pub fn select<'a>(images: &'a [ImageInfo], wanted: Option<&str>) -> Result<&'a ImageInfo> {
    match wanted {
        Some(w) => {
            if let Ok(i) = w.parse::<u32>() {
                return images.iter().find(|x| x.index == i).ok_or_else(|| anyhow!("no image with index {i}"));
            }
            images
                .iter()
                .find(|x| x.name.eq_ignore_ascii_case(w) || x.display_name.eq_ignore_ascii_case(w))
                .or_else(|| images.iter().find(|x| x.edition_id.eq_ignore_ascii_case(w)))
                .ok_or_else(|| anyhow!("no image named {w:?}"))
        }
        None => images
            .iter()
            .find(|x| x.edition_id == "Professional")
            .or(images.first())
            .ok_or_else(|| anyhow!("the WIM contains no images")),
    }
}

/// Lines of `BufRead`, used by tests.
pub fn lines(r: impl BufRead) -> Vec<String> {
    r.lines().map_while(Result::ok).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn image_paths_never_pass_a_link() {
        let base = std::env::temp_dir().join(format!("lean11-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("img");
        std::fs::create_dir_all(root.join("Windows/Setup")).unwrap();
        std::fs::create_dir_all(base.join("host")).unwrap();
        std::fs::write(base.join("host/key"), b"x").unwrap();
        std::fs::write(root.join("Windows/hosts"), b"x").unwrap();
        std::os::unix::fs::symlink(base.join("host"), root.join("Windows/Setup/Files")).unwrap();
        std::os::unix::fs::symlink(base.join("host/key"), root.join("Windows/winpeshl.ini")).unwrap();
        // case-insensitive file systems (macOS) keep the asked spelling, so compare without case
        let lower = |p: &Path| p.to_string_lossy().to_lowercase();
        assert_eq!(resolve_ci(&root, "windows/HOSTS").as_deref().map(lower), Some(lower(&root.join("Windows/hosts"))));
        assert_eq!(resolve_ci(&root, "Windows/Setup/Files/key"), None);
        assert_eq!(resolve_ci(&root, "Windows/winpeshl.ini"), None);
        assert_eq!(resolve_ci(&root, "Windows/../../host/key"), None);
        assert_eq!(lower(&resolve_or_new(&root, "WINDOWS/setup/Scripts/x.cmd").unwrap()), lower(&root.join("Windows/Setup/Scripts/x.cmd")));
        assert!(resolve_or_new(&root, "Windows/Setup/Files/OpenSSH.msi").is_err());
        assert!(resolve_or_new(&root, "Windows/winpeshl.ini").is_err());
        assert!(resolve_or_new(&root, "Windows/new/../../../host/key").is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    const SAMPLE: &str = "WIM Information:\n----------------\nPath:           x\nImage Count:    2\n\nAvailable Images:\n----------------\n\
Index:                  1\nName:                   Windows 11 Home\nDescription:            Windows 11 Home\nDisplay Name:           Windows 11 Home\n\
Total Bytes:            25882198259\nArchitecture:           x86_64\nProduct Type:           WinNT\nEdition ID:             Core\nInstallation Type:      Client\n\
Major Version:          10\nMinor Version:          0\nBuild:                  26300\nService Pack Build:     9457\nDefault Language:       de-DE\n\n\
Index:                  5\nName:                   Windows 11 Pro\nEdition ID:             Professional\nArchitecture:           x86_64\nBuild:                  26300\n";

    #[test]
    fn parse_and_select() {
        let v = parse_info(SAMPLE);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].version(), "10.0.26300.9457");
        assert_eq!(v[0].arch(), "x64");
        assert_eq!(select(&v, None).unwrap().index, 5);
        assert_eq!(select(&v, Some("1")).unwrap().name, "Windows 11 Home");
        assert_eq!(select(&v, Some("windows 11 pro")).unwrap().index, 5);
        assert_eq!(select(&v, Some("Core")).unwrap().index, 1);
        assert!(select(&v, Some("Enterprise")).is_err());
    }
}
