//! The current updates for a Windows 11 build, straight from Microsoft.
//!
//! Microsoft's release information page names the newest cumulative update (also a preview) of each
//! version; the Microsoft Update Catalog resolves it, and the .NET, Setup and Safe OS dynamic updates, to
//! download links on Microsoft's servers with SHA-256 hashes (a target cumulative update also brings the
//! checkpoint updates it needs). UUP dump only serves to cross-check the newest build. Downloads go to the
//! lean11 cache and are reused; without a network the newest cached set is used.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

pub mod catalog;
pub mod uup;

pub use lean11_msdl::Arch;

const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
const MAX_PAGE: u64 = 8 * 1024 * 1024;

/// What an update is for, in the order it is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Checkpoint cumulative update the target update builds on.
    Checkpoint,
    /// The newest cumulative update (with its servicing stack).
    Cumulative,
    /// Cumulative update for .NET Framework 3.5 and 4.8.1.
    DotNet,
    /// Setup Dynamic Update (files of the installer in `sources`).
    SetupDynamic,
    /// Safe OS Dynamic Update (the recovery environment, WinRE).
    SafeOsDynamic,
    /// Microsoft Defender platform, engine and signatures for installation images (KB4568292).
    Defender,
    /// Windows Malicious Software Removal Tool (KB890830), monthly.
    Msrt,
    /// Windows Security app update (KB5007651): installer with the Microsoft.SecHealthUI app package.
    SecurityPlatform,
}

impl Role {
    pub fn title(self) -> &'static str {
        match self {
            Role::Checkpoint => "checkpoint cumulative update",
            Role::Cumulative => "cumulative update",
            Role::DotNet => ".NET Framework cumulative update",
            Role::SetupDynamic => "Setup Dynamic Update",
            Role::SafeOsDynamic => "Safe OS Dynamic Update",
            Role::Defender => "Microsoft Defender update for images",
            Role::Msrt => "Malicious Software Removal Tool",
            Role::SecurityPlatform => "Windows Security app update",
        }
    }
}

/// One file to download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateFile {
    pub role: Role,
    /// e.g. `KB5132057`
    pub kb: String,
    /// The catalog title of the update the file belongs to.
    pub title: String,
    pub file_name: String,
    pub url: String,
    /// Lower-case hex; Microsoft's catalog publishes it for current updates.
    pub sha256: Option<String>,
    pub sha1: Option<String>,
    /// Release date `YYYY-MM-DD` of the catalog entry.
    pub date: String,
}

/// The updates for one Windows version and architecture at one point in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSet {
    /// Build line, e.g. 26300.
    pub build_line: u32,
    /// Marketing version, e.g. `26H2`.
    pub version: String,
    pub arch: Arch,
    /// Build the cumulative update brings, e.g. `26300.10075`.
    pub target_build: String,
    pub files: Vec<UpdateFile>,
    /// When the set was resolved (Unix seconds).
    pub resolved_at: u64,
    /// Remarks for the user (cross-check differences, missing optional parts).
    #[serde(default)]
    pub notes: Vec<String>,
}

impl UpdateSet {
    pub fn total_size(&self, dir: &Path) -> u64 {
        self.files.iter().filter_map(|f| std::fs::metadata(dir.join(&f.file_name)).ok()).map(|m| m.len()).sum()
    }
    pub fn of(&self, role: Role) -> impl Iterator<Item = &UpdateFile> {
        self.files.iter().filter(move |f| f.role == role)
    }
}

pub(crate) fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(90)))
        .user_agent(USER_AGENT)
        .http_status_as_error(false)
        .build()
        .into()
}

fn host_of(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let end = rest.find(['/', '?', ':']).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// Hosts update files may come from: Microsoft's download CDNs only.
pub fn check_download_url(url: &str) -> Result<()> {
    let host = host_of(url).ok_or_else(|| anyhow!("update link is not https"))?;
    let ok = host.ends_with(".delivery.mp.microsoft.com")
        || host.ends_with(".windowsupdate.com")
        || host == "download.microsoft.com"
        || host == "definitionupdates.microsoft.com"
        || host.ends_with(".download.microsoft.com");
    if !ok {
        bail!("update link points outside Microsoft's download servers ({host})");
    }
    Ok(())
}

/// GET of a page on an allowed host (redirects stay on these hosts).
pub(crate) fn get_page(agent: &ureq::Agent, url: &str, hosts: &[&str]) -> Result<String> {
    let host = host_of(url).ok_or_else(|| anyhow!("not an https URL: {url}"))?;
    if !hosts.contains(&host) {
        bail!("refusing to contact {host}");
    }
    let mut last = None;
    for attempt in 0..4 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(1 << attempt));
        }
        // the catalog answers in the language it guesses from the address unless asked for English
        match agent.get(url).header("Accept-Language", "en-US,en;q=0.9").call() {
            Ok(mut r) if r.status().is_success() => {
                return r.body_mut().with_config().limit(MAX_PAGE).read_to_string().with_context(|| format!("reading {url}"));
            }
            Ok(r) if matches!(r.status().as_u16(), 429 | 500..=599) => last = Some(anyhow!("{host} answered HTTP {}", r.status())),
            Ok(r) => bail!("{host} answered HTTP {}", r.status()),
            Err(e) => last = Some(anyhow::Error::from(e)),
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("{host} did not answer")))
}

/// Build line of an image build (`26300` of `10.0.26300.9457` or `26300.9457`).
pub fn build_line(build: &str) -> Option<u32> {
    let parts: Vec<&str> = build.split('.').collect();
    let b = if parts.len() >= 3 && parts[0] == "10" { parts[2] } else { parts[0] };
    b.parse().ok()
}

/// Resolves the current updates for a build line from Microsoft (UUP dump only to cross-check).
pub fn resolve(build_line: u32, arch: Arch, log: &mut dyn FnMut(&str)) -> Result<UpdateSet> {
    let agent = agent();
    let releases = catalog::release_information(&agent)?;
    let rel = releases
        .iter()
        .find(|r| build_line_of(&r.latest_build) == Some(build_line))
        .ok_or_else(|| anyhow!("Microsoft's release information lists no Windows 11 version with build {build_line}"))?;
    log(&format!("Windows 11 {} ({build_line}): newest update {} ({}, {})", rel.version, rel.kb, rel.latest_build, rel.date));
    // UUP dump only adds a note: it is asked on its own thread and not waited for long (it answered
    // with gateway timeouts for minutes at a time; HL-313)
    let (uup_tx, uup_rx) = std::sync::mpsc::channel();
    {
        let (agent, latest) = (agent.clone(), rel.latest_build.clone());
        let _ = std::thread::Builder::new().name("uup-check".into()).spawn(move || {
            let note = match uup::newest_build(&agent, build_line, arch) {
                Ok(Some(b)) if build_rev(&b) > build_rev(&latest) => Some(format!(
                    "UUP dump already lists build {b}; Microsoft's release information names {latest} (a newer build is not yet released to everyone)"
                )),
                Ok(_) => None,
                Err(e) => {
                    log::warn!("UUP dump cross-check failed: {e:#}");
                    None
                }
            };
            let _ = uup_tx.send(note);
        });
    }
    // the catalog lookups (a search and a file list each) run side by side; their results are taken
    // in the fixed order below, so errors and notes come out as before
    type Found = Result<(Vec<UpdateFile>, Option<String>)>;
    fn joined(h: std::thread::ScopedJoinHandle<'_, Found>) -> Found {
        h.join().unwrap_or_else(|_| Err(anyhow!("an update catalog lookup stopped unexpectedly")))
    }
    let agent = &agent;
    let results: Vec<Found> = std::thread::scope(|s| {
        let mut hs = vec![s.spawn(move || cumulative_files(agent, rel, arch))];
        for (role, kind) in [
            (Role::DotNet, "Cumulative Update for .NET Framework"),
            (Role::SetupDynamic, "Setup Dynamic Update"),
            (Role::SafeOsDynamic, "Safe OS Dynamic Update"),
        ] {
            hs.push(s.spawn(move || dynamic_files(agent, role, kind, &rel.version, arch)));
        }
        for role in [Role::Msrt, Role::SecurityPlatform] {
            hs.push(s.spawn(move || tool_files(agent, role, arch)));
        }
        hs.push(s.spawn(move || {
            Ok(match defender_kit(arch) {
                Ok(f) => (vec![f], None),
                Err(e) => (Vec::new(), Some(format!("the Microsoft Defender update for images is not available: {e:#}"))),
            })
        }));
        hs.into_iter().map(joined).collect()
    });
    let mut files = Vec::new();
    let mut notes = Vec::new();
    for r in results {
        let (f, note) = r?;
        files.extend(f);
        notes.extend(note);
    }
    // (a few seconds more for UUP dump, which normally answered long ago)
    match uup_rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Some(n)) => notes.insert(0, n),
        Ok(None) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => log::warn!("UUP dump did not answer in time; the cross-check is skipped"),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => log::warn!("the UUP dump cross-check could not run"),
    }
    files.sort_by(|a, b| a.role.cmp(&b.role).then(a.file_name.cmp(&b.file_name)));
    Ok(UpdateSet {
        build_line,
        version: rel.version.clone(),
        arch,
        target_build: rel.latest_build.clone(),
        files,
        resolved_at: now(),
        notes,
    })
}

/// The cumulative update and the checkpoint updates the catalog bundles with it.
fn cumulative_files(agent: &ureq::Agent, rel: &catalog::Release, arch: Arch) -> Result<(Vec<UpdateFile>, Option<String>)> {
    // the catalog lists the update once per language: prefer the English entry for the title
    let found: Vec<catalog::Entry> = catalog::search(agent, &rel.kb)?
        .into_iter()
        .filter(|e| e.matches(&rel.version, arch) && e.title.contains(&format!("({})", rel.latest_build)))
        .collect();
    let entry = found
        .iter()
        .find(|e| e.title.contains("Cumulative Update"))
        .or(found.first())
        .cloned()
        .ok_or_else(|| anyhow!("the Update Catalog has no {} for Windows 11 {} {}", rel.kb, rel.version, arch.name()))?;
    let mut files = Vec::new();
    for f in catalog::files(agent, &entry.id)? {
        let kb = catalog::kb_of(&f.file_name).unwrap_or_else(|| rel.kb.clone());
        let role = if kb.eq_ignore_ascii_case(&rel.kb) { Role::Cumulative } else { Role::Checkpoint };
        files.push(UpdateFile { role, kb, title: entry.title.clone(), file_name: f.file_name, url: f.url, sha256: f.sha256, sha1: f.sha1, date: entry.date.clone() });
    }
    if !files.iter().any(|f| f.role == Role::Cumulative) {
        bail!("the catalog entry of {} offers no file of that update", rel.kb);
    }
    Ok((files, None))
}

/// The newest .NET, Setup or Safe OS dynamic update of a Windows version.
fn dynamic_files(agent: &ureq::Agent, role: Role, kind: &str, version: &str, arch: Arch) -> Result<(Vec<UpdateFile>, Option<String>)> {
    Ok(match catalog::newest(agent, kind, version, arch)? {
        Some(e) => {
            let kb = e.kb().unwrap_or_default();
            let files = catalog::files(agent, &e.id)?
                .into_iter()
                .map(|f| UpdateFile { role, kb: kb.clone(), title: e.title.clone(), file_name: f.file_name, url: f.url, sha256: f.sha256, sha1: f.sha1, date: e.date.clone() })
                .collect();
            (files, None)
        }
        None => (Vec::new(), Some(format!("no {} found for Windows 11 {version} {}", role.title(), arch.name()))),
    })
}

/// A version-independent tool: the newest catalog entry of its KB (MSRT: the architecture in the
/// title; the Security app entry has one installer per architecture, picked when integrating).
fn tool_files(agent: &ureq::Agent, role: Role, arch: Arch) -> Result<(Vec<UpdateFile>, Option<String>)> {
    let (q, kb, arch_word) = match role {
        Role::Msrt => ("Windows Malicious Software Removal Tool KB890830", "KB890830", Some(match arch {
            Arch::X64 => "x64",
            Arch::Arm64 => "arm64",
        })),
        _ => ("KB5007651", "KB5007651", None),
    };
    // (a failing search is an error, not a silently smaller set: a 25H2 build lost KB5007651
    // to an empty result page; catalog::search asks again on those)
    let mut found: Vec<catalog::Entry> = catalog::search(agent, q)?
        .into_iter()
        .filter(|e| e.title.contains(kb) && arch_word.is_none_or(|a| e.title.to_lowercase().split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == a)))
        .collect();
    found.sort_by(|a, b| b.date.cmp(&a.date).then(b.title.cmp(&a.title)));
    Ok(match found.first() {
        Some(e) => {
            let mut seen = std::collections::HashSet::new();
            let mut files = Vec::new();
            for f in catalog::files(agent, &e.id)? {
                if seen.insert(f.file_name.clone()) {
                    files.push(UpdateFile { role, kb: kb.to_string(), title: e.title.clone(), file_name: f.file_name, url: f.url, sha256: f.sha256, sha1: f.sha1, date: e.date.clone() });
                }
            }
            (files, None)
        }
        None => (Vec::new(), Some(format!("no {} found in the Update Catalog", role.title()))),
    })
}

/// The Defender update kit for installation images: its download link names the package version.
/// Microsoft publishes no hash for it (the CAB inside is signed).
pub fn defender_kit(arch: Arch) -> Result<UpdateFile> {
    let a = match arch {
        Arch::X64 => "x64",
        Arch::Arm64 => "arm",
    };
    let start = format!("https://definitionupdates.microsoft.com/packages?package=dismpackage&arch={a}");
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .user_agent(USER_AGENT)
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into();
    let mut url = start;
    for _ in 0..5 {
        check_download_url(&url)?;
        let r = agent.head(&url).call()?;
        let status = r.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = r.headers().get("location").and_then(|h| h.to_str().ok()).ok_or_else(|| anyhow!("redirect without a location"))?;
            url = if loc.starts_with('/') { format!("https://definitionupdates.microsoft.com{loc}") } else { loc.to_string() };
            continue;
        }
        if !(200..300).contains(&status) {
            bail!("definitionupdates.microsoft.com answered HTTP {status}");
        }
        static VERSION: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new(r"packageVersion=([0-9.]+)").unwrap());
        let version = VERSION.captures(&url).map(|c| c[1].to_string()).unwrap_or_default();
        let file = url.split('?').next().unwrap_or("").rsplit('/').next().unwrap_or("defender-update-kit.zip");
        let stem = file.trim_end_matches(".zip");
        return Ok(UpdateFile {
            role: Role::Defender,
            kb: "KB4568292".into(),
            title: format!("Microsoft Defender update for Windows installation images {version}"),
            file_name: format!("{stem}-{}.zip", if version.is_empty() { "current" } else { &version }),
            url,
            sha256: None,
            sha1: None,
            date: String::new(),
        });
    }
    bail!("too many redirects")
}

fn build_line_of(b: &str) -> Option<u32> {
    b.split('.').next()?.parse().ok()
}

fn build_rev(b: &str) -> (u32, u32) {
    let mut p = b.split('.').map(|x| x.parse::<u32>().unwrap_or(0));
    (p.next().unwrap_or(0), p.next().unwrap_or(0))
}

pub(crate) fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The cache folder of one build line and architecture.
pub fn cache_dir(build_line: u32, arch: Arch) -> PathBuf {
    lean11_msdl::openssh::cache_dir().join("updates").join(format!("{build_line}-{}", arch.name()))
}

const SET_FILE: &str = "update-set.json";

/// The set last downloaded into `dir`, if its cumulative update is still there (a build may have
/// left out parts it does not use; `fetch` checks the ones it needs).
pub fn cached(dir: &Path) -> Option<UpdateSet> {
    let s: UpdateSet = serde_json::from_slice(&std::fs::read(dir.join(SET_FILE)).ok()?).ok()?;
    let complete = s.of(Role::Cumulative).all(|f| dir.join(&f.file_name).is_file());
    complete.then_some(s)
}

/// The set with only the files of the wanted roles.
fn only(mut set: UpdateSet, want: &dyn Fn(Role) -> bool) -> UpdateSet {
    set.files.retain(|f| want(f.role));
    set
}

/// What a build with updates integrates and downloads, for display before the build.
#[derive(Debug, Clone)]
pub struct Preview {
    pub set: UpdateSet,
    /// Per file of `set.files`: its size (unknown when the server does not tell it) and whether the
    /// cache already holds it.
    pub sizes: Vec<(Option<u64>, bool)>,
    /// Microsoft was unreachable: the cached set is used, resolved this many days ago.
    pub offline_days: Option<u64>,
}

impl Preview {
    /// Size of all files.
    pub fn total(&self) -> u64 {
        self.sizes.iter().filter_map(|(s, _)| *s).sum()
    }
    /// Size of the files the cache lacks.
    pub fn to_download(&self) -> u64 {
        self.sizes.iter().filter(|(_, c)| !c).filter_map(|(s, _)| *s).sum()
    }
    /// One line per update plus a total, as the build log and `lean11 updates list` show it.
    pub fn lines(&self) -> Vec<String> {
        let mut v = vec![format!("Windows 11 {} {}: updates to build {}", self.set.version, self.set.arch.name(), self.set.target_build)];
        for (f, (size, cached)) in self.set.files.iter().zip(&self.sizes) {
            let size = size.map(gb).unwrap_or_else(|| "size unknown".into());
            v.push(format!("  {:<10} {:<38} {:>9}{}", f.kb, f.role.title(), size, if *cached { "  (cached)" } else { "" }));
        }
        v.push(format!("  total {}, to download {}", gb(self.total()), gb(self.to_download())));
        if let Some(d) = self.offline_days {
            v.push(format!("  Microsoft cannot be reached: the cached updates from {d} day(s) ago are used"));
        }
        v
    }
    /// A short summary, e.g. `KB5132057 (build 26300.10075) + 7 more, 6.1 GB, 2.3 GB to download`.
    pub fn short(&self) -> String {
        let lcu = self.set.of(Role::Cumulative).next().map(|f| f.kb.clone()).unwrap_or_else(|| "updates".into());
        let more = self.set.files.len().saturating_sub(1);
        let dl = match self.to_download() {
            0 => "all cached".to_string(),
            n => format!("{} to download", gb(n)),
        };
        let offline = self.offline_days.map(|d| format!(", offline: cache from {d} day(s) ago")).unwrap_or_default();
        format!("{lcu} (build {}) + {more} more, {}, {dl}{offline}", self.set.target_build, gb(self.total()))
    }
}

fn gb(n: u64) -> String {
    if n >= 1 << 30 { format!("{:.1} GB", n as f64 / (1u64 << 30) as f64) } else { format!("{} MB", n.div_ceil(1 << 20)) }
}

/// Size of a download as the server announces it (HEAD).
fn remote_size(agent: &ureq::Agent, url: &str) -> Option<u64> {
    check_download_url(url).ok()?;
    let r = agent.head(url).call().ok()?;
    if !r.status().is_success() {
        return None;
    }
    r.headers().get("content-length")?.to_str().ok()?.parse().ok()
}

/// Sizes of the set's files: a cached file of the announced size counts as cached (the hash is
/// checked when it is used); offline only the cache answers.
fn sizes(set: &UpdateSet, dir: &Path, online: bool) -> Vec<(Option<u64>, bool)> {
    let agent = &agent();
    // (one HEAD request per file, side by side)
    std::thread::scope(|s| {
        let hs: Vec<_> = set
            .files
            .iter()
            .map(|f| {
                s.spawn(move || {
                    let local = std::fs::metadata(dir.join(&f.file_name)).ok().map(|m| m.len());
                    let remote = if online { remote_size(agent, &f.url) } else { None };
                    match (local, remote) {
                        (Some(l), Some(r)) => (Some(r), l == r),
                        (Some(l), None) => (Some(l), true),
                        (None, r) => (r, false),
                    }
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap_or((None, false))).collect()
    })
}

/// What `fetch` would integrate and download, without downloading (sizes from the server, the cache
/// when offline).
pub fn preview(build_line: u32, arch: Arch, want: &dyn Fn(Role) -> bool, log: &mut dyn FnMut(&str)) -> Result<Preview> {
    let dir = cache_dir(build_line, arch);
    match resolve(build_line, arch, log) {
        Ok(set) => {
            let set = only(set, want);
            let sizes = sizes(&set, &dir, true);
            Ok(Preview { set, sizes, offline_days: None })
        }
        Err(e) => {
            let c = only(cached(&dir).ok_or_else(|| e.context("finding the current updates failed and no cached updates exist"))?, want);
            let sizes = sizes(&c, &dir, false);
            let days = now().saturating_sub(c.resolved_at) / 86400;
            Ok(Preview { set: c, sizes, offline_days: Some(days) })
        }
    }
}

/// Resolves the current set and downloads what the cache lacks of the wanted roles (the returned set
/// holds only those); files of older sets are removed. Without a network the newest cached set is used
/// (the log tells how old it is).
pub fn fetch(
    build_line: u32,
    arch: Arch,
    want: &dyn Fn(Role) -> bool,
    log: &mut dyn FnMut(&str),
    progress: &mut dyn FnMut(&str, u64, Option<u64>),
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(UpdateSet, PathBuf)> {
    let dir = cache_dir(build_line, arch);
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let t0 = std::time::Instant::now();
    let full = match resolve(build_line, arch, log) {
        Ok(s) => s,
        Err(e) => {
            if let Some(c) = cached(&dir) {
                let days = now().saturating_sub(c.resolved_at) / 86400;
                log(&format!(
                    "Cannot reach Microsoft ({e:#}); using the cached updates for build {} from {days} day(s) ago",
                    c.target_build
                ));
                let c = only(c, want);
                if let Some(f) = c.files.iter().find(|f| !dir.join(&f.file_name).is_file()) {
                    bail!("{} {} ({}) is not in the cache and Microsoft cannot be reached", f.kb, f.role.title(), f.file_name);
                }
                return Ok((c, dir));
            }
            return Err(e.context("finding the current updates failed and no cached updates exist"));
        }
    };
    let set = only(full.clone(), want);
    // what comes, before anything is downloaded
    let preview = Preview { sizes: sizes(&set, &dir, true), set: set.clone(), offline_days: None };
    for l in preview.lines() {
        log(&l);
    }
    timing("updates: resolve", t0);
    // the cached files are checked side by side (5-6 GB of SHA-256; the largest file sets the pace)
    let t1 = std::time::Instant::now();
    let good: Vec<bool> = std::thread::scope(|s| {
        let hs: Vec<_> = set
            .files
            .iter()
            .map(|f| {
                let dest = dir.join(&f.file_name);
                s.spawn(move || dest.is_file() && verify(&dest, f).is_ok())
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap_or(false)).collect()
    });
    timing("updates: verify cache", t1);
    for (f, good) in set.files.iter().zip(good) {
        let dest = dir.join(&f.file_name);
        if good {
            log(&format!("{} {} ({}): cached", f.kb, f.role.title(), f.file_name));
            continue;
        }
        let _ = std::fs::remove_file(&dest);
        log(&format!("downloading {} {} ({})", f.kb, f.role.title(), f.file_name));
        let name = f.file_name.clone();
        let mut p = |done: u64, total: Option<u64>| progress(&name, done, total);
        lean11_msdl::fetch_cancellable(&f.url, f.sha256.as_deref(), &check_download_url, None, &dest, &mut p, cancel)
            .with_context(|| format!("downloading {}", f.file_name))?;
        if f.sha256.is_none() {
            // the SHA-1 the catalog published is all there is to check
            verify(&dest, f)?;
        }
    }
    // the whole set is recorded (a later build may want the parts this one left out)
    std::fs::write(dir.join(SET_FILE), serde_json::to_vec_pretty(&full)?)?;
    // only the current set stays
    for e in std::fs::read_dir(&dir)?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n != SET_FILE && !full.files.iter().any(|f| f.file_name == n || format!("{}.part", f.file_name) == n || format!("{}.part.json", f.file_name) == n) {
            log(&format!("removing the older update {n} from the cache"));
            let _ = std::fs::remove_file(e.path());
        }
    }
    Ok((set, dir))
}

/// A timer line in the format of lean11-core's timing module.
fn timing(label: &str, since: std::time::Instant) {
    log::debug!(target: "lean11_timing", "time {:>8.1} s  {label}", since.elapsed().as_secs_f64());
}

/// Checks a downloaded file against the published hash (SHA-256, else SHA-1).
pub fn verify(path: &Path, f: &UpdateFile) -> Result<()> {
    if let Some(want) = &f.sha256 {
        let got = lean11_msdl::sha256_file(path, &mut |_, _| {})?;
        if !got.eq_ignore_ascii_case(want) {
            bail!("{}: SHA-256 {got} does not match the published {want}", path.display());
        }
        return Ok(());
    }
    if let Some(want) = &f.sha1 {
        let got = sha1_file(path)?;
        if !got.eq_ignore_ascii_case(want) {
            bail!("{}: SHA-1 {got} does not match the published {want}", path.display());
        }
        return Ok(());
    }
    // only the Defender kit comes without a published hash: check that it is a ZIP at least
    let mut magic = [0u8; 4];
    use std::io::Read;
    std::fs::File::open(path)?.read_exact(&mut magic)?;
    if f.role == Role::Defender && magic == *b"PK\x03\x04" {
        return Ok(());
    }
    bail!("{}: Microsoft published no hash for this file", path.display())
}

fn sha1_file(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = sha1::Sha1::new();
    let mut buf = vec![0u8; 4 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.digest()))
}

mod sha1 {
    //! Small SHA-1 (FIPS 180-4) for the catalog's legacy digests; not used for anything security-relevant
    //! when a SHA-256 is published.
    pub struct Sha1 {
        h: [u32; 5],
        buf: Vec<u8>,
        len: u64,
    }
    impl Sha1 {
        pub fn new() -> Self {
            Sha1 { h: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0], buf: Vec::with_capacity(64), len: 0 }
        }
        pub fn update(&mut self, mut data: &[u8]) {
            self.len += data.len() as u64;
            if !self.buf.is_empty() {
                let take = (64 - self.buf.len()).min(data.len());
                self.buf.extend_from_slice(&data[..take]);
                data = &data[take..];
                if self.buf.len() == 64 {
                    let b: [u8; 64] = self.buf[..].try_into().unwrap();
                    self.block(&b);
                    self.buf.clear();
                }
            }
            while data.len() >= 64 {
                self.block(data[..64].try_into().unwrap());
                data = &data[64..];
            }
            self.buf.extend_from_slice(data);
        }
        fn block(&mut self, b: &[u8; 64]) {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut bb, mut c, mut d, mut e] = self.h;
            for (i, wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((bb & c) | (!bb & d), 0x5A827999),
                    20..=39 => (bb ^ c ^ d, 0x6ED9EBA1),
                    40..=59 => ((bb & c) | (bb & d) | (c & d), 0x8F1BBCDC),
                    _ => (bb ^ c ^ d, 0xCA62C1D6),
                };
                let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
                e = d;
                d = c;
                c = bb.rotate_left(30);
                bb = a;
                a = t;
            }
            for (h, v) in self.h.iter_mut().zip([a, bb, c, d, e]) {
                *h = h.wrapping_add(v);
            }
        }
        pub fn digest(mut self) -> [u8; 20] {
            let bits = self.len.wrapping_mul(8);
            self.update(&[0x80]);
            while self.buf.len() != 56 {
                self.update(&[0]);
            }
            self.update(&bits.to_be_bytes());
            let mut out = [0u8; 20];
            for (i, h) in self.h.iter().enumerate() {
                out[4 * i..4 * i + 4].copy_from_slice(&h.to_be_bytes());
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_known() {
        let mut h = sha1::Sha1::new();
        h.update(b"abc");
        assert_eq!(hex::encode(h.digest()), "a9993e364706816aba3e25717850c26c9cd0d89d");
        let mut h = sha1::Sha1::new();
        h.update(&vec![b'a'; 1_000_000]);
        assert_eq!(hex::encode(h.digest()), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    }

    #[test]
    fn build_lines_and_hosts() {
        assert_eq!(build_line("10.0.26300.9457"), Some(26300));
        assert_eq!(build_line("26100.1"), Some(26100));
        assert!(check_download_url("https://catalog.sf.dl.delivery.mp.microsoft.com/x/a.msu").is_ok());
        assert!(check_download_url("https://evil.example/a.msu").is_err());
        assert!(check_download_url("http://catalog.sf.dl.delivery.mp.microsoft.com/a.msu").is_err());
        assert!(build_rev("26300.10075") > build_rev("26300.9974"));
    }
}
