//! virtio-win for KVM/QEMU/Proxmox guests: takes the ISO (downloaded channel or a local file), picks
//! the Windows 11 drivers of the image's architecture (`<driver>/w11/<arch>/`) and the chosen guest
//! programs. The drivers then go through the normal driver path; virtio drivers must be signed by
//! Microsoft (attestation/WHQL), otherwise the build stops.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::drivers::{Arch, checked_components};

/// Bump when the selection or the checks change (part of the report).
pub const POLICY_VERSION: u32 = 1;
/// The drivers of one architecture are about 60 MB; a bound against crafted images.
const MAX_DRIVER_BYTES: u64 = 2 << 30;
const MAX_TOOL_BYTES: u64 = 512 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tool {
    /// QEMU guest agent (Proxmox shows the IP, clean shutdown, freeze for backups).
    QemuGa,
    /// SPICE agent (clipboard, display resize on a SPICE console).
    Spice,
    /// virtio-win-guest-tools.exe: drivers, QEMU agent and SPICE agent in one installer.
    GuestTools,
    /// WinFsp (needed by the virtiofs service), GitHub release.
    Winfsp,
}

impl Tool {
    pub fn name(self) -> &'static str {
        match self {
            Tool::QemuGa => "qemu-ga",
            Tool::Spice => "spice",
            Tool::GuestTools => "guest-tools",
            Tool::Winfsp => "winfsp",
        }
    }
}

/// The default guest programs with `--virtio`.
pub const DEFAULT_TOOLS: &[Tool] = &[Tool::QemuGa, Tool::Spice];

/// Parses `qemu-ga,spice,guest-tools,winfsp` or `none`.
pub fn parse_tools(s: &str) -> Result<Vec<Tool>> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("none") || s.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        let t = match part.trim().to_ascii_lowercase().as_str() {
            "qemu-ga" | "qemu-guest-agent" => Tool::QemuGa,
            "spice" | "spice-vdagent" => Tool::Spice,
            "guest-tools" => Tool::GuestTools,
            "winfsp" => Tool::Winfsp,
            x => bail!("unknown virtio tool {x:?} (qemu-ga, spice, guest-tools, winfsp or none)"),
        };
        if !out.contains(&t) {
            out.push(t);
        }
    }
    check_tools(&out)?;
    Ok(out)
}

pub fn check_tools(t: &[Tool]) -> Result<()> {
    if t.contains(&Tool::GuestTools) && (t.contains(&Tool::QemuGa) || t.contains(&Tool::Spice)) {
        bail!("guest-tools already contains the QEMU and SPICE agents: choose guest-tools or qemu-ga/spice");
    }
    Ok(())
}

/// A guest program taken from the ISO or downloaded, installed after setup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolFile {
    pub tool: Tool,
    pub name: String,
    pub version: String,
    pub path: PathBuf,
    pub file: String,
    /// msi or exe
    pub kind: String,
    pub args: String,
    pub url: String,
    pub sha256: String,
}

/// What `prepare` took from the ISO.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Prepared {
    pub version: String,
    pub source: String,
    pub sha256: String,
    /// `latest` follows new releases: a rebuild may get other drivers.
    pub reproducible: bool,
    pub drivers: PathBuf,
    pub driver_folders: Vec<String>,
    pub tools: Vec<ToolFile>,
    pub notes: Vec<String>,
    /// Snapshot INF paths left out because they are not signed by Microsoft.
    #[serde(default)]
    pub excluded: Vec<String>,
}

/// sha256 of an opened file (the handle that is parsed afterwards).
fn sha256_handle(f: &fs::File) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Seek, SeekFrom};
    let mut f = f.try_clone()?;
    f.seek(SeekFrom::Start(0))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}

/// The ISO of `source` (`stable`, `latest` or a path): downloaded/cached or the local file, opened
/// once; its sha256 is taken from that handle, so the pin and the parsed bytes belong together.
fn iso(source: &str, want: Option<&str>, log: &mut dyn FnMut(&str)) -> Result<(fs::File, PathBuf, String, String, String, bool)> {
    if source == "stable" || source == "latest" {
        let mut last = 0u64;
        let v = lean11_msdl::virtio::fetch(source, want, log, &mut |done, total| {
            if done >= last + (100 << 20) {
                last = done;
                eprint!("\r  {} / {} MiB", done >> 20, total.map(|t| (t >> 20).to_string()).unwrap_or("?".into()));
            }
        })?;
        if last > 0 {
            eprintln!();
        }
        let f = fs::File::open(&v.path)?;
        let sha = sha256_handle(&f)?;
        if sha != v.sha256 {
            bail!("{}: changed after it was checked", v.path.display());
        }
        return Ok((f, v.path, v.version, v.url, sha, source == "stable"));
    }
    let p = PathBuf::from(source);
    if !p.is_file() {
        bail!("virtio: {source} is neither stable, latest nor an ISO file");
    }
    log(&format!("virtio-win from {}", p.display()));
    let f = fs::File::open(&p).with_context(|| format!("opening {}", p.display()))?;
    if !f.metadata()?.is_file() {
        bail!("virtio: {source} is not a file");
    }
    let sha = sha256_handle(&f)?;
    if let Some(w) = want
        && !w.trim().eq_ignore_ascii_case(&sha)
    {
        bail!("{}: sha256 {sha} does not match --virtio-sha256 {w}", p.display());
    }
    Ok((f, p.clone(), String::new(), p.display().to_string(), sha, true))
}

fn copy_entry(r: &lean11_iso::Iso9660Reader, e: &lean11_iso::Entry, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(dest).with_context(|| format!("creating {}", dest.display()))?;
    r.copy_file(e, &mut f)?;
    Ok(())
}

/// Extracts the drivers and tools into `dest` (must not exist).
pub fn prepare(source: &str, want: Option<&str>, tools: &[Tool], arch: Arch, dest: &Path, log: &mut dyn FnMut(&str)) -> Result<Prepared> {
    check_tools(tools)?;
    let (file, path, mut version, url, sha256, reproducible) = iso(source, want, log)?;
    let r = lean11_iso::Iso9660Reader::from_file(file).with_context(|| format!("{}: not a virtio-win ISO", path.display()))?;
    if version.is_empty() {
        version = r.label().strip_prefix("virtio-win-").unwrap_or(r.label()).to_string();
    }
    let entries = r.walk()?;
    if !entries.iter().any(|e| e.path.eq_ignore_ascii_case("virtio-win_license.txt")) {
        bail!("{}: not a virtio-win ISO (no virtio-win_license.txt)", path.display());
    }
    fs::create_dir(dest).with_context(|| format!("{}: the folder must not exist yet", dest.display()))?;
    let drivers = dest.join("drivers");
    let want_arch = match arch {
        Arch::Amd64 => "amd64",
        Arch::Arm64 => "arm64",
    };
    let mut folders = Vec::new();
    let mut total = 0u64;
    for e in entries.iter().filter(|e| !e.is_dir) {
        let parts: Vec<&str> = e.path.split('/').collect();
        // <driver>/w11/<arch>/<files...>
        if parts.len() < 4 || !parts[1].eq_ignore_ascii_case("w11") || !parts[2].eq_ignore_ascii_case(want_arch) {
            continue;
        }
        let comps = checked_components(&e.path).with_context(|| format!("{}: unsafe path", e.path))?;
        total += e.size;
        if total > MAX_DRIVER_BYTES {
            bail!("virtio: the drivers are larger than {} GiB", MAX_DRIVER_BYTES >> 30);
        }
        let mut to = drivers.clone();
        // drop w11/<arch>: one folder per driver
        to.push(&comps[0]);
        for c in &comps[3..] {
            to.push(c);
        }
        copy_entry(&r, e, &to)?;
        if !folders.contains(&comps[0]) {
            folders.push(comps[0].clone());
        }
    }
    if folders.is_empty() {
        bail!("{}: no Windows 11 {want_arch} drivers (w11/{want_arch})", path.display());
    }
    log(&format!("virtio-win {version}: {} drivers for {want_arch} ({})", folders.len(), folders.join(", ")));
    let mut out = Prepared { version: version.clone(), source: url, sha256, reproducible, drivers, driver_folders: folders, tools: Vec::new(), notes: Vec::new(), excluded: Vec::new() };
    let tool_dir = dest.join("tools");
    for &t in tools {
        if arch != Arch::Amd64 && t != Tool::Winfsp {
            out.notes.push(format!("{}: virtio-win has no {want_arch} installer, left out", t.name()));
            continue;
        }
        let (iso_path, name, args) = match t {
            Tool::QemuGa => ("guest-agent/qemu-ga-x86_64.msi", "QEMU guest agent", "/qn /norestart"),
            Tool::GuestTools => ("virtio-win-guest-tools.exe", "virtio-win guest tools", "/install /quiet /norestart"),
            Tool::Spice => {
                let p = lean11_msdl::virtio::fetch_spice(log)?;
                let file = format!("spice-vdagent-x64-{}.msi", lean11_msdl::virtio::SPICE_VERSION);
                fs::create_dir_all(&tool_dir)?;
                let to = tool_dir.join(&file);
                fs::copy(&p, &to)?;
                out.tools.push(ToolFile {
                    tool: t,
                    name: "SPICE guest agent".into(),
                    version: lean11_msdl::virtio::SPICE_VERSION.into(),
                    path: to,
                    file,
                    kind: "msi".into(),
                    args: "/qn /norestart".into(),
                    url: lean11_msdl::virtio::SPICE_X64_URL.into(),
                    sha256: lean11_msdl::virtio::SPICE_X64_SHA256.into(),
                });
                continue;
            }
            // installed through the software list (GitHub release)
            Tool::Winfsp => continue,
        };
        let e = entries.iter().find(|e| !e.is_dir && e.path.eq_ignore_ascii_case(iso_path)).ok_or_else(|| anyhow!("{}: {iso_path} is missing", path.display()))?;
        if e.size > MAX_TOOL_BYTES {
            bail!("{iso_path}: larger than {} MiB", MAX_TOOL_BYTES >> 20);
        }
        let file = iso_path.rsplit('/').next().unwrap().to_string();
        let to = tool_dir.join(&file);
        copy_entry(&r, e, &to)?;
        let sha = lean11_msdl::sha256_file(&to, &mut |_, _| {})?;
        out.tools.push(ToolFile {
            tool: t,
            name: name.into(),
            version: version.clone(),
            path: to,
            file: file.clone(),
            kind: if file.ends_with(".msi") { "msi" } else { "exe" }.into(),
            args: args.into(),
            url: format!("virtio-win {version}: {iso_path}"),
            sha256: sha,
        });
    }
    Ok(out)
}

/// Signature state of a guest installer: `Some(label)` when validly signed. MSI signatures are not
/// checked (lean11-sign reads PE files only), they count as not verified.
pub fn installer_signature(t: &ToolFile) -> Option<String> {
    if t.kind != "exe" {
        return None;
    }
    let b = fs::read(&t.path).ok()?;
    let sigs = lean11_sign::authenticode::verify_pe(&b, &lean11_sign::TrustStore::microsoft(), lean11_sign::unix_now(), &[lean11_sign::x509::EKU_CODE_SIGNING]).ok()?;
    sigs.into_iter().flatten().next().map(|s| s.signer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools() {
        assert_eq!(parse_tools("none").unwrap(), vec![]);
        assert_eq!(parse_tools("qemu-ga, spice,qemu-ga").unwrap(), vec![Tool::QemuGa, Tool::Spice]);
        assert!(parse_tools("guest-tools,spice").is_err());
        assert!(parse_tools("foo").is_err());
        assert_eq!(parse_tools("guest-tools,winfsp").unwrap(), vec![Tool::GuestTools, Tool::Winfsp]);
    }
}
