//! Dynamic Update packages for the installation media (Microsoft, "Update Windows installation media
//! with Dynamic Update"). The Setup Dynamic Update is a cabinet of setup files that are copied over the
//! media's `sources` folder (`expand <cab> -F:* <media>\sources`): setup binaries, the compatibility
//! database, replacement manifests and their language resources.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

/// `rel` (`/` separated) below `base`, reusing existing directories and files in any letter case.
fn ci_path(base: &Path, rel: &str) -> PathBuf {
    let mut p = base.to_path_buf();
    for part in rel.split('/').filter(|x| !x.is_empty()) {
        p = lean11_wim::resolve_ci(&p, part).unwrap_or_else(|| p.join(part));
    }
    p
}

/// Copies every file of the Setup Dynamic Update `cab` into `<media>/sources`; returns the written
/// paths relative to `media` (`/` separated).
pub fn apply_setup_du(media: &Path, cab: &Path, work: &Path) -> Result<Vec<String>> {
    let pkg = lean11_cab::Package::open(cab)?;
    if pkg.entries().is_empty() {
        bail!("{} holds no files", cab.display());
    }
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work)?;
    pkg.extract_all(work)?;
    let sources = ci_path(media, "sources");
    if !sources.is_dir() {
        bail!("the media has no sources folder");
    }
    let mut written = Vec::new();
    for e in pkg.entries() {
        let dest = ci_path(&sources, &e.name);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(work.join(&e.name), &dest).with_context(|| format!("writing {}", dest.display()))?;
        let rel = dest.strip_prefix(media).unwrap_or(&dest).to_string_lossy().replace('\\', "/");
        written.push(rel);
    }
    let _ = std::fs::remove_dir_all(work);
    written.sort();
    Ok(written)
}

/// Copies the files of the Setup Dynamic Update `cab` that Windows Setup's own `sources` folder
/// (`sources`, in boot.wim's Setup image) already has, in any letter case, over them; returns how
/// many. For a Setup image whose setup files no component owns (no WinPE Setup packages, e.g. media
/// built by UUP dump's converter): the cumulative update leaves them at the base build, while Setup
/// finds its media by comparing X:\sources\setuphost.exe with the media's and then runs the media's
/// copy with the media's (Dynamic Update) libraries, so both sides need the Dynamic Update's files.
pub fn refresh_setup_sources(sources: &Path, cab: &Path, work: &Path) -> Result<usize> {
    let pkg = lean11_cab::Package::open(cab)?;
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work)?;
    pkg.extract_all(work)?;
    let mut n = 0;
    for e in pkg.entries() {
        let mut p = sources.to_path_buf();
        let mut found = true;
        for part in e.name.split('/').filter(|x| !x.is_empty()) {
            match lean11_wim::resolve_ci(&p, part) {
                Some(q) => p = q,
                None => {
                    found = false;
                    break;
                }
            }
        }
        if found && p.is_file() {
            std::fs::copy(work.join(&e.name), &p).with_context(|| format!("writing {}", p.display()))?;
            n += 1;
        }
    }
    let _ = std::fs::remove_dir_all(work);
    Ok(n)
}

/// Revision of a Safe OS Dynamic Update from its update.mum in `meta` (`Package_for_SafeOSDU` version
/// 26100.10074.1.17 -> 10074): DISM records it as the WinPE image's WINDOWS/VERSION/SPBUILD.
pub fn safeos_revision(meta: &Path) -> Option<u32> {
    let mum = std::fs::read_to_string(lean11_wim::resolve_ci(meta, "update.mum")?).ok()?;
    let ident = regex::Regex::new(r"<assemblyIdentity\s[^>]*>").unwrap().find(&mum)?.as_str().to_string();
    let v = regex::Regex::new(r#"version="([^"]+)""#).unwrap().captures(&ident)?[1].to_string();
    v.split('.').nth(1)?.parse().ok()
}
