//! Download of the virtio-win ISO (Fedora project) and the SPICE guest agent, HTTPS only.
//!
//! fedorapeople.org answers the channel links (`stable-virtio`, `latest-virtio`) with redirects to
//! `http://` URLs of the versioned archive. Those are never fetched: the same path is requested over
//! https on the same host. The ISO carries no published checksum; its drivers are checked through
//! their signatures, `--virtio-sha256` pins the image.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;

use crate::openssh::{cache_dir, sha256_file};

const HOST: &str = "fedorapeople.org";
const BASE: &str = "/groups/virt/virtio-win/direct-downloads/";
/// The ISO is about 0.9 GB; anything far bigger is not the virtio-win ISO.
pub const MAX_ISO_BYTES: u64 = 3 << 30;

/// SPICE guest agent (spice-space.org publishes no channel link; pinned with its sha256 from the
/// release's `sha256sum` file).
pub const SPICE_VERSION: &str = "0.10.0";
pub const SPICE_X64_URL: &str = "https://www.spice-space.org/download/windows/vdagent/vdagent-win-0.10.0/spice-vdagent-x64-0.10.0.msi";
pub const SPICE_X64_SHA256: &str = "77629435705bc27dd7d2525e9d2084f72dbab5fdbf310e812f91332fe18d00eb";
const MAX_SPICE_BYTES: u64 = 64 << 20;

#[derive(Debug, Clone)]
pub struct VirtioIso {
    pub path: PathBuf,
    /// e.g. `0.1.302-1`
    pub version: String,
    pub url: String,
    pub sha256: String,
}

fn check_url(url: &str) -> Result<()> {
    let (host, path) = split(url).ok_or_else(|| anyhow!("{url}: not an https link"))?;
    // no encoded or relative segments: the raw path must already be the final one
    if !host.eq_ignore_ascii_case(HOST) || !path.starts_with(BASE) || path.contains("/..") || path.contains("/./") || path.contains(['?', '%', '\\', '#']) {
        bail!("{url}: not a virtio-win download link of {HOST}");
    }
    Ok(())
}

fn split(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("https://")?;
    let i = rest.find('/')?;
    Some((&rest[..i], &rest[i..]))
}

/// Follows the channel redirects to the versioned archive file; http hops on fedorapeople.org are
/// upgraded to https (requested again over https, never fetched in the clear).
pub fn resolve(channel: &str) -> Result<(String, String)> {
    if channel != "stable" && channel != "latest" {
        bail!("unknown virtio channel {channel:?} (stable or latest)");
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .user_agent("lean11")
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into();
    let re = Regex::new(r"/archive-virtio/virtio-win-([0-9]+(?:\.[0-9]+)+-[0-9]+)/virtio-win[-0-9.]*\.iso$").unwrap();
    let mut url = format!("https://{HOST}{BASE}{channel}-virtio/virtio-win.iso");
    for _ in 0..6 {
        check_url(&url)?;
        let r = agent.head(&url).call().with_context(|| format!("asking {url}"))?;
        match r.status().as_u16() {
            200 => {
                let v = re
                    .captures(split(&url).map(|x| x.1).unwrap_or(""))
                    .map(|c| c[1].to_string())
                    .ok_or_else(|| anyhow!("{url} is not a versioned virtio-win archive link"))?;
                return Ok((url, v));
            }
            301 | 302 | 303 | 307 | 308 => {
                let loc = r.headers().get("location").and_then(|h| h.to_str().ok()).ok_or_else(|| anyhow!("redirect without a location"))?;
                url = if let Some(rest) = loc.strip_prefix("http://") {
                    format!("https://{rest}")
                } else if loc.starts_with('/') && !loc.starts_with("//") {
                    format!("https://{HOST}{loc}")
                } else {
                    loc.to_string()
                };
            }
            s => bail!("{url} answered HTTP {s}"),
        }
    }
    bail!("too many redirects resolving the virtio-win {channel} link")
}

/// The ISO of a channel, from the cache (`<cache>/virtio/<file>`, checked against the sha256
/// recorded at download) or downloaded. `want` pins the sha256.
pub fn fetch(channel: &str, want: Option<&str>, log: &mut dyn FnMut(&str), progress: crate::Progress) -> Result<VirtioIso> {
    let (url, version) = resolve(channel)?;
    let name = url.rsplit('/').next().unwrap_or("virtio-win.iso").to_string();
    if name.contains(['\\', ':']) || name.starts_with('.') {
        bail!("unexpected file name {name:?}");
    }
    let dir = cache_dir().join("virtio");
    std::fs::create_dir_all(&dir)?;
    let dest = dir.join(&name);
    let side = dir.join(format!("{name}.sha256"));
    let want = want.map(|w| w.trim().to_lowercase());
    if dest.exists() {
        let sha = sha256_file(&dest)?;
        let recorded = std::fs::read_to_string(&side).unwrap_or_default();
        if recorded.trim() == sha && want.as_ref().is_none_or(|w| *w == sha) {
            log(&format!("virtio-win {version} from the cache ({})", dest.display()));
            return Ok(VirtioIso { path: dest, version, url, sha256: sha });
        }
        // changed since download or another pinned image: fetch again
        std::fs::remove_file(&dest)?;
    }
    log(&format!("downloading virtio-win {version} from {url}"));
    let stop = std::sync::atomic::AtomicBool::new(false);
    let too_big = std::cell::Cell::new(false);
    let mut prog = |done: u64, total: Option<u64>| {
        if done > MAX_ISO_BYTES || total.is_some_and(|t| t > MAX_ISO_BYTES) {
            too_big.set(true);
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        progress(done, total);
    };
    let check_file = |p: &Path| crate::validate_iso_file(p).context("the download is not an ISO");
    let r = crate::fetch_as("lean11", &url, want.as_deref(), &check_url, Some(&check_file), &dest, &mut prog, Some(&stop));
    if too_big.get() {
        let _ = std::fs::remove_file(dir.join(format!("{name}.part")));
        let _ = std::fs::remove_file(dir.join(format!("{name}.part.json")));
        bail!("the virtio-win download is larger than {} GiB", MAX_ISO_BYTES >> 30);
    }
    let (path, sha) = r?;
    // the sidecar only detects a changed cache file; the cache folder is the user's own
    let tmp = dir.join(format!(".{name}.sha256.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::io::Write::write_all(&mut std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?, sha.as_bytes())?;
    std::fs::rename(&tmp, &side)?;
    Ok(VirtioIso { path, version, url, sha256: sha })
}

/// The pinned SPICE agent MSI (cached by its sha256).
pub fn fetch_spice(log: &mut dyn FnMut(&str)) -> Result<PathBuf> {
    let dir = cache_dir().join("virtio");
    std::fs::create_dir_all(&dir)?;
    let dest = dir.join(format!("{}-spice-vdagent-x64-{SPICE_VERSION}.msi", &SPICE_X64_SHA256[..12]));
    if dest.exists() && sha256_file(&dest)? == SPICE_X64_SHA256 {
        return Ok(dest);
    }
    let _ = std::fs::remove_file(&dest);
    log(&format!("downloading the SPICE agent {SPICE_VERSION} from {SPICE_X64_URL}"));
    let check = |u: &str| -> Result<()> {
        if u == SPICE_X64_URL || split(u).is_some_and(|(h, p)| h.eq_ignore_ascii_case("www.spice-space.org") && p.starts_with("/download/windows/vdagent/")) {
            Ok(())
        } else {
            bail!("{u}: not the SPICE agent download")
        }
    };
    let stop = std::sync::atomic::AtomicBool::new(false);
    let too_big = std::cell::Cell::new(false);
    let mut prog = |done: u64, total: Option<u64>| {
        if done > MAX_SPICE_BYTES || total.is_some_and(|t| t > MAX_SPICE_BYTES) {
            too_big.set(true);
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    };
    let r = crate::fetch_as("lean11", SPICE_X64_URL, Some(SPICE_X64_SHA256), &check, None, &dest, &mut prog, Some(&stop));
    if too_big.get() {
        let name = dest.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let _ = std::fs::remove_file(dir.join(format!("{name}.part")));
        let _ = std::fs::remove_file(dir.join(format!("{name}.part.json")));
        bail!("the SPICE agent download is larger than {} MiB", MAX_SPICE_BYTES >> 20);
    }
    Ok(r?.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert!(check_url("https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso").is_ok());
        assert!(check_url("http://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso").is_err());
        assert!(check_url("https://evil.org/groups/virt/virtio-win/direct-downloads/x.iso").is_err());
        assert!(check_url("https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/../x").is_err());
        assert!(check_url("https://fedorapeople.org/~x/virtio-win.iso").is_err());
        assert!(check_url("https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/%2e%2e/x.iso").is_err());
        assert!(check_url("https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/a/..").is_err());
    }
}
