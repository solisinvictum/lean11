//! Microsoft Defender update for Windows installation images (KB4568292): the kit
//! `defender-update-kit-<arch>-<version>.zip` holds `DefenderUpdateWinImage.ps1` and
//! `defender-dism-<arch>.cab`. Its `-Action AddUpdate` mounts the image and copies, nothing else:
//! - `Definition Updates\Updates\*` (engine mpengine.dll + signature .vdm files) to
//!   `ProgramData\Microsoft\Windows Defender\Definition Updates\Updates`,
//! - `Platform\<version>\*` to `ProgramData\Microsoft\Windows Defender\Platform`,
//! - `package-defender.xml` to `Windows\Temp` (its presence means "already applied").
//!
//! No registry change; Defender picks the newer platform and signatures up at first start.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};

/// Versions from `package-defender.xml`.
#[derive(Debug, Clone, Default)]
pub struct KitInfo {
    pub arch: String,
    pub defender: String,
    pub engine: String,
    pub platform: String,
    pub signatures: String,
}

fn xml_info(xml: &str) -> Result<KitInfo> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')).context("package-defender.xml")?;
    let text = |name: &str| {
        doc.descendants().find(|n| n.has_tag_name(name)).and_then(|n| n.text()).map(|t| t.trim().to_string()).unwrap_or_default()
    };
    Ok(KitInfo {
        arch: text("arch"),
        defender: text("defender"),
        engine: text("engine"),
        platform: text("platform"),
        signatures: text("signatures"),
    })
}

/// Applies the kit to an extracted image `root` like `DefenderUpdateWinImage.ps1 -Action AddUpdate`.
/// `arch` is the image architecture (`amd64`, `x86`, `arm64`); `work` a scratch directory.
pub fn add_defender_kit(root: &Path, kit_zip: &Path, arch: &str, work: &Path) -> Result<String> {
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work)?;
    // the package CAB from the kit
    let mut zip = zip::ZipArchive::new(std::fs::File::open(kit_zip).with_context(|| format!("opening {}", kit_zip.display()))?)
        .with_context(|| format!("{} is no zip archive", kit_zip.display()))?;
    let cab_name = zip
        .file_names()
        .filter_map(|n| n.ok().map(|n| n.into_owned()))
        .find(|n| {
            let l = n.to_ascii_lowercase();
            l.starts_with("defender-dism-") && l.ends_with(".cab")
        })
        .with_context(|| format!("{} holds no defender-dism-*.cab", kit_zip.display()))?;
    let cab_path = work.join("defender-dism.cab");
    {
        let mut f = zip.by_name(&cab_name)?;
        let mut out = std::fs::File::create(&cab_path)?;
        std::io::copy(&mut f, &mut out)?;
    }
    let cab = lean11_cab::Package::open(&cab_path)?;
    let xml = String::from_utf8(cab.read("package-defender.xml")?).context("package-defender.xml is no UTF-8")?;
    let info = xml_info(&xml)?;
    // ValidateCompatibility: the package architecture must match the image
    if !info.arch.to_ascii_lowercase().contains(&arch.to_ascii_lowercase()) {
        bail!("the Defender package is for {}, the image is {arch}", info.arch);
    }
    let temp = root.join("Windows/Temp");
    if let Some(t) = lean11_wim::resolve_ci(root, "Windows/Temp")
        && lean11_wim::resolve_ci(&t, "package-defender.xml").is_some()
    {
        return Ok(format!("Defender update already applied (Windows\\Temp\\package-defender.xml), {} not added", info.defender));
    }
    let cab_dir = work.join("cab");
    cab.extract_all(&cab_dir)?;
    // target folders (existing ones keep their case)
    let pd = "ProgramData/Microsoft/Windows Defender";
    let target = |rel: &str| -> Result<std::path::PathBuf> {
        let p = lean11_wim::resolve_ci(root, &format!("{pd}/{rel}")).unwrap_or_else(|| root.join(pd).join(rel));
        std::fs::create_dir_all(&p)?;
        Ok(p)
    };
    let mut n = 0usize;
    for (src, dst) in [("Definition Updates/Updates", target("Definition Updates/Updates")?), ("Platform", target("Platform")?)] {
        let s = lean11_wim::resolve_ci(&cab_dir, src).with_context(|| format!("the Defender package has no {src}"))?;
        n += copy_tree(&s, &dst)?;
    }
    let temp = lean11_wim::resolve_ci(root, "Windows/Temp").unwrap_or(temp);
    std::fs::create_dir_all(&temp)?;
    std::fs::write(temp.join("package-defender.xml"), xml.as_bytes())?;
    let _ = std::fs::remove_dir_all(work);
    Ok(format!(
        "Defender {}: platform {}, engine {}, signatures {} ({n} files)",
        info.defender, info.platform, info.engine, info.signatures
    ))
}

/// The Malicious Software Removal Tool (KB890830): its installer is a self-extracting cabinet holding
/// only mrt.exe; installing it (`/Q`, as Windows Update runs it) puts that file into System32 as
/// MRT.exe and changes nothing else (oracle: live run on an installed image). Windows Update compares
/// the version of System32\MRT.exe.
pub fn add_msrt(root: &Path, exe: &Path, work: &Path) -> Result<String> {
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work)?;
    let data = std::fs::read(exe).with_context(|| format!("reading {}", exe.display()))?;
    // the cabinet: "MSCF", reserved, cbCabinet at offset 8
    let at = data.windows(8).position(|w| w == b"MSCF\0\0\0\0").context("the MSRT installer holds no cabinet")?;
    let size = data.get(at + 8..at + 12).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).context("truncated cabinet")?;
    let cab = data.get(at..at + size).context("truncated cabinet")?;
    let cab_path = work.join("msrt.cab");
    std::fs::write(&cab_path, cab)?;
    let pkg = lean11_cab::Package::open(&cab_path)?;
    let mrt = pkg.read("mrt.exe").context("the MSRT cabinet holds no mrt.exe")?;
    let sys = lean11_wim::resolve_ci(root, "Windows/System32").context("the image has no Windows\\System32")?;
    let dest = lean11_wim::resolve_ci(&sys, "MRT.exe").unwrap_or_else(|| sys.join("MRT.exe"));
    std::fs::write(&dest, &mrt).with_context(|| format!("writing {}", dest.display()))?;
    let _ = std::fs::remove_dir_all(work);
    Ok(format!("MRT.exe ({} MB)", mrt.len() >> 20))
}

/// Copy-Item -Recurse of the contents of `src` into `dst` (overwrites, keeps the case of existing
/// entries); returns the number of files.
fn copy_tree(src: &Path, dst: &Path) -> Result<usize> {
    let mut n = 0;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let name = e.file_name();
        let name = name.to_string_lossy();
        let to = lean11_wim::resolve_ci(dst, &name).unwrap_or_else(|| dst.join(&*name));
        if e.file_type()?.is_dir() {
            std::fs::create_dir_all(&to)?;
            n += copy_tree(&e.path(), &to)?;
        } else {
            let mut data = Vec::new();
            std::fs::File::open(e.path())?.read_to_end(&mut data)?;
            std::fs::write(&to, &data).with_context(|| format!("writing {}", to.display()))?;
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_package_xml() {
        let x = "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<packageinfo>\n\t<arch>amd64fre</arch>\n\t<versions>\n\t\t<defender>1.463.217.0</defender>\n\t\t<engine>1.1.26100.4</engine>\n\t\t<platform>4.18.26100.4</platform>\n\t\t<signatures>1.463.217.0</signatures>\n\t</versions>\n</packageinfo>";
        let i = xml_info(x).unwrap();
        assert_eq!(i.arch, "amd64fre");
        assert_eq!(i.platform, "4.18.26100.4");
        assert_eq!(i.signatures, "1.463.217.0");
    }
}
