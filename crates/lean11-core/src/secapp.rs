//! Windows Security app update (KB5007651): SecurityHealthSetup.exe carries the Microsoft.SecHealthUI
//! app package and its framework dependencies. Offline it replaces the provisioned package of the image
//! the way DISM's Add-AppxProvisionedPackage does (oracle: DISM on the 26H2 image): the old package
//! folder in WindowsApps goes, the new one holds the package content without `[Content_Types].xml`,
//! the AppxAllUserStore keys Applications\<pkg> and Staged\<family>\<pkg> (with their dependency
//! subkeys) move to the new full name, and the provisioning list names the new package last. Unlike
//! DISM with -SkipLicense (IsLOBApp=1), the keys keep the inbox form ("Regions"="all"), as the
//! installer leaves them on a running system.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use lean11_hive::{Hive, NodeH, RegData};
use regex::Regex;

const STORE: &str = r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore";
const WINDOWSAPPS: &str = "Program Files/WindowsApps";
const PROVISION_XML: &str = "ProgramData/Microsoft/Windows/AppxProvisioning.xml";
const APP: &str = "Microsoft.SecHealthUI";

/// Result of `update_security_app`.
pub enum SecAppOutcome {
    /// the provisioned app was replaced
    Replaced(SecApp),
    /// the image has this or a newer version, or no provisioned Windows Security app
    Current,
    /// the image lacks a framework the new app needs (25H2 UUP base: VCLibs 14 and UI.Xaml 2.8 too
    /// old or missing); the staged installer, which carries them, updates the app at the end of
    /// setup as it does on a running system. The text names the missing dependency.
    Deferred(String),
}

/// What `update_security_app` changed.
pub struct SecApp {
    pub summary: String,
    /// image-relative folders (`/` separators) of the removed and of the new package
    pub old_folder: String,
    pub new_folder: String,
}

/// The zip archives (app packages) inside the installer: each runs from a local file header to the
/// end of its end-of-central-directory record.
pub fn carve(data: &[u8]) -> Vec<&[u8]> {
    let find = |pat: &[u8], from: usize| data.get(from..).and_then(|d| d.windows(pat.len()).position(|w| w == pat)).map(|p| p + from);
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(start) = find(b"PK\x03\x04", from) {
        let Some(eocd) = find(b"PK\x05\x06", start) else { break };
        let Some(c) = data.get(eocd + 20..eocd + 22) else { break };
        let end = eocd + 22 + u16::from_le_bytes([c[0], c[1]]) as usize;
        if end > data.len() {
            break;
        }
        out.push(&data[start..end]);
        from = end;
    }
    out
}

struct Package {
    name: String,
    version: String,
    arch: String,
    publisher: String,
    deps: Vec<(String, String)>,
}

fn attr(tag: &str, name: &str) -> Option<String> {
    Regex::new(&format!(r#"\s{name}="([^"]*)""#)).unwrap().captures(tag).map(|c| c[1].to_string())
}

fn manifest_info(xml: &str) -> Result<Package> {
    let ident = Regex::new(r"<Identity\s[^>]*>").unwrap().find(xml).ok_or_else(|| anyhow!("the manifest has no Identity"))?.as_str();
    let deps = Regex::new(r"<PackageDependency\s[^>]*>")
        .unwrap()
        .find_iter(xml)
        .map(|m| match (attr(m.as_str(), "Name"), attr(m.as_str(), "MinVersion")) {
            (Some(n), Some(v)) => Ok((n, v)),
            _ => Err(anyhow!("PackageDependency without Name or MinVersion")),
        })
        .collect::<Result<_>>()?;
    Ok(Package {
        name: attr(ident, "Name").context("Identity without Name")?,
        version: attr(ident, "Version").context("Identity without Version")?,
        arch: attr(ident, "ProcessorArchitecture").unwrap_or_else(|| "neutral".into()).to_lowercase(),
        publisher: attr(ident, "Publisher").context("Identity without Publisher")?,
        deps,
    })
}

/// A package version: four numeric parts.
fn valid_version(v: &str) -> bool {
    let p: Vec<&str> = v.split('.').collect();
    p.len() == 4 && p.iter().all(|x| !x.is_empty() && x.len() <= 5 && x.bytes().all(|b| b.is_ascii_digit()))
}

/// A package full name usable as a folder name.
fn valid_full_name(n: &str) -> bool {
    !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' || b == b'~') && !n.contains("..")
}

fn version(v: &str) -> [u16; 4] {
    let mut out = [0u16; 4];
    for (i, p) in v.split('.').take(4).enumerate() {
        out[i] = p.parse().unwrap_or(0);
    }
    out
}

/// OPC part names are percent-encoded in the zip.
fn decode_part(name: &str) -> String {
    let b = name.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = name.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn manifest_of(zip: &mut zip::ZipArchive<std::io::Cursor<&[u8]>>) -> Result<String> {
    let mut s = String::new();
    zip.by_name("AppxManifest.xml")?.read_to_string(&mut s)?;
    Ok(s)
}

/// Copies key `src` with its values and subkeys to `dst` (created), replacing `from` by `to` in string
/// values, then deletes `src`.
fn move_key(hive: &mut Hive, src: &str, dst: &str, from: &str, to: &str) -> Result<()> {
    let node = hive.key(src)?.ok_or_else(|| anyhow!("missing key {src}"))?;
    let mut stack: Vec<(NodeH, String)> = vec![(node, dst.to_string())];
    while let Some((n, path)) = stack.pop() {
        let values = hive.values_strict(n)?;
        let children = hive.children(n);
        let d = hive.create_key(&path)?;
        for (name, data) in values {
            let data = match data.as_string() {
                Some(s) if s.to_lowercase().contains(&from.to_lowercase()) => {
                    let re = Regex::new(&format!("(?i){}", regex::escape(from))).unwrap();
                    RegData { kind: data.kind, data: lean11_hive::utf16z(&re.replace_all(&s, regex::NoExpand(to))) }
                }
                _ => data,
            };
            hive.set_at(d, &name, &data)?;
        }
        for (name, c) in children {
            stack.push((c, format!(r"{path}\{name}")));
        }
    }
    hive.delete_key(src)?;
    Ok(())
}

/// Key `path` and its subkeys take the descriptor DISM gives keys it creates (crate::regsd).
fn reset_key_security(hive: &mut Hive, path: &str) -> Result<()> {
    let node = hive.key(path)?.ok_or_else(|| anyhow!("missing key {path}"))?;
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        let parent = hive.parent(n).ok_or_else(|| anyhow!("{path} has no parent"))?;
        if let Some(psd) = hive.key_security(parent)?
            && let Some(sd) = crate::regsd::inherited_key_sd(&psd)?
        {
            hive.set_key_security(n, &sd)?;
        }
        stack.extend(hive.children(n).into_iter().map(|(_, c)| c));
    }
    Ok(())
}

/// Replaces the provisioned Windows Security app of the extracted image at `root` by the package in
/// the installer `exe` (`arch` x64 or arm64).
pub fn update_security_app(root: &Path, exe: &Path, arch: &str) -> Result<SecAppOutcome> {
    let data = std::fs::read(exe).with_context(|| format!("reading {}", exe.display()))?;
    let mut main = None;
    for z in carve(&data) {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(z))?;
        let Ok(m) = manifest_of(&mut zip) else { continue };
        let p = manifest_info(&m)?;
        if p.name == APP && p.arch == arch {
            main = Some((zip, p));
            break;
        }
    }
    let (mut zip, pkg) = main.ok_or_else(|| anyhow!("the installer holds no {APP} package for {arch}"))?;

    // the provisioned package of the image
    let hive_path = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE").context("the image has no SOFTWARE hive")?;
    let mut hive = Hive::open(&hive_path, true)?;
    let apps = hive.key(&format!(r"{STORE}\Applications"))?.context("the image has no AppxAllUserStore")?;
    let prefix = format!("{}_", APP.to_lowercase());
    let suffix = format!("_{arch}__");
    // (an image without the app, e.g. removed by the recipe, is left alone)
    let Some(old) = hive.children(apps).into_iter().map(|(n, _)| n).find(|n| n.to_lowercase().starts_with(&prefix) && n.to_lowercase().contains(&suffix)) else {
        return Ok(SecAppOutcome::Current);
    };
    if !valid_full_name(&old) {
        bail!("unexpected package name {old}");
    }
    let parts: Vec<&str> = old.split('_').collect();
    let (old_version, pub_id) = match parts.as_slice() {
        [_, v, _, _, id] => (v.to_string(), id.to_string()),
        _ => bail!("unexpected package name {old}"),
    };
    if !valid_version(&pkg.version) || !valid_version(&old_version) {
        bail!("unexpected {APP} versions {old_version} / {}", pkg.version);
    }
    if version(&pkg.version) <= version(&old_version) {
        return Ok(SecAppOutcome::Current);
    }
    let xml_path = lean11_wim::resolve_ci(root, PROVISION_XML).context("the image has no AppxProvisioning.xml")?;
    let apps_dir = lean11_wim::resolve_ci(root, WINDOWSAPPS).context("the image has no WindowsApps folder")?;
    let old_dir = lean11_wim::resolve_ci(&apps_dir, &old).ok_or_else(|| anyhow!("the folder of {old} is missing"))?;
    // same publisher, hence the same publisher id in the full name
    let old_manifest = std::fs::read_to_string(old_dir.join("AppxManifest.xml")).with_context(|| format!("reading the manifest of {old}"))?;
    if manifest_info(&old_manifest)?.publisher != pkg.publisher {
        bail!("the new {APP} package has another publisher");
    }
    let new = format!("{}_{}_{}__{}", pkg.name, pkg.version, pkg.arch, pub_id);
    if !valid_full_name(&new) {
        bail!("unexpected package name {new}");
    }

    // the dependencies the old package resolved (its subkeys) must satisfy the new package
    let old_key = format!(r"{STORE}\Applications\{old}");
    let resolved: Vec<String> = hive.key(&old_key)?.map(|n| hive.children(n).into_iter().map(|(c, _)| c).collect()).unwrap_or_default();
    for (name, min) in &pkg.deps {
        let ok = resolved.iter().any(|r| {
            let p: Vec<&str> = r.split('_').collect();
            p.len() == 5 && p[0].eq_ignore_ascii_case(name) && version(p[1]) >= version(min)
        });
        if !ok {
            return Ok(SecAppOutcome::Deferred(format!("{new} needs {name} {min} or newer, which the image does not have")));
        }
    }

    // files: the package content without the OPC content types
    let new_dir = apps_dir.join(&new);
    if lean11_wim::resolve_ci(&apps_dir, &new).is_some() {
        bail!("the image has a folder {new} already");
    }
    std::fs::create_dir(&new_dir)?;
    let mut files = 0usize;
    for i in 0..zip.len() {
        let mut e = zip.by_index(i)?;
        let name = decode_part(&e.name()?);
        if name.ends_with('/') || name.eq_ignore_ascii_case("[Content_Types].xml") {
            continue;
        }
        if name.split('/').any(|c| c.is_empty() || c == "." || c == "..") || name.contains('\\') {
            bail!("unsafe part name {name} in the package");
        }
        let dest = new_dir.join(&name);
        if let Some(p) = dest.parent() {
            std::fs::create_dir_all(p)?;
        }
        let mut out = std::fs::File::create(&dest).with_context(|| format!("writing {}", dest.display()))?;
        std::io::copy(&mut e, &mut out)?;
        files += 1;
    }
    std::fs::remove_dir_all(&old_dir).with_context(|| format!("deleting {}", old_dir.display()))?;

    // registry: Applications\<pkg> and Staged\<family>\<pkg> move to the new name
    let family = format!("{}_{}", APP, pub_id);
    let (from, to) = (old.as_str(), new.as_str());
    move_key(&mut hive, &old_key, &format!(r"{STORE}\Applications\{new}"), from, to)?;
    let staged = format!(r"{STORE}\Staged\{family}\{old}");
    if hive.key(&staged)?.is_some() {
        move_key(&mut hive, &staged, &format!(r"{STORE}\Staged\{family}\{new}"), from, to)?;
        // (DISM recreates the family key as well)
        reset_key_security(&mut hive, &format!(r"{STORE}\Staged\{family}"))?;
    }
    reset_key_security(&mut hive, &format!(r"{STORE}\Applications\{new}"))?;
    hive.commit()?;
    drop(hive);

    // provisioning list: the old entry goes, the new one comes last
    {
        let raw = std::fs::read(&xml_path)?;
        let (bom, text) = match raw.strip_prefix(b"\xEF\xBB\xBF") {
            Some(rest) => (true, String::from_utf8_lossy(rest).into_owned()),
            None => (false, String::from_utf8_lossy(&raw).into_owned()),
        };
        let (mut text, _) = crate::appx::remove_xml_packages(&text, &[old.clone()].into_iter().collect());
        let at = text.rfind("</Provisioned>").ok_or_else(|| anyhow!("AppxProvisioning.xml has no Provisioned list"))?;
        text.insert_str(at, &format!(r#"<Package FullName="{new}"/>"#));
        let mut out = if bom { b"\xEF\xBB\xBF".to_vec() } else { Vec::new() };
        out.extend_from_slice(text.as_bytes());
        std::fs::write(&xml_path, out)?;
    }
    Ok(SecAppOutcome::Replaced(SecApp {
        summary: format!("{APP} {old_version} -> {} ({files} files)", pkg.version),
        old_folder: format!("{WINDOWSAPPS}/{old}"),
        new_folder: format!("{WINDOWSAPPS}/{new}"),
    }))
}

/// The new package folder takes the descriptor of the old one with owner and group SYSTEM, as DISM
/// creates it (its content inherits). Returns false when the mount cannot set descriptors.
pub fn apply_security(mount: &mut lean11_wim::Mount, s: &SecApp) -> Result<bool> {
    let Some(old) = mount.original_security(&s.old_folder)? else { return Ok(false) };
    let sd = lean11_wim::filesd::with_owner_group(&old, "SY", "SY")?;
    Ok(mount.set_security(&s.new_folder, sd))
}

/// The security platform part of the update (System32\\SecurityHealth\\<version>-0 with the agent, core,
/// SSO, host and proxy stub, CoreLocation and the COM registrations) is done by SecurityHealthService
/// when the installer signals it; a staged installer and the Updates value alone do nothing at boot
/// (tested). The build therefore stages the installer and runs it once at the end of setup
/// (SetupComplete, as SYSTEM, offline), with the first sign-in as the fallback for OEM installs that
/// skip SetupComplete.
pub const PLATFORM_SCRIPT: &str = r#"# lean11: installs the Windows Security platform update staged in the image (KB5007651), once.
$ErrorActionPreference = 'Continue'
$dir = Join-Path $env:SystemRoot 'Setup\Files'
$log = Join-Path $env:SystemRoot 'Logs\lean11-security-platform.log'
$done = Join-Path $dir 'lean11-security-platform.done'
if (Test-Path $done) { exit 0 }  # SetupComplete ran it already (this is the first sign-in's fallback call)
function Log($m) { Add-Content -Path $log -Value ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $m) }
$exe = Join-Path $dir 'lean11-SecurityHealthSetup.exe'
if (-not (Test-Path $exe)) { Log 'installer missing'; exit 0 }
$key = 'HKLM:\SOFTWARE\Microsoft\Windows Security Health\Platform'
Log ('running the installer, platform at ' + (Get-ItemProperty $key -ErrorAction SilentlyContinue).CoreLocation)
try {
    $p = Start-Process $exe -PassThru -Wait -WindowStyle Hidden
    Log "installer exit $($p.ExitCode)"
} catch { Log "installer failed: $_" }
# the service finishes the upgrade after the installer returned
$loc = ''
for ($i = 0; $i -lt 90; $i++) {
    $loc = (Get-ItemProperty $key -ErrorAction SilentlyContinue).CoreLocation
    if ($loc -like '*\SecurityHealth\*') { break }
    Start-Sleep -Seconds 2
}
Log "platform at $loc"
New-Item -ItemType File -Force $done | Out-Null
Remove-Item $exe -Force -ErrorAction SilentlyContinue
"#;

pub const PLATFORM_SETUPCOMPLETE_LINE: &str =
    "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%SystemRoot%\\Setup\\Files\\lean11-security-platform.ps1\" >\"%SystemRoot%\\Temp\\lean11-security-platform.log\" 2>&1\r\n";
pub const PLATFORM_FIRST_LOGON_COMMAND: &str = r#"cmd.exe /c powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SystemRoot%\Setup\Files\lean11-security-platform.ps1" >"%SystemRoot%\Temp\lean11-security-platform-logon.log" 2>&1"#;

/// Whether the image provisions the Windows Security app (a recipe may have removed it; then the
/// platform installer, which brings the app along, is not staged either).
pub fn has_app(root: &Path) -> Result<bool> {
    let hive_path = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE").context("the image has no SOFTWARE hive")?;
    let hive = Hive::open(&hive_path, false)?;
    let Some(apps) = hive.key(&format!(r"{STORE}\Applications"))? else { return Ok(false) };
    let prefix = format!("{}_", APP.to_lowercase());
    Ok(hive.children(apps).iter().any(|(n, _)| n.to_lowercase().starts_with(&prefix)))
}

/// Copies the installer and its run-once script into Windows\Setup\Files (the SetupComplete line and the
/// first sign-in command are added by the build).
pub fn stage_platform(root: &Path, exe: &Path) -> Result<()> {
    let win = lean11_wim::resolve_ci(root, "Windows").context("the image has no Windows directory")?;
    let setup = lean11_wim::resolve_ci(&win, "Setup").unwrap_or_else(|| win.join("Setup"));
    let files = lean11_wim::resolve_ci(&setup, "Files").unwrap_or_else(|| setup.join("Files"));
    std::fs::create_dir_all(&files)?;
    std::fs::copy(exe, files.join("lean11-SecurityHealthSetup.exe")).with_context(|| format!("staging {}", exe.display()))?;
    std::fs::write(files.join("lean11-security-platform.ps1"), PLATFORM_SCRIPT.replace('\n', "\r\n"))?;
    Ok(())
}

/// Machine of a PE file ("x64", "arm64", "x86"), for picking the installer of an architecture.
pub fn pe_arch(path: &Path) -> Option<&'static str> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut head = vec![0u8; 4096];
    let n = f.read(&mut head).ok()?;
    let at = u32::from_le_bytes(head.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if at + 6 > n || &head[at..at + 4] != b"PE\0\0" {
        return None;
    }
    match u16::from_le_bytes([head[at + 4], head[at + 5]]) {
        0x8664 => Some("x64"),
        0xaa64 => Some("arm64"),
        0x14c => Some("x86"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_parts() {
        assert!(version("1000.29680.1000.0") > version("1000.26100.9457.0"));
        assert!(valid_version("1000.29680.1000.0") && !valid_version("1.2.3") && !valid_version("1.2.3./"));
        assert!(valid_full_name("Microsoft.SecHealthUI_1000.29680.1000.0_x64__8wekyb3d8bbwe") && !valid_full_name("a_../b"));
        assert_eq!(decode_part("Assets/a%20b.png"), "Assets/a b.png");
        let p = manifest_info(r#"<Package><Identity Name="Microsoft.SecHealthUI" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation" Version="1000.29680.1000.0" ProcessorArchitecture="x64" /><Dependencies><PackageDependency Name="Microsoft.VCLibs.140.00" MinVersion="14.0.22929.0" Publisher="CN=X"/></Dependencies></Package>"#).unwrap();
        assert_eq!((p.name.as_str(), p.arch.as_str(), p.deps.len()), ("Microsoft.SecHealthUI", "x64", 1));
    }

    /// An "installer": junk, then the app package zip (AppxManifest.xml only), then junk.
    fn installer(dir: &Path, version: &str) -> std::path::PathBuf {
        use std::io::Write;
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            z.start_file("AppxManifest.xml", zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)).unwrap();
            write!(z, r#"<Package><Identity Name="Microsoft.SecHealthUI" Publisher="CN=Microsoft Corporation" Version="{version}" ProcessorArchitecture="x64" /><Dependencies><PackageDependency Name="Microsoft.VCLibs.140.00" MinVersion="14.0.22929.0" Publisher="CN=Microsoft Corporation"/></Dependencies></Package>"#).unwrap();
            z.finish().unwrap();
        }
        let mut exe = b"MZ junk".to_vec();
        exe.extend_from_slice(buf.get_ref());
        exe.extend_from_slice(b"trailer");
        let p = dir.join("SecurityHealthSetup.exe");
        std::fs::write(&p, exe).unwrap();
        p
    }

    /// An image whose provisioned app resolved VCLibs `vclibs`.
    fn image(dir: &Path, vclibs: &str) -> std::path::PathBuf {
        let root = dir.join("root");
        let old = "Microsoft.SecHealthUI_1000.26100.1.0_x64__8wekyb3d8bbwe";
        std::fs::create_dir_all(root.join("Windows/System32/config")).unwrap();
        std::fs::create_dir_all(root.join(WINDOWSAPPS).join(old)).unwrap();
        std::fs::write(root.join(WINDOWSAPPS).join(old).join("AppxManifest.xml"), r#"<Package><Identity Name="Microsoft.SecHealthUI" Publisher="CN=Microsoft Corporation" Version="1000.26100.1.0" ProcessorArchitecture="x64" /></Package>"#).unwrap();
        std::fs::create_dir_all(root.join("ProgramData/Microsoft/Windows")).unwrap();
        std::fs::write(root.join(PROVISION_XML), format!(r#"<Provisioned><Package FullName="{old}"/></Provisioned>"#)).unwrap();
        let hive = root.join("Windows/System32/config/SOFTWARE");
        lean11_hive::create_empty(&hive).unwrap();
        let mut h = Hive::open(&hive, true).unwrap();
        h.create_key(&format!(r"{STORE}\Applications\{old}\Microsoft.VCLibs.140.00_{vclibs}_x64__8wekyb3d8bbwe")).unwrap();
        h.commit().unwrap();
        root
    }

    #[test]
    fn app_with_missing_framework_is_left_to_the_installer() {
        let dir = std::env::temp_dir().join(format!("lean11-secapp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = installer(&dir, "1000.29680.1000.0");
        // the image's resolved VCLibs is older than the new app needs: deferred, image untouched
        let root = image(&dir, "14.0.21000.0");
        match update_security_app(&root, &exe, "x64").unwrap() {
            SecAppOutcome::Deferred(why) => assert!(why.contains("Microsoft.VCLibs.140.00 14.0.22929.0"), "{why}"),
            _ => panic!("expected Deferred"),
        }
        assert!(root.join(WINDOWSAPPS).join("Microsoft.SecHealthUI_1000.26100.1.0_x64__8wekyb3d8bbwe").is_dir());
        // the same version as the image's: current
        let exe_old = installer(&dir, "1000.26100.1.0");
        assert!(matches!(update_security_app(&root, &exe_old, "x64").unwrap(), SecAppOutcome::Current));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
