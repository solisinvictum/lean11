//! Native import of third-party driver packages into an extracted Windows image, the offline
//! equivalent of `DISM /Add-Driver` (rules: docs/re/driver-servicing.md, "Third-party driver
//! packages"). Per package: store folder `<inf>_<arch>_<hash>` with the INF, its catalog and the
//! referenced files plus the manifest `<folder>.ini`, `INF\oemN.inf`, `CatRoot\...\oemN.cat`,
//! the driver database objects (package, INF file, device id index) in the SYSTEM node for boot
//! critical classes or the DRIVERS node otherwise, and for SYSTEM-node packages the critical
//! reflect: services, HKLM registry, files copied outside the store with their PnP lockdown
//! entries.

use crate::drivers::{Arch, Package, Snapshot};
use crate::inf::{self, Inf};
use crate::update_apply as ua;
use anyhow::{Context, Result, anyhow, bail};
use lean11_hive::{Hive, RegData};
use sha1::Digest as _;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// DEVPKEY_DeviceClass_* property set; pid 3 TRUE = boot critical class (SYSTEM node).
const CLASS_PROPS: &str = "{6a3433f4-5626-40e8-a9b9-dbd9ecd2884b}";
/// Driver package property set; pid 9 = the catalog's submission id.
const PKG_PROPS: &str = "{4da162c1-5eb1-4140-a444-5064c9814e76}";
const REPO: &str = "Windows/System32/DriverStore/FileRepository";
const CATROOT: &str = "Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";
const LOCKDOWN: &str = "Microsoft\\Windows\\CurrentVersion\\Setup\\PnpLockdownFiles";
/// Attestation signing usage (Microsoft attested drivers).
const EKU_ATTESTED: &str = "1.3.6.1.4.1.311.10.3.5.1";

/// Import settings.
#[derive(Debug, Clone)]
pub struct Options {
    /// Shown as the package's OemPath (`<oem_root>\<package folder>`); DISM records the source
    /// folder, lean11 a stable path below this root.
    pub oem_root: String,
    pub now: std::time::SystemTime,
}

/// Result per package.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Imported {
    /// INF path in the snapshot.
    pub inf: String,
    pub oem: String,
    pub store: String,
    /// "SYSTEM" (boot critical class, configured offline) or "DRIVERS".
    pub node: &'static str,
    /// Services the critical reflect created or updated.
    pub services: Vec<String>,
    /// Files placed outside the driver store (image paths).
    pub files: Vec<String>,
    /// Set when the package was not imported (already in the image).
    pub skipped: Option<String>,
    /// Changes the package's own INF makes to services that already exist in the image;
    /// reported, not blocked (DISM applies them as well).
    pub warnings: Vec<String>,
}

/// Registry places through which a driver package reaches beyond its own device: boot and logon
/// hooks, class-wide filters, autoruns. Returns a short reason for a HKLM AddReg target.
pub(crate) fn sensitive_reg(ccs: &str, key: &str, value: &str) -> Option<&'static str> {
    let k = key.trim_matches('\\').to_ascii_lowercase().replace("system\\currentcontrolset\\", &format!("{}\\", ccs.to_ascii_lowercase()));
    let v = value.trim().to_ascii_lowercase();
    let ccs = ccs.to_ascii_lowercase();
    let under = |p: &str| k == p || k.starts_with(&format!("{p}\\"));
    if under(&format!("{ccs}\\control\\session manager")) {
        return Some("Session Manager (boot execution)");
    }
    if under(&format!("{ccs}\\control\\safeboot")) {
        return Some("SafeBoot");
    }
    if under(&format!("{ccs}\\control\\class")) && (v == "upperfilters" || v == "lowerfilters") {
        return Some("class filter driver");
    }
    if under("software\\microsoft\\windows nt\\currentversion\\winlogon") {
        return Some("Winlogon");
    }
    if under("software\\microsoft\\windows nt\\currentversion\\image file execution options") {
        return Some("Image File Execution Options");
    }
    for r in ["run", "runonce", "runservices", "runservicesonce"] {
        if under(&format!("software\\microsoft\\windows\\currentversion\\{r}")) || under(&format!("software\\wow6432node\\microsoft\\windows\\currentversion\\{r}")) {
            return Some("autorun key");
        }
    }
    None
}

/// drvstore's hash (h = h * 39 + byte over the bytes): store folder suffix and ManifestHash.
pub fn pkg_hash(data: &[u8]) -> u64 {
    data.iter().fold(0u64, |h, &b| h.wrapping_mul(39).wrapping_add(u64::from(b)))
}

/// FILETIME (100 ns since 1601) of a time, truncated to milliseconds.
fn filetime(t: std::time::SystemTime) -> u64 {
    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    (d.as_millis() as u64) * 10_000 + 116_444_736_000_000_000
}

/// Manifest time stamp `YYYY-MM-DD hh:mm:ss:mmm` (UTC).
fn ini_time(t: std::time::SystemTime) -> String {
    let dt: chrono::DateTime<chrono::Utc> = t.into();
    dt.format("%Y-%m-%d %H:%M:%S:%3f").to_string()
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

/// An existing directory of the image (case-insensitive), created when missing. A link on the way
/// fails (a write never leaves the image through a link in it).
fn image_dir(root: &Path, rel: &str) -> Result<PathBuf> {
    let p = lean11_wim::resolve_or_new(root, rel)?;
    std::fs::create_dir_all(&p).with_context(|| format!("creating {}", p.display()))?;
    if std::fs::symlink_metadata(&p)?.file_type().is_symlink() {
        bail!("{rel}: a link in the image");
    }
    Ok(p)
}

fn find_ci(dir: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(dir).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name)).map(|e| e.path())
}

fn set_mtime(p: &Path, t: std::time::SystemTime) -> Result<()> {
    let f = std::fs::OpenOptions::new().write(true).open(p)?;
    f.set_modified(t)?;
    Ok(())
}

/// A file of the package's store folder.
struct StoreFile {
    /// Relative path in the store folder ('/'-separated, INF spelling of the name).
    rel: String,
    size: u64,
    sha1: String,
}

/// A file a SYSTEM-node package copies outside the store.
struct CopyItem {
    /// Image path ('/'-separated, below the image root).
    image: String,
    /// PnpLockdownFiles name (`%SystemRoot%/System32/x.dll`).
    lock: String,
    /// Source file name in the store folder.
    source: String,
}

/// Destination of a copy section: None = the store folder (DIRID 13), else (image dir, lockdown
/// prefix). Unsupported DIRIDs are an error (only Windows, System32, drivers, SysWOW64 and the
/// store may be written).
fn copy_dest(y: &Inf, strings: &HashMap<String, String>, sec: &str) -> Result<Option<(String, String)>> {
    let line = y
        .directives("DestinationDirs", sec)
        .next()
        .or_else(|| y.directives("DestinationDirs", "DefaultDestDir").next())
        .ok_or_else(|| anyhow!("copy section [{sec}] has no DestinationDirs entry"))?;
    let dirid = ua::inf_num(&inf::subst(line.fields.first().map(String::as_str).unwrap_or(""), strings));
    let sub: Vec<String> = match line.fields.get(1).map(|x| inf::subst(x, strings)) {
        Some(s) if !s.trim().is_empty() => crate::drivers::checked_components(s.trim().trim_matches(['\\', '/']))?,
        _ => Vec::new(),
    };
    let (img, lock) = match dirid {
        13 => return Ok(None),
        10 => ("Windows", "%SystemRoot%"),
        11 => ("Windows/System32", "%SystemRoot%/System32"),
        12 => ("Windows/System32/drivers", "%SystemRoot%/System32/drivers"),
        16425 => ("Windows/SysWOW64", "%SystemRoot%/SysWOW64"),
        d => bail!("copy section [{sec}]: destination DIRID {d} is not supported"),
    };
    let mut img = img.to_string();
    let mut lock = lock.to_string();
    for c in sub {
        img = format!("{img}/{c}");
        lock = format!("{lock}/{c}");
    }
    Ok(Some((img, lock)))
}

/// A file name inside the store folder (`/`-separated, from the INF): every component checked, so
/// nothing lands outside the folder.
fn check_store_name(rel: &str) -> Result<()> {
    if rel.contains('\\') {
        bail!("backslash in a store file name");
    }
    // the store manifest (<dir>.ini) is `name=size,...`
    if rel.contains('=') {
        bail!("'=' in a store file name");
    }
    rel.split('/').try_for_each(crate::drivers::check_component)
}

/// The files an install section of the package copies outside its store folder.
fn copy_items(y: &Inf, sec: &str) -> Result<Vec<CopyItem>> {
    let strings = y.strings();
    let mut out = Vec::new();
    for entry in y.directive_values(sec, "CopyFiles") {
        let entry = entry.trim().to_string();
        if let Some(f) = entry.strip_prefix('@') {
            let Some((img, lock)) = copy_dest(y, strings, "DefaultDestDir")? else { continue };
            let name = inf::subst(f.trim(), strings);
            crate::drivers::check_component(&name)?;
            out.push(CopyItem { image: format!("{img}/{name}"), lock: format!("{lock}/{name}"), source: name });
            continue;
        }
        let Some((img, lock)) = copy_dest(y, strings, &entry)? else { continue };
        for line in y.section(&entry).unwrap_or_default() {
            let dest = line.key.clone().or_else(|| line.fields.first().cloned()).unwrap_or_default();
            let dest = inf::subst(dest.trim(), strings);
            if dest.is_empty() {
                continue;
            }
            let src = if line.key.is_some() { line.fields.first() } else { line.fields.get(1) }.map(|s| inf::subst(s.trim(), strings)).filter(|s| !s.is_empty()).unwrap_or_else(|| dest.clone());
            crate::drivers::check_component(&dest)?;
            out.push(CopyItem { image: format!("{img}/{dest}"), lock: format!("{lock}/{dest}"), source: src });
        }
    }
    Ok(out)
}

/// DriverPackages StatusFlags of a third-party package: 0x10 copies files, 0x20 uses DIRID 13,
/// 0x2 copies outside the store, 0x1 both, 0x4 registry outside HKR, 0x8 legacy co-installers,
/// 0x100 Include/Needs, 0x400 an Include= INF missing from the image, 0x800 a Needs= section not
/// found in the INF or its included INFs, 0x1000 UMDF service.
pub fn status_flags(y: &Inf, load: &dyn Fn(&str) -> Option<std::rc::Rc<Inf>>) -> u32 {
    let strings = y.strings();
    let mut sf = 0u32;
    let mut included: Vec<std::rc::Rc<Inf>> = Vec::new();
    let key_is = |l: &inf::InfLine, k: &str| l.key.as_deref().is_some_and(|x| x.trim().eq_ignore_ascii_case(k));
    for (_, lines) in &y.sections {
        for l in lines {
            if key_is(l, "CopyFiles") {
                sf |= 0x10;
                for v in &l.fields {
                    let v = v.trim();
                    let sec = if v.starts_with('@') { "DefaultDestDir" } else { v };
                    let line = y.directives("DestinationDirs", sec).next().or_else(|| y.directives("DestinationDirs", "DefaultDestDir").next());
                    let dirid = line.and_then(|l| l.fields.first()).map(|d| ua::inf_num(&inf::subst(d, strings)));
                    match dirid {
                        Some(13) => sf |= 0x20,
                        Some(_) => sf |= 0x2,
                        None => {}
                    }
                }
            }
            if key_is(l, "AddReg") || key_is(l, "DelReg") {
                for rs in &l.fields {
                    for r in y.section(rs.trim()).unwrap_or_default() {
                        if r.fields.first().is_some_and(|x| !inf::subst(x, strings).trim().eq_ignore_ascii_case("HKR")) {
                            sf |= 0x4;
                        }
                    }
                }
            }
            if key_is(l, "Include") || key_is(l, "Needs") {
                sf |= 0x100;
            }
            if key_is(l, "Include") {
                for f in l.fields.iter().map(|f| f.trim()).filter(|f| !f.is_empty()) {
                    match load(f) {
                        Some(i) => included.push(i),
                        None => sf |= 0x400,
                    }
                }
            }
            if key_is(l, "UmdfService") {
                sf |= 0x1000;
            }

        }
    }
    if y.sections.iter().any(|(n, _)| n.to_ascii_lowercase().ends_with(".coinstallers")) {
        sf |= 0x8;
    }
    let has = |n: &str| y.section(n).is_some() || included.iter().any(|i| i.section(n).is_some());
    for (_, lines) in &y.sections {
        for l in lines.iter().filter(|l| key_is(l, "Needs")) {
            if l.fields.iter().map(|f| f.trim()).filter(|f| !f.is_empty()).any(|f| !has(f.trim_start_matches('@'))) {
                sf |= 0x800;
            }
        }
    }
    if sf & 0x22 == 0x22 {
        sf |= 0x1;
    }
    sf
}

/// Imports the packages (sorted by INF path, as DISM /Recurse does) into the extracted image.
pub fn import(root: &Path, snap: &Snapshot, pkgs: &[Package], arch: Arch, opt: &Options) -> Result<Vec<Imported>> {
    let mut order: Vec<&Package> = pkgs.iter().collect();
    order.sort_by_key(|p| p.inf.to_lowercase());
    let cfg = lean11_wim::resolve_ci(root, "Windows/System32/config").ok_or_else(|| anyhow!("image has no Windows/System32/config"))?;
    let hive = |n: &str| find_ci(&cfg, n);
    let mut sys = Hive::open(&hive("SYSTEM").ok_or_else(|| anyhow!("image has no SYSTEM hive"))?, true)?;
    let mut sw = Hive::open(&hive("SOFTWARE").ok_or_else(|| anyhow!("image has no SOFTWARE hive"))?, true)?;
    let mut drv = match hive("DRIVERS") {
        Some(p) => Some(Hive::open(&p, true)?),
        None => None,
    };
    let build: u32 = sw
        .get("Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber")?
        .and_then(|d| d.as_string())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(u32::MAX);
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    let repo = image_dir(root, REPO)?;
    let inf_dir = image_dir(root, "Windows/INF")?;
    let ft = filetime(opt.now);
    let now = std::time::UNIX_EPOCH + std::time::Duration::from_millis((ft - 116_444_736_000_000_000) / 10_000);
    let stamp = ini_time(now);
    let arch_code: u8 = match arch {
        Arch::Amd64 => 9,
        Arch::Arm64 => 12,
    };
    // Include= INFs of the image (mf.inf ...)
    let load = |n: &str| -> Option<std::rc::Rc<Inf>> { find_ci(&inf_dir, n).and_then(|p| std::fs::read(p).ok()).map(|b| std::rc::Rc::new(Inf::from_bytes(&b))) };
    let mut out = Vec::new();
    for p in order {
        let raw = snap.read_verified(&p.inf)?;
        let inf_file = p.inf.rsplit('/').next().unwrap_or(&p.inf).to_string();
        let dir = format!("{}_{}_{}", inf_file.to_lowercase(), arch.name(), hex::encode(pkg_hash(&raw).to_le_bytes()));
        let mut rec = Imported { inf: p.inf.clone(), oem: String::new(), store: dir.clone(), node: "DRIVERS", services: Vec::new(), files: Vec::new(), skipped: None, warnings: Vec::new() };
        // signature
        let report = p.signature.as_ref();
        if report.is_some_and(|r| r.status == lean11_sign::Status::Invalid) {
            bail!("{}: invalid signature", p.inf);
        }
        crate::drivers::check_component(&inf_file)?;
        if find_ci(&repo, &dir).is_some() {
            // only a registered package counts as imported; a leftover folder means a broken import
            let registered = sys.key(&format!("DriverDatabase\\DriverPackages\\{dir}"))?.is_some()
                || match drv.as_ref() {
                    Some(h) => h.key(&format!("DriverDatabase\\DriverPackages\\{dir}"))?.is_some(),
                    None => false,
                };
            if !registered {
                bail!("{}: the image has a driver store folder {dir} without a registered package (an interrupted import); start from a clean image", p.inf);
            }
            rec.skipped = Some("already in the driver store".into());
            out.push(rec);
            continue;
        }
        let y = Inf::from_bytes(&raw);
        let strings = y.strings();
        let text = inf::decode(&raw);
        let signed = report.is_some_and(|r| matches!(r.status, lean11_sign::Status::SignedMicrosoft | lean11_sign::Status::SignedThirdParty));

        // store files: INF, catalog (INF spelling), referenced files (INF spelling of the name)
        let mut spelled: HashMap<String, String> = HashMap::new();
        for sec in ["SourceDisksFiles".to_string(), format!("SourceDisksFiles.{}", arch.name()), format!("SourceDisksFiles.NT{}", arch.name())] {
            for l in y.section(&sec).unwrap_or_default() {
                if let Some(k) = &l.key {
                    let k = inf::subst(k, strings).trim().to_string();
                    spelled.entry(k.to_lowercase()).or_insert(k);
                }
            }
        }
        let rel_in_pkg = |f: &str| -> String { if p.dir.is_empty() { f.to_string() } else { f.strip_prefix(&format!("{}/", p.dir)).unwrap_or(f).to_string() } };
        let mut files: Vec<(String, String)> = vec![(inf_file.clone(), p.inf.clone())];
        let cat_name = [format!("CatalogFile.NT{}", arch.name()), "CatalogFile.NT".into(), "CatalogFile".into()]
            .iter()
            .find_map(|k| y.version_value(k).map(|v| inf::subst(v, strings).trim().to_string()))
            .filter(|v| !v.is_empty());
        if let (Some(c), Some(src)) = (&cat_name, &p.catalog) {
            files.push((c.clone(), src.clone()));
        }
        for f in &p.files {
            let rel = rel_in_pkg(f);
            let (d, name) = match rel.rsplit_once('/') {
                Some((d, n)) => (format!("{d}/"), n.to_string()),
                None => (String::new(), rel.clone()),
            };
            let name = spelled.get(&name.to_lowercase()).cloned().unwrap_or(name);
            files.push((format!("{d}{name}"), f.clone()));
        }
        let mut seen = HashSet::new();
        files.retain(|(r, _)| seen.insert(r.to_lowercase()));
        // names come from the INF (CatalogFile, SourceDisksFiles spelling): never outside the store folder
        for (r, _) in &files {
            check_store_name(r).with_context(|| format!("{}: store file name {r:?}", p.inf))?;
        }

        // node: boot critical class -> SYSTEM
        let class = y.version_value("ClassGuid").map(|g| format!("{{{}}}", inf::subst(g, strings).trim().trim_matches(['{', '}']).to_ascii_lowercase())).unwrap_or_default();
        let class_new = !class.is_empty() && sys.key(&format!("{ccs}\\Control\\Class\\{class}"))?.is_none();
        let critical = !class.is_empty() && sys.get(&format!("{ccs}\\Control\\Class\\{class}\\Properties\\{CLASS_PROPS}\\0003"), "")?.is_some_and(|d| d.data.first().is_some_and(|b| *b != 0));
        rec.node = if critical || drv.is_none() { "SYSTEM" } else { "DRIVERS" };

        // oemN: first free bit of OemInfMap (and no INF\oemN.inf)
        let mut map = sys.get("DriverDatabase", "OemInfMap")?.map(|d| d.data).unwrap_or_default();
        let n = (0usize..).find(|i| map.get(i / 8).is_none_or(|b| b & (1 << (i % 8)) == 0) && find_ci(&inf_dir, &format!("oem{i}.inf")).is_none()).unwrap_or(0);
        if map.len() <= n / 8 {
            map.resize(n / 8 + 1, 0);
        }
        map[n / 8] |= 1 << (n % 8);
        sys.set("DriverDatabase", "OemInfMap", &RegData { kind: 3, data: map })?;
        let oem = format!("oem{n}.inf");
        rec.oem = oem.clone();

        // files
        let store = repo.join(&dir);
        std::fs::create_dir(&store).with_context(|| format!("creating {}", store.display()))?;
        let mut recs: Vec<StoreFile> = Vec::new();
        for (rel, src) in &files {
            let data = snap.read_verified(src)?;
            let mut dest = store.clone();
            let parts: Vec<&str> = rel.split('/').collect();
            for c in &parts[..parts.len() - 1] {
                dest.push(c);
                std::fs::create_dir_all(&dest)?;
            }
            dest.push(parts[parts.len() - 1]);
            std::fs::write(&dest, &data).with_context(|| format!("writing {}", dest.display()))?;
            set_mtime(&dest, now)?;
            recs.push(StoreFile { rel: rel.clone(), size: data.len() as u64, sha1: store_hash(&data) });
        }
        recs.sort_by_key(|r| r.rel.to_lowercase());
        let oem_inf = inf_dir.join(&oem);
        std::fs::write(&oem_inf, &raw)?;
        set_mtime(&oem_inf, now)?;
        let mut cat_bytes = None;
        if let Some(src) = &p.catalog {
            let b = snap.read_verified(src)?;
            let cr = image_dir(root, CATROOT)?;
            let c = cr.join(format!("oem{n}.cat"));
            std::fs::write(&c, &b)?;
            set_mtime(&c, now)?;
            cat_bytes = Some(b);
        }
        let mut ini = format!("[DriverPackage]\r\nId={dir}\r\nFileCount={}\r\n[Files]\r\n", recs.len());
        for r in &recs {
            ini.push_str(&format!("{}={},0x20,{stamp},{stamp},{}\r\n", r.rel.replace('/', "\\"), r.size, r.sha1));
        }
        let ini_path = repo.join(format!("{dir}.ini"));
        std::fs::write(&ini_path, ini.as_bytes())?;
        set_mtime(&ini_path, now)?;

        // a class the image does not have ([ClassInstall32])
        if class_new {
            ua::configure_new_class(&mut sys, &mut sw, &ccs, &oem, &dir, &y, arch.name())?;
        }

        // package object
        let sf = status_flags(&y, &load);
        let h: &mut Hive = if rec.node == "SYSTEM" { &mut sys } else { drv.as_mut().expect("DRIVERS hive") };
        let to = format!("DriverDatabase\\DriverPackages\\{dir}");
        h.create_key(&to)?;
        h.set(&to, "", &RegData::sz(&oem))?;
        if let Some(c) = &cat_name
            && p.catalog.is_some()
        {
            h.set(&to, "Catalog", &RegData::sz(c))?;
        }
        // catalog attributes only from a catalog whose signature was verified
        let cat = cat_bytes.as_deref().filter(|_| signed).and_then(|b| lean11_sign::catalog::parse_catalog_unverified(b).ok());
        let attr = |name: &str| -> Option<String> {
            cat.as_ref()?.attributes.iter().find(|(k, _)| k.chars().filter(|c| !c.is_whitespace()).collect::<String>().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().trim_end_matches('\0').to_string())
        };
        if cat.is_some() {
            let truthy = |n: &str| attr(n).is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let mut ca = 0u32;
            if truthy("Declarative") {
                ca |= 1;
            }
            if truthy("Universal") {
                ca |= 2;
            }
            if report.and_then(|r| r.signature.as_ref()).is_some_and(|s| s.eku.iter().any(|e| e == EKU_ATTESTED)) {
                ca |= 0x8000_0000;
            }
            h.set(&to, "CatalogAttributes", &RegData::dword(ca))?;
        }
        if let Some(g) = y.version_value("ExtensionId").map(|g| inf::subst(g, strings))
            && let Ok(u) = ua::uuid_bytes_le(&g)
        {
            h.set(&to, "ExtensionId", &RegData { kind: 3, data: u.to_vec() })?;
        }
        let total: u64 = recs.iter().map(|r| r.size).sum();
        h.set(&to, "FileSize", &RegData { kind: 11, data: total.to_le_bytes().to_vec() })?;
        h.set(&to, "ImportDate", &RegData { kind: 3, data: ft.to_le_bytes().to_vec() })?;
        h.set(&to, "InfName", &RegData::sz(&inf_file))?;
        if sf & 0x10 != 0 && sf & 3 != 2 {
            h.set(&to, "LockLevel", &RegData::dword(2))?;
        }
        h.set(&to, "ManifestHash", &RegData { kind: 11, data: pkg_hash(ini.as_bytes()).to_le_bytes().to_vec() })?;
        let oem_path = if p.dir.is_empty() { opt.oem_root.clone() } else { format!("{}\\{}", opt.oem_root, p.dir.replace('/', "\\")) };
        h.set(&to, "OemPath", &RegData::sz(&oem_path))?;
        if let Some(floor) = os_version_floor(&y, arch.name(), build) {
            h.set(&to, "OsVersionFloor", &RegData::dword(floor))?;
        }
        h.set(&to, "Provider", &RegData::sz(&y.version_value("Provider").map(|v| inf::subst(v, strings).trim().to_string()).unwrap_or_default()))?;
        match report.and_then(|r| r.signature.as_ref()) {
            Some(s) if signed => {
                h.set(&to, "SignerName", &RegData::sz(&s.signer))?;
                let score = if report.is_some_and(|r| r.windows_driver_eku) { 0x0d00_0005 } else { 0x0f00_0000 };
                h.set(&to, "SignerScore", &RegData::dword(score))?;
            }
            _ => h.set(&to, "SignerScore", &RegData::dword(0x8000_0000))?,
        }
        h.set(&to, "StatusFlags", &RegData::dword(sf))?;
        if let Some(mut blob) = ua::inf_version_blob(&text, arch_code) {
            blob[0] = 0;
            h.set(&to, "Version", &RegData { kind: 3, data: blob })?;
        }
        if let Some(id) = attr("SubmissionID") {
            h.set(&format!("{to}\\Properties\\{PKG_PROPS}\\0009"), "", &RegData { kind: 0xffff_0012, data: utf16z(&id) })?;
        }
        let ip = format!("DriverDatabase\\DriverInfFiles\\{oem}");
        h.create_key(&ip)?;
        h.set(&ip, "", &ua::multi_sz_data(std::slice::from_ref(&dir)))?;
        h.set(&ip, "Active", &RegData::sz(&dir))?;

        // device index, and the configuration of SYSTEM-node packages
        let generator = crate::drvdb::Gen { inf_name: oem.clone(), inf: &y, load: &load, arch: arch.name(), legacy: false };
        let mut ix = generator.index();
        if class.eq_ignore_ascii_case("{e2f84ce7-8efa-411c-aa69-97454ca4cb57}") {
            for (_, data) in ix.device_ids.iter_mut() {
                if data.first() == Some(&1) {
                    data[0] = 3;
                }
            }
        }
        let tree = if rec.node == "SYSTEM" { generator.tree() } else { crate::drvdb::Tree::default() };
        if tree.keys.is_empty() {
            for (id, data) in &ix.device_ids {
                h.set(&format!("DriverDatabase\\DeviceIds\\{id}"), &oem, &RegData { kind: if data.is_empty() { 0 } else { 3 }, data: data.clone() })?;
            }
        } else {
            let used: HashSet<String> = ix.descriptors.iter().flat_map(|(_, _, d, m)| [d.to_ascii_lowercase(), m.to_ascii_lowercase()]).collect();
            ix.strings.retain(|(k, _)| used.contains(&format!("%{k}%")));
            ua::apply_drvdb(h, &to, &oem, &oem, &tree, &ix)?;
            let mut cfgs: Vec<String> = Vec::new();
            for k in &tree.keys {
                if let Some(c) = k.path.split('\\').nth(1)
                    && !cfgs.iter().any(|x| x.eq_ignore_ascii_case(c))
                {
                    cfgs.push(c.to_string());
                }
            }
            reflect(root, &mut sys, &mut sw, &ccs, &y, &oem, &dir, &cfgs, arch, &recs, &load, now, &mut rec)?;
        }
        out.push(rec);
    }
    if out.iter().any(|r| r.skipped.is_none()) {
        let ud = RegData { kind: 3, data: ft.to_le_bytes().to_vec() };
        sys.set("DriverDatabase", "UpdateDate", &ud)?;
        if let Some(d) = drv.as_mut() {
            d.set("DriverDatabase", "UpdateDate", &ud)?;
        }
    }
    if let Some(d) = drv.as_mut() {
        d.commit()?;
    }
    sys.commit()?;
    sw.commit()?;
    Ok(out)
}

/// Lowest target OS of the [Manufacturer] decorations, when every decoration of this
/// architecture names one. DISM keeps the floor of the decoration it would pick on this image: the
/// highest one not above the image's build.
fn os_version_floor(y: &Inf, arch: &str, build: u32) -> Option<u32> {
    let deco: Vec<String> = y
        .section("Manufacturer")
        .unwrap_or_default()
        .iter()
        .flat_map(|l| l.fields.iter().skip(1).map(|f| f.trim().to_ascii_lowercase()))
        .filter(|f| f.starts_with(&format!("nt{arch}")))
        .collect();
    let floors: Vec<u32> = deco
        .iter()
        .filter_map(|d| {
            let v: Vec<&str> = d.split('.').collect();
            let major: u32 = v.get(1)?.parse().ok()?;
            let minor: u32 = v.get(2).and_then(|x| x.parse().ok()).unwrap_or(0);
            let build: u32 = v.get(5).and_then(|x| x.parse().ok()).unwrap_or(0);
            Some(major << 24 | minor << 16 | build)
        })
        .collect();
    if deco.is_empty() || floors.len() != deco.len() {
        return None;
    }
    let image = 10u32 << 24 | build.min(0xffff);
    floors.iter().copied().filter(|f| *f <= image).max().or_else(|| floors.iter().copied().min())
}

/// Hash of a store file in the package INI: the Authenticode SHA-1 image hash for PE files (as
/// catalogs list them), the plain SHA-1 for everything else.
fn store_hash(data: &[u8]) -> String {
    match lean11_sign::authenticode::pe_hash(data, lean11_sign::crypto::HashAlg::Sha1) {
        Some(h) => hex::encode_upper(h),
        None => hex::encode_upper(sha1::Sha1::digest(data)),
    }
}

/// The INF's strings with the DIRIDs this importer resolves (`%13%` the store folder).
fn dirid_strings(y: &Inf, dir: &str) -> HashMap<String, String> {
    let mut s = y.strings().clone();
    s.insert("13".into(), format!("%SystemRoot%\\System32\\DriverStore\\FileRepository\\{dir}"));
    s.insert("12".into(), "%SystemRoot%\\System32\\drivers".into());
    s.insert("11".into(), "%SystemRoot%\\System32".into());
    s.insert("10".into(), "%SystemRoot%".into());
    s.insert("16425".into(), "%SystemRoot%\\SysWOW64".into());
    s
}

/// Moves `me` to the front of a MULTI_SZ list value (when the value exists).
fn owners_front(h: &mut Hive, path: &str, me: &str) -> Result<()> {
    let Some(cur) = h.get(path, "Owners")?.filter(|d| d.kind == 7) else { return Ok(()) };
    let list: Vec<String> = cur.as_multi().unwrap_or_default().into_iter().filter(|x| !x.is_empty()).collect();
    let mut new_list = vec![list.iter().find(|x| x.eq_ignore_ascii_case(me)).cloned().unwrap_or_else(|| me.to_string())];
    new_list.extend(list.iter().filter(|x| !x.eq_ignore_ascii_case(me)).cloned());
    if new_list != list {
        h.set(path, "Owners", &ua::multi_sz_data(&new_list))?;
    }
    Ok(())
}

/// The name of an existing service (in the base image, not one this package added) a HKLM key
/// points into.
fn foreign_service(sys: &Hive, ccs: &str, key: &str, added: &HashSet<String>) -> Result<Option<String>> {
    let k = key.trim_matches('\\');
    let lower = k.to_ascii_lowercase();
    let rest = ["system\\currentcontrolset\\services\\".to_string(), format!("{}\\services\\", ccs.to_ascii_lowercase())]
        .into_iter()
        .find_map(|p| lower.starts_with(&p).then(|| k[p.len()..].to_string()));
    let Some(rest) = rest else { return Ok(None) };
    let svc = rest.split('\\').next().unwrap_or("").to_string();
    if svc.is_empty() || added.contains(&svc.to_ascii_lowercase()) {
        return Ok(None);
    }
    Ok(sys.key(&format!("{ccs}\\Services\\{svc}"))?.is_some().then_some(svc))
}

/// The critical reflect of a SYSTEM-node package: per configuration (model order) the HKLM
/// registry, files outside the store, UMDF and kernel services.
#[allow(clippy::too_many_arguments)]
fn reflect(
    root: &Path,
    sys: &mut Hive,
    sw: &mut Hive,
    ccs: &str,
    y: &Inf,
    oem: &str,
    dir: &str,
    cfgs: &[String],
    arch: Arch,
    recs: &[StoreFile],
    load: &dyn Fn(&str) -> Option<std::rc::Rc<Inf>>,
    now: std::time::SystemTime,
    rec: &mut Imported,
) -> Result<()> {
    let own = oem.to_ascii_lowercase();
    let ystrings = dirid_strings(y, dir);
    // CopyFiles names a file without its SourceDisksFiles folder: two store files with that name
    // would be a guess, so they are an error
    let store_path = |name: &str| -> Result<Option<&StoreFile>> {
        let mut m = recs.iter().filter(|r| r.rel.rsplit('/').next().unwrap_or(&r.rel).eq_ignore_ascii_case(name));
        let first = m.next();
        if m.next().is_some() {
            bail!("{oem}: copied file {name} exists in several package folders");
        }
        Ok(first)
    };
    let repo = lean11_wim::resolve_ci(root, REPO).ok_or_else(|| anyhow!("no driver store"))?.join(dir);
    let mut added: HashSet<String> = HashSet::new();
    for c in ua::model_order(y, cfgs, arch.name()) {
        let sections = |sec: &str| -> Vec<(String, String)> { if y.section(sec).is_some() { inf::needed_sections(oem, y, sec, load) } else { Vec::new() } };
        // HKLM registry of the install section and its Include/Needs sections
        for (yinf, ysec) in sections(&c) {
            let (inc, strings) = if yinf == own {
                (None, ystrings.clone())
            } else {
                match load(&yinf) {
                    Some(i) => {
                        let s = i.strings().clone();
                        (Some(i), s)
                    }
                    None => continue,
                }
            };
            let x = inc.as_deref().unwrap_or(y);
            for rs in x.directive_values(&ysec, "AddReg") {
                for line in x.section(&rs).unwrap_or_default() {
                    if yinf == own {
                        let f = |i: usize| line.fields.get(i).map(|v| inf::subst(v, &strings).trim().to_string()).unwrap_or_default();
                        let root_k = f(0).to_ascii_uppercase();
                        if root_k == "HKLM" || root_k == "HKEY_LOCAL_MACHINE" {
                            let key = f(1);
                            if let Some(svc) = foreign_service(sys, ccs, &key, &added)? {
                                rec.warnings.push(format!("{oem}: writes into the existing service {svc} (HKLM\\{key})"));
                            }
                        }
                    }
                    ua::apply_inf_addreg(sys, sw, ccs, line, &strings, oem, &[])?;
                }
            }
            // files outside the store: own sections copy (never over an existing file), included
            // inbox sections only take the package as first owner of their lockdown entries
            if yinf == own {
                for it in copy_items(y, &ysec)? {
                    let Some(sf) = store_path(&it.source)? else { bail!("{oem}: copied file {} is not in the package", it.source) };
                    let (parent, name) = it.image.rsplit_once('/').unwrap_or(("", &it.image));
                    let pdir = image_dir(root, parent)?;
                    if find_ci(&pdir, name).is_some() {
                        if rec.files.iter().any(|f| f.eq_ignore_ascii_case(&it.image)) {
                            continue;
                        }
                        bail!("{oem}: {} exists in the image (inbox files are never replaced)", it.image);
                    }
                    let mut src = repo.clone();
                    for part in sf.rel.split('/') {
                        src.push(part);
                    }
                    let dest = pdir.join(name);
                    // never over an existing file: the fallback copy creates the destination exclusively
                    std::fs::hard_link(&src, &dest)
                        .or_else(|e| {
                            if e.kind() == std::io::ErrorKind::AlreadyExists {
                                return Err(e);
                            }
                            let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(&dest)?;
                            std::io::copy(&mut std::fs::File::open(&src)?, &mut out).map(|_| ())
                        })
                        .with_context(|| format!("placing {}", it.image))?;
                    set_mtime(&dest, now)?;
                    let lk = format!("{LOCKDOWN}\\{}", it.lock);
                    sw.set(&lk, "Class", &RegData::dword(4))?;
                    sw.set(&lk, "Owners", &ua::multi_sz_data(&[oem.to_string()]))?;
                    let source = format!("%SystemRoot%\\System32\\DriverStore\\FileRepository\\{dir}\\{}", sf.rel.replace('/', "\\"));
                    sw.set(&lk, "Source", &RegData { kind: 2, data: utf16z(&source) })?;
                    rec.files.push(it.image);
                }
            } else if let Some(inc) = inc.as_ref() {
                for f in ua::inf_copied_files(inc, &ysec) {
                    owners_front(sw, &format!("{LOCKDOWN}\\{f}"), oem)?;
                }
            }
        }
        // UMDF services (<cfg>.Wdf UmdfService = name, section)
        for l in y.directives(&format!("{c}.Wdf"), "UmdfService") {
            let (Some(name), Some(us)) = (l.fields.first().map(|x| inf::subst(x, &ystrings).trim().to_string()), l.fields.get(1).map(|x| x.trim().to_string())) else { continue };
            let k = format!("Microsoft\\Windows NT\\CurrentVersion\\WUDF\\Services\\{name}");
            if let Some(bin) = y.directives(&us, "ServiceBinary").next().and_then(|x| x.fields.first()).map(|x| inf::subst(x.trim(), &ystrings)) {
                sw.set(&k, "ImagePath", &RegData { kind: 2, data: utf16z(&bin) })?;
                ua::add_pnp_owner(sw, &format!("SOFTWARE\\{k}"), "ImagePath", oem)?;
            }
            if let Some(v) = y.directives(&us, "UmdfLibraryVersion").next().and_then(|x| x.fields.first()).map(|x| x.trim().to_string()) {
                let mut it = v.split('.').map(|x| x.trim().parse::<u32>().unwrap_or(0));
                let (ma, mi) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
                sw.set(&k, "WdfMajorVersion", &RegData::dword(ma))?;
                ua::add_pnp_owner(sw, &format!("SOFTWARE\\{k}"), "WdfMajorVersion", oem)?;
                sw.set(&k, "WdfMinorVersion", &RegData::dword(mi))?;
                ua::add_pnp_owner(sw, &format!("SOFTWARE\\{k}"), "WdfMinorVersion", oem)?;
            }
        }
        // services
        for (yinf, ysec) in sections(&format!("{c}.Services")) {
            let inc = if yinf == own { None } else { load(&yinf) };
            if yinf != own && inc.is_none() {
                continue;
            }
            let x = inc.as_deref().unwrap_or(y);
            let xs = if yinf == own { ystrings.clone() } else { x.strings().clone() };
            let owner = if yinf == own { oem.to_string() } else { yinf.clone() };
            for line in x.directives(&ysec, "AddService") {
                let Some(svc) = line.fields.first().map(|s| inf::subst(s, &xs).trim().to_string()).filter(|s| !s.is_empty()) else { continue };
                let flags = line.fields.get(1).map(|f| ua::inf_num(&inf::subst(f, &xs))).unwrap_or(0);
                let Some(isec) = line.fields.get(2).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else { continue };
                if !added.insert(svc.to_ascii_lowercase()) {
                    continue;
                }
                let path = format!("{ccs}\\Services\\{svc}");
                let created = sys.key(&path)?.is_none();
                ua::write_inf_service_ex(sys, sw, ccs, &svc, &owner, x, &isec, dir, flags, true)?;
                if created {
                    for l in y.directives(&format!("{c}.Wdf"), "KmdfService") {
                        if l.fields.first().is_some_and(|f| f.trim().eq_ignore_ascii_case(&svc))
                            && let Some(ws) = l.fields.get(1).map(|f| f.trim().to_string())
                            && let Some(v) = y.directives(&ws, "KmdfLibraryVersion").next().and_then(|f| f.fields.first()).map(|f| f.trim().to_string())
                        {
                            let wk = format!("{path}\\Parameters\\Wdf");
                            sys.set(&wk, "KmdfLibraryVersion", &RegData::sz(&v))?;
                            let (ma, mi) = v.split_once('.').unwrap_or((&v, "0"));
                            sys.set(&wk, "WdfMajorVersion", &RegData::dword(ma.trim().parse().unwrap_or(1)))?;
                            sys.set(&wk, "WdfMinorVersion", &RegData::dword(mi.trim().parse().unwrap_or(0)))?;
                        }
                    }
                    // user-mode services run as LocalSystem unless the INF names an account
                    let ty = sys.get(&path, "Type")?.and_then(|d| d.as_dword()).unwrap_or(1);
                    if ty & 0xf == 0 {
                        let account = x.directives(&isec, "StartName").next().and_then(|l| l.fields.first()).map(|v| inf::subst(v, &xs).trim().to_string()).unwrap_or_else(|| "LocalSystem".into());
                        sys.set(&path, "ObjectName", &RegData::sz(&account))?;
                    }
                } else {
                    if yinf == own {
                        rec.warnings.push(format!("{oem}: AddService replaces the existing service {svc}"));
                    }
                    owners_front(sys, &path, &owner)?;
                }
                // event log source (AddService field 4: section, 5: log, 6: source name)
                if let Some(es) = line.fields.get(3).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
                    let log = line.fields.get(4).map(|s| inf::subst(s, &xs).trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "System".into());
                    let src = line.fields.get(5).map(|s| inf::subst(s, &xs).trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| svc.clone());
                    let base = format!("SYSTEM\\CurrentControlSet\\Services\\EventLog\\{log}\\{src}");
                    sys.create_key(&format!("{ccs}\\Services\\EventLog\\{log}\\{src}"))?;
                    for rs in x.directive_values(&es, "AddReg") {
                        for l in x.section(&rs).unwrap_or_default() {
                            if !l.fields.first().is_some_and(|r| r.trim().eq_ignore_ascii_case("HKR")) {
                                continue;
                            }
                            let mut l2 = l.clone();
                            if l2.fields.len() < 2 {
                                l2.fields.resize(2, String::new());
                            }
                            let sub = l2.fields[1].trim().to_string();
                            l2.fields[0] = "HKLM".into();
                            l2.fields[1] = if sub.is_empty() { base.clone() } else { format!("{base}\\{sub}") };
                            ua::apply_inf_addreg(sys, sw, ccs, &l2, &xs, "", &[])?;
                        }
                    }
                }
                rec.services.push(svc);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_flags() {
        assert_eq!(pkg_hash(b""), 0);
        assert_eq!(pkg_hash(b"a"), 97);
        assert_eq!(pkg_hash(b"ab"), 97 * 39 + 98);
        let y = Inf::parse(
            "[Version]\nSignature=\"$Windows NT$\"\n[DestinationDirs]\nDefaultDestDir=13\nLib=11\n[A]\nCopyFiles=Drv,Lib\nAddReg=R\n[Drv]\nx.sys\n[Lib]\nx.dll\n[R]\nHKLM,Software\\X,,,1\n",
        );
        assert_eq!(status_flags(&y, &|_| None), 0x37);
        let y2 = Inf::parse("[Version]\nSignature=\"$Windows NT$\"\n[DestinationDirs]\nDefaultDestDir=13\n[A]\nCopyFiles=Drv\n[Drv]\nx.sys\n");
        assert_eq!(status_flags(&y2, &|_| None), 0x30);
    }

    #[test]
    fn store_names_stay_inside() {
        assert!(check_store_name("x.cat").is_ok());
        assert!(check_store_name("a=b.sys").is_err());
        assert!(check_store_name("amd64/x.sys").is_ok());
        for bad in ["../x.cat", "a/../../x.cat", "/x.cat", "C:x.cat", "..\\x.cat", "a//b", "x.cat:ads", "nul.cat"] {
            assert!(check_store_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn copy_items_dirids() {
        let y = Inf::parse(
            "[DestinationDirs]\nDefaultDestDir=13\nLib=11\nWow=16425\nBad=24\n[A]\nCopyFiles=Drv,Lib,Wow\n[B]\nCopyFiles=Bad\n[Drv]\nx.sys\n[Lib]\nx.dll\n[Wow]\nx.dll,x_x86.dll\n[Bad]\ny.dll\n",
        );
        let it = copy_items(&y, "A").unwrap();
        assert_eq!(it.len(), 2);
        assert_eq!(it[0].image, "Windows/System32/x.dll");
        assert_eq!(it[1].lock, "%SystemRoot%/SysWOW64/x.dll");
        assert_eq!(it[1].source, "x_x86.dll");
        assert!(copy_items(&y, "B").is_err());
    }
}
