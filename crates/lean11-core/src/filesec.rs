//! File security descriptors of what an update writes, the way DISM leaves them (#13; rules from the
//! refn2 oracle, docs/PLAN-UPDATES.md "File SD rules"). Entries without a rule inherit from their
//! folder when the workspace is committed (lean11_wim::filesd::inherit).
//!
//! The plan is `SECURITY.tsv` in the update's overlay (image path, hex descriptor); the build hands
//! it to the workspace (`Mount::set_security`).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::Result;
use lean11_wim::filesd;

const TI: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// WRP default of servicing-owned files without audit ACE: WinSxS\Manifests, delta files, catalogs of
/// installed packages.
fn wrp_plain() -> String {
    format!("O:{TI}G:{TI}D:P(A;;FA;;;{TI})(A;;GRGX;;;BA)(A;;GRGX;;;SY)(A;;GRGX;;;BU)(A;;GRGX;;;S-1-15-2-1)(A;;GRGX;;;S-1-15-2-2)")
}

/// WinSxS component folders (and their r/f/n delta folders): the descriptor every component folder has.
fn component_dir() -> String {
    format!(
        "O:{TI}G:{TI}D:PAI(A;OICI;FA;;;{TI})(A;;0x1200a9;;;BA)(A;OICIIO;GRGX;;;BA)(A;;0x1200a9;;;SY)(A;OICIIO;GRGX;;;SY)(A;;0x1200a9;;;BU)(A;OICIIO;GRGX;;;BU)(A;;0x1200a9;;;S-1-15-2-1)(A;OICIIO;GRGX;;;S-1-15-2-1)(A;;0x1200a9;;;S-1-15-2-2)(A;OICIIO;GRGX;;;S-1-15-2-2)"
    )
}

/// WinSxS\FileMaps\*.cdf-ms.
fn filemap() -> String {
    format!("O:{TI}G:{TI}D:P(A;;FA;;;{TI})(A;;GRGX;;;BA)(A;;GRGX;;;SY)(A;;GRGX;;;BU)(A;;GRGX;;;S-1-15-2-1)(A;;GRGX;;;S-1-15-2-2)S:(AU;SAFA;0x1f0116;;;WD)")
}

/// Files of driver components whose manifest descriptor is `(inherit)` (driver store files).
fn driver_file() -> String {
    format!("O:{TI}G:{TI}D:P(A;;FA;;;{TI})(A;;GRGX;;;BA)(A;;FA;;;SY)(A;;GRGX;;;BU)(A;;GRGX;;;S-1-15-2-1)(A;;GRGX;;;S-1-15-2-2)")
}

/// servicing\\MumX (like servicing\\Packages).
fn servicing_dir() -> String {
    format!(
        "O:{TI}G:{TI}D:PAI(A;;FA;;;{TI})(A;OICIIO;GA;;;{TI})(A;;0x1200a9;;;SY)(A;OICIIO;GRGX;;;SY)(A;;0x1200a9;;;BA)(A;OICIIO;GRGX;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GRGX;;;BU)(A;;0x1200a9;;;S-1-15-2-1)(A;OICIIO;GRGX;;;S-1-15-2-1)(A;;0x1200a9;;;S-1-15-2-2)(A;OICIIO;GRGX;;;S-1-15-2-2)S:AI(AU;SAFA;0x1f0116;;;WD)"
    )
}

/// CSI puts the TrustedInstaller allow ACE of a file first (acpi.sys: SY, BU, TI, ... -> TI, SY, BU, ...).
fn ti_first(sddl: &str) -> String {
    let ace = format!("(A;;FA;;;{TI})");
    let Some(d) = sddl.find("D:") else { return sddl.to_string() };
    let Some(pos) = sddl[d..].find(&ace).map(|p| p + d) else { return sddl.to_string() };
    let first = sddl[d..].find('(').map(|p| p + d).unwrap_or(pos);
    if first == pos {
        return sddl.to_string();
    }
    let mut s = sddl.to_string();
    s.replace_range(pos..pos + ace.len(), "");
    s.insert_str(first, &ace);
    s
}

/// Whether an SDDL takes ACEs from the folder: an unprotected DACL (or none) or an unprotected SACL.
fn inherits_from_folder(sddl: &str) -> bool {
    let flags = |key: &str| -> Option<String> {
        let b: Vec<char> = sddl.chars().collect();
        let (mut depth, mut in_str) = (0i32, false);
        for i in 0..b.len() {
            match b[i] {
                '"' => in_str = !in_str,
                '(' if !in_str => depth += 1,
                ')' if !in_str => depth -= 1,
                c if !in_str && depth == 0 && c == key.chars().next().unwrap() && b.get(i + 1) == Some(&':') => {
                    return Some(b[i + 2..].iter().take_while(|&&c| c != '(' && !(c == 'S' || c == 'D')).collect());
                }
                _ => {}
            }
        }
        None
    };
    match flags("D") {
        None => return true,
        Some(f) if !f.contains('P') => return true,
        _ => {}
    }
    matches!(flags("S"), Some(f) if !f.contains('P'))
}

/// One entry of the plan.
pub enum PlanEntry {
    /// image path, self-relative descriptor
    Sd(String, Vec<u8>),
    /// image path, SDDL, folder whose final descriptor it is created in
    Sddl(String, String, String),
}

/// Catalog of a package that installs no component of its own (staged packages, root packages).
fn staged_catalog() -> String {
    format!(
        "O:{TI}G:{TI}D:PAI(A;;FA;;;{TI})(A;;0x1200a9;;;SY)(A;;0x1200a9;;;BA)(A;;0x1200a9;;;BU)(A;;0x1200a9;;;S-1-15-2-1)(A;;0x1200a9;;;S-1-15-2-2)S:AI(AU;SAFA;0x1f0116;;;WD)"
    )
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Every file below `dir` (image paths relative to `out`, `/` separators).
fn files_below(out: &Path, rel: &str, acc: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(out.join(rel)) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let r = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        match e.file_type() {
            Ok(t) if t.is_dir() => files_below(out, &r, acc),
            Ok(t) if t.is_file() => acc.push(r),
            _ => {}
        }
    }
}

/// Packages (lower case identity) with an installed deployment owner (`i!` value) in `components`.
fn packages_with_installed_components(components: &Path) -> Result<HashSet<String>> {
    let mut set = HashSet::new();
    let co = lean11_hive::Hive::open(components, false)?;
    if let Some(dn) = co.key("CanonicalData\\Deployments")? {
        for (_, node) in co.children(dn) {
            for (v, d) in co.values(node) {
                if v.starts_with("i!") {
                    let len = d.data.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).unwrap_or(0);
                    if let Some(o) = d.data.get(8..8 + len) {
                        let owner = String::from_utf8_lossy(o).to_ascii_lowercase();
                        // owner "<package identity>.<update name>"
                        if let Some(i) = owner.rfind('~') {
                            let rest = &owner[i + 1..];
                            // version a.b.c.d then ".<update>"
                            let mut dots = 0;
                            let end = rest.char_indices().find(|&(_, ch)| {
                                if ch == '.' {
                                    dots += 1;
                                }
                                dots == 4
                            });
                            let pkg = match end {
                                Some((k, _)) => &owner[..i + 1 + k],
                                None => owner.as_str(),
                            };
                            set.insert(pkg.to_string());
                        }
                    }
                }
            }
        }
    }
    Ok(set)
}

/// Writes `SECURITY.tsv` into `out`: explicit descriptors of the component payload (manifest SDDL per
/// file), WinSxS manifests, delta files and catalogs written by this update.
pub fn write_security_plan(
    root: &Path,
    out: &Path,
    comps: &[String],
    really: &HashSet<String>,
    manifests: &HashMap<String, std::path::PathBuf>,
) -> Result<String> {
    let mut plan: Vec<(String, Vec<u8>)> = Vec::new();
    // folder-relative entries (image path, SDDL, folder)
    let mut rel_plan: Vec<(String, String, String)> = Vec::new();
    let plain = filesd::from_sddl(&wrp_plain(), false, None)?;
    let comp_dir = filesd::from_sddl(&component_dir(), true, None)?;
    let (mut n_payload, mut n_fixed, mut n_cat, mut n_dirs) = (0usize, 0usize, 0usize, 0usize);
    let mut sddl_cache: HashMap<(String, bool), Vec<u8>> = HashMap::new();
    // (None: inherited; `(inherit)` and SDDLs without a DACL of their own; unusable ones are logged)
    let mut bad: Vec<String> = Vec::new();
    let mut sd_of = |sddl: &str, dir: bool| -> Result<Option<Vec<u8>>> {
        let t = sddl.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("(inherit)") {
            return Ok(None);
        }
        if let Some(sd) = sddl_cache.get(&(t.to_string(), dir)) {
            return Ok(Some(sd.clone()));
        }
        match filesd::from_sddl(t, dir, None) {
            Ok(sd) => {
                sddl_cache.insert((t.to_string(), dir), sd.clone());
                Ok(Some(sd))
            }
            Err(e) => {
                if !bad.iter().any(|b| b.starts_with(t)) {
                    bad.push(format!("{t}: {e:#}"));
                }
                Ok(None)
            }
        }
    };
    let exists = |rel: &str| lean11_wim::resolve_ci(root, rel).is_some();
    let mut planned_dirs: HashSet<String> = HashSet::new();
    let driver = filesd::from_sddl(&driver_file(), false, None)?;
    let really_l: HashSet<String> = really.iter().map(|c| c.to_ascii_lowercase()).collect();
    // where each payload file came from (PROVENANCE.tsv: component, file, source, basis)
    let mut prov: HashMap<(String, String), (String, bool)> = HashMap::new();
    for l in std::fs::read_to_string(out.join("PROVENANCE.tsv")).unwrap_or_default().lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() >= 4 {
            prov.insert((f[0].to_ascii_lowercase(), f[1].to_ascii_lowercase().replace('\\', "/")), (f[2].to_string(), !f[3].is_empty()));
        }
    }
    // servicing stack components (always installed)
    let ssu_comps: HashSet<String> = prov.iter().filter(|(_, (src, _))| src == "ssu").map(|((c, _), _)| c.clone()).collect();
    // folders any processed manifest declares (`<directory>`): its descriptor, None = inherited
    // folders any processed manifest declares (`<directory>`): its named descriptor, else the
    // manifest's WRP_PARENT_DIR_DEFAULT_SDDL (None: inherited); undeclared folders inherit
    let mut declared: HashMap<String, Option<String>> = HashMap::new();
    for c in comps {
        let Some(xml) = manifests.get(&format!("{c}.manifest")).and_then(|p| std::fs::read_to_string(p).ok()) else { continue };
        if !xml.contains("<directory") {
            continue;
        }
        let Ok(doc) = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')) else { continue };
        let defs: HashMap<String, String> = doc
            .descendants()
            .filter(|n| n.has_tag_name("securityDescriptorDefinition"))
            .filter_map(|n| Some((n.attribute("name")?.to_ascii_lowercase(), n.attribute("sddl")?.to_string())))
            .collect();
        for n in doc.descendants().filter(|n| n.has_tag_name("directory")) {
            let Some(dest) = n.attribute("destinationPath") else { continue };
            let Some(dir) = crate::cbs::map_destination_ext(&format!("{}\\", dest.trim_end_matches('\\')), false, true) else { continue };
            let sd = n
                .children()
                .find(|c| c.has_tag_name("securityDescriptor"))
                .and_then(|c| c.attribute("name"))
                .and_then(|nm| defs.get(&nm.to_ascii_lowercase()).cloned())
                .or_else(|| defs.get("wrp_parent_dir_default_sddl").cloned());
            let e = declared.entry(dir.to_ascii_lowercase()).or_insert(None);
            if sd.is_some() {
                *e = sd;
            }
        }
    }
    // declared folders the update creates
    for (d, sd) in &declared {
        if exists(d) || lean11_wim::resolve_ci(out, d).is_none_or(|p| !p.is_dir()) {
            continue;
        }
        let real = || lean11_wim::resolve_ci(out, d).and_then(|p| p.strip_prefix(out).ok().map(|x| x.to_string_lossy().into_owned())).unwrap_or_else(|| d.clone());
        if let Some(s) = sd
            && !s.contains("D:")
        {
            // (an SDDL that takes ACEs from the folder, e.g. owner and group only: KB5132060's
            // ProgramData\USOShared\Logs\User in a WinRE without it, is created in its parent)
            let parent = d.trim_end_matches('/').rsplit_once('/').map_or("", |x| x.0).to_string();
            rel_plan.push((real(), s.clone(), parent));
            n_dirs += 1;
        } else if let Some(s) = sd
            && let Some(b) = sd_of(s, true)?
        {
            plan.push((real(), b));
            n_dirs += 1;
        }
        planned_dirs.insert(d.clone());
    }
    // component payload: WinSxS\<component>\<file> with the manifest's descriptor; delta files fixed
    for c in comps {
        let Some(dir) = lean11_wim::resolve_ci(out, &format!("Windows/WinSxS/{c}"))
            .filter(|p| p.is_dir())
            .and_then(|p| p.strip_prefix(out).ok().map(|x| x.to_string_lossy().replace('\\', "/")))
        else {
            continue;
        };
        let mut files = Vec::new();
        files_below(out, &dir, &mut files);
        if files.is_empty() {
            continue;
        }
        let xml = manifests.get(&format!("{c}.manifest")).and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
        let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')).ok();
        let mut by_file: HashMap<String, String> = HashMap::new();
        // (a driver component: its delta files carry the driver store descriptor)
        let mut is_driver = false;
        // writeable files (payload and projection are separate files) and the projected main path
        let mut writeable: HashSet<String> = HashSet::new();
        let mut main_dest: HashMap<String, String> = HashMap::new();
        if let Some(doc) = &doc {
            let defs: HashMap<String, String> = doc
                .descendants()
                .filter(|n| n.has_tag_name("securityDescriptorDefinition"))
                .filter_map(|n| Some((n.attribute("name")?.to_ascii_lowercase(), n.attribute("sddl")?.to_string())))
                .collect();
            // folders the projection creates: a declared <directory> with its descriptor (none:
            // inherited), else the manifest's WRP_PARENT_DIR_DEFAULT_SDDL
            if let Ok((proj, _)) = crate::sxs_payload::manifest_projection(&xml) {
                for (k, v) in proj {
                    if !k.contains("|link") {
                        main_dest.insert(k.to_ascii_lowercase().replace('\\', "/"), v);
                    }
                }
            }
            for f in doc.root_element().children().filter(|n| n.has_tag_name("file")) {
                let Some(name) = f.attribute("name") else { continue };
                let key = name.to_ascii_lowercase().replace('\\', "/");
                let dest = f.attribute("destinationPath").unwrap_or("").to_ascii_lowercase();
                if dest.contains("\\driverstore\\") || f.children().any(|l| l.has_tag_name("link") && l.attribute("destination").is_some_and(|d| d.to_ascii_lowercase().contains("\\driverstore\\"))) {
                    is_driver = true;
                }
                if f.attribute("writeableType").is_some() {
                    writeable.insert(key.clone());
                }
                let Some(sd_name) = f.children().find(|n| n.has_tag_name("securityDescriptor")).and_then(|n| n.attribute("name")) else { continue };
                if sd_name.starts_with('#') {
                    // (#MutableFileDefaultSecurityDescriptor: inherited from the folder)
                    by_file.insert(name.to_ascii_lowercase().replace('\\', "/"), "(inherit)".to_string());
                    continue;
                }
                if let Some(sddl) = defs.get(&sd_name.to_ascii_lowercase()) {
                    // (`(inherit)`: the driver store descriptor in driver components, else inherited)
                    let s = if sddl.trim().eq_ignore_ascii_case("(inherit)") { "(driver-or-inherit)".to_string() } else { ti_first(sddl) };
                    by_file.insert(name.to_ascii_lowercase().replace('\\', "/"), s);
                }
            }
        }
        // the component folder and its delta folders
        plan.push((dir.clone(), comp_dir.clone()));
        for sub in ["r", "f", "n"] {
            if out.join(&dir).join(sub).is_dir() {
                plan.push((format!("{dir}/{sub}"), comp_dir.clone()));
            }
        }
        // (audit ACEs only on the payload of components the update projects; servicing stack
        // components are always installed)
        let cl = c.to_ascii_lowercase();
        let projected = really_l.contains(&cl) || ssu_comps.contains(&cl);
        // (language resources of drivers are no driver components)
        let is_driver = is_driver && !cl.contains(".resources_");
        for f in files {
            let inner = f[dir.len() + 1..].to_ascii_lowercase();
            let delta = inner.strip_prefix("r/").or_else(|| inner.strip_prefix("f/")).or_else(|| inner.strip_prefix("n/"));
            let file = delta.unwrap_or(&inner);
            // a driver file counts as projected when its main destination is written (a file that
            // only reaches the driver store through its link is not)
            let written = main_dest.get(file).is_some_and(|d| lean11_wim::resolve_ci(out, d).is_some());
            let file_projected = if is_driver { projected && written } else { projected || written };
            let sd = match by_file.get(file).map(String::as_str) {
                // driver components: deltas and the payload of unprojected files
                _ if is_driver && (delta.is_some() || !file_projected) => Some(driver.clone()),
                // writeable files: the payload copy is inherited when made from a basis or the
                // installed file, else the WRP default
                _ if delta.is_none() && writeable.contains(file) => {
                    let (src, basis) = prov.get(&(c.to_ascii_lowercase(), file.to_string())).cloned().unwrap_or_default();
                    if basis || src == "installed" { None } else { Some(plain.clone()) }
                }
                // other deltas: the WRP default without audit ACEs
                _ if delta.is_some() => Some(plain.clone()),
                Some("(driver-or-inherit)") if is_driver => Some(driver.clone()),
                Some("(driver-or-inherit)") | Some("(inherit)") => None,
                // staged payload: the WRP default without audit ACEs
                Some(_) if !file_projected => Some(plain.clone()),
                // (an SDDL that takes ACEs from the folder is created in the projection's folder)
                Some(sddl) if inherits_from_folder(sddl) && main_dest.get(file).is_some() => {
                    let d = main_dest.get(file).map(|d| d.rsplit_once('/').map_or("", |x| x.0).to_string()).unwrap_or_default();
                    rel_plan.push((f.clone(), sddl.to_string(), d));
                    n_payload += 1;
                    continue;
                }
                Some(sddl) => sd_of(sddl, false)?,
                // (no descriptor in the manifest: the WRP default without audit ACEs)
                None => Some(plain.clone()),
            };
            if let Some(sd) = sd {
                plan.push((f, sd));
                if delta.is_some() {
                    n_fixed += 1;
                } else {
                    n_payload += 1;
                }
            }
        }
    }
    // file maps
    let fm = filesd::from_sddl(&filemap(), false, None)?;
    let mut maps = Vec::new();
    files_below(out, "Windows/WinSxS/FileMaps", &mut maps);
    for m in maps {
        plan.push((m, fm.clone()));
        n_fixed += 1;
    }
    // WinSxS manifests
    let mut mans = Vec::new();
    files_below(out, "Windows/WinSxS/Manifests", &mut mans);
    for m in mans {
        plan.push((m, plain.clone()));
        n_fixed += 1;
    }
    // package catalogs: installed with components -> plain, else the staging descriptor (the
    // CatRoot and WinSxS\Catalogs copies are hard links of the same file)
    let installed = packages_with_installed_components(&out.join("Windows/System32/config/COMPONENTS")).unwrap_or_default();
    let staged = filesd::from_sddl(&staged_catalog(), false, None)?;
    let mut cats = Vec::new();
    files_below(out, "Windows/servicing/Packages", &mut cats);
    for c in cats {
        let l = c.to_ascii_lowercase();
        if l.ends_with(".cat") {
            let id = l.rsplit('/').next().unwrap_or("").trim_end_matches(".cat").to_string();
            plan.push((c, if installed.contains(&id) { plain.clone() } else { staged.clone() }));
            n_cat += 1;
        } else if l.ends_with(".mum") {
            plan.push((c, staged.clone()));
            n_cat += 1;
        }
    }
    // servicing\\MumX: the container archives of the update
    if out.join("Windows/servicing/MumX").is_dir() {
        if !exists("Windows/servicing/MumX") {
            plan.push(("Windows/servicing/MumX".to_string(), filesd::from_sddl(&servicing_dir(), true, None)?));
        }
        let mut mx = Vec::new();
        files_below(out, "Windows/servicing/MumX", &mut mx);
        for m in mx {
            plan.push((m, staged.clone()));
            n_cat += 1;
        }
    }
    let mut tsv = String::new();
    for (p, sd) in &plan {
        tsv.push_str(&format!("{p}\t{}\n", hex(sd)));
    }
    for (p, sddl, d) in &rel_plan {
        tsv.push_str(&format!("{p}\tsddl:{sddl}\t{d}\n"));
    }
    std::fs::write(out.join("SECURITY.tsv"), tsv)?;
    for b in bad.iter().take(5) {
        log::warn!("file security: unusable SDDL, inherited instead: {b}");
    }
    Ok(format!("{n_payload} payload files with their manifest descriptor, {n_fixed} manifests, file maps and delta files, {n_cat} catalogs, {n_dirs} folders"))
}

/// Hands a plan to a mount.
pub fn apply_security_plan(mount: &mut lean11_wim::Mount, plan: Vec<PlanEntry>) {
    for e in plan {
        match e {
            PlanEntry::Sd(p, sd) => {
                mount.set_security(&p, sd);
            }
            PlanEntry::Sddl(p, sddl, folder) => {
                mount.set_security_sddl(&p, &sddl, &folder);
            }
        }
    }
}

/// Reads `SECURITY.tsv` of an update work directory: (image path, descriptor). The plan is optional:
/// a missing file gives nothing, malformed records are skipped (their entries then inherit).
pub fn read_security_plan(work: &Path) -> Vec<PlanEntry> {
    let p = work.join("out").join("SECURITY.tsv");
    let Ok(t) = std::fs::read_to_string(&p) else { return Vec::new() };
    let mut v = Vec::new();
    let mut bad = 0usize;
    // (only complete, newline-terminated records)
    let complete = t.rfind('\n').map_or("", |i| &t[..i]);
    for l in complete.lines() {
        let Some((path, h)) = l.split_once('\t') else { continue };
        if let Some(rest) = h.strip_prefix("sddl:") {
            match rest.rsplit_once('\t') {
                Some((sddl, folder)) => v.push(PlanEntry::Sddl(path.to_string(), sddl.to_string(), folder.to_string())),
                None => bad += 1,
            }
            continue;
        }
        let b: Option<Vec<u8>> = if h.len() % 2 == 0 && h.is_ascii() {
            (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok()).collect()
        } else {
            None
        };
        match b {
            Some(b) if b.len() >= 20 => v.push(PlanEntry::Sd(path.to_string(), b)),
            _ => bad += 1,
        }
    }
    if bad > 0 {
        log::warn!("file security plan {}: {bad} malformed records skipped", p.display());
    }
    v
}
