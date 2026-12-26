//! The DriverDatabase entry of a driver package as drvstore's "Register Driver Package" writes it
//! (`DriverDatabase\DriverPackages\<package>\Configurations\...`), generated from the INF.
//! Rules: docs/re/driver-servicing.md; checked against every package of the base image with the
//! `drvdb-check` developer command.

use crate::inf::{needed_sections, subst, Inf, InfLine, InfRef};
use lean11_hive::RegData;
use std::collections::HashMap;

/// One registry key below the package key: path relative to it and its values in write order.
#[derive(Debug, Clone, Default)]
pub struct Key {
    pub path: String,
    pub values: Vec<(String, RegData)>,
}

/// The generated tree; keys in creation order, looked up case-insensitively.
#[derive(Debug, Clone, Default)]
pub struct Tree {
    pub keys: Vec<Key>,
}

impl Tree {
    fn key(&mut self, path: &str) -> &mut Key {
        if let Some(i) = self.keys.iter().position(|k| k.path.eq_ignore_ascii_case(path)) {
            return &mut self.keys[i];
        }
        // parents first
        if let Some((parent, _)) = path.rsplit_once('\\') {
            self.key(parent);
        }
        self.keys.push(Key { path: path.to_string(), values: Vec::new() });
        self.keys.last_mut().unwrap()
    }
    fn set(&mut self, path: &str, name: &str, data: RegData) {
        let k = self.key(path);
        match k.values.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
            Some(v) => v.1 = data,
            None => k.values.push((name.to_string(), data)),
        }
    }
    pub fn get(&self, path: &str, name: &str) -> Option<&RegData> {
        self.keys.iter().find(|k| k.path.eq_ignore_ascii_case(path))?.values.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, d)| d)
    }
}

fn sz(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}
fn multi(list: &[String]) -> RegData {
    let mut data: Vec<u8> = Vec::new();
    for s in list {
        data.extend(sz(s));
    }
    data.extend([0, 0]);
    RegData { kind: 7, data }
}
fn num(t: &str) -> u32 {
    let t = t.trim();
    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).unwrap_or(0),
        None => t.parse::<i64>().map(|v| v as u32).unwrap_or(0),
    }
}

/// The install section a model line's section name resolves to on `arch` (amd64, x86, arm64):
/// `<s>.NT<arch>`, `<s>.NT`, `<s>`; returns the header spelling.
pub fn ddinstall(inf: &Inf, base: &str, arch: &str) -> Option<String> {
    // the name keeps the model line's spelling with a canonical decoration
    [format!("{base}.NT{arch}"), format!("{base}.NT"), base.to_string()]
        .into_iter()
        .find(|cand| inf.sections.iter().any(|(n, _)| n.eq_ignore_ascii_case(cand)))
}

/// Model lines of the INF for `arch`: (description token or text, install section base, hardware
/// ids) in [Manufacturer] order, plus the manufacturer string.
pub struct Model {
    pub manufacturer: String,
    pub description: String,
    pub install: String,
    pub ids: Vec<String>,
}

pub fn models(inf: &Inf, arch: &str) -> Vec<Model> {
    let mut out = Vec::new();
    for m in inf.section("Manufacturer").unwrap_or_default() {
        let Some(models) = m.fields.first() else { continue };
        let manufacturer = m.key.clone().unwrap_or_default();
        let decorations: Vec<&String> = m.fields.iter().skip(1).collect();
        let mut secs: Vec<String> = Vec::new();
        if let Some(d) = best_decoration(&decorations, arch) {
            secs.push(format!("{models}.{d}"));
        }
        if secs.is_empty() {
            secs.push(models.clone());
        }
        for sec in secs {
            for line in inf.section(&sec).unwrap_or_default() {
                let Some(install) = line.fields.first() else { continue };
                out.push(Model {
                    manufacturer: manufacturer.clone(),
                    description: line.key.clone().unwrap_or_default(),
                    install: install.trim().to_string(),
                    ids: line.fields.iter().skip(1).map(|s| s.trim().to_string()).collect(),
                });
            }
        }
    }
    out
}

/// The [Manufacturer] decoration SetupAPI picks for a Windows 11 workstation on `arch`:
/// `NT<arch>[.major[.minor[.productType[.suiteMask[.build]]]]]` entries that apply (version up to
/// 10.0, product type 1, build up to 26100), the most specific version winning.
fn best_decoration<'a>(decorations: &[&'a String], arch: &str) -> Option<&'a String> {
    let mut best: Option<(&String, (u32, u32, u32))> = None;
    for d in decorations {
        let parts: Vec<&str> = d.split('.').collect();
        if !parts[0].eq_ignore_ascii_case(&format!("nt{arch}")) {
            continue;
        }
        let n = |i: usize| -> Option<u32> {
            let t = parts.get(i)?.trim();
            if t.is_empty() {
                return None;
            }
            Some(match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                Some(h) => u32::from_str_radix(h, 16).ok()?,
                None => t.parse().ok()?,
            })
        };
        let (maj, min, pt, build) = (n(1).unwrap_or(0), n(2).unwrap_or(0), n(3), n(5).unwrap_or(0));
        if (maj, min) > (10, 0) || pt.is_some_and(|p| p != 1) || build > 26100 {
            continue;
        }
        let key = (maj, min, build);
        if best.is_none_or(|(_, k)| key > k) {
            best = Some((d, key));
        }
    }
    best.map(|(d, _)| d)
}

/// Generator context.
pub struct Gen<'a> {
    pub inf_name: String,
    pub inf: &'a Inf,
    pub load: &'a dyn Fn(&str) -> Option<std::rc::Rc<Inf>>,
    pub arch: &'a str,
    /// the package's legacy-installer flags (version blob bytes 40..48) are set: every
    /// configuration gets ConfigFlags 0x400
    pub legacy: bool,
}

/// Registry value of an AddReg line as drvstore stores it in the database: REG type with the
/// AddReg modifier flags in the high word (NOCLOBBER 0x2 -> 0x20000, APPEND 0x8 -> 0x40000).
fn db_value(line: &InfLine, strings: &HashMap<String, String>) -> Option<(String, String, RegData)> {
    let f = |i: usize| line.fields.get(i).map(|x| subst(x, strings)).unwrap_or_default();
    let sub = f(1).split('\\').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("\\");
    let name = f(2);
    let flags = num(&f(3));
    let rest: Vec<String> = (4..line.fields.len()).map(f).collect();
    let bytes = || -> Vec<u8> { rest.iter().filter_map(|b| u8::from_str_radix(b.trim().trim_start_matches("0x"), 16).ok()).collect() };
    let mut hi = 0u32;
    if flags & 0x2 != 0 {
        hi |= 0x2;
    }
    if flags & 0x8 != 0 {
        hi |= 0x4;
    }
    if flags & 0x10 != 0 {
        hi |= 0x10;
    }
    if flags & 0x4 != 0 {
        hi |= 0x20;
    }
    let ty = flags & 0xFFFF_0001;
    let (kind, data) = match ty {
        _ if flags & 0x14 != 0 => (0, Vec::new()),
        0 => (1, sz(rest.first().map(String::as_str).unwrap_or(""))),
        0x2_0000 => (2, sz(rest.first().map(String::as_str).unwrap_or(""))),
        0x1_0000 => {
            let mut d: Vec<u8> = Vec::new();
            for x in &rest {
                d.extend(sz(x));
            }
            d.extend([0, 0]);
            (7, d)
        }
        0x1_0001 => {
            if rest.len() >= 4 {
                (4, bytes())
            } else {
                (4, num(rest.first().map(String::as_str).unwrap_or("0")).to_le_bytes().to_vec())
            }
        }
        1 => (3, bytes()),
        0x2_0001 => (0, bytes()),
        t if t & 1 != 0 => (t >> 16, bytes()),
        _ => return None,
    };
    Some((sub, name, RegData { kind: kind | (hi << 16), data }))
}

const DEV: &str = "{a45c254e-df1c-4efd-8020-67d146a850e0}";
const DRV: &str = "{a8b865dd-2e3d-4094-ad97-e593a70c75d6}";
const FLT: &str = "{a193307d-1245-46d3-be67-d8128670e09b}";
const PKG: &str = "{cf73bb51-3abf-44a2-85e0-9a3dc7a12132}";
const IFC: &str = "{026e516e-b814-414b-83cd-856d6fef4822}";

/// DEVPROP types
const P_U32: u32 = 0x07;
const P_BOOL: u32 = 0x11;
const P_STR: u32 = 0x12;
const P_SD: u32 = 0x13;
const P_IND: u32 = 0x19;
const P_LIST: u32 = 0x2012;

/// HKR value names of a device (.HW) key that PnP keeps as device properties.
fn hw_property(name: &str) -> Option<(&'static str, u32, u32)> {
    Some(match name.to_ascii_lowercase().as_str() {
        "friendlyname" => (DEV, 0x0E, P_IND),
        "security" => (DEV, 0x19, P_SD),
        "devicetype" => (DEV, 0x1B, P_U32),
        "exclusive" => (DEV, 0x1C, P_BOOL),
        "devicecharacteristics" => (DEV, 0x1D, P_U32),
        "uinumberdescformat" => (DEV, 0x1F, P_IND),
        "removalpolicy" => (DEV, 0x23, P_U32),
        "lowerfilterlevels" => (FLT, 0x03, P_LIST),
        "upperfilterlevels" => (FLT, 0x04, P_LIST),
        "lowerfilterdefaultlevel" => (FLT, 0x05, P_STR),
        "upperfilterdefaultlevel" => (FLT, 0x06, P_STR),
        _ => return None,
    })
}

/// HKR value names of a driver (software) key kept as driver properties.
fn driver_property(name: &str) -> Option<(&'static str, u32, u32)> {
    Some(match name.to_ascii_lowercase().as_str() {
        "enumproppages32" => (DRV, 0x0A, P_STR),
        "coinstallers32" => (DRV, 0x0B, P_LIST),
        "resourcepickertags" => (DRV, 0x0C, P_STR),
        "resourcepickerexceptions" => (DRV, 0x0D, P_STR),
        _ => return None,
    })
}

/// Named AddProperty properties.
fn named_property(name: &str) -> Option<(&'static str, u32, u32)> {
    Some(match name.to_ascii_lowercase().as_str() {
        "noconnectsound" => (DRV, 0x11, P_BOOL),
        "genericdriverinstalled" => (DRV, 0x12, P_BOOL),
        "devicemodel" => (PKG, 0x02, P_STR),
        "devicevendorwebsite" => (PKG, 0x03, P_STR),
        "devicedetaileddescription" => (PKG, 0x04, P_STR),
        "devicedocumentationlink" => (PKG, 0x05, P_STR),
        "deviceicon" => (PKG, 0x06, P_LIST),
        "devicebrandingicon" => (PKG, 0x07, P_LIST),
        _ => return None,
    })
}

/// FILETIME of an INF date `mm/dd/yyyy`.
fn inf_date(d: &str) -> Option<u64> {
    let mut it = d.trim().split('/');
    let (m, dd, y): (i64, i64, i64) = (it.next()?.trim().parse().ok()?, it.next()?.trim().parse().ok()?, it.next()?.trim().parse().ok()?);
    // days from 1601-01-01 (proleptic Gregorian)
    let days = |y: i64, m: i64, d: i64| -> i64 {
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146097 + doe - 719468
    };
    let n = days(y, m, dd) - days(1601, 1, 1);
    Some((n as u64) * 86_400 * 10_000_000)
}

fn inf_version(v: &str) -> u64 {
    let mut out = 0u64;
    for (i, p) in v.trim().split('.').take(4).enumerate() {
        out |= (p.trim().parse::<u64>().unwrap_or(0) & 0xffff) << (48 - 16 * i);
    }
    out
}

impl<'a> Gen<'a> {
    fn load_inf(&self, name: &str) -> Option<InfRef<'a>> {
        if name.eq_ignore_ascii_case(&self.inf_name) {
            return Some(InfRef::Borrowed(self.inf));
        }
        (self.load)(name).map(InfRef::Shared)
    }

    /// `(inf, section)` expansion of a section, with every Include= seen on the way (as written,
    /// first spelling wins).
    fn expand(&self, section: &str, includes: &mut Vec<String>) -> Vec<(String, InfRef<'a>, String)> {
        let mut out = Vec::new();
        if self.inf.section(section).is_none() {
            return out;
        }
        let loader = |n: &str| self.load_inf(n);
        let ddinstall = !section.contains('.') || !["hw", "services", "interfaces", "wdf", "filters", "events", "coinstallers"].iter().any(|x| section.to_ascii_lowercase().ends_with(&format!(".{x}")));
        for (i, (yn, ys)) in needed_sections(&self.inf_name, self.inf, section, &loader).into_iter().enumerate() {
            // a DDInstall section that needs a .HW (etc.) section does not apply it to the driver key
            if ddinstall && i > 0 && ["hw", "services", "interfaces", "wdf", "filters", "events", "coinstallers"].iter().any(|x| ys.to_ascii_lowercase().ends_with(&format!(".{x}"))) {
                continue;
            }
            let Some(y) = self.load_inf(&yn) else { continue };
            let own: Vec<String> = y.directive_values(&ys, "Include");
            for i in &own {
                if !includes.iter().any(|x| x.eq_ignore_ascii_case(i)) {
                    includes.push(i.clone());
                }
            }
            // appended INFs merge sections of the same name: their Include= count too
            for i in &own {
                if i.eq_ignore_ascii_case(&yn) {
                    continue;
                }
                if let Some(z) = self.load_inf(i) {
                    for j in z.directive_values(&ys, "Include") {
                        if !includes.iter().any(|x| x.eq_ignore_ascii_case(&j)) {
                            includes.push(j);
                        }
                    }
                }
            }
            out.push((yn, y, ys));
        }
        out
    }

    fn property(tree: &mut Tree, base: &str, guid: &str, pid: u32, ty: u32, data: Vec<u8>) {
        tree.set(&format!("{base}\\Properties\\{guid}\\{pid:04X}"), "", RegData { kind: 0xffff_0000 | ty, data });
    }

    /// A property value from an AddReg line's value fields.
    fn prop_data(ty: u32, yname: &str, line: &InfLine, strings: &HashMap<String, String>, value: &RegData) -> Option<Vec<u8>> {
        let raw = line.fields.get(4).map(|s| s.trim().to_string()).unwrap_or_default();
        Some(match ty {
            P_IND => {
                let text = subst(&raw, strings);
                if raw.len() > 2 && raw.starts_with('%') && raw.ends_with('%') && raw[1..raw.len() - 1].find('%').is_none() {
                    sz(&format!("@{},{};{}", yname.to_ascii_lowercase(), raw, text))
                } else {
                    sz(&text)
                }
            }
            P_SD => crate::tasks::plain_sd(&subst(&raw, strings).split_whitespace().collect::<String>()).ok()?,
            P_U32 => {
                let d = &value.data;
                if d.len() >= 4 { d[..4].to_vec() } else { return None }
            }
            P_BOOL => vec![if value.data.iter().any(|b| *b != 0) { 0xff } else { 0 }],
            P_STR | P_LIST => {
                if value.kind & 0xffff == 7 {
                    value.data.clone()
                } else if ty == P_LIST {
                    let mut d = value.data.clone();
                    d.extend([0, 0]);
                    d
                } else {
                    value.data.clone()
                }
            }
            _ => value.data.clone(),
        })
    }

    /// HKR AddReg of `secs` below `base` (device, driver, service or interface key); well-known
    /// names become properties of `pbase` (`None`: no property mapping).
    fn addreg(&self, tree: &mut Tree, secs: &[(String, InfRef<'a>, String)], base: &str, cfg_path: &str, kind: Kind) {
        for (_, y, s) in secs {
            let strings = y.strings();
            for dr in y.directive_values(s, "DelReg") {
                for line in y.section(&dr).unwrap_or_default() {
                    if !line.fields.first().is_some_and(|r| r.trim().eq_ignore_ascii_case("HKR")) {
                        continue;
                    }
                    let f = |i: usize| line.fields.get(i).map(|x| subst(x, strings)).unwrap_or_default();
                    let (sub, name) = (f(1).split('\\').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("\\"), f(2));
                    let path = if sub.is_empty() { base.to_string() } else { format!("{base}\\{sub}") };
                    if line.fields.len() < 3 {
                        // a deleted key: marker value 0x100000 on its parent
                        if let Some((parent, leaf)) = path.rsplit_once('\\')
                            && !sub.is_empty()
                        {
                            tree.set(parent, leaf, RegData { kind: 0x10_0000, data: Vec::new() });
                        }
                        continue;
                    }
                    tree.set(&path, &name, RegData { kind: 0x20_0000, data: Vec::new() });
                }
            }
        }
        for (yn, y, s) in secs {
            let strings = y.strings();
            for ar in y.directive_values(s, "AddReg") {
                for line in y.section(&ar).unwrap_or_default() {
                    if !line.fields.first().is_some_and(|r| r.trim().eq_ignore_ascii_case("HKR")) {
                        continue;
                    }
                    let Some((sub, name, data)) = db_value(line, strings) else { continue };
                    let sub = sub.trim_matches('\\').to_string();
                    if sub.is_empty() {
                        if kind == Kind::Hw && (name.eq_ignore_ascii_case("UpperFilters") || name.eq_ignore_ascii_case("LowerFilters")) {
                            tree.set(cfg_path, &name, RegData { kind: 7, data: data.data });
                            continue;
                        }
                        let prop = match kind {
                            Kind::Hw => hw_property(&name),
                            Kind::Driver => driver_property(&name),
                            Kind::Interface if name.eq_ignore_ascii_case("FriendlyName") => Some((IFC, 2, P_STR)),
                            _ => None,
                        };
                        if let Some((g, pid, ty)) = prop {
                            let pbase = if kind == Kind::Interface { base.trim_end_matches("\\Device").to_string() } else { cfg_path.to_string() };
                            if let Some(d) = Self::prop_data(ty, yn, line, strings, &data) {
                                Self::property(tree, &pbase, g, pid, ty, d);
                            }
                            continue;
                        }
                        if kind == Kind::Service && ["tag", "group", "bootflags"].contains(&name.to_ascii_lowercase().as_str()) {
                            continue;
                        }
                    }
                    // WDF settings of a service are not kept
                    if kind == Kind::Service && sub.eq_ignore_ascii_case("Parameters\\Wdf") {
                        continue;
                    }
                    let path = if sub.is_empty() { base.to_string() } else { format!("{base}\\{sub}") };
                    if line.fields.len() <= 2 {
                        // `HKR,<sub>` alone creates the key with an empty default value
                        tree.set(&path, "", RegData { kind: 1, data: sz("") });
                        continue;
                    }
                    if name.is_empty() && data.kind >> 16 & 0x10 != 0 {
                        tree.key(&path);
                        continue;
                    }
                    let mut data = data;
                    match tree.get(&path, &name) {
                        // a value the section deletes first is written plainly
                        Some(old) if old.kind == 0x20_0000 => data.kind &= 0xffff,
                        Some(old) if data.kind >> 16 & 0x4 != 0 && old.kind & 0xffff == 7 => {
                            let mut d = old.data.clone();
                            d.truncate(d.len().saturating_sub(2));
                            d.extend(&data.data);
                            data.data = d;
                        }
                        _ => {}
                    }
                    tree.set(&path, &name, data);
                }
            }
        }
    }

    fn add_properties(&self, tree: &mut Tree, secs: &[(String, InfRef<'a>, String)], base: &str) {
        for (_, y, s) in secs {
            let strings = y.strings();
            for ap in y.directive_values(s, "AddProperty") {
                for line in y.section(&ap).unwrap_or_default() {
                    if line.key.is_some() {
                        continue;
                    }
                    let f = |i: usize| line.fields.get(i).map(|v| subst(v, strings)).unwrap_or_default();
                    let first = f(0);
                    let (g, pid, ty) = if first.trim().starts_with('{') {
                        (first.trim().to_ascii_lowercase(), num(&f(1)), num(&f(2)))
                    } else if let Some((g, pid, ty)) = named_property(first.trim()) {
                        (g.to_string(), pid, ty)
                    } else {
                        continue;
                    };
                    let vals: Vec<String> = (4..line.fields.len().max(5)).map(f).collect();
                    let v0 = vals.first().cloned().unwrap_or_default();
                    let data = match ty {
                        P_U32 => num(&v0).to_le_bytes().to_vec(),
                        P_BOOL => vec![if num(&v0) != 0 { 0xff } else { 0 }],
                        P_STR | P_IND => sz(&v0),
                        P_LIST => {
                            let mut d: Vec<u8> = Vec::new();
                            for v in vals.iter().filter(|v| !v.is_empty()) {
                                d.extend(sz(v));
                            }
                            d.extend([0, 0]);
                            d
                        }
                        _ => continue,
                    };
                    Self::property(tree, base, &g, pid, ty, data);
                }
            }
        }
    }

    /// The `Configurations\<cfg>` tree of one install section (decorated name).
    pub fn configuration(&self, cfg: &str, ids: &[String], tree: &mut Tree) {
        let cp = format!("Configurations\\{cfg}");
        // a configuration with its own DriverVer only records that date and version
        if let Some(dv) = self.inf.directives(cfg, "DriverVer").next() {
            let strings = self.inf.strings();
            let f = |i: usize| dv.fields.get(i).map(|v| subst(v, strings)).unwrap_or_default();
            if let Some(ft) = inf_date(&f(0)) {
                tree.set(&cp, "DriverDate", RegData { kind: 3, data: ft.to_le_bytes().to_vec() });
            }
            if !f(1).trim().is_empty() {
                tree.set(&cp, "DriverVersion", RegData { kind: 3, data: inf_version(&f(1)).to_le_bytes().to_vec() });
            }
            return;
        }
        let mut includes: Vec<String> = Vec::new();
        let dd = self.expand(cfg, &mut includes);
        let hw = self.expand(&format!("{cfg}.HW"), &mut includes);
        let svc = self.expand(&format!("{cfg}.Services"), &mut includes);
        let ifs = self.expand(&format!("{cfg}.Interfaces"), &mut includes);
        let wdf = self.expand(&format!("{cfg}.Wdf"), &mut includes);
        let flt = self.expand(&format!("{cfg}.Filters"), &mut includes);
        tree.set(&cp, "ConfigFlags", RegData::dword(if self.legacy { 0x400 } else { 0 }));
        tree.set(&cp, "ConfigScope", RegData::dword(0xf7f));
        let strings = self.inf.strings();
        let excl: Vec<String> = self.inf.directives(cfg, "ExcludeId").flat_map(|l| l.fields.iter().map(|v| subst(v, strings).trim().to_string())).filter(|v| !v.is_empty()).collect();
        if !excl.is_empty() {
            tree.set(&cp, "ExcludeIds", multi(&excl));
        }
        if !includes.is_empty() {
            tree.set(&cp, "IncludedInfs", multi(&includes));
        }
        if dd.iter().any(|(_, y, s)| y.section(s).unwrap_or_default().iter().any(|l| l.key.is_none() && l.fields.first().is_some_and(|f| f.trim().eq_ignore_ascii_case("Reboot")))) {
            tree.set(&cp, "Reboot", RegData::dword(1));
        }
        // [ControlFlags] RequestAdditionalSoftware (ids or *) -> AdditionalSoftwareRequested
        let ras: Vec<String> = self.inf.directives("ControlFlags", "RequestAdditionalSoftware").flat_map(|l| l.fields.iter().map(|v| v.trim().to_string())).collect();
        if !ids.is_empty() && ras.iter().any(|r| r == "*" || ids.iter().any(|i| i.eq_ignore_ascii_case(r))) {
            Self::property(tree, &cp, DRV, 0x13, P_BOOL, vec![0xff]);
        }
        // services
        let mut service: Option<String> = None;
        // SPSVCINST_STARTSERVICE (0x800) marks user-mode services started after install
        let mut win32: Vec<String> = Vec::new();
        for (_, y, s) in &svc {
            let strings = y.strings();
            for l in y.directives(s, "AddService") {
                let name = l.fields.first().map(|v| subst(v, strings)).unwrap_or_default();
                let flags = l.fields.get(1).map(|v| num(&subst(v, strings))).unwrap_or(0);
                if flags & 0x2 != 0 && service.is_none() {
                    service = Some(name.clone());
                }
                if flags & 0x800 != 0 && !win32.iter().any(|w| w.eq_ignore_ascii_case(&name)) {
                    win32.push(name.clone());
                }
                if let Some(isec) = l.fields.get(2).filter(|v| !v.is_empty()) {
                    let sp = format!("{cp}\\Services\\{name}");
                    let secs = vec![(String::new(), y.clone(), isec.clone())];
                    self.addreg(tree, &secs, &sp, &cp, Kind::Service);
                }
            }
        }
        if let Some(sv) = &service {
            tree.set(&cp, "Service", RegData { kind: 1, data: sz(sv) });
        }
        if !win32.is_empty() {
            tree.set(&cp, "Win32Services", crate::update_apply::multi_sz_data(&win32));
        }
        self.addreg(tree, &hw, &format!("{cp}\\Device"), &cp, Kind::Hw);
        // DDInstall directives kept in the driver key: FeatureScore (display drivers default to
        // 0xFF) and the network adapter directives
        let dkey = format!("{cp}\\Driver");
        if self.inf.version_value("Class").is_some_and(|c| c.trim().eq_ignore_ascii_case("Display")) {
            let fs = self.inf.directives(cfg, "FeatureScore").next().and_then(|l| l.fields.first()).map(|v| {
                let v = subst(v, strings);
                let t = v.trim();
                u32::from_str_radix(t.trim_start_matches("0x").trim_start_matches("0X"), 16).unwrap_or(0xff)
            });
            tree.set(&dkey, "FeatureScore", RegData::dword(fs.unwrap_or(0xff)));
        }
        let net = self.inf.version_value("Class").is_some_and(|c| c.trim().to_ascii_lowercase().starts_with("net"));
        if net && let Some(v) = self.inf.directives(cfg, "BusType").next().and_then(|l| l.fields.first()) {
            tree.set(&dkey, "BusType", RegData { kind: 1, data: sz(subst(v, strings).trim()) });
        }
        for k in ["Characteristics", "*IfType", "*MediaType", "*PhysicalMediaType", "*IfConnectorPresent", "*ConnectionType", "*DirectionType", "*AccessType", "*HardwareLoopback", "NumberOfNetworkInterfaces"] {
            if !net {
                break;
            }
            if let Some(v) = self.inf.directives(cfg, k).next().and_then(|l| l.fields.first()) {
                tree.set(&dkey, k, RegData::dword(num(&subst(v, strings))));
            }
        }
        self.addreg(tree, &dd, &dkey, &cp, Kind::Driver);
        // AddProperty of the package's own sections (not of included INFs)
        let own = |v: &[(String, InfRef<'a>, String)]| -> Vec<(String, InfRef<'a>, String)> { v.iter().filter(|(n, _, _)| n.eq_ignore_ascii_case(&self.inf_name)).cloned().collect() };
        self.add_properties(tree, &own(&dd), &cp);
        self.add_properties(tree, &own(&hw), &cp);
        // interfaces: Interfaces\{guid}[#ref], HKR of their install section below \Device
        for (_, y, s) in &ifs {
            let strings = y.strings();
            for l in y.directives(s, "AddInterface") {
                let g = l.fields.first().map(|v| subst(v, strings).trim().to_ascii_lowercase()).unwrap_or_default();
                let r = l.fields.get(1).map(|v| subst(v, strings).trim().to_string()).unwrap_or_default();
                let ip = if r.is_empty() { format!("{cp}\\Interfaces\\{g}") } else { format!("{cp}\\Interfaces\\{g}#{r}") };
                tree.key(&ip);
                if let Some(isec) = l.fields.get(2).filter(|v| !v.trim().is_empty()) {
                    let secs = vec![(String::new(), y.clone(), isec.trim().to_string())];
                    self.addreg(tree, &secs, &format!("{ip}\\Device"), &cp, Kind::Interface);
                }
            }
        }
        // filters: AddFilter = name, flags, section (FilterLevel / FilterPosition)
        for (_, y, s) in &flt {
            let strings = y.strings();
            for l in y.directives(s, "AddFilter") {
                let name = l.fields.first().map(|v| subst(v, strings).trim().to_string()).unwrap_or_default();
                let Some(fsec) = l.fields.get(2).map(|v| v.trim().to_string()) else { continue };
                let lv = y.directives(&fsec, "FilterLevel").next().and_then(|x| x.fields.first()).map(|v| subst(v, strings).trim().to_string());
                let pos = y.directives(&fsec, "FilterPosition").next().and_then(|x| x.fields.first()).map(|v| subst(v, strings).trim().to_string());
                if let Some(level) = lv.or(pos.map(|p| format!("*{p}"))) {
                    tree.set(&format!("{cp}\\Filters\\{level}"), &name, RegData { kind: 0, data: Vec::new() });
                }
            }
        }
        // UMDF
        for (_, y, s) in &wdf {
            let strings = y.strings();
            let get = |k: &str| y.directives(s, k).next().and_then(|l| l.fields.first()).map(|v| subst(v, strings));
            let wp = format!("{cp}\\Device\\WUDF");
            if y.section(s).unwrap_or_default().iter().any(|l| l.key.as_deref().is_some_and(|k| k.to_ascii_lowercase().starts_with("umdf"))) {
                tree.set(&format!("{cp}\\Device"), "WUDF", RegData { kind: 0x10_0000, data: Vec::new() });
            }
            if get("UmdfServiceOrder").is_some() {
                let list: Vec<String> = y.directives(s, "UmdfServiceOrder").flat_map(|l| l.fields.iter().map(|v| subst(v, strings).trim().to_string())).collect();
                tree.set(&wp, "DriverList", multi(&list));
            }
            for (k, n, map) in [
                ("UmdfHostProcessSharing", "HostProcessSharingEnabled", &[("ProcessSharingDisabled", 0u32), ("ProcessSharingEnabled", 1)][..]),
                ("UmdfKernelModeClientPolicy", "KernelModeClientPolicy", &[("RejectKernelModeClients", 0), ("AllowKernelModeClients", 1)][..]),
                ("UmdfHostPriority", "HostPriority", &[("PriorityDefault", 0), ("PriorityLow", 1), ("PriorityHigh", 2)][..]),
                ("UmdfFileObjectPolicy", "FileObjectPolicy", &[("RejectNullAndUnknownFileObjects", 0), ("AllowNullAndUnknownFileObjects", 1)][..]),
                ("UmdfMethodNeitherAction", "MethodNeitherAction", &[("Reject", 0), ("Copy", 1)][..]),
                ("UmdfFsContextUsePolicy", "FsContextUsePolicy", &[("CanUseFsContext", 0), ("CanUseFsContext2", 1), ("CannotUseFsContexts", 2)][..]),
                ("UmdfImpersonationLevel", "ImpersonationLevel", &[("Anonymous", 0), ("Identification", 1), ("Impersonation", 2), ("Delegation", 3)][..]),
            ] {
                if let Some(v) = get(k)
                    && let Some((_, x)) = map.iter().find(|(m, _)| m.eq_ignore_ascii_case(v.trim()))
                {
                    tree.set(&wp, n, RegData::dword(*x));
                }
            }
        }
    }

    /// Every configuration of the INF in model order (first model naming an install section).
    pub fn tree(&self) -> Tree {
        let mut tree = Tree::default();
        let mut done: Vec<(String, Vec<String>)> = Vec::new();
        for m in models(self.inf, self.arch) {
            let Some(cfg) = ddinstall(self.inf, &m.install, self.arch) else { continue };
            let ids: Vec<String> = m.ids.into_iter().filter(|i| !i.is_empty()).collect();
            match done.iter_mut().find(|(d, _)| d.eq_ignore_ascii_case(&cfg)) {
                Some((_, x)) => x.extend(ids),
                None => done.push((cfg, ids)),
            }
        }
        for (cfg, ids) in &done {
            self.configuration(cfg, ids, &mut tree);
        }
        tree
    }
}

/// The package's device index: `Descriptors\<id>` entries, `DeviceIds\<id>` ranks and the
/// tokens its `Strings` key holds.
#[derive(Debug, Clone, Default)]
pub struct Index {
    /// (hardware/compatible id, configuration, description, manufacturer)
    pub descriptors: Vec<(String, String, String, String)>,
    /// (id, value data): 4 bytes [1 hardware id / 2 compatible id, feature score, compatible
    /// position, 0]; the class GUID with REG_NONE (empty data)
    pub device_ids: Vec<(String, Vec<u8>)>,
    /// lower-case string tokens of descriptions and manufacturers -> [Strings] text
    pub strings: Vec<(String, String)>,
}

impl Gen<'_> {
    pub fn index(&self) -> Index {
        let mut ix = Index::default();
        let strings = self.inf.strings();
        let single = |t: &str| t.len() > 2 && t.starts_with('%') && t.ends_with('%') && !t[1..t.len() - 1].contains('%');
        let tok = |t: &str| -> String {
            let t = t.trim();
            if single(t) { t.to_ascii_lowercase() } else { subst(t, strings) }
        };
        let add_string = |ix: &mut Index, t: &str| {
            let t = t.trim();
            if single(t) {
                let k = t[1..t.len() - 1].to_ascii_lowercase();
                if !ix.strings.iter().any(|(x, _)| *x == k) {
                    let v = strings.get(&k).cloned().unwrap_or_default();
                    ix.strings.push((k, v));
                }
            }
        };
        for m in models(self.inf, self.arch) {
            let Some(cfg) = ddinstall(self.inf, &m.install, self.arch) else { continue };
            let score = self
                .inf
                .directives(&cfg, "FeatureScore")
                .next()
                .and_then(|l| l.fields.first())
                .and_then(|v| u8::from_str_radix(subst(v, strings).trim().trim_start_matches("0x").trim_start_matches("0X"), 16).ok())
                .unwrap_or(0xff);
            if m.ids.iter().any(|i| !i.is_empty()) {
                add_string(&mut ix, &m.manufacturer);
                add_string(&mut ix, &m.description);
            }
            // an id listed by several model lines: the last one wins
            for (i, id) in m.ids.iter().enumerate() {
                if id.is_empty() {
                    continue;
                }
                let d = (id.clone(), cfg.clone(), tok(&m.description), tok(&m.manufacturer));
                match ix.descriptors.iter_mut().find(|(x, _, _, _)| x.eq_ignore_ascii_case(id)) {
                    Some(e) => *e = d,
                    None => ix.descriptors.push(d),
                }
                let rank = if i == 0 { vec![1, score, 0, 0] } else { vec![2, score, (i - 1) as u8, 0] };
                match ix.device_ids.iter_mut().find(|(x, _)| x.eq_ignore_ascii_case(id)) {
                    Some(e) => e.1 = rank,
                    None => ix.device_ids.push((id.clone(), rank)),
                }
            }
        }
        if let Some(g) = self.inf.version_value("ClassGuid") {
            ix.device_ids.push((subst(g, strings).trim().to_ascii_lowercase(), Vec::new()));
        }
        ix
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Hw,
    Driver,
    Service,
    Interface,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(inf_date("4/11/2006").unwrap().to_le_bytes(), [0x00, 0x40, 0x38, 0xe0, 0xfa, 0x5c, 0xc6, 0x01]);
        assert_eq!(inf_version("1.0.0.0").to_le_bytes(), [0, 0, 0, 0, 0, 0, 1, 0]);
    }
}
