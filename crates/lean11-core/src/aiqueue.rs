//! The servicing stack's advanced installer execution queue (wcp.dll `AiQueue`, docs/re/ai-queue.md).
//!
//! CSI derives one queue entry per (change, installer, phase): the changes in change-list order,
//! the installers in the order of the installer description table, the phases of the installer's
//! phase mask. `ApplyAdvancedInstallerOrdering` then sorts the queue with wcp's
//! `BUCL::Implementation::QuickSort` (the CRT qsort scheme, not stable, see [`bucl_qsort`]) and `ChangeListOrderingContext::Order`: phase ascending; inside a delta phase all
//! entries compare equal (their order is the qsort permutation of the initial order); otherwise by
//! the component's `GlobalInstallOrder.xml` value (negated for uninstall entries), then installer,
//! then architecture. A component the order file does not list gets a value from a counter in the
//! order of its first lookup (`Get128BitsOfUniqueness`).
//!
//! The order decides the Perflib counter ids (Counters installer), the order in which services join
//! svchost groups (SvcHost midground installer) and the `Autorecover MOFs` list (MOF installer).
//!
//! A session sorts twice, each time with a fresh counter: first the full queue of phases 3..63
//! (the midground installers, i.e. SvcHost, run from this one), then the offline phases 3..12
//! (the queue the offline installers, Counters and MOF among them, execute).

use std::collections::{BTreeMap, HashMap};

/// Installer description table indices (wcp.dll 26100, `GetInstallerDescriptions`).
pub const SVCHOST: u8 = 0;
pub const GROUP_TRUSTEE: u8 = 5;
pub const GROUP_TRUSTEE_ONLINE: u8 = 21;
pub const SET_IE_INSTALLED_DATE: u8 = 22;
pub const CONFIGURE_IE_OPTIONAL: u8 = 23;
pub const HTTP: u8 = 25;
pub const MSDTC: u8 = 26;
pub const COUNTERS: u8 = 34;
pub const SYSTEM_PROTECTION: u8 = 40;
pub const MOF: u8 = 41;
pub const FIREWALL_RULE: u8 = 42;
pub const SERVICE: u8 = 44;
pub const BFSVC: u8 = 45;
pub const SPP: u8 = 48;
pub const NETWORK_DRIVERS: u8 = 52;
pub const TASK_SCHEDULER: u8 = 53;
pub const EVENTS: u8 = 54;
pub const TIMEZONE_ONLINE: u8 = 63;
pub const TIMEZONE: u8 = 64;
pub const CLEANUP_CACHE: u8 = 67;
pub const APPX_REGISTRATION: u8 = 75;
pub const SECURE_BOOT: u8 = 76;
pub const FVE_UPDATE: u8 = 77;
pub const PER_USER_REGISTRY: u8 = 82;
pub const UPGRADE: u8 = 89;

/// The phases of the full queue (first sort) and of the offline queue (second sort).
pub const FULL: (u32, u32) = (3, 63);
pub const OFFLINE: (u32, u32) = (3, 12);

/// Installer description flags (docs/re/advanced-installers.tsv): (flags0, flags1, phase mask =
/// flags2 | flags3 << 32).
fn desc(installer: u8) -> (u32, u32, u64) {
    match installer {
        SVCHOST => (0x0, 0xe, 0x8),
        GROUP_TRUSTEE => (0xa, 0xe, 0x8),
        GROUP_TRUSTEE_ONLINE => (0x5001, 0xe, 0x8000_0000),
        SET_IE_INSTALLED_DATE | CONFIGURE_IE_OPTIONAL | HTTP | MSDTC | TIMEZONE => (0x4002, 0xe, 0x100_0500 | 0x40 << 32),
        COUNTERS => (0x4003, 0xe, 0x8000_0200),
        SERVICE => (0x5003, 0xe, 0x8000_0000),
        SYSTEM_PROTECTION => (0x1003, 0xc, 0x8000_0200),
        MOF => (0x7003, 0xe, 0x8000_0200),
        TASK_SCHEDULER => (0x7003, 0xe, 0x800 | 0x80 << 32),
        FIREWALL_RULE | APPX_REGISTRATION => (0x5003, 0xe, 0x8000_0200),
        BFSVC => (0x4003, 0xe, 0x8000_0000),
        SPP => (0xc003, 0xe, 0x8000_0200),
        NETWORK_DRIVERS => (0x3, 0xe, 0x8000_0200),
        EVENTS => (0x1003, 0xe, 0x8000_0200),
        TIMEZONE_ONLINE => (0x4002, 0xe, 0x100_0000 | 0x40 << 32),
        CLEANUP_CACHE => (0x4002, 0xa, 0x100_0100),
        SECURE_BOOT => (0x4002, 0xc, 0x400 | 0x100 << 32),
        FVE_UPDATE => (0x4002, 0xe, 0x400_0500 | 0x100 << 32),
        PER_USER_REGISTRY => (0x1203, 0xe, 0x8000_0200),
        UPGRADE => (0x5003, 0xe, 0x80 << 32),
        _ => (0, 0, 0),
    }
}

/// Installers with a differ: an entry only when the two manifests' sections differ.
fn has_differ(installer: u8) -> bool {
    matches!(installer, SVCHOST | COUNTERS | EVENTS | MOF | FIREWALL_RULE | TASK_SCHEDULER | GROUP_TRUSTEE_ONLINE)
}

const DELTA_PHASES: u64 = 0x80_8000_0a08;
/// Phases with install (`INST`) and uninstall (`UNINST`) entries.
const INST_PHASES: u64 = 0x1001_ffff_8000_1e08;
const UNINST_PHASES: u64 = 0x2000_0000_7fff_c140;

fn is_delta(phase: u32) -> bool {
    phase < 40 && (DELTA_PHASES >> phase) & 1 == 1
}

/// Entry type: 1 uninstall, 2 delta / both, 3 install.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Uninstall,
    Delta,
    Install,
}

/// The component identity attributes the order depends on.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ident {
    pub name: String,
    pub version: String,
    /// `amd64`, `wow64`, `x86`, `msil`, `arm64`, ... (lower case)
    pub arch: String,
    /// lower case, `neutral` when absent
    pub culture: String,
}

/// What a manifest offers the modelled installers: installer -> section signature.
#[derive(Clone, Debug, Default)]
pub struct Presence {
    pub ident: Option<Ident>,
    pub installers: BTreeMap<u8, String>,
}

/// One change of the session: the family's manifest before and after, and its change-list position.
#[derive(Clone, Debug)]
pub struct Change<T> {
    pub pos: usize,
    pub old: Option<Presence>,
    pub new: Option<Presence>,
    /// caller data (e.g. the component keys)
    pub tag: T,
}

/// A queue entry; `change` indexes the changes given to [`queue`].
#[derive(Clone, Debug)]
pub struct Entry {
    pub phase: u32,
    pub installer: u8,
    pub kind: Kind,
    pub change: usize,
}

/// `GlobalInstallOrder.xml`: component name (lower case) -> order value (first listing wins).
#[derive(Clone, Debug, Default)]
pub struct InstallOrder(HashMap<String, u64>);

impl InstallOrder {
    pub fn parse(xml: &str) -> anyhow::Result<Self> {
        let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
        let mut m = HashMap::new();
        for c in doc.descendants().filter(|d| d.is_element() && d.tag_name().name() == "component") {
            let (Some(name), Some(order)) = (c.attribute("name"), c.attribute("order")) else { continue };
            let n = name.split(',').next().unwrap_or("").trim().to_ascii_lowercase();
            let o = order.trim();
            let v = match o.strip_prefix("0x").or_else(|| o.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16),
                None => o.parse(),
            };
            if let Ok(v) = v {
                m.entry(n).or_insert(v);
            }
        }
        Ok(Self(m))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Order-preserving, whitespace-insensitive form of an element subtree (tag, attributes in document
/// order, trimmed text), the basis of the differs' section comparison.
fn canon(n: roxmltree::Node, s: &mut String) {
    s.push('<');
    s.push_str(n.tag_name().name());
    for a in n.attributes() {
        s.push(' ');
        s.push_str(a.name());
        s.push('=');
        s.push_str(a.value());
        s.push(';');
    }
    s.push('>');
    for c in n.children() {
        if c.is_element() {
            canon(c, s);
        } else if c.is_text() {
            let t = c.text().unwrap_or("").trim();
            if !t.is_empty() {
                s.push_str(t);
            }
        }
    }
    s.push_str("</>");
}

fn norm_arch(a: &str) -> String {
    let l = a.trim().to_ascii_lowercase();
    if l.contains("guest=x86") { "wow64".into() } else { l }
}

const HKCU_HANDLERS: [&str; 4] = ["regkey('HKCU\\", "regkey('HKEY_CURRENT_USER\\", "regtree('HKCU\\", "regtree('HKEY_CURRENT_USER\\"];

/// The modelled installers' presence tests (`Is*Present`, `DoesManifestContainAI`) and differ
/// sections of a component manifest.
pub fn presence(xml: &str) -> anyhow::Result<Presence> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let root = doc.root_element();
    let ident = root.children().find(|c| c.is_element() && c.tag_name().name() == "assemblyIdentity").map(|ai| {
        let attr = |n: &str| ai.attributes().find(|a| a.name().eq_ignore_ascii_case(n)).map(|a| a.value().to_string());
        Ident {
            name: attr("name").unwrap_or_default(),
            version: attr("version").unwrap_or_default(),
            arch: norm_arch(&attr("processorArchitecture").unwrap_or_default()),
            culture: attr("language").filter(|l| !l.is_empty()).unwrap_or_else(|| "neutral".into()).to_ascii_lowercase(),
        }
    });
    let mut by_tag: HashMap<&str, Vec<roxmltree::Node>> = HashMap::new();
    let mut hkcu_handler = false;
    for n in root.descendants().filter(|n| n.is_element()) {
        by_tag.entry(n.tag_name().name()).or_default().push(n);
        if !hkcu_handler && n.attributes().any(|a| a.name() == "handler" && HKCU_HANDLERS.iter().any(|p| a.value().starts_with(p))) {
            hkcu_handler = true;
        }
    }
    let mut p: BTreeMap<u8, String> = BTreeMap::new();
    for (i, tag) in [
        (SET_IE_INSTALLED_DATE, "SetIEInstalledDateAI"),
        (CONFIGURE_IE_OPTIONAL, "ConfigureIEOptionalComponentsAI"),
        (HTTP, "HTTPAI"),
        (MSDTC, "msdtc"),
        (SPP, "sppInstaller"),
        (NETWORK_DRIVERS, "networkComponents"),
        (TIMEZONE, "timezoneresourceAI"),
        (CLEANUP_CACHE, "cleanupCache"),
        (APPX_REGISTRATION, "appxRegistration"),
        (SECURE_BOOT, "SecureBoot"),
        (FVE_UPDATE, "fveUpdateAI"),
        (UPGRADE, "UpgradeAI"),
        (SERVICE, "serviceData"),
        (BFSVC, "bfsvc"),
        (TIMEZONE_ONLINE, "timezoneAI"),
    ] {
        if by_tag.contains_key(tag) {
            p.insert(i, String::new());
        }
    }
    let section = |tag: &str| -> Option<String> {
        let nodes = by_tag.get(tag)?;
        let mut s = String::new();
        for n in nodes {
            canon(*n, &mut s);
        }
        Some(s)
    };
    for (i, tag) in [(COUNTERS, "counters"), (EVENTS, "events"), (FIREWALL_RULE, "firewallRule"), (TASK_SCHEDULER, "Task")] {
        if let Some(s) = section(tag) {
            p.insert(i, s);
        }
    }
    // MofDiffer: the mof elements and the hash of the file of each mof's leaf name
    if let Some(mofs) = by_tag.get("mof") {
        let mut digests: HashMap<String, String> = HashMap::new();
        for f in root.children().filter(|c| c.is_element() && c.tag_name().name() == "file") {
            let d = f.descendants().find(|d| d.is_element() && d.tag_name().name() == "DigestValue").and_then(|d| d.text()).unwrap_or("");
            digests.insert(f.attribute("name").unwrap_or("").to_ascii_lowercase(), d.trim().to_string());
        }
        let mut s = String::new();
        for m in mofs {
            canon(*m, &mut s);
            let name = m.attribute("name").unwrap_or("");
            let leaf = name.rsplit(['\\', '/']).next().unwrap_or(name).to_ascii_lowercase();
            s.push('#');
            s.push_str(digests.get(&leaf).map_or("?", String::as_str));
        }
        p.insert(MOF, s);
    }
    // System Protection: a registry key with per-user virtualization settings
    let keys = by_tag.get("registryKey").map(Vec::as_slice).unwrap_or(&[]);
    if keys.iter().any(|k| k.attribute("perUserVirtualization").is_some()) {
        p.insert(SYSTEM_PROTECTION, String::new());
    }
    // Per-User Registry (IsHKCUPresent): an HKEY_CURRENT_USER key or an HKCU settings handler
    if hkcu_handler || keys.iter().any(|k| k.attribute("keyName").is_some_and(|n| n.starts_with("HKEY_CURRENT_USER"))) {
        p.insert(PER_USER_REGISTRY, String::new());
    }
    // midground: the SvcHost category instances; group trustees other than Group/Account
    let mut svchost: Option<String> = None;
    for cm in by_tag.get("categoryMembership").map(Vec::as_slice).unwrap_or(&[]) {
        let Some(id) = cm.children().find(|c| c.is_element() && c.tag_name().name() == "id") else { continue };
        if !id.attribute("typeName").is_some_and(|t| t.eq_ignore_ascii_case("SvcHost")) {
            continue;
        }
        let s = svchost.get_or_insert_with(String::new);
        for ci in cm.children().filter(|c| c.is_element() && c.tag_name().name() == "categoryInstance") {
            canon(ci, s);
        }
    }
    if let Some(s) = svchost {
        p.insert(SVCHOST, s);
    }
    if let Some(g) = by_tag.get("groupTrustee") {
        let ga = |g: &roxmltree::Node| matches!(g.attribute("type").unwrap_or(""), "Group" | "Account");
        if g.iter().any(|g| !ga(g)) {
            p.insert(GROUP_TRUSTEE, String::new());
        }
        // the online installer (with a differ over all group trustees) takes Group/Account ones
        if g.iter().any(ga) {
            let mut s = String::new();
            for n in g {
                canon(*n, &mut s);
            }
            p.insert(GROUP_TRUSTEE_ONLINE, s);
        }
    }
    Ok(Presence { ident, installers: p })
}

/// The entries of the changes (`AddChange`) in the phases `range` (inclusive), in initial queue order.
pub fn entries<T>(changes: &[Change<T>], range: (u32, u32)) -> Vec<Entry> {
    let mut order: Vec<usize> = (0..changes.len()).collect();
    order.sort_by_key(|&i| changes[i].pos);
    let mut out = Vec::new();
    for ci in order {
        let c = &changes[ci];
        let none = BTreeMap::new();
        let po = c.old.as_ref().map_or(&none, |p| &p.installers);
        let pn = c.new.as_ref().map_or(&none, |p| &p.installers);
        let mut installers: Vec<u8> = po.keys().chain(pn.keys()).copied().collect();
        installers.sort_unstable();
        installers.dedup();
        let (has_old, has_new) = (c.old.is_some(), c.new.is_some());
        for i in installers {
            let (f0, f1, mask) = desc(i);
            // (flags1: 8 changes with both manifests, 2 removals, 4 installs)
            let allowed = match (has_old, has_new) {
                (true, true) => f1 & 8 != 0,
                (true, false) => f1 & 2 != 0 && po.contains_key(&i),
                _ => f1 & 4 != 0 && pn.contains_key(&i),
            };
            if !allowed || has_differ(i) && po.get(&i).is_some_and(|o| pn.get(&i) == Some(o)) {
                continue;
            }
            for ph in range.0..=range.1.min(63) {
                if (mask >> ph) & 1 == 0 {
                    continue;
                }
                let delta = (DELTA_PHASES >> ph) & 1 == 1;
                let inst = ph < 61 && (INST_PHASES >> ph) & 1 == 1;
                let unin = delta || ph < 62 && (UNINST_PHASES >> ph) & 1 == 1;
                if !has_new && !unin || !has_old && !inst {
                    continue;
                }
                let kind = if delta {
                    Kind::Delta
                } else if has_old && has_new {
                    if f0 & 1 != 0 {
                        Kind::Delta
                    } else if inst {
                        if !pn.contains_key(&i) {
                            continue;
                        }
                        Kind::Install
                    } else if unin {
                        if !po.contains_key(&i) {
                            continue;
                        }
                        Kind::Uninstall
                    } else {
                        continue;
                    }
                } else if has_old {
                    Kind::Uninstall
                } else {
                    Kind::Install
                };
                out.push(Entry { phase: ph, installer: i, kind, change: ci });
            }
        }
    }
    // (initial order: change, installer, phase)
    out.sort_by_key(|e| (changes[e.change].pos, e.change, e.installer, e.phase));
    out
}

fn arch_order(arch: &str) -> u64 {
    match arch {
        "x86" => 3,
        "arm" => 7,
        "ia64" => 6,
        "msil" => 2,
        "amd64" => 5,
        "wow64" => 4,
        "arm64" => 8,
        _ => 1,
    }
}

/// The sorted queue of the phases `range` (`ApplyAdvancedInstallerOrdering`, fresh counter).
pub fn queue<T>(changes: &[Change<T>], order: &InstallOrder, range: (u32, u32)) -> Vec<Entry> {
    let mut q = entries(changes, range);
    let ident = |e: &Entry| -> Option<&Ident> {
        let c = &changes[e.change];
        c.new.as_ref().and_then(|p| p.ident.as_ref()).or_else(|| c.old.as_ref().and_then(|p| p.ident.as_ref()))
    };
    let mut counter: u64 = 0;
    let mut seen: HashMap<Ident, u64> = HashMap::new();
    let empty = Ident { name: String::new(), version: String::new(), arch: String::new(), culture: String::new() };
    let mut value = |id: &Ident| -> u64 {
        if let Some(v) = order.0.get(&id.name.to_ascii_lowercase()) {
            return *v;
        }
        let n = *seen.entry(id.clone()).or_insert_with(|| {
            counter += 1;
            counter
        });
        (arch_order(&id.arch) << 56) | (n + 0xffff_ffff)
    };
    let mut cmp = |x: &Entry, y: &Entry| -> i32 {
        if x.phase != y.phase {
            return if x.phase < y.phase { -1 } else { 1 };
        }
        if x.phase != 3 && is_delta(x.phase) {
            return 0;
        }
        let ix = ident(x).unwrap_or(&empty);
        let iy = ident(y).unwrap_or(&empty);
        let (a, b) = (value(ix), value(iy));
        let neg = x.kind == Kind::Uninstall;
        let sign = |r: i32| if neg { -r } else { r };
        let r = (a > b) as i32 - (a < b) as i32;
        if r != 0 {
            return sign(r);
        }
        let r = (x.installer > y.installer) as i32 - (x.installer < y.installer) as i32;
        if r != 0 {
            return sign(r);
        }
        let (a, b) = (arch_order(&ix.arch), arch_order(&iy.arch));
        (a > b) as i32 - (a < b) as i32
    };
    bucl_qsort(&mut q, &mut cmp);
    q
}

/// wcp's `BUCL::Implementation::QuickSort` (26100.10068 @18011a774): the MSVC CRT `qsort` scheme
/// (cutoff 8, median of three) except that `InternalShortSort` (@18026a48c) moves the LAST of equal
/// maxima to the end (`cmovge`) and the second `loguy` scan stops at `hi` (CRT: `hi + 1`).
pub fn bucl_qsort<T>(a: &mut [T], cmp: &mut dyn FnMut(&T, &T) -> i32) {
    let n = a.len();
    if n < 2 {
        return;
    }
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let (mut lo, mut hi) = (0usize, n - 1);
    loop {
        let size = hi - lo + 1;
        if size <= 8 {
            // short sort: move the maximum to the end
            let mut h = hi;
            while h > lo {
                let mut mx = lo;
                for p in lo + 1..=h {
                    if cmp(&a[p], &a[mx]) >= 0 {
                        mx = p;
                    }
                }
                a.swap(mx, h);
                h -= 1;
            }
        } else {
            let mut mid = lo + size / 2;
            if cmp(&a[lo], &a[mid]) > 0 {
                a.swap(lo, mid);
            }
            if cmp(&a[lo], &a[hi]) > 0 {
                a.swap(lo, hi);
            }
            if cmp(&a[mid], &a[hi]) > 0 {
                a.swap(mid, hi);
            }
            let (mut loguy, mut higuy) = (lo, hi);
            loop {
                if mid > loguy {
                    loop {
                        loguy += 1;
                        if !(loguy < mid && cmp(&a[loguy], &a[mid]) <= 0) {
                            break;
                        }
                    }
                }
                if mid <= loguy {
                    loop {
                        loguy += 1;
                        if !(cmp(&a[loguy], &a[mid]) <= 0 && loguy < hi) {
                            break;
                        }
                    }
                }
                loop {
                    higuy -= 1;
                    if !(higuy > mid && cmp(&a[higuy], &a[mid]) > 0) {
                        break;
                    }
                }
                if higuy < loguy {
                    break;
                }
                a.swap(loguy, higuy);
                if mid == higuy {
                    mid = loguy;
                }
            }
            higuy += 1;
            if mid < higuy {
                loop {
                    higuy -= 1;
                    if !(higuy > mid && cmp(&a[higuy], &a[mid]) == 0) {
                        break;
                    }
                }
            }
            if mid >= higuy {
                loop {
                    higuy -= 1;
                    if !(higuy > lo && cmp(&a[higuy], &a[mid]) == 0) {
                        break;
                    }
                }
            }
            // (signed like the CRT's pointer differences: loguy may end at hi + 1)
            if higuy as i128 - lo as i128 >= hi as i128 - loguy as i128 {
                if lo < higuy {
                    stack.push((lo, higuy));
                }
                if loguy < hi {
                    lo = loguy;
                    continue;
                }
            } else {
                if loguy < hi {
                    stack.push((loguy, hi));
                }
                if lo < higuy {
                    hi = higuy;
                    continue;
                }
            }
        }
        match stack.pop() {
            Some((l, h)) => {
                lo = l;
                hi = h;
            }
            None => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qsort_sorts() {
        let mut v: Vec<i32> = (0..200).map(|i| (i * 7919) % 211).collect();
        let mut w = v.clone();
        bucl_qsort(&mut v, &mut |a, b| (a > b) as i32 - (a < b) as i32);
        w.sort();
        assert_eq!(v, w);
    }

    #[test]
    fn qsort_equal_keeps_permutation_like_msvc() {
        // all equal: MSVC's partition still swaps (the delta phases depend on this)
        let mut v: Vec<u32> = (0..20).collect();
        bucl_qsort(&mut v, &mut |_, _| 0);
        let mut s = v.clone();
        s.sort();
        assert_eq!(s, (0..20).collect::<Vec<_>>());
    }

    const GUIDS: [(&str, u8); 25] = [
        ("9ca6102c-8b37-4b53-9acc-4e2ec0217057", SVCHOST),
        ("b0f775a2-22f7-4914-87d2-412aad46e86d", GROUP_TRUSTEE),
        ("118ca598-79a0-4297-953d-e82183960fd2", GROUP_TRUSTEE_ONLINE),
        ("0c76eaab-b68e-43c0-8168-dd395b8a0609", SET_IE_INSTALLED_DATE),
        ("2ba77cf7-0405-4a28-a575-45d69f1f283b", CONFIGURE_IE_OPTIONAL),
        ("86fee01a-954a-11df-bc0c-cea7dfd72085", HTTP),
        ("c4a6b9fc-9990-4962-8c43-5d647b0402a5", MSDTC),
        ("b1498a21-0405-4959-adaa-7e78686acfbe", COUNTERS),
        ("2efc9ba3-78d6-458c-ac19-0b5b6bdae296", SYSTEM_PROTECTION),
        ("9f4ec79f-3a97-4772-b635-2899468900a2", MOF),
        ("68ce8d69-26ae-4f9f-bea7-50613e7ab5c1", FIREWALL_RULE),
        ("51d504ad-4868-464c-a504-e6cc8a210a97", SERVICE),
        ("c5f0e9d7-e844-4507-89e4-701b5a747221", BFSVC),
        ("1b265fd2-721c-4e59-ad55-9d102a5d1d7f", SPP),
        ("a111f280-5923-47c0-9a68-d0bafb577901", NETWORK_DRIVERS),
        ("386b5911-b69e-4d2d-a3ab-796d2ec6af38", TASK_SCHEDULER),
        ("3bb9fd2b-351e-4b9c-b1fc-ed0758805998", EVENTS),
        ("679b2cd7-f92b-4bd6-8158-db4520fa70e3", TIMEZONE_ONLINE),
        ("7328702a-8d06-4940-8cd5-e33ddaffd52b", TIMEZONE),
        ("43e94a89-d1c6-4d5e-ba7f-d508fc03099b", CLEANUP_CACHE),
        ("f1aab1ba-6ee0-4d94-baeb-c9fd61f365cf", APPX_REGISTRATION),
        ("3a4bacaa-c2db-4cf6-8a6b-7d9dfd5155f1", SECURE_BOOT),
        ("084acfba-714f-4d8a-a69a-fe4e9c8ce62d", FVE_UPDATE),
        ("f60fff05-7c5c-48dd-a1d2-b75aa14ad9b4", PER_USER_REGISTRY),
        ("b059178f-5746-4547-aa0a-d0f4522a50dd", UPGRADE),
    ];

    /// The changes of a LEAN11_AIQ_DUMP directory (index.tsv: kind, key, change-list position).
    fn load_dump(dir: &str) -> Vec<Change<()>> {
        let mut fams: HashMap<(String, String, String), Change<()>> = HashMap::new();
        for l in std::fs::read_to_string(format!("{dir}/index.tsv")).unwrap().lines() {
            let f: Vec<&str> = l.split('\t').collect();
            let xml = std::fs::read_to_string(format!("{dir}/m/{}_{}.manifest", f[0], f[1])).unwrap();
            let p = presence(&xml).unwrap();
            let id = p.ident.clone().unwrap();
            let pos: usize = f[2].parse().unwrap();
            let c = fams.entry((id.name.to_ascii_lowercase(), id.arch, id.culture)).or_insert(Change { pos, old: None, new: None, tag: () });
            c.pos = c.pos.min(pos);
            if f[0] == "new" { c.new = Some(p) } else { c.old = Some(p) }
        }
        // (change-list order, then the family key: independent of the HashMap's iteration order)
        let mut v: Vec<_> = fams.into_iter().collect();
        v.sort_by(|a, b| (a.1.pos, &a.0).cmp(&(b.1.pos, &b.0)));
        v.into_iter().map(|(_, c)| c).collect()
    }

    fn entry_name(changes: &[Change<()>], e: &Entry) -> String {
        let c = &changes[e.change];
        c.new.as_ref().or(c.old.as_ref()).and_then(|p| p.ident.as_ref()).unwrap().name.to_ascii_lowercase()
    }

    /// DISM reference: LEAN11_AIQ_TEST=<dump dir>|<aib tsv>|<GlobalInstallOrder.xml>[;...] (dump =
    /// LEAN11_AIQ_DUMP of a lean run, aib = DISM's executed entries, scripts/re/regress/emu5.py)
    #[test]
    #[ignore]
    fn matches_dism_execution_order() {
        let spec = std::env::var("LEAN11_AIQ_TEST").expect("LEAN11_AIQ_TEST");
        let inst: HashMap<&str, u8> = GUIDS.into_iter().collect();
        for one in spec.split(';') {
            let mut it = one.split('|');
            let (dir, aib, gio) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
            let order = InstallOrder::parse(&std::fs::read_to_string(gio).unwrap()).unwrap();
            let changes = load_dump(dir);
            let q = queue(&changes, &order, OFFLINE);
            let (mut ok, mut n) = (0, 0);
            for l in std::fs::read_to_string(aib).unwrap().lines() {
                let f: Vec<&str> = l.split('\t').collect();
                let idx: usize = f[1].parse().unwrap();
                if idx == 0 {
                    continue;
                }
                n += 1;
                let comp = if f[6].is_empty() { f[5] } else { f[6] };
                let name = comp.split('|').next().unwrap().to_ascii_lowercase();
                let e = &q[idx];
                if e.phase.to_string() == f[0] && Some(&e.installer) == inst.get(f[4].to_ascii_lowercase().as_str()) && entry_name(&changes, e) == name {
                    ok += 1;
                }
            }
            eprintln!("{dir}: {} entries, {ok}/{n} at DISM's index", q.len());
            assert_eq!(ok, n, "{dir}");
        }
    }

    /// Frida trace reference (scripts/vm/aitrace): LEAN11_AIQ_TRACE=<dump dir>|<trace log>|<GlobalInstallOrder.xml>
    /// compares the full queue with the trace's first sorted queue (S1 lines).
    #[test]
    #[ignore]
    fn matches_traced_full_queue() {
        let spec = std::env::var("LEAN11_AIQ_TRACE").expect("LEAN11_AIQ_TRACE");
        let mut it = spec.split('|');
        let (dir, trace, gio) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
        let order = InstallOrder::parse(&std::fs::read_to_string(gio).unwrap()).unwrap();
        let changes = load_dump(dir);
        let q = queue(&changes, &order, FULL);
        let guid = |h: &str| -> String {
            // (bytes_le of the GUID)
            let b: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect();
            format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{}",
                b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9],
                b[10..].iter().map(|x| format!("{x:02x}")).collect::<String>()
            )
        };
        let inst: HashMap<&str, u8> = GUIDS.into_iter().collect();
        let text = std::fs::read(trace).unwrap();
        let mut want = Vec::new();
        for l in String::from_utf8_lossy(&text).lines() {
            let r: Vec<&str> = l.split('\t').collect();
            if r[0] != "S1" || r.len() <= 5 {
                continue;
            }
            let nm = |i: usize| r.get(i).and_then(|x| x.split('|').nth(1)).unwrap_or("").to_ascii_lowercase();
            let name = if nm(6).is_empty() { nm(7) } else { nm(6) };
            want.push((r[4].parse::<u32>().unwrap(), inst.get(guid(r[2]).as_str()).copied().unwrap_or(255), name, r[3].parse::<u8>().unwrap()));
        }
        let kind = |k: Kind| match k {
            Kind::Uninstall => 1u8,
            Kind::Delta => 2,
            Kind::Install => 3,
        };
        let got: Vec<_> = q.iter().map(|e| (e.phase, e.installer, entry_name(&changes, e), kind(e.kind))).collect();
        let bad: Vec<usize> = (0..want.len().max(got.len())).filter(|&i| want.get(i) != got.get(i)).collect();
        eprintln!("{dir}: {} entries, trace {}, {} differ, first {:?}", got.len(), want.len(), bad.len(), &bad[..bad.len().min(10)]);
        for &i in bad.iter().take(5) {
            eprintln!("  {i}: {:?} / {:?}", got.get(i), want.get(i));
        }
        assert!(bad.is_empty());
    }

    #[test]
    fn presence_tests() {
        let x = r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v3"><assemblyIdentity name="A" version="1.0.0.0" processorArchitecture="amd64" language="neutral"/>
            <registryKeys><registryKey keyName="HKEY_CURRENT_USER\Software\X" perUserVirtualization="Disable"/></registryKeys>
            <mof name="$(runtime.wbem)\a.mof"/>
            <file name="a.mof"><hash><DigestValue>abc</DigestValue></hash></file>
            <trustees><groupTrustee name="LocalService" type="VirtualAccount"/></trustees></assembly>"#;
        let p = presence(x).unwrap();
        assert!(p.installers.contains_key(&SYSTEM_PROTECTION));
        assert!(p.installers.contains_key(&PER_USER_REGISTRY));
        assert!(p.installers.contains_key(&GROUP_TRUSTEE));
        assert!(p.installers[&MOF].ends_with("#abc"));
        assert_eq!(p.ident.unwrap().arch, "amd64");
    }
}
