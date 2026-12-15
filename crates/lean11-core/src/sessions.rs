//! CBS session XML generator (port of reference/sessions/sessions_model.py).
//!
//! Pure: all inputs are parsed data, no file system access (except in the ignored test).
//! Output: the 4 new session files (+ `.back.xml`), `Sessions.xml` and `Sessions.back.xml`.
//! Rules: reference/sessions/SESSIONS.md (Round 1-3).

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, Result, bail};

const NS: &str = "urn:schemas-microsoft-com:asm.v3";
const FOD_PREFIX: &str = "Microsoft-Windows-FodMetadataServicing-Desktop-Metadata-Package~";
const ROLLUP_PREFIX: &str = "Package_for_RollupFix";
const CS_INSTALLED: u32 = 0x70;

// ------------------------------------------------------------------ public API types

/// Variable (DISM-run dependent) fields of one session.
#[derive(Debug, Clone, Default)]
pub struct SessionVars {
    /// Session id, e.g. `3056_18322250`.
    pub id: String,
    pub correlation_vector: String,
    pub uso_correlation_vector: String,
    /// `Queued` / `Started` / `Complete` attributes, format `2026/11/24/15:44:25`.
    pub queued: String,
    pub started: String,
    pub complete: String,
    /// Phase timestamp `Resolved="..."`.
    pub resolved: String,
    /// Phase timestamp `Staged="..."` (stage sessions) / `Installed="..."` (install sessions).
    pub finished: String,
}

/// Variable fields of the 4 sessions, in generation order.
#[derive(Debug, Clone, Default)]
pub struct SessionTimes {
    /// operationCovered=0: SSU stage.
    pub ssu_stage: SessionVars,
    /// operationCovered=1025: SSU install.
    pub ssu_install: SessionVars,
    /// operationCovered=65536: LCU stage.
    pub lcu_stage: SessionVars,
    /// operationCovered=33809: LCU install.
    pub lcu_install: SessionVars,
}

/// Everything the generator needs (all pre-parsed, no file system access).
#[derive(Debug, Clone, Default)]
pub struct SessionsInput {
    /// Raw `Sessions.xml` of the base image (must end with `\n</Sessions>`).
    pub base_sessions_xml: Vec<u8>,
    /// Old (image) package manifests: file stem (package id) -> .mum xml text.
    pub old_mums: Vec<(String, String)>,
    /// New package manifests: file stem -> xml text; the LCU root `update.mum` has the stem `update`.
    pub new_mums: Vec<(String, String)>,
    /// plan20/packages.txt rows (tab split; fields 0 = package, 1 = Installed/Staged/...).
    pub packages_rows: Vec<Vec<String>>,
    /// plan20/updates.txt rows (package, update, state).
    pub updates_rows: Vec<Vec<String>>,
    /// plan-ssu/updates.txt rows (package, update, state).
    pub ssu_updates_rows: Vec<Vec<String>>,
    /// Id of the `update` root (RollupFix package), e.g. `Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.10075.1.25`.
    pub rollup_id: String,
    /// SSU root package id, e.g. `Package_for_ServicingStack_10068~31bf3856ad364e35~amd64~~26100.10068.1.13`.
    pub ssu_id: String,
    /// SSU display name, e.g. `KB5132056`.
    pub ssu_kb: String,
    /// Registry `Packages\<id>` -> CurrentState (None = key without CurrentState value), in registry order.
    pub reg_states: Vec<(String, Option<u32>)>,
    /// Registry `Packages\<id>\Updates` values (update name -> dword).
    pub reg_updates: BTreeMap<String, BTreeMap<String, u32>>,
    /// Registry `Packages\<id>\Owners` values (owner -> dword).
    pub reg_owners: BTreeMap<String, BTreeMap<String, u32>>,
    /// Variable fields of the 4 sessions.
    pub times: SessionTimes,
    /// A combined session: the checkpoint's root package (id, display name) staged together with the
    /// cumulative update (DISM: KB5043080 targetState Staged options 524817 in both LCU sessions).
    pub checkpoint: Option<(String, String)>,
}

// ------------------------------------------------------------------ small parse helpers (callers + test)

/// Split tab-separated text into rows (empty trailing line ignored).
pub fn parse_tsv(text: &str) -> Vec<Vec<String>> {
    text.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .map(|l| l.split('\t').map(|s| s.to_string()).collect())
        .collect()
}

const REG_PKG_PREFIX: &str = "[\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages\\";

/// Packages -> CurrentState from a SOFTWARE hive `.reg` export (same quirks as exec_model.reg_states).
pub fn parse_reg_states(text: &str) -> Vec<(String, Option<u32>)> {
    let mut st: Vec<(String, Option<u32>)> = Vec::new();
    let mut idx: HashMap<String, usize> = HashMap::new();
    let mut put = |st: &mut Vec<(String, Option<u32>)>, k: &str, v: Option<u32>| match idx.get(k).copied() {
        Some(i) => st[i].1 = v,
        None => {
            idx.insert(k.to_string(), st.len());
            st.push((k.to_string(), v));
        }
    };
    let mut cur: Option<String> = None;
    for l in text.split('\n') {
        if let Some(rest) = l.strip_prefix(REG_PKG_PREFIX) {
            let rest = rest.trim();
            let n = rest.strip_suffix(']').unwrap_or(rest);
            if n.contains('\\') {
                cur = None;
            } else {
                put(&mut st, n, None);
                cur = Some(n.to_string());
            }
        } else if let Some(c) = &cur {
            if l.starts_with("\"CurrentState\"") {
                if let Some(v) = l.split(':').nth(1) {
                    if let Ok(x) = u32::from_str_radix(v.trim(), 16) {
                        put(&mut st, c, Some(x));
                    }
                }
            }
        }
    }
    st
}

/// (owners, updates) of the CBS Packages hive: `Packages\<id>\Owners` / `Packages\<id>\Updates` dword values.
pub fn parse_reg_extra(
    text: &str,
) -> (BTreeMap<String, BTreeMap<String, u32>>, BTreeMap<String, BTreeMap<String, u32>>) {
    let pre = "Component Based Servicing\\Packages\\";
    let mut ow: BTreeMap<String, BTreeMap<String, u32>> = BTreeMap::new();
    let mut upd: BTreeMap<String, BTreeMap<String, u32>> = BTreeMap::new();
    let mut cur: Option<String> = None;
    let mut owners = false;
    for l in text.split('\n') {
        if l.starts_with('[') {
            cur = None;
            if let Some(pos) = l.find(pre) {
                let t = l.trim();
                let t = t.get(..t.len().saturating_sub(1)).unwrap_or("");
                // `pre` occurs at the same place in the trimmed line (it starts with '[')
                let nm = t.get(pos + pre.len()..).unwrap_or("");
                if let Some(c) = nm.strip_suffix("\\Owners") {
                    cur = Some(c.to_string());
                    owners = true;
                } else if let Some(c) = nm.strip_suffix("\\Updates") {
                    cur = Some(c.to_string());
                    owners = false;
                    upd.insert(c.to_string(), BTreeMap::new());
                }
            }
        } else if let Some(c) = &cur {
            if l.starts_with('"') {
                if let Some((k, v)) = l.trim().split_once("=dword:") {
                    if let Ok(x) = u32::from_str_radix(v, 16) {
                        let k = k.trim_matches('"').to_string();
                        if owners {
                            ow.entry(c.clone()).or_default().insert(k, x);
                        } else {
                            upd.entry(c.clone()).or_default().insert(k, x);
                        }
                    }
                }
            }
        }
    }
    (ow, upd)
}

// ------------------------------------------------------------------ mum parsing

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Package,
    Component,
    Driver,
}

#[derive(Debug)]
struct Upd {
    name: String,
    kind: Option<Kind>,
    /// Child package ids (kind == Package).
    kids: Vec<String>,
    applicable: bool,
    selectable: bool,
    capability: bool,
}

#[derive(Debug, Default)]
struct PkgInfo {
    /// Child package ids of all `update` elements, in .mum order.
    children: Vec<String>,
    updates: Vec<Upd>,
    /// `identifier` attribute of the `package` element (KB / display name).
    identifier: Option<String>,
}

fn el_child<'a, 'b>(n: roxmltree::Node<'a, 'b>, name: &str) -> Option<roxmltree::Node<'a, 'b>> {
    n.children().find(|c| is_el(c, name))
}

fn is_el(c: &roxmltree::Node, name: &str) -> bool {
    c.is_element() && c.tag_name().name() == name && c.tag_name().namespace() == Some(NS)
}

/// Package id of an `assemblyIdentity` element (exec_model.idn).
fn idn(a: roxmltree::Node) -> String {
    let lang = match a.attribute("language") {
        None | Some("neutral") => "",
        Some(l) => l,
    };
    format!(
        "{}~31bf3856ad364e35~{}~{}~{}",
        a.attribute("name").unwrap_or(""),
        a.attribute("processorArchitecture").unwrap_or(""),
        lang,
        a.attribute("version").unwrap_or("")
    )
}

fn parse_mum(xml: &str) -> Result<PkgInfo> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let mut info = PkgInfo::default();
    let Some(pk) = el_child(doc.root_element(), "package") else {
        return Ok(info);
    };
    info.identifier = pk.attribute("identifier").map(|s| s.to_string());
    for u in pk.children().filter(|c| is_el(c, "update")) {
        let mut kids = Vec::new();
        let mut kind: Option<Kind> = None;
        for c in u.children().filter(|c| c.is_element()) {
            if c.tag_name().namespace() != Some(NS) {
                continue;
            }
            match c.tag_name().name() {
                "package" => {
                    if let Some(ai) = el_child(c, "assemblyIdentity") {
                        kids.push(idn(ai));
                    }
                    kind = Some(Kind::Package);
                }
                "component" if kind != Some(Kind::Package) => kind = Some(Kind::Component),
                "driver" if kind != Some(Kind::Package) => kind = Some(Kind::Driver),
                _ => {}
            }
        }
        info.children.extend(kids.iter().cloned());
        info.updates.push(Upd {
            name: u.attribute("name").unwrap_or("").to_string(),
            kind,
            kids,
            applicable: el_child(u, "applicable").is_some(),
            selectable: el_child(u, "selectable").is_some(),
            capability: el_child(u, "capability").is_some(),
        });
    }
    Ok(info)
}

/// A directory of mums in `sorted(os.listdir)` order (sorted by file name incl. `.mum`).
#[derive(Default)]
struct Mums {
    order: Vec<String>,
    map: HashMap<String, PkgInfo>,
}

impl Mums {
    fn load(list: &[(String, String)]) -> Result<Mums> {
        let mut idx: Vec<&(String, String)> = list.iter().collect();
        idx.sort_by(|a, b| format!("{}.mum", a.0).cmp(&format!("{}.mum", b.0)));
        let mut m = Mums::default();
        for (stem, xml) in idx {
            let info = parse_mum(xml).with_context(|| format!("parse mum {stem}"))?;
            m.order.push(stem.clone());
            m.map.insert(stem.clone(), info);
        }
        Ok(m)
    }
    fn has(&self, n: &str) -> bool {
        self.map.contains_key(n)
    }
}

/// exec_model.base(): (name, arch, culture) of a package id.
fn base(p: &str) -> (String, String, String) {
    let a: Vec<&str> = p.split('~').collect();
    let g = |i: usize| a.get(i).copied().unwrap_or("").to_string();
    (g(0), g(2), g(3))
}

fn last_ver(p: &str) -> i64 {
    p.rsplit('.').next().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0)
}

// ------------------------------------------------------------------ model

type Entry = (&'static str, String, String); // (action, package, update)

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Img,
    New,
}

struct Model {
    o: Mums,
    n: Mums,
    /// package -> CurrentState (key present, value maybe None), registry order.
    s_order: Vec<(String, Option<u32>)>,
    s: HashMap<String, Option<u32>>,
    ow: BTreeMap<String, BTreeMap<String, u32>>,
    upd: BTreeMap<String, BTreeMap<String, u32>>,
    /// plan20 (package, update) -> state
    pu: HashMap<(String, String), String>,
    /// plan20 package -> state
    pk: HashMap<String, String>,
    target: HashSet<String>,
    rollup_id: String,
}

impl Model {
    /// Mum of `n`; the new mum wins over the old one (M0 in the Python model).
    fn m0(&self, n: &str) -> Option<&PkgInfo> {
        self.n.map.get(n).or_else(|| self.o.map.get(n))
    }
    fn children0(&self, n: &str) -> &[String] {
        self.m0(n).map(|p| p.children.as_slice()).unwrap_or(&[])
    }
    fn uc(&self, d: Dir, n: &str) -> &[Upd] {
        let m = if d == Dir::New { &self.n } else { &self.o };
        m.map.get(n).map(|p| p.updates.as_slice()).unwrap_or(&[])
    }
    /// Name of a package in the session files (`update` -> RollupFix id).
    fn nm<'a>(&'a self, n: &'a str) -> &'a str {
        if n == "update" { &self.rollup_id } else { n }
    }
    fn in_s(&self, n: &str) -> bool {
        self.s.contains_key(n)
    }
    fn st(&self, n: &str) -> Option<u32> {
        self.s.get(n).copied().flatten()
    }
    fn is_inst(&self, n: &str) -> bool {
        self.st(n) == Some(CS_INSTALLED)
    }
    /// Package that this run has to stage/install.
    fn is_new(&self, c: &str) -> bool {
        self.n.has(c) && !self.in_s(c)
    }
    fn plan_state(&self, n: &str, u: &str) -> Option<&str> {
        self.pu.get(&(n.to_string(), u.to_string())).map(|s| s.as_str())
    }
    fn gt(&mut self, n: &str) {
        if self.target.contains(n) {
            return;
        }
        self.target.insert(n.to_string());
        let kids: Vec<String> = self.children0(n).to_vec();
        for c in kids {
            self.gt(&c);
        }
    }
}

// ------------------------------------------------------------------ session 3: LCU stage

fn resolve3(m: &Model) -> Vec<(String, String)> {
    fn dfs(m: &Model, n: &str, seen: &mut HashSet<String>, out: &mut Vec<(String, String)>) {
        if !seen.insert(n.to_string()) {
            return;
        }
        if m.m0(n).is_none() {
            return;
        }
        let planned = matches!(m.pk.get(m.nm(n)).map(|s| s.as_str()), Some("Installed") | Some("Staged") | Some("Superseded"));
        if m.n.has(n) && !m.in_s(n) && planned {
            for u in m.uc(Dir::New, n) {
                if u.kind.is_some() {
                    out.push((m.nm(n).to_string(), u.name.clone()));
                }
            }
        } else if !m.n.has(n) && m.st(n) == Some(CS_INSTALLED) {
            for u in m.uc(Dir::Img, n) {
                if u.kind == Some(Kind::Package) && u.kids.iter().any(|c| !m.in_s(c) && !m.n.has(c)) {
                    out.push((n.to_string(), u.name.clone()));
                }
            }
        }
        for c in m.children0(n) {
            dfs(m, c, seen, out);
        }
    }
    let mut out = Vec::new();
    dfs(m, "update", &mut HashSet::new(), &mut out);
    out
}

/// Stage = Resolve entries of packages that own >= 1 component/driver update (payload-bearing), same order.
fn stage3(m: &Model, res: &[(String, String)]) -> Vec<(String, String)> {
    let mut kind: HashMap<(String, String), Option<Kind>> = HashMap::new();
    for n in &m.n.order {
        for u in m.uc(Dir::New, n) {
            kind.insert((m.nm(n).to_string(), u.name.clone()), u.kind);
        }
    }
    for n in &m.o.order {
        for u in m.uc(Dir::Img, n) {
            kind.entry((n.clone(), u.name.clone())).or_insert(u.kind);
        }
    }
    let pay: HashSet<&String> = res
        .iter()
        .filter(|(p, u)| {
            matches!(kind.get(&(p.clone(), u.clone())), Some(Some(Kind::Component)) | Some(Some(Kind::Driver)))
        })
        .map(|(p, _)| p)
        .collect();
    res.iter().filter(|(p, _)| pay.contains(p)).cloned().collect()
}

// ------------------------------------------------------------------ session 4: LCU install (Resolve block)

struct R4<'a> {
    m: &'a Model,
    out: Vec<(String, String)>,
    nv: HashSet<String>,
    ov: HashSet<String>,
    deferred: Vec<String>,
    inst_by: HashMap<(String, String, String), Vec<String>>,
}

impl<'a> R4<'a> {
    fn preds(&self, n: &str, state: u32) -> Vec<String> {
        if !n.contains('~') {
            return Vec::new();
        }
        self.inst_by
            .get(&base(n))
            .map(|v| {
                v.iter().filter(|o| o.as_str() != n && self.m.st(o) == Some(state)).cloned().collect::<Vec<String>>()
            })
            .unwrap_or_default()
    }
    fn odfs(&mut self, n: &str) {
        let m = self.m;
        if self.ov.contains(n) || !m.o.has(n) {
            return;
        }
        self.ov.insert(n.to_string());
        for u in m.uc(Dir::Img, n) {
            if u.kind == Some(Kind::Package) && u.kids.first().is_some_and(|k| m.st(k).is_none()) {
                self.out.push((n.to_string(), u.name.clone()));
            }
        }
        for c in &m.o.map[n].children {
            self.odfs(c);
        }
    }
    fn ndfs(&mut self, n: &str) {
        let m = self.m;
        if !self.nv.insert(n.to_string()) {
            return;
        }
        if m.m0(n).is_none() {
            return;
        }
        if n != "update" {
            for o in self.preds(n, CS_INSTALLED) {
                self.odfs(&o);
            }
            let d = self.preds(n, 0x40);
            self.deferred.extend(d);
        }
        if m.n.has(n) && !m.in_s(n) {
            for u in m.uc(Dir::New, n) {
                if u.kind == Some(Kind::Package) && u.kids.first().is_some_and(|k| !m.is_new(k)) {
                    self.out.push((m.nm(n).to_string(), u.name.clone()));
                }
            }
        }
        for c in m.children0(n) {
            self.ndfs(c);
        }
    }
}

fn resolve4(m: &Model) -> Vec<(String, String)> {
    let mut inst_by: HashMap<(String, String, String), Vec<String>> = HashMap::new();
    for p in &m.o.order {
        if p.contains('~') {
            inst_by.entry(base(p)).or_default().push(p.clone());
        }
    }
    let mut r = R4 { m, out: Vec::new(), nv: HashSet::new(), ov: HashSet::new(), deferred: Vec::new(), inst_by };
    r.ndfs("update");
    for o in m.o.order.iter().filter(|p| p.starts_with(ROLLUP_PREFIX) && m.is_inst(p)) {
        r.odfs(o);
    }
    let def = std::mem::take(&mut r.deferred);
    for o in def {
        r.odfs(&o);
    }
    r.out
}

// ------------------------------------------------------------------ session 4: Unproject/Install block

impl Model {
    fn live_owners(&self, n: &str) -> usize {
        self.ow
            .get(n)
            .map(|m| m.iter().filter(|(o, v)| **v & 0xff == 0x70 && self.is_inst(o)).count())
            .unwrap_or(0)
    }

    fn enabled_before(&self, n: &str, u: &str) -> bool {
        let b = base(n);
        self.upd.iter().any(|(k, v)| v.get(u) == Some(&0xff) && base(k) == b)
    }

    fn pred_u(&self, n: &str, u: &Upd) -> bool {
        match u.kind {
            None => !u.applicable && !u.selectable && self.is_inst(n),
            Some(Kind::Component) | Some(Kind::Driver) => !u.applicable && !u.selectable,
            // package update: all children old-installed
            Some(Kind::Package) => u.kids.iter().all(|c| self.is_inst(c)),
        }
    }

    fn pred_i(&self, n: &str, u: &Upd, in_n: bool) -> bool {
        let installed_in_plan = self.plan_state(n, &u.name) == Some("Installed");
        let Some(k) = u.kind else {
            // child-less feature update
            if !self.in_s(n) {
                return installed_in_plan && self.enabled_before(n, &u.name);
            }
            return self.is_inst(n)
                && self.target.contains(n)
                && self.plan_state(n, &u.name).is_none_or(|s| s == "Installed")
                && !u.capability
                && self.live_owners(n) == 1;
        };
        if !self.in_s(n) {
            // new package: only plan-Installed updates
            return installed_in_plan;
        }
        // registry package: only package links of 0x70 packages
        if !self.is_inst(n) || k != Kind::Package {
            return false;
        }
        if in_n && !installed_in_plan {
            return false;
        }
        if !in_n && (u.applicable || u.selectable) {
            return false;
        }
        if u.kids.iter().any(|c| !self.is_inst(c)) {
            return true;
        }
        // child owned by another 0x70 package with value 0x40
        for c in &u.kids {
            if let Some(owners) = self.ow.get(c) {
                for (o, v) in owners {
                    if o != n && v & 0xff == 0x40 && self.is_inst(o) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

struct E4<'a> {
    m: &'a Model,
    inst_by: HashMap<(String, String, String), Vec<String>>,
    uv: HashSet<String>,
    iv: HashSet<String>,
    idone: HashSet<String>,
    out: Vec<(&'static str, String, String)>,
}

impl<'a> E4<'a> {
    fn olds_of(&self, n: &str) -> Vec<String> {
        let mut v: Vec<String> = self
            .inst_by
            .get(&base(n))
            .map(|v| v.iter().filter(|o| o.as_str() != n).cloned().collect::<Vec<String>>())
            .unwrap_or_default();
        v.sort_by_key(|p| -last_ver(p)); // stable, like Python sorted()
        v
    }
    fn uown(&mut self, n: &str) {
        let m = self.m;
        if !m.o.has(n) {
            return;
        }
        if m.is_inst(n) && m.target.contains(n) && !self.idone.contains(n) {
            self.iown(n);
        }
        if m.is_inst(n) && !m.target.contains(n) {
            for u in m.uc(Dir::Img, n) {
                if m.pred_u(n, u) {
                    self.out.push(("Unproject", n.to_string(), u.name.clone()));
                }
            }
        }
    }
    fn upass(&mut self, n: &str) {
        if !self.uv.insert(n.to_string()) {
            return;
        }
        let m = self.m;
        if !m.o.has(n) {
            return;
        }
        self.uown(n);
        for c in &m.o.map[n].children {
            self.upass(c);
        }
    }
    fn iown(&mut self, n: &str) {
        if !self.idone.insert(n.to_string()) {
            return;
        }
        let m = self.m;
        let d = if m.n.has(n) {
            Some(Dir::New)
        } else if m.o.has(n) {
            Some(Dir::Img)
        } else {
            None
        };
        if let Some(d) = d {
            for u in m.uc(d, n) {
                if m.pred_i(n, u, m.n.has(n)) {
                    self.out.push(("Install", n.to_string(), u.name.clone()));
                }
            }
        }
    }
    fn ipass(&mut self, n: &str) {
        if !self.iv.insert(n.to_string()) {
            return;
        }
        let m = self.m;
        if m.m0(n).is_none() {
            return;
        }
        self.iown(n);
        for c in m.children0(n) {
            self.ipass(c);
        }
    }
}

fn newdfs(m: &Model, n: &str, seen: &mut HashSet<String>, acc: &mut Vec<String>) {
    if !seen.insert(n.to_string()) {
        return;
    }
    acc.push(n.to_string());
    for c in m.children0(n) {
        newdfs(m, c, seen, acc);
    }
}

/// Unproject/Install block: per root R of update.mum (in .mum order): U(old root), I(new root), then U-pass over the
/// descendants (old DFS) and I-pass (new DFS).
fn exec4(m: &Model) -> Vec<(&'static str, String, String)> {
    let roots: Vec<String> = m.n.map.get("update").map(|p| p.children.clone()).unwrap_or_default();
    let mut inst_by: HashMap<(String, String, String), Vec<String>> = HashMap::new();
    for (p, s) in &m.s_order {
        if *s == Some(CS_INSTALLED) && p.contains('~') {
            inst_by.entry(base(p)).or_default().push(p.clone());
        }
    }
    let mut e = E4 {
        m,
        inst_by,
        uv: HashSet::new(),
        iv: HashSet::new(),
        idone: HashSet::new(),
        out: Vec::new(),
    };
    let mut nseen = HashSet::new();
    for r in &roots {
        let mut acc = Vec::new();
        newdfs(m, r, &mut nseen, &mut acc);
        let olds = if r.contains('~') { e.olds_of(r) } else { Vec::new() };
        for old in &olds {
            if !e.uv.contains(old) {
                e.uv.insert(old.clone());
                e.uown(old);
            }
        }
        let own_i = !e.iv.contains(r);
        if own_i {
            e.iv.insert(r.clone());
            e.iown(r);
        }
        for old in &olds {
            if let Some(p) = m.o.map.get(old) {
                for c in &p.children {
                    e.upass(c);
                }
            }
        }
        for n in &acc {
            if !n.contains('~') || n == r {
                continue;
            }
            for old in e.olds_of(n) {
                e.upass(&old);
            }
        }
        if own_i && m.m0(r).is_some() {
            for c in m.children0(r) {
                e.ipass(c);
            }
        } else {
            e.ipass(r);
        }
    }
    e.out
}

// ------------------------------------------------------------------ session assembly + XML writing

const OPCOV: [u32; 4] = [0, 1025, 65536, 33809];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    SsuStage = 0,
    SsuInstall = 1,
    LcuStage = 2,
    LcuInstall = 3,
}

const KEYS: [Key; 4] = [Key::SsuStage, Key::SsuInstall, Key::LcuStage, Key::LcuInstall];

fn build_sessions(inp: &SessionsInput, m: &Model) -> Vec<Vec<Entry>> {
    let mut top = Vec::new();
    let mut wrap = Vec::new();
    let mut shared = Vec::new();
    for r in &inp.ssu_updates_rows {
        if r.len() < 3 {
            continue;
        }
        let (p, u) = (r[0].clone(), r[1].clone());
        if p == inp.ssu_id {
            top.push((p.clone(), u.clone()));
        }
        if p.starts_with("Wrapper-") {
            wrap.push((p.clone(), u.clone()));
        }
        if p.starts_with("Shared-") {
            shared.push((p, u));
        }
    }
    let ent = |a: &'static str, v: &[(String, String)]| -> Vec<Entry> {
        v.iter().map(|(p, u)| (a, p.clone(), u.clone())).collect()
    };
    let all: Vec<(String, String)> = top.iter().chain(&wrap).chain(&shared).cloned().collect();

    let mut s1 = ent("Resolve", &all);
    s1.extend(ent("Stage", &shared));

    // session 2: the link Wrapper-2DCF -> Shared (child is new) and the Shared block were resolved in session 1
    let wn: HashSet<&str> = wrap.iter().map(|w| w.0.split('~').next().unwrap_or("")).collect();
    let top13: Vec<(String, String)> = top
        .iter()
        .filter(|x| !wn.contains(x.1.get(..x.1.len().saturating_sub("_amd64".len())).unwrap_or("")))
        .cloned()
        .collect();
    let mut s2 = ent("Resolve", &top13);
    s2.extend(ent("Install", &all));

    let r3 = resolve3(m);
    let mut s3 = ent("Resolve", &r3);
    s3.extend(ent("Stage", &stage3(m, &r3)));

    let r4 = resolve4(m);
    let mut s4 = ent("Resolve", &r4);
    for u in m.uc(Dir::New, "update") {
        s4.push(("Install", m.rollup_id.clone(), u.name.clone()));
    }
    s4.extend(exec4(m));
    vec![s1, s2, s3, s4]
}

/// (package id, display name, targetState, options) of the Tasks block.
fn tasks_for(inp: &SessionsInput, m: &Model, key: Key) -> Result<Vec<(String, String, &'static str, u32)>> {
    let lcu_kb = m
        .n
        .map
        .get("update")
        .and_then(|p| p.identifier.clone())
        .context("update.mum has no package identifier")?;
    let cp: Vec<(String, String, &'static str, u32)> =
        inp.checkpoint.iter().map(|(id, kb)| (id.clone(), kb.clone(), "Staged", 524817)).collect();
    Ok(match key {
        Key::SsuStage => vec![(inp.ssu_id.clone(), inp.ssu_kb.clone(), "Staged", 529)],
        Key::SsuInstall => vec![(inp.ssu_id.clone(), inp.ssu_kb.clone(), "Installed", 17)],
        Key::LcuStage => {
            let mut t = cp;
            t.push((inp.rollup_id.clone(), lcu_kb, "Staged", 529));
            t
        }
        Key::LcuInstall => {
            let mut t = cp;
            t.push((inp.rollup_id.clone(), lcu_kb, "Installed", 17));
            // (WinPE images such as boot.wim get no FodMetadataServicing package)
            if let Some(fod) = m.n.order.iter().find(|p| p.starts_with(FOD_PREFIX)) {
                let fod_name = m.n.map[fod].identifier.clone().context("FOD mum has no package identifier")?;
                t.push((fod.clone(), fod_name, "Installed", 1));
            }
            t
        }
    })
}

fn render(inp: &SessionsInput, m: &Model, key: Key, entries: &[Entry], v: &SessionVars, back: bool) -> Result<String> {
    let stage = matches!(key, Key::SsuStage | Key::LcuStage);
    let tgt = if stage { "Staged" } else { "Installed" };
    let mut o = String::new();
    o.push_str("<?xml version='1.0' encoding='utf-8'?>\n");
    o.push_str(&format!(
        "<Session version=\"8.0\" id=\"{}\" client=\"UpdateAgent\" options=\"0\" currentPhase=\"1\" \
         lastSuccessfulState=\"{}\" pendingFollower=\"false\" retry=\"false\" UUPOperation=\"1\" \
         operationCovered=\"{}\" correlationVector=\"{}\" usoCorrelationVector=\"{}\"",
        v.id,
        if back { tgt } else { "Complete" },
        OPCOV[key as usize],
        v.correlation_vector,
        v.uso_correlation_vector
    ));
    if !back {
        o.push_str(&format!(
            " Queued=\"{}\" Started=\"{}\" Complete=\"{}\" status=\"0x0\"",
            v.queued, v.started, v.complete
        ));
    }
    o.push_str(">\n    <Tasks>\n        <Phase seq=\"1\">\n");
    for (pid, name, ts, opt) in tasks_for(inp, m, key)? {
        o.push_str(&format!(
            "            <package id=\"{pid}\" name=\"{name}\" targetState=\"{ts}\" options=\"{opt}\"/>\n"
        ));
    }
    o.push_str("        </Phase>\n    </Tasks>\n    <Actions>\n        <Phase seq=\"1\" rebootRequired=\"false\"");
    if !back {
        o.push_str(&format!(" Resolved=\"{}\" {}=\"{}\"", v.resolved, tgt, v.finished));
    }
    o.push_str(">\n");
    for (a, p, u) in entries {
        o.push_str(&format!("            <{a} package=\"{p}\" update=\"{u}\"/>\n"));
    }
    o.push_str("        </Phase>\n    </Actions>\n</Session>\n");
    Ok(o)
}

/// Generate the files: for each of the 4 sessions `<id>.xml` and `<id>.back.xml`, then `Sessions.xml` and
/// `Sessions.back.xml` (base Sessions.xml with the 4 new sessions appended).
pub fn generate_sessions(inp: &SessionsInput) -> Result<Vec<(String, Vec<u8>)>> {
    let states: Vec<(String, Option<u32>)> = inp.reg_states.clone();
    let mut m = Model {
        o: Mums::load(&inp.old_mums)?,
        n: Mums::load(&inp.new_mums)?,
        s: states.iter().cloned().collect(),
        s_order: states,
        ow: inp.reg_owners.clone(),
        upd: inp.reg_updates.clone(),
        pu: inp
            .updates_rows
            .iter()
            .filter(|r| r.len() >= 3)
            .map(|r| ((r[0].clone(), r[1].clone()), r[2].clone()))
            .collect(),
        pk: inp.packages_rows.iter().filter(|r| r.len() >= 2).map(|r| (r[0].clone(), r[1].clone())).collect(),
        target: HashSet::new(),
        rollup_id: inp.rollup_id.clone(),
    };
    if !m.n.has("update") {
        bail!("new mums contain no `update` root");
    }
    m.gt("update");
    let ent = build_sessions(inp, &m);

    let vars = [
        &inp.times.ssu_stage,
        &inp.times.ssu_install,
        &inp.times.lcu_stage,
        &inp.times.lcu_install,
    ];
    let base = String::from_utf8_lossy(&inp.base_sessions_xml).into_owned();
    let mut sx = base
        .strip_suffix("\n</Sessions>")
        .map(|s| s.to_string())
        .context("base Sessions.xml does not end with `\\n</Sessions>`")?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for key in KEYS {
        let i = key as usize;
        let xml = render(inp, &m, key, &ent[i], vars[i], false)?;
        let back = render(inp, &m, key, &ent[i], vars[i], true)?;
        sx.push('\n');
        // drop the xml declaration line, keep the <Session> element without its trailing newline
        sx.push_str(xml.split_once('\n').map(|x| x.1).unwrap_or("").trim_end_matches('\n'));
        files.push((format!("{}.xml", vars[i].id), xml.into_bytes()));
        files.push((format!("{}.back.xml", vars[i].id), back.into_bytes()));
    }
    sx.push_str("\n</Sessions>");
    files.push(("Sessions.xml".to_string(), sx.clone().into_bytes()));
    files.push(("Sessions.back.xml".to_string(), sx.into_bytes()));
    Ok(files)
}

// ------------------------------------------------------------------ test against the verified reference

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn read_lossy(p: &Path) -> String {
        String::from_utf8_lossy(&std::fs::read(p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))).into_owned()
    }

    fn read_mums(dir: &Path) -> Vec<(String, String)> {
        let mut v = Vec::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.extension().and_then(|s| s.to_str()) == Some("mum") {
                let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
                v.push((stem, read_lossy(&p)));
            }
        }
        v
    }

    /// DISM-variable fields of the 4 sessions of a reference run (sessions_model.extract_params).
    fn extract_params(refdir: &Path) -> SessionTimes {
        let re_id = regex::Regex::new(r"^\d+_\d+\.xml$").unwrap();
        let re_ph = regex::Regex::new(
            r#"<Phase seq="1" rebootRequired="false" Resolved="([^"]*)" (?:Staged|Installed)="([^"]*)""#,
        )
        .unwrap();
        let mut names: Vec<String> = std::fs::read_dir(refdir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|f| re_id.is_match(f))
            .collect();
        names.sort();
        let mut by: HashMap<u32, SessionVars> = HashMap::new();
        for f in names {
            let t = read_lossy(&refdir.join(&f));
            let h = t.split('\n').nth(1).unwrap().to_string();
            let g = |a: &str| -> String {
                let re = regex::Regex::new(&format!(r#"\b{a}="([^"]*)""#)).unwrap();
                re.captures(&h).unwrap_or_else(|| panic!("attr {a} in {f}"))[1].to_string()
            };
            let ph = re_ph.captures(&t).unwrap();
            by.insert(
                g("operationCovered").parse().unwrap(),
                SessionVars {
                    id: g("id"),
                    correlation_vector: g("correlationVector"),
                    uso_correlation_vector: g("usoCorrelationVector"),
                    queued: g("Queued"),
                    started: g("Started"),
                    complete: g("Complete"),
                    resolved: ph[1].to_string(),
                    finished: ph[2].to_string(),
                },
            );
        }
        SessionTimes {
            ssu_stage: by.remove(&OPCOV[0]).unwrap(),
            ssu_install: by.remove(&OPCOV[1]).unwrap(),
            lcu_stage: by.remove(&OPCOV[2]).unwrap(),
            lcu_install: by.remove(&OPCOV[3]).unwrap(),
        }
    }

    #[test]
    #[ignore]
    fn sessions_match_reference() {
        let root = std::env::var("LEAN11_SESSIONS_REF").expect("set LEAN11_SESSIONS_REF");
        let root = Path::new(&root);
        let cbs = root.join("..").join("cbsorder");
        let reg = read_lossy(&cbs.join("base-SOFTWARE.reg"));
        let (reg_owners, reg_updates) = parse_reg_extra(&reg);
        let inp = SessionsInput {
            base_sessions_xml: std::fs::read(root.join("base/Sessions.xml")).unwrap(),
            old_mums: read_mums(&cbs.join("img-mum")),
            new_mums: read_mums(&cbs.join("mum")),
            packages_rows: parse_tsv(&read_lossy(&root.join("plan20/packages.txt"))),
            updates_rows: parse_tsv(&read_lossy(&root.join("plan20/updates.txt"))),
            ssu_updates_rows: parse_tsv(&read_lossy(&root.join("plan-ssu/updates.txt"))),
            rollup_id: "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.10075.1.25".into(),
            ssu_id: "Package_for_ServicingStack_10068~31bf3856ad364e35~amd64~~26100.10068.1.13".into(),
            ssu_kb: "KB5132056".into(),
            reg_states: parse_reg_states(&reg),
            reg_updates,
            reg_owners,
            times: extract_params(&root.join("ref")),
            checkpoint: None,
        };
        let files = generate_sessions(&inp).unwrap();
        assert_eq!(files.len(), 10);
        let mut bad = Vec::new();
        for (name, bytes) in &files {
            let want = std::fs::read(root.join("ref").join(name)).unwrap_or_else(|e| panic!("ref/{name}: {e}"));
            if &want != bytes {
                let (w, g) = (String::from_utf8_lossy(&want), String::from_utf8_lossy(bytes));
                let (wl, gl): (Vec<&str>, Vec<&str>) = (w.split('\n').collect(), g.split('\n').collect());
                let first = wl.iter().zip(&gl).position(|(a, b)| a != b);
                eprintln!(
                    "{name}: DIFF lines ref={} gen={} first diff at {:?}\n  ref: {:?}\n  gen: {:?}",
                    wl.len(),
                    gl.len(),
                    first,
                    first.map(|i| wl[i]),
                    first.map(|i| gl[i])
                );
                bad.push(name.clone());
            }
        }
        assert!(bad.is_empty(), "files differing from reference: {bad:?}");
    }
}
