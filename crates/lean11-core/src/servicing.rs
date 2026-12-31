//! Servicing an offline image with a cumulative update (#13): which packages and components of the
//! update apply to the image, and in which state. The rules are reconstructed from the update's
//! package manifests and checked against DISM (docs/re/updates.md, "Applicability").
//!
//! Model (LCU 26100.x):
//! - `update.mum` (`Package_for_RollupFix`) has a `<parent>` with the editions it applies to and one
//!   `<update>` per hidden wrapper package (`…-Wrapper`). A wrapper's own `<parent>` names the package
//!   it updates (e.g. `Microsoft-Windows-ProfessionalEdition` >= .1742); its `integrate="liberate"`
//!   child is the new version of that package.
//! - Package manifests list `<update>`s with child `<package>`s (new versions are in the update, others
//!   stay as installed) and `<component>`s. Those components are deployments: their manifests name the
//!   payload components through `<dependency><dependentAssembly dependencyType="install">`.

use crate::cbs::{self, Store, STATE_INSTALLED};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

// ---------------------------------------------------------------------------------------------
// identities

/// An `<assemblyIdentity>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Identity {
    pub name: String,
    pub version: String,
    pub arch: String,
    /// Empty for neutral.
    pub lang: String,
    pub token: String,
    pub version_scope: String,
    /// `type` (e.g. `dualModeDriver` for drivers); part of the key hash.
    pub kind: String,
}

fn neutral(lang: &str) -> bool {
    lang.is_empty() || lang == "*" || lang.eq_ignore_ascii_case("neutral")
}

type Family = (String, String, String);

impl Identity {
    pub fn from_node(n: roxmltree::Node) -> Option<Self> {
        let lang = n.attribute("language").unwrap_or("");
        Some(Identity {
            name: n.attribute("name")?.to_string(),
            version: n.attribute("version").unwrap_or("").to_string(),
            arch: n.attribute("processorArchitecture").unwrap_or("").to_string(),
            lang: if neutral(lang) { String::new() } else { lang.to_string() },
            token: n.attribute("publicKeyToken").unwrap_or("").to_string(),
            version_scope: n.attribute("versionScope").unwrap_or("").to_string(),
            kind: n.attribute("type").unwrap_or("").to_string(),
        })
    }

    /// The `<assemblyIdentity>` child of `n`.
    pub fn child_of(n: roxmltree::Node) -> Option<Self> {
        n.children().find(|c| c.has_tag_name("assemblyIdentity")).and_then(Self::from_node)
    }

    /// CBS package identity `name~token~arch~lang~version`.
    pub fn package_identity(&self) -> String {
        format!("{}~{}~{}~{}~{}", self.name, self.token, self.arch, self.lang, self.version)
    }

    /// Package family (name, arch, lang), lower case: the versions of one package.
    pub fn family(&self) -> Family {
        (self.name.to_ascii_lowercase(), self.arch.to_ascii_lowercase(), self.lang.to_ascii_lowercase())
    }

    /// The COMPONENTS `identity` value: `Name, Culture=…, [Type=…, ]Version=…, PublicKeyToken=…,
    /// ProcessorArchitecture=…[, versionScope=…]` (a neutral culture is written as `neutral`).
    pub fn identity_value(&self) -> String {
        let mut id = format!("{}, Culture={}", self.name, if self.lang.is_empty() { "neutral" } else { &self.lang });
        if !self.kind.is_empty() {
            id.push_str(&format!(", Type={}", self.kind));
        }
        id.push_str(&format!(", Version={}, PublicKeyToken={}, ProcessorArchitecture={}", self.version, self.token, self.arch));
        if !self.version_scope.is_empty() {
            let scope = if self.version_scope.eq_ignore_ascii_case("nonsxs") { "NonSxS" } else { &self.version_scope };
            id.push_str(&format!(", versionScope={scope}"));
        }
        id
    }

    /// Key of a deployment in `CanonicalData\Deployments` and in `c!` values:
    /// `shortname_token_version_hash` (no architecture or culture field, names longer than 24
    /// characters shortened to the first and last 11 joined by "..", the component key's hash).
    pub fn canonical_key(&self) -> Option<String> {
        let key = self.component_key()?;
        let hash = key.rsplit('_').next()?.to_string();
        let n: Vec<char> = self.name.to_ascii_lowercase().chars().filter(|c| !matches!(c, ' ' | '(' | ')')).collect();
        let short = if n.len() <= 24 {
            n.into_iter().collect::<String>()
        } else {
            format!("{}..{}", n[..11].iter().collect::<String>(), n[n.len() - 11..].iter().collect::<String>())
        };
        Some(format!("{short}_{}_{}_{hash}", self.token.to_ascii_lowercase(), self.version))
    }

    /// WinSxS key form `arch_shortname_token_version_lang_hash` (manifest and payload directory name).
    pub fn component_key(&self) -> Option<String> {
        let mut id = self.name.clone();
        if !self.lang.is_empty() {
            id.push_str(&format!(", Culture={}", self.lang));
        }
        // the driver type follows the name (and culture): dual_acpi.inf 10.0.26100.9818 -> fb52602dac7e39f7
        if !self.kind.is_empty() {
            id.push_str(&format!(", Type={}", self.kind));
        }
        id.push_str(&format!(", Version={}, PublicKeyToken={}, ProcessorArchitecture={}", self.version, self.token, self.arch));
        if !self.version_scope.is_empty() {
            id.push_str(&format!(", versionScope={}", self.version_scope));
        }
        let hash = cbs::identity_hash(&id, true)?;
        let lang = if self.lang.is_empty() { "none".to_string() } else { short_lang(&self.lang) };
        Some(format!(
            "{}_{}_{}_{}_{}_{hash:016x}",
            self.arch.to_ascii_lowercase(),
            short_name(&self.name),
            self.token.to_ascii_lowercase(),
            self.version,
            lang
        ))
    }
}

/// Key form of a component name: spaces and parentheses dropped, lower case, names longer than 40
/// characters shortened to the first and last 19 joined by ".." (checked on all 97083 LCU manifests).
fn short_name(name: &str) -> String {
    let n: Vec<char> = name.to_ascii_lowercase().chars().filter(|c| !matches!(c, ' ' | '(' | ')')).collect();
    if n.len() <= 40 {
        n.into_iter().collect()
    } else {
        format!("{}..{}", n[..19].iter().collect::<String>(), n[n.len() - 19..].iter().collect::<String>())
    }
}

/// Key form of a culture: lower case, longer than 8 characters shortened to the first and last 3 joined
/// by ".." (`qps-plocm` -> `qps..ocm`, `sr-latn-rs` -> `sr-..-rs`).
fn short_lang(lang: &str) -> String {
    let l: Vec<char> = lang.to_ascii_lowercase().chars().collect();
    if l.len() <= 8 {
        l.into_iter().collect()
    } else {
        format!("{}..{}", l[..3].iter().collect::<String>(), l[l.len() - 3..].iter().collect::<String>())
    }
}

pub fn version_parts(v: &str) -> [u32; 4] {
    let mut out = [0u32; 4];
    for (i, p) in v.split('.').take(4).enumerate() {
        out[i] = p.parse().unwrap_or(0);
    }
    out
}

fn family_of_identity(identity: &str) -> Option<Family> {
    let p = cbs::PackageId::parse(identity)?;
    Some((p.name.to_ascii_lowercase(), p.arch.to_ascii_lowercase(), p.lang.to_ascii_lowercase()))
}

// ---------------------------------------------------------------------------------------------
// package manifests

/// A `<parent>` condition.
#[derive(Debug, Clone, Default)]
pub struct Parent {
    pub ids: Vec<Identity>,
    pub disposition: String,
    pub integrate: String,
    /// `buildCompare`, `revisionCompare`, `serviceCompare`, `distributionCompare` (lower-case keys).
    pub compare: BTreeMap<String, String>,
    /// `<parent>` elements inside this one: further conditions on the image that must hold as well
    /// (Package_1_for_KB5137006: MOF-Client only under WinPE-NetFx-Package, i.e. not on a client)
    pub nested: Vec<Parent>,
}

#[derive(Debug, Clone, Default)]
pub struct PkgUpdate {
    pub name: String,
    pub selectable: bool,
    pub disposition: String,
    /// `<selectable><detectNone default="true"/>`: on unless the installed version says otherwise.
    pub default_on: bool,
    /// Child packages with their `integrate` attribute.
    pub packages: Vec<(Identity, String)>,
    pub components: Vec<Identity>,
    pub detect_parents: Vec<String>,
    pub detect_updates: Vec<String>,
    /// The same names per `<applicable>` element (parents, updates): several `<applicable>` are
    /// alternatives (the 26h2 EKB wrappers detect the 26300 OR the 26320 enablement), the names of
    /// one element must all be on.
    pub detect_groups: Vec<(Vec<String>, Vec<String>)>,
    /// `<applicable disposition=…>` (detect, staged, ...).
    pub applicable_disposition: String,
    /// `<applicable><updateComponent>`: the update elevates these components where they are installed.
    pub update_components: Vec<Identity>,
}

#[derive(Debug, Clone, Default)]
pub struct PkgMum {
    pub identity: Identity,
    pub release_type: String,
    /// `<package identifier=…>` (a detectUpdate parent may name it: Microsoft-Media-Foundation).
    pub identifier: String,
    pub parents: Vec<Parent>,
    pub updates: Vec<PkgUpdate>,
}

fn parse_parent(c: roxmltree::Node) -> Parent {
    let compare = c
        .attributes()
        .filter(|a| a.name().ends_with("Compare"))
        .map(|a| (a.name().to_ascii_lowercase(), a.value().to_string()))
        .collect();
    Parent {
        ids: c.children().filter(|d| d.has_tag_name("assemblyIdentity")).filter_map(Identity::from_node).collect(),
        disposition: c.attribute("disposition").unwrap_or("").to_string(),
        integrate: c.attribute("integrate").unwrap_or("").to_string(),
        compare,
        nested: c.children().filter(|d| d.has_tag_name("parent")).map(parse_parent).collect(),
    }
}

pub fn parse_pkg_mum(xml: &str) -> Result<PkgMum> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let asm = doc.root_element();
    let identity = Identity::child_of(asm).ok_or_else(|| anyhow!("package manifest without identity"))?;
    let pkg = asm.children().find(|c| c.has_tag_name("package")).ok_or_else(|| anyhow!("package manifest without <package>"))?;
    let mut mum = PkgMum {
        identity,
        release_type: pkg.attribute("releaseType").unwrap_or("").to_string(),
        identifier: pkg.attribute("identifier").unwrap_or("").to_string(),
        ..Default::default()
    };
    for c in pkg.children().filter(|c| c.is_element()) {
        match c.tag_name().name() {
            "parent" => mum.parents.push(parse_parent(c)),
            "update" => {
                let mut u = PkgUpdate { name: c.attribute("name").unwrap_or("").to_string(), ..Default::default() };
                for e in c.children().filter(|e| e.is_element()) {
                    match e.tag_name().name() {
                        "selectable" => {
                            u.selectable = true;
                            u.disposition = e.attribute("disposition").unwrap_or("").to_string();
                            u.default_on = e
                                .children()
                                .any(|d| d.has_tag_name("detectNone") && d.attribute("default").is_some_and(|v| v.eq_ignore_ascii_case("true")));
                        }
                        "applicable" => {
                            u.applicable_disposition = e.attribute("disposition").unwrap_or("").to_string();
                            let in_detect = |d: &roxmltree::Node| d.parent().is_some_and(|p| p.has_tag_name("detectUpdate"));
                            for uc in e.children().filter(|d| d.has_tag_name("updateComponent")) {
                                u.update_components.extend(Identity::child_of(uc));
                            }
                            let mut group = (Vec::new(), Vec::new());
                            for d in e.descendants().filter(in_detect) {
                                if let Some(n) = d.attribute("name") {
                                    if d.has_tag_name("parent") {
                                        u.detect_parents.push(n.to_string());
                                        group.0.push(n.to_string());
                                    } else if d.has_tag_name("update") {
                                        u.detect_updates.push(n.to_string());
                                        group.1.push(n.to_string());
                                    }
                                }
                            }
                            if !group.0.is_empty() || !group.1.is_empty() {
                                u.detect_groups.push(group);
                            }
                        }
                        "package" => {
                            if let Some(id) = Identity::child_of(e) {
                                u.packages.push((id, e.attribute("integrate").unwrap_or("").to_string()));
                            }
                        }
                        "component" | "driver" => u.components.extend(Identity::child_of(e)),
                        _ => {}
                    }
                }
                mum.updates.push(u);
            }
            _ => {}
        }
    }
    Ok(mum)
}

/// `<dependency><dependentAssembly dependencyType="install">` identities of a component manifest.
pub fn install_dependencies(xml: &str) -> Result<Vec<Identity>> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    Ok(doc
        .descendants()
        .filter(|d| d.has_tag_name("dependentAssembly") && d.attribute("dependencyType").is_some_and(|t| t.eq_ignore_ascii_case("install")))
        .filter_map(Identity::child_of)
        .collect())
}

// ---------------------------------------------------------------------------------------------
// update metadata

/// The update's metadata (`<identity>.mum`, `<key>.manifest`): the extracted metadata WIM of an LCU.
pub struct MetaDir {
    dir: PathBuf,
    /// lower-case file name -> file name
    names: HashMap<String, String>,
    /// the package manifests' (file name, size), from the listing
    mum_sizes: Vec<(String, u64)>,
    /// every package manifest parsed once, in parallel, on first use (lower-case identity; HL-313)
    mums: std::sync::OnceLock<HashMap<String, std::result::Result<PkgMum, String>>>,
}

impl MetaDir {
    pub fn open(dir: &Path) -> Result<Self> {
        let mut names = HashMap::new();
        let mut mum_sizes = Vec::new();
        for e in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            let l = n.to_ascii_lowercase();
            if l.ends_with(".mum") {
                // (from the listing: no file is opened on Windows)
                mum_sizes.push((n.clone(), e.metadata().map(|m| m.len()).unwrap_or(u64::MAX)));
            }
            names.insert(l, n);
        }
        Ok(MetaDir { dir: dir.to_path_buf(), names, mum_sizes, mums: std::sync::OnceLock::new() })
    }

    pub fn read(&self, name: &str) -> Option<Vec<u8>> {
        self.names.get(&name.to_ascii_lowercase()).and_then(|n| fs::read(self.dir.join(n)).ok())
    }

    pub fn has(&self, name: &str) -> bool {
        self.names.contains_key(&name.to_ascii_lowercase())
    }

    /// Identities of all package manifests in the update (file names without `.mum`).
    pub fn package_identities(&self) -> impl Iterator<Item = &str> {
        self.names.values().filter_map(|n| n.strip_suffix(".mum").or_else(|| n.strip_suffix(".MUM"))).filter(|n| !n.eq_ignore_ascii_case("update"))
    }

    pub fn mum(&self, package_identity: &str) -> Option<Result<PkgMum>> {
        let all = self.mums.get_or_init(|| {
            let texts = mum_texts(&self.dir, &self.mum_sizes);
            let files: Vec<(&String, &Arc<[u8]>)> = texts.iter().collect();
            let parsed = crate::prefetch::par_map(&files, |(n, raw)| {
                (n.strip_suffix(".mum").unwrap_or(n).to_string(), parse_pkg_mum(&String::from_utf8_lossy(raw)).map_err(|e| format!("{e:#}")))
            });
            parsed.into_iter().collect()
        });
        all.get(&package_identity.to_ascii_lowercase()).map(|r| r.clone().map_err(|e| anyhow!(e)))
    }
}

/// Raw package manifests of a metadata folder: lower-case file name -> bytes.
pub type MumTexts = Arc<HashMap<String, Arc<[u8]>>>;
/// The last read of each metadata folder: (fingerprint of its .mum names and sizes, texts).
type MumSlot = Arc<std::sync::OnceLock<MumTexts>>;
static MUM_TEXTS: std::sync::Mutex<Option<HashMap<PathBuf, (u64, MumSlot)>>> = std::sync::Mutex::new(None);

/// Forget the kept package manifests (after the update stage: the compressor threads are counted from
/// the memory left). Texts still in use stay alive until their last user drops them.
pub fn drop_mum_texts() {
    MUM_TEXTS.lock().unwrap_or_else(|e| e.into_inner()).take();
}

/// The package manifests (.mum) of the metadata folder `dir`, given as (file name, size) from its
/// listing: read once on many threads and kept while the folder's .mum names and sizes stay the
/// same (HL-313: the plans and payloads of every image read the same ~120 MB of a cumulative
/// update's .mum again; on NTFS with a cold cache each read took 40-50 s). A file that cannot be
/// read is left out.
pub fn mum_texts(dir: &Path, mums: &[(String, u64)]) -> MumTexts {
    use std::hash::{Hash, Hasher};
    let mut sorted: Vec<(String, u64)> = mums.iter().map(|(n, l)| (n.to_ascii_lowercase(), *l)).collect();
    sorted.sort();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    sorted.hash(&mut h);
    let fp = h.finish();
    let slot = {
        let mut g = MUM_TEXTS.lock().unwrap_or_else(|e| e.into_inner());
        let e = g.get_or_insert_with(HashMap::new).entry(dir.to_path_buf()).or_insert_with(|| (fp, MumSlot::default()));
        if e.0 != fp {
            // (one entry per folder: a folder written anew drops the old texts)
            *e = (fp, MumSlot::default());
        }
        e.1.clone()
    };
    // (images that ask at the same time wait for the first read instead of reading too)
    slot.get_or_init(|| {
        let t = std::time::Instant::now();
        let got = crate::prefetch::par_map_io(mums, |(n, _)| fs::read(dir.join(n)).ok().map(Arc::<[u8]>::from));
        let bytes: usize = got.iter().flatten().map(|b| b.len()).sum();
        log::debug!(target: "lean11_timing", "metadata: {} package manifests ({} MB) read in {:.1} s", mums.len(), bytes >> 20, t.elapsed().as_secs_f64());
        Arc::new(mums.iter().zip(got).filter_map(|((n, _), b)| b.map(|b| (n.to_ascii_lowercase(), b))).collect())
    })
    .clone()
}

// ---------------------------------------------------------------------------------------------
// planning

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Installed,
    Staged,
}

#[derive(Debug, Clone)]
pub struct PlannedPackage {
    pub identity: String,
    pub state: State,
    /// Installed version of the same package family that this one replaces.
    pub replaces: Option<String>,
    /// Why it applies (the including package/update or the parent that matched).
    pub reason: String,
    /// family and version parsed from `identity` once (parent matching scans every planned package)
    pub family: Option<Family>,
    pub version: [u32; 4],
}

impl PlannedPackage {
    pub fn new(identity: String, state: State, replaces: Option<String>, reason: String) -> Self {
        let family = family_of_identity(&identity);
        let version = version_parts(identity.rsplit('~').next().unwrap_or(""));
        PlannedPackage { identity, state, replaces, reason, family, version }
    }
}

#[derive(Debug, Default)]
pub struct Plan {
    pub packages: BTreeMap<String, PlannedPackage>,
    /// Deployment components (named by package updates) -> state.
    pub deployments: BTreeMap<String, State>,
    /// Payload components (install dependencies of the deployments) -> state.
    pub components: BTreeMap<String, State>,
    /// Package references not shipped in the update (stay as installed); identity -> installed?
    pub kept: BTreeMap<String, bool>,
    /// Packages of the update that were evaluated but do not apply, with the reason.
    pub skipped: BTreeMap<String, String>,
    /// Component references without a manifest in the update.
    pub missing_manifests: BTreeSet<String>,
    /// manifests of the plan read from the image (not in the update)
    pub image_manifests: BTreeSet<String>,
    /// Where a deployment or component came from (first reference): `package / update` or the deployment.
    pub via: HashMap<String, String>,
    /// State each `<update>` of a planned package asks for, keyed `identity\tupdate name` (as
    /// written): the low byte of the child's `Owners` value is this state, not the child's own.
    pub updates: BTreeMap<String, State>,
    /// Staged packages CBS targets Superseded (lower-case identities): the parent CBS finds first is
    /// superseded (24H2 KB5127690: Package_6 under Client-Desktop-Required-Package03110 26100.1,
    /// which the cumulative update superseded; "parent found: …, state: Superseded").
    pub superseded: BTreeSet<String>,
    /// Updates of image packages (installed, or followed into installed) an enable session turns on,
    /// `identity\tupdate name`: their deployments get the installed owner value (`i!`).
    pub turned_on: BTreeSet<String>,
}

struct ImagePackages {
    /// family -> (version, state, identity), sorted by version
    by_family: HashMap<Family, Vec<([u32; 4], u32, String)>>,
    states: HashMap<String, u32>,
    /// Languages with an installed package (lower case).
    languages: HashSet<String>,
}

impl ImagePackages {
    fn new(store: &Store) -> Self {
        let mut by_family: HashMap<Family, Vec<_>> = HashMap::new();
        let mut states = HashMap::new();
        let mut languages = HashSet::new();
        for p in store.packages.values() {
            if p.state >= STATE_INSTALLED && !p.id.lang.is_empty() {
                languages.insert(p.id.lang.to_ascii_lowercase());
            }
            let fam = (p.id.name.to_ascii_lowercase(), p.id.arch.to_ascii_lowercase(), p.id.lang.to_ascii_lowercase());
            by_family.entry(fam).or_default().push((version_parts(&p.id.version), p.state, p.identity.clone()));
            states.insert(p.identity.to_ascii_lowercase(), p.state);
        }
        for v in by_family.values_mut() {
            v.sort();
        }
        ImagePackages { by_family, states, languages }
    }

    /// Newest version of a family with its state.
    fn newest(&self, fam: &Family) -> Option<&([u32; 4], u32, String)> {
        self.by_family.get(fam).and_then(|v| v.last())
    }
}

fn compare_ok(op: &str, have: u32, want: u32) -> bool {
    match op.to_ascii_uppercase().as_str() {
        "EQ" => have == want,
        "GE" => have >= want,
        "GT" => have > want,
        "LE" => have <= want,
        "LT" => have < want,
        _ => true,
    }
}

/// An installed (or, for `disposition="staged"`, staged) package matching a parent condition,
/// from the image or from the packages planned so far.
fn parent_matches(img: &ImagePackages, planned: &BTreeMap<String, PlannedPackage>, p: &Parent) -> Option<String> {
    parent_matches_in(img, planned, p, p.disposition.eq_ignore_ascii_case("staged"))
}

/// The parents of a child package: an installed match keeps the child's state; a parent that is only
/// staged stages the child (DISM stages Containers-Client-Manager-Package under its staged parents).
fn eval_parents(img: &ImagePackages, planned: &BTreeMap<String, PlannedPackage>, parents: &[Parent], state: State) -> Option<(String, State)> {
    if let Some(h) = parents.iter().find_map(|p| parent_matches(img, planned, p)) {
        return Some((h, state));
    }
    if let Some(h) = parents.iter().find_map(|p| parent_matches_in(img, planned, p, true)) {
        return Some((h, State::Staged));
    }
    // disposition="staged" stages the child even without its parent (Container-Professional-Payload-
    // Wrapper-Package under the placeholder parent only-staged-to-winsxs-Package)
    parents.iter().find(|p| p.disposition.eq_ignore_ascii_case("staged")).map(|p| {
        (format!("staged disposition ({})", p.ids.first().map(|i| i.name.as_str()).unwrap_or("-")), State::Staged)
    })
}

fn parent_matches_in(img: &ImagePackages, planned: &BTreeMap<String, PlannedPackage>, p: &Parent, staged_ok: bool) -> Option<String> {
    // nested <parent> conditions must hold as well
    if !p.nested.iter().all(|n| parent_matches_in(img, planned, n, staged_ok).is_some()) {
        return None;
    }
    for id in &p.ids {
        let want = version_parts(&id.version);
        let fam = id.family();
        let from_img = img.by_family.get(&fam).into_iter().flatten().map(|(v, s, i)| (*v, *s, i.clone()));
        let from_plan = planned.values().filter(|pp| pp.family.as_ref() == Some(&fam)).map(|pp| {
            let v = pp.version;
            (v, if pp.state == State::Installed { STATE_INSTALLED } else { cbs::STATE_STAGED }, pp.identity.clone())
        });
        for (v, s, ident) in from_img.chain(from_plan) {
            if !(s >= STATE_INSTALLED || (staged_ok && s >= cbs::STATE_STAGED)) {
                continue;
            }
            // version fields: build = 3rd, revision = 4th; without compare attributes any version matches.
            // CBS logs revisionCompare ("RevisionComp: GE") but accepts a lower revision of the same build:
            // 24H2 DISM reference, 12186 detect/staged parents with a lower installed revision, all
            // "parent found" (e.g. Edge-WebView-FOD-Package 10.0.26100.1 for a wrapper wanting .1742)
            let ok = p.compare.iter().all(|(k, op)| match k.as_str() {
                "buildcompare" => compare_ok(op, v[2], want[2]),
                _ => true,
            });
            if ok {
                return Some(ident);
            }
        }
    }
    None
}

/// The state CBS intends for each update NAME (lower case): the minimum over every package that
/// declares an update of that name (all versions and languages CBS sees: the update's packages of
/// the image's languages and the image's own; reference/cbsorder/APPLICABILITY.md): a plain update
/// is installed, a selectable one follows `detectNone default` (image packages: whether it is on),
/// an update with `<detectUpdate><parent>` is installed only when all its parents are.
fn update_intents(store: &Store, meta: &MetaDir, img: &ImagePackages) -> (HashMap<String, State>, HashSet<String>) {
    enum Holder {
        Fixed(State),
        /// on when all names of one of the groups are on
        Detect(Vec<Vec<String>>),
    }
    let mut holders: HashMap<String, Vec<Holder>> = HashMap::new();
    let mut origin: HashMap<String, Vec<String>> = HashMap::new();
    // a selectable update keeps the state the image's version of it has (optional features as
    // DISM lists them: MediaPlayback is on without own content)
    let img_on = enabled_updates_by_lang(store, img);
    let feat_on: HashSet<String> = store.enabled_feature_names();
    for id in meta.package_identities() {
        let lang = cbs::PackageId::parse(id).map(|p| p.lang.to_ascii_lowercase()).unwrap_or_default();
        if !lang.is_empty() && !img.languages.contains(&lang) {
            continue;
        }
        let Some(Ok(m)) = meta.mum(id) else { continue };
        // a package is the holder of its identifier: on while its family is installed in the image
        if !m.identifier.is_empty() {
            let on = img.by_family.get(&m.identity.family()).is_some_and(|vs| vs.iter().any(|(_, st, _)| *st >= STATE_INSTALLED));
            holders.entry(m.identifier.to_ascii_lowercase()).or_default().push(Holder::Fixed(if on { State::Installed } else { State::Staged }));
            origin.entry(m.identifier.to_ascii_lowercase()).or_default().push(format!("meta-id {id}"));
        }
        for u in &m.updates {
            let h = if !u.detect_parents.is_empty() || !u.detect_updates.is_empty() {
                Holder::Detect(u.detect_groups.iter().map(|(p, d)| p.iter().chain(d).cloned().collect()).collect())
            } else if u.selectable {
                // (or while one of its child packages is installed in the image, in any version)
                let child_on = u.packages.iter().any(|(c, _)| img.by_family.get(&c.family()).is_some_and(|vs| vs.iter().any(|(_, st, _)| *st >= STATE_INSTALLED)));
                let on = u.default_on || child_on || feat_on.contains(&u.name.to_ascii_lowercase()) || img_on.contains(&(lang.clone(), u.name.to_ascii_lowercase()));
                Holder::Fixed(if on { State::Installed } else { State::Staged })
            } else {
                Holder::Fixed(State::Installed)
            };
            origin.entry(u.name.to_ascii_lowercase()).or_default().push(format!("meta {id}"));
            holders.entry(u.name.to_ascii_lowercase()).or_default().push(h);
        }
    }
    for (ident, mum) in &store.mums {
        let st = img.states.get(&ident.to_ascii_lowercase()).copied().unwrap_or(0);
        // only installed image packages hold updates (an older staged or superseded version does not)
        if st < STATE_INSTALLED {
            continue;
        }
        let installed = st >= STATE_INSTALLED;
        for u in &mum.updates {
            // (<detectUpdate><update name=NetFx3/> too: Shared-WCF-Deployment of NetFx3-OC is on only
            // while NetFx3 is)
            let h = if !u.detect_groups.is_empty() {
                Holder::Detect(u.detect_groups.clone())
            } else if u.selectable {
                // on when its content (deployment owner pair or a child package) is installed
                let on = installed
                    && (feat_on.contains(&u.name.to_ascii_lowercase())
                        || store.pair_installed(&format!("{ident}.{}", u.name))
                        || u.packages.iter().any(|p| {
                            let fam = (p.name.to_ascii_lowercase(), p.arch.to_ascii_lowercase(), p.lang.to_ascii_lowercase());
                            img.by_family.get(&fam).is_some_and(|vs| vs.iter().any(|(_, st, _)| *st >= STATE_INSTALLED))
                        }));
                Holder::Fixed(if on { State::Installed } else { State::Staged })
            } else {
                Holder::Fixed(if installed { State::Installed } else { State::Staged })
            };
            origin.entry(u.name.to_ascii_lowercase()).or_default().push(format!("img {ident} {st:#x}"));
            holders.entry(u.name.to_ascii_lowercase()).or_default().push(h);
        }
    }
    for f in &feat_on {
        holders.entry(f.clone()).or_default().push(Holder::Fixed(State::Installed));
        origin.entry(f.clone()).or_default().push("feature on".into());
    }
    if let Ok(names) = std::env::var("LEAN11_DEBUG_HOLDERS") {
        for n in names.split(',') {
            let hs: Vec<String> = holders.get(&n.to_ascii_lowercase()).into_iter().flatten().map(|h| match h { Holder::Fixed(s) => format!("{s:?}"), Holder::Detect(g) => format!("detect{g:?}") }).collect();
            eprintln!("holders {n}: {hs:?} {:?}", origin.get(&n.to_ascii_lowercase()));
        }
    }
    // (State orders Installed before Staged, so the minimum CBS takes is our max)
    let mut val: HashMap<String, State> = HashMap::new();
    for _ in 0..8 {
        let mut next = HashMap::new();
        for (n, hs) in &holders {
            let v = hs
                .iter()
                .map(|h| match h {
                    Holder::Fixed(s) => *s,
                    Holder::Detect(groups) => {
                        // (an update detecting its own name: WorkFolders-Client-Content)
                        let on = groups.iter().any(|ps| ps.iter().filter(|p| !p.eq_ignore_ascii_case(n)).all(|p| val.get(&p.to_ascii_lowercase()) == Some(&State::Installed)));
                        if on { State::Installed } else { State::Staged }
                    }
                })
                .max()
                .unwrap_or(State::Staged);
            next.insert(n.clone(), v);
        }
        if next == val {
            break;
        }
        val = next;
    }
    (val, feat_on)
}

/// Intended state of a `<detectUpdate><parent name=…/>` ("Remote Parent" in CBS.log): the update of
/// that name over all packages, even when the declaring package has an update of the same name
/// (EnterpriseClientSync-Host-FOD de-DE: WorkFolders-Client-Content detects WorkFolders-Client-Content).
fn remote_intent(name: &str, intents: &HashMap<String, State>) -> State {
    intents.get(&name.to_ascii_lowercase()).copied().unwrap_or(State::Staged)
}

/// Intended state of the update `name` a `<detectUpdate><update>` of package `mum` names: an update
/// of the same package is evaluated locally (a selectable one follows `detectNone default` and the
/// package state, a plain one its own parents), any other name by [`update_intents`].
fn local_intent(mum: &PkgMum, name: &str, pkg_state: State, intents: &HashMap<String, State>, feat_on: &HashSet<String>, depth: u32) -> State {
    let Some(u) = mum.updates.iter().find(|u| u.name.eq_ignore_ascii_case(name)) else {
        return intents.get(&name.to_ascii_lowercase()).copied().unwrap_or(State::Staged);
    };
    if depth > 8 {
        return State::Staged;
    }
    if !u.detect_groups.is_empty() {
        let on = u.detect_groups.iter().any(|(ps, ds)| {
            ps.iter().all(|p| remote_intent(p, intents) == State::Installed)
                && ds.iter().all(|d| local_intent(mum, d, pkg_state, intents, feat_on, depth + 1) == State::Installed)
        });
        return if on { pkg_state } else { State::Staged };
    }
    if u.selectable && !u.default_on && !feat_on.contains(&u.name.to_ascii_lowercase()) {
        return State::Staged;
    }
    pkg_state
}

/// The updates that are on in the image: updates of installed packages that are not selectable,
/// or whose content (deployment owner pair or child package) is installed; keyed by the language
/// of the package that declares the update (neutral = ""), names lower case.
fn enabled_updates_by_lang(store: &Store, img: &ImagePackages) -> HashSet<(String, String)> {
    let mut out = store.installed_update_names_by_lang();
    // an enabled optional feature without own content (SmbDirect: a capability only, no owner pair)
    let feat_on: HashSet<String> = store.enabled_feature_names();
    for (ident, mum) in &store.mums {
        if img.states.get(&ident.to_ascii_lowercase()).is_none_or(|s| *s < STATE_INSTALLED) {
            continue;
        }
        for u in &mum.updates {
            let on = !u.selectable
                || store.pair_installed(&format!("{ident}.{}", u.name))
                || feat_on.contains(&u.name.to_ascii_lowercase())
                || u.packages.iter().any(|p| {
                    let fam = (p.name.to_ascii_lowercase(), p.arch.to_ascii_lowercase(), p.lang.to_ascii_lowercase());
                    let v = version_parts(&p.version);
                    img.by_family.get(&fam).is_some_and(|vs| vs.iter().any(|(pv, st, _)| *pv == v && *st >= STATE_INSTALLED))
                });
            if on {
                let lang = cbs::PackageId::parse(ident).map(|p| p.lang.to_ascii_lowercase()).unwrap_or_default();
                out.insert((lang, u.name.to_ascii_lowercase()));
            }
        }
    }
    out
}

/// Whether an update's root package (`update.mum`) finds a matching parent in the image: a cumulative
/// update after a checkpoint needs that checkpoint installed first (its parents are the edition
/// packages at the checkpoint's build).
pub fn root_applies(store: &Store, update_mum: &str) -> Result<bool> {
    let img = ImagePackages::new(store);
    let root = parse_pkg_mum(update_mum)?;
    let none = BTreeMap::new();
    Ok(root.parents.is_empty() || root.parents.iter().any(|p| parent_matches(&img, &none, p).is_some()))
}

/// Plans the installation of an update whose metadata is `meta` (root manifest `update.mum`).
pub fn plan(store: &Store, meta: &MetaDir, manifest_base: &[u8]) -> Result<Plan> {
    plan_with(store, meta, manifest_base, &[])
}

/// `plan` with further root packages (identity, target state) planned in the same session after the
/// update's own root, their `.mum` in `meta` as well. DISM installs a cumulative update on an image
/// older than its checkpoint by staging the checkpoint (Package_for_RollupFix 26100.1742 targeted
/// Staged) and installing the cumulative update in one session; packages both plan keep the update's
/// state (it is planned first).
pub fn plan_with(store: &Store, meta: &MetaDir, manifest_base: &[u8], extra_roots: &[(String, State)]) -> Result<Plan> {
    // An installed package that the update only requests through updates it targets Staged loses
    // the installed owner it had: CBS targets it Superseded (the old owner's value) and unprojects
    // it, and a package that detects it as parent follows (25H2 10075: MonthlyBundles-26200-EKB-
    // Package 4768, named by the new EKB wrapper 6725 with <applicable disposition="staged">, and its
    // de-DE part). Such packages leave the image's package list and the plan is made again.
    // (each pass adds at least one image package or ends: the image's package set is finite)
    let mut suppress: HashSet<String> = HashSet::new();
    let mut deps = DepCache::default();
    loop {
        let (plan, more) = plan_inner(store, meta, manifest_base, extra_roots, &suppress, &mut deps)?;
        let mut new: Vec<String> = more.into_iter().filter(|k| !suppress.contains(k)).collect();
        if new.is_empty() {
            return Ok(plan);
        }
        new.sort();
        log::info!("packages only staged by the update, superseded: {new:?}");
        suppress.extend(new);
    }
}

/// A component's dependency keys and whether its manifest came from the image; None: no manifest.
type DepEntry = std::result::Result<Option<(Vec<String>, bool)>, String>;

/// Install dependencies per component key, shared by all planning passes (HL-313): the manifests
/// are read and decoded in parallel, wave by wave over the dependency closure.
#[derive(Default)]
struct DepCache {
    /// the image's WinSxS manifests (lower-case file name -> path), built on the first key the update
    /// does not carry
    image_index: Option<HashMap<String, PathBuf>>,
    /// key -> (dependency keys, manifest from the image), None: no manifest anywhere
    map: HashMap<String, DepEntry>,
}

impl DepCache {
    fn compute(meta: &MetaDir, base: &[u8], idx: Option<&HashMap<String, PathBuf>>, key: &str) -> DepEntry {
        let name = format!("{key}.manifest");
        let (raw, from_image) = match meta.read(&name) {
            Some(r) => (r, false),
            None => match idx.and_then(|m| m.get(&name.to_ascii_lowercase())) {
                Some(p) => (std::fs::read(p).map_err(|e| format!("reading {}: {e}", p.display()))?, true),
                None => return Ok(None),
            },
        };
        let xml = cbs::decode_manifest(base, &raw).map_err(|e| format!("{key}.manifest: {e:#}"))?;
        let deps = install_dependencies(&xml).map_err(|e| format!("{e:#}"))?;
        Ok(Some((deps.iter().filter_map(|d| d.component_key()).collect(), from_image)))
    }

    /// Indexes the image's WinSxS manifests (lower-case file name -> path).
    fn build_index(&mut self, store: &Store) -> Result<()> {
        let mut idx = HashMap::new();
        if let Some(d) = lean11_wim::resolve_ci(&store.root, "Windows/WinSxS/Manifests") {
            for e in std::fs::read_dir(&d).with_context(|| format!("reading {}", d.display()))? {
                let e = e?;
                idx.insert(e.file_name().to_string_lossy().to_ascii_lowercase(), e.path());
            }
        }
        self.image_index = Some(idx);
        Ok(())
    }

    /// Fills the cache for `keys` and everything they depend on.
    fn prefetch(&mut self, store: &Store, meta: &MetaDir, base: &[u8], keys: impl Iterator<Item = String>) -> Result<()> {
        let mut wave: Vec<String> = keys.filter(|k| !self.map.contains_key(k)).collect::<HashSet<_>>().into_iter().collect();
        while !wave.is_empty() {
            if self.image_index.is_none() && wave.iter().any(|k| !meta.has(&format!("{k}.manifest"))) {
                self.build_index(store)?;
            }
            let mut got = crate::prefetch::par_map(&wave, |k| Self::compute(meta, base, self.image_index.as_ref(), k));
            // (a manifest listed in the metadata but unreadable falls back to the image's, as
            // before: the index is built then and those keys are computed again)
            if self.image_index.is_none() && got.iter().any(|r| matches!(r, Ok(None))) {
                self.build_index(store)?;
                for (k, r) in wave.iter().zip(got.iter_mut()) {
                    if matches!(r, Ok(None)) {
                        *r = Self::compute(meta, base, self.image_index.as_ref(), k);
                    }
                }
            }
            let mut next: HashSet<String> = HashSet::new();
            for (k, e) in wave.into_iter().zip(got) {
                if let Ok(Some((ds, _))) = &e {
                    next.extend(ds.iter().filter(|d| !self.map.contains_key(*d)).cloned());
                }
                self.map.insert(k, e);
            }
            wave = next.into_iter().filter(|k| !self.map.contains_key(k)).collect();
        }
        Ok(())
    }
}

/// One planning pass; the image's packages in `suppress` (lower-case identities) count as gone.
/// Also returns further installed packages the update requests only as Staged.
fn plan_inner(store: &Store, meta: &MetaDir, manifest_base: &[u8], extra_roots: &[(String, State)], suppress: &HashSet<String>, deps: &mut DepCache) -> Result<(Plan, HashSet<String>)> {
    // (HL-313: where a planning pass's time goes)
    let t0 = std::time::Instant::now();
    let mut img = ImagePackages::new(store);
    if !suppress.is_empty() {
        img.states.retain(|k, _| !suppress.contains(k));
        for v in img.by_family.values_mut() {
            v.retain(|(_, _, i)| !suppress.contains(&i.to_ascii_lowercase()));
        }
    }
    // child package (lower case) -> the target states of the updates that request it
    let mut requests: HashMap<String, Vec<State>> = HashMap::new();
    // packages planned under a superseded parent
    let mut sup_parent: HashSet<String> = HashSet::new();
    let root_raw = meta.read("update.mum").ok_or_else(|| anyhow!("update has no update.mum"))?;
    let root = parse_pkg_mum(&String::from_utf8_lossy(&root_raw))?;
    let mut plan = Plan::default();
    // (whether the update applies is decided on the image as it is, not on the suppressed view)
    let img_full = if suppress.is_empty() { None } else { Some(ImagePackages::new(store)) };
    let matched: Vec<String> = root.parents.iter().filter_map(|p| parent_matches(img_full.as_ref().unwrap_or(&img), &plan.packages, p)).collect();
    if !root.parents.is_empty() && matched.is_empty() {
        bail!("{} does not apply to this image (no matching parent)", root.identity.package_identity());
    }
    // Satellites (language resources, WOW64 parts) are not named by any update: they point at their
    // package through <parent disposition="detect"> (any version) and follow its state.
    let mut satellites: HashMap<Family, Vec<PkgMum>> = HashMap::new();
    // versions per family in the metadata (a combined session carries the checkpoint's and the
    // cumulative update's)
    let mut meta_versions: HashMap<Family, BTreeSet<[u32; 4]>> = HashMap::new();
    for ident in meta.package_identities() {
        let lang = cbs::PackageId::parse(ident).map(|p| p.lang.to_ascii_lowercase()).unwrap_or_default();
        if !lang.is_empty() && !img.languages.contains(&lang) {
            continue;
        }
        let Some(Ok(m)) = meta.mum(ident) else { continue };
        meta_versions.entry(m.identity.family()).or_default().insert(version_parts(&m.identity.version));
        let detect: Vec<Family> = m
            .parents
            .iter()
            .filter(|p| p.disposition.eq_ignore_ascii_case("detect") && p.compare.is_empty())
            .flat_map(|p| p.ids.iter().map(Identity::family))
            .collect();
        for f in detect {
            satellites.entry(f).or_default().push(m.clone());
        }
    }
    let mut queue: VecDeque<(PkgMum, State, String)> = VecDeque::new();
    queue.push_back((root, State::Installed, format!("parent {}", matched.join(", "))));
    // further roots join once the update's own packages are planned
    let mut extra: VecDeque<(PkgMum, State, String)> = VecDeque::new();
    for (ident, state) in extra_roots {
        let m = meta.mum(ident).ok_or_else(|| anyhow!("{ident}.mum is not in the update metadata"))??;
        extra.push_back((m, *state, format!("session root ({state:?})")));
    }
    // planned state per package: a later request for Installed upgrades a package planned Staged
    // (Undocked-Hypervisor-WINHVR-Package de-DE 26100.8737: staged by HyperV-Hypervisor-Package de-DE,
    // installed by an update of Client-Features-Package de-DE 26100.9974)
    let mut seen: HashMap<String, State> = HashMap::new();
    let combined = !extra_roots.is_empty();
    // the image's package manifests (whether the installed version of a package already names a child)
    let mut image_mums: HashMap<String, Option<PkgMum>> = HashMap::new();
    let pkg_dir = lean11_wim::resolve_ci(&store.root, "Windows/servicing/Packages");
    // enabled updates (for <applicable><detectUpdate><parent name=…/>): the image's and the planned ones
    // (keyed by the declaring package's language: a detectUpdate only sees updates of packages of
    // its own language; Containers-Guest-Gated-WOW64 (neutral) stays staged although the de-DE
    // Containers-Guest-Gated-Package has its Containers-ApplicationGuard-Shared-Gated on)
    let mut enabled = enabled_updates_by_lang(store, &img);
    let (intents, feat_on) = update_intents(store, meta, &img);
    // children whose parent is not met yet: the parent may be a new version planned later
    let mut pending: Vec<(PkgMum, State, String)> = Vec::new();
    loop {
    if queue.is_empty() {
        let before = pending.len();
        let mut still = Vec::new();
        for (cm, ustate, integrate) in pending.drain(..) {
            match eval_parents(&img, &plan.packages, &cm.parents, ustate) {
                Some((h, pstate)) => {
                    if pstate == State::Staged && img.states.get(&h.to_ascii_lowercase()) == Some(&cbs::STATE_SUPERSEDED) {
                        sup_parent.insert(cm.identity.package_identity().to_ascii_lowercase());
                    }
                    let s = match img.newest(&cm.identity.family()) {
                        Some((_, st, _)) if *st < STATE_INSTALLED => State::Staged,
                        _ => pstate,
                    };
                    queue.push_back((cm, s, format!("parent {h} ({integrate})")));
                }
                None => still.push((cm, ustate, integrate)),
            }
        }
        pending = still;
        // (the next session root once the packages before it are settled)
        if queue.is_empty()
            && let Some(r) = extra.pop_front()
        {
            queue.push_back(r);
        }
        if queue.is_empty() || pending.len() == before && queue.is_empty() {
            break;
        }
    }
    let Some((mum, state, reason)) = queue.pop_front() else { break };
    {
        let ident = mum.identity.package_identity();
        match seen.get(&ident.to_ascii_lowercase()) {
            Some(s) if *s <= state => continue,
            _ => {
                seen.insert(ident.to_ascii_lowercase(), state);
            }
        }
        let old = img.newest(&mum.identity.family()).map(|(_, _, i)| i.clone());
        if state == State::Staged && sup_parent.contains(&ident.to_ascii_lowercase()) {
            plan.superseded.insert(ident.to_ascii_lowercase());
        } else {
            plan.superseded.remove(&ident.to_ascii_lowercase());
        }
        plan.packages.insert(
            ident.to_ascii_lowercase(),
            PlannedPackage::new(ident.clone(), state, old.clone().filter(|o| !o.eq_ignore_ascii_case(&ident)), reason),
        );
        // one version per satellite family when the metadata carries several versions of the package:
        // a combined session (checkpoint staged with the cumulative update) has HVSI-Package 26100.1742
        // and .9974 with their de-DE satellites .1591 and .9818; DISM installs the cumulative update's
        // (.9818 for .9974) and stages the checkpoint's: the satellite of the same rank, as the
        // versions of package and satellite need not match (SecureStartup-Package .9818 has de-DE .9974)
        let my_ver = version_parts(&mum.identity.version);
        let mine = meta_versions.get(&mum.identity.family());
        let rank = mine.and_then(|v| v.iter().position(|x| *x == my_ver));
        let ranked = mine.is_some_and(|v| v.len() > 1);
        let mut by_fam: BTreeMap<Family, Vec<&PkgMum>> = BTreeMap::new();
        for sat in satellites.get(&mum.identity.family()).into_iter().flatten() {
            by_fam.entry(sat.identity.family()).or_default().push(sat);
        }
        for mut cands in by_fam.into_values() {
            cands.sort_by_key(|m| version_parts(&m.identity.version));
            if ranked && cands.len() > 1 {
                let i = rank.unwrap_or(0).min(cands.len() - 1);
                cands = vec![cands[i]];
            }
            for pick in cands {
            // only satellites the image already has in some version (DISM skips e.g. the amd64 variant of
            // Media-Player-WOW64-Package when the image only carries the wow64 one); one the image has
            // only staged stays staged (HyperV-VID-Package de-DE 26100.1 0x40 -> .8655 staged although
            // the neutral .9974 is installed)
            if let Some(vs) = img.by_family.get(&pick.identity.family()) {
                let s = if vs.iter().all(|(_, st, _)| *st < STATE_INSTALLED) { State::Staged } else { state };
                queue.push_back((pick.clone(), s, format!("satellite of {ident}")));
            }
            }
        }
        for u in &mum.updates {
            // a selectable update (optional feature) keeps the state it has in the installed version
            let ustate = if state == State::Staged {
                State::Staged
            } else if u.selectable {
                // the installed version's state of the same update, else the update's default
                match &old {
                    Some(o) if store.pair_installed(&format!("{o}.{}", u.name)) => State::Installed,
                    Some(o) if store.pair_present(&format!("{o}.{}", u.name)) => State::Staged,
                    _ if u.default_on => State::Installed,
                    _ => State::Staged,
                }
            } else {
                State::Installed
            };
            // <applicable disposition="staged"><detectUpdate><parent name=X/>: installed only while update X
            // is enabled (the 26320 enablement EKB packages stay staged on a 26300 image)
            let my_lang = mum.identity.lang.to_ascii_lowercase();
            let my_lang = if my_lang == "neutral" { String::new() } else { my_lang };
            // The state of the update's content follows a detected update of any package; the state
            // the update itself asks for (the low byte of its children's Owners values) only sees
            // updates of packages of its own language (Containers-Guest-Gated-WOW64: the neutral
            // Containers-ApplicationGuard-Shared-Gated is off although the de-DE one is on).
            let on_any = |n: &str| enabled.iter().any(|(_, x)| x.eq_ignore_ascii_case(n));
            // <detectUpdate><parent name=X/> (remote) and <update name=X/> (local, same package)
            let has_detect = !u.detect_parents.is_empty() || !u.detect_updates.is_empty();
            // (several <applicable> elements are alternatives)
            let parents_on = u.detect_groups.iter().any(|(ps, ds)| {
                ps.iter().all(|n| remote_intent(n, &intents) == State::Installed)
                    && ds.iter().all(|n| local_intent(&mum, n, state, &intents, &feat_on, 0) == State::Installed)
            });
            let intent = if has_detect && !parents_on {
                State::Staged
            } else {
                ustate
            };
            let ustate = if !u.detect_parents.is_empty() && !u.detect_parents.iter().any(|n| on_any(n)) {
                State::Staged
            } else {
                ustate
            };
            if ustate == State::Installed {
                enabled.insert((my_lang.clone(), u.name.to_ascii_lowercase()));
            }
            plan.updates.insert(format!("{ident}\t{}", u.name), intent);
            for c in &u.components {
                let Some(key) = c.component_key() else { continue };
                plan.via.entry(key.clone()).or_insert_with(|| format!("{ident} / {}", u.name));
                let e = plan.deployments.entry(key).or_insert(ustate);
                *e = (*e).min(ustate);
            }
            for (child, integrate) in &u.packages {
                let cid = child.package_identity();
                match meta.mum(&cid) {
                    // (a child only a staged package names is not kept: DISM supersedes
                    // PowerShell-V2-Client-Package 26100.1, which only the staged checkpoint version
                    // of Client-Optional-Features still lists)
                    None if combined && ustate == State::Staged && state == State::Staged => {}
                    None => {
                        let installed = img.states.get(&cid.to_ascii_lowercase()).is_some_and(|s| *s >= STATE_INSTALLED);
                        plan.kept.insert(cid, installed);
                    }
                    Some(Err(e)) => bail!("{cid}.mum: {e}"),
                    Some(Ok(cm)) if !cm.identity.lang.is_empty() && !img.languages.contains(&cm.identity.lang.to_ascii_lowercase()) => {
                        // language resources only for languages the image has
                        plan.skipped.insert(cid, format!("language {} not installed", cm.identity.lang));
                    }
                    Some(Ok(_)) if suppress.contains(&cid.to_ascii_lowercase()) => {}
                    Some(Ok(cm)) => {
                        // (requests of an installed package only: a staged one stages its children anyway)
                        if state == State::Installed {
                            requests.entry(cid.to_ascii_lowercase()).or_default().push(intent);
                        }
                        // wrappers and satellites carry their own parent condition
                        // a wrapper's liberated package is decided by the wrapper's parent alone (DISM installs
                        // Notepad-System-FoD although none of its own GE parents is met)
                        let why = if cm.parents.is_empty() || integrate.eq_ignore_ascii_case("liberate") {
                            Some((format!("{ident} / {}", u.name), ustate))
                        } else {
                            eval_parents(&img, &plan.packages, &cm.parents, ustate).map(|(h, s)| {
                                if s == State::Staged && img.states.get(&h.to_ascii_lowercase()) == Some(&cbs::STATE_SUPERSEDED) {
                                    sup_parent.insert(cid.to_ascii_lowercase());
                                }
                                (format!("parent {h} ({integrate})"), s)
                            })
                        };
                        match why {
                            Some((why, pstate)) => {
                                // a package that only exists staged in the image stays staged, unless the
                                // installed version of the requesting package does not name it yet
                                // (Client-Features-Package de-DE 26100.9974 installs
                                // Kernel-Package-IsolatedUserMode-Common de-DE, staged at 26100.1 and not
                                // named by Client-Features de-DE 26100.1)
                                // (only an installed previous version of the requesting package counts:
                                // 25H2 26200.6584 has Client-Desktop-Required-Package0410 and its hidden
                                // child 041020 26100.1742 both staged, the 06 tree installed; 26100.10248
                                // installs 0410 and with it 041020, which now owns
                                // License-Security-Processor (ClipSp.sys, boot critical): staged it left
                                // the image without ClipSp.sys and winload failed)
                                let cfam = cm.identity.family();
                                let old_installed = img.newest(&mum.identity.family()).is_some_and(|(_, st, _)| *st >= STATE_INSTALLED);
                                let named_before = old_installed && old.as_ref().is_some_and(|o| {
                                    let m = image_mums.entry(o.to_ascii_lowercase()).or_insert_with(|| {
                                        let p = pkg_dir.as_ref().and_then(|d| lean11_wim::resolve_ci(d, &format!("{o}.mum")))?;
                                        parse_pkg_mum(&String::from_utf8_lossy(&std::fs::read(p).ok()?)).ok()
                                    });
                                    m.as_ref().is_some_and(|m| m.updates.iter().any(|u| u.packages.iter().any(|(c, _)| c.family() == cfam)))
                                });
                                let s = match img.newest(&cfam) {
                                    Some((_, st, _)) if *st < STATE_INSTALLED && (old.is_none() || named_before) => State::Staged,
                                    _ => pstate,
                                };
                                queue.push_back((cm, s, why));
                            }
                            None => pending.push((cm, ustate, format!("{integrate}, from {ident} / {}", u.name))),
                        }
                    }
                }
            }
        }
    }
    }
    let t_pkgs = t0.elapsed();
    // Enable-feature sessions (DISM /Enable-Feature /Source): image packages that stayed staged
    // because their parent was not installed follow a parent family the session installs for the
    // first time (CBS WatchList re-evaluation)
    if !store.enable_features.is_empty() {
        follow_image_packages(store, &img, pkg_dir.as_deref(), &mut plan);
    }
    for (cm, _, _) in pending {
        plan.skipped.insert(cm.identity.package_identity(), "no matching parent".into());
    }
    // deployments -> payload components
    let mut work: VecDeque<(String, State)> = plan.deployments.iter().map(|(k, s)| (k.clone(), *s)).collect();
    let mut done: HashMap<String, State> = HashMap::new();
    // manifests the update does not carry (deployments and components it keeps at their installed
    // version, e.g. a checkpoint update's language feature deployments at 26100.1) come from the
    // image's component store, like CBS reads them; without them their components lose their owners
    deps.prefetch(store, meta, manifest_base, work.iter().map(|(k, _)| k.clone()))?;
    loop {
    while let Some((key, state)) = work.pop_front() {
        if done.get(&key).is_some_and(|s| *s <= state) {
            continue;
        }
        done.insert(key.clone(), state);
        if !deps.map.contains_key(&key) {
            deps.prefetch(store, meta, manifest_base, std::iter::once(key.clone()))?;
        }
        let (ds, from_image) = match &deps.map[&key] {
            Err(e) => bail!("{e}"),
            Ok(None) => {
                plan.missing_manifests.insert(key);
                continue;
            }
            Ok(Some(x)) => x,
        };
        if *from_image {
            plan.image_manifests.insert(key.clone());
        }
        for k in ds {
            {
                plan.via.entry(k.clone()).or_insert_with(|| key.clone());
                let e = plan.components.entry(k.clone()).or_insert(state);
                *e = (*e).min(state);
                work.push_back((k.clone(), state));
            }
        }
    }
    // (an enable session turns on the updates of image packages that detect what it installs;
    // their deployments go through the loop again)
    if store.enable_features.is_empty() {
        break;
    }
    let more = turn_on_image_updates(store, &img, pkg_dir.as_deref(), &mut plan);
    if more.is_empty() {
        break;
    }
    work.extend(more.into_iter().map(|k| (k, State::Installed)));
    }
    // installed packages of the image (same version) planned Installed although every update that
    // names them targets Staged
    let more: HashSet<String> = requests
        .iter()
        .filter(|(k, v)| !v.is_empty() && v.iter().all(|s| *s == State::Staged) && img.states.get(*k).is_some_and(|s| *s >= STATE_INSTALLED))
        .filter(|(k, _)| plan.packages.get(*k).is_some_and(|p| p.state == State::Installed))
        .map(|(k, _)| k.clone())
        .collect();
    log::debug!(target: "lean11_timing", "plan pass: packages {:.1} s, components {:.1} s ({} image manifests)", t_pkgs.as_secs_f64(), (t0.elapsed() - t_pkgs).as_secs_f64(), plan.image_manifests.len());
    Ok((plan, more))
}

/// Reason suffix of the image packages follow_image_packages installs.
const FOLLOWED: &str = "(re-evaluated)";

/// CBS re-evaluating its WatchList after an enable session: updates of installed image packages
/// (and of packages the session installs from the image) that were off become installed when what
/// they detect is on now (NetFx3 oracle refnfx-a, DISM 26H2): `<detectUpdate><update name=NetFx3/>`
/// of the same package (NetFx3-OC-Package 26100.1 Microsoft-Windows-Shared-WCF-Deployment),
/// `<detectUpdate><parent name=…/>` of any package (its de-DE 26100.8457 satellite), a selectable
/// update the session enables, and `<updateComponent>` elevations of components the session
/// installs (.NET rollup Package_9/10_for_KB5126052, WCF 10.0.27000.396). Returns the deployments
/// that became installed.
fn turn_on_image_updates(store: &Store, img: &ImagePackages, pkg_dir: Option<&Path>, plan: &mut Plan) -> Vec<String> {
    let Some(dir) = pkg_dir else { return Vec::new() };
    // packages: installed in the image, or planned installed from the image (followed)
    let mut pkgs: Vec<PkgMum> = Vec::new();
    for p in store.packages.values() {
        let planned = plan.packages.get(&p.identity.to_ascii_lowercase());
        let followed = planned.is_some_and(|pp| pp.state == State::Installed && pp.reason.ends_with(FOLLOWED));
        if !(p.state >= STATE_INSTALLED && planned.is_none() || followed) {
            continue;
        }
        if !p.id.lang.is_empty() && !img.languages.contains(&p.id.lang.to_ascii_lowercase()) {
            continue;
        }
        let Some(raw) = lean11_wim::resolve_ci(dir, &format!("{}.mum", p.identity)).and_then(|f| fs::read(f).ok()) else { continue };
        match parse_pkg_mum(&String::from_utf8_lossy(&raw)) {
            // (only packages with an update that is off and has content; <driver> counts as component)
            Ok(m) => {
                if m.updates.iter().any(|u| !store.pair_installed(&format!("{}.{}", p.identity, u.name)) && !u.components.is_empty()) {
                    pkgs.push(m);
                }
            }
            Err(e) => log::warn!("{}.mum: {e}", p.identity),
        }
    }
    let fam_of = |key: &str| crate::sxs_payload::component_family(key).map(|(f, _)| f);
    let mut new_deps = Vec::new();
    loop {
        // update names on after the session: the image's, the plan's, the features turned on
        // (of any package language: the update's content follows a detected update of any package,
        // as in plan_inner)
        let mut on_names: HashSet<String> = store.installed_update_names().into_iter().map(|n| n.to_ascii_lowercase()).collect();
        on_names.extend(store.enable_features.iter().map(|f| f.to_ascii_lowercase()));
        on_names.extend(plan.updates.iter().filter(|(_, s)| **s == State::Installed).filter_map(|(k, _)| k.split_once('\t').map(|x| x.1.to_ascii_lowercase())));
        on_names.extend(plan.turned_on.iter().filter_map(|k| k.split_once('\t').map(|x| x.1.to_ascii_lowercase())));
        let installed_fams: HashSet<String> =
            plan.components.iter().chain(&plan.deployments).filter(|(_, s)| **s == State::Installed).filter_map(|(k, _)| fam_of(k)).collect();
        let mut changed = false;
        for m in &pkgs {
            let ident = m.identity.package_identity();
            let followed = plan.packages.get(&ident.to_ascii_lowercase()).is_some_and(|pp| pp.reason.ends_with(FOLLOWED));
            let local_on = |plan: &Plan, n: &str| {
                store.pair_installed(&format!("{ident}.{n}"))
                    || plan.turned_on.contains(&format!("{ident}\t{n}").to_ascii_lowercase())
                    || plan.updates.iter().any(|(k, s)| *s == State::Installed && k.eq_ignore_ascii_case(&format!("{ident}\t{n}")))
                    || m.updates.iter().any(|u| u.selectable && u.name.eq_ignore_ascii_case(n) && store.enable_features.contains(&n.to_ascii_lowercase()))
            };
            for u in &m.updates {
                let pair = format!("{ident}\t{}", u.name).to_ascii_lowercase();
                if u.components.is_empty() || store.pair_installed(&format!("{ident}.{}", u.name)) || plan.turned_on.contains(&pair) {
                    continue;
                }
                let on = if u.selectable {
                    store.enable_features.contains(&u.name.to_ascii_lowercase()) || followed && u.default_on
                } else if u.update_components.is_empty() && u.detect_groups.is_empty() {
                    // (an unconditional update of a package the session installs from the image)
                    followed
                } else {
                    // (both conditions must hold when an update has both)
                    let comp_ok = u.update_components.is_empty()
                        || u.update_components.iter().any(|c| c.component_key().and_then(|k| fam_of(&k)).is_some_and(|f| installed_fams.contains(&f)));
                    let detect_ok = u.detect_groups.is_empty()
                        || u.detect_groups.iter().any(|(ps, ds)| ps.iter().all(|n| on_names.contains(&n.to_ascii_lowercase())) && ds.iter().all(|n| local_on(plan, n)));
                    comp_ok && detect_ok
                };
                if !on {
                    continue;
                }
                log::info!("image package update turned on: {ident} / {}", u.name);
                plan.turned_on.insert(pair);
                plan.updates.insert(format!("{ident}\t{}", u.name), State::Installed);
                changed = true;
                for c in &u.components {
                    let Some(key) = c.component_key() else { continue };
                    plan.via.entry(key.clone()).or_insert_with(|| format!("{ident} / {}", u.name));
                    if plan.deployments.get(&key) != Some(&State::Installed) {
                        plan.deployments.insert(key.clone(), State::Installed);
                        new_deps.push(key);
                    }
                }
            }
        }
        if !changed {
            return new_deps;
        }
    }
}

/// Image packages (staged, not planned) whose parent family the session installs for the first
/// time become installed with it, like CBS re-evaluating its WatchList (NetFx3 oracle refnfx-a,
/// DISM 26H2 /Enable-Feature NetFx3): language satellites (NetFx2-OC-Package de-DE 26100.1, of
/// several staged versions the newest: NetFx3-OnDemand-Package de-DE 26100.8457, not .1) and
/// children of packages the image already has (.NET rollup Package_17_for_KB5126052 10.0.9347.1
/// under NetFx2-OC-Package 26100.1, buildCompare EQ). A family with an installed version keeps it.
fn follow_image_packages(store: &Store, img: &ImagePackages, pkg_dir: Option<&Path>, plan: &mut Plan) {
    let Some(dir) = pkg_dir else { return };
    let mut cands: Vec<PkgMum> = Vec::new();
    for p in store.packages.values() {
        if p.state < cbs::STATE_STAGED || p.state >= STATE_INSTALLED || plan.packages.contains_key(&p.identity.to_ascii_lowercase()) {
            continue;
        }
        if !p.id.lang.is_empty() && !img.languages.contains(&p.id.lang.to_ascii_lowercase()) {
            continue;
        }
        let fam = (p.id.name.to_ascii_lowercase(), p.id.arch.to_ascii_lowercase(), p.id.lang.to_ascii_lowercase());
        if img.by_family.get(&fam).is_some_and(|v| v.iter().any(|(_, s, _)| *s >= STATE_INSTALLED)) {
            continue;
        }
        let Some(raw) = lean11_wim::resolve_ci(dir, &format!("{}.mum", p.identity)).and_then(|f| fs::read(f).ok()) else { continue };
        match parse_pkg_mum(&String::from_utf8_lossy(&raw)) {
            Ok(m) => cands.push(m),
            Err(e) => log::warn!("{}.mum: {e}", p.identity),
        }
    }
    loop {
        // families the session installs that had no installed version (with the planned version)
        let fresh: HashMap<Family, [u32; 4]> = plan
            .packages
            .values()
            .filter(|pp| pp.state == State::Installed)
            .filter_map(|pp| {
                let f = family_of_identity(&pp.identity)?;
                let new = img.by_family.get(&f).is_none_or(|v| v.iter().all(|(_, s, _)| *s < STATE_INSTALLED));
                new.then(|| (f, version_parts(pp.identity.rsplit('~').next().unwrap_or(""))))
            })
            .collect();
        // (family -> newest candidate with the parent it follows)
        let mut picked: BTreeMap<Family, (PkgMum, String)> = BTreeMap::new();
        for m in &cands {
            // (one version per family: a family planned already keeps that version)
            let fam = m.identity.family();
            if plan.packages.values().any(|pp| pp.family.as_ref() == Some(&fam)) {
                continue;
            }
            let hit = m.parents.iter().find_map(|p| {
                if !p.nested.iter().all(|n| parent_matches_in(img, &plan.packages, n, false).is_some()) {
                    return None;
                }
                p.ids.iter().find_map(|id| {
                    let have = fresh.get(&id.family())?;
                    let want = version_parts(&id.version);
                    p.compare
                        .iter()
                        .all(|(k, op)| k != "buildcompare" || compare_ok(op, have[2], want[2]))
                        .then(|| id.name.clone())
                })
            });
            let Some(h) = hit else { continue };
            let newer = picked.get(&fam).is_none_or(|(o, _)| version_parts(&o.identity.version) < version_parts(&m.identity.version));
            if newer {
                picked.insert(fam, (m.clone(), h));
            }
        }
        if picked.is_empty() {
            return;
        }
        for (m, parent) in picked.into_values() {
            let ident = m.identity.package_identity();
            log::info!("image package follows its parent {parent}: {ident}");
            plan.packages.insert(
                ident.to_ascii_lowercase(),
                PlannedPackage::new(ident.clone(), State::Installed, None, format!("image package, parent {parent} {FOLLOWED}")),
            );
            for u in &m.updates {
                // (an update with a condition is decided by turn_on_image_updates)
                let conditional = !u.update_components.is_empty() || !u.detect_groups.is_empty();
                let on = if u.selectable { u.default_on || store.enable_features.contains(&u.name.to_ascii_lowercase()) } else { !conditional };
                let ustate = if on { State::Installed } else { State::Staged };
                plan.updates.insert(format!("{ident}\t{}", u.name), ustate);
                for c in &u.components {
                    let Some(key) = c.component_key() else { continue };
                    plan.via.entry(key.clone()).or_insert_with(|| format!("{ident} / {}", u.name));
                    let e = plan.deployments.entry(key).or_insert(ustate);
                    *e = (*e).min(ustate);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_langs_keep_3_plus_3() {
        assert_eq!(short_lang("qps-plocm"), "qps..ocm");
        assert_eq!(short_lang("sr-Latn-RS"), "sr-..-rs");
        assert_eq!(short_lang("de-DE"), "de-de");
    }

    #[test]
    fn short_names_keep_19_plus_19() {
        assert_eq!(short_name("Microsoft-Windows-ShellExperienceHost.AppxMain"), "microsoft-windows-s..riencehost.appxmain");
        assert_eq!(short_name("Microsoft-Windows-Foo"), "microsoft-windows-foo");
        assert_eq!(short_name("Microsoft-Windows-Base Technologies-BCD Template-Client"), "microsoft-windows-b..-bcdtemplate-client");
        assert_eq!(short_name("Microsoft-Windows-Microsoft-Data-Access-Components-(MDAC)-Oledb-Dll"), "microsoft-windows-m..ents-mdac-oledb-dll");
    }

    fn id(name: &str, version: &str) -> String {
        format!(r#"<assemblyIdentity name="{name}" version="{version}" processorArchitecture="amd64" language="neutral" buildType="release" publicKeyToken="31bf3856ad364e35" />"#)
    }

    /// A package manifest whose updates each name one child package.
    fn mum(name: &str, version: &str, children: &[(&str, &str)]) -> String {
        let updates: String = children.iter().map(|(c, v)| format!(r#"<update name="{c}"><package integrate="hidden">{}</package></update>"#, id(c, v))).collect();
        format!(r#"<?xml version="1.0" encoding="utf-8"?><assembly xmlns="urn:schemas-microsoft-com:asm.v3" manifestVersion="1.0">{}<package identifier="x" releaseType="Update">{updates}</package></assembly>"#, id(name, version))
    }

    /// A combined session (DISM on an image older than the checkpoint): the update's root is
    /// installed, the checkpoint's root staged in the same session; a package both name keeps the
    /// update's state, one only the checkpoint names is staged.
    #[test]
    fn combined_session_states() {
        let dir = std::env::temp_dir().join(format!("lean11-plan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (root, meta) = (dir.join("img"), dir.join("meta"));
        fs::create_dir_all(root.join("Windows/System32/config")).unwrap();
        fs::create_dir_all(root.join("Windows/servicing/Packages")).unwrap();
        fs::create_dir_all(&meta).unwrap();
        lean11_hive::create_empty(&root.join("Windows/System32/config/SOFTWARE")).unwrap();
        fs::write(meta.join("update.mum"), mum("Package_for_RollupFix", "26100.9974.1.23", &[("Package_Shared", "26100.9974.1.1")])).unwrap();
        let cp = "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.1742.1.10";
        fs::write(meta.join(format!("{cp}.mum")), mum("Package_for_RollupFix", "26100.1742.1.10", &[("Package_Shared", "26100.1742.1.1"), ("Package_CheckpointOnly", "26100.1742.1.1")])).unwrap();
        for (n, v) in [("Package_Shared", "26100.9974.1.1"), ("Package_Shared", "26100.1742.1.1"), ("Package_CheckpointOnly", "26100.1742.1.1")] {
            fs::write(meta.join(format!("{n}~31bf3856ad364e35~amd64~~{v}.mum")), mum(n, v, &[])).unwrap();
        }
        let store = crate::cbs::Store::open(&root).unwrap();
        let meta_dir = MetaDir::open(&meta).unwrap();
        let plan = plan_with(&store, &meta_dir, &[], &[(cp.to_string(), State::Staged)]).unwrap();
        let state = |n: &str| plan.packages.get(&n.to_ascii_lowercase()).map(|p| p.state);
        let all: Vec<(&String, State)> = plan.packages.iter().map(|(k, p)| (k, p.state)).collect();
        assert_eq!(state("Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9974.1.23"), Some(State::Installed), "{all:?}");
        assert_eq!(state(cp), Some(State::Staged));
        assert_eq!(state("Package_Shared~31bf3856ad364e35~amd64~~26100.9974.1.1"), Some(State::Installed));
        assert_eq!(state("Package_CheckpointOnly~31bf3856ad364e35~amd64~~26100.1742.1.1"), Some(State::Staged), "{all:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
