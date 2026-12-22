//! CSI (component servicing infrastructure) model: identity hashes, the BUCL hash-table
//! simulation, composition closures and the order of the "Component change list".
//!
//! Ported from the verified Python model `reference/wcp/changelist_model2.py` (4534/4534 positions);
//! see `reference/wcp/CHANGELIST.md` and `reference/wcp/NGEN.md` for the derivation.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::gac::rtl_hash_encoded_lblob;

/// Multiplier of the attribute accumulation in `CalculateKeysForBuiltinAttributes`.
const K: u64 = 0x1_ffff_fff7;

/// Kind of a CSI transaction operation. Both kinds feed the families table identically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OpKind {
    /// `AddInstalledTlc`.
    Install,
    /// `RemoveInstalledTlc`.
    Uninstall,
}

impl OpKind {
    /// Parses `Install` / `Uninstall` (case-insensitive).
    pub fn parse(s: &str) -> Option<OpKind> {
        if s.eq_ignore_ascii_case("install") {
            Some(OpKind::Install)
        } else if s.eq_ignore_ascii_case("uninstall") {
            Some(OpKind::Uninstall)
        } else {
            None
        }
    }
}

/// An assembly identity with the attributes that matter for hashing and equality.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    /// `name`.
    pub name: String,
    /// Four-part `version` (`a.b.c.d`); empty when absent.
    pub version: String,
    /// `processorArchitecture`.
    pub arch: String,
    /// `language` (culture); `None` when the attribute is absent.
    pub culture: Option<String>,
    /// `publicKeyToken` as hex string.
    pub public_key_token: String,
    /// `versionScope` (`nonSxS` or other); `None` when absent.
    pub version_scope: Option<String>,
    /// `typeName` (hashed as its own attribute).
    pub type_name: Option<String>,
    /// `type` (e.g. `win32`).
    pub type_: Option<String>,
    /// `buildType` (not part of the hash).
    pub build_type: Option<String>,
}

impl Identity {
    /// Builds an identity from `key=value` items; unknown keys are ignored, items without `=` skipped.
    pub fn from_pairs<'a, I: IntoIterator<Item = &'a str>>(items: I) -> Identity {
        let mut id = Identity::default();
        for it in items {
            let Some((k, v)) = it.split_once('=') else { continue };
            let v = v.to_string();
            match k {
                "name" => id.name = v,
                "version" => id.version = v,
                "processorArchitecture" => id.arch = v,
                "language" => id.culture = Some(v),
                "publicKeyToken" => id.public_key_token = v,
                "versionScope" => id.version_scope = Some(v),
                "typeName" => id.type_name = Some(v),
                "type" => id.type_ = Some(v),
                "buildType" => id.build_type = Some(v),
                _ => {}
            }
        }
        id
    }

    /// Culture with the `neutral` default, lower-cased.
    fn culture_lc(&self) -> String {
        self.culture.as_deref().unwrap_or("neutral").to_lowercase()
    }

    /// Exact-identity key used by the closure table (the model's `ident_key`).
    pub fn exact_key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.name.to_lowercase(),
            self.version,
            self.arch.to_lowercase(),
            self.culture_lc(),
            self.public_key_token.to_lowercase(),
            self.type_.as_deref().unwrap_or("").to_lowercase()
        )
    }

    /// True when `versionScope` is `NonSxS` (case-insensitive).
    pub fn is_non_sxs(&self) -> bool {
        self.version_scope.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("nonsxs"))
    }
}

/// `H(attr name) * K + H(value)` (wrapping).
fn nv(name: &str, val: &str) -> u64 {
    rtl_hash_encoded_lblob(name).wrapping_mul(K).wrapping_add(rtl_hash_encoded_lblob(val))
}

/// `CRtlIdentityAuthority::Hash`: the three keys (full, versionless, major.minor) of
/// `CalculateKeysForBuiltinAttributes`. A `neutral` culture is not hashed.
fn keys(id: &Identity) -> (u64, u64, u64) {
    let mut h = nv("name", &id.name);
    if let Some(l) = &id.culture
        && l != "neutral" {
            h = h.wrapping_mul(K).wrapping_add(nv("culture", l));
        }
    if let Some(t) = &id.type_name {
        h = h.wrapping_mul(K).wrapping_add(nv("typeName", t));
    }
    if let Some(t) = &id.type_ {
        h = h.wrapping_mul(K).wrapping_add(nv("Type", t));
    }
    let base = h;
    let mut parts = id.version.split('.');
    let major = parts.next().unwrap_or("0");
    let minor = parts.next().unwrap_or("0");
    let full = base.wrapping_mul(K).wrapping_add(nv("version", &id.version));
    let mm = base.wrapping_mul(K).wrapping_add(nv("version", &format!("{major}.{minor}")));
    let tail = |x: u64| -> u64 {
        let mut x = x.wrapping_mul(K).wrapping_add(nv("publicKeyToken", &id.public_key_token));
        x = x.wrapping_mul(K).wrapping_add(nv("processorArchitecture", &id.arch));
        if let Some(vs) = &id.version_scope {
            let v = if vs.eq_ignore_ascii_case("nonsxs") { "NonSxS" } else { "neutral" };
            x = x.wrapping_mul(K).wrapping_add(nv("versionScope", v));
        }
        x
    };
    (tail(full), tail(base), tail(mm))
}

/// `CRtlIdentityAuthority::Hash(flags)`: 0 = full key with the exact version, 1 = versionless
/// family key, anything else (the authority uses 4) = key with `major.minor` only.
pub fn identity_hash(id: &Identity, flags: u32) -> u64 {
    let (full, versionless, major_minor) = keys(id);
    match flags {
        0 => full,
        1 => versionless,
        _ => major_minor,
    }
}

/// Hash of the families table (`CComponentServicingTableTraits`): flags 1 for `NonSxS`, else 4.
pub fn family_hash(id: &Identity) -> u64 {
    identity_hash(id, if id.is_non_sxs() { 1 } else { 4 })
}

// ---------------------------------------------------------------------------------------------
// BUCL hash table
// ---------------------------------------------------------------------------------------------

/// Simulation of the BUCL `CTable`: 7 initial buckets, tail-append chains, growth to `10*N+2`
/// when the count exceeds `5*N`, rehash walking the old buckets `0..N-1` in chain order.
#[derive(Clone, Debug)]
pub struct BuclTable<K> {
    buckets: Vec<Vec<(K, u64)>>,
    seen: HashSet<K>,
    count: usize,
    resizes: Vec<(usize, usize, usize)>,
}

impl<K: Clone + Eq + std::hash::Hash> Default for BuclTable<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Clone + Eq + std::hash::Hash> BuclTable<K> {
    /// Initial bucket count.
    pub const INITIAL_BUCKETS: usize = 7;

    /// Creates an empty table with 7 buckets.
    pub fn new() -> Self {
        BuclTable { buckets: vec![Vec::new(); Self::INITIAL_BUCKETS], seen: HashSet::new(), count: 0, resizes: Vec::new() }
    }

    /// Inserts `key` with its 64-bit `hash`; returns `false` (and changes nothing) if the key exists.
    pub fn insert_if_absent(&mut self, key: K, hash: u64) -> bool {
        if !self.seen.insert(key.clone()) {
            return false;
        }
        let n = self.buckets.len();
        self.buckets[(hash % n as u64) as usize].push((key, hash));
        self.count += 1;
        if self.count > 5 * n {
            let nn = 10 * n + 2;
            let mut nb: Vec<Vec<(K, u64)>> = vec![Vec::new(); nn];
            for chain in std::mem::take(&mut self.buckets) {
                for e in chain {
                    nb[(e.1 % nn as u64) as usize].push(e);
                }
            }
            self.resizes.push((self.count, n, nn));
            self.buckets = nb;
        }
        true
    }

    /// True when the key is present.
    pub fn contains(&self, key: &K) -> bool {
        self.seen.contains(key)
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.count
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Current bucket count.
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// Resizes done so far as `(count at trigger, old N, new N)`.
    pub fn resizes(&self) -> &[(usize, usize, usize)] {
        &self.resizes
    }

    /// Iterates `(key, hash)` over buckets `0..N-1`, in chain order inside a bucket.
    pub fn iter(&self) -> impl Iterator<Item = (&K, u64)> + '_ {
        self.buckets.iter().flat_map(|c| c.iter().map(|(k, h)| (k, *h)))
    }
}

// ---------------------------------------------------------------------------------------------
// Closure and change list
// ---------------------------------------------------------------------------------------------

/// Composition closure of `root` (`CCompositionalClosure::Drain`): breadth-first over manifest
/// dependencies (pop front, append the dependencies in manifest order, then insert the popped
/// identity into the closure table with the flags-0 hash; the first insert wins). `deps` returns
/// the dependency identities of an identity's manifest, `None` when no manifest is found (the
/// identity is then still a member but not expanded). Dependencies without a version or with
/// culture `*` are not expandable and left out. The closure table uses the same growth as the
/// families table. Returns the members in table iteration order.
pub fn closure(root: &Identity, deps: &dyn Fn(&Identity) -> Option<Vec<Identity>>) -> Vec<Identity> {
    let mut table: BuclTable<String> = BuclTable::new();
    let mut members: HashMap<String, Identity> = HashMap::new();
    let mut queue: VecDeque<Identity> = VecDeque::new();
    queue.push_back(root.clone());
    while let Some(cur) = queue.pop_front() {
        let key = cur.exact_key();
        if table.contains(&key) {
            continue;
        }
        if let Some(ds) = deps(&cur) {
            for d in ds {
                if d.version.is_empty() || d.culture.as_deref() == Some("*") {
                    continue;
                }
                queue.push_back(d);
            }
        }
        table.insert_if_absent(key.clone(), identity_hash(&cur, 0));
        members.insert(key, cur);
    }
    table.iter().filter_map(|(k, _)| members.get(k).cloned()).collect()
}

/// Component change list (`GenerateServicingFamilies` + `AnalyzeForChangelist`): for each op in
/// order the closure members (table order) are inserted into the families table (key = family
/// hash, first insert wins); the families are then iterated (buckets `0..N-1`, chain order) and
/// those for which `changed` is true are returned. `deps` gets the op kind because the manifest
/// source preference differs (uninstall: image manifests only). Each returned identity is the
/// first closure member that created the family.
pub fn change_list(
    ops: &[(OpKind, Identity)],
    deps: &dyn Fn(&Identity, OpKind) -> Option<Vec<Identity>>,
    changed: &dyn Fn(&Identity) -> bool,
) -> Vec<Identity> {
    let mut fam: BuclTable<u64> = BuclTable::new();
    let mut attrs: HashMap<u64, Identity> = HashMap::new();
    for (kind, root) in ops {
        let kind = *kind;
        let members = closure(root, &|i| deps(i, kind));
        for m in members {
            let fh = family_hash(&m);
            if fam.insert_if_absent(fh, fh) {
                attrs.insert(fh, m);
            }
        }
    }
    fam.iter().filter_map(|(k, _)| attrs.get(k)).filter(|i| changed(i)).cloned().collect()
}

// ---------------------------------------------------------------------------------------------
// NGen order
// ---------------------------------------------------------------------------------------------

/// Order of the GAC installer's NGen queue: the names (given in change-list order; keys are
/// case-insensitive, first spelling wins) go through a 7-bucket table keyed by
/// `rtl_hash_encoded_lblob(name)` (growth as in [`BuclTable`]); the result is its iteration order.
pub fn ngen_order<S: AsRef<str>>(names_in_change_list_order: &[S]) -> Vec<String> {
    let mut table: BuclTable<String> = BuclTable::new();
    let mut spelling: HashMap<String, String> = HashMap::new();
    for n in names_in_change_list_order {
        let n = n.as_ref();
        let key = n.to_lowercase();
        if table.insert_if_absent(key.clone(), rtl_hash_encoded_lblob(n)) {
            spelling.insert(key, n.to_string());
        }
    }
    table.iter().filter_map(|(k, _)| spelling.get(k).cloned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(items: &[&str]) -> Identity {
        Identity::from_pairs(items.iter().copied())
    }

    #[test]
    fn table_grows_at_36_361_3611() {
        let mut t: BuclTable<u64> = BuclTable::new();
        for i in 0..3612u64 {
            assert!(t.insert_if_absent(i, i));
            assert!(!t.insert_if_absent(i, i));
        }
        assert_eq!(t.resizes(), &[(36, 7, 72), (361, 72, 722), (3611, 722, 7222)]);
        assert_eq!(t.bucket_count(), 7222);
        assert_eq!(t.len(), 3612);
        // Hash = key: after the last rehash everything is in ascending bucket (= value) order.
        let order: Vec<u64> = t.iter().map(|(k, _)| *k).collect();
        assert_eq!(order, (0..3612u64).collect::<Vec<_>>());
    }

    #[test]
    fn rehash_keeps_chain_order_by_old_bucket() {
        let mut t: BuclTable<u64> = BuclTable::new();
        // All hashes are multiples of 72 (same new bucket 0) but differ mod 7 (old buckets): after the
        // growth to 72 the chain is filled old bucket by old bucket, each in insertion order.
        let hs: Vec<u64> = (0..36u64).map(|i| 72 * (i + 1)).collect();
        for (i, h) in hs.iter().enumerate() {
            t.insert_if_absent(i as u64, *h);
        }
        assert_eq!(t.bucket_count(), 72);
        let order: Vec<u64> = t.iter().map(|(k, _)| *k).collect();
        let mut expect: Vec<u64> = (0..36).collect();
        expect.sort_by_key(|i| hs[*i as usize] % 7); // stable
        assert_eq!(order, expect);
    }

    #[test]
    fn identity_hash_spot_values() {
        let a = id(&[
            "name=aagwrapper", "version=10.0.26100.9818", "processorArchitecture=amd64", "language=neutral",
            "buildType=release", "publicKeyToken=31bf3856ad364e35", "versionScope=nonSxS",
        ]);
        assert_eq!(identity_hash(&a, 0), 0x1aaf_6877_38c8_ab3f); // equals the hash in the manifest file name
        assert_eq!(identity_hash(&a, 1), 0xa091_aaf0_6ab3_17e7);
        assert_eq!(identity_hash(&a, 4), 0xa8ec_4a0c_9967_c9da);
        assert_eq!(family_hash(&a), 0xa091_aaf0_6ab3_17e7);
        let b = id(&[
            "name=acpi.inf-LanguagePack", "version=10.0.26100.3323", "processorArchitecture=amd64", "language=ar-SA",
            "buildType=release", "publicKeyToken=31bf3856ad364e35", "versionScope=nonSxS",
        ]);
        assert_eq!(identity_hash(&b, 0), 0xf128_c708_f30f_7d0e);
        assert_eq!(identity_hash(&b, 1), 0x8428_bf49_55fb_e78b);
        assert_eq!(identity_hash(&b, 4), 0x7f2e_3234_53d8_7d16);
        let c = id(&[
            "name=Foo", "version=1.2.3.4", "processorArchitecture=x86", "language=de-DE",
            "publicKeyToken=31bf3856ad364e35", "type=win32", "versionScope=SxS",
        ]);
        assert_eq!(identity_hash(&c, 0), 0x0395_34d2_45b4_7cb1);
        assert_eq!(identity_hash(&c, 1), 0xf5ab_1cc2_6d66_7317);
        assert_eq!(identity_hash(&c, 4), 0xadbe_f38d_049e_6f80);
        assert_eq!(family_hash(&c), 0xadbe_f38d_049e_6f80);
    }

    #[test]
    fn closure_is_bfs_first_insert_wins() {
        let mk = |n: &str| id(&[format!("name={n}").as_str(), "version=1.0.0.0", "processorArchitecture=amd64", "publicKeyToken=31bf3856ad364e35"]);
        let deps = |i: &Identity| -> Option<Vec<Identity>> {
            match i.name.as_str() {
                "a" => Some(vec![mk("b"), mk("c")]),
                "b" => Some(vec![mk("c"), mk("a")]),
                _ => None,
            }
        };
        let mut got: Vec<String> = closure(&mk("a"), &deps).into_iter().map(|i| i.name).collect();
        got.sort();
        assert_eq!(got, ["a", "b", "c"]);
    }

    #[test]
    fn ngen_order_matches_reference_buckets() {
        // Reference queue (NGEN.md): buckets 0,0,0,0,0,1,1,1,1,1,2,2,4,4,5,5,5,5,5,5,6,6.
        let names = ["napcrypt", "Microsoft.Ink", "MiguiControls", "napcrypt"];
        let o = ngen_order(&names);
        assert_eq!(o.len(), 3);
        let b: Vec<u64> = o.iter().map(|n| rtl_hash_encoded_lblob(n) % 7).collect();
        assert!(b.windows(2).all(|w| w[0] <= w[1]));
    }

    /// Reads `reference/wcp` TSVs and checks the 4534 change-list positions. Run with
    /// `LEAN11_CSI_REF=<repo>/reference cargo test -p lean11-core csi -- --ignored`.
    #[test]
    #[ignore]
    fn change_list_matches_reference_4534() {
        let root = std::env::var("LEAN11_CSI_REF").expect("LEAN11_CSI_REF");
        let wcp = std::path::Path::new(&root).join("wcp");
        let read = |f: &str| std::fs::read_to_string(wcp.join(f)).unwrap_or_else(|e| panic!("{f}: {e}"));

        // manifests indexed by (name, version, arch, culture) lower-cased, in file order: (source, file, identity)
        #[allow(clippy::type_complexity)] // local lookup table, spelled out once
        let mut index: HashMap<(String, String, String, String), Vec<(String, String, Identity)>> = HashMap::new();
        for l in read("identities.tsv").lines() {
            let p: Vec<&str> = l.split('\t').collect();
            if p.len() < 3 {
                continue;
            }
            let a = Identity::from_pairs(p[2..].iter().copied());
            index.entry(ident_idx(&a)).or_default().push((p[0].to_string(), p[1].to_string(), a));
        }
        // dependencies per manifest (source, file) in manifest order
        let mut deps_of: HashMap<(String, String), Vec<Identity>> = HashMap::new();
        for l in read("deps.tsv").lines() {
            let p: Vec<&str> = l.split('\t').collect();
            if p.len() < 5 {
                continue;
            }
            deps_of.entry((p[0].to_string(), p[1].to_string())).or_default().push(Identity::from_pairs(p[4..].iter().copied()));
        }
        // manifest resolution as in the model: source preference, same public key token
        let resolve = |a: &Identity, kind: OpKind| -> Option<Vec<Identity>> {
            let pref: &[&str] = if kind == OpKind::Uninstall { &["img5-xml"] } else { &["lcu-xml", "ssu", "img5-xml"] };
            let cands = index.get(&ident_idx(a))?;
            for s in pref {
                for (src, file, x) in cands {
                    if src == s && x.public_key_token.eq_ignore_ascii_case(&a.public_key_token) {
                        return Some(deps_of.get(&(src.clone(), file.clone())).cloned().unwrap_or_default());
                    }
                }
            }
            None
        };

        let ops: Vec<(OpKind, Identity)> = read("ops.tsv")
            .lines()
            .map(|l| {
                let p: Vec<&str> = l.split('\t').collect();
                (OpKind::parse(p[0]).expect("op kind"), Identity::from_pairs(p[1..].iter().copied()))
            })
            .collect();
        assert_eq!(ops.len(), 2832);

        let expected: Vec<u64> = read("changelist.tsv")
            .lines()
            .map(|l| u64::from_str_radix(l.split('\t').next().unwrap(), 16).unwrap())
            .collect();
        assert_eq!(expected.len(), 4534);
        let want: HashSet<u64> = expected.iter().copied().collect();

        let got = change_list(&ops, &resolve, &|i| want.contains(&family_hash(i)));
        let got_h: Vec<u64> = got.iter().map(family_hash).collect();
        let positions = got_h.iter().zip(&expected).filter(|(a, b)| a == b).count();
        assert_eq!(got_h.len(), expected.len(), "entries");
        assert_eq!(positions, 4534, "positions equal");
    }

    fn ident_idx(a: &Identity) -> (String, String, String, String) {
        (a.name.to_lowercase(), a.version.clone(), a.arch.to_lowercase(), a.culture_lc())
    }
}

// ---------------------------------------------------------------------------------------------------
// CBS exec order and CSI operation list
//
// Ported from the verified Python models `reference/wcp/exec_model.py` (2832/2832 against `cbs-exec.log`)
// and `reference/wcp/ops_model.py` (2832/2832 against the csi.log operation list); rule text in
// `reference/wcp/OPS.md` (Round 2).
//
// CASE SENSITIVITY: the Python model uses plain dicts/sets, so every key comparison is exact. This port
// does the same. Three key spaces meet and are NOT normalised:
//   * `old` / `new` maps are keyed by the caller (Python: the `.mum` file stem, `update` for update.mum);
//   * children are identities as produced by `parse_pkg_mum` (`Name~token~arch~lang~ver`, name/arch
//     exactly as written in the .mum);
//   * `states` keys are the registry key names under `...\Component Based Servicing\Packages\`.
// A package is only found in `states` / `old` if the spelling matches exactly. In the reference data the
// spellings agree where it matters; callers must not lower-case one side only.
// Exception: the "same base" lookup (name, arch, culture of a package id) used to find the installed
// predecessor is exact too (Python `base()` tuples).
// ---------------------------------------------------------------------------------------------------

/// Kind of the payload of an `<update>` element in a package `.mum`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateKind {
    /// `<component>`: a component (assembly) deployment.
    Component,
    /// `<driver>`.
    Driver,
    /// `<package>`: a child package.
    Package,
}

/// A parsed package manifest: child packages and updates, both in document order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PkgNode {
    /// Child package identities (`Name~31bf3856ad364e35~arch~lang~version`) in document order.
    pub children: Vec<String>,
    /// `(update name, kind of its last component/driver/package child, has <applicable>/<selectable>)`.
    /// Updates with an `<applicable>`/`<selectable>` element (optional features) are never executed.
    pub updates: Vec<(String, Option<UpdateKind>, bool)>,
    /// Updates whose `<applicable>` only detects other updates (`<detectUpdate>`): update name -> the
    /// detected update names (`parent:<name>` for an update of a parent package, `<parent name=…/>`). CBS executes them only when a detected update is
    /// installed (24H2: IIS-StartClient detects IIS-WebServer, off in the image -> "already in the
    /// correct state").
    pub detects: HashMap<String, Vec<String>>,
    /// Updates with a `<selectable>` (optional features) -> their `<detectNone default=…>`: CBS executes
    /// them when the feature is on in the image: state 0x70, or 0xff (not set) with default="true"
    /// (24H2: PowerShell 2.0 MicrosoftWindowsPowerShellV2Root, default on, is unprojected; IIS
    /// features default off stay).
    pub selectables: HashMap<String, bool>,
    /// The parents the package declares (`<package><parent>`): name and arch; a `<detectUpdate><parent>`
    /// names an update of one of them (24H2: IIS-WebServer-AddOn -> IIS-WebServer-Package).
    pub declared_parents: Vec<(String, String)>,
}

/// Package identity string as the Python `idn()`: `name~31bf3856ad364e35~arch~lang~version`,
/// neutral/absent language becomes the empty string.
fn pkg_identity(n: roxmltree::Node) -> String {
    let lang = match n.attribute("language") {
        None | Some("neutral") => "",
        Some(l) => l,
    };
    format!(
        "{}~31bf3856ad364e35~{}~{}~{}",
        n.attribute("name").unwrap_or("None"),
        n.attribute("processorArchitecture").unwrap_or("None"),
        lang,
        n.attribute("version").unwrap_or("None")
    )
}

/// Child element with the given local name (any namespace; manifests use the asm.v3 default namespace).
fn child_el<'a, 'b>(n: roxmltree::Node<'a, 'b>, name: &str) -> Option<roxmltree::Node<'a, 'b>> {
    n.children().find(|c| c.is_element() && c.tag_name().name() == name)
}

/// Parses a package `.mum`. Returns the identity of the root `assemblyIdentity` and the node.
/// Only the first `<package>` element is read; a manifest without one yields an empty node.
pub fn parse_pkg_mum(xml: &str) -> anyhow::Result<(String, PkgNode)> {
    use anyhow::Context;
    let doc = roxmltree::Document::parse(xml).context("parse .mum")?;
    let root = doc.root_element();
    let aid = child_el(root, "assemblyIdentity").context("mum without assemblyIdentity")?;
    let mut node = PkgNode::default();
    if let Some(pk) = child_el(root, "package") {
        for par in pk.children().filter(|c| c.is_element() && c.tag_name().name() == "parent") {
            if let Some(ai) = child_el(par, "assemblyIdentity") {
                node.declared_parents.push((
                    ai.attribute("name").unwrap_or_default().to_ascii_lowercase(),
                    ai.attribute("processorArchitecture").unwrap_or_default().to_ascii_lowercase(),
                ));
            }
        }
        for u in pk.children().filter(|c| c.is_element() && c.tag_name().name() == "update") {
            let mut kind = None;
            // (an <applicable> that only names <updateComponent>s is executed like a plain update: the
            // .NET rollup's updates elevate installed components)
            // (every <applicable> alternative must be elevate-only)
            let apps: Vec<roxmltree::Node> = u.children().filter(|c| c.is_element() && c.tag_name().name() == "applicable").collect();
            let elevate_only = !apps.is_empty()
                && apps.iter().all(|a| {
                    let kids: Vec<roxmltree::Node> = a.children().filter(|c| c.is_element()).collect();
                    // (also <detectUpdate> only: the Safe OS update's packages run with the image's
                    // WinPE-SRT etc. update they detect; analysis, checked against WinRE)
                    !kids.is_empty() && kids.iter().all(|c| matches!(c.tag_name().name(), "updateComponent" | "detectUpdate"))
                });
            let appl = (child_el(u, "applicable").is_some() && !elevate_only) || child_el(u, "selectable").is_some();
            if let Some(sel) = child_el(u, "selectable") {
                let default = child_el(sel, "detectNone").and_then(|d| d.attribute("default")).is_some_and(|v| v.eq_ignore_ascii_case("true"));
                node.selectables.insert(u.attribute("name").unwrap_or_default().to_string(), default);
            }
            if elevate_only {
                let det: Vec<String> = apps
                    .iter()
                    .flat_map(|a| a.children().filter(|c| c.is_element() && c.tag_name().name() == "detectUpdate"))
                    .flat_map(|d| d.children().filter(|c| c.is_element() && matches!(c.tag_name().name(), "update" | "parent")))
                    .filter_map(|x| x.attribute("name").map(|n| if x.tag_name().name() == "parent" { format!("parent:{n}") } else { n.to_string() }))
                    .collect();
                let only_detect = apps.iter().all(|a| a.children().filter(|c| c.is_element()).all(|c| c.tag_name().name() == "detectUpdate"));
                if only_detect && !det.is_empty() {
                    node.detects.insert(u.attribute("name").unwrap_or_default().to_string(), det);
                }
            }
            for c in u.children().filter(|c| c.is_element()) {
                match c.tag_name().name() {
                    "package" => {
                        let ci = child_el(c, "assemblyIdentity").context("package update without assemblyIdentity")?;
                        node.children.push(pkg_identity(ci));
                        kind = Some(UpdateKind::Package);
                    }
                    "component" => kind = Some(UpdateKind::Component),
                    "driver" => kind = Some(UpdateKind::Driver),
                    _ => {}
                }
            }
            node.updates.push((u.attribute("name").unwrap_or_default().to_string(), kind, appl));
        }
    }
    Ok((pkg_identity(aid), node))
}

/// One `Exec: Unprojecting|Installing Package: <package>, Update: <update>` line of the CBS log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecLine {
    /// `Uninstall` = Unprojecting, `Install` = Installing.
    pub kind: OpKind,
    /// Package identity (key of the owning node).
    pub package: String,
    /// Update name (hash-like name of the `<update>` element).
    pub update: String,
}

/// `(name, arch, culture)` of a package id `Name~token~arch~lang~ver` (Python `base()`), exact case.
/// Comma-separated lower-case patterns of a debug environment variable (empty when unset).
fn debug_patterns(var: &str) -> Vec<String> {
    std::env::var(var).map(|v| v.split(',').filter(|x| !x.is_empty()).map(|x| x.to_ascii_lowercase()).collect()).unwrap_or_default()
}

/// `name~arch~culture` of a package identity, lower case.
fn base_key(p: &str) -> String {
    let (n, a, l) = pkg_base(p);
    format!("{n}~{a}~{l}").to_ascii_lowercase()
}

fn pkg_base(p: &str) -> (&str, &str, &str) {
    let mut it = p.split('~');
    let name = it.next().unwrap_or("");
    let _tok = it.next();
    let arch = it.next().unwrap_or("");
    let lang = it.next().unwrap_or("");
    (name, arch, lang)
}

struct ExecCtx<'a> {
    old: &'a HashMap<String, PkgNode>,
    new: &'a HashMap<String, PkgNode>,
    states: &'a HashMap<String, u32>,
    /// image package -> (update name lower case -> state) from `Packages\<package>\Updates`
    update_states: &'a HashMap<String, HashMap<String, u32>>,
    /// update name (lower case) -> the packages (image and update) that have an update of that name
    update_index: HashMap<String, Vec<String>>,
    /// package -> the packages (image and update) that name it as a child
    parents: HashMap<String, Vec<String>>,
    /// name~arch~culture (lower case) of the packages in the image
    image_bases: HashSet<String>,
    /// name~arch~culture (lower case) -> the image packages with recorded update states, in lookup
    /// precedence: installed (0x70) first, then the highest build revision, then the key
    ustate_bases: HashMap<String, Vec<String>>,
    intended: &'a dyn Fn(&str) -> bool,
    /// the plan has the package (installed or staged)
    planned: &'a dyn Fn(&str) -> bool,
    /// LEAN11_DEBUG_UPD / LEAN11_DEBUG_UPASS: comma-separated lower-case substrings of update /
    /// package names whose decisions are traced to stderr
    debug_upd: Vec<String>,
    debug_upass: Vec<String>,
    target: HashSet<String>,
    uv: HashSet<String>,
    iv: HashSet<String>,
    out: Vec<ExecLine>,
}

impl ExecCtx<'_> {
    /// Merged view (`M = dict(O); M.update(N)`): new wins.
    fn merged(&self, n: &str) -> Option<&PkgNode> {
        self.new.get(n).or_else(|| self.old.get(n))
    }

    /// CBS skips a package whose start and target state are both absent, and its subtree: a rollup's
    /// root names every edition's wrapper, only the image's edition is walked (24H2: the U-pass reaches
    /// EditionSpecific-Professional 26100.1 through ProfessionalEdition, not OSClient-Layer-Data through
    /// another edition first).
    fn present(&self, n: &str) -> bool {
        self.states.get(n).is_some_and(|s| *s != 0) || (self.planned)(n)
    }

    fn target_walk(&mut self, n: &str) {
        if !self.target.insert(n.to_string()) {
            return;
        }
        let kids: Vec<String> = self.merged(n).map(|m| m.children.clone()).unwrap_or_default();
        for c in &kids {
            self.target_walk(c);
        }
    }

    /// The recorded state of update `u` for package `n`: in `n` itself or an image package of the same
    /// name, arch and culture.
    fn update_state(&self, n: &str, u: &str) -> Option<u32> {
        let ul = u.to_ascii_lowercase();
        if let Some(v) = self.update_states.get(n).and_then(|st| st.get(&ul)) {
            return Some(*v);
        }
        self.ustate_bases
            .get(&base_key(n))
            .into_iter()
            .flatten()
            .find_map(|p| self.update_states.get(p).and_then(|st| st.get(&ul)).copied())
    }

    /// Whether update `u` of package `n` (node `node`) is on in the image, as CBS decides it: state
    /// 0x70 = on, another recorded state but 0xff = off; not set (0xff or none): an optional feature's
    /// `<detectNone default>` and its applicability, the updates it detects (`<detectUpdate>`: own
    /// `<update>` or a parent package's `<parent>`) being on. 24H2: IIS-StaticContent (default on)
    /// detects IIS-CommonHttpFeatures -> IIS-WebServer -> IIS-WebServerRole (default off): off;
    /// MicrosoftWindowsPowerShellV2 detects MicrosoftWindowsPowerShellV2Root (default on): on.
    /// Without any information an update counts as on (WinRE's Safe OS packages).
    fn update_on(&self, n: &str, node: &PkgNode, u: &str, depth: u32) -> bool {
        let r = self.update_on_inner(n, node, u, depth);
        if !self.debug_upd.is_empty() && self.debug_upd.iter().any(|x| u.to_ascii_lowercase().contains(x.as_str())) {
            eprintln!("UPD {depth} {n} {u} st={:?} sel={:?} det={:?} -> {r}", self.update_state(n, u), node.selectables.get(u), node.detects.get(u));
        }
        r
    }

    fn update_on_inner(&self, n: &str, node: &PkgNode, u: &str, depth: u32) -> bool {
        match self.update_state(n, u) {
            Some(0x70) => return true,
            Some(v) if v != 0xff => return false,
            _ => {}
        }
        if node.selectables.get(u) == Some(&false) {
            return false;
        }
        match node.detects.get(u) {
            Some(det) if depth < 8 => self.detected_depth(n, det, depth + 1),
            _ => true,
        }
    }

    fn detected_depth(&self, n: &str, det: &[String], depth: u32) -> bool {
        let base = pkg_base(n);
        let mut any = false;
        for d in det {
            let (parent, name) = match d.strip_prefix("parent:") {
                Some(x) => (true, x),
                None => (false, d.as_str()),
            };
            // (the packages that carry the detected update: this package and its image versions, or any
            // package for a parent's update; not a node that detects the same parent update again, a
            // language version of the same detection)
            // (a <parent> is an update of a parent package: one the package declares, or one that has it as
            // a child)
            let parents: Vec<&String> = self.parents.get(n).into_iter().flatten().collect();
            let declared: &[(String, String)] = self.old.get(n).or_else(|| self.new.get(n)).map(|x| x.declared_parents.as_slice()).unwrap_or(&[]);
            for p in self.update_index.get(&name.to_ascii_lowercase()).into_iter().flatten() {
                if parent {
                    let (pn, pa, pl) = pkg_base(p);
                    // (a declared parent counts when the image has it: the LCU also carries parents of
                    // other editions and languages, e.g. NanoServer-IIS-Internal ar-SA; and in the
                    // package's culture or neutral: Browser's SMB1Protocol is the neutral SMB1 package's,
                    // not the de-DE language package's, which has no state)
                    let decl = declared.iter().any(|(dn, da)| pn.eq_ignore_ascii_case(dn) && pa.eq_ignore_ascii_case(da))
                        && (pl.is_empty() || pl.eq_ignore_ascii_case(base.2))
                        && self.image_bases.contains(&base_key(p));
                    if !decl && !parents.contains(&p) {
                        continue;
                    }
                } else if p.as_str() != n && pkg_base(p) != base {
                    continue;
                }
                let Some(node) = self.old.get(p).or_else(|| self.new.get(p)) else { continue };
                if node.detects.get(name).is_some_and(|d2| d2.iter().any(|x| x.strip_prefix("parent:") == Some(name))) {
                    continue;
                }
                any = true;
                if self.update_on(p, node, name, depth) {
                    return true;
                }
            }
        }
        !any
    }

    fn push_updates(&mut self, node: &PkgNode, kind: OpKind, n: &str) {
        for (u, k, appl) in &node.updates {
            let gated = node.detects.contains_key(u) || node.selectables.contains_key(u);
            if gated && !self.update_on(n, node, u, 0) {
                continue;
            }
            let on = gated || !*appl;
            if matches!(k, Some(UpdateKind::Component) | Some(UpdateKind::Driver)) && on {
                self.out.push(ExecLine { kind, package: n.to_string(), update: u.clone() });
            }
        }
    }

    /// U-pass: DFS preorder over the OLD tree; unproject installed (0x70) packages outside the target tree.
    fn upass(&mut self, n: &str) {
        if !self.debug_upass.is_empty() && self.debug_upass.iter().any(|x| n.to_ascii_lowercase().contains(x.as_str())) {
            eprintln!("UPASS {n} seen={} st={:?} target={} old={} out={}", self.uv.contains(n), self.states.get(n), self.target.contains(n), self.old.contains_key(n), self.out.len());
        }
        if !self.uv.insert(n.to_string()) {
            return;
        }
        let old = self.old;
        let Some(node) = old.get(n) else { return };
        if self.states.get(n) == Some(&0x70) && !self.target.contains(n) {
            self.push_updates(node, OpKind::Uninstall, n);
        }
        for c in &node.children {
            self.upass(c);
        }
    }

    /// I-pass: DFS preorder over the merged tree; install new packages that are not in the image
    /// registry and that are intended to be `Installed`.
    fn ipass(&mut self, n: &str) {
        if !self.present(n) {
            return;
        }
        if !self.iv.insert(n.to_string()) {
            return;
        }
        let (old, new) = (self.old, self.new);
        let Some(m) = new.get(n).or_else(|| old.get(n)) else { return };
        if let Some(nn) = new.get(n)
            && !self.states.contains_key(n) && (self.intended)(n) {
                self.push_updates(nn, OpKind::Install, n);
            }
        for c in &m.children {
            self.ipass(c);
        }
    }
}

/// Derives the CBS `Exec` line order (Python `exec_model.build()`).
///
/// * `old`: packages of the image (`img-mum`), `new`: target packages including the `"update"` root;
/// * `states`: image `CurrentState` per package key (a package missing here counts as "not in the registry");
/// * `intended_installed(id)`: packages.txt says the new package `id` is `Installed` (not `Staged`).
///
/// For every root R (direct child of `update`, in order): U-pass over the old trees of the installed
/// predecessors (same name/arch/culture, CurrentState 0x70, highest build revision first) of every node
/// in R's new tree (global visited set), then the I-pass over R's tree.
/// All lookups are case-sensitive, see the section comment.
pub fn exec_order(
    old: &HashMap<String, PkgNode>,
    new: &HashMap<String, PkgNode>,
    states: &HashMap<String, u32>,
    intended_installed: &dyn Fn(&str) -> bool,
) -> Vec<ExecLine> {
    exec_order_with(old, new, states, &HashMap::new(), &[], intended_installed, &|_| true)
}

/// [`exec_order`] with the image's update states (`Packages\<package>\Updates`), which decide the
/// detect-only updates.
pub fn exec_order_with(
    old: &HashMap<String, PkgNode>,
    new: &HashMap<String, PkgNode>,
    states: &HashMap<String, u32>,
    update_states: &HashMap<String, HashMap<String, u32>>,
    pre_roots: &[String],
    intended_installed: &dyn Fn(&str) -> bool,
    planned: &dyn Fn(&str) -> bool,
) -> Vec<ExecLine> {
    let mut cx = ExecCtx {
        old,
        new,
        states,
        update_states,
        update_index: {
            let mut ix: HashMap<String, Vec<String>> = HashMap::new();
            for (p, node) in old.iter().chain(new.iter()) {
                for (u, _, _) in &node.updates {
                    ix.entry(u.to_ascii_lowercase()).or_default().push(p.clone());
                }
            }
            for v in ix.values_mut() {
                v.sort();
                v.dedup();
            }
            ix
        },
        image_bases: old.keys().chain(update_states.keys()).map(|k| base_key(k)).collect(),
        ustate_bases: {
            let mut ix: HashMap<String, Vec<String>> = HashMap::new();
            for p in update_states.keys() {
                ix.entry(base_key(p)).or_default().push(p.clone());
            }
            let rev = |p: &str| p.rsplit('.').next().and_then(|r| r.parse::<i64>().ok()).unwrap_or(0);
            for v in ix.values_mut() {
                v.sort_by(|a, b| {
                    (states.get(a.as_str()) != Some(&0x70))
                        .cmp(&(states.get(b.as_str()) != Some(&0x70)))
                        .then_with(|| rev(b).cmp(&rev(a)))
                        .then_with(|| a.cmp(b))
                });
            }
            ix
        },
        parents: {
            let mut pa: HashMap<String, Vec<String>> = HashMap::new();
            for (p, node) in old.iter().chain(new.iter()) {
                for c in &node.children {
                    pa.entry(c.clone()).or_default().push(p.clone());
                }
            }
            for v in pa.values_mut() {
                v.sort();
                v.dedup();
            }
            pa
        },
        intended: intended_installed,
        planned,
        debug_upd: debug_patterns("LEAN11_DEBUG_UPD"),
        debug_upass: debug_patterns("LEAN11_DEBUG_UPASS"),
        target: HashSet::new(),
        uv: HashSet::new(),
        iv: HashSet::new(),
        out: Vec::new(),
    };
    cx.target_walk("update");
    // a combined session's checkpoint root runs first, outside the update's target tree: one DFS over
    // its tree, every image package (0x70) it reaches that the update's tree does not keep is
    // unprojected, every new package to install is installed, in that one order (DISM 24H2: MCUpdate and
    // Pluton 26100.1 at DFS 122/124, then HardwareAccelerators-Core 26100.1150 at 127)
    for pr in pre_roots {
        let mut seen: HashSet<String> = HashSet::new();
        let mut stack: Vec<String> = vec![pr.clone()];
        while let Some(n) = stack.pop() {
            if !seen.insert(n.clone()) {
                continue;
            }
            // (CBS skips a package whose start and target state are both absent, and its subtree: the
            // checkpoint root names every edition's wrapper, only the image's edition is walked)
            if n != *pr && !cx.present(&n) {
                continue;
            }
            if cx.states.get(n.as_str()) == Some(&0x70) && !cx.target.contains(&n) && cx.uv.insert(n.clone())
                && let Some(node) = old.get(&n)
            {
                cx.push_updates(node, OpKind::Uninstall, &n);
            }
            if let Some(nn) = new.get(&n)
                && !cx.states.contains_key(n.as_str())
                && (cx.intended)(&n)
                && cx.iv.insert(n.clone())
            {
                cx.push_updates(nn, OpKind::Install, &n);
            }
            if let Some(m) = cx.merged(&n) {
                stack.extend(m.children.iter().rev().cloned());
            }
        }
    }
    let roots: Vec<String> = new.get("update").map(|u| u.children.clone()).unwrap_or_default();

    // installed (0x70) packages by (name, arch, culture), in state-key order is irrelevant: sorted below
    let mut inst_by: HashMap<(&str, &str, &str), Vec<&str>> = HashMap::new();
    for (p, s) in states {
        if *s == 0x70 {
            inst_by.entry(pkg_base(p)).or_default().push(p);
        }
    }
    // last dotted component = build revision, descending (Python: key=-int(p.rsplit('.',1)[1]))
    let rev = |p: &str| p.rsplit('.').next().and_then(|r| r.parse::<i64>().ok()).unwrap_or(0);
    for v in inst_by.values_mut() {
        v.sort_by(|a, b| rev(b).cmp(&rev(a)).then_with(|| a.cmp(b)));
    }

    // new tree of every root with a global visited set (merged view)
    fn newdfs(cx: &ExecCtx, n: &str, depth: u32, seen: &mut HashSet<String>, acc: &mut Vec<String>) {
        if depth > 0 && !cx.present(n) {
            return;
        }
        if !seen.insert(n.to_string()) {
            return;
        }
        acc.push(n.to_string());
        if let Some(m) = cx.merged(n) {
            for c in &m.children {
                newdfs(cx, c, depth + 1, seen, acc);
            }
        }
    }
    let mut nseen = HashSet::new();
    for (ri, r) in roots.iter().enumerate() {
        let mut acc = Vec::new();
        newdfs(&cx, r, 0, &mut nseen, &mut acc);
        let _ = ri;
        for n in &acc {
            if let Some(list) = inst_by.get(&pkg_base(n)) {
                for o in list {
                    if *o != n.as_str() {
                        cx.upass(o);
                    }
                }
            }
        }
        cx.ipass(r);
    }
    cx.out
}

/// Builds the CSI operation list from the exec lines (Python `ops_model.build()`): lines are grouped by the
/// identity of their top-level component (key = name, version, arch, type, culture; exact case), groups in
/// order of first appearance; inside a group all uninstalls come first, then all installs (each in exec
/// order). `tlc` maps an exec line to the identities of its components/drivers in manifest order (CBS
/// writes one exec line per deployment: 24H2 MicrosoftWindowsPowerShellV2 has PowerShell-V2-Deployment
/// and its WOW64 twin); lines without any are dropped.
pub fn csi_ops(exec: &[ExecLine], tlc: &dyn Fn(&ExecLine) -> Vec<Identity>) -> Vec<(OpKind, Identity)> {
    type Key = (String, String, String, Option<String>, Option<String>);
    let mut groups: HashMap<Key, usize> = HashMap::new();
    let mut lists: Vec<(Vec<Identity>, Vec<Identity>)> = Vec::new(); // (uninstalls, installs)
    for l in exec {
        for id in tlc(l) {
            let key = (id.name.clone(), id.version.clone(), id.arch.clone(), id.type_.clone(), id.culture.clone());
            let gi = *groups.entry(key).or_insert_with(|| {
                lists.push((Vec::new(), Vec::new()));
                lists.len() - 1
            });
            match l.kind {
                OpKind::Uninstall => lists[gi].0.push(id),
                OpKind::Install => lists[gi].1.push(id),
            }
        }
    }
    let mut out = Vec::new();
    for (u, i) in lists {
        out.extend(u.into_iter().map(|x| (OpKind::Uninstall, x)));
        out.extend(i.into_iter().map(|x| (OpKind::Install, x)));
    }
    out
}

#[cfg(test)]
mod exec_tests {
    use super::*;

    const NS: &str = "urn:schemas-microsoft-com:asm.v3";

    #[test]
    fn parse_mum_identity_and_updates() {
        let xml = format!(
            r#"<assembly xmlns="{NS}"><assemblyIdentity name="P" version="1.0.0.5" processorArchitecture="amd64" language="neutral"/>
<package><update name="a"><package><assemblyIdentity name="C" version="1.0.0.4" processorArchitecture="amd64" language="de-DE"/></package></update>
<update name="b"><component><assemblyIdentity name="X"/></component></update>
<update name="c"><driver/><applicable/></update></package></assembly>"#
        );
        let (id, n) = parse_pkg_mum(&xml).unwrap();
        assert_eq!(id, "P~31bf3856ad364e35~amd64~~1.0.0.5");
        assert_eq!(n.children, ["C~31bf3856ad364e35~amd64~de-DE~1.0.0.4"]);
        assert_eq!(
            n.updates,
            [
                ("a".to_string(), Some(UpdateKind::Package), false),
                ("b".to_string(), Some(UpdateKind::Component), false),
                ("c".to_string(), Some(UpdateKind::Driver), true)
            ]
        );
    }

    #[test]
    fn detect_only_update_runs_with_its_detected_update() {
        // R1 (installed) -> R2: update "client" detects "server"; server off (0xff, default off) in the
        // image -> no exec line for either (CBS: already in the correct state); server on (0x70) -> both run
        let xml = |v: u32| {
            format!(
                r#"<assembly xmlns="{NS}"><assemblyIdentity name="R" version="1.0.0.{v}" processorArchitecture="amd64" language="neutral"/>
<package><update name="server"><selectable disposition="staged"><detectNone default="false"/></selectable><component><assemblyIdentity name="S"/></component></update>
<update name="client"><applicable disposition="detect"><detectUpdate><update name="server"/></detectUpdate></applicable><component><assemblyIdentity name="C"/></component></update></package></assembly>"#
            )
        };
        let (r1, n1) = parse_pkg_mum(&xml(1)).unwrap();
        let (r2, n2) = parse_pkg_mum(&xml(2)).unwrap();
        assert_eq!(n1.detects.get("client").map(|v| v.as_slice()), Some(&["server".to_string()][..]));
        let old: HashMap<String, PkgNode> = [(r1.clone(), n1)].into_iter().collect();
        let mut root = PkgNode::default();
        root.children.push(r2.clone());
        let new: HashMap<String, PkgNode> = [(r2.clone(), n2), ("update".to_string(), root)].into_iter().collect();
        let states: HashMap<String, u32> = [(r1.clone(), 0x70)].into_iter().collect();
        // (server is an optional feature, default off: 0xff = not set = off, and client follows it)
        for (st, want) in [(0xffu32, Vec::<&str>::new()), (0x70, vec!["server", "client"])] {
            let us: HashMap<String, HashMap<String, u32>> =
                [(r1.clone(), [("server".to_string(), st), ("client".to_string(), st)].into_iter().collect())].into_iter().collect();
            let got = exec_order_with(&old, &new, &states, &us, &[], &|_| true, &|_| true);
            let uninst: Vec<&str> = got.iter().filter(|l| l.kind == OpKind::Uninstall).map(|l| l.update.as_str()).collect();
            let inst: Vec<&str> = got.iter().filter(|l| l.kind == OpKind::Install).map(|l| l.update.as_str()).collect();
            assert_eq!(uninst, want, "uninstall, server state {st:#x}");
            assert_eq!(inst, want, "install, server state {st:#x}");
        }
    }

    #[test]
    fn exec_small_tree() {
        // update -> R2; installed predecessor R1 (0x70) with child K1 (0x70) that disappears.
        let node = |ch: &[&str], ups: &[&str]| PkgNode {
            children: ch.iter().map(|s| s.to_string()).collect(),
            updates: ups.iter().map(|u| (u.to_string(), Some(UpdateKind::Component), false)).collect(),
            detects: HashMap::new(),
            selectables: HashMap::new(),
            declared_parents: Vec::new(),
        };
        let r = |v: u32| format!("R~31bf3856ad364e35~amd64~~1.0.0.{v}");
        let k = |v: u32| format!("K~31bf3856ad364e35~amd64~~1.0.0.{v}");
        let old: HashMap<String, PkgNode> =
            [(r(1), node(&[k(1).as_str()], &["r1"])), (k(1), node(&[], &["k1"]))].into_iter().collect();
        let new: HashMap<String, PkgNode> = [
            ("update".to_string(), node(&[r(2).as_str()], &[])),
            (r(2), node(&[k(2).as_str()], &["r2"])),
            (k(2), node(&[], &["k2"])),
        ]
        .into_iter()
        .collect();
        let states: HashMap<String, u32> = [(r(1), 0x70), (k(1), 0x70)].into_iter().collect();
        let got = exec_order(&old, &new, &states, &|_| true);
        let s: Vec<(OpKind, &str)> = got.iter().map(|l| (l.kind, l.update.as_str())).collect();
        assert_eq!(
            s,
            [
                (OpKind::Uninstall, "r1"),
                (OpKind::Uninstall, "k1"),
                (OpKind::Install, "r2"),
                (OpKind::Install, "k2")
            ]
        );
    }

    /// Full reference run. `LEAN11_CSI_REF=<repo>/reference cargo test -p lean11-core exec_order -- --ignored`.
    #[test]
    #[ignore]
    fn exec_order_and_ops_match_reference_2832() {
        let root = std::env::var("LEAN11_CSI_REF").expect("LEAN11_CSI_REF");
        let root = std::path::Path::new(&root);
        let cb = root.join("cbsorder");
        let text = |p: &std::path::Path| String::from_utf8_lossy(&std::fs::read(p).unwrap_or_else(|e| panic!("{p:?}: {e}"))).into_owned();

        let load = |dir: &str| -> HashMap<String, PkgNode> {
            let mut m = HashMap::new();
            for e in std::fs::read_dir(cb.join(dir)).unwrap() {
                let p = e.unwrap().path();
                if p.extension().and_then(|x| x.to_str()) != Some("mum") {
                    continue;
                }
                let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
                let (_id, n) = parse_pkg_mum(&text(&p)).unwrap_or_else(|e| panic!("{p:?}: {e:#}"));
                m.insert(stem, n);
            }
            m
        };
        let old = load("img-mum");
        let new = load("mum");
        assert!(new.contains_key("update"));

        // reg_states: `[\Microsoft\...\Packages\<id>]` then `"CurrentState"=dword:xx`
        let pre = "[\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages\\";
        let mut states: HashMap<String, u32> = HashMap::new();
        let mut cur: Option<String> = None;
        for l in text(&cb.join("base-SOFTWARE.reg")).lines() {
            if let Some(rest) = l.strip_prefix(pre) {
                let n = rest.trim();
                let n = &n[..n.len().saturating_sub(1)];
                cur = if n.contains('\\') { None } else { Some(n.to_string()) };
            } else if l.starts_with("\"CurrentState\"")
                && let Some(c) = &cur {
                    let v = l.split(':').nth(1).unwrap().trim();
                    states.insert(c.clone(), u32::from_str_radix(v, 16).unwrap());
                }
        }
        let intended: HashSet<String> = text(&cb.join("packages.txt"))
            .lines()
            .filter_map(|l| {
                let mut c = l.split('\t');
                let (a, b) = (c.next()?, c.next()?);
                (b == "Installed").then(|| a.to_string())
            })
            .collect();

        let got = exec_order(&old, &new, &states, &|p| intended.contains(p));

        // oracle: cbs-exec.log from line 40400
        let re = regex::Regex::new(
            r"CBS    Exec: (Unprojecting|Installing) Package: ([^\s,]+), Update: ([\w.-]+), (?:Un)?[Ii]nstallDeployment:",
        )
        .unwrap();
        let mut oracle: Vec<ExecLine> = Vec::new();
        for (i, l) in text(&cb.join("cbs-exec.log")).lines().enumerate() {
            if i + 1 < 40400 {
                continue;
            }
            if let Some(m) = re.captures(l) {
                oracle.push(ExecLine {
                    kind: if &m[1] == "Unprojecting" { OpKind::Uninstall } else { OpKind::Install },
                    package: m[2].to_string(),
                    update: m[3].to_string(),
                });
            }
        }
        assert_eq!(oracle.len(), 2832, "oracle lines");
        assert_eq!(got.len(), oracle.len(), "model lines");
        let eq = got.iter().zip(&oracle).filter(|(a, b)| a == b).count();
        assert_eq!(eq, 2832, "exec positions equal");

        // CSI ops: tlc identity per exec line from exec_tlc.tsv (kind, package, update, key=value...)
        let mut tlc: HashMap<(String, String), Identity> = HashMap::new();
        for l in text(&root.join("wcp").join("exec_tlc.tsv")).lines() {
            let p: Vec<&str> = l.split('\t').collect();
            if p.len() < 4 {
                continue;
            }
            tlc.insert((p[1].to_string(), p[2].to_string()), Identity::from_pairs(p[3..].iter().copied()));
        }
        let ops = csi_ops(&got, &|l| tlc.get(&(l.package.clone(), l.update.clone())).cloned().into_iter().collect());
        let want: Vec<(OpKind, Identity)> = text(&root.join("wcp").join("ops.tsv"))
            .lines()
            .map(|l| {
                let p: Vec<&str> = l.split('\t').collect();
                (OpKind::parse(p[0]).expect("op kind"), Identity::from_pairs(p[1..].iter().copied()))
            })
            .collect();
        assert_eq!(want.len(), 2832);
        assert_eq!(ops.len(), want.len(), "ops");
        // ops.tsv holds the top identity of the manifest (case/culture normalised like the model's index)
        let same = ops
            .iter()
            .zip(&want)
            .filter(|((ka, a), (kb, b))| {
                ka == kb
                    && a.name.eq_ignore_ascii_case(&b.name)
                    && a.version == b.version
                    && a.arch.eq_ignore_ascii_case(&b.arch)
                    && a.culture_lc() == b.culture_lc()
            })
            .count();
        assert_eq!(same, 2832, "csi ops positions equal");
    }
}
