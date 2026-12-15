//! The order in which the MOF installer compiles (and lists in `Autorecover MOFs`) the queued MOF
//! files: mofd.dll 26100.10068 `CMOFInstaller::DetermineInstallOrder` (docs/re/ai-queue.md,
//! model scripts/re/regress/moforder.py). Frida trace 25H2 and DISM's lists 24H2/25H2/26H2: exact.
//!
//! - The queued files sit in a map keyed by the manifest's `<mof name>` (unexpanded, e.g.
//!   `$(runtime.system32)\wbem\x.mof` before `$(runtime.wbem)\y.mof`), compared case-insensitively.
//! - Dependencies between leaf names: hard-coded edges, and `QueueComponent` chains the MOFs of
//!   each component in manifest order (each one waits for the one before it).
//! - Passes until nothing changes: the files defining classes whose requirements are met (each
//!   dependency leaf ordered, each superclass available), then the files with instances whose
//!   classes are available, then the files without class definitions. A class is available when
//!   no queued file defines it (the repository has it) or a defining file is already ordered.

use std::collections::{HashMap, HashSet};

/// One queued MOF file.
#[derive(Clone, Debug)]
pub struct QueuedMof {
    /// `<mof name>` of the manifest (unexpanded)
    pub raw: String,
    /// the component it belongs to (MOFs of one component are chained in their given order)
    pub component: usize,
    /// file text (None: not readable, it waits for nothing and defines nothing)
    pub text: Option<String>,
}

const HARD: [(&str, &str); 5] = [
    ("portabledevicewiacompat.mof", "mswmdm.mof"),
    ("portabledevicewiacompat.mof", "sstpsvc.mof"),
    ("storagewmi.mof", "iscsiwmiv2.mof"),
    ("mispace.mof", "storagewmi.mof"),
    ("storagewmi.mfl", "iscsiwmiv2.mfl"),
];

fn leaf(raw: &str) -> String {
    raw.rsplit(['\\', '/']).next().unwrap_or(raw).to_ascii_lowercase()
}

/// `#pragma namespace` argument relative to the current namespace (as mofd resolves it for the
/// order maps: a leading `\\server\` is dropped).
fn norm_ns(cur: &str, arg: &str) -> String {
    let a = arg.replace("\\\\", "\\").replace('/', "\\");
    if a.starts_with('\\') {
        let a = a.trim_start_matches('\\');
        return a.split_once('\\').map_or(a, |x| x.1).to_ascii_lowercase();
    }
    if cur.is_empty() { a.to_ascii_lowercase() } else { format!("{cur}\\{a}").to_ascii_lowercase() }
}

/// (class definitions (namespace, class, superclass), instances (namespace, class)) of a MOF.
type Maps = (Vec<(String, String, Option<String>)>, Vec<(String, String)>);

fn maps(text: &str) -> Maps {
    use super::mof::{parse_mof, Node};
    let (mut defs, mut insts) = (Vec::new(), Vec::new());
    let nodes = match parse_mof(text) {
        Ok(n) => n,
        Err(e) => {
            // (ordered like a file without classes: it waits for nothing and nothing waits for it)
            log::warn!("MOF install order: unparsable MOF ({e}), ordered without its classes");
            return (defs, insts);
        }
    };
    let mut ns = "root\\default".to_string();
    for n in nodes {
        match n {
            Node::Pragma(p) if p.name == "namespace" => {
                if let Some(a) = p.args.first() {
                    ns = norm_ns(&ns, a);
                }
            }
            Node::Class(c) => defs.push((ns.clone(), c.name.to_ascii_lowercase(), c.sup.map(|s| s.to_ascii_lowercase()))),
            Node::Inst(i) if !i.cls.eq_ignore_ascii_case("__namespace") => insts.push((ns.clone(), i.cls.to_ascii_lowercase())),
            _ => {}
        }
    }
    (defs, insts)
}

/// The install order: indices into `mofs` (each file once, the first of equal names).
pub fn install_order(mofs: &[QueuedMof]) -> Vec<usize> {
    // the queued map: one file per name, case-insensitive name order
    let mut files: Vec<usize> = Vec::new();
    let mut seen = HashSet::new();
    for (i, m) in mofs.iter().enumerate() {
        if seen.insert(m.raw.to_ascii_lowercase()) {
            files.push(i);
        }
    }
    files.sort_by_key(|&i| mofs[i].raw.to_ascii_lowercase());
    let mut deps: HashMap<String, Vec<String>> = HashMap::new();
    for (a, b) in HARD {
        deps.entry(a.to_string()).or_default().push(b.to_string());
    }
    let mut last: HashMap<usize, String> = HashMap::new();
    for m in mofs {
        let l = leaf(&m.raw);
        // (leaf names like mofd's maps; a name repeated in its component adds no edge to itself)
        if let Some(prev) = last.insert(m.component, l.clone())
            && prev != l
        {
            deps.entry(l).or_default().push(prev);
        }
    }
    let queued_leaf: HashSet<String> = files.iter().map(|&i| leaf(&mofs[i].raw)).collect();
    let info: HashMap<usize, Maps> = files.iter().map(|&i| (i, mofs[i].text.as_deref().map(maps).unwrap_or_default())).collect();
    let mut providers: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for &i in &files {
        for (ns, cls, _) in &info[&i].0 {
            providers.entry((ns.clone(), cls.clone())).or_default().push(i);
        }
    }
    let with_defs: Vec<usize> = files.iter().copied().filter(|i| !info[i].0.is_empty()).collect();
    let with_insts: Vec<usize> = files.iter().copied().filter(|i| !info[i].1.is_empty()).collect();
    let no_defs: Vec<usize> = files.iter().copied().filter(|i| info[i].0.is_empty()).collect();
    let mut ordered: Vec<usize> = Vec::new();
    let mut oset: HashSet<usize> = HashSet::new();
    let mut oleaf: HashSet<String> = HashSet::new();
    let ready = |f: usize, oset: &HashSet<usize>, oleaf: &HashSet<String>| -> bool {
        if oset.contains(&f) {
            return false;
        }
        if deps.get(&leaf(&mofs[f].raw)).is_some_and(|d| d.iter().any(|d| queued_leaf.contains(d) && !oleaf.contains(d))) {
            return false;
        }
        let avail = |ns: &str, cls: &str| providers.get(&(ns.to_string(), cls.to_string())).is_none_or(|pv| pv.iter().any(|x| *x == f || oset.contains(x)));
        let (defs, insts) = &info[&f];
        defs.iter().all(|(ns, _, sup)| sup.as_deref().is_none_or(|s| avail(ns, s))) && insts.iter().all(|(ns, cls)| avail(ns, cls))
    };
    loop {
        let mut progress = false;
        for list in [&with_defs, &with_insts] {
            for &f in list {
                if ready(f, &oset, &oleaf) {
                    ordered.push(f);
                    oset.insert(f);
                    oleaf.insert(leaf(&mofs[f].raw));
                    progress = true;
                }
            }
        }
        for &f in &no_defs {
            if oset.insert(f) {
                ordered.push(f);
                oleaf.insert(leaf(&mofs[f].raw));
                progress = true;
            }
        }
        if ordered.len() == files.len() || !progress {
            break;
        }
    }
    // (unresolvable requirements: the rest in map order)
    for &f in &files {
        if oset.insert(f) {
            ordered.push(f);
        }
    }
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(raw: &str, component: usize, text: &str) -> QueuedMof {
        QueuedMof { raw: raw.into(), component, text: Some(text.into()) }
    }

    /// DISM reference: LEAN11_MOF_TEST=<chains.json>|<raw.json>|<files root>|<ar.json>|<version>[;...]
    /// (chains/raw from scripts/re/regress/mofchain.py: per component the expanded MOF paths and
    /// expanded -> manifest name; files root with Windows/ and Program Files/; ar.json: DISM's new
    /// Autorecover entries per version)
    #[test]
    #[ignore]
    fn matches_dism_autorecover_order() {
        let spec = std::env::var("LEAN11_MOF_TEST").expect("LEAN11_MOF_TEST");
        for one in spec.split(';') {
            let f: Vec<&str> = one.split('|').collect();
            let chains: Vec<Vec<String>> = serde_json::from_str(&std::fs::read_to_string(f[0]).unwrap()).unwrap();
            let raw: HashMap<String, String> = serde_json::from_str(&std::fs::read_to_string(f[1]).unwrap()).unwrap();
            let ar: HashMap<String, Vec<String>> = serde_json::from_str(&std::fs::read_to_string(f[3]).unwrap()).unwrap();
            let want: Vec<String> = ar[f[4]].iter().map(|s| s.to_ascii_lowercase()).collect();
            let mut m = Vec::new();
            for (c, chain) in chains.iter().enumerate() {
                for p in chain {
                    let rel = p.replace("%windir%", "Windows").replace("%programfiles%", "Program Files").replace('\\', "/");
                    let mut cur = std::path::PathBuf::from(f[2]);
                    for part in rel.split('/') {
                        let e = std::fs::read_dir(&cur).unwrap().flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(part));
                        cur = e.map_or(cur.join(part), |e| e.path());
                    }
                    let text = std::fs::read(&cur).ok().and_then(|b| super::super::mof::read_mof(&b).ok());
                    m.push(QueuedMof { raw: raw[p].clone(), component: c, text });
                }
            }
            let got: Vec<String> = install_order(&m).into_iter().map(|i| crate::sxs_payload::autorecover_mof_path(&m[i].raw).to_ascii_lowercase()).collect();
            for (a, b) in got.iter().zip(&want) {
                eprintln!("{} {a:60} {b}", if a == b { " " } else { "*" });
            }
            assert_eq!(got, want, "{}", f[4]);
        }
    }

    #[test]
    fn namespace_and_repeated_names() {
        assert_eq!(norm_ns("root\\default", "\\\\.\\root\\cimv2"), "root\\cimv2");
        assert_eq!(norm_ns("root\\default", "\\\\root"), "root");
        assert_eq!(norm_ns("root", "wmi"), "root\\wmi");
        // the same MOF twice in a component: no self-wait, both components' files get ordered
        let q = |raw: &str, component| QueuedMof { raw: raw.into(), component, text: None };
        let m = [q("a.mof", 0), q("a.mof", 0), q("b.mof", 0)];
        assert_eq!(install_order(&m), vec![0, 2]);
    }

    #[test]
    fn raw_names_chains_and_requirements() {
        let m = vec![
            // system32\wbem sorts before $(runtime.wbem)
            q(r"$(runtime.wbem)\a.mof", 0, "#pragma namespace(\"\\\\\\\\.\\\\root\\\\x\")\nclass A {};"),
            q(r"$(runtime.system32)\wbem\z.mof", 1, "#pragma namespace(\"\\\\\\\\.\\\\root\\\\x\")\nclass Z : A {};"),
            q(r"$(runtime.system32)\wbem\b.mof", 2, "class B {};"),
            // chained after b.mof (same component)
            q(r"$(runtime.system32)\wbem\c.mof", 2, "class C {};"),
            q(r"$(runtime.system32)\wbem\de-DE\b.mfl", 3, "instance of Foo { };"),
        ];
        let o: Vec<&str> = install_order(&m).into_iter().map(|i| m[i].raw.as_str()).collect();
        assert_eq!(o, [r"$(runtime.system32)\wbem\b.mof", r"$(runtime.system32)\wbem\c.mof", r"$(runtime.wbem)\a.mof", r"$(runtime.system32)\wbem\de-DE\b.mfl", r"$(runtime.system32)\wbem\z.mof"]);
    }
}
