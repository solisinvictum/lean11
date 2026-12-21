//! Offline MOF installer: compiles MOF files into a WMI repository the way the servicing stack's MOF
//! installer does it (mofinstall.dll -> IWinmgmtMofCompiler of the servicing stack's own WMI,
//! `CWbemInstallObject::FlushRepository` after each file). It combines
//! - [`super::mof`] (compile the MOF text into class definitions and instances),
//! - [`super::object`] (bytes of the stored objects, key hashes) and
//! - [`super::repo`] (the write path: one transaction per put, checkpoint per MOF file).
//!
//! Model: scripts/re/wmi_repwrite.py (`build_units`, `replay`), docs/re/wmi-repository-writer.md,
//! docs/re/updates.md ("WMI repository"). The units are produced from the compiled MOF and the current
//! repository only, never from a target snapshot.
//!
//! # What one MOF file does (one [`Unit`])
//!
//! 1. Only the first file of a run: `__CIMOMIdentification` of the namespaces in
//!    [`InstallOptions::cimom_namespaces`] (root, root\DEFAULT) is rewritten with the version of the
//!    servicing stack's WMI (`VersionUsedToCreateDB`, `VersionCurrentlyRunning`); this is the WMI core
//!    start, not a MOF construct. ts1 of these two writes comes first (ref: ts1 ..308, ..309).
//! 2. Every instance of the compiled MOF is written anew (`PutInstance`: `KI_/I_` primary key, `CI_/IL_`
//!    link key, `IR_/R_` reverse reference records for reference properties). An instance with
//!    `NamespaceSecuritySDDL` yields the `__NAMESPACE` instance of the parent and the `__thisNAMESPACE`
//!    instance of the new namespace (the compiler emits both); after the `__thisNAMESPACE` of a namespace
//!    the `__thisNAMESPACE` instances of its child namespaces are rewritten with unchanged content
//!    (security inheritance, ref: root\Microsoft\Windows\SMB\ms_407). ts1 = start time + 1 per write,
//!    one counter for the whole run (19 values 7+5+7 in the reference).
//! 3. Every compiled class: if the stored class (current state of the repository) equals the compiled
//!    bytes after [`mof::fill_undefined`] nothing is stored, else `PutClass`. FILETIME: a stored class
//!    keeps its FILETIME (also when its content changes, verified in the reference: 8 + 6 + 1 changed
//!    classes, all with the base FILETIME); a class that does not exist yet gets
//!    [`InstallOptions::start_time`] (assumption, not covered by the reference).
//!
//! # Order of the operations
//!
//! Instances in write order (= ts1 order = compile order), then the classes in MOF declaration order.
//! The replay of the reference orders them the same way (`build_units(inst_first=True)`): instances by
//! their ts1, classes by their position in the MOF text. The ts1 order is the evidence for the write order
//! of the instances; that the classes follow the instances is an inference from the byte-exact replay
//! (the repository file layout depends on the order; ts1 gives no information on the classes), the
//! declaration order of the classes is the order the compiler hands them over.
//!
//! # Commits
//!
//! `Unit::extra_commits` = (put attempts of the MOF) - (operations really issued) + unattributed.
//! A put attempt is one compiled class (also one that is identical to the stored one and therefore
//! stores nothing: `PutClass` still commits and advances the version) or one instance write. For the
//! reference: 326 + 7 = 333 attempts, 15 operations -> 318 extra commits; 80 + 5 -> 74; 20 + 7 -> 19.
//! The reference has 336 / 85 / 27 commits: the rule explains 85 and 27 exactly, but the first file has
//! three more commits that cannot be derived from the MOF or the repository (candidates: namespace
//! creation of `dmmap`, security descriptor writes). They are the parameter
//! [`InstallOptions::unattributed_commits`] (reference: `[3, 0, 0]`).
//!
//! # Not reproduced
//!
//! - Uninitialised bytes of the original writer: the 8 byte tail of `R_` records (zero unless given in
//!   [`InstallOptions::ref_tails`]), class and instance residue that `mof::fill_undefined` / the
//!   stored instance cannot supply (new classes).
//! - Record ids (random in the original) come from the caller.
//! - The security descriptor of child namespaces is not recomputed but taken from the stored object.
//! - Instances with more than one key property (key string format unknown), `#pragma deleteclass` /
//!   `deleteinstance` (counted as a commit, nothing deleted).
//! - The compiler resolves parent classes from the object context, which is not updated while the run
//!   goes on (classes whose parent layout changes within the run).

use std::collections::HashMap;
use std::rc::Rc;

use anyhow::{Context, Result, anyhow, bail};

use super::mof::{self, Compiler, Item, Stats};
use super::object::{
    self, ClassDef, InstValue, Instance, KeyKind, Model, ParseCtx, Repo, Report, Value, build, parse, serialize, sha,
};
use super::repo::{Op, RefRecord, Repository, Unit};

/// Parameters of an installer run.
#[derive(Debug, Clone)]
pub struct InstallOptions {
    /// Name of the build host (upper case); decorates `__PARAMETERS` objects of new method classes.
    pub server: String,
    /// FILETIME of the install start: ts1 of the n-th instance write is `start_time + n` (n from 1);
    /// FILETIME of classes that do not exist yet.
    pub start_time: u64,
    /// Version of the servicing stack's WMI (`10.0.26100.10068`); `None` = no `__CIMOMIdentification`
    /// rewrite.
    pub cimom_version: Option<String>,
    /// Namespaces whose `__CIMOMIdentification` is rewritten before the first MOF file.
    pub cimom_namespaces: Vec<String>,
    /// Commits per MOF file (by index) beyond the put attempts, see the module documentation.
    pub unattributed_commits: Vec<u32>,
    /// 8 byte tails of `R_` records by path (`/` separators, no location suffix); absent = zeros.
    pub ref_tails: HashMap<String, [u8; 8]>,
}

impl InstallOptions {
    /// Options with the defaults for `server` and `start_time`: root and root\DEFAULT identification
    /// namespaces, no version (identification untouched), no unattributed commits, zero tails.
    pub fn new(server: &str, start_time: u64) -> InstallOptions {
        InstallOptions {
            server: server.to_string(),
            start_time,
            cimom_version: None,
            cimom_namespaces: vec!["ROOT".to_string(), "ROOT\\DEFAULT".to_string()],
            unattributed_commits: Vec::new(),
            ref_tails: HashMap::new(),
        }
    }
}

/// What happened for one MOF file.
#[derive(Debug, Clone, Default)]
pub struct UnitReport {
    /// File name as given.
    pub name: String,
    /// Compiled classes (all occurrences).
    pub classes: usize,
    /// Classes replaced by a later definition in the same file (not stored).
    pub superseded: usize,
    /// Classes written (`PutClass`).
    pub classes_put: usize,
    /// Classes equal to the stored one (no put, one commit).
    pub classes_unchanged: usize,
    /// Instance writes (`PutInstance`), including identification and child namespace rewrites.
    pub instance_writes: usize,
    /// Reverse reference records written.
    pub ref_records: usize,
    /// `#pragma deleteclass` / `deleteinstance` skipped.
    pub deletes_skipped: usize,
    /// Put attempts (commits that the file causes by itself).
    pub attempts: usize,
    /// `Unit::extra_commits` used.
    pub extra_commits: u32,
    /// Compiler warnings and skipped rewrites.
    pub warnings: Vec<String>,
}

/// Result of [`install_mofs`].
#[derive(Debug, Clone, Default)]
pub struct InstallReport {
    /// The units that were applied, in order.
    pub units: Vec<Unit>,
    /// One report per unit.
    pub reports: Vec<UnitReport>,
    /// Last ts1 handed out (`start_time` when no instance was written).
    pub last_ts1: u64,
}

/// Install the MOF files `mofs` (`(name, decoded text)`, in processing order) into `repo`: one [`Unit`]
/// per file is planned against the current state of the repository and applied (checkpoint after each
/// file). `ctx` is the object context (class chains of the repository before the run). `next_rid(path)`
/// supplies the record id of every stored object. The caller marks the clean shutdown
/// ([`Repository::shutdown`]) and saves the files.
pub fn install_mofs(
    repo: &mut Repository,
    ctx: &Repo,
    mofs: &[(String, String)],
    opts: &InstallOptions,
    next_rid: &mut dyn FnMut(&str) -> u32,
) -> Result<InstallReport> {
    let mut report = InstallReport { last_ts1: opts.start_time, ..InstallReport::default() };
    let mut ts = opts.start_time;
    // (a MOF sees the classes the MOFs before it wrote: the de-DE ServiceModel35.mfl derives from the
    // BindingElement amendment ServiceModel.mfl puts into root\ServiceModel\ms_407 just before)
    let mut fresh: Option<Repo> = None;
    for (i, (name, text)) in mofs.iter().enumerate() {
        let cur = fresh.as_ref().unwrap_or(ctx);
        let (unit, rep) = plan_unit(repo, cur, name, text, opts, i, &mut ts)
            .with_context(|| format!("planning {name}"))?;
        repo.apply_unit(&unit, next_rid).with_context(|| format!("writing {name}"))?;
        if i + 1 < mofs.len() {
            fresh = Some(Repo::new(repo.objects()?));
        }
        report.units.push(unit);
        report.reports.push(rep);
    }
    report.last_ts1 = ts;
    Ok(report)
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

/// `NS_<hash>` key component of a namespace.
fn ns_key(ns: &str) -> String {
    format!("NS_{}", sha(ns))
}

/// Is `q` the `Key` qualifier set to TRUE?
fn is_key(q: &object::Qual) -> bool {
    q.name.as_text().eq_ignore_ascii_case("key") && q.value == Value::Bool(true)
}

/// Text of a key property value as it enters the key hash.
fn key_text(v: &Value) -> Result<String> {
    match v {
        Value::Str(s) => Ok(s.clone()),
        Value::Int(i) => Ok(i.to_string()),
        Value::UInt(u) => Ok(u.to_string()),
        other => bail!("unsupported key value {:?}", other),
    }
}

/// Split an object path `\\host\ns:Class.Key="v"` into (namespace, class, key string). A key-less
/// singleton `Class=@` has the key string `@`; only one key property is supported.
fn parse_obj_path(p: &str) -> Result<(String, String, String)> {
    let colon = p.find(':').ok_or_else(|| anyhow!("object path without namespace: {p}"))?;
    let (nspart, rest) = (&p[..colon], &p[colon + 1..]);
    let ns = match nspart.strip_prefix("\\\\") {
        Some(after) => after.split_once('\\').map(|(_, n)| n).unwrap_or("").to_string(),
        None => nspart.to_string(),
    };
    let eq = rest.find('=').ok_or_else(|| anyhow!("object path without key: {p}"))?;
    let dot = rest.find('.').filter(|d| *d < eq);
    let Some(dot) = dot else {
        if &rest[eq + 1..] == "@" {
            return Ok((ns, rest[..eq].to_string(), "@".to_string()));
        }
        bail!("unsupported object path {p}");
    };
    let (cls, keys) = (rest[..dot].to_string(), &rest[dot + 1..]);
    let (_, v) = keys.split_once('=').ok_or_else(|| anyhow!("object path without key value: {p}"))?;
    if let Some(body) = v.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = body.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some(n) => out.push(n),
                    None => bail!("bad escape in object path {p}"),
                },
                '"' => {
                    closed = true;
                    break;
                }
                c => out.push(c),
            }
        }
        if !closed || chars.next().is_some() {
            bail!("unsupported (multi-key?) object path {p}");
        }
        Ok((ns, cls, out))
    } else {
        if v.contains(',') {
            bail!("unsupported (multi-key) object path {p}");
        }
        Ok((ns, cls, v.to_string()))
    }
}

/// Namespace as written into `R_` records: the first component is `ROOT`, the rest as given.
fn norm_ns(ns: &str) -> String {
    match ns.split_once('\\') {
        Some((root, rest)) if root.eq_ignore_ascii_case("root") => format!("ROOT\\{rest}"),
        None if ns.eq_ignore_ascii_case("root") => "ROOT".to_string(),
        _ => ns.to_string(),
    }
}

/// Keys of the stored objects of one instance write.
struct InstPaths {
    /// `NS_x/KI_<key class>/I_<key hash>`.
    path: String,
    /// `NS_x/CI_<class>/IL_<key hash>`.
    link: String,
    /// Same as `path` with `\` separators (as stored in `R_` records and hashed into their key).
    path_bs: String,
}

/// Planning context of one MOF file: current repository, object context, compiler output.
struct Planner<'a, 'b> {
    repo: &'a Repository,
    ctx: &'a Repo,
    comp: &'a Compiler<'b>,
    opts: &'a InstallOptions,
}

fn parse_instance(ctx: &Repo, key: &str, data: &[u8]) -> Option<Instance> {
    let c = ParseCtx { repo: ctx, key };
    match parse(KeyKind::KeyInstance, data, Some(&c)) {
        Ok(Model::Instance(i)) => Some(i),
        _ => None,
    }
}

impl Planner<'_, '_> {
    fn lookup(&self, ns: &str, name: &str) -> Option<Rc<ClassDef>> {
        for (n, it) in self.comp.out.iter().rev() {
            if let Item::Class(c) = it {
                if n.eq_ignore_ascii_case(ns) && c.cp.name.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(name)) {
                    return Some(Rc::new(c.clone()));
                }
            }
        }
        let (_, key) = self.ctx.find_class(&ns_key(ns), name).ok()?;
        self.ctx.class_for(&key).ok()
    }

    /// Class of the `KI_` key component: the topmost class of the chain that declares a key property;
    /// the class itself when there is none (singleton).
    fn key_root(&self, ns: &str, class: &str) -> Result<String> {
        let mut root: Option<String> = None;
        let mut first: Option<String> = None;
        let mut cur = class.to_string();
        for _ in 0..64 {
            let Some(cd) = self.lookup(ns, &cur) else { break };
            let declared = cd.cp.name.clone().unwrap_or_else(|| cur.clone());
            if first.is_none() {
                first = Some(declared.clone());
            }
            if cd.cp.props.iter().any(|p| p.quals.iter().any(is_key)) {
                root = Some(declared);
            }
            if cd.superclass.is_empty() {
                break;
            }
            cur = cd.superclass.clone();
        }
        root.or(first).ok_or_else(|| anyhow!("class {class} not found in {ns}"))
    }

    /// Key string of an instance: the value of its only key property, `@` without key property.
    fn key_string(&self, ns: &str, class: &str, values: &[InstValue]) -> Result<String> {
        let table = self.comp.table(ns, class)?;
        let keys: Vec<usize> =
            table.iter().filter(|(_, e)| e.eff.iter().any(is_key)).map(|(i, _)| *i).collect();
        match keys.as_slice() {
            [] => Ok("@".to_string()),
            [i] => {
                let v = values
                    .iter()
                    .find(|v| v.index == *i)
                    .and_then(|v| v.value.as_ref())
                    .ok_or_else(|| anyhow!("instance of {class} without key value"))?;
                key_text(v)
            }
            _ => bail!("instance of {class}: several key properties are not supported"),
        }
    }

    fn paths(&self, ns: &str, class: &str, values: &[InstValue]) -> Result<InstPaths> {
        let nsk = ns_key(ns);
        let key = sha(&self.key_string(ns, class, values)?);
        let root = sha(&self.key_root(ns, class)?);
        Ok(InstPaths {
            path: format!("{nsk}/KI_{root}/I_{key}"),
            link: format!("{nsk}/CI_{}/IL_{key}", sha(class)),
            path_bs: format!("{nsk}\\KI_{root}\\I_{key}"),
        })
    }

    /// Reverse reference records of an instance (reference properties with a value), sorted by path.
    fn refs(
        &self,
        ns: &str,
        class: &str,
        owner_bs: &str,
        values: &[InstValue],
    ) -> Result<Vec<(String, object::RefRecord)>> {
        let mut out = Vec::new();
        for v in values {
            if v.ty & 0xff != 0x66 || v.state != 0 {
                continue;
            }
            let targets: Vec<&String> = match &v.value {
                Some(Value::Str(s)) => vec![s],
                Some(Value::Array(a)) => a.iter().filter_map(|x| if let Value::Str(s) = x { Some(s) } else { None }).collect(),
                _ => Vec::new(),
            };
            for t in targets {
                let (tns, tcls, tkey) = parse_obj_path(t)?;
                let root = self.key_root(&tns, &tcls)?;
                let path = format!("{}/KI_{}/IR_{}/R_{}", ns_key(&tns), sha(&root), sha(&tkey), sha(owner_bs));
                let rec = object::RefRecord {
                    ns: norm_ns(ns),
                    cls: class.to_string(),
                    prop: v.name.as_text(),
                    path: owner_bs.to_string(),
                    tail: self.opts.ref_tails.get(&path).copied().unwrap_or([0; 8]),
                };
                out.push((path, rec));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    fn stored_instance(&self, path: &str) -> Option<Instance> {
        if self.repo.location(path).is_none() {
            return None;
        }
        let bytes = self.repo.read_object(path).ok()?;
        parse_instance(self.ctx, path, &bytes)
    }

    /// `PutInstance` for an instance with the given bytes; `old` is the stored instance it replaces.
    fn put_instance(
        &self,
        ns: &str,
        class: &str,
        values: &[InstValue],
        p: InstPaths,
        data: Vec<u8>,
        old: Option<&Instance>,
        nrefs: &mut usize,
    ) -> Result<Op> {
        let mut refs = Vec::new();
        for (path, rec) in self.refs(ns, class, &p.path_bs, values)? {
            let data = build(&Model::Ref(rec), &mut Report::default())?;
            refs.push(RefRecord { path, data, rid: None });
        }
        *nrefs += refs.len();
        let mut old_refs = Vec::new();
        if let Some(o) = old {
            for (path, _) in self.refs(ns, &o.classname, &p.path_bs, &o.values)? {
                if self.repo.location(&path).is_some() {
                    old_refs.push(path);
                }
            }
        }
        Ok(Op::PutInstance { path: p.path, link: Some(p.link), data, rid: None, old_refs, refs })
    }

    /// Instance from the compiler: ts1 from the clock, ts2 and undefined bytes from the stored instance.
    fn compiled_instance(&self, ns: &str, m: &Instance, ts1: u64, nrefs: &mut usize) -> Result<Op> {
        let p = self.paths(ns, &m.classname, &m.values)?;
        let old = self.stored_instance(&p.path);
        let mut c = m.clone();
        c.ts1 = ts1;
        c.ts2 = match &old {
            Some(s) => s.ts2,
            None => self
                .lookup(ns, &m.classname)
                .map(|cd| cd.filetime)
                .filter(|ft| *ft != 0)
                .unwrap_or(self.opts.start_time),
        };
        if let Some(s) = &old {
            c.nd_pad = s.nd_pad;
            for (a, b) in c.values.iter_mut().zip(&s.values) {
                if a.state == 0 && b.state == 0 && a.value.is_none() {
                    a.value = b.value.clone();
                }
            }
        }
        for a in c.values.iter_mut() {
            if a.state != 0 {
                a.slot_raw = None;
            }
        }
        let data = build(&Model::Instance(c.clone()), &mut Report::default())
            .with_context(|| format!("building instance of {}", m.classname))?;
        self.put_instance(ns, &m.classname, &c.values, p, data, old.as_ref(), nrefs)
    }

    /// Rewrite of a stored instance: `edit` changes it, ts1 is new. `exact`: byte-exact serialisation of
    /// the stored layout (content unchanged), else a fresh build.
    fn rewrite_instance(
        &self,
        ns: &str,
        class: &str,
        ts1: u64,
        exact: bool,
        edit: &dyn Fn(&mut Instance),
    ) -> Result<Option<Op>> {
        let p = self.paths(ns, class, &[])?;
        let Some(mut s) = self.stored_instance(&p.path) else { return Ok(None) };
        let old = s.clone();
        edit(&mut s);
        s.ts1 = ts1;
        let m = Model::Instance(s.clone());
        let data = if exact { serialize(&m)? } else { build(&m, &mut Report::default())? };
        let mut n = 0;
        Ok(Some(self.put_instance(ns, class, &s.values, p, data, Some(&old), &mut n)?))
    }

    /// Child namespaces (all levels, depth first) of `ns` from the `__NAMESPACE` instances of the
    /// object context.
    fn descendants(&self, ns: &str, depth: usize, out: &mut Vec<String>) {
        if depth > 8 {
            return;
        }
        let prefix = format!("{}/KI_{}/I_", ns_key(ns), sha("__NAMESPACE"));
        let mut kids = Vec::new();
        for k in self.ctx.keys().filter(|k| k.starts_with(&prefix)) {
            let Some(data) = self.ctx.get(k) else { continue };
            let Some(i) = parse_instance(self.ctx, k, data) else { continue };
            for v in &i.values {
                if v.name.as_text().eq_ignore_ascii_case("name") {
                    if let Some(Value::Str(n)) = &v.value {
                        kids.push(format!("{ns}\\{n}"));
                    }
                }
            }
        }
        for kid in kids {
            out.push(kid.clone());
            self.descendants(&kid, depth + 1, out);
        }
    }
}

/// FILETIME of a stored class definition (`u32 nchars | superclass | FILETIME`).
fn stored_filetime(data: &[u8]) -> Option<u64> {
    let n = u32::from_le_bytes(data.get(0..4)?.try_into().ok()?) as usize;
    let o = 4 + 2 * n;
    Some(u64::from_le_bytes(data.get(o..o + 8)?.try_into().ok()?))
}

// ---------------------------------------------------------------------------------------------
// One MOF file
// ---------------------------------------------------------------------------------------------

fn plan_unit(
    repo: &Repository,
    ctx: &Repo,
    name: &str,
    text: &str,
    opts: &InstallOptions,
    index: usize,
    ts: &mut u64,
) -> Result<(Unit, UnitReport)> {
    let mut comp = Compiler::new(&opts.server, Some(ctx));
    comp.compile(text).with_context(|| format!("compiling {name}"))?;
    let pl = Planner { repo, ctx, comp: &comp, opts };
    let mut rep = UnitReport { name: name.to_string(), warnings: comp.warn.clone(), ..UnitReport::default() };
    let mut ops: Vec<Op> = Vec::new();
    let mut instance_writes = 0usize;

    // 1. WMI core start: __CIMOMIdentification (first file only)
    if index == 0 {
        if let Some(ver) = &opts.cimom_version {
            for ns in &opts.cimom_namespaces {
                let ts1 = *ts + 1;
                let edit = |i: &mut Instance| {
                    for v in i.values.iter_mut() {
                        let n = v.name.as_text().to_lowercase();
                        if n == "versionusedtocreatedb" || n == "versioncurrentlyrunning" {
                            v.state = 0;
                            v.value = Some(Value::Str(ver.clone()));
                        }
                    }
                };
                match pl.rewrite_instance(ns, "__CIMOMIdentification", ts1, false, &edit)? {
                    Some(op) => {
                        *ts = ts1;
                        instance_writes += 1;
                        ops.push(op);
                    }
                    None => rep.warnings.push(format!("no stored __CIMOMIdentification in {ns}")),
                }
            }
        }
    }

    // 2. instances in compile order
    for (ns, it) in &comp.out {
        let Item::Instance(m) = it else { continue };
        *ts += 1;
        let op = pl
            .compiled_instance(ns, m, *ts, &mut rep.ref_records)
            .with_context(|| format!("instance of {} in {ns}", m.classname))?;
        instance_writes += 1;
        ops.push(op);
        if m.classname.eq_ignore_ascii_case("__thisNAMESPACE") {
            let mut kids = Vec::new();
            pl.descendants(ns, 0, &mut kids);
            for kid in kids {
                let ts1 = *ts + 1;
                match pl.rewrite_instance(&kid, "__thisNAMESPACE", ts1, true, &|_: &mut Instance| {})? {
                    Some(op) => {
                        *ts = ts1;
                        instance_writes += 1;
                        ops.push(op);
                    }
                    None => rep.warnings.push(format!("no stored __thisNAMESPACE in {kid}")),
                }
            }
        }
    }

    // 3. classes in declaration order
    let mut last: HashMap<(String, String), usize> = HashMap::new();
    for (n, (ns, it)) in comp.out.iter().enumerate() {
        match it {
            Item::Class(c) => {
                rep.classes += 1;
                last.insert((ns.to_uppercase(), c.cp.name.clone().unwrap_or_default().to_uppercase()), n);
            }
            Item::Delete { .. } => rep.deletes_skipped += 1,
            Item::Instance(_) => {}
        }
    }
    for (n, (ns, it)) in comp.out.iter().enumerate() {
        let Item::Class(c) = it else { continue };
        let cname = c.cp.name.clone().unwrap_or_default();
        if last.get(&(ns.to_uppercase(), cname.to_uppercase())) != Some(&n) {
            rep.superseded += 1;
            continue;
        }
        let path = format!("{}/CD_{}", ns_key(ns), sha(&cname));
        let mut cc = c.clone();
        let mut equal = false;
        if repo.location(&path).is_some() {
            let stored = repo.read_object(&path)?;
            let pc = ParseCtx { repo: ctx, key: &path };
            // the server and namespace names inside the method parameter objects: the stored
            // class keeps the names of the machine that wrote it; a class that is written anew
            // carries the names of this compile (DISM: its own host name)
            let names = |c: &ClassDef| -> Vec<(Option<String>, Option<String>)> {
                c.mp.methods.iter().flat_map(|m| [&m.inp, &m.out]).map(|e| e.as_ref().map(|e| (e.server.clone(), e.ns.clone())).unwrap_or((None, None))).collect()
            };
            let own = names(&cc);
            match parse(KeyKind::ClassDef, &stored, Some(&pc)) {
                Ok(Model::ClassDef(s)) => mof::fill_undefined(&mut cc, &s, &mut Stats::new()),
                _ => cc.filetime = stored_filetime(&stored).unwrap_or(opts.start_time),
            }
            let bytes = build(&Model::ClassDef(cc.clone()), &mut Report::default())
                .with_context(|| format!("building class {cname}"))?;
            if bytes == stored {
                equal = true;
            } else {
                let mut it = own.into_iter();
                for e in cc.mp.methods.iter_mut().flat_map(|m| [&mut m.inp, &mut m.out]) {
                    let (server, ns) = it.next().unwrap_or((None, None));
                    if let Some(e) = e.as_mut()
                        && !e.empty
                        && e.flags == 5
                    {
                        e.server = server;
                        // (WMI's canonical form: the ROOT component upper-case, the rest as written)
                        e.ns = ns.map(|n| match n.split_once('\\') {
                            Some((r, rest)) if r.eq_ignore_ascii_case("root") => format!("ROOT\\{rest}"),
                            _ if n.eq_ignore_ascii_case("root") => "ROOT".to_string(),
                            _ => n,
                        });
                    }
                }
                let bytes = build(&Model::ClassDef(cc), &mut Report::default())
                    .with_context(|| format!("building class {cname}"))?;
                ops.push(Op::PutClass { path, data: bytes, rid: None });
            }
        } else {
            cc.filetime = opts.start_time;
            let bytes = build(&Model::ClassDef(cc), &mut Report::default())
                .with_context(|| format!("building class {cname}"))?;
            ops.push(Op::PutClass { path, data: bytes, rid: None });
        }
        if equal {
            rep.classes_unchanged += 1;
        } else {
            rep.classes_put += 1;
        }
    }

    // 4. commits
    rep.instance_writes = instance_writes;
    rep.attempts = rep.classes + instance_writes + rep.deletes_skipped;
    let extra = rep.attempts.saturating_sub(ops.len()) as u32
        + opts.unattributed_commits.get(index).copied().unwrap_or(0);
    rep.extra_commits = extra;
    Ok((Unit { ops, extra_commits: extra }, rep))
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wmi::repo::tests::replay_units;
    use std::collections::VecDeque;
    use std::path::{Path, PathBuf};

    #[test]
    fn key_hashes_match_the_reference() {
        assert!(sha("@").starts_with("EEC4121F"));
        assert!(sha("dmmap").starts_with("1ADA3D3F"));
        assert!(sha("DMWmiBridgeProv").starts_with("C1051F00"));
        assert!(sha("ROOT\\CIMV2\\MDM\\DMMAP").starts_with("0634BEAA"));
        // key hash of a provider registration = hash of the reference string
        let reg = "\\\\.\\root\\cimv2\\mdm\\dmmap:__Win32Provider.Name=\"DMWmiBridgeProv\"";
        assert!(sha(reg).starts_with("1035B0F6"));
        // R_ key component: hash of the owner path with backslashes
        let owner = "NS_0634BEAAA6D47E6371999AD405E0DDAFDA3BDAB3659C4858F565936A4909981F\\\
                     KI_71140CCD66EDC20B9C2CDF52F3C8373ACA9F966D80A43AD698A5BFCDF51549DD\\\
                     I_1035B0F62EAAECC9C984E7834D0AB6A9928506852D8C840D14F9BAB2AAE4A68B";
        assert!(sha(owner).starts_with("255FDEA1"));
    }

    #[test]
    fn object_paths_parse() {
        let p = "\\\\.\\root\\cimv2\\mdm\\dmmap:__Win32Provider.Name=\"DMWmiBridgeProv\"";
        assert_eq!(
            parse_obj_path(p).unwrap(),
            ("root\\cimv2\\mdm\\dmmap".to_string(), "__Win32Provider".to_string(), "DMWmiBridgeProv".to_string())
        );
        let q = "\\\\.\\ROOT:__CIMOMIdentification=@";
        assert_eq!(
            parse_obj_path(q).unwrap(),
            ("ROOT".to_string(), "__CIMOMIdentification".to_string(), "@".to_string())
        );
        assert_eq!(parse_obj_path("ROOT:C.K=5").unwrap().2, "5");
        assert!(parse_obj_path("ROOT:C.A=\"x\",B=\"y\"").is_err());
        assert!(parse_obj_path("no namespace").is_err());
    }

    #[test]
    fn filetime_of_stored_class() {
        let mut d = 2u32.to_le_bytes().to_vec();
        d.extend_from_slice(&[b'a', 0, b'b', 0]);
        d.extend_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes());
        assert_eq!(stored_filetime(&d), Some(0x0123_4567_89ab_cdef));
        assert_eq!(stored_filetime(&d[..6]), None);
    }

    // ----- integration tests on the reference data (LEAN11_WMI_REF)

    const MOFS: [(&str, &str); 3] = [
        ("DMWmiBridgeProv.mof", "mof_new/DMWmiBridgeProv.mof"),
        ("DMWmiBridgeProv1.mof", "mof_base/DMWmiBridgeProv1.mof"),
        ("smbwmiv2.mof", "mof_new/smbwmiv2.mof"),
    ];

    fn ref_dir() -> PathBuf {
        PathBuf::from(std::env::var_os("LEAN11_WMI_REF").expect("LEAN11_WMI_REF must point to reference/wmi"))
    }

    /// `[u32 key len][key][u32 data len][data]`*
    fn read_bin(path: &Path) -> Vec<(String, Vec<u8>)> {
        let b = std::fs::read(path).unwrap();
        let rd = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as usize;
        let (mut o, mut out) = (0, Vec::new());
        while o < b.len() {
            let n = rd(o);
            let k = String::from_utf8(b[o + 4..o + 4 + n].to_vec()).unwrap();
            o += 4 + n;
            let m = rd(o);
            out.push((k, b[o + 4..o + 4 + m].to_vec()));
            o += 4 + m;
        }
        out
    }

    struct Run {
        repo: Repository,
        report: InstallReport,
        replay: Vec<Unit>,
    }

    /// Install the three MOFs into base/; start time, record ids and the `R_` tails come from the ref
    /// snapshots (the only inputs taken from there).
    fn run() -> Run {
        let dir = ref_dir();
        let (replay, ids) = replay_units(&dir);
        let first_ts = replay[0]
            .ops
            .iter()
            .find_map(|o| match o {
                Op::PutInstance { data, .. } => Some(u64::from_le_bytes(data[128..136].try_into().unwrap())),
                _ => None,
            })
            .unwrap();
        let mut opts = InstallOptions::new("T11TEST", first_ts - 1);
        opts.cimom_version = Some("10.0.26100.10068".to_string());
        opts.unattributed_commits = vec![3, 0, 0];
        let mut queues: HashMap<String, VecDeque<u32>> = HashMap::new();
        for (k, u) in replay.iter().enumerate() {
            for op in &u.ops {
                match op {
                    Op::PutClass { path, .. } => queues.entry(path.clone()).or_default().push_back(ids[k][path]),
                    Op::PutInstance { path, refs, .. } => {
                        queues.entry(path.clone()).or_default().push_back(ids[k][path]);
                        for r in refs {
                            queues.entry(r.path.clone()).or_default().push_back(ids[k][&r.path]);
                            let tail: [u8; 8] = r.data[r.data.len() - 8..].try_into().unwrap();
                            opts.ref_tails.insert(r.path.clone(), tail);
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut repo = Repository::open(&dir.join("base")).unwrap();
        let ctx = Repo::new(read_bin(&dir.join("objects-base.bin")));
        let mofs: Vec<(String, String)> = MOFS
            .iter()
            .map(|(n, p)| (n.to_string(), mof::read_mof(&std::fs::read(dir.join(p)).unwrap()).unwrap()))
            .collect();
        let mut fallback = 0x7000_0000u32;
        let report = install_mofs(&mut repo, &ctx, &mofs, &opts, &mut |p: &str| {
            match queues.get_mut(p).and_then(|q| q.pop_front()) {
                Some(r) => r,
                None => {
                    fallback += 1;
                    fallback
                }
            }
        })
        .unwrap();
        repo.shutdown();
        Run { repo, report, replay }
    }

    fn kind(o: &Op) -> &'static str {
        match o {
            Op::PutClass { .. } => "PutClass",
            Op::PutInstance { .. } => "PutInstance",
            Op::Delete { .. } => "Delete",
            Op::DeleteLink { .. } => "DeleteLink",
        }
    }

    fn bytes_diff(what: &str, a: &[u8], b: &[u8]) -> Option<String> {
        if a == b {
            return None;
        }
        let n = a.iter().zip(b).filter(|(x, y)| x != y).count() + a.len().abs_diff(b.len());
        let first = a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()));
        Some(format!("{what}: bytes differ (len {} vs {}, {n} bytes, first at {first})", a.len(), b.len()))
    }

    /// First difference between an installer op and the replay op.
    fn op_diff(a: &Op, b: &Op) -> Option<String> {
        match (a, b) {
            (Op::PutClass { path: pa, data: da, rid: ra }, Op::PutClass { path: pb, data: db, rid: rb }) => {
                if pa != pb || ra != rb {
                    return Some(format!("class {pa} vs {pb}"));
                }
                bytes_diff(&format!("class {pa}"), da, db)
            }
            (
                Op::PutInstance { path: pa, link: la, data: da, rid: ra, old_refs: oa, refs: fa },
                Op::PutInstance { path: pb, link: lb, data: db, rid: rb, old_refs: ob, refs: fb },
            ) => {
                if pa != pb || la != lb || ra != rb {
                    return Some(format!("instance {pa} vs {pb} (link/rid)"));
                }
                if oa != ob {
                    return Some(format!("instance {pa}: old_refs {oa:?} vs {ob:?}"));
                }
                let (ka, kb): (Vec<_>, Vec<_>) = (
                    fa.iter().map(|r| (&r.path, r.rid)).collect(),
                    fb.iter().map(|r| (&r.path, r.rid)).collect(),
                );
                if ka != kb {
                    return Some(format!("instance {pa}: refs {ka:?} vs {kb:?}"));
                }
                for (x, y) in fa.iter().zip(fb) {
                    if let Some(d) = bytes_diff(&format!("ref {}", x.path), &x.data, &y.data) {
                        return Some(d);
                    }
                }
                bytes_diff(&format!("instance {pa}"), da, db)
            }
            _ => Some(format!("op kinds {} vs {}", kind(a), kind(b))),
        }
    }

    #[test]
    #[ignore = "needs the reference data in LEAN11_WMI_REF"]
    fn installer_units_equal_replay_units_op_by_op() {
        let r = run();
        assert_eq!(r.report.units.len(), 3);
        let counts: Vec<usize> = r.report.units.iter().map(|u| u.ops.len()).collect();
        let extra: Vec<u32> = r.report.units.iter().map(|u| u.extra_commits).collect();
        let mut fails = Vec::new();
        if counts != [15, 11, 8] {
            fails.push(format!("op counts {counts:?}, want [15, 11, 8]"));
        }
        if extra != [321, 74, 19] {
            fails.push(format!("extra commits {extra:?}, want [321, 74, 19]"));
        }
        for (k, (mine, want)) in r.report.units.iter().zip(&r.replay).enumerate() {
            if mine.ops.len() != want.ops.len() {
                fails.push(format!("unit {k}: {} ops vs {} in the replay", mine.ops.len(), want.ops.len()));
            }
            for (i, (a, b)) in mine.ops.iter().zip(&want.ops).enumerate() {
                if let Some(d) = op_diff(a, b) {
                    fails.push(format!("unit {k} op {i}: {d}"));
                }
            }
            if mine.extra_commits != want.extra_commits {
                fails.push(format!("unit {k}: extra_commits {} vs {}", mine.extra_commits, want.extra_commits));
            }
        }
        // ts1: 19 consecutive values, 7 + 5 + 7 instance writes
        let ts: Vec<Vec<u64>> = r
            .report
            .units
            .iter()
            .map(|u| {
                u.ops
                    .iter()
                    .filter_map(|o| match o {
                        Op::PutInstance { data, .. } => Some(u64::from_le_bytes(data[128..136].try_into().unwrap())),
                        _ => None,
                    })
                    .collect()
            })
            .collect();
        let lens: Vec<usize> = ts.iter().map(|t| t.len()).collect();
        assert_eq!(lens, [7, 5, 7]);
        let flat: Vec<u64> = ts.concat();
        let start = flat[0];
        assert!(flat.iter().enumerate().all(|(i, t)| *t == start + i as u64), "ts1 not consecutive: {flat:?}");
        assert!(fails.is_empty(), "units differ from the replay:\n{}", fails.join("\n"));
    }

    fn chunk(x: &[u8], i: usize) -> &[u8] {
        &x[(i * 0x2000).min(x.len())..((i + 1) * 0x2000).min(x.len())]
    }

    /// (differing pages, differing bytes incl. length difference)
    fn diff(a: &[u8], b: &[u8]) -> (usize, usize) {
        let nb = a.iter().zip(b).filter(|(x, y)| x != y).count() + a.len().abs_diff(b.len());
        let pages = (0..a.len().max(b.len()).div_ceil(0x2000)).filter(|&i| chunk(a, i) != chunk(b, i)).count();
        (pages, nb)
    }

    /// With random record ids (as in a real run: repdrvfs takes `rand_s() + GetTickCount()`) the
    /// objects land elsewhere and the index keys get other lengths; the repository must stay
    /// consistent (every mapped page matches its CRC) and reach the same version.
    #[test]
    #[ignore = "needs the reference data in LEAN11_WMI_REF"]
    fn installer_with_random_record_ids_keeps_the_repository_consistent() {
        let dir = ref_dir();
        let ctx = Repo::new(read_bin(&dir.join("objects-base.bin")));
        let mofs: Vec<(String, String)> = MOFS
            .iter()
            .map(|(n, p)| (n.to_string(), mof::read_mof(&std::fs::read(dir.join(p)).unwrap()).unwrap()))
            .collect();
        let mut opts = InstallOptions::new("LEAN11BUILD", 134_000_000_000_000_000);
        opts.cimom_version = Some("10.0.26100.10068".to_string());
        opts.unattributed_commits = vec![3, 0, 0];
        for seed in 1..=50u64 {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut next = |_: &str| -> u32 {
                loop {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    if x as u32 != 0 {
                        return x as u32;
                    }
                }
            };
            let mut repo = Repository::open(&dir.join("base")).unwrap();
            install_mofs(&mut repo, &ctx, &mofs, &opts, &mut next).unwrap();
            repo.shutdown();
            repo.check().unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            assert_eq!(repo.version(), 10607, "seed {seed}");
        }
    }

    #[test]
    #[ignore = "needs the reference data in LEAN11_WMI_REF"]
    fn installer_reproduces_the_reference_repository() {
        let r = run();
        let repo = &r.repo;
        assert_eq!(repo.version(), 10607);
        let log: Vec<(usize, u32)> = repo.checkpoints().iter().map(|&(s, v, _)| (s, v)).collect();
        assert_eq!(log, [(2, 10495), (0, 10580), (1, 10607)]);
        let target = ref_dir().join("ref");
        let got: Vec<(usize, usize)> = repo
            .to_files()
            .iter()
            .map(|(name, bytes)| {
                let want = std::fs::read(target.join(name)).unwrap();
                assert_eq!(bytes.len(), want.len(), "{name}: length");
                diff(bytes, &want)
            })
            .collect();
        let bytes_only: Vec<usize> = got[..3].iter().map(|d| d.1).collect();
        assert_eq!(bytes_only, [68, 88, 64], "map files (CRCs of pages with uninitialised bytes)");
        assert_eq!(got[3], (2, 4291), "OBJECTS.DATA");
        assert_eq!(got[4], (33, 83154), "INDEX.BTR");
    }
}
