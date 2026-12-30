//! Payload of a cumulative update for the component store (#13 M4): the files of every planned
//! component, hydrated from the update's PSF (express) package against the bases the image already has.
//!
//! PSF entries are `<component>\f\<file>` (forward delta from the RTM base), `<component>\r\<file>`
//! (reverse delta new -> RTM, stored as `WinSxS\<component>\r\<file>`) and `<component>\n\<file>`
//! (the whole file as a delta against nothing). Base of an f-delta, tried in this order, the delta's
//! source hash decides: r(installed file) = RTM, the installed file itself (no r-delta), RTM + the
//! checkpoint update's f-delta. Verified byte-exact on all 12 126 f-deltas of KB5132057 that apply to
//! 26300 Pro (docs/re/updates.md).

use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// FILETIME CBS passes to ApplyDeltaGetReverseB: 1970-01-01 00:00:01 UTC (every r\ delta DISM writes).
pub const CBS_REVERSE_FILETIME: u64 = 0x019d_b1de_d5d7_1680;

/// A WinSxS delta file (`r\…`, PSF content): 4-byte CRC, then PA30/PA31.
/// Whether a payload entry is a full file (`n\`, a delta against nothing).
fn cp_is_full(entry: &str) -> bool {
    split_entry(entry).is_some_and(|(_, kind, _)| kind == "n")
}

pub fn sxs_delta(b: &[u8]) -> Result<&[u8]> {
    match b.get(4..8) {
        Some(m) if m == b"PA30" || m == b"PA31" => Ok(&b[4..]),
        _ => bail!("not a WinSxS delta"),
    }
}

/// Family key of a WinSxS directory name (`arch_name_token_lang`, version and hash dropped).
pub fn component_family(dir: &str) -> Option<(String, String)> {
    // at least 6 '_'-separated parts, the last three are version, culture and hash:
    // family "<name parts>_<culture>" (lower case) and the version
    if dir.bytes().filter(|&b| b == b'_').count() < 5 {
        return None;
    }
    let mut it = dir.rsplitn(4, '_');
    let (_, culture, version, rest) = (it.next()?, it.next()?, it.next()?, it.next()?);
    let mut fam = String::with_capacity(rest.len() + 1 + culture.len());
    fam.push_str(rest);
    fam.push('_');
    fam.push_str(culture);
    fam.make_ascii_lowercase();
    Some((fam, version.to_string()))
}

#[cfg(test)]
fn component_family_reference(dir: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = dir.split('_').collect();
    if parts.len() < 6 {
        return None;
    }
    let n = parts.len();
    Some((format!("{}_{}", parts[..n - 3].join("_"), parts[n - 2]).to_ascii_lowercase(), parts[n - 3].to_string()))
}

#[cfg(test)]
#[test]
fn component_family_matches_reference() {
    for d in [
        "amd64_microsoft-windows-shell32_31bf3856ad364e35_10.0.26100.1_none_0123456789abcdef",
        "wow64_Microsoft-Windows-A_B_31bf3856ad364e35_10.0.1.2_de-DE_abc",
        "a_b_c_d_e_f",
        "a_b_c_d_e",
        "a__b___",
        "______",
        "",
        "x86_ÄÖ_tok_1.0_neutral_h",
    ] {
        assert_eq!(component_family(d), component_family_reference(d), "{d}");
    }
}

/// An update package (MSU/CAB) with its file index: a PSFX package (PSF payload plus metadata WIM,
/// the cumulative update) or an express CAB (`_manifest_.cix.xml`, e.g. the .NET Framework update),
/// which is expanded into the work directory once.
pub struct UpdatePackage {
    pub package: lean11_cab::Package,
    pub index: lean11_cab::psf::Index,
    content: PackageContent,
}

/// Forward file, its reverse delta (`r\\`), and the store directory it was hard-linked from.
type Forwarded = (Vec<u8>, Option<Vec<u8>>, Option<String>);
/// Forward file and reverse delta of one applied delta.
type Applied = (Vec<u8>, Option<Vec<u8>>);
/// (hive, key path, value name, data) of one manifest registry setting.
pub type ManifestSetting = (&'static str, String, String, Option<lean11_hive::RegData>);

#[allow(clippy::large_enum_variant)] // one per update package
enum PackageContent {
    /// PSF and the metadata WIM next to it (manifests, package .mum/.cat, PSF index).
    Psfx { psf_name: String, meta: lean11_cab::Package },
    /// Expanded express CAB: every index entry as a file (`\` -> `/`).
    Express { cab_name: String, dir: PathBuf },
    /// A CAB with the PSF layout spelled out (Safe OS Dynamic Update): update.mum, package .mum/.cat and
    /// component manifests at the top, `<component>/f|r|n/<file>` deltas below; extracted once.
    Raw { cab_name: String, dir: PathBuf },
}

impl UpdatePackage {
    pub fn open(path: &Path, work: &Path) -> Result<Self> {
        let package = lean11_cab::Package::open(path)?;
        fs::create_dir_all(work)?;
        let psf_name = package.entries().iter().find(|e| e.name.to_ascii_lowercase().ends_with(".psf")).map(|e| e.name.clone());
        let Some(psf_name) = psf_name else {
            let top = |n: &str| package.entries().iter().any(|e| e.name.eq_ignore_ascii_case(n));
            if top("update.mum") && !top("_manifest_.cix.xml") {
                return Self::open_raw(package, path, work);
            }
            return Self::open_express(package, path, work);
        };
        let meta_name = psf_name[..psf_name.len() - 4].to_string() + ".wim";
        let tmp = work.join(format!("meta-{}-{}.wim", std::process::id(), meta_name.replace(['/', '\\'], "_")));
        package.extract(&meta_name, &tmp)?;
        let meta = lean11_cab::Package::open(&tmp)?;
        let xml = String::from_utf8(meta.read("express.psf.cix.xml")?);
        let index = lean11_cab::psf::parse_index(&xml.with_context(|| format!("{}: PSF index", path.display()))?)?;
        Ok(UpdatePackage { package, index, content: PackageContent::Psfx { psf_name, meta } })
    }

    /// An MSU without PSF carries an express CAB (or the path is that CAB): expand it.
    fn open_express(package: lean11_cab::Package, path: &Path, work: &Path) -> Result<Self> {
        const CIX: &str = "_manifest_.cix.xml";
        let has_cix = |p: &lean11_cab::Package| p.entries().iter().any(|e| e.name.eq_ignore_ascii_case(CIX));
        let (cab, cab_name) = if has_cix(&package) {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            (lean11_cab::Package::open(path)?, name)
        } else {
            let inner = package
                .entries()
                .iter()
                .find(|e| {
                    let n = e.name.to_ascii_lowercase();
                    n.ends_with(".cab") && n != "wsusscan.cab"
                })
                .map(|e| e.name.clone())
                .ok_or_else(|| anyhow!("{}: neither a PSF nor an express CAB in the package", path.display()))?;
            let tmp = work.join(format!("express-{}-{}", std::process::id(), inner.replace(['/', '\\'], "_")));
            package.extract(&inner, &tmp)?;
            let cab = lean11_cab::Package::open(&tmp)?;
            if !has_cix(&cab) {
                bail!("{}: {inner} has no {CIX}", path.display());
            }
            (cab, inner)
        };
        let dir = work.join(format!("express-{}", cab_name.replace(['/', '\\'], "_")));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let files = crate::express::expand(&cab, &dir).with_context(|| format!("expanding {cab_name}"))?;
        let index = lean11_cab::psf::Index {
            length: 0,
            files: files
                .iter()
                // component files; the top-level ones are the package metadata (extract_meta)
                .filter(|f| f.name.contains('\\'))
                .map(|f| lean11_cab::psf::IndexedFile {
                    name: f.name.clone(),
                    length: f.length,
                    time: f.time,
                    attr: f.attr,
                    sha256: f.sha256,
                    source: lean11_cab::psf::Source { kind: lean11_cab::psf::SourceKind::Raw, offset: 0, length: f.length, sha256: f.sha256 },
                })
                .collect(),
        };
        Ok(UpdatePackage { package, index, content: PackageContent::Express { cab_name, dir } })
    }

    /// A CAB holding update.mum and the component deltas directly (Safe OS Dynamic Update).
    fn open_raw(package: lean11_cab::Package, path: &Path, work: &Path) -> Result<Self> {
        use sha2::Digest;
        let cab_name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let dir = work.join(format!("raw-{}", cab_name.replace(['/', '\\'], "_")));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        package.extract_all(&dir).with_context(|| format!("extracting {cab_name}"))?;
        let mut files = Vec::new();
        for e in package.entries().iter().filter(|e| e.name.contains('/')) {
            let data = fs::read(dir.join(&e.name))?;
            let sha256: [u8; 32] = sha2::Sha256::digest(&data).into();
            files.push(lean11_cab::psf::IndexedFile {
                name: e.name.replace('/', "\\"),
                length: data.len() as u64,
                time: 0,
                attr: 0x80,
                sha256,
                source: lean11_cab::psf::Source { kind: lean11_cab::psf::SourceKind::Raw, offset: 0, length: data.len() as u64, sha256 },
            });
        }
        let index = lean11_cab::psf::Index { length: 0, files };
        Ok(UpdatePackage { package, index, content: PackageContent::Raw { cab_name, dir } })
    }

    /// Name of the payload container without extension (`Windows11.0-KB5132057-x64` for its PSF).
    pub fn payload_name(&self) -> String {
        let n = match &self.content {
            PackageContent::Psfx { psf_name, .. } => psf_name.as_str(),
            PackageContent::Express { cab_name, .. } | PackageContent::Raw { cab_name, .. } => cab_name.as_str(),
        };
        n.rsplit_once('.').map_or(n, |x| x.0).to_string()
    }

    /// File name of the payload inside the MSU (PSF or express CAB), as the MSU spells it.
    pub fn payload_file(&self) -> &str {
        match &self.content {
            PackageContent::Psfx { psf_name, .. } => psf_name,
            PackageContent::Express { cab_name, .. } | PackageContent::Raw { cab_name, .. } => cab_name,
        }
    }

    /// Whether this is an express CAB package (full files, no PSF deltas).
    pub fn is_express(&self) -> bool {
        matches!(self.content, PackageContent::Express { .. })
    }

    /// A plain CAB with whole files (Safe OS dynamic update).
    pub fn is_raw(&self) -> bool {
        matches!(self.content, PackageContent::Raw { .. })
    }

    /// One metadata file (e.g. `update.mum`), if the package has it.
    pub fn read_meta(&self, name: &str) -> Result<Option<Vec<u8>>> {
        match &self.content {
            PackageContent::Psfx { meta, .. } => match meta.find(name) {
                Some(e) => {
                    let n = e.name.clone();
                    Ok(Some(meta.read(&n)?))
                }
                None => Ok(None),
            },
            PackageContent::Express { dir, .. } | PackageContent::Raw { dir, .. } => {
                // CAB entry names keep their case (`open_raw` matches them case-insensitively)
                for e in fs::read_dir(dir)?.flatten() {
                    if e.file_name().to_string_lossy().eq_ignore_ascii_case(name) && e.file_type()?.is_file() {
                        return Ok(Some(fs::read(e.path())?));
                    }
                }
                Ok(None)
            }
        }
    }

    /// Writes the package metadata (update.mum, package .mum/.cat, component manifests) into `dest`.
    pub fn extract_meta(&self, dest: &Path) -> Result<()> {
        match &self.content {
            PackageContent::Psfx { meta, .. } => meta.extract_all(dest),
            PackageContent::Express { dir, .. } | PackageContent::Raw { dir, .. } => {
                fs::create_dir_all(dest)?;
                // (linked where possible: thousands of copies cost minutes on NTFS, HL-313; the
                // metadata is only read)
                for e in fs::read_dir(dir)?.flatten() {
                    if e.file_type()?.is_file() {
                        let d = dest.join(e.file_name());
                        if fs::hard_link(e.path(), &d).is_err() {
                            fs::copy(e.path(), &d)?;
                        }
                    }
                }
                Ok(())
            }
        }
    }

    pub fn content(&self, f: &lean11_cab::psf::IndexedFile) -> Result<Vec<u8>> {
        match &self.content {
            PackageContent::Psfx { psf_name, .. } => {
                let raw = self.package.read_range(psf_name, f.source.offset..f.source.offset + f.source.length)?;
                lean11_cab::psf::content(f, &raw)
            }
            PackageContent::Express { dir, .. } | PackageContent::Raw { dir, .. } => Ok(fs::read(dir.join(f.name.replace('\\', "/")))?),
        }
    }
}

/// The image's component store: WinSxS paths (lower case, '/' separated, relative to WinSxS) -> real path.
pub struct ImageStore {
    files: HashMap<String, PathBuf>,
    /// family key -> installed component directories (lower case)
    installed: HashMap<String, Vec<String>>,
}

impl ImageStore {
    pub fn open(root: &Path) -> Result<Self> {
        let sxs = lean11_wim::resolve_ci(root, "Windows/WinSxS").ok_or_else(|| anyhow!("image has no WinSxS"))?;
        let mut files = HashMap::new();
        let mut installed: HashMap<String, Vec<String>> = HashMap::new();
        let mut tops = Vec::new();
        for e in fs::read_dir(&sxs)?.flatten() {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if !e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let Some((fam, _)) = component_family(&name) else { continue };
            installed.entry(fam).or_default().push(name.clone());
            tops.push((e.path(), name));
        }
        // newest version first, not the directory's order: that is the file system's (ext4 hashes,
        // NTFS sorts by name, btrfs keeps creation order), and the hard link candidates follow it
        // (NetFx3 mscorlib 10.0.26100.1 *.nlp stay compressed: the .NET rollup's 27000.398 links to
        // the installed 27000.370, HL-313)
        for v in installed.values_mut() {
            v.sort_by(|a, b| version_of(b).cmp(&version_of(a)).then_with(|| a.cmp(b)));
        }
        // the component folders on several threads (HL-313: ~30000 folders, 180 s on one thread on NTFS)
        let walked = crate::prefetch::par_map(&tops, |(path, name)| -> Result<Vec<(String, PathBuf)>> {
            let mut got = Vec::new();
            let mut stack = vec![(path.clone(), name.clone())];
            while let Some((dir, rel)) = stack.pop() {
                for c in fs::read_dir(&dir)?.flatten() {
                    let n = c.file_name().to_string_lossy().to_ascii_lowercase();
                    let r = format!("{rel}/{n}");
                    if c.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                        stack.push((c.path(), r));
                    } else {
                        got.push((r, c.path()));
                    }
                }
            }
            Ok(got)
        });
        for w in walked {
            files.extend(w?);
        }
        Ok(ImageStore { files, installed })
    }

    /// Reads a file of the store as stored (WinSxS-relative path, lower case, '/' separated).
    pub fn read(&self, rel: &str) -> Result<Option<Vec<u8>>> {
        match self.files.get(rel) {
            Some(p) => Ok(Some(fs::read(p).with_context(|| p.display().to_string())?)),
            None => Ok(None),
        }
    }
}

/// One file of a component's payload.
pub struct PayloadFile {
    /// Path inside the component directory ('\' separated as in the package), e.g. `amd64\tsprint.dll`.
    pub name: String,
    pub data: Vec<u8>,
    /// Reverse delta for `r\<name>` (as stored, with its CRC header).
    pub reverse: Option<Vec<u8>>,
    /// The file is the installed file at this WinSxS path (lower case, '/' separated): CBS hard-links
    /// it, and its `r\` delta (`reverse` then holds that delta), instead of writing a new one.
    pub link: Option<String>,
    pub time: u64,
    pub attr: u32,
    /// Where the content came from: "f" (forward delta), "n" (full file as delta), "whole" (stored
    /// whole in the package), "installed" (an installed version, per manifest), "ssu".
    pub source: &'static str,
}

pub struct Hydrator<'a> {
    /// Also create the reverse deltas (`r\`) as CBS does.
    pub reverse: bool,
    /// WinPE image (WinRE, boot.wim): a file equal to an installed version is linked without the
    /// package's `r\` delta (their RTM versions are whole files; DISM writes no r\ then).
    pub winpe: bool,
    /// Installed files (WinSxS path) that were DCS01-compressed and served as a delta base: CBS
    /// stores them plain afterwards.
    pub decompressed: std::sync::Mutex<Vec<String>>,
    pub update: &'a UpdatePackage,
    pub checkpoint: Option<&'a UpdatePackage>,
    pub store: &'a ImageStore,
    /// component (lower case) -> indexes into update.index.files
    by_component: HashMap<String, Vec<usize>>,
    /// (family, file lower) -> checkpoint f or n entry index (n = full file, a delta against nothing)
    /// (several versions of a family: directplay8-payload 1.0.x and 10.0.x)
    cp_f: HashMap<(String, String), Vec<usize>>,
    /// component (lower case) -> indexes into checkpoint.index.files
    cp_by_component: HashMap<String, Vec<usize>>,
    /// major.minor of the component hydrated last (link candidates of its version line first)
    current_line: std::sync::Mutex<Option<String>>,
}

/// State one hydration call works with: the version line for link candidates and the DCS01 bases it
/// decompressed. The serial calls take it from the `Hydrator` and hand it back; `prefetch` keeps it
/// apart, so components can be hydrated on other threads and adopted in order (HL-313).
#[derive(Default)]
struct Cx {
    line: Option<String>,
    decomp: Vec<String>,
}

/// Components whose files add up to at least this many bytes hydrate on `SPLIT_THREADS` threads.
pub const SPLIT_BYTES: u64 = 16 << 20;
const SPLIT_THREADS: usize = 8;

/// A component hydrated ahead of the serial loop (`Hydrator::prefetch`), taken over with `adopt`.
pub struct Prefetched {
    files: Result<Vec<PayloadFile>>,
    decomp: Vec<String>,
    /// the version line the hydration set (None: nothing was hydrated, the line stays)
    line: Option<Option<String>>,
}

/// `<component>\<kind>\<file>` with kind f/r/n, or `<component>\<file>` (kind "") for a file the
/// package stores whole (e.g. the signed Secure Boot cabinets).
fn split_entry(name: &str) -> Option<(String, &str, String)> {
    let mut it = name.splitn(3, '\\');
    let comp = it.next()?.to_ascii_lowercase();
    let second = it.next()?;
    match it.next() {
        Some(file) if matches!(second, "f" | "r" | "n") => Some((comp, second, file.to_string())),
        Some(file) => Some((comp, "", format!("{second}\\{file}"))),
        None => Some((comp, "", second.to_string())),
    }
}

impl Prefetched {
    /// Bytes the hydrated files hold (with their reverse deltas).
    pub fn bytes(&self) -> usize {
        self.files.as_ref().map_or(0, |f| f.iter().map(|p| p.data.len() + p.reverse.as_ref().map_or(0, Vec::len)).sum())
    }
}

impl<'a> Hydrator<'a> {
    pub fn new(update: &'a UpdatePackage, checkpoint: Option<&'a UpdatePackage>, store: &'a ImageStore) -> Self {
        let mut by_component: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, f) in update.index.files.iter().enumerate() {
            if let Some((comp, _, _)) = split_entry(&f.name) {
                by_component.entry(comp).or_default().push(i);
            }
        }
        let mut cp_f: HashMap<(String, String), Vec<usize>> = HashMap::new();
        let mut cp_by_component: HashMap<String, Vec<usize>> = HashMap::new();
        if let Some(cp) = checkpoint {
            for (i, f) in cp.index.files.iter().enumerate() {
                if let Some((comp, kind, file)) = split_entry(&f.name) {
                    if (kind == "f" || kind == "n")
                        && let Some((fam, _)) = component_family(&comp)
                    {
                        cp_f.entry((fam, file.to_ascii_lowercase().replace('\\', "/"))).or_default().push(i);
                    }
                    cp_by_component.entry(comp).or_default().push(i);
                }
            }
        }
        Hydrator { reverse: true, winpe: false, decompressed: Default::default(), update, checkpoint, store, by_component, cp_f, cp_by_component, current_line: Default::default() }
    }

    /// Whether the image already has this component directory (CBS leaves it untouched).
    pub fn installed(&self, component: &str) -> bool {
        let comp = component.to_ascii_lowercase();
        component_family(&comp).is_some_and(|(fam, _)| self.store.installed.get(&fam).is_some_and(|v| v.contains(&comp)))
    }

    /// Adds the manifest's files the update carries no payload for (unchanged since an installed
    /// version): CBS takes them, with their `r\` delta, from the installed version whose file has the
    /// manifest's hash (Identity transform) or else from the newest installed version that has it.
    pub fn complete_from_manifest(&self, component: &str, manifest_xml: &str, out: &mut Vec<PayloadFile>) -> Result<usize> {
        self.with_cx(|cx| self.complete_from_manifest_cx(component, manifest_xml, out, cx))
    }

    /// Runs `f` with the shared state and stores what it changed.
    fn with_cx<R>(&self, f: impl FnOnce(&mut Cx) -> R) -> R {
        let mut cx = Cx { line: self.current_line.lock().unwrap().clone(), decomp: Vec::new() };
        let r = f(&mut cx);
        *self.current_line.lock().unwrap() = cx.line;
        self.decompressed.lock().unwrap().extend(cx.decomp);
        r
    }

    /// Hydrates a component (from the checkpoint with `checkpoint`) without touching the shared
    /// state, for another thread; `adopt` takes the result over in the loop's order.
    pub fn prefetch(&self, component: &str, checkpoint: bool) -> Prefetched {
        let comp = component.to_ascii_lowercase();
        let mut cx = Cx::default();
        let (pkg, entries) = if checkpoint {
            (self.checkpoint, self.cp_by_component.get(&comp))
        } else {
            (Some(self.update), self.by_component.get(&comp))
        };
        match (pkg, entries) {
            (Some(pkg), Some(entries)) => {
                let files = self.component_from(pkg, &comp, entries, &mut cx);
                Prefetched { files, decomp: cx.decomp, line: Some(cx.line) }
            }
            _ => Prefetched { files: Ok(Vec::new()), decomp: Vec::new(), line: None },
        }
    }

    /// Takes over a prefetched component as if `component` / `checkpoint_component` had run now.
    pub fn adopt(&self, p: Prefetched) -> Result<Vec<PayloadFile>> {
        if let Some(line) = p.line {
            *self.current_line.lock().unwrap() = line;
        }
        self.decompressed.lock().unwrap().extend(p.decomp);
        p.files
    }

    fn complete_from_manifest_cx(&self, component: &str, manifest_xml: &str, out: &mut Vec<PayloadFile>, cx: &mut Cx) -> Result<usize> {
        let comp = component.to_ascii_lowercase();
        let fam = component_family(&comp).map(|f| f.0).unwrap_or_default();
        let mut have: HashMap<String, usize> =
            out.iter().enumerate().map(|(i, p)| (p.name.to_ascii_lowercase().replace('\\', "/"), i)).collect();
        let mut added = 0;
        for (name, hash) in manifest_files(manifest_xml)? {
            let key = name.to_ascii_lowercase().replace('\\', "/");
            if let Some(&i) = have.get(&key) {
                // WinSxS names the file as the manifest does (the PSF names are lower case)
                out[i].name = name;
                continue;
            }
            have.insert(key.clone(), out.len());
            let mut dirs: Vec<&String> = self.store.installed.get(&fam).into_iter().flatten().collect();
            dirs.sort_by_key(|d| std::cmp::Reverse(version_of(d)));
            let mut found: Option<(Vec<u8>, Option<Vec<u8>>, String)> = None;
            for dir in dirs {
                let Some(stored) = self.store.read(&format!("{dir}/{key}"))? else { continue };
                let data = lean11_cab::sxs::plain(&stored)?.into_owned();
                let matches = hash.as_ref().is_none_or(|h| {
                    use sha2::Digest;
                    sha2::Sha256::digest(&data).as_slice() == h.as_slice()
                });
                // without a usable hash (other transforms) the newest version that has the file
                if matches || (hash.is_none() && found.is_none()) {
                    let r = if self.reverse { self.store.read(&format!("{dir}/r/{key}"))? } else { None };
                    let exact = matches && hash.is_some();
                    found = Some((data, r, format!("{dir}/{key}")));
                    if exact {
                        break;
                    }
                }
            }
            // a combined session: the file is the checkpoint's version (unchanged since then), which
            // the image does not have: the checkpoint's forward delta against the installed file
            // (tetheringconfigsp.dll of onecore-tetheringservice 26100.9818 = 26100.1591)
            if found.is_none()
                && let Some(cp) = self.checkpoint
            {
                let mut hit = None;
                for &i in self.cp_f.get(&(fam.clone(), key.clone())).into_iter().flatten() {
                    let cd = cp.content(&cp.index.files[i])?;
                    let full = cp_is_full(&cp.index.files[i].name);
                    let r = if full {
                        msdelta::pa30::apply(&[], sxs_delta(&cd)?)
                            .map_err(|e| anyhow!("checkpoint n: {e:?}"))
                            .and_then(|data| self.link_if_installed(&fam, &key, data, None, cx))
                    } else {
                        self.forward(&fam, &key, sxs_delta(&cd)?, cx)
                    };
                    let Ok((data, reverse, link)) = r else { continue };
                    let ok = hash.as_ref().is_none_or(|h| {
                        use sha2::Digest;
                        sha2::Sha256::digest(&data).as_slice() == h.as_slice()
                    });
                    if ok {
                        hit = Some((data, reverse, link, full));
                        break;
                    }
                }
                // (a full file of the checkpoint counts as one: f! 0x200, startexperiencesapp 26100.9278 .xml)
                if let Some((data, reverse, link, full)) = hit {
                    let source = if full { "checkpoint-n" } else { "checkpoint" };
                    out.push(PayloadFile { name, data, reverse, link, time: 0, attr: 0, source });
                    added += 1;
                    continue;
                }
            }
            match found {
                Some((data, reverse, link)) => {
                    out.push(PayloadFile { name, data, reverse, link: Some(link), time: 0, attr: 0, source: "installed" });
                    added += 1;
                }
                None => bail!("{component}: no payload and no installed version for {name}"),
            }
        }
        Ok(added)
    }

    /// Files of a servicing stack component (`ssu_components`): same link rule as for the update's
    /// whole files; CBS writes no r\\ deltas for the SSU.
    pub fn ssu_files(&self, component: &str, files: Vec<PayloadFile>) -> Result<Vec<PayloadFile>> {
        let fam = component_family(&component.to_ascii_lowercase()).map(|f| f.0).unwrap_or_default();
        self.with_cx(|cx| {
            files
                .into_iter()
                .map(|f| {
                    let file_l = f.name.to_ascii_lowercase().replace('\\', "/");
                    let (data, _, link) = self.link_if_installed(&fam, &file_l, f.data, None, cx)?;
                    Ok(PayloadFile { data, reverse: None, link, ..f })
                })
                .collect()
        })
    }

    /// Whether the update carries payload for this component.
    pub fn has_payload(&self, component: &str) -> bool {
        self.by_component.contains_key(&component.to_ascii_lowercase())
    }

    /// Bytes of the files `prefetch` hydrates for this component (an estimate of its cost).
    pub fn payload_bytes(&self, component: &str, checkpoint: bool) -> u64 {
        let comp = component.to_ascii_lowercase();
        let (pkg, entries) = if checkpoint { (self.checkpoint, self.cp_by_component.get(&comp)) } else { (Some(self.update), self.by_component.get(&comp)) };
        match (pkg, entries) {
            (Some(pkg), Some(entries)) => entries.iter().map(|&i| pkg.index.files[i].length).sum(),
            _ => 0,
        }
    }

    /// Whether the checkpoint update (combined session) carries payload for this component.
    pub fn has_checkpoint_payload(&self, component: &str) -> bool {
        self.cp_by_component.contains_key(&component.to_ascii_lowercase())
    }

    /// Hydrates every file of a component.
    pub fn component(&self, component: &str) -> Result<Vec<PayloadFile>> {
        let comp = component.to_ascii_lowercase();
        match self.by_component.get(&comp) {
            Some(entries) => self.with_cx(|cx| self.component_from(self.update, &comp, entries, cx)),
            None => Ok(Vec::new()),
        }
    }

    /// Hydrates a component from the checkpoint update's payload (a component the cumulative update
    /// installs at the checkpoint's version: DISM takes it from the staged checkpoint).
    pub fn checkpoint_component(&self, component: &str) -> Result<Vec<PayloadFile>> {
        let comp = component.to_ascii_lowercase();
        match (self.checkpoint, self.cp_by_component.get(&comp)) {
            (Some(cp), Some(entries)) => self.with_cx(|cx| self.component_from(cp, &comp, entries, cx)),
            _ => Ok(Vec::new()),
        }
    }

    fn component_from(&self, pkg: &UpdatePackage, comp: &str, entries: &[usize], cx: &mut Cx) -> Result<Vec<PayloadFile>> {
        let comp = comp.to_string();
        let fam = component_family(&comp).map(|f| f.0).unwrap_or_default();
        cx.line = component_family(&comp).map(|(_, v)| v.split('.').take(2).collect::<Vec<_>>().join("."));
        // one entry: a reverse delta of the package or a hydrated file, with the decompressed store files
        enum One {
            Reverse(String, Vec<u8>),
            File(PayloadFile),
            Skip,
        }
        let line = cx.line.clone();
        type Hydrated = Result<(One, Vec<String>)>;
        let one = |i: usize| -> Hydrated {
            let mut cx = Cx { line: line.clone(), decomp: Vec::new() };
            let f = &pkg.index.files[i];
            let Some((_, kind, file)) = split_entry(&f.name) else { return Ok((One::Skip, cx.decomp)) };
            let r = match kind {
                "r" => One::Reverse(file.to_ascii_lowercase(), pkg.content(f)?),
                "n" => {
                    let d = pkg.content(f)?;
                    let data = msdelta::pa30::apply(&[], sxs_delta(&d)?).map_err(|e| anyhow!("{}: {e:?}", f.name))?;
                    // a full file equal to an installed version's file is hard-linked as well
                    let file_l = file.to_ascii_lowercase().replace('\\', "/");
                    let (data, reverse, link) = self.link_if_installed(&fam, &file_l, data, None, &cx)?;
                    One::File(PayloadFile { name: file, data, reverse, link, time: f.time, attr: f.attr, source: "n" })
                }
                "" => {
                    let data = pkg.content(f)?;
                    let file_l = file.to_ascii_lowercase().replace('\\', "/");
                    let (data, reverse, link) = self.link_if_installed(&fam, &file_l, data, None, &cx)?;
                    One::File(PayloadFile { name: file, data, reverse, link, time: f.time, attr: f.attr, source: "whole" })
                }
                "f" => {
                    let d = pkg.content(f)?;
                    let (data, reverse, link) = self.forward(&fam, &file, sxs_delta(&d)?, &mut cx).with_context(|| f.name.clone())?;
                    One::File(PayloadFile { name: file, data, reverse, link, time: f.time, attr: f.attr, source: "f" })
                }
                _ => One::Skip,
            };
            Ok((r, cx.decomp))
        };
        // a large component (Edge WebView, Defender signatures: 10-30 s on one thread) hydrates its
        // files on several threads; the results are merged in entry order, so nothing depends on timing
        let bytes: u64 = entries.iter().map(|&i| pkg.index.files[i].length).sum();
        let results: Vec<Hydrated> = if entries.len() >= 4 && bytes >= SPLIT_BYTES {
            let next = std::sync::atomic::AtomicUsize::new(0);
            let slots: Vec<std::sync::Mutex<Option<Hydrated>>> = entries.iter().map(|_| std::sync::Mutex::new(None)).collect();
            let workers = SPLIT_THREADS.min(entries.len());
            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(lean11_wim::prio::inherit(|| loop {
                        let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&i) = entries.get(k) else { break };
                        *slots[k].lock().unwrap() = Some(one(i));
                    }));
                }
            });
            slots.into_iter().map(|m| m.into_inner().unwrap().expect("every entry was hydrated")).collect()
        } else {
            entries.iter().map(|&i| one(i)).collect()
        };
        let mut reverse: HashMap<String, Vec<u8>> = HashMap::new();
        let mut out: Vec<PayloadFile> = Vec::new();
        for r in results {
            let (r, decomp) = r?;
            cx.decomp.extend(decomp);
            match r {
                One::Reverse(name, d) => {
                    reverse.insert(name, d);
                }
                One::File(p) => out.push(p),
                One::Skip => {}
            }
        }
        for p in &mut out {
            // the package's own r\ delta is what CBS stores (byte-identical in DISM's WinRE: the Safe OS
            // update's r\ deltas, made by CreateDelta, file type set 0xf5); a file linked to an installed
            // version keeps that version's
            let pkg_r = reverse.remove(&p.name.to_ascii_lowercase());
            if p.link.is_none() {
                if pkg_r.is_some() {
                    p.reverse = pkg_r;
                }
            } else if p.reverse.is_none() && !self.winpe {
                p.reverse = pkg_r;
            }
        }
        Ok(out)
    }

    /// Applies a forward delta against the bases the image has for this file; with the reverse delta
    /// CBS stores as `r\<file>` (ApplyDeltaGetReverseB against the base that matched, CRC32 prefix).
    fn forward(&self, fam: &str, file: &str, delta: &[u8], cx: &mut Cx) -> Result<Forwarded> {
        let apply = |base: &[u8]| -> std::result::Result<Applied, String> {
            let out = msdelta::pa30::apply(base, delta).map_err(|e| format!("{e:?}"))?;
            if !self.reverse {
                return Ok((out, None));
            }
            let (out2, r) = msdelta::pa30::reverse_create::apply_get_reverse(base, delta, Some(CBS_REVERSE_FILETIME)).map_err(|e| format!("reverse: {e:?}"))?;
            debug_assert_eq!(out, out2);
            let mut stored = crc32(&r).to_le_bytes().to_vec();
            stored.extend_from_slice(&r);
            Ok((out, Some(stored)))
        };
        self.forward_with(fam, file, delta, &apply, cx)
    }

    /// The new file may equal the file of another installed version (e.g. the RTM one): CBS then
    /// hard-links that file and its `r\` delta (none for an RTM file) instead of the created delta.
    fn link_if_installed(&self, fam: &str, file_l: &str, out: Vec<u8>, r: Option<Vec<u8>>, cx: &Cx) -> Result<Forwarded> {
        for dir in self.link_candidates(fam, cx.line.as_deref()) {
            let Some(stored) = self.store.read(&format!("{dir}/{file_l}"))? else { continue };
            if lean11_cab::sxs::plain(&stored)?.as_ref() == out.as_slice() {
                let old_r = if self.reverse { self.store.read(&format!("{dir}/r/{file_l}"))? } else { None };
                return Ok((out, old_r, Some(format!("{dir}/{file_l}"))));
            }
        }
        Ok((out, r, None))
    }

    /// Installed versions of a family as hard link candidates: the version line (major.minor) of the
    /// update's component first (mscorlib 4.0.15928.130 links normidna.nlp to 4.0.15920.121, not to the
    /// CLR 2 line 10.0.27000.370), each newest first.
    fn link_candidates(&self, fam: &str, line: Option<&str>) -> Vec<&String> {
        let mut dirs: Vec<&String> = self.store.installed.get(fam).into_iter().flatten().collect();
        if let Some(line) = line {
            let of = |d: &str| component_family(d).map(|(_, v)| v.split('.').take(2).collect::<Vec<_>>().join("."));
            dirs.sort_by_key(|d| of(d).as_deref() != Some(line));
        }
        dirs
    }

    fn forward_with(
        &self,
        fam: &str,
        file: &str,
        delta: &[u8],
        apply: &dyn Fn(&[u8]) -> std::result::Result<Applied, String>,
        cx: &mut Cx,
    ) -> Result<Forwarded> {
        let file_l = file.to_ascii_lowercase().replace('\\', "/");
        let mut last: Option<String> = None;
        // every base tried (for the checkpoint as the middle step)
        let mut tried: Vec<Vec<u8>> = Vec::new();
        for dir in self.store.installed.get(fam).into_iter().flatten() {
            let Some(stored) = self.store.read(&format!("{dir}/{file_l}"))? else { continue };
            let full = lean11_cab::sxs::plain(&stored)?.into_owned();
            // RTM base = r(installed file); the installed file itself as well (one f-delta of KB5132057
            // is against it although the file has an r-delta)
            let mut bases = Vec::new();
            let old_r = self.store.read(&format!("{dir}/r/{file_l}"))?;
            if let Some(r) = &old_r {
                match msdelta::pa30::apply(&full, sxs_delta(r)?) {
                    Ok(b) => bases.push(b),
                    Err(e) => last = Some(format!("r of {dir}: {e:?}")),
                }
            }
            bases.push(full.clone());
            for base in bases {
                match apply(&base) {
                    // the file did not change against the installed one: CBS keeps the installed
                    // file's reverse delta (or none), it does not create an identity delta
                    // file's reverse delta (or none), it does not create an identity delta; both are
                    // hard links to the installed files (stored form, e.g. DCS01-compressed, and times)
                    Ok((out, _)) if out == full => {
                        return Ok((out, if self.reverse { old_r } else { None }, Some(format!("{dir}/{file_l}"))));
                    }
                    Ok((out, r)) => {
                        // a DCS01-compressed installed file used as the base is stored plain afterwards
                        if stored.starts_with(b"DCS\x01") {
                            cx.decomp.push(format!("{dir}/{file_l}"));
                        }
                        return self.link_if_installed(fam, &file_l, out, r, cx);
                    }
                    Err(e) => last = Some(format!("{dir}: {e}")),
                }
                tried.push(base);
            }
        }
        // the checkpoint update changed the file: RTM -> checkpoint -> this update (a full file of the
        // checkpoint, n\, needs no base: usbaudio2.sys 26100.1150 of dual_usbaudio2.inf)
        // (every checkpoint version of the family, against every base: directplay8-payload has a 1.0.x
        // and a 10.0.x line, a checkpoint f-delta may be against r(installed) or the installed file)
        if let Some(cp) = self.checkpoint {
            let empty: [Vec<u8>; 1] = [Vec::new()];
            for &i in self.cp_f.get(&(fam.to_string(), file_l.clone())).into_iter().flatten() {
                let cd = cp.content(&cp.index.files[i])?;
                let cdelta = sxs_delta(&cd)?;
                let bases: &[Vec<u8>] = if cp_is_full(&cp.index.files[i].name) { &empty } else { &tried };
                for b in bases {
                    let mid = match msdelta::pa30::apply(b, cdelta) {
                        Ok(m) => m,
                        Err(e) => {
                            last = Some(format!("checkpoint f: {e:?}"));
                            continue;
                        }
                    };
                    match apply(&mid) {
                        Ok((o, r)) => return self.link_if_installed(fam, &file_l, o, r, cx),
                        Err(e) => last = Some(format!("after checkpoint: {e}")),
                    }
                }
            }
        }
        // a new file: delta against nothing
        if let Ok(out) = msdelta::pa30::apply(&[], delta) {
            return Ok((out, None, None));
        }
        bail!("no base matches ({})", last.unwrap_or_else(|| "file not in any installed version".into()))
    }
}

/// CRC-32 (zlib) as WinSxS prefixes its delta files with.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
        }
    }
    !c
}

/// Version of a WinSxS directory name as a sortable tuple.
pub fn version_key(dir: &str) -> (u32, u32, u32, u32) {
    version_of(dir)
}

fn version_of(dir: &str) -> (u32, u32, u32, u32) {
    let parts: Vec<&str> = dir.split('_').collect();
    let v = parts.len().checked_sub(3).map(|i| parts[i]).unwrap_or("");
    let mut it = v.split('.').map(|x| x.parse::<u32>().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0), it.next().unwrap_or(0), it.next().unwrap_or(0))
}

/// The `<file>` elements of a component manifest: in-component name and, for the Identity hash
/// transform, the SHA-256 of the file.
pub fn manifest_files(xml: &str) -> Result<Vec<(String, Option<Vec<u8>>)>> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let mut out = Vec::new();
    for f in doc.root_element().children().filter(|c| c.has_tag_name("file")) {
        let Some(name) = f.attribute("name") else { continue };
        let hash = f.children().find(|c| c.has_tag_name("hash")).and_then(|h| {
            let identity = h
                .descendants()
                .filter(|t| t.has_tag_name("Transform"))
                .all(|t| t.attribute("Algorithm").is_some_and(|a| a.ends_with("HashTransforms.Identity")));
            let sha256 = h.descendants().any(|m| m.has_tag_name("DigestMethod") && m.attribute("Algorithm").is_some_and(|a| a.ends_with("sha256")));
            let v = h.descendants().find(|d| d.has_tag_name("DigestValue"))?.text()?.trim();
            if identity && sha256 { crate::ssh::base64_decode(v) } else { None }
        });
        out.push((name.to_string(), hash));
    }
    Ok(out)
}

/// Component files of a servicing stack CAB (`SSU-<version>-<arch>.cab` in the MSU): `_manifest_.cix.xml`
/// lists every file with its CAB entry; source type RAW = the file itself, PA30 = a delta against
/// nothing or, with `<Basis file="N"/>`, against file N of the same CAB (hydrated first). Every file
/// is checked against the index's SHA-256. Keys: component (lower case); entries without a component
/// (packages, catalogs) are left out.
pub fn ssu_components(cab: &lean11_cab::Package) -> Result<HashMap<String, Vec<PayloadFile>>> {
    use sha2::Digest;
    let xml = String::from_utf8(cab.read("_manifest_.cix.xml")?)?;
    let file_re = regex::Regex::new(r#"(?s)<File\s+id="(\d+)"\s+name="([^"]*)"\s+length="\d+"\s+time="(\d+)"\s+attr="(\d+)"\s*>(.*?)</File>"#)?;
    let hash_re = regex::Regex::new(r#"<Hash alg="SHA256" value="([0-9A-Fa-f]{64})""#)?;
    let src_re = regex::Regex::new(r#"<Source type="([A-Z0-9]+)" name="([^"]*)""#)?;
    let basis_re = regex::Regex::new(r#"<Basis file="(\d+)""#)?;
    struct Entry {
        name: String,
        time: u64,
        attr: u32,
        sha256: String,
        kind: String,
        source: String,
        basis: Option<u32>,
    }
    let mut entries: HashMap<u32, Entry> = HashMap::new();
    let mut parsed = 0usize;
    for c in file_re.captures_iter(&xml) {
        parsed += 1;
        let body = &c[5];
        let sha256 = hash_re.captures(body).ok_or_else(|| anyhow!("{}: no hash", &c[2]))?[1].to_ascii_lowercase();
        let src = src_re.captures(body).ok_or_else(|| anyhow!("{}: no source", &c[2]))?;
        let id: u32 = c[1].parse()?;
        if entries.contains_key(&id) {
            bail!("SSU CAB: file id {id} twice");
        }
        entries.insert(
            id,
            Entry {
                name: c[2].replace("&amp;", "&"),
                time: c[3].parse()?,
                attr: c[4].parse()?,
                sha256,
                kind: src[1].to_string(),
                source: src[2].to_string(),
                basis: basis_re.captures(body).map(|b| b[1].parse()).transpose()?,
            },
        );
    }
    if parsed != xml.matches("<File ").count() {
        bail!("SSU CAB: {} File elements, {parsed} understood", xml.matches("<File ").count());
    }
    fn hydrate(id: u32, entries: &HashMap<u32, Entry>, cab: &lean11_cab::Package, done: &mut HashMap<u32, Vec<u8>>, depth: usize) -> Result<Vec<u8>> {
        if let Some(d) = done.get(&id) {
            return Ok(d.clone());
        }
        let e = entries.get(&id).ok_or_else(|| anyhow!("SSU CAB: no file {id}"))?;
        if depth > 64 {
            bail!("{}: basis chain too long", e.name);
        }
        let raw = cab.read(&e.source)?;
        let data = match e.kind.as_str() {
            "RAW" => raw,
            "PA30" | "PA31" => {
                let base = match e.basis {
                    Some(b) => hydrate(b, entries, cab, done, depth + 1)?,
                    None => Vec::new(),
                };
                msdelta::pa30::apply(&base, &raw).map_err(|err| anyhow!("{}: {err:?}", e.name))?
            }
            t => bail!("{}: source type {t}", e.name),
        };
        if hex::encode(sha2::Sha256::digest(&data)) != e.sha256 {
            bail!("{}: SHA-256 mismatch", e.name);
        }
        done.insert(id, data.clone());
        Ok(data)
    }
    let mut done = HashMap::new();
    let mut ids: Vec<u32> = entries.keys().copied().collect();
    ids.sort();
    let mut out: HashMap<String, Vec<PayloadFile>> = HashMap::new();
    for id in ids {
        let e = &entries[&id];
        let Some((comp, file)) = e.name.split_once('\\') else { continue };
        let data = hydrate(id, &entries, cab, &mut done, 0)?;
        out.entry(comp.to_ascii_lowercase()).or_default().push(PayloadFile {
            name: file.to_string(),
            data,
            reverse: None,
            link: None,
            time: e.time,
            attr: e.attr,
            source: "ssu",
        });
    }
    Ok(out)
}

/// Where an installed component's files are projected: (file name in the component, lower case '/'
/// separated -> image path of the file), for the destinations `cbs::map_destination` knows; the
/// second list holds the destination variables it does not know (for reporting).
pub fn manifest_projection(xml: &str) -> Result<(HashMap<String, String>, Vec<String>)> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let root = doc.root_element();
    let wow64 = root
        .children()
        .find(|c| c.has_tag_name("assemblyIdentity"))
        .and_then(|a| a.attribute("processorArchitecture"))
        .is_some_and(|a| a.eq_ignore_ascii_case("wow64") || a.eq_ignore_ascii_case("x86"));
    let (mut map, mut unknown) = (HashMap::new(), Vec::new());
    for f in root.children().filter(|c| c.has_tag_name("file")) {
        let (Some(name), Some(dest)) = (f.attribute("name"), f.attribute("destinationPath")) else { continue };
        // the projected file keeps the component's file name (sourceName is the build name), unless
        // the manifest gives it another one (com-dtc-runtime: MSDTC.BIN projected as msdtc\MSDTC.LOG)
        let leaf = f.attribute("destinationName").unwrap_or_else(|| name.rsplit('\\').next().unwrap_or(name));
        // the driver store is not redirected for WOW64 components
        let redirect = wow64 && !dest.to_ascii_lowercase().contains("\\driverstore\\");
        let key = name.to_ascii_lowercase().replace('\\', "/");
        match crate::cbs::map_destination_ext(dest, redirect, true) {
            Some(dir) => {
                map.insert(key.clone(), format!("{dir}/{leaf}"));
            }
            None => unknown.push(dest.split(')').next().unwrap_or(dest).to_string()),
        }
        // `<link destination="..."/>`: further projected copies (hard links) of the file, keyed
        // `<file>|link<n>` (see `projection_links`)
        for (i, l) in f.children().filter(|c| c.has_tag_name("link")).filter_map(|l| l.attribute("destination")).enumerate() {
            let (d, leaf) = l.rsplit_once('\\').unwrap_or(("", l));
            match crate::cbs::map_destination_ext(&format!("{d}\\"), redirect, true) {
                Some(dir) => {
                    map.insert(format!("{key}|link{i}"), format!("{dir}/{leaf}"));
                }
                None => unknown.push(l.split(')').next().unwrap_or(l).to_string()),
            }
        }
    }
    Ok((map, unknown))
}

/// The `<directories>` a manifest declares, as image paths (created when the component is installed,
/// also when they stay empty).
pub fn manifest_directories(xml: &str) -> Vec<String> {
    let Ok(doc) = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')) else { return Vec::new() };
    let root = doc.root_element();
    let wow64 = root
        .children()
        .find(|c| c.has_tag_name("assemblyIdentity"))
        .and_then(|a| a.attribute("processorArchitecture"))
        .is_some_and(|a| a.eq_ignore_ascii_case("wow64") || a.eq_ignore_ascii_case("x86"));
    root.children()
        .filter(|c| c.has_tag_name("directories"))
        .flat_map(|d| d.children().filter(|c| c.has_tag_name("directory")))
        .filter_map(|d| d.attribute("destinationPath"))
        .filter_map(|dest| {
            let redirect = wow64 && !dest.to_ascii_lowercase().contains("\\driverstore\\");
            crate::cbs::map_destination_ext(&format!("{}\\", dest.trim_end_matches('\\')), redirect, true)
        })
        .collect()
}

/// The link destinations of a projection (`manifest_projection`): file key -> further image paths.
/// The driver store folder suffix of a driver package (`<inf>_<arch>_<suffix>` under
/// DriverStore\\FileRepository): drvstore.dll hashes the INF file's bytes as h = h * 39 + byte
/// (64-bit, wrapping) and writes the eight bytes of h little-endian as hex (drvstore 26100.1,
/// FUN_18009f2d4 / FUN_18006e190). The folder a manifest names may carry another suffix, computed
/// from the INF before it was stamped; DISM uses the INF it places.
pub fn driver_store_hash(inf: &[u8]) -> String {
    let h = inf.iter().fold(0u64, |h, &b| h.wrapping_mul(0x27).wrapping_add(b as u64));
    h.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn projection_links(map: &HashMap<String, String>) -> HashMap<String, Vec<String>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for (k, v) in map {
        if let Some((file, _)) = k.split_once("|link") {
            out.entry(file.to_string()).or_default().push(v.clone());
        }
    }
    for v in out.values_mut() {
        v.sort();
    }
    out
}

/// `f!<file>` value name of a component key in the COMPONENTS hive (without the `f!`): lower case,
/// every character but letters, digits, '.' and '-' as `_` (runs collapse); with a `_` or longer than 25 characters the first 25 characters plus
/// `_` and lblob_hash of the name.
pub fn f_key(name: &str) -> String {
    let n = name.to_ascii_lowercase().replace('/', "\\");
    // separators and blanks become '_', runs of '_' collapse (`widevinecdm\\_platform_specific`)
    let mut k = String::new();
    for c in n.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') { c } else { '_' }) {
        if !(c == '_' && k.ends_with('_')) {
            k.push(c);
        }
    }
    if k.chars().count() <= 25 && !k.contains('_') {
        k
    } else {
        let head: String = k.chars().take(25).collect();
        format!("{head}_{:016x}", crate::cbs::lblob_hash(&n))
    }
}

/// The assembly identity of a manifest.
pub fn manifest_identity(xml: &str) -> Result<crate::servicing::Identity> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    crate::servicing::Identity::child_of(doc.root_element()).ok_or_else(|| anyhow!("manifest without assemblyIdentity"))
}

/// Flags of a component in the versioned index (PopulateComponentVersionedIndexKey): 0x2 always,
/// 0x2000 no files, 0x4 every file hashed with sha256 only, 0x8 no dependencies, 0x10 deployment,
/// 0x400 Fusion (win32 / win32-policy, culture-specific CLR 2 GAC assembly), 0x40 all files staged,
/// categories (Microsoft.Windows.Categories 1.0.0.0, token 365143bb27e7ac8b, typeName): 0x20
/// BootCritical, 0x200 SingleInstanceFiles, 0x800 RMAware, 0x4000 ServicingStackComponent, 0x1000
/// StoreContent. Matches all 50653 values of the reference images.
pub fn versioned_index_flags(xml: &str) -> Option<u32> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')).ok()?;
    let root = doc.root_element();
    let kids: Vec<roxmltree::Node> = root.children().filter(|n| n.is_element()).collect();
    let files: Vec<&roxmltree::Node> = kids.iter().filter(|n| n.tag_name().name() == "file").collect();
    let mut x: u32 = if files.is_empty() { 0x2002 } else { 0x02 };
    let all_sha = files.iter().all(|f| {
        let hs: Vec<roxmltree::Node> = f.children().filter(|h| h.is_element() && h.tag_name().name() == "hash").collect();
        !hs.is_empty()
            && f.attribute("hash").is_none()
            && hs.iter().all(|h| {
                let dm = h.descendants().find(|d| d.tag_name().name() == "DigestMethod").and_then(|d| d.attribute("Algorithm"));
                dm.is_some_and(|a| a.to_ascii_lowercase().ends_with("#sha256"))
                    && h.descendants()
                        .filter(|d| d.tag_name().name() == "Transform")
                        .all(|d| d.attribute("Algorithm").is_some_and(|a| a.ends_with("HashTransforms.Identity")))
            })
    });
    if all_sha {
        x |= 0x4;
    }
    if !kids.iter().any(|n| n.tag_name().name() == "dependency") {
        x |= 0x8;
    }
    if kids.iter().any(|n| n.tag_name().name() == "deployment") {
        x |= 0x10;
    }
    let ident = kids.iter().find(|n| n.tag_name().name() == "assemblyIdentity")?;
    let typ = ident.attribute("type").unwrap_or("").to_ascii_lowercase();
    let lang = ident.attribute("language").unwrap_or("neutral").to_ascii_lowercase();
    let gac2 = files.iter().any(|f| {
        f.children().any(|g| g.is_element() && g.tag_name().name() == "gac" && g.attribute("clrversion").is_some_and(|v| v.starts_with('2')))
    });
    if typ == "win32" || typ == "win32-policy" || (gac2 && lang != "neutral" && lang != "*") {
        x |= 0x400;
    }
    x |= 0x40;
    let cats: std::collections::HashSet<String> = root
        .descendants()
        .filter(|e| {
            e.tag_name().name() == "id"
                && e.attribute("name").is_some_and(|n| n.eq_ignore_ascii_case("Microsoft.Windows.Categories"))
                && e.attribute("publicKeyToken").is_some_and(|t| t.eq_ignore_ascii_case("365143bb27e7ac8b"))
                && e.attribute("version") == Some("1.0.0.0")
        })
        .filter_map(|e| e.attribute("typeName").map(str::to_ascii_lowercase))
        .collect();
    for (name, bit) in [("bootcritical", 0x20), ("singleinstancefiles", 0x200), ("rmaware", 0x800), ("servicingstackcomponent", 0x4000), ("storecontent", 0x1000)] {
        if cats.contains(name) {
            x |= bit;
        }
    }
    Some(x)
}

/// A registry write of a component manifest: hive (`SOFTWARE` / `SYSTEM`; SYSTEM paths start with
/// `{CurrentControlSet}` for the current control set), key path in the hive, values.
#[derive(Debug, Clone)]
pub struct RegistryKeyWrite {
    pub hive: &'static str,
    pub path: String,
    pub values: Vec<(String, lean11_hive::RegData)>,
    /// Values (lower case) with `operationHint="replace"`: a REG_MULTI_SZ is written as declared
    /// instead of merged into the existing strings (SecurityManager CapabilityClasses).
    pub replace: Vec<String>,
    /// Written for a `<serviceData>` (the service's own key), not a `<registryKey>` declaration.
    pub service_data: bool,
}

/// Keys below HKLM\SOFTWARE that WOW64 does not redirect (shared between the 64- and 32-bit views).
/// (Not Cryptography\Calais, Shared Tools\MSInfo, CurrentVersion\Telephony: the images have their
/// WOW6432Node twins, DISM 25H2 writes wow64 smartcardsubsystem's DisableCapiOverrideForRSA there.)
const WOW64_SHARED: &[&str] = &[
    r"Microsoft\COM3",
    r"Microsoft\EventSystem",
    r"Microsoft\OLE",
    r"Microsoft\RAS",
    r"Microsoft\RPC",
    r"Microsoft\Transaction Server",
    r"Microsoft\Windows\CurrentVersion\App Paths",
    r"Microsoft\Windows\CurrentVersion\Control Panel\Cursors\Schemes",
    r"Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers",
    r"Microsoft\Windows\CurrentVersion\Explorer\DriveIcons",
    r"Microsoft\Windows\CurrentVersion\Explorer\KindMap",
    r"Microsoft\Windows\CurrentVersion\Group Policy",
    r"Microsoft\Windows\CurrentVersion\Policies",
    r"Microsoft\Windows\CurrentVersion\PreviewHandlers",
    r"Microsoft\Windows\CurrentVersion\Setup",
    r"Microsoft\Windows NT\CurrentVersion\CI",
    r"Microsoft\Windows NT\CurrentVersion\Console",
    r"Microsoft\Windows NT\CurrentVersion\FontDpi",
    r"Microsoft\Windows NT\CurrentVersion\FontLink",
    r"Microsoft\Windows NT\CurrentVersion\FontMapper",
    r"Microsoft\Windows NT\CurrentVersion\Fonts",
    r"Microsoft\Windows NT\CurrentVersion\FontSubstitutes",
    r"Microsoft\Windows NT\CurrentVersion\Gre_Initialize",
    r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    r"Microsoft\Windows NT\CurrentVersion\Language Pack",
    r"Microsoft\Windows NT\CurrentVersion\NetworkCards",
    r"Microsoft\Windows NT\CurrentVersion\Perflib",
    r"Microsoft\Windows NT\CurrentVersion\Ports",
    r"Microsoft\Windows NT\CurrentVersion\Print",
    r"Microsoft\Windows NT\CurrentVersion\ProfileList",
    r"Microsoft\Windows NT\CurrentVersion\Time Zones",
    r"Clients",
    r"Policies",
    r"RegisteredApplications",
];

/// The registry a component manifest projects (`<registryKey keyName=…><registryValue …/>`), as the
/// servicing stack writes it offline: WOW64 components write the 32-bit view (below Classes only
/// CLSID, DirectShow, Interface, Media Type and MediaFoundation are redirected; the shared keys of
/// SOFTWARE are not), `$(runtime.*)` paths expand on drive X: (SysWOW64 for WOW64 components).
/// Driver packages (Type=dualModeDriver) are left to the driver installation. Checked against the
/// DISM reference: 2120 of 2132 values written by updated components match.
pub fn manifest_registry(xml: &str) -> Result<Vec<RegistryKeyWrite>> {
    manifest_registry_with(xml, false)
}

/// [`manifest_registry`], also for driver packages when `drivers` is set (their registry as CSI
/// commits it after the driver reflects).
pub fn manifest_registry_with(xml: &str, drivers: bool) -> Result<Vec<RegistryKeyWrite>> {
    use lean11_hive::RegData;
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let root = doc.root_element();
    let ident = root.children().find(|c| c.has_tag_name("assemblyIdentity"));
    if !drivers && ident.and_then(|a| a.attribute("type")).is_some_and(|t| t.eq_ignore_ascii_case("dualModeDriver")) {
        return Ok(Vec::new());
    }
    let wow64 = ident.and_then(|a| a.attribute("processorArchitecture")).is_some_and(|a| a.eq_ignore_ascii_case("wow64") || a.eq_ignore_ascii_case("x86"));
    let sys32 = if wow64 { r"X:\Windows\SysWOW64" } else { r"X:\Windows\System32" };
    let expand = |v: &str| -> String {
        let mut out = String::new();
        let mut rest = v;
        while let Some(i) = rest.find("$(") {
            out.push_str(&rest[..i]);
            let Some(j) = rest[i..].find(')') else { break };
            let var = &rest[i + 2..i + j];
            let rep = match var.to_ascii_lowercase().as_str() {
                "runtime.system32" => Some(sys32.to_string()),
                "runtime.windows" | "runtime.windir" | "runtime.systemroot" => Some(r"X:\Windows".into()),
                "runtime.bootdrive" => Some("X:".into()),
                "runtime.drivers" => Some(r"X:\Windows\System32\Drivers".into()),
                "runtime.fonts" => Some(r"X:\Windows\Fonts".into()),
                "runtime.system" => Some(r"X:\Windows\System".into()),
                "runtime.apppatch" => Some(r"X:\Windows\AppPatch".into()),
                "runtime.syswow64" => Some(r"X:\Windows\SysWOW64".into()),
                "runtime.wbem" => Some(format!(r"{sys32}\wbem")),
                // WOW64 components see the x86 program folders
                "runtime.commonfiles" if wow64 => Some(r"X:\Program Files (x86)\Common Files".into()),
                "runtime.programfiles" if wow64 => Some(r"X:\Program Files (x86)".into()),
                "runtime.commonfiles" => Some(r"X:\Program Files\Common Files".into()),
                "runtime.programfiles" => Some(r"X:\Program Files".into()),
                "runtime.programfilesx86" => Some(r"X:\Program Files (x86)".into()),
                "runtime.commonfilesx86" => Some(r"X:\Program Files (x86)\Common Files".into()),
                "runtime.programdata" => Some(r"X:\ProgramData".into()),
                "runtime.userprofile" => Some(r"X:\Users\Default".into()),
                "runtime.public" => Some(r"X:\Users\Public".into()),
                "runtime.help" => Some(r"X:\Windows\Help".into()),
                "runtime.inf" => Some(r"X:\Windows\Inf".into()),
                "runtime.startmenu" => Some(r"X:\ProgramData\Microsoft\Windows\Start Menu".into()),
                // (an empty string: "$$(assembly.empty)(Registry:..." keeps a literal "$(" in front of an
                // MSBuild property, DISM writes "$(Registry:HKEY_LOCAL_MACHINE\...")
                "assembly.empty" => Some(String::new()),
                _ => None,
            };
            match rep {
                Some(r) => out.push_str(&r),
                None => out.push_str(&rest[i..i + j + 1]),
            }
            rest = &rest[i + j + 1..];
        }
        out.push_str(rest);
        out
    };
    let hexbytes = |v: &str| -> Vec<u8> {
        let h: String = v.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()).collect()
    };
    let utf16z = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() };
    let mut out = Vec::new();
    for k in root.descendants().filter(|d| d.tag_name().name() == "registryKey") {
        let Some(name) = k.attribute("keyName") else { continue };
        let name = name.trim_end_matches('\\');
        // HKEY_CURRENT_USER goes to the default profile (Users\Default\NTUSER.DAT, "NTUSER")
        let hkcu = name
            .get(..18)
            .filter(|h| h.eq_ignore_ascii_case("HKEY_CURRENT_USER\\"))
            .map(|_| ("NTUSER", name[18..].to_string()));
        let Some((hive, path)) = hkcu.or_else(|| map_registry_key(name, wow64)) else { continue };
        let mut values = Vec::new();
        let mut replace = Vec::new();
        for v in k.children().filter(|v| v.tag_name().name() == "registryValue") {
            // value names can name paths too ($(runtime.windows)\System32\x.exe)
            let vname = expand(v.attribute("name").unwrap_or(""));
            if v.attribute("operationHint").is_some_and(|h| h.eq_ignore_ascii_case("replace")) {
                replace.push(vname.to_ascii_lowercase());
            }
            let val = v.attribute("value").unwrap_or("");
            let data = match v.attribute("valueType").unwrap_or("REG_SZ").to_ascii_uppercase().as_str() {
                "REG_SZ" => RegData { kind: 1, data: utf16z(&expand(val)) },
                "REG_EXPAND_SZ" => RegData { kind: 2, data: utf16z(&expand(val)) },
                "REG_DWORD" => {
                    let n = if let Some(h) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
                        u32::from_str_radix(h, 16).unwrap_or(0)
                    } else {
                        val.parse::<i64>().map(|x| x as u32).unwrap_or(0)
                    };
                    RegData::dword(n)
                }
                // a QWORD "0x…" is a number (stored little-endian); without 0x the hex digits are
                // the bytes in order
                "REG_QWORD" => {
                    let t = val.trim();
                    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).and_then(|h| u64::from_str_radix(h, 16).ok()) {
                        Some(n) => RegData { kind: 11, data: n.to_le_bytes().to_vec() },
                        None => RegData { kind: 11, data: hexbytes(val) },
                    }
                }
                "REG_BINARY" => RegData { kind: 3, data: hexbytes(val) },
                "REG_NONE" => RegData { kind: 0, data: hexbytes(val) },
                "REG_MULTI_SZ" => {
                    let mut d = Vec::new();
                    let mut cur = String::new();
                    let mut inq = false;
                    // a single unquoted string is one entry
                    if !val.contains('"') && !val.is_empty() {
                        d.extend(utf16z(&expand(val)));
                    }
                    for ch in val.chars() {
                        match ch {
                            '"' if inq => {
                                d.extend(utf16z(&expand(&cur)));
                                cur.clear();
                                inq = false;
                            }
                            '"' => inq = true,
                            c if inq => cur.push(c),
                            _ => {}
                        }
                    }
                    d.extend([0, 0]);
                    RegData { kind: 7, data: d }
                }
                _ => continue,
            };
            values.push((vname, data));
        }
        out.push(RegistryKeyWrite { hive, path, values, replace, service_data: false });
    }
    // services (the service advanced installer): `<serviceData>` -> Services\<name>
    let multi = |list: &str| -> RegData {
        let mut d = Vec::new();
        for x in list.split(',').map(str::trim).filter(|x| !x.is_empty()) {
            d.extend(utf16z(x));
        }
        d.extend([0, 0]);
        RegData { kind: 7, data: d }
    };
    let sd_defs: std::collections::HashMap<String, String> = root
        .descendants()
        .filter(|d| d.is_element() && d.tag_name().name() == "securityDescriptorDefinition")
        .filter_map(|d| Some((d.attribute("name")?.to_ascii_lowercase(), d.attribute("sddl")?.to_string())))
        .collect();
    for sd in root.descendants().filter(|d| d.tag_name().name() == "serviceData") {
        let Some(name) = sd.attribute("name") else { continue };
        let mut values = Vec::new();
        let a = |k: &str| sd.attribute(k);
        if let Some(v) = a("dependOnGroup") {
            values.push(("DependOnGroup".to_string(), multi(v)));
        }
        if let Some(v) = a("dependOnService") {
            values.push(("DependOnService".to_string(), multi(v)));
        }
        if let Some(v) = a("description") {
            values.push(("Description".to_string(), RegData { kind: 1, data: utf16z(v) }));
        }
        if let Some(v) = a("displayName") {
            values.push(("DisplayName".to_string(), RegData { kind: 1, data: utf16z(v) }));
        }
        if let Some(v) = a("errorControl") {
            let n = match v.to_ascii_lowercase().as_str() {
                "ignore" => 0,
                "severe" => 2,
                "critical" => 3,
                _ => 1,
            };
            values.push(("ErrorControl".to_string(), RegData::dword(n)));
        }
        if let Some(v) = a("group") {
            values.push(("Group".to_string(), RegData { kind: 1, data: utf16z(v) }));
        }
        if let Some(v) = a("imagePath") {
            values.push(("ImagePath".to_string(), RegData { kind: 2, data: utf16z(v) }));
        }
        if let Some(v) = a("launchProtected") {
            let n = match v.to_ascii_lowercase().as_str() {
                "windows" => 1,
                "windowslight" => 2,
                "antimalwarelight" => 3,
                _ => 0,
            };
            values.push(("LaunchProtected".to_string(), RegData::dword(n)));
        }
        if let Some(v) = a("objectName") {
            values.push(("ObjectName".to_string(), RegData { kind: 1, data: utf16z(v) }));
        }
        if let Some(v) = a("requiredPrivileges") {
            values.push(("RequiredPrivileges".to_string(), multi(v)));
        }
        if let Some(v) = a("sidType") {
            let n = match v.to_ascii_lowercase().as_str() {
                "unrestricted" => 1,
                "restricted" => 3,
                _ => 0,
            };
            values.push(("ServiceSidType".to_string(), RegData::dword(n)));
        }
        if let Some(v) = a("start") {
            let l = v.to_ascii_lowercase();
            let n = match l.as_str() {
                "boot" => 0,
                "system" => 1,
                "auto" | "delayedauto" => 2,
                "disabled" => 4,
                _ => 3,
            };
            values.push(("Start".to_string(), RegData::dword(n)));
            if l == "delayedauto" {
                values.push(("DelayedAutoStart".to_string(), RegData::dword(1)));
            }
        }
        if let Some(v) = a("tag") {
            values.push(("Tag".to_string(), RegData::dword(v.parse().unwrap_or(0))));
        }
        if let Some(v) = a("type") {
            let n = match v.to_ascii_lowercase().as_str() {
                "kerneldriver" => 0x1,
                "filesystemdriver" => 0x2,
                "win32ownprocess" => 0x10,
                "win32shareprocess" => 0x20,
                "win32userownprocess" => 0x50,
                "win32usershareprocess" => 0x60,
                "win32owninteractiveprocess" => 0x110,
                "win32shareinteractiveprocess" => 0x120,
                _ => 0x10,
            };
            values.push(("Type".to_string(), RegData::dword(n)));
        }
        // failure actions: SERVICE_FAILURE_ACTIONS (reset period, no reboot message or command,
        // count, actions at offset 0x14: type none 0 / restartService 1 / reboot 2 / runCommand 3, delay)
        if let Some(fa) = sd.children().find(|c| c.is_element() && c.tag_name().name() == "failureActions") {
            let acts: Vec<(u32, u32)> = fa
                .descendants()
                .filter(|c| c.is_element() && c.tag_name().name() == "action")
                .map(|a| {
                    let t = match a.attribute("type").unwrap_or("").to_ascii_lowercase().as_str() {
                        "restartservice" => 1,
                        "reboot" | "rebootmachine" => 2,
                        "runcommand" => 3,
                        _ => 0,
                    };
                    (t, a.attribute("delay").and_then(|d| d.parse().ok()).unwrap_or(0))
                })
                .collect();
            let mut b = Vec::new();
            b.extend_from_slice(&fa.attribute("resetPeriod").and_then(|r| r.parse::<u32>().ok()).unwrap_or(0).to_le_bytes());
            // reboot message and command "pointers" are 1 when present, the strings are values
            let (msg, cmd) = (fa.attribute("rebootMessage"), fa.attribute("command"));
            b.extend_from_slice(&u32::from(msg.is_some()).to_le_bytes());
            b.extend_from_slice(&u32::from(cmd.is_some()).to_le_bytes());
            b.extend_from_slice(&(acts.len() as u32).to_le_bytes());
            b.extend_from_slice(&(if acts.is_empty() { 0u32 } else { 0x14 }).to_le_bytes());
            for (t, d) in &acts {
                b.extend_from_slice(&t.to_le_bytes());
                b.extend_from_slice(&d.to_le_bytes());
            }
            values.push(("FailureActions".to_string(), RegData { kind: 3, data: b }));
            if let Some(m) = msg {
                values.push(("RebootMessage".to_string(), RegData { kind: 1, data: utf16z(m) }));
            }
            if let Some(c) = cmd {
                values.push(("FailureCommand".to_string(), RegData { kind: 1, data: utf16z(c) }));
            }
        }
        if let Some(f) = a("failureActionsFlag") {
            values.push(("FailureActionsOnNonCrashFailures".to_string(), RegData::dword(u32::from(f.eq_ignore_ascii_case("true")))));
        }
        let svc_path = format!(r"{{CurrentControlSet}}\Services\{name}");
        out.push(RegistryKeyWrite { hive: "SYSTEM", path: svc_path.clone(), values, replace: Vec::new(), service_data: true });
        // service security: Services\<svc>\Security\Security from the named SDDL
        if let Some(sddl) = sd
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "securityDescriptor")
            .and_then(|c| c.attribute("name"))
            .and_then(|n| sd_defs.get(&n.to_ascii_lowercase()))
        {
            let bin = crate::tasks::service_sd(sddl).with_context(|| format!("security descriptor of service {name}"))?;
            out.push(RegistryKeyWrite { hive: "SYSTEM", path: format!(r"{svc_path}\Security"), values: vec![("Security".to_string(), RegData { kind: 3, data: bin })], replace: Vec::new(), service_data: false });
        }
        // service triggers: TriggerInfo\<n> in manifest order
        let triggers: Vec<_> = sd.children().filter(|c| c.is_element() && c.tag_name().name() == "serviceTrigger").collect();
        if !triggers.is_empty() {
            out.push(RegistryKeyWrite { hive: "SYSTEM", path: format!(r"{svc_path}\TriggerInfo"), values: Vec::new(), replace: Vec::new(), service_data: false });
        }
        for (i, t) in triggers.iter().enumerate() {
            let Some(values) = service_trigger(*t) else { continue };
            out.push(RegistryKeyWrite { hive: "SYSTEM", path: format!(r"{svc_path}\TriggerInfo\{i}"), values, replace: Vec::new(), service_data: false });
        }
    }
    Ok(out)
}

/// One `<serviceTrigger action type subtype><triggerData type value/></serviceTrigger>` as the
/// service control manager stores it: Action (start 1, stop 2), Type (SERVICE_TRIGGER_TYPE), GUID
/// (subtype: well-known name or GUID literal), DataN/DataTypeN (binary 1, string/multistring 2 as
/// UTF-16 strings, level 3, keyword any 4 / all 5 as little-endian u64).
fn service_trigger(t: roxmltree::Node) -> Option<Vec<(String, lean11_hive::RegData)>> {
    use lean11_hive::RegData;
    let action = match t.attribute("action")?.to_ascii_lowercase().as_str() {
        "start" => 1,
        "stop" => 2,
        _ => return None,
    };
    let ty = match t.attribute("type")?.to_ascii_lowercase().as_str() {
        "deviceinterfacearrival" => 1,
        "ipaddressavailability" => 2,
        "domainavailability" => 3,
        "firewallportevent" => 4,
        "grouppolicychange" => 5,
        "networkendpointevent" => 6,
        "wnfstateevent" | "customsystemstatechange" => 7,
        "custom" => 20,
        "aggregate" => 30,
        _ => return None,
    };
    let sub = t.attribute("subtype")?;
    let guid = match sub.to_ascii_uppercase().as_str() {
        "RPC_INTERFACE_EVENT" => "bc90d167-9470-4139-a9ba-be0bbbf5b74d",
        "NAMED_PIPE_EVENT" => "1f81d131-3fac-4537-9e0c-7e7b0c2f4b55",
        "WNF_STATE_CHANGE" => "2d7a2816-0c5e-45fc-9ce7-570e5ecde9c9",
        "FIREWALL_PORT_OPEN" => "b7569e07-8421-4ee0-ad10-86915afdad09",
        "FIREWALL_PORT_CLOSE" => "a144ed38-8e12-4de4-9d96-e64740b1a524",
        "MACHINE_POLICY_PRESENT" => "659fcae6-5bdb-4da9-b1ff-ca2a178d46e0",
        "USER_POLICY_PRESENT" => "54fb46c8-f089-464c-b1fd-59d1b62c3b50",
        "DOMAIN_JOIN" => "1ce20aba-9851-4421-9430-1ddeb766e809",
        "DOMAIN_LEAVE" => "ddaf516e-58c2-4866-9574-c3b615d42ea1",
        "FIRST_IP_ADDRESS_ARRIVAL" => "4f27f2de-14e2-430b-a549-7cd48cbc8245",
        "LAST_IP_ADDRESS_REMOVAL" => "cc4ba62a-162e-4648-847a-b6bdf993e335",
        _ => sub.trim_matches(|c| c == '{' || c == '}'),
    };
    let g = guid_le(guid)?;
    let mut values = vec![
        ("Action".to_string(), RegData::dword(action)),
        ("GUID".to_string(), RegData { kind: 3, data: g.to_vec() }),
        ("Type".to_string(), RegData::dword(ty)),
    ];
    let utf16z = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() };
    for (j, d) in t.children().filter(|c| c.is_element() && c.tag_name().name() == "triggerData").enumerate() {
        let v = d.attribute("value").unwrap_or("");
        let num = || -> u64 {
            let x = v.trim();
            match x.strip_prefix("0x").or_else(|| x.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16).unwrap_or(0),
                None => x.parse().unwrap_or(0),
            }
        };
        let (dt, data) = match d.attribute("type").unwrap_or("").to_ascii_lowercase().as_str() {
            "binary" => {
                let h: String = v.chars().filter(|c| c.is_ascii_hexdigit()).collect();
                (1, (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()).collect())
            }
            "string" => (2, utf16z(v)),
            "multistring" => {
                let mut b: Vec<u8> = v.split(';').flat_map(utf16z).collect();
                b.extend([0, 0]);
                (2, b)
            }
            "level" => (3, vec![num() as u8]),
            "kwany" => (4, num().to_le_bytes().to_vec()),
            "kwall" => (5, num().to_le_bytes().to_vec()),
            _ => continue,
        };
        values.push((format!("Data{j}"), RegData { kind: 3, data }));
        values.push((format!("DataType{j}"), RegData::dword(dt)));
    }
    Some(values)
}

/// Manifest registry key name -> (hive, path) as CSI projects it (CurrentControlSet placeholder,
/// HKCR = SOFTWARE\Classes, WOW64 redirection of Classes\CLSID & co. and of unshared SOFTWARE keys).
pub fn map_registry_key(name: &str, wow64: bool) -> Option<(&'static str, String)> {
    let strip_ci = |s: &str, p: &str| -> Option<String> { s.get(..p.len()).filter(|h| h.eq_ignore_ascii_case(p)).map(|_| s[p.len()..].to_string()) };
    let name = name.trim_end_matches('\\');
    let name = &{
        // short root names
        let l = name.to_ascii_lowercase();
        if l.starts_with("hklm\\") { format!("HKEY_LOCAL_MACHINE{}", &name[4..]) } else if l.starts_with("hkcr\\") { format!("HKEY_CLASSES_ROOT{}", &name[4..]) } else { name.to_string() }
    };
    let (hive, path) = if name.eq_ignore_ascii_case(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet") {
            ("SYSTEM", "{CurrentControlSet}".to_string())
        } else if let Some(r) = strip_ci(name, r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\") {
            ("SYSTEM", format!(r"{{CurrentControlSet}}\{r}"))
        } else if let Some(r) = strip_ci(name, r"HKEY_LOCAL_MACHINE\SYSTEM\") {
            ("SYSTEM", r)
        } else if let Some(r) = strip_ci(name, r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\").or_else(|| strip_ci(name, r"HKEY_CLASSES_ROOT\")) {
            let first = r.split('\\').next().unwrap_or("").to_ascii_lowercase();
            let red = wow64 && ["clsid", "directshow", "interface", "media type", "mediafoundation"].contains(&first.as_str());
            ("SOFTWARE", if red { format!(r"Classes\WOW6432Node\{r}") } else { format!(r"Classes\{r}") })
        } else {
            let r = strip_ci(name, r"HKEY_LOCAL_MACHINE\SOFTWARE\")?;
            let l = r.to_ascii_lowercase();
            let shared = WOW64_SHARED.iter().any(|s| {
                let s = s.to_ascii_lowercase();
                l == s || l.starts_with(&format!("{s}\\"))
            });
            ("SOFTWARE", if wow64 && !shared { format!(r"WOW6432Node\{r}") } else { r })
        };
    Some((hive, path))
}

/// SvcHost category members of a manifest: (group, service, position first) from
/// `<categoryMembership><id typeName="SvcHost"/><categoryInstance subcategory="<group>">
/// <serviceGroup position="first|last" serviceName="<service>"/>`.
pub fn svchost_groups(xml: &str) -> Result<Vec<(String, String, bool)>> {
    if !xml.contains("serviceGroup") {
        return Ok(Vec::new());
    }
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let mut out = Vec::new();
    for cm in doc.descendants().filter(|d| d.tag_name().name() == "categoryMembership") {
        let svchost = cm.children().any(|c| c.tag_name().name() == "id" && c.attribute("typeName").is_some_and(|t| t.eq_ignore_ascii_case("SvcHost")));
        if !svchost {
            continue;
        }
        for ci in cm.children().filter(|c| c.tag_name().name() == "categoryInstance") {
            let Some(group) = ci.attribute("subcategory") else { continue };
            for sg in ci.children().filter(|c| c.tag_name().name() == "serviceGroup") {
                if let Some(svc) = sg.attribute("serviceName") {
                    out.push((group.to_string(), svc.to_string(), sg.attribute("position").is_some_and(|p| p.eq_ignore_ascii_case("first"))));
                }
            }
        }
    }
    Ok(out)
}

/// CMI settings of a manifest that live in the registry: `<configurationSchema>`
/// `<xsd:element name=… default=… wcm:handler="regkey('<key>')" wcm:legacyType=…>` (allUsers
/// scope) -> (hive, path, name, default data: string, expandable string, DWORD, QWORD and boolean
/// values; None without a default). An element of a complex type is a subkey: name "/".
pub fn manifest_settings(xml: &str) -> Result<Vec<ManifestSetting>> {
    use lean11_hive::RegData;
    if !xml.contains("regkey(") {
        return Ok(Vec::new());
    }
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let root = doc.root_element();
    let wow64 = root
        .children()
        .find(|c| c.has_tag_name("assemblyIdentity"))
        .and_then(|a| a.attribute("processorArchitecture"))
        .is_some_and(|a| a.eq_ignore_ascii_case("wow64") || a.eq_ignore_ascii_case("x86"));
    const WCM: &str = "http://schemas.microsoft.com/WMIConfig/2002/State";
    let attr = |n: roxmltree::Node, a: &str| n.attributes().find(|x| x.name() == a && x.namespace().is_none_or(|ns| ns == WCM || a == "default" || a == "name" || a == "type")).map(|x| x.value().to_string());
    let utf16z = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() };
    // the schema's own types: simpleType -> restriction base (waasmedic NPU_DEVICE_FEATURE_ID =
    // xsd:string), complexType names (gaming-configuration xbOemAppLayout: a subkey per element)
    let mut simple: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut complex: std::collections::HashSet<String> = std::collections::HashSet::new();
    for t in doc.descendants().filter(|d| d.is_element()) {
        let Some(tn) = t.attribute("name") else { continue };
        match t.tag_name().name() {
            "simpleType" => {
                if let Some(b) = t.descendants().find(|r| r.is_element() && r.tag_name().name() == "restriction").and_then(|r| r.attribute("base")) {
                    simple.insert(tn.to_ascii_lowercase(), b.to_ascii_lowercase());
                }
            }
            "complexType" => {
                complex.insert(tn.to_ascii_lowercase());
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for e in doc.descendants().filter(|d| d.is_element() && d.tag_name().name() == "element") {
        let (Some(handler), Some(name)) = (attr(e, "handler"), e.attribute("name")) else { continue };
        let Some(arg) = handler.strip_prefix("regkey('").and_then(|h| h.split('\'').next()) else { continue };
        if attr(e, "scope").is_some_and(|s| !s.eq_ignore_ascii_case("allUsers")) {
            continue;
        }
        let Some((hive, path)) = map_registry_key(arg, wow64) else { continue };
        // the registry value name is wcm:legacyName when the setting has a schema name
        let vname = attr(e, "legacyName").unwrap_or_else(|| name.to_string());
        let xt = e.attribute("type").unwrap_or("").to_ascii_lowercase();
        // (a schema-local type may carry a prefix, tns:xbOemAppLayout; built-in xsd: types keep theirs)
        let local = xt.rsplit(':').next().unwrap_or(&xt).to_string();
        let xt = simple.get(&xt).or_else(|| simple.get(&local)).cloned().unwrap_or_else(|| if complex.contains(&local) { local.clone() } else { xt });
        // (plain `default` or `wcm:default`: the power policy definitions declare their 924
        // DefaultPowerSchemeValues settings with wcm:default, DISM 24H2 writes them)
        let default_attr = attr(e, "default");
        let Some(default) = default_attr.as_deref() else {
            // (an element of a complex type is a subkey of the handler's key)
            if complex.contains(&xt) {
                // (named by wcm:legacyName when it has one: the Passpoint root certificates by thumbprint)
                // (name "/": the key itself, not a value)
                out.push((hive, format!("{path}\\{vname}"), "/".to_string(), None));
            } else {
                out.push((hive, path, vname, None));
            }
            continue;
        };
        let legacy = attr(e, "legacyType").unwrap_or_default().to_ascii_uppercase();
        let num = |d: &str| -> Option<u64> {
            let d = d.trim();
            match d.strip_prefix("0x").or_else(|| d.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16).ok(),
                None => d.parse::<i64>().ok().map(|x| x as u64),
            }
        };
        let data = match legacy.as_str() {
            "REG_SZ" => RegData { kind: 1, data: utf16z(default) },
            "REG_EXPAND_SZ" => RegData { kind: 2, data: utf16z(default) },
            "REG_DWORD" if xt.ends_with("boolean") => RegData::dword((default.eq_ignore_ascii_case("true") || default == "1") as u32),
            "REG_DWORD" => match num(default) {
                Some(n) => RegData::dword(n as u32),
                None => continue,
            },
            "REG_QWORD" => match num(default) {
                Some(n) => RegData { kind: 11, data: n.to_le_bytes().to_vec() },
                None => continue,
            },
            // (hexBinary: FailureActions of clr_optimization_v2.0.50727_32/_64, NetFx-mscorsvw)
            "REG_BINARY" | "" if xt.ends_with("hexbinary") || legacy == "REG_BINARY" => {
                let h: String = default.chars().filter(|c| !c.is_whitespace()).collect();
                if !h.len().is_multiple_of(2) || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                    continue;
                }
                let Ok(b) = (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16)).collect::<Result<Vec<u8>, _>>() else { continue };
                RegData { kind: 3, data: b }
            }
            "" if xt.ends_with("string") => RegData { kind: 1, data: utf16z(default) },
            "" if xt.ends_with("boolean") => RegData::dword((default.eq_ignore_ascii_case("true") || default == "1") as u32),
            // (xsd:integer too: InitialMachineConfig ProcessImc of initmachineconfig 26100.9818)
            "" if xt.ends_with("unsignedint") || xt.ends_with(":int") || xt.ends_with(":integer") => match num(default) {
                Some(n) => RegData::dword(n as u32),
                None => continue,
            },
            _ => continue,
        };
        out.push((hive, path, vname, Some(data)));
    }
    Ok(out)
}

/// `<mof name=…>` entries of a manifest in document order, plus the manifest's file digests
/// (lowercased file name -> DigestValue) to tell whether a MOF changed between versions.
pub fn manifest_mofs(xml: &str) -> Result<(Vec<String>, std::collections::HashMap<String, String>)> {
    if !xml.contains("<mof") {
        return Ok((Vec::new(), Default::default()));
    }
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let mofs = doc.descendants().filter(|d| d.is_element() && d.tag_name().name() == "mof").filter_map(|d| d.attribute("name").map(str::to_string)).collect();
    Ok((mofs, file_digests(&doc)))
}

fn file_digests(doc: &roxmltree::Document) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for f in doc.root_element().children().filter(|c| c.is_element() && c.tag_name().name() == "file") {
        let Some(name) = f.attribute("name") else { continue };
        if let Some(d) = f.descendants().find(|d| d.is_element() && d.tag_name().name() == "DigestValue").and_then(|d| d.text()) {
            out.insert(name.to_ascii_lowercase(), d.trim().to_string());
        }
    }
    out
}

/// A manifest MOF path as the WMI installer records it in `Autorecover MOFs`:
/// `%windir%\system32\wbem\x.mof` (environment form, lowercased; `%ProgramFiles%` keeps its case).
pub fn autorecover_mof_path(name: &str) -> String {
    let l = name.to_ascii_lowercase();
    for (var, env) in [
        ("$(runtime.wbem)", r"%windir%\system32\wbem"),
        ("$(runtime.system32)", r"%windir%\system32"),
        ("$(runtime.windows)", "%windir%"),
        ("$(runtime.programfiles)", "%ProgramFiles%"),
    ] {
        if let Some(rest) = l.strip_prefix(var) {
            return format!("{env}{rest}");
        }
    }
    l
}

/// GUID text (with or without braces) -> the 16 bytes of a GUID structure (little-endian fields).
pub fn guid_le(s: &str) -> Option<[u8; 16]> {
    let h: String = s.trim_matches(|c| c == '{' || c == '}').chars().filter(|c| *c != '-').collect();
    if h.len() != 32 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let b: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or(0)).collect();
    let mut g = [0u8; 16];
    g[..4].copy_from_slice(&[b[3], b[2], b[1], b[0]]);
    g[4..6].copy_from_slice(&[b[5], b[4]]);
    g[6..8].copy_from_slice(&[b[7], b[6]]);
    g[8..].copy_from_slice(&b[8..]);
    Some(g)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_store_hash_is_drvstores_rolling_hash() {
        // h = ((97 * 39) + 98) * 39 + 99 = 0x24fa2, written little-endian
        assert_eq!(driver_store_hash(b"abc"), "a24f020000000000");
        assert_eq!(driver_store_hash(b""), "0000000000000000");
        // wraps at 64 bits instead of overflowing
        assert_eq!(driver_store_hash(&[0xff; 64]).len(), 16);
    }
}
