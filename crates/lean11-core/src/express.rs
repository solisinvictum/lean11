//! Express CABs (e.g. the .NET Framework cumulative update, #13 M5): `_manifest_.cix.xml` indexes
//! every file of the package; its content is a CAB member stored RAW or as a PA30 delta, either
//! against nothing or against another file of the same package (`<Basis file="id"/>`). The package is
//! self-contained: expanding it needs no image.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use sha2::Digest;

/// How a file's content is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    Raw,
    Pa30,
}

/// One file of an express CAB.
#[derive(Debug, Clone)]
pub struct ExpressFile {
    pub id: u32,
    /// Path inside the package (backslash separated, as in the index).
    pub name: String,
    pub length: u64,
    /// FILETIME and file attributes of the index entry.
    pub time: u64,
    pub attr: u32,
    pub sha256: [u8; 32],
    pub stored: Stored,
    /// CAB member holding the content.
    pub member: String,
    /// Basis file (id) of a PA30 delta; `None` = delta against nothing.
    pub basis: Option<u32>,
}

fn el<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children().find(|c| c.is_element() && c.tag_name().name() == name)
}

fn hash32(s: &str) -> Result<[u8; 32]> {
    let v = hex::decode(s)?;
    v.try_into().map_err(|_| anyhow!("SHA-256 {s:?} has a wrong length"))
}

/// Parses `_manifest_.cix.xml` (`<Container type="CAB">`).
pub fn parse_index(xml: &str) -> Result<Vec<ExpressFile>> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')).context("express index")?;
    let root = doc.root_element();
    if root.tag_name().name() != "Container" || root.attribute("type") != Some("CAB") {
        bail!("not an express CAB index (no <Container type=\"CAB\">)");
    }
    let mut out = Vec::new();
    for f in root.descendants().filter(|n| n.is_element() && n.tag_name().name() == "File") {
        let attr = |a: &str| f.attribute(a).ok_or_else(|| anyhow!("express index: <File> without {a}"));
        let name = attr("name")?.to_string();
        let hash = el(f, "Hash").and_then(|h| h.attribute("value")).ok_or_else(|| anyhow!("{name}: no hash"))?;
        let delta = el(f, "Delta").ok_or_else(|| anyhow!("{name}: no <Delta>"))?;
        let src = el(delta, "Source").ok_or_else(|| anyhow!("{name}: no <Source>"))?;
        let stored = match src.attribute("type") {
            Some("RAW") => Stored::Raw,
            Some("PA30") => Stored::Pa30,
            t => bail!("{name}: unknown source type {t:?}"),
        };
        let basis = el(delta, "Basis").and_then(|b| b.attribute("file")).map(str::parse::<u32>).transpose()?;
        out.push(ExpressFile {
            id: attr("id")?.parse()?,
            length: attr("length")?.parse()?,
            time: f.attribute("time").map(str::parse).transpose()?.unwrap_or(0),
            attr: f.attribute("attr").map(str::parse).transpose()?.unwrap_or(0),
            sha256: hash32(hash)?,
            stored,
            member: src.attribute("name").ok_or_else(|| anyhow!("{name}: source without name"))?.to_string(),
            basis,
            name,
        });
    }
    if out.is_empty() {
        bail!("the express index lists no files");
    }
    Ok(out)
}

/// Expands an express CAB into `out` (one file per index entry, `\` -> `/`), checking every
/// SHA-256. Returns the index.
pub fn expand(cab: &lean11_cab::Package, out: &Path) -> Result<Vec<ExpressFile>> {
    // reading members one by one restarts the solid CAB folder each time: extract all once
    let members = out.with_file_name(format!(
        "{}.members",
        out.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    ));
    let _ = std::fs::remove_dir_all(&members);
    cab.extract_all(&members).context("extracting the express CAB")?;
    let r = expand_members(cab, &members, out);
    let _ = std::fs::remove_dir_all(&members);
    r
}

fn expand_members(cab: &lean11_cab::Package, members: &Path, out: &Path) -> Result<Vec<ExpressFile>> {
    let xml = std::fs::read_to_string(members.join("_manifest_.cix.xml")).context("express index")?;
    let files = parse_index(&xml)?;
    let _ = cab;
    let by_id: HashMap<u32, usize> = files.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
    for f in &files {
        if f.member.split(['\\', '/']).any(|p| p == "..") {
            bail!("{}: member name {} outside the package", f.name, f.member);
        }
        if !out.join(f.name.replace('\\', "/")).starts_with(out) || f.name.split(['\\', '/']).any(|p| p == "..") {
            bail!("{}: path outside the package", f.name);
        }
    }
    // basis chain depth of every file: the files of one depth decode in parallel once the depth
    // before is done (HL-313; the .NET update decoded ~30 s on one thread)
    let mut depth: Vec<Option<usize>> = vec![None; files.len()];
    fn depth_of(i: usize, files: &[ExpressFile], by_id: &HashMap<u32, usize>, depth: &mut [Option<usize>], hops: usize) -> Result<usize> {
        if let Some(d) = depth[i] {
            return Ok(d);
        }
        if hops > 64 {
            bail!("express basis chain too long at file {}", files[i].id);
        }
        let d = match (&files[i].stored, files[i].basis) {
            (Stored::Pa30, Some(b)) => {
                let j = *by_id.get(&b).ok_or_else(|| anyhow!("express basis file {b} is not in the index"))?;
                depth_of(j, files, by_id, depth, hops + 1)? + 1
            }
            _ => 0,
        };
        depth[i] = Some(d);
        Ok(d)
    }
    for i in 0..files.len() {
        depth_of(i, &files, &by_id, &mut depth, 0)?;
    }
    let depth: Vec<usize> = depth.into_iter().map(|d| d.unwrap_or(0)).collect();
    let needed: std::collections::HashSet<u32> = files.iter().filter_map(|f| f.basis).collect();
    // decoded contents that serve as a basis (decoded once)
    let cache: std::sync::Mutex<HashMap<u32, std::sync::Arc<Vec<u8>>>> = Default::default();
    let decode = |f: &ExpressFile| -> Result<()> {
        // extract_all writes CAB members with `/`; the index names them with `\` (KB5127690 has
        // members in folders, KB5137006 only flat ones)
        let member = std::fs::read(members.join(f.member.replace('\\', "/"))).with_context(|| format!("{}: member {}", f.name, f.member))?;
        let data = match f.stored {
            Stored::Raw => member,
            Stored::Pa30 => {
                let base = match f.basis {
                    Some(b) => cache.lock().unwrap().get(&b).cloned().ok_or_else(|| anyhow!("{}: basis {b} failed", f.name))?,
                    None => Default::default(),
                };
                msdelta::pa30::apply(&base[..], &member).map_err(|e| anyhow!("{}: PA30 {e:?}", f.name))?
            }
        };
        if data.len() as u64 != f.length || sha2::Sha256::digest(&data).as_slice() != f.sha256 {
            bail!("{}: content does not match the express index", f.name);
        }
        let dest = out.join(f.name.replace('\\', "/"));
        std::fs::create_dir_all(dest.parent().unwrap_or(out))?;
        std::fs::write(&dest, &data)?;
        if needed.contains(&f.id) {
            cache.lock().unwrap().insert(f.id, std::sync::Arc::new(data));
        }
        Ok(())
    };
    let threads = crate::prefetch::threads();
    for level in 0..=depth.iter().copied().max().unwrap_or(0) {
        let todo: Vec<usize> = (0..files.len()).filter(|&i| depth[i] == level).collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let errors: std::sync::Mutex<Vec<(usize, anyhow::Error)>> = Default::default();
        std::thread::scope(|sc| {
            for _ in 0..threads.min(todo.len()) {
                sc.spawn(lean11_wim::prio::inherit(|| {
                    loop {
                        let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&i) = todo.get(k) else { return };
                        if let Err(e) = decode(&files[i]) {
                            errors.lock().unwrap().push((i, e));
                        }
                    }
                }));
            }
        });
        // (the first failing file in index order, as the serial loop reported it)
        if let Some((_, e)) = errors.into_inner().unwrap().into_iter().min_by_key(|(i, _)| *i) {
            return Err(e);
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    /// Expands the express CAB named by env L11_EXPRESS_CAB with the build's `expand`.
    #[test]
    #[ignore]
    fn expand_express_cab_real() {
        // L11_EXPRESS_CAB=<express CAB>: the build's own expand() over the whole package
        let Ok(p) = std::env::var("L11_EXPRESS_CAB") else { return };
        let cab = lean11_cab::Package::open(std::path::Path::new(&p)).unwrap();
        let out = std::env::temp_dir().join(format!("express-real-{}", std::process::id()));
        let files = super::expand(&cab, &out).unwrap();
        let _ = std::fs::remove_dir_all(&out);
        eprintln!("expanded {} files", files.len());
    }

    /// Decodes every entry of the express CAB named by env L11_EXPRESS_CAB and reports failures.
    #[test]
    #[ignore]
    fn expand_express_cab() {
        let Ok(p) = std::env::var("L11_EXPRESS_CAB") else { return };
        let cab = lean11_cab::Package::open(std::path::Path::new(&p)).unwrap();
        let out = std::env::temp_dir().join(format!("express-{}", std::process::id()));
        let xml = String::from_utf8(cab.read("_manifest_.cix.xml").unwrap()).unwrap();
        let files = super::parse_index(&xml).unwrap();
        let by_id: std::collections::HashMap<u32, &super::ExpressFile> = files.iter().map(|f| (f.id, f)).collect();
        let mut bad = std::collections::BTreeMap::<String, usize>::new();
        let mut ok = 0;
        // decode in dependency order with a cache; a failed basis fails its dependants
        let mut done: std::collections::HashMap<u32, Result<Vec<u8>, String>> = std::collections::HashMap::new();
        fn get(id: u32, by_id: &std::collections::HashMap<u32, &super::ExpressFile>, cab: &lean11_cab::Package, done: &mut std::collections::HashMap<u32, Result<Vec<u8>, String>>) -> Result<Vec<u8>, String> {
            if let Some(r) = done.get(&id) { return r.clone(); }
            let x = by_id[&id];
            // (L11_EXPRESS_DIR: the CAB already extracted, much faster than reading solid folders)
            let m = match std::env::var("L11_EXPRESS_DIR") {
                Ok(d) => std::fs::read(std::path::Path::new(&d).join(&x.member)).map_err(|e| e.to_string())?,
                Err(_) => cab.read(&x.member).map_err(|e| e.to_string())?,
            };
            let r = match x.stored {
                super::Stored::Raw => Ok(m),
                super::Stored::Pa30 => {
                    let base = match x.basis { Some(b) => get(b, by_id, cab, done).map_err(|_| "basis failed".to_string()), None => Ok(Vec::new()) };
                    base.and_then(|base| {
                        let t = std::time::Instant::now();
                        let r = msdelta::pa30::apply(&base, &m).map_err(|e| format!("{e:?}").split(['{', '(']).next().unwrap().trim().to_string());
                        // (L11_EXPRESS_FIXTURES: failing deltas with their basis as msdelta fixtures)
                        if r.is_err() && let Ok(fx) = std::env::var("L11_EXPRESS_FIXTURES") {
                            let d = std::path::Path::new(&fx).join(x.id.to_string());
                            let _ = std::fs::create_dir_all(&d);
                            let _ = std::fs::write(d.join("basis.bin"), &base);
                            let _ = std::fs::write(d.join("delta.bin"), &m);
                            let _ = std::fs::write(d.join("target.txt"), format!("{}\n{}\nsha256 {}\n", x.name, x.length, hex::encode(x.sha256)));
                        }
                        eprintln!("{:>7} ms {} {}", t.elapsed().as_millis(), if r.is_ok() { "ok " } else { "ERR" }, x.name);
                        r
                    })
                }
            };
            done.insert(id, r.clone());
            r
        }
        for f in &files {
            match get(f.id, &by_id, &cab, &mut done) {
                Ok(_) => ok += 1,
                Err(e) => {
                    let ext = f.name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                    let arch = f.name.split('_').next().unwrap_or("").to_string();
                    *bad.entry(format!("{e} {arch} .{ext} basis={}", f.basis.is_some())).or_default() += 1;
                }
            }
        }
        eprintln!("{ok} ok of {}; failures: {bad:#?}", files.len());
        let _ = out;
    }
}
