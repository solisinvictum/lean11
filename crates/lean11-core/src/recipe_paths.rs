//! Paths of driver, virtio and installer inputs in saved recipes and templates (#18).
//!
//! Saving writes a path relative to the file's folder when it lies inside it, else the absolute path,
//! and binds every installer by its sha256. Loading resolves relative paths against the file's folder:
//! a path that stays inside it (also after following links) is taken as is; an absolute, UNC or drive
//! path, a `..` step or a link leading out is *external* and needs a confirmation
//! ([`ExternalPaths`]), since a recipe passed on could otherwise point the build at any driver or
//! program on this machine or the network. Installers must carry a sha256 that matches the file.

use std::fmt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::software::InstallerSpec;

/// A loaded recipe or template names paths outside its folder; listed for the confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalPaths(pub Vec<String>);

impl fmt::Display for ExternalPaths {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the file names driver or installer paths outside its folder ({}); confirm them (CLI --allow-external-paths)", self.0.join(", "))
    }
}

impl std::error::Error for ExternalPaths {}

/// The driver inputs of a recipe or template.
pub struct Inputs<'a> {
    pub drivers: &'a mut Vec<PathBuf>,
    pub virtio: &'a mut Option<String>,
    pub installers: &'a mut Vec<InstallerSpec>,
}

fn is_channel(v: &str) -> bool {
    v == "stable" || v == "latest"
}

/// Folder of the saved or loaded file (absolute).
fn base_of(file: &Path) -> Result<PathBuf> {
    let abs = std::path::absolute(file).with_context(|| file.display().to_string())?;
    Ok(abs.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("/")))
}

/// The form a path is saved in: relative when it lies inside `base`, else absolute.
fn stored(base: &Path, p: &Path, what: &str) -> Result<PathBuf> {
    let abs = std::path::absolute(p).with_context(|| p.display().to_string())?;
    let canon = std::fs::canonicalize(&abs).with_context(|| format!("{what} {} not found", p.display()))?;
    if let Ok(cb) = std::fs::canonicalize(base)
        && let Ok(rel) = canon.strip_prefix(&cb)
    {
        return Ok(if rel.as_os_str().is_empty() { PathBuf::from(".") } else { rel.to_path_buf() });
    }
    Ok(abs)
}

/// Before saving next to `file`: relative paths and installer hashes.
pub fn store(file: &Path, i: Inputs) -> Result<()> {
    let base = base_of(file)?;
    for d in i.drivers.iter_mut() {
        *d = stored(&base, d, "driver path")?;
    }
    if let Some(v) = i.virtio.as_mut()
        && !is_channel(v)
    {
        *v = stored(&base, Path::new(v.as_str()), "virtio-win ISO")?.display().to_string();
    }
    for s in i.installers.iter_mut() {
        if s.sha256.is_none() {
            s.sha256 = Some(crate::build::sha256(&s.path).with_context(|| format!("cannot read installer {}", s.path.display()))?);
        }
        s.path = stored(&base, &s.path, "installer")?;
    }
    Ok(())
}

/// Which paths outside the file's folder a load accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Allow {
    /// None: the load fails with [`ExternalPaths`] listing them, before any of them is accessed.
    No,
    /// All (CLI `--allow-external-paths`).
    All,
    /// Exactly the ones confirmed (the list of an earlier [`ExternalPaths`]); any other fails again.
    Listed(Vec<String>),
}

impl Allow {
    fn permits(&self, shown: &str) -> bool {
        match self {
            Allow::No => false,
            Allow::All => true,
            Allow::Listed(l) => l.iter().any(|x| x == shown),
        }
    }
}

/// A saved path after the first, access-free pass.
enum Step1 {
    /// Inside the folder (resolved).
    Inside(PathBuf),
    /// Outside: the form shown for the confirmation and the path to open once it is permitted.
    Outside(String, PathBuf),
}

/// First pass over one saved path: paths that are outside by their form (absolute, drive, UNC, `..`)
/// are not touched (no network or file access before the confirmation); paths inside are resolved and
/// a link leading out is reported by its target.
fn classify(base: &Path, cbase: &Path, p: &Path, what: &str) -> Result<Step1> {
    let s = p.to_str().with_context(|| format!("{what} path is not valid UTF-8"))?;
    if s.is_empty() || s.contains('\0') {
        bail!("empty or invalid {what} path");
    }
    // a Windows path (drive, UNC, backslashes) in a file read on Unix is never a local relative path
    let windows_form = cfg!(unix) && (s.contains('\\') || (s.len() >= 2 && s.as_bytes()[1] == b':' && s.as_bytes()[0].is_ascii_alphabetic()));
    if windows_form {
        bail!("{what} {s} is a Windows path; give it as a path of this machine");
    }
    let lexically_out = p.components().any(|c| matches!(c, Component::Prefix(_) | Component::RootDir | Component::ParentDir));
    let joined = if p.is_absolute() { p.to_path_buf() } else { base.join(p) };
    if lexically_out {
        return Ok(Step1::Outside(joined.display().to_string(), joined));
    }
    let canon = std::fs::canonicalize(&joined).with_context(|| format!("{what} {s} not found"))?;
    if canon.starts_with(cbase) {
        Ok(Step1::Inside(canon))
    } else {
        Ok(Step1::Outside(canon.display().to_string(), canon))
    }
}

/// After loading `file`: absolute paths for the build. Paths outside the file's folder must be
/// permitted by `allow`, else the error is [`ExternalPaths`] (returned before any of them is opened or
/// hashed). Installers must be bound by a matching sha256.
pub fn resolve(file: &Path, i: Inputs, allow: &Allow) -> Result<()> {
    let base = base_of(file)?;
    let cbase = std::fs::canonicalize(&base).with_context(|| base.display().to_string())?;
    let virtio_path = i.virtio.as_ref().filter(|v| !is_channel(v)).map(PathBuf::from);
    let mut steps = Vec::new();
    for d in i.drivers.iter() {
        steps.push(classify(&base, &cbase, d, "driver path")?);
    }
    let v_step = virtio_path.as_ref().map(|p| classify(&base, &cbase, p, "virtio-win ISO")).transpose()?;
    let mut i_steps = Vec::new();
    for s in i.installers.iter() {
        i_steps.push(classify(&base, &cbase, &s.path, "installer")?);
    }
    let mut refused: Vec<String> = steps
        .iter()
        .chain(v_step.iter())
        .chain(i_steps.iter())
        .filter_map(|s| match s {
            Step1::Outside(shown, _) if !allow.permits(shown) => Some(shown.clone()),
            _ => None,
        })
        .collect();
    if !refused.is_empty() {
        refused.sort();
        refused.dedup();
        return Err(ExternalPaths(refused).into());
    }
    let finish = |s: Step1, what: &str| -> Result<PathBuf> {
        match s {
            Step1::Inside(p) => Ok(p),
            Step1::Outside(shown, p) => std::fs::canonicalize(&p).with_context(|| format!("{what} {shown} not found")),
        }
    };
    for (d, s) in i.drivers.iter_mut().zip(steps) {
        *d = finish(s, "driver path")?;
    }
    if let Some(s) = v_step {
        let p = finish(s, "virtio-win ISO")?;
        if !p.is_file() {
            bail!("virtio-win ISO {} is not a file", p.display());
        }
        *i.virtio = Some(p.display().to_string());
    }
    for (spec, st) in i.installers.iter_mut().zip(i_steps) {
        let p = finish(st, "installer")?;
        if !p.is_file() {
            bail!("installer {} is not a file", p.display());
        }
        let got = crate::build::sha256(&p).with_context(|| format!("cannot read installer {}", p.display()))?;
        match &spec.sha256 {
            None => bail!(
                "installer {} is not bound by a sha256 in {}; after checking the file add \"sha256\": \"{got}\"",
                spec.path.display(),
                file.display()
            ),
            Some(want) if !want.eq_ignore_ascii_case(&got) => {
                bail!("installer {}: sha256 {got} does not match {want} in {}", p.display(), file.display())
            }
            Some(_) => {}
        }
        if let Some(a) = &spec.args {
            crate::software::check_args(a).with_context(|| format!("arguments of installer {}", p.display()))?;
        }
        spec.path = p;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lean11-rp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(&d).unwrap()
    }

    fn inputs<'a>(d: &'a mut Vec<PathBuf>, v: &'a mut Option<String>, i: &'a mut Vec<InstallerSpec>) -> Inputs<'a> {
        Inputs { drivers: d, virtio: v, installers: i }
    }

    #[test]
    fn inside_paths_round_trip_relative() {
        let dir = tmp("in");
        std::fs::create_dir_all(dir.join("drv/net")).unwrap();
        std::fs::write(dir.join("setup.msi"), b"msi").unwrap();
        let file = dir.join("r.json");
        let mut d = vec![dir.join("drv/net")];
        let mut v = Some("stable".to_string());
        let mut i = vec![InstallerSpec { path: dir.join("setup.msi"), args: None, sha256: None }];
        store(&file, inputs(&mut d, &mut v, &mut i)).unwrap();
        assert_eq!(d, vec![PathBuf::from("drv/net")]);
        assert_eq!(i[0].path, PathBuf::from("setup.msi"));
        assert_eq!(i[0].sha256.as_deref().map(str::len), Some(64));
        resolve(&file, inputs(&mut d, &mut v, &mut i), &Allow::No).unwrap();
        assert_eq!(d, vec![dir.join("drv/net")]);
        assert_eq!(i[0].path, dir.join("setup.msi"));
        assert_eq!(v.as_deref(), Some("stable"));
    }

    #[test]
    fn outside_paths_need_confirmation() {
        let dir = tmp("out");
        let other = tmp("out-other");
        std::fs::create_dir_all(dir.join("r")).unwrap();
        let file = dir.join("r/r.json");
        // absolute, `..` and (Unix) a link leading out
        #[allow(unused_mut)]
        let mut cases = vec![other.clone(), PathBuf::from("../")];
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&other, dir.join("r/link")).unwrap();
            cases.push(PathBuf::from("link"));
        }
        for stored in cases {
            let mut d = vec![stored.clone()];
            let e = resolve(&file, inputs(&mut d, &mut None, &mut Vec::new()), &Allow::No).unwrap_err();
            assert!(e.downcast_ref::<ExternalPaths>().is_some(), "{stored:?}: {e:#}");
            let mut d = vec![stored.clone()];
            resolve(&file, inputs(&mut d, &mut None, &mut Vec::new()), &Allow::All).unwrap();
        }
        // stored absolute when outside the folder
        let mut d = vec![other.clone()];
        store(&file, inputs(&mut d, &mut None, &mut Vec::new())).unwrap();
        assert_eq!(d, vec![other]);
    }

    #[test]
    fn confirmation_covers_only_the_listed_paths() {
        let dir = tmp("list");
        std::fs::create_dir_all(dir.join("r")).unwrap();
        std::fs::create_dir_all(dir.join("x")).unwrap();
        let file = dir.join("r/r.json");
        let mut d = vec![PathBuf::from("../x")];
        let shown = match resolve(&file, inputs(&mut d, &mut None, &mut Vec::new()), &Allow::No).unwrap_err().downcast::<ExternalPaths>() {
            Ok(x) => x.0,
            Err(e) => panic!("{e:#}"),
        };
        // the file changed after the confirmation: another external path is refused again
        let mut d = vec![PathBuf::from("../x"), dir.clone()];
        let e = resolve(&file, inputs(&mut d, &mut None, &mut Vec::new()), &Allow::Listed(shown.clone())).unwrap_err();
        assert_eq!(e.downcast_ref::<ExternalPaths>().unwrap().0, vec![dir.display().to_string()]);
        let mut d = vec![PathBuf::from("../x")];
        resolve(&file, inputs(&mut d, &mut None, &mut Vec::new()), &Allow::Listed(shown)).unwrap();
        assert_eq!(d, vec![dir.join("x")]);
    }

    #[test]
    fn external_installers_are_not_hashed_before_the_confirmation() {
        let dir = tmp("nohash");
        std::fs::create_dir_all(dir.join("r")).unwrap();
        std::fs::write(dir.join("secret"), b"s").unwrap();
        let mut i = vec![InstallerSpec { path: dir.join("secret"), args: None, sha256: None }];
        let e = resolve(&dir.join("r/r.json"), inputs(&mut Vec::new(), &mut None, &mut i), &Allow::No).unwrap_err();
        assert!(e.downcast_ref::<ExternalPaths>().is_some() && !e.to_string().contains(&crate::build::sha256(&dir.join("secret")).unwrap()));
        // a missing external path is reported as external, not probed
        let mut d = vec![PathBuf::from("/nonexistent/lean11")];
        assert!(resolve(&dir.join("r/r.json"), inputs(&mut d, &mut None, &mut Vec::new()), &Allow::No).unwrap_err().downcast_ref::<ExternalPaths>().is_some());
    }

    #[test]
    fn windows_and_missing_paths_are_refused() {
        let dir = tmp("win");
        let file = dir.join("r.json");
        for p in ["\\\\server\\share\\drv", "C:\\drivers", "C:drivers", "missing"] {
            let mut d = vec![PathBuf::from(p)];
            let e = resolve(&file, inputs(&mut d, &mut None, &mut Vec::new()), &Allow::All).unwrap_err();
            assert!(e.downcast_ref::<ExternalPaths>().is_none(), "{p}");
        }
    }

    #[test]
    fn installers_need_a_matching_hash() {
        let dir = tmp("sha");
        std::fs::write(dir.join("a.exe"), b"one").unwrap();
        let file = dir.join("t.json");
        let mut i = vec![InstallerSpec { path: "a.exe".into(), args: None, sha256: None }];
        let e = resolve(&file, inputs(&mut Vec::new(), &mut None, &mut i), &Allow::No).unwrap_err().to_string();
        assert!(e.contains("not bound") && e.contains(&crate::build::sha256(&dir.join("a.exe")).unwrap()), "{e}");
        let mut i = vec![InstallerSpec { path: "a.exe".into(), args: None, sha256: Some("00".repeat(32)) }];
        assert!(resolve(&file, inputs(&mut Vec::new(), &mut None, &mut i), &Allow::No).unwrap_err().to_string().contains("does not match"));
        let mut i = vec![InstallerSpec { path: "a.exe".into(), args: None, sha256: Some(crate::build::sha256(&dir.join("a.exe")).unwrap().to_uppercase()) }];
        resolve(&file, inputs(&mut Vec::new(), &mut None, &mut i), &Allow::No).unwrap();
    }
}
