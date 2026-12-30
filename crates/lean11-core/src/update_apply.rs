//! Offline installation of a cumulative update (servicing stack, checkpoint, LCU) into an
//! extracted image, natively and identical to DISM: planning inputs, component payload,
//! COMPONENTS/SOFTWARE/SYSTEM/DRIVERS hives, advanced installers, FileMaps, session records.
//! Moved from the lean11 CLI (dev commands `update-payload`, `update-plan`); see
//! docs/PLAN-UPDATES.md and docs/re/*.md.
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::path::PathBuf;

use anyhow::{Context, Result};

pub fn update_payload_cmd(root: &std::path::Path, pkg: &std::path::Path, plan: &std::path::Path, out: &std::path::Path, checkpoint: Option<&std::path::Path>) -> Result<()> {
    use crate::sxs_payload::{Hydrator, ImageStore, UpdatePackage};
    let mut ph = crate::timing::Phase::new("payload: setup");
    let work = out.join(".work");
    let update = UpdatePackage::open(pkg, &work)?;
    let cp = checkpoint.map(|c| UpdatePackage::open(c, &work)).transpose()?;
    // (the checkpoint's metadata folder: InstallLocation of its packages, ...\metadata\Windows11.0-KB5043080-x64\)
    let cp_name = cp.as_ref().map(|c| c.payload_name());
    let store = ImageStore::open(root)?;
    let winpe_image = is_winpe(root);
    let mut h = Hydrator::new(&update, cp.as_ref(), &store);
    h.winpe = winpe_image;
    // the servicing stack CAB inside the MSU carries the SSU components as whole files
    let mut ssu = std::collections::HashMap::new();
    let mut ssu_manifests: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut ssu_cab: Option<lean11_cab::Package> = None;
    // (the servicing stack CAB as the MSU names it: InstallLocation of its packages)
    let mut ssu_entry: Option<String> = None;
    if let Some(e) = update.package.entries().iter().find(|e| {
        let n = e.name.to_ascii_lowercase();
        n.starts_with("ssu-") && n.ends_with(".cab")
    }) {
        let tmp = work.join("ssu.cab");
        update.package.extract(&e.name, &tmp)?;
        ssu_entry = Some(e.name.rsplit(['/', '\\']).next().unwrap_or(&e.name).to_string());
        ph.next("payload: setup: servicing stack");
        let mut cab = lean11_cab::Package::open(&tmp)?;
        // (its components, manifests and the package files are read from it one by one: HL-313)
        cab.preload()?;
        ssu = crate::sxs_payload::ssu_components(&cab)?;
        // its manifests name the files (case) like the LCU's decoded ones
        let base = crate::cbs::manifest_base(root)?;
        for e in cab.entries() {
            let n = e.name.to_ascii_lowercase();
            if let Some(stem) = n.strip_suffix(".manifest") {
                ssu_manifests.insert(format!("{stem}.manifest"), crate::cbs::decode_manifest(&base, &cab.read(&e.name)?)?);
            }
        }
        ssu_cab = Some(cab);
        ph.next("payload: setup: plan and image");
    }
    // output in image layout
    let sxs_out = out.join("Windows/WinSxS");
    let mut comps: Vec<String> = Vec::new();
    let mut projected: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut deployments: std::collections::HashSet<String> = std::collections::HashSet::new();
    let ssu_plan = plan.with_file_name("plan-ssu");
    for (dir, f) in [(plan, "deployments.txt"), (plan, "components.txt"), (ssu_plan.as_path(), "deployments.txt"), (ssu_plan.as_path(), "components.txt")] {
        // plan-ssu (next to the plan) is optional, the files of an existing plan directory are not
        if dir == ssu_plan.as_path() && !dir.exists() {
            continue;
        }
        let text = std::fs::read_to_string(dir.join(f)).with_context(|| dir.join(f).display().to_string())?;
        for line in text.lines() {
            let mut cols = line.split('\t');
            if let Some(k) = cols.next() {
                comps.push(k.to_ascii_lowercase());
                if f == "deployments.txt" {
                    deployments.insert(k.to_ascii_lowercase());
                }
                if cols.next() == Some("Installed") {
                    projected.insert(k.to_ascii_lowercase());
                }
            }
        }
    }
    comps.sort();
    comps.dedup();
    let (mut n_comp, mut n_files, mut n_rev, mut failed) = (0usize, 0usize, 0usize, 0usize);
    // decoded manifests of the update (`update-plan --decode-to`), next to the plan directory
    // (a virtual directory of decoded manifests in memory during a build: `manifest_mem`)
    let mut manifests: std::collections::HashMap<String, std::path::PathBuf> = crate::manifest_mem::list(&plan.join("../lcu-xml")).into_iter().collect();
    let (mut n_skipped, mut n_completed, mut n_proj) = (0usize, 0usize, 0usize);
    let mut unknown_dest: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut dir_cache = DirCache::new();
    // installed versions per family, to see whether the previous version is projected at all
    let mut fam_dirs: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for n in names_in(root, "Windows/WinSxS") {
        if let Some((fam, _)) = crate::sxs_payload::component_family(&n) {
            fam_dirs.entry(fam).or_default().push(n);
        }
    }
    let man_dir = lean11_wim::resolve_ci(root, "Windows/WinSxS/Manifests");
    let man_base = crate::cbs::manifest_base(root)?;
    // components the plan installs from the image's own store (staged ones an enable session turns
    // on: NetFx3's mscorlib 10.0.27000.370 of the CU, the de-DE satellites): their manifests are only
    // in WinSxS\Manifests, decoded next to the update's so every writer (GAC, registry, WMI, perf
    // counters) sees them as new components
    // (enable sessions only: an LCU's image manifests are installed components it keeps as they are)
    if plan.join(ENABLED_FEATURES).is_file()
        && let Ok(t) = std::fs::read_to_string(plan.join("image-manifests.txt"))
        && let Some(md) = man_dir.as_ref()
    {
        let img_xml = plan.join("../img-xml");
        let mut n_img = 0usize;
        for c in t.lines().map(str::trim).filter(|c| !c.is_empty()) {
            let key = format!("{}.manifest", c.to_ascii_lowercase());
            if manifests.contains_key(&key) {
                continue;
            }
            let Some(src) = lean11_wim::resolve_ci(md, &format!("{c}.manifest")) else { continue };
            let Ok(x) = std::fs::read(&src).map_err(anyhow::Error::from).and_then(|raw| crate::cbs::decode_manifest(&man_base, &raw)) else {
                log::warn!("image manifest {c} not decodable");
                continue;
            };
            std::fs::create_dir_all(&img_xml)?;
            let dst = img_xml.join(&key);
            std::fs::write(&dst, x)?;
            manifests.insert(key, dst);
            n_img += 1;
        }
        log::info!("image manifests decoded: {n_img}");
    }
    let manifests = manifests;
    let mut n_unprojected = 0usize;
    let mut proj_deleted: Vec<String> = Vec::new();
    // installed components whose GAC folder the projection removes (the GAC installer uninstalls
    // them: NGen uninstall, change notification and Fusion reference go, 24H2 PowerShell 1.0)
    let mut gac_gone: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut backup_comps: Vec<String> = Vec::new();
    // f! values of the new component keys (COMPONENTS hive), from the written files
    // a session that turns optional features on (DISM /Enable-Feature, write_plan_enable)
    let enable_session = plan.join(ENABLED_FEATURES).is_file();
    let comp_set: std::collections::HashSet<String> = comps.iter().map(|c| c.to_ascii_lowercase()).collect();
    let base_co = lean11_wim::resolve_ci(root, "Windows/System32/config/COMPONENTS").map(|p| lean11_hive::Hive::open(&p, false)).transpose()?;
    // components of the image an installed deployment dropped: in no installed deployment, but named
    // by an older version of a deployment family that is installed (25H2 UUP 26200.6584: ctl3d32
    // 26100.1 only in deployment00120 1742, the installed 6584 lacks it)
    let base_dropped: std::collections::HashSet<String> = match &base_co {
        Some(co) => dropped_components(co)?,
        None => Default::default(),
    };
    // components of the image's installed deployments (an enable session's staged ones are not)
    let base_installed: std::collections::HashSet<String> = match (&base_co, enable_session) {
        (Some(co), true) => installed_components(co)?.into_keys().map(|k| k.to_ascii_lowercase()).collect(),
        _ => Default::default(),
    };
    let mut comp_files: std::collections::HashMap<String, Vec<(String, u32)>> = std::collections::HashMap::new();
    let mut decompressed: Vec<String> = Vec::new();
    // components that really are projected (not just planned as installed)
    // every file of the installed component `comp` that is stored DCS01-compressed (f! flag 0x20)
    let decompress_component = |bco: &lean11_hive::Hive, comp: &str, out: &mut Vec<String>| -> Result<()> {
        let op = format!("DerivedData\\Components\\{comp}");
        let Some(node) = bco.key(&op)? else { return Ok(()) };
        let Some(dir) = lean11_wim::resolve_ci(root, &format!("Windows/WinSxS/{comp}")) else { return Ok(()) };
        let dir_name = dir.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
        let files: Vec<String> = std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        for (n, d) in bco.values(node) {
            if let (Some(f), Some(v)) = (n.get(..2).filter(|p| p.eq_ignore_ascii_case("f!")).map(|_| &n[2..]), d.as_dword())
                && v & 0x20 != 0
            {
                // (the f! key is the file name's key form; find the real file)
                // (store keys are lower case, like the other decompressed entries)
                for real in files.iter().filter(|r| crate::sxs_payload::f_key(r).eq_ignore_ascii_case(f)) {
                    out.push(format!("{dir_name}/{real}").to_ascii_lowercase());
                }
            }
        }
        Ok(())
    };
    let mut really: std::collections::HashSet<String> = std::collections::HashSet::new();
    // staged components an enable session installs without projecting them
    let mut staged_installed: Vec<String> = Vec::new();
    // installed components that stay unprojected like their previous version (their GAC entry too)
    let mut unprojected: std::collections::HashSet<String> = std::collections::HashSet::new();
    // projected components for the FileMaps: (component, manifest, predecessor's manifest)
    let mut fm_changes: Vec<(String, String, Option<String>)> = Vec::new();
    let mut fm_dir_only: std::collections::HashSet<String> = std::collections::HashSet::new();
    // (components without payload: "." candidates only)
    let mut fm_no_payload: std::collections::HashSet<String> = std::collections::HashSet::new();
    let comps_by_fam: std::cell::OnceCell<std::collections::HashMap<String, Vec<String>>> = std::cell::OnceCell::new();
    // provenance of every written file (component, file, source, linked, reverse) for analysis
    let mut prov = String::new();
    // projected files that are hard links to their WinSxS payload file in the image (DISM):
    // image path <TAB> WinSxS path
    let mut links_tsv = String::new();
    // installed files link_to found equal to a payload file: (image path, length, modification
    // time, the payload file's overlay path), all lower case; they let merge_overlay skip reading
    // pairs (KNOWN.tsv, HL-313)
    let verified_img: std::cell::RefCell<Vec<(String, u64, u128, String)>> = Default::default();
    let backup_have = names_in(root, "Windows/WinSxS/Backup");
    // families with backups, by identity (shortened key names of different components collide)
    let backup_comps_base: std::collections::HashSet<String> = backup_have
        .iter()
        .filter_map(|n| match n.strip_suffix(".manifest") {
            Some(m) => Some(m.to_string()),
            None => backup_component_end(n).map(|e| n[..e].to_string()),
        })
        .collect();
    let id_family = |xml: &str| -> Option<(String, String, String)> {
        let id = crate::sxs_payload::manifest_identity(xml).ok()?;
        Some((id.name.to_ascii_lowercase(), id.arch.to_ascii_lowercase(), id.lang.to_ascii_lowercase()))
    };
    let backup_ids: std::collections::HashSet<(String, String, String)> = backup_comps_base
        .iter()
        .filter_map(|c| {
            let raw = std::fs::read(man_dir.as_ref()?.join(format!("{c}.manifest"))).ok()?;
            id_family(&crate::cbs::decode_manifest(&man_base, &raw).ok()?)
        })
        .collect();
    let mut projected_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
    // a combined session (checkpoint staged with the cumulative update): components the update
    // installs at the checkpoint's version come from the checkpoint's payload; of the checkpoint's
    // staged components only the newest planned version of a family whose installed version is not
    // projected gets its payload staged (DISM 24H2: 20 of 43, gpuvirtualizationumed 26100.1150 yes,
    // attest-client 26100.1150 no), the others get their manifests only
    let combined = plan.join(CHECKPOINT_STAGED).is_file();
    let mut cp_staged: std::collections::HashSet<String> = std::collections::HashSet::new();
    if combined {
        let mut newest: std::collections::HashMap<String, (u32, u32, u32, u32)> = std::collections::HashMap::new();
        for c in &comps {
            if let Some((fam, _)) = crate::sxs_payload::component_family(c) {
                let v = crate::sxs_payload::version_key(c);
                let e = newest.entry(fam).or_insert(v);
                if v > *e {
                    *e = v;
                }
            }
        }
        for c in &comps {
            if projected.contains(c) || h.has_payload(c) || !h.has_checkpoint_payload(c) || h.installed(c) {
                continue;
            }
            let Some((fam, _)) = crate::sxs_payload::component_family(c) else { continue };
            if newest.get(&fam).is_some_and(|v| *v > crate::sxs_payload::version_key(c)) {
                continue;
            }
            let Some(olds) = fam_dirs.get(&fam) else { continue };
            // (an installed version with a projected file)
            let base_projected = olds.iter().any(|old| {
                let Some(raw) = man_dir.as_ref().and_then(|d| std::fs::read(d.join(format!("{old}.manifest"))).ok()) else { return false };
                let Ok(oxml) = crate::cbs::decode_manifest(&man_base, &raw) else { return false };
                crate::sxs_payload::manifest_projection(&oxml)
                    .is_ok_and(|(m, _)| m.values().any(|d| image_path(&mut dir_cache, root, d, true).is_some()))
            });
            if !base_projected {
                cp_staged.insert(c.clone());
            }
        }
    }
    let from_cp = |c: &str| {
        combined && !h.has_payload(c) && h.has_checkpoint_payload(c) && (projected.contains(c) || cp_staged.contains(c))
    };
    // an installed component neither update carries payload for: its files come from the installed
    // versions (DISM: wcfcorecomp.resources de-de 26100.8457 from 26100.1, powershell.dsc 26100.1150;
    // also without a combined session, 25H2 26200.6584 + 10075)
    let from_installed = |c: &str| {
        !h.has_payload(c)
            && !h.has_checkpoint_payload(c)
            && projected.contains(c)
            && crate::sxs_payload::component_family(c).is_some_and(|(f, _)| fam_dirs.contains_key(&f))
    };
    ph.next("payload: component loop");
    // (HL-313: where the loop's time goes)
    let (mut t_hydrate, mut t_complete) = (std::time::Duration::ZERO, std::time::Duration::ZERO);
    let (mut t_project, mut t_write) = (std::time::Duration::ZERO, std::time::Duration::ZERO);
    // (inside write: file system writes, link_to/modified_in_image comparisons, store reads)
    let (t_fs, t_cmp, t_store) = (std::cell::Cell::new(std::time::Duration::ZERO), std::cell::Cell::new(std::time::Duration::ZERO), std::cell::Cell::new(std::time::Duration::ZERO));
    let timed = |t: &std::cell::Cell<std::time::Duration>, t0: std::time::Instant| t.set(t.get() + t0.elapsed());
    // the payload files are written in the background (HL-313: 50 s of the LCU loop)
    // (LEAN11_WRITERS overrides the writer threads, for measurements)
    let bg = crate::prefetch::BgWriter::new_recording(std::env::var("LEAN11_WRITERS").ok().and_then(|v| v.parse().ok()).filter(|&n: &usize| n > 0).unwrap_or(4));
    // (the writer creates the payload files' folders, which block for long while it writes; the
    // loop notes them here, so its folder checks see the tree as if they existed already)
    // (lower case: the image's paths are case-insensitive, the loop looks them up in lower case)
    let made_dirs: std::cell::RefCell<std::collections::HashSet<String>> = Default::default();
    let t_dirs = std::cell::Cell::new(std::time::Duration::ZERO);
    let mkdir = |d: &std::path::Path| -> Result<()> {
        let t0 = std::time::Instant::now();
        let mut made = made_dirs.borrow_mut();
        for a in d.ancestors().take_while(|a| a.starts_with(out) && *a != out) {
            if !made.insert(a.to_string_lossy().to_ascii_lowercase()) {
                break;
            }
        }
        timed(&t_dirs, t0);
        Ok(())
    };
    // the components the loop hydrates from the update or the checkpoint (Some(from the checkpoint)):
    // hydrated ahead on worker threads, taken over in order (HL-313); an enable session decides per
    // installed component with the image (staged_new) in the loop, so those with payload are hydrated
    // ahead on speculation (a prefetch is free of side effects until adopted; NetFx3: 117 s serial)
    let prefetch_plan: Vec<Option<bool>> = comps
        .iter()
        .map(|c| {
            if h.installed(c) && !(enable_session && h.has_payload(c)) {
                None
            } else if h.has_payload(c) {
                Some(false)
            } else if from_cp(c) {
                Some(true)
            } else {
                None
            }
        })
        .collect();
    // components with much payload start early (the window alone brought the largest ones in too late)
    let heavy: Vec<usize> = (0..comps.len())
        .filter(|&i| prefetch_plan[i].is_some_and(|cp| h.payload_bytes(&comps[i], cp) >= crate::sxs_payload::SPLIT_BYTES))
        .collect();
    let prefetch = crate::prefetch::Ordered::new(comps.len(), crate::prefetch::window(), crate::prefetch::budget()).with_early(heavy, 8 * crate::prefetch::window());
    // newest projected version per family and version line (major.minor), for superseded_here: it was
    // a scan of every projected component for every file (HL-313)
    let version_line = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
    let mut newest_projected: std::collections::HashMap<(String, String), (u32, u32, u32, u32)> = std::collections::HashMap::new();
    for p in &projected {
        if let Some((f, v)) = crate::sxs_payload::component_family(p) {
            let k = crate::sxs_payload::version_key(p);
            let e = newest_projected.entry((f, version_line(&v))).or_insert(k);
            if k > *e {
                *e = k;
            }
        }
    }
    std::thread::scope(|sc| -> Result<()> {
    if prefetch_plan.iter().any(Option::is_some) {
        for _ in 0..crate::prefetch::threads() {
            sc.spawn(lean11_wim::prio::inherit(|| {
                prefetch.work(|i| prefetch_plan[i].map(|cp| h.prefetch(&comps[i], cp)), |p| p.as_ref().map_or(0, |p| p.bytes()))
            }));
        }
    }
    let _stop = crate::prefetch::StopOnDrop(&prefetch);
    for (ci, c) in comps.iter().enumerate() {
        if std::env::var("LEAN11_TRACE_COMP").is_ok_and(|t| c.contains(&t)) {
            log::info!("trace {c}: payload={} cp={} from_cp={} from_installed={} projected={} installed={}", h.has_payload(c), h.has_checkpoint_payload(c), from_cp(c), from_installed(c), projected.contains(c), h.installed(c));
        }
        if !h.has_payload(c) && !ssu.contains_key(c) && !from_cp(c) && !from_installed(c) {
            // a component without payload of a backed-up family still gets its backup manifest
            if projected.contains(c)
                && !h.installed(c)
                && let Some(xml) = manifests.get(&format!("{c}.manifest")).and_then(|p| crate::manifest_mem::read_to_string(p).ok())
                && id_family(&xml).is_some_and(|f| backup_ids.contains(&f))
            {
                backup_comps.push(c.clone());
            }
            // a projected component without files still declares its directories: "." records
            // (NETFX4CLIENTCoreComp 10.0.15928.129 of KB5137006 owns Framework64\v4.0.30319\Config;
            // an express update has no payload folder for it)
            if projected.contains(c)
                && !h.installed(c)
                && let Some(xml) = manifests.get(&format!("{c}.manifest")).and_then(|p| crate::manifest_mem::read_to_string(p).ok())
                && xml.contains("<directory")
            {
                // (by the image's components: a component without files has no WinSxS folder)
                let comps_by_fam = comps_by_fam.get_or_init(|| {
                    let mut m: std::collections::HashMap<String, Vec<String>> = Default::default();
                    for k in crate::cbs::component_owners(root).into_keys() {
                        if let Some((f, _)) = crate::sxs_payload::component_family(&k) {
                            m.entry(f).or_default().push(k);
                        }
                    }
                    m
                });
                let prev = crate::sxs_payload::component_family(c).and_then(|(fam, ver)| {
                    let line = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
                    // (a component the image already has is not new: taskscheduler-service 1882 of the LCU)
                    if comps_by_fam.get(&fam)?.iter().any(|d| d.eq_ignore_ascii_case(c)) {
                        return None;
                    }
                    // (same identity name: abbreviated keys collide)
                    let want = crate::sxs_payload::manifest_identity(&xml).ok()?.name;
                    let named = |d: &&String| {
                        crate::cbs::manifest_text(root, d).ok().and_then(|x| crate::sxs_payload::manifest_identity(&x).ok()).is_some_and(|i| i.name.eq_ignore_ascii_case(&want))
                    };
                    let others: Vec<&String> = comps_by_fam.get(&fam)?.iter().filter(|d| !d.eq_ignore_ascii_case(c)).filter(named).collect();
                    let same: Vec<&String> = others.iter().copied().filter(|d| crate::sxs_payload::component_family(d).is_some_and(|(_, v)| line(&v) == line(&ver))).collect();
                    let pool = if same.is_empty() { others } else { same };
                    let old = pool.into_iter().max_by_key(|d| (crate::sxs_payload::version_key(d), d.to_ascii_lowercase()))?;
                    // (an older version than the installed one changes nothing: the LCU's
                    // taskscheduler-service 10.0.26100.1882)
                    if crate::sxs_payload::version_key(old) >= crate::sxs_payload::version_key(c) {
                        return None;
                    }
                    let raw = std::fs::read(man_dir.as_ref()?.join(format!("{old}.manifest"))).ok()?;
                    crate::cbs::decode_manifest(&man_base, &raw).ok()
                });
                // (a new version of an installed family: IIS components of features the image lacks
                // declare inetpub folders DISM does not create; a new family creates the directories
                // it owns: iis-inetpubfolder 26100.3775 \inetpub, universalorchestrator 26100.6725
                // ProgramData\USOPrivate\Providers, 24H2 DISM)
                let new_family = crate::sxs_payload::component_family(c).is_none_or(|(fam, _)| !comps_by_fam.contains_key(&fam));
                if prev.is_none() && new_family {
                    // (only below a folder the image has or the component itself creates:
                    // httpcompressionstatic's inetpub\temp\IIS Temporary Compressed Files is not)
                    let mut made: Vec<String> = Vec::new();
                    let mut owned = if enable_session { session_created_directories(&xml) } else { owned_directories(&xml) };
                    // (parents before their children)
                    owned.sort_by_key(|d| d.trim_matches('/').matches('/').count());
                    for d in owned {
                        let d = d.trim_matches('/').to_string();
                        let parent = d.rsplit_once('/').map(|x| x.0.to_ascii_lowercase()).unwrap_or_default();
                        let parent_ok = parent.is_empty() || made.contains(&parent) || image_path(&mut dir_cache, root, &parent, true).is_some();
                        if parent_ok && let Some(p) = image_path(&mut dir_cache, root, &d, false) {
                            std::fs::create_dir_all(out.join(&p))?;
                            made.push(d.to_ascii_lowercase());
                        }
                    }
                    fm_changes.push((c.clone(), xml.clone(), None));
                    fm_dir_only.insert(c.clone());
                    fm_no_payload.insert(c.clone());
                }
                if let Some(old_xml) = prev {
                    // directories the new version declares and the previous one did not are created
                    // (winre-reagentconfig 26100.8521: System32\Recovery\Settings)
                    // (only when the previous version's directories exist: httpcompressionstatic
                    // 26100.7920 of the IIS feature the image lacks creates no inetpub\temp)
                    let old_dirs = crate::sxs_payload::manifest_directories(&old_xml);
                    let had: std::collections::HashSet<String> = old_dirs.iter().map(|d| d.to_ascii_lowercase()).collect();
                    let old_present = !old_dirs.is_empty() && old_dirs.iter().any(|d| image_path(&mut dir_cache, root, d, true).is_some());
                    for d in crate::sxs_payload::manifest_directories(&xml) {
                        if old_present
                            && !had.contains(&d.to_ascii_lowercase())
                            && let Some(p) = image_path(&mut dir_cache, root, &d, false)
                        {
                            std::fs::create_dir_all(out.join(p))?;
                        }
                    }
                    fm_changes.push((c.clone(), xml, Some(old_xml)));
                    fm_dir_only.insert(c.clone());
                    fm_no_payload.insert(c.clone());
                }
            }
            // (an enable session installs a staged component without files: it creates the
            // directories it owns and names their "." records; NetFx3 WCFCoreComp 26100.1:
            // Inf\MSDTC Bridge 3.0.0.0\0000, Framework64\v3.0\Windows Communication Foundation)
            // (the image has it, so it is neither a new family nor a new version above)
            if enable_session
                && projected.contains(c)
                && !fm_dir_only.contains(c)
                && !base_installed.contains(&c.to_ascii_lowercase())
                && let Some(xml) = manifests.get(&format!("{}.manifest", c.to_ascii_lowercase())).and_then(|p| crate::manifest_mem::read_to_string(p).ok())
                && xml.contains("<directory")
            {
                let mut made: Vec<String> = Vec::new();
                let mut owned = session_created_directories(&xml);
                owned.sort_by_key(|d| d.trim_matches('/').matches('/').count());
                for d in owned {
                    let d = d.trim_matches('/').to_string();
                    let parent = d.rsplit_once('/').map(|x| x.0.to_ascii_lowercase()).unwrap_or_default();
                    let parent_ok = parent.is_empty() || made.contains(&parent) || image_path(&mut dir_cache, root, &parent, true).is_some() || out.join(&parent).is_dir() || made_dirs.borrow().contains(&out.join(&parent).to_string_lossy().to_ascii_lowercase());
                    if parent_ok && let Some(p) = image_path(&mut dir_cache, root, &d, false) {
                        std::fs::create_dir_all(out.join(&p))?;
                        made.push(d.to_ascii_lowercase());
                    }
                }
                fm_changes.push((c.clone(), xml, None));
                fm_dir_only.insert(c.clone());
                fm_no_payload.insert(c.clone());
            }
            continue;
        }
        // (an enable session projects a component the image has only staged: none of its files is
        // in the image yet; NetFx3 aspnet_wp.exe 10.0.27000.397 of the .NET rollup KB5126052)
        // (not when a newer version of its family and version line is installed with it: the staged
        // WCF 26100.1 stays compressed under the .NET rollup's 27000.396, only the winner is projected)
        let superseded_here = || {
            crate::sxs_payload::component_family(c).is_some_and(|(fam, ver)| {
                newest_projected.get(&(fam, version_line(&ver))).is_some_and(|v| *v > crate::sxs_payload::version_key(c))
            })
        };
        let staged_new = enable_session
            && h.installed(c)
            && projected.contains(c)
            && !superseded_here()
            && man_dir
                .as_ref()
                .and_then(|d| std::fs::read(d.join(format!("{c}.manifest"))).ok())
                .and_then(|raw| crate::cbs::decode_manifest(&man_base, &raw).ok())
                .and_then(|x| crate::sxs_payload::manifest_projection(&x).ok())
                .is_some_and(|(m, _)| !m.is_empty() && m.values().all(|d| image_path(&mut dir_cache, root, d, true).is_none()));
        if std::env::var("LEAN11_TRACE_COMP").is_ok_and(|t| c.contains(&t)) {
            let m = man_dir.as_ref().and_then(|d| std::fs::read(d.join(format!("{c}.manifest"))).ok()).and_then(|raw| crate::cbs::decode_manifest(&man_base, &raw).ok());
            let pj = m.as_ref().and_then(|x| crate::sxs_payload::manifest_projection(x).ok()).map(|(m, _)| m.values().map(|d| format!("{d}={:?}", image_path(&mut dir_cache, root, d, true))).collect::<Vec<_>>());
            log::info!("trace {c}: enable={enable_session} staged_new={staged_new} manifest={} proj={pj:?}", m.is_some());
        }
        if h.installed(c) && !staged_new {
            n_skipped += 1;
            // (an enable session installs a component the image has only staged: DISM stores its
            // compressed files plain, also when nothing is projected; NetFx3 msil *.resources de-DE
            // 26100.1, presentationframework 27000.397)
            if enable_session && !base_installed.contains(&c.to_ascii_lowercase()) && !superseded_here() {
                staged_installed.push(c.to_string());
            }
            // its projection stays: nothing it projects may be removed with other components
            if projected.contains(c)
                && let Some(raw) = man_dir.as_ref().and_then(|d| std::fs::read(d.join(format!("{c}.manifest"))).ok())
                && let Ok(xml) = crate::cbs::decode_manifest(&man_base, &raw)
                && let Ok((map, _)) = crate::sxs_payload::manifest_projection(&xml)
            {
                projected_paths.extend(map.values().map(|d| d.to_ascii_lowercase()));
            }
            continue;
        }
        let before = h.decompressed.lock().unwrap().len();
        let t0 = std::time::Instant::now();
        let ahead = if prefetch_plan[ci].is_some() { prefetch.take(ci).flatten() } else { None };
        let res = if let Some(p) = ahead {
            h.adopt(p)
        } else if h.has_payload(c) {
            h.component(c)
        } else if from_cp(c) {
            h.checkpoint_component(c)
        } else if !ssu.contains_key(c) && from_installed(c) {
            Ok(Vec::new())
        } else {
            h.ssu_files(c, ssu.remove(c).unwrap_or_default())
        };
        t_hydrate += t0.elapsed();
        // a compressed installed base is stored plain only for an installed (projected) component
        let pending_decomp: Vec<String> = h.decompressed.lock().unwrap().drain(before..).collect();
        // (only bases of the component's own family: abbreviated folder names collide, and not a
        // version an installed deployment dropped)
        let pending_decomp: Vec<String> = if pending_decomp.is_empty() {
            pending_decomp
        } else {
            let new_name = manifests.get(&format!("{c}.manifest")).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).and_then(|x| identity_name(&x));
            pending_decomp
                .into_iter()
                .filter(|p| {
                    let dir = p.split('/').next().unwrap_or("").to_ascii_lowercase();
                    if base_dropped.contains(&dir) {
                        return false;
                    }
                    // (an enable session leaves a base the image has only staged compressed: NetFx3's
                    // WCF 26100.1 under the .NET rollup's 27000.396, wcfcorecomp.resources de-DE 26100.1
                    // under 26100.8457)
                    if enable_session && !base_installed.contains(&dir) {
                        return false;
                    }
                    let old_name = man_dir
                        .as_ref()
                        .and_then(|d| std::fs::read(d.join(format!("{dir}.manifest"))).ok())
                        .and_then(|raw| crate::cbs::decode_manifest(&man_base, &raw).ok())
                        .and_then(|x| identity_name(&x));
                    !matches!((&new_name, &old_name), (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b))
                })
                .collect()
        };
        let t1 = std::time::Instant::now();
        let res = res.and_then(|mut files| {
            let key = format!("{c}.manifest");
            let xml = match manifests.get(&key) {
                Some(path) => Some(crate::manifest_mem::read_to_string(path)?),
                None => ssu_manifests.get(&key).cloned(),
            };
            // (an enable session's component the image has staged: its manifest is the image's)
            let xml = xml.or_else(|| {
                enable_session
                    .then(|| std::fs::read(man_dir.as_ref()?.join(&key)).ok())
                    .flatten()
                    .and_then(|raw| crate::cbs::decode_manifest(&man_base, &raw).ok())
            });
            let mut proj = std::collections::HashMap::new();
            // the previous version that projected this component's files (its folder and projection)
            let mut prev_proj: Option<(String, std::collections::HashMap<String, String>)> = None;
            let mut inf_names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
            // files with a writeableType (systemData ...) are projected as copies, not hard links
            let copied = xml.as_deref().map(writeable_files).unwrap_or_default();
            let own_name = xml.as_deref().and_then(identity_name);
            // (only the ones the previous version of the family did not declare: DISM does not
            // recreate CSC or prefetch, which the captured image lacks, but adds ProgramData\Whesvc)
            let mut declared_dirs = xml.as_deref().map(crate::sxs_payload::manifest_directories).unwrap_or_default();
            if !declared_dirs.is_empty()
                && let Some((fam, _)) = crate::sxs_payload::component_family(c)
                && let Some(dirs) = fam_dirs.get(&fam)
            {
                let mut olds: Vec<&String> = dirs.iter().filter(|d| !d.eq_ignore_ascii_case(c)).collect();
                olds.sort_by_key(|d| std::cmp::Reverse(crate::sxs_payload::version_key(d)));
                // (a component the image already has gets none: SystemMaintenanceService 9278 and prefetch)
                if olds.len() < dirs.len() {
                    declared_dirs.clear();
                }
                let prev = olds.iter().find_map(|old| {
                    let raw = std::fs::read(man_dir.as_ref()?.join(format!("{old}.manifest"))).ok()?;
                    crate::cbs::decode_manifest(&man_base, &raw).ok()
                });
                if let Some(prev) = prev {
                    let had: std::collections::HashSet<String> = crate::sxs_payload::manifest_directories(&prev).iter().map(|d| d.to_ascii_lowercase()).collect();
                    declared_dirs.retain(|d| !had.contains(&d.to_ascii_lowercase()));
                }
            }
            // backed up (WinSxS\Backup): the manifest's categoryMembership BootRecovery decides (DISM
            // 24H2: all 967 installed components with it, new families too, e.g. mptf-usermodeclient
            // 26100.9818; none without it, also not in families that have backups)
            let boot_critical = xml.as_deref().is_some_and(|x| x.contains("typeName=\"BootRecovery\""));
            if let Some(xml) = xml {
                let t0 = std::time::Instant::now();
                n_completed += h.complete_from_manifest(c, &xml, &mut files)?;
                t_complete += t0.elapsed();
                if projected.contains(c) {
                    let (mut map, unknown) = crate::sxs_payload::manifest_projection(&xml)?;
                    // a driver package component projects files outside the driver store only
                    // where the image already has them (BthHfEnum.sys yes, BthHfAud.sys never)
                    // (the component's own identity; dependencies may name driver assemblies)
                    let own_id = xml.find("<assemblyIdentity").and_then(|i| xml[i..].find('>').map(|j| &xml[i..i + j])).unwrap_or("");
                    if own_id.contains("\"dualModeDriver\"") {
                        map.retain(|_, d| d.to_ascii_lowercase().contains("/driverstore/") || image_path(&mut dir_cache, root, d, true).is_some());
                        // a driver manifest without destinations (24H2/25H2 dual_tsprint.inf 26100.9278) is
                        // still staged into the driver store by DISM: its files go to
                        // FileRepository\\<inf>_<arch>_<hash>\\<file path>, the previous folder goes
                        // (the package INF is the one the component is named after: amd64_dual_<inf>_…)
                        let own_inf = c.split_once("_dual_").and_then(|x| x.1.split_once("_31bf3856ad364e35_")).map(|x| x.0.to_string());
                        let pkg_inf = |f: &&crate::sxs_payload::PayloadFile| own_inf.as_deref().is_some_and(|i| f.name.eq_ignore_ascii_case(i));
                        if map.is_empty()
                            && let Some(inf) = files.iter().find(pkg_inf)
                            && let Some(arch) = match c.split('_').next() {
                                Some("amd64") => Some("amd64"),
                                Some("x86") => Some("x86"),
                                Some("arm64") => Some("arm64"),
                                _ => None,
                            }
                        {
                            let dir = format!(
                                "Windows/System32/DriverStore/FileRepository/{}_{arch}_{}",
                                inf.name.to_ascii_lowercase(),
                                crate::sxs_payload::driver_store_hash(&inf.data)
                            );
                            for f in &files {
                                let rel = f.name.replace('\\', "/");
                                map.insert(rel.to_ascii_lowercase(), format!("{dir}/{rel}"));
                            }
                        }
                        // the store folder is named after the INF the package places: its suffix is
                        // the driver store hash of that INF (DISM 24H2: genericusbfn.inf_amd64_71c8…
                        // where the manifest names …_48da…)
                        // (the package folder is the path segment right after FileRepository: files may sit
                        // in subfolders, amd64\\tsprint.dll)
                        // (the smallest store folder name: a fixed choice should a projection name several)
                        if let Some(ns) = map.values().filter_map(|d| store_folder(d)).min()
                            && let Some((parent, leaf)) = ns.rsplit_once('/')
                            && let Some((stem, old_hash)) = leaf.rsplit_once('_')
                            && let Some(inf_name) = stem.rsplit_once('_').map(|x| x.0)
                            && let Some(inf) = files.iter().find(|f| f.name.eq_ignore_ascii_case(inf_name))
                        {
                            let hash = crate::sxs_payload::driver_store_hash(&inf.data);
                            if !hash.eq_ignore_ascii_case(old_hash) {
                                let (from, to) = (format!("{}/", ns.to_ascii_lowercase()), format!("{parent}/{stem}_{hash}/"));
                                for d in map.values_mut() {
                                    if d.to_ascii_lowercase().starts_with(&from) {
                                        *d = format!("{to}{}", &d[from.len()..]);
                                    }
                                }
                            }
                        }
                        // a store folder of the image (same INF, any hash) that already holds every
                        // file of the new version byte for byte stays the package's folder (26H2:
                        // mdmnokia.inf 26100.9711 = .9457, DISM keeps mdmnokia.inf_amd64_54b8… although
                        // the manifest names …_38bd…)
                        let store_new = map.values().filter_map(|d| store_folder(d)).min();
                        if let Some(ns) = store_new
                            && image_path(&mut dir_cache, root, &ns, true).is_none()
                            && let Some((parent, leaf)) = ns.rsplit_once('/')
                            && let Some((stem, _)) = leaf.to_ascii_lowercase().rsplit_once('_').map(|(a, b)| (a.to_string(), b.to_string()))
                            && let Some(real_parent) = image_path(&mut dir_cache, root, parent, true)
                        {
                            let mut cands: Vec<String> = std::fs::read_dir(root.join(&real_parent))
                                .into_iter()
                                .flatten()
                                .flatten()
                                .map(|e| e.file_name().to_string_lossy().into_owned())
                                .filter(|n| n.to_ascii_lowercase().rsplit_once('_').is_some_and(|(s, h)| s == stem && h.len() == 16))
                                .collect();
                            cands.sort();
                            let same = cands.into_iter()
                                .find(|n| {
                                    let dir = root.join(&real_parent).join(n);
                                    !files.is_empty()
                                        && files.iter().all(|f| {
                                            let rel = f.name.replace('\\', "/");
                                            lean11_wim::resolve_ci(&dir, &rel).and_then(|p| std::fs::read(p).ok()).is_some_and(|d| d == f.data)
                                        })
                                });
                            if let Some(keep) = same {
                                let (from, to) = (format!("{}/", ns.to_ascii_lowercase()), format!("{real_parent}/{keep}/"));
                                for d in map.values_mut() {
                                    if d.to_ascii_lowercase().starts_with(&from) {
                                        *d = format!("{to}{}", &d[from.len()..]);
                                    }
                                }
                            }
                        }
                    }
                    for u in unknown {
                        *unknown_dest.entry(u).or_insert(0usize) += 1;
                    }
                    // an installed component whose previous version has none of its files projected
                    // (e.g. IIS parts of an installed package) stays unprojected
                    // projection of the newest installed previous version
                    let old_pick = (|| -> Option<(std::collections::HashMap<String, String>, String, String)> {
                        let (fam, ver) = crate::sxs_payload::component_family(c)?;
                        let mut olds = fam_dirs.get(&fam)?.clone();
                        // (an enable session installs components the image has only staged: such a
                        // component is not its own predecessor; NetFx3 + .NET rollup x86 System.Data
                        // 10.0.27000.322, staged by KB5126052, installed with NetFx2-OC-Package)
                        if enable_session {
                            olds.retain(|d| !d.eq_ignore_ascii_case(c));
                        }
                        // CBS keeps winners per major.minor (SideBySide\Winners\<family>\4.0 and \10.0):
                        // the previous version is one of the same version line when there is one
                        // (mscorlib 4.0.15928.130 follows 4.0.15920.121, not the CLR 2 line 10.0.27000.370)
                        let line = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
                        let same_line: Vec<String> = olds
                            .iter()
                            .filter(|d| crate::sxs_payload::component_family(d).is_some_and(|(_, v)| line(&v) == line(&ver)))
                            .cloned()
                            .collect();
                        // (CSI keys a family by the identity without version but with versionScope: a
                        // nonSxS component and a side-by-side assembly of the same name are two families;
                        // a side-by-side assembly of another version line is none either, both lines stay
                        // projected: NetFx3 System.Data.OracleClient 10.0.26100.1 (SxS, v2.0.50727) and
                        // AddInProcess32 10.0.26100.1 (nonSxS, v3.5) next to their 4.0.15920.100 in v4.0.30319)
                        let non_sxs_of = |x: &str| {
                            let head = x.find("<assemblyIdentity").map(|i| &x[i..i + x[i..].find('>').unwrap_or(0)]).unwrap_or("");
                            head.to_ascii_lowercase().contains("versionscope=\"nonsxs\"")
                        };
                        let non_sxs = non_sxs_of(&xml);
                        if !same_line.is_empty() {
                            olds = same_line;
                        } else if !non_sxs {
                            return None;
                        }
                        olds.sort_by_key(|d| std::cmp::Reverse(crate::sxs_payload::version_key(d)));
                        // abbreviated folder names collide (b..iagnostic.resources = Bluetooth- and
                        // MemoryDiagnostic.Resources): the previous version has the same identity name
                        let id_name = |x: &str| -> Option<String> {
                            let i = x.find("<assemblyIdentity")?;
                            let tag = &x[i..i + x[i..].find('>')?];
                            let n = tag.find(" name=\"")? + 7;
                            Some(tag[n..n + tag[n..].find('"')?].to_ascii_lowercase())
                        };
                        let want = id_name(&xml);
                        olds.iter().find_map(|old| {
                            let raw = std::fs::read(man_dir.as_ref()?.join(format!("{old}.manifest"))).ok()?;
                            let oxml = crate::cbs::decode_manifest(&man_base, &raw).ok()?;
                            if (want.is_some() && id_name(&oxml) != want) || non_sxs_of(&oxml) != non_sxs {
                                return None;
                            }
                            crate::sxs_payload::manifest_projection(&oxml).ok().map(|m| (m.0, oxml, old.to_ascii_lowercase()))
                        })
                    })();
                    let old_xml_pick = old_pick.as_ref().map(|x| x.1.clone());
                    // (not for a previous version an installed deployment dropped: 25H2 UUP 26200.6584
                    // has ctl3d32 26100.1 only in deployment00120 1742, 6584 dropped it, 10075 brings
                    // it back and DISM projects SysWOW64\ctl3d32.dll; sfc repaired it on VM upd25a.
                    // IIS parts stay: their deployments are not installed at all)
                    let old_installed = old_pick.as_ref().is_none_or(|x| !base_dropped.contains(&x.2));
                    prev_proj = old_pick.as_ref().filter(|x| !base_dropped.contains(&x.2)).map(|x| (x.2.clone(), x.0.clone()));
                    let old_map = old_pick.map(|x| x.0).unwrap_or_default();
                    // (a driver store folder counts by its INF and architecture: the image's folder may
                    // carry another hash than its manifest names, UUP dump 24H2 genericusbfn.inf_amd64_b406…
                    // for the manifest's …_d18911e4…)
                    let old_existing: Vec<String> = old_map
                        .values()
                        .filter_map(|d| {
                            image_path(&mut dir_cache, root, d, true).or_else(|| {
                                let l = d.to_ascii_lowercase();
                                let i = l.find("/driverstore/filerepository/")? + "/driverstore/filerepository/".len();
                                let folder = l[i..].split('/').next()?;
                                let rest = &d[i + folder.len()..];
                                let (stem, _) = folder.rsplit_once('_')?;
                                let parent = &d[..i - 1];
                                let real_parent = image_path(&mut dir_cache, root, parent, true)?;
                                // (every folder of that INF in name order; the first that holds the file)
                                let mut reals: Vec<String> = std::fs::read_dir(root.join(&real_parent))
                                    .ok()?
                                    .flatten()
                                    .map(|e| e.file_name().to_string_lossy().into_owned())
                                    .filter(|n| n.to_ascii_lowercase().rsplit_once('_').is_some_and(|(s, h)| s == stem && h.len() == 16))
                                    .collect();
                                reals.sort();
                                reals.into_iter().find_map(|real| image_path(&mut dir_cache, root, &format!("{real_parent}/{real}{rest}"), true))
                            })
                        })
                        .collect();
                    // (an enable session installs the predecessor itself: it is not projected yet but
                    // will be, so the rule of an unprojected predecessor does not hold; NetFx3 x86
                    // System.Data 10.0.27000.322 follows 10.0.26100.1 of the same session)
                    // (nor for a predecessor the image has only staged: NetFx3 wcfcorecomp.resources
                    // de-DE 26100.8457 follows the staged 26100.1, DISM projects ServiceModel.mfl)
                    let old_new = enable_session && prev_proj.as_ref().is_some_and(|x| comp_set.contains(&x.0) || !base_installed.contains(&x.0));
                    if !old_map.is_empty() && old_existing.is_empty() && old_installed && !old_new {
                        n_unprojected += 1;
                        unprojected.insert(c.clone());
                    } else {
                        // (FileMaps follow the projection: new manifest, predecessor's manifest)
                        fm_changes.push((c.clone(), xml.clone(), old_xml_pick));
                        // files the previous version projected and the new one does not: removed; a
                        // driver package's previous driver store folder goes as a whole
                        let new_dests: std::collections::HashSet<String> = map.values().map(|d| d.to_ascii_lowercase()).collect();
                        let store_of = |m: &std::collections::HashMap<String, String>| m.values().filter_map(|d| store_folder(d)).map(|d| d.to_ascii_lowercase()).min();
                        let (old_store, new_store) = (store_of(&old_map), store_of(&map));
                        // previous folders of the same driver (<inf>_<arch>_<hash>) the new folder replaces
                        // (WinPE images keep the RTM package's folder next to the newest: only the
                        // replaced version's folder goes, below)
                        if !winpe_image
                            && let Some(ns) = &new_store
                            && let Some((parent, leaf)) = ns.rsplit_once('/')
                            && let Some((stem, _)) = leaf.rsplit_once('_')
                            && let Some(real_parent) = image_path(&mut dir_cache, root, parent, true)
                        {
                            for e in std::fs::read_dir(root.join(&real_parent)).into_iter().flatten().flatten() {
                                let n = e.file_name().to_string_lossy().into_owned();
                                let l = n.to_ascii_lowercase();
                                if l != leaf && l.rsplit_once('_').is_some_and(|(st, h)| st == stem && h.len() == 16) {
                                    proj_deleted.push(format!("{real_parent}/{n}"));
                                    for e2 in std::fs::read_dir(e.path()).into_iter().flatten().flatten() {
                                        let f = e2.file_name().to_string_lossy().into_owned();
                                        if f.to_ascii_lowercase().ends_with(".inf") {
                                            inf_names.insert(f.to_ascii_lowercase(), f);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(os) = &old_store
                            && let Some(p) = image_path(&mut dir_cache, root, os, true)
                        {
                            // the new folder names its .inf like the previous package did
                            for e in std::fs::read_dir(root.join(&p)).into_iter().flatten().flatten() {
                                let n = e.file_name().to_string_lossy().into_owned();
                                if n.to_ascii_lowercase().ends_with(".inf") {
                                    inf_names.insert(n.to_ascii_lowercase(), n);
                                }
                            }
                            // (WinPE: the folder goes with its component when the superseded package is
                                // removed, prune_superseded_winpe; the RTM package's folder stays)
                            if Some(os) != new_store.as_ref() && !winpe_image {
                                proj_deleted.push(p);
                            }
                        }
                        for d in old_existing {
                            let l = d.to_ascii_lowercase();
                            if !new_dests.contains(&l) && !old_store.as_ref().is_some_and(|os| l.starts_with(&format!("{os}/"))) {
                                proj_deleted.push(d);
                            }
                        }
                        proj = map;
                    }
                }
            }
            Ok((files, proj, inf_names, boot_critical, copied, declared_dirs, own_name, prev_proj))
        });
        t_project += t1.elapsed();
        let t1 = std::time::Instant::now();
        match res {
            Ok((files, proj, inf_names, boot_critical, copied, declared_dirs, own_name, prev_proj)) => {
                if std::env::var("LEAN11_TRACE_COMP").is_ok_and(|t| c.contains(&t)) {
                    log::info!("trace {c}: files={:?} proj={proj:?}", files.iter().map(|f| (&f.name, f.data.len())).collect::<Vec<_>>());
                }
                // (only when the component really is projected)
                let really_projected = !proj.is_empty();
                if really_projected {
                    decompressed.extend(pending_decomp);
                    really.insert(c.clone());
                } else if projected.contains(c) && fm_changes.iter().any(|x| &x.0 == c && x.1.contains("<directory")) {
                    // (no files, but its declared directories: "." records)
                    fm_dir_only.insert(c.clone());
                }
                // an installed component's declared directories exist even when empty
                if really_projected || fm_dir_only.contains(c) {
                    for d in &declared_dirs {
                        if let Some(p) = image_path(&mut dir_cache, root, d, false) {
                            std::fs::create_dir_all(out.join(p))?;
                        }
                    }
                }
                // boot-critical installed components keep copies in WinSxS\Backup:
                // <component>.manifest and <component>_<file>_<low 32 bits of lblob_hash(file)>
                let backup = boot_critical && projected.contains(c);
                if backup {
                    backup_comps.push(c.clone());
                }
                n_comp += 1;
                let store_dir = proj.values().filter_map(|d| store_folder(d)).min();
                let links = crate::sxs_payload::projection_links(&proj);
                for mut f in files {
                    // (shared by every path the file is written to: no copy per write)
                    let fdata = std::sync::Arc::new(std::mem::take(&mut f.data));
                    let rel = f.name.replace('\\', "/");
                    // projection of an installed component: the file at its destination (existing
                    // directories keep their case); driver components (`_dual_`) only update files
                    // the image already has, the rest goes through the driver store
                    let driver = c.contains("_dual_");
                    let mut dests: Vec<String> = Vec::new();
                    if let Some(dest) = proj.get(&rel.to_ascii_lowercase())
                        && let Some(dest) = image_path(&mut dir_cache, root, dest, driver && !dest.to_ascii_lowercase().contains("/driverstore/"))
                    {
                        dests.push(dest);
                        // hard links of the file (`<link destination>`, e.g. SystemApps\Shared\AOT ->
                        // app folders)
                        for l in links.get(&rel.to_ascii_lowercase()).into_iter().flatten() {
                            if let Some(l) = image_path(&mut dir_cache, root, l, false) {
                                dests.push(l);
                            }
                        }
                    }
                    // a driver package keeps all its files in its driver store folder (where its .inf goes)
                    // (component-relative path, e.g. Amd64/PS5UI.DLL; the .inf named as in the previous package's folder)
                    if driver && let Some(dir) = &store_dir {
                        let name = inf_names.get(&rel.to_ascii_lowercase()).cloned().unwrap_or_else(|| rel.clone());
                        dests.retain(|x| !x.to_ascii_lowercase().starts_with(&format!("{}/", dir.to_ascii_lowercase())));
                        dests.push(format!("{dir}/{name}"));
                    }
                    // a file with a writeableType that was changed in the image since its previous
                    // version placed it stays (DISM 24H2: the Start menu desktop.ini files the
                    // shortcut installer extended keep their content, the untouched Default
                    // Accessories one gets 26100.9278's); a stored form that is not plain decides nothing
                    // (the previous version's own file, only for destinations it projected; read once)
                    let rel_l = rel.to_ascii_lowercase();
                    let previous: Option<(Vec<u8>, std::collections::HashSet<String>)> = (copied.contains(&rel_l))
                        .then(|| {
                            let (old, old_map) = prev_proj.as_ref()?;
                            let data = std::fs::read(lean11_wim::resolve_ci(root, &format!("Windows/WinSxS/{old}/{rel}"))?).ok()?;
                            let dests: std::collections::HashSet<String> = old_map
                                .iter()
                                .filter(|(k, _)| k.split('|').next() == Some(rel_l.as_str()))
                                .map(|(_, d)| d.to_ascii_lowercase())
                                .collect();
                            (!data.starts_with(b"DCS\x01")).then_some((data, dests))
                        })
                        .flatten();
                    let modified_in_image = |dest: &str| -> bool {
                        let Some((prev, dests)) = &previous else { return false };
                        if !dests.contains(&dest.to_ascii_lowercase()) {
                            return false;
                        }
                        lean11_wim::resolve_ci(root, dest).and_then(|p| std::fs::read(p).ok()).is_some_and(|cur| &cur != prev)
                    };
                    for dest in dests {
                        let t0 = std::time::Instant::now();
                        let modified = modified_in_image(&dest);
                        timed(&t_cmp, t0);
                        if modified {
                            projected_paths.insert(dest.to_ascii_lowercase());
                            continue;
                        }
                        projected_paths.insert(dest.to_ascii_lowercase());
                        if !copied.contains(&rel.to_ascii_lowercase()) {
                            links_tsv.push_str(&format!("{dest}\tWindows/WinSxS/{c}/{rel}\n"));
                        }
                        let p = out.join(dest);
                        mkdir(p.parent().unwrap())?;
                        { let t0 = std::time::Instant::now(); bg.write(p, fdata.clone())?; timed(&t_fs, t0); }
                        n_proj += 1;
                    }
                    let dest = sxs_out.join(c).join(&rel);
                    mkdir(dest.parent().unwrap())?;
                    // a hard link to an installed file keeps its stored form (e.g. DCS01-compressed);
                    // an installed (projected) component gets a new plain file instead of a link to a
                    // compressed one
                    let t0 = std::time::Instant::now();
                    let raw = f.link.as_deref().map(|l| store.read(l)).transpose()?.flatten();
                    timed(&t_store, t0);
                    let mut stored_dcs = false;
                    // the installed file the new one becomes a hard link of: the newest version of
                    // the family holding the same stored bytes (DISM: TerminalServices.sch of
                    // 10068 links to 9457's, not to the delta base .1); files with a writeableType
                    // stay separate copies
                    // (also for files with a writeableType; the stored bytes count: dssec.dat of 9818
                    // links to .1's, 9278's was still DCS-compressed; abbreviated folder names can
                    // stand for several components: s..riencehost.appxmain)
                    let link_to_inner = |bytes: &[u8], dc: &mut DirCache| -> Option<String> {
                        let (fam, _) = crate::sxs_payload::component_family(c)?;
                        let mut dirs: Vec<&String> = fam_dirs.get(&fam)?.iter().filter(|d| !d.eq_ignore_ascii_case(c)).collect();
                        dirs.sort_by_key(|d| std::cmp::Reverse(crate::sxs_payload::version_key(d)));
                        dirs.into_iter().find_map(|d| {
                            let p = image_path(dc, root, &format!("Windows/WinSxS/{d}/{rel}"), true)?;
                            // (the length first: most candidates differ in it, HL-313)
                            let mut file = std::fs::File::open(root.join(&p)).ok()?;
                            let meta = file.metadata().ok()?;
                            if meta.len() != bytes.len() as u64 {
                                return None;
                            }
                            let mut data = Vec::with_capacity(bytes.len());
                            std::io::Read::read_to_end(&mut file, &mut data).ok()?;
                            if data.as_slice() != bytes {
                                return None;
                            }
                            if c.contains("..") {
                                let raw = std::fs::read(man_dir.as_ref()?.join(format!("{d}.manifest"))).ok()?;
                                let oxml = crate::cbs::decode_manifest(&man_base, &raw).ok()?;
                                if identity_name(&oxml) != own_name {
                                    return None;
                                }
                            }
                            verified_img.borrow_mut().push((
                                known_key(&p),
                                meta.len(),
                                crate::prefetch::file_stamp(&meta),
                                known_key(&format!("Windows/WinSxS/{c}/{rel}")),
                            ));
                            Some(format!("{d}/{rel}"))
                        })
                    };
                    let link_to = |bytes: &[u8], dc: &mut DirCache| -> Option<String> {
                        let t0 = std::time::Instant::now();
                        let r = link_to_inner(bytes, dc);
                        timed(&t_cmp, t0);
                        r
                    };
                    // (a version a newer one of its line supersedes in the same session is not
                    // projected in the end: it keeps the compressed bytes, NetFx3 mscorlib 26100.1
                    // *.nlp next to the installed 27000.370, f! 0x21, CF 0x200)
                    let stays_projected = really_projected && !superseded_here();
                    match raw {
                        Some(raw) if !(stays_projected && raw.starts_with(b"DCS\x01")) => {
                            stored_dcs = raw.starts_with(b"DCS\x01");
                            // (the superseding version's compressed file is stored plain when it is
                            // projected: a copy, no link)
                            let keep_copy = stored_dcs && really_projected;
                            if !keep_copy && let Some(t) = link_to(&raw, &mut dir_cache) {
                                links_tsv.push_str(&format!("Windows/WinSxS/{c}/{rel}\tWindows/WinSxS/{t}\n"));
                                if f.reverse.is_some() {
                                    let (d, file) = t.split_once('/').unwrap();
                                    links_tsv.push_str(&format!("Windows/WinSxS/{c}/r/{rel}\tWindows/WinSxS/{d}/r/{file}\n"));
                                }
                            }
                            { let t0 = std::time::Instant::now(); bg.write(dest.clone(), raw)?; timed(&t_fs, t0); }
                        }
                        // linked to a compressed file from an installed component: CBS decompresses
                        // the installed file in place and links it
                        Some(_) => {
                            decompressed.push(f.link.clone().unwrap());
                            { let t0 = std::time::Instant::now(); bg.write(dest.clone(), fdata.clone())?; timed(&t_fs, t0); }
                            if let Some(t) = link_to(&fdata, &mut dir_cache) {
                                links_tsv.push_str(&format!("Windows/WinSxS/{c}/{rel}\tWindows/WinSxS/{t}\n"));
                            }
                        }
                        None => { let t0 = std::time::Instant::now(); bg.write(dest.clone(), fdata.clone())?; timed(&t_fs, t0); }
                    }
                    // f! flags: a linked file inherits the old entry's flags without 0x40/0x20, else
                    // 0x1 (| 0x200 for a full-file entry); | 0x100 with an r\ delta, | 0x20 when stored DCS01
                    let mut flags = match &f.link {
                        Some(l) => {
                            let (dir, file) = l.split_once('/').unwrap_or((l.as_str(), ""));
                            let old = base_co
                                .as_ref()
                                .and_then(|co| co.get(&format!("DerivedData\\Components\\{dir}"), &format!("f!{}", crate::sxs_payload::f_key(file))).ok().flatten())
                                .and_then(|d| d.as_dword())
                                .unwrap_or(1);
                            old & !0x60
                        }
                        None => 1 | if f.source == "n" || f.source == "checkpoint-n" { 0x200 } else { 0 },
                    };
                    if f.reverse.is_some() {
                        flags |= 0x100;
                    }
                    if stored_dcs {
                        flags |= 0x20;
                    }
                    comp_files.entry(c.clone()).or_default().push((crate::sxs_payload::f_key(&rel), flags));
                    n_files += 1;
                    prov.push_str(&format!("{c}\t{rel}\t{}\t{}\t{}\n", f.source, f.link.as_deref().unwrap_or(""), f.reverse.is_some() as u8));
                    if backup {
                        // (the file name in lower case without braces, hashed as written in the manifest)
                        let leaf = rel.rsplit('/').next().unwrap_or(&rel);
                        let shown: String = leaf.to_ascii_lowercase().chars().filter(|ch| !matches!(ch, '{' | '}' | '@')).collect();
                        let name = format!("{c}_{shown}_{:08x}", crate::cbs::lblob_hash(leaf) as u32);
                        let p = sxs_out.join("Backup").join(name);
                        mkdir(p.parent().unwrap())?;
                        { let t0 = std::time::Instant::now(); bg.write(p, fdata.clone())?; timed(&t_fs, t0); }
                    }
                    if let Some(r) = &f.reverse {
                        let rd = sxs_out.join(c).join("r").join(&rel);
                        mkdir(rd.parent().unwrap())?;
                        { let t0 = std::time::Instant::now(); bg.write(rd, r.clone())?; timed(&t_fs, t0); }
                        n_rev += 1;
                    }
                }
            }
            Err(e) => {
                failed += 1;
                if failed <= 10 {
                    log::warn!("{c}: {e:#}");
                }
            }
        }
        t_write += t1.elapsed();
    }
    // (every payload file is on disk before the steps after the loop read the tree)
    let t0 = std::time::Instant::now();
    let written = bg.finish_recorded()?;
    timed(&t_fs, t0);
    write_known(out, &written, &verified_img.borrow())?;
    Ok(())
    })?;
    let mut unknown: Vec<_> = unknown_dest.into_iter().collect();
    unknown.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    log::info!("{n_proj} projected files ({n_unprojected} components stay unprojected like their previous version); destinations not mapped: {unknown:?}");
    log::debug!(target: "lean11_timing", "component loop: hydrate (waiting for the prefetch) {:.1} s, complete from manifest {:.1} s, project {:.1} s, write {:.1} s (files {:.1} s, folders {:.1} s, compare {:.1} s, store {:.1} s)", t_hydrate.as_secs_f64(), t_complete.as_secs_f64(), t_project.saturating_sub(t_complete).as_secs_f64(), t_write.as_secs_f64(), t_fs.get().as_secs_f64(), t_dirs.get().as_secs_f64(), t_cmp.get().as_secs_f64(), t_store.get().as_secs_f64());
    log::debug!(target: "lean11_timing", "component loop prefetch: {}", prefetch.report(|i| comps[i].split('_').nth(1).unwrap_or(&comps[i]).to_string()));
    ph.next("payload: replaced packages");
    // components the update removes: every owner package is replaced by a new version that no longer
    // references them -> their projection goes (files no updated component projects now, driver
    // store folder)
    let mut replaced: std::collections::HashSet<String> = std::collections::HashSet::new();
    for line in std::fs::read_to_string(plan.join("packages.txt"))?.lines() {
        if let Some(old) = line.split('\t').nth(2).filter(|o| *o != "-") {
            replaced.insert(old.to_ascii_lowercase());
        }
    }
    // packages the update drops: every package that includes them is replaced or dropped, and the
    // update neither ships nor keeps them (e.g. a feature package its new parent no longer lists)
    let mut keep: std::collections::HashSet<String> = std::collections::HashSet::new();
    for f in ["packages.txt", "kept.txt"] {
        for line in read_opt(&plan.join(f))?.unwrap_or_default().lines() {
            if let Some(n) = line.split('\t').next() {
                keep.insert(pkg_key(n));
            }
        }
    }
    let mut parents_of: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    // (an unreadable package manifest leaves the parent graph incomplete: then nothing is dropped
    // transitively, a missing parent must not make a child look orphaned)
    let mut graph_complete = true;
    let packages_dir = lean11_wim::resolve_ci(root, "Windows/servicing/Packages");
    if packages_dir.is_none() {
        log::warn!("image has no servicing\\Packages; no transitive package drop");
        graph_complete = false;
    }
    // the image's package manifests (file name, text), read once on many threads for both passes
    // below (HL-313: read one after the other, twice, they waited on the disk on NTFS)
    let image_mum_texts: Vec<(String, std::io::Result<String>)> = match &packages_dir {
        Some(pk) => {
            let mut names: Vec<(String, std::path::PathBuf)> = Vec::new();
            for e in std::fs::read_dir(pk)? {
                let e = e?;
                let n = e.file_name().to_string_lossy().into_owned();
                if n.ends_with(".mum") {
                    names.push((n, e.path()));
                }
            }
            let texts = crate::prefetch::par_map_io(&names, |(_, p)| std::fs::read_to_string(p));
            names.into_iter().map(|(n, _)| n).zip(texts).collect()
        }
        None => Vec::new(),
    };
    if packages_dir.is_some() {
        for (n, text) in &image_mum_texts {
            let Some(id) = n.strip_suffix(".mum") else { continue };
            let mum = match text.as_ref().map_err(|e| anyhow::anyhow!("{e}")).and_then(|t| crate::cbs::parse_mum(t)) {
                Ok(m) => m,
                Err(err) => {
                    log::warn!("{n}: {err:#}; no transitive package drop");
                    graph_complete = false;
                    continue;
                }
            };
            for u in &mum.updates {
                for c in &u.packages {
                    let lang = if c.lang.eq_ignore_ascii_case("neutral") { "" } else { &c.lang };
                    parents_of.entry(format!("{}~{}~{}~{}", c.name, c.arch, lang, c.version).to_ascii_lowercase()).or_default().push(pkg_key(id));
                }
            }
        }
    }
    let replaced: std::collections::HashSet<String> = replaced.iter().map(|r| pkg_key(r)).collect();
    let mut gone = replaced.clone();
    // a package of the image whose detect parent the update supersedes finds no parent any more
    // (planner: "no matching parent"): CBS supersedes it as well (25H2: the de-DE part of
    // MonthlyBundles-26200-EKB-Package 4768)
    if let Some(pk) = lean11_wim::resolve_ci(root, "Windows/servicing/Packages") {
        for line in read_opt(&plan.join("skipped.txt"))?.unwrap_or_default().lines() {
            let mut f = line.split('\t');
            if let (Some(n), Some("no matching parent")) = (f.next(), f.next())
                && !keep.contains(&pkg_key(n))
                && lean11_wim::resolve_ci(&pk, &format!("{n}.mum")).is_some()
            {
                gone.insert(pkg_key(n));
            }
        }
    }
    if graph_complete {
        loop {
            let before = gone.len();
            for (child, parents) in &parents_of {
                if !gone.contains(child) && !keep.contains(child) && parents.iter().all(|p| gone.contains(p)) {
                    gone.insert(child.clone());
                }
            }
            if gone.len() == before {
                break;
            }
        }
    }
    log::info!("{} packages replaced, {} dropped", replaced.len(), gone.len() - replaced.len());
    let planned: std::collections::HashSet<&String> = comps.iter().collect();
    let mut n_removed = 0usize;
    let mut n_staged_base = 0usize;
    let mut removed_ids: Vec<(String, String)> = Vec::new();
    let planned_fams: std::collections::HashSet<String> = comps.iter().filter_map(|c| crate::sxs_payload::component_family(c).map(|f| f.0)).collect();
    // releaseType of the image's packages (lower-case key): superseded updates keep their components
    let release_type: std::collections::HashMap<String, String> = {
        let re = regex::Regex::new(r#"<package\b[^>]*\breleaseType="([^"]*)""#).unwrap();
        let mut m = std::collections::HashMap::new();
        for (n, text) in &image_mum_texts {
            let Some(id) = n.strip_suffix(".mum") else { continue };
            if let Ok(text) = text
                && let Some(c) = re.captures(text)
            {
                m.insert(pkg_key(id), c[1].to_ascii_lowercase());
            }
        }
        m
    };
    // components of superseded updates that stay installed (their compressed files are stored plain)
    let mut kept_superseded: Vec<String> = Vec::new();
    let base_owners = crate::cbs::component_owners(root);
    // planned package states (identity -> installed)
    let pkg_state: std::collections::HashMap<String, bool> = std::fs::read_to_string(plan.join("packages.txt"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            Some((pkg_key(f.next()?), f.next()? == "Installed"))
        })
        .collect();
    let owner_gone = |o: &String| gone.contains(&pkg_key(&crate::cbs::split_owner_pair(o).0));
    let projected_fams: std::collections::HashSet<String> =
        projected.iter().filter_map(|c| crate::sxs_payload::component_family(c).map(|f| f.0)).collect();
    let owner_staged = |o: &String| pkg_state.get(&pkg_key(&crate::cbs::split_owner_pair(o).0)) == Some(&false);
    // an owner package the plan does not name that is not installed in the image either (superseded
    // or staged, e.g. the checkpoint's client-features-wow64-package 26100.1742 next to the installed
    // 6584 that the update replaces) keeps nothing projected; its state comes from the SOFTWARE hive
    // (PSFX v2 updates keep their .mum in the MumX archive, not in servicing\\Packages)
    let cbs_state: std::collections::HashMap<String, u32> = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE")
        .and_then(|p| lean11_hive::Hive::open(&p, false).ok())
        .map(|sw| match sw.key(&format!("{}\\Packages", crate::cbs::CBS_KEY)) {
            Ok(Some(n)) => sw
                .children(n)
                .into_iter()
                // (only decoded states: an unknown one must not count as "not installed")
                .filter_map(|(k, node)| sw.value(node, "CurrentState").ok().flatten().and_then(|d| d.as_dword()).map(|st| (pkg_key(&k), st)))
                .collect(),
            _ => Default::default(),
        })
        .unwrap_or_default();
    // (only for a cumulative update's plan, which carries the whole servicing state: the plan of a
    // .NET update names its own packages only)
    let cumulative = pkg_state.keys().any(|k| k.starts_with("package_for_rollupfix~"));
    let owner_absent = |o: &String| {
        let k = pkg_key(&crate::cbs::split_owner_pair(o).0);
        cumulative && !pkg_state.contains_key(&k) && !gone.contains(&k) && cbs_state.get(&k).is_some_and(|st| *st != 0x70)
    };
    let owner_leaves = |o: &String| owner_gone(o) || owner_staged(o) || owner_absent(o);
    for (comp, owners) in base_owners.iter().map(|(c, o)| (c.clone(), o.clone())) {
        if std::env::var_os("LEAN11_DEBUG_OWNERS").is_some_and(|v| comp.contains(&*v.to_string_lossy())) {
            log::info!(
                "owners {comp}: planned={} installed={} {:?}",
                planned.contains(&comp),
                h.installed(&comp),
                owners.iter().map(|o| format!("{o} gone={} staged={} absent={}", owner_gone(o), owner_staged(o), owner_absent(o))).collect::<Vec<_>>()
            );
        }
        if planned.contains(&comp) || owners.is_empty() {
            continue;
        }
        // a component without a new version whose owners are all gone or only staged now loses its
        // projection (25H2 10075: the PerceptionSimulation feature package goes to Staged, its
        // wow64 service component 26100.1 leaves SysWOW64 like with DISM)
        if !owners.iter().all(owner_gone) {
            if owners.iter().all(owner_leaves) && h.installed(&comp) {
                // (a staged new version of the family does not keep it: only an installed one)
                let fam_installed = crate::sxs_payload::component_family(&comp).is_some_and(|f| projected_fams.contains(&f.0));
                if !fam_installed
                    && let Some(raw) = man_dir.as_ref().and_then(|d| std::fs::read(d.join(format!("{comp}.manifest"))).ok())
                    && let Ok(xml) = crate::cbs::decode_manifest(&man_base, &raw)
                    && let Ok((map, _)) = crate::sxs_payload::manifest_projection(&xml)
                {
                    let mut any = false;
                    for d in map.values() {
                        if let Some(p) = image_path(&mut dir_cache, root, d, true) {
                            proj_deleted.push(p);
                            any = true;
                        }
                    }
                    n_staged_base += usize::from(any);
                }
            }
            continue;
        }
        // CBS removes the components of feature packages the update drops, but a superseded update
        // (releaseType "Update", e.g. the previous .NET rollup's Package_N_for_KB…) keeps its
        // components installed when the update brings no newer version of the family: DISM deletes
        // none of their projections (KB5137006 vs the oracle, docs/re/updates.md)
        let fam_new = crate::sxs_payload::component_family(&comp).is_some_and(|f| planned_fams.contains(&f.0));
        // (WinPE images: a family without a new version keeps its projection here; whether the
        // component goes is decided when the superseded packages are removed, prune_superseded_winpe:
        // boot.wim keeps sdport.sys, mibincodec.dll and the de-DE driver resources like DISM)
        if !fam_new
            && (winpe_image || owners.iter().all(|o| release_type.get(&pkg_key(&crate::cbs::split_owner_pair(o).0)).is_some_and(|t| t == "update")))
        {
            kept_superseded.push(comp.clone());
            continue;
        }
        let Some(raw) = man_dir.as_ref().and_then(|d| std::fs::read(d.join(format!("{comp}.manifest"))).ok()) else { continue };
        let Ok(xml) = crate::cbs::decode_manifest(&man_base, &raw) else { continue };
        let Ok((map, _)) = crate::sxs_payload::manifest_projection(&xml) else { continue };
        n_removed += 1;
        // (only a family that goes for good: no new version in the update)
        let fam = crate::sxs_payload::component_family(&comp).map(|f| f.0);
        if fam.as_ref().is_some_and(|f| !planned_fams.contains(f))
            && let Ok(id) = crate::sxs_payload::manifest_identity(&xml)
        {
            removed_ids.push((comp.split('_').next().unwrap_or("").to_ascii_lowercase(), format!("{}.resources", id.name.to_ascii_lowercase())));
        }
        let store = map.values().filter_map(|d| store_folder(d)).min();
        if let Some(sd) = store.and_then(|sd| image_path(&mut dir_cache, root, &sd, true)) {
            proj_deleted.push(sd);
        }
        for d in map.values() {
            if let Some(p) = image_path(&mut dir_cache, root, d, true) {
                proj_deleted.push(p);
            }
        }
        // its GAC folder as well (PowerShell 2.0's System.Management.Automation 1.0.0.0, 24H2)
        if let Ok(Some(a)) = crate::gac::manifest_gac(&xml)
            && a.in_gac
            && let Some(p) = image_path(&mut dir_cache, root, a.gac_dir().trim_end_matches('/'), true)
        {
            proj_deleted.push(p);
            gac_gone.insert(comp.to_string());
        }
    }
    // their language resources lose their projection as well (PerceptionSimulation\de-DE)
    let mut n_res = 0usize;
    if !removed_ids.is_empty() {
        for n in names_in(root, "Windows/WinSxS/Manifests") {
            let Some(c) = n.strip_suffix(".manifest") else { continue };
            let mut parts = c.split('_');
            let (Some(arch), Some(short)) = (parts.next(), parts.next()) else { continue };
            if !short.ends_with(".resources") || planned.contains(&c.to_string()) {
                continue;
            }
            let fits = |full: &str| match short.split_once("..") {
                Some((a, b)) => full.starts_with(a) && full.ends_with(b),
                None => full == short,
            };
            if !removed_ids.iter().any(|(a, full)| a == arch && fits(full)) {
                continue;
            }
            let Some(raw) = man_dir.as_ref().and_then(|d| std::fs::read(d.join(&n)).ok()) else { continue };
            let Ok(xml) = crate::cbs::decode_manifest(&man_base, &raw) else { continue };
            let Ok(id) = crate::sxs_payload::manifest_identity(&xml) else { continue };
            if !removed_ids.iter().any(|(a, full)| a == arch && *full == id.name.to_ascii_lowercase()) {
                continue;
            }
            // (not while an owner of the resource component stays installed: 25H2 10075 drops WMIC,
            // its wow64 de-DE resources stay with the installed wmic-wow64 language package, DISM
            // keeps SysWOW64\wbem\de-DE\cli.mfl; a staged owner does not keep them,
            // PerceptionSimulation\de-DE)
            if base_owners.get(&c.to_ascii_lowercase()).or_else(|| base_owners.get(c)).is_some_and(|o| !o.iter().all(owner_leaves)) {
                continue;
            }
            let Ok((map, _)) = crate::sxs_payload::manifest_projection(&xml) else { continue };
            for d in map.values() {
                if let Some(p) = image_path(&mut dir_cache, root, d, true) {
                    proj_deleted.push(p);
                    n_res += 1;
                }
            }
        }
    }
    // installed components the plan keeps at their version but only staged, all their owners staged
    // or gone, no installed version of the family planned: CBS removes their projection (24H2
    // combined session: security-octagon-sgrmassertions and -broker.resources 26100.1, System32\Sgrm)
    let mut n_demoted = 0usize;
    {
        let proj_fams: std::collections::HashSet<String> =
            projected.iter().filter_map(|c| crate::sxs_payload::component_family(c).map(|f| f.0)).collect();
        for c in &comps {
            if projected.contains(c) || !h.installed(c) {
                continue;
            }
            let Some((fam, _)) = crate::sxs_payload::component_family(c) else { continue };
            if proj_fams.contains(&fam) {
                continue;
            }
            let Some(owners) = base_owners.get(c) else { continue };
            let staged_or_gone = |o: &String| {
                let k = pkg_key(&crate::cbs::split_owner_pair(o).0);
                gone.contains(&k) || pkg_state.get(&k) == Some(&false)
            };
            if owners.is_empty() || !owners.iter().all(staged_or_gone) {
                continue;
            }
            let Some(raw) = man_dir.as_ref().and_then(|d| std::fs::read(d.join(format!("{c}.manifest"))).ok()) else { continue };
            let Ok(xml) = crate::cbs::decode_manifest(&man_base, &raw) else { continue };
            let Ok((map, _)) = crate::sxs_payload::manifest_projection(&xml) else { continue };
            let mut any = false;
            for d in map.values() {
                if let Some(p) = image_path(&mut dir_cache, root, d, true) {
                    proj_deleted.push(p);
                    any = true;
                }
            }
            if let Ok(Some(a)) = crate::gac::manifest_gac(&xml)
                && a.in_gac
                && let Some(p) = image_path(&mut dir_cache, root, a.gac_dir().trim_end_matches('/'), true)
            {
                proj_deleted.push(p);
                gac_gone.insert(c.to_string());
                any = true;
            }
            n_demoted += usize::from(any);
        }
    }
    log::info!("{n_removed} components removed with their replaced packages ({n_res} resource files), {n_demoted} staged ones lose their projection, {n_staged_base} unchanged ones of staged packages too");
    ph.next("payload: owners");
    // a file another updated component projects now stays
    // (a folder stays when the update writes into it)
    let projected_dirs: std::collections::HashSet<String> =
        projected_paths.iter().flat_map(|p| p.match_indices('/').map(move |(i, _)| p[..i].to_string())).collect();
    proj_deleted.retain(|d| {
        let l = d.to_ascii_lowercase();
        !projected_paths.contains(&l) && !projected_dirs.contains(&l)
    });
    // backups: the manifest goes with the files; previous versions of these families lose their file
    // backups (their backup manifests stay)
    for c in &backup_comps {
        let Some((fam, _)) = crate::sxs_payload::component_family(c) else { continue };
        for n in &backup_have {
            if n.ends_with(".manifest") {
                continue;
            }
            // <component>_<file>_<hash>: the component part is everything up to its own 16-hex hash
            // (same version line: common-controls 5.82 and 6.0 live side by side)
            let line = |d: &str| {
                let v = crate::sxs_payload::version_key(d);
                (v.0, v.1)
            };
            if let Some(end) = backup_component_end(n)
                && crate::sxs_payload::component_family(&n[..end]).is_some_and(|(f, _)| f == fam)
                && line(&n[..end]) == line(c)
                && &n[..end] != c.as_str()
            {
                proj_deleted.push(format!("Windows/WinSxS/Backup/{n}"));
            }
        }
    }
    let backup_losers: std::collections::HashSet<String> = proj_deleted
        .iter()
        .filter_map(|d| d.strip_prefix("Windows/WinSxS/Backup/"))
        .filter(|n| !n.ends_with(".manifest"))
        .filter_map(|n| backup_component_end(n).map(|e| n[..e].to_string()))
        .collect();
    // a projected new version of a family whose installed version is stored compressed (CF 0x200):
    // every compressed file of the installed version is stored plain (f! loses 0x20; smartcardplugins
    // 8115 msclmd.dll, powershell.common PSDiagnostics.psm1)
    if let Some(bco) = &base_co {
        // (the previous version of each component, found in parallel: it decodes base manifests;
        // taken in the set's order: HL-313)
        let really_list: Vec<&String> = really.iter().collect();
        let olds: Vec<Option<&String>> = crate::prefetch::par_map(&really_list, |&c| {
            let (fam, ver) = crate::sxs_payload::component_family(c)?;
            // (the previous version of the same major.minor line when there is one: mscorlib 4.0
            // does not touch the CLR 2 line 10.0)
            let line = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
            let others: Vec<&String> = fam_dirs.get(&fam).into_iter().flatten().filter(|d| *d != c).collect();
            let same: Vec<&String> = others.iter().copied().filter(|d| crate::sxs_payload::component_family(d).is_some_and(|(_, v)| line(&v) == line(&ver))).collect();
            // (not a version an installed deployment dropped: DISM 25H2 keeps x86 ctl3d32 26100.1
            // compressed when 26100.7705 comes; not another family behind the same abbreviated folder
            // name: t..linetools.resources de-de 26100.1 stays compressed next to 26100.8457)
            let new_name = manifests.get(&format!("{c}.manifest")).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).and_then(|x| identity_name(&x));
            let eligible = |old: &String| -> bool {
                if base_dropped.contains(&old.to_ascii_lowercase()) {
                    return false;
                }
                // (an enable session leaves a version the image has only staged compressed: NetFx3's
                // WCF 26100.1 under the .NET rollup's 27000.396)
                if enable_session && !base_installed.contains(&old.to_ascii_lowercase()) {
                    return false;
                }
                let old_name = man_dir
                    .as_ref()
                    .and_then(|d| std::fs::read(d.join(format!("{old}.manifest"))).ok())
                    .and_then(|raw| crate::cbs::decode_manifest(&man_base, &raw).ok())
                    .and_then(|x| identity_name(&x));
                !matches!((&new_name, &old_name), (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b))
            };
            let pool = if same.is_empty() { others } else { same };
            pool.into_iter().filter(|d| eligible(d)).max_by_key(|d| crate::sxs_payload::version_key(d))
        });
        for old in olds.into_iter().flatten() {
            let op = format!("DerivedData\\Components\\{old}");
            if !bco.get(&op, "CF")?.and_then(|d| d.as_dword()).is_some_and(|v| v & 0x200 != 0) {
                continue;
            }
            decompress_component(bco, old, &mut decompressed)?;
        }
        // a superseded update's component that stays installed is touched by CBS as well: all its
        // compressed files are stored plain afterwards (80 netfx4 4.0.15920 components, KB5137006)
        for c in &staged_installed {
            decompress_component(bco, c, &mut decompressed)?;
        }
        for c in &kept_superseded {
            decompress_component(bco, c, &mut decompressed)?;
            // (its CF loses 0x200 also without a compressed file here: "<component>/" marks it)
            decompressed.push(format!("{}/", c.to_ascii_lowercase()));
        }
    }
    // installed files that served as a compressed delta base are stored plain
    decompressed.sort();
    decompressed.dedup();
    for p in decompressed.iter().filter(|p| !p.ends_with('/')) {
        if let (Some(raw), Some(real)) = (store.read(p)?, image_path(&mut dir_cache, root, &format!("Windows/WinSxS/{p}"), true)) {
            let dest = out.join(real);
            std::fs::create_dir_all(dest.parent().unwrap())?;
            std::fs::write(dest, lean11_cab::sxs::plain(&raw)?)?;
        }
    }
    ph.next("payload: owners: update metadata");
    let store_files = write_update_metadata(root, out, plan, &comps, &unprojected, &update, ssu_cab.as_ref(), proj_deleted)?;
    ph.next("payload: owners: packages");
    // deployments a package update names itself (`<update><component>` of the planned packages)
    let mut owned: std::collections::HashSet<(String, String, String, String)> = std::collections::HashSet::new();
    let meta_dir = payload_meta_dir(out);
    let meta_list = meta_listing(&meta_dir).ok();
    let meta_mums: std::collections::HashMap<String, std::path::PathBuf> = meta_list
        .as_ref()
        .map(|l| l.iter().filter(|(n, _)| n.to_ascii_lowercase().ends_with(".mum")).map(|(n, _)| (n.to_ascii_lowercase(), meta_dir.join(n))).collect())
        .unwrap_or_default();
    // the update's root package (update.mum in the metadata): Package_for_RollupFix for a cumulative
    // update, Package_for_DotNetRollup_481 for the .NET Framework update
    let root_prefix = root_package_prefix(&meta_mums);
    // (a combined session: the checkpoint's root has the same name, its .mum is in the metadata)
    let cp_pkgs: std::collections::HashSet<String> =
        read_opt(&plan.join(CHECKPOINT_PACKAGES))?.unwrap_or_default().lines().map(|l| l.trim().to_ascii_lowercase()).collect();
    let is_root = |l: &str| {
        let l = l.to_ascii_lowercase();
        root_prefix.as_deref().is_some_and(|r| l.starts_with(r)) && !cp_pkgs.contains(&l)
    };
    // the .mum files (with their .cat) this step reads, read ahead on several threads (HL-313: read
    // one after the other they waited on the disk, 219 s for install.wim on NTFS). Every one of the
    // update's when the package tree is walked below (the plan has the update's root package or a
    // staged checkpoint), else only the planned packages' (WinRE's servicing stack session plans 3
    // of the update's thousands: reading all cost 190-316 s on NTFS); one not read ahead is read
    // when asked for.
    let planned_names: Vec<String> = [plan.to_path_buf(), plan.with_file_name("plan-ssu")]
        .iter()
        .flat_map(|d| std::fs::read_to_string(d.join("packages.txt")).unwrap_or_default().lines().filter_map(|l| l.split('\t').next().map(str::to_string)).collect::<Vec<_>>())
        .filter(|n| !n.is_empty())
        .collect();
    let walk_all = plan.join(CHECKPOINT_STAGED).is_file() || planned_names.iter().any(|n| is_root(n));
    let meta_pre: std::collections::HashMap<String, (Option<String>, Option<Vec<u8>>)> = {
        let list: Vec<(&String, &std::path::PathBuf)> = if walk_all {
            meta_mums.iter().collect()
        } else {
            let want: std::collections::HashSet<String> =
                planned_names.iter().map(|n| format!("{}.mum", n.to_ascii_lowercase())).chain(["update.mum".to_string()]).collect();
            meta_mums.iter().filter(|(k, _)| want.contains(*k)).collect()
        };
        // (the .mum as the plan read them: kept in memory, HL-313)
        let sizes: Vec<(String, u64)> = meta_list.as_ref().map(|l| l.iter().filter(|(n, _)| n.to_ascii_lowercase().ends_with(".mum")).cloned().collect()).unwrap_or_default();
        let texts = crate::servicing::mum_texts(&meta_dir, &sizes);
        let cats = crate::prefetch::par_map_io(&list, |(_, p)| std::fs::read(p.with_extension("cat")).ok());
        list.into_iter()
            .zip(cats)
            .map(|((k, _), cat)| (k.clone(), (texts.get(k.as_str()).and_then(|b| std::str::from_utf8(b).ok()).map(str::to_owned), cat)))
            .collect()
    };
    let mum_text = |k: &str| match meta_pre.get(k) {
        Some(x) => x.0.clone(),
        None => meta_mums.get(k).and_then(|p| std::fs::read_to_string(p).ok()),
    };
    let mum_cat = |k: &str| match meta_pre.get(k) {
        Some(x) => x.1.clone(),
        None => meta_mums.get(k).and_then(|p| std::fs::read(p.with_extension("cat")).ok()),
    };
    for dir in [plan.to_path_buf(), plan.with_file_name("plan-ssu")] {
        for line in std::fs::read_to_string(dir.join("packages.txt")).unwrap_or_default().lines() {
            let Some(name) = line.split('\t').next() else { continue };
            // (case-insensitive; the update's root package is update.mum in the metadata)
            let mum = mum_text(&format!("{}.mum", name.to_ascii_lowercase()))
                .or_else(|| is_root(name).then(|| mum_text("update.mum")).flatten())
                .or_else(|| {
                let cab = ssu_cab.as_ref()?;
                // (only the servicing stack's root package is update.mum in the SSU CAB)
                let e = cab
                    .find(&format!("{name}.mum"))
                    .or_else(|| name.to_ascii_lowercase().starts_with("package_for_servicingstack").then(|| cab.find("update.mum")).flatten())?;
                String::from_utf8(cab.read(&e.name).ok()?).ok()
            });
            let Some(mum) = mum.and_then(|m| crate::cbs::parse_mum(&m).ok()) else { continue };
            for u in &mum.updates {
                for c in &u.components {
                    let lang = if c.lang.eq_ignore_ascii_case("neutral") { String::new() } else { c.lang.to_ascii_lowercase() };
                    owned.insert((c.name.to_ascii_lowercase(), c.version.clone(), c.arch.to_ascii_lowercase(), lang));
                }
            }
        }
    }
    // planned packages in install order (servicing stack first, then the update's package tree
    // depth-first from its root package): later owners overwrite a deployment's catalog thumbprint
    let mut owner_pkgs: Vec<OwnerPkg> = Vec::new();
    {
        let mut planned: std::collections::HashMap<String, (String, bool, bool, Option<String>)> = std::collections::HashMap::new();
        // staged packages the plan targets Superseded
        let mut superseded_new: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut order: Vec<String> = Vec::new();
        let mut lcu_root = None;
        // the state each <update> of a planned package asks for (updates.txt of the plan)
        let mut update_on: std::collections::HashMap<String, std::collections::HashMap<String, bool>> = std::collections::HashMap::new();
        for dir in [plan.with_file_name("plan-ssu"), plan.to_path_buf()] {
            for line in std::fs::read_to_string(dir.join("updates.txt")).unwrap_or_default().lines() {
                let mut f = line.split('\t');
                let (Some(id), Some(u), Some(s)) = (f.next(), f.next(), f.next()) else { continue };
                update_on.entry(pkg_key(id)).or_default().insert(u.to_ascii_lowercase(), s == "Installed");
            }
        }
        for (i, dir) in [plan.with_file_name("plan-ssu"), plan.to_path_buf()].into_iter().enumerate() {
            for line in std::fs::read_to_string(dir.join("packages.txt")).unwrap_or_default().lines() {
                let mut f = line.split('\t');
                let (Some(name), Some(state)) = (f.next(), f.next()) else { continue };
                let prev = f.next().filter(|p| *p != "-" && !p.is_empty()).map(str::to_string);
                if state != "Installed" && state != "Staged" && state != "Superseded" {
                    continue;
                }
                if state == "Superseded" {
                    superseded_new.insert(pkg_key(name));
                }
                planned.insert(pkg_key(name), (name.to_string(), state == "Installed", i == 0, prev));
                if i == 0 {
                    order.push(pkg_key(name));
                } else if is_root(name) {
                    lcu_root = Some(pkg_key(name));
                }
            }
        }
        let read_mum = |name: &str| -> Option<crate::cbs::Mum> {
            let l = name.to_ascii_lowercase();
            let text = mum_text(&format!("{l}.mum"))
                .or_else(|| is_root(&l).then(|| mum_text("update.mum")).flatten())
                .or_else(|| {
                    let cab = ssu_cab.as_ref()?;
                    // (the stack's root package is update.mum in its cab)
                    let e = cab.find(&format!("{name}.mum")).or_else(|| l.starts_with("package_for_servicingstack").then(|| cab.find("update.mum")).flatten())?;
                    String::from_utf8(cab.read(&e.name).ok()?).ok()
                })?;
            crate::cbs::parse_mum(&text).ok()
        };
        let read_cat = |name: &str| -> Option<Vec<u8>> {
            let l = name.to_ascii_lowercase();
            mum_cat(&format!("{l}.mum"))
                .or_else(|| is_root(&l).then(|| std::fs::read(payload_meta_dir(out).join("update.cat")).ok()).flatten())
                .or_else(|| {
                    let cab = ssu_cab.as_ref()?;
                    let e = cab.find(&format!("{name}.cat")).or_else(|| l.starts_with("package_for_servicingstack").then(|| cab.find("update.cat")).flatten())?;
                    cab.read(&e.name).ok()
                })
        };
        // depth-first through every package manifest of the update (planned or not); a combined
        // session's checkpoint root first, as CBS resolves it first (DISM 24H2: the staged 26100.1742
        // packages pin their deployments before the update's, Package0411 before Package0418)
        let cp_root = read_opt(&plan.join(CHECKPOINT_STAGED))?
            .and_then(|t| t.lines().next().map(|l| pkg_key(l.trim())))
            .filter(|k| planned.contains_key(k));
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut stack: Vec<String> = lcu_root.into_iter().chain(cp_root).collect();
        let mut mums: std::collections::HashMap<String, crate::cbs::Mum> = std::collections::HashMap::new();
        while let Some(k) = stack.pop() {
            if !seen.insert(k.clone()) {
                continue;
            }
            let name = planned.get(&k).map(|p| p.0.clone()).unwrap_or_else(|| k.clone());
            let Some(m) = read_mum(&name).or_else(|| {
                // not planned: its .mum under the full identity (token 31bf3856ad364e35)
                let p: Vec<&str> = k.split('~').collect();
                (p.len() == 4).then(|| read_mum(&format!("{}~31bf3856ad364e35~{}~{}~{}", p[0], p[1], p[2], p[3]))).flatten()
            }) else {
                continue;
            };
            if planned.contains_key(&k) {
                order.push(k.clone());
            }
            let children: Vec<String> = m
                .updates
                .iter()
                .flat_map(|u| u.packages.iter())
                .map(|c| {
                    let lang = if c.lang.eq_ignore_ascii_case("neutral") { "" } else { &c.lang };
                    format!("{}~{}~{}~{}", c.name, c.arch, lang, c.version).to_ascii_lowercase()
                })
                .collect();
            mums.insert(k, m);
            stack.extend(children.into_iter().rev());
        }
        let mut done: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut rest: Vec<String> = planned.keys().filter(|k| !order.contains(k)).cloned().collect();
        rest.sort();
        for k in order.into_iter().chain(rest) {
            if !done.insert(k.clone()) {
                continue;
            }
            let (identity, installed, ssu, prev) = planned[&k].clone();
            // (a package an enable session installs from the image: its manifest is the image's)
            let image_mum = || -> Option<crate::cbs::Mum> {
                if !enable_session {
                    return None;
                }
                let p = lean11_wim::resolve_ci(root, &format!("Windows/servicing/Packages/{identity}.mum"))?;
                crate::cbs::parse_mum(&String::from_utf8_lossy(&std::fs::read(p).ok()?)).ok()
            };
            let Some(mum) = mums.remove(&k).or_else(|| read_mum(&identity)).or_else(image_mum) else { continue };
            let catalog = read_cat(&identity).or_else(|| {
                lean11_wim::resolve_ci(root, &format!("Windows/servicing/Packages/{identity}.cat")).and_then(|p| std::fs::read(p).ok())
            });
            let update_on = update_on.remove(&k).unwrap_or_default();
            let checkpoint = cp_pkgs.contains(&identity.to_ascii_lowercase());
            let superseded = superseded_new.contains(&k);
            owner_pkgs.push(OwnerPkg { catalog, identity, installed, ssu, prev, mum, update_on, checkpoint, superseded });
        }
    }
    log::info!("{} owner packages", owner_pkgs.len());
    ph.next("payload: COMPONENTS hive");
    // updates of image packages the session turns on (`package.update`, lower case)
    let turned_on: std::collections::HashSet<String> = std::fs::read_to_string(plan.join(TURNED_ON))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once('\t').map(|(p, u)| format!("{}.{}", p.trim(), u.trim()).to_ascii_lowercase()))
        .collect();
    let hive_report = write_components_hive(root, out, &comps, &deployments, &comp_files, &manifests, &ssu_manifests, &h, &backup_comps, &backup_losers, &owned, &decompressed, &really, &owner_pkgs, &gone, &turned_on, enable_session.then_some(&base_installed))?;
    log::info!("COMPONENTS: {hive_report}");
    ph.next("payload: SOFTWARE hive");
    // a component uninstalled without successor loses its settings manifest (DISM 24H2: x86
    // microsoft.grouppolicy.interop 26100.1 -> (null), its amd64 sibling moves to 26100.9818)
    {
        let _sub = crate::timing::Phase::new("software: component changes");
        let (_, removed) = component_changes(root, out)?;
        let mut del = read_deleted(out)?;
        let mut listed: std::collections::HashSet<String> = del.lines().map(|l| l.trim_matches('/').to_ascii_lowercase()).collect();
        let mut n = 0usize;
        if let Some(dir) = lean11_wim::resolve_ci(root, "Windows/WinSxS/SettingsManifests") {
            let names: std::collections::HashMap<String, String> = std::fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .map(|n| (n.to_ascii_lowercase(), n))
                .collect();
            for c in &removed {
                if let Some(real) = names.get(&format!("{}.manifest", c.to_ascii_lowercase())) {
                    let p = format!("Windows/WinSxS/SettingsManifests/{real}");
                    if listed.insert(p.to_ascii_lowercase()) {
                        if !del.is_empty() && !del.ends_with('\n') {
                            del.push('\n');
                        }
                        del.push_str(&p);
                        del.push('\n');
                        n += 1;
                    }
                }
            }
        }
        if n > 0 {
            std::fs::write(out.join("DELETED.txt"), del)?;
        }
        log::info!("settings manifests of removed components: {n}");
    }
    let lcu_name = update.payload_name();
    let ssu_name = ssu_entry.clone().filter(|_| ssu_cab.is_some());
    // (an express or plain CAB update is installed by DISM itself, a PSF cumulative update by its UpdateAgent)
    // (as the MSU's unattend XML names it: <source location="%configsetroot%\Windows11.0-KB5137006-x64-NDP481.CAB"/>,
    // DISM 24H2/25H2/26H2, while the MSU stores the file as .cab)
    let express_cab = (update.is_express() || update.is_raw()).then(|| {
        // (only top-level XMLs: a CAB's component payload has its own, each read decompresses its
        // folder again, HL-313: 96 of them took ~230 s on Linux, ~1500 s on Windows for SafeOS)
        let from_xml = update.package.entries().iter().filter(|e| e.name.to_ascii_lowercase().ends_with(".xml") && !e.name.contains(['/', '\\'])).find_map(|e| {
            let text = String::from_utf8(update.package.read(&e.name).ok()?).ok()?;
            let loc = regex::Regex::new(r#"<source\s+location="([^"]+)""#).ok()?.captures(&text)?[1].to_string();
            let file = loc.rsplit(['\\', '/']).next()?.to_string();
            file.eq_ignore_ascii_case(update.payload_file()).then_some(file)
        });
        from_xml.unwrap_or_else(|| update.payload_file().to_string())
    });
    let sw_report = write_software_hive(root, out, &manifests, &ssu_manifests, &owner_pkgs, &gone, &lcu_name, cp_name.as_deref(), ssu_name.as_deref(), express_cab.as_deref(), update.is_raw(), enable_session)?;
    log::info!("SOFTWARE: {sw_report}");
    ph.next("payload: registry, settings, counters, firewall");
    // (the writers below read the same base manifests: each is decoded once)
    let old_cache: std::sync::Mutex<std::collections::HashMap<String, Option<std::sync::Arc<String>>>> = Default::default();
    let old_xml = |c: &str| -> Option<String> {
        // (keyed by the name as given: the file is read with that spelling, and on a case-sensitive
        // file system another spelling may not exist, so its None must not shadow this one)
        let key = c.to_string();
        if let Some(x) = old_cache.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            return x.as_deref().cloned();
        }
        let x = (|| {
            let raw = std::fs::read(man_dir.as_ref()?.join(format!("{c}.manifest"))).ok()?;
            crate::cbs::decode_manifest(&man_base, &raw).ok().map(std::sync::Arc::new)
        })();
        old_cache.lock().unwrap_or_else(|e| e.into_inner()).insert(key, x.clone());
        x.as_deref().cloned()
    };
    let (csi_pos, csi_names) = csi_family_positions(root, plan, &meta_mums, &manifests, &ssu_manifests, &old_xml)?;
    ph.next("payload: advanced installer queue");
    let aiq = advanced_installer_queue(root, out, &manifests, &ssu_manifests, &old_xml, &csi_pos)?;
    let n_hosts = query_installer_hosts(out, &ssu_manifests, &aiq)?;
    log::info!("versioned index: {n_hosts} advanced installer hosts queried");
    ph.next("payload: registry values");
    let (reg_report, reg_removed, reg_declared) = write_manifest_registry(root, out, &manifests, &ssu_manifests, &old_xml, &csi_pos, &aiq)?;
    log::info!("registry: {reg_report}");
    ph.next("payload: settings, counters, firewall");
    let set_report = write_setting_defaults(root, out, &manifests, &ssu_manifests, &old_xml)?;
    log::info!("settings: {set_report}");
    let trustee_report = write_trustee_capabilities(root, out, &manifests, &ssu_manifests)?;
    log::info!("virtual account capabilities: {trustee_report}");
    if write_appx_early_start(out)? {
        log::info!("EarlyStartServices: AppxSvc added");
    }
    let lodctr_report = write_legacy_counters(root, out, &manifests, &ssu_manifests, &csi_pos)?;
    log::info!("legacy performance counters: {lodctr_report}");
    let perf_report = write_perf_counters(root, out, &manifests, &ssu_manifests, &old_xml, &csi_pos, &aiq)?;
    log::info!("performance counters: {perf_report}");
    let fw_report = write_firewall_rules(root, out, &manifests, &ssu_manifests, &old_xml)?;
    log::info!("firewall rules: {fw_report}");
    let http_report = write_http_urlacls(root, out, &manifests, &ssu_manifests, &old_xml)?;
    log::info!("HTTP URL ACLs: {http_report}");
    ph.next("payload: driver database");
    // (the generic commands DISM leaves to the first boot, NetFx3: their effect, no pending.xml)
    if enable_session {
        let gc_report = crate::netfx_gc::write_generic_command_effects(root, out, &comps)?;
        log::info!("generic commands: {gc_report}");
    }
    // driver INF (lower case) -> (product, INF name as the component identity spells it):
    // `Product-onecore__dual_acpiaudiocompositor.inf` (long key names are abbreviated, the
    // manifest's identity is not)
    // (the INF name as the update's <driver inf=…> spells it: the name CBS hands the driver store,
    // which names the store file and the database after it; DISM 24H2 usbmidi2.inf for WinSxS
    // USBMidi2.inf, MptfCore.inf)
    let mum_inf: std::collections::HashMap<String, String> = owner_pkgs
        .iter()
        .flat_map(|p| p.mum.updates.iter().flat_map(|u| u.driver_infs.iter()))
        .map(|i| (i.to_ascii_lowercase(), i.clone()))
        .collect();
    let mut driver_names: std::collections::HashMap<String, (Option<String>, String)> = std::collections::HashMap::new();
    // (several versions of a driver component can be in the update, the checkpoint's 26100.1150
    // dual_mptfcore.inf and the LCU's dual_MptfCore.inf: the highest version names it)
    let mut name_ver: std::collections::HashMap<String, Vec<u64>> = std::collections::HashMap::new();
    // (in key order: equal versions resolve the same way every run)
    let mut man_keys: Vec<(&String, &std::path::PathBuf)> = manifests.iter().collect();
    man_keys.sort();
    for (k, path) in man_keys {
        let l = k.to_ascii_lowercase();
        if !(l.contains("dual_") || l.contains("__du..")) || !l.contains(".inf_") {
            continue;
        }
        let Ok(x) = crate::manifest_mem::read_to_string(path) else { continue };
        let Some(id) = csi_identity(&x) else { continue };
        let name = id.name.clone();
        let (prod, rest) = match name.find("__") {
            Some(i) if name[..i].to_ascii_lowercase().starts_with("product-") => (Some(name[8..i].to_string()), &name[i + 2..]),
            _ => (None, name.as_str()),
        };
        if let Some(inf) = rest.get(..5).filter(|p| p.eq_ignore_ascii_case("dual_")).map(|_| &rest[5..]) {
            let ver: Vec<u64> = id.version.split('.').map(|x| x.parse().unwrap_or(0)).collect();
            let key = inf.to_ascii_lowercase();
            if name_ver.get(&key).is_some_and(|v| *v > ver) {
                continue;
            }
            name_ver.insert(key.clone(), ver);
            let spelled = mum_inf.get(&key).cloned().unwrap_or_else(|| inf.to_string());
            driver_names.insert(key, (prod.map(|p| p.to_ascii_lowercase()), spelled));
        }
    }
    ph.next("payload: driver database (write)");
    let drv_report = write_driver_database(root, out, &driver_names)?;
    log::info!("driver database: {drv_report}");
    ph.next("payload: drivers, tasks, appx, wmi, mirrors");
    // driver updates in the order CBS queues them: the packages depth-first (owner_pkgs order),
    // each .mum's updates and <driver> entries in document order
    // (only the driver versions that are installed: the checkpoint's 26100.1150 driver updates the
    // LCU supersedes do not queue; DISM 24H2 reflects hidi3c between hidbthle and hidcfu, in the
    // LCU's Client-Desktop-Required-Package05111 order)
    let installed_drivers: std::collections::HashSet<(String, String)> = component_changes(root, out)?
        .0
        .iter()
        .filter_map(|c| {
            // (an abbreviated key, product-onecore__du.._avrcptransport.inf: the manifest's identity)
            if c.contains("..") {
                let x = manifests.get(&format!("{c}.manifest")).and_then(|p| crate::manifest_mem::read_to_string(p).ok())?;
                let id = csi_identity(&x)?;
                return id.name.to_ascii_lowercase().ends_with(".inf").then(|| (id.name.to_ascii_lowercase(), id.version.to_ascii_lowercase()));
            }
            let l = c.to_ascii_lowercase();
            // <arch>_<name>_<token>_<version>_<language>_<hash> (abbreviated names never match)
            let parts: Vec<&str> = l.rsplitn(5, '_').collect();
            (parts.len() == 5 && l.contains(".inf_")).then(|| {
                let name = parts[4].split_once('_').map(|x| x.1).unwrap_or(parts[4]).to_string();
                (name, parts[2].to_string())
            })
        })
        .collect();
    let has_installed = |name: &str| installed_drivers.iter().any(|(n, _)| n == name);
    let mut driver_order: Vec<String> = Vec::new();
    // (the LCU's package tree first, the checkpoint's after it: the LCU packages list the drivers
    // they keep at the checkpoint version as well, umpass 26100.1150 in Bluetooth-Package 9974, and
    // DISM queues them there: 24H2 virtdisk, disk, umpass, input, hidi3c, keyboard, wstorflt)
    for p in owner_pkgs.iter().filter(|p| !p.checkpoint).chain(owner_pkgs.iter().filter(|p| p.checkpoint)) {
        for u in &p.mum.updates {
            for d in &u.drivers {
                let dn = d.name.to_ascii_lowercase();
                if has_installed(&dn) && !installed_drivers.contains(&(dn.clone(), d.version.to_ascii_lowercase())) {
                    continue;
                }
                let inf = d.name.to_ascii_lowercase();
                let inf = inf.strip_prefix("dual_").unwrap_or(&inf).to_string();
                if !driver_order.contains(&inf) {
                    driver_order.push(inf);
                }
            }
        }
    }
    let cfg_report = write_driver_config(root, out, &driver_order, &reg_removed, &reg_declared)?;
    log::info!("driver config: {cfg_report}");
    ph.next("payload: tasks, events, gac");
    let task_report = write_tasks(root, out, &manifests, &ssu_manifests, &old_xml)?;
    log::info!("tasks: {task_report}");
    let ev_report = write_events(root, out, &manifests, &ssu_manifests, &old_xml)?;
    log::info!("events: {ev_report}");
    let gac_report = write_gac(root, out, &manifests, &ssu_manifests, &old_xml, &csi_pos, &unprojected, &gac_gone, enable_session)?;
    log::info!("gac: {gac_report}");
    ph.next("payload: appx .. time zones");
    let appx_report = write_appx_updated(root, out)?;
    log::info!("appx: {appx_report}");
    let print_report = write_print_packages(root, out)?;
    log::info!("print: {print_report}");
    let pbr_report = write_pbr_plugins(root, out, &manifests, &ssu_manifests)?;
    log::info!("pbr: {pbr_report}");
    let mig_report = write_migration_xml(root, out, &manifests, &ssu_manifests, &csi_pos)?;
    log::info!("migration.xml: {mig_report}");
    let tz_report = write_timezones(root, out)?;
    log::info!("time zones: {tz_report}");
    ph.next("payload: wmi, mirrors");
    let mof_report = write_autorecover_mofs(root, out, &manifests, &ssu_manifests, &old_xml, &aiq)?;
    log::info!("wmi: {mof_report}");
    let ie_report = write_ie_optional(root, out)?;
    log::info!("internet explorer: {ie_report}");
    let sb_report = write_secureboot_ai(root, out, &manifests, &ssu_manifests)?;
    log::info!("secure boot: {sb_report}");
    let mirror_report = write_mirror_copies(root, out)?;
    log::info!("mirrors: {mirror_report}");
    ph.next("payload: smi, sysprep, deletions");
    // (an enable session also installs components without payload: NetFx-mscorsvw's schema)
    let smi_installed: std::collections::HashSet<String> = if enable_session {
        component_changes(root, out)?.0.into_iter().map(|c| c.to_ascii_lowercase()).collect()
    } else {
        Default::default()
    };
    let smi_report = write_smi_schema(root, out, &comps, &really, &smi_installed, &manifests, &ssu_manifests)?;
    log::info!("smi: {smi_report}");
    // the servicing stack's own session (its CAB extracted next to the plan): the order its components
    // meet the advanced installers (Specialize.xml: x86 ServicingStack before amd64)
    let ssu_pos: std::collections::HashMap<u64, usize> = {
        let (dir, pl) = (plan.with_file_name("ssu"), plan.with_file_name("plan-ssu"));
        let mums: std::collections::HashMap<String, std::path::PathBuf> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().to_ascii_lowercase().ends_with(".mum"))
            .map(|e| (e.file_name().to_string_lossy().to_ascii_lowercase(), e.path()))
            .collect();
        if pl.is_dir() && !mums.is_empty() {
            csi_family_positions(root, &pl, &mums, &Default::default(), &ssu_manifests, &old_xml).map(|x| x.0).unwrap_or_else(|e| {
                log::warn!("servicing stack session order: {e:#}");
                Default::default()
            })
        } else {
            Default::default()
        }
    };
    // (old_xml is not used below: free the decoded base manifests)
    old_cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    let sysprep_report = write_sysprep_actions(root, out, &comps, &projected, &manifests, &ssu_manifests, &csi_pos, &ssu_pos)?;
    log::info!("sysprep: {sysprep_report}");
    let emptied_report = write_emptied_dirs(root, out)?;
    log::info!("deletions: {emptied_report}");
    ph.next("payload: filemaps, sessions");
    let fm_really: std::collections::HashSet<String> = really.union(&fm_dir_only).cloned().collect();
    let fm_report = write_filemaps(root, out, &fm_changes, &fm_really, &fm_no_payload, &csi_pos, &csi_names, enable_session)?;
    log::info!("filemaps: {fm_report}");
    ph.next("payload: sessions");
    let dtc_report = write_dtc_install_log(root, out)?;
    log::info!("dtc: {dtc_report}");
    let shortcut_report = write_shortcut_names(root, out, &comps, &really, &manifests)?;
    log::info!("shortcuts: {shortcut_report}");
    let ses_report = if update.is_express() && ssu_cab.is_none() {
        write_sessions_express(root, out, &meta_mums, &owner_pkgs)?
    } else {
        write_sessions(root, out, plan, &meta_mums, &owner_pkgs, ssu_cab.as_ref())?
    };
    log::info!("sessions: {ses_report}");
    ph.next("payload: file and key security");
    // (the provenance first: the file security plan reads it)
    std::fs::write(out.join("PROVENANCE.tsv"), &prov)?;
    // (optional: without a plan the new entries inherit from their folders)
    match crate::filesec::write_security_plan(root, out, &comps, &really, &manifests) {
        Ok(r) => log::info!("file security: {r}"),
        Err(e) => {
            let _ = std::fs::remove_file(out.join("SECURITY.tsv"));
            log::warn!("file security plan not written: {e:#}");
        }
    }
    // registry key security like DISM (crate::regsd): manifest SDDLs, inheritance, constants
    {
        let mut with_keys: Vec<(String, String)> = Vec::new();
        let mut previous: Vec<(String, String)> = Vec::new();
        // (read and decoded in parallel, taken in order: HL-313)
        type Keyed = Result<Option<((String, String), Option<(String, String)>)>>;
        let keyed: Vec<Keyed> = crate::prefetch::par_map(&comps, |c| -> Keyed {
            let key = format!("{c}.manifest");
            let (name, xml) = match manifests.get(&key.to_ascii_lowercase()) {
                Some(p) => (p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(key.clone()), crate::manifest_mem::read_to_string(p)?),
                None => match ssu_manifests.get(&key) {
                    Some(x) => (key.clone(), x.clone()),
                    None => return Ok(None),
                },
            };
            if !xml.contains("<registryKey") {
                return Ok(None);
            }
            let mut prev = None;
            // the previous version's manifest (its SDDLs decide whether an existing key changes)
            if xml.contains("securityDescriptorDefinition")
                && let Some((fam, _)) = crate::sxs_payload::component_family(c)
                && let Some(dirs) = fam_dirs.get(&fam)
            {
                let mut olds: Vec<&String> = dirs.iter().filter(|d| !d.eq_ignore_ascii_case(c)).collect();
                olds.sort_by_key(|d| std::cmp::Reverse(crate::sxs_payload::version_key(d)));
                if let Some(old) = olds.first()
                    && let Some(raw) = man_dir.as_ref().and_then(|d| std::fs::read(d.join(format!("{old}.manifest"))).ok())
                    && let Ok(oxml) = crate::cbs::decode_manifest(&man_base, &raw)
                {
                    prev = Some((name.clone(), oxml));
                }
            }
            Ok(Some(((name, xml), prev)))
        });
        for k in keyed {
            if let Some((wk, prev)) = k? {
                previous.extend(prev);
                with_keys.push(wk);
            }
        }
        // (the three hives are independent: in parallel, reported in this order, HL-313)
        // (committed only up to the first failing hive, as the serial loop did)
        let one = |h: &str| -> Result<Option<(lean11_hive::Hive, String)>> {
            let dst = out.join("Windows/System32/config").join(h);
            let Some(src) = lean11_wim::resolve_ci(root, &format!("Windows/System32/config/{h}")) else { return Ok(None) };
            if !dst.is_file() {
                return Ok(None);
            }
            let base = lean11_hive::Hive::open(&src, false)?;
            let mut hive = lean11_hive::Hive::open(&dst, true)?;
            let st = crate::regsd::apply_key_security(h, &base, &mut hive, &with_keys, &previous).with_context(|| format!("key security of {h}"))?;
            Ok(Some((hive, format!("{h} {}", st.set))))
        };
        let mut done = Vec::new();
        let mut failed = None;
        for r in crate::prefetch::par_map(&["SOFTWARE", "SYSTEM", "COMPONENTS"], |h| one(h)) {
            match r {
                Ok(x) => done.extend(x),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        let parts: Vec<String> = done.iter().map(|(_, p)| p.clone()).collect();
        // (the error of the key security goes first; the hives before it are committed one after the
        // other, stopping at the first that fails, as the serial loop did)
        if let Some(e) = failed {
            for (mut h, _) in done {
                h.commit()?;
            }
            return Err(e);
        }
        for (h, _) in &mut done {
            h.commit()?;
        }
        log::info!("key security: {} keys set ({} manifests with keys, {} previous versions)", parts.join(", "), with_keys.len(), previous.len());
    }
    for c in &backup_comps {
        let m = out.join("Windows/WinSxS/Manifests").join(format!("{c}.manifest"));
        if let Ok(data) = std::fs::read(&m) {
            std::fs::write(out.join("Windows/WinSxS/Backup").join(format!("{c}.manifest")), data)?;
        }
    }
    std::fs::write(out.join("LINKS.tsv"), &links_tsv)?;
    // (in the background: the overlay is merged meanwhile, HL-313)
    crate::bg_remove::remove(&work);
    log::info!("{n_comp} components, {n_files} files ({n_completed} from installed versions), {n_rev} reverse deltas, {failed} components failed, {n_skipped} already installed; {store_files}");
    if failed != 0 {
        anyhow::bail!("{failed} components failed");
    }
    Ok(())
}

/// Removes a folder (best effort), its top-level entries on several threads: the update's work
/// folder holds gigabytes of expanded payload.
pub(crate) fn remove_tree_parallel(dir: &std::path::Path) {
    let entries: Vec<std::path::PathBuf> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..entries.len().min(crate::prefetch::threads()) {
            s.spawn(lean11_wim::prio::inherit(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(p) = entries.get(i) else { break };
                    let is_dir = p.symlink_metadata().is_ok_and(|m| m.is_dir());
                    let _ = if is_dir { std::fs::remove_dir_all(p) } else { std::fs::remove_file(p) };
                }
            }));
        }
    });
    let _ = std::fs::remove_dir_all(dir);
}

/// UTC time in the session record format `yyyy/mm/dd/hh:mm:ss` (`secs` after the Unix epoch).
pub fn session_time(secs: u64) -> String {
    let (days, rem) = ((secs / 86400) as i64, secs % 86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}/{m:02}/{d:02}/{:02}:{:02}:{:02}", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// CBS session records (`Windows\servicing\Sessions`): the 4 sessions of the update (servicing
/// stack stage + install, update stage + install) as `<id>.xml` / `<id>.back.xml`, appended to
/// `<name>~` (lower case) of the update's root package: the identity in the metadata's update.mum.
fn root_package_prefix(meta_mums: &std::collections::HashMap<String, std::path::PathBuf>) -> Option<String> {
    let text = std::fs::read_to_string(meta_mums.get("update.mum")?).ok()?;
    let m = regex::Regex::new(r#"<assemblyIdentity[^>]*\bname="([^"]+)""#).ok()?.captures(&text)?;
    Some(format!("{}~", m[1].to_ascii_lowercase()))
}

/// One finished CBS session for its progress record `SessionsPending\<id>` (times in Unix seconds).
pub struct PendingSession {
    pub id: String,
    /// Queued = Started.
    pub queued: u64,
    /// Planned = Resolved (= Staged of an install session).
    pub resolved: u64,
    /// Staged (stage session) / Installed (install session) = Complete = LastModified.
    pub finished: u64,
    pub install: bool,
}

/// `SessionsPending\<id>` like CBS: per phase time `1_<state>` (string) + `TimeHigh`/`TimeLow`
/// (FILETIME), Complete=1, LastProgressState 0xd0, TotalExecutionPhase 1; an install session also has
/// `1_Installed` and LastCommittedPhase=1 (refs 3056_18322250 stage, 3056_19036156 install).
pub fn write_sessions_pending(out: &std::path::Path, sessions: &[PendingSession]) -> Result<()> {
    use lean11_hive::RegData;
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let ft = |secs: u64| (secs + 11_644_473_600) * 10_000_000;
    for s in sessions {
        let k = format!("Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\SessionsPending\\{}", s.id);
        let staged = if s.install { s.resolved } else { s.finished };
        let mut times = vec![("Complete", s.finished), ("Planned", s.resolved), ("Queued", s.queued), ("Resolved", s.resolved), ("Staged", staged), ("Started", s.queued)];
        if s.install {
            times.push(("Installed", s.finished));
        }
        for (name, t) in times {
            sw.set(&k, &format!("1_{name}"), &RegData::sz(&session_time(t)))?;
            sw.set(&k, &format!("1_{name}TimeHigh"), &RegData::dword((ft(t) >> 32) as u32))?;
            sw.set(&k, &format!("1_{name}TimeLow"), &RegData::dword(ft(t) as u32))?;
        }
        sw.set(&k, "Complete", &RegData::dword(1))?;
        if s.install {
            sw.set(&k, "LastCommittedPhase", &RegData::dword(1))?;
        }
        sw.set(&k, "LastModified", &RegData::sz(&session_time(s.finished)))?;
        sw.set(&k, "LastProgressState", &RegData::dword(0xd0))?;
        sw.set(&k, "TotalExecutionPhase", &RegData::dword(1))?;
    }
    sw.commit()?;
    Ok(())
}

/// The one CBS session DISM writes for an express CAB update without servicing stack (the .NET
/// rollup, client "DISM Package Manager Provider", options 262144; refn2 4904_220997187.xml):
/// - Resolve: the previous root's updates whose package the image does not have, every update of the
///   new root, then per planned package of the new root (its order) every update with a component;
/// - Stage: those package updates again;
/// - Unproject: the previous root's updates whose package was installed (0x70), then per such package
///   its updates whose deployment owner was installed (`i!`);
/// - Install: every update of the new root, then per planned package its updates installed now.
///
/// `<id>.back.xml` has lastSuccessfulState="Installed" and no times; Sessions.xml (and .back) gets
/// the session appended.
pub fn write_sessions_express(
    root: &std::path::Path,
    out: &std::path::Path,
    meta_mums: &std::collections::HashMap<String, std::path::PathBuf>,
    owner_pkgs: &[OwnerPkg],
) -> Result<String> {
    let Some(base) = lean11_wim::resolve_ci(root, "Windows/servicing/Sessions/Sessions.xml") else { return Ok("no Sessions.xml".into()) };
    let Some(prefix) = root_package_prefix(meta_mums) else { return Ok("no update root package".into()) };
    let Some(new_root) = owner_pkgs.iter().find(|p| p.identity.to_ascii_lowercase().starts_with(&prefix)) else {
        return Ok("no update root package".into());
    };
    let update_text = std::fs::read_to_string(meta_mums.get("update.mum").context("update.mum")?)?;
    let kb = regex::Regex::new(r#"<package[^>]*\bidentifier="([^"]*)""#)?.captures(&update_text).map(|m| m[1].to_string()).unwrap_or_default();
    let new_mum = crate::cbs::parse_mum(update_text.trim_start_matches('\u{feff}'))?;
    let pk_dir = lean11_wim::resolve_ci(root, "Windows/servicing/Packages");
    let read_old = |id: &str| -> Option<crate::cbs::Mum> {
        let p = lean11_wim::resolve_ci(pk_dir.as_ref()?, &format!("{id}.mum"))?;
        crate::cbs::parse_mum(String::from_utf8_lossy(&std::fs::read(p).ok()?).trim_start_matches('\u{feff}')).ok()
    };
    let child_id = |r: &crate::cbs::AsmRef| {
        let token = if r.token.is_empty() { "31bf3856ad364e35" } else { r.token.as_str() };
        format!("{}~{token}~{}~{}~{}", r.name, r.arch, r.lang, r.version)
    };
    // the image's package states
    const PK: &str = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
    let mut state: std::collections::HashMap<String, u32> = Default::default();
    if let Some(p) = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE") {
        let sw = lean11_hive::Hive::open(&p, false)?;
        if let Some(n) = sw.key(PK)? {
            for (k, node) in sw.children(n) {
                if let Some(v) = sw.value(node, "CurrentState")?.and_then(|d| d.as_dword()) {
                    state.insert(k.to_ascii_lowercase(), v);
                }
            }
        }
    }
    // installed deployment owners ("<package>.<update>", lower case) before and after
    let installed_owners = |co: &lean11_hive::Hive| -> Result<std::collections::HashSet<String>> {
        let mut set = std::collections::HashSet::new();
        if let Some(dn) = co.key("CanonicalData\\Deployments")? {
            for (_, node) in co.children(dn) {
                for (v, d) in co.values(node) {
                    if v.starts_with("i!") {
                        let len = d.data.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).unwrap_or(0);
                        if let Some(o) = d.data.get(8..8 + len) {
                            set.insert(String::from_utf8_lossy(o).to_ascii_lowercase());
                        }
                    }
                }
            }
        }
        Ok(set)
    };
    let before = installed_owners(&lean11_hive::Hive::open(
        &lean11_wim::resolve_ci(root, "Windows/System32/config/COMPONENTS").context("image has no COMPONENTS hive")?,
        false,
    )?)?;
    let after = installed_owners(&lean11_hive::Hive::open(&out.join("Windows/System32/config/COMPONENTS"), false)?)?;
    let planned: std::collections::HashMap<String, &OwnerPkg> = owner_pkgs.iter().map(|p| (p.identity.to_ascii_lowercase(), p)).collect();
    let with_components = |m: &crate::cbs::Mum| -> Vec<String> {
        m.updates.iter().filter(|u| !u.components.is_empty() || !u.drivers.is_empty()).map(|u| u.name.clone()).collect()
    };
    type Line = (&'static str, String, String);
    let (mut resolve, mut stage, mut unproject, mut install): (Vec<Line>, Vec<Line>, Vec<Line>, Vec<Line>) = Default::default();
    // the previous root
    if let Some(old_id) = &new_root.prev
        && let Some(old) = read_old(old_id)
    {
        let mut old_children: Vec<String> = Vec::new();
        for u in &old.updates {
            for r in &u.packages {
                let c = child_id(r);
                match state.get(&c.to_ascii_lowercase()) {
                    None => resolve.push(("Resolve", old_id.clone(), u.name.clone())),
                    Some(&0x70) => {
                        unproject.push(("Unproject", old_id.clone(), u.name.clone()));
                        old_children.push(c);
                    }
                    Some(_) => {}
                }
            }
        }
        for c in &old_children {
            let Some(m) = read_old(c) else { continue };
            for u in with_components(&m) {
                if before.contains(&format!("{c}.{u}").to_ascii_lowercase()) {
                    unproject.push(("Unproject", c.clone(), u));
                }
            }
        }
    }
    // the new root and its planned packages
    for u in &new_mum.updates {
        resolve.push(("Resolve", new_root.identity.clone(), u.name.clone()));
        install.push(("Install", new_root.identity.clone(), u.name.clone()));
    }
    for u in &new_mum.updates {
        for r in &u.packages {
            let c = child_id(r);
            let Some(p) = planned.get(&c.to_ascii_lowercase()) else { continue };
            for un in with_components(&p.mum) {
                resolve.push(("Resolve", p.identity.clone(), un.clone()));
                stage.push(("Stage", p.identity.clone(), un.clone()));
                if after.contains(&format!("{}.{un}", p.identity).to_ascii_lowercase()) {
                    install.push(("Install", p.identity.clone(), un));
                }
            }
        }
    }
    let lines: Vec<Line> = resolve.into_iter().chain(stage).chain(unproject).chain(install).collect();
    // per-run values
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let id = format!("{}_{}", std::process::id(), (now % 86_400) * 1000 + 1000);
    let cv = {
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let b = uuid::Uuid::new_v4();
        let mut o = String::new();
        for c in b.as_bytes()[..12].chunks(3) {
            let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
            for i in (0..4).rev() {
                o.push(B64[((n >> (6 * i)) & 63) as usize] as char);
            }
        }
        o
    };
    let render = |back: bool| -> String {
        let mut o = String::from("<?xml version='1.0' encoding='utf-8'?>\n");
        o.push_str(&format!(
            "<Session version=\"8.0\" id=\"{id}\" client=\"DISM Package Manager Provider\" options=\"262144\" currentPhase=\"1\" lastSuccessfulState=\"{}\" pendingFollower=\"false\" retry=\"false\" operationCovered=\"1025\" correlationVector=\"{cv}.0\"",
            if back { "Installed" } else { "Complete" }
        ));
        if !back {
            o.push_str(&format!(" Queued=\"{}\" Started=\"{}\" Complete=\"{}\" status=\"0x0\"", session_time(now), session_time(now), session_time(now + 2)));
        }
        o.push_str(">\n    <Tasks>\n        <Phase seq=\"1\">\n");
        o.push_str(&format!("            <package id=\"{}\" name=\"{kb}\" targetState=\"Installed\" options=\"4\"/>\n", new_root.identity));
        o.push_str("        </Phase>\n    </Tasks>\n    <Actions>\n        <Phase seq=\"1\" rebootRequired=\"false\"");
        if !back {
            o.push_str(&format!(" Resolved=\"{}\" Staged=\"{}\" Installed=\"{}\"", session_time(now + 1), session_time(now + 1), session_time(now + 2)));
        }
        o.push_str(">\n");
        for (a, p, u) in &lines {
            o.push_str(&format!("            <{a} package=\"{p}\" update=\"{u}\"/>\n"));
        }
        o.push_str("        </Phase>\n    </Actions>\n</Session>\n");
        o
    };
    let xml = render(false);
    let base_text = String::from_utf8_lossy(&std::fs::read(&base)?).into_owned();
    let mut sx = base_text.strip_suffix("\n</Sessions>").map(str::to_string).context("base Sessions.xml does not end with `\\n</Sessions>`")?;
    sx.push('\n');
    sx.push_str(xml.split_once('\n').map(|x| x.1).unwrap_or("").trim_end_matches('\n'));
    sx.push_str("\n</Sessions>");
    let dir = out.join("Windows/servicing/Sessions");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join(format!("{id}.xml")), &xml)?;
    std::fs::write(dir.join(format!("{id}.back.xml")), render(true))?;
    std::fs::write(dir.join("Sessions.xml"), &sx)?;
    std::fs::write(dir.join("Sessions.back.xml"), &sx)?;
    write_sessions_pending(out, &[PendingSession { id: id.clone(), queued: now, resolved: now + 1, finished: now + 2, install: true }])?;
    Ok(format!("1 session ({} actions)", lines.len()))
}

/// `Sessions.xml` (+ `Sessions.back.xml`). crate::sessions, byte-identical to DISM except the
/// per-run values (ids `<pid>_<tick>`, correlation vectors, timestamps); docs/re/cbs-sessions.md.
pub fn write_sessions(
    root: &std::path::Path,
    out: &std::path::Path,
    plan: &std::path::Path,
    meta_mums: &std::collections::HashMap<String, std::path::PathBuf>,
    owner_pkgs: &[OwnerPkg],
    ssu_cab: Option<&lean11_cab::Package>,
) -> Result<String> {
    use crate::sessions::{SessionTimes, SessionVars, SessionsInput, generate_sessions, parse_tsv};
    let Some(base) = lean11_wim::resolve_ci(root, "Windows/servicing/Sessions/Sessions.xml") else { return Ok("no Sessions.xml".into()) };
    // (the update's own root: a combined session also plans the checkpoint's RollupFix root, which
    // comes first in install order)
    let is_rollup = |p: &&OwnerPkg| p.identity.to_ascii_lowercase().starts_with("package_for_rollupfix~");
    let Some(rollup) = owner_pkgs.iter().filter(is_rollup).find(|p| !p.checkpoint).or_else(|| owner_pkgs.iter().find(is_rollup)) else {
        return Ok("no update root package".into());
    };
    let Some(ssu) = owner_pkgs.iter().find(|p| p.ssu && p.identity.to_ascii_lowercase().starts_with("package_for_servicingstack")) else {
        return Ok("no servicing stack root package".into());
    };
    let ssu_kb = ssu_cab
        .and_then(|c| c.find("update.mum").and_then(|e| c.read(&e.name).ok()))
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|t| regex::Regex::new(r#"<package[^>]*\bidentifier="([^"]*)""#).ok()?.captures(&t).map(|m| m[1].to_string()))
        .unwrap_or_default();
    let mut old_mums = Vec::new();
    if let Some(dir) = lean11_wim::resolve_ci(root, "Windows/servicing/Packages") {
        for e in std::fs::read_dir(dir)?.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(stem) = n.strip_suffix(".mum") {
                old_mums.push((stem.to_string(), String::from_utf8_lossy(&std::fs::read(e.path())?).trim_start_matches('\u{feff}').to_string()));
            }
        }
    }
    // the update's planned packages (packages.txt) and its root update.mum
    let planned: std::collections::HashSet<String> = std::fs::read_to_string(plan.join("packages.txt"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split('\t').next())
        .map(|n| n.to_ascii_lowercase())
        .collect();
    let mut new_mums = Vec::new();
    for p in meta_mums.values() {
        let n = p.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        let Some(stem) = n.strip_suffix(".mum") else { continue };
        if !stem.eq_ignore_ascii_case("update") && !planned.contains(&stem.to_ascii_lowercase()) {
            continue;
        }
        let stem = if stem.eq_ignore_ascii_case("update") { "update".to_string() } else { stem.to_string() };
        new_mums.push((stem, String::from_utf8_lossy(&std::fs::read(p)?).trim_start_matches('\u{feff}').to_string()));
    }
    // a combined session: the checkpoint's root package with its KB (package identifier)
    let checkpoint = read_opt(&plan.join(CHECKPOINT_STAGED))?.and_then(|t| {
        let id = t.lines().next()?.trim().to_string();
        let mum = new_mums.iter().find(|(s, _)| s.eq_ignore_ascii_case(&id))?;
        let kb = regex::Regex::new(r#"<package[^>]*\bidentifier="([^"]*)""#).ok()?.captures(&mum.1)?[1].to_string();
        Some((id, kb))
    });
    // registry facts of the image: CurrentState, Updates and Owners of every package
    const PK: &str = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
    let mut reg_states = Vec::new();
    let mut reg_updates = std::collections::BTreeMap::new();
    let mut reg_owners = std::collections::BTreeMap::new();
    if let Some(p) = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE") {
        let sw = lean11_hive::Hive::open(&p, false)?;
        if let Some(n) = sw.key(PK)? {
            for (k, node) in sw.children(n) {
                reg_states.push((k.clone(), sw.value(node, "CurrentState")?.and_then(|d| d.as_dword())));
                for (sub, map) in [("Updates", &mut reg_updates), ("Owners", &mut reg_owners)] {
                    if let Some(sn) = sw.child(node, sub)? {
                        let vals: std::collections::BTreeMap<String, u32> = sw.values(sn).into_iter().filter_map(|(v, d)| Some((v, d.as_dword()?))).collect();
                        map.insert(k.clone(), vals);
                    }
                }
            }
        }
    }
    let read_rows = |p: std::path::PathBuf| parse_tsv(&std::fs::read_to_string(p).unwrap_or_default());
    // per-run values: ids <pid>_<tick>, correlation vectors (16 base64 characters + ".n"), times
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let cv = || -> String {
        // 12 random bytes in standard base64 = 16 characters
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let b = uuid::Uuid::new_v4();
        let b = &b.as_bytes()[..12];
        let mut o = String::new();
        for c in b.chunks(3) {
            let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
            for i in (0..4).rev() {
                o.push(B64[((n >> (6 * i)) & 63) as usize] as char);
            }
        }
        o
    };
    let uso = format!("{}.1", cv());
    let pid = std::process::id();
    let mut tick = (now % 86_400) * 1000;
    let mut t = now;
    let mut pending: Vec<PendingSession> = Vec::new();
    let mut vars = |dur: u64, install: bool| -> SessionVars {
        tick += 1000 + dur;
        pending.push(PendingSession { id: format!("{pid}_{tick}"), queued: t, resolved: t + dur, finished: t + dur, install });
        let v = SessionVars {
            id: format!("{pid}_{tick}"),
            correlation_vector: format!("{}.0", cv()),
            uso_correlation_vector: uso.clone(),
            queued: session_time(t),
            started: session_time(t),
            complete: session_time(t + dur),
            resolved: session_time(t + dur),
            finished: session_time(t + dur),
        };
        t += dur + 1;
        v
    };
    let times = SessionTimes { ssu_stage: vars(9, false), ssu_install: vars(30, true), lcu_stage: vars(480, false), lcu_install: vars(420, true) };
    let inp = SessionsInput {
        base_sessions_xml: std::fs::read(&base)?,
        old_mums,
        new_mums,
        packages_rows: read_rows(plan.join("packages.txt")),
        updates_rows: read_rows(plan.join("updates.txt")),
        ssu_updates_rows: read_rows(plan.with_file_name("plan-ssu").join("updates.txt")),
        rollup_id: rollup.identity.clone(),
        ssu_id: ssu.identity.clone(),
        ssu_kb,
        reg_states,
        reg_updates,
        reg_owners,
        times,
        checkpoint,
    };
    // (analysis) the generator's inputs
    let mut dbg = format!("rollup {}\nssu {} {}\nold {} new {} packages {} updates {} ssu_updates {} reg {}\n", inp.rollup_id, inp.ssu_id, inp.ssu_kb, inp.old_mums.len(), inp.new_mums.len(), inp.packages_rows.len(), inp.updates_rows.len(), inp.ssu_updates_rows.len(), inp.reg_states.len());
    let mut stems: Vec<&String> = inp.new_mums.iter().map(|x| &x.0).collect();
    stems.sort();
    for st in stems {
        dbg.push_str(&format!("new\t{st}\n"));
    }
    std::fs::write(out.join("SESSIONS-INPUT.txt"), dbg)?;
    let files = generate_sessions(&inp)?;
    let dir = out.join(base.strip_prefix(root).unwrap_or(std::path::Path::new("Windows/servicing/Sessions/Sessions.xml")).parent().unwrap_or(std::path::Path::new("")));
    std::fs::create_dir_all(&dir)?;
    for (name, data) in &files {
        std::fs::write(dir.join(name), data)?;
    }
    write_sessions_pending(out, &pending)?;
    // the RollupFix roots of a combined session name its stage session (InstallGroup, DISM 24H2; a
    // single update writes none, 25H2/26H2); the checkpoint root of a combined session is a baseline
    // package, not a standalone one (without Baseline CBS looks for its MumX archive: DISM
    // /ScanHealth "CBS MumX Missing")
    {
        let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
        mark_rollup_roots(&mut sw, &inp.rollup_id, inp.checkpoint.as_ref().map(|c| c.0.as_str()), &inp.times.lcu_stage.id)?;
        // the servicing stack packages' CbsTemp folder is named after the stack's stage session
        // (DISM 25H2: CbsTemp\1868_143635812\SSU-26100.10068-x64.cab\)
        const PK: &str = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
        if let Some(n) = sw.key(PK)? {
            for (k, _) in sw.children(n) {
                let path = format!("{PK}\\{k}");
                if let Some(loc) = sw.get(&path, "InstallLocation")?.and_then(|d| d.as_string())
                    && loc.contains(SSU_SESSION)
                {
                    let loc = loc.trim_end_matches('\0').replace(SSU_SESSION, &inp.times.ssu_stage.id);
                    sw.set(&path, "InstallLocation", &lean11_hive::RegData::sz(&loc))?;
                }
            }
        }
        sw.commit()?;
    }
    Ok(format!("{} files", files.len()))
}

/// Length of the component part of a WinSxS\Backup file name `<component>_<file>_<hash8>`: the
/// component key ends with `_<version>_<culture>_<16 hex>`.
pub fn backup_component_end(name: &str) -> Option<usize> {
    let b = name.as_bytes();
    let mut i = 0;
    while let Some(off) = name[i..].find('_') {
        let at = i + off;
        // candidate: "_" + 16 hex + "_" after a culture field
        if at + 18 <= b.len() && b[at + 17] == b'_' && b[at + 1..at + 17].iter().all(|c| c.is_ascii_hexdigit()) {
            let head = &name[..at];
            let parts: Vec<&str> = head.split('_').collect();
            if parts.len() >= 4 && parts[parts.len() - 2].split('.').count() == 4 {
                return Some(at + 17);
            }
        }
        i = at + 1;
    }
    None
}

/// Package identity without its public key token, lower case: `name~arch~lang~version`.
/// Now (UTC) plus `ms` milliseconds as the servicing stack writes it: `2026/11/24:15:4:12.447`.
pub fn servicing_time(ms: u64) -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) + ms;
    let (secs, milli) = (t / 1000, t % 1000);
    let (days, rem) = ((secs / 86400) as i64, secs % 86400);
    // civil date from days since 1970-01-01 (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y}/{m}/{d}:{}:{}:{}.{milli:03}", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// The SOFTWARE hive after the update (from the written COMPONENTS hive).
pub fn write_software_hive(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    owner_pkgs: &[OwnerPkg],
    gone: &std::collections::HashSet<String>,
    lcu_name: &str,
    cp_name: Option<&str>,
    ssu_name: Option<&str>,
    express_cab: Option<&str>,
    raw_cab: bool,
    enable_session: bool,
) -> Result<String> {
    let src = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE").ok_or_else(|| anyhow::anyhow!("image has no SOFTWARE hive"))?;
    let dst = out.join("Windows/System32/config/SOFTWARE");
    std::fs::create_dir_all(dst.parent().unwrap())?;
    std::fs::copy(&src, &dst)?;
    let co = lean11_hive::Hive::open(&out.join("Windows/System32/config/COMPONENTS"), false)?;
    let mut ph = crate::timing::Phase::new("software: open");
    let mut sw = lean11_hive::Hive::open(&dst, true)?;
    ph.next("software: winners");
    let winners = write_winners(&co, &mut sw)?;
    ph.next("software: isolated");
    let isolated = write_isolated_sxs(&co, &mut sw, manifests, ssu_manifests)?;
    ph.next("software: cbs packages");
    // the update's servicing stack component (host architecture)
    let ssu_stack = ssu_manifests
        .keys()
        .filter_map(|k| k.strip_suffix(".manifest"))
        .find(|k| k.starts_with("amd64_microsoft-windows-servicingstack_") || k.starts_with("arm64_microsoft-windows-servicingstack_"))
        .map(str::to_string);
    let packages = write_cbs_packages(root, &co, &mut sw, owner_pkgs, gone, lcu_name, cp_name, ssu_name, ssu_stack.as_deref(), express_cab, raw_cab, enable_session)?;
    // installing packages drops CBS's applicability cache (27 entries in the WinRE image, none after DISM)
    if sw.key("Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\ApplicabilityEvaluationCache")?.is_some() {
        sw.delete_key("Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\ApplicabilityEvaluationCache")?;
    }
    ph.next("software: reserve, detect");
    let reserve = write_hard_reserve_adjustment(root, &mut sw, owner_pkgs)?;
    let detect = write_component_detect(out, &mut sw, owner_pkgs, is_winpe(root))?;
    ph.next("software: sxs, commit");
    // the store maintenance state starts over
    const SXS: &str = "Microsoft\\Windows\\CurrentVersion\\SideBySide";
    if sw.key(SXS)?.is_some() {
        sw.delete_value(SXS, "LastScavengeCookie")?;
        sw.delete_value(SXS, "LastScavengeFlags")?;
        sw.set(SXS, "MaintenanceFlags", &lean11_hive::RegData::dword(0))?;
        let ft = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64 / 100).unwrap_or(0)) + 116_444_736_000_000_000;
        sw.set(SXS, "PublisherPolicyChangeTime", &lean11_hive::RegData { kind: 11, data: ft.to_le_bytes().to_vec() })?;
        // CBS maintenance before the update (Arbiter session, run by the image's own servicing
        // stack): the RTM stack 26100.1 always scavenges; the scavenge finds the store coherency
        // cookie unchanged, skips the work and still completes, which stamps
        // LastSuccessfullScavenge (24H2). Later stacks skip it with more than 16 GiB free ("scavenge
        // was completed within last 30 days", 25H2 stack 5074; "SkipRecentScavengeCheck option was
        // specified", 26H2 stack 9441 after 71 days).
        let rtm_stack = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE")
            .and_then(|p| lean11_hive::Hive::open(&p, false).ok())
            .and_then(|h| {
                let n = h.key("Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Version").ok()??;
                h.values(n).iter().map(|(k, _)| version_parts_u32(k)).max()
            })
            .is_some_and(|v| v[3] == 1);
        if rtm_stack && sw.get(SXS, "LastSuccessfullScavenge")?.is_some() {
            sw.set(SXS, "LastSuccessfullScavenge", &lean11_hive::RegData { kind: 11, data: ft.to_le_bytes().to_vec() })?;
        }
    }
    sw.commit()?;
    Ok(format!("{winners}; {isolated}; {packages}; {reserve}; {detect}"))
}

/// `Component Based Servicing\ComponentDetect`: every `<update>` of a new package whose
/// `<applicable>` names an `<updateComponent>` (the .NET rollup's packages) records, under the key of
/// each named identity with the version reduced to its line (`elevate="build"`: major.minor.0.0,
/// nonSxS: 0.0.0.0), `<package>.<update>` = `<version>@8` (617 values of KB5137006 in DISM's image;
/// the superseded rollup's values stay).
pub fn write_component_detect(out: &std::path::Path, sw: &mut lean11_hive::Hive, owner_pkgs: &[OwnerPkg], winpe: bool) -> Result<String> {
    // (WinPE images record state 2: all 371 values of the Safe OS update in DISM's WinRE)
    let state = if winpe { 2 } else { 8 };
    const CD: &str = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\ComponentDetect";
    let meta_dir = payload_meta_dir(out);
    let mums: std::collections::HashMap<String, std::path::PathBuf> = meta_listing(&meta_dir)
        .map(|l| l.iter().map(|(n, _)| (n.to_ascii_lowercase(), meta_dir.join(n))).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .chain(std::fs::read_dir(out.join("Windows/servicing/Packages")).into_iter().flatten().flatten().map(|e| (e.file_name().to_string_lossy().to_ascii_lowercase(), e.path())))
        .collect();
    let mut n = 0usize;
    for p in owner_pkgs {
        let Some(path) = mums.get(&format!("{}.mum", p.identity.to_ascii_lowercase())) else { continue };
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        let Ok(doc) = roxmltree::Document::parse(text.trim_start_matches('\u{feff}')) else { continue };
        for u in doc.descendants().filter(|x| x.has_tag_name("update")) {
            let Some(name) = u.attribute("name") else { continue };
            let Some(app) = u.children().find(|x| x.has_tag_name("applicable")) else { continue };
            for uc in app.children().filter(|x| x.has_tag_name("updateComponent") || x.has_tag_name("updateDriver")) {
                // (elevate="build" in KB5137006, "revision" in the Safe OS update: both record the
                // version line major.minor.0.0, gdiplus 1.0.26100.10068 under 1.0.0.0)
                let build = uc.attribute("elevate").is_some();
                for a in uc.children().filter(|x| x.has_tag_name("assemblyIdentity")) {
                    let Some(mut id) = crate::servicing::Identity::from_node(a) else { continue };
                    let version = id.version.clone();
                    let v: Vec<&str> = version.split('.').collect();
                    id.version = if id.version_scope.eq_ignore_ascii_case("nonSxS") || v.len() < 2 {
                        "0.0.0.0".into()
                    } else if build {
                        format!("{}.{}.0.0", v[0], v[1])
                    } else {
                        version.clone()
                    };
                    let Some(key) = id.component_key() else { continue };
                    sw.set(&format!("{CD}\\{key}"), &format!("{}.{name}", p.identity), &lean11_hive::RegData::sz(&format!("{version}@{state}")))?;
                    n += 1;
                }
            }
        }
    }
    Ok(format!("{n} component detect values"))
}

/// `Component Based Servicing\Packages` after the update:
/// - a planned package the image lacks: `CurrentState` (0x70 installed / 0x40 staged),
///   `InstallClient` UpdateAgent, `InstallLocation` (the update's metadata), `InstallName`
///   `<identity>.mum`, `InstallTimeHigh/Low` and `InstallUser` S-1-5-18 when installed, `SelfUpdate`,
///   `Visibility` (2 when a parent integrates it hidden, else 1), `Standalone` 1 (no parent, or a
///   `<parent integrate="standalone">`), `Owners` (`<parent>` = 0x3xxxx hidden / 0x4xxxx liberate, a root owns
///   itself with 0x2xxxx; low word = the package's state), `Updates` (0xff per selectable update that
///   is off).
/// - a package the image has that a new parent references gets that owner.
/// - replaced and dropped packages: state and owner values 0x50 (superseded).
///
/// `ReserveManager\HardReserveAdjustment` after the update, as CBS and ReserveManager.dll of the
/// servicing stack compute it: for every replaced capability package (the old `.mum` declares a
/// capability, 87 of the 1059 replaced packages of KB5132057, all in DISM's log) the hard reserve
/// should decrease by the old package's `packageSize` and increase by the new one's ("Hard reserve should decrease by N bytes
/// for Package: …" in CBS.log). CBS stages the net change for its client in one call;
/// `UpdatePendingHardReserveAdjustment` rounds it up to the volume's cluster size (NTFS 4096)
/// and committing it adds it to (or subtracts it from, not below 0) `HardReserveAdjustment`
/// (`UpdateReserveManager::ComputeNewHardReserveAdjustment`).
pub fn write_hard_reserve_adjustment(root: &std::path::Path, sw: &mut lean11_hive::Hive, owner_pkgs: &[OwnerPkg]) -> Result<String> {
    use lean11_hive::RegData;
    const RM: &str = "Microsoft\\Windows\\CurrentVersion\\ReserveManager";
    const CLUSTER: u64 = 4096;
    let (mut dec, mut inc, mut pairs) = (0u64, 0u64, 0usize);
    // (a combined session's staged checkpoint packages do not count, and a predecessor counts once)
    let mut seen_prev: std::collections::HashSet<String> = std::collections::HashSet::new();
    for p in owner_pkgs {
        let Some(prev) = &p.prev else { continue };
        if p.checkpoint || !seen_prev.insert(prev.to_ascii_lowercase()) {
            continue;
        }
        let Some(path) = lean11_wim::resolve_ci(root, &format!("Windows/servicing/Packages/{prev}.mum")) else { continue };
        let old = crate::cbs::parse_mum(&std::fs::read_to_string(&path)?)?;
        if old.declared_capabilities.is_empty() && old.declared_capability_ids.is_empty() {
            continue;
        }
        pairs += 1;
        dec += old.package_size;
        inc += p.mum.package_size;
    }
    if dec == inc {
        return Ok(format!("hard reserve: {pairs} packages, no change"));
    }
    let cur = sw.get(RM, "HardReserveAdjustment")?.and_then(|d| d.data.get(..8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))).unwrap_or(0);
    let round = |n: u64| n.div_ceil(CLUSTER) * CLUSTER;
    let new = if inc > dec { cur.saturating_add(round(inc - dec)) } else { cur.saturating_sub(round(dec - inc)) };
    sw.set(RM, "HardReserveAdjustment", &RegData { kind: 11, data: new.to_le_bytes().to_vec() })?;
    Ok(format!("hard reserve: {pairs} packages, -{dec} +{inc} bytes ({} checkpoint packages skipped), adjustment {cur:#x} -> {new:#x}", owner_pkgs.iter().filter(|p| p.checkpoint && p.prev.is_some()).count()))
}

pub fn write_cbs_packages(
    root: &std::path::Path,
    _co: &lean11_hive::Hive,
    sw: &mut lean11_hive::Hive,
    owner_pkgs: &[OwnerPkg],
    gone: &std::collections::HashSet<String>,
    lcu_name: &str,
    cp_name: Option<&str>,
    ssu_name: Option<&str>,
    ssu_stack: Option<&str>,
    express_cab: Option<&str>,
    raw_cab: bool,
    enable_session: bool,
) -> Result<String> {
    use lean11_hive::RegData;
    const CBS: &str = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing";
    const PK: &str = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
    let existing: std::collections::HashMap<String, String> = match sw.key(PK)? {
        Some(n) => sw.children(n).into_iter().map(|(k, _)| (pkg_key(&k), k)).collect(),
        None => Default::default(),
    };
    let planned: std::collections::HashMap<String, usize> = owner_pkgs.iter().enumerate().map(|(i, p)| (pkg_key(&p.identity), i)).collect();
    // parent references: child key -> [(parent index, integrate, update name)]
    let mut parents: std::collections::HashMap<String, Vec<(usize, String, String)>> = std::collections::HashMap::new();
    for (i, p) in owner_pkgs.iter().enumerate() {
        for u in &p.mum.updates {
            for c in &u.packages {
                let lang = if c.lang.eq_ignore_ascii_case("neutral") { "" } else { &c.lang };
                let k = format!("{}~{}~{}~{}", c.name, c.arch, lang, c.version).to_ascii_lowercase();
                parents.entry(k).or_default().push((i, c.integrate.to_ascii_lowercase(), u.name.clone()));
            }
        }
    }
    // owner value high word: 4 liberate, 2 visible (ProfessionalEdition -> Foundation-Package), 3 hidden
    // (a `<package>` reference without `integrate` is visible: Editions-Professional ->
    // Licenses-Professional 0x2xxxx in the image and in DISM's result)
    let hi_of = |integrate: &str| -> u32 {
        match integrate {
            "liberate" => 4,
            "visible" | "" => 2,
            _ => 3,
        }
    };
    let ft = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64 / 100).unwrap_or(0)) + 116_444_736_000_000_000;
    let guid = {
        let x = ft.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(std::process::id());
        let y = x.rotate_left(29).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        format!("{:08X}-{:04X}-{:04X}-{:04X}-{:012X}", x >> 32, (x >> 16) & 0xffff, x & 0xffff, y >> 48, y & 0xffff_ffff_ffff)
    };
    let guid2 = {
        let x = ft.rotate_left(17).wrapping_mul(0xD6E8_FEB8_6659_FD93) ^ u64::from(std::process::id());
        let y = x.rotate_left(31).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        format!("{:08X}-{:04X}-{:04X}-{:04X}-{:012X}", x >> 32, (x >> 16) & 0xffff, x & 0xffff, y >> 48, y & 0xffff_ffff_ffff)
    };
    let (mut n_new, mut n_owners, mut n_sup) = (0usize, 0usize, 0usize);
    let mut n_staged_inst = 0usize;
    for (i, p) in owner_pkgs.iter().enumerate() {
        let key = pkg_key(&p.identity);
        if let Some(name) = existing.get(&key) {
            // a staged image package the session installs (enable session: the language satellites
            // and .NET rollup children of NetFx3 the image had staged) becomes installed
            let path = format!("{PK}\\{name}");
            if enable_session && p.installed && sw.get(&path, "CurrentState")?.and_then(|d| d.as_dword()).is_some_and(|s| s < 0x70) {
                sw.set(&path, "CurrentState", &RegData::dword(0x70))?;
                sw.set(&path, "InstallTimeHigh", &RegData::dword((ft >> 32) as u32))?;
                sw.set(&path, "InstallTimeLow", &RegData::dword(ft as u32))?;
                sw.set(&path, "InstallUser", &RegData::sz("S-1-5-18"))?;
                n_staged_inst += 1;
            }
            continue;
        }
        let path = format!("{PK}\\{}", p.identity);
        let state: u32 = if p.installed { 0x70 } else if p.superseded { 0x50 } else { 0x40 };
        let refs = parents.get(&key).cloned().unwrap_or_default();
        let refs: Vec<(usize, String, String)> = refs.into_iter().filter(|(q, _, _)| *q != i).collect();
        sw.set(&path, "CurrentState", &RegData::dword(state))?;
        sw.set(&path, "InstallClient", &RegData::sz(if express_cab.is_some() { "DISM Package Manager Provider" } else { "UpdateAgent" }))?;
        let loc = if let (Some(cab), false) = (express_cab, p.ssu && ssu_name.is_some()) {
            // DISM expands the MSU into one temporary folder (the root package names its CAB) and
            // the CAB into another (the other packages)
            if refs.is_empty() { format!("\\\\?\\C:\\Windows\\Temp\\{guid}\\{cab}") } else { format!("\\\\?\\C:\\Windows\\Temp\\{guid2}\\") }
        } else if p.ssu {
            match ssu_name {
                Some(n) if refs.is_empty() => format!("\\\\?\\C:\\Windows\\Temp\\{guid}\\{n}"),
                // (CBS expands it into CbsTemp\<servicing stack stage session>, set with the sessions)
                Some(n) => format!("\\\\?\\C:\\Windows\\CbsTemp\\{SSU_SESSION}\\{n}\\"),
                None => String::new(),
            }
        } else {
            // (a checkpoint package of a combined session: the checkpoint's metadata folder)
            let meta = if p.checkpoint { cp_name.unwrap_or(lcu_name) } else { lcu_name };
            format!("\\\\?\\C:\\Windows\\Temp\\{guid}\\metadata\\{meta}\\")
        };
        sw.set(&path, "InstallLocation", &RegData::sz(&loc))?;
        sw.set(&path, "InstallName", &RegData::sz(&format!("{}.mum", p.identity)))?;
        if p.installed {
            sw.set(&path, "InstallTimeHigh", &RegData::dword((ft >> 32) as u32))?;
            sw.set(&path, "InstallTimeLow", &RegData::dword(ft as u32))?;
            sw.set(&path, "InstallUser", &RegData::sz("S-1-5-18"))?;
        }
        sw.set(&path, "SelfUpdate", &RegData::dword(u32::from(p.mum.self_update)))?;
        // (a reference without `integrate` is visible, as for the owner value: Licenses-Professional
        // under Editions-Professional, Visibility 1 in DISM 24H2)
        let hidden = refs.iter().any(|(_, g, _)| g != "liberate" && g != "visible" && !g.is_empty());
        sw.set(&path, "Visibility", &RegData::dword(if hidden { 2 } else { 1 }))?;
        // (nested parents count: Package_11_for_KB5137006's standalone edition parent)
        // (a plain CAB's root package is not marked standalone: Package_for_SafeOSDU)
        // (packages of the checkpoint, a baseline, are never standalone: DISM 24H2, 78 wrappers)
        if !p.checkpoint && ((refs.is_empty() && (!raw_cab || p.ssu)) || p.mum.nested_standalone || p.mum.parents.iter().any(|r| r.integrate.eq_ignore_ascii_case("standalone"))) {
            sw.set(&path, "Standalone", &RegData::dword(1))?;
        }
        // (a checkpoint package that a parent liberates (owner value 0x4xxxx) is a baseline: DISM
        // 24H2, 78 of 78 packages of 1742, the FOD/language/edition packages and
        // FodMetadataServicing-Desktop-Metadata under its wrapper; Licenses-Professional (visible)
        // and Composition-Core 1591 stay without, as do the LCU's liberated packages)
        if p.checkpoint && refs.iter().any(|(_, g, _)| g == "liberate") {
            sw.set(&path, "Baseline", &RegData::dword(1))?;
        }
        if refs.is_empty() {
            sw.set(&format!("{path}\\Owners"), &p.identity, &RegData::dword(0x2_0000 | state))?;
        }
        // a new package without predecessor: every selectable update the plan leaves off gets 0xff
        // (DISM 25H2: Sysmon-OptionalFeature-Package 26100.10068, Updates\Sysmon + Sysmon-Service)
        if p.prev.as_ref().and_then(|q| existing.get(&pkg_key(q))).is_none() {
            for u in p.mum.updates.iter().filter(|u| u.selectable) {
                if p.update_on.get(&u.name.to_ascii_lowercase()) == Some(&false) {
                    sw.set(&format!("{path}\\Updates"), &u.name, &RegData::dword(0xff))?;
                }
            }
        }
        // features switched off stay off: the predecessor's Updates entries (for updates this
        // version still has) carry over
        if let Some(prev) = p.prev.as_ref().and_then(|q| existing.get(&pkg_key(q)))
            && let Some(un) = sw.key(&format!("{PK}\\{prev}\\Updates"))?
        {
            let names: std::collections::HashSet<String> = p.mum.updates.iter().map(|u| u.name.to_ascii_lowercase()).collect();
            for (n, d) in sw.values(un) {
                if names.contains(&n.to_ascii_lowercase()) {
                    let name = p.mum.updates.iter().find(|u| u.name.eq_ignore_ascii_case(&n)).map_or(n.clone(), |u| u.name.clone());
                    sw.set(&format!("{path}\\Updates"), &name, &d)?;
                }
            }
        }
        // indexes: PackageIndex (per package family, `Product` for editions), PackageDetect (the
        // packages a package detects as parent: 3 delegate, 4 subsume, else 2; not the package a
        // wrapper liberates), UpdateDetect (updates detecting a parent update), CapabilityIndex
        let parts: Vec<&str> = p.identity.split('~').collect();
        if parts.len() == 5 {
            // (an edition is also listed under Product)
            if p.mum.release_type.eq_ignore_ascii_case("Product") {
                sw.set(&format!("{CBS}\\PackageIndex\\Product"), &p.identity, &RegData::dword(0))?;
            }
            let fam = format!("{}~{}~{}~{}~0.0.0.0", parts[0], parts[1], parts[2], parts[3]);
            sw.set(&format!("{CBS}\\PackageIndex\\{fam}"), &p.identity, &RegData::dword(0))?;
        }
        let liberated: std::collections::HashSet<String> = p
            .mum
            .updates
            .iter()
            .flat_map(|u| u.packages.iter())
            .filter(|c| c.integrate.eq_ignore_ascii_case("liberate"))
            .map(|c| c.name.to_ascii_lowercase())
            .collect();
        for par in &p.mum.parents {
            // a standalone package (RollupFix, servicing stack, wrapper) detects no parent
            if liberated.contains(&par.name.to_ascii_lowercase()) || par.integrate.eq_ignore_ascii_case("standalone") {
                continue;
            }
            let lang = if par.lang.eq_ignore_ascii_case("neutral") { "" } else { &par.lang };
            let v = match par.integrate.to_ascii_lowercase().as_str() {
                "delegate" => 3,
                "subsume" => 4,
                _ => 2,
            };
            sw.set(&format!("{CBS}\\PackageDetect\\{}~{}~{}~{lang}~0.0.0.0", par.name, par.token, par.arch), &p.identity, &RegData::dword(v))?;
        }
        for u in &p.mum.updates {
            for d in &u.detect_parents {
                sw.set(&format!("{CBS}\\UpdateDetect\\{d}"), &p.identity, &RegData::dword(0))?;
            }
        }
        // capability identities: language in its canonical form (de-DE), dependencies of a
        // declared capability below <dependency>\Dependencies
        let culture = |l: &str| -> String {
            l.split('-')
                .enumerate()
                .map(|(i, x)| match (i, x.len()) {
                    (0, _) => x.to_ascii_lowercase(),
                    (_, 2) => x.to_ascii_uppercase(),
                    (_, 4) => format!("{}{}", x[..1].to_ascii_uppercase(), x[1..].to_ascii_lowercase()),
                    _ => x.to_string(),
                })
                .collect::<Vec<_>>()
                .join("-")
        };
        let caps = p.mum.declared_capability_ids.iter().map(|c| (c, false)).chain(p.mum.capability_dependencies.iter().map(|c| (c, true)));
        for ((name, lang, ver), dep) in caps {
            let lang = culture(lang);
            let ver4 = if ver.is_empty() {
                String::new()
            } else {
                let mut v: Vec<&str> = ver.split('.').collect();
                while v.len() < 4 {
                    v.insert(0, "0");
                }
                v.join(".")
            };
            let key = if dep { format!("{CBS}\\CapabilityIndex\\{name}\\Dependencies") } else { format!("{CBS}\\CapabilityIndex\\{name}") };
            sw.set(&key, &p.identity, &RegData::sz(&format!("{name}~~~{lang}~{ver4}")))?;
        }
        n_new += 1;
    }
    // owner values from the new parents (on new and on kept packages)
    for (child, refs) in &parents {
        let Some(child_name) = planned.get(child).map(|&i| owner_pkgs[i].identity.clone()).or_else(|| existing.get(child).cloned()) else {
            continue;
        };
        for (q, g, un) in refs {
            let parent = &owner_pkgs[*q];
            if existing.contains_key(&pkg_key(&parent.identity)) || pkg_key(&parent.identity) == *child {
                continue;
            }
            // the value carries the state the parent's <update> asks for, not the child's state:
            // staged when the parent is staged or the update belongs to a feature that is off
            // (Updates\<name> = 0xff on the parent)
            let on = match parent.update_on.get(&un.to_ascii_lowercase()) {
                Some(on) => parent.installed && *on,
                // (no plan entry: the parent's state, unless its Updates says the feature is off)
                None => parent.installed && sw.get(&format!("{PK}\\{}\\Updates", parent.identity), un)?.and_then(|d| d.as_dword()) != Some(0xff),
            };
            let st: u32 = if on { 0x70 } else { 0x40 };
            // an edition (releaseType Product) a wrapper liberates owns itself
            let product = planned.get(child).is_some_and(|&i| owner_pkgs[i].mum.release_type.eq_ignore_ascii_case("Product"));
            let owner = if product && g == "liberate" { &child_name } else { &parent.identity };
            sw.set(&format!("{PK}\\{child_name}\\Owners"), owner, &RegData::dword((hi_of(g) << 16) | st))?;
            n_owners += 1;
        }
    }
    // A superseded owner's update whose parent feature goes too (NeedsParent) and that is staged by
    // disposition (`<applicable disposition="staged">` or `<selectable disposition="staged">`) is
    // planned Staged while its hidden child package is still Installed: the child executes to Staged
    // first and the later supersede pass can only lower a target, never raise it
    // (CCbsUpdate::GetApplicableSelectableState, "Limiting package Target state for superseded
    // package"; reference/cbscore/STAGED.md: 2/2 Staged, 857/857 Superseded). The owner value keeps
    // the update's final state: Staged when the parent is a local update of the owner (it stays
    // NeedsParent), Superseded for a remote parent.
    // child key -> (owner name lower case, local parent)
    let mut clipped: std::collections::HashMap<String, (String, bool)> = std::collections::HashMap::new();
    // the manifests of the image's packages (package key, manifest), in key order
    let mut old_mums: Vec<(String, crate::cbs::Mum)> = Vec::new();
    {
        let pkg_dir = lean11_wim::resolve_ci(root, "Windows/servicing/Packages");
        if let Some(dir) = &pkg_dir {
            let mut keys: Vec<(&String, &String)> = existing.iter().collect();
            keys.sort();
            for (k, name) in keys {
                if let Ok(t) = std::fs::read_to_string(dir.join(format!("{name}.mum")))
                    && let Ok(m) = crate::cbs::parse_mum(&t)
                {
                    old_mums.push((k.clone(), m));
                }
            }
        }
        // update name (lower case) -> packages declaring it
        let mut providers: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
        for (k, m) in &old_mums {
            for u in &m.updates {
                providers.entry(u.name.to_ascii_lowercase()).or_default().push(k.clone());
            }
        }
        let provided_gone = |n: &str| providers.get(&n.to_ascii_lowercase()).is_some_and(|v| v.iter().any(|p| gone.contains(p) && !planned.contains_key(p)));
        for (k, m) in &old_mums {
            if !gone.contains(k) || planned.contains_key(k) {
                continue;
            }
            for u in &m.updates {
                let staged = u.applicable_disposition.eq_ignore_ascii_case("staged") || (u.selectable && u.disposition.eq_ignore_ascii_case("staged"));
                let needs_parent = u.detect_parents.iter().chain(u.detect_updates.iter()).any(|n| provided_gone(n));
                if !staged || !needs_parent {
                    continue;
                }
                let local = u.detect_updates.iter().any(|n| m.updates.iter().any(|x| x.name.eq_ignore_ascii_case(n)));
                for c in &u.packages {
                    let lang = if c.lang.eq_ignore_ascii_case("neutral") { "" } else { &c.lang };
                    let ck = format!("{}~{}~{}~{}", c.name, c.arch, lang, c.version).to_ascii_lowercase();
                    clipped.insert(ck, (existing[k].to_ascii_lowercase(), local));
                }
            }
        }
    }
    // owner values a replaced or dropped package holds on any package are superseded too
    let gone_names: std::collections::HashSet<String> = existing.iter().filter(|(k, _)| gone.contains(*k) && !planned.contains_key(*k)).map(|(_, n)| n.to_ascii_lowercase()).collect();
    for name in existing.values() {
        let opath = format!("{PK}\\{name}\\Owners");
        let Some(node) = sw.key(&opath)? else { continue };
        for (o, d) in sw.values(node) {
            // (a liberating wrapper's ownership stays, and so does a package's ownership of itself)
            if gone_names.contains(&o.to_ascii_lowercase())
                && !o.eq_ignore_ascii_case(name)
                && let Some(v) = d.as_dword()
                && v & 0xff == 0x70
                && v >> 16 != 4
            {
                let st = match clipped.get(&pkg_key(name)) {
                    Some((owner, true)) if owner.eq_ignore_ascii_case(&o) => 0x40,
                    _ => 0x50,
                };
                sw.set(&opath, &o, &RegData::dword((v & !0xff) | st))?;
            }
        }
    }
    // replaced and dropped packages are superseded
    for (k, name) in &existing {
        if !gone.contains(k) || planned.contains_key(k) {
            continue;
        }
        let path = format!("{PK}\\{name}");
        // (its Owners values only change when the owner itself is superseded, see above)
        if sw.get(&path, "CurrentState")?.and_then(|d| d.as_dword()) == Some(0x70) {
            sw.set(&path, "CurrentState", &RegData::dword(if clipped.contains_key(k) { 0x40 } else { 0x50 }))?;
            n_sup += 1;
        }
    }
    // CBS targets a package at the lower of its applicability and what its owners ask for. A staged
    // package the update drops (no new version replaces it) whose owners are all superseded becomes
    // Superseded when nothing else limits it to Staged: every detect parent is installed, or has
    // integrate="standalone" (a standalone parent that is not installed counts as missing and is
    // ignored: "Standalone integration and parent is missing, ignore this parent") (25H2:
    // NetFx3-OnDemand-Package-Wrapper de-DE 6584, owned by the old LCU only, 0x40 -> 0x50). A language
    // pack whose parent feature is staged stays Staged (Lxss-Package de-DE and 28 more), and so does
    // a staged package a new version replaces (25H2: 207, HyperV-Chipset-Package 5074 and others).
    let replaced_keys: std::collections::HashSet<String> = owner_pkgs.iter().filter_map(|p| p.prev.as_deref()).map(pkg_key).collect();
    let state_of = |sw: &lean11_hive::Hive, name: &str| -> Result<Option<u32>> { Ok(sw.get(&format!("{PK}\\{name}"), "CurrentState")?.and_then(|d| d.as_dword())) };
    // family (name~arch~lang, lower case) -> package keys of the image and of the update's new
    // packages (a parent the update replaces counts with its installed new version); key -> name
    let mut fam_keys: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    let mut key_name: std::collections::HashMap<String, String> = existing.iter().map(|(k, n)| (k.clone(), n.clone())).collect();
    for p in owner_pkgs {
        key_name.entry(pkg_key(&p.identity)).or_insert_with(|| p.identity.clone());
    }
    for k in key_name.keys() {
        if let Some((fam, _)) = k.rsplit_once('~') {
            fam_keys.entry(fam.to_string()).or_default().push(k.clone());
        }
    }
    let ref_fam = |r: &crate::cbs::AsmRef| {
        let lang = if r.lang.eq_ignore_ascii_case("neutral") { "" } else { &r.lang };
        format!("{}~{}~{}", r.name, r.arch, lang).to_ascii_lowercase()
    };
    for (k, m) in &old_mums {
        if !gone.contains(k) || planned.contains_key(k) || clipped.contains_key(k) || replaced_keys.contains(k) {
            continue;
        }
        let name = &existing[k];
        if state_of(sw, name)? != Some(0x40) {
            continue;
        }
        // (what the owners ask for now: Superseded only when the highest owner value is; owners that
        // are staged themselves keep it Staged, 24H2: PAW-merged-Package under the staged PAW-Package)
        let Some(onode) = sw.key(&format!("{PK}\\{name}\\Owners"))? else { continue };
        if sw.values(onode).iter().filter_map(|(_, d)| d.as_dword()).map(|v| v & 0xff).max() != Some(0x50) {
            continue;
        }
        let mut installable = true;
        for r in &m.parents {
            if r.integrate.eq_ignore_ascii_case("standalone") {
                continue;
            }
            let present: Vec<&String> = fam_keys.get(&ref_fam(r)).map(|v| v.iter().collect()).unwrap_or_default();
            if present.is_empty() {
                installable = false;
                continue;
            }
            let mut any_installed = false;
            for pk in present {
                any_installed |= state_of(sw, &key_name[pk])? == Some(0x70);
            }
            installable &= any_installed;
        }
        if installable {
            sw.set(&format!("{PK}\\{name}"), "CurrentState", &RegData::dword(0x50))?;
            n_sup += 1;
        }
    }
    // the update's root package is a MumX container (its .mum files live in the MumX archive);
    // the servicing sessions (stack stage + install, update stage + install) advance the sequence
    // (only the installed one, which has the MumX archive: a combined session's staged checkpoint root
    // is a baseline package, a container entry for it makes DISM /ScanHealth report "CBS MumX Missing")
    for p in owner_pkgs.iter().filter(|p| is_mumx_container(&p.identity, p.installed)) {
        let k = format!("{CBS}\\MumXContainers\\{}", p.identity);
        sw.set(&k, "ContainerName", &RegData::sz(&p.identity))?;
        sw.set(&k, "VerifySignature", &RegData::dword(1))?;
    }
    if let Some(n) = sw.get(CBS, "NextExecutionSequence")?.and_then(|d| d.as_dword()) {
        // (the servicing stack is two sessions, the update two, an express or plain CAB update one;
        // WinPE images take only the servicing stack of a cumulative update)
        let ssu = if owner_pkgs.iter().any(|p| p.ssu) { 2 } else { 0 };
        let main = if !owner_pkgs.iter().any(|p| !p.ssu) { 0 } else if express_cab.is_some() { 1 } else { 2 };
        let sessions = ssu + main;
        sw.set(CBS, "NextExecutionSequence", &RegData::dword(n + sessions))?;
    }
    let now = {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        // CBS writes UTC as yyyy/mm/dd/hh:mm:ss
        let (days, rem) = ((secs / 86400) as i64, secs % 86400);
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        format!("{y:04}/{m:02}/{d:02}/{:02}:{:02}:{:02}", rem / 3600, rem % 3600 / 60, rem % 60)
    };
    sw.set(CBS, "LastModified_UTC", &RegData::sz(&now))?;
    // CbsReportFodInventory at the end of the session (CbsGenerateFodInventoryHash): the
    // CapabilityIndex children in subkey-index order, their values (package key forms) in value-list
    // order; the filter drops packages whose CurrentState < 0x60 with RemoveAt but still advances
    // its index (the entry after a removed one is not checked); versionless ids sorted
    // case-insensitively, joined with ';', SHA-256 over UTF-16LE, first DWORD (little endian).
    // reference/cbscore/FODORDER.md: 86/86 removals and 0x50f7b994 like DISM.
    let fod_hash: Option<u32> = match sw.key(&format!("{CBS}\\CapabilityIndex"))? {
        Some(ci) => {
            let mut arr: Vec<String> = Vec::new();
            for (_, child) in sw.children(ci) {
                arr.extend(sw.values(child).into_iter().map(|(n, _)| n));
            }
            let bad = |n: &str| -> Result<bool> { Ok(sw.get(&format!("{PK}\\{n}"), "CurrentState")?.and_then(|d| d.as_dword()).unwrap_or(0x70) < 0x60) };
            let mut i = 0;
            while i < arr.len() {
                if bad(&arr[i])? {
                    arr.remove(i);
                }
                i += 1;
            }
            let norm_lang = |l: &str| -> String {
                if l.eq_ignore_ascii_case("neutral") || l.eq_ignore_ascii_case("none") {
                    return String::new();
                }
                match l.split_once('-') {
                    Some((a, b)) => format!("{}-{}", a.to_lowercase(), b.to_uppercase()),
                    None => l.to_lowercase(),
                }
            };
            let mut ids: Vec<String> = arr
                .iter()
                .filter_map(|p| {
                    let f: Vec<&str> = p.split('~').collect();
                    (f.len() == 5).then(|| format!("{}~{}~{}~{}~0.0.0.0", f[0], f[1].to_lowercase(), f[2].to_lowercase(), norm_lang(f[3])))
                })
                .collect();
            ids.sort_by_key(|x| x.to_lowercase());
            let joined: Vec<u8> = ids.join(";").encode_utf16().flat_map(u16::to_le_bytes).collect();
            let d = <sha2::Sha256 as sha2::Digest>::digest(&joined);
            Some(u32::from_le_bytes([d[0], d[1], d[2], d[3]]))
        }
        None => None,
    };
    let old_hash = sw.get(CBS, "FodInventoryHash")?.and_then(|d| d.as_dword());
    if let Some(h) = fod_hash {
        sw.set(CBS, "FodInventoryHash", &RegData::dword(h))?;
    }
    // `FodInventoryTimestamp` = days since 1980 (UTC) is written again when it is older than 30 days
    // or the hash changed (GetDaysSince1980)
    // (an image without one gets it with its first hash: 24H2 RTM base, DISM writes both)
    {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        // 1980-01-01 is 315532800 s after the Unix epoch
        let days = (secs.saturating_sub(315_532_800) / 86_400) as u32;
        match sw.get(CBS, "FodInventoryTimestamp")?.and_then(|d| d.as_dword()) {
            Some(old) if days.wrapping_sub(old) >= 30 || (fod_hash.is_some() && fod_hash != old_hash) => {
                sw.set(CBS, "FodInventoryTimestamp", &RegData::dword(days))?;
            }
            None if fod_hash.is_some() => sw.set(CBS, "FodInventoryTimestamp", &RegData::dword(days))?,
            _ => {}
        }
    }
    // the cumulative update's reoffer flag, written as 0 by a current servicing stack where the
    // image has none yet (24H2 RTM base; 25H2/26H2 bases already carry LCUReoffer = 0)
    if sw.get(CBS, "LCUReoffer")?.is_none() {
        sw.set(CBS, "LCUReoffer", &RegData::dword(0))?;
    }
    // reoffer of the cumulative update: an enable session that installs packages from a source
    // ("FOD install detected; evaluating reoffer", NetFx3) sets it, so Windows Update offers the
    // LCU again for the feature's content; installing a cumulative update clears it ("Reoffer flag
    // cleared", refnfx-b: NetFx3, then the LCU)
    {
        const TI: &str = "Microsoft\\Windows NT\\CurrentVersion\\Update\\TargetingInfo\\Installed\\Client.OS.rs2.amd64";
        let fod = enable_session && owner_pkgs.iter().any(|p| !existing.contains_key(&pkg_key(&p.identity)));
        let lcu = !enable_session && owner_pkgs.iter().any(|p| p.identity.to_ascii_lowercase().starts_with("package_for_rollupfix~"));
        if fod {
            sw.set(CBS, "LCUReoffer", &RegData::dword(1))?;
            if sw.key(TI)?.is_some() {
                sw.set(TI, "ReofferUpdate", &RegData::sz("1"))?;
            }
        } else if lcu {
            if sw.get(CBS, "LCUReoffer")?.and_then(|d| d.as_dword()) == Some(1) {
                sw.set(CBS, "LCUReoffer", &RegData::dword(0))?;
            }
            if let Some(node) = sw.key(TI)? {
                sw.retain_values(node, |k, _| !k.eq_ignore_ascii_case("ReofferUpdate"))?;
            }
        }
    }
    sw.set(&format!("{CBS}\\Notifications"), "LastModified_UTC", &RegData::sz(&now))?;
    // driver packages changed: the driver operation queue switches to the other one of its two
    // (`Current` 0 <-> 1, CbsCore rejects any other value: "Invalid driver operation current key
    // value", 0x800f081a, 24H2 checkpoint + LCU test) and the previous queue's empty slot
    // (DriverOperations\<old Current>) is gone
    if owner_pkgs.iter().any(|p| !existing.contains_key(&pkg_key(&p.identity)) && p.mum.updates.iter().any(|u| !u.drivers.is_empty())) {
        let dk = format!("{CBS}\\DriverOperations");
        let cur = sw.get(&dk, "Current")?.and_then(|d| d.as_dword()).unwrap_or(0);
        if let Some(slot) = sw.key(&format!("{dk}\\{cur}"))?
            && sw.children(slot).is_empty()
            && sw.values(slot).is_empty()
        {
            sw.delete_node(slot)?;
        }
        sw.set(&dk, "Current", &RegData::dword(u32::from(cur == 0)))?;
    } else if express_cab.is_some() {
        // (a DISM session without driver changes opens the current operation slot: DriverOperations\1)
        let dk = format!("{CBS}\\DriverOperations");
        if let Some(cur) = sw.get(&dk, "Current")?.and_then(|d| d.as_dword()) {
            sw.create_key(&format!("{dk}\\{cur}"))?;
        }
    }
    // the servicing stack in use: `<version>` = %SystemRoot%\winsxs\<stack component>
    if let Some(stack) = ssu_stack {
        let vk = format!("{CBS}\\Version");
        if let Some(node) = sw.key(&vk)? {
            sw.retain_values(node, |_, _| false)?;
        }
        let ver = stack.split('_').nth(3).unwrap_or("");
        sw.set(&vk, ver, &RegData { kind: 2, data: format!("%SystemRoot%\\winsxs\\{stack}").encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() })?;
        // the 32-bit view lists only the same stack version (its x86 stack component writes it)
        if let Some(node) = sw.key(&format!("WOW6432Node\\{vk}"))? {
            sw.retain_values(node, |n, _| n.eq_ignore_ascii_case(ver))?;
        }
    }
    Ok(format!("packages: {n_new} new, {n_staged_inst} staged ones installed, {n_owners} owner values, {n_sup} superseded"))
}

/// The registry of the components the update installs and uninstalls (component manifests): the
/// newly installed components write their keys and values; an uninstalled component's values and
/// keys go unless a newly installed one declares them (DISM reference: all 575 deleted keys and 653
/// deleted values). SOFTWARE is written by write_software_hive first; SYSTEM is copied here.
pub fn write_manifest_registry(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    old_xml: &(dyn Fn(&str) -> Option<String> + Sync),
    csi_pos: &std::collections::HashMap<u64, usize>,
    aiq: &AiQueueOrder,
) -> Result<(String, Vec<RemovedReg>, Vec<DeclaredReg>)> {
    let base_co = lean11_hive::Hive::open(
        &lean11_wim::resolve_ci(root, "Windows/System32/config/COMPONENTS").ok_or_else(|| anyhow::anyhow!("image has no COMPONENTS hive"))?,
        false,
    )?;
    let new_co = lean11_hive::Hive::open(&out.join("Windows/System32/config/COMPONENTS"), false)?;
    let before_ids = installed_components(&base_co)?;
    let before: std::collections::HashSet<String> = before_ids.keys().map(|k| k.to_ascii_lowercase()).collect();
    let after_ids = installed_components(&new_co)?;
    let after: std::collections::HashMap<String, String> = after_ids.keys().map(|k| (k.to_ascii_lowercase(), k.clone())).collect();
    let new_xml = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned())
    };
    // (analysis: LEAN11_AIQ_DUMP=<dir> writes the manifests of the installed and the removed
    // components with their change-list position, input of the advanced installer queue model)
    if let Ok(dir) = std::env::var("LEAN11_AIQ_DUMP") {
        let mut target = std::path::PathBuf::from(&dir);
        let mut n = 1;
        while target.exists() {
            n += 1;
            target = std::path::PathBuf::from(format!("{dir}.{n}"));
        }
        let _ = std::fs::create_dir_all(target.join("m"));
        let mut index = String::new();
        for (l, c) in &after {
            if before.contains(l) {
                continue;
            }
            if let Some(x) = new_xml(c) {
                index.push_str(&format!("new\t{c}\t{}\n", csi_position(csi_pos, &x)));
                let _ = std::fs::write(target.join("m").join(format!("new_{c}.manifest")), &x);
            }
        }
        for c in before_ids.keys() {
            if after.contains_key(&c.to_ascii_lowercase()) {
                continue;
            }
            if let Some(x) = old_xml(c).or_else(|| new_xml(c)) {
                index.push_str(&format!("old\t{c}\t{}\n", csi_position(csi_pos, &x)));
                let _ = std::fs::write(target.join("m").join(format!("old_{c}.manifest")), &x);
            }
        }
        let _ = std::fs::write(target.join("index.tsv"), index);
    }
    let mut writes: Vec<crate::sxs_payload::RegistryKeyWrite> = Vec::new();
    let mut write_fam: Vec<String> = Vec::new();
    let mut old_conflicts: std::collections::HashSet<(String, String, String, String)> = std::collections::HashSet::new();
    let mut old_by_fam: std::collections::HashMap<(String, String, String, String), lean11_hive::RegData> = std::collections::HashMap::new();
    // values a replaced manifest declares more than once, differently (all of its declarations)
    let mut old_alts: std::collections::HashMap<(String, String, String, String), Vec<lean11_hive::RegData>> = std::collections::HashMap::new();
    // empty keys the replaced version declared too (left as the image has them)
    let mut old_keys: std::collections::HashSet<(String, String, String)> = std::collections::HashSet::new();
    let mut svc_add: Vec<(String, String, String, bool)> = Vec::new();
    // (each entry's position in the advanced installer queue, then in the CSI change list:
    // services join a group in the order the SvcHost midground installer runs; DISM 25H2
    // netsvcsRedirectionGuard XblAuthManager, lfsvc, shpamsvc)
    let mut svc_at: Vec<(usize, usize)> = Vec::new();
    let mut svc_del: Vec<(String, String, String, bool)> = Vec::new();
    // (component family of each svc_add / svc_del entry)
    let mut svc_add_fam: Vec<String> = Vec::new();
    let mut svc_del_fam: Vec<String> = Vec::new();
    const SVCHOST: &str = "Microsoft\\Windows NT\\CurrentVersion\\Svchost";
    let is_wow = |c: &str| {
        let l = c.to_ascii_lowercase();
        l.starts_with("wow64_") || l.starts_with("x86_")
    };
    let svc_path = |c: &str| if is_wow(c) { format!("WOW6432Node\\{SVCHOST}") } else { SVCHOST.to_string() };
    // deterministic order where values collide: WOW64 first (native wins shared keys), then per
    // component family by ascending version (the highest version wins)
    let version_of = |c: &str| -> Vec<u64> {
        let parts: Vec<&str> = c.rsplitn(4, '_').collect();
        parts.get(2).map(|v| v.split('.').map(|n| n.parse().unwrap_or(0)).collect()).unwrap_or_default()
    };
    let family_of = |c: &str| -> String {
        let l = c.to_ascii_lowercase();
        let parts: Vec<&str> = l.rsplitn(4, '_').collect();
        if parts.len() == 4 { format!("{}_{}", parts[3], parts[1]) } else { l }
    };
    let mut new_list: Vec<&String> = after.iter().filter(|(l, _)| !before.contains(*l)).map(|(_, c)| c).collect();
    new_list.sort_by_cached_key(|c| (!is_wow(c), family_of(c), version_of(c), c.to_ascii_lowercase()));
    // highest version per family among the components that stay installed
    let mut kept_max: std::collections::HashMap<String, Vec<u64>> = std::collections::HashMap::new();
    for (l, c) in &after {
        if before.contains(l) {
            let v = version_of(c);
            let e = kept_max.entry(family_of(c)).or_default();
            if v > *e {
                *e = v;
            }
        }
    }
    // (the new driver packages' own registry, for DeclaredReg)
    let mut driver_writes: Vec<crate::sxs_payload::RegistryKeyWrite> = Vec::new();
    // (the manifests are read and parsed in parallel, consumed in order: HL-313)
    type ParsedReg = Result<(Vec<crate::sxs_payload::RegistryKeyWrite>, Vec<crate::sxs_payload::RegistryKeyWrite>, Vec<(String, String, bool)>, usize)>;
    let parsed_new: Vec<Option<ParsedReg>> = crate::prefetch::par_map(&new_list, |c| {
        let x = new_xml(c)?;
        Some((|| {
            let dw = if x.contains("dualModeDriver") { crate::sxs_payload::manifest_registry_with(&x, true)? } else { Vec::new() };
            Ok((dw, crate::sxs_payload::manifest_registry(&x)?, crate::sxs_payload::svchost_groups(&x)?, csi_position(csi_pos, &x)))
        })())
    });
    for (c, parsed) in new_list.into_iter().zip(parsed_new) {
        if let Some(parsed) = parsed {
            let (dw, mut ws, groups, pos) = parsed?;
            driver_writes.extend(dw);
            // a lower version line of a family whose higher version stays installed does not take
            // over the service the higher one declares (NetFx3: netfx-wcf-tcpportsharing 3.0 next
            // to 4.0, DISM keeps NetTcpPortSharing's v4.0.30319 ImagePath and gives the Winners
            // line 3.0 no default)
            if kept_max.get(&family_of(c)).is_some_and(|m| m.get(..2) > version_of(c).get(..2)) {
                ws.retain(|w| !w.service_data);
            }
            write_fam.extend(std::iter::repeat_n(family_of(c), ws.len()));
            writes.extend(ws);
            let p = svc_path(c);
            let at = (aiq.position(crate::aiqueue::SVCHOST, c), pos);
            for (g, s, f) in groups {
                svc_add.push((p.clone(), g, s, f));
                svc_at.push(at);
                svc_add_fam.push(family_of(c));
            }
        }
    }
    let mut removes: Vec<crate::sxs_payload::RegistryKeyWrite> = Vec::new();
    let comps_node = base_co.key("DerivedData\\Components")?;
    let base_names: std::collections::HashMap<String, String> = match comps_node {
        Some(n) => base_co.children(n).into_iter().map(|(k, _)| (k.to_ascii_lowercase(), k)).collect(),
        None => Default::default(),
    };
    // (HashSet order as before; parsed in parallel, consumed in that order)
    let gone_list: Vec<String> = before.iter().filter(|l| !after.contains_key(*l)).map(|l| base_names.get(l).cloned().unwrap_or_else(|| l.clone())).collect();
    let parsed_gone: Vec<Option<Result<(Vec<crate::sxs_payload::RegistryKeyWrite>, Vec<(String, String, bool)>)>>> = crate::prefetch::par_map(&gone_list, |c| {
        let x = old_xml(c).or_else(|| new_xml(c))?;
        Some((|| Ok((crate::sxs_payload::manifest_registry(&x)?, crate::sxs_payload::svchost_groups(&x)?)))())
    });
    for (c, parsed) in gone_list.into_iter().zip(parsed_gone) {
        if let Some(parsed) = parsed {
            let (ws, groups) = parsed?;
            let fam = family_of(&c);
            // (a value one manifest declares twice, differently, e.g. under two spellings of the key:
            // the image holds the last declaration and a new version declaring any of them leaves it
            // alone; 24H2 usbredirectorclient 26100.1 TsUsbFlt "System32\\drivers\\TsUsbFlt.sys"
            // and tsusbflt "system32\\drivers\\tsusbflt.sys", 2894 only the first: DISM keeps the
            // lowercase ImagePath)
            let mut within: std::collections::HashMap<(String, String, String, String), Vec<lean11_hive::RegData>> = Default::default();
            for w in &ws {
                for (n, d) in &w.values {
                    within.entry((fam.clone(), w.hive.to_string(), w.path.to_ascii_lowercase(), n.to_ascii_lowercase())).or_default().push(d.clone());
                }
            }
            for (key, vals) in &within {
                if vals.iter().any(|v| v != &vals[0]) {
                    old_alts.entry(key.clone()).or_default().extend(vals.iter().cloned());
                }
            }
            let mut last_done: std::collections::HashSet<(String, String, String, String)> = Default::default();
            for w in ws.iter().rev() {
                if w.values.is_empty() {
                    old_keys.insert((fam.clone(), w.hive.to_string(), w.path.to_ascii_lowercase()));
                }
                for (n, d) in w.values.iter().rev() {
                    // replaced versions that disagree: no "unchanged" shortcut for that value
                    let key = (fam.clone(), w.hive.to_string(), w.path.to_ascii_lowercase(), n.to_ascii_lowercase());
                    // (only the manifest's last declaration of a value counts as its value)
                    if !last_done.insert(key.clone()) {
                        continue;
                    }
                    if old_conflicts.contains(&key) {
                        continue;
                    }
                    match old_by_fam.get(&key) {
                        Some(prev) if prev != d => {
                            old_by_fam.remove(&key);
                            old_conflicts.insert(key);
                        }
                        Some(_) => {}
                        None => {
                            old_by_fam.insert(key, d.clone());
                        }
                    }
                }
            }
            removes.extend(ws);
            let p = svc_path(&c);
            for (g, s, f) in groups {
                svc_del.push((p.clone(), g, s, f));
                svc_del_fam.push(fam.clone());
            }
        }
    }
    // an installed base version that stays installed but loses its family to a new version is
    // replaced like a removed one (its registry is deprojected): 24H2 .NET 4.8.1 RTM
    // netfx4-clr_dll 4.0.15912 next to the CU's 4.0.15920.125, Active Setup
    // {48C478DA-C541-30C5-BB40-2249FE46DE6A} goes (only the base's winner of the same family,
    // identity name and major.minor line)
    {
        let id_name = |identity: &str| identity.split(',').next().unwrap_or("").trim().to_ascii_lowercase();
        let line = |k: &str| version_of(k).into_iter().take(2).collect::<Vec<_>>();
        let mut base_best: std::collections::HashMap<(String, String, Vec<u64>), &String> = Default::default();
        for (k, identity) in &before_ids {
            if !after.contains_key(&k.to_ascii_lowercase()) {
                continue;
            }
            let key = (family_of(k), id_name(identity), line(k));
            // (equal versions: the greater key, independent of the map's order)
            match base_best.get(&key) {
                Some(b) if (version_of(b), b.to_ascii_lowercase()) >= (version_of(k), k.to_ascii_lowercase()) => {}
                _ => {
                    base_best.insert(key, k);
                }
            }
        }
        let mut news: Vec<(&String, &String)> = after_ids.iter().filter(|(k, _)| !before.contains(&k.to_ascii_lowercase())).collect();
        news.sort();
        let mut done: std::collections::HashSet<String> = Default::default();
        for (k, identity) in news {
            let key = (family_of(k), id_name(identity), line(k));
            let Some(old) = base_best.get(&key).copied() else { continue };
            if version_of(old) >= version_of(k) || !done.insert(old.to_ascii_lowercase()) {
                continue;
            }
            let Some(x) = old_xml(old) else { continue };
            let ws = crate::sxs_payload::manifest_registry(&x)?;
            let fam = family_of(old);
            // (a value one manifest declares twice, differently, e.g. under two spellings of the key:
            // the image holds the last declaration and a new version declaring any of them leaves it
            // alone; 24H2 usbredirectorclient 26100.1 TsUsbFlt "System32\\drivers\\TsUsbFlt.sys"
            // and tsusbflt "system32\\drivers\\tsusbflt.sys", 2894 only the first: DISM keeps the
            // lowercase ImagePath)
            let mut within: std::collections::HashMap<(String, String, String, String), Vec<lean11_hive::RegData>> = Default::default();
            for w in &ws {
                for (n, d) in &w.values {
                    within.entry((fam.clone(), w.hive.to_string(), w.path.to_ascii_lowercase(), n.to_ascii_lowercase())).or_default().push(d.clone());
                }
            }
            for (key, vals) in &within {
                if vals.iter().any(|v| v != &vals[0]) {
                    old_alts.entry(key.clone()).or_default().extend(vals.iter().cloned());
                }
            }
            let mut last_done: std::collections::HashSet<(String, String, String, String)> = Default::default();
            for w in ws.iter().rev() {
                if w.values.is_empty() {
                    old_keys.insert((fam.clone(), w.hive.to_string(), w.path.to_ascii_lowercase()));
                }
                for (n, d) in w.values.iter().rev() {
                    let key = (fam.clone(), w.hive.to_string(), w.path.to_ascii_lowercase(), n.to_ascii_lowercase());
                    // (only the manifest's last declaration of a value counts as its value)
                    if !last_done.insert(key.clone()) {
                        continue;
                    }
                    if old_conflicts.contains(&key) {
                        continue;
                    }
                    match old_by_fam.get(&key) {
                        Some(prev) if prev != d => {
                            old_by_fam.remove(&key);
                            old_conflicts.insert(key);
                        }
                        Some(_) => {}
                        None => {
                            old_by_fam.insert(key, d.clone());
                        }
                    }
                }
            }
            removes.extend(ws);
            let p = svc_path(old);
            for (g, s, f) in crate::sxs_payload::svchost_groups(&x)? {
                svc_del.push((p.clone(), g, s, f));
                svc_del_fam.push(fam.clone());
            }
        }
    }
    // a removed component whose family keeps an installed version (no new one in the update): the
    // winner falls back to the highest one, whose values are written again and stay (.NET Memory
    // Cache 4.0 performance counters of the superseded rollup 9347 -> RTM 4.0.15912, KB5137006)
    {
        // (family by key and identity name: abbreviated keys collide)
        let id_name = |identity: &str| identity.split(',').next().unwrap_or("").trim().to_ascii_lowercase();
        let new_fams: std::collections::HashSet<(String, String)> =
            after_ids.iter().filter(|(k, _)| !before.contains(&k.to_ascii_lowercase())).map(|(k, identity)| (family_of(k), id_name(identity))).collect();
        let mut remaining: std::collections::HashMap<(String, String), Vec<&String>> = Default::default();
        for (k, identity) in &after_ids {
            if before.contains(&k.to_ascii_lowercase()) {
                remaining.entry((family_of(k), id_name(identity))).or_default().push(k);
            }
        }
        let mut done: std::collections::HashSet<String> = Default::default();
        let mut gone: Vec<&String> = before_ids.keys().filter(|k| !after.contains_key(&k.to_ascii_lowercase())).collect();
        gone.sort();
        // (written before the new components' values: those win where both declare a value)
        let (mut fb_writes, mut fb_fam) = (Vec::new(), Vec::new());
        for c in gone {
            let fam = family_of(c);
            let key = (fam.clone(), id_name(&before_ids[c]));
            if new_fams.contains(&key) {
                continue;
            }
            let Some(best) = remaining.get(&key).and_then(|v| v.iter().copied().max_by_key(|x| (version_of(x), x.to_ascii_lowercase()))) else { continue };
            if !done.insert(best.to_ascii_lowercase()) {
                continue;
            }
            match crate::cbs::manifest_text(root, best) {
                Ok(x) => {
                    let ws = crate::sxs_payload::manifest_registry(&x)?;
                    fb_fam.extend(std::iter::repeat_n(fam.clone(), ws.len()));
                    fb_writes.extend(ws);
                    let p = svc_path(best);
                    let at = (aiq.position(crate::aiqueue::SVCHOST, best), csi_position(csi_pos, &x));
                    for (g, s, f) in crate::sxs_payload::svchost_groups(&x)? {
                        svc_add.push((p.clone(), g, s, f));
                        svc_at.push(at);
                        svc_add_fam.push(fam.clone());
                    }
                }
                Err(e) => log::warn!("registry fallback {best}: manifest not readable: {e:#}"),
            }
        }
        fb_writes.append(&mut writes);
        writes = fb_writes;
        fb_fam.append(&mut write_fam);
        write_fam = fb_fam;
    }
    // what the new components declare stays
    let mut kept: std::collections::HashMap<(String, String), std::collections::HashSet<String>> = std::collections::HashMap::new();
    // REG_MULTI_SZ values are shared: each component owns its strings in them
    let mut new_multi: std::collections::HashMap<(String, String, String), std::collections::HashSet<String>> = std::collections::HashMap::new();
    for w in &writes {
        kept.entry((w.hive.to_string(), w.path.to_ascii_lowercase())).or_default().extend(w.values.iter().map(|(n, _)| n.to_ascii_lowercase()));
        for (n, d) in &w.values {
            if d.kind == 7 {
                new_multi.entry((w.hive.to_string(), w.path.to_ascii_lowercase(), n.to_ascii_lowercase())).or_default().extend(multi_sz(&d.data).into_iter().map(|x| x.to_ascii_lowercase()));
            }
        }
    }
    let sys_src = lean11_wim::resolve_ci(root, "Windows/System32/config/SYSTEM").ok_or_else(|| anyhow::anyhow!("image has no SYSTEM hive"))?;
    let sys_dst = out.join("Windows/System32/config/SYSTEM");
    std::fs::copy(&sys_src, &sys_dst)?;
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let mut sys = lean11_hive::Hive::open(&sys_dst, true)?;
    // HKEY_CURRENT_USER: the default profile's hive, only when a component writes there
    let mut usr = match lean11_wim::resolve_ci(root, "Users/Default/NTUSER.DAT") {
        Some(src) if writes.iter().chain(removes.iter()).any(|w| w.hive == "NTUSER") => {
            let dst = out.join("Users/Default/NTUSER.DAT");
            std::fs::create_dir_all(dst.parent().unwrap())?;
            std::fs::copy(&src, &dst)?;
            Some(lean11_hive::Hive::open(&dst, true)?)
        }
        _ => None,
    };
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    let (mut n_del_v, mut n_del_k, mut n_set) = (0usize, 0usize, 0usize);
    let mut removed: Vec<RemovedReg> = Vec::new();
    // registry differ: a value the replaced component declared with the same data is left as the
    // image has it (other installers may have changed it since, e.g. lodctr, the events installer)
    let mut n_same = 0usize;
    let written_under: Vec<(&str, String)> = writes.iter().map(|w| (w.hive, w.path.replace("{CurrentControlSet}", &ccs).to_ascii_lowercase())).collect();
    // deepest keys first, so emptied parents can go too
    removes.sort_by_key(|w| std::cmp::Reverse(w.path.matches('\\').count()));
    for w in &removes {
        let k = (w.hive.to_string(), w.path.to_ascii_lowercase());
        let h = match w.hive {
            "SYSTEM" => &mut sys,
            "NTUSER" => match usr.as_mut() {
                Some(u) => u,
                None => continue,
            },
            _ => &mut sw,
        };
        let path = w.path.replace("{CurrentControlSet}", &ccs);
        let Some(node) = h.key(&path)? else { continue };
        let keep = kept.get(&k);
        // shared multi-strings lose only the old component's strings
        for (n, d) in w.values.iter().filter(|(_, d)| d.kind == 7) {
            let Some(cur) = h.value(node, n)? else { continue };
            if cur.kind != 7 {
                continue;
            }
            let theirs: std::collections::HashSet<String> = multi_sz(&d.data).into_iter().map(|x| x.to_ascii_lowercase()).collect();
            let still = new_multi.get(&(w.hive.to_string(), w.path.to_ascii_lowercase(), n.to_ascii_lowercase()));
            let all = multi_sz(&cur.data);
            let rest: Vec<String> = all.iter().filter(|x| {
                let l = x.to_ascii_lowercase();
                !theirs.contains(&l) || still.is_some_and(|s| s.contains(&l))
            }).cloned().collect();
            if rest.len() == all.len() {
                // none of the old component's strings: the value stays as it is
                continue;
            }
            if rest.is_empty() {
                h.retain_values(node, |name, _| !name.eq_ignore_ascii_case(n))?;
                n_del_v += 1;
            } else {
                h.set_at(node, n, &multi_sz_data(&rest))?;
            }
        }
        let own: std::collections::HashSet<String> = w.values.iter().filter(|(_, d)| d.kind != 7).map(|(n, _)| n.to_ascii_lowercase()).collect();
        for (n, _) in h.values(node) {
            let l = n.to_ascii_lowercase();
            if own.contains(&l) && !keep.is_some_and(|s| s.contains(&l)) {
                removed.push(RemovedReg { hive: w.hive, path: path.clone(), value: Some(n) });
            }
        }
        n_del_v += h.retain_values(node, |n, _| !own.contains(&n.to_ascii_lowercase()) || keep.is_some_and(|s| s.contains(&n.to_ascii_lowercase())))?;
        if keep.is_none() && h.children(node).is_empty() && h.values(node).is_empty() {
            h.delete_node(node)?;
            removed.push(RemovedReg { hive: w.hive, path: path.clone(), value: None });
            n_del_k += 1;
            // implicit parents the removal leaves empty go too (unless something new lives below)
            let mut parent = path.as_str();
            while let Some(i) = parent.rfind('\\') {
                parent = &parent[..i];
                let pl = format!("{}\\", parent.to_ascii_lowercase());
                if !parent.contains('\\') || written_under.iter().any(|(hv, wp)| *hv == w.hive && (wp.starts_with(&pl) || *wp == pl[..pl.len() - 1])) {
                    break;
                }
                let Some(pn) = h.key(parent)? else { break };
                if !h.children(pn).is_empty() || !h.values(pn).is_empty() {
                    break;
                }
                h.delete_node(pn)?;
                removed.push(RemovedReg { hive: w.hive, path: parent.to_string(), value: None });
                n_del_k += 1;
            }
        }
    }
    // keys the new components declare with <registryKey> (not <serviceData>), by family
    let mut declared_by: std::collections::HashMap<(&str, String), std::collections::HashSet<&str>> = Default::default();
    for (w, fam) in writes.iter().zip(&write_fam) {
        if !w.service_data {
            declared_by.entry((w.hive, w.path.to_ascii_lowercase())).or_default().insert(fam.as_str());
        }
    }
    // keys the replaced versions declared, by family
    let old_decl: std::collections::HashSet<(String, String, String)> = old_by_fam
        .keys()
        .map(|(f, h, p, _)| (f.clone(), h.clone(), p.clone()))
        .chain(old_conflicts.iter().map(|(f, h, p, _)| (f.clone(), h.clone(), p.clone())))
        .chain(old_keys.iter().cloned())
        .collect();
    // values several new components of different families declare differently (native and WOW64
    // versions of one component writing a shared key)
    let mut decl_all: std::collections::HashMap<(&str, String, String), Vec<(&str, &lean11_hive::RegData)>> = Default::default();
    for (wi, w) in writes.iter().enumerate() {
        for (n, d) in &w.values {
            decl_all.entry((w.hive, w.path.to_ascii_lowercase(), n.to_ascii_lowercase())).or_default().push((write_fam[wi].as_str(), d));
        }
    }
    let clashing: std::collections::HashSet<(&str, String, String)> = decl_all
        .into_iter()
        .filter(|(_, v)| v.iter().any(|(f, d)| v.iter().any(|(g, e)| f != g && d != e)))
        .map(|(k, _)| k)
        .collect();
    for (wi, w) in writes.iter().enumerate() {
        // an existing service whose key another component family starts to declare keeps the
        // values of its own changed <serviceData> (DISM 24H2/25H2 TermService ImagePath stays
        // "-k NetworkService" while remoteconnectionmanager 9818/10068 declares "-k TerminalService":
        // the new staterepository declares TermService DependOnService; OneSyncSvc, whose key
        // mccs-aphostservice declared before too, takes mccs-standard-config's new start type)
        let pl = w.path.to_ascii_lowercase();
        let co_owned = w.service_data
            && declared_by.get(&(w.hive, pl.clone())).is_some_and(|fs| {
                fs.iter().any(|f| *f != write_fam[wi].as_str() && !old_decl.contains(&(f.to_string(), w.hive.to_string(), pl.clone())))
            });
        let h = match w.hive {
            "SYSTEM" => &mut sys,
            "NTUSER" => match usr.as_mut() {
                Some(u) => u,
                None => continue,
            },
            _ => &mut sw,
        };
        let path = w.path.replace("{CurrentControlSet}", &ccs);
        // (a key the previous version declared the same way stays as the image has it: the default
        // profile never got CTF\TIP\{DCBD6FA8...} of speech-userexperience)
        if w.values.is_empty() && !(w.hive == "NTUSER" && old_keys.contains(&(write_fam[wi].clone(), w.hive.to_string(), w.path.to_ascii_lowercase()))) {
            h.create_key(&path)?;
        }
        // a service's start type stays as configured once the service exists
        let is_service = {
            let l = w.path.to_ascii_lowercase();
            l.strip_prefix("{currentcontrolset}\\services\\").is_some_and(|r| !r.contains('\\'))
        };
        // whether the service existed before this write (not after writing its Start)
        let had_start = is_service && h.get(&path, "Start")?.is_some();
        for (n, d) in &w.values {
            // compared with the replaced version of the same component family
            let vkey = (write_fam[wi].clone(), w.hive.to_string(), w.path.to_ascii_lowercase(), n.to_ascii_lowercase());
            if old_by_fam.get(&vkey) == Some(d) || old_alts.get(&vkey).is_some_and(|v| v.contains(d)) {
                n_same += 1;
                continue;
            }
            if co_owned && had_start && old_by_fam.contains_key(&vkey) {
                n_same += 1;
                continue;
            }
            // a colliding value follows a component's changed declaration only while the image still
            // holds that component's replaced value (DISM 24H2 LCU 10248: Setup\WindowsFeatures\
            // WindowsMediaVersion stays at wow64 mediaplayer-core 8972 -> 10068, the amd64 9278 ->
            // 10248 is not written because the value was not 9278)
            if clashing.contains(&(w.hive, w.path.to_ascii_lowercase(), n.to_ascii_lowercase()))
                && let Some(o) = old_by_fam.get(&vkey)
                    && h.get(&path, n)?.as_ref() != Some(o) {
                        n_same += 1;
                        continue;
                    }
            // an existing service: its start type and
            // dependencies follow a changed declaration only while the image still has the replaced
            // version's value (AppXSvc, camsvc demand -> auto, InventorySvc -> delayed auto,
            // OneSyncSvc delayed auto -> demand, RasMan DependOnService gains WANARP in front)
            let old_d = old_by_fam.get(&(write_fam[wi].clone(), w.hive.to_string(), w.path.to_ascii_lowercase(), n.to_ascii_lowercase()));
            let follows = |h: &mut lean11_hive::Hive| -> Result<bool> {
                let cur = h.get(&path, n)?;
                Ok(match old_d {
                    Some(o) => cur.as_ref() == Some(o),
                    None => cur.is_none(),
                })
            };
            if had_start && (n.eq_ignore_ascii_case("Start") || n.eq_ignore_ascii_case("DelayedAutoStart")) {
                if follows(h)? {
                    h.set(&path, n, d)?;
                    n_set += 1;
                }
                continue;
            }
            // (a multi-string the image still has as the replaced version declared it takes the new
            // declaration as it is: RasMan DependOnService, Cryptography 00000002 Functions with
            // SHAKE128/256 in their declared place, DISM 24H2)
            if d.kind == 7 && old_d.is_some() && follows(h)? {
                h.set(&path, n, d)?;
                n_set += 1;
                continue;
            }
            if d.kind == 7 && w.replace.iter().any(|r| r.eq_ignore_ascii_case(n)) {
                // operationHint="replace": the declared list as it is (DISM 24H2 capabilityClass_Windows
                // MemberCapability with polarisService in its sorted place)
                h.set(&path, n, d)?;
            } else if d.kind == 7 {
                // shared multi-strings: existing strings keep their place (taking the declared
                // spelling: TermService DependOnService staterepository -> StateRepository), new ones
                // are appended; nothing to add leaves the value as it is (no value for an empty list)
                let add = multi_sz(&d.data);
                let cur = h.get(&path, n)?.filter(|c| c.kind == 7);
                let Some(cur) = cur else {
                    if !add.is_empty() {
                        h.set(&path, n, d)?;
                        n_set += 1;
                    }
                    continue;
                };
                let mut list = multi_sz(&cur.data);
                let before = list.clone();
                for x in add {
                    match list.iter_mut().find(|e| e.eq_ignore_ascii_case(&x)) {
                        Some(e) => *e = x,
                        None => list.push(x),
                    }
                }
                if list != before {
                    h.set(&path, n, &multi_sz_data(&list))?;
                }
            } else {
                h.set(&path, n, d)?;
            }
            n_set += 1;
        }
    }
    // SvcHost category: Svchost\<group> lists its services (WOW64 components: WOW6432Node)
    // (a service the same component family declares again keeps its place; one another family
    // takes over leaves and joins at the end: DISM 24H2/25H2 vmicheartbeat, vmictimesync of
    // dual_wvmic_*.inf -> hyperv-integrationservices)
    // (the SvcHost category of a component counts as a whole: a family whose declarations are the
    // same before and after keeps its entries where they are; one whose declarations changed in
    // any way has all old entries removed and the new ones appended: DISM 25H2
    // hyperv-integrationservices 6584 -> 10068 moves vmicheartbeat and vmictimesync to the end
    // although their own lines are unchanged, because vmickvpexchange & co. change groups)
    let fam_set = |v: &[(String, String, String, bool)], fams: &[String]| -> std::collections::BTreeMap<String, std::collections::BTreeSet<(String, String, String, bool)>> {
        let mut m: std::collections::BTreeMap<String, std::collections::BTreeSet<(String, String, String, bool)>> = Default::default();
        for ((p, g, s, f), fam) in v.iter().zip(fams) {
            m.entry(fam.clone()).or_default().insert((p.to_ascii_lowercase(), g.to_ascii_lowercase(), s.to_ascii_lowercase(), *f));
        }
        m
    };
    let new_sets = fam_set(&svc_add, &svc_add_fam);
    let old_sets = fam_set(&svc_del, &svc_del_fam);
    let unchanged_fam = |fam: &str| -> bool { old_sets.get(fam).is_some_and(|o| new_sets.get(fam) == Some(o)) };
    for ((sp, g, svc, _), fam) in svc_del.iter().zip(&svc_del_fam) {
        if unchanged_fam(fam) {
            continue;
        }
        let Some(node) = sw.key(sp)? else { continue };
        let Some(cur) = sw.value(node, g)? else { continue };
        let rest: Vec<String> = multi_sz(&cur.data).into_iter().filter(|x| !x.eq_ignore_ascii_case(svc)).collect();
        if rest.is_empty() {
            sw.retain_values(node, |name, _| !name.eq_ignore_ascii_case(g))?;
        } else {
            sw.set_at(node, g, &multi_sz_data(&rest))?;
        }
    }
    let mut order: Vec<usize> = (0..svc_add.len()).collect();
    order.sort_by_key(|&i| svc_at[i]);
    let svc_add: Vec<(String, String, String, bool, String)> = order.into_iter().map(|i| {
        let (a, b, c, d) = svc_add[i].clone();
        (a, b, c, d, svc_add_fam[i].clone())
    }).collect();
    for (sp, g, svc, first, fam) in &svc_add {
        let mut list = sw.get(sp, g)?.map(|d| multi_sz(&d.data)).unwrap_or_default();
        if list.iter().any(|x| x.eq_ignore_ascii_case(svc)) {
            // (kept where it is when its family's declarations are unchanged; otherwise it moves
            // to the end)
            if unchanged_fam(fam) {
                continue;
            }
            list.retain(|x| !x.eq_ignore_ascii_case(svc));
        }
        if *first {
            list.insert(0, svc.clone());
        } else {
            list.push(svc.clone());
        }
        sw.set(sp, g, &multi_sz_data(&list))?;
    }
    // values the new components declare that the image holds as declared (CSI's registry
    // transaction is committed after the driver reflects: DISM 24H2 keeps
    // OSExtensionDatabase\VEN_8086&DEV_4BB4 HALExtension "\SystemRoot\System32\HalExtIntcPseDma.dll"
    // of dual_halextintcpsedma.inf although the reflect's AddReg writes "HalExtIntcPseDma.dll")
    let mut declared: Vec<DeclaredReg> = Vec::new();
    for w in writes.iter().chain(driver_writes.iter()) {
        let h = match w.hive {
            "SYSTEM" => &sys,
            "SOFTWARE" => &sw,
            _ => continue,
        };
        let path = w.path.replace("{CurrentControlSet}", &ccs);
        // (not the driver database: publishing owns it; nor services: an INF's service update
        // wins, 24H2 mshidkmdf DisplayName "@mshidkmdf.inf,%mshidkmdf.SvcName%;...")
        let pl = path.to_ascii_lowercase();
        if pl.starts_with("driverdatabase") || pl.starts_with(&format!("{}\\services\\", ccs.to_ascii_lowercase())) {
            continue;
        }
        for (n, d) in &w.values {
            if h.get(&path, n)?.as_ref() == Some(d) {
                declared.push(DeclaredReg { hive: w.hive, path: path.clone(), value: n.clone(), data: d.clone() });
            }
        }
    }
    sw.commit()?;
    sys.commit()?;
    if let Some(u) = usr.as_mut() {
        u.commit()?;
    }
    Ok((format!("{n_set} values written ({n_same} unchanged left alone), {n_del_v} values and {n_del_k} keys removed"), removed, declared))
}

/// A value a newly installed component declares, as the image holds it after CSI's registry
/// writes: a driver reflect of the session that changes it is overridden again (CSI commits after
/// the reflects).
#[derive(Debug, Clone)]
pub struct DeclaredReg {
    pub hive: &'static str,
    pub path: String,
    pub value: String,
    pub data: lean11_hive::RegData,
}

/// A value (or, `value` None, a key) the uninstalled components' registry removal deleted. CSI
/// removes the old registry after the driver reflects of the session: what a reflect's HKLM
/// AddReg writes there again goes once more (24H2: 161 MediaCategories keys of ks.inf
/// KS.Registration stay deleted although usbaudio2/wdma_usb/a2dp_src reapply them; their
/// PnpResources owners remain).
#[derive(Debug, Clone)]
pub struct RemovedReg {
    pub hive: &'static str,
    pub path: String,
    pub value: Option<String>,
}

pub fn multi_sz(d: &[u8]) -> Vec<String> {
    let u: Vec<u16> = d.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    u.split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
}

pub fn multi_sz_data(list: &[String]) -> lean11_hive::RegData {
    let mut d: Vec<u8> = Vec::new();
    for x in list {
        d.extend(x.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes));
    }
    d.extend([0, 0]);
    lean11_hive::RegData { kind: 7, data: d }
}

pub fn task_dump(dir: &std::path::Path) -> Result<()> {
    let hexs = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut names: Vec<_> = std::fs::read_dir(dir)?.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    names.sort();
    for p in names {
        let Ok(x) = std::fs::read_to_string(&p) else { continue };
        if !x.contains("<taskScheduler") {
            continue;
        }
        let f = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        match crate::tasks::manifest_tasks(&x) {
            Ok(ts) => {
                for t in ts {
                    let sd = crate::tasks::new_object_sd(t.sddl.as_deref(), None, "S-1-5-18", "S-1-5-18", false).map(|b| hexs(&b)).unwrap_or_else(|e| format!("ERR {e}"));
                    log::info!("{f}\t{}\t{}\t{}\t{}\t{}\t{sd}", t.uri, hexs(&t.hash), hexs(&t.triggers), hexs(&t.actions), t.index);
                }
            }
            Err(e) => log::info!("{f}\tERR {e:#}"),
        }
    }
    Ok(())
}

/// Components that are installed after the update but not before (current names) and the other way
/// round (names as the base image's COMPONENTS hive spells them).
/// Lower-cased component key of a FileMap record identity.
fn identity_key(identity: &[(Option<String>, String, String)]) -> Option<String> {
    let get = |n: &str| identity.iter().find(|a| a.1.eq_ignore_ascii_case(n)).map(|a| a.2.clone()).unwrap_or_default();
    let id = crate::servicing::Identity {
        name: get("Name"),
        version: get("Version"),
        arch: get("ProcessorArchitecture"),
        lang: get("Culture"),
        token: get("PublicKeyToken"),
        version_scope: if get("VersionScope").is_empty() { String::new() } else { "nonSxS".into() },
        kind: String::new(),
    };
    id.component_key().map(|k| k.to_ascii_lowercase())
}

/// DELETED.txt of the output tree (missing = empty; other read errors are errors: the file is
/// rewritten from what is read).
fn read_deleted(out: &std::path::Path) -> Result<String> {
    match std::fs::read_to_string(out.join("DELETED.txt")) {
        Ok(t) => Ok(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(anyhow::anyhow!("DELETED.txt: {e}")),
    }
}

/// An optional plan file: `None` when it does not exist, other read errors are errors.
fn read_opt(path: &std::path::Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow::anyhow!("{}: {e}", path.display())),
    }
}

/// Appends lines (each ending in a newline) to DELETED.txt of the output tree.
fn append_deleted(out: &std::path::Path, lines: &str) -> Result<()> {
    let mut del = read_deleted(out)?;
    if !del.is_empty() && !del.ends_with('\n') {
        del.push('\n');
    }
    del.push_str(lines);
    std::fs::write(out.join("DELETED.txt"), del)?;
    Ok(())
}

/// Whether a folder of the output tree holds anything (a missing folder holds nothing; other read
/// errors are errors, not "empty": the decision deletes image folders).
fn out_has_entries(p: &std::path::Path) -> Result<bool> {
    match std::fs::read_dir(p) {
        Ok(mut it) => Ok(it.next().transpose()?.is_some()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(anyhow::anyhow!("{}: {e}", p.display())),
    }
}

/// The driver store package folder of a projected path: `…/DriverStore/FileRepository/<folder>`
/// (the files of a package may sit in subfolders, `amd64\\tsprint.dll`).
pub fn store_folder(d: &str) -> Option<String> {
    let i = d.to_ascii_lowercase().find("/driverstore/filerepository/")? + "/driverstore/filerepository/".len();
    let folder = d[i..].split('/').next().filter(|f| !f.is_empty())?;
    Some(format!("{}{folder}", &d[..i]))
}

pub fn component_changes(root: &std::path::Path, out: &std::path::Path) -> Result<(Vec<String>, Vec<String>)> {
    let base_co = lean11_hive::Hive::open(
        &lean11_wim::resolve_ci(root, "Windows/System32/config/COMPONENTS").ok_or_else(|| anyhow::anyhow!("image has no COMPONENTS hive"))?,
        false,
    )?;
    let new_co = lean11_hive::Hive::open(&out.join("Windows/System32/config/COMPONENTS"), false)?;
    let before: std::collections::HashSet<String> = installed_components(&base_co)?.into_keys().map(|k| k.to_ascii_lowercase()).collect();
    let after: std::collections::HashMap<String, String> = installed_components(&new_co)?.into_keys().map(|k| (k.to_ascii_lowercase(), k)).collect();
    let mut added: Vec<String> = after.iter().filter(|(l, _)| !before.contains(*l)).map(|(_, c)| c.clone()).collect();
    added.sort();
    let base_names: std::collections::HashMap<String, String> = match base_co.key("DerivedData\\Components")? {
        Some(n) => base_co.children(n).into_iter().map(|(k, _)| (k.to_ascii_lowercase(), k)).collect(),
        None => Default::default(),
    };
    let mut removed: Vec<String> = before.iter().filter(|l| !after.contains_key(*l)).map(|l| base_names.get(l).cloned().unwrap_or_else(|| l.clone())).collect();
    removed.sort();
    Ok((added, removed))
}

/// The timezone resource installer (timezoneai.dll): a zone without `Display`/`Dlt`/`Std` text gets the
/// string its `MUI_*` value names, from the image language's tzres.dll.mui, falling back to
/// tzres.dll itself (a new zone whose display name is not translated yet stays English). A zone the
/// image did not have yet gets these texts even over the neutral manifest's English defaults
/// (DISM 25H2/26H2: Alberta, British Columbia and Manitoba Standard Time with German Std/Dlt).
pub fn write_timezones(root: &std::path::Path, out: &std::path::Path) -> Result<String> {
    use lean11_hive::RegData;
    const TZ: &str = "Microsoft\\Windows NT\\CurrentVersion\\Time Zones";
    let sys32 = out.join("Windows/System32");
    let base = std::fs::read(sys32.join("tzres.dll")).ok();
    let mut muis: Vec<Vec<u8>> = std::fs::read_dir(&sys32)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.len() == 5 && n.as_bytes()[2] == b'-' && e.path().join("tzres.dll.mui").is_file()
        })
        .filter_map(|e| std::fs::read(e.path().join("tzres.dll.mui")).ok())
        .collect();
    if muis.len() > 1 {
        // several UI languages: the image's default language is not known here, keep the texts
        muis.clear();
        return Ok("several languages, texts kept".into());
    }
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let Some(tz) = sw.key(TZ)? else { return Ok("no time zones".into()) };
    let zones: Vec<(String, lean11_hive::NodeH)> = sw.children(tz);
    // (zone -> its MUI_* references in the base: a zone that is new, or whose reference the update
    // changed, gets the localized text: 24H2 Paraguay Standard Time @tzres.dll,-960 -> -3352
    // "(UTC-03:00) Asunción")
    let mut base_zones: std::collections::HashMap<String, Vec<(String, Option<String>)>> = Default::default();
    if let Some(p) = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE") {
        let b = lean11_hive::Hive::open(&p, false)?;
        if let Some(k) = b.key(TZ)? {
            for (n, z) in b.children(k) {
                let mut refs = Vec::new();
                for m in ["MUI_Display", "MUI_Dlt", "MUI_Std"] {
                    refs.push((m.to_string(), b.value(z, m)?.and_then(|d| d.as_string()).map(|v| v.trim_end_matches('\0').to_ascii_lowercase())));
                }
                base_zones.insert(n.to_ascii_lowercase(), refs);
            }
        }
    }
    let mut n = 0usize;
    for (zname, z) in zones {
        let base_refs = base_zones.get(&zname.to_ascii_lowercase());
        for (mui, val) in [("MUI_Display", "Display"), ("MUI_Dlt", "Dlt"), ("MUI_Std", "Std")] {
            let Some(raw) = sw.value(z, mui)?.and_then(|d| d.as_string()) else { continue };
            let new_zone = match base_refs {
                None => true,
                Some(r) => r.iter().find(|(m, _)| m == mui).and_then(|(_, v)| v.clone()) != Some(raw.trim_end_matches('\0').to_ascii_lowercase()),
            };
            let Some(id) = raw.trim_end_matches('\0').rsplit_once(',').and_then(|(_, i)| i.trim().trim_start_matches('-').parse::<u32>().ok()) else { continue };
            let text = muis.iter().find_map(|m| crate::pe::load_string(m, id)).or_else(|| base.as_deref().and_then(|b| crate::pe::load_string(b, id)));
            let Some(text) = text else { continue };
            let data = RegData { kind: 1, data: text.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect() };
            // existing texts stay (DISM reference: only new zones get theirs)
            let cur = sw.value(z, val)?;
            if cur.is_none() || (new_zone && cur.as_ref() != Some(&data)) {
                sw.set_at(z, val, &data)?;
                n += 1;
            }
        }
    }
    sw.commit()?;
    Ok(format!("{n} time zone texts set"))
}

/// The print advanced installer: every newly installed printer driver package (driver component
/// whose INF has Class=Printer) is queued in `Print\PackagesToAdd\{guid}` (KB Name
/// `<inf>_<DriverVer date m-d-yyyy>_<DriverVer version>`, Published Name, INF Path, Architecture).
/// DISM writes its own mount path into INF Path and a random GUID; here the path of the installed
/// system and a GUID derived from the package.
pub fn write_print_packages(root: &std::path::Path, out: &std::path::Path) -> Result<String> {
    use lean11_hive::RegData;
    use sha2::Digest;
    const PA: &str = "Microsoft\\Windows NT\\CurrentVersion\\Print\\PackagesToAdd";
    let (added, _) = component_changes(root, out)?;
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let sz = |s: &str| RegData { kind: 1, data: s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect() };
    let mut n = 0usize;
    // packages already queued (same KB Name) are not queued again
    let mut queued: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(pn) = sw.key(PA)? {
        for (_, k) in sw.children(pn) {
            if let Some(v) = sw.value(k, "KB Name")?.and_then(|d| d.as_string()) {
                queued.insert(v.trim_end_matches('\0').to_ascii_lowercase());
            }
        }
    }
    for c in &added {
        let Some((arch, rest)) = c.split_once('_') else { continue };
        if !rest.to_ascii_lowercase().starts_with("dual_") {
            continue;
        }
        let dir = out.join("Windows/WinSxS").join(c);
        let Some(inf) = std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.path()).find(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("inf"))) else { continue };
        let Ok(raw) = std::fs::read(&inf) else { continue };
        let text: String = if raw.starts_with(&[0xff, 0xfe]) {
            String::from_utf16_lossy(&raw[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
        } else {
            raw.iter().map(|&b| b as char).collect()
        };
        let mut class = None;
        let mut ver = None;
        for line in text.lines() {
            let l = line.split(';').next().unwrap_or("").trim();
            let Some((k, v)) = l.split_once('=') else { continue };
            let (k, v) = (k.trim(), v.trim().trim_matches('"'));
            if k.eq_ignore_ascii_case("Class") && class.is_none() {
                class = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("DriverVer") && ver.is_none() {
                ver = Some(v.to_string());
            }
        }
        if !class.is_some_and(|c| c.eq_ignore_ascii_case("Printer")) {
            continue;
        }
        let Some((date, version)) = ver.as_deref().and_then(|v| v.split_once(',')) else { continue };
        let d: Vec<u32> = date.trim().split('/').filter_map(|x| x.parse().ok()).collect();
        if d.len() != 3 {
            continue;
        }
        let name = inf.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let kb = format!("{name}_{}-{}-{}_{}", d[0], d[1], d[2], version.trim());
        if !queued.insert(kb.to_ascii_lowercase()) {
            continue;
        }
        let h: [u8; 32] = sha2::Sha256::digest(format!("lean11 print {c}").as_bytes()).into();
        let hx = |r: std::ops::Range<usize>| h[r].iter().map(|b| format!("{b:02x}")).collect::<String>();
        let k = format!("{PA}\\{{{}-{}-{}-{}-{}}}", hx(0..4), hx(4..6), hx(6..8), hx(8..10), hx(10..16));
        sw.set(&k, "KB Name", &sz(&kb))?;
        sw.set(&k, "Published Name", &sz(&name))?;
        sw.set(&k, "INF Path", &sz(&format!("C:\\Windows\\WinSxS\\{c}\\{name}")))?;
        let a = match arch.to_ascii_lowercase().as_str() {
            "x86" => 0,
            "arm64" => 12,
            _ => 9,
        };
        sw.set(&k, "Architecture", &RegData::dword(a))?;
        n += 1;
    }
    sw.commit()?;
    Ok(format!("{n} printer driver packages queued"))
}

/// `Appx\UpdatedSystemPackages\<full name>` (empty keys) follows the inbox packages the update
/// changed: every package that appears under `AppxAllUserStore\InboxApplications` gets one, every
/// package that disappears from there loses its key (DISM reference: exact).
pub fn write_appx_updated(root: &std::path::Path, out: &std::path::Path) -> Result<String> {
    const AX: &str = "Microsoft\\Windows\\CurrentVersion\\Appx";
    let base = lean11_hive::Hive::open(
        &lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE").ok_or_else(|| anyhow::anyhow!("image has no SOFTWARE hive"))?,
        false,
    )?;
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let inbox = |h: &lean11_hive::Hive| -> Result<std::collections::HashMap<String, String>> {
        Ok(match h.key(&format!("{AX}\\AppxAllUserStore\\InboxApplications"))? {
            Some(n) => h.children(n).into_iter().map(|(k, _)| (k.to_ascii_lowercase(), k)).collect(),
            None => Default::default(),
        })
    };
    let (before, after) = (inbox(&base)?, inbox(&sw)?);
    let (mut n_add, mut n_del) = (0usize, 0usize);
    for (l, k) in &before {
        if !after.contains_key(l)
            && let Some(n) = sw.key(&format!("{AX}\\UpdatedSystemPackages\\{k}"))?
        {
            sw.delete_node(n)?;
            n_del += 1;
        }
    }
    for (l, k) in &after {
        if !before.contains_key(l) {
            sw.create_key(&format!("{AX}\\UpdatedSystemPackages\\{k}"))?;
            n_add += 1;
        }
    }
    sw.commit()?;
    // an inbox package that is gone and whose folder no new package takes over: its SystemApps
    // folder goes (Microsoft.MicrosoftEdgeDevToolsClient, SystemApps\SxS\MicrosoftWindows.6186...)
    let path_of = |h: &lean11_hive::Hive, k: &str| -> Option<String> {
        let p = h.get(&format!("{AX}\\AppxAllUserStore\\InboxApplications\\{k}"), "Path").ok()??.as_string()?;
        let p = p.trim_end_matches('\0').replace('\\', "/");
        let p = p.split_once(":/").map_or(p.clone(), |x| x.1.to_string());
        Some(p.rsplit_once('/')?.0.to_string())
    };
    let new_dirs: std::collections::HashSet<String> = after.values().filter_map(|k| path_of(&sw, k)).map(|d| d.to_ascii_lowercase()).collect();
    let mut gone_dirs: Vec<String> = Vec::new();
    for (l, k) in &before {
        if after.contains_key(l) {
            continue;
        }
        let Some(d) = path_of(&base, k) else { continue };
        // (not when another component still projects into it: DISM 24H2 keeps SystemApps\
        // MicrosoftWindows.Client.AIX_cw5n1h2txyewy with UserExperience-Core's VC runtime files and
        // their file map; the package's own files go one by one, emptied folders later)
        if !new_dirs.contains(&d.to_ascii_lowercase())
            && let Some(real) = lean11_wim::resolve_ci(root, &d)
            && real.is_dir()
        {
            let rel = real.strip_prefix(root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or(d);
            if out_has_entries(&out.join(&rel))? {
                continue;
            }
            // (a language resource of the app in the folder goes with it: DISM 25H2 deletes
            // MicrosoftEdgeDevToolsClient with its resources.de-de.pri, which DELETED.txt does not list)
            gone_dirs.push(rel);
        }
    }
    if !gone_dirs.is_empty() {
        append_deleted(out, &gone_dirs.iter().map(|d| format!("{d}\n")).collect::<String>())?;
    }
    Ok(format!("{n_add} updated system packages added, {n_del} removed, {} package folders deleted", gone_dirs.len()))
}

/// The GAC primitive installer's registry side (wcp CGacPrimitiveInstaller): per arch queue
/// `NGenQueue\<arch>\Default\<n>` (n = highest + 1) an `uninstall` of the previous version and an
/// `install` of the new one for every updated assembly with `<ngen>`, then `update /queue` and the
/// `PersistedPriorities` again (TransferRegKeysForNgEnPri0); `Fusion\GACChangeNotification\Default`
/// loses the removed assemblies' values and gets a FILETIME for every installed one. The order of
/// the assemblies within a session is CSI's (not reproduced yet, here: component key order).
/// `<assemblyIdentity>` of a manifest's root element as a CSI identity (all attributes as written).
pub fn csi_identity(xml: &str) -> Option<crate::csi::Identity> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let aid = doc.root_element().children().find(|c| c.is_element() && c.tag_name().name() == "assemblyIdentity")?;
    let pairs: Vec<String> = aid.attributes().map(|a| format!("{}={}", a.name(), a.value())).collect();
    Some(crate::csi::Identity::from_pairs(pairs.iter().map(String::as_str)))
}

/// `(csi_identity(xml), csi_dependencies(xml))` from one parse.
pub fn csi_identity_and_dependencies(xml: &str) -> (Option<crate::csi::Identity>, Vec<crate::csi::Identity>) {
    let Ok(doc) = roxmltree::Document::parse(xml) else { return (None, Vec::new()) };
    let ident = |aid: roxmltree::Node| {
        let pairs: Vec<String> = aid.attributes().map(|a| format!("{}={}", a.name(), a.value())).collect();
        crate::csi::Identity::from_pairs(pairs.iter().map(String::as_str))
    };
    let id = doc.root_element().children().find(|c| c.is_element() && c.tag_name().name() == "assemblyIdentity").map(ident);
    let mut v = Vec::new();
    for d in doc.root_element().children().filter(|c| c.is_element() && c.tag_name().name() == "dependency") {
        for da in d.children().filter(|c| c.is_element() && c.tag_name().name() == "dependentAssembly") {
            if let Some(aid) = da.children().find(|c| c.is_element() && c.tag_name().name() == "assemblyIdentity") {
                v.push(ident(aid));
            }
        }
    }
    (id, v)
}

/// `<dependency><dependentAssembly><assemblyIdentity>` children of a manifest, in document order
/// (no filter by dependency type: CCompositionalClosure::Drain follows all of them).
pub fn csi_dependencies(xml: &str) -> Vec<crate::csi::Identity> {
    // (one traversal for both: the closure and this function cannot drift apart)
    csi_identity_and_dependencies(xml).1
}

/// WinSxS key of an identity without its hash (`arch_shortname_token_version_culture`), lower case:
/// finds the manifests of an identity by file name, independent of type/versionScope attributes.
pub fn csi_key_prefix(id: &crate::csi::Identity) -> Option<String> {
    let lang = id.culture.as_deref().filter(|l| !l.eq_ignore_ascii_case("neutral")).unwrap_or("").to_string();
    let s = crate::servicing::Identity {
        name: id.name.clone(),
        version: id.version.clone(),
        arch: id.arch.clone(),
        lang,
        token: id.public_key_token.clone(),
        version_scope: String::new(),
        kind: String::new(),
    };
    let k = s.component_key()?;
    Some(k.rsplit_once('_')?.0.to_ascii_lowercase())
}

/// Position of every component family in the families table CSI builds for the update session
/// (`GenerateServicingFamilies`; its changed families are the "Component change list", the order
/// in which the advanced installers - GAC/NGen, migration.xml, ... - meet the components).
/// Chain (docs/re/csi-ops.md, csi-changelist.md, verified 2832/2832 and 4534/4534):
/// CBS exec order from the old and new package trees -> CSI ops grouped by top-level component ->
/// per op the compositional closure (BFS over manifest dependencies) -> families table.
/// Key = `csi::family_hash` of the component identity.
/// The exec order of an enable-feature session (`DISM /Enable-Feature`): the image package updates
/// the plan turned on (`turned_on`, lines `package\tupdate`, lower case) join the walk of the
/// feature's tree. DISM (NetFx3 on 24H2, dism-nfx-a.log): the neutral image package's update first
/// (NetFx3-OC Shared-WCF-Deployment), then the feature's tree (NetFx3-FOD, NetFx2-OC, Presentation),
/// then the language packages of those, then the updates the WatchList turned on (.NET rollup).
/// Only updates with components or drivers (`tlc`) are exec lines; `root_lines` are the feature
/// package's own component updates (from the cab), they follow the neutral image lines.
fn enable_exec_order(
    exec: Vec<crate::csi::ExecLine>,
    turned_on: &str,
    tlc: &std::collections::HashMap<(String, String), Vec<crate::csi::Identity>>,
    root_lines: &[(String, String)],
) -> Vec<crate::csi::ExecLine> {
    use crate::csi::{ExecLine, OpKind};
    // (of keys that differ only in case the smallest spelling wins, not the hash order)
    let mut keys: Vec<&(String, String)> = tlc.keys().collect();
    keys.sort();
    let mut by_lc: std::collections::HashMap<(String, String), &(String, String)> = Default::default();
    for k in keys {
        by_lc.entry((k.0.to_ascii_lowercase(), k.1.to_ascii_lowercase())).or_insert(k);
    }
    let field = |p: &str, i: usize| p.split('~').nth(i).unwrap_or_default().to_ascii_lowercase();
    let have: std::collections::HashSet<(String, String)> =
        exec.iter().map(|l| (l.package.to_ascii_lowercase(), l.update.to_ascii_lowercase())).collect();
    let mut lines: Vec<&(String, String)> = Vec::new();
    for l in turned_on.lines() {
        let mut f = l.trim().split('\t');
        let (Some(p), Some(u)) = (f.next(), f.next()) else { continue };
        let k = (p.to_ascii_lowercase(), u.to_ascii_lowercase());
        if have.contains(&k) {
            continue;
        }
        if let Some(real) = by_lc.get(&k)
            && tlc.get(*real).is_some_and(|v| !v.is_empty())
            && !lines.contains(real)
        {
            lines.push(real);
        }
    }
    let line = |k: &(String, String)| ExecLine { kind: OpKind::Install, package: k.0.clone(), update: k.1.clone() };
    // (the feature's packages: those of the walk and the neutral turned-on ones, by name)
    let mut out: Vec<ExecLine> = lines.iter().filter(|k| field(&k.0, 3).is_empty() && field(&k.0, 0).starts_with("microsoft-windows-")).map(|k| line(k)).collect();
    // (a root line that is a turned-on line or in the walk already stays where it is: one exec line
    // per update, else its families would get a second, later change-list position)
    let mut have_out: std::collections::HashSet<(String, String)> =
        out.iter().chain(exec.iter()).map(|l| (l.package.to_ascii_lowercase(), l.update.to_ascii_lowercase()))
            .chain(lines.iter().map(|k| (k.0.to_ascii_lowercase(), k.1.to_ascii_lowercase())))
            .collect();
    for k in root_lines {
        if have_out.insert((k.0.to_ascii_lowercase(), k.1.to_ascii_lowercase())) {
            out.push(line(k));
        }
    }
    let feature_names: Vec<String> = out.iter().chain(exec.iter()).map(|l| field(&l.package, 0)).collect();
    out.extend(exec);
    let mut rest: Vec<&(String, String)> = lines.iter().copied().filter(|k| !(field(&k.0, 3).is_empty() && field(&k.0, 0).starts_with("microsoft-windows-"))).collect();
    // language packages of the feature's packages, in the order of their neutral package
    let mut seen = std::collections::HashSet::new();
    for n in &feature_names {
        if !seen.insert(n.clone()) {
            continue;
        }
        let (lang, other): (Vec<_>, Vec<_>) = rest.into_iter().partition(|k| !field(&k.0, 3).is_empty() && field(&k.0, 0) == *n);
        out.extend(lang.into_iter().map(line));
        rest = other;
    }
    // (without these lines the ".resources" records of Reference Assemblies\...\v3.5\de keep the wrong owner)
    out.extend(rest.into_iter().map(line));
    out
}

pub fn csi_family_positions(
    root: &std::path::Path,
    plan: &std::path::Path,
    meta_mums: &std::collections::HashMap<String, std::path::PathBuf>,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    old_xml: &(dyn Fn(&str) -> Option<String> + Sync),
) -> Result<(std::collections::HashMap<u64, usize>, std::collections::HashMap<String, String>)> {
    use crate::csi::{self, OpKind};
    use std::collections::HashMap;
    // package trees: old = the image's servicing\Packages, new = the update's metadata (update.mum = root)
    let mut old: HashMap<String, csi::PkgNode> = HashMap::new();
    let mut new: HashMap<String, csi::PkgNode> = HashMap::new();
    // (package, update name) -> identity of the update's component/driver (top-level component)
    // (separate for the image's and the update's packages: a checkpoint package staged in the image
    // is in both; uninstall lines take the image's components, install lines the update's)
    type Tlc = HashMap<(String, String), Vec<csi::Identity>>;
    let (mut old_tlc, mut new_tlc): (Tlc, Tlc) = (HashMap::new(), HashMap::new());
    // one package manifest: its key (`stem`, or for the update's metadata its own identity), node
    // and top-level components per update (pure: parsed in parallel, inserted in order, HL-313)
    type Mum = (String, std::result::Result<csi::PkgNode, String>, Vec<((String, String), csi::Identity)>);
    let parse_mum = |stem: &str, text: &str, own_identity: bool| -> Mum {
        let text = text.trim_start_matches('\u{feff}');
        let parsed = csi::parse_pkg_mum(text);
        // (the package's own identity: an express CAB names its .mum files in lower case, update.mum
        // references them as Package_7_for_KB5137006~...)
        let key = if !own_identity {
            stem.to_string()
        } else if stem.eq_ignore_ascii_case("update") {
            "update".to_string()
        } else {
            parsed.as_ref().map(|(id, _)| id.clone()).unwrap_or_else(|_| stem.to_string())
        };
        let node = match parsed {
            Ok((_, n)) => n,
            Err(e) => return (key, Err(format!("{e:#}")), Vec::new()),
        };
        let mut tlc = Vec::new();
        if let Ok(doc) = roxmltree::Document::parse(text)
            && let Some(pk) = doc.root_element().children().find(|c| c.is_element() && c.tag_name().name() == "package")
        {
            for u in pk.children().filter(|c| c.is_element() && c.tag_name().name() == "update") {
                for c in u.children().filter(|c| c.is_element() && matches!(c.tag_name().name(), "component" | "driver")) {
                    if let Some(aid) = c.children().find(|x| x.is_element() && x.tag_name().name() == "assemblyIdentity") {
                        let pairs: Vec<String> = aid.attributes().map(|a| format!("{}={}", a.name(), a.value())).collect();
                        tlc.push(((key.clone(), u.attribute("name").unwrap_or_default().to_string()), csi::Identity::from_pairs(pairs.iter().map(String::as_str))));
                    }
                }
            }
        }
        (key, Ok(node), tlc)
    };
    let add = |m: Mum, dst: &mut HashMap<String, csi::PkgNode>, tlc: &mut Tlc| {
        let (key, node, entries) = m;
        match node {
            Ok(node) => {
                for (k, id) in entries {
                    tlc.entry(k).or_default().push(id);
                }
                dst.insert(key, node);
            }
            Err(e) => log::warn!("{key}.mum: {e}"),
        }
    };
    let read_all = |files: Vec<(String, std::path::PathBuf)>, own_identity: bool| -> Result<Vec<Mum>> {
        crate::prefetch::par_map(&files, |(stem, p)| -> Result<Mum> { Ok(parse_mum(stem, &std::fs::read_to_string(p)?, own_identity)) }).into_iter().collect()
    };
    if let Some(dir) = lean11_wim::resolve_ci(root, "Windows/servicing/Packages") {
        let mut files = Vec::new();
        for e in std::fs::read_dir(dir)?.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(stem) = n.strip_suffix(".mum") {
                files.push((stem.to_string(), e.path()));
            }
        }
        for m in read_all(files, false)? {
            add(m, &mut old, &mut old_tlc);
        }
    }
    {
        let mut files = Vec::new();
        for p in meta_mums.values() {
            let n = p.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
            let Some(stem) = n.strip_suffix(".mum") else { continue };
            files.push((stem.to_string(), p.clone()));
        }
        for m in read_all(files, true)? {
            add(m, &mut new, &mut new_tlc);
        }
    }
    anyhow::ensure!(new.contains_key("update"), "update metadata without update.mum");
    // a combined session (checkpoint staged with the update): CBS runs the checkpoint's root first,
    // then the update's (24H2 KB5043080 + KB5132061: unprojects MCUpdate-UpdateDLLs and installs
    // HardwareAccelerators-Core 26100.1150 before any 9974 package)
    // CurrentState of the image's packages
    let mut states: HashMap<String, u32> = HashMap::new();
    let mut update_states: HashMap<String, HashMap<String, u32>> = HashMap::new();
    if let Some(p) = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE") {
        const PK: &str = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
        let sw = lean11_hive::Hive::open(&p, false)?;
        if let Some(n) = sw.key(PK)? {
            for (k, _) in sw.children(n) {
                if let Some(s) = sw.get(&format!("{PK}\\{k}"), "CurrentState")?.and_then(|d| d.as_dword()) {
                    states.insert(k.clone(), s);
                }
                if let Some(u) = sw.key(&format!("{PK}\\{k}\\Updates"))? {
                    let vals: HashMap<String, u32> = sw.values(u).into_iter().filter_map(|(vn, d)| d.as_dword().map(|v| (vn.to_ascii_lowercase(), v))).collect();
                    if !vals.is_empty() {
                        update_states.insert(k, vals);
                    }
                }
            }
        }
    }
    let plan_pkgs = std::fs::read_to_string(plan.join("packages.txt"))?;
    let installed: std::collections::HashSet<&str> = plan_pkgs
        .lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (n, s) = (f.next()?, f.next()?);
            (s == "Installed").then_some(n)
        })
        .collect();
    // (every planned package, installed or staged)
    let planned: std::collections::HashSet<&str> = plan_pkgs.lines().filter_map(|l| l.split('\t').next()).collect();
    // (a combined session: the checkpoint root runs first, see csi::exec_order_with)
    let pre_roots: Vec<String> = read_opt(&plan.join(CHECKPOINT_STAGED))?
        .and_then(|t| t.lines().next().map(|l| l.trim().to_string()))
        .filter(|r| new.contains_key(r))
        .into_iter()
        .collect();
    let mut exec = csi::exec_order_with(&old, &new, &states, &update_states, &pre_roots, &|p| installed.contains(p), &|p| planned.contains(p));
    if plan.join(ENABLED_FEATURES).is_file() {
        // (the feature package of the cab itself (NetFx3-OnDemand, update NetFx3-FOD): its component
        // updates are not reached by the walk from its children; packages the image has installed
        // already (NetFx-Shared-Misc ...) have none: "Plan: current Installed")
        let walked: std::collections::HashSet<(String, String)> = exec.iter().map(|l| (l.package.clone(), l.update.clone())).collect();
        let mut roots: Vec<String> = new.keys().filter(|k| *k != "update" && installed.contains(k.as_str()) && states.get(k.as_str()) != Some(&0x70) && k.split('~').nth(3).is_some_and(str::is_empty)).cloned().collect();
        roots.sort();
        let root_lines: Vec<(String, String)> = roots
            .iter()
            .flat_map(|k| new[k].updates.iter().map(move |(u, _, _)| (k.clone(), u.clone())))
            .filter(|k| !walked.contains(k) && new_tlc.get(k).is_some_and(|v| !v.is_empty()))
            .collect();
        exec = enable_exec_order(exec, &read_opt(&plan.join(TURNED_ON))?.unwrap_or_default(), &old_tlc, &root_lines);
    }
    let ops = csi::csi_ops(&exec, &|l| {
        let k = (l.package.clone(), l.update.clone());
        let (first, second) = if l.kind == OpKind::Uninstall { (&old_tlc, &new_tlc) } else { (&new_tlc, &old_tlc) };
        first.get(&k).or_else(|| second.get(&k)).cloned().unwrap_or_default()
    });
    // manifests by key prefix: 0 = image, 1 = update (LCU), 2 = servicing stack
    let mut idx: HashMap<String, Vec<(u8, String)>> = HashMap::new();
    let mut put = |src: u8, file: &str| {
        if let Some(stem) = file.strip_suffix(".manifest")
            && let Some((pre, _)) = stem.rsplit_once('_')
        {
            idx.entry(pre.to_ascii_lowercase()).or_default().push((src, stem.to_string()));
        }
    };
    for n in names_in(root, "Windows/WinSxS/Manifests") {
        put(0, &n);
    }
    for n in manifests.keys() {
        put(1, n);
    }
    for n in ssu_manifests.keys() {
        put(2, n);
    }
    for v in idx.values_mut() {
        v.sort();
    }
    // (each manifest parsed once: its identity and dependencies)
    type Parsed = (Option<csi::Identity>, Vec<csi::Identity>);
    let xml_cache: std::cell::RefCell<HashMap<(u8, String), Option<std::rc::Rc<Parsed>>>> = Default::default();
    // (the update's and the servicing stack's manifests are parsed ahead in parallel; the image's
    // only when reached: HL-313)
    {
        let ahead: Vec<(u8, &String)> = manifests.keys().map(|k| (1u8, k)).chain(ssu_manifests.keys().map(|k| (2u8, k))).filter(|(_, k)| k.ends_with(".manifest")).collect();
        let parsed = crate::prefetch::par_map(&ahead, |(src, file)| {
            let x = if *src == 1 { manifests.get(*file).and_then(|p| crate::manifest_mem::read_to_string(p).ok()) } else { ssu_manifests.get(*file).cloned() };
            x.map(|x| csi_identity_and_dependencies(&x))
        });
        let mut cache = xml_cache.borrow_mut();
        for ((src, file), p) in ahead.into_iter().zip(parsed) {
            let stem = file.strip_suffix(".manifest").unwrap_or(file);
            cache.insert((src, stem.to_string()), p.map(std::rc::Rc::new));
        }
    }
    let xml_of = |src: u8, stem: &str| -> Option<std::rc::Rc<Parsed>> {
        let k = (src, stem.to_string());
        if let Some(x) = xml_cache.borrow().get(&k) {
            return x.clone();
        }
        let file = format!("{stem}.manifest");
        let x = match src {
            0 => old_xml(stem),
            1 => manifests.get(&file).and_then(|p| crate::manifest_mem::read_to_string(p).ok()),
            _ => ssu_manifests.get(&file).cloned(),
        }
        .map(|x| std::rc::Rc::new(csi_identity_and_dependencies(&x)));
        xml_cache.borrow_mut().insert(k, x.clone());
        x
    };
    let pref = |kind: OpKind| -> &'static [u8] { if kind == OpKind::Uninstall { &[0u8][..] } else { &[1u8, 2, 0][..] } };
    // the manifest of an identity: first source in preference order with a file of that key whose name matches
    let resolve = |id: &csi::Identity, kind: OpKind| -> Option<(u8, String)> {
        let cands = idx.get(&csi_key_prefix(id)?)?;
        for &s in pref(kind) {
            let of: Vec<&(u8, String)> = cands.iter().filter(|c| c.0 == s).collect();
            if of.len() == 1 {
                return Some(of[0].clone());
            }
            for c in of {
                if xml_of(c.0, &c.1).and_then(|x| x.0.clone()).is_some_and(|i| i.name.eq_ignore_ascii_case(&id.name)) {
                    return Some(c.clone());
                }
            }
        }
        None
    };
    // (xml_cache already holds the parsed dependencies per manifest)
    let deps = |id: &csi::Identity, kind: OpKind| -> Option<Vec<csi::Identity>> {
        let m = resolve(id, kind)?;
        Some(xml_of(m.0, &m.1).map(|x| x.1.clone()).unwrap_or_default())
    };
    // closure roots: the full identity of the op's manifest
    let mut unresolved = 0usize;
    let roots: Vec<(OpKind, csi::Identity)> = ops
        .into_iter()
        .map(|(k, id)| {
            let full = resolve(&id, k).and_then(|m| xml_of(m.0, &m.1)).and_then(|x| x.0.clone());
            if full.is_none() {
                unresolved += 1;
            }
            (k, full.unwrap_or(id))
        })
        .collect();
    let fams = csi::change_list(&roots, &deps, &|_| true);
    if unresolved > 0 {
        log::warn!("CSI change list: {unresolved} of {} ops without a manifest", roots.len());
    }
    log::info!("csi: {} exec lines, {} ops, {} families", exec.len(), roots.len(), fams.len());
    // (analysis: LEAN11_CSI_DUMP=<file> writes the ops and the change list)
    if let Ok(path) = std::env::var("LEAN11_CSI_DUMP") {
        let mut s = String::new();
        for (k, n) in &new {
            s.push_str(&format!("new\t{k}\t{}\t{}\n", states.get(k).map(|x| format!("{x:#x}")).unwrap_or_default(), n.children.join(",")));
        }
        for l in &exec {
            s.push_str(&format!("exec\t{:?}\t{}\t{}\n", l.kind, l.package, l.update));
        }
        for (k, id) in &roots {
            s.push_str(&format!("op\t{k:?}\t{}\t{}\t{}\n", id.name, id.arch, id.version));
        }
        for f in &fams {
            s.push_str(&format!("fam\t{}\t{}\t{}\n", f.name, f.arch, f.version));
        }
        // (one file per session: <file>, <file>.2, ...)
        let mut target = std::path::PathBuf::from(&path);
        let mut n = 1;
        while target.exists() {
            n += 1;
            target = std::path::PathBuf::from(format!("{path}.{n}"));
        }
        let _ = std::fs::write(target, s);
    }
    // (the session's spelling of each component name: the first family of that name in change-list
    // order; CSI interns identity strings case-insensitively, a FileMap record of a new identity
    // takes it: 24H2 Product-onecore__acpiaudiocompositor.inf.Resources de-DE, although the de-DE
    // manifest spells AcpiAudioCompositor)
    let mut names: HashMap<String, String> = HashMap::new();
    for f in &fams {
        names.entry(f.name.to_ascii_lowercase()).or_insert_with(|| f.name.clone());
    }
    // (the same for the culture, key "culture:<lower case>"; verified for the enable session only:
    // NetFx3 on 24H2, Reference Assemblies\Microsoft\Framework\v3.5\de gets de-DE as the
    // NetFx3 deployment language pack spells it, the de-de resources manifests do not)
    if plan.join(ENABLED_FEATURES).is_file() {
        for f in &fams {
            if let Some(c) = &f.culture {
                names.entry(format!("culture:{}", c.to_ascii_lowercase())).or_insert_with(|| c.clone());
            }
        }
    }
    Ok((fams.iter().enumerate().map(|(i, f)| (csi::family_hash(f), i)).collect(), names))
}

/// The session's advanced installer queue (crate::aiqueue): queue position of each (installer,
/// component key) of the installed (new) and removed (old) components.
#[derive(Default)]
pub struct AiQueueOrder {
    pos: std::collections::HashMap<(u8, String), usize>,
    /// installers with at least one queue entry
    ran: std::collections::HashSet<u8>,
}

impl AiQueueOrder {
    /// Queue position of `installer`'s entry for the component `key` (new or old), `usize::MAX`
    /// when it has none.
    pub fn position(&self, installer: u8, key: &str) -> usize {
        self.pos.get(&(installer, key.to_ascii_lowercase())).copied().unwrap_or(usize::MAX)
    }

    /// Whether `installer` has an entry in the queue.
    pub fn runs(&self, installer: u8) -> bool {
        self.ran.contains(&installer)
    }
}

/// The servicing stack's install order file (`GlobalInstallOrder.xml` of the newest host
/// architecture servicing stack in the updated image).
fn global_install_order(root: &std::path::Path, out: &std::path::Path) -> Option<crate::aiqueue::InstallOrder> {
    // (highest version; equal versions: amd64 before arm64, then path, the updated image first)
    let mut best: Option<((Vec<u64>, bool, std::cmp::Reverse<std::path::PathBuf>), std::path::PathBuf)> = None;
    for base in [out, root] {
        let Some(sxs) = lean11_wim::resolve_ci(base, "Windows/WinSxS") else { continue };
        let Ok(rd) = std::fs::read_dir(&sxs) else { continue };
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_ascii_lowercase();
            if !(n.starts_with("amd64_microsoft-windows-servicingstack_") || n.starts_with("arm64_microsoft-windows-servicingstack_")) {
                continue;
            }
            let Some(f) = lean11_wim::resolve_ci(&e.path(), "GlobalInstallOrder.xml") else { continue };
            let v: Vec<u64> = n.split('_').nth(3).unwrap_or("").split('.').map(|x| x.parse().unwrap_or(0)).collect();
            let rank = (v, n.starts_with("amd64_"), std::cmp::Reverse(f.clone()));
            if best.as_ref().is_none_or(|(br, _)| rank > *br) {
                best = Some((rank, f));
            }
        }
    }
    let (_, f) = best?;
    let text = String::from_utf8(std::fs::read(&f).ok()?).ok()?;
    crate::aiqueue::InstallOrder::parse(&text).ok()
}

/// Derive and sort the session's advanced installer queue (DISM order of the Counters, SvcHost
/// and MOF installers, docs/re/ai-queue.md).
pub fn advanced_installer_queue(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    old_xml: &(dyn Fn(&str) -> Option<String> + Sync),
    csi_pos: &std::collections::HashMap<u64, usize>,
) -> Result<AiQueueOrder> {
    use crate::aiqueue::{Change, Presence};
    let Some(order) = global_install_order(root, out) else {
        log::warn!("advanced installer queue: no GlobalInstallOrder.xml, order not modelled");
        return Ok(AiQueueOrder::default());
    };
    let (added, removed) = component_changes(root, out)?;
    let new_xml = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned())
    };
    // (kind, component key) -> (change-list position, presence), parsed in parallel
    let jobs: Vec<(bool, &String)> = added.iter().map(|c| (true, c)).chain(removed.iter().map(|c| (false, c))).collect();
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(16);
    let chunk = jobs.len().div_ceil(threads).max(1);
    let parsed: Vec<(bool, String, usize, Presence)> = std::thread::scope(|s| {
        let handles: Vec<_> = jobs
            .chunks(chunk)
            .map(|part| {
                let new_xml = &new_xml;
                s.spawn(lean11_wim::prio::inherit(move || {
                    let mut v = Vec::new();
                    for (is_new, c) in part {
                        let x = if *is_new { new_xml(c) } else { old_xml(c).or_else(|| new_xml(c)) };
                        let Some(x) = x else { continue };
                        let Ok(p) = crate::aiqueue::presence(&x) else { continue };
                        if p.ident.is_none() {
                            continue;
                        }
                        v.push((*is_new, (*c).clone(), csi_position(csi_pos, &x), p));
                    }
                    v
                }))
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e))).collect()
    });
    let mut fams: std::collections::HashMap<(String, String, String), Change<(Option<String>, Option<String>)>> = Default::default();
    for (is_new, key, pos, p) in parsed {
        let id = p.ident.clone().unwrap_or_else(|| unreachable!());
        let c = fams.entry((id.name.to_ascii_lowercase(), id.arch, id.culture)).or_insert(Change { pos, old: None, new: None, tag: (None, None) });
        c.pos = c.pos.min(pos);
        if is_new {
            c.new = Some(p);
            c.tag.0 = Some(key.to_ascii_lowercase());
        } else {
            c.old = Some(p);
            c.tag.1 = Some(key.to_ascii_lowercase());
        }
    }
    let mut changes: Vec<_> = fams.into_values().collect();
    // (deterministic input order; the queue's initial order comes from the change-list position)
    changes.sort_by(|a, b| a.pos.cmp(&b.pos).then_with(|| a.tag.cmp(&b.tag)));
    // (two sorts with fresh counters: the full queue, whose phase 3 the midground SvcHost
    // installer runs, then the offline queue of the offline installers)
    let full = crate::aiqueue::queue(&changes, &order, crate::aiqueue::FULL);
    let q = crate::aiqueue::queue(&changes, &order, crate::aiqueue::OFFLINE);
    let mut pos = std::collections::HashMap::new();
    let ran: std::collections::HashSet<u8> = q.iter().map(|e| e.installer).collect();
    let svchost = full.iter().enumerate().filter(|(_, e)| e.installer == crate::aiqueue::SVCHOST);
    let offline = q.iter().enumerate().filter(|(_, e)| e.installer != crate::aiqueue::SVCHOST);
    for (i, e) in svchost.chain(offline) {
        let (n, o) = &changes[e.change].tag;
        for k in [n, o].into_iter().flatten() {
            pos.entry((e.installer, k.clone())).or_insert(i);
        }
    }
    log::info!("advanced installer queue: {} entries ({} in the full queue) of {} changes ({} order file entries)", q.len(), full.len(), changes.len(), order.len());
    Ok(AiQueueOrder { pos, ran })
}

/// The new servicing stack also queries (`@` in its versioned index) the host component of every
/// advanced installer it runs: servicingstack-onecore for Cleanup Cache, -installers-onecore-extra for
/// Msdtc, Spp and the IE installers (DISM 24H2/25H2; 26H2 runs none of them and has neither value).
/// The hosts of the installers that always run are part of write_versioned_index's fixed list.
pub fn query_installer_hosts(out: &std::path::Path, ssu_manifests: &std::collections::HashMap<String, String>, aiq: &AiQueueOrder) -> Result<usize> {
    use crate::aiqueue::{CLEANUP_CACHE, CONFIGURE_IE_OPTIONAL, MSDTC, SET_IE_INSTALLED_DATE, SPP};
    let mut hosts: Vec<&str> = Vec::new();
    if aiq.runs(CLEANUP_CACHE) {
        hosts.push("microsoft-windows-servicingstack-onecore");
    }
    if [MSDTC, SPP, SET_IE_INSTALLED_DATE, CONFIGURE_IE_OPTIONAL].iter().any(|i| aiq.runs(*i)) {
        hosts.push("microsoft-windows-servicingstack-installers-onecore-extra");
    }
    if hosts.is_empty() || ssu_manifests.is_empty() {
        return Ok(0);
    }
    let mut co = lean11_hive::Hive::open(&out.join("Windows/System32/config/COMPONENTS"), true)?;
    let Some(cn) = co.key("DerivedData\\Components")? else { return Ok(0) };
    let low: std::collections::HashMap<String, &String> = ssu_manifests.iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect();
    let ssu = |n: &str| low.get(&format!("{}.manifest", n.to_ascii_lowercase())).copied();
    // (identity name, component key, identity) of the servicing stack's components
    let mut comps: Vec<(String, String, String)> = Vec::new();
    for (n, node) in co.children(cn) {
        if ssu(&n).is_none() {
            continue;
        }
        if let Some(d) = co.value(node, "identity")? {
            let ident = String::from_utf8_lossy(&d.data).trim_end_matches('\0').to_string();
            comps.push((ident.split(',').next().unwrap_or("").trim().to_ascii_lowercase(), n, ident));
        }
    }
    let missing = |what: &str| {
        log::warn!("advanced installer hosts {hosts:?}: {what} not found, not queried");
        Ok(0)
    };
    let Some((_, stack_key, _)) = comps.iter().find(|(name, _, _)| name == "microsoft-windows-servicingstack") else { return missing("servicing stack component") };
    let host_arch = stack_key.split('_').next().unwrap_or("").to_ascii_lowercase();
    let ver = stack_key.split('_').nth(3).unwrap_or("").to_string();
    let Some(vi) = co.key("DerivedData\\VersionedIndex")? else { return missing("VersionedIndex") };
    let Some(stack) = co.children(vi).into_iter().map(|(k, _)| k).find(|k| k.split(' ').next() == Some(ver.as_str())) else { return missing(&format!("versioned index {ver}")) };
    let mut n_vals = 0usize;
    for (name, key, ident) in &comps {
        if !hosts.contains(&name.as_str()) || !key.to_ascii_lowercase().starts_with(&format!("{host_arch}_")) {
            continue;
        }
        let Some(fam) = crate::cbs::family_key(key, ident) else { continue };
        let Some(v) = ident.split(',').filter_map(|p| p.trim().split_once('=')).find(|(k, _)| k.eq_ignore_ascii_case("Version")).map(|x| x.1.trim().to_string()) else { continue };
        let vpath = format!("DerivedData\\VersionedIndex\\{stack}\\ComponentFamilies\\{fam}\\v!{v}");
        if co.key(&vpath)?.is_none() || co.get(&vpath, "")?.is_some() {
            continue;
        }
        if let Some(x) = ssu(key).and_then(|xml| crate::sxs_payload::versioned_index_flags(xml)) {
            co.set(&vpath, "", &lean11_hive::RegData::dword(x))?;
            n_vals += 1;
        }
    }
    if n_vals < hosts.len() {
        log::warn!("advanced installer hosts {hosts:?}: only {n_vals} queried");
    }
    co.commit()?;
    Ok(n_vals)
}

/// Change-list position of a component (by its manifest), `usize::MAX` when unknown.
pub fn csi_position(pos: &std::collections::HashMap<u64, usize>, xml: &str) -> usize {
    csi_identity(xml).and_then(|i| pos.get(&crate::csi::family_hash(&i)).copied()).unwrap_or(usize::MAX)
}

/// The files of a component folder: the output's, plus the image's it did not write (an enable
/// session installs components the image has staged, their files stay in the image).
fn component_files(root: &std::path::Path, out: &std::path::Path, c: &str) -> Vec<(String, std::path::PathBuf)> {
    let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
    let mut dirs = vec![out.join("Windows/WinSxS").join(c)];
    if let Some(d) = lean11_wim::resolve_ci(root, &format!("Windows/WinSxS/{c}")) {
        dirs.push(d);
    }
    for d in dirs {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if e.path().is_file() && !files.iter().any(|(m, _)| m.eq_ignore_ascii_case(&n)) {
                files.push((n, e.path()));
            }
        }
    }
    files
}

pub fn write_gac(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    old_xml: &(dyn Fn(&str) -> Option<String> + Sync),
    csi_pos: &std::collections::HashMap<u64, usize>,
    unprojected: &std::collections::HashSet<String>,
    gac_gone: &std::collections::HashSet<String>,
    enable_session: bool,
) -> Result<String> {
    use lean11_hive::RegData;
    const NQ: &str = "Microsoft\\.NETFramework\\NGenQueue";
    const GN: &str = "Microsoft\\Fusion\\GACChangeNotification\\Default";
    let (added, mut removed) = component_changes(root, out)?;
    // (plus installed ones whose GAC folder went: DISM 24H2 uninstalls PowerShell 1.0's
    // Microsoft.PowerShell.Commands.Diagnostics 1.0.0.0 next to the 3.0.0.0 update)
    let mut gone_sorted: Vec<&String> = gac_gone.iter().collect();
    gone_sorted.sort();
    for c in gone_sorted {
        if !removed.iter().any(|r| r.eq_ignore_ascii_case(c)) {
            removed.push(c.clone());
        }
    }
    // component folders of the image (lower case); an enable session counts installed ones only (a
    // staged previous version is none: NetFx3's System.ServiceModel 10.0.27000.396 over the staged
    // 10.0.26100.1 goes into the GAC)
    let mut sxs_dirs: Vec<String> = names_in(root, "Windows/WinSxS").into_iter().map(|n| n.to_ascii_lowercase()).collect();
    if enable_session
        && let Some(p) = lean11_wim::resolve_ci(root, "Windows/System32/config/COMPONENTS")
    {
        let inst: std::collections::HashSet<String> = installed_components(&lean11_hive::Hive::open(&p, false)?)?.into_keys().map(|k| k.to_ascii_lowercase()).collect();
        sxs_dirs.retain(|d| inst.contains(d));
    }
    let new_xml = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned())
    };
    let family = |c: &str| -> String {
        let l = c.to_ascii_lowercase();
        let parts: Vec<&str> = l.rsplitn(4, '_').collect();
        if parts.len() == 4 { format!("{}_{}", parts[3], parts[1]) } else { l }
    };
    // first change-list position of every assembly name (any arch/version)
    let mut name_pos: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    // (several old versions of a family can go: PowerShell 1.0.0.0 and 10.0.26100.1 = GAC 1.0.0.0
    // and 3.0.0.0; they are uninstalled by ascending version, DISM 24H2 queue: uninstall 1.0.0.0,
    // uninstall 3.0.0.0, install 3.0.0.0, although the installed 1.0.0.0 has no change-list op)
    // (ordered by family: the uninstall commands of several families come out in a fixed order)
    let mut old: std::collections::BTreeMap<String, Vec<(usize, crate::gac::GacAssembly)>> = std::collections::BTreeMap::new();
    for c in &removed {
        if let Some(x) = old_xml(c).or_else(|| new_xml(c))
            && let Some(a) = crate::gac::manifest_gac(&x).with_context(|| format!("GAC assembly of {c}"))?
        {
            let pos = csi_position(csi_pos, &x);
            let p = name_pos.entry(a.name.to_ascii_lowercase()).or_insert(usize::MAX);
            *p = (*p).min(pos);
            old.entry(family(c)).or_default().push((pos, a));
        }
    }
    let mut new: Vec<(String, crate::gac::GacAssembly)> = Vec::new();
    let mut notify: std::collections::HashSet<String> = Default::default();
    let mut keep_notify: std::collections::HashSet<String> = Default::default();
    let mut unchanged_fams: std::collections::HashSet<String> = Default::default();
    let mut n_files = 0usize;
    let mut gac_links = String::new();
    // assemblies that enter the GAC (Fusion references, below)
    let mut gac_in: Vec<crate::gac::GacAssembly> = Vec::new();
    for c in &added {
        if let Some(x) = new_xml(c)
            && let Some(a) = crate::gac::manifest_gac(&x).with_context(|| format!("GAC assembly of {c}"))?
        {
            // the GAC folder gets every file of the component (also the ones without <gac>),
            // unless the manifest links the file there itself (fileCopy="false")
            // (a component that stays unprojected gets no GAC copy either: the CLR 2 WCF assemblies
            // of the .NET CU while .NET 3.5 is not installed)
            // like the projection: a family whose installed previous version has no GAC folder stays
            // out of the GAC (System.IdentityModel 3.0 while .NET 3.5 is off); a new family goes in
            // (a previous version of the same version line only: CBS keeps winners per major.minor,
            // the CLR 4 mscorlib 4.0.15920.121 is no previous version of the CLR 2 10.0.27000.370
            // NetFx3 installs from staged; nor is the component itself, staged in the image)
            let line = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
            let prev_installed = crate::sxs_payload::component_family(c).is_some_and(|(fam, ver)| {
                sxs_dirs.iter().any(|d| {
                    !d.eq_ignore_ascii_case(c) && crate::sxs_payload::component_family(d).is_some_and(|(f, v)| f == fam && line(&v) == line(&ver))
                })
            });
            let gac_name_dir = a.gac_dir().rsplit_once('/').map(|x| x.0.to_string()).unwrap_or_default();
            let prev_in_gac = lean11_wim::resolve_ci(root, &gac_name_dir).is_some();
            if a.in_gac && !unprojected.contains(c) && (!prev_installed || prev_in_gac) {
                gac_in.push(a.clone());
            }
            if a.in_gac && a.file_copy && !unprojected.contains(c) && (!prev_installed || prev_in_gac) {
                let dst = out.join(a.gac_dir());
                for (n, path) in component_files(root, out, c) {
                    {
                        let raw = std::fs::read(&path)?;
                        // (a delta in the store is no GAC copy)
                        if crate::sxs_payload::sxs_delta(&raw).is_ok() {
                            log::warn!("gac: {c}/{n} is a delta in the store, not copied");
                            continue;
                        }
                        // (a file the image keeps DCS-compressed in the store goes in plain: the staged
                        // mscorlib 10.0.27000.370 NetFx3 installs)
                        let plain = lean11_cab::sxs::plain(&raw).with_context(|| format!("decompressing {c}/{n}"))?;
                        std::fs::create_dir_all(&dst)?;
                        std::fs::write(dst.join(&n), &plain)?;
                        // (a hard link of the WinSxS file in the image)
                        gac_links.push_str(&format!("{}/{n}\tWindows/WinSxS/{c}/{n}\n", a.gac_dir().trim_end_matches('/')));
                        n_files += 1;
                    }
                }
            }
            // (a change notification only for an assembly that is in the GAC now: not for NGen-only
            // native images like NetFx4-clr_dll, nor the CLR 2 Microsoft.VisualC while .NET 3.5 is off)
            // (nor one whose GAC files stay byte-identical: Microsoft.VisualC 10.0 of KB5137006)
            let unchanged = {
                let gac = lean11_wim::resolve_ci(root, a.gac_dir().trim_end_matches('/'));
                let files: Vec<std::path::PathBuf> = component_files(root, out, c).into_iter().map(|(_, p)| p).collect();
                !files.is_empty()
                    && gac.is_some_and(|g| {
                        // (same file set: no file removed from the GAC folder either)
                        std::fs::read_dir(&g).map(|d| d.flatten().filter(|e| e.path().is_file()).count()).unwrap_or(0) == files.len()
                            && files.iter().all(|f| {
                            let n = f.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
                            // (the store file may be DCS-compressed, the GAC copy is plain)
                            lean11_wim::resolve_ci(&g, &n)
                                .and_then(|o| std::fs::read(o).ok())
                                .is_some_and(|o| std::fs::read(f).ok().is_some_and(|x| lean11_cab::sxs::plain(&x).is_ok_and(|x| *x == *o)))
                        })
                    })
            };
            if a.in_gac && !unprojected.contains(c) && (!prev_installed || prev_in_gac) {
                if unchanged {
                    // (its notification stays as it is, and NGen is not asked again)
                    keep_notify.insert(a.notification_name().to_ascii_lowercase());
                    unchanged_fams.insert(family(c));
                } else {
                    notify.insert(family(c));
                }
            }
            let p = name_pos.entry(a.name.to_ascii_lowercase()).or_insert(usize::MAX);
            *p = (*p).min(csi_position(csi_pos, &x));
            new.push((family(c), a));
        }
    }
    // (an installed version that stays installed but whose GAC entry the new version takes over is
    // uninstalled as well: 24H2's .NET 4.8.1 RTM components 4.0.15912 stay with their package, the
    // CU's 4.0.15920.100 installs the same GAC identity; DISM queues "uninstall System.Xaml.Hosting,
    // Version=4.0.0.0" before the install, 294 such commands)
    {
        let base_co = lean11_hive::Hive::open(
            &lean11_wim::resolve_ci(root, "Windows/System32/config/COMPONENTS").ok_or_else(|| anyhow::anyhow!("image has no COMPONENTS hive"))?,
            false,
        )?;
        let mut by_fam: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
        for c in installed_components(&base_co)?.into_keys() {
            by_fam.entry(family(&c)).or_default().push(c);
        }
        let removed_l: std::collections::HashSet<String> = removed.iter().map(|r| r.to_ascii_lowercase()).collect();
        for (fam, a) in &new {
            // (only an assembly that enters the GAC takes an identity over)
            if !a.in_gac || !gac_in.iter().any(|g| g.notification_name().eq_ignore_ascii_case(&a.notification_name())) {
                continue;
            }
            let id = a.notification_name().to_ascii_lowercase();
            for c in by_fam.get(fam).into_iter().flatten() {
                if removed_l.contains(&c.to_ascii_lowercase()) || old.get(fam).is_some_and(|v| v.iter().any(|(_, o)| o.notification_name().eq_ignore_ascii_case(&id))) {
                    continue;
                }
                let Some(x) = old_xml(c) else { continue };
                let Some(o) = crate::gac::manifest_gac(&x).with_context(|| format!("GAC assembly of {c}"))? else { continue };
                if !o.in_gac || o.notification_name().to_ascii_lowercase() != id || lean11_wim::resolve_ci(root, o.gac_dir().trim_end_matches('/')).is_none() {
                    continue;
                }
                let pos = csi_position(csi_pos, &x);
                let p = name_pos.entry(o.name.to_ascii_lowercase()).or_insert(usize::MAX);
                *p = (*p).min(pos);
                old.entry(fam.clone()).or_default().push((pos, o));
            }
        }
    }
    for v in old.values_mut() {
        let ver = |v: &str| -> Vec<u32> { v.split('.').map(|x| x.parse().unwrap_or(0)).collect() };
        // (ascending version: an installed old version has no change-list position)
        v.sort_by(|a, b| ver(&a.1.version).cmp(&ver(&b.1.version)).then_with(|| a.0.cmp(&b.0)));
    }
    let old_all = || old.values().flatten().map(|(_, a)| a);
    // queue commands per arch, in order
    let mut queues: std::collections::BTreeMap<&'static str, Vec<String>> = std::collections::BTreeMap::new();
    let cmd = |a: &crate::gac::GacAssembly, install: bool| -> Option<String> {
        let (ver, param, _) = a.ngen.as_ref()?;
        let p = if install {
            param.clone()
        } else {
            // the uninstall command drops /queue:N with the blank after it ("/NoDependencies
            // /queue:2 /version:v4.0.30319" -> "/NoDependencies /version:v4.0.30319"; a trailing
            // "/queue:1" leaves "/NoDependencies ")
            match param.to_ascii_lowercase().find("/queue:") {
                Some(i) => {
                    let end = param[i..].find(' ').map_or(param.len(), |j| i + j + 1);
                    format!("{}{}", &param[..i], &param[end..])
                }
                None => param.clone(),
            }
        };
        Some(format!("{} \"{}\" {p}", if install { "install" } else { "uninstall" }, a.ngen_identity(ver)))
    };
    let mut notify_del: Vec<String> = Vec::new();
    // CGacPrimitiveInstaller collects the changes in a hash table keyed by the assembly name
    // (case-insensitive, crate::gac::ngen_bucket) and CommitChanges walks it bucket by bucket,
    // each bucket in insertion order (= CSI's change-list order; lean11: component order), every
    // name with the uninstall of the old version before the install of the new one.
    type Entry<'a> = (String, Vec<&'a crate::gac::GacAssembly>, Option<&'a crate::gac::GacAssembly>);
    let olds_of = |fam: &str| -> Vec<&crate::gac::GacAssembly> { old.get(fam).map(|v| v.iter().map(|(_, a)| a).collect()).unwrap_or_default() };
    let mut entries: Vec<Entry> = Vec::new();
    for (fam, a) in &new {
        entries.push((fam.clone(), olds_of(fam), Some(a)));
    }
    let mut old_fams: Vec<&String> = old.keys().collect();
    old_fams.sort();
    for fam in old_fams {
        if !new.iter().any(|(f, _)| f == fam) {
            entries.push((fam.clone(), olds_of(fam), None));
        }
    }
    let name_of = |e: &Entry| -> String { e.2.or(e.1.last().copied()).map(|a| a.name.clone()).unwrap_or_default() };
    // the change table starts with 7 buckets and, when a name would exceed 5 per bucket, grows to
    // twice the names it holds (KB5132057: 22 names, 7 buckets; KB5137006: 149 names, 72 buckets)
    // (simulated: names are inserted in change-list order, each at the tail of its bucket; a
    // resize re-inserts the chains bucket by bucket, so the iteration order after it is not the
    // plain (bucket, insertion) order; docs/re/csi-ngen.md)
    // (change-list position, then the entry's own order for names without one)
    let mut names: Vec<(usize, usize, String)> = Vec::new();
    {
        let mut seen: std::collections::HashSet<String> = Default::default();
        for (i, e) in entries.iter().enumerate().filter(|(_, e)| !unchanged_fams.contains(&e.0) && (e.2.is_some_and(|a| a.in_gac) || e.1.iter().any(|a| a.in_gac))) {
            let n = name_of(e).to_ascii_lowercase();
            if seen.insert(n.clone()) {
                names.push((name_pos.get(&n).copied().unwrap_or(usize::MAX), i, n));
            }
        }
    }
    names.sort();
    let mut nb = 7u64;
    let mut table: Vec<Vec<String>> = vec![Vec::new(); 7];
    for (k, (_, _, n)) in names.iter().enumerate() {
        let k = k as u64 + 1;
        if k > 5 * nb {
            let new_nb = 2 * k;
            let mut t: Vec<Vec<String>> = vec![Vec::new(); new_nb as usize];
            for chain in &table {
                for x in chain {
                    t[crate::gac::ngen_bucket(x, new_nb) as usize].push(x.clone());
                }
            }
            table = t;
            nb = new_nb;
        }
        table[crate::gac::ngen_bucket(n, nb) as usize].push(n.clone());
    }
    let rank: std::collections::HashMap<String, usize> = table.concat().into_iter().enumerate().map(|(i, n)| (n, i)).collect();
    let mut keyed: Vec<(usize, usize, usize, _)> = entries
        .into_iter()
        .enumerate()
        .map(|(i, e)| {
            let n = name_of(&e).to_ascii_lowercase();
            (rank.get(&n).copied().unwrap_or(usize::MAX), name_pos.get(&n).copied().unwrap_or(usize::MAX), i, e)
        })
        .collect();
    keyed.sort_by_key(|(b, p, i, _)| (*b, *p, *i));
    // (one entry per queue and command: the amd64 and x86 manifests of an MSIL assembly)
    let mut queued: std::collections::HashSet<(&'static str, String)> = Default::default();
    for (_, _, _, (fam, olds, a)) in &keyed {
        if unchanged_fams.contains(fam) {
            for o in olds {
                notify_del.push(o.notification_name());
            }
            continue;
        }
        for o in olds {
            notify_del.push(o.notification_name());
            // (NGen-only native images without a GAC entry are not queued: NetFx4-clr_dll)
            for q in o.ngen_queues().into_iter().filter(|_| o.in_gac) {
                if let Some(c) = cmd(o, false)
                    && queued.insert((q, c.to_ascii_lowercase()))
                {
                    queues.entry(q).or_default().push(c);
                }
            }
        }
        if let Some(a) = a {
            for q in a.ngen_queues().into_iter().filter(|_| a.in_gac) {
                if let Some(c) = cmd(a, true)
                    && queued.insert((q, c.to_ascii_lowercase()))
                {
                    queues.entry(q).or_default().push(c);
                }
            }
        }
    }
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let sz = |s: &str| RegData { kind: 1, data: s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect() };
    let mut n_q = 0usize;
    for (q, cmds) in &queues {
        let dk = format!("{NQ}\\{q}\\Default");
        let first = match sw.key(&dk)? {
            Some(n) => sw.children(n).into_iter().filter_map(|(k, _)| k.parse::<u32>().ok()).max().unwrap_or(0) + 1,
            None => 1,
        };
        let mut persisted: Vec<(u32, String)> = match sw.key(&format!("{NQ}\\{q}\\PersistedPriorities"))? {
            Some(n) => sw
                .values(n)
                .into_iter()
                .filter(|(_, d)| d.kind == 1)
                .filter_map(|(k, d)| Some((k.parse::<u32>().ok()?, d.as_string()?.trim_end_matches('\0').to_string())))
                .collect(),
            None => Vec::new(),
        };
        persisted.sort();
        let all = cmds.iter().cloned().chain(std::iter::once("update /queue".to_string())).chain(persisted.into_iter().map(|x| x.1));
        for (next, c) in (first..).zip(all) {
            sw.set(&format!("{dk}\\{next}"), "", &sz(&c))?;
            n_q += 1;
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let ft = (now + 11_644_473_600) * 10_000_000;
    let mut n_n = 0usize;
    if let Some(n) = sw.key(GN)? {
        let del: std::collections::HashSet<String> = notify_del.iter().map(|s| s.to_ascii_lowercase()).filter(|s| !keep_notify.contains(s)).collect();
        sw.retain_values(n, |name, _| !del.contains(&name.to_ascii_lowercase()))?;
    }
    for (fam, a) in &new {
        if !notify.contains(fam) {
            continue;
        }
        sw.set(GN, &a.notification_name(), &RegData { kind: 3, data: ft.to_le_bytes().to_vec() })?;
        n_n += 1;
    }
    // StoreChangeID counters (CGacPrimitiveInstaller::DetermineStoreChangeId): +1 per session that
    // changed the GAC, the bitness-specific ones when assemblies of that bitness changed
    // (only what was written or deleted: kept notifications of unchanged assemblies do not count)
    let n_del = notify_del.iter().filter(|s| !keep_notify.contains(&s.to_ascii_lowercase())).count();
    if n_n + n_del > 0 {
        let archs: Vec<String> = new
            .iter()
            .filter(|(f, _)| notify.contains(f))
            .map(|(_, a)| a.arch.to_ascii_lowercase())
            .chain(old_all().filter(|a| !keep_notify.contains(&a.notification_name().to_ascii_lowercase())).map(|a| a.arch.to_ascii_lowercase()))
            .collect();
        let b32 = archs.iter().any(|a| a == "x86" || a == "msil");
        let b64 = archs.iter().any(|a| a == "amd64" || a == "msil" || a == "arm64");
        for (name, on) in [("StoreChangeID", true), ("StoreChangeIDFor32BitProcesses", b32), ("StoreChangeIDFor64BitProcesses", b64)] {
            if on {
                let v = sw.get(GN, name)?.and_then(|d| d.as_dword()).unwrap_or(0);
                sw.set(GN, name, &RegData::dword(v + 1))?;
            }
        }
    }
    // the GAC installer's references (`...\Fusion\References\<identity>\{2EC93463-...}`, value
    // `{71F8EFBF-...}` = ".NET Framework Redist Setup"): an assembly that leaves the GAC loses its key,
    // one that enters gets it (DISM 25H2: Microsoft.Ink 6.1.0.0 amd64 + x86 -> msil; 24H2 also the
    // PowerShell 1.0 assemblies of the removed PowerShell 2.0 engine)
    let ref_key = |a: &crate::gac::GacAssembly| -> String {
        let base = if a.clr4 { "WOW6432Node\\Microsoft\\.NETFramework\\Fusion\\References" } else { "WOW6432Node\\Microsoft\\Fusion\\References" };
        format!("{base}\\{}", a.ngen_identity(&a.version))
    };
    let wanted: std::collections::HashSet<String> = gac_in.iter().map(|a| ref_key(a).to_ascii_lowercase()).collect();
    let mut n_refs = 0usize;
    // (in a fixed order: the hive layout stays reproducible)
    let mut gone_refs: Vec<String> = old_all().filter(|o| o.in_gac).map(ref_key).filter(|k| !wanted.contains(&k.to_ascii_lowercase())).collect();
    gone_refs.sort_by_key(|k| k.to_ascii_lowercase());
    gone_refs.dedup_by_key(|k| k.to_ascii_lowercase());
    for k in gone_refs {
        if let Some(node) = sw.key(&k)? {
            delete_subtree(&mut sw, node)?;
            n_refs += 1;
        }
    }
    for a in &gac_in {
        let k = ref_key(a);
        if sw.key(&k)?.is_none() {
            sw.set(&format!("{k}\\{{2EC93463-B0C3-45E1-8364-327E96AEA856}}"), "{71F8EFBF-09AF-418D-91F1-52707CDFA274}", &sz(".NET Framework Redist Setup"))?;
            n_refs += 1;
        }
    }
    sw.commit()?;
    std::fs::write(out.join("LINKS-GAC.tsv"), gac_links)?;
    Ok(format!("{n_q} NGen queue entries, {n_n} change notifications ({} old), {n_files} GAC files, {n_refs} Fusion references", notify_del.len()))
}

/// The Events advanced installer: providers of removed components (and the channels they own) go
/// unless a new component declares them again, then the providers of newly installed components
/// are written from scratch (Publishers\{guid} with ChannelReferences, owned Channels\<name>).
pub fn write_events(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    old_xml: &(dyn Fn(&str) -> Option<String> + Sync),
) -> Result<String> {
    use lean11_hive::RegData;
    const WE: &str = "Microsoft\\Windows\\CurrentVersion\\WINEVT";
    let (added, removed) = component_changes(root, out)?;
    let new_xml = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned())
    };
    let provs = |x: Option<String>, c: &str| -> Result<Vec<crate::events::Provider>> {
        match x {
            Some(x) if x.contains("<instrumentation") => crate::events::manifest_providers(&x).with_context(|| format!("event providers of {c}")),
            _ => Ok(Vec::new()),
        }
    };
    let mut new_p = Vec::new();
    for c in &added {
        new_p.extend(provs(new_xml(c), c)?);
    }
    let mut old_p = Vec::new();
    for c in &removed {
        old_p.extend(provs(old_xml(c).or_else(|| new_xml(c)), c)?);
    }
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let delete_tree = |sw: &mut lean11_hive::Hive, path: &str| -> Result<bool> {
        let Some(n) = sw.key(path)? else { return Ok(false) };
        let mut stack = vec![n];
        let mut order = Vec::new();
        while let Some(x) = stack.pop() {
            order.push(x);
            stack.extend(sw.children(x).into_iter().map(|(_, c)| c));
        }
        for x in order.into_iter().rev() {
            sw.delete_node(x)?;
        }
        Ok(true)
    };
    let (mut n_del, mut n_pub, mut n_chan) = (0usize, 0usize, 0usize);
    // old registrations: channels nobody declares any more go, re-declared channels lose only the
    // values the old declaration wrote; publishers are rewritten from scratch
    let new_chans: std::collections::HashSet<String> = new_p.iter().flat_map(|p| p.channels.iter().map(|(c, _)| c.to_ascii_lowercase())).collect();
    for p in old_p.iter().chain(new_p.iter()) {
        for (ch, vals) in &p.channels {
            let ck = format!("{WE}\\Channels\\{ch}");
            let owner = sw.get(&ck, "OwningPublisher")?.and_then(|d| d.as_string()).map(|o| o.trim_end_matches('\0').to_ascii_lowercase());
            if owner.as_deref() != Some(p.guid.as_str()) {
                continue;
            }
            if new_chans.contains(&ch.to_ascii_lowercase()) {
                if let Some(n) = sw.key(&ck)? {
                    let own: std::collections::HashSet<String> = vals.iter().map(|(n, _, _)| n.to_ascii_lowercase()).collect();
                    sw.retain_values(n, |name, _| !own.contains(&name.to_ascii_lowercase()))?;
                }
            } else if delete_tree(&mut sw, &ck)? {
                n_del += 1;
            }
        }
        if delete_tree(&mut sw, &format!("{WE}\\Publishers\\{}", p.guid))? {
            n_del += 1;
        }
    }
    let rd = |kind: u32, data: &[u8]| RegData { kind, data: data.to_vec() };
    for p in &new_p {
        let pk = format!("{WE}\\Publishers\\{}", p.guid);
        for (n, k, d) in &p.values {
            sw.set(&pk, n, &rd(*k, d))?;
        }
        if !p.refs.is_empty() {
            let cr = format!("{pk}\\ChannelReferences");
            sw.set(&cr, "Count", &RegData::dword(p.refs.len() as u32))?;
            for (i, (name, id, flags)) in p.refs.iter().enumerate() {
                let k = format!("{cr}\\{i}");
                let z: Vec<u8> = name.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect();
                sw.set(&k, "", &RegData { kind: 1, data: z })?;
                sw.set(&k, "Flags", &RegData::dword(*flags))?;
                sw.set(&k, "Id", &RegData::dword(*id))?;
            }
        }
        n_pub += 1;
        for (ch, vals) in &p.channels {
            let ck = format!("{WE}\\Channels\\{ch}");
            for (n, k, d) in vals {
                sw.set(&ck, n, &rd(*k, d))?;
            }
            n_chan += 1;
        }
    }
    // EventLog autologger entries follow the publishers (after all channels exist)
    let mut sys = lean11_hive::Hive::open(&out.join("Windows/System32/config/SYSTEM"), true)?;
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    let new_guids: std::collections::HashSet<&str> = new_p.iter().map(|p| p.guid.as_str()).collect();
    for p in &old_p {
        if !new_guids.contains(p.guid.as_str()) {
            write_autologgers(&sw, &mut sys, &ccs, &p.guid, None)?;
        }
    }
    for p in &new_p {
        write_autologgers(&sw, &mut sys, &ccs, &p.guid, Some(&p.refs))?;
    }
    // a publisher importing the classic System / Application log gets a source there with its
    // message file and GUID (wevtutil im; DISM 24H2/25H2: Microsoft-Windows-CommonLog,
    // Hotpatch-Monitor, PCRPF, ZTHELPER, winsrvext, Configuration-Change-Monitor)
    let mut n_src = 0usize;
    for p in &new_p {
        let text = |d: &[u8]| String::from_utf16_lossy(&d.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()).trim_end_matches('\0').to_string();
        let Some(name) = p.values.iter().find(|(n, _, _)| n.is_empty()).map(|(_, _, d)| text(d)).filter(|n| !n.is_empty()) else { continue };
        let msg = p.values.iter().find(|(n, _, _)| n.eq_ignore_ascii_case("MessageFileName")).map(|(_, k, d)| RegData { kind: *k, data: d.clone() });
        for (log, _, flags) in &p.refs {
            if *flags != 1 || !["system", "application"].contains(&log.to_ascii_lowercase().as_str()) {
                continue;
            }
            let Some(el) = sys.key(&format!("{ccs}\\Services\\EventLog"))? else { continue };
            let Some(log_name) = sys.children(el).into_iter().map(|(n, _)| n).find(|n| n.eq_ignore_ascii_case(log)) else { continue };
            let k = format!("{ccs}\\Services\\EventLog\\{log_name}\\{name}");
            // (an existing source stays as it is: System\Ntfs keeps its message file without a
            // ProviderGuid in all three DISM references)
            if sys.key(&k)?.is_some() {
                continue;
            }
            if let Some(m) = &msg {
                sys.set(&k, "EventMessageFile", m)?;
            }
            sys.set(&k, "ProviderGuid", &RegData::sz(&p.guid))?;
            n_src += 1;
        }
    }
    sys.commit()?;
    sw.commit()?;
    Ok(format!("{n_pub} providers and {n_chan} channels written, {n_src} classic log sources, {n_del} old keys removed"))
}

/// The Task Scheduler advanced installer: newly installed components register their tasks (an
/// existing registration of the same path goes first, so a component update re-registers its
/// tasks under a new GUID), tasks of removed components that no new component declares again are
/// unregistered. GUIDs are derived from the task so builds are reproducible (DISM: random).
pub fn write_tasks(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    old_xml: &(dyn Fn(&str) -> Option<String> + Sync),
) -> Result<String> {
    use lean11_hive::RegData;
    use sha2::Digest;
    const TC: &str = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache";
    let (added, removed) = component_changes(root, out)?;
    let new_xml = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned())
    };
    // family of a component key: without version and hash
    let family = |c: &str| -> String {
        let l = c.to_ascii_lowercase();
        let parts: Vec<&str> = l.rsplitn(4, '_').collect(); // hash, culture, version, rest
        if parts.len() == 4 { format!("{}_{}", parts[3], parts[1]) } else { l }
    };
    let tasks_of = |x: Option<String>, c: &str| -> Result<Vec<crate::tasks::TaskReg>> {
        match x {
            Some(x) if x.contains("<taskScheduler") => crate::tasks::manifest_tasks(&x).with_context(|| format!("tasks of {c}")),
            _ => Ok(Vec::new()),
        }
    };
    let mut old_by_family: std::collections::HashMap<String, Vec<crate::tasks::TaskReg>> = std::collections::HashMap::new();
    for c in &removed {
        let ts = tasks_of(old_xml(c).or_else(|| new_xml(c)), c)?;
        old_by_family.entry(family(c)).or_default().extend(ts);
    }
    // CSI's TaskSchedulerDiffer: the installer runs for a component update only when the task
    // section changed, and then (re-)registers every task of the new version
    let mut new_tasks: Vec<(String, crate::tasks::TaskReg)> = Vec::new();
    let mut gone_paths: Vec<String> = Vec::new();
    // (the registrations of the image, for a component whose previous version is not readable)
    let reg_sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), false)?;
    let registered_hash = |path: &str| -> Option<Vec<u8>> {
        let id = reg_sw.get(&format!("{TC}\\Tree{path}"), "Id").ok()??.as_string()?;
        reg_sw.get(&format!("{TC}\\Tasks\\{}", id.trim_end_matches('\0')), "Hash").ok()?.map(|d| d.data)
    };
    for c in &added {
        let mut ts = tasks_of(new_xml(c), c)?;
        let old = old_by_family.remove(&family(c)).unwrap_or_default();
        // no previous version to compare with: a task already registered with the same
        // definition stays as it is (24H2 NDP: the four .NET Framework NGEN v4.0.30319 tasks keep
        // their registration, Id and security descriptor)
        if old.is_empty() {
            ts.retain(|t| registered_hash(&t.path).as_deref() != Some(&t.hash[..]));
            if ts.is_empty() {
                continue;
            }
        }
        let key = |v: &[crate::tasks::TaskReg]| -> Vec<(String, [u8; 32])> {
            let mut k: Vec<_> = v.iter().map(|t| (t.path.to_ascii_lowercase(), t.hash)).collect();
            k.sort();
            k
        };
        if key(&ts) == key(&old) {
            continue;
        }
        let paths: std::collections::HashSet<String> = ts.iter().map(|t| t.path.to_ascii_lowercase()).collect();
        gone_paths.extend(old.into_iter().filter(|t| !paths.contains(&t.path.to_ascii_lowercase())).map(|t| t.path));
        new_tasks.extend(ts.into_iter().map(|t| (c.clone(), t)));
    }
    // removed components without a successor
    for (_, old) in old_by_family {
        gone_paths.extend(old.into_iter().map(|t| t.path));
    }
    let declared: std::collections::HashSet<String> = new_tasks.iter().map(|(_, t)| t.path.to_ascii_lowercase()).collect();
    gone_paths.retain(|p| !declared.contains(&p.to_ascii_lowercase()));
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    if std::env::var_os("LEAN11_TASK_DEBUG").is_some() {
        for (c, t) in &new_tasks {
            let old = sw.get(&format!("{TC}\\Tree{}", t.path), "Id")?.and_then(|d| d.as_string()).map(|s| s.trim_end_matches('\0').to_string());
            let same = match &old {
                Some(id) => sw.get(&format!("{TC}\\Tasks\\{id}"), "Hash")?.map(|d| d.data) == Some(t.hash.to_vec()),
                None => false,
            };
            log::warn!("TASK\t{c}\t{}\t{}\t{same}", t.path, old.is_some());
        }
        for p in &gone_paths {
            log::warn!("GONE\t{p}");
        }
    }
    let utf16z = |s: &str| -> Vec<u8> { s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect() };
    let sz = |s: &str| RegData { kind: 1, data: utf16z(s) };
    // drops the Tasks and category entries of the registration at `path`; true if there was one
    let unregister_entry = |sw: &mut lean11_hive::Hive, path: &str| -> Result<bool> {
        let tree = format!("{TC}\\Tree{path}");
        let Some(id) = sw.get(&tree, "Id")?.and_then(|d| d.as_string()) else { return Ok(false) };
        let id = id.trim_end_matches('\0').to_string();
        for k in ["Tasks", "Plain", "Logon", "Boot", "Maintenance"] {
            if let Some(n) = sw.key(&format!("{TC}\\{k}\\{id}"))? {
                sw.delete_node(n)?;
            }
        }
        Ok(true)
    };
    let (mut n_new, mut n_re, mut n_gone) = (0usize, 0usize, 0usize);
    for p in &gone_paths {
        if unregister_entry(&mut sw, p)? {
            if let Some(n) = sw.key(&format!("{TC}\\Tree{p}"))? {
                sw.delete_node(n)?;
            }
            n_gone += 1;
        }
    }
    for (comp, t) in &new_tasks {
        if unregister_entry(&mut sw, &t.path)? {
            n_re += 1;
        } else {
            n_new += 1;
        }
        // folders of the path (CreateRegistrationPath): new ones inherit from their parent
        let parts: Vec<&str> = t.path.trim_start_matches('\\').split('\\').collect();
        let mut folder = format!("{TC}\\Tree");
        for part in &parts[..parts.len().saturating_sub(1)] {
            let parent_sd = sw.get(&folder, "SD")?.map(|d| d.data);
            folder = format!("{folder}\\{part}");
            if sw.key(&folder)?.is_none() {
                let sd = crate::tasks::new_object_sd(None, parent_sd.as_deref(), "S-1-5-18", "S-1-5-18", true)?;
                sw.set(&folder, "SD", &RegData { kind: 3, data: sd })?;
            }
        }
        let parent_sd = sw.get(&folder, "SD")?.map(|d| d.data);
        let sd = crate::tasks::new_object_sd(t.sddl.as_deref(), parent_sd.as_deref(), "S-1-5-18", "S-1-5-18", false)
            .with_context(|| format!("security descriptor of {}", t.path))?;
        let h: [u8; 32] = sha2::Sha256::digest(format!("lean11 task {comp} {}", t.path).as_bytes()).into();
        let mut g = [0u8; 16];
        g.copy_from_slice(&h[..16]);
        g[6] = (g[6] & 0x0F) | 0x40;
        g[8] = (g[8] & 0x3F) | 0x80;
        let hx = |r: std::ops::Range<usize>| g[r].iter().map(|b| format!("{b:02X}")).collect::<String>();
        let id = format!("{{{}-{}-{}-{}-{}}}", hx(0..4), hx(4..6), hx(6..8), hx(8..10), hx(10..16));
        let tree = format!("{TC}\\Tree{}", t.path);
        let mut idd: Vec<u8> = id.encode_utf16().flat_map(u16::to_le_bytes).collect();
        idd.extend_from_slice(&[0, 0, 0, 0]);
        sw.set(&tree, "Id", &RegData { kind: 1, data: idd })?;
        sw.set(&tree, "Index", &RegData::dword(t.index))?;
        sw.set(&tree, "SD", &RegData { kind: 3, data: sd })?;
        let tk = format!("{TC}\\Tasks\\{id}");
        sw.set(&tk, "Actions", &RegData { kind: 3, data: t.actions.clone() })?;
        sw.set(&tk, "Hash", &RegData { kind: 3, data: t.hash.to_vec() })?;
        sw.set(&tk, "Path", &sz(&t.path))?;
        sw.set(&tk, "Triggers", &RegData { kind: 3, data: t.triggers.clone() })?;
        sw.set(&tk, "URI", &sz(&t.uri))?;
        for (n, v) in &t.values {
            sw.set(&tk, n, &sz(v))?;
        }
        if let Some(s) = t.schema {
            sw.set(&tk, "Schema", &RegData::dword(s))?;
        }
        let cat = match t.index {
            1 => "Boot",
            2 => "Logon",
            _ => "Plain",
        };
        sw.create_key(&format!("{TC}\\{cat}\\{id}"))?;
        if t.maintenance {
            sw.create_key(&format!("{TC}\\Maintenance\\{id}"))?;
        }
    }
    sw.commit()?;
    Ok(format!("{n_new} new, {n_re} re-registered, {n_gone} removed ({} components with tasks)", new_tasks.iter().map(|x| &x.0).collect::<std::collections::HashSet<_>>().len()))
}

/// CMI setting defaults in the registry (configurationSchema `regkey` handlers): when a component
/// update changes a setting's default and the value still holds the old default, the new default
/// is written (values that differ from the old default stay, as in the DISM reference). A setting
/// the previous version did not have gets its default when the value does not exist yet, a
/// setting without default its key (DISM 25H2: Command Processor LockBatchFilesWhenInUse, the empty
/// ClickNote\OemCustomizationWinF18..20 keys of twinui 26100.10068). A setting the new version no
/// longer has goes (its value, or the subkey of a complex setting: the two Passpoint root
/// certificates of wifinetworkmanager 26100.5074 that 26100.9974 dropped).
pub fn write_setting_defaults(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    old_xml: &(dyn Fn(&str) -> Option<String> + Sync),
) -> Result<String> {
    let (added, removed) = component_changes(root, out)?;
    let new_xml = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned())
    };
    let family = |c: &str| -> String {
        let l = c.to_ascii_lowercase();
        let parts: Vec<&str> = l.rsplitn(4, '_').collect();
        if parts.len() == 4 { format!("{}_{}", parts[3], parts[1]) } else { l }
    };
    type Key = (String, String, String);
    let mut old: std::collections::HashMap<Key, lean11_hive::RegData> = std::collections::HashMap::new();
    // (every setting of a previous version, with or without default, per family)
    // (ordered: deletions happen in a reproducible order, a complex setting's subkey before values below it)
    let mut old_keys: std::collections::BTreeMap<String, std::collections::BTreeSet<Key>> = std::collections::BTreeMap::new();
    let mut old_fams: std::collections::HashSet<String> = std::collections::HashSet::new();
    for c in &removed {
        let Some(x) = old_xml(c).or_else(|| new_xml(c)) else { continue };
        for (h, p, n, d) in crate::sxs_payload::manifest_settings(&x).with_context(|| format!("settings of {c}"))? {
            let k = (h.to_string(), p.to_ascii_lowercase(), n.to_ascii_lowercase());
            old_keys.entry(family(c)).or_default().insert(k.clone());
            if let Some(d) = d {
                old.insert(k, d);
            }
        }
        old_fams.insert(family(c));
    }
    let sys_dst = out.join("Windows/System32/config/SYSTEM");
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let mut sys = lean11_hive::Hive::open(&sys_dst, true)?;
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    let mut n = 0usize;
    // (the settings of each updated family's new version, to drop the old ones it no longer has)
    let mut new_keys: std::collections::BTreeMap<String, std::collections::BTreeSet<Key>> = std::collections::BTreeMap::new();
    for c in &added {
        if !old_fams.contains(&family(c)) {
            continue;
        }
        let Some(x) = new_xml(c) else { continue };
        // (a new version without any setting still counts: its predecessor's settings go)
        new_keys.entry(family(c)).or_default();
        for (h, p, name, _) in crate::sxs_payload::manifest_settings(&x).with_context(|| format!("settings of {c}"))? {
            new_keys.entry(family(c)).or_default().insert((h.to_string(), p.to_ascii_lowercase(), name.to_ascii_lowercase()));
        }
    }
    for (fam, keys) in &old_keys {
        let Some(now) = new_keys.get(fam) else { continue };
        for (h, p, name) in keys.iter().filter(|k| !now.contains(*k)) {
            let hv = if h == "SYSTEM" { &mut sys } else { &mut sw };
            let path = p.replace("{currentcontrolset}", &ccs);
            let Some(node) = hv.key(&path)? else { continue };
            if name == "/" {
                // (a complex setting: its subkey)
                delete_subtree(hv, node)?;
                n += 1;
            } else if hv.value(node, name)?.is_some() {
                hv.retain_values(node, |v, _| !v.eq_ignore_ascii_case(name))?;
                n += 1;
            }
        }
    }
    // (a new family's settings are all new: DISM 24H2 gaming-configuration creates
    // GamingConfiguration\OEMApps\OEMAppPathsAndName1..3, dynamiclights Lighting\Backlight)
    for c in &added {
        let Some(x) = new_xml(c) else { continue };
        let had = old_keys.get(&family(c));
        for (h, p, name, d) in crate::sxs_payload::manifest_settings(&x).with_context(|| format!("settings of {c}"))? {
            let k = (h.to_string(), p.to_ascii_lowercase(), name.to_ascii_lowercase());
            let hv = if h == "SYSTEM" { &mut sys } else { &mut sw };
            let path = p.replace("{CurrentControlSet}", &ccs);
            // a setting the previous version did not have
            if !had.is_some_and(|s| s.contains(&k)) {
                match &d {
                    Some(d) if hv.get(&path, &name)?.is_none() => {
                        hv.set(&path, &name, d)?;
                        n += 1;
                    }
                    None if hv.key(&path)?.is_none() => {
                        hv.create_key(&path)?;
                        n += 1;
                    }
                    _ => {}
                }
                continue;
            }
            let Some(d) = d else { continue };
            let Some(od) = old.get(&k) else { continue };
            if *od == d {
                continue;
            }
            if hv.get(&path, &name)?.as_ref() == Some(od) {
                hv.set(&path, &name, &d)?;
                n += 1;
            }
        }
    }
    sw.commit()?;
    sys.commit()?;
    Ok(format!("{n} changed setting defaults applied"))
}

/// The AppX deployment service puts itself on the early start list once it starts automatically
/// (appxdeploymentserver.dll event EarlyStartServiceAdded "Service %1 added to EarlyStartServices
/// list"): DISM 24H2 and 25H2 append "AppxSvc" to `Control\EarlyStartServices` when 26100.9974
/// turns AppXSvc from demand to auto start. Returns whether it was added.
pub fn write_appx_early_start(out: &std::path::Path) -> Result<bool> {
    let mut sys = lean11_hive::Hive::open(&out.join("Windows/System32/config/SYSTEM"), true)?;
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    if sys.get(&format!("{ccs}\\Services\\AppXSvc"), "Start")?.and_then(|d| d.as_dword()) != Some(2) {
        return Ok(false);
    }
    let ctl = format!("{ccs}\\Control");
    let Some(cur) = sys.get(&ctl, "EarlyStartServices")?.filter(|d| d.kind == 7) else { return Ok(false) };
    let mut list = multi_sz(&cur.data);
    if list.iter().any(|s| s.eq_ignore_ascii_case("AppxSvc")) {
        return Ok(false);
    }
    list.push("AppxSvc".to_string());
    sys.set(&ctl, "EarlyStartServices", &multi_sz_data(&list))?;
    sys.commit()?;
    Ok(true)
}

/// The security installer's virtual account capabilities: `<trustInfo>` `<groupTrustee
/// name="LocalService" type="VirtualAccount"><capabilities>SID SID ...</capabilities>` of an installed
/// component -> `Control\Lsa\ComponentUpdates\SecurityInstallationProvider\<account SID>\Group<N>`
/// = the N-th capability SID (binary), in declared order (DISM 24H2: securitymodel-capabilities
/// 26100.2454 lists 8, the image had Group1..6, Group7 and Group8 are added).
pub fn write_trustee_capabilities(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
) -> Result<String> {
    use lean11_hive::RegData;
    let (mut added, _) = component_changes(root, out)?;
    added.sort();
    let new_xml = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned())
    };
    let mut sets: Vec<(String, Vec<String>)> = Vec::new();
    for c in &added {
        let Some(x) = new_xml(c) else { continue };
        if !x.contains("<groupTrustee") {
            continue;
        }
        let doc = roxmltree::Document::parse(x.trim_start_matches('\u{feff}'))?;
        for g in doc.descendants().filter(|n| n.has_tag_name("groupTrustee")) {
            if !g.attribute("type").is_some_and(|t| t.eq_ignore_ascii_case("VirtualAccount")) {
                continue;
            }
            let Some(name) = g.attribute("name") else { continue };
            let sid = crate::tasks::sid_of(name);
            if !sid.starts_with("S-") {
                continue;
            }
            let caps: Vec<String> = g
                .children()
                .filter(|n| n.has_tag_name("capabilities"))
                .flat_map(|n| n.text().unwrap_or("").split_whitespace().map(str::to_string).collect::<Vec<_>>())
                .collect();
            if !caps.is_empty() {
                sets.push((sid, caps));
            }
        }
    }
    if sets.is_empty() {
        return Ok("none".into());
    }
    let mut sys = lean11_hive::Hive::open(&out.join("Windows/System32/config/SYSTEM"), true)?;
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    let mut n = 0usize;
    for (sid, caps) in &sets {
        let path = format!("{ccs}\\Control\\Lsa\\ComponentUpdates\\SecurityInstallationProvider\\{sid}");
        for (i, c) in caps.iter().enumerate() {
            let d = RegData { kind: 3, data: crate::tasks::sid_bytes(c)? };
            let name = format!("Group{}", i + 1);
            if sys.get(&path, &name)?.as_ref() != Some(&d) {
                sys.set(&path, &name, &d)?;
                n += 1;
            }
        }
        // (groups beyond the declared list go)
        if let Some(node) = sys.key(&path)? {
            let k = caps.len();
            n += sys.retain_values(node, |v, _| !v.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("Group")) || v[5..].parse::<usize>().map_or(true, |i| i <= k))?;
        }
    }
    sys.commit()?;
    Ok(format!("{n} group values of {} accounts", sets.len()))
}

/// The firewall advanced installer: an installed component writes its rules that are new or
/// changed against the version it replaces (crate::firewall) into the FirewallRules of
/// SharedAccess\Parameters and \Defaults; a rule the previous version declared and the new one
/// does not goes from both (DISM 24H2/25H2: RemoteDesktop-In-TCP-WS removed, FPS-SpoolWorker-*
/// and EdgeWebView2-mDNS-In-UDP added).
pub fn write_firewall_rules(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    old_xml: &(dyn Fn(&str) -> Option<String> + Sync),
) -> Result<String> {
    use lean11_hive::RegData;
    let (added, removed) = component_changes(root, out)?;
    let new_xml = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned())
    };
    let family = |c: &str| -> String {
        let l = c.to_ascii_lowercase();
        let parts: Vec<&str> = l.rsplitn(4, '_').collect();
        if parts.len() == 4 { format!("{}_{}", parts[3], parts[1]) } else { l }
    };
    // (ordered maps: the hive is written in a reproducible order)
    let mut old: std::collections::BTreeMap<String, Vec<(String, String)>> = std::collections::BTreeMap::new();
    for c in &removed {
        if let Some(x) = old_xml(c) {
            let r = crate::firewall::manifest_rules(&x).with_context(|| format!("firewall rules of {c}"))?;
            if !r.is_empty() {
                old.entry(family(c)).or_default().extend(r);
            }
        }
    }
    let mut new: std::collections::BTreeMap<String, Vec<(String, String)>> = std::collections::BTreeMap::new();
    // (a family whose new manifest cannot be read keeps its rules: no "dropped" without evidence)
    let mut unreadable: std::collections::HashSet<String> = Default::default();
    for c in &added {
        match new_xml(c) {
            Some(x) => {
                let r = crate::firewall::manifest_rules(&x).with_context(|| format!("firewall rules of {c}"))?;
                if !r.is_empty() {
                    new.entry(family(c)).or_default().extend(r);
                }
            }
            None => {
                log::warn!("firewall rules: manifest of {c} not readable");
                unreadable.insert(family(c));
            }
        }
    }
    let declared_now: std::collections::HashSet<String> = new.values().flatten().map(|(n, _)| n.to_ascii_lowercase()).collect();
    if old.is_empty() && new.is_empty() {
        return Ok("no firewall rules".into());
    }
    let mut sys = lean11_hive::Hive::open(&out.join("Windows/System32/config/SYSTEM"), true)?;
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    let (mut n_set, mut n_del) = (0usize, 0usize);
    for which in ["Parameters", "Defaults"] {
        let k = format!("{ccs}\\Services\\SharedAccess\\{which}\\FirewallPolicy\\FirewallRules");
        let Some(node) = sys.key(&k)? else { continue };
        // rules the replaced versions declared and the new ones do not
        let mut gone: Vec<String> = Vec::new();
        for (fam, rules) in &old {
            if unreadable.contains(fam) {
                continue;
            }
            for (name, _) in rules {
                // (another new family may still declare it)
                if !declared_now.contains(&name.to_ascii_lowercase()) {
                    gone.push(name.to_ascii_lowercase());
                }
            }
        }
        if !gone.is_empty() {
            n_del += sys.retain_values(node, |n, _| !gone.contains(&n.to_ascii_lowercase()))?;
        }
        for (fam, rules) in &new {
            let before = old.get(fam);
            for (name, rule) in rules {
                if before.is_some_and(|b| b.iter().any(|(m, r)| m.eq_ignore_ascii_case(name) && r == rule)) {
                    continue;
                }
                sys.set(&k, name, &RegData::sz(rule))?;
                n_set += 1;
            }
        }
    }
    sys.commit()?;
    Ok(format!("{n_set} rules written, {n_del} removed"))
}

/// `<HTTPAI><AddUrl url= sddl=/>` of a manifest: (url, sddl).
fn manifest_urlacls(xml: &str) -> Result<Vec<(String, String)>> {
    if !xml.contains("AddUrl") {
        return Ok(Vec::new());
    }
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    Ok(doc
        .descendants()
        .filter(|n| n.tag_name().name() == "AddUrl")
        .filter_map(|n| Some((n.attribute("url")?.to_string(), n.attribute("sddl").unwrap_or("").to_string())))
        .collect())
}

/// The HTTP advanced installer: URL reservations (`Services\HTTP\Parameters\UrlAclInfo\<url>` =
/// the SDDL as a self-relative security descriptor, crate::tasks::plain_sd) of the installed
/// components, new or changed ones written, those the previous version had and the new one
/// does not removed (DISM 24H2/25H2: http://+:3387/rdp/ goes, https://+:3392/rdp/ stays).
pub fn write_http_urlacls(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    old_xml: &(dyn Fn(&str) -> Option<String> + Sync),
) -> Result<String> {
    use lean11_hive::RegData;
    let (added, removed) = component_changes(root, out)?;
    let new_xml = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned())
    };
    let family = |c: &str| -> String {
        let l = c.to_ascii_lowercase();
        let parts: Vec<&str> = l.rsplitn(4, '_').collect();
        if parts.len() == 4 { format!("{}_{}", parts[3], parts[1]) } else { l }
    };
    let mut old: std::collections::BTreeMap<String, Vec<(String, String)>> = std::collections::BTreeMap::new();
    for c in &removed {
        if let Some(x) = old_xml(c) {
            let r = manifest_urlacls(&x).with_context(|| format!("URL reservations of {c}"))?;
            if !r.is_empty() {
                old.entry(family(c)).or_default().extend(r);
            }
        }
    }
    let mut new: std::collections::BTreeMap<String, Vec<(String, String)>> = std::collections::BTreeMap::new();
    let mut unreadable: std::collections::HashSet<String> = Default::default();
    for c in &added {
        match new_xml(c) {
            Some(x) => {
                let r = manifest_urlacls(&x).with_context(|| format!("URL reservations of {c}"))?;
                if !r.is_empty() {
                    new.entry(family(c)).or_default().extend(r);
                }
            }
            None => {
                unreadable.insert(family(c));
            }
        }
    }
    let declared_now: std::collections::HashSet<String> = new.values().flatten().map(|(u, _)| u.to_ascii_lowercase()).collect();
    if old.is_empty() && new.is_empty() {
        return Ok("no URL reservations".into());
    }
    let mut sys = lean11_hive::Hive::open(&out.join("Windows/System32/config/SYSTEM"), true)?;
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    let k = format!("{ccs}\\Services\\HTTP\\Parameters\\UrlAclInfo");
    let (mut n_set, mut n_del) = (0usize, 0usize);
    if let Some(node) = sys.key(&k)? {
        let mut gone: Vec<String> = Vec::new();
        for (fam, urls) in &old {
            if unreadable.contains(fam) {
                continue;
            }
            for (u, _) in urls {
                if !declared_now.contains(&u.to_ascii_lowercase()) {
                    gone.push(u.to_ascii_lowercase());
                }
            }
        }
        if !gone.is_empty() {
            n_del += sys.retain_values(node, |n, _| !gone.contains(&n.to_ascii_lowercase()))?;
        }
    }
    for (fam, urls) in &new {
        let before = old.get(fam);
        for (u, sddl) in urls {
            if before.is_some_and(|b| b.iter().any(|(m, sd)| m.eq_ignore_ascii_case(u) && sd == sddl)) {
                continue;
            }
            let Ok(sd) = crate::tasks::plain_sd(sddl) else { continue };
            sys.set(&k, u, &RegData { kind: 3, data: sd })?;
            n_set += 1;
        }
    }
    sys.commit()?;
    Ok(format!("{n_set} written, {n_del} removed"))
}

/// CSI's queued lodctr of legacy counter INIs (`<file ...><lodctr/></file>`, NetFx3's WCF/WWF 3.0
/// drivers): per newly installed component in change-list order, per file in manifest order, the
/// INI (a `_D.ini` names the real one with `[info] file=`, next to it or one folder up) registers
/// its driver unless the driver's Performance key already has a First Counter (the 0407 INIs of
/// a driver already loaded through its 0000 INI change nothing). A driver takes the indexes from
/// Perflib's Last Counter + 2 (crate::perfctr::legacy_driver); its Performance key gets First /
/// Last Counter and Help, Object List (stack 26100.9441 and later), PerfIniFile (the INI's file name) and InstallType 1; its
/// strings are appended to the image's perfcLLL/perfhLLL.dat. DISM does this offline (refnfx-a:
/// 14912..15149 for the six drivers, 4 files byte-equal).
pub fn write_legacy_counters(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    csi_pos: &std::collections::HashMap<u64, usize>,
) -> Result<String> {
    use lean11_hive::RegData;
    const PL: &str = "Microsoft\\Windows NT\\CurrentVersion\\Perflib";
    let (added, _) = component_changes(root, out)?;
    // the image's servicing stack decides whether the Performance key gets an Object List: the
    // 26H2 stack (10.0.26100.9441) writes it, the 25H2 one (10.0.26100.5074) does not (refnfx 25H2
    // vs 26H2, same NetFx3 cab). The cut-off between the two is not known, 9441 is the lowest seen.
    let stack_rev = lean11_wim::resolve_ci(root, "Windows/System32/config/COMPONENTS")
        .map(|p| lean11_hive::Hive::open(&p, false))
        .transpose()?
        .and_then(|co| co.get("ServicingStackVersions", "LastWCPVersionToAccessStore").ok().flatten())
        .and_then(|d| d.as_string())
        .and_then(|v| {
            let parts: Vec<u32> = v.trim_end_matches('\0').split(' ').next()?.split('.').map(|x| x.parse().ok()).collect::<Option<_>>()?;
            (parts.len() == 4).then(|| (parts[2], parts[3]))
        });
    // only measured on 26100 stacks; other builds keep writing it
    let object_list = stack_rev.is_none_or(|(build, rev)| build != 26100 || rev >= 9441);
    // (component's change-list position, file order, image path of the INI)
    let mut inis: Vec<((usize, usize), String)> = Vec::new();
    for c in &added {
        let key = format!("{c}.manifest");
        let Some(x) = manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned()) else { continue };
        if !x.contains("lodctr") {
            continue;
        }
        let Ok(doc) = roxmltree::Document::parse(&x) else { continue };
        let wow64 = c.to_ascii_lowercase().starts_with("wow64_");
        let at = csi_position(csi_pos, &x);
        for (i, f) in doc.descendants().filter(|n| n.has_tag_name("file") && n.children().any(|ch| ch.has_tag_name("lodctr"))).enumerate() {
            let (Some(name), Some(dest)) = (f.attribute("name"), f.attribute("destinationPath")) else { continue };
            let Some(dir) = crate::cbs::map_destination(dest, wow64) else { continue };
            inis.push(((at, i), if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }));
        }
    }
    if inis.is_empty() {
        return Ok("none queued".into());
    }
    inis.sort();
    let find = |rel: &str| lean11_wim::resolve_ci(out, rel).or_else(|| lean11_wim::resolve_ci(root, rel));
    let sys_path = out.join("Windows/System32/config/SYSTEM");
    let sw_path = out.join("Windows/System32/config/SOFTWARE");
    if !sys_path.is_file() || !sw_path.is_file() {
        return Ok("no SYSTEM/SOFTWARE in the output".into());
    }
    let mut sys = lean11_hive::Hive::open(&sys_path, true)?;
    let mut sw = lean11_hive::Hive::open(&sw_path, true)?;
    let Some(mut last) = sw.get(PL, "Last Counter")?.and_then(|d| d.as_dword()) else { return Ok("no Perflib".into()) };
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    // perf string files by image path: (current content, changed)
    let mut files: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
    let (mut n_reg, mut n_skip) = (0usize, 0usize);
    for (_, rel) in &inis {
        let Some(p) = find(rel) else {
            log::warn!("lodctr: {rel} not found");
            continue;
        };
        let (dir, file_name) = rel.rsplit_once('/').unwrap_or(("", rel.as_str()));
        let mut ini_dir = dir.to_string();
        let mut ini = crate::perfctr::ini_text(&std::fs::read(&p)?);
        let redirect = crate::perfctr::ini_sections(&ini).get("info").and_then(|v| v.iter().find(|(k, _)| k.eq_ignore_ascii_case("file")).map(|(_, v)| v.clone()));
        if let Some(real) = redirect {
            let parent = dir.rsplit_once('/').map_or("", |x| x.0).to_string();
            let Some((d, q)) = [dir.to_string(), parent].into_iter().find_map(|d| find(&format!("{d}/{real}")).map(|q| (d, q))) else {
                log::warn!("lodctr: {rel} names {real}, not found");
                continue;
            };
            ini_dir = d;
            ini = crate::perfctr::ini_text(&std::fs::read(&q)?);
        }
        let symfile = crate::perfctr::ini_sections(&ini).get("info").and_then(|v| v.iter().find(|(k, _)| k.eq_ignore_ascii_case("symbolfile")).map(|(_, v)| v.clone()));
        let symbols = match symfile.and_then(|s| find(&format!("{ini_dir}/{s}"))) {
            Some(q) => crate::perfctr::ini_text(&std::fs::read(&q)?),
            None => {
                log::warn!("lodctr: {rel} without symbol file");
                continue;
            }
        };
        let base = last.checked_add(2).ok_or_else(|| anyhow::anyhow!("Perflib counter ids overflow"))?;
        let Some(d) = crate::perfctr::legacy_driver(&ini, &symbols, base) else { continue };
        let svc = format!("{ccs}\\Services\\{}", d.name);
        if sys.key(&svc)?.is_none() {
            log::warn!("lodctr: {rel}: no service {}", d.name);
            continue;
        }
        let pk = format!("{svc}\\Performance");
        if sys.get(&pk, "First Counter")?.is_some() {
            n_skip += 1;
            continue;
        }
        sys.create_key(&pk)?;
        sys.set(&pk, "First Counter", &RegData::dword(base))?;
        sys.set(&pk, "First Help", &RegData::dword(base + 1))?;
        sys.set(&pk, "Last Counter", &RegData::dword(d.last))?;
        sys.set(&pk, "Last Help", &RegData::dword(d.last.saturating_add(1)))?;
        if object_list {
            sys.set(&pk, "Object List", &RegData::sz(&d.objects.iter().map(u32::to_string).collect::<Vec<_>>().join(" ")))?;
        }
        sys.set(&pk, "PerfIniFile", &RegData::sz(file_name))?;
        sys.set(&pk, "InstallType", &RegData::dword(1))?;
        for (lang, (names, helps)) in &d.strings {
            for (kind, add) in [("c", names), ("h", helps)] {
                let frel = format!("Windows/System32/perf{kind}{}.dat", lang.to_ascii_lowercase());
                if !files.contains_key(&frel) {
                    let Some(q) = find(&frel) else { continue };
                    files.insert(frel.clone(), std::fs::read(&q)?);
                }
                let cur = files.get_mut(&frel).expect("loaded");
                *cur = crate::perfctr::append_perf_strings(cur, add);
            }
        }
        last = d.last;
        n_reg += 1;
    }
    for (frel, data) in &files {
        // (the image's spelling of the file name)
        let name = find(frel).and_then(|q| q.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_else(|| frel.rsplit('/').next().unwrap_or(frel).to_string());
        let dst = out.join("Windows/System32").join(name);
        std::fs::create_dir_all(dst.parent().expect("parent"))?;
        std::fs::write(&dst, data)?;
    }
    if n_reg > 0 {
        sw.set(PL, "Last Counter", &RegData::dword(last))?;
        sw.set(PL, "Last Help", &RegData::dword(last.saturating_add(1)))?;
        sw.commit()?;
        sys.commit()?;
    }
    Ok(format!("{n_reg} drivers registered, {n_skip} already loaded, {} string files, last counter {last}", files.len()))
}

/// The Counters advanced installer (lodctr /m): every installed component whose `<counters>`
/// changed against the version it replaces (or that has none) registers its providers again, in
/// the session's install order (CSI change list), each counter set taking the next index range
/// after Perflib's Last Counter: First = previous + 2, Last = First + 2 x CounterCount; Last
/// Counter / Last Help follow. The provider key is rewritten as a whole (crate::perfctr). DISM
/// 25H2: tcpip, the RemoteFX counters (a new set), http; 24H2: 9 providers.
pub fn write_perf_counters(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    old_xml: &(dyn Fn(&str) -> Option<String> + Sync),
    csi_pos: &std::collections::HashMap<u64, usize>,
    aiq: &AiQueueOrder,
) -> Result<String> {
    use lean11_hive::RegData;
    const PL: &str = "Microsoft\\Windows NT\\CurrentVersion\\Perflib";
    let (added, removed) = component_changes(root, out)?;
    let new_xml = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned())
    };
    let family = |c: &str| -> String {
        let l = c.to_ascii_lowercase();
        let parts: Vec<&str> = l.rsplitn(4, '_').collect();
        if parts.len() == 4 { format!("{}_{}", parts[3], parts[1]) } else { l }
    };
    let norm = |t: &str| -> String { t.split_whitespace().collect::<Vec<_>>().join(" ") };
    let mut old: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for c in &removed {
        if let Some(x) = old_xml(c)
            && let Some(t) = crate::perfctr::counters_text(&x)
        {
            old.insert(family(c), norm(t));
        }
    }
    // (in the order the Counters installer runs: advanced installer queue, then change list)
    let mut regs: Vec<((usize, usize), Vec<crate::perfctr::Provider>)> = Vec::new();
    for c in &added {
        let Some(x) = new_xml(c) else { continue };
        let Some(t) = crate::perfctr::counters_text(&x) else { continue };
        if old.get(&family(c)) == Some(&norm(t)) {
            continue;
        }
        let provs = crate::perfctr::manifest_providers(&x).with_context(|| format!("counters of {c}"))?;
        if !provs.is_empty() {
            regs.push(((aiq.position(crate::aiqueue::COUNTERS, c), csi_position(csi_pos, &x)), provs));
        }
    }
    if regs.is_empty() {
        return Ok("no counter providers changed".into());
    }
    regs.sort_by_key(|(at, _)| *at);
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let Some(last) = sw.get(PL, "Last Counter")?.and_then(|d| d.as_dword()) else { return Ok("no Perflib".into()) };
    let overflow = || anyhow::anyhow!("Perflib counter ids overflow (Last Counter {last:#x})");
    let mut next = last.checked_add(2).ok_or_else(overflow)?;
    let (mut n_prov, mut n_set) = (0usize, 0usize);
    for (_, provs) in &regs {
        for p in provs {
            let pk = format!("{PL}\\_V2Providers\\{}", p.guid);
            if let Some(node) = sw.key(&pk)? {
                delete_subtree(&mut sw, node)?;
            }
            sw.create_key(&pk)?;
            sw.set(&pk, "ApplicationIdentity", &RegData { kind: 2, data: p.app_identity.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() })?;
            sw.set(&pk, "InstallType", &RegData::dword(1))?;
            if let Some(n) = &p.name {
                sw.set(&pk, "ProviderName", &RegData::sz(n))?;
            }
            sw.set(&pk, "ProviderType", &RegData::dword(u32::from(p.kernel)))?;
            for s in &p.sets {
                let sk = format!("{pk}\\{}", s.guid);
                let count = u32::try_from(s.counters.len()).map_err(|_| overflow())?;
                let span = count.checked_mul(2).ok_or_else(overflow)?;
                let set_last = next.checked_add(span).ok_or_else(overflow)?;
                sw.set(&sk, "CounterBlock", &RegData { kind: 3, data: s.block() })?;
                sw.set(&sk, "CounterCount", &RegData::dword(count))?;
                sw.set(&sk, "ExplainResource", &RegData::dword(s.explain_res))?;
                sw.set(&sk, "First Counter", &RegData::dword(next))?;
                sw.set(&sk, "InstanceType", &RegData::dword(s.instance_type))?;
                sw.set(&sk, "Last Counter", &RegData::dword(set_last))?;
                sw.set(&sk, "NameResource", &RegData::dword(s.name_res))?;
                sw.set(&sk, "NeutralName", &RegData::sz(&s.name))?;
                next = set_last.checked_add(2).ok_or_else(overflow)?;
                n_set += 1;
            }
            n_prov += 1;
        }
    }
    sw.set(PL, "Last Counter", &RegData::dword(next - 2))?;
    sw.set(PL, "Last Help", &RegData::dword(next - 1))?;
    sw.commit()?;
    Ok(format!("{n_prov} providers with {n_set} counter sets registered, last counter {:#x}", next - 2))
}

/// Folders that keep copies of System32 files (the boot environment's System32\Boot, the update
/// stack's UUS\<arch>): a file there that matches its System32 counterpart in the image follows
/// the updated System32 file (8 of 8 Boot files and doclient/domiprov in UUS\amd64 in the
/// reference). Returns a summary.
/// The settings schema store (`SMI\Store\Machine\SCHEMA.DAT`): an updated component with a
/// configuration schema replaces its previous version's `wcm://` root by the compiled new one
/// (crate::smi); the new root keeps the predecessor's selection of security definitions and
/// whether its implicit wcm:multiString has a description (281/281 in the DISM reference). A
/// component without a previous root gets one when it is installed.
pub fn write_smi_schema(
    root: &std::path::Path,
    out: &std::path::Path,
    comps: &[String],
    really: &std::collections::HashSet<String>,
    installed: &std::collections::HashSet<String>,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
) -> Result<String> {
    const REL: &str = "Windows/System32/SMI/Store/Machine/SCHEMA.DAT";
    let Some(src) = lean11_wim::resolve_ci(root, REL) else { return Ok("no SCHEMA.DAT".into()) };
    let dst = out.join(REL);
    let mut h: Option<lean11_hive::Hive> = None;
    let base = lean11_hive::Hive::open(&src, false)?;
    // existing roots by version-independent key
    let unversioned = |r: &str| -> String {
        let l = r.to_ascii_lowercase();
        match l.split_once("?version=") {
            Some((a, b)) => format!("{a}?{}", b.split_once('&').map_or("", |x| x.1)),
            None => l,
        }
    };
    let mut existing: std::collections::HashMap<String, String> = Default::default();
    for (k, _) in base.children(base.root()) {
        existing.insert(unversioned(&k), k);
    }
    let (mut n_rep, mut n_new) = (0usize, 0usize);
    for c in comps {
        let key = format!("{c}.manifest");
        let xml = match manifests.get(&key) {
            Some(p) => crate::manifest_mem::read_to_string(p).ok(),
            None => ssu_manifests.get(&key).cloned(),
        };
        let Some(xml) = xml.filter(|x| x.contains("configurationSchema")) else { continue };
        // the new root's name, then the predecessor's selections
        let Some((name, _)) = crate::smi::schema_tree(&xml, None)? else { continue };
        let old = existing.get(&unversioned(&name)).cloned();
        if old.as_deref().is_some_and(|o| o.eq_ignore_ascii_case(&name)) {
            continue;
        }
        if old.is_none() && !really.contains(c) && !installed.contains(&c.to_ascii_lowercase()) {
            continue;
        }
        let (sd_names, multi_desc) = match &old {
            Some(o) => {
                let sds: Vec<String> = base
                    .key(&format!("{o}\\metadata\\securityDefinitions"))?
                    .map(|n| base.children(n).into_iter().filter_map(|(k, _)| k.split('"').nth(1).map(|x| x.replace("&#x23;", "#"))).collect())
                    .unwrap_or_default();
                let desc = base.get(&format!("{o}\\metadata\\simpleTypes\\wcm:multiString"), "@description")?.is_some();
                (Some(sds), desc)
            }
            None => (None, true),
        };
        let Some((name, keys)) = crate::smi::schema_tree(&xml, sd_names.as_deref())? else { continue };
        let hv = match &mut h {
            Some(hv) => hv,
            None => {
                std::fs::create_dir_all(dst.parent().unwrap())?;
                std::fs::copy(&src, &dst)?;
                h.insert(lean11_hive::Hive::open(&dst, true)?)
            }
        };
        if let Some(o) = &old
            && let Some(n) = hv.key(o)?
        {
            hv.delete_node(n)?;
            n_rep += 1;
        } else {
            n_new += 1;
        }
        for k in keys {
            let path = if k.path.is_empty() { name.clone() } else { format!("{name}\\{}", k.path) };
            hv.create_key(&path)?;
            for (vn, t, d) in k.values {
                if !multi_desc && vn == "@description" && k.path.ends_with("simpleTypes\\wcm:multiString") {
                    continue;
                }
                hv.set(&path, &vn, &lean11_hive::RegData { kind: t, data: d })?;
            }
        }
        existing.insert(unversioned(&name), name);
    }
    if let Some(hv) = &mut h {
        hv.commit()?;
    }
    Ok(format!("{n_rep} schema roots replaced, {n_new} added"))
}

/// `System32\Sysprep\ActionFiles\<Stage>.xml` (`<sysprepInformation>` of one `<imaging>` entry per
/// component): an installed component of the update whose manifest registers for the stage
/// (`<imaging><sysprepInformation><sysprepProvider stage=…>`) gets an entry written from its manifest;
/// it replaces the family's previous entry and moves behind the unchanged entries, in the session's
/// CSI change-list order of the new components, a family new to the file is added there as well
/// (DISM 24H2: CommonLog 26100.9818, WaaSMedic; the moved ones of a previous update keep their order;
/// WinRE: the RTM UXInit entry lands between SystemRestore and DeliveryOptimization).
pub fn write_sysprep_actions(
    root: &std::path::Path,
    out: &std::path::Path,
    comps: &[String],
    installed: &std::collections::HashSet<String>,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    csi_pos: &std::collections::HashMap<u64, usize>,
    ssu_pos: &std::collections::HashMap<u64, usize>,
) -> Result<String> {
    const DIR: &str = "Windows/System32/Sysprep/ActionFiles";
    let Some(dir) = lean11_wim::resolve_ci(root, DIR) else { return Ok("no action files".into()) };
    // (arch, name part of the folder, version, folder) of the update's components
    let parts_of = |c: &str| -> Option<(String, String, String)> {
        let p: Vec<&str> = c.split('_').collect();
        (p.len() >= 6).then(|| (p[0].to_ascii_lowercase(), p[1..p.len() - 4].join("_").to_ascii_lowercase(), p[p.len() - 3].to_string()))
    };
    let xml_of = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest").to_ascii_lowercase();
        match manifests.get(&key) {
            Some(p) => crate::manifest_mem::read_to_string(p).ok(),
            None => ssu_manifests.iter().find(|(k, _)| k.eq_ignore_ascii_case(&key)).map(|(_, v)| v.clone()),
        }
    };
    let mut cache: std::collections::HashMap<(String, String), Option<(String, String)>> = Default::default();
    let mut newest = |name: &str, arch: &str| -> Option<(String, String)> {
        cache
            .entry((name.to_ascii_lowercase(), arch.to_ascii_lowercase()))
            .or_insert_with(|| {
                let full = name.to_ascii_lowercase();
                // folder names drop spaces (Security Configuration Engine Client -> s..urationengineclient)
                let folded = full.replace(' ', "");
                let mut best: Option<(String, String)> = None;
                for c in comps {
                    let Some((a, n, v)) = parts_of(c) else { continue };
                    if a != arch.to_ascii_lowercase() {
                        continue;
                    }
                    let hit = match n.split_once("..") {
                        Some((x, y)) => {
                            folded.starts_with(x)
                                && folded.ends_with(y)
                                && xml_of(c).is_some_and(|x| {
                                    x.find("<assemblyIdentity")
                                        .and_then(|i| x[i..].find('>').map(|j| x[i..i + j].to_ascii_lowercase()))
                                        .is_some_and(|t| t.contains(&format!(" name=\"{full}\"")))
                                })
                        }
                        None => n == folded,
                    };
                    if hit && best.as_ref().is_none_or(|b| crate::sxs_payload::version_key(&format!("a_b_c_{v}_d_e")) > crate::sxs_payload::version_key(&format!("a_b_c_{}_d_e", b.0))) {
                        best = Some((v, c.clone()));
                    }
                }
                best
            })
            .clone()
    };
    // an entry as CBS writes it: the identity, then the children of the stage's providers with a line
    // break before every start tag, empty elements as start and end tag
    fn esc(v: &str) -> String {
        v.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
    }
    fn ser(n: roxmltree::Node, s: &mut String) {
        for c in n.children() {
            if c.is_element() {
                s.push_str("\r\n");
                s.push('<');
                s.push_str(c.tag_name().name());
                for a in c.attributes() {
                    s.push_str(&format!(" {}=\"{}\"", a.name(), esc(a.value())));
                }
                s.push('>');
                ser(c, s);
                s.push_str(&format!("</{}>", c.tag_name().name()));
            } else if let Some(t) = c.text().filter(|t| c.is_text() && !t.trim().is_empty()) {
                s.push_str(&t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;"));
            }
        }
    }
    let entry_of = |xml: &str, stage: &str| -> Option<String> {
        let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')).ok()?;
        let id = doc.root_element().children().find(|c| c.has_tag_name("assemblyIdentity"))?;
        let provs: Vec<roxmltree::Node> = doc
            .descendants()
            .filter(|n| n.has_tag_name("sysprepProvider") && n.attribute("stage").is_some_and(|s| s.eq_ignore_ascii_case(stage)))
            .filter(|n| n.ancestors().any(|a| a.has_tag_name("imaging")))
            .collect();
        if provs.is_empty() {
            return None;
        }
        let mut s = format!(
            "<imaging exclude=\"\"><assemblyIdentity name=\"{}\" version=\"{}\" publicKeyToken=\"{}\" processorArchitecture=\"{}\"",
            esc(id.attribute("name")?),
            esc(id.attribute("version")?),
            esc(id.attribute("publicKeyToken").unwrap_or("")),
            esc(id.attribute("processorArchitecture").unwrap_or(""))
        );
        if id.attribute("versionScope").is_some_and(|v| v.eq_ignore_ascii_case("nonSxS")) {
            s.push_str(" versionScope=\"NonSxS\"");
        }
        s.push_str("></assemblyIdentity>");
        for p in provs {
            ser(p, &mut s);
        }
        s.push_str("</imaging>");
        Some(s)
    };
    // the newest installed version of every family that registers sysprep actions: (name, arch) ->
    // (version, component, manifest)
    let mut regs: std::collections::HashMap<(String, String), (String, String, String)> = Default::default();
    for c in comps.iter().filter(|c| installed.contains(*c)) {
        let Some(xml) = xml_of(c) else { continue };
        if !xml.contains("sysprepProvider") {
            continue;
        }
        let Ok(doc) = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')) else { continue };
        let Some(id) = doc.root_element().children().find(|n| n.has_tag_name("assemblyIdentity")) else { continue };
        let (Some(n), Some(v), Some(a)) = (id.attribute("name"), id.attribute("version"), id.attribute("processorArchitecture")) else { continue };
        let (n, v, a) = (n.to_string(), v.to_string(), a.to_string());
        drop(doc);
        let key = (n.to_ascii_lowercase(), a.to_ascii_lowercase());
        let newer = |old: &str| crate::sxs_payload::version_key(&format!("a_b_c_{v}_d_e")) > crate::sxs_payload::version_key(&format!("a_b_c_{old}_d_e"));
        if regs.get(&key).is_none_or(|(old, _, _)| newer(old)) {
            regs.insert(key, (v, c.clone(), xml));
        }
    }
    let is_ssu = |c: &str| ssu_manifests.keys().any(|k| k.eq_ignore_ascii_case(&format!("{c}.manifest")));
    // (servicing stack first, in its own session's order; then the update's components)
    let rank = |c: &str, xml: &str| -> (u8, usize) {
        // (x86 before the host architecture, as in migration.xml)
        if is_ssu(c) {
            (u8::from(!c.to_ascii_lowercase().starts_with("x86_")), csi_position(ssu_pos, xml))
        } else {
            (2, csi_position(csi_pos, xml))
        }
    };
    let (mut n_files, mut n_moved, mut n_added) = (0usize, 0usize, 0usize);
    for e in std::fs::read_dir(&dir)?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.to_ascii_lowercase().ends_with(".xml") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        let Some(body) = text.strip_prefix("<sysprepInformation>").and_then(|t| t.strip_suffix("</sysprepInformation>")) else { continue };
        let mut entries: Vec<&str> = Vec::new();
        let mut rest = body;
        while !rest.is_empty() {
            let Some(end) = rest.find("</imaging>") else { break };
            entries.push(&rest[..end + 10]);
            rest = &rest[end + 10..];
        }
        if !rest.is_empty() || !entries.iter().all(|x| x.starts_with("<imaging")) {
            continue;
        }
        let stage = name[..name.len() - 4].to_ascii_lowercase();
        let mut kept = String::new();
        // (the servicing stack's components come first: its own session runs before the update's)
        let mut moved: Vec<((u8, usize), String)> = Vec::new();
        let mut present: std::collections::HashSet<(String, String)> = Default::default();
        for x in entries {
            let attr = |a: &str| -> Option<String> {
                let t = &x[x.find("<assemblyIdentity")?..];
                let t = &t[..t.find('>')?];
                let i = t.find(&format!(" {a}=\""))? + a.len() + 3;
                Some(t[i..i + t[i..].find('"')?].to_string())
            };
            let (Some(n), Some(v), Some(a)) = (attr("name"), attr("version"), attr("processorArchitecture")) else {
                kept.push_str(x);
                continue;
            };
            let key = (n.to_ascii_lowercase(), a.to_ascii_lowercase());
            present.insert(key.clone());
            if let Some((nv, comp, xml)) = regs.get(&key)
                && crate::sxs_payload::version_key(&format!("a_b_c_{nv}_d_e")) > crate::sxs_payload::version_key(&format!("a_b_c_{v}_d_e"))
                && let Some(entry) = entry_of(xml, &stage)
            {
                moved.push((rank(comp, xml), entry));
                n_moved += 1;
                continue;
            }
            match newest(&n, &a) {
                Some((nv, comp))
                    if crate::sxs_payload::version_key(&format!("a_b_c_{nv}_d_e"))
                        > crate::sxs_payload::version_key(&format!("a_b_c_{v}_d_e")) =>
                {
                    let pos = xml_of(&comp).map(|x| rank(&comp, &x)).unwrap_or((2, usize::MAX));
                    moved.push((pos, x.replacen(&format!(" version=\"{v}\""), &format!(" version=\"{nv}\""), 1)));
                    n_moved += 1;
                }
                _ => kept.push_str(x),
            }
        }
        // families new to the stage
        let mut fresh: Vec<&(String, String)> = regs.keys().filter(|k| !present.contains(*k)).collect();
        fresh.sort();
        for k in fresh {
            let (_, comp, xml) = &regs[k];
            if let Some(entry) = entry_of(xml, &stage) {
                moved.push((rank(comp, xml), entry));
                n_added += 1;
            }
        }
        if moved.is_empty() {
            continue;
        }
        moved.sort_by_key(|m| m.0);
        let moved: String = moved.into_iter().map(|m| m.1).collect();
        let dst = out.join(DIR).join(&name);
        std::fs::create_dir_all(dst.parent().unwrap())?;
        std::fs::write(dst, format!("<sysprepInformation>{kept}{moved}</sysprepInformation>"))?;
        n_files += 1;
    }
    Ok(format!("{n_files} action files, {n_moved} entries updated, {n_added} added"))
}

/// The shortcut installer's `desktop.ini` (`[LocalizedFileNames]`, ANSI, CRLF) in a shortcut's
/// folder: shortcuts that go lose their line, every `<shortCut>` with a `displayResource` of an
/// installed component sets `<destinationName>=@<file>,-<id>` (new keys appended, profile-string
/// semantics).
/// `Windows\DtcInstall.log`: the MSDTC advanced installer ('Msdtc Installer',
/// {c4a6b9fc-9990-4962-8c43-5d647b0402a5}) runs when Microsoft-Windows-COM-DTC-Runtime (amd64)
/// changes version, once to uninstall the old one and once to install the new one; every run appends
/// one line with the local time of the servicing run (DISM 24H2/25H2: 26100.1 -> 7920, two lines;
/// 26H2 leaves the component and the log alone).
pub fn write_dtc_install_log(root: &std::path::Path, out: &std::path::Path) -> Result<String> {
    const FAM: &str = "amd64_microsoft-windows-com-dtc-runtime_31bf3856ad364e35";
    let (added, removed) = component_changes(root, out)?;
    let is_dtc = |c: &String| c.to_ascii_lowercase().starts_with(FAM) && c.to_ascii_lowercase().contains("_none_");
    let (Some(_), Some(_)) = (added.iter().find(|c| is_dtc(c)), removed.iter().find(|c| is_dtc(c))) else {
        return Ok("COM-DTC-Runtime unchanged".into());
    };
    let Some(log) = lean11_wim::resolve_ci(root, "Windows/DtcInstall.log") else { return Ok("no DtcInstall.log".into()) };
    let rel = log.strip_prefix(root).map(|r| r.to_path_buf()).unwrap_or_else(|_| "Windows/DtcInstall.log".into());
    let dst = out.join(&rel);
    let mut text = std::fs::read(if dst.exists() { &dst } else { &log })?;
    let stamp = chrono::Local::now().format("%m-%d-%Y %H:%M").to_string();
    for _ in 0..2 {
        text.extend_from_slice(
            format!("{stamp} : DTC Install error = 0, Exit MsDtcAdvancedInstaller::Configure, onecore\\base\\wcp\\plugins\\msdtc\\msdtcadvancedinstaller\\msdtcadvancedinstaller.cpp (454)\r\n").as_bytes(),
        );
    }
    std::fs::create_dir_all(dst.parent().unwrap_or(out))?;
    std::fs::write(&dst, text)?;
    Ok("2 MSDTC installer runs logged".into())
}

pub fn write_shortcut_names(
    root: &std::path::Path,
    out: &std::path::Path,
    comps: &[String],
    really: &std::collections::HashSet<String>,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
) -> Result<String> {
    let gone: std::collections::HashSet<String> = std::fs::read_to_string(out.join("DELETED.txt"))
        .unwrap_or_default()
        .lines()
        .map(|l| l.to_ascii_lowercase())
        .collect();
    // folder (image path) -> ordered (name, value)
    let mut sets: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for c in comps.iter().filter(|c| really.contains(*c)) {
        let Some(xml) = manifests.get(&format!("{c}.manifest")).and_then(|p| crate::manifest_mem::read_to_string(p).ok()) else { continue };
        if !xml.contains("<shortCut ") {
            continue;
        }
        let Ok(doc) = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')) else { continue };
        for s in doc.descendants().filter(|n| n.has_tag_name("shortCut")) {
            let (Some(name), Some(dest), Some(res)) = (s.attribute("destinationName"), s.attribute("destinationPath"), s.attribute("displayResource")) else { continue };
            let Some(dir) = crate::cbs::map_destination_ext(dest, false, true) else { continue };
            let Some((file, id)) = res.rsplit_once(',') else { continue };
            let id = id.trim();
            // (manifest variables as the shell writes them: %SystemRoot%\system32\shell32.dll)
            let file = file
                .replace("$(runtime.system32)", "%SystemRoot%\\system32")
                .replace("$(runtime.syswow64)", "%SystemRoot%\\SysWOW64")
                .replace("$(runtime.windows)", "%SystemRoot%");
            let value = format!("@{file},{}", if id.starts_with('-') { id.to_string() } else { format!("-{id}") });
            match sets.iter_mut().find(|(d, _)| d.eq_ignore_ascii_case(&dir)) {
                Some((_, v)) => v.push((name.to_string(), value)),
                None => sets.push((dir, vec![(name.to_string(), value)])),
            }
        }
    }
    let mut n = 0usize;
    for (dir, entries) in sets {
        let Some(real) = lean11_wim::resolve_ci(root, &dir) else { continue };
        let rel = real.strip_prefix(root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or(dir.clone());
        let ini = lean11_wim::resolve_ci(root, &format!("{rel}/desktop.ini"));
        // (the plain ANSI form and the UTF-16LE form with BOM: Administrative Tools)
        let (text, utf16) = match &ini {
            Some(p) => match std::fs::read(p) {
                Ok(b) if b.starts_with(&[0xff, 0xfe]) => {
                    let units: Vec<u16> = b[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    (String::from_utf16_lossy(&units), true)
                }
                Ok(b) => (String::from_utf8_lossy(&b).into_owned(), false),
                _ => continue,
            },
            // (a folder without one gets none: Default profile, verified)
            None => continue,
        };
        let mut lines: Vec<String> = text.split("\r\n").map(str::to_string).collect();
        if lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        let Some(sec) = lines.iter().position(|l| l.eq_ignore_ascii_case("[LocalizedFileNames]")) else { continue };
        let end_of_sec = |lines: &Vec<String>| lines.iter().skip(sec + 1).position(|l| l.starts_with('[')).map_or(lines.len(), |p| p + sec + 1);
        // shortcuts that go
        let mut i = sec + 1;
        while i < end_of_sec(&lines) {
            let key = lines[i].split_once('=').map(|x| x.0.to_string()).unwrap_or_default();
            if !key.is_empty() && gone.contains(&format!("{rel}/{key}").to_ascii_lowercase()) {
                lines.remove(i);
            } else {
                i += 1;
            }
        }
        for (name, value) in &entries {
            let e = end_of_sec(&lines);
            let at = (sec + 1..e).find(|&i| lines[i].split_once('=').is_some_and(|(k, _)| k.eq_ignore_ascii_case(name)));
            if utf16 {
                // (the UTF-16 form: an entry whose value changes is removed and written again at the
                // top of the section, an equal one stays: 24H2 Administrative Tools, ODBC Data
                // Sources (32-bit) of wow64 odbc-administrator 7019 moves up with its manifest value
                // %systemroot%\system32, the 64-bit one stays)
                match at {
                    Some(i) if lines[i] == format!("{name}={value}") => {}
                    Some(i) => {
                        lines.remove(i);
                        lines.insert(sec + 1, format!("{name}={value}"));
                    }
                    None => lines.insert(sec + 1, format!("{name}={value}")),
                }
                continue;
            }
            match at {
                Some(i) => lines[i] = format!("{name}={value}"),
                None => lines.insert(e, format!("{name}={value}")),
            }
        }
        let new = lines.iter().map(|l| format!("{l}\r\n")).collect::<String>();
        if new != text {
            let dst = out.join(&rel).join(ini.as_ref().and_then(|p| p.file_name()).map(|f| f.to_string_lossy().into_owned()).unwrap_or("desktop.ini".into()));
            std::fs::create_dir_all(dst.parent().unwrap())?;
            if utf16 {
                let mut b = vec![0xff, 0xfe];
                for u in new.encode_utf16() {
                    b.extend_from_slice(&u.to_le_bytes());
                }
                std::fs::write(dst, b)?;
            } else {
                std::fs::write(dst, new)?;
            }
            n += 1;
        }
    }
    Ok(format!("{n} desktop.ini files"))
}

/// FileMap entries of a manifest: (owner identity as stored in the maps, [(directory image path,
/// file name or ".", record flags)]). Files and links of the projection (flags 4 = link
/// destination, 2 = BootCritical component, else 0) and the declared `<directories>` (".").
/// A file with a writeableType gets no record but still mentions its directory (internal flag
/// 0x400): DISM rewrites that map (24H2 NDP: netfx4-aspnet_webadmin_res_res 4.0.15920.100 ports the
/// ASP.NETWebAdminFiles maps, their records in name-hash order).
pub fn filemap_entries(xml: &str) -> Option<(Vec<(Option<String>, String, String)>, Vec<(String, String, u32)>)> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')).ok()?;
    let id = doc.root_element().children().find(|c| c.has_tag_name("assemblyIdentity"))?;
    let attr = |n: &str| id.attribute(n).map(str::to_string);
    let mut ident: Vec<(Option<String>, String, String)> = vec![(None, "Name".into(), attr("name")?)];
    if let Some(l) = attr("language").filter(|l| !l.eq_ignore_ascii_case("neutral") && l != "*" && !l.is_empty()) {
        ident.push((None, "Culture".into(), l));
    }
    ident.push((None, "Version".into(), attr("version")?));
    if let Some(t) = attr("publicKeyToken") {
        ident.push((None, "PublicKeyToken".into(), t));
    }
    if let Some(a) = attr("processorArchitecture") {
        ident.push((None, "ProcessorArchitecture".into(), a));
    }
    if attr("versionScope").is_some_and(|v| v.eq_ignore_ascii_case("nonSxS")) {
        ident.push((None, "VersionScope".into(), "NonSxS".into()));
    }
    let boot = xml.contains("typeName=\"BootCritical\"");
    let wow64 = attr("processorArchitecture").is_some_and(|a| a.eq_ignore_ascii_case("wow64") || a.eq_ignore_ascii_case("x86"));
    let mut out = Vec::new();
    let (map, _) = crate::sxs_payload::manifest_projection(xml).ok()?;
    // files with a writeableType (systemData ...) are not mapped
    let unmapped: std::collections::HashSet<String> = doc
        .descendants()
        .filter(|n| n.has_tag_name("file") && n.attribute("writeableType").is_some())
        .filter_map(|n| n.attribute("name").map(|x| x.to_ascii_lowercase().replace('\\', "/")))
        .collect();
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    for k in keys {
        let d = &map[k];
        let Some((dir, name)) = d.rsplit_once('/') else { continue };
        if unmapped.contains(k.split('|').next().unwrap_or(k)) {
            out.push((dir.to_string(), name.to_string(), 0x400));
            continue;
        }
        let flags = if k.contains("|link") { 4 } else if boot { 2 } else { 0 };
        out.push((dir.to_string(), name.to_string(), flags));
    }
    // declared directories: a "." entry (decided later by `apply_dot_records`); internal flags (not
    // stored): 0x100 = owner="true", DISM creates the directory (CSC without owner is never
    // created); 0x200 = owner candidate (owner="true", a <securityDescriptor> child, attributes= or
    // compression=)
    for d in doc.descendants().filter(|n| n.has_tag_name("directory")) {
        let owner = d.attribute("owner").is_some_and(|o| o.eq_ignore_ascii_case("true"));
        let candidate = owner
            || d.descendants().any(|n| n.has_tag_name("securityDescriptor"))
            || d.attribute("attributes").is_some()
            || d.attribute("compression").is_some();
        let Some(dest) = d.attribute("destinationPath") else { continue };
        let dest = if dest.ends_with('\\') { dest.to_string() } else { format!("{dest}\\") };
        // (variables map_destination_ext does not know)
        let mut dest = dest;
        for (var, val) in [
            ("$(runtime.startup)", "$(runtime.programdata)\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp"),
            ("$(runtime.public)", "$(runtime.bootdrive)\\Users\\Public"),
            ("$(runtime.apppatch)", "$(runtime.windows)\\AppPatch"),
        ] {
            if dest.get(..var.len()).is_some_and(|h| h.eq_ignore_ascii_case(var)) {
                dest = format!("{val}{}", &dest[var.len()..]);
            }
        }
        // (a wow64 component's directories are redirected, the driver store too: SysWOW64\DriverStore)
        let redirect = wow64;
        let fl: u32 = (if owner { 0x100 } else { 0 }) | (if candidate { 0x200 } else { 0 });
        if let Some(dir) = crate::cbs::map_destination_ext(&dest, redirect, true) {
            out.push((dir.trim_end_matches('/').to_string(), ".".into(), fl));
            // the profile root itself ($(runtime.userProfile) alone) declares 'Users' as well
            // (it never creates it: no 0x100)
            if dest.trim_end_matches('\\').eq_ignore_ascii_case("$(runtime.userProfile)") {
                out.push(("Users".into(), ".".into(), fl & !0x100));
            }
        }
    }
    Some((ident, out))
}

/// Identity attribute of a FileMap record (case-insensitive attribute name).
pub fn dot_attr(id: &[(Option<String>, String, String)], name: &str) -> String {
    id.iter().find(|a| a.1.eq_ignore_ascii_case(name)).map(|a| a.2.to_ascii_lowercase()).unwrap_or_default()
}

/// Family of a record identity: (architecture, name, culture), lower case, neutral = "none";
/// wow64 / amd64 / x86 are separate families.
pub fn dot_family(id: &[(Option<String>, String, String)]) -> (String, String, String) {
    let culture = dot_attr(id, "Culture");
    let culture = if culture.is_empty() || culture == "neutral" { "none".to_string() } else { culture };
    (dot_attr(id, "ProcessorArchitecture"), dot_attr(id, "Name"), culture)
}

pub fn dot_version(id: &[(Option<String>, String, String)]) -> String {
    dot_attr(id, "Version")
}

/// An RTM version: revision 1 (10.0.26100.1).
pub fn is_rtm_version(v: &str) -> bool {
    v.rsplit('.').next() == Some("1") && v.matches('.').count() == 3
}

pub fn dot_version_key(v: &str) -> Vec<u64> {
    v.split('.').map(|p| p.parse().unwrap_or(0)).collect()
}

/// Decides the "." (directory) records of every FileMap after all components are processed.
///
/// Rule (verified against DISM, 3654/3654 maps; docs/re/filemaps-dots.md, reference/filemaps/dots_model.py):
/// the new "." set of a directory map = the ported old "." records + at most one record of the
/// directory OWNER. Owner = the candidate declarer with the highest CSI change-list position; a
/// candidate is a `<directory destinationPath>` of a processed component (new version of a
/// change-list family) with owner="true", a `<securityDescriptor>` child, attributes= or
/// compression= (`candidates`: map file name -> (position, identity), position `usize::MAX` =
/// unknown ranks lowest). `processed`: family -> newest version in the update.
/// An old record D (family F = arch, name, culture) is dropped when
///  a) F has a newer version in the update, except an RTM record (version ...100.1), which stays
///     unless F is the owner's family; the ServicingStack RTM record always stays;
///  b) D is a non-RTM `<X>.resources` record and the owner is the family `<X>` (same arch,
///     culture ignored): the parent takes over;
///  c) (rule R) the owner's own family has an old record in this map: every other non-RTM old
///     record of an unchanged family goes.
/// The owner takes the place of the first dropped record of its own family, else it is appended
/// (`update_order` fixes the order at write time). Record flags stay 0.
pub fn apply_dot_records(
    maps: &mut std::collections::BTreeMap<String, (crate::filemaps::FileMap, bool)>,
    touched: &mut std::collections::BTreeSet<String>,
    candidates: &std::collections::HashMap<String, Vec<(usize, Vec<(Option<String>, String, String)>)>>,
    processed: &std::collections::HashMap<(String, String, String), String>,
    csi_names: &std::collections::HashMap<String, String>,
) {
    use crate::filemaps::FileRecord;
    let rank = |p: usize| if p == usize::MAX { 0 } else { p + 1 };
    let is_rtm = |id: &[(Option<String>, String, String)]| is_rtm_version(&dot_version(id));
    for (f, (map, _)) in maps.iter_mut() {
        // (the servicing stack runs in its own session before the update: it never owns a directory
        // here; its non-RTM records follow to the new version in place, docs/re/filemaps-dots.md)
        let is_ssu = |id: &[(Option<String>, String, String)]| {
            let fam = dot_family(id);
            fam.1 == "microsoft-windows-servicingstack" && fam.2 == "none"
        };
        // (the servicing stack owns the directories it declares like any component (24H2 on an RTM
        // image: Servicing\SQM, Packages, Sessions, Logs\CBS get amd64 26100.9971 next to x86
        // 26100.1, System32\AdvancedInstallers follows to it), except the Servicing folder itself,
        // which keeps its x86 record alone (both data sets, not explained)
        let servicing_root = map.scope == 1 && map.path.eq_ignore_ascii_case("Servicing");
        let owner = candidates
            .get(f)
            // (the servicing stack session meets x86 before amd64: amd64 is the later candidate)
            .and_then(|v| {
                v.iter()
                    .filter(|c| !(servicing_root && is_ssu(&c.1)))
                    .enumerate()
                    .max_by_key(|(i, c)| {
                        let ssu = is_ssu(&c.1);
                        // (its own session runs first: the update's change-list position does not count)
                        (if ssu { 0 } else { rank(c.0) }, ssu && dot_family(&c.1).0 == "amd64", *i)
                    })
            })
            .map(|(_, c)| c.1.clone());
        let owner_fam = owner.as_ref().map(|o| dot_family(o));
        let dots: Vec<usize> = (0..map.files.len()).filter(|&i| map.files[i].name == ".").collect();
        if dots.is_empty() && owner.is_none() {
            continue;
        }
        let before: Vec<Vec<(Option<String>, String, String)>> = dots.iter().map(|&i| map.files[i].identity.clone()).collect();
        let owner_updates = owner_fam.as_ref().is_some_and(|of| dots.iter().any(|&i| &dot_family(&map.files[i].identity) == of));
        let owner_replaces_rtm = owner_fam.as_ref().is_some_and(|of| dots.iter().any(|&i| &dot_family(&map.files[i].identity) == of && is_rtm(&map.files[i].identity)));
        // ported old records
        let mut keep: Vec<bool> = Vec::with_capacity(dots.len());
        for &i in &dots {
            let id = &map.files[i].identity;
            let fam = dot_family(id);
            let newer = processed.get(&fam).is_some_and(|v| *v != dot_version(id));
            let mut k = if !newer {
                // (rule 4c; an RTM record goes too when the owner replaces its family's RTM record:
                // diagnostics\system\networking drops NetworkDiagnostics-DirectAccessEntry 26100.1 when
                // Package 26100.1 -> 7705 owns it; Program Files (x86)\Windows Media Player keeps
                // MediaPlayer-Common 26100.1 when Core 8972 -> 10068 does)
                !(owner_updates && owner_fam.as_ref() != Some(&fam) && (!is_rtm(id) || owner_replaces_rtm))
            } else {
                let ssu = fam.1 == "microsoft-windows-servicingstack" && fam.2 == "none";
                // (side by side: the servicing stack's RTM record stays next to a newer record of its
                // family, which follows or is replaced by the owner; alone it is replaced only by an
                // owner of its own family, next to another family's owner it stays like any RTM record:
                // Servicing\SQM keeps x86 26100.1 next to amd64 9971)
                let sibling = ssu && dots.iter().any(|&j| dot_family(&map.files[j].identity) == fam && !is_rtm(&map.files[j].identity));
                is_rtm(id) && ((ssu && (sibling || owner_fam.as_ref() != Some(&fam))) || (owner_fam.is_some() && owner_fam.as_ref() != Some(&fam)))
            };
            if k
                && let Some(of) = &owner_fam
                && !is_rtm(id)
                && fam.0 == of.0
                && fam.1.strip_suffix(".resources") == Some(of.1.as_str())
            {
                k = false;
            }
            // (the other way round: the owner is the application's ".resources", the application's
            // record stays as it is, also when the application has a new version: 25H2 SystemApps
            // AssignedAccessLockApp / ShellExperienceHost pris keep AppxMain 26100.5074 next to
            // AppxMain.Resources 8117, AppxMain 9818 gets none)
            if !k
                && let Some(of) = &owner_fam
                && fam.0 == of.0
                && of.1.strip_suffix(".resources") == Some(fam.1.as_str())
            {
                k = true;
            }
            keep.push(k);
        }
        // (the owner's identity spelled like the values the map already has)
        let owner_id: Option<Vec<(Option<String>, String, String)>> = owner.map(|o| {
            o.iter()
                .map(|(ns, k, v)| {
                    let known = map.files.iter().flat_map(|r| r.identity.iter()).find(|a| a.2.eq_ignore_ascii_case(v)).map(|a| a.2.clone());
                    // (else the session's spelling of the name: Microsoft.PackageManagement.Resources
                    // de-DE 8115, its manifest spells .resources)
                    let session = || match k.as_str() {
                        "Name" => csi_names.get(&v.to_ascii_lowercase()).cloned(),
                        "Culture" => csi_names.get(&format!("culture:{}", v.to_ascii_lowercase())).cloned(),
                        _ => None,
                    };
                    (ns.clone(), k.clone(), known.or_else(session).unwrap_or_else(|| v.clone()))
                })
                .collect()
        });
        let same_id = |a: &[(Option<String>, String, String)], b: &[(Option<String>, String, String)]| {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.1.eq_ignore_ascii_case(&y.1) && x.2.eq_ignore_ascii_case(&y.2))
        };
        let mut placed = match &owner_id {
            Some(o) => dots.iter().zip(&keep).any(|(&i, &k)| k && same_id(&map.files[i].identity, o)),
            None => true,
        };
        let mut nth = 0usize;
        let mut files = Vec::with_capacity(map.files.len() + 1);
        for r in std::mem::take(&mut map.files) {
            if r.name != "." {
                files.push(r);
                continue;
            }
            let k = keep[nth];
            nth += 1;
            if k {
                files.push(r);
            } else if is_ssu(&r.identity)
                && !is_rtm(&r.identity)
                && let Some(v) = processed.get(&dot_family(&r.identity))
            {
                let identity: Vec<(Option<String>, String, String)> =
                    r.identity.iter().map(|(ns, k, val)| (ns.clone(), k.clone(), if k == "Version" { v.clone() } else { val.clone() })).collect();
                // (the followed record is the owner's: no second one)
                if owner_id.as_ref().is_some_and(|o| same_id(o, &identity)) {
                    if placed {
                        continue;
                    }
                    placed = true;
                }
                files.push(FileRecord { name: ".".into(), identity, flags: r.flags });
            } else if !placed
                && let Some(o) = &owner_id
                && owner_fam.as_ref() == Some(&dot_family(&r.identity))
            {
                files.push(FileRecord { name: ".".into(), identity: o.clone(), flags: r.flags });
                placed = true;
            }
        }
        if !placed && let Some(o) = &owner_id {
            files.push(FileRecord { name: ".".into(), identity: o.clone(), flags: 0 });
        }
        map.files = files;
        let after: Vec<Vec<(Option<String>, String, String)>> = map.files.iter().filter(|r| r.name == ".").map(|r| r.identity.clone()).collect();
        if std::env::var("LEAN11_DEBUG_DOTS").is_ok_and(|p| !p.is_empty() && f.contains(&p)) {
            let show = |v: &[Vec<(Option<String>, String, String)>]| v.iter().map(|i| format!("{}/{}/{}", dot_attr(i, "ProcessorArchitecture"), dot_attr(i, "Name"), dot_version(i))).collect::<Vec<_>>().join(" ");
            let c: Vec<String> = candidates.get(f).into_iter().flatten().map(|(r, i)| format!("{r}:{}/{}", dot_attr(i, "ProcessorArchitecture"), dot_version(i))).collect();
            log::info!("DOTS {f}: before [{}] keep {keep:?} owner {:?} cands {c:?} after [{}]", show(&before), owner_fam, show(&after));
        }
        if after != before {
            touched.insert(f.clone());
        }
    }
}

/// `WinSxS\FileMaps` (crate::filemaps): the map of every directory an updated component
/// projects into follows the update. Records of the previous version keep their place and get the
/// new identity when the new version still has the file, otherwise they go; new files are
/// appended; a map without records is removed. DISM writes the x64 hash flavor.
pub fn write_filemaps(
    root: &std::path::Path,
    out: &std::path::Path,
    changes: &[(String, String, Option<String>)],
    really: &std::collections::HashSet<String>,
    no_payload: &std::collections::HashSet<String>,
    csi_pos: &std::collections::HashMap<u64, usize>,
    csi_names: &std::collections::HashMap<String, String>,
    keep_unchanged: bool,
) -> Result<String> {
    use crate::filemaps::{FileMap, FileRecord, Flavor};
    // (analysis) spelling of each map's directory per writing component: map, component, change-list position, dir
    let mut path_log = String::new();
    let Some(fm_dir) = lean11_wim::resolve_ci(root, "Windows/WinSxS/FileMaps") else { return Ok("no FileMaps".into()) };
    let existing: std::collections::HashMap<String, std::path::PathBuf> = std::fs::read_dir(&fm_dir)?
        .flatten()
        .map(|e| (e.file_name().to_string_lossy().to_ascii_lowercase(), e.path()))
        .collect();
    type Maps = std::collections::BTreeMap<String, (FileMap, bool)>;
    // image path (Windows/System32/x) -> map file name (lower case), loading the map once
    fn load(maps: &mut Maps, existing: &std::collections::HashMap<String, std::path::PathBuf>, dir: &str) -> Result<String> {
        let (scope, path) = match dir.split_once('/') {
            Some((w, rest)) if w.eq_ignore_ascii_case("Windows") => (1, rest.replace('/', "\\")),
            None if dir.eq_ignore_ascii_case("Windows") => (1, String::new()),
            _ => (2, dir.replace('/', "\\")),
        };
        let fname = crate::filemaps::file_name(&path, scope).to_ascii_lowercase();
        if !maps.contains_key(&fname) {
            let entry = match existing.get(&fname) {
                Some(p) => (crate::filemaps::parse(&std::fs::read(p)?)?, true),
                None => (FileMap { path, scope, files: Vec::new(), flavor: Flavor::X64 }, false),
            };
            maps.insert(fname.clone(), entry);
        }
        Ok(fname)
    }
    // lower-cased map file name -> (map, existed before)
    let mut maps: Maps = Default::default();
    // the driver store has no maps; a directory without a map gets one only when the update
    // creates it (System32\spool\prtprocs, CSC: none)
    // directories a new version declares with owner="true" get a map even when the image has them
    // without one (DISM 24H2: SystemApps\Shared of UserExperience-Shared 26100.9818, six of six; the
    // owner-less security\templates, database, logs of the configuration engine client stay unmapped)
    // (every manifest parsed once, in parallel: HL-313)
    type Entries = Option<(Vec<(Option<String>, String, String)>, Vec<(String, String, u32)>)>;
    let parsed: Vec<(Entries, Entries)> = crate::prefetch::par_map(changes, |(_, x, o)| (filemap_entries(x), o.as_deref().and_then(filemap_entries)));
    let declared_owned: std::collections::HashSet<String> = changes
        .iter()
        .zip(&parsed)
        .filter(|((c, _, _), _)| really.contains(c))
        .filter_map(|(_, (e, _))| e.clone())
        .flat_map(|(_, e)| e.into_iter().filter(|(_, n, f)| n == "." && f & 0x100 != 0).map(|(d, _, _)| d.to_ascii_lowercase()))
        .collect();
    let no_map = |dir: &str| {
        let l = dir.to_ascii_lowercase();
        if l.contains("/driverstore/filerepository") {
            return true;
        }
        // (only for a folder the image has: the IIS feature the image lacks maps no inetpub\temp)
        if declared_owned.contains(&l) && lean11_wim::resolve_ci(root, dir).is_some() {
            return false;
        }
        let (scope, path) = match dir.split_once('/') {
            Some((w, rest)) if w.eq_ignore_ascii_case("Windows") => (1, rest.replace('/', "\\")),
            None if dir.eq_ignore_ascii_case("Windows") => (1, String::new()),
            _ => (2, dir.replace('/', "\\")),
        };
        if existing.contains_key(&crate::filemaps::file_name(&path, scope).to_ascii_lowercase()) {
            return false;
        }
        // (the output folder may be spelled differently than the manifest: servicing\Version)
        lean11_wim::resolve_ci(root, dir).is_some() || !lean11_wim::resolve_ci(out, dir).is_some_and(|p| p.is_dir())
    };
    // owned directories the image does not have yet are created (empty if nothing goes there)
    let mut n_dirs = 0usize;
    for ((c, _, old_xml), (new_fe, _)) in changes.iter().zip(&parsed) {
        // (a component without payload creates no folders)
        if !really.contains(c) || no_payload.contains(c) {
            continue;
        }
        let Some((_, entries)) = new_fe else { continue };
        // (not the ones the previous version declared already: DISM does not recreate prefetch)
        let had: std::collections::HashSet<String> =
            old_xml.as_deref().map(crate::sxs_payload::manifest_directories).unwrap_or_default().iter().map(|d| d.to_ascii_lowercase()).collect();
        for (dir, name, fl) in entries.iter() {
            if name == "." && fl & 0x100 != 0 && !had.contains(&dir.to_ascii_lowercase()) && lean11_wim::resolve_ci(root, dir).is_none() && !out.join(dir).is_dir() {
                std::fs::create_dir_all(out.join(dir))?;
                n_dirs += 1;
            }
        }
    }
    // the maps by owner family (identity without the version): DISM finds a component's maps by
    // its records, not by its manifest (AppPatch\Custom "." of Application-Experience 9444)
    let family = |id: &[(Option<String>, String, String)]| -> Vec<(Option<String>, String, String)> {
        id.iter().filter(|a| a.1 != "Version").map(|a| (a.0.clone(), a.1.clone(), a.2.to_ascii_lowercase())).collect()
    };
    // `family(id) == fam` without building the family (fam comes from `family`, values lowercase)
    let in_family = |id: &[(Option<String>, String, String)], fam: &[(Option<String>, String, String)]| -> bool {
        let mut it = id.iter().filter(|a| a.1 != "Version");
        for b in fam {
            match it.next() {
                Some(a) if a.0 == b.0 && a.1 == b.1 && a.2.len() == b.2.len() && a.2.bytes().zip(b.2.bytes()).all(|(x, y)| x.to_ascii_lowercase() == y) => {}
                _ => return false,
            }
        }
        it.next().is_none()
    };
    let mut by_family: std::collections::HashMap<Vec<(Option<String>, String, String)>, Vec<String>> = Default::default();
    // (the maps read and parsed in parallel, taken in the map's order: HL-313)
    let existing_list: Vec<(&String, &std::path::PathBuf)> = existing.iter().collect();
    let existing_maps = crate::prefetch::par_map(&existing_list, |(_, p)| std::fs::read(p).map_err(anyhow::Error::from).and_then(|d| crate::filemaps::parse(&d)).ok());
    for ((f, _), m) in existing_list.into_iter().zip(existing_maps) {
        let Some(m) = m else { continue };
        let mut fams: Vec<Vec<(Option<String>, String, String)>> = m.files.iter().map(|r| family(&r.identity)).collect();
        fams.sort();
        fams.dedup();
        for fam in fams {
            by_family.entry(fam).or_default().push(f.clone());
        }
        maps.insert(f.clone(), (m, true));
    }
    let mut touched: std::collections::BTreeSet<String> = Default::default();
    // maps a manifest of the session names (new or old version); the others are only reached
    // through a family's records
    let mut named: std::collections::HashSet<String> = Default::default();
    // owners leaving the store without successor (their records go later): their records do not
    // block a new record of the same name (Client.CBS VisualAssistExe links of UserExperience-AOT)
    let removed_keys: std::collections::HashSet<String> = component_changes(root, out)?.1.iter().map(|c| c.to_ascii_lowercase()).collect();
    let owner_removed = |id: &[(Option<String>, String, String)]| -> bool {
        let get = |n: &str| id.iter().find(|a| a.1.eq_ignore_ascii_case(n)).map(|a| a.2.clone()).unwrap_or_default();
        let s = crate::servicing::Identity {
            name: get("Name"),
            version: get("Version"),
            arch: get("ProcessorArchitecture"),
            lang: get("Culture"),
            token: get("PublicKeyToken"),
            version_scope: if get("VersionScope").is_empty() { String::new() } else { "nonSxS".into() },
            kind: String::new(),
        };
        s.component_key().is_some_and(|k| removed_keys.contains(&k.to_ascii_lowercase()))
    };
    // '.' records are decided after all components (`apply_dot_records`): the processed families
    // (new versions of the update) and, per map, the owner candidates (change-list position, identity)
    let mut processed: std::collections::HashMap<(String, String, String), String> = Default::default();
    let mut candidates: std::collections::HashMap<String, Vec<(usize, Vec<(Option<String>, String, String)>)>> = Default::default();
    for ((c, new_xml, _), (new_fe, old_fe)) in changes.iter().zip(parsed) {
        // (driver packages' files are not mapped)
        let own_id = new_xml.find("<assemblyIdentity").and_then(|i| new_xml[i..].find('>').map(|j| &new_xml[i..i + j])).unwrap_or("");
        if !really.contains(c) || c.contains("_dual_") || own_id.contains("\"dualModeDriver\"") {
            continue;
        }
        let Some((new_id, new_entries)) = new_fe else { continue };
        let new_family = family(&new_id);
        {
            let fam = dot_family(&new_id);
            let ver = dot_version(&new_id);
            match processed.get(&fam) {
                Some(v) if dot_version_key(v) >= dot_version_key(&ver) => {}
                _ => {
                    processed.insert(fam, ver);
                }
            }
        }
        let csi_rank = csi_position(csi_pos, new_xml);
        let old = old_fe;
        // per map: the new version's entries
        let mut per_map: std::collections::BTreeMap<String, Vec<(String, u32)>> = Default::default();
        for f in by_family.get(&new_family).into_iter().flatten() {
            per_map.entry(f.clone()).or_default();
        }
        for (dir, name, flags) in &new_entries {
            if no_map(dir) {
                continue;
            }
            let f = load(&mut maps, &existing, dir)?;
            named.insert(f.clone());
            path_log.push_str(&format!("{f}\t{c}\t{}\t{dir}\n", csi_rank));
            let slot = per_map.entry(f.clone()).or_default();
            if name == "." {
                // (no record here: the owner rule decides)
                if flags & 0x200 != 0 {
                    candidates.entry(f).or_default().push((csi_rank, new_id.clone()));
                }
            } else if flags & 0x400 == 0 {
                slot.push((name.clone(), *flags & 0xff));
            }
        }
        if let Some((_, old_entries)) = &old {
            for (dir, _, _) in old_entries {
                if no_map(dir) {
                    continue;
                }
                let f = load(&mut maps, &existing, dir)?;
                named.insert(f.clone());
                per_map.entry(f).or_default();
            }
        }
        // (a component without payload only names "." candidates: no record of a file changes)
        if no_payload.contains(c) {
            continue;
        }
        for (f, entries) in per_map {
            let (map, _) = maps.get_mut(&f).unwrap();
            let mut placed: std::collections::HashSet<String> = Default::default();
            // identity strings are interned case-insensitively: a value the map already has keeps
            // its spelling (en-US, BrokerFileDialog of the old record), the family's own records first
            // (WinRE boot\efi\en-us: BootManager-EFI.Resources keeps "en-us" next to MemoryDiagnostic's "en-US")
            let own_ids: Vec<&(Option<String>, String, String)> = map.files.iter().filter(|r| in_family(&r.identity, &new_family)).flat_map(|r| r.identity.iter()).collect();
            let new_id: Vec<(Option<String>, String, String)> = new_id
                .iter()
                .map(|(ns, k, v)| {
                    let own = own_ids.iter().copied().find(|a| a.2.eq_ignore_ascii_case(v));
                    let known = own.or_else(|| map.files.iter().flat_map(|r| r.identity.iter()).find(|a| a.2.eq_ignore_ascii_case(v))).map(|a| a.2.clone());
                    // (a value the map does not have: the session's spelling of the name)
                    let session = || match k.as_str() {
                        "Name" => csi_names.get(&v.to_ascii_lowercase()).cloned(),
                        "Culture" => csi_names.get(&format!("culture:{}", v.to_ascii_lowercase())).cloned(),
                        _ => None,
                    };
                    (ns.clone(), k.clone(), known.or_else(session).unwrap_or_else(|| v.clone()))
                })
                .collect();
            // records of the family: a file the new version has gets the new identity in place
            // (whatever version owned it: CimFs 9278 -> 10068); the exact predecessor's other
            // records go; other versions' records stay. "." records are not touched here
            // (`apply_dot_records`)
            let old_id = old.as_ref().map(|o| o.0.clone());
            {
                let mut kept = Vec::with_capacity(map.files.len());
                for r in std::mem::take(&mut map.files) {
                    let same_family = in_family(&r.identity, &new_family);
                    if same_family && r.identity != new_id && r.name != "." {
                        let is_pred = old_id.as_ref() == Some(&r.identity);
                        if let Some((n, fl)) = entries.iter().find(|(n, _)| n.eq_ignore_ascii_case(&r.name)) {
                            // (the record keeps its name as the map spells it: DriverStore\de-DE
                            // I3CHost.inf_loc of i3chost.inf.Resources 26100.1 -> 9278, whose
                            // manifest spells i3chost.inf_loc)
                            if placed.insert(n.to_ascii_lowercase()) {
                                kept.push(FileRecord { name: r.name.clone(), identity: new_id.clone(), flags: *fl });
                            }
                        } else if !is_pred {
                            kept.push(r);
                        }
                        continue;
                    }
                    kept.push(r);
                }
                map.files = kept;
            }
            for (n, fl) in &entries {
                let l = n.to_ascii_lowercase();
                // (a file another component already maps keeps that record only; the side by side
                // servicing stack only takes over its predecessor's ".": $$_servicing keeps .1 alone)
                if placed.contains(&l) || map.files.iter().any(|r| r.name.eq_ignore_ascii_case(n) && !owner_removed(&r.identity)) {
                    continue;
                }
                placed.insert(l);
                map.files.push(FileRecord { name: n.clone(), identity: new_id.clone(), flags: *fl });
            }
            touched.insert(f);
        }
    }
    apply_dot_records(&mut maps, &mut touched, &candidates, &processed, csi_names);
    // stored path spelling: one case-interning table of directory prefixes for the whole session;
    // components in change-list order, every <file> (destinationPath + subdirectory of its name)
    // and <directory>, variables expanded, per case-insensitive prefix the first spelling wins
    // (canonical = parent's canonical + the segment as first written). A map no manifest mentions
    // keeps its path (reference/filemaps/PATHCASE.md, 1899/1899).
    let path_case: std::collections::HashMap<String, String> = {
        let var_re = regex::Regex::new(r"(?i)\$\(runtime\.(\w+)\)")?;
        let el_re = regex::Regex::new(r"<(file|directory)\b([^>]*)>")?;
        let attr_re = regex::Regex::new(r#"(\w+)="([^"]*)""#)?;
        // (the components that write records into some map)
        let writers: std::collections::HashSet<&str> = path_log.lines().filter_map(|l| l.split('\t').nth(1)).collect();
        // (components without payload only spell what no other component wrote: SysWOW64\tasks
        // stays as the LCU's task components spell it, Inf\.NET CLR Data comes from NETFX4CLIENTCoreComp)
        let mut order: Vec<(bool, usize, &String, &String)> = changes
            .iter()
            .filter(|(c, _, _)| writers.contains(c.as_str()))
            .map(|(c, x, _)| (no_payload.contains(c) && std::env::var("LEAN11_PATHCASE_NOPAYLOAD_LAST").is_ok(), csi_position(csi_pos, x), c, x))
            .collect();
        order.sort();
        // (each component's directory spellings in parallel, interned in order below: HL-313)
        let spelled: Vec<Vec<(bool, String)>> = crate::prefetch::par_map(&order, |&(_, _, c, xml)| {
            let mut list = Vec::new();
            let l = c.to_ascii_lowercase();
            let wow = l.starts_with("wow64") || l.starts_with("x86");
            let expand = |dp: &str| -> String {
                var_re
                    .replace_all(dp, |m: &regex::Captures| {
                        let v = m[1].to_ascii_lowercase();
                        let w = match v.as_str() {
                            "system32" if wow => "SysWOW64",
                            "drivers" if wow => "SysWOW64\\Drivers",
                            "wbem" if wow => "SysWOW64\\wbem",
                            "programfiles" if wow => "Program Files (x86)",
                            "commonfiles" if wow => "Program Files (x86)\\Common Files",
                            "windows" => "",
                            "system32" => "System32",
                            "inf" => "Inf",
                            "drivers" => "System32\\Drivers",
                            "fonts" => "Fonts",
                            "wbem" => "System32\\wbem",
                            "programfiles" => "Program Files",
                            "commonfiles" => "Program Files\\Common Files",
                            "programdata" => "ProgramData",
                            "userprofile" => "Users",
                            "public" => "Users\\Public",
                            "system" => "System",
                            "startmenu" => "ProgramData\\Microsoft\\Windows\\Start Menu",
                            "apppatch" => "AppPatch",
                            "help" => "Help",
                            _ => return format!("?{v}"),
                        };
                        w.to_string()
                    })
                    .trim_matches('\\')
                    .to_string()
            };
            // (a component's files before its directories: diagnostics\system\Speech of
            // SpeechDiagnostic 9278, whose <directory> spells ...\speech before its <file>s)
            let mut els: Vec<regex::Captures> = el_re.captures_iter(xml).collect();
            els.sort_by_key(|m| &m[1] != "file");
            for m in els {
                let attrs: std::collections::HashMap<&str, &str> =
                    attr_re.captures_iter(m.get(2).map_or("", |g| g.as_str())).map(|a| (a.get(1).unwrap().as_str(), a.get(2).unwrap().as_str())).collect();
                let Some(dp) = attrs.get("destinationPath") else { continue };
                let dp = if &m[1] == "file" {
                    let full = format!("{}\\{}", dp.trim_end_matches('\\'), attrs.get("name").copied().unwrap_or(""));
                    full.rsplit_once('\\').map_or(String::new(), |x| x.0.to_string())
                } else {
                    dp.to_string()
                };
                let e = expand(dp.trim_end_matches('\\'));
                // (a path below the Windows folder mentions the Windows folder itself: its map $$ is
                // rewritten too, KB5137006 touches nothing in it)
                let first_var = var_re.captures(&dp).map(|c| c[1].to_ascii_lowercase()).unwrap_or_default();
                let mentions_windows = !matches!(first_var.as_str(), "" | "programfiles" | "commonfiles" | "programdata" | "userprofile" | "public" | "startmenu" | "startup" | "bootdrive" | "systemdrive");
                list.push((mentions_windows, e));
            }
            list
        });
        let mut t: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for list in spelled {
            for (mentions_windows, e) in list {
                if mentions_windows {
                    t.entry(String::new()).or_default();
                }
                let (mut canon, mut low) = (String::new(), String::new());
                for seg in e.split('\\') {
                    low = if low.is_empty() { seg.to_lowercase() } else { format!("{low}\\{}", seg.to_lowercase()) };
                    let v = t.entry(low.clone()).or_insert_with(|| if canon.is_empty() { seg.to_string() } else { format!("{canon}\\{seg}") });
                    canon = v.clone();
                }
            }
        }
        t
    };
    // every existing map of a directory some manifest of the session mentions is rewritten (ported:
    // record order and path spelling follow), also without own writers (SysWOW64\Tasks, System32\ras)
    for (f, (map, existed)) in maps.iter() {
        if *existed && (map.scope == 1 || !map.path.is_empty()) && path_case.contains_key(&map.path.to_lowercase()) {
            touched.insert(f.clone());
            named.insert(f.clone());
        }
    }
    // components that leave the store without a successor take their records along
    // (Migration\USMCommunicationManager.dll of 9278, EapMethods 4202's "."); when the family keeps
    // another installed version (no new version in the update), the winner falls back to its
    // highest one and a record the fallback still has gets its identity in place (the superseded
    // .NET rollup 9347's 4.0.15920.100 config files -> RTM 4.0.15912.0, KB5137006)
    {
        let (_, removed) = component_changes(root, out)?;
        let removed: std::collections::HashSet<String> = removed.iter().map(|c| c.to_ascii_lowercase()).collect();
        // removed component key -> (fallback identity, lower-cased map file name -> file names)
        type Fallback = (Vec<(Option<String>, String, String)>, std::collections::HashMap<String, Vec<(String, u32)>>);
        let mut fallback: std::collections::HashMap<String, Option<std::rc::Rc<Fallback>>> = Default::default();
        {
            // (by key family and identity name: abbreviated keys collide, legacy_web_m..rust =
            // mediumtrust and minimaltrust)
            let id_name = |identity: &str| identity.split(',').next().unwrap_or("").trim().to_ascii_lowercase();
            let new_co = lean11_hive::Hive::open(&out.join("Windows/System32/config/COMPONENTS"), false)?;
            let mut after_by_fam: std::collections::HashMap<(String, String), Vec<String>> = Default::default();
            for (k, identity) in installed_components(&new_co)? {
                if let Some((fam, _)) = crate::sxs_payload::component_family(&k) {
                    after_by_fam.entry((fam, id_name(&identity))).or_default().push(k);
                }
            }
            let base_co = lean11_hive::Hive::open(
                &lean11_wim::resolve_ci(root, "Windows/System32/config/COMPONENTS").ok_or_else(|| anyhow::anyhow!("image has no COMPONENTS hive"))?,
                false,
            )?;
            let base_names: std::collections::HashMap<String, String> =
                installed_components(&base_co)?.into_iter().map(|(k, identity)| (k.to_ascii_lowercase(), id_name(&identity))).collect();
            let mut by_comp: std::collections::HashMap<String, Option<std::rc::Rc<Fallback>>> = Default::default();
            // (family, lower-cased identity name) of the update's changes with payload
            let changed_fams: std::collections::HashSet<(String, String)> = changes
                .iter()
                .filter(|(c, _, _)| really.contains(c) && !no_payload.contains(c))
                .filter_map(|(c, xml, _)| Some((crate::sxs_payload::component_family(c)?.0, crate::sxs_payload::manifest_identity(xml).ok()?.name.to_ascii_lowercase())))
                .collect();
            let man_index = std::cell::OnceCell::new();
            for r in &removed {
                let Some((fam, _)) = crate::sxs_payload::component_family(r) else { continue };
                let Some(name) = base_names.get(r) else { continue };
                let Some(best) = after_by_fam.get(&(fam.clone(), name.clone())).and_then(|v| v.iter().max_by_key(|c| crate::sxs_payload::version_key(c))) else { continue };
                // (a family the update brings a new version of is decided by the change list)
                if changed_fams.contains(&(fam.clone(), name.clone())) {
                    continue;
                }
                let fb = by_comp
                    .entry(best.to_ascii_lowercase())
                    .or_insert_with(|| {
                        let xml = man_index.get_or_init(|| crate::cbs::ManifestIndex::open(root)).as_ref().ok()?.text(best).ok()?;
                        let (id, entries) = filemap_entries(&xml)?;
                        let mut per_map: std::collections::HashMap<String, Vec<(String, u32)>> = Default::default();
                        for (dir, name, fl) in entries {
                            if name == "." || fl & 0x400 != 0 || no_map(&dir) {
                                continue;
                            }
                            let (scope, path) = match dir.split_once('/') {
                                Some((w, rest)) if w.eq_ignore_ascii_case("Windows") => (1, rest.replace('/', "\\")),
                                None if dir.eq_ignore_ascii_case("Windows") => (1, String::new()),
                                _ => (2, dir.replace('/', "\\")),
                            };
                            per_map.entry(crate::filemaps::file_name(&path, scope).to_ascii_lowercase()).or_default().push((name, fl & 0xff));
                        }
                        Some(std::rc::Rc::new((id, per_map)))
                    })
                    .clone();
                fallback.insert(r.clone(), fb);
            }
        }
        let mut key_cache: std::collections::HashMap<Vec<(Option<String>, String, String)>, Option<String>> = Default::default();
        for (f, (map, _)) in maps.iter_mut() {
            let before = map.files.len();
            // (the identities before the first change: taken when a record is first rewritten)
            let mut before_ids: Option<Vec<Vec<(Option<String>, String, String)>>> = None;
            for i in 0..map.files.len() {
                if map.files[i].name == "." {
                    continue;
                }
                let k = match key_cache.get(&map.files[i].identity) {
                    Some(k) => k.clone(),
                    None => {
                        let k = identity_key(&map.files[i].identity);
                        key_cache.insert(map.files[i].identity.clone(), k.clone());
                        k
                    }
                };
                let Some(fb) = k.as_ref().and_then(|k| fallback.get(k)).and_then(|x| x.clone()) else { continue };
                if let Some((n, fl)) = fb.1.get(f).and_then(|v| v.iter().find(|(n, _)| n.eq_ignore_ascii_case(&map.files[i].name))) {
                    // (the map's identities before the first rewrite)
                    let before_ids = before_ids.get_or_insert_with(|| map.files.iter().map(|r| r.identity.clone()).collect());
                    let r = &mut map.files[i];
                    // (identity strings keep the map's spelling)
                    r.identity = fb
                        .0
                        .iter()
                        .map(|(ns, kk, v)| {
                            let known = before_ids.iter().flatten().find(|a| a.2.eq_ignore_ascii_case(v)).map(|a| a.2.clone());
                            (ns.clone(), kk.clone(), known.unwrap_or_else(|| v.clone()))
                        })
                        .collect();
                    r.name = n.clone();
                    r.flags = *fl;
                    touched.insert(f.clone());
                }
            }
            if std::env::var("LEAN11_DEBUG_DOTS").is_ok_and(|p| !p.is_empty() && f.contains(&p)) {
                for r in map.files.iter().filter(|r| r.name == ".") {
                    let k = identity_key(&r.identity);
                    log::info!("DOTS-RETAIN {f}: {} {} removed={}", dot_attr(&r.identity, "ProcessorArchitecture"), dot_version(&r.identity), k.as_ref().is_some_and(|k| removed.contains(k)));
                }
            }
            // (an RTM "." whose family has a new version in the update stays although its component
            // goes: INF\TAPISRV\0407 keeps TAPICore.Resources amd64 26100.1 next to the wow64 8457
            // owner, SPP\Tokens\pkeyconfig the csvlk-pack-License one, 25H2 SecureAssessment-Browser
            // pris its AppxMain.Resources; a second "." of the old map is lost when it is written)
            let rtm_stays = |r: &FileRecord| r.name == "." && is_rtm_version(&dot_version(&r.identity)) && processed.contains_key(&dot_family(&r.identity));
            // (the "." records that survive this pass: a removed ".resources" owner keeps nothing)
            let dot_names: Vec<String> = map
                .files
                .iter()
                .filter(|r| r.name == ".")
                .filter(|r| rtm_stays(r) || !identity_key(&r.identity).is_some_and(|k| removed.contains(&k)))
                .map(|r| dot_family(&r.identity).1)
                .collect();
            // (an application's "." next to its ".resources" owner stays although the application
            // version leaves: 25H2 AssignedAccessLockApp pris keeps AppxMain 26100.5074)
            let child_owns = |fam: &(String, String, String)| dot_names.iter().any(|n| n.strip_suffix(".resources") == Some(fam.1.as_str()));
            map.files.retain(|r| {
                if r.name == "." && child_owns(&dot_family(&r.identity)) {
                    return true;
                }
                if rtm_stays(r) {
                    return true;
                }
                let k = key_cache.entry(r.identity.clone()).or_insert_with(|| identity_key(&r.identity));
                !k.as_ref().is_some_and(|k| removed.contains(k))
            });
            if map.files.len() != before {
                touched.insert(f.clone());
            }
        }
    }
    let (mut n_written, mut n_new, mut n_gone) = (0usize, 0usize, 0usize);
    let mut gone: Vec<String> = Vec::new();
    // maps of directories that go (removed packages, emptied folders)
    let deleted: std::collections::HashSet<String> = std::fs::read_to_string(out.join("DELETED.txt"))
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim_matches('/').to_ascii_lowercase())
        .collect();
    let dir_gone = |d: &str| {
        let mut p = d.to_ascii_lowercase();
        loop {
            if deleted.contains(&p) {
                return true;
            }
            match p.rsplit_once('/') {
                Some((a, _)) => p = a.to_string(),
                None => return false,
            }
        }
    };
    let map_dir = |m: &FileMap| -> String {
        if m.scope == 1 {
            if m.path.is_empty() { "Windows".to_string() } else { format!("Windows/{}", m.path.replace('\\', "/")) }
        } else {
            m.path.replace('\\', "/")
        }
    };
    for (f, path) in &existing {
        if touched.contains(f) {
            continue;
        }
        let Ok(m) = std::fs::read(path).map_err(anyhow::Error::from).and_then(|d| crate::filemaps::parse(&d)) else { continue };
        if dir_gone(&map_dir(&m))
            && let Some(n) = path.file_name()
        {
            gone.push(format!("Windows/WinSxS/FileMaps/{}", n.to_string_lossy()));
            n_gone += 1;
        }
    }
    let dst_dir = out.join("Windows/WinSxS/FileMaps");
    let mut unowned_dirs: Vec<String> = Vec::new();
    for f in touched.clone() {
        let (map0, existed) = &maps[&f];
        // the old map (the image's), its records ported
        let base: Vec<FileRecord> = match existing.get(&f) {
            Some(p) if *existed => crate::filemaps::parse(&std::fs::read(p)?)?.files,
            _ => Vec::new(),
        };
        // (porting walks the old map's section-0 name table, which references the first record of a
        // name: a second "." of the old map is lost: 24H2 Microsoft.NET\Framework*\v4.0.30319\WPF
        // drops NETFX4CLIENTCoreComp.Resources de-DE next to NETFX4CLIENTCoreComp)
        let extra_dots: Vec<&Vec<(Option<String>, String, String)>> = base.iter().filter(|r| r.name == ".").skip(1).map(|r| &r.identity).collect();
        let mut map_owned = map0.clone();
        if !extra_dots.is_empty() {
            map_owned.files.retain(|r| r.name != "." || !extra_dots.contains(&&r.identity));
        }
        let map = &map_owned;
        // (enable session: an existing map no manifest names whose records did not change stays as it
        // is; DISM leaves Microsoft.NET\Framework*\v4.0.30319 alone when NetFx3 is enabled, rewriting
        // would only reorder the records)
        if keep_unchanged && *existed && !named.contains(&f) && !map.files.is_empty() && !dir_gone(&map_dir(map)) {
            let key = |r: &FileRecord| (r.name.to_ascii_lowercase(), r.identity.clone(), r.flags);
            let mut a: Vec<_> = map.files.iter().map(key).collect();
            let mut b: Vec<_> = base.iter().map(key).collect();
            a.sort();
            b.sort();
            if a == b {
                continue;
            }
        }
        let real = existing.get(&f).and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned());
        if map.files.is_empty() || dir_gone(&map_dir(map)) {
            if let Some(r) = real {
                gone.push(format!("Windows/WinSxS/FileMaps/{r}"));
                n_gone += 1;
            }
            // a directory that loses its last owner goes with its map when it is empty (DISM 24H2:
            // CodeIntegrity\CiPolicies\Internal, declared by codeintegrity 26100.1591 but no longer by
            // 26100.9974, which declares CiPolicies\Reserved instead)
            // (decided below, deepest first: AIXHost goes once its empty Assets went)
            if map.files.is_empty() && *existed && !dir_gone(&map_dir(map)) {
                unowned_dirs.push(map_dir(map));
            }
            continue;
        }
        let mut m = map.clone();
        m.flavor = Flavor::X64;
        if let Some(p) = path_case.get(&m.path.to_lowercase()) {
            m.path = p.clone();
        } else if m.scope == 1
            && let Some(rest) = m.path.get(..23).filter(|h| h.eq_ignore_ascii_case("Microsoft.NET\\Assembly\\")).map(|_| m.path[23..].to_string())
        {
            // (a GAC folder no manifest names: the GAC installer spells it, "assembly" unless a
            // <file>/<directory> of the session spelled it before: 25H2 NDP rewrites 32 GAC_MSIL maps
            // as Microsoft.NET\assembly, 24H2's has dfsvc's Microsoft.NET\Assembly\GAC_MSIL\dfsvc)
            let head = path_case.get("microsoft.net\\assembly").cloned().unwrap_or_else(|| {
                format!("{}\\assembly", path_case.get("microsoft.net").cloned().unwrap_or_else(|| m.path[..13].to_string()))
            });
            m.path = format!("{head}\\{rest}");
        }
        // record order of a rewritten map: unchanged records ported first (old name-table order), the
        // rest in directory enumeration order
        m.files = crate::filemaps::update_order(&base, std::mem::take(&mut m.files));
        let data = crate::filemaps::build(&m);
        if *existed && existing.get(&f).and_then(|p| std::fs::read(p).ok()).as_deref() == Some(&data[..]) {
            continue;
        }
        std::fs::create_dir_all(&dst_dir)?;
        let name = real.unwrap_or_else(|| crate::filemaps::file_name(&m.path, m.scope));
        std::fs::write(dst_dir.join(name), data)?;
        if *existed {
            n_written += 1;
        } else {
            n_new += 1;
        }
    }
    // directories without owner that are empty (their own subfolders gone with them) go
    unowned_dirs.sort_by_key(|d| (std::cmp::Reverse(d.matches('/').count()), d.to_ascii_lowercase()));
    let mut gone_dirs: std::collections::HashSet<String> = Default::default();
    for d in &unowned_dirs {
        let Some(abs) = lean11_wim::resolve_ci(root, d).filter(|p| p.is_dir()) else { continue };
        let Ok(rel) = abs.strip_prefix(root).map(|r| r.to_string_lossy().replace('\\', "/")) else { continue };
        // (entries that go: subfolders removed here, files and folders DELETED.txt already lists)
        let mut empty = true;
        for e in std::fs::read_dir(&abs)? {
            let child = format!("{}/{}", rel.to_ascii_lowercase(), e?.file_name().to_string_lossy().to_ascii_lowercase());
            if !gone_dirs.contains(&child) && !deleted.contains(&child) {
                empty = false;
                break;
            }
        }
        // (output entries this pass removes do not count: an emptied subfolder)
        let mut out_busy = false;
        if let Ok(it) = std::fs::read_dir(out.join(&rel)) {
            for e in it {
                let child = format!("{}/{}", rel.to_ascii_lowercase(), e?.file_name().to_string_lossy().to_ascii_lowercase());
                if !gone_dirs.contains(&child) {
                    out_busy = true;
                    break;
                }
            }
        } else if out_has_entries(&out.join(&rel))? {
            out_busy = true;
        }
        if empty && !out_busy {
            gone_dirs.insert(rel.to_ascii_lowercase());
            gone.push(rel);
        }
    }
    if !gone.is_empty() {
        append_deleted(out, &gone.iter().map(|g| format!("{g}\n")).collect::<String>())?;
    }
    std::fs::write(out.join("FILEMAP-PATHS.tsv"), path_log)?;
    let mut pc: Vec<String> = path_case.iter().map(|(k, v)| format!("{k}\t{v}\n")).collect();
    pc.sort();
    std::fs::write(out.join("FILEMAP-PATHCASE.tsv"), pc.concat())?;
    Ok(format!("{n_written} maps rewritten, {n_new} new, {n_gone} removed, {n_dirs} owned directories created"))
}

/// Last deletion pass (DISM reference): every image folder whose whole content is removed goes as
/// well.
pub fn write_emptied_dirs(root: &std::path::Path, out: &std::path::Path) -> Result<String> {
    let text = std::fs::read_to_string(out.join("DELETED.txt")).unwrap_or_default();
    let mut del: std::collections::HashSet<String> = text.lines().map(|l| l.trim_matches('/').to_ascii_lowercase()).collect();
    let mut added: Vec<String> = Vec::new();
    let rel_of = |p: &std::path::Path| p.strip_prefix(root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_default();
    let covered = |del: &std::collections::HashSet<String>, r: &str| {
        let mut p = r.to_ascii_lowercase();
        loop {
            if del.contains(&p) {
                return true;
            }
            match p.rsplit_once('/') {
                Some((a, _)) => p = a.to_string(),
                None => return false,
            }
        }
    };
    // folders left empty: ancestors of removed entries, deepest first
    let mut cands: std::collections::HashSet<String> = Default::default();
    for d in del.iter() {
        let mut p = d.as_str();
        while let Some((a, _)) = p.rsplit_once('/') {
            if !a.contains('/') {
                break;
            }
            cands.insert(a.to_string());
            p = a;
        }
    }
    let mut cands: Vec<String> = cands.into_iter().collect();
    cands.sort_by_key(|c| (std::cmp::Reverse(c.matches('/').count()), c.clone()));
    let mut n_dirs = 0usize;
    for c in cands {
        if covered(&del, &c) {
            continue;
        }
        let Some(real) = lean11_wim::resolve_ci(root, &c).filter(|p| p.is_dir()) else { continue };
        let r = rel_of(&real);
        // the payload puts something there: the folder stays
        if std::fs::read_dir(out.join(&r)).ok().is_some_and(|mut it| it.next().is_some()) {
            continue;
        }
        let mut any = false;
        let all = std::fs::read_dir(&real).into_iter().flatten().flatten().all(|e| {
            any = true;
            del.contains(&format!("{}/{}", c, e.file_name().to_string_lossy().to_ascii_lowercase()))
        });
        if any && all {
            del.insert(c.clone());
            added.push(r);
            n_dirs += 1;
        }
    }
    if !added.is_empty() {
        let mut text = text;
        for a in &added {
            text.push_str(a);
            text.push('\n');
        }
        std::fs::write(out.join("DELETED.txt"), text)?;
    }
    Ok(format!("{n_dirs} emptied folders"))
}

pub fn write_mirror_copies(root: &std::path::Path, out: &std::path::Path) -> Result<String> {
    // CatRoot\{F750E6C3-...} keeps copies of some driver package catalogs (the print drivers:
    // ntprint.cat, prnms00x.cat ...): a catalog that matches one in its package's store folder
    // follows the renewed package
    let mut n_cat = 0usize;
    let cr = "Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";
    if let (Some(crdir), Some(base_repo)) = (lean11_wim::resolve_ci(root, cr), lean11_wim::resolve_ci(root, "Windows/System32/DriverStore/FileRepository")) {
        let new_repo = out.join("Windows/System32/DriverStore/FileRepository");
        let inf_of = |d: &str| d.to_ascii_lowercase().rsplitn(3, '_').nth(2).unwrap_or("").to_string();
        // catalog name -> (inf, base content) of the store folders
        let mut cats: std::collections::HashMap<String, Vec<(String, std::path::PathBuf)>> = Default::default();
        for d in std::fs::read_dir(&base_repo).into_iter().flatten().flatten() {
            for f in std::fs::read_dir(d.path()).into_iter().flatten().flatten() {
                let fname = f.file_name().to_string_lossy().to_ascii_lowercase();
                if fname.ends_with(".cat") {
                    cats.entry(fname).or_default().push((inf_of(&d.file_name().to_string_lossy()), f.path()));
                }
            }
        }
        let new_dirs: Vec<std::path::PathBuf> = std::fs::read_dir(&new_repo).into_iter().flatten().flatten().map(|e| e.path()).collect();
        for e in std::fs::read_dir(&crdir).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(cands) = cats.get(&name.to_ascii_lowercase()) else { continue };
            let cur = std::fs::read(e.path()).ok();
            let Some((inf, _)) = cands.iter().find(|(_, p)| std::fs::read(p).ok() == cur) else { continue };
            let Some(nd) = new_dirs.iter().find(|d| inf_of(&d.file_name().unwrap_or_default().to_string_lossy()) == *inf) else { continue };
            let Some(src) = std::fs::read_dir(nd).into_iter().flatten().flatten().find(|f| f.file_name().to_string_lossy().eq_ignore_ascii_case(&name)).map(|f| f.path()) else { continue };
            let dst = out.join(cr).join(&name);
            std::fs::create_dir_all(dst.parent().unwrap())?;
            std::fs::copy(&src, &dst)?;
            n_cat += 1;
        }
    }
    Ok(format!("{n_cat} driver catalogs in CatRoot"))
}

/// `WinSxS\migration.xml`: `<migrationManifests><file>` lists the manifests of the installed
/// components that carry `<migration>` content (setup's migration engine reads them). Entries of
/// components no longer installed are removed, the others keep their place, newly installed
/// components with `<migration>` are appended: the servicing stack's first (x86, then the host
/// architecture, as DISM writes them), then the others. DISM appends those in CSI's internal order
/// (open, docs/re/updates.md); lean11 uses its component order.
pub fn write_migration_xml(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    csi_pos: &std::collections::HashMap<u64, usize>,
) -> Result<String> {
    const REL: &str = "Windows/WinSxS/migration.xml";
    let Some(src) = lean11_wim::resolve_ci(root, REL) else { return Ok("no migration.xml".into()) };
    let text = std::fs::read_to_string(&src)?;
    let re = regex::Regex::new(r"<file>([^<]*)</file>")?;
    let old: Vec<String> = re.captures_iter(&text).map(|c| c[1].to_string()).collect();
    let (added, removed) = component_changes(root, out)?;
    let removed: std::collections::HashSet<String> = removed.iter().map(|c| format!("{c}.manifest").to_ascii_lowercase()).collect();
    // (the previous servicing stack is not in the removed list but leaves too: an entry whose
    // family gets a higher version is replaced; a lower line added next to it, e.g. NetFx3's
    // netfx-wcf-tcpportsharing 3.0 next to 4.0, leaves it alone)
    let family_ver = |c: &str| -> (String, Vec<u64>) {
        let l = c.trim_end_matches(".manifest").to_ascii_lowercase();
        let parts: Vec<&str> = l.rsplitn(4, '_').collect();
        if parts.len() == 4 {
            let v = parts[2].split('.').map(|x| x.parse().unwrap_or(0)).collect();
            (format!("{}_{}", parts[3], parts[1]), v)
        } else {
            (l, Vec::new())
        }
    };
    let mut new_families: std::collections::HashMap<String, Vec<u64>> = std::collections::HashMap::new();
    for c in &added {
        let (f, v) = family_ver(c);
        let e = new_families.entry(f).or_default();
        if v > *e {
            *e = v;
        }
    }
    let replaced = |f: &str| {
        let (fam, v) = family_ver(f);
        new_families.get(&fam).is_some_and(|nv| *nv > v)
    };
    let mut files: Vec<String> = old
        .iter()
        .filter(|f| !removed.contains(&f.to_ascii_lowercase()) && !replaced(f))
        .cloned()
        .collect();
    let kept = files.len();
    // the servicing stack's own session comes first (x86, then amd64), then the update session's
    // components in CSI change-list order
    let mut new: Vec<(u8, usize, String)> = Vec::new();
    for c in &added {
        let key = format!("{c}.manifest");
        let Some(xml) = manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned()) else { continue };
        if !xml.contains("<migration") {
            continue;
        }
        let l = c.to_ascii_lowercase();
        let rank = if l.contains("_microsoft-windows-servicingstack_") { if l.starts_with("x86_") { 0 } else { 1 } } else { 2 };
        new.push((rank, csi_position(csi_pos, &xml), key));
    }
    new.sort_by_key(|a| (a.0, a.1));
    if std::env::var_os("LEAN11_DEBUG_CSI").is_some() {
        let _ = std::fs::write(out.join("MIGRATION-ORDER.tsv"), new.iter().map(|(r, p, k)| format!("{r}\t{p}\t{k}\n")).collect::<String>());
    }
    let unknown = new.iter().filter(|x| x.0 == 2 && x.1 == usize::MAX).count();
    if unknown > 0 {
        log::warn!("migration.xml: {unknown} new entries without a change-list position");
    }
    let n_new = new.len();
    files.extend(new.into_iter().map(|(_, _, k)| k));
    if n_new == 0 && kept == old.len() {
        return Ok("unchanged".into());
    }
    let mut body = String::from("<migrationManifests>");
    for f in &files {
        body.push_str("<file>");
        body.push_str(f);
        body.push_str("</file>");
    }
    body.push_str("</migrationManifests>");
    let dst = out.join(REL);
    std::fs::create_dir_all(dst.parent().unwrap())?;
    std::fs::write(&dst, body.as_bytes())?;
    Ok(format!("{kept} kept, {} removed, {n_new} added", old.len() - kept))
}

/// `System32\Pbr\ActionFiles\Plugins.xml` (push-button reset plugins): every component with a
/// `<pbr><pluginInformation><plugin …/>` has a `<pbrPlugin>` entry carrying its identity; when the
/// update installs a newer version of such a component, the entry's `version` follows (the rest of
/// the file stays byte for byte, DISM reference: Microsoft-Windows-Reset-EdgeResetPlugin
/// 9278 -> 10068).
pub fn write_pbr_plugins(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
) -> Result<String> {
    const REL: &str = "Windows/System32/Pbr/ActionFiles/Plugins.xml";
    let Some(src) = lean11_wim::resolve_ci(out, REL).or_else(|| lean11_wim::resolve_ci(root, REL)) else {
        return Ok("no Plugins.xml".into());
    };
    let mut text = std::fs::read_to_string(&src)?;
    let (added, _) = component_changes(root, out)?;
    let id_re = regex::Regex::new(r#"<assemblyIdentity\s[^>]*>"#)?;
    let attr = |tag: &str, a: &str| -> Option<String> {
        regex::Regex::new(&format!(r#"\b{a}="([^"]*)""#)).ok()?.captures(tag).map(|c| c[1].to_string())
    };
    let mut n = 0;
    for c in &added {
        let key = format!("{c}.manifest");
        let Some(xml) = manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned()) else { continue };
        if !xml.contains("<pbr") || !xml.contains("<pluginInformation") {
            continue;
        }
        let Some(id) = id_re.find(&xml).map(|m| m.as_str().to_string()) else { continue };
        let (Some(name), Some(ver), Some(arch)) = (attr(&id, "name"), attr(&id, "version"), attr(&id, "processorArchitecture")) else { continue };
        // the entry of the same component family: same name and architecture
        let mut done = false;
        let entries: Vec<(usize, usize, String)> = id_re.find_iter(&text).map(|m| (m.start(), m.end(), m.as_str().to_string())).collect();
        for (s, e, tag) in entries.into_iter().rev() {
            if attr(&tag, "name").is_some_and(|x| x.eq_ignore_ascii_case(&name))
                && attr(&tag, "processorArchitecture").is_some_and(|x| x.eq_ignore_ascii_case(&arch))
                && let Some(old) = attr(&tag, "version")
                && old != ver
            {
                let new_tag = tag.replacen(&format!(r#"version="{old}""#), &format!(r#"version="{ver}""#), 1);
                text.replace_range(s..e, &new_tag);
                done = true;
            }
        }
        if done {
            n += 1;
        } else if !text.contains(&format!(r#"name="{name}""#)) {
            log::warn!("Plugins.xml: new push-button reset plugin component {name} is not added (rule unknown)");
        }
    }
    if n == 0 {
        return Ok("no plugin updated".into());
    }
    let dst = out.join(REL);
    std::fs::create_dir_all(dst.parent().unwrap())?;
    std::fs::write(&dst, text.as_bytes())?;
    Ok(format!("{n} plugin versions updated"))
}

/// The Secure Boot advanced installer (securebootai.dll, BasicInstaller::Install): a newly installed
/// native component with a `<SecureBoot>` element (CodeIntegrity-DriverRevocationList) runs it
/// after the settings; offline it does not apply any update and writes
/// `Control\SecureBoot\AvailableUpdates` = 0x402 (24H2: base 0x8002, firmwareupdate's new default
/// 0x8403, DISM 0x402; the later bases already hold 0x402).
pub fn write_secureboot_ai(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
) -> Result<String> {
    let (added, _) = component_changes(root, out)?;
    let mut hit = None;
    for c in &added {
        let l = c.to_ascii_lowercase();
        if l.starts_with("wow64_") || l.starts_with("x86_") {
            continue;
        }
        let key = format!("{c}.manifest");
        let Some(x) = manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned()) else { continue };
        if x.contains("<SecureBoot ") || x.contains("<SecureBoot>") {
            hit = Some(c.clone());
            break;
        }
    }
    let Some(c) = hit else { return Ok("not run".into()) };
    let mut sys = lean11_hive::Hive::open(&out.join("Windows/System32/config/SYSTEM"), true)?;
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    sys.set(&format!("{ccs}\\Control\\SecureBoot"), "AvailableUpdates", &lean11_hive::RegData::dword(0x402))?;
    sys.commit()?;
    Ok(format!("AvailableUpdates = 0x402 ({c})"))
}

/// The Internet Explorer optional component's advanced installers, when an update replaces it
/// (24H2 and 25H2 DISM: Microsoft-Windows-InternetExplorer-Optional amd64 26100.1 -> .8115, wow64
/// -> .8328). ConfigureIEOptionalComponents uninstalls the old version: it deletes
/// `Classes\{http,https,ftp}\DefaultIcon` ("associated with IE" or "not associated with anything
/// so assign it to IE", both deleted; 24H2: ftp\DefaultIcon = imageres.dll,-73 goes) and clears the
/// Active Setup value, which its install restores. The install date installer (native component
/// only) sets `Internet Explorer\Migration\IE Installed Date` (REG_BINARY FILETIME) to the current
/// UTC time minus one hour ("Install Date Actual time 02:45:07 ... set to adjusted time 01:45:07").
pub fn write_ie_optional(root: &std::path::Path, out: &std::path::Path) -> Result<String> {
    let (added, removed) = component_changes(root, out)?;
    let is_ie = |c: &String| {
        let l = c.to_ascii_lowercase();
        l.contains("_microsoft-windows-i..etexplorer-optional_") || l.contains("_microsoft-windows-internetexplorer-optional_")
    };
    if !added.iter().any(is_ie) || !removed.iter().any(is_ie) {
        return Ok("optional component unchanged".into());
    }
    let native = added.iter().any(|c| is_ie(c) && c.to_ascii_lowercase().starts_with("amd64_"));
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let mut n_icons = 0usize;
    for proto in ["http", "https", "ftp"] {
        if sw.delete_key(&format!("Classes\\{proto}\\DefaultIcon"))? {
            n_icons += 1;
        }
    }
    if native {
        let ft = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64 / 100).unwrap_or(0) + 116_444_736_000_000_000;
        let adjusted = ft.saturating_sub(3600 * 10_000_000);
        sw.set("Microsoft\\Internet Explorer\\Migration", "IE Installed Date", &lean11_hive::RegData { kind: 3, data: adjusted.to_le_bytes().to_vec() })?;
    }
    sw.commit()?;
    Ok(format!("{n_icons} protocol icons removed{}", if native { ", install date set" } else { "" }))
}

/// WMI MOF installer (offline): a newly installed native component whose MOF files changed
/// against the version it replaces (manifest file digest) appends all its `<mof>` entries to
/// `Wbem\CIMOM\Autorecover MOFs` (no dedupe against the list, in the MOF installer's install order
/// (wmi::order), before the closing empty string) for WMI to compile; `Autorecover MOFs timestamp` and `LastServiceReady` get the current time.
pub fn write_autorecover_mofs(
    root: &std::path::Path,
    out: &std::path::Path,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    old_xml: &(dyn Fn(&str) -> Option<String> + Sync),
    aiq: &AiQueueOrder,
) -> Result<String> {
    let (added, removed) = component_changes(root, out)?;
    let new_xml = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned())
    };
    let family = |c: &str| -> String {
        let l = c.to_ascii_lowercase();
        let parts: Vec<&str> = l.rsplitn(4, '_').collect();
        if parts.len() == 4 { format!("{}_{}", parts[3], parts[1]) } else { l }
    };
    let mut old_digests: std::collections::HashMap<String, std::collections::HashMap<String, String>> = std::collections::HashMap::new();
    for c in &removed {
        if let Some(x) = old_xml(c).or_else(|| new_xml(c)) {
            let (_, d) = crate::sxs_payload::manifest_mofs(&x)?;
            old_digests.entry(family(c)).or_default().extend(d);
        }
    }
    let _ = aiq;
    let mut queued: Vec<crate::wmi::order::QueuedMof> = Vec::new();
    for c in &added {
        let l = c.to_ascii_lowercase();
        if l.starts_with("wow64_") || l.starts_with("x86_") {
            continue;
        }
        let Some(x) = new_xml(c) else { continue };
        let (mofs, digests) = crate::sxs_payload::manifest_mofs(&x)?;
        if mofs.is_empty() {
            continue;
        }
        let old = old_digests.get(&family(c));
        // (a manifest without a digest value, the .NET update's (NDP 24H2: netfx4-servicemodel_mof_files
        // 4.0.15920.125 has empty DigestValues and SHA1 `hash` attributes): the file's own SHA-256, the
        // new one from the payload, the old one from the image; DISM queues no unchanged MOF:
        // 24H2's NDP session keeps 4.0.15912.0 installed next to the new version)
        let file_digest = |m: &str, new: bool| -> Option<String> {
            let rel = crate::sxs_payload::autorecover_mof_path(m);
            let p = if new { mof_source(root, out, &rel) } else { mof_source(root, root, &rel) }?;
            std::fs::read(p).ok().map(|b| base64(&<sha2::Sha256 as sha2::Digest>::digest(&b)))
        };
        let changed = mofs.iter().any(|m| {
            let f = m.rsplit('\\').next().unwrap_or(m).to_ascii_lowercase();
            let o = old.and_then(|o| o.get(&f)).cloned();
            // (no old digest, or the family's old version stays installed: the image's file)
            let o = if o.as_deref().is_none_or(str::is_empty) { file_digest(m, false) } else { o };
            let n = digests.get(&f).filter(|d| !d.is_empty()).cloned().or_else(|| file_digest(m, true));
            o != n
        });
        if changed {
            let component = queued.last().map_or(0, |q| q.component + 1);
            for m in mofs {
                let text = mof_source(root, out, &crate::sxs_payload::autorecover_mof_path(&m)).and_then(|p| std::fs::read(p).ok()).and_then(|b| crate::wmi::mof::read_mof(&b).ok());
                queued.push(crate::wmi::order::QueuedMof { raw: m, component, text });
            }
        }
    }
    // (the MOF installer's order: mofd's DetermineInstallOrder, wmi::order)
    let add: Vec<String> = crate::wmi::order::install_order(&queued).into_iter().map(|i| crate::sxs_payload::autorecover_mof_path(&queued[i].raw)).collect();
    log::info!("MOF queue: {}", add.join(" | "));
    if add.is_empty() {
        return Ok("no MOFs to compile".into());
    }
    // (WinPE images: the MOFs are only queued, DISM's WinRE repository stays untouched)
    let repo_report = if is_winpe(root) { "repository untouched (WinPE)".to_string() } else { compile_mofs_offline(root, out, &add, ssu_manifests)? };
    const CIMOM: &str = "Microsoft\\Wbem\\CIMOM";
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let mut units: Vec<u16> = sw
        .get(CIMOM, "Autorecover MOFs")?
        .map(|d| d.data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect())
        .unwrap_or_else(|| vec![0]);
    // the list ends with the closing empty string: insert before it
    let at = if units.last() == Some(&0) { units.len() - 1 } else { units.len() };
    let ins: Vec<u16> = add.iter().flat_map(|m| m.encode_utf16().chain(std::iter::once(0))).collect();
    units.splice(at..at, ins);
    if units.last() != Some(&0) {
        units.push(0);
    }
    sw.set(CIMOM, "Autorecover MOFs", &lean11_hive::RegData { kind: 7, data: units.iter().flat_map(|u| u.to_le_bytes()).collect() })?;
    let ft = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64 / 100).unwrap_or(0) + 116_444_736_000_000_000;
    sw.set(CIMOM, "LastServiceReady", &lean11_hive::RegData::sz(&ft.to_string()))?;
    sw.set(CIMOM, "Autorecover MOFs timestamp", &lean11_hive::RegData::sz(&ft.to_string()))?;
    sw.commit()?;
    Ok(format!("{} MOFs queued for compilation; {repo_report}", add.len()))
}

/// The NetBIOS name of the build host as WMI decorates objects with it (`GetComputerName`: upper
/// case, at most 15 characters); "LEAN11" when it cannot be determined.
pub fn build_host_name() -> String {
    let raw = std::env::var("COMPUTERNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/proc/sys/kernel/hostname").ok())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .or_else(|| std::process::Command::new("hostname").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()))
        .unwrap_or_default();
    let n: String = raw.trim().split('.').next().unwrap_or("").to_ascii_uppercase().chars().take(15).collect();
    if n.is_empty() { "LEAN11".into() } else { n }
}

/// Compile the MOFs the WMI MOF installer queued into the offline CIM repository, as the servicing
/// stack does during the offline install (mofinstall.dll -> its own WMI stack, offline
/// IWinmgmtMofCompiler, a repository flush per MOF): `wmi::install`. The servicing stack's WMI
/// identifies itself in `__CIMOMIdentification` (root, root\DEFAULT) with its version; record ids are
/// random like repdrvfs' (`rand_s() + GetTickCount()`); method parameter objects carry the build
/// host's name. Writes `Windows\System32\wbem\Repository` of `out`.
/// The file of a MOF as `Autorecover MOFs` names it (`%windir%\...`, the Defender MOFs under
/// `%ProgramFiles%`), in the updated image or else the base image.
fn mof_source(root: &std::path::Path, out: &std::path::Path, p: &str) -> Option<std::path::PathBuf> {
    let l = p.to_ascii_lowercase();
    let (var, rest) = l.strip_prefix('%')?.split_once("%\\")?;
    let base = match var {
        "windir" | "systemroot" => "Windows/",
        "programfiles" | "programw6432" => "Program Files/",
        "programfiles(x86)" => "Program Files (x86)/",
        "commonprogramfiles" | "commonprogramw6432" => "Program Files/Common Files/",
        "commonprogramfiles(x86)" => "Program Files (x86)/Common Files/",
        "programdata" | "allusersprofile" => "ProgramData/",
        "systemdrive" => "",
        _ => return None,
    };
    let r = format!("{base}{}", rest.replace('\\', "/"));
    lean11_wim::resolve_ci(out, &r).or_else(|| lean11_wim::resolve_ci(root, &r))
}

pub fn compile_mofs_offline(
    root: &std::path::Path,
    out: &std::path::Path,
    mofs: &[String],
    ssu_manifests: &std::collections::HashMap<String, String>,
) -> Result<String> {
    use crate::wmi::{install, mof, object, repo};
    let mut texts: Vec<(String, String)> = Vec::new();
    for m in mofs {
        let path = mof_source(root, out, m).ok_or_else(|| anyhow::anyhow!("MOF {m} not found in the image"))?;
        texts.push((m.clone(), mof::read_mof(&std::fs::read(&path)?)?));
    }
    let repo_in = lean11_wim::resolve_ci(root, "Windows/System32/wbem/Repository").ok_or_else(|| anyhow::anyhow!("image has no WMI repository"))?;
    let mut repository = repo::Repository::open(&repo_in)?;
    let ctx = object::Repo::new(repository.objects()?);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64 / 100).unwrap_or(0) + 116_444_736_000_000_000;
    let mut opts = install::InstallOptions::new(&build_host_name(), now);
    // the servicing stack's WMI version (its servicing stack component)
    opts.cimom_version = ssu_manifests
        .keys()
        .filter_map(|k| k.strip_suffix(".manifest"))
        .find(|k| k.starts_with("amd64_microsoft-windows-servicingstack_") || k.starts_with("arm64_microsoft-windows-servicingstack_"))
        .and_then(|k| k.split('_').nth(3))
        .map(str::to_string);
    // WMI core start commits 3 transactions before the first file (DISM reference; source not
    // identified yet, see wmi::install)
    opts.unattributed_commits = vec![3];
    let seed = std::collections::hash_map::RandomState::new();
    let mut n = 0u64;
    let mut next_rid = |_: &str| -> u32 {
        use std::hash::BuildHasher;
        loop {
            n += 1;
            let r = seed.hash_one(n) as u32;
            if r != 0 {
                return r;
            }
        }
    };
    let rep = install::install_mofs(&mut repository, &ctx, &texts, &opts, &mut next_rid)?;
    repository.shutdown();
    repository.check()?;
    let dst = out.join("Windows/System32/wbem/Repository");
    std::fs::create_dir_all(&dst)?;
    repository.save(&dst)?;
    let puts: usize = rep.units.iter().map(|u| u.ops.len()).sum();
    Ok(format!("repository: {} MOFs compiled, {puts} objects written, version {}", rep.units.len(), repository.version()))
}

/// SYSTEM `DriverDatabase` for driver store packages the update replaces: the new store folder takes
/// over the previous version's `DriverPackages\<store name>` tree, with `Version` (ff ff 09 00, 4
/// zero bytes, ClassGuid, DriverVer date as FILETIME, DriverVer version, 8 zero bytes) and `FileSize`
/// (all files of the package) from the new INF; `DriverInfFiles\<inf>` default list and `Active` name
/// the new folder. (Reference: 86 of 89 packages match exactly; INF changes beyond DriverVer are not
/// applied yet.)
/// WinPE images keep the previous driver package next to the renewed one (RTM folder, its
/// component stays): new store folder -> the INF's active package in the base image, for new
/// folders without a removed predecessor.
fn kept_driver_predecessors(root: &std::path::Path, repo: &std::path::Path, gone: &[String]) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    if !is_winpe(root) {
        return out;
    }
    let inf_of = |store: &str| -> String { store.rsplitn(3, '_').nth(2).unwrap_or(store).to_ascii_lowercase() };
    let Some(base_repo) = lean11_wim::resolve_ci(root, "Windows/System32/DriverStore/FileRepository") else { return out };
    let Some(sys) = lean11_wim::resolve_ci(root, "Windows/System32/config/SYSTEM").and_then(|p| lean11_hive::Hive::open(&p, false).ok()) else { return out };
    for e in std::fs::read_dir(repo).into_iter().flatten().flatten() {
        let new = e.file_name().to_string_lossy().into_owned();
        if lean11_wim::resolve_ci(&base_repo, &new).is_some() || gone.iter().any(|g| inf_of(g) == inf_of(&new)) {
            continue;
        }
        let active = sys
            .get(&format!("DriverDatabase\\DriverInfFiles\\{}", inf_of(&new)), "Active")
            .ok()
            .flatten()
            .and_then(|d| d.as_string())
            .map(|a| a.trim_end_matches('\0').to_string());
        // (same architecture; the folder as the image spells it)
        let arch = |d: &str| d.to_ascii_lowercase().rsplit('_').nth(1).map(str::to_string);
        if let Some(old) = active
            .filter(|a| !a.is_empty() && arch(a) == arch(&new))
            .and_then(|a| lean11_wim::resolve_ci(&base_repo, &a))
            .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()))
        {
            out.insert(new, old);
        }
    }
    out
}

pub fn write_driver_database(root: &std::path::Path, out: &std::path::Path, names: &std::collections::HashMap<String, (Option<String>, String)>) -> Result<String> {
    use lean11_hive::RegData;
    const DP: &str = "DriverDatabase\\DriverPackages";
    let repo = out.join("Windows/System32/DriverStore/FileRepository");
    let deleted = std::fs::read_to_string(out.join("DELETED.txt")).unwrap_or_default();
    let gone: Vec<String> = deleted
        .lines()
        .filter_map(|l| {
            let r = l.strip_prefix("Windows/System32/DriverStore/FileRepository/")?;
            (!r.contains('/')).then(|| r.to_string())
        })
        .collect();
    let inf_of = |store: &str| -> String { store.rsplitn(3, '_').nth(2).unwrap_or(store).to_ascii_lowercase() };
    let kept = kept_driver_predecessors(root, &repo, &gone);
    // the driver database lives in SYSTEM and in the DRIVERS hive (different package sets, both
    // maintained by DISM); DRIVERS is not written by anything else, so it is copied here
    let drivers_dst = out.join("Windows/System32/config/DRIVERS");
    if !drivers_dst.exists()
        && let Some(src) = lean11_wim::resolve_ci(root, "Windows/System32/config/DRIVERS")
    {
        std::fs::copy(&src, &drivers_dst)?;
    }
    // recursive copy of a key tree
    fn copy_tree(h: &mut lean11_hive::Hive, from: &str, to: &str) -> Result<()> {
        let Some(node) = h.key(from)? else { return Ok(()) };
        let vals = h.values(node);
        let kids: Vec<String> = h.children(node).into_iter().map(|(k, _)| k).collect();
        h.create_key(to)?;
        for (n, d) in vals {
            h.set(to, &n, &d)?;
        }
        for k in kids {
            copy_tree(h, &format!("{from}\\{k}"), &format!("{to}\\{k}"))?;
        }
        Ok(())
    }
    let (mut n_moved, mut n_inf, mut n_ren, mut n_reg) = (0usize, 0usize, 0usize, 0usize);
    let new_dirs: Vec<String> = std::fs::read_dir(&repo).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    // every registry string that names a replaced store folder names the new one (DISM leaves no
    // old name behind in SOFTWARE, SYSTEM or DRIVERS)
    let mut renames: Vec<(String, String)> = Vec::new();
    for g in &gone {
        if let Some(n) = new_dirs.iter().find(|n| inf_of(n) == inf_of(g)) {
            renames.push((g.to_ascii_lowercase(), n.clone()));
        }
    }
    // publish: the active (native) package's INF replaces Windows\INF\<inf> under its existing
    // spelling (DISM "Published '<pkg>\\x.inf' to 'X.inf'"); non-native packages stay unpublished
    let image_arch = {
        let sys = lean11_hive::Hive::open(&out.join("Windows/System32/config/SYSTEM"), false)?;
        match sys.get("DriverDatabase", "Architecture")?.and_then(|d| d.as_dword()) {
            Some(0) => "x86",
            Some(12) => "arm64",
            _ => "amd64",
        }
    };
    let native = |d: &str| d.to_ascii_lowercase().contains(&format!(".inf_{image_arch}_"));
    let inf_dir = lean11_wim::resolve_ci(root, "Windows/INF");
    let mut n_pub = 0usize;
    // (a new driver family, no store folder of that INF in the image, is published under the
    // folder's INF name: DISM 24H2 22 of 22, acpiaudiocompositor.inf, usbmidi2.inf)
    let base_dirs: Vec<String> = lean11_wim::resolve_ci(root, "Windows/System32/DriverStore/FileRepository")
        .and_then(|d| std::fs::read_dir(d).ok())
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let is_new_family = |d: &str| !base_dirs.iter().any(|b| inf_of(b) == inf_of(d));
    // a new family's INF is named in its store folder as the component identity spells it
    // (DISM 24H2: acpiaudiocompositor.inf although WinSxS has AcpiAudioCompositor.inf; MptfCore.inf)
    for new in new_dirs.iter().filter(|d| native(d) && is_new_family(d)) {
        let Some((_, want)) = names.get(&inf_of(new)) else { continue };
        for e in std::fs::read_dir(repo.join(new)).into_iter().flatten().flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.eq_ignore_ascii_case(want) && n != *want {
                std::fs::rename(e.path(), repo.join(new).join(want))?;
            }
        }
    }
    for new in new_dirs.iter().filter(|d| native(d) && (gone.iter().any(|g| inf_of(g) == inf_of(d)) || kept.contains_key(*d) || is_new_family(d))) {
        let inf = inf_of(new);
        let src = std::fs::read_dir(repo.join(new)).into_iter().flatten().flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(&inf)).map(|e| e.path());
        let published = inf_dir
            .as_ref()
            .and_then(|d| std::fs::read_dir(d).ok())
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .find(|n| n.eq_ignore_ascii_case(&inf))
            .or_else(|| is_new_family(new).then(|| src.as_ref().and_then(|s| s.file_name()).map(|n| n.to_string_lossy().into_owned())).flatten());
        if let (Some(src), Some(name)) = (src, published) {
            let dst = out.join("Windows/INF").join(&name);
            std::fs::create_dir_all(dst.parent().unwrap())?;
            std::fs::copy(&src, &dst)?;
            add_link(out, &dst, &src)?;
            n_pub += 1;
        }
    }
    // a driver family that goes for good (its store folder removed, no new one) loses its published
    // INF (DISM 24H2: wini3c.inf, replaced by wini3ctarget.inf)
    {
        let mut extra = String::new();
        for g in gone.iter().filter(|g| native(g) && !new_dirs.iter().any(|n| inf_of(n) == inf_of(g)) && !kept.values().any(|k| k == *g)) {
            let inf = inf_of(g);
            if let Some(name) = inf_dir
                .as_ref()
                .and_then(|d| std::fs::read_dir(d).ok())
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .find(|n| n.eq_ignore_ascii_case(&inf))
            {
                extra.push_str(&format!("Windows/INF/{name}\n"));
            }
        }
        if !extra.is_empty() {
            append_deleted(out, &extra)?;
        }
    }
    // staging copies every [SourceDisksFiles] file of a package into its store folder, also those
    // the component projects elsewhere only (BthA2dp.sys: $(runtime.drivers))
    let n_staged = stage_driver_files(out, &repo, &new_dirs, image_arch)?;
    // the renewed folder names its .inf like the previous package's folder (DISM keeps
    // microsoft_bluetooth_avrcptransport.inf although the manifest says Microsoft_Bluetooth_...)
    if let Some(base_repo) = lean11_wim::resolve_ci(root, "Windows/System32/DriverStore/FileRepository") {
        for d in &new_dirs {
            let Some(old) = gone.iter().find(|g| inf_of(g) == inf_of(d)).or(kept.get(d)) else { continue };
            let Some(old_inf) = std::fs::read_dir(base_repo.join(old)).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).find(|n| n.eq_ignore_ascii_case(&inf_of(d))) else { continue };
            for e in std::fs::read_dir(repo.join(d)).into_iter().flatten().flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.eq_ignore_ascii_case(&old_inf) && n != old_inf {
                    std::fs::rename(e.path(), repo.join(d).join(&old_inf))?;
                }
            }
        }
    }
    for hive_name in ["SYSTEM", "DRIVERS"] {
    let hive_path = out.join("Windows/System32/config").join(hive_name);
    if !hive_path.exists() {
        continue;
    }
    let mut sys = lean11_hive::Hive::open(&hive_path, true)?;
    for new in &new_dirs {
        let inf = inf_of(new);
        let keep = kept.get(new).filter(|k| sys.key(&format!("{DP}\\{k}")).ok().flatten().is_some());
        let Some(old) = gone.iter().find(|g| inf_of(g) == inf && sys.key(&format!("{DP}\\{g}")).ok().flatten().is_some()).or(keep) else { continue };
        let (from, to) = (format!("{DP}\\{old}"), format!("{DP}\\{new}"));
        // bytes 40..48 of the version blob (package flags, e.g. 0x80 msports, 0x4000 usbcir and
        // tsgenericusbdriver) are not derived from the INF here: DISM carried them over from the
        // previous package in 89 of 89 renewed packages
        let old_tail: Option<Vec<u8>> = sys.get(&from, "Version")?.filter(|d| d.data.len() == 48).map(|d| d.data[40..].to_vec());
        copy_tree(&mut sys, &from, &to)?;
        // an absolute path into the old store folder (hdaudio's HdAudModel property 0007, the only
        // one: "<build mount>\Windows\System32\DriverStore\FileRepository\hdaudio.inf_..\HDAudio.sys,-203")
        // is written anew for the new folder; DISM puts its mount directory in front (C:\ref24\mnt),
        // lean11 the system drive the installed image resolves it on
        if hive_name == "DRIVERS"
            && let Some(root_node) = sys.key(&to)?
        {
            let needle = format!("\\windows\\system32\\driverstore\\filerepository\\{}\\", old.to_ascii_lowercase());
            let mut stack = vec![(to.clone(), root_node)];
            while let Some((path, node)) = stack.pop() {
                for (name, d) in sys.values(node) {
                    if d.data.len() < 4 || d.data.len() % 2 != 0 {
                        continue;
                    }
                    let text = String::from_utf16_lossy(&d.data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>());
                    let lower = text.to_ascii_lowercase();
                    if let Some(i) = lower.find(&needle)
                        && text.is_char_boundary(i)
                    {
                        let rest = &text[i + needle.len()..];
                        let fixed = format!("C:\\Windows\\System32\\DriverStore\\FileRepository\\{new}\\{rest}");
                        let data: Vec<u8> = fixed.encode_utf16().flat_map(u16::to_le_bytes).collect();
                        sys.set(&path, &name, &RegData { kind: d.kind, data })?;
                    }
                }
                for (k, c) in sys.children(node) {
                    stack.push((format!("{path}\\{k}"), c));
                }
            }
        }
        if keep.is_some() {
            // (the kept package is reconfigured on the next start)
            sys.set(&from, "NeedsReconfig", &RegData { kind: 4, data: 1u32.to_le_bytes().to_vec() })?;
        } else {
            sys.delete_key(&from)?;
        }
        // Version and FileSize from the new package
        let dir = repo.join(new);
        let mut total = 0u64;
        let mut stack = vec![dir.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    total += e.metadata().map(|m| m.len()).unwrap_or(0);
                }
            }
        }
        sys.set(&to, "FileSize", &RegData { kind: 11, data: total.to_le_bytes().to_vec() })?;
        let inf_file = std::fs::read_dir(&dir).into_iter().flatten().flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(&inf)).map(|e| e.path());
        if let Some(text) = inf_file.and_then(|p| std::fs::read(p).ok()).map(|raw| {
            if raw.starts_with(&[0xff, 0xfe]) {
                String::from_utf16_lossy(&raw[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
            } else {
                raw.iter().map(|&b| b as char).collect()
            }
        }) && let Some(blob) = inf_version_blob(&text, {
            let l = new.to_ascii_lowercase();
            if l.contains(".inf_x86_") { 0 } else if l.contains(".inf_arm64_") { 12 } else { 9 }
        })
        {
            let mut blob = blob;
            let parsed = crate::inf::Inf::parse(&text);
            // (flag 0x8000 of the tail together with status flag 0x4 is dropped when the new INF
            // adds PnpLockdown=1: DISM 24H2/25H2 mdmags64 and mdmmot64 0x16 -> 0x12, tail 0;
            // mdmnokia without PnpLockdown keeps both, ks/kscaptur with tail 0 keep 0x4, circlass
            // whose old INF already had PnpLockdown=1 keeps 0x16 and the tail)
            let has_lockdown = |p: &crate::inf::Inf| p.directive_values("Version", "PnpLockdown").iter().any(|v| v.trim() == "1");
            let old_lockdown = lean11_wim::resolve_ci(root, "Windows/System32/DriverStore/FileRepository")
                .and_then(|r| std::fs::read_dir(r.join(old)).ok())
                .and_then(|rd| rd.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(&inf)))
                .and_then(|e| std::fs::read(e.path()).ok())
                .map(|b| has_lockdown(&crate::inf::Inf::from_bytes(&b)));
            if old_lockdown.is_none() && has_lockdown(&parsed) {
                log::warn!("driver package {old}: previous {inf} not readable, package flags kept");
            }
            let lockdown = has_lockdown(&parsed) && old_lockdown == Some(false);
            if let Some(t) = &old_tail
                && blob.len() == 48
            {
                blob[40..].copy_from_slice(t);
                if lockdown && blob[41] & 0x80 != 0 {
                    blob[41] &= !0x80;
                    if let Some(sf) = sys.get(&to, "StatusFlags")?.and_then(|d| d.as_dword()) {
                        sys.set(&to, "StatusFlags", &RegData::dword(sf & !0x4))?;
                    }
                }
            }
            sys.set(&to, "Version", &RegData { kind: 3, data: blob })?;
            // a package with a UMDF service gets status flag 0x1000 (DISM 24H2 xinputhid 26100.9974:
            // 0x112 -> 0x1112, as every renewed UMDF package: ehstorpwddrv, hidbthle, hidcfu, ...)
            // (directly or through a .Wdf section's Needs into an included INF: xinputhid
            // Include=hidbthle.inf, Needs=HidBthLE.NT.Wdf)
            let has_umdf = |p: &crate::inf::Inf, sec: Option<&str>| -> bool {
                p.sections
                    .iter()
                    .filter(|(n, _)| sec.is_none_or(|x| n.eq_ignore_ascii_case(x)))
                    .any(|(_, lines)| lines.iter().any(|l| l.key.as_deref().is_some_and(|k| k.eq_ignore_ascii_case("UmdfService"))))
            };
            let umdf = has_umdf(&parsed, None) || {
                let includes: Vec<crate::inf::Inf> = parsed
                    .sections
                    .iter()
                    .flat_map(|(n, _)| parsed.directive_values(n, "Include"))
                    .filter_map(|i| {
                        let find = |d: &std::path::Path| std::fs::read_dir(d).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(i.trim())).map(|e| e.path());
                        find(&out.join("Windows/INF")).or_else(|| inf_dir.as_deref().and_then(find)).and_then(|p| std::fs::read(p).ok()).map(|b| crate::inf::Inf::from_bytes(&b))
                    })
                    .collect();
                parsed
                    .sections
                    .iter()
                    .filter(|(n, _)| n.to_ascii_lowercase().ends_with(".wdf"))
                    .flat_map(|(n, _)| parsed.directive_values(n, "Needs"))
                    .any(|need| includes.iter().any(|y| has_umdf(y, Some(need.trim()))))
            };
            if umdf && let Some(sf) = sys.get(&to, "StatusFlags")?.and_then(|d| d.as_dword()) {
                sys.set(&to, "StatusFlags", &RegData::dword(sf | 0x1000))?;
            }
        }
        // DRIVERS keeps the predecessor's tree, patched by what the INF change itself changes:
        // the generator's tree of the old INF (with the old included INFs) against that of the
        // new one, inside the configurations the copied tree has (DISM 24H2 wdma_usb 26100.9974
        // drops USBAudio\Driver\PowerSettings with the INF's PowerSettings AddReg)
        if hive_name == "DRIVERS"
            && let Some(base_repo) = lean11_wim::resolve_ci(root, "Windows/System32/DriverStore/FileRepository")
        {
            let read_inf = |d: &std::path::Path| -> Option<crate::inf::Inf> {
                std::fs::read_dir(d).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(&inf)).and_then(|e| std::fs::read(e.path()).ok()).map(|b| crate::inf::Inf::from_bytes(&b))
            };
            if let (Some(old_p), Some(new_p)) = (read_inf(&base_repo.join(old)), read_inf(&dir)) {
                let find = |d: &std::path::Path, n: &str| std::fs::read_dir(d).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(n)).map(|e| e.path());
                let out_inf = out.join("Windows/INF");
                // (an included INF the old side loads but the new side does not would make the
                // new tree look smaller: then nothing is deleted)
                let (old_got, new_missed) = (std::cell::RefCell::new(Vec::<String>::new()), std::cell::RefCell::new(Vec::<String>::new()));
                let load_old = |n: &str| -> Option<std::rc::Rc<crate::inf::Inf>> {
                    let r = inf_dir.as_deref().and_then(|d| find(d, n)).and_then(|p| std::fs::read(p).ok()).map(|b| std::rc::Rc::new(crate::inf::Inf::from_bytes(&b)));
                    if r.is_some() {
                        old_got.borrow_mut().push(n.to_ascii_lowercase());
                    }
                    r
                };
                let load_new = |n: &str| -> Option<std::rc::Rc<crate::inf::Inf>> {
                    let r = find(&out_inf, n).or_else(|| inf_dir.as_deref().and_then(|d| find(d, n))).and_then(|p| std::fs::read(p).ok()).map(|b| std::rc::Rc::new(crate::inf::Inf::from_bytes(&b)));
                    if r.is_none() {
                        new_missed.borrow_mut().push(n.to_ascii_lowercase());
                    }
                    r
                };
                let legacy = old_tail.as_ref().is_some_and(|t| t.iter().any(|b| *b != 0));
                let t_old = crate::drvdb::Gen { inf_name: inf.clone(), inf: &old_p, load: &load_old, arch: image_arch, legacy }.tree();
                let t_new = crate::drvdb::Gen { inf_name: inf.clone(), inf: &new_p, load: &load_new, arch: image_arch, legacy }.tree();
                let incomplete: Vec<String> = new_missed.borrow().iter().filter(|n| old_got.borrow().contains(n)).cloned().collect();
                if !incomplete.is_empty() {
                    log::warn!("driver package {new}: included {incomplete:?} not found for the new INF, nothing deleted from its tree");
                }
                let cfg_of = |p: &str| -> Option<String> {
                    let mut it = p.split('\\');
                    (it.next()?.eq_ignore_ascii_case("Configurations")).then_some(())?;
                    it.next().map(str::to_string)
                };
                let in_scope = |sys: &lean11_hive::Hive, p: &str| -> Result<bool> {
                    Ok(match cfg_of(p) {
                        Some(c) => sys.key(&format!("{to}\\Configurations\\{c}"))?.is_some(),
                        None => false,
                    })
                };
                for k in t_old.keys.iter().filter(|_| incomplete.is_empty()) {
                    if !in_scope(&sys, &k.path)? {
                        continue;
                    }
                    let path = format!("{to}\\{}", k.path);
                    match t_new.keys.iter().find(|n| n.path.eq_ignore_ascii_case(&k.path)) {
                        None => {
                            if let Some(node) = sys.key(&path)? {
                                delete_subtree(&mut sys, node)?;
                            }
                        }
                        Some(n) => {
                            for (v, _) in &k.values {
                                if !n.values.iter().any(|(w, _)| w.eq_ignore_ascii_case(v)) {
                                    sys.delete_value(&path, v)?;
                                }
                            }
                        }
                    }
                }
                for n in &t_new.keys {
                    if !in_scope(&sys, &n.path)? {
                        continue;
                    }
                    let o = t_old.keys.iter().find(|k| k.path.eq_ignore_ascii_case(&n.path));
                    let path = format!("{to}\\{}", n.path);
                    if o.is_none() {
                        sys.create_key(&path)?;
                    }
                    for (v, d) in &n.values {
                        if o.is_none_or(|o| !o.values.iter().any(|(w, e)| w.eq_ignore_ascii_case(v) && e == d)) {
                            sys.set(&path, v, d)?;
                        }
                    }
                }
            }
        }
        // the INF's store list and active package
        let ip = format!("DriverDatabase\\DriverInfFiles\\{inf}");
        if let Some(node) = sys.key(&ip)? {
            if let Some(d) = sys.value(node, "")?
                && let Some(list) = d.as_multi()
            {
                // (a kept predecessor stays listed after the new package)
                let list: Vec<String> = if keep.is_some() {
                    std::iter::once(new.clone()).chain(list.into_iter().filter(|x| !x.eq_ignore_ascii_case(new))).collect()
                } else {
                    list.into_iter().map(|x| if x.eq_ignore_ascii_case(old) { new.clone() } else { x }).collect()
                };
                let mut data: Vec<u8> = Vec::new();
                for x in &list {
                    data.extend(x.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
                }
                data.extend([0, 0]);
                sys.set(&ip, "", &RegData { kind: 7, data })?;
            }
            if sys.value(node, "Active")?.and_then(|d| d.as_string()).is_some_and(|a| a.trim_end_matches('\0').eq_ignore_ascii_case(old)) {
                sys.set(&ip, "Active", &RegData::sz(new))?;
            }
            n_inf += 1;
        }
        // Register Driver Package: configurations, descriptors, strings and the device id index
        // from the new INF (SYSTEM packages that carry configurations; DRIVERS keeps a subset
        // whose selection is not known, so its copied tree stays)
        if hive_name == "SYSTEM"
            && sys.key(&format!("{to}\\Configurations"))?.is_some()
            && let Some((inf_file, raw)) = std::fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(&inf))
                .and_then(|e| Some((e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).ok()?)))
        {
            let inf_p = crate::inf::Inf::from_bytes(&raw);
            let out_inf = out.join("Windows/INF");
            let load = |n: &str| -> Option<std::rc::Rc<crate::inf::Inf>> {
                let find = |d: &std::path::Path| std::fs::read_dir(d).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(n)).map(|e| e.path());
                find(&out_inf).or_else(|| inf_dir.as_deref().and_then(find)).and_then(|p| std::fs::read(p).ok()).map(|b| std::rc::Rc::new(crate::inf::Inf::from_bytes(&b)))
            };
            let legacy = old_tail.as_ref().is_some_and(|t| t.iter().any(|b| *b != 0));
            let generator = crate::drvdb::Gen { inf_name: inf.clone(), inf: &inf_p, load: &load, arch: image_arch, legacy };
            n_reg += apply_drvdb(&mut sys, &to, &inf, &inf_file, &generator.tree(), &generator.index())?;
        }
        // the driver file index follows the new package (DISM "Deindexed / Indexed n driver
        // files"): 25H2 mptfcore 26100.9818 no longer has Windows.System.Power.Thermal.dll
        if hive_name == "DRIVERS"
            && let Some(inf_file) = std::fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .find(|n| n.eq_ignore_ascii_case(&inf))
        {
            // (every file of the package tree by name, also below Amd64\ of printer packages;
            // not the INF and not its catalog: ntprint.cat is never indexed)
            let mut files: Vec<String> = Vec::new();
            let mut stack = vec![dir.clone()];
            while let Some(d) = stack.pop() {
                for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else {
                        let n = e.file_name().to_string_lossy().into_owned();
                        if !n.eq_ignore_ascii_case(&inf) && !n.to_ascii_lowercase().ends_with(".cat") {
                            files.push(n);
                        }
                    }
                }
            }
            files.sort();
            if let Some(df) = sys.key("DriverDatabase\\DriverFiles")? {
                for (f, fnode) in sys.children(df) {
                    if !files.iter().any(|x| x.eq_ignore_ascii_case(&f))
                        && sys.value(fnode, "")?.and_then(|d| d.as_string()).is_some_and(|v| v.trim_end_matches('\0').eq_ignore_ascii_case(&inf_file))
                    {
                        delete_subtree(&mut sys, fnode)?;
                    }
                }
            }
            for f in &files {
                let k = format!("DriverDatabase\\DriverFiles\\{f}");
                if sys.key(&k)?.is_none() {
                    sys.set(&k, "", &RegData::sz(&inf_file))?;
                }
            }
        }
        if hive_name == "DRIVERS"
            && let Some((inf_file, raw)) = std::fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(&inf))
                .and_then(|e| Some((e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).ok()?)))
        {
            // the device id index follows the new INF (DISM "Deindexed / Indexed n device IDs"):
            // ids it adds get their entry, the others stay as they are (24H2 prnms012.inf
            // 1284_CID_MS_IPP_PREF, tape.inf SCSI\SequentialIBM_____ULT3580-HHA_____); dropped ids
            // are not removed here (the generator may not see every model of an INF with Needs)
            let inf_p = crate::inf::Inf::from_bytes(&raw);
            let load = |_: &str| -> Option<std::rc::Rc<crate::inf::Inf>> { None };
            let legacy = old_tail.as_ref().is_some_and(|t| t.iter().any(|b| *b != 0));
            let generator = crate::drvdb::Gen { inf_name: inf.clone(), inf: &inf_p, load: &load, arch: image_arch, legacy };
            let ix = generator.index();
            if !ix.device_ids.is_empty() {
                let want: std::collections::HashMap<String, Vec<u8>> = ix.device_ids.iter().map(|(i, d)| (i.to_ascii_lowercase(), d.clone())).collect();
                let mut have: std::collections::HashSet<String> = Default::default();
                if let Some(root) = sys.key("DriverDatabase\\DeviceIds")? {
                    let mut stack: Vec<(String, lean11_hive::NodeH)> = vec![(String::new(), root)];
                    while let Some((path, n)) = stack.pop() {
                        if !path.is_empty() && want.contains_key(&path.to_ascii_lowercase()) && sys.value(n, &inf_file)?.is_some() {
                            have.insert(path.to_ascii_lowercase());
                        }
                        for (k, c) in sys.children(n) {
                            stack.push((if path.is_empty() { k } else { format!("{path}\\{k}") }, c));
                        }
                    }
                }
                // (an id the image indexes already takes the new rank: usbcciddriver 26100.9974
                // USB\Class_0B 02,ff,03 -> 02,ff,04)
                for (id, data) in &ix.device_ids {
                    let path = format!("DriverDatabase\\DeviceIds\\{id}");
                    let want_d = RegData { kind: if data.is_empty() { 0 } else { 3 }, data: data.clone() };
                    if !have.contains(&id.to_ascii_lowercase()) || sys.get(&path, &inf_file)?.as_ref() != Some(&want_d) {
                        sys.set(&path, &inf_file, &want_d)?;
                        n_reg += 1;
                    }
                }
            }
        }
        n_moved += 1;
    }
    n_ren += rename_in_strings(&mut sys, &renames)?;
    // the driver database records when drivers were last serviced (FILETIME)
    // a package that is not renewed but includes a renewed INF (IncludedInfs of a configuration)
    // gets the generator's service keys and values merged into that configuration's Services:
    // DISM 24H2/25H2 microsoft_bluetooth_a2dp_src (Include=microsoft_bluetooth_a2dp.inf, whose new
    // BthA2dp service section adds Parameters ForceLogsInMiniDump and WppRecorder_UseTimeStamp);
    // nothing is removed (the KS registrations below Services\swenum stay, the generator does
    // not build them)
    if hive_name == "DRIVERS"
        && let Some(dp) = sys.key(DP)?
    {
        let renewed: Vec<String> = new_dirs.iter().map(|d| inf_of(d)).collect();
        for (pkg, _) in sys.children(dp) {
            if new_dirs.iter().any(|d| d.eq_ignore_ascii_case(&pkg)) {
                continue;
            }
            let cfg_root = format!("{DP}\\{pkg}\\Configurations");
            let Some(cr) = sys.key(&cfg_root)? else { continue };
            let mut hit: Vec<String> = Vec::new();
            for (cfg, cn) in sys.children(cr) {
                let inc = sys.value(cn, "IncludedInfs")?.and_then(|d| d.as_multi()).unwrap_or_default();
                if inc.iter().any(|i| renewed.iter().any(|r| r.eq_ignore_ascii_case(i.trim()))) {
                    hit.push(cfg);
                }
            }
            if hit.is_empty() {
                continue;
            }
            let inf = inf_of(&pkg);
            // (a package that is not renewed has its folder only in the base image's store)
            let base_store = lean11_wim::resolve_ci(root, "Windows/System32/DriverStore/FileRepository");
            let Some(raw) = [Some(repo.join(&pkg)), base_store.and_then(|b| lean11_wim::resolve_ci(&b, &pkg))]
                .into_iter()
                .flatten()
                .flat_map(|d| std::fs::read_dir(d).into_iter().flatten().flatten())
                .find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(&inf))
                .and_then(|e| std::fs::read(e.path()).ok())
            else {
                log::warn!("driver package {pkg}: no {inf} in the store, its services stay");
                continue;
            };
            let inf_p = crate::inf::Inf::from_bytes(&raw);
            let out_inf = out.join("Windows/INF");
            let missed = std::cell::RefCell::new(Vec::<String>::new());
            let load = |n: &str| -> Option<std::rc::Rc<crate::inf::Inf>> {
                let find = |d: &std::path::Path| std::fs::read_dir(d).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(n)).map(|e| e.path());
                let r = find(&out_inf).or_else(|| inf_dir.as_deref().and_then(find)).and_then(|p| std::fs::read(p).ok()).map(|b| std::rc::Rc::new(crate::inf::Inf::from_bytes(&b)));
                if r.is_none() {
                    missed.borrow_mut().push(n.to_string());
                }
                r
            };
            let legacy = sys.get(&format!("{DP}\\{pkg}"), "Version")?.is_some_and(|d| d.data.len() == 48 && d.data[40..].iter().any(|b| *b != 0));
            let generator = crate::drvdb::Gen { inf_name: inf.clone(), inf: &inf_p, load: &load, arch: image_arch, legacy };
            let tree = generator.tree();
            // (a renewed included INF that does not load would leave its new service values out)
            let lost: Vec<String> = missed.borrow().iter().filter(|m| renewed.iter().any(|r| r.eq_ignore_ascii_case(m))).cloned().collect();
            if !lost.is_empty() {
                log::warn!("driver package {pkg}: renewed included {lost:?} not found, its services stay");
                continue;
            }
            for cfg in &hit {
                let prefix = format!("Configurations\\{cfg}\\Services").to_ascii_lowercase();
                let gen_keys: Vec<&crate::drvdb::Key> = tree.keys.iter().filter(|k| k.path.to_ascii_lowercase() == prefix || k.path.to_ascii_lowercase().starts_with(&format!("{prefix}\\"))).collect();
                // (the generator must know the configuration, else the stored tree stays)
                if gen_keys.is_empty() {
                    continue;
                }
                for k in gen_keys {
                    let path = format!("{DP}\\{pkg}\\{}", k.path);
                    sys.create_key(&path)?;
                    for (n, d) in &k.values {
                        sys.set(&path, n, d)?;
                    }
                }
                n_reg += 1;
            }
        }
    }
    if n_moved > 0 && sys.key("DriverDatabase")?.is_some() {
        let ft = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64 / 100).unwrap_or(0) + 116_444_736_000_000_000;
        sys.set("DriverDatabase", "UpdateDate", &RegData { kind: 3, data: ft.to_le_bytes().to_vec() })?;
    }
    if hive_name == "SYSTEM" {
        // Setup\BuildUpdate\SourceOSVersion: version of the cumulative update (10.0.build.rev as
        // QWORD rev | build << 16 | minor << 32 | major << 48), from the RollupFix package name
        let mumx = out.join("Windows/servicing/MumX");
        let ver = std::fs::read_dir(&mumx).into_iter().flatten().flatten().find_map(|e| {
            let n = e.file_name().to_string_lossy().to_ascii_lowercase();
            let v = n.strip_prefix("package_for_rollupfix~")?.rsplit('~').next()?.to_string();
            let mut it = v.split('.').map(|x| x.parse::<u64>().ok());
            Some((it.next()??, it.next()??))
        });
        if let Some((build, rev)) = ver
            && sys.key("Setup\\BuildUpdate")?.is_some()
        {
            let q = rev | build << 16 | 10u64 << 48;
            sys.set("Setup\\BuildUpdate", "SourceOSVersion", &RegData { kind: 11, data: q.to_le_bytes().to_vec() })?;
        }
    }
    sys.commit()?;
    }
    // driver families the image does not have yet: imported, registered and published
    let fresh: Vec<String> = new_dirs
        .iter()
        .filter(|d| native(d) && is_new_family(d) && !gone.iter().any(|g| inf_of(g) == inf_of(d)) && !kept.contains_key(*d))
        .cloned()
        .collect();
    let products: std::collections::HashMap<String, String> = names.iter().filter_map(|(k, (p, _))| p.clone().map(|p| (k.clone(), p))).collect();
    let n_new = register_new_driver_packages(root, out, &repo, &fresh, image_arch, &products)?;
    // ... and families that go for good are unregistered (wini3c 24H2)
    let leaving: Vec<String> = gone.iter().filter(|g| native(g) && !new_dirs.iter().any(|n| inf_of(n) == inf_of(g)) && !kept.values().any(|k| k == *g)).cloned().collect();
    let n_gone = unregister_driver_packages(out, &leaving)?;
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    n_ren += rename_in_strings(&mut sw, &renames)?;
    // a kept predecessor stays registered; only the PnP lockdown sources name the new folder
    let kept_renames: Vec<(String, String)> = kept.iter().map(|(n, o)| (o.to_ascii_lowercase(), n.clone())).collect();
    if let Some(lk) = sw.key("Microsoft\\Windows\\CurrentVersion\\Setup\\PnpLockdownFiles")? {
        n_ren += rename_in_strings_at(&mut sw, lk, &kept_renames)?;
    }
    sw.commit()?;
    Ok(format!("{n_moved} driver packages moved to their new store folder, {n_new} new packages registered, {n_gone} unregistered, {n_inf} INF entries, {n_reg} packages registered from their INF, {n_staged} files staged, {n_ren} values renamed, {n_pub} INFs published"))
}

/// Import + Register + Publish of driver packages whose INF the image does not know yet, as
/// drvstore records them (setupapi.offline.log of the DISM references: 24H2 22 packages, 25H2 3):
/// - database node: the one that already indexes the package's setup class
///   (`DriverDatabase\DeviceIds\{class}` in SYSTEM), else DRIVERS (a new class: c_midi);
/// - package object: INF name as stored, ExtensionId, FileSize (all files), LockLevel 2 and
///   StatusFlags 0x30 when the package has files besides its INF (+0x100 with Include=, +0x1000
///   with a UMDF service: hidi3c, usbncmum 0x1130), OsVersionFloor (lowest
///   `NT<arch>.10.0...<build>` decoration: usbmidi2 0x0A004A61), Product (`product-onecore__`
///   components), Provider, SignerScore 0x0D000003 (Inbox), Version blob;
/// - INF file object (store list, Active) and the device id index (published package);
/// - DriverFiles\<file> (DRIVERS hive) for every file besides the INF;
/// - the critical reflect configures the package when its class is boot critical (SYSTEM node)
///   or, in any node, configurations named by [ControlFlags] PreConfigureDriver (c_midi `*`:
///   NO_DRV); extension INFs are never
///   configured offline ("No critical drivers to configure": hidgamepad, vocaeffectpack-extension).
///   Configured: Configurations\<cfg>, Descriptors, Strings and the INF's Configurations list.
fn register_new_driver_packages(
    root: &std::path::Path,
    out: &std::path::Path,
    repo: &std::path::Path,
    fresh: &[String],
    image_arch: &str,
    products: &std::collections::HashMap<String, String>,
) -> Result<usize> {
    use lean11_hive::RegData;
    const EXTENSION: &str = "{e2f84ce7-8efa-411c-aa69-97454ca4cb57}";
    if fresh.is_empty() {
        return Ok(0);
    }
    let cfg = out.join("Windows/System32/config");
    let mut sys = lean11_hive::Hive::open(&cfg.join("SYSTEM"), true)?;
    let mut drv = if cfg.join("DRIVERS").exists() { Some(lean11_hive::Hive::open(&cfg.join("DRIVERS"), true)?) } else { None };
    let inf_of = |store: &str| -> String { store.rsplitn(3, '_').nth(2).unwrap_or(store).to_ascii_lowercase() };
    let arch_code: u8 = match image_arch {
        "x86" => 0,
        "arm64" => 12,
        _ => 9,
    };
    let mut n = 0usize;
    for dir in fresh {
        let inf = inf_of(dir);
        let files: Vec<(String, u64)> = std::fs::read_dir(repo.join(dir))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().is_file())
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.metadata().map(|m| m.len()).unwrap_or(0)))
            .collect();
        let Some(inf_file) = files.iter().map(|(f, _)| f.clone()).find(|f| f.eq_ignore_ascii_case(&inf)) else { continue };
        let raw = std::fs::read(repo.join(dir).join(&inf_file))?;
        let text = crate::inf::decode(&raw);
        let p = crate::inf::Inf::from_bytes(&raw);
        let strings = p.strings();
        let version = |k: &str| -> Option<String> {
            p.directives("Version", k).next().and_then(|l| l.fields.first()).map(|v| crate::inf::subst(v, strings).trim().to_string())
        };
        let class = version("ClassGuid").map(|g| format!("{{{}}}", g.trim_matches(|c| c == '{' || c == '}').to_ascii_lowercase())).unwrap_or_default();
        let in_system = !class.is_empty() && sys.key(&format!("DriverDatabase\\DeviceIds\\{class}"))?.is_some();
        let extension = class.eq_ignore_ascii_case(EXTENSION);
        let h: &mut lean11_hive::Hive = if in_system {
            &mut sys
        } else {
            match drv.as_mut() {
                Some(d) => d,
                None => &mut sys,
            }
        };
        let to = format!("DriverDatabase\\DriverPackages\\{dir}");
        if h.key(&to)?.is_some() {
            continue;
        }
        let others = files.iter().filter(|(f, _)| !f.eq_ignore_ascii_case(&inf)).count();
        h.create_key(&to)?;
        h.set(&to, "", &RegData::sz(&inf_file))?;
        if let Some(g) = version("ExtensionId")
            && let Ok(u) = uuid_bytes_le(&g)
        {
            h.set(&to, "ExtensionId", &RegData { kind: 3, data: u.to_vec() })?;
        }
        let total: u64 = files.iter().map(|(_, l)| *l).sum();
        h.set(&to, "FileSize", &RegData { kind: 11, data: total.to_le_bytes().to_vec() })?;
        if others > 0 {
            h.set(&to, "LockLevel", &RegData::dword(2))?;
        }
        // lowest target OS of the [Manufacturer] decorations, when every decoration of this
        // architecture names one
        let deco: Vec<String> = p
            .section("Manufacturer")
            .unwrap_or_default()
            .iter()
            .flat_map(|l| l.fields.iter().skip(1).map(|f| f.trim().to_ascii_lowercase()))
            .filter(|f| f.starts_with(&format!("nt{image_arch}")))
            .collect();
        let floors: Vec<u32> = deco
            .iter()
            .filter_map(|d| {
                let v: Vec<&str> = d.split('.').collect();
                // nt<arch>.<major>.<minor>.<product type>.<suite>.<build>
                let major: u32 = v.get(1)?.parse().ok()?;
                let minor: u32 = v.get(2).and_then(|x| x.parse().ok()).unwrap_or(0);
                let build: u32 = v.get(5).and_then(|x| x.parse().ok()).unwrap_or(0);
                Some(major << 24 | minor << 16 | build)
            })
            .collect();
        if !deco.is_empty() && floors.len() == deco.len() {
            h.set(&to, "OsVersionFloor", &RegData::dword(*floors.iter().min().unwrap()))?;
        }
        if let Some(prod) = products.get(&inf) {
            h.set(&to, "Product", &RegData::sz(prod))?;
        }
        h.set(&to, "Provider", &RegData::sz(&version("Provider").unwrap_or_default()))?;
        h.set(&to, "SignerScore", &RegData::dword(0x0d00_0003))?;
        if others > 0 {
            let mut sf = 0x30u32;
            if p.sections.iter().any(|(_, lines)| lines.iter().any(|l| l.key.as_deref().is_some_and(|k| k.eq_ignore_ascii_case("Include")))) {
                sf |= 0x100;
            }
            if p.sections.iter().any(|(_, lines)| lines.iter().any(|l| l.key.as_deref().is_some_and(|k| k.eq_ignore_ascii_case("UmdfService")))) {
                sf |= 0x1000;
            }
            h.set(&to, "StatusFlags", &RegData::dword(sf))?;
        }
        if let Some(blob) = inf_version_blob(&text, arch_code) {
            h.set(&to, "Version", &RegData { kind: 3, data: blob })?;
        }
        let ip = format!("DriverDatabase\\DriverInfFiles\\{inf_file}");
        h.create_key(&ip)?;
        h.set(&ip, "", &multi_sz_data(std::slice::from_ref(dir)))?;
        h.set(&ip, "Active", &RegData::sz(dir))?;
        // configuration of the critical reflect
        // (Include/Needs INFs: the updated ones in the payload, else the image's)
        let inf_dirs = [Some(out.join("Windows/INF")), lean11_wim::resolve_ci(root, "Windows/INF")];
        let load = |n: &str| -> Option<std::rc::Rc<crate::inf::Inf>> {
            inf_dirs.iter().flatten().find_map(|d| {
                let e = std::fs::read_dir(d).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(n))?;
                std::fs::read(e.path()).ok().map(|b| std::rc::Rc::new(crate::inf::Inf::from_bytes(&b)))
            })
        };
        let generator = crate::drvdb::Gen { inf_name: inf_file.clone(), inf: &p, load: &load, arch: image_arch, legacy: false };
        let full = generator.tree();
        let mut ix = generator.index();
        // [ControlFlags] PreConfigureDriver = * | <ids or install sections>: configured offline
        let pre: Vec<String> = p.directive_values("ControlFlags", "PreConfigureDriver").iter().map(|v| crate::inf::subst(v, strings).to_ascii_lowercase()).collect();
        let pre_cfg = |c: &str| -> bool {
            pre.iter().any(|x| x == "*" || x.eq_ignore_ascii_case(c) || ix.descriptors.iter().any(|(id, dc, _, _)| dc.eq_ignore_ascii_case(c) && id.eq_ignore_ascii_case(x)))
        };
        let keep: std::collections::HashSet<String> =
            full.keys.iter().filter_map(|k| k.path.split('\\').nth(1)).filter(|c| !extension && (in_system || pre_cfg(c))).map(str::to_ascii_lowercase).collect();
        let keep_cfg = |c: &str| keep.contains(&c.to_ascii_lowercase());
        let tree = crate::drvdb::Tree {
            keys: full.keys.iter().filter(|k| k.path.split('\\').nth(1).is_some_and(keep_cfg)).cloned().collect(),
        };
        // (an extension INF's hardware ids rank 3: hidgamepad, vocaeffectpack-extension)
        if extension {
            for (_, data) in ix.device_ids.iter_mut() {
                if data.first() == Some(&1) {
                    data[0] = 3;
                }
            }
        }
        if tree.keys.is_empty() {
            for (id, data) in &ix.device_ids {
                h.set(&format!("DriverDatabase\\DeviceIds\\{id}"), &inf_file, &RegData { kind: if data.is_empty() { 0 } else { 3 }, data: data.clone() })?;
            }
        } else {
            ix.descriptors.retain(|(_, c, _, _)| keep_cfg(c));
            let used: std::collections::HashSet<String> = ix.descriptors.iter().flat_map(|(_, _, d, m)| [d.to_ascii_lowercase(), m.to_ascii_lowercase()]).collect();
            ix.strings.retain(|(k, _)| used.contains(&format!("%{k}%")));
            apply_drvdb(h, &to, &inf_file, &inf_file, &tree, &ix)?;
        }
        // driver file index (DRIVERS hive)
        let fh: &mut lean11_hive::Hive = match drv.as_mut() {
            Some(d) => d,
            None => &mut sys,
        };
        for (f, _) in files.iter().filter(|(f, _)| !f.eq_ignore_ascii_case(&inf)) {
            fh.set(&format!("DriverDatabase\\DriverFiles\\{f}"), "", &RegData::sz(&inf_file))?;
        }
        n += 1;
    }
    sys.commit()?;
    if let Some(d) = drv.as_mut() {
        d.commit()?;
    }
    Ok(n)
}

/// The last package of a driver family is removed (Unpublish + Unreflect + Unregister): its
/// package and INF objects, device id and driver file index entries go from both database
/// nodes, and every service its configurations installed loses the INF as owner; a service
/// left without owner is deleted ("Deleted service 'WinI3C'", DISM 24H2).
fn unregister_driver_packages(out: &std::path::Path, leaving: &[String]) -> Result<usize> {
    if leaving.is_empty() {
        return Ok(0);
    }
    let cfg = out.join("Windows/System32/config");
    let inf_of = |store: &str| -> String { store.rsplitn(3, '_').nth(2).unwrap_or(store).to_ascii_lowercase() };
    let mut services: Vec<(String, String)> = Vec::new();
    let mut n = 0usize;
    // (DRIVERS first: the services of both nodes' packages are known when SYSTEM is done)
    for hive_name in ["DRIVERS", "SYSTEM"] {
        if !cfg.join(hive_name).exists() {
            continue;
        }
        let mut h = lean11_hive::Hive::open(&cfg.join(hive_name), true)?;
        for old in leaving {
            let inf = inf_of(old);
            // (the driver file index lives in DRIVERS whichever node holds the package: 24H2
            // DriverFiles\WinI3C.sys of the SYSTEM-node wini3c.inf goes)
            if let Some(df) = h.key("DriverDatabase\\DriverFiles")? {
                for (_, fnode) in h.children(df) {
                    if h.value(fnode, "")?.and_then(|d| d.as_string()).is_some_and(|v| v.trim_end_matches('\0').eq_ignore_ascii_case(&inf)) {
                        delete_subtree(&mut h, fnode)?;
                    }
                }
            }
            let pk = format!("DriverDatabase\\DriverPackages\\{old}");
            let Some(node) = h.key(&pk)? else { continue };
            let inf_name = h.value(node, "")?.and_then(|d| d.as_string()).map(|s| s.trim_end_matches('\0').to_string()).unwrap_or_else(|| inf.clone());
            if let Some(cn) = h.key(&format!("{pk}\\Configurations"))? {
                for (_, c) in h.children(cn) {
                    if let Some(sn) = h.children(c).into_iter().find(|(k, _)| k.eq_ignore_ascii_case("Services")).map(|x| x.1) {
                        for (svc, _) in h.children(sn) {
                            services.push((svc, inf_name.clone()));
                        }
                    }
                }
            }
            delete_subtree(&mut h, node)?;
            let ip = format!("DriverDatabase\\DriverInfFiles\\{inf}");
            if let Some(inode) = h.key(&ip)? {
                let list: Vec<String> = h.value(inode, "")?.and_then(|d| d.as_multi()).unwrap_or_default().into_iter().filter(|x| !x.is_empty() && !x.eq_ignore_ascii_case(old)).collect();
                if list.is_empty() {
                    delete_subtree(&mut h, inode)?;
                } else {
                    h.set(&ip, "", &multi_sz_data(&list))?;
                    if h.get(&ip, "Active")?.and_then(|d| d.as_string()).is_some_and(|a| a.trim_end_matches('\0').eq_ignore_ascii_case(old))
                        && let Some(inode) = h.key(&ip)?
                    {
                        h.retain_values(inode, |k, _| !k.eq_ignore_ascii_case("Active"))?;
                    }
                }
            }
            if let Some(root) = h.key("DriverDatabase\\DeviceIds")? {
                let mut stack = vec![root];
                while let Some(x) = stack.pop() {
                    h.retain_values(x, |name, _| !name.eq_ignore_ascii_case(&inf))?;
                    stack.extend(h.children(x).into_iter().map(|(_, c)| c));
                }
            }
            n += 1;
        }
        if hive_name == "SYSTEM" {
            let ccs = format!("ControlSet{:03}", h.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
            for (svc, inf_name) in &services {
                let path = format!("{ccs}\\Services\\{svc}");
                let Some(node) = h.key(&path)? else { continue };
                let owners: Vec<String> = h.value(node, "Owners")?.and_then(|d| d.as_multi()).unwrap_or_default().into_iter().filter(|x| !x.is_empty()).collect();
                // (only a service the leaving INF owned: one without Owners or with other owners only stays)
                if !owners.iter().any(|x| x.eq_ignore_ascii_case(inf_name)) {
                    continue;
                }
                let rest: Vec<String> = owners.iter().filter(|x| !x.eq_ignore_ascii_case(inf_name)).cloned().collect();
                if rest.is_empty() {
                    delete_subtree(&mut h, node)?;
                } else if rest.len() != owners.len() {
                    h.set(&path, "Owners", &multi_sz_data(&rest))?;
                }
            }
        }
        h.commit()?;
    }
    Ok(n)
}

/// The files an install section copies outside the driver store, as PnpLockdownFiles names
/// them (`%SystemRoot%/System32/drivers/x.sys`): CopyFiles sections and `@file` entries, with
/// [DestinationDirs] (the section's entry or DefaultDestDir) DIRID 10 Windows, 11 System32,
/// 12 drivers (+ subdirectory); DIRID 13 (the store folder) and others are skipped.
pub(crate) fn inf_copied_files(y: &crate::inf::Inf, sec: &str) -> Vec<String> {
    let strings = y.strings();
    let dest = |name: &str| -> Option<String> {
        let line = y.directives("DestinationDirs", name).next().or_else(|| y.directives("DestinationDirs", "DefaultDestDir").next())?;
        let dirid = inf_num(&crate::inf::subst(line.fields.first()?, strings));
        let sub = line.fields.get(1).map(|x| crate::inf::subst(x, strings).trim().replace('\\', "/")).filter(|x| !x.is_empty());
        let base = match dirid {
            10 => "%SystemRoot%".to_string(),
            11 => "%SystemRoot%/System32".to_string(),
            12 => "%SystemRoot%/System32/drivers".to_string(),
            _ => return None,
        };
        Some(match sub {
            Some(sb) => format!("{base}/{sb}"),
            None => base,
        })
    };
    let mut out = Vec::new();
    for entry in y.directive_values(sec, "CopyFiles") {
        if let Some(f) = entry.strip_prefix('@') {
            if let Some(d) = dest("DefaultDestDir") {
                out.push(format!("{d}/{}", crate::inf::subst(f.trim(), strings)));
            }
            continue;
        }
        let Some(d) = dest(&entry) else { continue };
        for line in y.section(&entry).unwrap_or_default() {
            let name = line.key.clone().or_else(|| line.fields.first().cloned()).unwrap_or_default();
            let name = crate::inf::subst(name.trim(), strings);
            if !name.is_empty() {
                out.push(format!("{d}/{name}"));
            }
        }
    }
    out
}

/// PnP resource ownership: the INF goes to the front of
/// `Setup\PnpResources\Registry\HKLM\<hklm_path>\<value>\Owners` (SOFTWARE hive; the default
/// value's entry is named " ", as in the DISM references: "/" there would be the key itself).
pub(crate) fn add_pnp_owner(sw: &mut lean11_hive::Hive, hklm_path: &str, value: &str, owner: &str) -> Result<()> {
    const PR: &str = "Microsoft\\Windows\\CurrentVersion\\Setup\\PnpResources\\Registry\\HKLM";
    let k = format!("{PR}\\{}\\{}", hklm_path.trim_matches('\\'), if value.is_empty() { " " } else { value });
    let mut list: Vec<String> = sw.get(&k, "Owners")?.and_then(|d| d.as_multi()).unwrap_or_default().into_iter().filter(|x| !x.is_empty()).collect();
    let me = list.iter().find(|x| x.eq_ignore_ascii_case(owner)).cloned().unwrap_or_else(|| owner.to_string());
    list.retain(|x| !x.eq_ignore_ascii_case(owner));
    list.insert(0, me);
    sw.set(&k, "Owners", &multi_sz_data(&list))
}

/// A number field of an INF (decimal or 0x hex, after string substitution).
pub(crate) fn inf_num(v: &str) -> u32 {
    let t = v.split(';').next().unwrap_or("").trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) { u32::from_str_radix(h, 16).unwrap_or(0) } else { t.parse::<i64>().map(|x| x as u32).unwrap_or(0) }
}

/// A localizable text as drvstore stores it: a single `%token%` becomes
/// `@<inf>,%token%;<text>` (the INF's own [Strings]), anything else its substituted text.
pub(crate) fn inf_loc_text(inf_name: &str, raw: &str, strings: &std::collections::HashMap<String, String>) -> String {
    let t = raw.trim();
    if let Some(tok) = t.strip_prefix('%').and_then(|r| r.strip_suffix('%')).filter(|k| !k.is_empty() && !k.contains('%'))
        && let Some(text) = strings.get(&tok.to_ascii_lowercase())
    {
        return format!("@{inf_name},{t};{text}");
    }
    crate::inf::subst(t, strings)
}

/// drvstore's Add Service (setupapi "Add Service" / "Updated service"): Type, Start and
/// ErrorControl (kept with SPSVCINST_NOCLOBBER_STARTTYPE 0x10 / _ERRORCONTROL 0x20 when the
/// service exists), ImagePath (DIRID 13 = the package's store folder, 12 drivers, 11 System32,
/// 10 Windows; kernel drivers `\SystemRoot\...`, boot-start ones `System32\...`: disk, pci keep
/// their relative path, WUDFRd/tsusbhub become `\SystemRoot\System32\drivers\...`), Group
/// (gone when the INF names none, unless _NOCLOBBER_LOADORDERGROUP 0x40: mshidkmdf), the next
/// free tag of the group's GroupOrderList entry for a new kernel driver (usb-platformdetection:
/// Base 17), DependOnService/Group, Description (gone when the INF has none unless
/// _NOCLOBBER_DESCRIPTION 0x100: tsusbhub), Owners = the INF for a new service, the section's
/// HKR AddReg below the service key (Hsp Parameters\DmaRemappingCompatible). DisplayName and a
/// present Description of an existing service are written by the reflect (localized text).
#[allow(clippy::too_many_arguments)]
fn write_inf_service(
    sys: &mut lean11_hive::Hive,
    sw: &mut lean11_hive::Hive,
    ccs: &str,
    svc: &str,
    inf_name: &str,
    y: &crate::inf::Inf,
    isec: &str,
    folder: &str,
    flags: u32,
) -> Result<()> {
    write_inf_service_ex(sys, sw, ccs, svc, inf_name, y, isec, folder, flags, false)
}

/// [`write_inf_service`]; `tag_gap`: a new tag is the lowest free one of the group (third-party
/// packages, DISM /Add-Driver: vioscsi 0x21, PVPanic 0xa) instead of the highest + 1.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_inf_service_ex(
    sys: &mut lean11_hive::Hive,
    sw: &mut lean11_hive::Hive,
    ccs: &str,
    svc: &str,
    inf_name: &str,
    y: &crate::inf::Inf,
    isec: &str,
    folder: &str,
    flags: u32,
    tag_gap: bool,
) -> Result<()> {
    use lean11_hive::RegData;
    let strings = y.strings();
    let get = |k: &str| -> Option<String> { y.directives(isec, k).next().and_then(|l| l.fields.first()).cloned() };
    let path = format!("{ccs}\\Services\\{svc}");
    let exists = sys.key(&path)?.is_some();
    sys.create_key(&path)?;
    let drop = |sys: &mut lean11_hive::Hive, name: &str| -> Result<()> {
        if let Some(n) = sys.key(&path)? {
            sys.retain_values(n, |k, _| !k.eq_ignore_ascii_case(name))?;
        }
        Ok(())
    };
    let ty = get("ServiceType").map(|v| inf_num(&crate::inf::subst(&v, strings))).unwrap_or(1);
    let mut start = get("StartType").map(|v| inf_num(&crate::inf::subst(&v, strings))).unwrap_or(3);
    // a boot-start driver stays one: the reflect's boot-start promotion after the models puts the
    // start type (and the relative image path) back (26H2 pcmcia, bttflt: INF 3, DISM 0)
    if exists && sys.get(&path, "Start")?.and_then(|d| d.as_dword()) == Some(0) {
        start = 0;
    }
    let kernel = ty & 0xf != 0;
    match get("Description") {
        Some(v) if !exists => sys.set(&path, "Description", &RegData::sz(&inf_loc_text(inf_name, &v, strings)))?,
        None if exists && flags & 0x100 == 0 => drop(sys, "Description")?,
        _ => {}
    }
    if !exists && let Some(v) = get("DisplayName") {
        sys.set(&path, "DisplayName", &RegData::sz(&inf_loc_text(inf_name, &v, strings)))?;
    }
    let deps: Vec<String> = y.directive_values(isec, "Dependencies").iter().map(|d| crate::inf::subst(d, strings)).collect();
    if !deps.is_empty() && !(exists && flags & 0x80 != 0) {
        let svc_deps: Vec<String> = deps.iter().filter(|d| !d.starts_with('+')).cloned().collect();
        let grp_deps: Vec<String> = deps.iter().filter_map(|d| d.strip_prefix('+').map(str::to_string)).collect();
        if !grp_deps.is_empty() {
            sys.set(&path, "DependOnGroup", &multi_sz_data(&grp_deps))?;
        }
        if !svc_deps.is_empty() {
            sys.set(&path, "DependOnService", &multi_sz_data(&svc_deps))?;
        }
    }
    if !(exists && flags & 0x20 != 0) {
        sys.set(&path, "ErrorControl", &RegData::dword(get("ErrorControl").map(|v| inf_num(&crate::inf::subst(&v, strings))).unwrap_or(1)))?;
    }
    let group = get("LoadOrderGroup").map(|v| crate::inf::subst(&v, strings).trim().to_string()).filter(|g| !g.is_empty());
    if !(exists && flags & 0x40 != 0) {
        match &group {
            Some(g) => sys.set(&path, "Group", &RegData::sz(g))?,
            None if exists => drop(sys, "Group")?,
            None => {}
        }
    }
    if let Some(bin) = get("ServiceBinary") {
        let bin = crate::inf::subst(bin.trim(), strings);
        let root = if !kernel { "%SystemRoot%\\" } else if start == 0 { "" } else { "\\SystemRoot\\" };
        let (dirid, rest) = match bin.strip_prefix('%').and_then(|r| r.split_once('%')) {
            Some((d, r)) => (d.parse::<u32>().ok(), r.trim_start_matches('\\').to_string()),
            None => (None, bin.clone()),
        };
        let img = match dirid {
            Some(13) => format!("{root}System32\\DriverStore\\FileRepository\\{folder}\\{rest}"),
            Some(12) => format!("{root}System32\\drivers\\{rest}"),
            Some(11) => format!("{root}System32\\{rest}"),
            Some(10) => format!("{root}{rest}").replace("\\\\", "\\"),
            _ => bin.clone(),
        };
        sys.set(&path, "ImagePath", &RegData { kind: 2, data: img.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() })?;
    }
    if !exists {
        sys.set(&path, "Owners", &multi_sz_data(&[inf_name.to_string()]))?;
    }
    if !(exists && flags & 0x10 != 0) {
        sys.set(&path, "Start", &RegData::dword(start))?;
    }
    // a new kernel driver of an ordered group gets the next tag of the group's order list
    if !exists
        && kernel
        && let Some(g) = &group
    {
        let gol = format!("{ccs}\\Control\\GroupOrderList");
        if let Some(d) = sys.get(&gol, g)?.filter(|d| d.data.len() >= 4) {
            let mut tags: Vec<u32> = d.data.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
            let tag = if tag_gap { (1u32..).find(|t| !tags[1..].contains(t)).unwrap_or(1) } else { tags[1..].iter().copied().max().unwrap_or(0) + 1 };
            tags.push(tag);
            tags[0] += 1;
            sys.set(&gol, g, &RegData { kind: d.kind, data: tags.iter().flat_map(|t| t.to_le_bytes()).collect() })?;
            sys.set(&path, "Tag", &RegData::dword(tag))?;
        }
    }
    sys.set(&path, "Type", &RegData::dword(ty))?;
    // HKR AddReg of the install section: below the service key
    for rs in y.directive_values(isec, "AddReg") {
        for line in y.section(&rs).unwrap_or_default() {
            if !line.fields.first().is_some_and(|r| r.trim().eq_ignore_ascii_case("HKR")) {
                continue;
            }
            let mut l = line.clone();
            let sub = l.fields.get(1).cloned().unwrap_or_default();
            l.fields[0] = "HKLM".into();
            let full = if sub.trim().is_empty() { format!("SYSTEM\\CurrentControlSet\\Services\\{svc}") } else { format!("SYSTEM\\CurrentControlSet\\Services\\{svc}\\{}", sub.trim()) };
            if l.fields.len() < 2 {
                l.fields.push(full);
            } else {
                l.fields[1] = full;
            }
            apply_inf_addreg(sys, sw, ccs, &l, strings, "", &[])?;
        }
    }
    Ok(())
}

/// Configure Device Setup Class for a class the image has ("Updating existing class"): the class
/// description is written again and the class configuration's delete markers are added.
fn update_existing_class(sys: &mut lean11_hive::Hive, _sw: &mut lean11_hive::Hive, ccs: &str, inf_name: &str, p: &crate::inf::Inf, arch: &str) -> Result<()> {
    use lean11_hive::RegData;
    let strings = p.strings();
    let version = |k: &str| -> Option<String> { p.directives("Version", k).next().and_then(|l| l.fields.first()).map(|v| crate::inf::subst(v, strings).trim().to_string()) };
    let Some(guid) = version("ClassGuid").map(|g| format!("{{{}}}", g.trim_matches(|c| c == '{' || c == '}').to_ascii_lowercase())) else { return Ok(()) };
    let base = [format!("ClassInstall32.NT{arch}"), "ClassInstall32.NT".to_string(), "ClassInstall32".to_string()].into_iter().find(|s| p.section(s).is_some());
    let Some(base) = base else { return Ok(()) };
    let ck = format!("{ccs}\\Control\\Class\\{guid}");
    if sys.key(&ck)?.is_none() {
        return Ok(());
    }
    for rs in p.directive_values(&base, "AddReg") {
        for line in p.section(&rs).unwrap_or_default() {
            if !line.fields.first().is_some_and(|r| r.trim().eq_ignore_ascii_case("HKR")) {
                continue;
            }
            let sub = line.fields.get(1).cloned().unwrap_or_default();
            let name = line.fields.get(2).map(|n| crate::inf::subst(n, strings)).unwrap_or_default();
            if name.is_empty() && sub.trim().is_empty() {
                if let Some(raw) = line.fields.get(4) {
                    sys.set(&ck, "ClassDesc", &RegData::sz(&inf_loc_text(inf_name, raw, strings)))?;
                }
                continue;
            }
            // (the other HKR values are class properties, DeviceType, Security, Primitive,
            // Configurable ...: the class key keeps what it has, DISM 24H2/25H2/26H2)
        }
    }
    // the class configuration's delete markers ([ClassInstall32.Configuration] HKR with
    // FLG_ADDREG_DELVAL -> Configuration\<sub>\<name>, type 0x200000, no data: c_firmware 24H2
    // adds Reset\Device FirmwarePcrChangeMask)
    for rs in p.directive_values(&format!("{base}.Configuration"), "AddReg") {
        for line in p.section(&rs).unwrap_or_default() {
            if !line.fields.first().is_some_and(|r| r.trim().eq_ignore_ascii_case("HKR")) {
                continue;
            }
            let f = |i: usize| line.fields.get(i).map(|x| crate::inf::subst(x, strings).trim().to_string()).unwrap_or_default();
            let flags = {
                let t = f(3);
                match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                    Some(h) => u32::from_str_radix(h, 16).unwrap_or(0),
                    None => t.parse().unwrap_or(0),
                }
            };
            if flags & 0x4 == 0 || f(2).is_empty() {
                continue;
            }
            let sub = f(1).split('\\').filter(|x| !x.is_empty()).collect::<Vec<_>>().join("\\");
            let path = if sub.is_empty() { format!("{ck}\\Configuration") } else { format!("{ck}\\Configuration\\{sub}") };
            if sys.get(&path, &f(2))?.is_none() {
                sys.set(&path, &f(2), &RegData { kind: 0x20_0000, data: Vec::new() })?;
            }
        }
    }
    Ok(())
}

/// Configure Device Setup Class for a class the image does not have: `Control\Class\{guid}`
/// with Class, the [ClassInstall32] AddReg (the default value as ClassDesc, `@inf,%token%;text`),
/// the class filters (ClassInstall32.Filters AddFilter -> Filters\<level>\<service>), the
/// filter-level configuration (ClassInstall32.Configuration: Upper/LowerFilterLevels and
/// -DefaultLevel as DEVPKEY {52d7010d-...} 4/5/6/7), the Configurable class property
/// ({6a3433f4-...}\0006 = TRUE) and the class services (ClassInstall32.Services). DISM 24H2:
/// c_thermal (Thermal), c_midi (MidiEndpoint).
pub(crate) fn configure_new_class(sys: &mut lean11_hive::Hive, sw: &mut lean11_hive::Hive, ccs: &str, inf_name: &str, folder: &str, p: &crate::inf::Inf, arch: &str) -> Result<bool> {
    use lean11_hive::RegData;
    let strings = p.strings();
    let version = |k: &str| -> Option<String> { p.directives("Version", k).next().and_then(|l| l.fields.first()).map(|v| crate::inf::subst(v, strings).trim().to_string()) };
    let Some(guid) = version("ClassGuid").map(|g| format!("{{{}}}", g.trim_matches(|c| c == '{' || c == '}').to_ascii_lowercase())) else { return Ok(false) };
    let base = [format!("ClassInstall32.NT{arch}"), "ClassInstall32.NT".to_string(), "ClassInstall32".to_string()].into_iter().find(|s| p.section(s).is_some());
    let Some(base) = base else { return Ok(false) };
    let ck = format!("{ccs}\\Control\\Class\\{guid}");
    if sys.key(&ck)?.is_some() {
        return Ok(false);
    }
    let utf16z = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() };
    sys.create_key(&ck)?;
    if let Some(c) = version("Class") {
        sys.set(&ck, "Class", &RegData::sz(&c))?;
    }
    let hkr_path = |sub: &str| -> String {
        let s = sub.trim();
        if s.is_empty() { format!("SYSTEM\\CurrentControlSet\\Control\\Class\\{guid}") } else { format!("SYSTEM\\CurrentControlSet\\Control\\Class\\{guid}\\{s}") }
    };
    for rs in p.directive_values(&base, "AddReg") {
        for line in p.section(&rs).unwrap_or_default() {
            if !line.fields.first().is_some_and(|r| r.trim().eq_ignore_ascii_case("HKR")) {
                continue;
            }
            let sub = line.fields.get(1).cloned().unwrap_or_default();
            let name = line.fields.get(2).map(|n| crate::inf::subst(n, strings)).unwrap_or_default();
            if name.is_empty() && sub.trim().is_empty() {
                // the class description
                if let Some(raw) = line.fields.get(4) {
                    sys.set(&ck, "ClassDesc", &RegData::sz(&inf_loc_text(inf_name, raw, strings)))?;
                }
                continue;
            }
            if name.eq_ignore_ascii_case("BootCritical") && sub.trim().is_empty() {
                continue;
            }
            let mut l = line.clone();
            if l.fields.len() < 2 {
                l.fields.resize(2, String::new());
            }
            l.fields[0] = "HKLM".into();
            l.fields[1] = hkr_path(&sub);
            apply_inf_addreg(sys, sw, ccs, &l, strings, "", &[])?;
        }
    }
    // filter levels (DEVPKEY_DeviceClass_UpperFilterLevels ... {52d7010d-b396-40f0-996b-2bb9e88621e6})
    const FL: &str = "{52d7010d-b396-40f0-996b-2bb9e88621e6}";
    for rs in p.directive_values(&format!("{base}.Configuration"), "AddReg") {
        for line in p.section(&rs).unwrap_or_default() {
            let name = line.fields.get(2).map(|n| crate::inf::subst(n, strings)).unwrap_or_default();
            let vals: Vec<String> = line.fields.iter().skip(4).map(|v| crate::inf::subst(v, strings)).collect();
            let (pid, list) = match name.to_ascii_lowercase().as_str() {
                "upperfilterlevels" => (4, true),
                "lowerfilterlevels" => (5, true),
                "upperfilterdefaultlevel" => (6, false),
                "lowerfilterdefaultlevel" => (7, false),
                _ => continue,
            };
            let (kind, data) = if list {
                let mut d: Vec<u8> = vals.iter().flat_map(|v| utf16z(v)).collect();
                d.extend([0, 0]);
                (0xffff_2012u32, d)
            } else {
                (0xffff_0012u32, utf16z(vals.first().map(String::as_str).unwrap_or("")))
            };
            sys.set(&format!("{ck}\\Properties\\{FL}\\{pid:04}"), "", &RegData { kind, data })?;
        }
    }
    // the class is configurable (DEVPKEY {6a3433f4-5626-40e8-a9b9-dbd9ecd2884b}, 6: TRUE)
    sys.set(&format!("{ck}\\Properties\\{{6a3433f4-5626-40e8-a9b9-dbd9ecd2884b}}\\0006"), "", &RegData { kind: 0xffff_0011, data: vec![0xff] })?;
    for l in p.directives(&format!("{base}.Filters"), "AddFilter") {
        let Some(svc) = l.fields.first().map(|x| crate::inf::subst(x, strings).trim().to_string()).filter(|x| !x.is_empty()) else { continue };
        let Some(sec) = l.fields.get(2).map(|x| x.trim().to_string()) else { continue };
        let Some(level) = p.directives(&sec, "FilterLevel").next().and_then(|x| x.fields.first()).map(|x| crate::inf::subst(x, strings).trim().to_string()) else { continue };
        sys.set(&format!("{ck}\\Filters\\{level}"), &svc, &RegData { kind: 0, data: Vec::new() })?;
        add_pnp_owner(sw, &format!("SYSTEM\\CurrentControlSet\\Control\\Class\\{guid}\\Filters\\{level}"), &svc, inf_name)?;
    }
    for l in p.directives(&format!("{base}.Services"), "AddService") {
        let Some(svc) = l.fields.first().map(|x| crate::inf::subst(x, strings).trim().to_string()).filter(|x| !x.is_empty()) else { continue };
        let Some(isec) = l.fields.get(2).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()) else { continue };
        if sys.key(&format!("{ccs}\\Services\\{svc}"))?.is_none() {
            write_inf_service(sys, sw, ccs, &svc, inf_name, p, &isec, folder, 0)?;
        }
    }
    Ok(true)
}

/// A GUID string ({...} or bare) as its 16 bytes in Windows (little-endian fields) order.
pub(crate) fn uuid_bytes_le(g: &str) -> Result<[u8; 16]> {
    let t: String = g.trim().trim_matches(|c| c == '{' || c == '}').chars().filter(|c| *c != '-').collect();
    anyhow::ensure!(t.len() == 32 && t.is_ascii(), "bad GUID {g}");
    let b = |i: usize| u8::from_str_radix(&t[i * 2..i * 2 + 2], 16);
    let mut raw = [0u8; 16];
    for (i, x) in raw.iter_mut().enumerate() {
        *x = b(i)?;
    }
    Ok([raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6], raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]])
}

/// The EventLog autologger entries of a (re)registered publisher
/// (`<ccs>\Control\WMI\Autologger\EventLog-System|Application\{guid}`): channel reference i
/// contributes keyword bit 63-i to the logger that hosts it (imported System/Application; own
/// enabled Admin/Operational channels by isolation: Application or System). Checked on all 491
/// entries of the base image (2 exceptions: Intel LPSS INF providers without entries). `None` refs = publisher removed.
pub fn write_autologgers(sw: &lean11_hive::Hive, sys: &mut lean11_hive::Hive, ccs: &str, guid: &str, refs: Option<&[(String, u32, u32)]>) -> Result<()> {
    use lean11_hive::RegData;
    const WE: &str = "Microsoft\\Windows\\CurrentVersion\\WINEVT";
    let mut masks: [u64; 2] = [0, 0]; // System, Application
    for (i, (name, _, _)) in refs.unwrap_or_default().iter().enumerate().take(64) {
        let bit = 1u64 << (63 - i);
        let logger = match name.to_ascii_lowercase().as_str() {
            "system" => Some(0),
            "application" | "hardwareevents" => Some(1),
            "security" => None,
            _ => {
                let ck = format!("{WE}\\Channels\\{name}");
                let d = |n: &str| -> Result<Option<u32>> { Ok(sw.get(&ck, n)?.and_then(|d| d.as_dword())) };
                match (d("Type")?, d("Isolation")?, d("Enabled")?) {
                    (Some(0 | 1), Some(1), Some(e)) if e != 0 => Some(0),
                    (Some(0 | 1), Some(0), Some(e)) if e != 0 => Some(1),
                    _ => None,
                }
            }
        };
        if let Some(l) = logger {
            masks[l] |= bit;
        }
    }
    for (l, name) in ["EventLog-System", "EventLog-Application"].iter().enumerate() {
        let k = format!("{ccs}\\Control\\WMI\\Autologger\\{name}\\{guid}");
        if masks[l] == 0 {
            if let Some(n) = sys.key(&k)? {
                delete_subtree(sys, n)?;
            }
            continue;
        }
        sys.set(&k, "EnableLevel", &RegData::dword(0))?;
        sys.set(&k, "EnableProperty", &RegData::dword(1))?;
        sys.set(&k, "Enabled", &RegData::dword(1))?;
        sys.set(&k, "LoggerName", &RegData::sz(name))?;
        sys.set(&k, "MatchAllKeyword", &RegData { kind: 11, data: 0u64.to_le_bytes().to_vec() })?;
        sys.set(&k, "MatchAnyKeyword", &RegData { kind: 11, data: masks[l].to_le_bytes().to_vec() })?;
    }
    Ok(())
}

/// Deletes a key with everything below it.
pub fn delete_subtree(h: &mut lean11_hive::Hive, node: lean11_hive::NodeH) -> Result<()> {
    let mut stack = vec![node];
    let mut order = Vec::new();
    while let Some(x) = stack.pop() {
        order.push(x);
        stack.extend(h.children(x).into_iter().map(|(_, c)| c));
    }
    for x in order.into_iter().rev() {
        h.delete_node(x)?;
    }
    Ok(())
}

/// An INF event provider (`AddEventProvider = {guid}, <section>`; section: ProviderName,
/// ResourceFile/MessageFile/ParameterFile with %13% = the package's DriverStore folder,
/// AddChannel = name, type (1 Admin … 4 Debug), <channel section: Isolation 1 Application /
/// 2 System / 3 Custom, Enabled, Access>, ImportChannel = System|Application|Security) as the
/// WINEVT registration of drvstore: channel references 16, 17, … in AddChannel order.
pub fn inf_event_provider(inf: &crate::inf::Inf, line: &crate::inf::InfLine, folder: &str) -> Option<crate::events::Provider> {
    use crate::inf::subst;
    let strings = inf.strings();
    let guid = subst(line.fields.first()?, strings).trim().to_ascii_lowercase();
    let guid = if guid.starts_with('{') { guid } else { format!("{{{guid}}}") };
    let sec = line.fields.get(1)?;
    let get = |k: &str| inf.directives(sec, k).next().and_then(|l| l.fields.first()).map(|v| subst(v, strings));
    let sz = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() };
    let dirid13 = format!("%SystemRoot%\\System32\\DriverStore\\FileRepository\\{folder}");
    let path = |v: String| v.replace("%13%", &dirid13);
    let mut values: Vec<crate::events::Value> = vec![(String::new(), 1, sz(&get("ProviderName")?))];
    for (k, n) in [("ResourceFile", "ResourceFileName"), ("MessageFile", "MessageFileName"), ("ParameterFile", "ParameterFileName")] {
        if let Some(v) = get(k) {
            values.push((n.to_string(), 2, sz(&path(v))));
        }
    }
    let mut refs = Vec::new();
    let mut channels = Vec::new();
    let mut next = 16u32;
    for l in inf.section(sec).unwrap_or_default() {
        let Some(k) = l.key.as_deref() else { continue };
        let f = |i: usize| l.fields.get(i).map(|v| subst(v, strings)).unwrap_or_default();
        let num = |t: &str| -> u32 {
            let t = t.trim();
            t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).map_or_else(|| t.parse().unwrap_or(0), |h| u32::from_str_radix(h, 16).unwrap_or(0))
        };
        if k.eq_ignore_ascii_case("ImportChannel") {
            let name = f(0);
            let id = match name.to_ascii_lowercase().as_str() {
                "system" => 8,
                "application" => 9,
                "security" => 10,
                _ => {
                    next += 1;
                    next - 1
                }
            };
            refs.push((name, id, 1));
        } else if k.eq_ignore_ascii_case("AddChannel") {
            let name = f(0);
            let ty = num(&f(1)).saturating_sub(1);
            refs.push((name.clone(), next, 0));
            next += 1;
            let csec = f(2);
            let cget = |key: &str| inf.directives(&csec, key).next().and_then(|l| l.fields.first()).map(|v| subst(v, strings));
            let iso = cget("Isolation").map(|v| num(&v)).unwrap_or(1).saturating_sub(1);
            let enabled = cget("Enabled").map(|v| num(&v)).unwrap_or(0);
            let access = cget("Access").unwrap_or_else(|| (if iso == 1 { crate::events::ACCESS_SYSTEM } else { crate::events::ACCESS_APPLICATION }).to_string());
            channels.push((
                name,
                vec![
                    ("OwningPublisher".to_string(), 1, sz(&guid)),
                    ("Enabled".to_string(), 4, enabled.to_le_bytes().to_vec()),
                    ("Isolation".to_string(), 4, iso.to_le_bytes().to_vec()),
                    ("Type".to_string(), 4, ty.to_le_bytes().to_vec()),
                    ("ChannelAccess".to_string(), 1, sz(&access)),
                ],
            ));
        }
    }
    Some(crate::events::Provider { guid, values, refs, channels })
}

/// Driver package staging: every file the INF lists in `[SourceDisksFiles]` /
/// `[SourceDisksFiles.<arch>]` belongs in the package's store folder. Files the component only
/// projects elsewhere are taken from its WinSxS payload folder (the component folder that ships
/// the INF). Returns the number of files copied.
pub fn stage_driver_files(out: &std::path::Path, repo: &std::path::Path, dirs: &[String], arch: &str) -> Result<usize> {
    // INF file name -> component folder of the payload that ships it
    let mut comp_of_inf: std::collections::HashMap<String, String> = Default::default();
    for e in std::fs::read_dir(out.join("Windows/WinSxS")).into_iter().flatten().flatten() {
        let c = e.file_name().to_string_lossy().into_owned();
        if !c.to_ascii_lowercase().contains(".inf_") || !e.path().is_dir() {
            continue;
        }
        for f in std::fs::read_dir(e.path()).into_iter().flatten().flatten() {
            let n = f.file_name().to_string_lossy().to_ascii_lowercase();
            if n.ends_with(".inf") {
                comp_of_inf.entry(n).or_insert_with(|| c.clone());
            }
        }
    }
    let find_ci = |dir: &std::path::Path, name: &str| -> Option<std::path::PathBuf> {
        std::fs::read_dir(dir).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name)).map(|e| e.path())
    };
    let mut n = 0usize;
    for d in dirs {
        let l = d.to_ascii_lowercase();
        let Some(pos) = l.find(".inf_") else { continue };
        let inf = &l[..pos + 4];
        let dir = repo.join(d);
        let Some(text) = find_ci(&dir, inf).and_then(|p| std::fs::read(p).ok()) else { continue };
        let infp = crate::inf::Inf::from_bytes(&text);
        let mut files: Vec<String> = Vec::new();
        for sec in ["SourceDisksFiles".to_string(), format!("SourceDisksFiles.{arch}")] {
            for line in infp.section(&sec).unwrap_or_default() {
                if let Some(k) = line.key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                    && !files.iter().any(|f| f.eq_ignore_ascii_case(k))
                {
                    files.push(k.to_string());
                }
            }
        }
        let missing: Vec<&String> = files.iter().filter(|f| find_ci(&dir, f).is_none()).collect();
        if missing.is_empty() {
            continue;
        }
        let Some(comp) = comp_of_inf.get(inf).cloned() else { continue };
        let src_dir = out.join("Windows/WinSxS").join(&comp);
        for f in missing {
            if let Some(src) = find_ci(&src_dir, f) {
                let name = src.file_name().map(|x| x.to_owned()).unwrap_or_default();
                std::fs::copy(&src, dir.join(&name))?;
                add_link(out, &dir.join(&name), &src)?;
                n += 1;
            }
        }
    }
    Ok(n)
}

/// Writes a generated driver package registration below `pkg_key`
/// (`DriverDatabase\DriverPackages\<package>`): configurations merged over the existing tree
/// (values the generator does not know stay), Descriptors and Strings rewritten, the INF's
/// entries of the DeviceIds index replaced and `DriverInfFiles\<inf>\Configurations` listing the
/// configurations in model order. The DeviceIds values are named after the INF file as the package
/// spells it (`PlutonHsp2.inf`). Returns 1.
pub fn apply_drvdb(
    h: &mut lean11_hive::Hive,
    pkg_key: &str,
    inf: &str,
    inf_file: &str,
    tree: &crate::drvdb::Tree,
    ix: &crate::drvdb::Index,
) -> Result<usize> {
    use lean11_hive::RegData;
    let sz = |s: &str| RegData::sz(s);
    // configurations
    let mut cfgs: Vec<String> = Vec::new();
    for k in &tree.keys {
        let path = format!("{pkg_key}\\{}", k.path);
        h.create_key(&path)?;
        for (n, d) in &k.values {
            h.set(&path, n, d)?;
        }
        let parts: Vec<&str> = k.path.split('\\').collect();
        if parts.len() == 2 && !cfgs.iter().any(|c| c.eq_ignore_ascii_case(parts[1])) {
            cfgs.push(parts[1].to_string());
        }
    }
    let ip = format!("DriverDatabase\\DriverInfFiles\\{inf}");
    if h.key(&ip)?.is_some() && !cfgs.is_empty() {
        // the existing list keeps its order, new configurations follow in model order
        let mut list: Vec<String> = h.get(&ip, "Configurations")?.and_then(|d| d.as_multi()).unwrap_or_default().into_iter().filter(|c| !c.is_empty()).collect();
        for c in &cfgs {
            if !list.iter().any(|x| x.eq_ignore_ascii_case(c)) {
                list.push(c.clone());
            }
        }
        h.set(&ip, "Configurations", &multi_sz_data(&list))?;
    }
    // descriptors and strings
    let dk = format!("{pkg_key}\\Descriptors");
    if let Some(n) = h.key(&dk)? {
        delete_subtree(h, n)?;
    }
    h.create_key(&dk)?;
    for (id, cfg, desc, mfg) in &ix.descriptors {
        let p = format!("{dk}\\{id}");
        h.set(&p, "Configuration", &sz(cfg))?;
        h.set(&p, "Description", &sz(desc))?;
        h.set(&p, "Manufacturer", &sz(mfg))?;
    }
    let sk = format!("{pkg_key}\\Strings");
    if let Some(n) = h.key(&sk)? {
        h.retain_values(n, |_, _| false)?;
    }
    for (k, v) in &ix.strings {
        h.set(&sk, k, &sz(v))?;
    }
    // device id index: this INF's entries are replaced
    if let Some(root) = h.key("DriverDatabase\\DeviceIds")? {
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            h.retain_values(n, |name, _| !name.eq_ignore_ascii_case(inf))?;
            stack.extend(h.children(n).into_iter().map(|(_, c)| c));
        }
    }
    for (id, data) in &ix.device_ids {
        let p = format!("DriverDatabase\\DeviceIds\\{id}");
        h.set(&p, inf_file, &RegData { kind: if data.is_empty() { 0 } else { 3 }, data: data.clone() })?;
    }
    Ok(1)
}

/// `filemap-check`: parse and rebuild every `*.cdf-ms` of a directory, compare byte for byte and check the file name.
pub fn filemap_check(dir: &std::path::Path) -> Result<()> {
    use crate::filemaps;
    let mut paths: Vec<PathBuf> = Vec::new();
    for e in std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let p = e?.path();
        if p.is_file() && p.extension().is_some_and(|x| x == "cdf-ms") {
            paths.push(p);
        }
    }
    paths.sort();
    let (mut ok, mut rebuild_bad, mut name_bad) = (0usize, 0usize, 0usize);
    let mut failures: Vec<String> = Vec::new();
    for p in &paths {
        let fname = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let data = std::fs::read(p).with_context(|| format!("read {}", p.display()))?;
        let map = match filemaps::parse(&data) {
            Ok(m) => m,
            Err(e) => {
                rebuild_bad += 1;
                failures.push(format!("{fname}: parse error: {e:#}"));
                continue;
            }
        };
        let out = filemaps::build(&map);
        let mut good = true;
        if out != data {
            good = false;
            rebuild_bad += 1;
            let off = out.iter().zip(&data).position(|(a, b)| a != b).unwrap_or(out.len().min(data.len()));
            failures.push(format!("{fname}: rebuild differs at offset {off:#x} (len {} vs {}, flavor {:?})", out.len(), data.len(), map.flavor));
        }
        let want = filemaps::file_name(&map.path, map.scope);
        if want != fname {
            good = false;
            name_bad += 1;
            failures.push(format!("{fname}: name mismatch, computed {want} (path {:?}, scope {})", map.path, map.scope));
        }
        if good {
            ok += 1;
        }
    }
    log::info!("{} files, {ok} ok, {rebuild_bad} rebuild mismatches, {name_bad} name mismatches", paths.len());
    for f in failures.iter().take(10) {
        log::info!("  {f}");
    }
    Ok(())
}

/// `smi-check`: generated vs. stored SCHEMA.DAT roots.
pub fn smi_check(root: &std::path::Path, filter: Option<&str>, examples: usize) -> Result<()> {
    let hive = lean11_hive::Hive::open(
        &lean11_wim::resolve_ci(root, "Windows/System32/SMI/Store/Machine/SCHEMA.DAT").ok_or_else(|| anyhow::anyhow!("no SCHEMA.DAT"))?,
        false,
    )?;
    let man_dir = lean11_wim::resolve_ci(root, "Windows/WinSxS/Manifests").ok_or_else(|| anyhow::anyhow!("no manifests"))?;
    let man_base = crate::cbs::manifest_base(root)?;
    let files: Vec<String> = names_in(root, "Windows/WinSxS/Manifests").into_iter().collect();
    type Vals = std::collections::BTreeMap<String, (u32, Vec<u8>)>;
    fn walk(h: &lean11_hive::Hive, n: lean11_hive::NodeH, path: &str, out: &mut std::collections::BTreeMap<String, Vals>) {
        out.insert(path.to_string(), h.values(n).into_iter().map(|(k, d)| (k, (d.kind, d.data))).collect());
        for (c, cn) in h.children(n) {
            walk(h, cn, &if path.is_empty() { c } else { format!("{path}\\{c}") }, out);
        }
    }
    let mut cats: std::collections::BTreeMap<String, (usize, Vec<String>)> = Default::default();
    let (mut n_roots, mut n_equal, mut n_nomanifest) = (0usize, 0usize, 0usize);
    let pat = |p: &str| -> String {
        let parts: Vec<&str> = p.split('\\').collect();
        parts.iter().enumerate().map(|(i, x)| if i >= 2 && !matches!(*x, "restriction") { "*" } else { x }).collect::<Vec<_>>().join("\\")
    };
    for (rname, rnode) in hive.children(hive.root()) {
        if filter.is_some_and(|f| !rname.contains(f)) || !rname.starts_with("wcm://") {
            continue;
        }
        n_roots += 1;
        let q = |k: &str| rname.split(&format!("{k}=")).nth(1).and_then(|r| r.split('&').next()).unwrap_or("").to_string();
        let (version, arch) = (q("version"), q("processorArchitecture"));
        let cname = rname.trim_start_matches("wcm://").split('?').next().unwrap_or("").to_string();
        let mut compiled = None;
        for f in files.iter().filter(|f| f.starts_with(&format!("{arch}_")) && f.contains(&format!("_{version}_"))) {
            let Ok(raw) = std::fs::read(man_dir.join(f)) else { continue };
            let Ok(xml) = crate::cbs::decode_manifest(&man_base, &raw) else { continue };
            if !xml.contains(&format!("name=\"{cname}\"")) {
                continue;
            }
            // (the image's selection of security definitions: not derivable from the manifest)
            let sd_names: Vec<String> = hive
                .key(&format!("{rname}\\metadata\\securityDefinitions"))
                .ok()
                .flatten()
                .map(|n| hive.children(n).into_iter().filter_map(|(k, _)| k.split('"').nth(1).map(|x| x.replace("&#x23;", "#"))).collect())
                .unwrap_or_default();
            if let Ok(Some((n, keys))) = crate::smi::schema_tree(&xml, Some(&sd_names))
                && n.eq_ignore_ascii_case(&rname)
            {
                compiled = Some(keys);
                break;
            }
        }
        let Some(keys) = compiled else {
            n_nomanifest += 1;
            continue;
        };
        let mut actual = std::collections::BTreeMap::new();
        walk(&hive, rnode, "", &mut actual);
        let generated: std::collections::BTreeMap<String, Vals> = keys.into_iter().map(|k| (k.path, k.values.into_iter().map(|(n, t, d)| (n, (t, d))).collect())).collect();
        let mut equal = true;
        let mut add = |cat: String, ex: String| {
            let e = cats.entry(cat).or_default();
            e.0 += 1;
            if e.1.len() < examples {
                e.1.push(ex);
            }
        };
        for (p, av) in &actual {
            match generated.get(p) {
                None => {
                    equal = false;
                    add(format!("key missing  {}", pat(p)), format!("{cname}: {p}"));
                }
                Some(gv) => {
                    for (n, a) in av {
                        match gv.get(n) {
                            None => {
                                equal = false;
                                add(format!("val missing  {} :: {n}", pat(p)), format!("{cname}: {p} = {:08x} {}", a.0, hex::encode(&a.1[..a.1.len().min(40)])));
                            }
                            Some(g) if g != a => {
                                equal = false;
                                add(format!("val differs  {} :: {n}", pat(p)), format!("{cname}: {p}: ours {:08x} {} / image {:08x} {}", g.0, hex::encode(&g.1[..g.1.len().min(32)]), a.0, hex::encode(&a.1[..a.1.len().min(32)])));
                            }
                            _ => {}
                        }
                    }
                    for n in gv.keys().filter(|n| !av.contains_key(*n)) {
                        equal = false;
                        add(format!("val extra    {} :: {n}", pat(p)), format!("{cname}: {p}"));
                    }
                }
            }
        }
        for p in generated.keys().filter(|p| !actual.contains_key(*p)) {
            equal = false;
            add(format!("key extra    {}", pat(p)), format!("{cname}: {p}"));
        }
        if equal {
            n_equal += 1;
        }
    }
    log::info!("{n_roots} roots, {n_equal} equal, {n_nomanifest} without manifest");
    let mut v: Vec<_> = cats.into_iter().collect();
    v.sort_by_key(|(_, (n, _))| std::cmp::Reverse(*n));
    for (c, (n, ex)) in v {
        log::info!("{n:6} {c}");
        for e in ex {
            log::info!("         {e}");
        }
    }
    Ok(())
}

/// `drvdb-check`: generated vs. stored `DriverPackages\<pkg>\Configurations` of every package.
pub fn drvdb_check(root: &std::path::Path, filter: Option<&str>, examples: usize) -> Result<()> {
    use crate::inf::Inf;
    use lean11_hive::RegData;
    let repo = lean11_wim::resolve_ci(root, "Windows/System32/DriverStore/FileRepository").context("no FileRepository")?;
    let inf_dir = lean11_wim::resolve_ci(root, "Windows/INF");
    let find_ci = |dir: &std::path::Path, name: &str| -> Option<std::path::PathBuf> {
        std::fs::read_dir(dir).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name)).map(|e| e.path())
    };
    let load = |name: &str| -> Option<std::rc::Rc<Inf>> { inf_dir.as_ref().and_then(|d| find_ci(d, name)).and_then(|p| std::fs::read(p).ok()).map(|b| std::rc::Rc::new(Inf::from_bytes(&b))) };
    let mut cats: std::collections::BTreeMap<String, (usize, Vec<String>)> = Default::default();
    let (mut n_pkg, mut n_ok) = (0usize, 0usize);
    let show = |d: &RegData| -> String {
        match d.kind & 0xffff {
            1 | 2 => format!("{:x}:{:?}", d.kind, String::from_utf16_lossy(&d.data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()).trim_end_matches('\0')),
            7 => format!("{:x}:{:?}", d.kind, String::from_utf16_lossy(&d.data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()).trim_end_matches('\0').split('\0').collect::<Vec<_>>()),
            4 if d.data.len() == 4 => format!("{:x}:0x{:x}", d.kind, u32::from_le_bytes(d.data[..4].try_into().unwrap())),
            _ => format!("{:x}:{}", d.kind, d.data.iter().take(24).map(|b| format!("{b:02x}")).collect::<String>()),
        }
    };
    for hive_name in ["SYSTEM", "DRIVERS"] {
        let Some(src) = lean11_wim::resolve_ci(root, &format!("Windows/System32/config/{hive_name}")) else { continue };
        let h = lean11_hive::Hive::open(&src, false)?;
        let Some(dp) = h.key("DriverDatabase\\DriverPackages")? else { continue };
        let arch = match h.get("DriverDatabase", "Architecture")?.and_then(|d| d.as_dword()) {
            Some(0) => "x86",
            Some(12) => "arm64",
            _ => "amd64",
        };
        // DeviceIds index: inf -> [(id, data)]
        let mut dev_ids: std::collections::HashMap<String, Vec<(String, Vec<u8>)>> = Default::default();
        if let Some(di) = h.key("DriverDatabase\\DeviceIds")? {
            let mut stack = vec![(String::new(), di)];
            while let Some((p, n)) = stack.pop() {
                for (vn, d) in h.values(n) {
                    dev_ids.entry(vn.to_ascii_lowercase()).or_default().push((p.clone(), d.data));
                }
                for (cn, c) in h.children(n) {
                    stack.push((if p.is_empty() { cn } else { format!("{p}\\{cn}") }, c));
                }
            }
        }
        for (pkg, node) in h.children(dp) {
            if filter.is_some_and(|f| !pkg.to_ascii_lowercase().contains(&f.to_ascii_lowercase())) {
                continue;
            }
            let Some(inf_name) = h.value(node, "")?.and_then(|d| d.as_string()).map(|s| s.trim_end_matches('\0').to_string()) else { continue };
            let Some(text) = find_ci(&repo.join(&pkg), &inf_name).and_then(|p| std::fs::read(p).ok()) else { continue };
            let inf = Inf::from_bytes(&text);
            let legacy = h.value(node, "Version")?.is_some_and(|d| d.data.len() == 48 && d.data[40..].iter().any(|b| *b != 0));
            let generator = crate::drvdb::Gen { inf_name: inf_name.to_ascii_lowercase(), inf: &inf, load: &load, arch, legacy };
            if h.key(&format!("DriverDatabase\\DriverPackages\\{pkg}\\Configurations"))?.is_none() {
                continue;
            }
            let tree = generator.tree();
            // actual tree
            let mut actual: std::collections::BTreeMap<String, (String, Vec<(String, RegData)>)> = Default::default();
            if let Some(c) = h.key(&format!("DriverDatabase\\DriverPackages\\{pkg}\\Configurations"))? {
                let mut stack = vec![("Configurations".to_string(), c)];
                while let Some((p, n)) = stack.pop() {
                    actual.insert(p.to_ascii_lowercase(), (p.clone(), h.values(n)));
                    for (cn, cnode) in h.children(n) {
                        stack.push((format!("{p}\\{cn}"), cnode));
                    }
                }
            }
            let mut gen_map: std::collections::BTreeMap<String, (String, Vec<(String, RegData)>)> = Default::default();
            if !tree.keys.is_empty() {
                gen_map.insert("configurations".into(), ("Configurations".into(), Vec::new()));
            }
            for k in &tree.keys {
                // DRIVERS keeps only some configurations of a package: compare those
                let cfg_key: String = k.path.split('\\').take(2).collect::<Vec<_>>().join("\\").to_ascii_lowercase();
                if hive_name == "DRIVERS" && k.path.contains('\\') && !actual.contains_key(&cfg_key) {
                    continue;
                }
                gen_map.insert(k.path.to_ascii_lowercase(), (k.path.clone(), k.values.clone()));
            }
            n_pkg += 1;
            let mut bad = false;
            let hp = &hive_name[..1];
            let cat_of = |path: &str, name: Option<&str>| -> String {
                let parts: Vec<&str> = path.split('\\').collect();
                match (parts.get(2), name) {
                    (None, Some(n)) => format!("{hp}:cfg.{n}"),
                    (None, None) => format!("{hp}:cfgkey"),
                    (Some(s), _) => format!("{hp}:{s}"),
                }
            };
            let mut note = |cat: String, msg: String| {
                let e = cats.entry(cat).or_default();
                e.0 += 1;
                if e.1.len() < examples {
                    e.1.push(msg);
                }
            };
            for (lk, (p, vals)) in &actual {
                match gen_map.get(lk) {
                    None => {
                        bad = true;
                        note(format!("{} key-", cat_of(p, None)), format!("{pkg}\\{p}"));
                    }
                    Some((_, gv)) => {
                        for (n, d) in vals {
                            match gv.iter().find(|(gn, _)| gn.eq_ignore_ascii_case(n)) {
                                None => {
                                    bad = true;
                                    note(format!("{} val-", cat_of(p, Some(n))), format!("{pkg}\\{p} :: {n} = {}", show(d)));
                                }
                                Some((_, g)) if g.kind != d.kind || g.data != d.data => {
                                    bad = true;
                                    note(format!("{} valchg", cat_of(p, Some(n))), format!("{pkg}\\{p} :: {n} = {} (gen {})", show(d), show(g)));
                                }
                                _ => {}
                            }
                        }
                        for (n, g) in gv {
                            if !vals.iter().any(|(an, _)| an.eq_ignore_ascii_case(n)) {
                                bad = true;
                                note(format!("{} val+", cat_of(p, Some(n))), format!("{pkg}\\{p} :: {n} = {}", show(g)));
                            }
                        }
                    }
                }
            }
            for (lk, (p, _)) in &gen_map {
                if !actual.contains_key(lk) {
                    bad = true;
                    note(format!("{} key+", cat_of(p, None)), format!("{pkg}\\{p}"));
                }
            }
            if hive_name == "SYSTEM" {
                let ix = generator.index();
                // descriptors
                let mut act_d: std::collections::BTreeMap<String, Vec<(String, RegData)>> = Default::default();
                if let Some(dn) = h.key(&format!("DriverDatabase\\DriverPackages\\{pkg}\\Descriptors"))? {
                    let mut stack = vec![(String::new(), dn)];
                    while let Some((p, n)) = stack.pop() {
                        let v = h.values(n);
                        if !v.is_empty() {
                            act_d.insert(p.to_ascii_lowercase(), v);
                        }
                        for (cn, c) in h.children(n) {
                            stack.push((if p.is_empty() { cn } else { format!("{p}\\{cn}") }, c));
                        }
                    }
                }
                for (id, cfg, desc, mfg) in &ix.descriptors {
                    match act_d.remove(&id.to_ascii_lowercase()) {
                        None => {
                            bad = true;
                            note(format!("{hp}:Descriptors key+"), format!("{pkg} {id}"));
                        }
                        Some(v) => {
                            let g = |n: &str| v.iter().find(|(x, _)| x.eq_ignore_ascii_case(n)).map(|(_, d)| show(d)).unwrap_or_default();
                            for (n, want) in [("Configuration", cfg), ("Description", desc), ("Manufacturer", mfg)] {
                                let w = show(&RegData::sz(want));
                                if g(n) != w {
                                    bad = true;
                                    note(format!("{hp}:Descriptors {n}"), format!("{pkg} {id}: {} (gen {w})", g(n)));
                                }
                            }
                        }
                    }
                }
                for (id, _) in act_d {
                    bad = true;
                    note(format!("{hp}:Descriptors key-"), format!("{pkg} {id}"));
                }
                // device ids
                let mut act_i: Vec<(String, Vec<u8>)> = dev_ids.get(&inf_name.to_ascii_lowercase()).cloned().unwrap_or_default();
                for (id, data) in &ix.device_ids {
                    match act_i.iter().position(|(a, _)| a.eq_ignore_ascii_case(id)) {
                        None => {
                            bad = true;
                            note(format!("{hp}:DeviceIds +"), format!("{pkg} {id}"));
                        }
                        Some(i) => {
                            let (_, a) = act_i.remove(i);
                            if a != *data {
                                bad = true;
                                note(format!("{hp}:DeviceIds valchg"), format!("{pkg} {id}: {:02x?} (gen {:02x?})", a, data));
                            }
                        }
                    }
                }
                for (id, _) in act_i {
                    bad = true;
                    note(format!("{hp}:DeviceIds -"), format!("{pkg} {id}"));
                }
                // strings
                if let Some(sn) = h.key(&format!("DriverDatabase\\DriverPackages\\{pkg}\\Strings"))? {
                    let v = h.values(sn);
                    for (n, _) in &v {
                        if !ix.strings.iter().any(|(k, _)| k.eq_ignore_ascii_case(n)) {
                            bad = true;
                            note(format!("{hp}:Strings -"), format!("{pkg} {n}"));
                        }
                    }
                    for (k, _) in &ix.strings {
                        if !v.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)) {
                            bad = true;
                            note(format!("{hp}:Strings +"), format!("{pkg} {k}"));
                        }
                    }
                }
            }
            if !bad {
                n_ok += 1;
            }
        }
    }
    log::info!("{n_ok} of {n_pkg} packages match");
    let mut v: Vec<_> = cats.into_iter().collect();
    v.sort_by_key(|b| std::cmp::Reverse(b.1.0));
    for (c, (n, ex)) in v {
        log::info!("{n:6} {c}");
        for e in ex {
            log::info!("         {e}");
        }
    }
    Ok(())
}

/// One INF AddReg line `root, subkey, value, flags, data…` with root HKLM (SYSTEM / SOFTWARE
/// hive); HKR and other roots belong to device keys and are not applied offline. Flags: type
/// (0 SZ, 1 BINARY, 0x10000 MULTI_SZ, 0x20000 EXPAND_SZ, 0x10001 DWORD, 0x20001 NONE, else the
/// high word with bit 0 = raw type), 0x2 NOCLOBBER, 0x4 DELVAL, 0x8 APPEND, 0x10 KEYONLY,
/// 0x20 OVERWRITEONLY. Returns the number of values written.
pub fn apply_inf_addreg(
    sys: &mut lean11_hive::Hive,
    sw: &mut lean11_hive::Hive,
    ccs: &str,
    line: &crate::inf::InfLine,
    strings: &std::collections::HashMap<String, String>,
    owner: &str,
    removed: &[RemovedReg],
) -> Result<usize> {
    use crate::inf::subst;
    use lean11_hive::RegData;
    let f = |i: usize| line.fields.get(i).map(|x| subst(x, strings)).unwrap_or_default();
    let root = f(0).to_ascii_uppercase();
    // HKCR = HKLM\SOFTWARE\Classes, its PnP resources are listed under Registry\HKCR (24H2:
    // AppID\SysFxUi.DLL through microsoft_bluetooth_a2dp_src.inf)
    let hkcr = root == "HKCR" || root == "HKEY_CLASSES_ROOT";
    if !hkcr && root != "HKLM" && root != "HKEY_LOCAL_MACHINE" {
        return Ok(0);
    }
    let sub_inf = f(1);
    let sub = if hkcr { format!("SOFTWARE\\Classes\\{}", sub_inf.trim_start_matches('\\')) } else { sub_inf.clone() };
    // PnP resource ownership of the value: the reflected INF moves to the front of
    // Setup\PnpResources\Registry\HKLM\<key as the INF names it>\<value>\Owners (DISM 25H2:
    // ks.inf KS.Registration MediaCategories through usbaudio2, wdma_usb, a2dp_src; 24H2 creates them)
    let flags0 = {
        let t = f(3);
        let t = t.trim().to_string();
        if t.is_empty() { 0 } else if let Some(x) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) { u32::from_str_radix(x, 16).unwrap_or(0) } else { t.parse().unwrap_or(0) }
    };
    let name = f(2);
    let sub_l = sub.to_ascii_lowercase();
    if !owner.is_empty()
        && flags0 & 0x14 == 0
        && ["system", "software"].iter().any(|r| sub_l == *r || sub_l.starts_with(&format!("{r}\\")))
        && sub_l.trim_end_matches('\\') != "software\\microsoft\\windows\\currentversion\\runonce"
    {
        let pr = format!("Microsoft\\Windows\\CurrentVersion\\Setup\\PnpResources\\Registry\\{}", if hkcr { "HKCR" } else { "HKLM" });
        // (the default value's entry is named " "; "/" stands for the key itself)
        let k = format!("{pr}\\{}\\{}", sub_inf.trim_matches('\\'), if name.is_empty() { " " } else { &name });
        let prev = sw.get(&k, "Owners")?;
        // a value the image already has when an INF first claims it keeps an unknown owner "*"
        // after the INF (24H2 MediaCategories of ks.inf: [.., hdaudio.inf, "*"]; 26H2, where
        // the reflect creates them, without)
        let pre_existing = prev.is_none() && {
            let st = |p: &str, pre: &str| p.get(..pre.len()).filter(|h| h.eq_ignore_ascii_case(pre)).map(|_| p[pre.len()..].trim_start_matches('\\').to_string());
            let target = if let Some(r) = st(&sub, "SYSTEM\\CurrentControlSet") {
                Some((true, if r.is_empty() { ccs.to_string() } else { format!("{ccs}\\{r}") }))
            } else if let Some(r) = st(&sub, "SYSTEM") {
                Some((true, r))
            } else {
                st(&sub, "SOFTWARE").map(|r| (false, r))
            };
            // (also when the old components' registry removal took it already: in DISM that
            // removal runs after the reflects)
            let was_removed = |hv: &str, path: &str| removed.iter().any(|r| r.hive == hv && r.path.eq_ignore_ascii_case(path) && r.value.as_deref().is_some_and(|v| v.eq_ignore_ascii_case(&name)));
            match target {
                Some((true, path)) => sys.get(&path, &name)?.is_some() || was_removed("SYSTEM", &path),
                Some((false, path)) => sw.get(&path, &name)?.is_some() || was_removed("SOFTWARE", &path),
                None => false,
            }
        };
        let mut list: Vec<String> = prev.and_then(|d| d.as_multi()).unwrap_or_default().into_iter().filter(|x| !x.is_empty()).collect();
        let me = list.iter().find(|x| x.eq_ignore_ascii_case(owner)).cloned().unwrap_or_else(|| owner.to_string());
        list.retain(|x| !x.eq_ignore_ascii_case(owner));
        list.insert(0, me);
        if pre_existing {
            list.push("*".to_string());
        }
        sw.set(&k, "Owners", &multi_sz_data(&list))?;
    }
    let strip = |p: &str, pre: &str| p.get(..pre.len()).filter(|h| h.eq_ignore_ascii_case(pre)).map(|_| p[pre.len()..].trim_start_matches('\\').to_string());
    let (h, path) = if let Some(r) = strip(&sub, "SYSTEM\\CurrentControlSet") {
        (&mut *sys, if r.is_empty() { ccs.to_string() } else { format!("{ccs}\\{r}") })
    } else if let Some(r) = strip(&sub, "SYSTEM") {
        (&mut *sys, r)
    } else if let Some(r) = strip(&sub, "SOFTWARE") {
        (&mut *sw, r)
    } else {
        return Ok(0);
    };
    // RunOnce entries of driver INFs are not applied offline (DISM writes none of ks.inf's
    // StreamingDeviceSetup commands)
    if path.to_ascii_lowercase().trim_end_matches('\\') == "microsoft\\windows\\currentversion\\runonce" {
        return Ok(0);
    }
    let name = f(2);
    let flags = {
        let t = f(3);
        let t = t.trim();
        if t.is_empty() { 0 } else if let Some(x) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) { u32::from_str_radix(x, 16).unwrap_or(0) } else { t.parse().unwrap_or(0) }
    };
    if flags & 0x10 != 0 {
        h.create_key(&path)?;
        return Ok(0);
    }
    if flags & 0x4 != 0 {
        if let Some(n) = h.key(&path)? {
            h.retain_values(n, |k, _| !k.eq_ignore_ascii_case(&name))?;
        }
        return Ok(0);
    }
    let existing = h.get(&path, &name)?;
    if (flags & 0x2 != 0 && existing.is_some()) || (flags & 0x20 != 0 && existing.is_none()) {
        return Ok(0);
    }
    let utf16z = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() };
    let rest: Vec<String> = (4..line.fields.len()).map(f).collect();
    let bytes = || -> Vec<u8> { rest.iter().filter_map(|b| u8::from_str_radix(b.trim().trim_start_matches("0x"), 16).ok()).collect() };
    let num = |t: &str| -> u32 {
        let t = t.trim();
        if let Some(x) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) { u32::from_str_radix(x, 16).unwrap_or(0) } else { t.parse::<i64>().map(|v| v as u32).unwrap_or(0) }
    };
    let ty = flags & 0xFFFF_0001;
    let data = match ty {
        0 => RegData { kind: 1, data: utf16z(rest.first().map(String::as_str).unwrap_or("")) },
        0x2_0000 => RegData { kind: 2, data: utf16z(rest.first().map(String::as_str).unwrap_or("")) },
        0x1_0000 => {
            let mut list: Vec<String> = if flags & 0x8 != 0 { existing.as_ref().and_then(|d| d.as_multi()).unwrap_or_default().into_iter().filter(|x| !x.is_empty()).collect() } else { Vec::new() };
            for x in &rest {
                if !(flags & 0x8 != 0 && list.iter().any(|e| e.eq_ignore_ascii_case(x))) {
                    list.push(x.clone());
                }
            }
            multi_sz_data(&list)
        }
        0x1_0001 => {
            // a DWORD is a number, or 4 little-endian byte fields
            if rest.len() >= 4 { RegData { kind: 4, data: bytes() } } else { RegData::dword(num(rest.first().map(String::as_str).unwrap_or("0"))) }
        }
        1 => RegData { kind: 3, data: bytes() },
        0x2_0001 => RegData { kind: 0, data: bytes() },
        t if t & 1 != 0 => RegData { kind: t >> 16, data: bytes() },
        _ => return Ok(0),
    };
    h.set(&path, &name, &data)?;
    Ok(1)
}

/// `configs` (install section names, possibly decorated) ordered as the INF's models list them:
/// [Manufacturer] entries -> model sections (`<models>.NT<arch>` if present) -> install section
/// of each model line; configurations no model names keep their order at the end.
pub fn model_order(inf: &crate::inf::Inf, configs: &[String], arch: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let matches = |c: &str, base: &str| {
        let (c, b) = (c.to_ascii_lowercase(), base.to_ascii_lowercase());
        c == b || c.strip_prefix(&b).is_some_and(|r| r.starts_with('.'))
    };
    for m in inf.section("Manufacturer").unwrap_or_default() {
        let Some(models) = m.fields.first() else { continue };
        let decorations: Vec<&String> = m.fields.iter().skip(1).collect();
        let mut secs: Vec<String> = Vec::new();
        for d in &decorations {
            let dl = d.to_ascii_lowercase();
            if dl.starts_with(&format!("nt{arch}")) || dl == "nt" || dl.starts_with("nt.") {
                secs.push(format!("{models}.{d}"));
            }
        }
        if secs.is_empty() {
            secs.push(models.clone());
        }
        for sec in secs {
            for line in inf.section(&sec).unwrap_or_default() {
                let Some(install) = line.fields.first() else { continue };
                for c in configs {
                    if matches(c, install) && !out.iter().any(|o| o.eq_ignore_ascii_case(c)) {
                        out.push(c.clone());
                    }
                }
            }
        }
    }
    for c in configs {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(c)) {
            out.push(c.clone());
        }
    }
    out
}

/// Driver configuration as DISM's reflect passes do it (docs/re/driver-servicing.md), services
/// part: the critical pass configures the active configurations of every updated INF, then every
/// package whose active configurations include an updated INF is reflected with those
/// configurations. Each configuration's `<cfg>.Services` (with Include/Needs) runs its AddService
/// lines: DisplayName/Description become `@<inf>,%token%;<text>` with the text from the reflected
/// INF's own [Strings], or for a section of an included INF from its localized
/// DriverStore\<lang>\<inf>_loc (unless SPSVCINST_NOCLOBBER_* keeps an existing value).
pub fn write_driver_config(root: &std::path::Path, out: &std::path::Path, order: &[String], removed: &[RemovedReg], declared: &[DeclaredReg]) -> Result<String> {
    use crate::inf::{self, Inf};
    use lean11_hive::RegData;
    let repo = out.join("Windows/System32/DriverStore/FileRepository");
    let deleted = std::fs::read_to_string(out.join("DELETED.txt")).unwrap_or_default();
    let inf_of = |store: &str| -> String { store.rsplitn(3, '_').nth(2).unwrap_or(store).to_ascii_lowercase() };
    let gone: Vec<String> = deleted.lines().filter_map(|l| l.strip_prefix("Windows/System32/DriverStore/FileRepository/")).filter(|r| !r.contains('/')).map(str::to_string).collect();
    let kept = kept_driver_predecessors(root, &repo, &gone);
    let image_arch = {
        let sys = lean11_hive::Hive::open(&out.join("Windows/System32/config/SYSTEM"), false)?;
        match sys.get("DriverDatabase", "Architecture")?.and_then(|d| d.as_dword()) {
            Some(0) => "x86",
            Some(12) => "arm64",
            _ => "amd64",
        }
    };
    // updated INF -> new store folder (native packages that replace an old one)
    let mut updated: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    // (store folders in name order: one folder per INF is chosen the same way every run)
    let mut repo_dirs: Vec<String> = std::fs::read_dir(&repo).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    repo_dirs.sort();
    for d in repo_dirs.iter().cloned() {
        if d.to_ascii_lowercase().contains(&format!(".inf_{image_arch}_")) && (gone.iter().any(|g| inf_of(g) == inf_of(&d)) || kept.contains_key(&d)) {
            updated.insert(inf_of(&d), d);
        }
    }
    // driver families new to the image (no store folder of the INF in the base): their own INF
    // is loaded from the new folder; configured ones (register_new_driver_packages) reflect too
    let base_dirs: Vec<String> = lean11_wim::resolve_ci(root, "Windows/System32/DriverStore/FileRepository")
        .and_then(|d| std::fs::read_dir(d).ok())
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let mut fresh: Vec<(String, String)> = Vec::new();
    for d in repo_dirs.iter().cloned() {
        if d.to_ascii_lowercase().contains(&format!(".inf_{image_arch}_")) && !updated.contains_key(&inf_of(&d)) && !base_dirs.iter().any(|b| inf_of(b) == inf_of(&d)) {
            updated.insert(inf_of(&d), d.clone());
            fresh.push((inf_of(&d), d));
        }
    }
    fresh.sort();
    if updated.is_empty() {
        return Ok("no driver packages updated".into());
    }
    // image language: the DriverStore language folder other than en-US if there is one
    let ds = lean11_wim::resolve_ci(root, "Windows/System32/DriverStore");
    let langs: Vec<String> = ds.as_ref().and_then(|d| std::fs::read_dir(d).ok()).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.len() == 5 && n.as_bytes()[2] == b'-').collect();
    let lang = langs.iter().find(|l| !l.eq_ignore_ascii_case("en-US")).or(langs.first()).cloned();
    let find_ci = |dir: &std::path::Path, name: &str| -> Option<std::path::PathBuf> {
        std::fs::read_dir(dir).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name)).map(|e| e.path())
    };
    let inf_dir = lean11_wim::resolve_ci(root, "Windows/INF");
    let cache: std::cell::RefCell<std::collections::HashMap<String, Option<std::rc::Rc<Inf>>>> = Default::default();
    let load = |name: &str| -> Option<std::rc::Rc<Inf>> {
        let l = name.to_ascii_lowercase();
        if let Some(v) = cache.borrow().get(&l) {
            return v.clone();
        }
        let path = match updated.get(&l) {
            Some(d) => find_ci(&repo.join(d), &l),
            None => inf_dir.as_ref().and_then(|d| find_ci(d, &l)),
        };
        let v = path.and_then(|p| std::fs::read(p).ok()).map(|b| std::rc::Rc::new(Inf::from_bytes(&b)));
        cache.borrow_mut().insert(l, v.clone());
        v
    };
    let loc_cache: std::cell::RefCell<std::collections::HashMap<String, std::collections::HashMap<String, String>>> = Default::default();
    let loc = |name: &str| -> std::collections::HashMap<String, String> {
        let l = name.to_ascii_lowercase();
        if let Some(v) = loc_cache.borrow().get(&l) {
            return v.clone();
        }
        let mut m = std::collections::HashMap::new();
        if let Some(lang) = &lang {
            let file = format!("{l}_loc");
            let p = find_ci(&out.join("Windows/System32/DriverStore").join(lang), &file).or_else(|| ds.as_ref().and_then(|d| find_ci(&d.join(lang), &file)));
            if let Some(b) = p.and_then(|p| std::fs::read(p).ok()) {
                let li = Inf::parse(&format!("[Strings]\n{}", inf::decode(&b)));
                for (_, lines) in &li.sections {
                    for x in lines {
                        if let (Some(k), Some(v)) = (&x.key, x.fields.first()) {
                            m.insert(k.to_ascii_lowercase(), v.clone());
                        }
                    }
                }
            }
        }
        loc_cache.borrow_mut().insert(l, m.clone());
        m
    };
    // active configurations of the base image (SYSTEM node first, then DRIVERS)
    let multi = |d: &RegData| -> Vec<String> { d.as_multi().unwrap_or_default().into_iter().filter(|x| !x.is_empty()).collect() };
    let mut reflects: Vec<(String, Vec<String>)> = Vec::new();
    let mut active_pkg: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut dependents: Vec<(String, Vec<String>)> = Vec::new();
    for hive_name in ["SYSTEM", "DRIVERS"] {
        let Some(src) = lean11_wim::resolve_ci(root, &format!("Windows/System32/config/{hive_name}")) else { continue };
        let h = lean11_hive::Hive::open(&src, false)?;
        let Some(dif) = h.key("DriverDatabase\\DriverInfFiles")? else { continue };
        let mut infs: Vec<(String, lean11_hive::NodeH)> = h.children(dif);
        infs.sort_by_key(|(n, _)| n.to_ascii_lowercase());
        let mut deps_here = Vec::new();
        for (name, node) in infs {
            let l = name.to_ascii_lowercase();
            let configs = h.value(node, "Configurations")?.map(|d| multi(&d)).unwrap_or_default();
            if configs.is_empty() {
                continue;
            }
            if updated.contains_key(&l) {
                reflects.push((l, configs));
                continue;
            }
            let Some(active) = h.value(node, "Active")?.and_then(|d| d.as_string()) else { continue };
            let active = active.trim_end_matches('\0').to_string();
            active_pkg.insert(l.clone(), active.clone());
            let filtered: Vec<String> = configs
                .into_iter()
                .filter(|c| {
                    h.get(&format!("DriverDatabase\\DriverPackages\\{active}\\Configurations\\{c}"), "IncludedInfs")
                        .ok()
                        .flatten()
                        .map(|d| multi(&d))
                        .unwrap_or_default()
                        .iter()
                        .any(|i| updated.contains_key(&i.to_ascii_lowercase()))
                })
                .collect();
            if !filtered.is_empty() {
                deps_here.push((l, filtered));
            }
        }
        dependents.extend(deps_here);
    }
    for hive_name in ["SYSTEM", "DRIVERS"] {
        let p = out.join("Windows/System32/config").join(hive_name);
        if !p.exists() {
            continue;
        }
        let h = lean11_hive::Hive::open(&p, false)?;
        for (inf, _) in &fresh {
            let Some(node) = h.key(&format!("DriverDatabase\\DriverInfFiles\\{inf}"))? else { continue };
            let configs = h.value(node, "Configurations")?.map(|d| multi(&d)).unwrap_or_default();
            if !configs.is_empty() && !reflects.iter().any(|(n, _)| n == inf) {
                reflects.push((inf.clone(), configs));
            }
        }
    }
    // critical reflects in the order CBS hands the driver updates over (the update's package tree
    // depth-first, each .mum's <driver> order: `order`), INFs that bring a device setup class the
    // image does not have yet first (class-only INFs such as c_thermal, then drivers with a new
    // class); dependent reflects follow alphabetically (docs/re/driver-servicing.md)
    {
        let base_sys = lean11_wim::resolve_ci(root, "Windows/System32/config/SYSTEM").map(|p| lean11_hive::Hive::open(&p, false)).transpose()?;
        let base_ccs = match &base_sys {
            Some(h) => format!("ControlSet{:03}", h.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1)),
            None => "ControlSet001".to_string(),
        };
        let mut tier: std::collections::HashMap<String, u8> = std::collections::HashMap::new();
        for (name, _) in &reflects {
            let t = match load(name) {
                Some(p) => {
                    let guid = p.section("Version").unwrap_or_default().iter().find(|l| l.key.as_deref().is_some_and(|k| k.eq_ignore_ascii_case("ClassGuid"))).and_then(|l| l.fields.first().cloned());
                    let installs_class = p.section("ClassInstall32").is_some() || p.section("ClassInstall32.NT").is_some() || p.section(&format!("ClassInstall32.NT{image_arch}")).is_some();
                    let new_class = match (&guid, &base_sys) {
                        (Some(g), Some(h)) => h.key(&format!("{base_ccs}\\Control\\Class\\{}", g.trim()))?.is_none(),
                        _ => false,
                    };
                    if installs_class && new_class {
                        if p.section("Manufacturer").is_none_or(|s| s.is_empty()) { 0 } else { 1 }
                    } else {
                        2
                    }
                }
                None => 2,
            };
            tier.insert(name.clone(), t);
        }
        reflects.sort_by_key(|(n, _)| (tier.get(n).copied().unwrap_or(2), order.iter().position(|x| x.eq_ignore_ascii_case(n)).unwrap_or(usize::MAX), n.clone()));
        // (report: the reflect order, to compare with DISM's setupapi.offline.log)
        let report: String = reflects
            .iter()
            .map(|(n, _)| format!("C\t{n}\t{}\t{}\n", tier.get(n).copied().unwrap_or(2), order.iter().position(|x| x.eq_ignore_ascii_case(n)).map_or(-1, |p| p as i64)))
            .chain(dependents.iter().map(|(n, _)| format!("D\t{n}\t\t\n")))
            .collect();
        let _ = std::fs::write(out.join("REFLECT-ORDER.tsv"), report);
    }
    let mut sys = lean11_hive::Hive::open(&out.join("Windows/System32/config/SYSTEM"), true)?;
    let mut sw = lean11_hive::Hive::open(&out.join("Windows/System32/config/SOFTWARE"), true)?;
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    let (mut n_svc, mut n_cfg, mut n_reg) = (0usize, 0usize, 0usize);
    let mut providers: Vec<(String, crate::events::Provider)> = Vec::new();

    let mut seen_prov: std::collections::HashSet<String> = std::collections::HashSet::new();
    // a new device setup class (Register Driver Package: "Configure Device Setup Class"): class
    // key from [ClassInstall32] (c_thermal, c_midi), its filters, properties and services
    let mut n_class = 0usize;
    {
        let mut fresh_order: Vec<&(String, String)> = fresh.iter().collect();
        fresh_order.sort_by_key(|(i, _)| reflects.iter().position(|(r, _)| r == i).unwrap_or(usize::MAX));
        for (inf_name, dir) in fresh_order {
            let Some(p) = load(inf_name) else { continue };
            if configure_new_class(&mut sys, &mut sw, &ccs, inf_name, dir, &p, image_arch)? {
                n_class += 1;
            }
        }
        // (a renewed INF may bring a class the image lacks as well; configure_new_class leaves
        // existing classes alone)
        let mut renewed: Vec<(&String, &String)> = updated.iter().filter(|(i, _)| !fresh.iter().any(|(f, _)| f == *i)).collect();
        renewed.sort();
        for (inf_name, dir) in renewed {
            let Some(p) = load(inf_name) else { continue };
            if configure_new_class(&mut sys, &mut sw, &ccs, inf_name, dir, &p, image_arch)? {
                n_class += 1;
            }
        }
        // the critical reflect of an INF that installs a class the image has: "Updating existing
        // class" (24H2 c_generic, c_nvmedisk, c_primitive, c_thermal: c_nvmedisk 26100.4484's
        // ClassDesc "@c_nvmedisk.inf,%ClassDesc%;Storage disks")
        // (class-only INFs have no configurations to reflect: every INF of the update's driver
        // list that installs a class counts)
        let mut seen_cls: std::collections::HashSet<String> = Default::default();
        for inf_name in reflects.iter().map(|(n, _)| n.clone()).chain(order.iter().cloned()) {
            if !seen_cls.insert(inf_name.to_ascii_lowercase()) {
                continue;
            }
            let Some(p) = load(&inf_name) else { continue };
            update_existing_class(&mut sys, &mut sw, &ccs, &inf_name, &p, image_arch)?;
        }
    }
    for (pinf, configs) in reflects.iter().chain(dependents.iter()) {
        let Some(p) = load(pinf) else { continue };
        let pstrings = p.strings();
        // configurations in model order ([Manufacturer] -> models -> install sections), each
        // service added once per reflect (the first model that installs it wins)
        let ordered = model_order(&p, configs, image_arch);
        let mut added: std::collections::HashSet<String> = std::collections::HashSet::new();
        for c in &ordered {
            let loader = |n: &str| load(n);
            // global registry of the install section (HKLM AddReg, also of Include/Needs sections)
            if p.section(c).is_some() {
                for (yinf, ysec) in inf::needed_sections(pinf, &p, c, &loader) {
                    let Some(y) = (if yinf == *pinf { Some(p.clone()) } else { load(&yinf) }) else { continue };
                    let ystrings = y.strings();
                    for rs in y.directive_values(&ysec, "AddReg") {
                        for line in y.section(&rs).unwrap_or_default() {
                            n_reg += apply_inf_addreg(&mut sys, &mut sw, &ccs, line, ystrings, pinf, removed)?;
                        }
                    }
                }
            }
            // event providers of the configuration (AddEventProvider in <cfg>.Events + Needs)
            let esec = format!("{c}.Events");
            if p.section(&esec).is_some() {
                for (yinf, ysec) in inf::needed_sections(pinf, &p, &esec, &loader) {
                    let Some(y) = (if yinf == *pinf { Some(p.clone()) } else { load(&yinf) }) else { continue };
                    let folder = updated.get(&yinf).cloned().or_else(|| active_pkg.get(&yinf).cloned()).unwrap_or_default();
                    for line in y.directives(&ysec, "AddEventProvider") {
                        if let Some(prov) = inf_event_provider(&y, line, &folder)
                            && seen_prov.insert(prov.guid.clone())
                        {
                            providers.push((pinf.clone(), prov));
                        }
                    }
                }
            }
            // PnP lockdown: every file the configuration copies outside the driver store (CopyFiles
            // of the install section and its Include/Needs) moves the reflected INF to the front
            // of Setup\PnpLockdownFiles\<path>\Owners, in critical and dependent reflects alike
            // (25H2: input.inf -> hidclass/hidusb/hidparse, keyboard.inf -> i8042prt, pci.inf ->
            // pci.sys, usbaudio2/wdma_usb/wdmaudio/a2dp_src -> drmk.sys; 24H2 smrdisk/virtdisk/
            // wstorflt -> disk.sys)
            if p.section(c).is_some() {
                for (yinf, ysec) in inf::needed_sections(pinf, &p, c, &loader) {
                    let Some(y) = (if yinf == *pinf { Some(p.clone()) } else { load(&yinf) }) else { continue };
                    for f in inf_copied_files(&y, &ysec) {
                        let lk = format!("Microsoft\\Windows\\CurrentVersion\\Setup\\PnpLockdownFiles\\{f}");
                        if let Some(ln) = sw.key(&lk)?
                            && let Some(cur) = sw.value(ln, "Owners")?.filter(|d| d.kind == 7)
                        {
                            let list = multi(&cur);
                            let me = list.iter().find(|x| x.eq_ignore_ascii_case(pinf)).cloned().unwrap_or_else(|| pinf.clone());
                            let mut new_list = vec![me];
                            new_list.extend(list.iter().filter(|x| !x.eq_ignore_ascii_case(pinf)).cloned());
                            if new_list != list {
                                sw.set_at(ln, "Owners", &multi_sz_data(&new_list))?;
                            }
                        }
                    }
                }
            }
            // UMDF services of the configuration (<cfg>.Wdf UmdfService = name, section):
            // WUDF\Services\<name> with the binary in the package folder and the UMDF version
            for l in p.directives(&format!("{c}.Wdf"), "UmdfService") {
                let (Some(name), Some(us)) = (l.fields.first().map(|x| inf::subst(x, pstrings).trim().to_string()), l.fields.get(1).map(|x| x.trim().to_string())) else { continue };
                let folder = updated.get(pinf).cloned().or_else(|| active_pkg.get(pinf).cloned()).unwrap_or_default();
                let k = format!("Microsoft\\Windows NT\\CurrentVersion\\WUDF\\Services\\{name}");
                if let Some(bin) = p.directives(&us, "ServiceBinary").next().and_then(|x| x.fields.first()).map(|x| inf::subst(x.trim(), pstrings)) {
                    let img = match bin.strip_prefix("%13%") {
                        // (no package folder known: no DriverStore path to point at, the value stays)
                        Some(_) if folder.is_empty() => {
                            log::warn!("UMDF service {name} of {pinf}: package folder unknown, ImagePath left as it is");
                            continue;
                        }
                        Some(r) => format!("%SystemRoot%\\System32\\DriverStore\\FileRepository\\{folder}\\{}", r.trim_start_matches('\\')),
                        None => bin.replace("%12%", "%SystemRoot%\\System32\\drivers").replace("%11%", "%SystemRoot%\\System32"),
                    };
                    sw.set(&k, "ImagePath", &RegData { kind: 2, data: img.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() })?;
                    add_pnp_owner(&mut sw, &format!("SOFTWARE\\{k}"), "ImagePath", pinf)?;
                }
                if let Some(v) = p.directives(&us, "UmdfLibraryVersion").next().and_then(|x| x.fields.first()).map(|x| x.trim().to_string()) {
                    let mut it = v.split('.').map(|x| x.trim().parse::<u32>().unwrap_or(0));
                    let (ma, mi) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
                    sw.set(&k, "WdfMajorVersion", &RegData::dword(ma))?;
                    add_pnp_owner(&mut sw, &format!("SOFTWARE\\{k}"), "WdfMajorVersion", pinf)?;
                    sw.set(&k, "WdfMinorVersion", &RegData::dword(mi))?;
                    add_pnp_owner(&mut sw, &format!("SOFTWARE\\{k}"), "WdfMinorVersion", pinf)?;
                }
            }
            let sec = format!("{c}.Services");
            if p.section(&sec).is_none() {
                continue;
            }
            n_cfg += 1;
            for (yinf, ysec) in inf::needed_sections(pinf, &p, &sec, &loader) {
                let Some(y) = (if yinf == *pinf { Some(p.clone()) } else { load(&yinf) }) else { continue };
                let ystrings = if yinf == *pinf { pstrings.clone() } else { y.strings().clone() };
                let yloc = if yinf == *pinf { Default::default() } else { loc(&yinf) };
                for line in y.directives(&ysec, "AddService") {
                    let Some(svc) = line.fields.first().filter(|s| !s.is_empty()) else { continue };
                    let svc = inf::subst(svc, &ystrings);
                    let flags = line.fields.get(1).map(|f| inf::subst(f, &ystrings)).and_then(|f| {
                        let f = f.trim();
                        if f.is_empty() { Some(0) } else if let Some(h) = f.strip_prefix("0x").or_else(|| f.strip_prefix("0X")) { u32::from_str_radix(h, 16).ok() } else { f.parse().ok() }
                    }).unwrap_or(0);
                    let Some(isec) = line.fields.get(2).filter(|s| !s.is_empty()) else { continue };
                    if !added.insert(svc.to_ascii_lowercase()) {
                        continue;
                    }
                    let path = format!("{ccs}\\Services\\{svc}");
                    let created = sys.key(&path)?.is_none();
                    let folder = updated.get(&yinf).cloned().or_else(|| active_pkg.get(&yinf).cloned()).unwrap_or_default();
                    write_inf_service(&mut sys, &mut sw, &ccs, &svc, &yinf, &y, isec, &folder, flags)?;
                    if created {
                        // KMDF parameters of the configuration (<cfg>.Wdf KmdfService = svc, section)
                        for l in p.directives(&format!("{c}.Wdf"), "KmdfService") {
                            if l.fields.first().is_some_and(|x| x.trim().eq_ignore_ascii_case(&svc))
                                && let Some(ws) = l.fields.get(1).map(|x| x.trim().to_string())
                                && let Some(v) = p.directives(&ws, "KmdfLibraryVersion").next().and_then(|x| x.fields.first()).map(|x| x.trim().to_string())
                            {
                                let wk = format!("{path}\\Parameters\\Wdf");
                                sys.set(&wk, "KmdfLibraryVersion", &RegData::sz(&v))?;
                                let (ma, mi) = v.split_once('.').unwrap_or((&v, "0"));
                                sys.set(&wk, "WdfMajorVersion", &RegData::dword(ma.trim().parse().unwrap_or(1)))?;
                                sys.set(&wk, "WdfMinorVersion", &RegData::dword(mi.trim().parse().unwrap_or(0)))?;
                            }
                        }
                    }
                    let Some(node) = sys.key(&path)? else { continue };
                    n_svc += 1;
                    // every AddService of a reflect moves the reflected INF to the front of the
                    // service's Owners (docs/re/driver-servicing.md "Service Owners")
                    if let Some(cur) = sys.value(node, "Owners")?.filter(|d| d.kind == 7) {
                        let list = multi(&cur);
                        let me = list.iter().find(|x| x.eq_ignore_ascii_case(pinf)).cloned().unwrap_or_else(|| pinf.clone());
                        let mut new_list = vec![me];
                        new_list.extend(list.iter().filter(|x| !x.eq_ignore_ascii_case(pinf)).cloned());
                        if new_list != list {
                            sys.set_at(node, "Owners", &multi_sz_data(&new_list))?;
                        }
                    }
                    for (field, value_name, noclobber) in [("DisplayName", "DisplayName", 0x8u32), ("Description", "Description", 0x100)] {
                        let Some(raw) = y.directives(isec, field).next().and_then(|l| l.fields.first()).cloned() else { continue };
                        let existing = sys.value(node, value_name)?;
                        if flags & noclobber != 0 && existing.is_some() {
                            continue;
                        }
                        // %token% -> text: own INF strings, or the included INF's localized table
                        let tok = raw.trim().strip_prefix('%').and_then(|r| r.strip_suffix('%')).map(str::to_ascii_lowercase);
                        let Some(tok) = tok else { continue };
                        let text = if yinf == *pinf { ystrings.get(&tok).cloned() } else { yloc.get(&tok).cloned().or_else(|| ystrings.get(&tok).cloned()) };
                        let Some(text) = text else { continue };
                        // keep the existing "@inf,%token%;" prefix spelling when it names this token
                        let prefix = existing
                            .as_ref()
                            .and_then(|d| d.as_string())
                            .and_then(|v| v.find(';').map(|i| v[..i + 1].to_string()))
                            .filter(|pf| pf.to_ascii_lowercase().contains(&format!("%{tok}%")))
                            .unwrap_or_else(|| format!("@{yinf},{raw};"));
                        sys.set_at(node, value_name, &RegData::sz(&format!("{prefix}{text}")))?;
                    }
                }
            }
        }
    }
    // event providers: publisher rewritten, channels written; a classic event log source of the
    // same name goes (DISM replaces EventLog\System\Microsoft-Windows-I3C-* this way)
    const WE: &str = "Microsoft\\Windows\\CurrentVersion\\WINEVT";
    // PnP resource ownership of the publisher and channel keys (Owners = the INF)
    let own = |sw: &mut lean11_hive::Hive, path: &str, inf: &str| -> Result<()> {
        let k = format!("Microsoft\\Windows\\CurrentVersion\\Setup\\PnpResources\\Registry\\HKLM\\SOFTWARE\\{path}\\/");
        let mut names: Vec<String> = match sw.get(&k, "Owners")? {
            Some(d) => String::from_utf16_lossy(&d.data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()).split('\0').filter(|x| !x.is_empty()).map(str::to_string).collect(),
            None => Vec::new(),
        };
        if !names.iter().any(|n| n.eq_ignore_ascii_case(inf)) {
            names.push(inf.to_string());
        }
        let mut data: Vec<u8> = Vec::new();
        for n in &names {
            data.extend(n.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        }
        data.extend([0, 0]);
        sw.set(&k, "Owners", &RegData { kind: 7, data })
    };
    for (inf_name, prov) in &providers {
        let pk = format!("{WE}\\Publishers\\{}", prov.guid);
        own(&mut sw, &pk, inf_name)?;
        for (ch, _) in &prov.channels {
            own(&mut sw, &format!("{WE}\\Channels\\{ch}"), inf_name)?;
        }
        if let Some(n) = sw.key(&pk)? {
            delete_subtree(&mut sw, n)?;
        }
        for (n, k, d) in &prov.values {
            sw.set(&pk, n, &RegData { kind: *k, data: d.clone() })?;
        }
        // the DriverStore file paths are resolved at boot: Setup\ResolveFilePaths names the
        // publisher's file values (DISM 25H2: i3chost/hidi3c ResourceFileName, MessageFileName)
        let files: Vec<String> = ["ResourceFileName", "MessageFileName", "ParameterFileName"]
            .iter()
            .filter(|f| prov.values.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(f)))
            .map(|f| f.to_string())
            .collect();
        if !files.is_empty() {
            sw.set("Setup\\ResolveFilePaths", &format!("Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers\\{}", prov.guid), &multi_sz_data(&files))?;
        }
        if !prov.refs.is_empty() {
            let cr = format!("{pk}\\ChannelReferences");
            sw.set(&cr, "Count", &RegData::dword(prov.refs.len() as u32))?;
            for (i, (name, id, flags)) in prov.refs.iter().enumerate() {
                let k = format!("{cr}\\{i}");
                sw.set(&k, "", &RegData::sz(name))?;
                sw.set(&k, "Flags", &RegData::dword(*flags))?;
                sw.set(&k, "Id", &RegData::dword(*id))?;
            }
        }
        for (ch, vals) in &prov.channels {
            let ck = format!("{WE}\\Channels\\{ch}");
            for (n, k, d) in vals {
                sw.set(&ck, n, &RegData { kind: *k, data: d.clone() })?;
            }
        }
        write_autologgers(&sw, &mut sys, &ccs, &prov.guid, Some(&prov.refs))?;
        let text = |d: &[u8]| String::from_utf16_lossy(&d.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()).trim_end_matches('\0').to_string();
        if let Some(name) = prov.values.iter().find(|(n, _, _)| n.is_empty()).map(|(_, _, d)| text(d)) {
            // imported classic logs (System/Application) get a source with the message file and
            // provider GUID; a provider without imports loses an old classic source of its name
            let imports: Vec<&String> = prov.refs.iter().filter(|(_, _, f)| *f == 1).map(|(n, _, _)| n).filter(|n| ["system", "application"].contains(&n.to_ascii_lowercase().as_str())).collect();
            let msg = prov.values.iter().find(|(n, _, _)| n == "MessageFileName").map(|(_, k, d)| RegData { kind: *k, data: d.clone() });
            if let Some(el) = sys.key(&format!("{ccs}\\Services\\EventLog"))? {
                for (log_name, log) in sys.children(el) {
                    let imported = imports.iter().any(|i| i.eq_ignore_ascii_case(&log_name));
                    if imported {
                        let k = format!("{ccs}\\Services\\EventLog\\{log_name}\\{name}");
                        if let Some(m) = &msg {
                            sys.set(&k, "EventMessageFile", m)?;
                        }
                        sys.set(&k, "ProviderGuid", &RegData::sz(&prov.guid))?;
                    } else if let Some((_, src)) = sys.children(log).into_iter().find(|(n, _)| n.eq_ignore_ascii_case(&name)) {
                        delete_subtree(&mut sys, src)?;
                    }
                }
            }
        }
    }
    // the localized Strings of every configured package: a token resolves through the INFs its
    // configurations include (<inf>_loc of the image language, then their [Strings]), then the
    // package's own [Strings] (not localized); like the service display names
    let mut n_str = 0usize;
    // (an image without a DRIVERS hive is fine; any other failure to open it is an error)
    let drv_path = out.join("Windows/System32/config/DRIVERS");
    let mut drv = if drv_path.exists() { Some(lean11_hive::Hive::open(&drv_path, true)?) } else { None };
    for (pinf, _) in reflects.iter().chain(dependents.iter()) {
        let Some(pkg) = updated.get(pinf).or_else(|| active_pkg.get(pinf)) else { continue };
        let Some(p) = load(pinf) else { continue };
        let own = p.strings();
        let base = format!("DriverDatabase\\DriverPackages\\{pkg}");
        for h in std::iter::once(&mut sys).chain(drv.as_mut()) {
            let Some(cfgs) = h.key(&format!("{base}\\Configurations"))? else { continue };
            let mut includes: Vec<String> = Vec::new();
            for (_, c) in h.children(cfgs) {
                for i in h.value(c, "IncludedInfs")?.map(|d| multi(&d)).unwrap_or_default() {
                    let i = i.to_ascii_lowercase();
                    // the package's own INF (listed in its IncludedInfs too) is never localized
                    if i != *pinf && !includes.contains(&i) {
                        includes.push(i);
                    }
                }
            }
            let Some(sn) = h.key(&format!("{base}\\Strings"))? else { continue };
            for (name, old) in h.values(sn) {
                let t = name.to_ascii_lowercase();
                let v = includes
                    .iter()
                    .find_map(|y| loc(y).get(&t).cloned().or_else(|| load(y).and_then(|yi| yi.strings().get(&t).cloned())))
                    .or_else(|| own.get(&t).cloned());
                if let Some(v) = v
                    && old.as_string().map(|o| o.trim_end_matches('\0').to_string()) != Some(v.clone())
                {
                    h.set(&format!("{base}\\Strings"), &name, &RegData::sz(&v))?;
                    n_str += 1;
                }
            }
        }
    }
    // the old components' registry removal runs after the reflects (RemovedReg)
    let mut n_again = 0usize;
    for r in removed {
        let h = match r.hive {
            "SYSTEM" => &mut sys,
            "SOFTWARE" => &mut sw,
            _ => continue,
        };
        let Some(node) = h.key(&r.path)? else { continue };
        match &r.value {
            Some(v) => {
                if h.value(node, v)?.is_some() {
                    h.retain_values(node, |n, _| !n.eq_ignore_ascii_case(v))?;
                    n_again += 1;
                }
            }
            None => {
                if h.children(node).is_empty() && h.values(node).is_empty() {
                    h.delete_node(node)?;
                    n_again += 1;
                }
            }
        }
    }
    // and the new components' declared values win over what the reflects wrote (DeclaredReg)
    for r in declared {
        let h = match r.hive {
            "SYSTEM" => &mut sys,
            "SOFTWARE" => &mut sw,
            _ => continue,
        };
        if h.get(&r.path, &r.value)?.as_ref() != Some(&r.data) {
            h.set(&r.path, &r.value, &r.data)?;
            n_again += 1;
        }
    }
    if let Some(d) = drv.as_mut() {
        d.commit()?;
    }
    sys.commit()?;
    sw.commit()?;
    Ok(format!("{n_str} package strings, {n_again} reapplied registry removals and declared values, {} critical and {} dependent reflects, {n_cfg} configurations, {n_svc} service updates, {n_class} new setup classes, {n_reg} HKLM registry values, {} event providers", reflects.len(), dependents.len(), providers.len()))
}

/// Replaces (ASCII case-insensitively) old names by new ones in every string value of a hive.
pub fn rename_in_strings(h: &mut lean11_hive::Hive, renames: &[(String, String)]) -> Result<usize> {
    let root = h.root();
    rename_in_strings_at(h, root, renames)
}

/// `rename_in_strings` below one key.
pub fn rename_in_strings_at(h: &mut lean11_hive::Hive, start: lean11_hive::NodeH, renames: &[(String, String)]) -> Result<usize> {
    if renames.is_empty() {
        return Ok(0);
    }
    let mut todo: Vec<(lean11_hive::NodeH, String, lean11_hive::RegData)> = Vec::new();
    let mut stack = vec![start];
    while let Some(n) = stack.pop() {
        for (name, d) in h.values(n) {
            if !matches!(d.kind, 1 | 2 | 7) || d.data.len() < 2 {
                continue;
            }
            let units: Vec<u16> = d.data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let text = String::from_utf16_lossy(&units);
            let lower = text.to_ascii_lowercase();
            if !renames.iter().any(|(o, _)| lower.contains(o.as_str())) {
                continue;
            }
            let mut t = text.clone();
            for (o, nw) in renames {
                let mut out = String::new();
                let mut rest = t.as_str();
                loop {
                    match rest.to_ascii_lowercase().find(o.as_str()) {
                        Some(i) => {
                            out.push_str(&rest[..i]);
                            out.push_str(nw);
                            rest = &rest[i + o.len()..];
                        }
                        None => {
                            out.push_str(rest);
                            break;
                        }
                    }
                }
                t = out;
            }
            if t != text {
                let data: Vec<u8> = t.encode_utf16().flat_map(u16::to_le_bytes).collect();
                todo.push((n, name, lean11_hive::RegData { kind: d.kind, data }));
            }
        }
        stack.extend(h.children(n).into_iter().map(|(_, c)| c));
    }
    let count = todo.len();
    for (n, name, d) in todo {
        h.set_at(n, &name, &d)?;
    }
    Ok(count)
}

/// `DriverPackages\<pkg>\Version`: ff ff 09 00 00 00 00 00, ClassGuid (16 bytes), DriverVer date
/// (FILETIME, midnight UTC), DriverVer version (a.b.c.d as u64), 8 zero bytes.
/// `arch`: PROCESSOR_ARCHITECTURE of the package (x86 0, amd64 9, arm64 12), from its store name.
pub fn inf_version_blob(inf: &str, arch: u8) -> Option<Vec<u8>> {
    let mut class = None;
    let mut ver = None;
    for line in inf.lines() {
        let l = line.split(';').next().unwrap_or("").trim();
        let Some((k, v)) = l.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("ClassGuid") && class.is_none() {
            class = Some(v.trim_matches(|c| c == '{' || c == '}').to_string());
        } else if k.eq_ignore_ascii_case("DriverVer") && ver.is_none() {
            ver = Some(v.to_string());
        }
    }
    let ver = ver?;
    let (date, version) = ver.split_once(',')?;
    let d: Vec<i64> = date.trim().split('/').filter_map(|x| x.parse().ok()).collect();
    if d.len() != 3 {
        return None;
    }
    // days from 1601-01-01 (civil to days, Howard Hinnant)
    let (y, m, dd) = (d[2], d[0], d[1]);
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + dd - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_1970 = era * 146_097 + doe - 719_468;
    let ft = ((days_1970 + 134_774) as u64) * 864_000_000_000;
    let q: Vec<u64> = version.trim().split('.').map(|x| x.trim().parse().unwrap_or(0)).collect();
    let vv = (q.first().copied().unwrap_or(0) << 48) | (q.get(1).copied().unwrap_or(0) << 32) | (q.get(2).copied().unwrap_or(0) << 16) | q.get(3).copied().unwrap_or(0);
    let mut out = vec![0xff, 0xff, arch, 0x00, 0, 0, 0, 0];
    let g = class.unwrap_or_default();
    let p: Vec<&str> = g.split('-').collect();
    if p.len() == 5 {
        out.extend(u32::from_str_radix(p[0], 16).unwrap_or(0).to_le_bytes());
        out.extend(u16::from_str_radix(p[1], 16).unwrap_or(0).to_le_bytes());
        out.extend(u16::from_str_radix(p[2], 16).unwrap_or(0).to_le_bytes());
        let tail = format!("{}{}", p[3], p[4]);
        out.extend((0..8).filter_map(|i| u8::from_str_radix(tail.get(i * 2..i * 2 + 2)?, 16).ok()));
    } else {
        out.extend([0u8; 16]);
    }
    out.extend(ft.to_le_bytes());
    out.extend(vv.to_le_bytes());
    out.extend([0u8; 8]);
    Some(out)
}

/// Components installed (reached from a deployment with an `i!` owner) by identity value.
/// Whether a component manifest names files (`<file` elements).
fn manifest_names_files(xml: &str) -> bool {
    xml.contains("<file ")
}

/// CF of a new component key (COMPONENTS\\DerivedData\\Components): 0x0c deployment, 0x40 the
/// manifest names files but the store holds no payload (staged checkpoint versions of a combined
/// session; without it DISM /ScanHealth reports "CSI Payload Corrupt"), 0x100 backed up
/// (WinSxS\\Backup), 0x200 payload stored compressed, 0x80 installed with writeable files
/// (`writeableType`, projected as copies).
fn component_cf(deployment: bool, payload_absent: bool, backup: bool, compressed: bool, decompressed: bool) -> u32 {
    (if deployment { 0x0c } else { 0 })
        | (if payload_absent { 0x40 } else { 0 })
        | (if backup { 0x100 } else { 0 })
        | (if compressed { 0x200 } else { 0 })
        | (if decompressed { 0x80 } else { 0 })
}

/// Whether a package gets a CBS\\MumXContainers entry: only an installed RollupFix root has a MumX
/// archive; a combined session's staged checkpoint root is a baseline package, an entry for it makes
/// DISM /ScanHealth report "CBS MumX Missing".
fn is_mumx_container(identity: &str, installed: bool) -> bool {
    installed && identity.to_ascii_lowercase().starts_with("package_for_rollupfix~")
}

/// The RollupFix roots of a combined session (checkpoint staged with the update) name its stage
/// session (InstallGroup, DISM 24H2; a single update writes none, DISM 25H2/26H2); the checkpoint root
/// is a baseline package, not a standalone one (without Baseline CBS looks for its MumX archive).
/// Roots missing from the hive are left alone.
fn mark_rollup_roots(sw: &mut lean11_hive::Hive, rollup: &str, checkpoint: Option<&str>, group: &str) -> Result<()> {
    use lean11_hive::RegData;
    const PK: &str = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
    let Some(cp) = checkpoint else { return Ok(()) };
    let roots = [rollup, cp];
    {
        let path = format!("{PK}\\{cp}");
        if sw.key(&path)?.is_some() {
            sw.set(&path, "Baseline", &RegData::dword(1))?;
            if sw.get(&path, "Standalone")?.is_some() {
                sw.delete_value(&path, "Standalone")?;
            }
        }
    }
    for r in roots {
        let path = format!("{PK}\\{r}");
        if sw.key(&path)?.is_some() {
            sw.set(&path, "InstallGroup", &RegData::sz(group))?;
        }
    }
    Ok(())
}

/// Components (lower case keys) an installed deployment dropped: in no installed deployment and
/// without an installed version of their family, but named by an older version of a deployment
/// whose identity (without its version) has an installed version. Deployments are matched by their
/// `appid` identity: the abbreviated key names (`microsoft-w..oyment00120`) collide.
pub fn dropped_components(co: &lean11_hive::Hive) -> Result<std::collections::HashSet<String>> {
    let unversioned = |id: &[u8]| -> String {
        String::from_utf8_lossy(id)
            .trim_end_matches('\0')
            .split(',')
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.starts_with("version="))
            .collect::<Vec<_>>()
            .join(",")
    };
    // (the version of a deployment key <name>_<token>_<version>_<hash>)
    let dep_ver = |k: &str| -> [u32; 4] {
        let mut v = [0u32; 4];
        if let Some(s) = k.rsplit('_').nth(1) {
            for (i, p) in s.split('.').take(4).enumerate() {
                v[i] = p.parse().unwrap_or(0);
            }
        }
        v
    };
    let mut dep_id: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut inst = std::collections::HashSet::new();
    // newest installed version per versionless deployment identity
    let mut inst_id: std::collections::HashMap<String, [u32; 4]> = std::collections::HashMap::new();
    if let Some(dn) = co.key("CanonicalData\\Deployments")? {
        for (k, node) in co.children(dn) {
            let vals = co.values(node);
            let k = k.to_ascii_lowercase();
            let id = vals.iter().find(|(n, _)| n == "appid").map(|(_, d)| unversioned(&d.data));
            if vals.iter().any(|(n, _)| n.starts_with("i!")) {
                inst.insert(k.clone());
                if let Some(id) = &id {
                    let v = dep_ver(&k);
                    let e = inst_id.entry(id.clone()).or_insert(v);
                    if v > *e {
                        *e = v;
                    }
                }
            }
            if let Some(id) = id {
                dep_id.insert(k, id);
            }
        }
    }
    let mut deps_of: Vec<(String, Vec<String>)> = Vec::new();
    let mut inst_fam = std::collections::HashSet::new();
    if let Some(cn) = co.key("DerivedData\\Components")? {
        for (n, node) in co.children(cn) {
            let deps: Vec<String> = co.values(node).into_iter().filter_map(|(v, _)| v.strip_prefix("c!").map(|l| l.to_ascii_lowercase())).collect();
            let n = n.to_ascii_lowercase();
            if deps.iter().any(|d| inst.contains(d)) {
                // (per major.minor line: CBS keeps winners per line)
                if let Some((f, v)) = crate::sxs_payload::component_family(&n) {
                    inst_fam.insert((f, v.split('.').take(2).collect::<Vec<_>>().join(".")));
                }
            } else if !deps.is_empty() {
                deps_of.push((n, deps));
            }
        }
    }
    Ok(deps_of
        .into_iter()
        .filter(|(n, deps)| {
            crate::sxs_payload::component_family(n).is_some_and(|(f, v)| !inst_fam.contains(&(f, v.split('.').take(2).collect::<Vec<_>>().join("."))))
                // (an older version of the deployment: a newer staged one is no drop)
                && deps.iter().any(|d| dep_id.get(d).and_then(|id| inst_id.get(id)).is_some_and(|iv| dep_ver(d) < *iv))
        })
        .map(|(n, _)| n)
        .collect())
}

pub fn installed_components(co: &lean11_hive::Hive) -> Result<std::collections::HashMap<String, String>> {
    let mut inst: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(dn) = co.key("CanonicalData\\Deployments")? {
        for (k, node) in co.children(dn) {
            if co.values(node).iter().any(|(n, _)| n.starts_with("i!")) {
                inst.insert(k);
            }
        }
    }
    let mut out = std::collections::HashMap::new();
    if let Some(cn) = co.key("DerivedData\\Components")? {
        for (n, node) in co.children(cn) {
            let vals = co.values(node);
            if vals.iter().any(|(v, _)| v.strip_prefix("c!").is_some_and(|l| inst.contains(l)))
                && let Some((_, d)) = vals.iter().find(|(v, _)| v == "identity")
            {
                out.insert(n, String::from_utf8_lossy(&d.data).trim_end_matches('\0').to_string());
            }
        }
    }
    Ok(out)
}

/// `SideBySide\IsolatedSxSAssemblies`: `<component key>` = identity (binary UTF-8) for every
/// installed Fusion (win32) or StoreContent component and the ServicingStackComponent components of
/// the current servicing stack (the previous stack's go). Matches the 444 entries of the DISM reference.
pub fn write_isolated_sxs(
    co: &lean11_hive::Hive,
    sw: &mut lean11_hive::Hive,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
) -> Result<String> {
    const ISO: &str = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\IsolatedSxSAssemblies";
    let installed = installed_components(co)?;
    let ssu: std::collections::HashSet<String> =
        ssu_manifests.keys().filter_map(|k| k.strip_suffix(".manifest")).map(str::to_ascii_lowercase).collect();
    let ssu_fams: std::collections::HashSet<String> =
        ssu.iter().filter_map(|c| crate::sxs_payload::component_family(c).map(|f| f.0)).collect();
    let existing: Vec<String> = match sw.key(ISO)? {
        Some(n) => sw.values(n).into_iter().map(|(k, _)| k).filter(|k| !k.is_empty()).collect(),
        None => Vec::new(),
    };
    let have: std::collections::HashSet<String> = existing.iter().map(|k| k.to_ascii_lowercase()).collect();
    let inst_l: std::collections::HashSet<String> = installed.keys().map(|k| k.to_ascii_lowercase()).collect();
    let (mut n_add, mut n_del) = (0usize, 0usize);
    let mut new_lines: std::collections::HashSet<(String, String)> = Default::default();
    // a version line by the full identity (the abbreviated key names collide: l..fessional.resources
    // is License-Volume-, -Default- and -OEM-Professional.Resources) -> (identity without version, major.minor)
    let ident_line = |ident: &str| -> Option<(String, String)> {
        let mut rest = Vec::new();
        let mut ver = None;
        for p in ident.trim_end_matches('\0').split(',').map(str::trim) {
            match p.split_once('=') {
                Some((k, v)) if k.trim().eq_ignore_ascii_case("version") => ver = Some(v.trim().split('.').take(2).collect::<Vec<_>>().join(".")),
                _ => rest.push(p.to_ascii_lowercase()),
            }
        }
        Some((rest.join(","), ver?))
    };
    for k in &existing {
        let l = k.to_ascii_lowercase();
        let old_stack = !ssu.contains(&l) && crate::sxs_payload::component_family(&l).is_some_and(|(f, _)| ssu_fams.contains(&f));
        if !inst_l.contains(&l) || old_stack {
            sw.delete_value(ISO, k)?;
            n_del += 1;
        }
    }
    for (c, ident) in &installed {
        let l = c.to_ascii_lowercase();
        if have.contains(&l) {
            continue;
        }
        let key = format!("{c}.manifest");
        let xml = manifests.get(&key).and_then(|p| crate::manifest_mem::read_to_string(p).ok()).or_else(|| ssu_manifests.get(&key).cloned());
        // Fusion, StoreContent, and ServicingStackComponent of the current stack
        let flags = xml.as_deref().and_then(crate::sxs_payload::versioned_index_flags).unwrap_or(0);
        let qualifies = flags & (0x400 | 0x1000) != 0 || (ssu.contains(&l) && flags & 0x4000 != 0);
        if qualifies {
            sw.set(ISO, c, &lean11_hive::RegData { kind: 3, data: ident.as_bytes().to_vec() })?;
            n_add += 1;
            if let Some(line) = ident_line(ident) {
                new_lines.insert(line);
            }
        }
    }
    // the new version takes the entries of lower versions of its line (WinPE keeps the RTM
    // common-controls 6.0.26100.1 installed; DISM lists only 6.0.26100.10068): per line that got a
    // new entry, only the highest listed version stays
    if !new_lines.is_empty() {
        let live: Vec<(String, Option<(String, String)>)> = match sw.key(ISO)? {
            Some(n) => sw.values(n).into_iter().filter(|(k, _)| !k.is_empty()).map(|(k, d)| (k, ident_line(&String::from_utf8_lossy(&d.data)))).collect(),
            None => Vec::new(),
        };
        let mut top: std::collections::HashMap<(String, String), (u32, u32, u32, u32)> = Default::default();
        for (k, line) in &live {
            if let Some(fl) = line.clone().filter(|fl| new_lines.contains(fl)) {
                let v = crate::sxs_payload::version_key(&k.to_ascii_lowercase());
                let t = top.entry(fl).or_insert(v);
                *t = (*t).max(v);
            }
        }
        for (k, line) in &live {
            if let Some(fl) = line
                && let Some(t) = top.get(fl)
                && crate::sxs_payload::version_key(&k.to_ascii_lowercase()) < *t
            {
                sw.delete_value(ISO, k)?;
                n_del += 1;
            }
        }
    }
    Ok(format!("isolated assemblies +{n_add} -{n_del}"))
}

/// `SideBySide\Winners\<family>\<major.minor>`: one value `<version>` (binary 01) per installed
/// version (a component some deployment with an installed owner `i!` reaches), the default value the
/// winner: the highest version, except a stale default (naming no installed version) stays; a family
/// key gets as default, when it is created, the highest major.minor with an installed
/// versionScope=nonSxS member (none for SxS-only families, 456 of 969 NetFx3 families);
/// a line created below an existing family's higher default line gets no default; a subkey without versions keeps no default
/// (and the family loses its default when no subkey has versions). Matches every Winners key of the
/// DISM reference.
pub fn write_winners(co: &lean11_hive::Hive, sw: &mut lean11_hive::Hive) -> Result<String> {
    const W: &str = "Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners";
    type V4 = (u32, u32, u32, u32);
    let vk = |v: &str| -> V4 {
        let p: Vec<u32> = v.split('.').map(|x| x.parse().unwrap_or(0)).collect();
        (p.first().copied().unwrap_or(0), p.get(1).copied().unwrap_or(0), p.get(2).copied().unwrap_or(0), p.get(3).copied().unwrap_or(0))
    };
    let mm_of = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
    // deployments with an installed owner
    let mut inst: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(dn) = co.key("CanonicalData\\Deployments")? {
        for (k, node) in co.children(dn) {
            if co.values(node).iter().any(|(n, _)| n.starts_with("i!")) {
                inst.insert(k);
            }
        }
    }
    // installed versions per family (lower-case family key -> (family key, mm -> versions))
    let mut target: std::collections::HashMap<String, (String, std::collections::BTreeMap<String, std::collections::BTreeSet<String>>)> =
        std::collections::HashMap::new();
    // per family the major.minor lines with an installed versionScope=nonSxS member
    let mut nonsxs: std::collections::HashMap<String, std::collections::BTreeSet<String>> = std::collections::HashMap::new();
    let cn = co.key("DerivedData\\Components")?.ok_or_else(|| anyhow::anyhow!("COMPONENTS without DerivedData\\Components"))?;
    for (n, node) in co.children(cn) {
        let mut ident = None;
        let mut reached = false;
        for (v, d) in co.values(node) {
            if v == "identity" {
                ident = Some(String::from_utf8_lossy(&d.data).trim_end_matches('\0').to_string());
            } else if let Some(l) = v.strip_prefix("c!") {
                reached |= inst.contains(l);
            }
        }
        let Some(ident) = ident else { continue };
        let Some(fam) = crate::cbs::family_key(&n, &ident) else { continue };
        let e = target.entry(fam.to_ascii_lowercase()).or_insert_with(|| (fam.clone(), Default::default()));
        let Some(ver) = ident.split(',').filter_map(|p| p.trim().split_once('=')).find(|(k, _)| k.eq_ignore_ascii_case("Version")).map(|x| x.1.trim().to_string())
        else {
            continue;
        };
        let set = e.1.entry(mm_of(&ver)).or_default();
        if reached {
            set.insert(ver.clone());
            if ident.to_ascii_lowercase().contains("versionscope=nonsxs") {
                nonsxs.entry(fam.to_ascii_lowercase()).or_default().insert(mm_of(&ver));
            }
        }
    }
    let (mut n_changed, mut n_new) = (0usize, 0usize);
    let existing: std::collections::HashMap<String, String> = match sw.key(W)? {
        Some(w) => sw.children(w).into_iter().map(|(k, _)| (k.to_ascii_lowercase(), k)).collect(),
        None => Default::default(),
    };
    for (lf, (fam, mms)) in &target {
        let fam_name = existing.get(lf).cloned().unwrap_or_else(|| fam.clone());
        let fpath = format!("{W}\\{fam_name}");
        let is_new = !existing.contains_key(lf);
        if is_new && mms.values().all(|s| s.is_empty()) {
            continue;
        }
        let mut changed = false;
        let mut any_versions = false;
        // the line an existing family names as its default
        let fam_def: Option<String> = if is_new { None } else { sw.get(&fpath, "")?.and_then(|d| d.as_string()).map(|s| s.trim_end_matches('\0').to_string()) };
        for (mm, want) in mms {
            let mpath = format!("{fpath}\\{mm}");
            let (old_def, have): (Option<String>, std::collections::BTreeSet<String>) = match sw.key(&mpath)? {
                Some(node) => {
                    let vals = sw.values(node);
                    (
                        vals.iter().find(|(k, _)| k.is_empty()).and_then(|(_, d)| d.as_string()).map(|s| s.trim_end_matches('\0').to_string()),
                        vals.iter().filter(|(k, _)| !k.is_empty()).map(|(k, _)| k.clone()).collect(),
                    )
                }
                None => (None, Default::default()),
            };
            any_versions |= !want.is_empty();
            let have_l: std::collections::BTreeSet<String> = have.iter().map(|x| x.to_ascii_lowercase()).collect();
            let want_l: std::collections::BTreeSet<String> = want.iter().map(|x| x.to_ascii_lowercase()).collect();
            if have_l == want_l {
                continue;
            }
            if want.is_empty() && sw.key(&mpath)?.is_none() {
                continue;
            }
            changed = true;
            let created = sw.key(&mpath)?.is_none();
            if let Some(node) = sw.key(&mpath)? {
                sw.retain_values(node, |k, _| !k.is_empty() && want_l.contains(&k.to_ascii_lowercase()))?;
            } else {
                sw.create_key(&mpath)?;
            }
            for v in want {
                if !have_l.contains(&v.to_ascii_lowercase()) {
                    sw.set(&mpath, v, &lean11_hive::RegData { kind: 3, data: vec![1] })?;
                }
            }
            let best = want.iter().max_by_key(|v| vk(v)).cloned();
            // (a line created below the family's higher default line gets none: NetFx3's
            // netfx-wcf-tcpportsharing 3.0 next to the installed 4.0)
            let below_default = created && fam_def.as_deref().is_some_and(|f| vk(f) > vk(mm));
            let def = match (&old_def, &best) {
                (_, None) => None,
                _ if below_default => None,
                (Some(od), Some(_)) if !have_l.contains(&od.to_ascii_lowercase()) => Some(od.clone()),
                (_, Some(b)) => Some(b.clone()),
            };
            match def {
                Some(d) => sw.set(&mpath, "", &lean11_hive::RegData::sz(&d))?,
                None => {
                    if let Some(node) = sw.key(&mpath)? {
                        sw.retain_values(node, |k, _| !k.is_empty())?;
                    }
                }
            }
        }
        if is_new {
            // (only a line with a nonSxS member: NetFx3's SxS families such as netfx-_vc_assembly_linker
            // get none, MSBuild gets 3.5 of its nonSxS 3.5 and SxS 10.0)
            if let Some(mm) = nonsxs.get(lf).into_iter().flatten().filter(|m| mms.get(*m).is_some_and(|s| !s.is_empty())).cloned().max_by_key(|m| vk(m)) {
                sw.set(&fpath, "", &lean11_hive::RegData::sz(&mm))?;
            }
            n_new += 1;
        } else if changed && !any_versions && let Some(node) = sw.key(&fpath)? {
            sw.retain_values(node, |k, _| !k.is_empty())?;
        }
        n_changed += usize::from(changed);
    }
    Ok(format!("winners: {n_changed} families changed ({n_new} new)"))
}

/// A package the update installs or stages, as a deployment owner.
pub struct OwnerPkg {
    /// Package identity as the plan names it (`Name~token~arch~lang~version`).
    identity: String,
    /// Installed (else staged).
    installed: bool,
    /// Installed by the previous servicing stack (the update's servicing stack packages).
    ssu: bool,
    /// The installed package this one replaces (plan column 3).
    prev: Option<String>,
    mum: crate::cbs::Mum,
    /// The package catalog (.cat).
    catalog: Option<Vec<u8>>,
    /// Lowercased `<update>` name -> installed (else staged), as the plan decided it.
    update_on: std::collections::HashMap<String, bool>,
    /// A package of the checkpoint staged with the update (combined session).
    checkpoint: bool,
    /// Staged, but targeted Superseded (CurrentState 0x50; plan state "Superseded").
    superseded: bool,
}

pub fn pkg_key(id: &str) -> String {
    let p: Vec<&str> = id.split('~').collect();
    if p.len() == 5 { format!("{}~{}~{}~{}", p[0], p[2], p[3], p[4]).to_ascii_lowercase() } else { id.to_ascii_lowercase() }
}

/// Directory listings of the image (lower case name -> real name), cached.
pub type DirCache = std::collections::HashMap<std::path::PathBuf, std::collections::HashMap<String, String>>;

/// An image path with the case of the parts that already exist in the image; `None` if
/// `existing_only` and the file does not exist yet.
pub fn image_path(cache: &mut DirCache, root: &std::path::Path, rel: &str, existing_only: bool) -> Option<String> {
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    let mut cur = root.to_path_buf();
    let mut out: Vec<String> = Vec::new();
    let mut exists = true;
    for part in &parts {
        let found = if exists {
            let listing = cache.entry(cur.clone()).or_insert_with(|| {
                std::fs::read_dir(&cur)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| {
                        let n = e.file_name().to_string_lossy().into_owned();
                        (n.to_ascii_lowercase(), n)
                    })
                    .collect()
            });
            listing.get(&part.to_ascii_lowercase()).cloned()
        } else {
            None
        };
        match found {
            Some(n) => {
                cur.push(&n);
                out.push(n);
            }
            None => {
                exists = false;
                out.push(part.to_string());
            }
        }
    }
    if existing_only && !exists {
        return None;
    }
    Some(out.join("/"))
}

/// Enters the folders of `rel` (image spelling, `/` separators, just created) into the cached
/// listings of their parents, so a new folder does not cost a fresh listing of a large parent
/// (WinSxS, HL-313).
fn dir_cache_add(cache: &mut DirCache, root: &std::path::Path, rel: &str) {
    let mut cur = root.to_path_buf();
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        if let Some(listing) = cache.get_mut(&cur) {
            listing.entry(part.to_ascii_lowercase()).or_insert_with(|| part.to_string());
        }
        cur.push(part);
    }
}

/// COMPONENTS hive of the updated image (#13 M4), written to `out/Windows/System32/config/COMPONENTS`:
/// a key per new component (identity, S256H = SHA-256 of the decoded manifest, f! per file) and the
/// `c!<deployment>` links of the new deployments to their install dependencies.
#[allow(clippy::too_many_arguments)]
pub fn write_components_hive(
    root: &std::path::Path,
    out: &std::path::Path,
    comps: &[String],
    deployments: &std::collections::HashSet<String>,
    comp_files: &std::collections::HashMap<String, Vec<(String, u32)>>,
    manifests: &std::collections::HashMap<String, std::path::PathBuf>,
    ssu_manifests: &std::collections::HashMap<String, String>,
    h: &crate::sxs_payload::Hydrator,
    backup_comps: &[String],
    backup_losers: &std::collections::HashSet<String>,
    owned: &std::collections::HashSet<(String, String, String, String)>,
    decompressed: &[String],
    really: &std::collections::HashSet<String>,
    owner_pkgs: &[OwnerPkg],
    gone: &std::collections::HashSet<String>,
    turned_on: &std::collections::HashSet<String>,
    base_installed: Option<&std::collections::HashSet<String>>,
) -> Result<String> {
    use sha2::Digest;
    let src = lean11_wim::resolve_ci(root, "Windows/System32/config/COMPONENTS").ok_or_else(|| anyhow::anyhow!("image has no COMPONENTS hive"))?;
    let dst = out.join("Windows/System32/config/COMPONENTS");
    std::fs::create_dir_all(dst.parent().unwrap())?;
    std::fs::copy(&src, &dst)?;
    let mut co = lean11_hive::Hive::open(&dst, true)?;
    let xml_of = |c: &str| -> Option<String> {
        let key = format!("{c}.manifest");
        match manifests.get(&key) {
            Some(p) => crate::manifest_mem::read_to_string(p).ok(),
            None => ssu_manifests.get(&key).cloned(),
        }
    };
    // also the image's own manifests: a new deployment reaches unchanged components through
    // unchanged nested deployments (UIRibbon-Deployment 10.0.26100.1 -> uiribbon)
    let img_man = lean11_wim::resolve_ci(root, "Windows/WinSxS/Manifests");
    let img_base = crate::cbs::manifest_base(root).ok();
    let xml_any = |c: &str| -> Option<String> {
        xml_of(c).or_else(|| {
            let raw = std::fs::read(img_man.as_ref()?.join(format!("{c}.manifest"))).ok()?;
            crate::cbs::decode_manifest(img_base.as_ref()?, &raw).ok()
        })
    };
    let bin = |data: Vec<u8>| lean11_hive::RegData { kind: 3, data };
    let (mut n_new, mut n_links) = (0usize, 0usize);
    // component keys the image has before the update
    let image_comps: std::collections::HashSet<String> = match co.key("DerivedData\\Components")? {
        Some(n) => co.children(n).into_iter().map(|(k, _)| k.to_ascii_lowercase()).collect(),
        None => Default::default(),
    };
    // CF 0x80 marks a component with writeable files (`writeableType`, projected as copies) that
    // has been installed: set when it gets installed, kept afterwards (DISM 24H2 NetFx3 + LCU: 619
    // of 619 components with 0x80 have such files, none without; staged ones get none)
    let writeable = |c: &str| xml_any(c).is_some_and(|x| x.contains("writeableType"));
    // installed files that served as a compressed delta base are stored plain now: their f! loses
    // 0x20, their component's CF loses 0x200
    let mut plain_dirs: std::collections::BTreeSet<String> = Default::default();
    for p in decompressed {
        let Some((dir, file)) = p.split_once('/') else { continue };
        let path = format!("DerivedData\\Components\\{dir}");
        let name = format!("f!{}", crate::sxs_payload::f_key(file));
        if let Some(v) = co.get(&path, &name)?.and_then(|d| d.as_dword()) {
            co.set(&path, &name, &lean11_hive::RegData::dword(v & !0x20))?;
        }
        plain_dirs.insert(dir.to_ascii_lowercase());
    }
    // (every component whose compressed files are stored plain: also the superseded .NET rollup's
    // components that stay installed, 0x280 -> 0x80)
    for dir in &plain_dirs {
        let path = format!("DerivedData\\Components\\{dir}");
        // (only when none of its files is still stored compressed)
        let still = co.key(&path)?.is_some_and(|n| co.values(n).iter().any(|(v, d)| v.starts_with("f!") && d.as_dword().is_some_and(|x| x & 0x20 != 0)));
        if !still
            && let Some(v) = co.get(&path, "CF")?.and_then(|d| d.as_dword())
            && v & 0x200 != 0
        {
            if v & !0x200 == 0 {
                co.delete_value(&path, "CF")?;
            } else {
                co.set(&path, "CF", &lean11_hive::RegData::dword(v & !0x200))?;
            }
        }
    }
    // components of the image an enable session installs (staged before): CF loses 0x200 (also
    // without a compressed file: NetFx3 x86 wcf-m_tx_bridge_perf_c_reg 26100.1), 0x80 with writeable
    // files; not a version a newer installed one of its family and version line supersedes (the
    // staged WCF 26100.1 under the .NET rollup's 27000.396 stays compressed)
    if let Some(base_installed) = base_installed {
        let line = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
        let mut by_fam: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
        for c in image_comps.iter().filter(|c| h.installed(c)) {
            if let Some((fam, _)) = crate::sxs_payload::component_family(c) {
                by_fam.entry(fam).or_default().push(c.clone());
            }
        }
        // (only the session's components: the hydrator counts every version with payload as
        // installed, also staged features like IIS)
        let session: std::collections::HashSet<String> = comps.iter().map(|c| c.to_ascii_lowercase()).collect();
        for c in image_comps.iter().filter(|c| session.contains(*c) && h.installed(c) && !base_installed.contains(*c)) {
            let Some((fam, ver)) = crate::sxs_payload::component_family(c) else { continue };
            let superseded = by_fam.get(&fam).is_some_and(|v| {
                v.iter().any(|o| {
                    crate::sxs_payload::component_family(o).is_some_and(|(_, ov)| line(&ov) == line(&ver))
                        && crate::sxs_payload::version_key(o) > crate::sxs_payload::version_key(c)
                })
            });
            if superseded {
                continue;
            }
            let path = format!("DerivedData\\Components\\{c}");
            let v = co.get(&path, "CF")?.and_then(|d| d.as_dword()).unwrap_or(0);
            let still = co.key(&path)?.is_some_and(|n| co.values(n).iter().any(|(k, d)| k.starts_with("f!") && d.as_dword().is_some_and(|x| x & 0x20 != 0)));
            let nv = (if still { v } else { v & !0x200 }) | if writeable(c) { 0x80 } else { 0 };
            if nv == v {
                continue;
            }
            if nv == 0 {
                co.delete_value(&path, "CF")?;
            } else {
                co.set(&path, "CF", &lean11_hive::RegData::dword(nv))?;
            }
        }
    }
    // the image's component keys per family (built when first needed)
    let image_by_fam = std::cell::OnceCell::new();
    // installed versions per family
    let mut fam_dirs: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for n in names_in(root, "Windows/WinSxS") {
        if let Some((fam, _)) = crate::sxs_payload::component_family(&n) {
            fam_dirs.entry(fam).or_default().push(n);
        }
    }
    // the new components' manifests, read and parsed in parallel (HL-313): identity, S256H,
    // writeable files, named files, install dependencies (as component keys)
    struct NewComp {
        id: Result<crate::servicing::Identity>,
        s256: Vec<u8>,
        writeable: bool,
        names_files: bool,
        deps: std::result::Result<Vec<Option<String>>, String>,
    }
    let new_list: Vec<&String> = comps.iter().filter(|c| !h.installed(c)).collect();
    let parsed: Vec<Option<NewComp>> = crate::prefetch::par_map(&new_list, |c| {
        let xml = xml_of(c)?;
        Some(NewComp {
            id: crate::sxs_payload::manifest_identity(&xml),
            s256: sha2::Sha256::digest(xml.as_bytes()).to_vec(),
            writeable: xml.contains("writeableType"),
            names_files: manifest_names_files(&xml),
            deps: crate::servicing::install_dependencies(&xml).map(|v| v.iter().map(|d| d.component_key()).collect()).map_err(|e| format!("{e:#}")),
        })
    });
    let parsed: std::collections::HashMap<&String, NewComp> = new_list.into_iter().zip(parsed).filter_map(|(c, p)| p.map(|p| (c, p))).collect();
    for c in comps {
        if h.installed(c) {
            continue;
        }
        let Some(nc) = parsed.get(c) else { continue };
        let id = nc.id.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
        let path = format!("DerivedData\\Components\\{c}");
        co.create_key(&path)?;
        co.set(&path, "identity", &bin(id.identity_value().into_bytes()))?;
        co.set(&path, "S256H", &bin(nc.s256.clone()))?;
        let mut any_dcs = false;
        for (k, flags) in comp_files.get(c).into_iter().flatten() {
            co.set(&path, &format!("f!{k}"), &lean11_hive::RegData::dword(*flags))?;
            any_dcs |= flags & 0x20 != 0;
        }
        // CF: 0x0c deployment, 0x100 backed up (WinSxS\Backup), 0x200 payload stored compressed,
        // 0x80 installed (projected) with writeable files
        // (not a version a newer installed one of its line supersedes: NetFx3 vb_compiler 26100.1
        // under 27000.360)
        let line = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
        let superseded = crate::sxs_payload::component_family(c).is_some_and(|(fam, ver)| {
            fam_dirs.get(&fam).is_some_and(|v| {
                v.iter().any(|o| {
                    h.installed(o)
                        && crate::sxs_payload::component_family(o).is_some_and(|(_, ov)| line(&ov) == line(&ver))
                        && crate::sxs_payload::version_key(o) > crate::sxs_payload::version_key(c)
                })
            })
        });
        let decomp = really.contains(c) && !superseded && nc.writeable;
        // (the previous version of the same major.minor line when there is one: System.Data 4.0
        // follows 4.0.15920, not the CLR 2 line 10.0.27000)
        let line = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
        let prev_of = |fam: &str, ver: &str| -> Option<&String> {
            let all: Vec<&String> = fam_dirs.get(fam)?.iter().filter(|d| !d.eq_ignore_ascii_case(c)).collect();
            let same: Vec<&String> = all.iter().copied().filter(|d| crate::sxs_payload::component_family(d).is_some_and(|(_, v)| line(&v) == line(ver))).collect();
            let pool = if same.is_empty() { all } else { same };
            pool.into_iter().max_by_key(|d| crate::sxs_payload::version_key(d))
        };
        // a projected new version of a family whose installed version has CF 0x280 (0x200 next to
        // 0x80): the old one's 0x200 goes (21 + 26 components in 25H2/26H2, shell32 0xa80 -> 0x880);
        // with 0x200 alone it stays, DISM 25H2 keeps x86 ctl3d32 26100.1 at 0x200 next to the full
        // file of 26100.7705 (448 + 260 such components, none converted); only within the version
        // line (NetFx3 regsvcs 10.0.26100.1 leaves 4.0.15920.100 at 0x280)
        if really.contains(c)
            && let Some((fam, ver)) = crate::sxs_payload::component_family(c)
            && let Some(old) = prev_of(&fam, &ver)
            && crate::sxs_payload::component_family(old).is_some_and(|(_, ov)| line(&ov) == line(&ver))
        {
            let op = format!("DerivedData\\Components\\{old}");
            if let Some(v) = co.get(&op, "CF")?.and_then(|d| d.as_dword())
                && v & 0x280 == 0x280
            {
                co.set(&op, "CF", &lean11_hive::RegData::dword(v & !0x200))?;
            }
        }
        // the backup flag moves to the new version: previous versions of the family lose CF 0x100
        // (their backup manifests stay; wow64 netio-infrastructure 7019 -> 10075)
        if backup_comps.contains(c)
            && let Some((fam, _)) = crate::sxs_payload::component_family(c)
        {
            // (also versions without a payload folder: the component keys of the image)
            for old in image_by_fam.get_or_init(|| {
                // (in the set's iteration order, like a filter over it)
                let mut m: std::collections::HashMap<String, Vec<&String>> = std::collections::HashMap::new();
                for k in &image_comps {
                    if let Some((f, _)) = crate::sxs_payload::component_family(k) {
                        m.entry(f).or_default().push(k);
                    }
                }
                m
            }).get(&fam).into_iter().flatten() {
                let op = format!("DerivedData\\Components\\{old}");
                if let Some(v) = co.get(&op, "CF")?.and_then(|d| d.as_dword())
                    && v & 0x100 != 0
                {
                    if v & !0x100 == 0 {
                        co.delete_value(&op, "CF")?;
                    } else {
                        co.set(&op, "CF", &lean11_hive::RegData::dword(v & !0x100))?;
                    }
                }
            }
        }
        // 0x40: the manifest names files but the store holds no payload for it (staged checkpoint
        // versions of a combined session; without it DISM /ScanHealth reports "CSI Payload Corrupt")
        let payload_absent = nc.names_files && comp_files.get(c).is_none_or(|v| v.is_empty());
        let cf = component_cf(deployments.contains(c), payload_absent, backup_comps.contains(c), any_dcs, decomp);
        if cf != 0 {
            co.set(&path, "CF", &lean11_hive::RegData::dword(cf))?;
        }
        n_new += 1;
    }
    // component keys by their hash-less prefix: a dependency reference lacks attributes that are
    // part of the hash (versionScope), so it is matched on arch_name_token_version_culture
    let comps_node = co.key("DerivedData\\Components")?.ok_or_else(|| anyhow::anyhow!("COMPONENTS without DerivedData\\Components"))?;
    let mut by_prefix: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for (n, _) in co.children(comps_node) {
        if let Some((head, _)) = n.rsplit_once('_') {
            by_prefix.entry(head.to_ascii_lowercase()).or_default().push(n);
        }
    }
    // every new deployment a package names (deployments.txt, <update><component>) links itself and
    // every component it reaches through install dependencies, nested deployments included
    let resolve = |co: &lean11_hive::Hive, key: String| -> Result<Option<String>> {
        if co.key(&format!("DerivedData\\Components\\{key}"))?.is_some() {
            return Ok(Some(key));
        }
        Ok(match key.rsplit_once('_').and_then(|(head, _)| by_prefix.get(head)) {
            Some(v) if v.len() == 1 => Some(v[0].clone()),
            _ => None,
        })
    };
    // install dependencies of components outside the new ones (the image's own), decoded once
    let mut other_deps: std::collections::HashMap<String, Option<Vec<Option<String>>>> = Default::default();
    for d in comps {
        if h.installed(d) {
            continue;
        }
        let Some(nc) = parsed.get(d) else { continue };
        let id = nc.id.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
        let Some(canon) = id.canonical_key() else { continue };
        let named = deployments.contains(d) || owned.contains(&(id.name.to_ascii_lowercase(), id.version.clone(), id.arch.to_ascii_lowercase(), id.lang.to_ascii_lowercase()));
        if !named {
            continue;
        }
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut stack = vec![d.clone()];
        while let Some(k) = stack.pop() {
            if !seen.insert(k.clone()) {
                continue;
            }
            let path = format!("DerivedData\\Components\\{k}");
            if co.key(&path)?.is_some() {
                co.set(&path, &format!("c!{canon}"), &bin(Vec::new()))?;
                n_links += 1;
            }
            // (as xml_any: a new component's manifest first, else the image's)
            let deps: Vec<Option<String>> = match parsed.get(&k) {
                Some(nc) => nc.deps.clone().map_err(|e| anyhow::anyhow!(e))?,
                None => {
                    if !other_deps.contains_key(&k) {
                        let v = match xml_any(&k) {
                            Some(x) => Some(crate::servicing::install_dependencies(&x)?.iter().map(|d| d.component_key()).collect()),
                            None => None,
                        };
                        other_deps.insert(k.clone(), v);
                    }
                    match &other_deps[&k] {
                        Some(v) => v.clone(),
                        None => continue,
                    }
                }
            };
            for key in deps.into_iter().flatten() {
                if let Some(key) = resolve(&co, key)? {
                    stack.push(key);
                }
            }
        }
    }
    // previous versions that lost their file backups drop flag 0x40 (backed up) from their f! values
    let mut n_unbacked = 0usize;
    for old in backup_losers {
        let Some(node) = co.key(&format!("DerivedData\\Components\\{old}"))? else { continue };
        let vals: Vec<(String, u32)> = co.values(node).into_iter().filter(|(n, _)| n.starts_with("f!")).filter_map(|(n, d)| d.as_dword().map(|v| (n, v))).collect();
        for (n, v) in vals {
            if v & 0x40 != 0 {
                co.set(&format!("DerivedData\\Components\\{old}"), &n, &lean11_hive::RegData::dword(v & !0x40))?;
                n_unbacked += 1;
            }
        }
    }
    let (dep_report, sessions) = write_deployment_owners(&mut co, root, out, comps, &xml_of, owner_pkgs, gone, turned_on)?;
    let ssu_comps: std::collections::HashSet<String> =
        ssu_manifests.keys().filter_map(|k| k.strip_suffix(".manifest")).map(str::to_string).collect();
    let new_comps: std::collections::HashSet<String> = comps.iter().filter(|c| !image_comps.contains(&c.to_ascii_lowercase())).cloned().collect();
    let before_inst: std::collections::HashSet<String> = {
        let base_co = lean11_hive::Hive::open(
            &lean11_wim::resolve_ci(root, "Windows/System32/config/COMPONENTS").ok_or_else(|| anyhow::anyhow!("image has no COMPONENTS hive"))?,
            false,
        )?;
        installed_components(&base_co)?.into_keys().map(|k| k.to_ascii_lowercase()).collect()
    };
    let vi_report = write_versioned_index(&mut co, &xml_any, &ssu_comps, &new_comps, &sessions, &before_inst, is_winpe(root))?;
    // advanced installers that ran: shortcuts (a component in a Shortcut category), NGen tickler
    // (managed assemblies)
    // (approximation: checked against one update only)
    // (WinPE images get no Shortcut installer queue: DISM's WinRE has no Installers key)
    if !is_winpe(root) && comps.iter().any(|c| xml_of(c).is_some_and(|x| x.contains("typeName=\"Shortcut\""))) {
        co.create_key("Installers\\Shortcut")?;
    } else if let Some(n) = co.key("Installers\\Shortcut")?
        && co.values(n).is_empty()
        && co.children(n).is_empty()
    {
        // (a previous session's empty queue key goes when the installer does not run: KB5137006)
        co.delete_key("Installers\\Shortcut")?;
    }
    if comps.iter().any(|c| c.starts_with("msil_")) {
        co.set("Installers\\Ngen", "TicklerArchNative", &lean11_hive::RegData::dword(1))?;
        co.set("Installers\\Ngen", "TicklerArchWoW", &lean11_hive::RegData::dword(1))?;
    }
    // servicing stack versions that accessed the store: `<time> <version> (<build>)`; the update's
    // stack becomes the last one
    let stack = ssu_manifests
        .keys()
        .filter(|k| k.contains("_microsoft-windows-servicingstack_"))
        .filter_map(|k| k.split('_').nth(3).map(str::to_string))
        .max_by_key(|v| crate::sxs_payload::version_key(&format!("x_x_x_{v}_none_0")));
    let no_stack = stack.is_none();
    if let Some(v) = stack
        && let Some(last) = co.get("ServicingStackVersions", "LastWCPVersionToAccessStore")?.and_then(|d| d.as_string())
    {
        let last = last.trim_end_matches('\0').to_string();
        let build = last.split_once(' ').map_or("", |x| x.1).to_string();
        let new = format!("{v} {build}");
        let (ts, ts2) = (servicing_time(0), servicing_time(1));
        co.set("ServicingStackVersions", &last, &lean11_hive::RegData::sz(&format!("{ts} {last}")))?;
        co.set("ServicingStackVersions", &new, &lean11_hive::RegData::sz(&format!("{ts2} {new}")))?;
        co.set("ServicingStackVersions", "LastWCPVersionToAccessStore", &lean11_hive::RegData::sz(&new))?;
    } else if no_stack
        && let Some(last) = co.get("ServicingStackVersions", "LastWCPVersionToAccessStore")?.and_then(|d| d.as_string())
    {
        // (the current stack ran the session: its time stamp moves)
        let last = last.trim_end_matches('\0').to_string();
        co.set("ServicingStackVersions", &last, &lean11_hive::RegData::sz(&format!("{} {last}", servicing_time(0))))?;
    }
    co.commit()?;
    Ok(format!("{n_new} component keys, {n_links} deployment links, {n_unbacked} backup flags cleared; {dep_report}; {vi_report}"))
}

/// `CanonicalData\Deployments` owners and `CanonicalData\Catalogs`:
/// - every update (`<update>` with `<component>`/`<driver>`) of a planned package that the image does
///   not have yet owns its deployments: `p!` and `s!` (staged), plus `i!` when the update is installed
///   (package installed and: the same update of the package's previous version was installed; a new
///   selectable update is off; any other new update follows its detected parent updates).
///   Value name `<p>!CBS_<owner, lower case, "__" -> "_", 60 chars>_<lblob hash of the owner>`,
///   data = owner length (u32), 1 when the update has an `<updateComponent>` else 0 (u32), owner
///   (then 7 + the number of its `<updateComponent>` identities as text) `<package identity>.<update>` (UTF-8).
/// - the package's catalog becomes the deployment's `CatalogThumbprint` (sha256 hex; the last
///   installed owner in install order wins, else the first staged one) and that catalog key lists
///   the deployment (`c!<deployment>`).
/// - a new deployment key gets its `appid` (identity value).
/// - packages the update replaces or drops lose their `i!` values (`p!`/`s!` stay).
pub fn write_deployment_owners(
    co: &mut lean11_hive::Hive,
    root: &std::path::Path,
    out: &std::path::Path,
    comps: &[String],
    xml_of: &dyn Fn(&str) -> Option<String>,
    owner_pkgs: &[OwnerPkg],
    gone: &std::collections::HashSet<String>,
    turned_on: &std::collections::HashSet<String>,
) -> Result<(String, StackSessions)> {
    use sha2::Digest;
    type Id4 = (String, String, String, String);
    const DEP: &str = "CanonicalData\\Deployments";
    let bin = |data: Vec<u8>| lean11_hive::RegData { kind: 3, data };
    let id4 = |name: &str, version: &str, arch: &str, lang: &str| -> Id4 {
        let lang = if lang.eq_ignore_ascii_case("neutral") { "" } else { lang };
        (name.to_ascii_lowercase(), version.to_string(), arch.to_ascii_lowercase(), lang.to_ascii_lowercase())
    };
    let owner_of = |d: &lean11_hive::RegData| -> Option<String> {
        let n = u32::from_le_bytes(d.data.get(..4)?.try_into().ok()?) as usize;
        Some(String::from_utf8_lossy(d.data.get(8..8 + n)?).into_owned())
    };
    let pkg_fam = |pkg: &str| pkg.rsplit_once('~').map_or(pkg, |x| x.0).to_ascii_lowercase();
    // existing deployments by identity, and the owner pairs the image has
    let dep_node = co.key(DEP)?.ok_or_else(|| anyhow::anyhow!("COMPONENTS without {DEP}"))?;
    let mut keys: std::collections::HashMap<Id4, String> = std::collections::HashMap::new();
    let mut base_present: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut base_installed: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut base_pkgs: std::collections::HashSet<String> = std::collections::HashSet::new();
    // owner pairs per package identity (lower case)
    let mut base_present_pkg: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut base_installed_pkg: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut drop_i: Vec<(String, String)> = Vec::new();
    // staged owner values of image package updates the session turns on: they get their `i!`
    let mut add_i: Vec<(String, String, lean11_hive::RegData)> = Vec::new();
    for (k, node) in co.children(dep_node) {
        let vals = co.values(node);
        for (n, d) in &vals {
            if let Some(rest) = n.get(..2).filter(|p| p.eq_ignore_ascii_case("s!")).map(|_| &n[2..])
                && owner_of(d).is_some_and(|o| turned_on.contains(&o.to_ascii_lowercase()))
                && !vals.iter().any(|(m, _)| m.eq_ignore_ascii_case(&format!("i!{rest}")))
            {
                add_i.push((k.clone(), format!("i!{rest}"), d.clone()));
            }
        }
        for (n, d) in co.values(node) {
            if n.eq_ignore_ascii_case("appid") {
                let s = String::from_utf8_lossy(&d.data).into_owned();
                let mut parts = s.split(',').map(str::trim);
                let name = parts.next().unwrap_or("").to_string();
                let mut at: std::collections::HashMap<String, String> = std::collections::HashMap::new();
                for p in parts {
                    if let Some((a, v)) = p.split_once('=') {
                        at.insert(a.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let g = |a: &str| at.get(a).cloned().unwrap_or_default();
                keys.insert(id4(&name, &g("version"), &g("processorarchitecture"), &g("culture")), k.clone());
                continue;
            }
            let b = n.as_bytes();
            if b.len() < 2 || b[1] != b'!' || !matches!(b[0], b'i' | b'p' | b's') {
                continue;
            }
            let Some(owner) = owner_of(&d) else { continue };
            let Some((pkg, upd)) = owner.rsplit_once('.') else { continue };
            base_pkgs.insert(pkg.to_ascii_lowercase());
            base_present.insert((pkg_fam(pkg), upd.to_ascii_lowercase()));
            base_present_pkg.insert((pkg.to_ascii_lowercase(), upd.to_ascii_lowercase()));
            if b[0] == b'i' {
                base_installed_pkg.insert((pkg.to_ascii_lowercase(), upd.to_ascii_lowercase()));
            }
            if b[0] == b'i' {
                base_installed.insert((pkg_fam(pkg), upd.to_ascii_lowercase()));
                if gone.contains(&pkg_key(pkg)) {
                    drop_i.push((k.clone(), n.clone()));
                }
            }
        }
    }
    let base_installed_names: std::collections::HashSet<String> = base_installed.iter().map(|x| x.1.clone()).collect();
    // new deployments: identity from the planned manifests
    let mut new_ids: std::collections::HashMap<Id4, (String, String)> = std::collections::HashMap::new();
    for c in comps {
        let Some(xml) = xml_of(c) else { continue };
        let Ok(id) = crate::sxs_payload::manifest_identity(&xml) else { continue };
        let Some(canon) = id.canonical_key() else { continue };
        new_ids.entry(id4(&id.name, &id.version, &id.arch, &id.lang)).or_insert((canon, id.identity_value()));
    }
    // installed state of every planned update
    let mut by_name: std::collections::HashMap<String, Vec<(usize, usize)>> = std::collections::HashMap::new();
    for (pi, p) in owner_pkgs.iter().enumerate() {
        for (ui, u) in p.mum.updates.iter().enumerate() {
            by_name.entry(u.name.to_ascii_lowercase()).or_default().push((pi, ui));
        }
    }
    /// Owner pairs of the image: (package family, update) and (package identity, update), lower case.
    struct BaseOwners {
        present: std::collections::HashSet<(String, String)>,
        installed: std::collections::HashSet<(String, String)>,
        present_pkg: std::collections::HashSet<(String, String)>,
        installed_pkg: std::collections::HashSet<(String, String)>,
        names: std::collections::HashSet<String>,
    }
    let base = BaseOwners {
        present: base_present,
        installed: base_installed,
        present_pkg: base_present_pkg,
        installed_pkg: base_installed_pkg,
        names: base_installed_names,
    };
    /// Whether an update of a planned package is installed: the package is installed and the plan
    /// says so (updates.txt); without a plan entry the update keeps the state it has in the package
    /// it replaces; an update that package lacks (or of
    /// a package without predecessor that the image does not have in any version) is off when
    /// selectable, else follows its detected parents.
    fn installed(
        pi: usize,
        ui: usize,
        pkgs: &[OwnerPkg],
        by_name: &std::collections::HashMap<String, Vec<(usize, usize)>>,
        base: &BaseOwners,
        memo: &mut std::collections::HashMap<(usize, usize), bool>,
        depth: u32,
    ) -> bool {
        if let Some(&v) = memo.get(&(pi, ui)) {
            return v;
        }
        let p = &pkgs[pi];
        let u = &p.mum.updates[ui];
        let un = u.name.to_ascii_lowercase();
        let fam = (p.identity.rsplit_once('~').map_or(p.identity.as_str(), |x| x.0).to_ascii_lowercase(), un.clone());
        let inherited = match &p.prev {
            Some(q) => {
                let k = (q.to_ascii_lowercase(), un.clone());
                base.present_pkg.contains(&k).then(|| base.installed_pkg.contains(&k))
            }
            None => base.present.contains(&fam).then(|| base.installed.contains(&fam)),
        };
        let v = if !p.installed {
            false
        } else if let Some(&v) = p.update_on.get(&un) {
            // (the plan's decision first: it matches DISM's i! values 1784/1784 in 24H2, the derived
            // state staged Kernel-Package-IsolatedUserMode-Common/Other de-DE 8737, which CBS installs)
            v
        } else if let Some(v) = inherited {
            v
        } else if u.selectable {
            false
        } else {
            memo.insert((pi, ui), true); // cycle guard
            u.detect_updates.iter().chain(&u.detect_parents).all(|n| match by_name.get(&n.to_ascii_lowercase()) {
                Some(hits) if depth < 16 => hits.iter().any(|&(q, x)| installed(q, x, pkgs, by_name, base, memo, depth + 1)),
                _ => base.names.contains(&n.to_ascii_lowercase()),
            })
        };
        memo.insert((pi, ui), v);
        v
    }
    let mut memo = std::collections::HashMap::new();
    // catalog thumbprints: the last installed owner wins; a staged owner only sets a new key's
    let mut thumb_inst: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut thumb_staged: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut created: std::collections::HashSet<String> = std::collections::HashSet::new();
    // the session (previous stack for the servicing stack packages) that last wrote a thumbprint
    let mut writer: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let mut writer_staged: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let mut touched: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut sessions = StackSessions::default();
    // installed components of the image by (name, arch, token), for `<updateComponent>`
    let elevatable: std::collections::HashSet<(String, String, String)> = {
        let base_co = lean11_hive::Hive::open(
            &lean11_wim::resolve_ci(root, "Windows/System32/config/COMPONENTS").ok_or_else(|| anyhow::anyhow!("image has no COMPONENTS hive"))?,
            false,
        )?;
        installed_components(&base_co)?
            .into_values()
            .filter_map(|ident| {
                let mut parts = ident.split(',').map(str::trim);
                let name = parts.next()?.to_ascii_lowercase();
                let mut arch = String::new();
                let mut token = String::new();
                for p in parts {
                    if let Some((k, v)) = p.split_once('=') {
                        match k.trim().to_ascii_lowercase().as_str() {
                            "processorarchitecture" => arch = v.trim().to_ascii_lowercase(),
                            "publickeytoken" => token = v.trim().to_ascii_lowercase(),
                            _ => {}
                        }
                    }
                }
                Some((name, arch, token))
            })
            .collect()
    };
    // every installed owner lists the deployment in its catalog
    let mut listed: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let (mut n_vals, mut n_newkeys, mut n_unresolved) = (0usize, 0usize, 0usize);
    for (pi, p) in owner_pkgs.iter().enumerate() {
        if base_pkgs.contains(&p.identity.to_ascii_lowercase()) {
            continue;
        }
        let cat = p.catalog.as_ref().map(|c| hex::encode(sha2::Sha256::digest(c)));
        for (ui, u) in p.mum.updates.iter().enumerate() {
            if u.components.is_empty() && u.drivers.is_empty() {
                continue;
            }
            // (an update that elevates components is installed only where one of them is: the NetFx3
            // updates of Package_5_for_KB5137006 stay staged without NetFx3)
            let inst = installed(pi, ui, owner_pkgs, &by_name, &base, &mut memo, 0)
                && (u.update_components.is_empty()
                    || u.update_components.iter().any(|r| {
                        elevatable.contains(&(r.name.to_ascii_lowercase(), r.arch.to_ascii_lowercase(), r.token.to_ascii_lowercase()))
                    }));
            let owner = format!("{}.{}", p.identity, u.name);
            let short: String = owner.to_ascii_lowercase().replace("__", "_").chars().take(60).collect();
            let vname = format!("CBS_{short}_{:016x}", crate::cbs::lblob_hash(&owner));
            let mut data = (owner.len() as u32).to_le_bytes().to_vec();
            // (1 for an update that elevates installed components: 377 of Package_7_for_KB5137006)
            data.extend(u32::from(u.update_component).to_le_bytes());
            data.extend(owner.as_bytes());
            // (followed by the elevation as text: 8 for elevate="build", 2 for "revision", +1 for more
            // than one identity: "8"/"9" in 253 + 154 values of KB5137006, "2"/"3" in all 191 of the
            // Safe OS update)
            if u.update_component {
                let base = if u.update_elevate == "build" { 8 } else { 2 };
                data.extend((base + usize::from(u.update_components.len() > 1)).to_string().as_bytes());
            }
            for c in u.components.iter().chain(&u.drivers) {
                let k4 = id4(&c.name, &c.version, &c.arch, &c.lang);
                let key = match keys.get(&k4) {
                    Some(k) => k.clone(),
                    None => {
                        let Some((canon, idv)) = new_ids.get(&k4) else {
                            n_unresolved += 1;
                            continue;
                        };
                        // the name as the owning package spells it
                        let idv = match idv.split_once(',') {
                            Some((n, rest)) if n.eq_ignore_ascii_case(&c.name) => format!("{}, {}", c.name, rest.trim_start()),
                            _ => idv.clone(),
                        };
                        co.set(&format!("{DEP}\\{canon}"), "appid", &bin(idv.into_bytes()))?;
                        keys.insert(k4, canon.clone());
                        created.insert(canon.clone());
                        n_newkeys += 1;
                        canon.clone()
                    }
                };
                let path = format!("{DEP}\\{key}");
                touched.insert(key.clone());
                if p.ssu { &mut sessions.touched_old } else { &mut sessions.touched_new }.insert(key.clone());
                for pre in ["p", "s"].into_iter().chain(inst.then_some("i")) {
                    co.set(&path, &format!("{pre}!{vname}"), &bin(data.clone()))?;
                    n_vals += 1;
                }
                // the last owner (installed first) sets the thumbprint; every staged owner's catalog
                // lists a deployment it creates (IIS, Hyper-V merged packages)
                if let Some(cat) = &cat {
                    if inst {
                        writer.insert(key.clone(), p.ssu);
                        thumb_inst.insert(key.clone(), cat.clone());
                        listed.insert((cat.clone(), key));
                    } else if created.contains(&key) || !p.checkpoint && {
                        // (also an existing deployment without installed owner whose owners are other
                        // packages: the NetFx3 deployments of the staged Package_17_for_KB5126052 take
                        // Package_10_for_KB5137006's catalog; a previous version of the same package
                        // keeps its catalog, the IIS and Hyper-V packages of KB5132057; an installed
                        // owner this session drops still counts, DISM 24H2 keeps the catalog of
                        // dual_bthspp 26100.1 whose Client-Desktop-Required-Package0314 loses i!; a
                        // staged checkpoint package leaves it alone, hvservice.inf-languagepack 26100.1
                        // with Undocked-Hypervisor-hvservice.inf-Package de-DE 26100.1591)
                        let base_of = |o: &str| o.split('~').next().unwrap_or("").to_ascii_lowercase();
                        let me = base_of(&p.identity);
                        co.key(&path)?.is_some_and(|n| {
                            let vals = co.values(n);
                            // (an installed owner this session drops does not count)
                            !vals.iter().any(|(v, _)| v.starts_with("i!"))
                                && vals.iter().filter(|(v, _)| v.starts_with("p!")).all(|(_, d)| {
                                    let len = d.data.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).unwrap_or(0);
                                    let owner = d.data.get(8..8 + len).map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
                                    // (this package's own values of this session do not count)
                                    owner.to_ascii_lowercase().starts_with(&format!("{}.", p.identity.to_ascii_lowercase())) || base_of(&owner) != me
                                })
                        })
                    } {
                        // (several staged owners, in CBS resolve order: when all are checkpoint packages
                        // the first wins, as soon as one belongs to the update itself the last; the
                        // checkpoint's packages come first in owner_pkgs, so an update package overwrites
                        // and a later checkpoint package does not. DISM 24H2 36 of 50, 25H2 2 of 3, 26H2
                        // IIS; the rest is DISM's own variance from parallel staging, docs/re/updates.md)
                        if !p.checkpoint || !thumb_staged.contains_key(&key) {
                            writer_staged.insert(key.clone(), p.ssu);
                            thumb_staged.insert(key.clone(), cat.clone());
                        }
                        listed.insert((cat.clone(), key));
                    }
                }
            }
        }
    }
    for (k, n, d) in &add_i {
        co.set(&format!("{DEP}\\{k}"), n, d)?;
        touched.insert(k.clone());
        sessions.touched_new.insert(k.clone());
    }
    for (k, n) in &drop_i {
        co.delete_value(&format!("{DEP}\\{k}"), n)?;
        touched.insert(k.clone());
        sessions.touched_new.insert(k.clone());
    }
    let n_drivers = write_driver_owners(co, root, out, &touched)?;
    let mut thumb = thumb_staged;
    thumb.retain(|k, _| !thumb_inst.contains_key(k));
    listed.extend(thumb.iter().map(|(k, c)| (c.clone(), k.clone())));
    thumb.extend(thumb_inst);
    for (k, cat) in &thumb {
        co.set(&format!("{DEP}\\{k}"), "CatalogThumbprint", &lean11_hive::RegData::sz(cat))?;
        if writer.get(k).or(writer_staged.get(k)) == Some(&true) { &mut sessions.ct_old } else { &mut sessions.ct_new }.insert(k.clone(), cat.clone());
    }
    // a staged deployment the session installs takes the catalog of the package that installs it
    // and marks it in the versioned index as well (NetFx3: 65 deployments of the turned-on .NET
    // rollup KB5126052 and the de-DE language packs). On 26H2 that is the catalog it has already; on
    // 25H2 the de-DE NetFx3 LanguagePack deployments were staged by other packages and DISM moves
    // their CatalogThumbprint to the 26100.6584 NetFx3-OC / NetFx3-OnDemand de-DE catalogs, lists
    // them under CanonicalData\Catalogs and puts the catalog into the component store (a hard link of
    // the package's catalog); the old catalog keeps its c! value.
    let pkg_of_owner = |o: &str| -> Option<String> {
        let (head, tail) = o.rsplit_once('~')?;
        let ver: Vec<&str> = tail.split('.').take(4).collect();
        (ver.len() == 4).then(|| format!("{head}~{}", ver.join(".")))
    };
    let mut cat_of_pkg: std::collections::HashMap<String, Option<(String, String)>> = Default::default();
    let mut done_staged: std::collections::HashSet<String> = Default::default();
    for (k, n, d) in &add_i {
        // a deployment with several turned-on owners follows the first in value order (NetFx3: each
        // de-DE LanguagePack deployment has one installing package)
        if thumb.contains_key(k) || !n.starts_with("i!") || !done_staged.insert(k.clone()) {
            continue;
        }
        let Some(old) = co.get(&format!("{DEP}\\{k}"), "CatalogThumbprint")?.and_then(|d| d.as_string()) else { continue };
        let pkg_cat = owner_of(d).and_then(|o| pkg_of_owner(&o)).and_then(|pkg| {
            cat_of_pkg
                .entry(pkg.to_ascii_lowercase())
                .or_insert_with(|| {
                    let rel = format!("Windows/servicing/Packages/{pkg}.cat");
                    let file = lean11_wim::resolve_ci(out, &rel).or_else(|| lean11_wim::resolve_ci(root, &rel))?;
                    let data = std::fs::read(&file).ok()?;
                    let name = file.file_name()?.to_string_lossy().into_owned();
                    Some((hex::encode(sha2::Sha256::digest(&data)), name))
                })
                .clone()
        });
        let cat = match pkg_cat {
            Some((cat, name)) if !cat.eq_ignore_ascii_case(&old) => {
                co.set(&format!("{DEP}\\{k}"), "CatalogThumbprint", &lean11_hive::RegData::sz(&cat))?;
                listed.insert((cat.clone(), k.clone()));
                let sxs_cat = format!("Windows/WinSxS/Catalogs/{cat}.cat");
                if lean11_wim::resolve_ci(root, &sxs_cat).is_none() && lean11_wim::resolve_ci(out, &sxs_cat).is_none() {
                    let pkg_rel = format!("Windows/servicing/Packages/{name}");
                    let src = lean11_wim::resolve_ci(out, &pkg_rel)
                        .or_else(|| lean11_wim::resolve_ci(root, &pkg_rel))
                        .ok_or_else(|| anyhow::anyhow!("package catalog {pkg_rel} vanished"))?;
                    let dest = out.join(&sxs_cat);
                    if let Some(p) = dest.parent() {
                        std::fs::create_dir_all(p)?;
                    }
                    std::fs::write(&dest, std::fs::read(&src)?)?;
                    add_link(out, &dest, std::path::Path::new(&pkg_rel))?;
                }
                cat
            }
            _ => old,
        };
        sessions.ct_new.entry(k.clone()).or_insert(cat);
    }
    for (cat, k) in &listed {
        co.set(&format!("CanonicalData\\Catalogs\\{cat}"), &format!("c!{k}"), &bin(Vec::new()))?;
    }
    Ok((format!(
        "{n_vals} deployment owner values ({n_newkeys} new deployments, {n_unresolved} unresolved), {} installed owners of image package updates turned on, {} installed owners of replaced packages dropped, {} catalog thumbprints, {n_drivers} driver keys",
        add_i.len(),
        drop_i.len(),
        thumb.len()
    ), sessions))
}

/// `DerivedData\\VersionedIndex\\<stack>\\ComponentFamilies\\<family key>\\v!<version>`: the servicing
/// stack's cache of component properties (wcp.dll VersionedIndexHelper / CRawStoreLayout).
/// - a family key created while populating gets `SomeUnparsedVersionsExist` (binary 00); one
///   version key per component.
/// - `@` (dword flags, PopulateComponentVersionedIndexKey) is written when the stack queries a
///   component: the components a session's deployments reach (`c!`), and the servicing stack's own
///   components; `CT` (UTF-16 thumbprint, AddVerifiedCatalogMarkInVersionedIndex) on a deployment
///   whose catalog the session verified.
/// - the previous stack's index (it installs the servicing stack): its values are dropped, every
///   family key gets `SomeUnparsedVersionsExist`, the new stack components are added and queried
///   together with the installed version of their families.
/// - the new stack's index: populated from all components present when it starts (all but the
///   update's other new components, whose families it adds without the marker).
pub fn write_versioned_index(
    co: &mut lean11_hive::Hive,
    xml_of: &dyn Fn(&str) -> Option<String>,
    ssu_comps: &std::collections::HashSet<String>,
    new_comps: &std::collections::HashSet<String>,
    sessions: &StackSessions,
    before_inst: &std::collections::HashSet<String>,
    winpe: bool,
) -> Result<String> {
    const VI: &str = "DerivedData\\VersionedIndex";
    let bin = |data: Vec<u8>| lean11_hive::RegData { kind: 3, data };
    let Some(last) = co.get("ServicingStackVersions", "LastWCPVersionToAccessStore")?.and_then(|d| d.as_string()) else {
        return Ok("no versioned index (no stack version)".into());
    };
    let old_stack = last.trim_end_matches('\0').to_string();
    let build = old_stack.split_once(' ').map_or("", |x| x.1).to_string();
    let new_ver = ssu_comps
        .iter()
        .filter(|k| k.contains("_microsoft-windows-servicingstack_"))
        .filter_map(|k| k.split('_').nth(3).map(str::to_string))
        .max_by_key(|v| crate::sxs_payload::version_key(&format!("x_x_x_{v}_none_0")));
    let new_stack = match &new_ver {
        Some(v) => format!("{v} {build}"),
        None => old_stack.clone(),
    };
    let old_cf = format!("{VI}\\{old_stack}\\ComponentFamilies");
    let new_cf = format!("{VI}\\{new_stack}\\ComponentFamilies");
    // components: family key, version, identity, deployments reaching it
    struct C {
        fam: String,
        ver: String,
        ident: String,
        links: Vec<String>,
        cf: u32,
    }
    let mut all: Vec<(String, C)> = Vec::new();
    let cn = co.key("DerivedData\\Components")?.ok_or_else(|| anyhow::anyhow!("COMPONENTS without DerivedData\\Components"))?;
    for (n, node) in co.children(cn) {
        let mut ident = None;
        let mut links = Vec::new();
        let mut cf = 0u32;
        for (v, d) in co.values(node) {
            if v == "CF" {
                cf = d.as_dword().unwrap_or(0);
            } else if v == "identity" {
                ident = Some(String::from_utf8_lossy(&d.data).trim_end_matches('\0').to_string());
            } else if let Some(l) = v.strip_prefix("c!") {
                links.push(l.to_string());
            }
        }
        let Some(ident) = ident else { continue };
        let Some(fam) = crate::cbs::family_key(&n, &ident) else { continue };
        let Some(ver) = ident.split(',').filter_map(|p| p.trim().split_once('=')).find(|(k, _)| k.eq_ignore_ascii_case("Version")).map(|x| x.1.trim().to_string())
        else {
            continue;
        };
        all.push((n, C { fam, ver, ident, links, cf }));
    }
    // deployments by identity (a component that is itself a deployment carries its catalog mark)
    let mut dep_of: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if let Some(dn) = co.key("CanonicalData\\Deployments")? {
        for (k, node) in co.children(dn) {
            if let Some(a) = co.value(node, "appid")? {
                dep_of.insert(String::from_utf8_lossy(&a.data).to_ascii_lowercase(), k);
            }
        }
    }
    // the previous index: flags it had (also the source for components without a manifest here)
    let mut old_flags: std::collections::HashMap<(String, String), u32> = std::collections::HashMap::new();
    if let Some(fk) = co.key(&old_cf)? {
        for (f, fnode) in co.children(fk) {
            for (v, vnode) in co.children(fnode) {
                if let Some(x) = co.value(vnode, "")?.and_then(|d| d.as_dword()) {
                    old_flags.insert((f.to_ascii_lowercase(), v.to_ascii_lowercase()), x);
                }
            }
        }
    }
    let flags_of = |c: &str, e: &C| -> Option<u32> {
        xml_of(c).and_then(|x| crate::sxs_payload::versioned_index_flags(&x)).or_else(|| old_flags.get(&(e.fam.to_ascii_lowercase(), format!("v!{}", e.ver).to_ascii_lowercase())).copied())
    };
    let mut n_vals = 0usize;
    let mut write_entry = |co: &mut lean11_hive::Hive, cf: &str, c: &str, e: &C, query: bool, ct: Option<&String>| -> Result<()> {
        let fpath = format!("{cf}\\{}", e.fam);
        if co.key(&fpath)?.is_none() {
            co.set(&fpath, "SomeUnparsedVersionsExist", &bin(vec![0]))?;
        }
        let vpath = format!("{fpath}\\v!{}", e.ver);
        co.create_key(&vpath)?;
        if query && let Some(x) = flags_of(c, e) {
            co.set(&vpath, "", &lean11_hive::RegData::dword(x))?;
            n_vals += 1;
            if let Some(t) = ct {
                let data: Vec<u8> = t.encode_utf16().flat_map(u16::to_le_bytes).collect();
                co.set(&vpath, "CT", &bin(data))?;
                n_vals += 1;
            }
        }
        Ok(())
    };
    let ct_of = |e: &C, ct: &std::collections::HashMap<String, String>| -> Option<String> {
        dep_of.get(&e.ident.to_ascii_lowercase()).and_then(|d| ct.get(d)).cloned()
    };
    // an update without servicing stack (the .NET rollup) runs in the current stack, whose index it
    // extends: the update's new components get their version keys (a new family without the marker),
    // and the stack queries every component a touched deployment reaches plus, per family of those
    // and major.minor line, the highest installed version before and after the session (the winner it
    // re-evaluates: RTM 4.0.15912.0 when the superseded rollup's 4.0.15920.100 goes). 2694 of DISM's
    // 2692 values for KB5137006 (two WOW64 RTM winners are not queried) and the 447 catalog marks.
    if new_ver.is_none() {
        let after_inst: std::collections::HashSet<String> = installed_components(co)?.into_keys().map(|k| k.to_ascii_lowercase()).collect();
        let line = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
        let vkey = |v: &str| crate::sxs_payload::version_key(&format!("x_x_x_{v}_none_0"));
        let touched: std::collections::HashSet<&String> = all.iter().filter(|(_, e)| e.links.iter().any(|l| sessions.touched_new.contains(l))).map(|(c, _)| c).collect();
        let fams: std::collections::HashSet<&String> = all.iter().filter(|(c, _)| touched.contains(c)).map(|(_, e)| &e.fam).collect();
        // (family, line) -> highest installed before / after
        let mut win: std::collections::HashMap<(String, String, bool), (String, (u32, u32, u32, u32))> = Default::default();
        for (c, e) in &all {
            if !fams.contains(&e.fam) {
                continue;
            }
            let l = c.to_ascii_lowercase();
            for (after, inst) in [(false, before_inst.contains(&l)), (true, after_inst.contains(&l))] {
                if !inst {
                    continue;
                }
                let k = vkey(&e.ver);
                let cur = win.entry((e.fam.clone(), line(&e.ver), after)).or_insert((c.clone(), k));
                if k > cur.1 || (k == cur.1 && c.as_str() < cur.0.as_str()) {
                    *cur = (c.clone(), k);
                }
            }
        }
        let winners: std::collections::HashSet<&String> = win.values().map(|x| &x.0).collect();
        // WinPE (Safe OS update, superseded packages removed): the stack queries every component but
        // those with CF 0x200 (5116 of 5143 version keys of DISM's WinRE) and drops the indexes of
        // the other stacks
        if winpe
            && let Some(vk) = co.key(VI)? {
                let others: Vec<String> = co.children(vk).into_iter().map(|(k, _)| k).filter(|k| !k.eq_ignore_ascii_case(&old_stack)).collect();
                for k in others {
                    co.delete_key(&format!("{VI}\\{k}"))?;
                }
            }
        for (c, e) in &all {
            let query = touched.contains(c) || winners.contains(c) || (winpe && e.cf & 0x200 == 0);
            let fpath = format!("{old_cf}\\{}", e.fam);
            let is_new = new_comps.contains(c);
            if !query && !is_new {
                continue;
            }
            if is_new && co.key(&fpath)?.is_none() {
                co.create_key(&fpath)?;
            }
            let ct = ct_of(e, &sessions.ct_new);
            write_entry(co, &old_cf, c, e, query, ct.as_ref())?;
        }
        return Ok(format!("versioned index {old_stack} (no servicing stack): {} touched, {} winners queried", touched.len(), winners.len()));
    }
    // previous stack: drop its values, mark every family, add and query the new stack components and
    // the installed version of their families
    if let Some(fk) = co.key(&old_cf)? {
        for (_, fnode) in co.children(fk) {
            for (_, vnode) in co.children(fnode) {
                co.retain_values(vnode, |_, _| false)?;
            }
        }
        for (f, _) in co.children(fk) {
            co.set(&format!("{old_cf}\\{f}"), "SomeUnparsedVersionsExist", &bin(vec![0]))?;
        }
    }
    let ssu_fams: std::collections::HashSet<String> = all.iter().filter(|(c, _)| ssu_comps.contains(c)).map(|(_, e)| e.fam.clone()).collect();
    let mut prev_of_fam: std::collections::HashMap<String, (String, (u32, u32, u32, u32))> = std::collections::HashMap::new();
    for (c, e) in &all {
        if ssu_fams.contains(&e.fam) && !ssu_comps.contains(c) && !new_comps.contains(c) {
            let vk = crate::sxs_payload::version_key(&format!("x_x_x_{}_none_0", e.ver));
            let cur = prev_of_fam.entry(e.fam.clone()).or_insert((c.clone(), vk));
            if vk > cur.1 {
                *cur = (c.clone(), vk);
            }
        }
    }
    let prev: std::collections::HashSet<&String> = prev_of_fam.values().map(|x| &x.0).collect();
    for (c, e) in &all {
        if new_comps.contains(c) && !ssu_comps.contains(c) {
            continue;
        }
        let query = prev.contains(c) || e.links.iter().any(|l| sessions.touched_old.contains(l));
        if ssu_comps.contains(c) || query {
            let ct = ct_of(e, &sessions.ct_old);
            write_entry(co, &old_cf, c, e, query, ct.as_ref())?;
        }
    }
    // new stack: populate from the components present at its start, then the update's components
    const STACK_HOSTS: [&str; 4] = [
        // the stack itself and the hosts of the advanced installers it runs offline
        // (approximation: verified for one update)
        "microsoft-windows-servicingstack",
        "microsoft-windows-servicingstack-installers-onecore",
        "microsoft-windows-servicingstack-boot-onecore",
        "microsoft-windows-servicingstack-mof-onecoreadmin",
    ];
    let host_arch = all
        .iter()
        .find(|(c, _)| ssu_comps.contains(c) && c.contains("_microsoft-windows-servicingstack_"))
        .and_then(|(c, _)| c.split('_').next().map(str::to_string))
        .unwrap_or_default();
    for pass in [false, true] {
        for (c, e) in &all {
            let late = new_comps.contains(c) && !ssu_comps.contains(c);
            if late != pass {
                continue;
            }
            let fpath = format!("{new_cf}\\{}", e.fam);
            if late && co.key(&fpath)?.is_none() {
                co.create_key(&fpath)?;
            }
            let name = e.ident.split(',').next().unwrap_or("").trim().to_ascii_lowercase();
            let host = ssu_comps.contains(c) && c.starts_with(&format!("{host_arch}_")) && STACK_HOSTS.contains(&name.as_str());
            let query = host || (!ssu_comps.contains(c) && e.links.iter().any(|l| sessions.touched_new.contains(l)));
            let ct = ct_of(e, &sessions.ct_new);
            write_entry(co, &new_cf, c, e, query, ct.as_ref())?;
        }
    }
    Ok(format!("versioned index {new_stack}: {} components, {n_vals} values", all.len()))
}

/// What a servicing stack session did to the deployments (previous stack: the update's servicing
/// stack packages; new stack: the rest).
#[derive(Default)]
pub struct StackSessions {
    touched_old: std::collections::HashSet<String>,
    touched_new: std::collections::HashSet<String>,
    /// deployment -> catalog thumbprint it verified
    ct_old: std::collections::HashMap<String, String>,
    ct_new: std::collections::HashMap<String, String>,
}

pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for ch in data.chunks(3) {
        let b = [ch[0], *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            o.push(if i <= ch.len() { T[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    o
}

/// `Drivers\<arch>\<inf>\<base64 sha256 of the .inf>`: one value `<package identity>~<update>` (dword
/// 0) per installed owner (`i!`) of the driver deployment; a key without owners goes.
pub fn write_driver_owners(
    co: &mut lean11_hive::Hive,
    root: &std::path::Path,
    out: &std::path::Path,
    touched: &std::collections::HashSet<String>,
) -> Result<usize> {
    use sha2::Digest;
    const DEP: &str = "CanonicalData\\Deployments";
    // component directory of a driver identity (DerivedData\Components identity values)
    let norm = |s: &str| -> String { s.split(',').map(|p| p.trim().to_ascii_lowercase()).collect::<Vec<_>>().join(",") };
    let mut dirs: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if let Some(cn) = co.key("DerivedData\\Components")? {
        for (n, node) in co.children(cn) {
            // (long names are abbreviated: product-onecore__du..t_bluetooth_hfp.inf, so the
            // identity decides)
            if !n.contains(".inf_") {
                continue;
            }
            if let Some(d) = co.value(node, "identity")? {
                let id = String::from_utf8_lossy(&d.data).into_owned();
                if id.to_ascii_lowercase().contains("dualmodedriver") {
                    dirs.insert(norm(&id), n);
                }
            }
        }
    }
    let mut n = 0usize;
    let mut targets: std::collections::HashMap<String, std::collections::BTreeSet<String>> = std::collections::HashMap::new();
    for k in touched {
        let path = format!("{DEP}\\{k}");
        let Some(appid) = co.get(&path, "appid")? else { continue };
        let idv = String::from_utf8_lossy(&appid.data).into_owned();
        if !idv.to_ascii_lowercase().contains("type=dualmodedriver") {
            continue;
        }
        let name = idv.split(',').next().unwrap_or("").trim().to_string();
        // dual_<inf>, also prefixed (product-onecore__dual_<inf>)
        let lname = name.to_ascii_lowercase();
        let Some(at) = (if lname.starts_with("dual_") { Some(0) } else { lname.find("__dual_").map(|i| i + 2) }) else { continue };
        let inf = &name[at + 5..];
        let arch = idv
            .split(',')
            .filter_map(|p| p.trim().split_once('='))
            .find(|(a, _)| a.eq_ignore_ascii_case("ProcessorArchitecture"))
            .map(|x| x.1.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let Some(dir) = dirs.get(&norm(&idv)) else { continue };
        let file = [out, root].iter().find_map(|r| {
            let d = lean11_wim::resolve_ci(r, &format!("Windows/WinSxS/{dir}"))?;
            std::fs::read_dir(&d).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(inf)).and_then(|e| std::fs::read(e.path()).ok())
        });
        let Some(raw) = file else { continue };
        let hash = base64(&sha2::Sha256::digest(lean11_cab::sxs::plain(&raw)?));
        let node = co.key(&path)?.ok_or_else(|| anyhow::anyhow!("{path} vanished"))?;
        let owners: Vec<String> = co
            .values(node)
            .into_iter()
            .filter(|(v, _)| v.starts_with("i!"))
            .filter_map(|(_, d)| {
                let l = u32::from_le_bytes(d.data.get(..4)?.try_into().ok()?) as usize;
                let o = String::from_utf8_lossy(d.data.get(8..8 + l)?).into_owned();
                o.rsplit_once('.').map(|(p, u)| format!("{p}~{u}"))
            })
            .collect();
        // the inf key as the image names it (case)
        let akey = format!("Drivers\\{arch}");
        let inf_name = co
            .key(&akey)?
            .and_then(|a| co.children(a).into_iter().map(|x| x.0).find(|x| x.eq_ignore_ascii_case(inf)))
            .unwrap_or_else(|| inf.to_ascii_lowercase());
        // versions with the same .inf share the key: collect all their owners first
        targets.entry(format!("{akey}\\{inf_name}\\{hash}")).or_default().extend(owners);
    }
    // (sorted: deterministic order)
    let mut targets: Vec<(String, std::collections::BTreeSet<String>)> = targets.into_iter().collect();
    targets.sort();
    for (dk, owners) in targets {
        if owners.is_empty() {
            co.delete_key(&dk)?;
            // (the .inf key goes with its last version: DISM 24H2 drops Drivers\amd64\wini3c.inf)
            if let Some((inf_key, _)) = dk.rsplit_once('\\')
                && let Some(node) = co.key(inf_key)?
                && co.children(node).is_empty()
                && co.values(node).is_empty()
            {
                co.delete_key(inf_key)?;
            }
            continue;
        }
        if let Some(node) = co.key(&dk)? {
            co.retain_values(node, |_, _| false)?;
        }
        for o in &owners {
            co.set(&dk, o, &lean11_hive::RegData::dword(0))?;
        }
        n += 1;
    }
    Ok(n)
}

/// Lower-case file names in an image directory (empty if it does not exist).
pub fn names_in(root: &std::path::Path, rel: &str) -> std::collections::HashSet<String> {
    lean11_wim::resolve_ci(root, rel)
        .and_then(|d| std::fs::read_dir(d).ok())
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_ascii_lowercase())
        .collect()
}

/// The directories an enable session creates for a component without files it installs: the
/// owned ones and the owner candidates (a `<securityDescriptor>`, attributes=, compression=; NetFx3
/// on 24H2: NETFX35WPFComp wow64 creates Framework\v3.5\Windows Presentation Foundation).
fn session_created_directories(xml: &str) -> Vec<String> {
    let mut v: Vec<String> = filemap_entries(xml)
        .map(|(_, e)| e.into_iter().filter(|(_, n, fl)| n == "." && fl & 0x300 != 0).map(|(d, _, _)| d).collect())
        .unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    v.retain(|d| seen.insert(d.to_ascii_lowercase()));
    v
}

/// The directories a manifest declares with `owner="true"`, as image paths.
fn owned_directories(xml: &str) -> Vec<String> {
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
        .filter(|d| d.attribute("owner").is_some_and(|o| o.eq_ignore_ascii_case("true")))
        .filter_map(|d| d.attribute("destinationPath"))
        .filter_map(|dest| crate::cbs::map_destination_ext(&format!("{}\\", dest.trim_end_matches('\\')), wow64, true))
        .collect()
}

/// What DISM writes besides the component directories (#13 M4): manifests of the new components
/// (raw, as the update carries them), the catalogs of the new packages (servicing\Packages, CatRoot,
/// WinSxS\Catalogs\<sha256>.cat), the servicing stack's packages (.mum + .cat), the update's MumX
/// archive and the servicing stack version marker.
pub fn write_update_metadata(
    root: &std::path::Path,
    out: &std::path::Path,
    plan: &std::path::Path,
    comps: &[String],
    unprojected: &std::collections::HashSet<String>,
    update: &crate::sxs_payload::UpdatePackage,
    ssu_cab: Option<&lean11_cab::Package>,
    mut deleted: Vec<String>,
) -> Result<String> {
    use sha2::Digest;
    let mut ph = crate::timing::Phase::new("metadata: extract: clear");
    let sxs = out.join("Windows/WinSxS");
    // reading thousands of single files from the (solid) metadata WIM is slow: extract it once; a
    // combined session uses the joined metadata the plan was made from (the checkpoint's manifests
    // and packages as well)
    // (the later steps find the folder with payload_meta_dir)
    // (the install's own extracted metadata of this update is read where it is: HL-313, the second
    // extraction cost ~230 s on NTFS)
    let joined = plan.parent().filter(|w| plan.join(CHECKPOINT_STAGED).is_file() || w.join(LCU_META_DONE).is_file()).map(update_meta_dir).filter(|d| d.is_dir());
    let _ = std::fs::remove_dir_all(out.join(".work/meta"));
    let _ = std::fs::remove_file(out.join(META_LINK));
    ph.next("metadata: extract");
    let joined_used = joined.is_some();
    let meta_dir = match joined {
        Some(d) => {
            std::fs::create_dir_all(out.join(".work"))?;
            std::fs::write(out.join(META_LINK), d.to_string_lossy().as_bytes())?;
            d
        }
        None => {
            let d = out.join(".work/meta");
            forget_meta_listing(&d);
            update.extract_meta(&d)?;
            d
        }
    };
    ph.next("metadata: extract: list");
    let meta_files: std::collections::HashMap<String, std::path::PathBuf> =
        meta_listing(&meta_dir)?.iter().map(|(n, _)| (n.to_ascii_lowercase(), meta_dir.join(n))).collect();
    log::debug!(target: "lean11_timing", "metadata: {} files in {} ({})", meta_files.len(), meta_dir.display(), if joined_used { "joined" } else { "extracted" });
    let write = |p: std::path::PathBuf, data: &[u8]| -> Result<()> {
        std::fs::create_dir_all(p.parent().unwrap())?;
        std::fs::write(&p, data).with_context(|| p.display().to_string())
    };
    let from = |name: &str| -> Result<Option<(String, Vec<u8>)>> {
        if let Some(p) = meta_files.get(&name.to_ascii_lowercase()) {
            return Ok(Some((p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read(p)?)));
        }
        if let Some(pkg) = ssu_cab
            && let Some(e) = pkg.find(name)
        {
            let file = e.name.rsplit('/').next().unwrap_or(&e.name).to_string();
            return Ok(Some((file, pkg.read(&e.name)?)));
        }
        Ok(None)
    };
    // image paths DISM removes (written to DELETED.txt; the projection's come in)
    // manifests of components the image does not have yet; a family that had a settings manifest
    // moves it to the new version (same file)
    ph.next("metadata: manifests");
    let have = names_in(root, "Windows/WinSxS/Manifests");
    let mut settings: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for n in names_in(root, "Windows/WinSxS/SettingsManifests") {
        if let Some((fam, _)) = n.strip_suffix(".manifest").and_then(crate::sxs_payload::component_family) {
            settings.entry(fam).or_default().push(n);
        }
    }
    let (mut n_man, mut n_set) = (0, 0);
    let mut man_base: Option<Option<Vec<u8>>> = None;
    // settings manifests: a new installed version replaces the family's settings manifests and is one
    // itself when it declares settings (a settings schema or overridable values; DISM 24H2: 465 of
    // 10518 new installed components, waasmedic 26100.9818 new, ndis-packetcapture 26100.4484 none
    // while 26100.1 had one); staged versions get none (a combined session's checkpoint versions)
    let installed_new: std::collections::HashSet<String> = [plan.to_path_buf(), plan.with_file_name("plan-ssu")]
        .iter()
        .flat_map(|d| ["components.txt", "deployments.txt"].map(|f| d.join(f)))
        .flat_map(|p| std::fs::read_to_string(p).unwrap_or_default().lines().map(str::to_string).collect::<Vec<_>>())
        .filter_map(|l| {
            let mut f = l.split('\t');
            let k = f.next()?.to_ascii_lowercase();
            (f.next()? == "Installed").then_some(k)
        })
        .collect();
    let is_settings = |xml: &str| xml.contains("<xsd:schema") || xml.contains("<overridable") || xml.contains(":overridable");
    // (read in order; compressed, written and checked for settings in parallel: HL-313)
    let mut todo: Vec<(&String, String, Vec<u8>)> = Vec::new();
    ph.next("metadata: manifests: read");
    // (the metadata's files read ahead on several threads, HL-313: one after the other they cost
    // 79-107 s on NTFS beside the other images' work; one that fails is read again below for its
    // error, the servicing stack CAB's are read there)
    let new_comps: Vec<&String> = comps.iter().filter(|c| !have.contains(&format!("{c}.manifest"))).collect();
    let pre = crate::prefetch::par_map(&new_comps, |c| {
        meta_files.get(&format!("{c}.manifest").to_ascii_lowercase()).and_then(|p| Some((p.file_name()?.to_string_lossy().into_owned(), std::fs::read(p).ok()?)))
    });
    for (c, got) in new_comps.into_iter().zip(pre) {
        let (file, data) = match got {
            Some(x) => x,
            None => from(&format!("{c}.manifest"))?.ok_or_else(|| anyhow::anyhow!("no manifest for {c}"))?,
        };
        todo.push((c, file, data));
    }
    // (the base manifest only when a manifest needs it)
    let base_needed = todo.iter().any(|(c, _, d)| !msdelta::dcm::is_dcm(d) || installed_new.contains(&c.to_ascii_lowercase()));
    if base_needed {
        man_base = Some(crate::cbs::manifest_base(root).ok());
    }
    let base = man_base.as_ref().and_then(|b| b.as_ref());
    ph.next("metadata: manifests: write");
    log::debug!(target: "lean11_timing", "metadata: {} new manifests of {} components", todo.len(), comps.len());
    let done = crate::prefetch::par_map(&todo, |(c, file, data)| -> Result<Option<String>> {
        let name = format!("{c}.manifest");
        // the store keeps manifests DCM-compressed (the servicing stack CAB carries them plain):
        // wcp.dll DeltaCompressBuffer = UpdateCompression CreateDeltaB against the base manifest
        // (win32 and win32-policy assemblies stay plain for the side-by-side loader: all 754 of the image)
        let win32 = || {
            let head = String::from_utf8_lossy(&data[..data.len().min(4096)]).into_owned();
            head.find("<assemblyIdentity")
                .and_then(|i| head[i..].find('>').map(|j| head[i..i + j].to_string()))
                .is_some_and(|tag| tag.contains("type=\"win32\"") || tag.contains("type=\"win32-policy\""))
        };
        let compressed;
        let data: &[u8] = if msdelta::dcm::is_dcm(data) || win32() {
            data
        } else {
            match base {
                Some(b) => {
                    compressed = msdelta::dcm_encode::compress_manifest(b, data).map_err(|e| anyhow::anyhow!("compress {name}: {e}"))?;
                    &compressed
                }
                None => data,
            }
        };
        write(sxs.join("Manifests").join(file), data)?;
        // (installed and projected: a component that stays unprojected like its previous version,
        // browserservice 26100.9818, gets none)
        if crate::sxs_payload::component_family(c).is_some()
            && installed_new.contains(&c.to_ascii_lowercase())
            && !unprojected.contains(&c.to_ascii_lowercase())
        {
            let plain = if msdelta::dcm::is_dcm(data) {
                base.and_then(|b| crate::cbs::decode_manifest(b, data).ok())
            } else {
                Some(String::from_utf8_lossy(data).into_owned())
            };
            if plain.as_deref().is_some_and(is_settings) {
                write(sxs.join("SettingsManifests").join(file), data)?;
                return Ok(Some(file.clone()));
            }
        }
        Ok(None)
    });
    for ((c, _, _), r) in todo.iter().zip(done) {
        let set_file = r?;
        n_man += 1;
        if let Some((fam, _)) = crate::sxs_payload::component_family(c)
            && installed_new.contains(&c.to_ascii_lowercase())
            && !unprojected.contains(&c.to_ascii_lowercase())
        {
            if let Some(old) = settings.remove(&fam) {
                deleted.extend(old.iter().map(|o| format!("Windows/WinSxS/SettingsManifests/{o}")));
            }
            if let Some(file) = set_file {
                add_link(out, &sxs.join("SettingsManifests").join(&file), &sxs.join("Manifests").join(&file))?;
                n_set += 1;
            }
        }
    }
    // packages new to the image: catalogs; .mum only for the servicing stack's (the update's own
    // .mum files live in the MumX archive) or when the update has no MumX archive (.NET Framework CU:
    // DISM writes every package's .mum); file names spelled as the package identity
    ph.next("metadata: packages");
    let have_pkgs = names_in(root, "Windows/servicing/Packages");
    let has_mumx = update.package.entries().iter().any(|e| e.name.to_ascii_lowercase().ends_with(".mumx.esd"));
    let root_prefix = root_package_prefix(&meta_files.iter().filter(|(k, _)| k.ends_with(".mum")).map(|(k, v)| (k.clone(), v.clone())).collect());
    // (a combined session: the checkpoint's packages, its root Package_for_RollupFix included)
    let cp_pkgs: std::collections::HashSet<String> =
        read_opt(&plan.join(CHECKPOINT_PACKAGES))?.unwrap_or_default().lines().map(|l| l.trim().to_ascii_lowercase()).collect();
    let is_root = |l: &str| root_prefix.as_deref().is_some_and(|r| l.starts_with(r)) && !cp_pkgs.contains(l);
    // the update's root package is update.mum / update.cat in the metadata
    // (a cumulative update keeps its root package's files in the MumX archive: none here)
    let update_root = |l: &str, ext: &str| -> Result<Option<(String, Vec<u8>)>> {
        if has_mumx || !is_root(l) {
            return Ok(None);
        }
        Ok(match meta_files.get(&format!("update.{ext}")) {
            Some(p) => Some((String::new(), std::fs::read(p)?)),
            None => None,
        })
    };
    let mut n_cat = 0;
    let mut root_pkg = None;
    // (the packages' .cat and .mum read ahead on several threads and their files written together at
    // the end, HL-313: one after the other ~46 s on NTFS beside the other images' work)
    let wanted: Vec<String> = [plan.to_path_buf(), plan.with_file_name("plan-ssu")]
        .iter()
        .flat_map(|d| std::fs::read_to_string(d.join("packages.txt")).unwrap_or_default().lines().filter_map(|l| l.split('\t').next().filter(|n| !n.is_empty()).map(str::to_string)).collect::<Vec<_>>())
        .flat_map(|n| [format!("{n}.cat"), format!("{n}.mum")])
        .filter_map(|f| meta_files.get(&f.to_ascii_lowercase()).map(|_| f.to_ascii_lowercase()))
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    let pre: std::collections::HashMap<String, (String, Vec<u8>)> = wanted
        .iter()
        .zip(crate::prefetch::par_map(&wanted, |k| meta_files.get(k).and_then(|p| Some((p.file_name()?.to_string_lossy().into_owned(), std::fs::read(p).ok()?)))))
        .filter_map(|(k, v)| Some((k.clone(), v?)))
        .collect();
    let from = |name: &str| -> Result<Option<(String, Vec<u8>)>> {
        match pre.get(&name.to_ascii_lowercase()) {
            Some(x) => Ok(Some(x.clone())),
            None => from(name),
        }
    };
    // (path -> data: the last write of a path wins, like writing them in order)
    let mut writes: std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> = std::collections::BTreeMap::new();
    let mut links: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
    for (dir, ssu) in [(plan.to_path_buf(), false), (plan.with_file_name("plan-ssu"), true)] {
        let Ok(text) = std::fs::read_to_string(dir.join("packages.txt")) else {
            if ssu && !dir.exists() {
                continue;
            }
            anyhow::bail!("{}: packages.txt missing", dir.display());
        };
        for line in text.lines() {
            let Some(name) = line.split('\t').next().filter(|n| !n.is_empty()) else { continue };
            let l = name.to_ascii_lowercase();
            if have_pkgs.contains(&format!("{l}.mum")) || have_pkgs.contains(&format!("{l}.cat")) {
                continue;
            }
            if is_root(&l) {
                root_pkg = Some(name.to_string());
            }
            // the servicing stack CAB names its root package update.mum / update.cat
            let ssu_root = |ext: &str| -> Result<Option<(String, Vec<u8>)>> {
                Ok(match (ssu, ssu_cab) {
                    (true, Some(cab)) if cab.find(&format!("{name}.mum")).is_none() && cab.find("update.mum").is_some() => {
                        // only if update.mum is this package (identity name and version)
                        let mum = String::from_utf8_lossy(&cab.read("update.mum")?).into_owned();
                        let mut parts = name.split('~');
                        let (id, ver) = (parts.next().unwrap_or(""), parts.next_back().unwrap_or(""));
                        if mum.contains(&format!("name=\"{id}\"")) && mum.contains(&format!("version=\"{ver}\"")) {
                            Some((format!("{name}.{ext}"), cab.read(&format!("update.{ext}"))?))
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
            };
            // (express packages store the names in lower case: the identity's spelling)
            let spelled = |found: Option<(String, Vec<u8>)>, ext: &str| found.map(|(f, d)| (if f.is_empty() || update.is_express() { format!("{name}.{ext}") } else { f }, d));
            if let Some((file, cat)) = spelled(from(&format!("{name}.cat"))?.or(ssu_root("cat")?).or(update_root(&l, "cat")?), "cat") {
                let pkg_cat = out.join("Windows/servicing/Packages").join(&file);
                writes.insert(pkg_cat.clone(), cat.clone());
                let cr_cat = out.join("Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}").join(&file);
                writes.insert(cr_cat.clone(), cat.clone());
                links.push((cr_cat, pkg_cat.clone()));
                // the component store keeps the catalogs of packages that carry components or drivers
                let mum = from(&format!("{name}.mum"))?.or(ssu_root("mum")?).or(update_root(&l, "mum")?).map(|m| String::from_utf8_lossy(&m.1).into_owned()).unwrap_or_default();
                // (a checkpoint package of a combined session only when one of them is new to the
                // store: Notepad-System-FoD de-DE 26100.1742 with its LanguagePack deployment 26100.1
                // gets none; the cumulative update's FOD driver packages naming the image's 26100.1
                // drivers get theirs)
                let brings_new = !cp_pkgs.contains(&l) || crate::servicing::parse_pkg_mum(mum.trim_start_matches('\u{feff}')).map_or(true, |m| {
                    m.updates.iter().flat_map(|u| &u.components).any(|c| c.component_key().is_none_or(|k| !have.contains(&format!("{k}.manifest"))))
                });
                if (mum.contains("<component") || mum.contains("<driver")) && brings_new {
                    let sxs_cat = sxs.join("Catalogs").join(format!("{}.cat", hex::encode(sha2::Sha256::digest(&cat))));
                    writes.insert(sxs_cat.clone(), cat.clone());
                    links.push((sxs_cat, pkg_cat));
                }
                n_cat += 1;
            }
            if (ssu || !has_mumx || cp_pkgs.contains(&l)) && let Some((file, mum)) = spelled(from(&format!("{name}.mum"))?.or(ssu_root("mum")?).or(update_root(&l, "mum")?), "mum") {
                writes.insert(out.join("Windows/servicing/Packages").join(file), mum);
            }
        }
    }
    {
        let writes: Vec<(std::path::PathBuf, Vec<u8>)> = writes.into_iter().collect();
        for d in writes.iter().filter_map(|(p, _)| p.parent()).collect::<std::collections::BTreeSet<_>>() {
            std::fs::create_dir_all(d)?;
        }
        for r in crate::prefetch::par_map(&writes, |(p, d)| std::fs::write(p, d).with_context(|| p.display().to_string())) {
            r?;
        }
        add_links(out, &links)?;
    }
    // the update's package metadata as one archive, named after its root package
    if let (Some(root_pkg), Some(e)) = (&root_pkg, update.package.entries().iter().find(|e| e.name.to_ascii_lowercase().ends_with(".mumx.esd"))) {
        write(out.join("Windows/servicing/MumX").join(format!("{root_pkg}.mumx.esd")), &update.package.read(&e.name)?)?;
    }
    // servicing stack version marker: copies of the stack component's <arch>_installed files; the
    // previous stack's marker goes
    for c in comps {
        let Some(rest) = c.split_once("_microsoft-windows-servicingstack_").map(|x| x.1) else { continue };
        let Some(ver) = rest.split('_').nth(1) else { continue };
        if !sxs.join(c).exists() {
            continue;
        }
        for old in names_in(root, "Windows/servicing/Version") {
            if old != ver {
                deleted.push(format!("Windows/servicing/Version/{old}"));
            }
        }
        let dir = sxs.join(c);
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.ends_with("_installed") {
                write(out.join("Windows/servicing/Version").join(ver).join(&n), &std::fs::read(e.path())?)?;
            }
        }
    }
    deleted.sort();
    deleted.dedup();
    std::fs::write(out.join("DELETED.txt"), deleted.iter().map(|d| format!("{d}\n")).collect::<String>())?;
    Ok(format!("{n_man} manifests ({n_set} settings manifests), {n_cat} package catalogs, {} deletions", deleted.len()))
}

// ---------------------------------------------------------------------------------------------
// build integration: plan + payload for an image directory, overlay merge

/// Manifests decoded by `install_update` in this process, keyed by a hash of the manifest base, the
/// metadata's names and sizes and the cache directory, with the counts (HL-313: boot.wim, WinRE and
/// install.wim decode the same ~100k manifests of one cumulative update). They are kept in memory
/// (`manifest_mem`): every work directory's `lcu-xml` is a virtual directory of the same map, no
/// file is written. The cache directory `set_decoded_cache` names only scopes them to one build
/// (its job directory); without one every call decodes into its own `lcu-xml` on disk.
type DecodedSlot = std::sync::Arc<std::sync::Mutex<Option<(std::path::PathBuf, crate::manifest_mem::Files, usize, usize)>>>;
static DECODED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u64, DecodedSlot>>> = std::sync::OnceLock::new();
/// The cache directories of the running builds (one per job directory: `<job>/decoded-manifests`).
static DECODED_DIRS: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Turns the decoded manifest cache on for the build whose work directories lie next to `dir`
/// (start of the update stage).
pub fn set_decoded_cache(dir: &std::path::Path) {
    let mut d = DECODED_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    if !d.iter().any(|x| x == dir) {
        d.push(dir.to_path_buf());
    }
}

/// Turns the cache of `dir` off and frees its manifests (end of the update stage; `keep` writes them
/// into the kept work directories' `lcu-xml` first). Other builds' caches stay.
pub fn clear_decoded_cache(dir: &std::path::Path, keep: bool) {
    DECODED_DIRS.lock().unwrap_or_else(|e| e.into_inner()).retain(|x| x != dir);
    // (the build's metadata listings go with it)
    if let (Some(job), Some(m)) = (dir.parent(), META_LISTINGS.lock().unwrap_or_else(|e| e.into_inner()).as_mut()) {
        m.retain(|k, _| !k.starts_with(job));
    }
    // (and its shared metadata slots; the folders stay for the later stages, see shared_meta)
    if let (Some(job), Some(m)) = (dir.parent(), SHARED_META.lock().unwrap_or_else(|e| e.into_inner()).as_mut()) {
        m.retain(|k, _| !k.starts_with(job));
    }
    if let Some(m) = DECODED.get() {
        let slots: Vec<DecodedSlot> = m.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
        for s in slots {
            let mut g = s.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((root, files, _, _)) = g.as_ref()
                && root == dir
            {
                for d in crate::manifest_mem::dirs_of(files) {
                    if keep
                        && d.parent().is_some_and(|w| w.is_dir())
                        && let Err(e) = crate::manifest_mem::write_out(files, &d)
                    {
                        log::warn!("{}: {e}", d.display());
                    }
                }
                crate::manifest_mem::unregister(files);
                *g = None;
            }
        }
    }
    // (earlier versions kept the decoded files here)
    let _ = std::fs::remove_dir_all(dir);
}

/// Decodes every component manifest of an extracted update metadata directory into `out` (plain XML).
pub fn decode_manifests(root: &std::path::Path, meta: &std::path::Path, out: &std::path::Path) -> Result<(usize, usize)> {
    decode_manifests_ext(root, meta, out, false)
}

/// `decode_manifests`; with `cached` and a cache directory set (`set_decoded_cache`) the manifests
/// stay in memory for further images of the build (see `DECODED`) and `out` becomes a virtual
/// directory of them.
fn decode_manifests_ext(root: &std::path::Path, meta: &std::path::Path, out: &std::path::Path, cached: bool) -> Result<(usize, usize)> {
    // (the cache of the build whose job directory holds `out`)
    let cache_root = if cached {
        DECODED_DIRS.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|d| d.parent().is_some_and(|j| out.starts_with(j))).cloned()
    } else {
        None
    };
    let t0 = std::time::Instant::now();
    let base = crate::cbs::manifest_base(root)?;
    let t_base = t0.elapsed();
    // (a build's listing is kept for its later steps; a single call lists afresh)
    let listing = if cached {
        meta_listing(meta)?
    } else {
        forget_meta_listing(meta);
        meta_listing(meta)?
    };
    let mut names: Vec<(String, u64)> = listing.iter().filter(|(n, _)| n.to_ascii_lowercase().ends_with(".manifest")).cloned().collect();
    names.sort();
    // (a link or folder of an earlier version or run: the virtual directory replaces it)
    if cache_root.is_some() && std::fs::symlink_metadata(out).is_ok_and(|m| m.file_type().is_symlink()) {
        let _ = std::fs::remove_file(out);
    }
    let Some(cache_root) = cache_root else {
        if std::fs::symlink_metadata(out).is_ok_and(|m| m.file_type().is_symlink()) {
            let _ = std::fs::remove_file(out);
        }
        std::fs::create_dir_all(out)?;
        let names: Vec<String> = names.into_iter().map(|(n, _)| n).collect();
        // (decoded in parallel, HL-313; a read or write error stops like before)
        let res = crate::prefetch::par_map(&names, |name| -> Result<bool> {
            match crate::cbs::decode_manifest(&base, &std::fs::read(meta.join(name))?) {
                Ok(xml) => {
                    std::fs::write(out.join(name), xml)?;
                    Ok(true)
                }
                Err(err) => {
                    log::warn!("{name}: {err}");
                    Ok(false)
                }
            }
        });
        let (mut ok, mut bad) = (0usize, 0usize);
        for r in res {
            if r? {
                ok += 1;
            } else {
                bad += 1;
            }
        }
        log::debug!(target: "lean11_timing", "decode manifests: base {:.1} s, {} manifests in {:.1} s ({} threads)", t_base.as_secs_f64(), names.len(), (t0.elapsed() - t_base).as_secs_f64(), crate::prefetch::threads());
        return Ok((ok, bad));
    };
    // the same metadata (names and sizes) decoded with the same base gives the same manifests
    let key = {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        base.hash(&mut h);
        names.hash(&mut h);
        cache_root.hash(&mut h);
        h.finish()
    };
    let slot = DECODED.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner()).entry(key).or_default().clone();
    let mut done = slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, files, ok, bad)) = done.as_ref() {
        crate::manifest_mem::register(out, files.clone());
        log::debug!(target: "lean11_timing", "decode manifests: {ok} in memory, {:.1} s", t0.elapsed().as_secs_f64());
        if *bad > 0 {
            log::warn!("{bad} manifests of {} could not be decoded (named when they were decoded first)", meta.display());
        }
        return Ok((*ok, *bad));
    }
    let names: Vec<String> = names.into_iter().map(|(n, _)| n).collect();
    // (read and decoded in parallel, HL-313; a read error stops like before; with normal priority,
    // as other images' servicing may wait on the slot)
    let res = lean11_wim::prio::foreground(|| crate::prefetch::par_map(&names, |name| -> Result<Option<String>> {
        match crate::cbs::decode_manifest(&base, &std::fs::read(meta.join(name))?) {
            Ok(xml) => Ok(Some(xml)),
            Err(err) => {
                log::warn!("{name}: {err}");
                Ok(None)
            }
        }
    }));
    let (mut ok, mut bad, mut bytes) = (0usize, 0usize, 0usize);
    let mut map = std::collections::HashMap::with_capacity(names.len());
    for (name, r) in names.into_iter().zip(res) {
        match r? {
            Some(xml) => {
                ok += 1;
                bytes += xml.len();
                map.insert(name.to_ascii_lowercase(), (name, std::sync::Arc::<str>::from(xml)));
            }
            None => bad += 1,
        }
    }
    let files: crate::manifest_mem::Files = std::sync::Arc::new(map);
    crate::manifest_mem::register(out, files.clone());
    log::debug!(target: "lean11_timing", "decode manifests: base {:.1} s, {ok} manifests ({} MB) into memory in {:.1} s ({} threads)", t_base.as_secs_f64(), bytes >> 20, (t0.elapsed() - t_base).as_secs_f64(), crate::prefetch::threads());
    *done = Some((cache_root, files, ok, bad));
    Ok((ok, bad))
}

/// Plan file: updates of image packages an enable session turns on (`identity\tupdate`, lower case).
const TURNED_ON: &str = "turned-on.txt";

/// The applicability plan of an update (extracted metadata directory `meta`) against the image
/// `root`, written as packages.txt, deployments.txt, components.txt, kept.txt, skipped.txt,
/// missing-manifests.txt, updates.txt into `dir`. Returns a one-line summary.
pub fn write_plan(root: &std::path::Path, meta: &std::path::Path, dir: &std::path::Path) -> Result<String> {
    write_plan_with(root, meta, dir, &[])
}

/// `write_plan` with further session roots (see servicing::plan_with).
pub fn write_plan_with(root: &std::path::Path, meta: &std::path::Path, dir: &std::path::Path, extra_roots: &[(String, crate::servicing::State)]) -> Result<String> {
    write_plan_enable(root, meta, dir, extra_roots, &[])
}

/// `write_plan_with` that turns the optional features `enable` on (`DISM /Enable-Feature`).
pub fn write_plan_enable(root: &std::path::Path, meta: &std::path::Path, dir: &std::path::Path, extra_roots: &[(String, crate::servicing::State)], enable: &[String]) -> Result<String> {
    use crate::servicing::{self, State};
    use std::fmt::Write as _;
    // (HL-313: where the plan's time goes)
    let t0 = std::time::Instant::now();
    let mut store = crate::cbs::Store::open(root)?;
    store.enable_features.extend(enable.iter().map(|f| f.to_ascii_lowercase()));
    let base = crate::cbs::manifest_base(root)?;
    let t_store = t0.elapsed();
    let meta = servicing::MetaDir::open(meta)?;
    let t_meta = t0.elapsed() - t_store;
    let plan = servicing::plan_with(&store, &meta, &base, extra_roots)?;
    log::debug!(target: "lean11_timing", "plan: image store {:.1} s, update metadata {:.1} s, planning {:.1} s", t_store.as_secs_f64(), t_meta.as_secs_f64(), (t0.elapsed() - t_store - t_meta).as_secs_f64());
    std::fs::create_dir_all(dir)?;
    let mut t = String::new();
    for p in plan.packages.values() {
        // (a staged package CBS targets Superseded is written so)
        let st = if plan.superseded.contains(&p.identity.to_ascii_lowercase()) { "Superseded".to_string() } else { format!("{:?}", p.state) };
        let _ = writeln!(t, "{}\t{st}\t{}\t{}", p.identity, p.replaces.as_deref().unwrap_or("-"), p.reason);
    }
    std::fs::write(dir.join("packages.txt"), t)?;
    for (name, m) in [("deployments.txt", &plan.deployments), ("components.txt", &plan.components)] {
        let t: String = m.iter().map(|(k, s)| format!("{k}\t{s:?}\t{}\n", plan.via.get(k).map(String::as_str).unwrap_or("-"))).collect();
        std::fs::write(dir.join(name), t)?;
    }
    let t: String = plan.kept.iter().map(|(k, v)| format!("{k}\t{}\n", if *v { "installed" } else { "not-installed" })).collect();
    std::fs::write(dir.join("kept.txt"), t)?;
    let t: String = plan.skipped.iter().map(|(k, v)| format!("{k}\t{v}\n")).collect();
    std::fs::write(dir.join("skipped.txt"), t)?;
    let t: String = plan.missing_manifests.iter().map(|k| format!("{k}\n")).collect();
    std::fs::write(dir.join("missing-manifests.txt"), t)?;
    let t: String = plan.image_manifests.iter().map(|k| format!("{k}\n")).collect();
    std::fs::write(dir.join("image-manifests.txt"), t)?;
    let t: String = plan.updates.iter().map(|(k, s)| format!("{k}\t{s:?}\n")).collect();
    std::fs::write(dir.join("updates.txt"), t)?;
    let t: String = plan.turned_on.iter().map(|k| format!("{k}\n")).collect();
    std::fs::write(dir.join(TURNED_ON), t)?;
    if !enable.is_empty() {
        std::fs::write(dir.join(ENABLED_FEATURES), enable.iter().map(|f| format!("{f}\n")).collect::<String>())?;
    } else {
        let _ = std::fs::remove_file(dir.join(ENABLED_FEATURES));
    }
    let n_inst = plan.packages.values().filter(|p| p.state == State::Installed).count();
    Ok(format!("{} packages ({n_inst} installed), {} components", plan.packages.len(), plan.components.len()))
}

/// Installs a cumulative update (MSU with its servicing stack CAB; optional checkpoint MSU it builds
/// on) into the image directory `root`: plans the servicing stack and the update, computes the
/// payload into `work/out` and merges it into `root` (deletions, overlay files, hard links of
/// projected files to their WinSxS payload). The work directory keeps plans and reports.
/// Start of the `install_update` summary when the update's package did not apply and only its
/// servicing stack was installed (WinRE/WinPE; a Windows image must not end up like that).
pub const SSU_ONLY: &str = "servicing stack only";

/// Whether the update (MSU/CAB) applies to the image as it is; `tmp` holds the package's metadata
/// while it is read.
pub fn update_applies(root: &std::path::Path, update: &std::path::Path, tmp: &std::path::Path) -> Result<bool> {
    let pkg = crate::sxs_payload::UpdatePackage::open(update, tmp)?;
    let Some(raw) = pkg.read_meta("update.mum")? else {
        anyhow::bail!("{}: no update.mum", update.display());
    };
    let store = crate::cbs::Store::open(root)?;
    crate::servicing::root_applies(&store, &String::from_utf8_lossy(&raw))
}

/// Whether the image needs the checkpoint cumulative update `checkpoint` before a later one: same
/// build and an installed revision below the checkpoint's (newest `Package_for_RollupFix`, else the
/// Foundation package: 24H2 RTM 26100.1 < 26100.1742). DISM decides this in its UUP layer from the
/// update's CompDB (both features in one deployment), not from CBS applicability: CBS accepts a
/// lower revision for detect parents, so the cumulative update alone would look applicable.
pub fn checkpoint_needed(root: &std::path::Path, checkpoint: &std::path::Path, tmp: &std::path::Path) -> Result<bool> {
    let pkg = crate::sxs_payload::UpdatePackage::open(checkpoint, tmp)?;
    let Some(raw) = pkg.read_meta("update.mum")? else {
        anyhow::bail!("{}: no update.mum", checkpoint.display());
    };
    let xml = String::from_utf8_lossy(&raw);
    let ver = xml
        .split("<assemblyIdentity").nth(1)
        .and_then(|a| a.split("version=\"").nth(1))
        .and_then(|v| v.split('"').next())
        .ok_or_else(|| anyhow::anyhow!("{}: update.mum without a version", checkpoint.display()))?;
    let parts = |v: &str| -> Vec<u32> { v.split('.').map(|x| x.parse().unwrap_or(0)).collect() };
    let strict: Vec<u32> = ver.split('.').map(str::parse::<u32>).collect::<std::result::Result<_, _>>()
        .map_err(|_| anyhow::anyhow!("{}: update.mum version {ver:?} is not numeric", checkpoint.display()))?;
    let (cp_build, cp_rev) = match strict.as_slice() {
        [b, r, ..] => (*b, *r),
        _ => anyhow::bail!("{}: update.mum version {ver:?} has no revision", checkpoint.display()),
    };
    let store = crate::cbs::Store::open(root)?;
    // installed revision: Package_for_RollupFix~…~26100.9974.1.23 -> (26100, 9974)
    let rollup = store
        .packages
        .values()
        .filter(|p| p.state >= crate::cbs::STATE_INSTALLED && p.id.name.eq_ignore_ascii_case("Package_for_RollupFix"))
        .map(|p| parts(&p.id.version))
        .map(|v| (v.first().copied().unwrap_or(0), v.get(1).copied().unwrap_or(0)))
        .filter(|(b, _)| *b == cp_build)
        .max();
    let have = rollup.or_else(|| {
        store
            .packages
            .values()
            .filter(|p| p.state >= crate::cbs::STATE_INSTALLED && p.id.name.eq_ignore_ascii_case("Microsoft-Windows-Foundation-Package"))
            .map(|p| parts(&p.id.version))
            .map(|v| (v.get(2).copied().unwrap_or(0), v.get(3).copied().unwrap_or(0)))
            .max()
    });
    // (WinRE has neither: the newest installed package revision of the build, 24H2 RTM WinRE 26100.1)
    let have = have.or_else(|| {
        store
            .packages
            .values()
            .filter(|p| p.state >= crate::cbs::STATE_INSTALLED)
            .map(|p| parts(&p.id.version))
            .filter(|v| v.len() == 4 && v[2] == cp_build)
            .map(|v| (v[2], v[3]))
            .max()
    });
    Ok(matches!(have, Some((b, r)) if b == cp_build && r < cp_rev))
}

/// Name of the marker file in the plan directory of a combined session (checkpoint staged together
/// with the cumulative update): the checkpoint root's package identity.
pub const CHECKPOINT_STAGED: &str = "checkpoint-staged.txt";
/// Marker next to `lcu` in an install's work directory: `lcu` holds the update's complete metadata.
const LCU_META_DONE: &str = "lcu-complete.txt";
/// File in a work directory naming the update metadata folder it uses when that is shared with the
/// build's other images (`shared_meta`); without it the folder is `<work>/lcu`.
const LCU_META_SHARED: &str = "lcu-shared.txt";

/// The extracted update metadata folder of an `install_update` work directory.
pub fn update_meta_dir(work: &std::path::Path) -> std::path::PathBuf {
    std::fs::read_to_string(work.join(LCU_META_SHARED)).ok().map(std::path::PathBuf::from).filter(|p| p.is_dir()).unwrap_or_else(|| work.join("lcu"))
}

/// One shared extraction: its folder once written.
type SharedMetaSlot = std::sync::Arc<std::sync::Mutex<Option<std::path::PathBuf>>>;
/// The update metadata extracted once per build and update file (key: the folder), for every image
/// that installs the update (HL-313: install.wim, WinRE and boot.wim each extracted the cumulative
/// update's ~193k files at the same time, 178-320 s each on NTFS).
static SHARED_META: std::sync::Mutex<Option<std::collections::HashMap<std::path::PathBuf, SharedMetaSlot>>> = std::sync::Mutex::new(None);

/// The build's shared metadata folder of `pkg` (extracted on the first call, the others wait for
/// it), or None outside a build's update stage (no decoded cache set: the caller extracts its own).
/// The folder lies in the job directory and stays for the later stages (removals read its .mum).
fn shared_meta(update: &crate::sxs_payload::UpdatePackage, pkg: &std::path::Path, work: &std::path::Path) -> Result<Option<std::path::PathBuf>> {
    let Some(job) = DECODED_DIRS.lock().unwrap_or_else(|e| e.into_inner()).iter().filter_map(|d| d.parent()).find(|j| work.starts_with(j)).map(|j| j.to_path_buf()) else {
        return Ok(None);
    };
    let dir = {
        use std::hash::{Hash, Hasher};
        let md = std::fs::metadata(pkg)?;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        std::fs::canonicalize(pkg).unwrap_or_else(|_| pkg.to_path_buf()).hash(&mut h);
        md.len().hash(&mut h);
        md.modified().ok().hash(&mut h);
        job.join("update-meta").join(format!("{:016x}", h.finish()))
    };
    let slot = SHARED_META.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(Default::default).entry(dir.clone()).or_default().clone();
    let mut done = slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(d) = done.as_ref() {
        return Ok(Some(d.clone()));
    }
    // (complete from an earlier run of this build: same file, same metadata)
    let marker = dir.with_extension("complete");
    if !(marker.is_file() && dir.is_dir()) {
        let _ = std::fs::remove_file(&marker);
        forget_meta_listing(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        update.extract_meta(&dir)?;
        std::fs::write(&marker, pkg.to_string_lossy().as_bytes())?;
    }
    *done = Some(dir.clone());
    Ok(Some(dir))
}
/// File in the payload output naming the metadata folder when it is not `.work/meta`.
const META_LINK: &str = ".work/meta-dir.txt";

/// The update metadata folder of a payload output (`write_update_metadata`).
fn payload_meta_dir(out: &std::path::Path) -> std::path::PathBuf {
    std::fs::read_to_string(out.join(META_LINK)).ok().map(std::path::PathBuf::from).filter(|p| p.is_dir()).unwrap_or_else(|| out.join(".work/meta"))
}

/// A listing of an update metadata folder: (file name, size), in `read_dir` order.
type MetaListing = std::sync::Arc<Vec<(String, u64)>>;
/// Listings of the update metadata folders, kept from the first read (HL-313: a cumulative
/// update's folder holds ~193k files; one listing cost 75-232 s on NTFS beside the other images'
/// work, and every image listed its folder four times). Only `install_inner` writes into such a
/// folder, before anything lists it, and forgets its listing first.
static META_LISTINGS: std::sync::Mutex<Option<std::collections::HashMap<std::path::PathBuf, MetaListing>>> = std::sync::Mutex::new(None);

fn meta_listing(dir: &std::path::Path) -> std::io::Result<MetaListing> {
    if let Some(l) = META_LISTINGS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(dir)) {
        return Ok(l.clone());
    }
    // (listed without the lock: several images list their own folders at the same time)
    let list: MetaListing = std::sync::Arc::new(
        std::fs::read_dir(dir)?.flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), e.metadata().map(|m| m.len()).unwrap_or(u64::MAX))).collect(),
    );
    META_LISTINGS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(Default::default).insert(dir.to_path_buf(), list.clone());
    Ok(list)
}

fn forget_meta_listing(dir: &std::path::Path) {
    if let Some(m) = META_LISTINGS.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        m.remove(dir);
    }
}
/// Marker in the plan directory of a session that turns optional features on (the feature names).
pub const ENABLED_FEATURES: &str = "enabled-features.txt";
/// Placeholder for the servicing stack stage session in InstallLocation until the sessions exist.
const SSU_SESSION: &str = "<ssu-stage-session>";
/// Packages of a combined session that come from the checkpoint (lower-case identities, one per
/// line, in the plan directory): DISM writes their .mum to servicing\Packages (the cumulative
/// update's stay in its MumX archive).
pub const CHECKPOINT_PACKAGES: &str = "checkpoint-packages.txt";

pub fn install_update(root: &std::path::Path, lcu: &std::path::Path, checkpoint: Option<&std::path::Path>, work: &std::path::Path) -> Result<String> {
    install_update_ext(root, lcu, checkpoint, work, false)
}

/// `install_update`, with `ssu_only` only the update's servicing stack (WinRE in Microsoft's media
/// procedure: the cumulative update's RollupFix has no parent in WinPE, DISM installs only its
/// servicing stack, 26H2 oracle refw; the Safe OS Dynamic Update brings the rest).
pub fn install_update_ext(root: &std::path::Path, lcu: &std::path::Path, checkpoint: Option<&std::path::Path>, work: &std::path::Path, ssu_only: bool) -> Result<String> {
    install_inner(root, lcu, checkpoint, work, ssu_only, &[])
}

/// Installs a package (CAB with update.mum, e.g. the NetFx3 OnDemand package of `sources\sxs`) and
/// turns the optional features `enable` on, like `DISM /Enable-Feature /FeatureName:… /Source`.
pub fn install_package_enable(root: &std::path::Path, pkg: &std::path::Path, work: &std::path::Path, enable: &[String]) -> Result<String> {
    install_inner(root, pkg, None, work, false, enable)
}

fn install_inner(root: &std::path::Path, lcu: &std::path::Path, checkpoint: Option<&std::path::Path>, work: &std::path::Path, ssu_only: bool, enable: &[String]) -> Result<String> {
    std::fs::create_dir_all(work)?;
    let tag = work.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut ph = crate::timing::Phase::new(format!("{tag}: open + metadata"));
    let tmp = work.join("tmp");
    let update = crate::sxs_payload::UpdatePackage::open(lcu, &tmp)?;
    let _ = std::fs::remove_file(work.join(LCU_META_DONE));
    let _ = std::fs::remove_file(work.join(LCU_META_SHARED));
    let own = work.join("lcu");
    forget_meta_listing(&own);
    let _ = std::fs::remove_dir_all(&own);
    // (a staged checkpoint joins its metadata to the update's: that session extracts its own)
    let staged_cp = match checkpoint {
        Some(cp) if !ssu_only && checkpoint_needed(root, cp, &tmp.join("cp-probe"))? => Some(cp),
        _ => None,
    };
    let meta = match staged_cp.is_none().then(|| shared_meta(&update, lcu, work)).transpose()?.flatten() {
        Some(d) => {
            std::fs::write(work.join(LCU_META_SHARED), d.to_string_lossy().as_bytes())?;
            d
        }
        None => {
            update.extract_meta(&own)?;
            own
        }
    };
    // an image older than the checkpoint: like DISM, the checkpoint is staged in the same session
    // (its packages end Staged, only the cumulative update is installed; its servicing stack is not
    // used). Its metadata joins the cumulative update's (which wins for equal names), its root
    // package under its identity (the cumulative update's root stays update.mum).
    let staged_root = match staged_cp {
        Some(cp) => {
            let cpu = crate::sxs_payload::UpdatePackage::open(cp, &tmp.join("cp"))?;
            let cp_meta = work.join("checkpoint-meta");
            let _ = std::fs::remove_dir_all(&cp_meta);
            cpu.extract_meta(&cp_meta)?;
            let have: std::collections::HashSet<String> =
                std::fs::read_dir(&meta)?.flatten().map(|e| e.file_name().to_string_lossy().to_ascii_lowercase()).collect();
            let mut ident = None;
            let mut cp_pkgs = String::new();
            for e in std::fs::read_dir(&cp_meta)?.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let dest = match name.to_ascii_lowercase().as_str() {
                    "update.mum" => {
                        let id = crate::servicing::parse_pkg_mum(&std::fs::read_to_string(e.path())?)?.identity.package_identity();
                        ident = Some(id.clone());
                        format!("{id}.mum")
                    }
                    _ => name,
                };
                if !have.contains(&dest.to_ascii_lowercase()) && e.file_type()?.is_file() {
                    std::fs::copy(e.path(), meta.join(&dest))?;
                    if let Some(stem) = dest.to_ascii_lowercase().strip_suffix(".mum") {
                        cp_pkgs.push_str(stem);
                        cp_pkgs.push('\n');
                    }
                }
            }
            // (the cumulative update's metadata wins: only a catalog it does not carry)
            if let Some(id) = &ident
                && !have.contains(&format!("{id}.cat").to_ascii_lowercase())
                && let Some(cat) = std::fs::read_dir(&cp_meta)?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case("update.cat"))
            {
                std::fs::copy(cat.path(), meta.join(format!("{id}.cat")))?;
            }
            let _ = std::fs::remove_dir_all(&cp_meta);
            let ident = ident.ok_or_else(|| anyhow::anyhow!("{}: no update.mum", cp.display()))?;

            Some((ident, cp_pkgs))
        }
        _ => None,
    };
    std::fs::write(work.join(LCU_META_DONE), "")?;
    ph.next(format!("{tag}: decode manifests"));
    let (n_dec, n_bad) = decode_manifests_ext(root, &meta, &work.join("lcu-xml"), true)?;
    if n_bad > 0 {
        anyhow::bail!("{n_bad} update manifests could not be decoded");
    }
    ph.next(format!("{tag}: plan: servicing stack"));
    // the servicing stack CAB inside the MSU gets its own plan (plan-ssu next to the plan)
    if let Some(e) = update.package.entries().iter().find(|e| {
        let n = e.name.to_ascii_lowercase();
        n.starts_with("ssu-") && n.ends_with(".cab")
    }) {
        let cab = tmp.join("ssu.cab");
        update.package.extract(&e.name, &cab)?;
        let ssu_dir = work.join("ssu");
        let _ = std::fs::remove_dir_all(&ssu_dir);
        lean11_cab::Package::open(&cab)?.extract_all(&ssu_dir)?;
        write_plan(root, &ssu_dir, &work.join("plan-ssu"))?;
    }
    // an update whose package does not apply (the cumulative update in WinRE/WinPE): like DISM, only its
    // servicing stack is installed
    let extra: Vec<(String, crate::servicing::State)> = staged_root.iter().map(|(i, _)| (i.clone(), crate::servicing::State::Staged)).collect();
    // (markers of an earlier combined run in the same work directory)
    for m in [CHECKPOINT_STAGED, CHECKPOINT_PACKAGES] {
        let _ = std::fs::remove_file(work.join("plan").join(m));
    }
    ph.next(format!("{tag}: plan"));
    let planned = if ssu_only && work.join("plan-ssu").is_dir() {
        Err(anyhow::anyhow!("servicing stack only (no matching parent in WinPE)"))
    } else {
        write_plan_enable(root, &meta, &work.join("plan"), &extra, enable)
    };
    let plan_summary = match planned {
        Ok(s) => s,
        Err(e) if (ssu_only || e.to_string().contains("no matching parent")) && work.join("plan-ssu").is_dir() => {
            let dir = work.join("plan");
            std::fs::create_dir_all(&dir)?;
            for f in ["packages.txt", "deployments.txt", "components.txt", "kept.txt", "skipped.txt", "missing-manifests.txt", "updates.txt"] {
                std::fs::write(dir.join(f), "")?;
            }
            log::info!("{e}: only its servicing stack is installed");
            format!("{SSU_ONLY} ({e})")
        }
        Err(e) => return Err(e),
    };
    if let Some((ident, cp_pkgs)) = &staged_root {
        std::fs::write(work.join("plan").join(CHECKPOINT_STAGED), format!("{ident}\n"))?;
        std::fs::write(work.join("plan").join(CHECKPOINT_PACKAGES), cp_pkgs)?;
    }
    drop(update);
    let out = work.join("out");
    crate::bg_remove::wait_below(work);
    let _ = std::fs::remove_dir_all(&out);
    ph.next(format!("{tag}: payload"));
    update_payload_cmd(root, lcu, &work.join("plan"), &out, checkpoint)?;
    ph.next(format!("{tag}: merge overlay"));
    let merged = merge_overlay(root, &out)?;
    let _ = std::fs::remove_dir_all(&tmp);
    ph.next(format!("{tag}: prune"));
    let pruned = prune_superseded_winpe(root)?.map(|s| format!("; {s}")).unwrap_or_default();
    Ok(format!("{n_dec} manifests, plan: {plan_summary}; {merged}{pruned}"))
}

/// WinPE images (WinRE, boot.wim) keep no superseded content: when an update replaces a package, DISM
/// removes the old package with the component versions only it owned right away (oracle: Safe OS
/// Dynamic Update 26100.10074 over 26100.9444 in WinRE, 51 packages and 345 component versions gone
/// without a component cleanup). None for other images.
/// Whether the image is a WinPE image (WinRE, boot.wim): InstallationType "WindowsPE".
pub fn is_winpe(root: &std::path::Path) -> bool {
    let Some(sw) = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE") else { return false };
    let Ok(hive) = lean11_hive::Hive::open(&sw, false) else { return false };
    hive.get(r"Microsoft\Windows NT\CurrentVersion", "InstallationType")
        .ok()
        .flatten()
        .and_then(|d| d.as_string())
        .is_some_and(|t| t.trim_end_matches('\0').eq_ignore_ascii_case("WindowsPE"))
}

/// Component cleanup /ResetBase of a WinPE image (Microsoft's media procedure runs it on WinRE and
/// boot.wim): every servicing stack package but the newest goes, with the packages only it owns
/// (DISM's WinRE: Package_for_ServicingStack_9441 with its Shared/Wrapper packages, 27 component
/// versions; nothing else changes after the superseded packages are gone).
pub fn reset_base_winpe(root: &std::path::Path) -> Result<Option<String>> {
    if !is_winpe(root) {
        return Ok(None);
    }
    let sw = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE").ok_or_else(|| anyhow::anyhow!("no SOFTWARE hive"))?;
    let key = r"Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
    let hive = lean11_hive::Hive::open(&sw, false)?;
    let mut owners_of: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    if let Some(n) = hive.key(key)? {
        for (name, c) in hive.children(n) {
            let owners = match hive.child(c, "Owners")? {
                Some(o) => hive.values(o).into_iter().map(|(v, _)| v).filter(|v| !v.eq_ignore_ascii_case(&name)).collect(),
                None => Vec::new(),
            };
            owners_of.insert(name, owners);
        }
    }
    drop(hive);
    let rev = |p: &str| -> (u32, u32) {
        let v = p.rsplit('~').next().unwrap_or("");
        let mut it = v.split('.').map(|x| x.parse::<u32>().unwrap_or(0));
        (it.next().unwrap_or(0), it.next().unwrap_or(0))
    };
    let stacks: Vec<&String> = owners_of.keys().filter(|p| p.to_ascii_lowercase().starts_with("package_for_servicingstack_")).collect();
    let Some(newest) = stacks.iter().max_by_key(|p| rev(p)).cloned() else { return Ok(None) };
    let mut remove: std::collections::BTreeSet<String> = stacks.into_iter().filter(|p| *p != newest).cloned().collect();
    if remove.is_empty() {
        return Ok(None);
    }
    // packages owned only by removed ones
    loop {
        let more: Vec<String> = owners_of
            .iter()
            .filter(|(n, o)| !remove.contains(*n) && !o.is_empty() && o.iter().all(|x| remove.contains(x)))
            .map(|(n, _)| n.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        remove.extend(more);
    }
    let store = crate::cbs::Store::open(root)?;
    let plan = crate::cbs::Plan { packages: remove, ..Default::default() };
    let report = crate::cbs::remove(&store, &plan, &mut |s| log::info!("{s}"))?;
    // the session documents go too, only servicing\Sessions\Sessions.xml stays (DISM's WinRE and boot.wim)
    let mut n_sess = 0usize;
    if let Some(dir) = lean11_wim::resolve_ci(root, "Windows/servicing/Sessions") {
        for e in std::fs::read_dir(&dir)?.flatten() {
            let n = e.file_name().to_string_lossy().to_ascii_lowercase();
            if n != "sessions.xml" && n.ends_with(".xml") && e.path().is_file() {
                std::fs::remove_file(e.path())?;
                n_sess += 1;
            }
        }
    }
    Ok(Some(format!("reset base: {} packages removed ({} components), {n_sess} session documents", report.packages, report.components)))
}

pub fn prune_superseded_winpe(root: &std::path::Path) -> Result<Option<String>> {
    if !is_winpe(root) {
        return Ok(None);
    }
    let sw = lean11_wim::resolve_ci(root, "Windows/System32/config/SOFTWARE").ok_or_else(|| anyhow::anyhow!("no SOFTWARE hive"))?;
    let key = r"Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
    // package -> (state, owner packages)
    let packages = |sw: &std::path::Path| -> Result<std::collections::BTreeMap<String, (u32, Vec<String>)>> {
        let hive = lean11_hive::Hive::open(sw, false)?;
        let mut out = std::collections::BTreeMap::new();
        if let Some(n) = hive.key(key)? {
            for (name, c) in hive.children(n) {
                let state = hive.value(c, "CurrentState")?.and_then(|d| d.as_dword()).unwrap_or(0);
                let owners = match hive.child(c, "Owners")? {
                    Some(o) => hive.values(o).into_iter().map(|(v, _)| v).collect(),
                    None => Vec::new(),
                };
                out.insert(name, (state, owners));
            }
        }
        Ok(out)
    };
    let before = packages(&sw)?;
    let mut remove: std::collections::BTreeSet<String> = before.iter().filter(|(_, (s, _))| *s == 0x50).map(|(n, _)| n.clone()).collect();
    if remove.is_empty() {
        return Ok(None);
    }
    // staged packages whose owners all go become orphans and go as well (DISM: the staged children of
    // the replaced Safe OS update)
    loop {
        let more: Vec<String> = before
            .iter()
            .filter(|(n, (s, owners))| *s == 0x40 && !remove.contains(*n) && !owners.is_empty() && owners.iter().all(|o| remove.contains(o)))
            .map(|(n, _)| n.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        remove.extend(more);
    }
    let store = crate::cbs::Store::open(root)?;
    let plan = crate::cbs::Plan { packages: remove, ..Default::default() };
    let report = crate::cbs::remove(&store, &plan, &mut |s| log::info!("{s}"))?;
    Ok(Some(format!("WinPE: {} superseded packages removed ({} components)", report.packages, report.components)))
}

/// Report files the payload writes next to the image tree (kept in the work directory).
const PAYLOAD_REPORTS: [&str; 13] = ["KNOWN.tsv", "REFLECT-ORDER.tsv", "SECURITY.tsv", "DELETED.txt", "PROVENANCE.tsv", "LINKS.tsv", "LINKS-GAC.tsv", "LINKS-EXTRA.tsv", "FILEMAP-PATHS.tsv", "FILEMAP-PATHCASE.tsv", "SESSIONS-INPUT.txt", "TASKS.txt", "MIGRATION-ORDER.tsv"];

/// Merges a payload overlay (`update_payload_cmd` output) into the image directory: removes every
/// path of DELETED.txt, copies the overlay files over (existing folder spelling kept), then turns
/// every projected file of LINKS.tsv into a hard link of its WinSxS payload file.
pub fn merge_overlay(root: &std::path::Path, out: &std::path::Path) -> Result<String> {
    let mut ph = crate::timing::Phase::new("merge: deletions");
    let mut dir_cache = DirCache::new();
    let (mut n_del, mut n_files, mut n_links) = (0usize, 0usize, 0usize);
    for line in std::fs::read_to_string(out.join("DELETED.txt")).unwrap_or_default().lines() {
        let rel = line.trim().trim_matches('/');
        if rel.is_empty() {
            continue;
        }
        if let Some(p) = lean11_wim::resolve_ci(root, rel) {
            let r = if p.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
            r.with_context(|| format!("deleting {}", p.display()))?;
            n_del += 1;
        }
    }
    ph.next("merge: files");
    // the paths are resolved and the folders made first, the files then moved; a destination met
    // twice keeps its order (later rounds). (HL-313: moving on several threads was twice as slow on
    // NTFS, 486 s instead of 249 s for install.wim: one thread, fewer calls per file instead)
    let mut moves: Vec<Vec<(std::path::PathBuf, std::path::PathBuf, String)>> = vec![Vec::new()];
    // image path -> overlay path of every file the merge brings in (known_key form)
    let mut moved_from: std::collections::HashMap<String, String> = Default::default();
    let mut round_of: std::collections::HashMap<String, usize> = Default::default();
    // image folders known to exist (HL-313: a check per file is an open on NTFS)
    let mut known_dirs: std::collections::HashSet<std::path::PathBuf> = Default::default();
    let mut stack = vec![out.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir)?.flatten() {
            let p = e.path();
            let rel = p.strip_prefix(out).unwrap_or(&p).to_string_lossy().replace('\\', "/");
            if dir == out && (rel == ".work" || rel.starts_with(".work-del-") || PAYLOAD_REPORTS.iter().any(|r| r.eq_ignore_ascii_case(&rel))) {
                continue;
            }
            if e.file_type()?.is_dir() {
                let real = image_path(&mut dir_cache, root, &rel, false).unwrap_or_else(|| rel.clone());
                if !root.join(&real).is_dir() {
                    std::fs::create_dir_all(root.join(&real))?;
                    dir_cache_add(&mut dir_cache, root, &real);
                }
                stack.push(p);
                continue;
            }
            // the image's spelling of the existing part of the path
            let real = image_path(&mut dir_cache, root, &rel, false).unwrap_or_else(|| rel.clone());
            let dest = root.join(&real);
            let parent = dest.parent().unwrap();
            if !known_dirs.contains(parent) {
                if !parent.is_dir() {
                    std::fs::create_dir_all(parent)?;
                    // (new folders: entered into the cached listings)
                    if let Some((parent, _)) = real.rsplit_once('/') {
                        dir_cache_add(&mut dir_cache, root, parent);
                    }
                }
                known_dirs.insert(parent.to_path_buf());
            }
            let r = round_of.entry(dest.to_string_lossy().to_lowercase()).and_modify(|r| *r += 1).or_insert(0);
            if moves.len() <= *r {
                moves.push(Vec::new());
            }
            if let (Some(d), Some(o)) = (dest.strip_prefix(root).ok(), p.strip_prefix(out).ok()) {
                moved_from.insert(known_key(&d.to_string_lossy()), known_key(&o.to_string_lossy()));
            }
            moves[*r].push((p, dest, rel));
            n_files += 1;
        }
    }
    ph.next("merge: files: move");
    for round in &moves {
        for (p, dest, rel) in round {
            // moved when the overlay is on the image's file system and the file has no other links
            // (the overlay is work data, only its reports are read later); the rename replaces an
            // existing destination name (only that name: its other links keep the old file)
            if single_link(p) && std::fs::rename(p, dest).is_ok() {
                continue;
            }
            // else copied, into a new file (a copy over the old one would change its other links)
            if dest.exists() {
                std::fs::remove_file(dest)?;
            }
            std::fs::copy(p, dest).with_context(|| format!("copying {rel}"))?;
        }
    }
    ph.next("merge: hard links");
    let mut dir_cache = DirCache::new();
    // WinSxS files linked to installed ones first, then the projections and GAC copies of them
    let texts: Vec<String> = ["LINKS.tsv", "LINKS-GAC.tsv", "LINKS-EXTRA.tsv"].iter().map(|n| std::fs::read_to_string(out.join(n)).unwrap_or_default()).collect();
    // (the report each line comes from, for the timing statistics)
    let mut lines: Vec<(usize, &str)> = texts.iter().enumerate().flat_map(|(i, t)| t.lines().map(move |l| (i, l))).collect();
    lines.sort_by_key(|(_, l)| !l.to_ascii_lowercase().starts_with("windows/winsxs/"));
    let mut pairs = Vec::with_capacity(lines.len());
    let mut origin = Vec::with_capacity(lines.len());
    for (i, line) in lines {
        let Some((dest, src)) = line.split_once('\t') else { continue };
        let (Some(d), Some(s)) = (image_path(&mut dir_cache, root, dest, true), image_path(&mut dir_cache, root, src, true)) else { continue };
        pairs.push((root.join(d), root.join(s)));
        origin.push(i);
    }
    // the byte comparisons on several threads (HL-313: ~40 s on one); linking replaces a file only by
    // one with the same bytes, so the earlier links do not change a later comparison
    ph.next("merge: hard links: compare");
    let known = Known::read(out);
    let same: Vec<std::sync::atomic::AtomicBool> = pairs.iter().map(|_| std::sync::atomic::AtomicBool::new(false)).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let n_hashed = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|sc| {
        for _ in 0..crate::prefetch::threads().min(pairs.len()) {
            sc.spawn(lean11_wim::prio::inherit(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((d, s)) = pairs.get(i) else { return };
                    // (equal content hashes of unchanged files decide without reading them)
                    let hashed = known.hash(root, d, &moved_from).zip(known.hash(root, s, &moved_from)).is_some_and(|(a, b)| a == b);
                    if hashed {
                        n_hashed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    same[i].store(hashed || same_content(d, s), std::sync::atomic::Ordering::Relaxed);
                }
            }));
        }
    });
    if log::log_enabled!(target: "lean11_timing", log::Level::Debug) {
        // pairs, equal ones and their bytes per report (HL-313: what the comparison reads)
        let mut st = [(0usize, 0usize, 0u64); 3];
        for ((pair, same), &o) in pairs.iter().zip(&same).zip(&origin) {
            st[o].0 += 1;
            if same.load(std::sync::atomic::Ordering::Relaxed) {
                st[o].1 += 1;
                st[o].2 += std::fs::metadata(&pair.0).map(|m| m.len()).unwrap_or(0);
            }
        }
        let f = |(n, e, b): (usize, usize, u64)| format!("{n}/{e}/{} MB", b >> 20);
        log::debug!(target: "lean11_timing", "merge: link pairs (pairs/equal/bytes): LINKS {} GAC {} EXTRA {}; {} equal by known hashes", f(st[0]), f(st[1]), f(st[2]), n_hashed.into_inner());
    }
    // the links on several threads too (HL-313: 240 s for install.wim on one), in rounds: a pair
    // waits for every earlier pair whose destination is its source or destination and whose source is
    // its destination, so every name ends up on the same file as in the order above
    let key = |p: &std::path::Path| p.to_string_lossy().to_lowercase();
    let (mut dest_round, mut src_round): (std::collections::HashMap<String, usize>, std::collections::HashMap<String, usize>) = Default::default();
    let mut rounds: Vec<Vec<&(std::path::PathBuf, std::path::PathBuf)>> = Vec::new();
    for (pair, same) in pairs.iter().zip(&same) {
        if !same.load(std::sync::atomic::Ordering::Relaxed) {
            continue;
        }
        let (kd, ks) = (key(&pair.0), key(&pair.1));
        let r = [dest_round.get(&ks), dest_round.get(&kd), src_round.get(&kd)].into_iter().flatten().map(|r| r + 1).max().unwrap_or(0);
        dest_round.insert(kd, r);
        let e = src_round.entry(ks).or_insert(r);
        *e = (*e).max(r);
        if rounds.len() <= r {
            rounds.push(Vec::new());
        }
        rounds[r].push(pair);
        n_links += 1;
    }
    ph.next("merge: hard links: link");
    for round in &rounds {
        let res = crate::prefetch::par_map(round, |(d, s)| -> Result<()> {
            std::fs::remove_file(d)?;
            std::fs::hard_link(s, d).with_context(|| format!("linking {}", d.display()))?;
            Ok(())
        });
        res.into_iter().collect::<Result<Vec<()>>>()?;
    }
    Ok(format!("{n_del} deleted, {n_files} files, {n_links} hard links"))
}

/// A path in the form KNOWN.tsv and merge_overlay compare it: '/' separated, lower case.
fn known_key(p: &str) -> String {
    p.replace('\\', "/").to_lowercase()
}

/// Writes KNOWN.tsv into the overlay: the files the payload wrote (`o`, overlay paths) and the
/// installed files found equal to one of them (`i`, image paths), each with its length,
/// modification time and content hash (tab separated).
fn write_known(out: &std::path::Path, written: &[crate::prefetch::Written], verified: &[(String, u64, u128, String)]) -> Result<()> {
    // (hash and number of writes per overlay path: an installed file is only noted for a path
    // written once, else it may have been compared with an earlier write than the hash's)
    let mut hash: std::collections::HashMap<String, (u64, usize)> = Default::default();
    let mut text = String::new();
    for (p, len, stamp, h) in written {
        let Ok(rel) = p.strip_prefix(out) else { continue };
        let key = known_key(&rel.to_string_lossy());
        text.push_str(&format!("o\t{key}\t{len}\t{stamp}\t{h:016x}\n"));
        let e = hash.entry(key).or_insert((*h, 0));
        *e = (*h, e.1 + 1);
    }
    for (img, len, stamp, of) in verified {
        if let Some((h, 1)) = hash.get(of) {
            text.push_str(&format!("i\t{img}\t{len}\t{stamp}\t{h:016x}\n"));
        }
    }
    std::fs::write(out.join("KNOWN.tsv"), text)?;
    Ok(())
}

/// The file contents the payload step knows (KNOWN.tsv): files with equal hashes that are still
/// as they were then have equal bytes, so the hard link pairs need not be read (HL-313: 7.6 GB of
/// install.wim's cumulative update, 400 s on NTFS).
#[derive(Default)]
struct Known {
    overlay: std::collections::HashMap<String, (u64, u128, u64)>,
    image: std::collections::HashMap<String, Option<(u64, u128, u64)>>,
}

impl Known {
    fn read(out: &std::path::Path) -> Known {
        let mut k = Known::default();
        for line in std::fs::read_to_string(out.join("KNOWN.tsv")).unwrap_or_default().lines() {
            let f: Vec<&str> = line.split('\t').collect();
            let [kind, key, len, stamp, hash] = f[..] else { continue };
            let (Ok(len), Ok(stamp), Ok(hash)) = (len.parse(), stamp.parse(), u64::from_str_radix(hash, 16)) else { continue };
            if kind == "o" {
                // (a path written twice: the later write counts, the file's stamp shows which)
                k.overlay.insert(key.to_string(), (len, stamp, hash));
            } else {
                // (rows that disagree for one key, e.g. names differing in case only: unknown)
                let v = (len, stamp, hash);
                k.image.entry(key.to_string()).and_modify(|e| *e = e.filter(|e| *e == v)).or_insert(Some(v));
            }
        }
        k
    }

    /// The content hash of the image file `path` (under `root`) when it is unchanged since the
    /// payload step noted it: brought in by the merge from the overlay (`moved_from`) or an
    /// installed file the step found equal to a payload file. None = read it.
    fn hash(&self, root: &std::path::Path, path: &std::path::Path, moved_from: &std::collections::HashMap<String, String>) -> Option<u64> {
        let key = known_key(&path.strip_prefix(root).ok()?.to_string_lossy());
        let (len, stamp, hash) = match moved_from.get(&key) {
            Some(o) => self.overlay.get(o)?,
            None => self.image.get(&key)?.as_ref()?,
        };
        let m = std::fs::symlink_metadata(path).ok()?;
        (m.is_file() && m.len() == *len && crate::prefetch::file_stamp(&m) == *stamp && *stamp != 0).then_some(*hash)
    }
}

/// Whether the path is a file with a single link (unknown = false).
fn single_link(e: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::symlink_metadata(e).is_ok_and(|m| m.nlink() == 1)
    }
    #[cfg(windows)]
    {
        // (HL-313: without it every overlay file was copied, ~500 s for install.wim on NTFS; the
        // platform stat asks without a handle where Windows can)
        lean11_wim::platform::stat(e).is_ok_and(|s| s.nlink == 1)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = e;
        false
    }
}

/// Whether two files have the same bytes (both readable); compares lengths first.
fn same_content(a: &std::path::Path, b: &std::path::Path) -> bool {
    use std::io::Read as _;
    let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) else { return false };
    if ma.len() != mb.len() {
        return false;
    }
    let (Ok(mut fa), Ok(mut fb)) = (std::fs::File::open(a), std::fs::File::open(b)) else { return false };
    let (mut ba, mut bb) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
    loop {
        let n = match fa.read(&mut ba) {
            Ok(n) => n,
            Err(_) => return false,
        };
        if n == 0 {
            // (b has the same length, so it is at its end too)
            return true;
        }
        if fb.read_exact(&mut bb[..n]).is_err() || ba[..n] != bb[..n] {
            return false;
        }
    }
}

/// Names (lower case, `/` separators) of the files a manifest gives a writeableType.
fn writeable_files(xml: &str) -> std::collections::HashSet<String> {
    let Ok(doc) = roxmltree::Document::parse(xml) else { return Default::default() };
    doc.descendants()
        .filter(|n| n.has_tag_name("file") && n.attribute("writeableType").is_some())
        .filter_map(|n| n.attribute("name").map(|x| x.to_ascii_lowercase().replace('\\', "/")))
        .collect()
}

/// Records that the overlay file `dest` is a hard link of `src` in the image (both inside the
/// overlay `out` or image-relative); merge_overlay creates the link (LINKS-EXTRA.tsv).
fn add_link(out: &std::path::Path, dest: &std::path::Path, src: &std::path::Path) -> Result<()> {
    add_links(out, &[(dest.to_path_buf(), src.to_path_buf())])
}

/// `add_link` for several links in order, the list opened once.
fn add_links(out: &std::path::Path, links: &[(std::path::PathBuf, std::path::PathBuf)]) -> Result<()> {
    use std::io::Write as _;
    if links.is_empty() {
        return Ok(());
    }
    let rel = |p: &std::path::Path| p.strip_prefix(out).unwrap_or(p).to_string_lossy().replace('\\', "/");
    let mut text = String::new();
    for (dest, src) in links {
        text.push_str(&format!("{}\t{}\n", rel(dest), rel(src)));
    }
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(out.join("LINKS-EXTRA.tsv"))?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

/// The assemblyIdentity name of a component manifest, lower case.
fn identity_name(xml: &str) -> Option<String> {
    let i = xml.find("<assemblyIdentity")?;
    let tag = &xml[i..i + xml[i..].find('>')?];
    let n = tag.find(" name=\"")? + 7;
    Some(tag[n..n + tag[n..].find('"')?].to_ascii_lowercase())
}

/// `a.b.c.d` as four numbers (missing or bad parts 0).
fn version_parts_u32(v: &str) -> [u32; 4] {
    let mut out = [0u32; 4];
    for (i, p) in v.split('.').take(4).enumerate() {
        out[i] = p.parse().unwrap_or(0);
    }
    out
}


#[cfg(test)]
mod tests {
    #[test]
    fn dot_rtm_stays_next_to_other_arch_owner() {
        use crate::filemaps::{FileMap, FileRecord, Flavor};
        let id = |arch: &str, ver: &str| -> Vec<(Option<String>, String, String)> {
            vec![
                (None, "Name".into(), "Microsoft-Windows-TAPICore.Resources".into()),
                (None, "Culture".into(), "de-DE".into()),
                (None, "Version".into(), ver.into()),
                (None, "PublicKeyToken".into(), "31bf3856ad364e35".into()),
                (None, "ProcessorArchitecture".into(), arch.into()),
                (None, "VersionScope".into(), "NonSxS".into()),
            ]
        };
        let map = FileMap {
            path: "INF\\TAPISRV\\0407".into(),
            scope: 1,
            files: vec![
                FileRecord { name: ".".into(), identity: id("amd64", "10.0.26100.1"), flags: 0 },
                FileRecord { name: "tapiperf.ini".into(), identity: id("amd64", "10.0.26100.8457"), flags: 0 },
            ],
            flavor: Flavor::X64,
        };
        let mut maps = std::collections::BTreeMap::new();
        maps.insert("m".to_string(), (map, true));
        let mut touched = std::collections::BTreeSet::new();
        let mut cands = std::collections::HashMap::new();
        cands.insert("m".to_string(), vec![(4180usize, id("amd64", "10.0.26100.8457")), (9354usize, id("wow64", "10.0.26100.8457"))]);
        let mut processed = std::collections::HashMap::new();
        processed.insert(super::dot_family(&id("amd64", "x")), "10.0.26100.8457".to_string());
        processed.insert(super::dot_family(&id("wow64", "x")), "10.0.26100.8457".to_string());
        super::apply_dot_records(&mut maps, &mut touched, &cands, &processed, &Default::default());
        let dots: Vec<String> = maps["m"].0.files.iter().filter(|r| r.name == ".").map(|r| format!("{} {}", super::dot_attr(&r.identity, "ProcessorArchitecture"), super::dot_version(&r.identity))).collect();
        assert_eq!(dots, vec!["amd64 10.0.26100.1", "wow64 10.0.26100.8457"]);
    }

    use super::*;

    #[test]
    fn url_reservation_sd_as_dism_stores_it() {
        let sd = crate::tasks::plain_sd("D:(A;;GX;;;S-1-5-80-446051430-1559341753-4161941529-1950928533-810483104)").unwrap();
        let hex: String = sd.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "0100048000000000000000000000000014000000020030000100000000002800000000200106000000000005500000006634961ab9aaf15c193012f895ce4874a0fd4e30");
    }

    #[test]
    fn guid_bytes_and_localized_texts_of_new_drivers() {
        // hidgamepad.inf ExtensionId as DISM stores it
        assert_eq!(uuid_bytes_le("{8158C321-8A68-49ED-AD72-038C6A16327C}").unwrap().to_vec(), vec![0x21, 0xc3, 0x58, 0x81, 0x68, 0x8a, 0xed, 0x49, 0xad, 0x72, 0x03, 0x8c, 0x6a, 0x16, 0x32, 0x7c]);
        let strings: std::collections::HashMap<String, String> = [("classname".to_string(), "MIDI Endpoints".to_string())].into();
        assert_eq!(inf_loc_text("c_midi.inf", "%ClassName%", &strings), "@c_midi.inf,%ClassName%;MIDI Endpoints");
        assert_eq!(inf_loc_text("c_thermal.inf", "\"@%%SystemRoot%%\\system32\\powrprof.dll,-641\"", &strings).trim_matches('"'), "@%SystemRoot%\\system32\\powrprof.dll,-641");
        assert_eq!(inf_num("3 ; SERVICE_DEMAND_START"), 3);
        assert_eq!(inf_num("0x00000002"), 2);
    }
    use lean11_hive::{Hive, RegData};

    #[test]
    fn store_folder_is_the_package_folder() {
        let r = "Windows/System32/DriverStore/FileRepository";
        assert_eq!(store_folder(&format!("{r}/tsprint.inf_amd64_a35d1b2850287799/amd64/tsprint.dll")).as_deref(), Some(&*format!("{r}/tsprint.inf_amd64_a35d1b2850287799")));
        assert_eq!(store_folder(&format!("{r}/tsprint.inf_amd64_a35d1b2850287799/tsprint.inf")).as_deref(), Some(&*format!("{r}/tsprint.inf_amd64_a35d1b2850287799")));
        assert_eq!(store_folder("Windows/System32/drivers/x.sys"), None);
        assert_eq!(store_folder(&format!("{r}/")), None);
    }

    fn temp_hive(tag: &str) -> (std::path::PathBuf, Hive) {
        let dir = std::env::temp_dir().join(format!("lean11-ua-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hive");
        lean11_hive::create_empty(&path).unwrap();
        let h = Hive::open(&path, true).unwrap();
        (dir, h)
    }

    fn bin(s: &str) -> RegData {
        RegData { kind: 3, data: s.as_bytes().to_vec() }
    }

    /// A deployment key of CanonicalData\Deployments with its appid identity; `installed` adds an i! value.
    fn deployment(co: &mut Hive, key: &str, name: &str, version: &str, installed: bool) {
        let path = format!("CanonicalData\\Deployments\\{key}");
        co.set(&path, "appid", &bin(&format!("{name}, Culture=neutral, Version={version}, PublicKeyToken=31bf3856ad364e35, ProcessorArchitecture=amd64, versionScope=NonSxS"))).unwrap();
        co.set(&path, "p!CBS_pkg", &bin("x")).unwrap();
        if installed {
            co.set(&path, "i!CBS_pkg", &bin("x")).unwrap();
        }
    }

    fn component(co: &mut Hive, key: &str, deployments: &[&str]) {
        let path = format!("DerivedData\\Components\\{key}");
        co.set(&path, "identity", &bin(key)).unwrap();
        for d in deployments {
            co.set(&path, &format!("c!{d}"), &bin("")).unwrap();
        }
    }

    #[test]
    fn dropped_components_by_deployment_identity_and_version() {
        let (dir, mut co) = temp_hive("dropped");
        // the client wow64 deployment: 1742 named ctl3d32, the installed 6584 does not (25H2 UUP base)
        let (d1742, d6584) = ("microsoft-w..oyment00120_31bf3856ad364e35_10.0.26100.1742_4a19836c4cf59387", "microsoft-w..oyment00120_31bf3856ad364e35_10.0.26100.6584_4a33005a4ce1e606");
        deployment(&mut co, d1742, "Microsoft-Windows-Client-Desktop-Required-WOW64-Deployment00120", "10.0.26100.1742", false);
        deployment(&mut co, d6584, "Microsoft-Windows-Client-Desktop-Required-WOW64-Deployment00120", "10.0.26100.6584", true);
        let ctl = "x86_microsoft-windows-ctl3d32_31bf3856ad364e35_10.0.26100.1_none_6afdf345044fc920";
        component(&mut co, ctl, &[d1742]);
        // another deployment with the same abbreviated key name but another identity, never installed
        // (IIS-like optional feature): its components are not dropped
        let iis_dep = "microsoft-w..oyment00120_31bf3856ad364e35_10.0.26100.1_0123456789abcdef";
        deployment(&mut co, iis_dep, "Microsoft-Windows-IIS-Deployment00120", "10.0.26100.1", false);
        let iis = "amd64_microsoft-windows-iis-core_31bf3856ad364e35_10.0.26100.1_none_0123456789abcdef";
        component(&mut co, iis, &[iis_dep]);
        // a newer staged version of an installed deployment: its new component is no drop
        let d9000 = "microsoft-w..oyment00120_31bf3856ad364e35_10.0.26100.9000_1111111111111111";
        deployment(&mut co, d9000, "Microsoft-Windows-Client-Desktop-Required-WOW64-Deployment00120", "10.0.26100.9000", false);
        let newer = "x86_microsoft-windows-newthing_31bf3856ad364e35_10.0.26100.9000_none_2222222222222222";
        component(&mut co, newer, &[d9000]);
        // a superseded version whose family has an installed version: no drop
        let (old, cur) = ("x86_microsoft-windows-shell_31bf3856ad364e35_10.0.26100.1_none_3333333333333333", "x86_microsoft-windows-shell_31bf3856ad364e35_10.0.26100.6584_none_4444444444444444");
        component(&mut co, old, &[d1742]);
        component(&mut co, cur, &[d6584]);
        let dropped = dropped_components(&co).unwrap();
        assert_eq!(dropped.into_iter().collect::<Vec<_>>(), vec![ctl.to_string()]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn component_flags() {
        assert_eq!(component_cf(true, false, false, false, false), 0x0c);
        assert_eq!(component_cf(false, true, false, false, false), 0x40);
        assert_eq!(component_cf(true, true, true, false, false), 0x14c);
        assert_eq!(component_cf(false, false, false, true, false), 0x200);
        assert_eq!(component_cf(false, false, false, false, true), 0x80);
        assert!(manifest_names_files(r#"<assembly><file name="ctl3d32.dll" destinationPath="$(runtime.system32)\" /></assembly>"#));
        assert!(!manifest_names_files(r#"<assembly><registryKeys /></assembly>"#));
    }

    #[test]
    fn mumx_containers_only_for_installed_rollup_roots() {
        assert!(is_mumx_container("Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9974.1.23", true));
        assert!(!is_mumx_container("Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.1742.1.10", false));
        assert!(!is_mumx_container("Package_for_ServicingStack_9970~31bf3856ad364e35~amd64~~26100.9970.1.4", true));
    }

    #[test]
    fn rollup_roots_get_install_group_and_checkpoint_baseline() {
        const PK: &str = "Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
        let (dir, mut sw) = temp_hive("rollup");
        let (lcu, cp) = ("Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9974.1.23", "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.1742.1.10");
        for p in [lcu, cp] {
            sw.set(&format!("{PK}\\{p}"), "Standalone", &RegData::dword(1)).unwrap();
        }
        mark_rollup_roots(&mut sw, lcu, Some(cp), "9328_518082781").unwrap();
        let get = |p: &str, v: &str| sw.get(&format!("{PK}\\{p}"), v).unwrap();
        assert_eq!(get(lcu, "InstallGroup").and_then(|d| d.as_string()).as_deref(), Some("9328_518082781"));
        assert_eq!(get(cp, "InstallGroup").and_then(|d| d.as_string()).as_deref(), Some("9328_518082781"));
        assert_eq!(get(lcu, "Standalone").and_then(|d| d.as_dword()), Some(1));
        assert!(get(lcu, "Baseline").is_none());
        assert_eq!(get(cp, "Baseline").and_then(|d| d.as_dword()), Some(1));
        assert!(get(cp, "Standalone").is_none());
        // (a root missing from the hive is not created)
        mark_rollup_roots(&mut sw, "Package_for_RollupFix~x", None, "g").unwrap();
        assert!(sw.key(&format!("{PK}\\Package_for_RollupFix~x")).unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
