use super::*;
use lean11_wim::native::pe;
use wim_format::image_build::{ImageBuilder, NewImage};
use wim_format::metadata_write::{OwnedDentry, OwnedMetadata};
use wim_format::repack::WriteOptions;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        let path =
            std::env::temp_dir().join(format!("lean11-install-metadata-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn expected() -> ImageInfo {
    ImageInfo {
        index: 2,
        name: "Windows 11 Pro".into(),
        edition_id: "Professional".into(),
        architecture: "x86_64".into(),
        build: "26100".into(),
        installation_type: "Client".into(),
        product_type: "WinNT".into(),
        major: "10".into(),
        minor: "0".into(),
        default_language: "en-US".into(),
        service_pack_build: "100".into(),
        ..Default::default()
    }
}

fn exported() -> ImageInfo {
    ImageInfo {
        index: 1,
        ..expected()
    }
}

#[test]
fn checks_identity_fields_and_reports_expected_and_actual_values() -> Result<()> {
    let want = expected();
    validate_install_image(&[exported()], &want, true)?;
    type Change = fn(&mut ImageInfo);
    let changes: [(&str, Change); 10] = [
        ("index", |i| i.index = 2),
        ("edition ID", |i| i.edition_id = "Core".into()),
        ("architecture", |i| i.architecture = "ARM64".into()),
        ("build", |i| i.build = "26200".into()),
        ("installation type", |i| {
            i.installation_type = "Server".into()
        }),
        ("product type", |i| i.product_type = "ServerNT".into()),
        ("major version", |i| i.major = "11".into()),
        ("minor version", |i| i.minor = "1".into()),
        ("default language", |i| i.default_language = "tr-TR".into()),
        ("version revision", |i| i.service_pack_build = "200".into()),
    ];
    for (field, change) in changes {
        let mut actual = exported();
        change(&mut actual);
        let error = validate_install_image(&[actual], &want, true)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(field) && error.contains("expected") && error.contains("found"),
            "{error}"
        );
    }
    for images in [vec![], vec![exported(), exported()]] {
        assert!(
            validate_install_image(&images, &want, true)
                .unwrap_err()
                .to_string()
                .contains("image count")
        );
    }
    Ok(())
}

#[test]
fn optional_fields_and_mutable_metadata() -> Result<()> {
    let mut want = expected();
    want.edition_id.clear();
    want.installation_type.clear();
    want.product_type.clear();
    want.default_language.clear();
    want.major.clear();
    want.minor.clear();
    want.service_pack_build.clear();
    let mut actual = ImageInfo {
        index: 1,
        ..want.clone()
    };
    actual.architecture = "x64".into();
    validate_install_image(&[actual.clone()], &want, true)?;
    validate_install_image(&[exported()], &want, true)?;
    // A known optional value disappearing is a mismatch.
    assert!(
        validate_install_image(&[actual], &expected(), true)
            .unwrap_err()
            .to_string()
            .contains("edition ID")
    );
    let mut actual = exported();
    actual.default_language.clear();
    assert!(
        validate_install_image(&[actual], &expected(), true)
            .unwrap_err()
            .to_string()
            .contains("default language")
    );
    let mut actual = exported();
    actual.total_bytes = 100_000;
    actual.name = "Renamed image".into();
    actual.description = "Different description".into();
    actual.service_pack_build = "300".into();
    validate_install_image(&[actual], &expected(), false)?;
    Ok(())
}

// Produce a tiny real WIM with distinguishable image identities and content. No OS media needed.
fn fixture(path: &Path, editions: &[&str], revision: &str, optional: bool) -> Result<()> {
    let mut builder = ImageBuilder::new([0xB1; 16]);
    for edition in editions {
        let mut root = OwnedDentry::new(Vec::new(), 0x10);
        root.children = vec![1];
        let mut content = OwnedDentry::new(
            "edition.txt"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
            0x20,
        );
        content.main_hash = builder.add_blob(edition.as_bytes()).map_err(pe)?;
        let mut properties = vec![("WINDOWS/ARCH", "9"), ("WINDOWS/VERSION/BUILD", "26100")];
        if optional {
            properties.extend([
                ("WINDOWS/EDITIONID", *edition),
                ("WINDOWS/INSTALLATIONTYPE", "Client"),
                ("WINDOWS/PRODUCTTYPE", "WinNT"),
                ("WINDOWS/VERSION/MAJOR", "10"),
                ("WINDOWS/VERSION/MINOR", "0"),
                ("WINDOWS/VERSION/SPBUILD", revision),
                ("WINDOWS/LANGUAGES/LANGUAGE", "en-US"),
                ("WINDOWS/LANGUAGES/DEFAULT", "en-US"),
            ]);
        }
        builder
            .add_image(NewImage {
                metadata: OwnedMetadata {
                    nodes: vec![root, content],
                    security_descriptors: vec![],
                },
                name: Some(if *edition == "Professional" {
                    "Windows 11 Pro".into()
                } else {
                    (*edition).into()
                }),
                description: None,
                properties: properties
                    .into_iter()
                    .map(|(k, v)| (k.into(), v.into()))
                    .collect(),
            })
            .map_err(pe)?;
    }
    fs::write(
        path,
        builder
            .write(WriteOptions {
                compression: wim_format::Compression::None,
                chunk_size: 0,
                integrity: true,
            })
            .map_err(pe)?,
    )?;
    Ok(())
}

// Exercise the actual builder stages without the full-build disk-space preflight or servicing.
fn builder<'a>(base: &Path, source: &Path, sink: &'a mut dyn FnMut(&str)) -> Result<Builder<'a>> {
    let mut recipe = recipe_for(Mode::Custom, source.to_path_buf(), base.join("unused.iso"));
    recipe.keep_work = true;
    let dir = base.join("job");
    fs::create_dir_all(dir.join("media/sources"))?;
    let lock = lock_dir(&dir).context("locking synthetic job")?;
    let job = Job {
        recipe,
        stage: Stage::Media,
        image: None,
        label: String::new(),
        warnings: Vec::new(),
        removed: Vec::new(),
        registry_values: 0,
        sha256: None,
        timings: Vec::new(),
        checkpoint: Checkpoint::default(),
        operations: Vec::new(),
        cleanup: Vec::new(),
        features: Vec::new(),
        capabilities: Vec::new(),
        resumed_from: None,
        omitted_setup_bytes: 0,
        discarded: false,
        updates: Vec::new(),
        drivers: Vec::new(),
        virtio: None,
        netfx3: None,
        installers: Vec::new(),
    };
    Builder::with(dir, job, lock, sink)
}

fn assert_pro_image(path: &Path, revision: &str) -> Result<()> {
    let mut want = expected();
    want.service_pack_build = revision.into();
    let info = lean11_wim::info(path)?;
    let image = validate_install_image(&info, &want, true)?;
    assert_eq!(image.name, "Windows 11 Pro");
    let wim = lean11_wim::native::Wim::open(path)?;
    let files = lean11_wim::native::files(&wim, 1)?;
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "edition.txt");
    assert_eq!(
        lean11_wim::native::read_file(&wim.view()?, &files[0])?,
        b"Professional"
    );
    Ok(())
}

fn exercise_exports(inspect_wimlib: bool) -> Result<()> {
    let scratch = Scratch::new()?;
    let source = scratch.0.join("source");
    fs::create_dir_all(source.join("sources"))?;
    let input = source.join("sources/install.wim");
    fixture(&input, &["Core", "Professional"], "100", true)?;
    let images = lean11_wim::info(&input)?;
    for wanted in [
        None,
        Some("2"),
        Some("Windows 11 Pro"),
        Some("Professional"),
    ] {
        assert_eq!(lean11_wim::select(&images, wanted)?.index, 2);
    }
    let mut log = |_: &str| {};
    let mut b = builder(&scratch.0, &source, &mut log)?;
    b.export_edition()?;
    assert_eq!(b.job.image.as_ref().unwrap().index, 2);
    assert_pro_image(&b.working_wim(), "100")?;
    for (comp, revision) in [
        (Compression::Maximum, "100"),
        (Compression::Recovery, "300"),
    ] {
        if comp == Compression::Recovery {
            // Model a serviced image with a newer revision than the saved update target.
            fixture(&b.working_wim(), &["Professional"], revision, true)?;
            b.job.image.as_mut().unwrap().service_pack_build = "200".into();
        }
        // Like a new run of the stage: the previous round's image is gone from the media and its record.
        for old in ["sources/install.wim", "sources/install.esd"] {
            let _ = fs::remove_file(b.media().join(old));
            b.job.checkpoint.media.remove(old);
        }
        b.job.recipe.compression = comp;
        b.compress()?;
        // the stage runner removes the private compression folder once the checkpoint is saved
        b.clean_compression()?;
        let path = b.media().join("sources").join(comp.file_name());
        assert_pro_image(&path, revision)?;
        assert!(
            b.job
                .checkpoint
                .media
                .contains_key(&format!("sources/{}", comp.file_name()))
        );
        if inspect_wimlib {
            let info = std::process::Command::new(lean11_wim::TOOL)
                .arg("info")
                .arg(&path)
                .output()?;
            assert!(
                info.status.success(),
                "{}",
                String::from_utf8_lossy(&info.stderr)
            );
            let text = String::from_utf8(info.stdout)?;
            println!("Independent info for {}:\n{text}", path.display());
            let mut want = expected();
            want.service_pack_build = revision.into();
            validate_install_image(&lean11_wim::parse_info(&text), &want, true)?;
            let verify = std::process::Command::new(lean11_wim::TOOL)
                .arg("verify")
                .arg(&path)
                .output()?;
            assert!(
                verify.status.success(),
                "{}",
                String::from_utf8_lossy(&verify.stderr)
            );
            println!(
                "Independent verify: {}",
                String::from_utf8_lossy(&verify.stdout)
            );
        }
    }
    Ok(())
}

#[test]
fn multi_image_wim_selection_and_wim_esd_compression() -> Result<()> {
    exercise_exports(false)
}

#[test]
#[ignore = "requires the independent wimlib-imagex executable"]
fn independent_wimlib_inspection() -> Result<()> {
    exercise_exports(true)
}

#[test]
fn missing_optional_metadata_survives_export_and_compression() -> Result<()> {
    let scratch = Scratch::new()?;
    let source = scratch.0.join("source");
    fs::create_dir_all(source.join("sources"))?;
    let raw = scratch.0.join("raw.wim");
    fixture(&raw, &["Core", "Professional"], "", false)?;
    lean11_wim::export_all(
        &raw,
        &source.join("sources/install.esd"),
        Compression::Recovery,
        &mut |_| {},
    )?;
    let mut log = |_: &str| {};
    let mut b = builder(&scratch.0, &source, &mut log)?;
    b.job.recipe.edition = Some("2".into());
    b.export_edition()?;
    b.job.recipe.compression = Compression::Recovery;
    b.compress()?;
    let info = lean11_wim::info(&b.media().join("sources/install.esd"))?;
    let actual = validate_install_image(&info, b.job.image.as_ref().unwrap(), true)?;
    assert_eq!(actual.name, "Windows 11 Pro");
    assert!(actual.edition_id.is_empty());
    assert!(actual.default_language.is_empty());
    // wimlib's textual info reports an absent revision as zero; the native XML path leaves it empty.
    let source_revision = &b.job.image.as_ref().unwrap().service_pack_build;
    assert_eq!(&actual.service_pack_build, source_revision);
    assert!(source_revision.is_empty() || (!lean11_wim::native() && source_revision == "0"));
    Ok(())
}

#[test]
fn wrong_edition_is_refused_before_publication() -> Result<()> {
    let scratch = Scratch::new()?;
    let source = scratch.0.join("source");
    fs::create_dir_all(source.join("sources"))?;
    fixture(
        &source.join("sources/install.wim"),
        &["Core", "Professional"],
        "100",
        true,
    )?;
    let mut log = |_: &str| {};
    let mut b = builder(&scratch.0, &source, &mut log)?;
    b.job.recipe.keep_work = false;
    b.job.checkpoint.recipe = Some(recipe_digest(&b.job.recipe)?);
    let staged_file = b.media().join("sources/fixture.txt");
    fs::write(&staged_file, b"staged media")?;
    b.record_media("sources/fixture.txt")?;
    b.stage(Stage::Exported, "Export edition", |b| {
        b.export_edition()?;
        b.job.checkpoint.working = Some(file_digest(&b.working_wim())?);
        Ok(())
    })?;
    // Model a successfully checkpointed servicing result with inconsistent edition metadata.
    b.stage(
        Stage::Serviced,
        "Remove components and apply settings",
        |b| {
            fixture(&b.working_wim(), &["Core"], "100", true)?;
            b.job.checkpoint.working = Some(file_digest(&b.working_wim())?);
            Ok(())
        },
    )?;
    let checkpoint = b.job.checkpoint.clone();
    let timings = b.job.timings.clone();
    let error = b
        .stage(Stage::Compressed, "Compress image", Builder::compress)
        .unwrap_err();
    let detail = format!("{error:#}");
    assert!(detail.contains("edition ID"), "{detail}");
    assert_eq!(b.job.stage, Stage::Serviced);
    assert_eq!(b.job.timings, timings);
    let saved: Job = serde_json::from_slice(&fs::read(b.dir.join("job.json"))?)?;
    assert_eq!(saved.stage, Stage::Serviced);
    for job in [&b.job, &saved] {
        let operations: Vec<_> = job
            .operations
            .iter()
            .filter(|op| op.id == "stage:Compressed")
            .collect();
        assert_eq!(operations.len(), 1);
        let operation = operations[0];
        assert_eq!(operation.state, "Failed");
        assert_eq!(operation.title, "Compress image");
        assert_eq!(operation.detail.as_deref(), Some(detail.as_str()));
        assert_eq!(job.checkpoint.recipe, checkpoint.recipe);
        assert_eq!(job.checkpoint.working, checkpoint.working);
        assert_eq!(job.checkpoint.media, checkpoint.media);
    }
    assert_eq!(Some(file_digest(&b.working_wim())?), checkpoint.working);
    assert_eq!(
        file_digest(&staged_file)?,
        checkpoint.media["sources/fixture.txt"]
    );
    assert!(!b.media().join("sources/install.wim").exists());
    assert!(!b.media().join("sources/install.esd").exists());
    assert!(!b.job.recipe.output.exists());
    Ok(())
}
