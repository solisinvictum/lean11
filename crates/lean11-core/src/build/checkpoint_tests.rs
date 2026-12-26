use super::*;
use lean11_wim::native::pe;
use wim_format::image_build::{ImageBuilder, NewImage};
use wim_format::metadata_write::{OwnedDentry, OwnedMetadata};
use wim_format::repack::WriteOptions;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Start with a saved job so tiny fixtures don't require Builder::new's 40 GiB preflight.
fn fixture(compression: Compression, keep_work: bool) -> Result<Scratch> {
    let dir = std::env::temp_dir().join(format!("lean11-checkpoint-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&dir)?;
    let scratch = Scratch(dir.clone());
    let source = dir.join("source");
    fs::create_dir_all(source.join("sources"))?;
    fs::create_dir_all(source.join("efi/microsoft/boot"))?;
    fs::write(source.join("efi/microsoft/boot/efisys.bin"), [0; 2048])?;
    fs::write(source.join("sources/boot.wim"), b"unchanged")?;
    let mut recipe = recipe_for(Mode::Custom, source.clone(), dir.join("out.iso"));
    recipe.compression = compression;
    recipe.keep_work = keep_work;
    let mut builder = ImageBuilder::new([1; 16]);
    let mut root = OwnedDentry::new(vec![], 0x10);
    root.children = vec![1];
    let mut file = OwnedDentry::new(
        "sample.txt"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect(),
        0x20,
    );
    file.main_hash = builder.add_blob(&[b'x'; 4096]).map_err(pe)?;
    builder
        .add_image(NewImage {
            name: Some("Synthetic".into()),
            description: None,
            properties: vec![
                ("WINDOWS/ARCH".into(), "9".into()),
                ("WINDOWS/VERSION/BUILD".into(), "26100".into()),
            ],
            metadata: OwnedMetadata {
                nodes: vec![root, file],
                security_descriptors: vec![],
            },
        })
        .map_err(pe)?;
    let opts = WriteOptions {
        compression: wim_format::Compression::None,
        chunk_size: 0,
        integrity: true,
    };
    fs::write(
        source.join("sources/install.wim"),
        builder.write(opts).map_err(pe)?,
    )?;
    let job = serde_json::json!({
        "stage":"start", "recipe":recipe, "label":"", "warnings":[], "removed":[],
        "registry_values":0, "timings":[], "checkpoint":Checkpoint {
            recipe:Some(recipe_digest(&recipe)?), ..Checkpoint::default()
        }
    });
    fs::write(dir.join("job.json"), serde_json::to_vec(&job)?)?;
    serviced(&dir)?;
    Ok(scratch)
}

fn saved(dir: &Path) -> Result<Job> {
    Ok(serde_json::from_slice(&fs::read(dir.join("job.json"))?)?)
}

fn serviced(dir: &Path) -> Result<()> {
    let mut sink = |_: &str| {};
    let mut b = Builder::resume(dir, None, &mut sink)?;
    b.stage(Stage::Media, "Prepare media", |b| {
        b.prepare_media()?;
        for path in list_files(&b.media())? {
            b.record_media(&path)?;
        }
        Ok(())
    })?;
    b.export_edition()?;
    b.job.checkpoint.working = Some(checkpoint_digest(&b.working_wim())?);
    // Stand in for a committed, serviced image without needing real Windows hives.
    b.job.stage = Stage::Serviced;
    b.save()
}

fn check_failure(ops: &[Operation]) {
    let mut matches = ops.iter().filter(|o| o.id == "stage:Compressed");
    let op = matches.next().unwrap();
    assert_eq!(op.state, "Failed");
    assert!(
        op.detail
            .as_ref()
            .unwrap()
            .contains("Could not save the compressed image checkpoint")
    );
    assert!(matches.next().is_none());
}

#[test]
fn compression_checkpoint_save_failure() -> Result<()> {
    for comp in [Compression::Fast, Compression::Recovery] {
        retry(comp, false, false)?;
    }
    Ok(())
}

#[test]
fn compression_checkpoint_save_failure_keep_work() -> Result<()> {
    for comp in [Compression::Fast, Compression::Recovery] {
        retry(comp, true, false)?;
    }
    Ok(())
}

#[test]
#[ignore = "requires wimlib-imagex"]
fn verify_resumed_install_images() -> Result<()> {
    for comp in [Compression::Fast, Compression::Recovery] {
        retry(comp, false, true)?;
    }
    Ok(())
}

fn retry(comp: Compression, keep_work: bool, independent: bool) -> Result<()> {
    let tmp = fixture(comp, keep_work)?;
    let dir = &tmp.0;
    let before = saved(dir)?;
    let mut sink = |_: &str| {};
    let mut b = Builder::resume(dir, None, &mut sink)?;
    let blocker = dir.join("job.json.new");
    fs::create_dir(&blocker)?;
    let error = b.run().unwrap_err();
    assert!(format!("{error:#}").contains("Could not save the compressed image checkpoint"));
    for job in [&b.job, &saved(dir)?] {
        assert_eq!(job.stage, Stage::Serviced);
        assert_eq!(job.timings, before.timings);
        assert_eq!(job.checkpoint.media, before.checkpoint.media);
        assert_eq!(job.checkpoint.working, before.checkpoint.working);
    }
    assert_eq!(
        Some(checkpoint_digest(&b.working_wim())?),
        before.checkpoint.working
    );
    let rel = format!("sources/{}", comp.file_name());
    assert!(!b.media().join(&rel).exists());
    assert!(!dir.join("out.iso").exists());
    check_failure(&b.job.operations);
    let history: Vec<Operation> = serde_json::from_slice(&fs::read(dir.join("operations.json"))?)?;
    check_failure(&history);
    drop(b);
    fs::remove_dir(blocker)?;
    let mut resumed = Builder::resume(dir, None, &mut sink)?;
    assert_eq!(resumed.job.stage, Stage::Serviced);
    let iso = resumed.run()?;
    let done = saved(dir)?;
    assert_eq!(done.stage, Stage::Done);
    assert_eq!(done.sha256, Some(sha256(&iso)?));
    assert_eq!(resumed.working_wim().exists(), keep_work);
    let reader = lean11_iso::UdfReader::open(&iso)?;
    let entry = reader
        .walk()?
        .into_iter()
        .find(|e| e.path == rel)
        .context("installation image missing from ISO")?;
    let image = dir.join(comp.file_name());
    reader.copy_file(&entry, &mut fs::File::create(&image)?)?;
    assert_eq!(done.checkpoint.media[&rel], checkpoint_digest(&image)?);
    if independent {
        let status = std::process::Command::new(lean11_wim::TOOL)
            .arg("verify")
            .arg(image)
            .status()?;
        assert!(status.success());
    }
    Ok(())
}

#[test]
fn successful_checkpoint_controls_working_image_cleanup() -> Result<()> {
    for keep in [false, true] {
        let tmp = fixture(Compression::Fast, keep)?;
        let mut sink = |_: &str| {};
        let mut b = Builder::resume(&tmp.0, None, &mut sink)?;
        b.stage(Stage::Compressed, "Compress image", Builder::compress)?;
        let job = saved(&tmp.0)?;
        assert_eq!(job.stage, Stage::Compressed);
        assert_eq!(job.operations.last().unwrap().state, "Completed");
        assert_eq!(b.working_wim().exists(), keep);
        assert!(!tmp.0.join("compress").exists());
        drop(b);
        Builder::resume(&tmp.0, None, &mut sink)?;
    }
    Ok(())
}

#[test]
fn transient_save_failure_persists_failed_history() -> Result<()> {
    let tmp = fixture(Compression::Fast, false)?;
    let dir = &tmp.0;
    let blocker = dir.join("job.json.new");
    let mut sink = |line: &str| {
        if line.contains("Rolling back compression") {
            fs::remove_dir(&blocker).unwrap();
        }
    };
    let mut b = Builder::resume(dir, None, &mut sink)?;
    fs::create_dir(&blocker)?;
    b.run().unwrap_err();
    drop(b);
    let job = saved(dir)?;
    assert_eq!(job.stage, Stage::Serviced);
    check_failure(&job.operations);
    Builder::resume(dir, None, &mut sink)?.run()?;
    Ok(())
}

#[test]
fn rollback_preserves_a_replaced_destination() -> Result<()> {
    let tmp = fixture(Compression::Fast, false)?;
    let dir = &tmp.0;
    let dest = dir.join("media/sources/install.wim");
    let blocker = dir.join("job.json.new");
    let mut sink = |line: &str| {
        if line.contains("Rolling back compression") {
            fs::remove_dir(&blocker).unwrap();
            // Same contents, different file. Digest alone does not identify our output.
            fs::remove_file(&dest).unwrap();
            fs::copy(dir.join("compress/install.wim"), &dest).unwrap();
        }
    };
    let mut b = Builder::resume(dir, None, &mut sink)?;
    fs::create_dir(&blocker)?;
    let error = format!("{:#}", b.run().unwrap_err());
    assert!(error.contains("Compression rollback failed"), "{error}");
    assert!(!error.contains("--resume"));
    assert!(dest.is_file() && dir.join("compress/install.wim").is_file());
    assert!(b.working_wim().is_file());
    assert!(!dir.join("out.iso").exists());
    drop(b);
    let job = saved(dir)?;
    assert_eq!(job.stage, Stage::Serviced);
    assert!(!job.checkpoint.media.contains_key("sources/install.wim"));
    check_failure(&job.operations);
    assert!(Builder::resume(dir, None, &mut sink).is_err());
    Ok(())
}

#[test]
fn unexpected_install_files_are_preserved_and_rejected() -> Result<()> {
    for name in ["install.wim", "install.esd"] {
        let tmp = fixture(Compression::Fast, false)?;
        let mut sink = |_: &str| {};
        let mut b = Builder::resume(&tmp.0, None, &mut sink)?;
        let path = b.media().join("sources").join(name);
        fs::write(&path, b"unrelated")?;
        b.run().unwrap_err();
        assert_eq!(fs::read(&path)?, b"unrelated");
        assert_eq!(b.job.stage, Stage::Serviced);
        drop(b);
        assert!(Builder::resume(&tmp.0, None, &mut sink).is_err());
    }
    Ok(())
}

#[test]
fn resume_still_checks_both_digests_after_rollback() -> Result<()> {
    let tmp = fixture(Compression::Fast, false)?;
    let dir = &tmp.0;
    let mut sink = |_: &str| {};
    let mut b = Builder::resume(dir, None, &mut sink)?;
    let blocker = dir.join("job.json.new");
    fs::create_dir(&blocker)?;
    b.run().unwrap_err();
    drop(b);
    fs::remove_dir(blocker)?;
    for (path, reason) in [
        ("install-work.wim", "working image changed"),
        ("media/sources/boot.wim", "boot.wim changed"),
    ] {
        let file = dir.join(path);
        let mut bytes = fs::read(&file)?;
        bytes[0] ^= 1;
        fs::write(&file, &bytes)?;
        let error = Builder::resume(dir, None, &mut sink).err().unwrap();
        assert!(error.to_string().contains(reason), "{error:#}");
        bytes[0] ^= 1;
        fs::write(file, bytes)?;
    }
    Builder::resume(dir, None, &mut sink)?;
    Ok(())
}

#[test]
fn rollback_reports_unexpected_scratch_files_without_deleting_them() -> Result<()> {
    let tmp = fixture(Compression::Fast, false)?;
    let dir = &tmp.0;
    let extra = dir.join("compress/unrelated");
    let mut sink = |line: &str| {
        if line.contains("Rolling back compression") {
            fs::write(&extra, b"preserve").unwrap();
        }
    };
    let mut b = Builder::resume(dir, None, &mut sink)?;
    fs::create_dir(dir.join("job.json.new"))?;
    let error = format!("{:#}", b.run().unwrap_err());
    assert!(error.contains("Compression rollback failed"), "{error}");
    assert!(!error.contains("--resume"));
    assert_eq!(fs::read(&extra)?, b"preserve");
    assert!(!b.media().join("sources/install.wim").exists());
    assert!(b.working_wim().is_file());
    assert_eq!(b.job.stage, Stage::Serviced);
    check_failure(&b.job.operations);
    Ok(())
}

#[test]
fn checkpoint_digest_pieces_and_old_records() {
    use sha2::{Digest, Sha256};
    let dir = std::env::temp_dir().join(format!("lean11-ckdigest-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let p = dir.join("w.bin");
    let data: Vec<u8> = (0..(2 * CHECKPOINT_CHUNK + 4321) as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
    fs::write(&p, &data).unwrap();
    let mut all = Sha256::new();
    for c in data.chunks(CHECKPOINT_CHUNK as usize) {
        all.update(Sha256::digest(c));
    }
    let want = (data.len() as u64, format!("t16:{}", hex::encode(all.finalize())));
    assert_eq!(checkpoint_digest(&p).unwrap(), want);
    assert!(digest_matches(&p, &want).unwrap());
    // a plain SHA-256 record of an older job still verifies
    assert!(digest_matches(&p, &file_digest(&p).unwrap()).unwrap());
    let mut changed = data.clone();
    changed[CHECKPOINT_CHUNK as usize + 7] ^= 1;
    fs::write(&p, &changed).unwrap();
    assert!(!digest_matches(&p, &want).unwrap());
    let empty = dir.join("e.bin");
    fs::write(&empty, b"").unwrap();
    assert_eq!(checkpoint_digest(&empty).unwrap(), (0, format!("t16:{}", hex::encode(Sha256::new().finalize()))));
    fs::remove_dir_all(&dir).unwrap();
}
