use super::*;
use std::io::Write;
use std::sync::Barrier;

const SENTINEL: &[u8] = b"unrelated file";

struct Lab(PathBuf);

impl Lab {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("lean11-iso-test-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        Self(fs::canonicalize(root).unwrap())
    }

    fn entries(&self) -> Vec<PathBuf> {
        fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn image(marker: u8) -> Vec<u8> {
    let mut bytes = vec![0; 17 * 2048];
    bytes[32769..32774].copy_from_slice(b"CD001");
    bytes[0] = marker;
    bytes
}

#[test]
fn publishes_readable_iso_and_preserves_legacy_part() {
    let lab = Lab::new();
    let out = lab.0.join("output.iso");
    let part = out.with_extension("iso.part");
    fs::write(&part, SENTINEL).unwrap();
    let source = lab.0.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("marker.txt"), b"synthetic media").unwrap();

    let published = write_and_publish(&out, |file| {
        lean11_iso::write_iso_to_file(&source, file, &Default::default(), &mut |_, _| {})
    })
    .unwrap();

    assert_eq!(fs::read(&part).unwrap(), SENTINEL);
    assert_eq!(published.len, fs::metadata(&out).unwrap().len());
    assert_eq!(
        published.sha256,
        hex::encode(Sha256::digest(fs::read(&out).unwrap()))
    );
    assert!(published.cleanup_warning.is_none());
    let iso = lean11_iso::UdfReader::open(&out).unwrap();
    let entry = iso.find("marker.txt").unwrap().unwrap();
    assert_eq!(iso.read_file(&entry).unwrap(), b"synthetic media");
    assert_eq!(lab.entries().len(), 3);
}

#[test]
fn existing_destination_survives_preflight_and_publication() {
    let lab = Lab::new();
    let out = lab.0.join("output.iso");
    fs::write(&out, SENTINEL).unwrap();
    assert!(require_absent(&out, "choose another name").is_err());
    assert!(write_and_publish(&out, |mut file| Ok(file.write_all(&image(1))?)).is_err());
    assert_eq!(fs::read(&out).unwrap(), SENTINEL);
}

#[test]
fn rejects_directory_style_output_paths() {
    let lab = Lab::new();
    for suffix in ["", "."] {
        let mut out = lab.0.join("output.iso").into_os_string();
        out.push(std::path::MAIN_SEPARATOR_STR);
        out.push(suffix);
        assert!(write_and_publish(Path::new(&out), |_| panic!("unexpected write")).is_err());
    }
    assert!(lab.entries().is_empty());
}

#[test]
fn destination_created_after_preflight_is_preserved() {
    let lab = Lab::new();
    let out = lab.0.join("output.iso");
    require_absent(&out, "choose another name").unwrap();
    let error = write_and_publish(&out, |mut file| {
        file.write_all(&image(2))?;
        fs::write(&out, SENTINEL)?;
        Ok(())
    })
    .err()
    .unwrap();
    assert_eq!(fs::read(&out).unwrap(), SENTINEL);
    let dir = lab.entries().into_iter().find(|p| p.is_dir()).unwrap();
    let retained = dir.join("image.iso");
    assert!(error.to_string().contains(&retained.display().to_string()));
    assert_eq!(fs::read(retained).unwrap(), image(2));
}

#[test]
fn concurrent_publishers_never_overwrite_each_other() {
    let lab = Lab::new();
    let out = lab.0.join("output.iso");
    let barrier = Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let run = |marker| {
            require_absent(&out, "choose another name").unwrap();
            write_and_publish(&out, |mut file| {
                let written = file.write_all(&image(marker));
                barrier.wait();
                Ok(written?)
            })
        };
        let first = scope.spawn(move || run(1));
        let second = scope.spawn(move || run(2));
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_ne!(results[0].is_ok(), results[1].is_ok());
    let winner = if results[0].is_ok() { 1 } else { 2 };
    assert_eq!(fs::read(&out).unwrap(), image(winner));
    let dir = lab.entries().into_iter().find(|p| p.is_dir()).unwrap();
    assert_eq!(fs::read(dir.join("image.iso")).unwrap(), image(3 - winner));
    assert_eq!(lab.entries().len(), 2);
}

#[test]
fn staging_directory_and_file_are_created_exclusively() {
    let lab = Lab::new();
    let collision = Uuid::from_u128(1);
    let first = create_staging_dir(&lab.0, || collision).unwrap();
    let mut ids = [collision, Uuid::from_u128(2)].into_iter();
    let second = create_staging_dir(&lab.0, || ids.next().unwrap()).unwrap();
    assert_ne!(first, second);

    let occupied = first.join("image.iso");
    open_staging_file(&occupied)
        .unwrap()
        .write_all(SENTINEL)
        .unwrap();
    assert!(open_staging_file(&occupied).is_err());
    assert_eq!(fs::read(occupied).unwrap(), SENTINEL);
    assert!(
        second
            .join("image.iso")
            .try_exists()
            .is_ok_and(|exists| !exists)
    );
}

#[test]
fn write_and_validation_failures_clean_up_without_publishing() {
    let lab = Lab::new();
    let out = lab.0.join("output.iso");
    let error = write_and_publish(&out, |mut file| {
        file.write_all(b"partial data")?;
        bail!("simulated writer failure");
    })
    .err()
    .unwrap();
    assert!(format!("{error:#}").contains("simulated writer failure"));
    assert!(lab.entries().is_empty());

    let error = write_and_publish(&out, |file| Ok(file.set_len(17 * 2048)?))
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("no recognized ISO/UDF volume descriptor")
    );
    assert!(lab.entries().is_empty());
}

#[test]
fn cleanup_failure_preserves_unexpected_files_and_reports_success() {
    let lab = Lab::new();
    let out = lab.0.join("output.iso");
    let mut neighbor = PathBuf::new();
    let result = write_and_publish(&out, |mut file| {
        let dir = lab.entries().into_iter().next().unwrap();
        neighbor = dir.join("unexpected.txt");
        fs::write(&neighbor, SENTINEL)?;
        Ok(file.write_all(&image(1))?)
    })
    .unwrap();
    assert!(result.cleanup_warning.unwrap().contains("was published"));
    assert_eq!(fs::read(&out).unwrap(), image(1));
    assert_eq!(fs::read(neighbor).unwrap(), SENTINEL);
}

#[test]
fn publication_io_failure_keeps_staged_data() {
    let lab = Lab::new();
    let staged = lab.0.join("staged.iso");
    fs::write(&staged, image(1)).unwrap();
    let out = lab.0.join("missing-parent").join("output.iso");
    let error = publish(&staged, &out).unwrap_err().to_string();
    assert!(error.contains("cannot publish") && error.contains(&staged.display().to_string()));
    assert!(!out.exists());
    assert_eq!(fs::read(staged).unwrap(), image(1));
}

#[cfg(unix)]
#[test]
fn existing_symlinks_and_their_targets_are_preserved() {
    use std::os::unix::fs::symlink;

    let lab = Lab::new();
    let out = lab.0.join("output.iso");
    for target_exists in [true, false] {
        let target = lab.0.join("target");
        if target_exists {
            fs::write(&target, SENTINEL).unwrap();
        }
        symlink(&target, &out).unwrap();
        assert!(require_absent(&out, "choose another name").is_err());
        assert!(open_staging_file(&out).is_err());
        assert!(write_and_publish(&out, |mut file| Ok(file.write_all(&image(1))?)).is_err());
        assert_eq!(fs::read_link(&out).unwrap(), target);
        if target_exists {
            assert_eq!(fs::read(&target).unwrap(), SENTINEL);
            fs::remove_file(&target).unwrap();
        } else {
            assert!(!target.exists());
        }
        fs::remove_file(&out).unwrap();
    }
}
