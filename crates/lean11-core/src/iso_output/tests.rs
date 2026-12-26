use super::*;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::sync::mpsc::{self, Receiver, Sender};

const SENTINEL: &[u8] = b"unrelated file";

struct Lab(PathBuf);

impl Lab {
    fn new() -> Self {
        let mut lab = Self::new_raw();
        lab.0 = fs::canonicalize(&lab.0).unwrap();
        lab
    }

    fn new_raw() -> Self {
        let root = std::env::temp_dir().join(format!("lean11-iso-test-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        Self(root)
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

#[cfg(windows)]
#[test]
fn publishes_to_the_normal_windows_spelling() {
    let lab = Lab::new_raw();
    let out = lab.0.join("output.iso.");
    write_and_publish(&out, |mut file| Ok(file.write_all(&image(1))?)).unwrap();
    assert_eq!(fs::read(lab.0.join("output.iso")).unwrap(), image(1));
    assert!(require_absent(&out, "choose another name").is_err());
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
    let results = std::thread::scope(|scope| {
        let (first_ready, wait_for_first) = mpsc::channel();
        let (second_ready, wait_for_second) = mpsc::channel();
        let run = |marker, ready: Sender<()>, wait_for_peer: Receiver<()>| {
            require_absent(&out, "choose another name").unwrap();
            write_and_publish(&out, |mut file| {
                file.write_all(&image(marker))?;
                // A failure before either publisher gets here disconnects its peer.
                ready.send(())?;
                wait_for_peer.recv()?;
                Ok(())
            })
        };
        let first = scope.spawn(move || run(1, first_ready, wait_for_second));
        let second = scope.spawn(move || run(2, second_ready, wait_for_first));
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&first).unwrap().permissions().mode() & 0o077,
            0
        );
    }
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
fn unsupported_hard_links_fall_back_to_a_no_replace_rename() {
    for late_destination in [false, true] {
        let lab = Lab::new();
        let out = lab.0.join("output.iso");
        let result = write_and_publish_with(
            &out,
            |mut file| Ok(file.write_all(&image(1))?),
            |_, out| {
                if late_destination {
                    fs::write(out, SENTINEL)?;
                }
                Err(ErrorKind::Unsupported.into())
            },
            rename_noreplace,
        );
        if late_destination {
            let message = result.err().unwrap().to_string();
            assert!(message.contains("appeared during the build"), "{message}");
            assert_eq!(fs::read(&out).unwrap(), SENTINEL);
            let retained = lab.entries().into_iter().find(|p| p.is_dir()).unwrap();
            assert_eq!(fs::read(retained.join("image.iso")).unwrap(), image(1));
        } else {
            let published = result.unwrap();
            assert!(published.cleanup_warning.is_none());
            assert_eq!(fs::read(&out).unwrap(), image(1));
            // The staging directory is gone, only the ISO is left.
            assert_eq!(lab.entries(), vec![out.clone()]);
        }
    }
}

#[cfg(unix)]
#[test]
fn fallback_preserves_a_late_destination_symlink() {
    let lab = Lab::new();
    let out = lab.0.join("output.iso");
    let target = lab.0.join("target");
    fs::write(&target, SENTINEL).unwrap();
    let error = write_and_publish_with(
        &out,
        |mut file| Ok(file.write_all(&image(1))?),
        |_, out| {
            std::os::unix::fs::symlink(&target, out)?;
            Err(ErrorKind::Unsupported.into())
        },
        rename_noreplace,
    )
    .err()
    .unwrap();
    assert!(error.to_string().contains("appeared during the build"));
    assert_eq!(fs::read_link(&out).unwrap(), target);
    assert_eq!(fs::read(&target).unwrap(), SENTINEL);
    let retained = lab.entries().into_iter().find(|p| p.is_dir()).unwrap();
    assert_eq!(fs::read(retained.join("image.iso")).unwrap(), image(1));
}

#[test]
fn rename_noreplace_never_replaces() {
    let lab = Lab::new();
    let (from, to) = (lab.0.join("from"), lab.0.join("to"));
    fs::write(&from, b"new").unwrap();
    fs::write(&to, SENTINEL).unwrap();
    match rename_noreplace(&from, &to) {
        Err(error) if error.kind() == ErrorKind::Unsupported => return,
        Err(error) => assert_eq!(error.kind(), ErrorKind::AlreadyExists),
        Ok(()) => panic!("rename replaced an existing file"),
    }
    assert_eq!(fs::read(&to).unwrap(), SENTINEL);
    fs::remove_file(&to).unwrap();
    rename_noreplace(&from, &to).unwrap();
    assert_eq!(fs::read(&to).unwrap(), b"new");
    assert!(!from.exists());
}

#[test]
fn without_hard_links_and_no_replace_rename_the_iso_is_kept() {
    for late_destination in [false, true] {
        let lab = Lab::new();
        let out = lab.0.join("output.iso");
        require_absent(&out, "choose another name").unwrap();
        let error = write_and_publish_with(
            &out,
            |mut file| Ok(file.write_all(&image(1))?),
            |_, out| {
                if late_destination {
                    fs::write(out, SENTINEL)?;
                }
                Err(ErrorKind::Unsupported.into())
            },
            |_, _| Err(ErrorKind::Unsupported.into()),
        )
        .err()
        .unwrap();
        let retained = lab
            .entries()
            .into_iter()
            .find(|p| p.is_dir())
            .unwrap()
            .join("image.iso");
        let message = error.to_string();
        assert!(
            message.contains("cannot publish") && message.contains(&retained.display().to_string())
        );
        assert_eq!(fs::read(retained).unwrap(), image(1));
        if late_destination {
            assert_eq!(fs::read(&out).unwrap(), SENTINEL);
        } else {
            assert!(!out.exists());
        }
    }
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

#[test]
fn sha256_reader_matches_sha2() {
    assert_eq!(sha256_reader(&mut &b"abc"[..]).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let big: Vec<u8> = (0..(9u32 << 20)).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
    assert_eq!(sha256_reader(&mut &big[..]).unwrap(), hex::encode(Sha256::digest(&big)));
    // an interrupted read is retried, not reported
    struct Flaky<'a>(&'a [u8], bool);
    impl std::io::Read for Flaky<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.1 = !self.1;
            if self.1 {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            self.0.read(buf)
        }
    }
    assert_eq!(sha256_reader(&mut Flaky(&big, false)).unwrap(), hex::encode(Sha256::digest(&big)));
}
