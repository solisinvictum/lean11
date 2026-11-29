//! Stages verified ISOs beside the destination and publishes them without replacing files.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(super) struct PublishedIso {
    pub len: u64,
    pub sha256: String,
    pub cleanup_warning: Option<String>,
}

pub(super) fn require_absent(out: &Path, advice: &str) -> Result<()> {
    match fs::symlink_metadata(out) {
        Ok(_) => bail!("{} already exists; {advice}", out.display()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("cannot inspect {}", out.display())),
    }
}

pub(super) fn write_and_publish(
    out: &Path,
    write: impl FnOnce(&File) -> Result<()>,
) -> Result<PublishedIso> {
    write_and_publish_with(out, write, |staged, out| fs::hard_link(staged, out))
}

fn write_and_publish_with(
    out: &Path,
    write: impl FnOnce(&File) -> Result<()>,
    link: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> Result<PublishedIso> {
    // Inspect the original spelling before normalization can discard a directory-style suffix.
    out.file_name()
        .filter(|name| {
            let name = name.as_encoded_bytes();
            !matches!(name, b"." | b"..") && out.as_os_str().as_encoded_bytes().ends_with(name)
        })
        .with_context(|| format!("invalid ISO output path: {}", out.display()))?;
    let out = std::path::absolute(out)?;
    let parent = out
        .parent()
        .with_context(|| format!("invalid ISO output path: {}", out.display()))?;
    let parent = fs::canonicalize(parent)
        .with_context(|| format!("cannot resolve ISO output directory {}", parent.display()))?;
    // Use the absolute destination as returned by the platform. Rejoining its original basename
    // onto a canonical Windows parent would apply verbatim rules to a non-verbatim filename.
    let dir = create_staging_dir(&parent, Uuid::new_v4)?;
    let staged = dir.join("image.iso");
    let mut file = match open_staging_file(&staged) {
        Ok(file) => file,
        Err(error) => return Err(with_cleanup(error, remove_staging_dir(&dir))),
    };

    let verified = (|| {
        write(&file).with_context(|| format!("cannot write staged ISO {}", staged.display()))?;
        let len = file.metadata()?.len();
        validate_iso(&mut file, len)?;
        file.rewind()?;
        Ok((len, sha256_reader(&mut file)?))
    })();
    drop(file);
    let (len, sha256) = match verified {
        Ok(verified) => verified,
        Err(error) => return Err(with_cleanup(error, remove_staging(&dir, &staged))),
    };

    // The completed staging file is retained on any publication error.
    publish(&staged, &out, link)?;
    let cleanup_warning = remove_staging(&dir, &staged).err().map(|error| {
        format!(
            "The ISO was published at {}, but cleanup failed: {error:#}",
            out.display()
        )
    });

    Ok(PublishedIso {
        len,
        sha256,
        cleanup_warning,
    })
}

fn create_staging_dir(parent: &Path, mut next_id: impl FnMut() -> Uuid) -> Result<PathBuf> {
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    loop {
        let dir = parent.join(format!(".lean11-iso-{}", next_id().simple()));
        #[cfg(unix)]
        let created = builder.create(&dir);
        #[cfg(not(unix))]
        let created = fs::create_dir(&dir);
        match created {
            Ok(()) => return Ok(dir),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("cannot create {}", dir.display()));
            }
        }
    }
}

fn open_staging_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot create staged ISO {}", path.display()))
}

fn publish(
    staged: &Path,
    out: &Path,
    link: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> Result<()> {
    // A hard link creates the destination only if its name is vacant, including on Windows.
    match link(staged, out) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            bail!(
                "{} appeared during the build. The finished ISO is kept at {}",
                out.display(),
                staged.display()
            );
        }
        Err(error) => Err(error).with_context(|| {
            format!(
                "cannot publish {} without overwriting (the output filesystem must support hard links). The finished ISO is kept at {}",
                out.display(),
                staged.display()
            )
        }),
    }
}

fn remove_staging(dir: &Path, staged: &Path) -> Result<()> {
    fs::remove_file(staged).with_context(|| format!("cannot remove {}", staged.display()))?;
    remove_staging_dir(dir)
}

fn remove_staging_dir(dir: &Path) -> Result<()> {
    // Do not remove unexpected entries, even inside a directory created by this build.
    fs::remove_dir(dir).with_context(|| format!("cannot remove {}", dir.display()))
}

fn with_cleanup(error: anyhow::Error, cleanup: Result<()>) -> anyhow::Error {
    match cleanup {
        Ok(()) => error,
        Err(cleanup_error) => anyhow!("{error:#}. Staging cleanup also failed: {cleanup_error:#}"),
    }
}

/// ISO structure check: ISO-sized and a CD001/BEA01/NSR02/NSR03 descriptor from sector 16.
fn validate_iso(file: &mut File, len: u64) -> Result<()> {
    if len < 34816 || !len.is_multiple_of(2048) {
        bail!("The file is not a valid ISO-sized image.");
    }
    file.seek(SeekFrom::Start(2048 * 16))?;
    let mut buf = vec![0u8; 2048 * 16];
    let n = file.read(&mut buf)?;
    let ok = (0..n / 2048).any(|i| {
        matches!(
            &buf[i * 2048 + 1..i * 2048 + 6],
            b"CD001" | b"BEA01" | b"NSR02" | b"NSR03"
        )
    });
    if !ok {
        bail!("The file has no recognized ISO/UDF volume descriptor.");
    }
    Ok(())
}

pub(super) fn sha256_reader(reader: &mut impl Read) -> Result<String> {
    let mut hash = Sha256::new();
    std::io::copy(reader, &mut hash)?;
    Ok(hex::encode(hash.finalize()))
}

#[cfg(test)]
mod tests;
