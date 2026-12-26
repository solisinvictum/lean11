// Extends the Phase 2A file-level regression to multi-image Setup and WinRE archives.
use std::fs::{self, File, FileTimes};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use lean11_wim::native::{Wim, pe, read_blob, wim_name};
use lean11_wim::workspace::{Workspace, codec_of};
use lean11_wim::{Compression, filesd, write};
use sha1::{Digest, Sha1};
use wim_format::image_build::{ImageBuilder, NewImage};
use wim_format::metadata::{Metadata, StreamType};
use wim_format::metadata_write::{OwnedDentry, OwnedMetadata, OwnedStream};
use wim_format::repack::WriteOptions;

const EDITED_PATH: &str = "MiXeD/EditMe.txt";
const LINKED_PATH: &str = "MiXeD/KeepMe.txt";
const ALIAS_PATH: &str = "Alias.txt";
const REPARSE_PATH: &str = "MiXeD/Shortcut";
const OLD_CONTENT: &[u8] = &[b'a'; 8192];
const NEW_CONTENT: &[u8] = &[b'b'; 8193];
const ADS_CONTENT: &[u8] = b"synthetic named stream";
const FILETIME_EPOCH: u64 = 116_444_736_000_000_000;
const EDITED_MTIME: u64 = 1_650_000_000;
const ATTR_DIRECTORY: u32 = 0x10;
const ATTR_HIDDEN: u32 = 0x02;
const ATTR_ARCHIVE: u32 = 0x20;
const ATTR_REPARSE_POINT: u32 = 0x400;
const SYMLINK_TAG: u32 = 0xa000_000c;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        let path = std::env::temp_dir().join(format!("lean11-wim-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn dentry(name: &str, attributes: u32, security_id: u32) -> OwnedDentry {
    let mut entry = OwnedDentry::new(utf16(name), attributes);
    entry.security_id = security_id;
    entry.creation_time = FILETIME_EPOCH + 15_000_000_000_000_000;
    entry.last_access_time = entry.creation_time + 10_000_000;
    entry.last_write_time = entry.creation_time + 20_000_000;
    entry
}

fn relative_symlink_data(target: &str) -> Vec<u8> {
    // WIM stores the symlink buffer body separately from the reparse tag.
    let name = utf16(target);
    let len = u16::try_from(name.len()).unwrap();
    let mut data = Vec::new();
    for field in [0u16, len, len + 2, len] {
        data.extend(field.to_le_bytes());
    }
    data.extend(1u32.to_le_bytes()); // SYMLINK_FLAG_RELATIVE
    data.extend(&name);
    data.extend([0, 0]);
    data.extend(&name);
    data.extend([0, 0]);
    data
}

// Image-scoped identity is independent of the file tree and of mutable archive statistics.
fn identity(edition: &str, display: &str) -> Vec<(String, String)> {
    [
        ("FLAGS", edition),
        ("DISPLAYNAME", display),
        ("DISPLAYDESCRIPTION", display),
        ("WINDOWS/ARCH", "9"),
        ("WINDOWS/EDITIONID", edition),
        ("WINDOWS/INSTALLATIONTYPE", "WindowsPE"),
        ("WINDOWS/PRODUCTTYPE", "WinNT"),
        ("WINDOWS/VERSION/MAJOR", "10"),
        ("WINDOWS/VERSION/MINOR", "0"),
        ("WINDOWS/VERSION/BUILD", "26100"),
        ("WINDOWS/VERSION/SPBUILD", "100"),
        ("WINDOWS/LANGUAGES/LANGUAGE", "en-US"),
        ("WINDOWS/LANGUAGES/DEFAULT", "en-US"),
        ("CREATIONTIME/HIGHPART", "0x01D90000"),
        ("CREATIONTIME/LOWPART", "0x00000000"),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value.into()))
    .collect()
}

fn assert_identity(
    source: &Wim,
    from: u32,
    output: &Wim,
    to: u32,
    revision: &str,
) -> anyhow::Result<()> {
    let original = source.xml()?;
    let actual = output.xml()?;
    for key in ["NAME", "DESCRIPTION"]
        .into_iter()
        .chain(identity("", "").iter().map(|(key, _)| key.as_str()))
    {
        let expected = if key == "WINDOWS/VERSION/SPBUILD" {
            Some(revision)
        } else {
            original.get_property(from as i32, key)
        };
        assert!(expected.is_some(), "fixture is missing {key}");
        assert_eq!(
            actual.get_property(to as i32, key),
            expected,
            "image {to}: {key}"
        );
    }
    Ok(())
}

fn write_fixture(path: &Path) -> anyhow::Result<()> {
    let mut builder = ImageBuilder::new([0xA1; 16]);
    let mut root = dentry("", ATTR_DIRECTORY, 0);
    root.children = vec![1, 2];
    let mut folder = dentry("MiXeD", ATTR_DIRECTORY | ATTR_HIDDEN, 0);
    folder.children = vec![3, 4, 5];
    let mut kept = dentry("KeepMe.txt", ATTR_ARCHIVE | ATTR_HIDDEN, 1);
    kept.inode_union = 19;
    // Use wimlib's multi-stream layout: both hashes are in extra slots.
    kept.extra_streams = vec![
        OwnedStream {
            hash: builder.add_blob(OLD_CONTENT).map_err(pe)?,
            ..OwnedStream::default()
        },
        OwnedStream {
            name: utf16("Zone.Identifier"),
            hash: builder.add_blob(ADS_CONTENT).map_err(pe)?,
            ..OwnedStream::default()
        },
    ];
    let mut alias = kept.clone();
    alias.name = utf16(ALIAS_PATH);
    let mut edited = dentry("EditMe.txt", ATTR_ARCHIVE | ATTR_HIDDEN, 1);
    edited.main_hash = builder.add_blob(OLD_CONTENT).map_err(pe)?;
    let mut reparse = dentry("Shortcut", ATTR_REPARSE_POINT, 1);
    reparse.inode_union = u64::from(SYMLINK_TAG);
    reparse.main_hash = builder
        .add_blob(&relative_symlink_data("KeepMe.txt"))
        .map_err(pe)?;
    let metadata = OwnedMetadata {
        security_descriptors: vec![
            filesd::from_sddl(
                "O:SYG:BAD:P(A;OICI;FA;;;SY)S:(AU;OICISAFA;FR;;;WD)",
                true,
                None,
            )?,
            filesd::from_sddl("O:BAG:SYD:P(A;;FA;;;BA)S:(AU;SAFA;FR;;;WD)", false, None)?,
        ],
        nodes: vec![root, alias, folder, edited, kept, reparse],
    };
    let mut pe_root = dentry("", ATTR_DIRECTORY, 0);
    pe_root.children = vec![1];
    let mut pe_file = dentry("Keep.txt", ATTR_ARCHIVE, 1);
    pe_file.main_hash = builder.add_blob(b"unchanged WinPE content").map_err(pe)?;
    builder
        .add_image(NewImage {
            metadata: OwnedMetadata {
                nodes: vec![pe_root, pe_file],
                security_descriptors: metadata.security_descriptors.clone(),
            },
            name: Some("Windows PE".into()),
            description: Some("Synthetic retained PE image".into()),
            properties: identity("WinPE", "Windows PE"),
        })
        .map_err(pe)?;
    builder
        .add_image(NewImage {
            metadata,
            name: Some("Windows Setup".into()),
            description: Some("Synthetic Setup image".into()),
            properties: identity("WinPE-Setup", "Windows Setup"),
        })
        .map_err(pe)?;
    builder.set_boot_index(2).map_err(pe)?;
    let options = WriteOptions {
        compression: wim_format::Compression::None,
        chunk_size: 0,
        integrity: true,
    };
    fs::write(path, builder.write(options).map_err(pe)?)?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct EntryMetadata {
    attributes: u32,
    security: Vec<u8>,
    times: [u64; 3],
    reparse: Option<(u32, u16, u16)>,
}

fn entry_metadata(meta: &Metadata<'_>, node: usize) -> EntryMetadata {
    let entry = meta.inode_entry(node).unwrap();
    EntryMetadata {
        attributes: entry.attributes,
        security: meta.security_descriptor(node).unwrap().to_vec(),
        times: [
            entry.creation_time,
            entry.last_access_time,
            entry.last_write_time,
        ],
        reparse: entry.reparse_fields(),
    }
}

fn paths(meta: &Metadata<'_>) -> anyhow::Result<Vec<String>> {
    let mut paths = vec![String::new()];
    for node in &meta.nodes[1..] {
        let parent = &paths[node.parent.unwrap()];
        paths.push(format!("{parent}/{}", wim_name(node.entry.name)?));
    }
    Ok(paths)
}

fn assert_stream(
    wim: &Wim,
    meta: &Metadata<'_>,
    node: usize,
    kind: StreamType,
    name: &str,
    bytes: &[u8],
) -> anyhow::Result<()> {
    let entry = meta.inode_entry(node).unwrap();
    let name = utf16(name);
    let stream = entry
        .streams
        .iter()
        .find(|stream| stream.kind == kind && stream.name == name)
        .expect("missing stream");
    assert_eq!(
        read_blob(&wim.view()?, &stream.hash, bytes.len() as u64)?,
        bytes
    );
    Ok(())
}

#[test]
fn commit_and_export_preserve_rp_fix_default() -> anyhow::Result<()> {
    const RP_FIX: u32 = 0x80;
    for expected in [0, RP_FIX] {
        let scratch = Scratch::new()?;
        let dir = &scratch.0;
        let source = dir.join("source.wim");
        let selected = dir.join("selected.wim");
        let all = dir.join("all.wim");
        let solid = dir.join("all.esd");
        write_fixture(&source)?;
        // The archive default is independent of the individual reparse records.
        let mut bytes = fs::read(&source)?;
        let mut header = wim_format::Header::parse_seekable(&bytes).map_err(pe)?;
        header.flags = (header.flags & !RP_FIX) | expected;
        bytes[..wim_format::HEADER_SIZE].copy_from_slice(&header.encode());
        fs::write(&source, bytes)?;

        // Exercise both export paths directly so a commit cannot mask an export bug.
        write::export(&source, 2, &selected, Compression::Fast, &mut |_| {})?;
        write::export_images(&source, &[], &all, Compression::Lzx, &mut |_| {})?;
        write::export_images(&source, &[], &solid, Compression::Recovery, &mut |_| {})?;
        let workspace = Workspace::rw(&source, 2, &dir.join("workspace"), &mut |_| {})?;
        fs::write(workspace.path(EDITED_PATH), NEW_CONTENT)?;
        workspace.commit(&mut |_| {})?;

        for path in [&source, &selected, &all, &solid] {
            assert_eq!(
                Wim::open(path)?.header().flags & RP_FIX,
                expected,
                "{path:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn setup_commit_and_export_preserve_windows_metadata() -> anyhow::Result<()> {
    let scratch = Scratch::new()?;
    exercise_setup(&scratch.0)
}

fn exercise_setup(dir: &Path) -> anyhow::Result<()> {
    let source = dir.join("boot-source.wim");
    let edited = dir.join("boot-edited.wim");
    let exported = dir.join("boot-exported.wim");
    let setup_only = dir.join("setup-only.wim");
    write_fixture(&source)?;
    fs::copy(&source, &edited)?;

    let workspace = Workspace::rw(&edited, 2, &dir.join("setup-workspace"), &mut |_| {})?;
    let edited_path = workspace.path(EDITED_PATH);
    assert!(
        fs::read(&edited_path)? == OLD_CONTENT,
        "unexpected source content at {EDITED_PATH}"
    );
    fs::write(&edited_path, NEW_CONTENT)?;
    File::options()
        .write(true)
        .open(&edited_path)?
        .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(EDITED_MTIME)))?;
    workspace.commit(&mut |_| {})?;
    write::export_images(&edited, &[], &exported, Compression::Lzx, &mut |_| {})?;
    write::export(&edited, 2, &setup_only, Compression::Lzx, &mut |_| {})?;

    let original_wim = Wim::open(&source)?;
    let pe_raw = original_wim.metadata(1)?;
    let pe_meta = Metadata::parse(&pe_raw).map_err(pe)?;
    assert_eq!(original_wim.header().boot_index, 2);
    for path in [&edited, &exported] {
        let wim = Wim::open(path)?;
        assert_eq!(wim.image_count(), 2);
        assert_eq!(wim.header().boot_index, 2);
        assert_eq!(wim.metadata(1)?, pe_raw, "untouched PE metadata");
        assert_identity(&original_wim, 1, &wim, 1, "100")?;
        assert_identity(&original_wim, 2, &wim, 2, "100")?;
        assert_stream(
            &wim,
            &pe_meta,
            1,
            StreamType::Data,
            "",
            b"unchanged WinPE content",
        )?;
    }
    let single = Wim::open(&setup_only)?;
    assert_eq!(single.image_count(), 1);
    assert_eq!(single.header().boot_index, 1);
    assert_identity(&original_wim, 2, &single, 1, "100")?;

    let source_raw = original_wim.metadata(2)?;
    let original = Metadata::parse(&source_raw).map_err(pe)?;
    let original_paths = paths(&original)?;
    assert_eq!(
        original_paths,
        [
            "",
            "/Alias.txt",
            "/MiXeD",
            "/MiXeD/EditMe.txt",
            "/MiXeD/KeepMe.txt",
            "/MiXeD/Shortcut"
        ]
    );
    let index = |path: &str| {
        original_paths
            .iter()
            .position(|p| p.strip_prefix('/') == Some(path))
            .unwrap()
    };
    let changed = index(EDITED_PATH);
    let linked = index(LINKED_PATH);
    let alias = index(ALIAS_PATH);
    let reparse = index(REPARSE_PATH);
    assert_eq!(original.nodes[linked].inode, original.nodes[alias].inode);
    assert_eq!(
        original.inode_entry(reparse).unwrap().reparse_fields(),
        Some((SYMLINK_TAG, 0, 0))
    );

    for (output, index) in [(&edited, 2), (&exported, 2), (&setup_only, 1)] {
        let wim = Wim::open(output)?;
        let raw = wim.metadata(index)?;
        let output_meta = Metadata::parse(&raw).map_err(pe)?;
        assert_eq!(paths(&output_meta)?, original_paths);
        for (node, path) in original_paths.iter().enumerate() {
            let mut expected = entry_metadata(&original, node);
            if node == changed {
                expected.times[2] = FILETIME_EPOCH + EDITED_MTIME * 10_000_000;
            }
            assert_eq!(
                entry_metadata(&output_meta, node),
                expected,
                "{}: {path}",
                output.display()
            );
        }
        assert_eq!(
            output_meta.nodes[linked].inode,
            output_meta.nodes[alias].inode
        );
        assert_ne!(
            output_meta.nodes[linked].inode,
            output_meta.nodes[changed].inode
        );
        assert_stream(
            &wim,
            &output_meta,
            changed,
            StreamType::Data,
            "",
            NEW_CONTENT,
        )?;
        assert_stream(
            &wim,
            &output_meta,
            linked,
            StreamType::Data,
            "",
            OLD_CONTENT,
        )?;
        assert_stream(
            &wim,
            &output_meta,
            alias,
            StreamType::Data,
            "Zone.Identifier",
            ADS_CONTENT,
        )?;
        assert_stream(
            &wim,
            &output_meta,
            reparse,
            StreamType::ReparsePoint,
            "",
            &relative_symlink_data("KeepMe.txt"),
        )?;
    }

    let wim = Wim::open(&exported)?;
    assert_eq!(codec_of(&wim).kind, wim_format::Compression::Lzx);
    let hash = Sha1::digest(NEW_CONTENT).into();
    let blob = wim.lookup().find(&hash).unwrap();
    assert!(
        wim.lookup().resources[blob.resource_index]
            .header
            .size_in_wim
            < blob.size
    );
    Ok(())
}

#[test]
fn recovery_commit_and_export_preserve_identity_and_record_revision() -> anyhow::Result<()> {
    let scratch = Scratch::new()?;
    exercise_recovery(&scratch.0)
}

fn exercise_recovery(dir: &Path) -> anyhow::Result<()> {
    use lean11_hive::{Hive, RegData, create_empty};

    let source = dir.join("winre-source.wim");
    let edited = dir.join("winre-edited.wim");
    let exported = dir.join("winre-exported.wim");
    let hive_path = dir.join("synthetic-software");
    create_empty(&hive_path)?;
    let mut hive = Hive::open(&hive_path, true)?;
    let version = "Microsoft\\Windows NT\\CurrentVersion";
    hive.set(version, "CurrentBuildNumber", &RegData::sz("26100"))?;
    hive.set(version, "UBR", &RegData::dword(1))?;
    hive.commit()?;
    drop(hive);
    let hive_bytes = fs::read(&hive_path)?;

    let mut builder = ImageBuilder::new([0xB2; 16]);
    let mut root = dentry("", ATTR_DIRECTORY, u32::MAX);
    root.children = vec![1, 5];
    let mut windows = dentry("Windows", ATTR_DIRECTORY, u32::MAX);
    windows.children = vec![2];
    let mut system = dentry("System32", ATTR_DIRECTORY, u32::MAX);
    system.children = vec![3];
    let mut config = dentry("config", ATTR_DIRECTORY, u32::MAX);
    config.children = vec![4];
    let mut software = dentry("SOFTWARE", ATTR_ARCHIVE, u32::MAX);
    software.main_hash = builder.add_blob(&hive_bytes).map_err(pe)?;
    let mut marker = dentry("recovery.txt", ATTR_ARCHIVE | ATTR_HIDDEN, u32::MAX);
    marker.main_hash = builder.add_blob(OLD_CONTENT).map_err(pe)?;
    builder
        .add_image(NewImage {
            metadata: OwnedMetadata {
                nodes: vec![root, windows, system, config, software, marker],
                security_descriptors: vec![],
            },
            name: Some("Microsoft Windows Recovery Environment".into()),
            description: Some("Synthetic recovery image".into()),
            properties: identity("WinPE-Recovery", "Windows Recovery"),
        })
        .map_err(pe)?;
    builder.set_boot_index(1).map_err(pe)?;
    fs::write(
        &source,
        builder
            .write(WriteOptions {
                compression: wim_format::Compression::None,
                chunk_size: 0,
                integrity: true,
            })
            .map_err(pe)?,
    )?;
    fs::copy(&source, &edited)?;
    // WinRE servicing commits index 1, optionally overriding the stale WinPE registry UBR,
    // and exports that image to a fresh LZX archive.
    let workspace = Workspace::rw(&edited, 1, &dir.join("recovery-workspace"), &mut |_| {})?;
    let marker_path = workspace.path("recovery.txt");
    fs::write(&marker_path, NEW_CONTENT)?;
    File::options()
        .write(true)
        .open(&marker_path)?
        .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(EDITED_MTIME)))?;
    workspace.commit(&mut |_| {})?;
    let original = Wim::open(&source)?;
    // An ordinary commit must not lower the image's published revision to WinPE's stale UBR.
    {
        let committed = Wim::open(&edited)?;
        assert_identity(&original, 1, &committed, 1, "100")?;
    }
    let mut workspace = Workspace::rw(&edited, 1, &dir.join("recovery-workspace"), &mut |_| {})?;
    workspace.set_service_pack_build(200);
    workspace.commit(&mut |_| {})?;
    write::export(&edited, 1, &exported, Compression::Lzx, &mut |_| {})?;

    let original_raw = original.metadata(1)?;
    let original_meta = Metadata::parse(&original_raw).map_err(pe)?;
    let original_paths = paths(&original_meta)?;
    for path in [&edited, &exported] {
        let wim = Wim::open(path)?;
        assert_eq!(wim.image_count(), 1);
        assert_eq!(wim.header().boot_index, 1);
        assert_identity(&original, 1, &wim, 1, "200")?;
        let raw = wim.metadata(1)?;
        let meta = Metadata::parse(&raw).map_err(pe)?;
        assert_eq!(paths(&meta)?, original_paths);
        for (index, name) in original_paths.iter().enumerate() {
            let before = original_meta.inode_entry(index).unwrap();
            let after = meta.inode_entry(index).unwrap();
            assert_eq!(after.attributes, before.attributes, "{name}");
            assert_eq!(after.creation_time, before.creation_time, "{name}");
            assert_eq!(after.last_access_time, before.last_access_time, "{name}");
            let expected_mtime = if name == "/recovery.txt" {
                FILETIME_EPOCH + EDITED_MTIME * 10_000_000
            } else {
                before.last_write_time
            };
            assert_eq!(after.last_write_time, expected_mtime, "{name}");
        }
        let marker = original_paths
            .iter()
            .position(|p| p == "/recovery.txt")
            .unwrap();
        let software = original_paths
            .iter()
            .position(|p| p == "/Windows/System32/config/SOFTWARE")
            .unwrap();
        assert_stream(&wim, &meta, marker, StreamType::Data, "", NEW_CONTENT)?;
        assert_stream(&wim, &meta, software, StreamType::Data, "", &hive_bytes)?;
    }
    assert_eq!(
        codec_of(&Wim::open(&exported)?).kind,
        wim_format::Compression::Lzx
    );
    Ok(())
}

// Independent reader check, opt-in because wimlib is not required by native lean11.
#[test]
#[ignore = "requires wimlib-imagex on PATH"]
fn wimlib_reads_setup_and_recovery_outputs() -> anyhow::Result<()> {
    use std::process::Command;

    let scratch = Scratch::new()?;
    exercise_setup(&scratch.0)?;
    exercise_recovery(&scratch.0)?;
    for (file, count, boot, index, name, revision, entry) in [
        (
            "boot-edited.wim",
            "2",
            "2",
            "2",
            "Windows Setup",
            "100",
            EDITED_PATH,
        ),
        (
            "boot-exported.wim",
            "2",
            "2",
            "2",
            "Windows Setup",
            "100",
            EDITED_PATH,
        ),
        (
            "setup-only.wim",
            "1",
            "1",
            "1",
            "Windows Setup",
            "100",
            EDITED_PATH,
        ),
        (
            "winre-edited.wim",
            "1",
            "1",
            "1",
            "Microsoft Windows Recovery Environment",
            "200",
            "recovery.txt",
        ),
        (
            "winre-exported.wim",
            "1",
            "1",
            "1",
            "Microsoft Windows Recovery Environment",
            "200",
            "recovery.txt",
        ),
    ] {
        let path = scratch.0.join(file);
        let run = |action: &str, args: &[&str]| -> anyhow::Result<Vec<u8>> {
            let result = Command::new("wimlib-imagex")
                .env("LC_ALL", "C")
                .arg(action)
                .arg(&path)
                .args(args)
                .output()?;
            anyhow::ensure!(
                result.status.success(),
                "{action} {file}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            Ok(result.stdout)
        };
        run("verify", &[])?;
        println!("{file}: wimlib verify passed");
        let info = String::from_utf8(run("info", &[])?)?;
        println!("{file}:\n{info}");
        let field = |key: &str, value: &str| {
            assert!(
                info.lines().any(|line| line
                    .split_once(':')
                    .is_some_and(|(k, v)| k.trim() == key && v.trim() == value)),
                "{file}: expected {key} = {value}"
            );
        };
        field("Image Count", count);
        field("Boot Index", boot);
        field("Name", name);
        field("Service Pack Build", revision);
        assert_eq!(
            run("extract", &[index, entry, "--to-stdout"])?,
            NEW_CONTENT,
            "{file}"
        );
        if count == "2" {
            field("Name", "Windows PE");
            assert_eq!(
                run("extract", &["1", "Keep.txt", "--to-stdout"])?,
                b"unchanged WinPE content"
            );
        }
    }
    Ok(())
}

// Capture an image-rooted link and check the default directory apply, without forcing --rpfix.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires wimlib-imagex on PATH"]
fn wimlib_applies_absolute_links_after_commit_and_export() -> anyhow::Result<()> {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let scratch = Scratch::new()?;
    let dir = scratch.0.canonicalize()?;
    let tree = dir.join("tree");
    fs::create_dir(&tree)?;
    fs::write(tree.join("target"), b"content")?;
    fs::write(tree.join("edit"), OLD_CONTENT)?;
    symlink(tree.join("target"), tree.join("absolute"))?;
    symlink("target", tree.join("relative"))?;
    let run = |args: &[&str]| -> anyhow::Result<()> {
        let result = Command::new("wimlib-imagex")
            .current_dir(&dir)
            .env("LC_ALL", "C")
            .args(args)
            .output()?;
        anyhow::ensure!(
            result.status.success(),
            "wimlib-imagex {args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        Ok(())
    };

    run(&[
        "capture",
        "tree",
        "source.wim",
        "Links",
        "--rpfix",
        "--compress=LZX",
    ])?;
    let source = dir.join("source.wim");
    let edited = dir.join("edited.wim");
    fs::copy(&source, &edited)?;
    let workspace = Workspace::rw(&edited, 1, &dir.join("workspace"), &mut |_| {})?;
    fs::write(workspace.path("edit"), NEW_CONTENT)?;
    workspace.commit(&mut |_| {})?;
    write::export(
        &source,
        1,
        &dir.join("selected.wim"),
        Compression::Fast,
        &mut |_| {},
    )?;
    write::export_images(
        &source,
        &[],
        &dir.join("all.esd"),
        Compression::Recovery,
        &mut |_| {},
    )?;

    for file in ["source.wim", "edited.wim", "selected.wim", "all.esd"] {
        let dest = format!("{file}-applied");
        run(&["verify", file])?;
        run(&["apply", file, "1", &dest])?;
        let applied = dir.join(dest);
        assert_eq!(
            fs::read_link(applied.join("absolute"))?,
            applied.join("target"),
            "{file}"
        );
        assert_eq!(
            fs::read_link(applied.join("relative"))?,
            Path::new("target"),
            "{file}"
        );
        println!("{file}: verified and applied with both symlink targets preserved");
    }
    Ok(())
}

/// The uncompressed working image (HL-313): export, edit and commit stay uncompressed, and the final
/// LZMS export of it carries the edit.
#[test]
fn stored_working_image_round_trip() -> anyhow::Result<()> {
    let scratch = Scratch::new()?;
    let dir = &scratch.0;
    let source = dir.join("source.wim");
    let stored = dir.join("stored.wim");
    let solid = dir.join("final.esd");
    write_fixture(&source)?;
    write::export(&source, 2, &stored, Compression::Stored, &mut |_| {})?;
    assert_eq!(codec_of(&Wim::open(&stored)?).kind, wim_format::Compression::None);
    let workspace = Workspace::rw(&stored, 1, &dir.join("workspace"), &mut |_| {})?;
    assert_eq!(fs::read(workspace.path(EDITED_PATH))?, OLD_CONTENT);
    fs::write(workspace.path(EDITED_PATH), NEW_CONTENT)?;
    let before = fs::read(&stored)?;
    workspace.commit(&mut |_| {})?;
    // appended in place: the old data resources are still where they were
    let after = fs::read(&stored)?;
    assert!(after.len() > before.len());
    let header = wim_format::HEADER_SIZE;
    fs::write(dir.join("before.wim"), &before)?;
    let old = Wim::open(&dir.join("before.wim"))?;
    for r in old.lookup().resources.iter().filter(|r| r.header.flags & 2 == 0) {
        let (at, n) = (r.header.offset_in_wim as usize, r.header.size_in_wim as usize);
        assert!(at >= header);
        assert_eq!(after[at..at + n], before[at..at + n]);
    }
    let wim = Wim::open(&stored)?;
    assert_eq!(codec_of(&wim).kind, wim_format::Compression::None);
    assert!(wim.lookup().resources.iter().all(|r| r.header.size_in_wim == r.header.uncompressed_size));
    // a second commit on the appended archive (no change, then the old content back)
    let workspace = Workspace::rw(&stored, 1, &dir.join("workspace"), &mut |_| {})?;
    assert_eq!(fs::read(workspace.path(EDITED_PATH))?, NEW_CONTENT);
    workspace.commit(&mut |_| {})?;
    let workspace = Workspace::rw(&stored, 1, &dir.join("workspace"), &mut |_| {})?;
    fs::write(workspace.path(EDITED_PATH), OLD_CONTENT)?;
    workspace.commit(&mut |_| {})?;
    let workspace = Workspace::rw(&stored, 1, &dir.join("workspace"), &mut |_| {})?;
    assert_eq!(fs::read(workspace.path(EDITED_PATH))?, OLD_CONTENT);
    fs::write(workspace.path(EDITED_PATH), NEW_CONTENT)?;
    workspace.commit(&mut |_| {})?;
    write::export(&stored, 1, &solid, Compression::Recovery, &mut |_| {})?;
    let check = Workspace::ro(&solid, 1, &dir.join("check"), &mut |_| {})?;
    assert_eq!(fs::read(check.path(EDITED_PATH))?, NEW_CONTENT);
    check.discard(&mut |_| {})?;
    // the final output is the same as from a rewritten (never appended) working image
    let fresh = dir.join("fresh.wim");
    let fresh_esd = dir.join("fresh.esd");
    write::export(&stored, 1, &fresh, Compression::Stored, &mut |_| {})?;
    write::export(&fresh, 1, &fresh_esd, Compression::Recovery, &mut |_| {})?;
    // a lower level gives the same content
    let fast_esd = dir.join("fast.esd");
    write::export_images_level(&fresh, &[1], &fast_esd, Compression::Recovery, Some(10), &mut |_| {})?;
    let check = Workspace::ro(&fast_esd, 1, &dir.join("check-fast"), &mut |_| {})?;
    assert_eq!(fs::read(check.path(EDITED_PATH))?, NEW_CONTENT);
    check.discard(&mut |_| {})?;
    assert!(fs::metadata(&fresh)?.len() < fs::metadata(&stored)?.len());
    let (a, b) = (Wim::open(&solid)?, Wim::open(&fresh_esd)?);
    assert_eq!(a.metadata(1)?, b.metadata(1)?);
    assert_eq!(a.metadata(1)?, Wim::open(&fast_esd)?.metadata(1)?);
    // a level outside 1-100 is refused, not passed to the compressor
    assert!(write::export_images_level(&fresh, &[1], &dir.join("bad.esd"), Compression::Recovery, Some(0), &mut |_| {}).is_err());
    Ok(())
}

/// Paths with attributes, security, reparse data, stream hashes, hard link group and (files only) times.
#[allow(clippy::type_complexity)]
fn image_summary(wim: &Path) -> anyhow::Result<Vec<(String, u32, Vec<u8>, Option<(u32, u16, u16)>, Vec<[u8; 20]>, String, Option<[u64; 3]>)>> {
    let w = Wim::open(wim)?;
    let raw = w.metadata(1)?;
    let meta = Metadata::parse(&raw).map_err(pe)?;
    let names = paths(&meta)?;
    let mut first_of_inode = std::collections::HashMap::new();
    let mut out = Vec::new();
    for (i, name) in names.iter().enumerate().skip(1) {
        let e = meta.inode_entry(i).unwrap();
        let em = entry_metadata(&meta, i);
        let group = first_of_inode.entry(meta.nodes[i].inode).or_insert_with(|| name.clone()).clone();
        let dir = e.attributes & ATTR_DIRECTORY != 0;
        out.push((name.clone(), em.attributes, em.security, em.reparse, e.streams.iter().map(|s| s.hash).collect(), group, (!dir).then_some(em.times)));
    }
    out.sort();
    Ok(out)
}

#[test]
fn kept_workspace_commits_like_a_fresh_extraction() -> anyhow::Result<()> {
    let scratch = Scratch::new()?;
    let dir = &scratch.0;
    let source = dir.join("source.wim");
    write_fixture(&source)?;
    let t = UNIX_EPOCH + Duration::from_secs(EDITED_MTIME);
    let first = |ws: &Workspace| -> anyhow::Result<()> {
        fs::write(ws.path(EDITED_PATH), NEW_CONTENT)?;
        fs::create_dir(ws.path("New"))?;
        fs::write(ws.path("New/added.txt"), b"added")?;
        fs::hard_link(ws.path("New/added.txt"), ws.path("New/linked.txt"))?;
        for p in [EDITED_PATH, "New/added.txt"] {
            File::options().write(true).open(ws.path(p))?.set_times(FileTimes::new().set_modified(t))?;
        }
        Ok(())
    };
    let second = |ws: &Workspace| -> anyhow::Result<()> {
        assert_eq!(fs::read(ws.path(EDITED_PATH))?, NEW_CONTENT);
        assert_eq!(fs::read(ws.path("New/linked.txt"))?, b"added");
        fs::write(ws.path("New/added.txt"), b"changed")?;
        fs::write(ws.path("second.txt"), b"second")?;
        fs::remove_file(ws.path(LINKED_PATH))?;
        for p in ["New/added.txt", "second.txt"] {
            File::options().write(true).open(ws.path(p))?.set_times(FileTimes::new().set_modified(t))?;
        }
        Ok(())
    };
    let (kept, fresh) = (dir.join("kept.wim"), dir.join("fresh.wim"));
    for (p, c) in [(&kept, Compression::Stored), (&fresh, Compression::Stored)] {
        write::export(&source, 2, p, c, &mut |_| {})?;
    }
    // kept: one extraction, two commits
    let ws = Workspace::rw(&kept, 1, &dir.join("ws-kept"), &mut |_| {})?;
    first(&ws)?;
    let ws = ws.commit_keep(&mut |_| {})?;
    assert!(ws.is_current(&kept, 1));
    second(&ws)?;
    ws.commit(&mut |_| {})?;
    // fresh: extracted again for the second edit
    let ws = Workspace::rw(&fresh, 1, &dir.join("ws-fresh"), &mut |_| {})?;
    first(&ws)?;
    ws.commit(&mut |_| {})?;
    let ws = Workspace::rw(&fresh, 1, &dir.join("ws-fresh"), &mut |_| {})?;
    second(&ws)?;
    ws.commit(&mut |_| {})?;
    assert_eq!(image_summary(&kept)?, image_summary(&fresh)?);
    // a kept workspace whose WIM changed behind its back is not current
    let ws = Workspace::rw(&kept, 1, &dir.join("ws-kept"), &mut |_| {})?;
    let ws = ws.commit_keep(&mut |_| {})?;
    fs::write(&kept, fs::read(&fresh)?)?;
    assert!(!ws.is_current(&kept, 1));
    ws.discard(&mut |_| {})?;
    Ok(())
}
