use std::fs::{self, File, FileTimes};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use lean11_wim::native::{Wim, files, pe, read_blob, read_file, read_file_range, wim_name};
use lean11_wim::workspace::Workspace;
use lean11_wim::{Compression, filesd, write};
use sha1::{Digest, Sha1};
use wim_format::image_build::{ImageBuilder, NewImage};
use wim_format::metadata::{Metadata, StreamType};
use wim_format::metadata_write::{OwnedDentry, OwnedMetadata, OwnedStream};
use wim_format::repack::WriteOptions;

const FILE: &str = "file.txt";
const ALIAS: &str = "alias.txt";
const UNTOUCHED: &str = "untouched.txt";
const REPARSE: &str = "shortcut";
const ADS_NAME: &str = "Named";
const CONTENT: &[u8] = b"main";
const NEW_CONTENT: &[u8] = b"replacement";
const UNTOUCHED_CONTENT: &[u8] = b"untouched";
const ADS_CONTENT: &[u8] = b"ads";
const REPARSE_DATA_CONTENT: &[u8] = b"separate unnamed data";
const BIRTH: u64 = 131_444_736_000_000_000;
const ACCESS: u64 = BIRTH + 10_000_000;
const MODIFIED: u64 = BIRTH + 20_000_000;
const EDIT_SECONDS: u64 = 1_650_000_000;
const EDIT_FILETIME: u64 = 116_444_736_000_000_000 + EDIT_SECONDS * 10_000_000;
const ATTRIBUTES: u32 = 0x22; // hidden, archive
const SYMLINK_TAG: u64 = 0xa000_000c;

#[derive(Clone, Copy)]
enum Layout {
    ExtraSlot,
    MainSlot,
    Duplicate,
}

struct Fixture(PathBuf);

impl Fixture {
    fn new(layout: Layout, content: &[u8], with_siblings: bool) -> anyhow::Result<Self> {
        let dir = std::env::temp_dir().join(format!("lean11-ads-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir)?;
        let fixture = Self(dir);
        create_wim(&fixture.path("source.wim"), layout, content, with_siblings)?;
        Ok(fixture)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn working_copy(&self) -> anyhow::Result<PathBuf> {
        let edited = self.path("edited.wim");
        fs::copy(self.path("source.wim"), &edited)?;
        Ok(edited)
    }

    fn open(&self, image: &Path) -> anyhow::Result<Workspace> {
        Workspace::rw(image, 1, &self.path("workspace"), &mut |_| {})
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn hash(bytes: &[u8]) -> [u8; 20] {
    if bytes.is_empty() {
        [0; 20]
    } else {
        Sha1::digest(bytes).into()
    }
}

fn symlink_payload() -> Vec<u8> {
    // Relative symbolic link to file.txt, with the tag stored in the dentry.
    let name = utf16(FILE);
    let len = u16::try_from(name.len()).unwrap();
    [0, len, len + 2, len, 1, 0]
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .chain(name.iter().copied())
        .chain([0, 0])
        .chain(name.iter().copied())
        .chain([0, 0])
        .collect()
}

fn create_wim(
    path: &Path,
    layout: Layout,
    content: &[u8],
    with_siblings: bool,
) -> anyhow::Result<()> {
    let mut builder = ImageBuilder::new([0xAB; 16]);
    let mut root = OwnedDentry::new(Vec::new(), 0x10);
    root.children = vec![1];
    let mut file = OwnedDentry::new(utf16(FILE), ATTRIBUTES);
    file.security_id = 0;
    file.creation_time = BIRTH;
    file.last_access_time = ACCESS;
    file.last_write_time = MODIFIED;
    let content_hash = builder.add_blob(content).map_err(pe)?;
    // wimlib's usual multi-stream layout leaves main_hash zero, even for nonempty data.
    match layout {
        Layout::ExtraSlot => file.extra_streams.push(OwnedStream {
            hash: content_hash,
            ..OwnedStream::default()
        }),
        Layout::MainSlot => file.main_hash = content_hash,
        Layout::Duplicate => {
            file.main_hash = content_hash;
            file.extra_streams.push(OwnedStream {
                hash: builder.add_blob(NEW_CONTENT).map_err(pe)?,
                ..OwnedStream::default()
            });
        }
    }
    let named = OwnedStream {
        name: utf16(ADS_NAME),
        hash: builder.add_blob(ADS_CONTENT).map_err(pe)?,
        ..OwnedStream::default()
    };
    file.extra_streams.push(named.clone());

    let mut nodes = vec![root, file];
    if with_siblings {
        let mut untouched = nodes[1].clone();
        untouched.name = utf16(UNTOUCHED);
        untouched.main_hash = [0; 20];
        untouched.extra_streams = vec![
            OwnedStream {
                hash: builder.add_blob(UNTOUCHED_CONTENT).map_err(pe)?,
                ..OwnedStream::default()
            },
            named,
        ];
        nodes[1].inode_union = 19;
        let mut alias = nodes[1].clone();
        alias.name = utf16(ALIAS);
        let mut reparse = OwnedDentry::new(utf16(REPARSE), 0x400);
        reparse.inode_union = SYMLINK_TAG;
        for bytes in [&symlink_payload()[..], REPARSE_DATA_CONTENT] {
            reparse.extra_streams.push(OwnedStream {
                hash: builder.add_blob(bytes).map_err(pe)?,
                ..OwnedStream::default()
            });
        }
        nodes[0].children.extend([2, 3, 4]);
        nodes.extend([alias, untouched, reparse]);
    }
    builder
        .add_image(NewImage {
            metadata: OwnedMetadata {
                nodes,
                security_descriptors: vec![filesd::from_sddl(
                    "O:SYG:BAD:P(A;;FA;;;SY)",
                    false,
                    None,
                )?],
            },
            name: Some("Synthetic ADS".into()),
            description: None,
            properties: Vec::new(),
        })
        .map_err(pe)?;
    let options = WriteOptions {
        compression: wim_format::Compression::None,
        chunk_size: 0,
        integrity: true,
    };
    fs::write(path, builder.write(options).map_err(pe)?)?;
    Ok(())
}

fn set_content(workspace: &Workspace, bytes: &[u8]) -> anyhow::Result<()> {
    let path = workspace.path(FILE);
    fs::write(&path, bytes)?;
    File::options()
        .write(true)
        .open(&path)?
        .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(EDIT_SECONDS)))?;
    Ok(())
}

fn node(meta: &Metadata<'_>, path: &str) -> usize {
    meta.nodes
        .iter()
        .position(|node| wim_name(node.entry.name).unwrap() == path)
        .unwrap()
}

fn assert_streams(wim: &Wim, path: &str, content: &[u8]) -> anyhow::Result<()> {
    let raw = wim.metadata(1)?;
    let meta = Metadata::parse(&raw).map_err(pe)?;
    let inode = meta.inode_entry(node(&meta, path)).unwrap();
    let unnamed: Vec<_> = inode
        .streams
        .iter()
        .filter(|stream| {
            stream.name.is_empty()
                && !(stream.kind == StreamType::Unknown
                    && stream.raw.is_empty()
                    && stream.hash == [0; 20])
        })
        .collect();
    assert_eq!(unnamed.len(), 1, "{path}: a single physical data slot");
    assert_eq!(unnamed[0].kind, StreamType::Data);
    assert_eq!(
        unnamed[0].hash,
        hash(content),
        "{path}: unnamed stream hash"
    );
    let named: Vec<_> = inode
        .streams
        .iter()
        .filter(|stream| !stream.name.is_empty())
        .collect();
    assert_eq!(named.len(), 1, "{path}: a single named stream");
    assert_eq!(wim_name(named[0].name)?, ADS_NAME);
    assert_eq!(
        read_blob(&wim.view()?, &named[0].hash, ADS_CONTENT.len() as u64)?,
        ADS_CONTENT
    );

    let entries = files(wim, 1)?;
    let entry = entries.iter().find(|entry| entry.path == path).unwrap();
    assert_eq!(
        (entry.hash, entry.size),
        (hash(content), content.len() as u64)
    );
    let view = wim.view()?;
    assert_eq!(read_file(&view, entry)?, content);
    assert_eq!(read_file_range(&view, entry, 0..entry.size)?, content);
    Ok(())
}

#[test]
fn workspace_extracts_unnamed_data_of_file_with_ads() -> anyhow::Result<()> {
    let fixture = Fixture::new(Layout::ExtraSlot, CONTENT, false)?;
    let workspace = fixture.open(&fixture.path("source.wim"))?;
    assert_eq!(fs::read(workspace.path(FILE))?, CONTENT);
    Ok(())
}

#[test]
fn inventory_reports_unnamed_hash_and_size_of_file_with_ads() -> anyhow::Result<()> {
    let fixture = Fixture::new(Layout::ExtraSlot, CONTENT, false)?;
    let wim = Wim::open(&fixture.path("source.wim"))?;
    let entries = files(&wim, 1)?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, FILE);
    assert_eq!(
        (entries[0].hash, entries[0].size),
        (hash(CONTENT), CONTENT.len() as u64)
    );
    Ok(())
}

#[test]
fn commit_truncates_unnamed_data_of_file_with_ads() -> anyhow::Result<()> {
    let fixture = Fixture::new(Layout::ExtraSlot, CONTENT, false)?;
    let edited = fixture.working_copy()?;
    let workspace = fixture.open(&edited)?;
    set_content(&workspace, &[])?;
    workspace.commit(&mut |_| {})?;
    let wim = Wim::open(&edited)?;
    assert_streams(&wim, FILE, &[])?;
    assert!(wim.lookup().find(&hash(CONTENT)).is_none());
    assert_eq!(fs::read(fixture.open(&edited)?.path(FILE))?, b"");
    Ok(())
}

#[test]
fn commit_rewrites_empty_unnamed_data_in_either_layout() -> anyhow::Result<()> {
    for layout in [Layout::ExtraSlot, Layout::MainSlot] {
        let fixture = Fixture::new(layout, &[], false)?;
        let edited = fixture.working_copy()?;
        assert_streams(&Wim::open(&edited)?, FILE, &[])?;
        let workspace = fixture.open(&edited)?;
        assert_eq!(fs::read(workspace.path(FILE))?, b"");
        set_content(&workspace, NEW_CONTENT)?;
        workspace.commit(&mut |_| {})?;
        assert_streams(&Wim::open(&edited)?, FILE, NEW_CONTENT)?;
    }
    Ok(())
}

#[test]
fn commit_and_export_keep_hard_links_and_other_streams() -> anyhow::Result<()> {
    let fixture = Fixture::new(Layout::ExtraSlot, CONTENT, true)?;
    let edited = fixture.working_copy()?;
    let workspace = fixture.open(&edited)?;
    set_content(&workspace, NEW_CONTENT)?;
    assert_eq!(fs::read(workspace.path(ALIAS))?, NEW_CONTENT);
    workspace.commit(&mut |_| {})?;
    let exported = fixture.path("exported.wim");
    write::export(&edited, 1, &exported, Compression::Lzx, &mut |_| {})?;

    let original = Wim::open(&fixture.path("source.wim"))?.metadata(1)?;
    let original = Metadata::parse(&original).map_err(pe)?;
    for path in [edited, exported] {
        let wim = Wim::open(&path)?;
        for linked in [FILE, ALIAS] {
            assert_streams(&wim, linked, NEW_CONTENT)?;
        }
        assert_streams(&wim, UNTOUCHED, UNTOUCHED_CONTENT)?;
        assert!(wim.lookup().find(&hash(CONTENT)).is_none());
        let raw = wim.metadata(1)?;
        let meta = Metadata::parse(&raw).map_err(pe)?;
        assert_eq!(
            meta.nodes[node(&meta, FILE)].inode,
            meta.nodes[node(&meta, ALIAS)].inode
        );
        assert_ne!(
            meta.nodes[node(&meta, FILE)].inode,
            meta.nodes[node(&meta, UNTOUCHED)].inode
        );
        for (name, modified) in [
            (FILE, EDIT_FILETIME),
            (ALIAS, EDIT_FILETIME),
            (UNTOUCHED, MODIFIED),
        ] {
            let index = node(&meta, name);
            let entry = meta.inode_entry(index).unwrap();
            assert_eq!(entry.attributes, ATTRIBUTES);
            assert_eq!(
                (
                    entry.creation_time,
                    entry.last_access_time,
                    entry.last_write_time
                ),
                (BIRTH, ACCESS, modified)
            );
            assert_eq!(
                meta.security_descriptor(index),
                original.security_descriptor(node(&original, name))
            );
        }
        let reparse = meta.inode_entry(node(&meta, REPARSE)).unwrap();
        assert_eq!(reparse.inode_union, SYMLINK_TAG);
        assert_eq!(
            reparse.raw,
            original.inode_entry(node(&original, REPARSE)).unwrap().raw
        );
        // Keep the existing policy of excluding the reparse payload itself from image byte counts.
        let expected = 2 * (NEW_CONTENT.len() + ADS_CONTENT.len())
            + UNTOUCHED_CONTENT.len()
            + ADS_CONTENT.len()
            + REPARSE_DATA_CONTENT.len();
        assert_eq!(
            wim.xml()?.get_property(1, "TOTALBYTES"),
            Some(expected.to_string().as_str())
        );
    }
    Ok(())
}

#[test]
fn ambiguous_unnamed_streams_are_rejected() -> anyhow::Result<()> {
    let fixture = Fixture::new(Layout::Duplicate, CONTENT, false)?;
    let source = fixture.path("source.wim");
    let wim = Wim::open(&source)?;
    let inventory = files(&wim, 1).expect_err("inventory accepted ambiguous streams");
    let extract = fixture
        .open(&source)
        .err()
        .expect("workspace accepted ambiguous streams");
    for error in [inventory, extract] {
        let message = format!("{error:#}");
        assert!(
            message.contains(FILE) && message.contains("ambiguous"),
            "{message}"
        );
    }
    Ok(())
}
