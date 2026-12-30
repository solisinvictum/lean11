//! Native WIM/ESD writer: streaming output, parallel compression with a deterministic layout,
//! raw copies of resources that already have the target compression, and LZMS solid resources.
//!
//! Layout follows wimlib's writer (via `wim-format`): header, data resources, metadata resources,
//! blob table, XML data, integrity table.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufWriter, Seek, SeekFrom, Write};
use crate::platform::ReadExactAt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::sync_channel;

use anyhow::{Context, Result, anyhow, bail};
use sha1::{Digest, Sha1};
use wim_format::lookup::{LookupEntry, SOLID_RESOURCE_MARKER};
use wim_format::metadata::Metadata;
use wim_format::resource::ResourceLayout;
use wim_format::resource_write::encode_resource;
use wim_format::xml::XmlInfo;
use wim_format::{Compression as C, HEADER_SIZE, Header, ParseError, ResourceHeader, WIM_MAGIC};

use crate::native::{Wim, hex, pe};
use crate::{Compression, Log};

/// Uncompressed size of one LZMS solid chunk (wimlib's default for LZMS).
pub const SOLID_CHUNK: u32 = 1 << 26;
const HDR_FLAG_RP_FIX: u32 = 0x80;
const FLAG_METADATA: u8 = 2;
const FLAG_COMPRESSED: u8 = 4;
const FLAG_SOLID: u8 = 16;
/// Uncompressed bytes that ordinary-resource workers may hold at once (besides the next blob).
const INFLIGHT_BUDGET: u64 = 2 << 30;

/// Output compression: codec and chunk size of ordinary resources, solid data or not.
#[derive(Debug, Clone, Copy)]
pub struct Codec {
    pub kind: C,
    pub chunk: u32,
    pub solid: bool,
    /// wimlib compression level (50 default, 100 for `maximum`)
    pub level: u32,
}

impl Codec {
    pub fn of(c: Compression) -> Self {
        match c {
            Compression::Recovery => Codec { kind: C::Lzms, chunk: 1 << 17, solid: true, level: lean11_codecs::DEFAULT_LEVEL },
            Compression::Fast => Codec { kind: C::Xpress, chunk: 32768, solid: false, level: lean11_codecs::DEFAULT_LEVEL },
            Compression::Lzx => Codec { kind: C::Lzx, chunk: 32768, solid: false, level: lean11_codecs::DEFAULT_LEVEL },
            Compression::Maximum => Codec { kind: C::Lzx, chunk: 32768, solid: false, level: lean11_codecs::MAXIMUM_LEVEL },
            Compression::Stored => Codec { kind: C::None, chunk: 32768, solid: false, level: lean11_codecs::DEFAULT_LEVEL },
        }
    }

    fn header_flags(self) -> u32 {
        2 | match self.kind {
            C::Xpress => 0x20000,
            C::Lzx => 0x40000,
            C::Lzms => 0x80000,
            C::None => return 0,
        }
    }
}

thread_local! {
    /// One compressor per thread, reused while kind, block size and level stay the same.
    #[allow(clippy::type_complexity)] // compressor cached per (kind, chunk size, level)
    static COMPRESSOR: std::cell::RefCell<Option<((C, u32, u32), lean11_codecs::Compressor)>> = const { std::cell::RefCell::new(None) };
}

/// Compresses one chunk with wimlib's compressors (`lean11-codecs`); `None` stores it verbatim.
pub fn compress_chunk(kind: C, chunk_size: u32, level: u32, data: &[u8]) -> Result<Option<Vec<u8>>, ParseError> {
    let k = match kind {
        C::Xpress => lean11_codecs::Kind::Xpress,
        C::Lzx => lean11_codecs::Kind::Lzx,
        C::Lzms => lean11_codecs::Kind::Lzms,
        C::None => return Ok(None),
    };
    COMPRESSOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        let key = (kind, chunk_size, level);
        if slot.as_ref().is_none_or(|(have, _)| *have != key) {
            *slot = None; // free the old buffers first
            let c = lean11_codecs::Compressor::new(k, chunk_size as usize, level).ok_or(ParseError::Nomem)?;
            *slot = Some((key, c));
        }
        Ok(slot.as_mut().unwrap().1.compress(data))
    })
}

/// Memory of one compressor thread in bytes (compressor plus input and output buffers).
pub fn thread_memory(codec: Codec) -> u64 {
    let (k, block) = match codec.kind {
        C::Lzms if codec.solid => (lean11_codecs::Kind::Lzms, SOLID_CHUNK as usize),
        C::Lzms => (lean11_codecs::Kind::Lzms, codec.chunk as usize),
        C::Lzx => (lean11_codecs::Kind::Lzx, codec.chunk as usize),
        C::Xpress => (lean11_codecs::Kind::Xpress, codec.chunk as usize),
        C::None => return 1 << 20,
    };
    lean11_codecs::Compressor::needed_memory(k, block, codec.level) + 3 * block as u64
}

/// Where the bytes of a blob come from.
#[derive(Debug, Clone)]
pub enum BlobSrc {
    /// Blob of a source archive (index into the writer's sources).
    Wim(usize),
    /// A file whose content hash was computed before.
    File(PathBuf),
}

#[derive(Debug, Clone)]
pub struct Blob {
    pub hash: [u8; 20],
    pub size: u64,
    pub src: BlobSrc,
    /// References from all written images.
    pub refs: u32,
    /// Solid ordering key (extension, then name), like wimlib's solid sort.
    pub sort_key: String,
}

pub fn sort_key(name: &str) -> String {
    let lower = name.to_lowercase();
    match lower.rsplit_once('.') {
        Some((stem, ext)) => format!("{ext}\0{stem}"),
        None => format!("\0{lower}"),
    }
}

struct Piece {
    bytes: Vec<u8>,
    header: ResourceHeader,
}

pub fn threads(solid: bool) -> usize {
    crate::threads_for(if solid { Compression::Recovery } else { Compression::Lzx })
}

type View = (wim_format::file_archive::FileArchive<File>, File, crate::native::SolidCache);

/// A WIM being written. Create, add blobs and metadata, then `finish`.
pub struct WimWriter<'a> {
    out: BufWriter<File>,
    path: PathBuf,
    pos: u64,
    codec: Codec,
    sources: &'a [&'a Wim],
    table: Vec<u8>,
    metadata: Vec<(ResourceHeader, [u8; 20])>,
    /// GUID of the archive appended to (kept, as wimlib does when it modifies a WIM)
    guid: Option<[u8; 16]>,
}

impl<'a> WimWriter<'a> {
    /// Creates `path` (must not exist).
    pub fn create(path: &Path, codec: Codec, sources: &'a [&'a Wim]) -> Result<Self> {
        let f = File::create_new(path).with_context(|| format!("cannot create {}", path.display()))?;
        let mut out = BufWriter::with_capacity(4 << 20, f);
        out.write_all(&[0u8; HEADER_SIZE])?;
        Ok(WimWriter { out, path: path.to_path_buf(), pos: HEADER_SIZE as u64, codec, sources, table: Vec::new(), metadata: Vec::new(), guid: None })
    }

    /// Opens the existing archive `path` to append to it (wimlib's default for a modified WIM): its
    /// data stays where it is, new resources and tables go after its end, and the header is replaced
    /// last, so the old archive stays valid until then. `sources[0]` must be this archive (for
    /// `keep_blob`).
    pub fn append_to(path: &Path, codec: Codec, sources: &'a [&'a Wim]) -> Result<Self> {
        let src = sources.first().ok_or_else(|| anyhow!("no source archive"))?;
        if src.path() != path {
            bail!("{} is not the archive appended to ({})", src.path().display(), path.display());
        }
        let mut f = std::fs::OpenOptions::new().read(true).write(true).open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let pos = f.seek(SeekFrom::End(0))?;
        if pos < HEADER_SIZE as u64 {
            bail!("{} is too short for a WIM", path.display());
        }
        let out = BufWriter::with_capacity(4 << 20, f);
        Ok(WimWriter { out, path: path.to_path_buf(), pos, codec, sources, table: Vec::new(), metadata: Vec::new(), guid: Some(src.header().guid) })
    }

    /// Keeps a blob of `sources[0]` (an archive opened with `append_to`) where it is: only its blob
    /// table entry is written. Only for blobs of ordinary (not solid), uncompressed data resources; the
    /// caller passes each blob once, in a deterministic order.
    pub fn keep_blob(&mut self, b: &Blob) -> Result<()> {
        let src = self.sources.first().ok_or_else(|| anyhow!("no source archive"))?;
        let lb = src.lookup().find(&b.hash).ok_or_else(|| anyhow!("blob {} is not in {}", hex(&b.hash), self.path.display()))?;
        let r = &src.lookup().resources[lb.resource_index];
        if r.solid || lb.offset != 0 {
            bail!("blob {} is in a solid resource and cannot be kept in place", hex(&b.hash));
        }
        if r.header.flags & (FLAG_METADATA | FLAG_COMPRESSED) != 0 || b.refs == 0 {
            bail!("blob {} is not an uncompressed, referenced data resource and cannot be kept in place", hex(&b.hash));
        }
        self.entry(r.header, b.refs, b.hash);
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> Result<u64> {
        let at = self.pos;
        self.out.write_all(bytes).with_context(|| format!("cannot write {}", self.path.display()))?;
        self.pos += bytes.len() as u64;
        Ok(at)
    }

    fn entry(&mut self, resource: ResourceHeader, refs: u32, hash: [u8; 20]) {
        self.table.extend_from_slice(&LookupEntry { resource, reference_count: refs, hash, part_number: 1 }.encode());
    }

    /// Writes all data blobs (ordinary resources, or one solid resource).
    pub fn write_blobs(&mut self, mut blobs: Vec<Blob>, log: Log) -> Result<()> {
        if blobs.is_empty() {
            return Ok(());
        }
        let mut t = std::time::Instant::now();
        let r = self.write_blobs_inner(&mut blobs, log);
        crate::timing(&mut t, &format!("{} blobs", blobs.len()));
        r
    }

    fn write_blobs_inner(&mut self, blobs: &mut [Blob], log: Log) -> Result<()> {
        if self.codec.solid {
            blobs.sort_by(|a, b| a.sort_key.cmp(&b.sort_key).then(a.size.cmp(&b.size)).then(a.hash.cmp(&b.hash)));
            self.write_solid(blobs, log)
        } else {
            // source archive order first (sequential reads), then new files
            let sources = self.sources;
            blobs.sort_by_cached_key(|b| match &b.src {
                BlobSrc::Wim(s) => {
                    let lb = sources[*s].lookup().find(&b.hash);
                    (0usize, *s, lb.map(|l| (l.resource_index, l.offset)).unwrap_or((usize::MAX, 0)), String::new())
                }
                BlobSrc::File(p) => (1, 0, (0, 0), p.to_string_lossy().into_owned()),
            });
            self.write_ordinary(blobs, log)
        }
    }

    fn write_ordinary(&mut self, blobs: &[Blob], log: Log) -> Result<()> {
        // consecutive blobs from one solid source chunk form a group (decoded once by one worker)
        let mut groups: Vec<std::ops::Range<usize>> = Vec::new();
        let mut last_key = None;
        for (i, b) in blobs.iter().enumerate() {
            let key = match &b.src {
                BlobSrc::Wim(s) => self.sources[*s].lookup().find(&b.hash).and_then(|lb| {
                    let r = &self.sources[*s].lookup().resources[lb.resource_index];
                    r.solid.then(|| (*s, lb.resource_index, lb.offset / u64::from(r.chunk_size.max(1))))
                }),
                BlobSrc::File(_) => None,
            };
            match (key, last_key) {
                (Some(k), Some(l)) if k == l => groups.last_mut().unwrap().end = i + 1,
                _ => groups.push(i..i + 1),
            }
            last_key = key;
        }
        let workers = threads(false).min(groups.len());
        let next = AtomicUsize::new(0);
        let written = AtomicUsize::new(0);
        // workers compressing right now (a big blob borrows the others' share as helpers)
        let busy = AtomicUsize::new(0);
        // uncompressed bytes held by workers and the reorder buffer
        let inflight = AtomicU64::new(0);
        let failed = AtomicBool::new(false);
        let (tx, rx) = sync_channel::<(usize, Result<Piece>)>(workers * 2);
        let codec = self.codec;
        let sources = self.sources;
        let total: u64 = blobs.iter().map(|b| b.size).sum();
        let mut result: Result<()> = Ok(());
        std::thread::scope(|s| {
            for _ in 0..workers {
                let tx = tx.clone();
                let (next, written, failed, inflight, groups, busy) = (&next, &written, &failed, &inflight, &groups, &busy);
                s.spawn(crate::prio::inherit(move || {
                    let mut views: HashMap<usize, View> = HashMap::new();
                    loop {
                        let g = next.fetch_add(1, Ordering::Relaxed);
                        if g >= groups.len() || failed.load(Ordering::Relaxed) {
                            return;
                        }
                        for i in groups[g].clone() {
                            // the next blob to be written always proceeds, others wait for the byte budget
                            while i != written.load(Ordering::Acquire)
                                && inflight.load(Ordering::Acquire) + blobs[i].size > INFLIGHT_BUDGET
                                && !failed.load(Ordering::Relaxed)
                            {
                                std::thread::sleep(std::time::Duration::from_millis(2));
                            }
                            if failed.load(Ordering::Relaxed) {
                                return;
                            }
                            inflight.fetch_add(blobs[i].size, Ordering::AcqRel);
                            busy.fetch_add(1, Ordering::AcqRel);
                            let piece = make_piece(&blobs[i], codec, sources, &mut views, || workers.saturating_sub(busy.load(Ordering::Acquire)) + 1);
                            busy.fetch_sub(1, Ordering::AcqRel);
                            if tx.send((i, piece)).is_err() {
                                return;
                            }
                        }
                    }
                }));
            }
            drop(tx);
            let mut pending: BTreeMap<usize, Piece> = BTreeMap::new();
            let mut next_write = 0usize;
            let (mut done, mut last_tenth) = (0u64, -1i64);
            for (i, piece) in rx {
                if result.is_err() {
                    continue;
                }
                match piece {
                    Ok(p) => {
                        pending.insert(i, p);
                    }
                    Err(e) => {
                        failed.store(true, Ordering::Relaxed);
                        result = Err(e);
                        continue;
                    }
                }
                while let Some(p) = pending.remove(&next_write) {
                    let b = &blobs[next_write];
                    match self.append(&p.bytes) {
                        Ok(at) => self.entry(ResourceHeader { offset_in_wim: at, ..p.header }, b.refs, b.hash),
                        Err(e) => {
                            failed.store(true, Ordering::Relaxed);
                            result = Err(e);
                            break;
                        }
                    }
                    done += b.size;
                    inflight.fetch_sub(b.size, Ordering::AcqRel);
                    next_write += 1;
                    written.store(next_write, Ordering::Release);
                    let pct = (done * 100).checked_div(total).unwrap_or(100) as i64;
                    if pct / 10 != last_tenth {
                        last_tenth = pct / 10;
                        log(&format!("Archiving file data: {:.2} GiB of {:.2} GiB ({pct}%) done", gib(done), gib(total)));
                    }
                }
            }
        });
        result
    }

    fn write_solid(&mut self, blobs: &[Blob], log: Log) -> Result<()> {
        let mut starts = Vec::with_capacity(blobs.len());
        let mut total = 0u64;
        for b in blobs {
            starts.push(total);
            total += b.size;
        }
        let csize = u64::from(SOLID_CHUNK);
        let count = total.div_ceil(csize) as usize;
        let prefix_len = 16 + 4 * count;
        let res_at = self.append(&vec![0u8; prefix_len])?;
        let workers = threads(true).min(count);
        log(&format!("Compressing {:.2} GiB into {count} solid LZMS chunks with {workers} threads", gib(total)));
        let next = AtomicUsize::new(0);
        let written = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let (tx, rx) = sync_channel::<(usize, Result<Vec<u8>>)>(workers);
        let sources = self.sources;
        let kind = self.codec.kind;
        let level = self.codec.level;
        let mut sizes: Vec<u32> = Vec::with_capacity(count);
        let mut result: Result<()> = Ok(());
        std::thread::scope(|s| {
            for _ in 0..workers {
                let tx = tx.clone();
                let (next, written, failed, starts) = (&next, &written, &failed, &starts);
                s.spawn(crate::prio::inherit(move || {
                    let mut views: HashMap<usize, View> = HashMap::new();
                    loop {
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        if k >= count || failed.load(Ordering::Relaxed) {
                            return;
                        }
                        // chunks may finish out of order: a window of two rounds keeps the other
                        // workers busy while a slow chunk holds up the writer (HL-313; costs at most
                        // `workers` extra compressed chunks in `pending`)
                        while k > written.load(Ordering::Acquire) + 2 * workers && !failed.load(Ordering::Relaxed) {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        let r = (|| -> Result<Vec<u8>> {
                            let (a, b) = (k as u64 * csize, ((k as u64 + 1) * csize).min(total));
                            let mut buf = Vec::with_capacity((b - a) as usize);
                            let mut i = starts.partition_point(|&s| s <= a) - 1;
                            while i < blobs.len() && starts[i] < b {
                                let (from, to) = (a.max(starts[i]) - starts[i], b.min(starts[i] + blobs[i].size) - starts[i]);
                                if to > from {
                                    read_range(&blobs[i], from..to, sources, &mut views, &mut buf)?;
                                }
                                i += 1;
                            }
                            let c = compress_chunk(kind, SOLID_CHUNK, level, &buf).map_err(pe)?;
                            Ok(c.filter(|c| !c.is_empty() && c.len() < buf.len()).unwrap_or(buf))
                        })();
                        if tx.send((k, r)).is_err() {
                            return;
                        }
                    }
                }));
            }
            drop(tx);
            let mut pending = BTreeMap::new();
            let mut last_tenth = -1i64;
            for (k, r) in rx {
                if result.is_err() {
                    continue;
                }
                match r {
                    Ok(c) => {
                        pending.insert(k, c);
                    }
                    Err(e) => {
                        failed.store(true, Ordering::Relaxed);
                        result = Err(e);
                        continue;
                    }
                }
                while let Some(c) = pending.remove(&sizes.len()) {
                    if let Err(e) = self.append(&c) {
                        failed.store(true, Ordering::Relaxed);
                        result = Err(e);
                        break;
                    }
                    sizes.push(c.len() as u32);
                    written.store(sizes.len(), Ordering::Release);
                    let pct = (sizes.len() * 100 / count) as i64;
                    if pct / 10 != last_tenth {
                        last_tenth = pct / 10;
                        log(&format!("Archiving file data: {:.2} GiB of {:.2} GiB ({pct}%) done", gib((sizes.len() as u64 * csize).min(total)), gib(total)));
                    }
                }
            }
        });
        result?;
        // patch the solid header and chunk table
        let mut prefix = Vec::with_capacity(prefix_len);
        prefix.extend_from_slice(&total.to_le_bytes());
        prefix.extend_from_slice(&SOLID_CHUNK.to_le_bytes());
        prefix.extend_from_slice(&(kind as u32).to_le_bytes());
        for s in &sizes {
            prefix.extend_from_slice(&s.to_le_bytes());
        }
        self.out.seek(SeekFrom::Start(res_at))?;
        self.out.write_all(&prefix)?;
        self.out.seek(SeekFrom::Start(self.pos))?;
        let res_size = self.pos - res_at;
        self.entry(ResourceHeader { size_in_wim: res_size, flags: FLAG_SOLID, offset_in_wim: res_at, uncompressed_size: SOLID_RESOURCE_MARKER }, 1, [0; 20]);
        for (b, &start) in blobs.iter().zip(&starts) {
            self.entry(ResourceHeader { size_in_wim: b.size, flags: FLAG_SOLID, offset_in_wim: start, uncompressed_size: 0 }, b.refs, b.hash);
        }
        Ok(())
    }

    /// Adds one image's metadata resource (images in order).
    pub fn add_metadata(&mut self, bytes: &[u8]) -> Result<()> {
        let codec = self.codec;
        let enc = encode_ordinary(bytes, codec, threads(false))?;
        let at = self.append(&enc.bytes)?;
        let hash: [u8; 20] = Sha1::digest(bytes).into();
        self.metadata.push((ResourceHeader { offset_in_wim: at, flags: enc.header.flags | FLAG_METADATA, ..enc.header }, hash));
        Ok(())
    }

    /// Writes blob table, XML and integrity table and the final header.
    pub fn finish(mut self, mut xml: XmlInfo, boot_index: u32, integrity: bool) -> Result<()> {
        let mut t = std::time::Instant::now();
        let metadata = std::mem::take(&mut self.metadata);
        for (h, hash) in &metadata {
            self.entry(*h, 1, *hash);
        }
        let table = std::mem::take(&mut self.table);
        let at = self.append(&table)?;
        let blob_table = ResourceHeader { size_in_wim: table.len() as u64, flags: FLAG_METADATA, offset_in_wim: at, uncompressed_size: table.len() as u64 };
        let check_end = self.pos;
        xml.set_total_bytes(Some(check_end)).map_err(pe)?;
        let x = xml.encode_utf16le().map_err(pe)?;
        let at = self.append(&x)?;
        let xml_data = ResourceHeader { size_in_wim: x.len() as u64, flags: FLAG_METADATA, offset_in_wim: at, uncompressed_size: x.len() as u64 };
        self.out.flush()?;
        crate::timing(&mut t, "blob table, XML");
        let mut integrity_table = ResourceHeader::default();
        if integrity {
            let b = integrity_table_parallel(&self.path, check_end, wim_format::integrity::DEFAULT_CHUNK_SIZE)?;
            let at = self.append(&b)?;
            integrity_table = ResourceHeader { size_in_wim: b.len() as u64, flags: 0, offset_in_wim: at, uncompressed_size: b.len() as u64 };
            crate::timing(&mut t, "integrity table");
        }
        let boot_metadata = if boot_index > 0 {
            metadata.get(boot_index as usize - 1).map(|m| m.0).ok_or_else(|| anyhow!("invalid boot index"))?
        } else {
            ResourceHeader::default()
        };
        // Preserve the archive-wide reparse fixup default, as wimlib does on export.
        let rp_fix = self.sources.iter().fold(0, |flags, w| flags | (w.header().flags & HDR_FLAG_RP_FIX));
        let header = Header {
            magic: WIM_MAGIC,
            version: if self.codec.kind == C::Lzms || self.codec.solid { 0xe00 } else { 0x10d00 },
            flags: self.codec.header_flags() | rp_fix,
            chunk_size: if self.codec.kind == C::None { 0 } else { self.codec.chunk },
            guid: self.guid.unwrap_or_else(|| *uuid::Uuid::new_v4().as_bytes()),
            part_number: 1,
            total_parts: 1,
            image_count: metadata.len() as u32,
            blob_table,
            xml_data,
            boot_metadata,
            boot_index,
            integrity_table,
            reserved: [0; 60],
        };
        // everything the new header points to is on disk before the header (an archive appended to
        // stays the old one until then)
        self.out.flush()?;
        self.out.get_ref().sync_data()?;
        self.out.seek(SeekFrom::Start(0))?;
        self.out.write_all(&header.encode_canonical())?;
        let f = self.out.into_inner().map_err(|e| anyhow!("cannot write {}: {}", self.path.display(), e.error()))?;
        f.sync_all()?;
        crate::timing(&mut t, "header, sync");
        Ok(())
    }
}

/// The encoded integrity table of `path[208..check_end]` (SHA-1 per chunk), its chunks hashed on
/// several threads: the same bytes as `wim_format::integrity::calculate_file` + `encode`.
fn integrity_table_parallel(path: &Path, check_end: u64, chunk_size: u32) -> Result<Vec<u8>> {
    const HEADER: u64 = HEADER_SIZE as u64;
    let checked = check_end.checked_sub(HEADER).ok_or_else(|| anyhow!("integrity range ends inside the header"))?;
    let chunk = u64::from(chunk_size);
    let count = usize::try_from(checked.div_ceil(chunk))?;
    let f = File::open(path)?;
    let digests: Vec<std::sync::Mutex<Option<std::io::Result<[u8; 20]>>>> = (0..count).map(|_| std::sync::Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let threads = threads(false).min(count.max(1));
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(crate::prio::inherit(|| {
                let mut buf = vec![0u8; chunk_size as usize];
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= count {
                        break;
                    }
                    let start = i as u64 * chunk;
                    let len = (checked - start).min(chunk) as usize;
                    let r = f.read_exact_at(&mut buf[..len], HEADER + start).map(|()| Sha1::digest(&buf[..len]).into());
                    *digests[i].lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(r);
                }
            }));
        }
    });
    let size = 12 + count * 20;
    let mut b = Vec::with_capacity(size);
    b.extend_from_slice(&u32::try_from(size)?.to_le_bytes());
    b.extend_from_slice(&u32::try_from(count)?.to_le_bytes());
    b.extend_from_slice(&chunk_size.to_le_bytes());
    for d in digests {
        let d = d.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner).ok_or_else(|| anyhow!("integrity chunk not hashed"))?;
        b.extend_from_slice(&d.with_context(|| format!("reading {}", path.display()))?);
    }
    Ok(b)
}

fn gib(b: u64) -> f64 {
    b as f64 / (1u64 << 30) as f64
}

fn view<'v>(views: &'v mut HashMap<usize, View>, sources: &[&Wim], s: usize) -> Result<&'v mut View> {
    Ok(match views.entry(s) {
        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::hash_map::Entry::Vacant(e) => {
            let w = sources[s];
            e.insert((w.view()?, File::open(w.path())?, crate::native::SolidCache::default()))
        }
    })
}

fn read_file_checked(path: &Path, size: u64, hash: &[u8; 20]) -> Result<Vec<u8>> {
    let data = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    if data.len() as u64 != size || <[u8; 20]>::from(Sha1::digest(&data)) != *hash {
        bail!("{} changed while the image was written", path.display());
    }
    Ok(data)
}

/// `helpers`: threads the blob's chunks may use (its own one included), asked when it is compressed.
fn make_piece(b: &Blob, codec: Codec, sources: &[&Wim], views: &mut HashMap<usize, View>, helpers: impl Fn() -> usize) -> Result<Piece> {
    let data = match &b.src {
        BlobSrc::Wim(s) => {
            let lb = sources[*s].lookup().find(&b.hash).ok_or_else(|| anyhow!("blob {} is missing", hex(&b.hash)))?;
            let r = &sources[*s].lookup().resources[lb.resource_index];
            let same = !r.solid
                && !sources[*s].is_pipable()
                && r.header.flags & FLAG_COMPRESSED != 0
                && r.compression_code == codec.kind as u32
                && r.chunk_size == codec.chunk
                && lb.offset == 0
                && r.uncompressed_size == lb.size;
            let (header, size_in_wim, offset) = (r.header, r.header.size_in_wim, r.header.offset_in_wim);
            let (archive, file, cache) = view(views, sources, *s)?;
            if same {
                let mut bytes = vec![0u8; size_in_wim as usize];
                file.read_exact_at(&mut bytes, offset)?;
                let header = ResourceHeader { size_in_wim, flags: header.flags & !(FLAG_METADATA | FLAG_SOLID), offset_in_wim: 0, uncompressed_size: lb.size };
                return Ok(Piece { bytes, header });
            }
            sources[*s].read_blob_cached(archive, file, cache, &b.hash).with_context(|| format!("cannot read blob {}", hex(&b.hash)))?
        }
        BlobSrc::File(p) => read_file_checked(p, b.size, &b.hash)?,
    };
    let enc = encode_ordinary(&data, codec, helpers())?;
    Ok(Piece { bytes: enc.bytes, header: enc.header })
}

/// A compressed chunk (None: stored raw) as `encode_resource` wants it.
type ChunkResult = Result<Option<Vec<u8>>, ParseError>;

/// Blobs from this size have their chunks compressed on several threads (one big file otherwise
/// keeps a single worker busy at the end of a commit).
const SPLIT_BLOB: usize = 4 << 20;

/// `encode_resource` of one blob; a big blob's chunks are compressed ahead in parallel and handed to
/// it in order (each chunk is compressed on its own, so the bytes are the same).
fn encode_ordinary(data: &[u8], codec: Codec, helpers: usize) -> Result<wim_format::resource_write::EncodedResource> {
    let cs = codec.chunk as usize;
    if data.len() < SPLIT_BLOB || helpers < 2 || codec.kind == C::None || cs == 0 || !codec.chunk.is_power_of_two() {
        return encode_resource(data, codec.kind, codec.chunk, ResourceLayout::Ordinary, |k, c| compress_chunk(k, codec.chunk, codec.level, c)).map_err(pe);
    }
    let n = data.len().div_ceil(cs);
    let done: Vec<std::sync::Mutex<Option<ChunkResult>>> = (0..n).map(|_| std::sync::Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|sc| {
        for _ in 0..helpers.min(n / 16).max(1) {
            sc.spawn(crate::prio::inherit(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    let c = &data[i * cs..((i + 1) * cs).min(data.len())];
                    let r = compress_chunk(codec.kind, codec.chunk, codec.level, c);
                    *done[i].lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(r);
                }
            }));
        }
    });
    let mut ahead = done.into_iter();
    encode_resource(data, codec.kind, codec.chunk, ResourceLayout::Ordinary, |_, _| {
        ahead.next().and_then(|m| m.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner)).ok_or(ParseError::InvalidParam)?
    })
    .map_err(pe)
}

fn read_range(b: &Blob, range: std::ops::Range<u64>, sources: &[&Wim], views: &mut HashMap<usize, View>, out: &mut Vec<u8>) -> Result<()> {
    match &b.src {
        BlobSrc::Wim(s) => {
            let (archive, _, _) = view(views, sources, *s)?;
            let bytes = crate::native::read_blob_range(archive, &b.hash, range).with_context(|| format!("cannot read blob {}", hex(&b.hash)))?;
            out.extend_from_slice(&bytes);
        }
        // Only the size is rechecked here: solid chunks read blobs piecewise, so the hash computed
        // at commit is not recomputed (workspace files are private to the job).
        BlobSrc::File(p) => {
            let f = File::open(p).with_context(|| format!("cannot read {}", p.display()))?;
            if f.metadata()?.len() != b.size {
                bail!("{} changed while the image was written", p.display());
            }
            let start = out.len();
            out.resize(start + (range.end - range.start) as usize, 0);
            f.read_exact_at(&mut out[start..], range.start)?;
        }
    }
    Ok(())
}

/// Counts the blob references of an image (one per dentry stream) and remembers a file name.
pub fn image_refs(meta: &Metadata<'_>, refs: &mut HashMap<[u8; 20], (u32, String)>) {
    for i in 0..meta.nodes.len() {
        let Some(e) = meta.inode_entry(i) else { continue };
        for s in &e.streams {
            if s.hash != [0; 20] {
                let r = refs.entry(s.hash).or_insert_with(|| (0, crate::native::wim_name(meta.nodes[i].entry.name).unwrap_or_default()));
                r.0 += 1;
            }
        }
    }
}

/// Exports one image of `src` into a new WIM/ESD `dest` (like `wimlib-imagex export … --check`).
pub fn export(src: &Path, index: u32, dest: &Path, compression: Compression, log: Log) -> Result<()> {
    export_images(src, &[index], dest, compression, log)
}

/// Exports the given images (in this order) into a new archive; `&[]` exports all of them.
pub fn export_images(src: &Path, indices: &[u32], dest: &Path, compression: Compression, log: Log) -> Result<()> {
    export_images_level(src, indices, dest, compression, None, log)
}

/// `export_images` with another compression level than the codec's default (wimlib's 1-100 scale;
/// lower is faster and larger).
pub fn export_images_level(src: &Path, indices: &[u32], dest: &Path, compression: Compression, level: Option<u32>, log: Log) -> Result<()> {
    let wim = Wim::open(src)?;
    let all: Vec<u32> = (1..=wim.image_count()).collect();
    let indices = if indices.is_empty() { &all[..] } else { indices };
    let mut raws = Vec::with_capacity(indices.len());
    let mut refs = HashMap::new();
    for &index in indices {
        if index == 0 || index > wim.image_count() {
            bail!("{} has no image {index}", src.display());
        }
        let raw = wim.metadata(index)?;
        image_refs(&Metadata::parse(&raw).map_err(pe)?, &mut refs);
        raws.push(raw);
    }
    let mut blobs = Vec::with_capacity(refs.len());
    for (hash, (n, name)) in refs {
        let lb = wim.lookup().find(&hash).ok_or_else(|| anyhow!("blob {} ({name}) is missing from {}", hex(&hash), src.display()))?;
        blobs.push(Blob { hash, size: lb.size, src: BlobSrc::Wim(0), refs: n, sort_key: sort_key(&name) });
    }
    let xml = wim.xml()?.select_images(indices).map_err(pe)?;
    let boot = indices.iter().position(|&i| i == wim.header().boot_index).map(|p| p as u32 + 1).unwrap_or(0);
    let mut codec = Codec::of(compression);
    if let Some(l) = level {
        if !(1..=100).contains(&l) {
            bail!("compression level {l} is not in 1-100");
        }
        codec.level = l;
    }
    let what = if indices.len() == 1 { format!("image {}", indices[0]) } else { format!("{} images", indices.len()) };
    log(&format!("Exporting {what} of {} to {} ({:?}{})", src.display(), dest.display(), codec.kind, if codec.solid { ", solid" } else { "" }));
    let sources = [&wim];
    // created outside the cleanup below: an existing dest must be refused, never removed
    let mut w = WimWriter::create(dest, codec, &sources)?;
    let r = (|| {
        w.write_blobs(blobs, log)?;
        for raw in &raws {
            w.add_metadata(raw)?;
        }
        w.finish(xml, boot, true)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    r
}

impl Wim {
    /// The XML data of the archive.
    pub fn xml(&self) -> Result<XmlInfo> {
        let h = &self.header().xml_data;
        if h.flags & FLAG_COMPRESSED != 0 {
            bail!("compressed XML data is not supported");
        }
        let mut bytes = vec![0u8; h.size_in_wim as usize];
        File::open(self.path())?.read_exact_at(&mut bytes, h.offset_in_wim)?;
        XmlInfo::parse_utf16le(&bytes).map_err(pe)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn integrity_table_parallel_matches_wim_format() {
        let dir = std::env::temp_dir().join(format!("lean11-integrity-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.bin");
        let data: Vec<u8> = (0..300_007u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        for (end, chunk) in [(300_007u64, 4096u32), (250_000, 65536), (209, 4096), (300_007, 1 << 20)] {
            let mut f = std::fs::File::open(&p).unwrap();
            let want = wim_format::integrity::calculate_file(&mut f, end, chunk, |_, _| Ok(())).unwrap().encode().unwrap();
            assert_eq!(super::integrity_table_parallel(&p, end, chunk).unwrap(), want, "end {end} chunk {chunk}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn encode_ordinary_parallel_matches_serial() {
        use wim_format::resource::ResourceLayout;
        use wim_format::resource_write::encode_resource;
        // compressible but not trivial, with a short last chunk
        let data: Vec<u8> = (0..(super::SPLIT_BLOB + 12_345) as u32).map(|i| ((i / 7) ^ (i.wrapping_mul(31) >> 9)) as u8).collect();
        for kind in [super::C::Lzx, super::C::Xpress] {
            let codec = super::Codec { kind, chunk: 32768, level: 50, solid: false };
            let par = super::encode_ordinary(&data, codec, 8).unwrap();
            let ser = encode_resource(&data, kind, 32768, ResourceLayout::Ordinary, |k, c| super::compress_chunk(k, 32768, 50, c)).unwrap();
            assert_eq!(par.bytes, ser.bytes);
            assert_eq!(par.header, ser.header);
        }
    }
}
