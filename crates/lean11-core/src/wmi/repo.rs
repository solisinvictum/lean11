//! WMI (CIM) repository files `OBJECTS.DATA`, `INDEX.BTR`, `MAPPING1-3.MAP`: loader and byte-exact
//! writer of the repository driver's write path (`repdrvfs.dll` of the servicing stack).
//!
//! Layers (bottom up), all of them replayed exactly as the driver does so that a repository that is
//! loaded and saved again is byte-identical and a replayed MOF installation reproduces the driver's
//! physical layout:
//! - map files: two sections each (OBJECTS.DATA map, INDEX.BTR map), three files written round robin
//!   at every checkpoint; page CRC = `~CRC32` over 16 sampled bytes ([`page_crc`]),
//! - page file (`CPageFile`): logical pages, copy-on-write physical pages, free lists with ages,
//!   transactions (commit) and checkpoints (flush),
//! - data page heap (`CVarObjHeap`): TOC pages, multi-page objects,
//! - B-tree index (`CBTree` / `SIdxKeyTable`): string pool pages, insert with split, key removal,
//! - object level (`CObjectHeap`): puts and deletes of classes, instances (`KI_` primary key, `CI_`
//!   link key) and instance reference records (`R_`/`IR_`), class relationship keys.
//!
//! The public entry point is [`Repository`]: open a directory, apply [`Unit`]s (one unit = one MOF
//! file) and save. Record ids come from the caller (explicitly per put or through a generator
//! closure), they are random in the real driver.
//!
//! This is a port of the verified Python model `scripts/re/wmi_repwrite.py` (findings:
//! `docs/re/wmi-repository-writer.md`). Bytes the driver leaves uninitialised (rest of a fresh page,
//! stale heap bytes) are modelled as zero, so a replay differs from a real run in those bytes only.
//! Not modelled (as in the Python model): B-tree underflow handling (merge / steal), deleting inner
//! keys, objects of size 0, creating new class relationship keys.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail, ensure};

// ---------------------------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------------------------

/// Size of every page of OBJECTS.DATA and INDEX.BTR.
const PAGE: usize = 0x2000;
/// Names of the three map files; the index is the "slot" of a checkpoint.
const MAP_NAMES: [&str; 3] = ["MAPPING1.MAP", "MAPPING2.MAP", "MAPPING3.MAP"];
const DATA_NAME: &str = "OBJECTS.DATA";
const INDEX_NAME: &str = "INDEX.BTR";

/// Free-page age after which a page may be reused (`FREE_PAGE_AGE_INIT_VALUE`, default of the registry
/// value `CheckPointValue`); pages freed from a checkpointed state are not reusable in this run.
const AGE_INIT: u32 = 5;
/// Flag bit 31: written in this transaction; bit 30: written since the last checkpoint.
const F31: u32 = 0x8000_0000;
const F30: u32 = 0x4000_0000;
const MASK: u32 = 0x3FFF_FFFF;
/// Physical page value of a free logical page / of a logical page that has no physical page yet.
const NOPHYS: u32 = 0xFFFF_FFFF;
const UNASSIGNED: u32 = 0xFFFF_FFFE;
/// Child pointer of a leaf key.
const NO_CHILD: u32 = 0xFFFF_FFFF;
/// Largest object that fits into a single data page; bigger objects span several pages.
const MAX_SINGLE: usize = 0x1FE0;

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------

fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn wr32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

/// Bounds-checked little-endian reader.
struct Reader<'a> {
    b: &'a [u8],
    o: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, o: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .o
            .checked_add(n)
            .filter(|&e| e <= self.b.len())
            .ok_or_else(|| anyhow!("truncated data at offset {}", self.o))?;
        let s = &self.b[self.o..end];
        self.o = end;
        Ok(s)
    }

    fn u32(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u16(&mut self) -> Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
}

/// Index strings are single-byte (latin1) text.
fn latin1(s: &str) -> Result<Vec<u8>> {
    s.chars()
        .map(|c| u8::try_from(u32::from(c)).map_err(|_| anyhow!("character {c:?} is not latin1")))
        .collect()
}

fn from_latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

fn read_pages(path: &Path) -> Result<Vec<Vec<u8>>> {
    let b = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        b.len() % PAGE == 0,
        "{} is not a multiple of the page size",
        path.display()
    );
    Ok(b.chunks(PAGE).map(<[u8]>::to_vec).collect())
}

// ---------------------------------------------------------------------------------------------
// CRC
// ---------------------------------------------------------------------------------------------

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// CRC32 register update (standard table, no final inversion).
fn crc_update(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c = CRC_TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    c
}

/// Page checksum stored in the map files: `~CRC32` over the 16 sampled bytes `page[0]`,
/// `page[0x200]` ... `page[0x1E00]` (`CreateCRC32` with `g_dwCRCSkipSize` 0x200).
///
/// `page` must hold a full 0x2000-byte page.
pub fn page_crc(page: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFF;
    for o in (0..PAGE).step_by(0x200) {
        c = crc_update(c, &page[o..o + 1]);
    }
    !c
}

// ---------------------------------------------------------------------------------------------
// Map files
// ---------------------------------------------------------------------------------------------

/// One map section (0 = OBJECTS.DATA, 1 = INDEX.BTR).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Section {
    version: u32,
    first_id: u32,
    second_id: u32,
    phys_count: u32,
    /// `[phys, crc, free_space, used_space, first_id, second_id]` per logical page.
    entries: Vec<[u32; 6]>,
    /// Free physical pages in file order.
    free: Vec<u32>,
}

impl Section {
    fn parse(r: &mut Reader) -> Result<Section> {
        ensure!(r.u32()? == 0xABCD, "bad map section magic");
        let version = r.u32()?;
        let first_id = r.u32()?;
        let second_id = r.u32()?;
        let phys_count = r.u32()?;
        let n = r.u32()? as usize;
        let mut entries = Vec::new();
        for _ in 0..n {
            let mut e = [0u32; 6];
            for w in e.iter_mut() {
                *w = r.u32()?;
            }
            entries.push(e);
        }
        let fc = r.u32()? as usize;
        let mut free = Vec::new();
        for _ in 0..fc {
            free.push(r.u32()?);
        }
        ensure!(r.u32()? == 0xDCBA, "bad map section trailer");
        Ok(Section { version, first_id, second_id, phys_count, entries, free })
    }

    fn dump(&self, out: &mut Vec<u8>) {
        for v in [0xABCD, self.version, self.first_id, self.second_id, self.phys_count] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            for w in e {
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
        out.extend_from_slice(&(self.free.len() as u32).to_le_bytes());
        for p in &self.free {
            out.extend_from_slice(&p.to_le_bytes());
        }
        out.extend_from_slice(&0xDCBAu32.to_le_bytes());
    }
}

/// One `MAPPINGn.MAP` file: both sections and the shutdown flag.
#[derive(Clone, Debug, PartialEq, Eq)]
struct MapFile {
    secs: [Section; 2],
    shutdown: u32,
}

impl MapFile {
    fn parse(b: &[u8]) -> Result<MapFile> {
        let mut r = Reader::new(b);
        let s0 = Section::parse(&mut r)?;
        let s1 = Section::parse(&mut r)?;
        let shutdown = r.u32()?;
        ensure!(r.o == b.len(), "trailing bytes after the map file");
        Ok(MapFile { secs: [s0, s1], shutdown })
    }

    fn dump(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.secs[0].dump(&mut out);
        self.secs[1].dump(&mut out);
        out.extend_from_slice(&self.shutdown.to_le_bytes());
        out
    }
}

/// The five files as loaded, before the engine takes them over.
struct RawRepo {
    maps: [MapFile; 3],
    data: Vec<Vec<u8>>,
    index: Vec<Vec<u8>>,
}

impl RawRepo {
    fn load(dir: &Path) -> Result<RawRepo> {
        let mut maps = Vec::new();
        for n in MAP_NAMES {
            let b = std::fs::read(dir.join(n)).with_context(|| format!("reading {n}"))?;
            maps.push(MapFile::parse(&b).with_context(|| format!("parsing {n}"))?);
        }
        let maps: [MapFile; 3] = maps.try_into().map_err(|_| anyhow!("map file count"))?;
        Ok(RawRepo {
            maps,
            data: read_pages(&dir.join(DATA_NAME))?,
            index: read_pages(&dir.join(INDEX_NAME))?,
        })
    }

    /// Slot of the current map file (highest OBJECTS.DATA section version, first one wins).
    fn current(&self) -> usize {
        let mut cur = 0;
        for i in 1..3 {
            if self.maps[i].secs[0].version > self.maps[cur].secs[0].version {
                cur = i;
            }
        }
        cur
    }
}

// ---------------------------------------------------------------------------------------------
// Physical page file (CPageFile)
// ---------------------------------------------------------------------------------------------

/// One map section together with its file: copy-on-write physical pages, free lists with ages.
struct PageFile {
    s: Section,
    /// Physical pages of the file (modified at flush).
    file: Vec<Vec<u8>>,
    /// Free physical pages with their age (only age 0 is reusable).
    free: Vec<(u32, u32)>,
    /// Free logical pages.
    freel: Vec<u32>,
    /// Next physical page past the end of the file.
    next_new: u32,
    /// Old physical pages released at commit (written since the last checkpoint).
    pending: Vec<u32>,
    /// Pages written but not yet flushed: physical -> (logical, content).
    dirty: BTreeMap<u32, (u32, Vec<u8>)>,
    /// Checkpoint counter (header first_id).
    counter: u32,
}

impl PageFile {
    fn new(sec: &Section, pages: Vec<Vec<u8>>, counter: u32) -> PageFile {
        PageFile {
            s: sec.clone(),
            file: pages,
            // ReadMap pushes age 0 for every free page found in the file.
            free: sec.free.iter().map(|&p| (p, 0)).collect(),
            freel: sec
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e[0] == NOPHYS)
                .map(|(i, _)| i as u32)
                .collect(),
            next_new: sec.phys_count,
            pending: Vec::new(),
            dirty: BTreeMap::new(),
            counter,
        }
    }

    /// Number of logical pages.
    fn n(&self) -> usize {
        self.s.entries.len()
    }

    /// Current content of logical page `l` (dirty copy first, then the file; unwritten = zeros).
    fn get(&self, l: u32) -> Result<Vec<u8>> {
        let e = self
            .s
            .entries
            .get(l as usize)
            .ok_or_else(|| anyhow!("logical page {l} out of range"))?;
        let ph = e[0] & MASK;
        if let Some((_, b)) = self.dirty.get(&ph) {
            return Ok(b.clone());
        }
        Ok(self.file.get(ph as usize).cloned().unwrap_or_else(|| vec![0; PAGE]))
    }

    /// `AllocPhysPage`: smallest free page with age 0, else extend the file.
    fn alloc_phys(&mut self) -> u32 {
        let mut best: Option<usize> = None;
        for (i, &(p, a)) in self.free.iter().enumerate() {
            if a == 0 && best.is_none_or(|b| p < self.free[b].0) {
                best = Some(i);
            }
        }
        match best {
            Some(i) => self.free.remove(i).0,
            None => {
                let p = self.next_new;
                self.next_new += 1;
                p
            }
        }
    }

    /// `PutPage`: a logical page gets a new physical page on its first write per transaction.
    fn put(&mut self, l: u32, buf: Vec<u8>) -> Result<()> {
        ensure!(buf.len() == PAGE, "page buffer has the wrong size");
        let old = self
            .s
            .entries
            .get(l as usize)
            .ok_or_else(|| anyhow!("logical page {l} out of range"))?[0];
        ensure!(old != NOPHYS, "write to freed logical page {l}");
        if old != UNASSIGNED && old & F31 != 0 {
            self.dirty.insert(old & MASK, (l, buf));
            return Ok(());
        }
        let p = self.alloc_phys();
        self.s.entries[l as usize][0] = p | F31;
        self.dirty.insert(p, (l, buf));
        if old != UNASSIGNED {
            if old & F30 != 0 {
                self.pending.push(old & MASK);
            } else {
                self.free.push((old & MASK, AGE_INIT));
                self.dirty.remove(&(old & MASK));
            }
        }
        Ok(())
    }

    /// Release a logical page (and its physical page).
    fn free_page(&mut self, l: u32) -> Result<()> {
        let e = self
            .s
            .entries
            .get_mut(l as usize)
            .ok_or_else(|| anyhow!("logical page {l} out of range"))?;
        let old = e[0];
        ensure!(old != NOPHYS, "logical page {l} is already free");
        e[0] = NOPHYS;
        self.freel.push(l);
        if old == UNASSIGNED {
            return Ok(());
        }
        if old & F31 != 0 {
            self.free.push((old & MASK, 0));
        } else if old & F30 != 0 {
            self.pending.push(old & MASK);
        } else {
            self.free.push((old & MASK, AGE_INIT));
        }
        self.dirty.remove(&(old & MASK));
        Ok(())
    }

    /// `NewPage` / `ReclaimLogicalPages`: one page = last free logical page, several = a contiguous
    /// run of free pages, otherwise append. Returns the first logical page.
    fn new_pages(&mut self, cnt: usize) -> u32 {
        let mut start: Option<u32> = None;
        if self.freel.len() >= cnt {
            if cnt == 1 {
                start = self.freel.pop();
            } else {
                self.freel.sort_unstable();
                let (mut run, mut st, mut i) = (1usize, 0usize, 0usize);
                while i + 1 < self.freel.len() {
                    if self.freel[i] + 1 != self.freel[i + 1] {
                        st = i + 1;
                        run = 1;
                    } else {
                        run += 1;
                    }
                    if run == cnt {
                        start = Some(self.freel[st]);
                        drop(self.freel.drain(st..st + cnt));
                        break;
                    }
                    i += 1;
                }
            }
        }
        if let Some(s) = start {
            for j in 0..cnt {
                self.s.entries[s as usize + j][0] = UNASSIGNED;
            }
            return s;
        }
        let s = self.n() as u32;
        for _ in 0..cnt {
            self.s.entries.push([UNASSIGNED, 0, 0, 0, 0, 0]);
        }
        s
    }

    /// End of a transaction: written pages become "written since the checkpoint", released old
    /// pages enter the free list with age 0 (pending list processed backwards).
    fn commit(&mut self) {
        for e in self.s.entries.iter_mut() {
            if e[0] != NOPHYS && e[0] != UNASSIGNED && e[0] & F31 != 0 {
                e[0] = (e[0] & MASK) | F30;
            }
        }
        while let Some(p) = self.pending.pop() {
            self.free.push((p, 0));
        }
    }

    /// `Trans_Checkpoint`: write the dirty pages (CRC, second_id), clear the flags, age the free pages.
    fn flush(&mut self) {
        let dirty = std::mem::take(&mut self.dirty);
        for (ph, (l, buf)) in dirty {
            while self.file.len() <= ph as usize {
                self.file.push(vec![0; PAGE]);
            }
            // (a logical page that moved to another physical page in a later transaction leaves its
            // previous buffer here: that one is written to its old page, but the map entry describes
            // the page the logical page points to now)
            let e = &mut self.s.entries[l as usize];
            if e[0] & MASK == ph {
                e[1] = page_crc(&buf);
                e[5] = self.counter;
            }
            self.file[ph as usize] = buf;
        }
        for e in self.s.entries.iter_mut() {
            if e[0] != NOPHYS && e[0] != UNASSIGNED {
                e[0] &= MASK;
            }
        }
        for f in self.free.iter_mut() {
            f.1 = f.1.saturating_sub(1);
        }
    }

    /// The section as `WriteFullMap` writes it.
    fn map_section(&self, version: u32) -> Section {
        let mut s = self.s.clone();
        s.version = version;
        s.first_id = self.counter;
        s.second_id = self.counter - 1;
        s.phys_count = self.next_new.max(self.file.len() as u32);
        for e in s.entries.iter_mut() {
            e[4] = self.counter;
        }
        s.free = self.free.iter().map(|&(p, _)| p).collect();
        s
    }

    /// File image: all physical pages, missing ones as zeros.
    /// Logical pages whose physical page does not match the CRC of the map entry (after a flush).
    fn bad_crcs(&self) -> Vec<u32> {
        let zero = vec![0u8; PAGE];
        self.s
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e[0] != NOPHYS && e[0] != UNASSIGNED)
            .filter(|(_, e)| page_crc(self.file.get((e[0] & MASK) as usize).unwrap_or(&zero)) != e[1])
            .map(|(l, _)| l as u32)
            .collect()
    }

    fn image(&self) -> Vec<u8> {
        let n = self.file.len().max(self.next_new as usize);
        let mut out = Vec::with_capacity(n * PAGE);
        for i in 0..n {
            match self.file.get(i) {
                Some(p) => out.extend_from_slice(p),
                None => out.resize(out.len() + PAGE, 0),
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Data page heap (CVarObjHeap)
// ---------------------------------------------------------------------------------------------

/// Number of TOC entries of a page (entries are 16 bytes: rid, offset, size, 0; zero rid ends it).
fn toc_len(buf: &[u8]) -> Result<usize> {
    let mut n = 0;
    while n < PAGE / 16 && rd32(buf, 16 * n) != 0 {
        n += 1;
    }
    ensure!(n < PAGE / 16, "data page TOC has no terminator");
    Ok(n)
}

/// `AllocateFromPage`: append a TOC entry at the end of the TOC (all offsets +0x10) and place the
/// object behind the last one. Returns the object offset.
fn page_alloc(buf: &mut [u8], rid: u32, data: &[u8]) -> Result<usize> {
    let n = toc_len(buf)?;
    let mut last_off = i64::from(rd32(buf, 4));
    let mut last_size = 0i64;
    for i in 0..n {
        let o = 16 * i;
        let off = rd32(buf, o + 4).wrapping_add(0x10);
        wr32(buf, o + 4, off);
        last_size = i64::from(rd32(buf, o + 8));
        last_off = i64::from(off);
    }
    let ln = if n > 0 { last_size - i64::from(rd32(buf, 4)) + last_off + 0x10 } else { 0x10 };
    ensure!(ln >= 0 && 16 * (n + 1) + ln as usize <= PAGE, "data page overflow in AllocateFromPage");
    let ln = ln as usize;
    buf.copy_within(16 * n..16 * n + ln, 16 * (n + 1));
    let off = if last_off == 0 { 0x20 } else { (last_off + last_size) as usize };
    ensure!(off + data.len() <= PAGE, "object does not fit into the data page");
    wr32(buf, 16 * n, rid);
    wr32(buf, 16 * n + 4, off as u32);
    wr32(buf, 16 * n + 8, data.len() as u32);
    buf[off..off + data.len()].copy_from_slice(data);
    Ok(off)
}

/// `RemoveFromPage`: drop the TOC entry and compact the data; stale bytes behind the data stay.
/// Returns the removed object's size, `None` if the rid is not in the page.
fn page_remove(buf: &mut [u8], rid: u32) -> Result<Option<u32>> {
    let n = toc_len(buf)?;
    let mut found = None;
    for j in 0..n {
        if rd32(buf, 16 * j) == rid {
            found = Some((j, rd32(buf, 16 * j + 4) as usize, rd32(buf, 16 * j + 8) as usize));
            break;
        }
    }
    let Some((k, rem_off, rem_size)) = found else {
        return Ok(None);
    };
    for j in 0..n {
        let o = 16 * j;
        if j < k {
            wr32(buf, o + 4, rd32(buf, o + 4).wrapping_sub(0x10));
        } else if j > k {
            let q = 16 * (j - 1);
            let (a, b, c, d) = (rd32(buf, o), rd32(buf, o + 4), rd32(buf, o + 8), rd32(buf, o + 12));
            wr32(buf, q, a);
            wr32(buf, q + 4, b.wrapping_sub(rem_size as u32 + 0x10));
            wr32(buf, q + 8, c);
            wr32(buf, q + 12, d);
        }
    }
    buf[16 * (n - 1)..16 * n].fill(0);
    if k != 0 {
        let fo = rd32(buf, 4) as usize;
        let ln = rem_off as i64 - fo as i64 - 0x10;
        ensure!(ln >= 0 && fo + 0x10 + ln as usize <= PAGE, "corrupt data page in RemoveFromPage");
        let ln = ln as usize;
        buf.copy_within(fo + 0x10..fo + 0x10 + ln, fo);
    }
    if rd32(buf, 16 * k) != 0 {
        let so = rd32(buf, 16 * k + 4) as usize;
        let lo = rd32(buf, 16 * (n - 2) + 4) as i64;
        let ls = rd32(buf, 16 * (n - 2) + 8) as i64;
        let ln = lo + ls - so as i64;
        let src = rem_off + rem_size;
        ensure!(ln >= 0 && src + ln as usize <= PAGE, "corrupt data page in RemoveFromPage");
        let ln = ln as usize;
        buf.copy_within(src..src + ln, so);
    }
    Ok(Some(rem_size as u32))
}

/// End of the last TOC object (`ValidatePageFreeSpace`).
fn page_end(buf: &[u8]) -> usize {
    let mut end = 0x10usize.max(rd32(buf, 8) as usize + rd32(buf, 4) as usize);
    let mut n = 0;
    while n < PAGE / 16 && rd32(buf, 16 * n) != 0 {
        end = rd32(buf, 16 * n + 8) as usize + rd32(buf, 16 * n + 4) as usize;
        n += 1;
    }
    end
}

/// Variable object heap on the OBJECTS.DATA page file.
struct Heap {
    pf: PageFile,
    /// Cyclic search cursor of `WriteNewBuffer` (start value unknown, assumed 0).
    cursor: usize,
}

impl Heap {
    /// Read the object `rid` of logical page `page` (`size` selects the multi-page layout).
    fn read(&self, page: u32, rid: u32, size: u32) -> Result<Vec<u8>> {
        let b = self.pf.get(page)?;
        if rid == 1 && size as usize > MAX_SINGLE {
            let size = size as usize;
            let mut out = b[0x20..PAGE].to_vec();
            let mut i = 1u32;
            while out.len() < size {
                out.extend_from_slice(&self.pf.get(page + i)?);
                i += 1;
            }
            out.truncate(size);
            return Ok(out);
        }
        for i in 0..PAGE / 16 {
            let r = rd32(&b, 16 * i);
            if r == 0 {
                break;
            }
            if r == rid {
                let (o, s) = (rd32(&b, 16 * i + 4) as usize, rd32(&b, 16 * i + 8) as usize);
                ensure!(o + s <= PAGE, "TOC entry of page {page} points outside the page");
                return Ok(b[o..o + s].to_vec());
            }
        }
        bail!("object {rid} not found in data page {page}")
    }

    /// `WriteNewBuffer`: returns `(logical page, rid)` of the stored object.
    fn write_new(&mut self, data: &[u8], rid: u32) -> Result<(u32, u32)> {
        let size = data.len();
        if size > MAX_SINGLE {
            let cnt = ((size + 0x20) >> 13) + 1;
            let l0 = self.pf.new_pages(cnt);
            let mut done = 0usize;
            for j in 0..cnt {
                let mut buf = vec![0u8; PAGE];
                if j == 0 {
                    wr32(&mut buf, 0, 1);
                    wr32(&mut buf, 4, 0x20);
                    wr32(&mut buf, 8, size as u32);
                    buf[0x20..PAGE].copy_from_slice(&data[..MAX_SINGLE]);
                    done = MAX_SINGLE;
                } else {
                    let ch = &data[done..(done + PAGE).min(size)];
                    buf[..ch.len()].copy_from_slice(ch);
                    done += ch.len();
                }
                self.pf.put(l0 + j as u32, buf)?;
                self.pf.s.entries[l0 as usize + j][2] = 0;
            }
            return Ok((l0, 1));
        }
        let n = self.pf.n();
        for i in 0..n {
            let idx = (self.cursor + i) % n;
            let e = self.pf.s.entries[idx];
            if e[0] != NOPHYS && e[2] as usize >= size + 0x10 {
                let mut buf = self.pf.get(idx as u32)?;
                ensure!(
                    e[2] as i64 == PAGE as i64 - page_end(&buf) as i64,
                    "free space of data page {idx} does not match its content"
                );
                page_alloc(&mut buf, rid, data)?;
                self.pf.put(idx as u32, buf)?;
                self.pf.s.entries[idx][2] -= (size + 0x10) as u32;
                self.cursor = idx;
                return Ok((idx as u32, rid));
            }
        }
        let idx = self.pf.new_pages(1);
        self.pf.s.entries[idx as usize][2] = 0x1FF0;
        let mut buf = vec![0u8; PAGE];
        page_alloc(&mut buf, rid, data)?;
        self.pf.put(idx, buf)?;
        self.pf.s.entries[idx as usize][2] -= (size + 0x10) as u32;
        self.cursor = idx as usize;
        Ok((idx, rid))
    }

    /// `DeleteBuffer`: remove the object from its page (a multi-page object frees all its pages).
    fn delete(&mut self, page: u32, rid: u32) -> Result<()> {
        let mut buf = self.pf.get(page)?;
        if rd32(&buf, 8) as usize > MAX_SINGLE {
            let cnt = ((rd32(&buf, 8) as usize + 0x20) >> 13) + 1;
            for j in 0..cnt {
                self.pf.free_page(page + j as u32)?;
            }
            self.cursor = page as usize;
            return Ok(());
        }
        let sz = page_remove(&mut buf, rid)?
            .ok_or_else(|| anyhow!("object {rid} not in data page {page}"))?;
        self.pf.s.entries[page as usize][2] += sz + 0x10;
        self.pf.put(page, buf)?;
        self.cursor = page as usize;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Index page (SIdxKeyTable)
// ---------------------------------------------------------------------------------------------

/// INDEX.BTR page: `0xACCC, id, 0, 0, n | unk[n] | child[n+1] | kdef[n] | definitions | string pool |
/// uninitialised rest`. A key is a list of token strings (joined with `\`); the definitions table
/// holds `count, token index...` per key and `kdef` is the word offset of a key's definition.
#[derive(Clone, Debug)]
struct IndexPage {
    /// Page bytes the encoder writes over (keeps the stale rest).
    raw: Vec<u8>,
    pid: u32,
    z: [u32; 2],
    unk: Vec<u32>,
    child: Vec<u32>,
    /// Child buffer slots past `child` (`n + 1` ..): what `RemoveKey` left there; slots not listed
    /// hold `NO_CHILD` (`MapFromPage` and the reallocation fill fresh slots with it). `AddKey` at the
    /// end reads the next slot instead of copying a child.
    tail: Vec<u32>,
    kdef: Vec<u16>,
    words: Vec<u16>,
    /// Sorted offsets of the pool strings into `data`.
    offs: Vec<u16>,
    /// Pool string data (NUL terminated strings, in insertion order).
    data: Vec<u8>,
}

impl IndexPage {
    /// Empty page (`SIdxKeyTable::Create`).
    fn new(pid: u32) -> IndexPage {
        IndexPage {
            raw: vec![0; PAGE],
            pid,
            z: [0, 0],
            unk: Vec::new(),
            child: vec![NO_CHILD],
            tail: Vec::new(),
            kdef: Vec::new(),
            words: Vec::new(),
            offs: Vec::new(),
            data: Vec::new(),
        }
    }

    fn parse(raw: &[u8]) -> Result<IndexPage> {
        ensure!(raw.len() == PAGE, "index page has the wrong size");
        let mut r = Reader::new(raw);
        ensure!(r.u32()? == 0xACCC, "bad index page magic");
        let pid = r.u32()?;
        let z = [r.u32()?, r.u32()?];
        let n = r.u32()? as usize;
        ensure!(n < PAGE, "implausible key count in index page");
        let unk = (0..n).map(|_| r.u32()).collect::<Result<Vec<_>>>()?;
        let child = (0..=n).map(|_| r.u32()).collect::<Result<Vec<_>>>()?;
        let kdef = (0..n).map(|_| r.u16()).collect::<Result<Vec<_>>>()?;
        let dl = r.u16()? as usize;
        let words = (0..dl).map(|_| r.u16()).collect::<Result<Vec<_>>>()?;
        let pc = r.u16()? as usize;
        let offs = (0..pc).map(|_| r.u16()).collect::<Result<Vec<_>>>()?;
        let ln = r.u16()? as usize;
        let data = r.take(ln)?.to_vec();
        for &o in &offs {
            ensure!(
                usize::from(o) < data.len() && data[usize::from(o)..].contains(&0),
                "bad string pool offset in index page"
            );
        }
        for &d in &kdef {
            let d = d as usize;
            ensure!(d < words.len(), "bad key definition offset in index page");
            let c = words[d] as usize;
            ensure!(d + 1 + c <= words.len(), "key definition exceeds the table");
            ensure!(
                words[d + 1..d + 1 + c].iter().all(|&t| (t as usize) < offs.len()),
                "token index outside the string pool"
            );
        }
        Ok(IndexPage { raw: raw.to_vec(), pid, z, unk, child, tail: Vec::new(), kdef, words, offs, data })
    }

    fn n(&self) -> usize {
        self.unk.len()
    }

    /// NUL terminated string at data offset `o`.
    fn cstr(&self, o: usize) -> &[u8] {
        let s = &self.data[o..];
        let e = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        &s[..e]
    }

    /// Key text with `\` separators (`GetKeyAt`).
    fn key(&self, i: usize) -> Vec<u8> {
        let d = self.kdef[i] as usize;
        let c = self.words[d] as usize;
        let mut out = Vec::new();
        for (j, &t) in self.words[d + 1..d + 1 + c].iter().enumerate() {
            if j > 0 {
                out.push(b'\\');
            }
            out.extend_from_slice(self.cstr(self.offs[t as usize] as usize));
        }
        out
    }

    #[cfg(test)]
    fn keys(&self) -> Vec<Vec<u8>> {
        (0..self.n()).map(|i| self.key(i)).collect()
    }

    /// CBTree overflow metric: data + ((n+5)*5 + definition words + pool strings) * 2.
    fn size(&self) -> usize {
        self.data.len() + ((self.n() + 5) * 5 + self.words.len() + self.offs.len()) * 2
    }

    /// `FindKey`: binary search, byte compare of the whole key. `(found, position)`.
    fn find_key(&self, key: &[u8]) -> (bool, usize) {
        let (mut lo, mut hi, mut pos) = (0i64, self.n() as i64 - 1, 0usize);
        while lo <= hi {
            let mid = ((lo + hi) / 2) as usize;
            let k = self.key(mid);
            if key < k.as_slice() {
                hi = mid as i64 - 1;
                pos = mid;
            } else if key == k.as_slice() {
                return (true, mid);
            } else {
                lo = mid as i64 + 1;
                pos = mid + 1;
            }
        }
        (false, pos)
    }

    /// `FindStr`: binary search in the sorted string pool. `(found, position)`.
    fn find_str(&self, s: &[u8]) -> (bool, usize) {
        let (mut lo, mut hi, mut pos) = (0i64, self.offs.len() as i64 - 1, 0usize);
        while lo <= hi {
            let mid = ((lo + hi) / 2) as usize;
            let c = self.cstr(self.offs[mid] as usize);
            if s < c {
                hi = mid as i64 - 1;
                pos = mid;
            } else if s == c {
                return (true, mid);
            } else {
                lo = mid as i64 + 1;
                pos = mid + 1;
            }
        }
        (false, pos)
    }

    /// `AdjustKeyCodes`: token codes >= `p` change by `delta`.
    fn adjust_key_codes(&mut self, p: usize, delta: i32) {
        let mut i = 0;
        while i < self.words.len() {
            let c = self.words[i] as usize;
            for j in i + 1..i + 1 + c {
                if self.words[j] as usize >= p {
                    self.words[j] = (i32::from(self.words[j]) + delta) as u16;
                }
            }
            i += 1 + c;
        }
    }

    /// `AddKey`: strings go into the pool (appended to the data, offsets kept sorted), the definition
    /// is appended to the table, the key is inserted at `pos` (the child at `pos` is duplicated).
    fn add_key(&mut self, key: &[u8], pos: usize, unk: u32) -> Result<()> {
        let mut codes: Vec<usize> = Vec::new();
        for t in key.split(|&c| c == b'\\') {
            let (found, p) = self.find_str(t);
            if found {
                codes.push(p);
                continue;
            }
            ensure!(self.data.len() < 0xFFFF, "string pool overflow");
            self.offs.insert(p, self.data.len() as u16);
            self.data.extend_from_slice(t);
            self.data.push(0);
            if p != self.offs.len() - 1 {
                self.adjust_key_codes(p, 1);
                for c in codes.iter_mut() {
                    if *c >= p {
                        *c += 1;
                    }
                }
            }
            codes.push(p);
        }
        self.kdef.insert(pos, self.words.len() as u16);
        self.words.push(codes.len() as u16);
        self.words.extend(codes.iter().map(|&c| c as u16));
        self.unk.insert(pos, unk);
        // the children from `pos` move up one slot (child[pos] stays); at the end nothing moves and the
        // next buffer slot becomes the last child
        let next = if self.tail.is_empty() { NO_CHILD } else { self.tail.remove(0) };
        if pos + 1 < self.child.len() {
            let c = self.child[pos];
            self.child.insert(pos + 1, c);
        } else {
            self.child.push(next);
        }
        Ok(())
    }

    /// `Cleanup`: drop unreferenced pool strings (lowest index first).
    fn cleanup(&mut self) {
        while !self.offs.is_empty() && !self.words.is_empty() && self.n() > 0 {
            let mut used = vec![false; self.offs.len()];
            let mut i = 0;
            while i < self.words.len() {
                let c = self.words[i] as usize;
                for j in i + 1..i + 1 + c {
                    used[self.words[j] as usize] = true;
                }
                i += 1 + c;
            }
            let Some(k) = used.iter().position(|&u| !u) else {
                return;
            };
            let o = self.offs[k] as usize;
            let ln = self.cstr(o).len() + 1;
            drop(self.data.drain(o..o + ln));
            self.offs.remove(k);
            for x in self.offs.iter_mut() {
                if *x as usize > o {
                    *x -= ln as u16;
                }
            }
            self.adjust_key_codes(k, -1);
        }
        if self.n() == 0 {
            self.offs.clear();
            self.data.clear();
            self.words.clear();
        }
    }

    /// `RemoveKey`: key, unk and left child, its definition, then `Cleanup`. The last key moves nothing
    /// and so drops its right child instead; the old last child stays in the buffer.
    fn remove_key(&mut self, pos: usize) {
        let d = self.kdef[pos] as usize;
        self.kdef.remove(pos);
        self.unk.remove(pos);
        let last = self.child.pop().unwrap_or(NO_CHILD);
        if pos < self.unk.len() {
            // keys after `pos`: the children from pos+1 move down (the popped last one included)
            self.child.push(last);
            self.child.remove(pos);
        }
        self.tail.insert(0, last);
        let ln = self.words[d] as usize + 1;
        drop(self.words.drain(d..d + ln));
        for x in self.kdef.iter_mut() {
            if *x as usize >= d {
                *x -= ln as u16;
            }
        }
        self.cleanup();
    }

    /// The `CBTree` underflow test after a delete: more than 33 % used (`size*100 >> 13 > 0x21`).
    fn filled(&self) -> bool {
        (self.size() * 100) >> 13 > 0x21
    }

    /// `Collapse`: merges the sibling `s` and the separator key of the parent `pa` into this page; the
    /// separator leaves `pa`. Fails with 0xb if a key of `s` is already here.
    fn collapse(&mut self, pa: &mut IndexPage, s: &mut IndexPage) -> Result<()> {
        let me = self.pid;
        let mut right = false;
        for i in 0..pa.n() {
            if pa.child[i] == s.pid && pa.child[i + 1] == me {
                // left sibling: the separator goes in front, its left child is the sibling's last one
                let (k, u) = (pa.key(i), pa.unk[i]);
                pa.remove_key(i);
                pa.child[i] = me;
                let last = s.child[s.n()];
                self.add_key(&k, 0, u)?;
                self.child[0] = last;
                break;
            }
            if pa.child[i] == me && pa.child[i + 1] == s.pid {
                let (k, u) = (pa.key(i), pa.unk[i]);
                pa.remove_key(i);
                pa.child[i] = me;
                let (_, p) = self.find_key(&k);
                self.add_key(&k, p, u)?;
                right = true;
                break;
            }
        }
        for j in 0..s.n() {
            let (k, u) = (s.key(j), s.unk[j]);
            let (f, p) = self.find_key(&k);
            ensure!(!f, "index key in both pages while merging (0xb)");
            self.add_key(&k, p, u)?;
            self.child[p] = s.child[j];
        }
        if right {
            let n = self.n();
            self.child[n] = s.child[s.n()];
        }
        Ok(())
    }

    /// `StealKeyFromSibling`: the parent's separator comes down into this page, the sibling's nearest
    /// key goes up in its place, with the child between them.
    fn steal_key_from_sibling(&mut self, pa: &mut IndexPage, s: &mut IndexPage) -> Result<()> {
        let (me, sib) = (self.pid, s.pid);
        for i in 0..pa.n() {
            if pa.child[i] == me && pa.child[i + 1] == sib {
                let (k, u) = (pa.key(i), pa.unk[i]);
                let (_, p) = self.find_key(&k);
                self.add_key(&k, p, u)?;
                pa.remove_key(i);
                ensure!(s.n() > 0, "nothing to steal from an empty index page");
                let (k2, u2, c) = (s.key(0), s.unk[0], s.child[0]);
                s.remove_key(0);
                self.child[p + 1] = c;
                pa.add_key(&k2, i, u2)?;
                pa.child[i] = me;
                pa.child[i + 1] = sib;
                return Ok(());
            }
            if pa.child[i] == sib && pa.child[i + 1] == me {
                let (k, u) = (pa.key(i), pa.unk[i]);
                let (_, p) = self.find_key(&k);
                self.add_key(&k, p, u)?;
                pa.remove_key(i);
                let sn = s.n();
                ensure!(sn > 0, "nothing to steal from an empty index page");
                let (k2, u2, c) = (s.key(sn - 1), s.unk[sn - 1], s.child[sn]);
                s.remove_key(sn - 1);
                self.child[p] = c;
                pa.add_key(&k2, i, u2)?;
                pa.child[i] = sib;
                pa.child[i + 1] = me;
                return Ok(());
            }
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let mut b = Vec::new();
        for v in [0xACCC, self.pid, self.z[0], self.z[1], self.n() as u32] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        for v in self.unk.iter().chain(&self.child) {
            b.extend_from_slice(&v.to_le_bytes());
        }
        for v in &self.kdef {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&(self.words.len() as u16).to_le_bytes());
        for v in &self.words {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&(self.offs.len() as u16).to_le_bytes());
        for v in &self.offs {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&(self.data.len() as u16).to_le_bytes());
        b.extend_from_slice(&self.data);
        ensure!(b.len() <= PAGE, "index page overflow");
        let mut out = self.raw.clone();
        out[..b.len()].copy_from_slice(&b);
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------
// B-tree (CBTree on CBTreeFile)
// ---------------------------------------------------------------------------------------------

/// `SIdxKeyTable::Redist`: the lower `n >> 1` keys go to the new (left) page, the median into the parent.
fn redist(full: &mut IndexPage, parent: &mut IndexPage, new: &mut IndexPage) -> Result<()> {
    ensure!(full.n() > 2, "cannot split a page with fewer than 3 keys");
    for _ in 0..full.n() >> 1 {
        let (k, u) = (full.key(0), full.unk[0]);
        let (f, p) = new.find_key(&k);
        ensure!(!f, "duplicate key while splitting");
        new.add_key(&k, p, u)?;
        new.child[p] = full.child[0];
        full.remove_key(0);
    }
    let last = new.n();
    new.child[last] = full.child[0];
    let (k, u) = (full.key(0), full.unk[0]);
    let (f, p) = parent.find_key(&k);
    ensure!(!f, "duplicate key in the parent page");
    parent.add_key(&k, p, u)?;
    full.remove_key(0);
    parent.child[p] = new.pid;
    parent.child[p + 1] = full.pid;
    Ok(())
}

/// `CBTree` on an INDEX.BTR page file. Keys are given with `/` or `\` separators.
struct BTree<'a> {
    pf: &'a mut PageFile,
}

impl<'a> BTree<'a> {
    fn new(pf: &'a mut PageFile) -> Self {
        BTree { pf }
    }

    /// Root page: `used_space` of the administrative entry 0 (`CBTreeFile::SetRootPage`).
    fn root(&self) -> u32 {
        self.pf.s.entries[0][3]
    }

    fn load(&self, l: u32) -> Result<IndexPage> {
        IndexPage::parse(&self.pf.get(l)?).with_context(|| format!("index page {l}"))
    }

    fn write(&mut self, pg: &IndexPage) -> Result<()> {
        let b = pg.encode()?;
        self.pf.put(pg.pid, b)
    }

    /// `CBTreeFile::NewPage` + `SIdxKeyTable::Create`.
    fn new_page(&mut self) -> IndexPage {
        IndexPage::new(self.pf.new_pages(1))
    }

    /// `CBTree::Search` -> (page, position, found, ids of the parent pages root..parent).
    fn search(&self, key: &[u8]) -> Result<(IndexPage, usize, bool, Vec<u32>)> {
        let mut stack = Vec::new();
        let mut pg = self.load(self.root())?;
        loop {
            let (f, pos) = pg.find_key(key);
            if f {
                return Ok((pg, pos, true, stack));
            }
            let c = pg.child[pos];
            if c == NO_CHILD {
                return Ok((pg, pos, false, stack));
            }
            ensure!(stack.len() < 64, "index tree is too deep (cycle?)");
            stack.push(pg.pid);
            pg = self.load(c)?;
        }
    }

    fn insert(&mut self, key: &str) -> Result<()> {
        let kb = latin1(&key.replace('/', "\\"))?;
        let (pg, pos, found, stack) = self.search(&kb)?;
        ensure!(!found, "index key exists (0xb7): {key}");
        self.insert_phase2(pg, pos, &kb, stack)
    }

    /// `CBTree::InsertPhase2`: add the key, split while the page overflows.
    fn insert_phase2(&mut self, mut pg: IndexPage, pos: usize, key: &[u8], stack: Vec<u32>) -> Result<()> {
        pg.add_key(key, pos, 0)?;
        self.split_and_write(pg, stack)
    }

    /// `InsertPhase2` without a key: split while the page overflows, then write it.
    fn split_and_write(&mut self, mut pg: IndexPage, mut stack: Vec<u32>) -> Result<()> {
        while pg.size() > PAGE {
            let mut parent = match stack.pop() {
                Some(id) => self.load(id)?,
                None => {
                    let p = self.new_page();
                    self.pf.s.entries[0][3] = p.pid;
                    p
                }
            };
            let mut new = self.new_page();
            redist(&mut pg, &mut parent, &mut new)?;
            self.write(&pg)?;
            self.write(&new)?;
            pg = parent;
        }
        self.write(&pg)
    }

    /// `FindSuccessorNode`: the leftmost leaf right of key `pos` of `pg`; `pg` and the pages on the way
    /// (not the leaf) go onto the stack.
    fn find_successor(&self, pg: &IndexPage, pos: usize, stack: &mut Vec<u32>) -> Result<IndexPage> {
        stack.push(pg.pid);
        let mut c = pg.child[pos + 1];
        let mut cur: Option<IndexPage> = None;
        while c != NO_CHILD {
            ensure!(stack.len() < 0x3ff, "index tree is too deep (cycle?)");
            if let Some(p) = cur.take() {
                stack.push(p.pid);
            }
            let p = self.load(c)?;
            c = p.child[0];
            cur = Some(p);
        }
        cur.ok_or_else(|| anyhow!("index key without a right subtree"))
    }

    /// `ReplaceBySuccessor`: the inner key `pos` of `pg` is replaced by the first key of its successor
    /// leaf, which loses it (the leaf is written). Returns the successor key and whether the leaf now
    /// underflows (`size*100 >> 13 < 0x21`); the stack is left as it was.
    fn replace_by_successor(&mut self, pg: &mut IndexPage, pos: usize, stack: &mut Vec<u32>) -> Result<(Vec<u8>, bool)> {
        let depth = stack.len();
        let mut leaf = self.find_successor(pg, pos, stack)?;
        let left = pg.child[pos];
        ensure!(leaf.n() > 0, "empty successor leaf in the index");
        let (k, u) = (leaf.key(0), leaf.unk[0]);
        leaf.remove_key(0);
        let under = (leaf.size() * 100) >> 13 < 0x21;
        self.write(&leaf)?;
        pg.remove_key(pos);
        pg.add_key(&k, pos, u)?;
        pg.child[pos] = left;
        stack.truncate(depth);
        Ok((k, under))
    }

    /// `CBTree::DeleteKey`: remove from the leaf (an inner key is replaced by its successor first),
    /// then merge underflowing pages with a sibling (`Collapse`) or, if the merge would not fit, take
    /// keys from it (`StealKeyFromSibling`), up to the root.
    fn delete(&mut self, key: &str) -> Result<()> {
        let kb = latin1(&key.replace('/', "\\"))?;
        let (mut pg, pos, found, mut stack) = self.search(&kb)?;
        ensure!(found, "index key not found: {key}");
        let mut node = if pg.child[0] == NO_CHILD {
            pg.remove_key(pos);
            if pg.filled() || pg.pid == self.root() {
                return self.write(&pg);
            }
            pg
        } else {
            let (succ, under) = self.replace_by_successor(&mut pg, pos, &mut stack)?;
            self.split_and_write(pg, stack)?;
            if !under {
                return Ok(());
            }
            let (p2, pos2, f2, mut st2) = self.search(&succ)?;
            ensure!(f2, "successor key vanished from the index");
            let leaf = self.find_successor(&p2, pos2, &mut st2)?;
            stack = st2;
            leaf
        };
        loop {
            if node.filled() || node.pid == self.root() {
                return self.write(&node);
            }
            let pa_id = stack.pop().ok_or_else(|| anyhow!("index page {} has no parent", node.pid))?;
            let mut pa = self.load(pa_id)?;
            let me = node.pid;
            let left = (1..=pa.n()).find(|&i| pa.child[i] == me).map(|i| pa.child[i - 1]);
            let right = (0..pa.n()).find(|&i| pa.child[i] == me).map(|i| pa.child[i + 1]);
            let sib = left.or(right).ok_or_else(|| anyhow!("index page {me} is not a child of {pa_id}"))?;
            let mut s = self.load(sib)?;
            let backup = node.clone();
            node.collapse(&mut pa, &mut s)?;
            if node.size() > PAGE {
                // the merge does not fit: take keys from the sibling instead (pages read again)
                let mut pa = self.load(pa_id)?;
                let mut s = self.load(sib)?;
                let mut node = backup;
                for round in 0.. {
                    ensure!(round < 0x2000, "index rebalancing does not converge");
                    let before = node.n();
                    node.steal_key_from_sibling(&mut pa, &mut s)?;
                    ensure!(node.n() > before, "index page {} is not next to {}", node.pid, s.pid);
                    if (node.size() * 100) >> 13 >= 0x21 {
                        break;
                    }
                }
                self.write(&node)?;
                self.write(&s)?;
                return self.split_and_write(pa, stack);
            }
            self.pf.free_page(s.pid)?;
            self.write(&node)?;
            if pa.n() == 0 {
                // the root lost its last key: the merged page is the new root. repdrvfs does this for
                // any parent without keys; an inner page other than the root cannot get there (it
                // holds at least a third of a page of keys), so that case stops instead of following
                // repdrvfs into a broken tree
                ensure!(pa.pid == self.root(), "index page {} lost its last key but is not the root", pa.pid);
                let old = self.root();
                self.pf.s.entries[0][3] = node.pid;
                self.write(&node)?;
                return self.pf.free_page(old);
            }
            node = pa;
        }
    }
}

/// All keys (with `\`) of the B-tree of an INDEX.BTR section, read from `pages`. With `check_crc`
/// every visited page must match its map entry (proves a snapshot's pages are not overwritten).
fn tree_keys(sec: &Section, pages: &[Vec<u8>], check_crc: bool) -> Result<Vec<Vec<u8>>> {
    let root = sec.entries.first().ok_or_else(|| anyhow!("empty index map"))?[3];
    let mut out = Vec::new();
    let mut st = vec![root];
    let mut visited = 0usize;
    while let Some(l) = st.pop() {
        visited += 1;
        ensure!(visited <= sec.entries.len() + 1, "index tree visits more pages than exist");
        let e = sec
            .entries
            .get(l as usize)
            .ok_or_else(|| anyhow!("index page {l} out of range"))?;
        let pg = pages
            .get((e[0] & MASK) as usize)
            .ok_or_else(|| anyhow!("physical page of index page {l} out of range"))?;
        if check_crc {
            ensure!(page_crc(pg) == e[1], "index page {l} does not match its CRC");
        }
        let p = IndexPage::parse(pg).with_context(|| format!("index page {l}"))?;
        for i in 0..p.n() {
            out.push(p.key(i));
        }
        st.extend(p.child.iter().copied().filter(|&c| c != NO_CHILD));
    }
    Ok(out)
}

/// Split an index key `NS_x/CD_y.<page>.<rid>.<size>` into path and location.
fn parse_key(k: &str) -> Option<(String, (u32, u32, u32))> {
    let mut it = k.rsplitn(4, '.');
    let size = it.next()?.parse().ok()?;
    let rid = it.next()?.parse().ok()?;
    let page = it.next()?.parse().ok()?;
    let name = it.next()?;
    Some((name.to_string(), (page, rid, size)))
}

// ---------------------------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------------------------

/// A reference record (`R_`/`IR_` key) written together with an instance.
#[derive(Clone, Debug)]
pub struct RefRecord {
    /// Key path with `/` separators, e.g. `NS_x/IR_y/R_z`.
    pub path: String,
    /// Record bytes.
    pub data: Vec<u8>,
    /// Record id; `None` = ask the generator.
    pub rid: Option<u32>,
}

/// One object-level operation; the driver runs every operation in its own transaction (commit).
///
/// Paths use `/` separators and have no `.page.rid.size` suffix: `NS_<hash>/CD_<hash>` for classes,
/// `NS_<hash>/KI_<class>/I_<id>` (primary key) and `NS_<hash>/CI_<class>/IL_<id>` (link key) for
/// instances.
#[derive(Clone, Debug)]
pub enum Op {
    /// `PutClass` (`UpdateClassCompatibleHash`): write the `CD_` object; if an existing class changed,
    /// its data-less relationship keys (`CR_<parent>/C_<class>`, `CR_<target>/R_<class>`) are erased
    /// and written again.
    PutClass { path: String, data: Vec<u8>, rid: Option<u32> },
    /// `PutInstance`: for an existing instance first `DeleteInstanceSelf` (primary object, link key,
    /// `old_refs` objects), then `InstanceToFile` (one data block, two index keys) and the reference
    /// records `refs`. `rid` / `RefRecord::rid` of `None` ask the generator.
    PutInstance {
        path: String,
        link: Option<String>,
        data: Vec<u8>,
        rid: Option<u32>,
        old_refs: Vec<String>,
        refs: Vec<RefRecord>,
    },
    /// `DeleteObject`: data and index key of `path` (no-op if the path does not exist).
    Delete { path: String },
    /// `DeleteLink`: index key only (no-op if the path does not exist).
    DeleteLink { path: String },
}

/// The operations of one MOF file: each one is a transaction, then `extra_commits` further empty
/// transactions (puts that changed nothing still advance the version), then a checkpoint.
#[derive(Clone, Debug, Default)]
pub struct Unit {
    /// Ordered operations.
    pub ops: Vec<Op>,
    /// Number of additional commits without changes.
    pub extra_commits: u32,
}

/// A WMI repository directory in memory: the five files plus the object table of the B-tree.
pub struct Repository {
    maps: [MapFile; 3],
    /// Slot of the next map file to write.
    slot: usize,
    version: u32,
    counter: u32,
    heap: Heap,
    index: PageFile,
    /// Object path (`/` separators) -> (page, rid, size) of every data key.
    loc: HashMap<String, (u32, u32, u32)>,
    /// Data-less index keys (relationship keys), `/` separators.
    links: HashSet<String>,
    /// (map slot, version, counter) of every checkpoint made since `open`.
    checkpoints: Vec<(usize, u32, u32)>,
}

fn pick_rid(rid: Option<u32>, path: &str, next_rid: &mut dyn FnMut(&str) -> u32) -> u32 {
    rid.unwrap_or_else(|| next_rid(path))
}

impl Repository {
    /// Load `OBJECTS.DATA`, `INDEX.BTR` and `MAPPING1-3.MAP` of `dir`. The current state is the map
    /// file with the highest version; the object table is read from its index tree.
    pub fn open(dir: &Path) -> Result<Repository> {
        let raw = RawRepo::load(dir)?;
        let cur = raw.current();
        let RawRepo { maps, data, index } = raw;
        let counter = maps[cur].secs[0].first_id + 1; // ReadMap increments the ids on load
        let mut loc = HashMap::new();
        let mut links = HashSet::new();
        for k in tree_keys(&maps[cur].secs[1], &index, false)? {
            let path = from_latin1(&k).replace('\\', "/");
            match parse_key(&path) {
                Some((n, l)) => {
                    loc.insert(n, l);
                }
                None => {
                    links.insert(path);
                }
            }
        }
        let data_pf = PageFile::new(&maps[cur].secs[0], data, counter);
        let index_pf = PageFile::new(&maps[cur].secs[1], index, counter);
        Ok(Repository {
            version: maps[cur].secs[0].version,
            slot: (cur + 1) % 3,
            counter,
            maps,
            heap: Heap { pf: data_pf, cursor: 0 },
            index: index_pf,
            loc,
            links,
            checkpoints: Vec::new(),
        })
    }

    /// Current repository version (+1 per commit).
    pub fn version(&self) -> u32 {
        self.version
    }

    /// `(map slot, version, counter)` of every checkpoint since `open`.
    pub fn checkpoints(&self) -> &[(usize, u32, u32)] {
        &self.checkpoints
    }

    /// Location `(page, rid, size)` of the data object at `path`.
    pub fn location(&self, path: &str) -> Option<(u32, u32, u32)> {
        self.loc.get(path).copied()
    }

    /// All data objects as `(index key <path>.<page>.<rid>.<size>, bytes)`, sorted by key (the input
    /// of [`crate::wmi::object::Repo::new`]).
    pub fn objects(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let mut keys: Vec<(&String, &(u32, u32, u32))> = self.loc.iter().collect();
        keys.sort();
        keys.into_iter().map(|(k, &(p, r, s))| Ok((format!("{k}.{p}.{r}.{s}"), self.heap.read(p, r, s)?))).collect()
    }

    /// Bytes of the data object at `path`.
    pub fn read_object(&self, path: &str) -> Result<Vec<u8>> {
        let (p, r, s) = self.location(path).ok_or_else(|| anyhow!("no object at {path}"))?;
        self.heap.read(p, r, s)
    }

    /// Run one unit (one MOF file): every op is its own transaction, then `extra_commits` empty
    /// commits and a checkpoint (one map file is written, round robin). `next_rid(path)` supplies the
    /// record id of every object that has to be written and carries no explicit id; it is only
    /// called when the object really is stored (identical re-puts store nothing).
    pub fn apply_unit(&mut self, unit: &Unit, next_rid: &mut dyn FnMut(&str) -> u32) -> Result<()> {
        for op in &unit.ops {
            self.apply_op(op, next_rid)?;
            self.commit();
        }
        for _ in 0..unit.extra_commits {
            self.commit();
        }
        self.checkpoint();
        Ok(())
    }

    /// Mark the repository as cleanly shut down: the shutdown flag goes into the map file written last.
    pub fn shutdown(&mut self) {
        self.maps[(self.slot + 2) % 3].shutdown = 1;
    }

    /// The five files `(name, content)`: `MAPPING1-3.MAP`, `OBJECTS.DATA`, `INDEX.BTR`.
    pub fn to_files(&self) -> Vec<(&'static str, Vec<u8>)> {
        let mut out: Vec<(&'static str, Vec<u8>)> =
            MAP_NAMES.iter().zip(&self.maps).map(|(&n, m)| (n, m.dump())).collect();
        out.push((DATA_NAME, self.heap.pf.image()));
        out.push((INDEX_NAME, self.index.image()));
        out
    }

    /// Consistency check WMI's repository driver relies on: every mapped page of OBJECTS.DATA and
    /// INDEX.BTR matches the CRC its map entry records.
    pub fn check(&self) -> Result<()> {
        let (d, i) = (self.heap.pf.bad_crcs(), self.index.bad_crcs());
        ensure!(d.is_empty() && i.is_empty(), "page CRCs do not match: OBJECTS.DATA {d:?}, INDEX.BTR {i:?}");
        Ok(())
    }

    /// Write the five files into `dir` (created if missing).
    pub fn save(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        for (name, bytes) in self.to_files() {
            std::fs::write(dir.join(name), bytes).with_context(|| format!("writing {name}"))?;
        }
        Ok(())
    }

    // --- transactions

    fn commit(&mut self) {
        self.heap.pf.commit();
        self.index.commit();
        self.version += 1;
    }

    /// `Checkpoint`: flush both page files and write the map file of the current slot.
    fn checkpoint(&mut self) {
        self.heap.pf.flush();
        self.index.flush();
        self.maps[self.slot] = MapFile {
            secs: [self.heap.pf.map_section(self.version), self.index.map_section(self.version)],
            shutdown: 0,
        };
        self.checkpoints.push((self.slot, self.version, self.counter));
        self.slot = (self.slot + 1) % 3;
        self.counter += 1;
        self.heap.pf.counter = self.counter;
        self.index.counter = self.counter;
    }

    // --- object level (CObjectHeap)

    fn apply_op(&mut self, op: &Op, next_rid: &mut dyn FnMut(&str) -> u32) -> Result<()> {
        match op {
            Op::PutClass { path, data, rid } => self.put_class(path, data, *rid, next_rid),
            Op::PutInstance { path, link, data, rid, old_refs, refs } => {
                if self.loc.contains_key(path) {
                    self.delete_object(path)?;
                    if let Some(l) = link {
                        self.delete_link(l)?;
                    }
                    for r in old_refs {
                        self.delete_object(r)?;
                    }
                }
                self.write_object(path, link.as_deref(), data, *rid, next_rid)?;
                for r in refs {
                    self.write_object(&r.path, None, &r.data, r.rid, next_rid)?;
                }
                Ok(())
            }
            Op::Delete { path } => self.delete_object(path).map(|_| ()),
            Op::DeleteLink { path } => self.delete_link(path),
        }
    }

    fn idx_add(&mut self, p: &str, loc: (u32, u32, u32)) -> Result<()> {
        self.loc.insert(p.to_string(), loc);
        BTree::new(&mut self.index).insert(&format!("{p}.{}.{}.{}", loc.0, loc.1, loc.2))
    }

    fn idx_del(&mut self, p: &str) -> Result<()> {
        let loc = self.loc.remove(p).ok_or_else(|| anyhow!("no object at {p}"))?;
        BTree::new(&mut self.index).delete(&format!("{p}.{}.{}.{}", loc.0, loc.1, loc.2))
    }

    /// `CObjectHeap::WriteObject`: primary path `p1` (plus link path `p2`, same data block); an
    /// existing key with different content is deleted and written again.
    fn write_object(
        &mut self,
        p1: &str,
        p2: Option<&str>,
        data: &[u8],
        rid: Option<u32>,
        next_rid: &mut dyn FnMut(&str) -> u32,
    ) -> Result<()> {
        match self.loc.get(p1).copied() {
            None => {
                let rid = pick_rid(rid, p1, next_rid);
                let (pg, r) = self.heap.write_new(data, rid)?;
                let l = (pg, r, data.len() as u32);
                self.idx_add(p1, l)?;
                if let Some(p2) = p2 {
                    self.idx_add(p2, l)?;
                }
            }
            Some(old) => {
                if self.heap.read(old.0, old.1, old.2)? == data {
                    return Ok(());
                }
                self.heap.delete(old.0, old.1)?;
                let rid = pick_rid(rid, p1, next_rid);
                let (pg, r) = self.heap.write_new(data, rid)?;
                let l = (pg, r, data.len() as u32);
                self.idx_del(p1)?;
                self.idx_add(p1, l)?;
                if let Some(p2) = p2 {
                    self.idx_del(p2)?;
                    self.idx_add(p2, l)?;
                }
            }
        }
        Ok(())
    }

    /// `CObjectHeap::DeleteObject`: data and index key. `false` if the path does not exist.
    fn delete_object(&mut self, p: &str) -> Result<bool> {
        let Some(old) = self.loc.get(p).copied() else {
            return Ok(false);
        };
        self.heap.delete(old.0, old.1)?;
        self.idx_del(p)?;
        Ok(true)
    }

    /// `CObjectHeap::DeleteLink`: index key only.
    fn delete_link(&mut self, p: &str) -> Result<()> {
        if self.loc.contains_key(p) {
            self.idx_del(p)?;
        }
        Ok(())
    }

    /// Data-less relationship keys of class `p` (`NS_x/CD_<h>`): parent links `C_<h>` first, then the
    /// class references `R_<h>`, each sorted.
    fn class_links(&self, p: &str) -> Result<Vec<String>> {
        let (ns, cd) = p.split_once('/').ok_or_else(|| anyhow!("not a class path: {p}"))?;
        let h = cd.strip_prefix("CD_").ok_or_else(|| anyhow!("not a class path: {p}"))?;
        let prefix = format!("{ns}/CR_");
        let pick = |suffix: String| {
            let mut v: Vec<String> = self
                .links
                .iter()
                .filter(|k| k.starts_with(&prefix) && k.ends_with(&suffix))
                .cloned()
                .collect();
            v.sort();
            v
        };
        let mut out = pick(format!("/C_{h}"));
        out.extend(pick(format!("/R_{h}")));
        Ok(out)
    }

    fn put_class(
        &mut self,
        p: &str,
        data: &[u8],
        rid: Option<u32>,
        next_rid: &mut dyn FnMut(&str) -> u32,
    ) -> Result<()> {
        let old = self.loc.get(p).copied();
        self.write_object(p, None, data, rid, next_rid)?;
        if old.is_some() && self.loc.get(p).copied() != old {
            let links = self.class_links(p)?;
            for k in &links {
                BTree::new(&mut self.index).delete(k)?;
            }
            for k in &links {
                BTree::new(&mut self.index).insert(k)?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;

    // ----- unit tests

    fn crc32(d: &[u8]) -> u32 {
        !crc_update(0xFFFF_FFFF, d)
    }

    #[test]
    fn crc_check_value_and_page_sampling() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let mut page = vec![0u8; PAGE];
        let mut samples = Vec::new();
        for (i, o) in (0..PAGE).step_by(0x200).enumerate() {
            page[o] = (i * 7 + 1) as u8;
            samples.push(page[o]);
            page[o + 1] = 0xEE; // not sampled
        }
        assert_eq!(samples.len(), 16);
        assert_eq!(page_crc(&page), crc32(&samples));
    }

    #[test]
    fn map_file_roundtrip() {
        let s0 = Section {
            version: 5,
            first_id: 2,
            second_id: 1,
            phys_count: 3,
            entries: vec![[1, 2, 3, 4, 5, 6], [NOPHYS, 0, 0, 0, 0, 0]],
            free: vec![7, 8],
        };
        let s1 = Section { version: 5, ..Section::default() };
        let m = MapFile { secs: [s0, s1], shutdown: 1 };
        let b = m.dump();
        assert_eq!(MapFile::parse(&b).unwrap(), m);
        assert!(MapFile::parse(&b[..b.len() - 1]).is_err());
    }

    fn toc(buf: &[u8]) -> Vec<(u32, u32, u32)> {
        (0..toc_len(buf).unwrap())
            .map(|i| (rd32(buf, 16 * i), rd32(buf, 16 * i + 4), rd32(buf, 16 * i + 8)))
            .collect()
    }

    #[test]
    fn data_page_alloc_and_remove() {
        let mut buf = vec![0u8; PAGE];
        assert_eq!(page_alloc(&mut buf, 1, b"AAAAA").unwrap(), 0x20);
        assert_eq!(toc(&buf), vec![(1, 0x20, 5)]);
        assert_eq!(page_alloc(&mut buf, 2, b"BBB").unwrap(), 0x35);
        assert_eq!(toc(&buf), vec![(1, 0x30, 5), (2, 0x35, 3)]);
        assert_eq!(&buf[0x30..0x38], b"AAAAABBB");
        assert_eq!(page_end(&buf), 0x38);
        assert_eq!(page_remove(&mut buf, 99).unwrap(), None);
        assert_eq!(page_remove(&mut buf, 1).unwrap(), Some(5));
        assert_eq!(toc(&buf), vec![(2, 0x20, 3)]);
        assert_eq!(&buf[0x20..0x23], b"BBB");
        assert_eq!(page_end(&buf), 0x23);
    }

    #[test]
    fn heap_single_and_multi_page() {
        let mut h = Heap { pf: PageFile::new(&Section::default(), Vec::new(), 1), cursor: 0 };
        let (pg, rid) = h.write_new(b"hello", 77).unwrap();
        assert_eq!((pg, rid), (0, 77));
        assert_eq!(h.pf.s.entries[0][2], 0x1FF0 - 5 - 0x10);
        assert_eq!(h.read(pg, rid, 5).unwrap(), b"hello");
        // a second object lands in the same page (cursor + free space)
        let (pg2, _) = h.write_new(b"world!", 78).unwrap();
        assert_eq!(pg2, 0);
        h.delete(0, 77).unwrap();
        assert_eq!(h.read(0, 78, 6).unwrap(), b"world!");
        assert!(h.read(0, 77, 5).is_err());
        h.delete(0, 78).unwrap();
        assert_eq!(h.pf.s.entries[0][2], 0x1FF0);

        let big: Vec<u8> = (0..0x2500u32).map(|i| (i % 251) as u8).collect();
        let (l0, r) = h.write_new(&big, 5).unwrap();
        assert_eq!(r, 1);
        assert_eq!(l0, 1);
        assert_eq!(h.read(l0, r, big.len() as u32).unwrap(), big);
        h.delete(l0, r).unwrap();
        assert_eq!(h.pf.freel, vec![1, 2]);
    }

    #[test]
    fn page_file_allocation_rules() {
        let mut sec = Section::default();
        sec.entries = vec![[NOPHYS, 0, 0, 0, 0, 0]; 11];
        let mut pf = PageFile::new(&sec, Vec::new(), 1);
        pf.free = vec![(7, 0), (5, 0), (3, AGE_INIT)];
        pf.next_new = 9;
        assert_eq!([pf.alloc_phys(), pf.alloc_phys(), pf.alloc_phys(), pf.alloc_phys()], [5, 7, 9, 10]);
        // logical pages: one page = last free page, several = first contiguous run
        pf.freel = vec![5, 3, 4, 9, 10];
        assert_eq!(pf.new_pages(2), 3);
        assert_eq!(pf.freel, vec![5, 9, 10]);
        assert_eq!(pf.s.entries[3][0], UNASSIGNED);
        assert_eq!(pf.new_pages(1), 10);
        assert_eq!(pf.new_pages(4), 11); // no run of 4: appended
        assert_eq!(pf.n(), 15);
    }

    #[test]
    fn page_file_copy_on_write_and_checkpoint() {
        let mut sec = Section::default();
        sec.entries = vec![[0, 0, 0, 0, 1, 1]];
        sec.phys_count = 1;
        let mut pf = PageFile::new(&sec, vec![vec![0; PAGE]], 2);
        let mut a = vec![0u8; PAGE];
        a[0] = 9;
        pf.put(0, a.clone()).unwrap();
        assert_eq!(pf.s.entries[0][0], 1 | F31); // new physical page
        assert_eq!(pf.free, vec![(0, AGE_INIT)]); // old one: not reusable yet
        a[0] = 10;
        pf.put(0, a.clone()).unwrap(); // same transaction: same physical page
        assert_eq!(pf.s.entries[0][0], 1 | F31);
        pf.commit();
        assert_eq!(pf.s.entries[0][0], 1 | F30);
        pf.put(0, a.clone()).unwrap(); // next transaction: another page, old one pending
        assert_eq!(pf.s.entries[0][0], 2 | F31);
        assert_eq!(pf.pending, vec![1]);
        pf.commit();
        assert_eq!(pf.free.last(), Some(&(1, 0)));
        pf.flush();
        assert_eq!(pf.s.entries[0][0], 2);
        assert_eq!(pf.s.entries[0][1], page_crc(&a));
        assert_eq!(pf.s.entries[0][5], 2);
        assert_eq!(pf.file[2][0], 10);
        assert_eq!(pf.free[0], (0, AGE_INIT - 1));
        let ms = pf.map_section(7);
        assert_eq!((ms.version, ms.first_id, ms.second_id, ms.phys_count), (7, 2, 1, 3));
    }

    #[test]
    fn index_page_keys_pool_and_cleanup() {
        let mut pg = IndexPage::new(3);
        for k in ["NS_B\\CD_2.1.2.3", "NS_A\\CD_9.4.5.6", "NS_A\\CD_1.7.8.9"] {
            let (f, p) = pg.find_key(k.as_bytes());
            assert!(!f);
            pg.add_key(k.as_bytes(), p, 0).unwrap();
        }
        let want: Vec<Vec<u8>> =
            ["NS_A\\CD_1.7.8.9", "NS_A\\CD_9.4.5.6", "NS_B\\CD_2.1.2.3"].iter().map(|k| k.as_bytes().to_vec()).collect();
        assert_eq!(pg.keys(), want);
        let pool: Vec<&[u8]> = pg.offs.iter().map(|&o| pg.cstr(o as usize)).collect();
        assert!(pool.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(pool.len(), 5);
        // encode / parse roundtrip
        let enc = pg.encode().unwrap();
        let back = IndexPage::parse(&enc).unwrap();
        assert_eq!(back.keys(), want);
        assert_eq!(back.encode().unwrap(), enc);
        // removing a key drops its now unused pool string only
        pg.remove_key(0);
        assert_eq!(pg.offs.len(), 4);
        assert_eq!(pg.keys(), want[1..].to_vec());
        pg.remove_key(0);
        pg.remove_key(0);
        assert!(pg.offs.is_empty() && pg.data.is_empty() && pg.words.is_empty());
    }

    fn walk(bt: &BTree, l: u32, out: &mut Vec<Vec<u8>>) {
        let pg = bt.load(l).unwrap();
        for i in 0..pg.n() {
            if pg.child[i] != NO_CHILD {
                walk(bt, pg.child[i], out);
            }
            out.push(pg.key(i));
        }
        if pg.child[pg.n()] != NO_CHILD {
            walk(bt, pg.child[pg.n()], out);
        }
    }

    /// Every page reachable once, keys ascending in each page and across the tree, inner pages with
    /// only real children, all leaves at one depth.
    fn check_tree(bt: &BTree) -> Vec<Vec<u8>> {
        fn go(bt: &BTree, l: u32, depth: usize, leaf_depth: &mut Option<usize>, seen: &mut HashSet<u32>, out: &mut Vec<Vec<u8>>) {
            assert!(seen.insert(l), "page {l} reached twice");
            let pg = bt.load(l).unwrap();
            assert_eq!(pg.child.len(), pg.n() + 1);
            let leaf = pg.child[0] == NO_CHILD;
            assert!(pg.child.iter().all(|&c| (c == NO_CHILD) == leaf), "page {l}: mixed children");
            if leaf {
                assert_eq!(*leaf_depth.get_or_insert(depth), depth, "leaves at different depths");
            }
            for i in 0..pg.n() {
                if !leaf {
                    go(bt, pg.child[i], depth + 1, leaf_depth, seen, out);
                }
                out.push(pg.key(i));
            }
            if !leaf {
                go(bt, pg.child[pg.n()], depth + 1, leaf_depth, seen, out);
            }
        }
        let mut out = Vec::new();
        go(bt, bt.root(), 0, &mut None, &mut HashSet::new(), &mut out);
        assert!(out.windows(2).all(|w| w[0] < w[1]), "keys out of order");
        out
    }

    #[test]
    fn btree_delete_everything_with_merges_and_steals() {
        let mut sec = Section::default();
        sec.entries = vec![[0, 0, 0, 1, 0, 0], [1, 0, 0, 0, 0, 0]];
        sec.phys_count = 2;
        let mut pf = PageFile::new(&sec, vec![vec![0; PAGE], IndexPage::new(1).encode().unwrap()], 1);
        let mut bt = BTree::new(&mut pf);
        // long and short keys, so that merges overflow and pages steal instead
        let mut keys: Vec<String> = (0..2500u32)
            .map(|i| {
                let pad = "Q".repeat((i as usize * 37) % 90);
                format!("NS_{}\\CD_{:05}{pad}.{}.{}.{}", i % 7, i * 7919 % 100_003, i, i + 1, 100)
            })
            .collect();
        for k in &keys {
            bt.insert(k).unwrap();
        }
        let mut all: Vec<Vec<u8>> = keys.iter().map(|k| k.replace('/', "\\").into_bytes()).collect();
        all.sort();
        assert_eq!(check_tree(&bt), all);
        // delete in a scrambled order, checking the whole tree now and then
        let mut order: Vec<usize> = (0..keys.len()).collect();
        order.sort_by_key(|&i| (i * 104_729) % keys.len());
        let mut left: std::collections::BTreeSet<Vec<u8>> = all.into_iter().collect();
        for (n, &i) in order.iter().enumerate() {
            bt.delete(&keys[i]).unwrap();
            assert!(left.remove(keys[i].as_bytes()));
            if n % 50 == 0 || left.len() < 40 {
                assert_eq!(check_tree(&bt), left.iter().cloned().collect::<Vec<_>>());
            }
        }
        keys.clear();
        let root = bt.load(bt.root()).unwrap();
        assert_eq!(root.n(), 0);
        assert_eq!(root.child, vec![NO_CHILD]);
        // every merged-away page went back to the free list: only the admin entry and the root remain
        let used: Vec<usize> = (0..bt.pf.s.entries.len()).filter(|&l| bt.pf.s.entries[l][0] != NOPHYS).collect();
        assert_eq!(used, {
            let mut v = vec![0usize, bt.root() as usize];
            v.sort_unstable();
            v.dedup();
            v
        });
    }

    #[test]
    fn btree_insert_split_and_delete() {
        let mut sec = Section::default();
        sec.entries = vec![[0, 0, 0, 1, 0, 0], [1, 0, 0, 0, 0, 0]];
        sec.phys_count = 2;
        let mut pf = PageFile::new(&sec, vec![vec![0; PAGE], IndexPage::new(1).encode().unwrap()], 1);
        let mut bt = BTree::new(&mut pf);
        let mut keys = Vec::new();
        for i in 0..1500u32 {
            let k = format!("NS_X\\CD_{:05}.{}.{}.{}", i * 7919 % 100_003, i, i + 1, 100);
            bt.insert(&k).unwrap();
            keys.push(k.into_bytes());
        }
        assert_ne!(bt.root(), 1, "the root must have been split");
        assert!(bt.insert(std::str::from_utf8(&keys[0]).unwrap()).is_err());
        keys.sort();
        let mut walked = Vec::new();
        walk(&bt, bt.root(), &mut walked);
        assert_eq!(walked, keys);
        // delete a few keys that live in leaves
        let mut deleted = 0;
        for k in keys.iter().step_by(97) {
            let s = std::str::from_utf8(k).unwrap();
            let (pg, _, found, _) = bt.search(k).unwrap();
            assert!(found);
            if pg.child[0] == NO_CHILD {
                bt.delete(s).unwrap();
                assert!(!bt.search(k).unwrap().2);
                deleted += 1;
            }
        }
        assert!(deleted > 0);
        let mut walked = Vec::new();
        walk(&bt, bt.root(), &mut walked);
        assert_eq!(walked.len(), keys.len() - deleted);
        assert!(walked.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn parse_key_splits_location() {
        assert_eq!(
            parse_key("NS_a/CD_b.11.222.33"),
            Some(("NS_a/CD_b".to_string(), (11, 222, 33)))
        );
        assert_eq!(parse_key("NS_a/I_x.y.1.2.3").unwrap().0, "NS_a/I_x.y");
        assert_eq!(parse_key("NS_a/CR_b/C_c"), None);
        assert_eq!(parse_key("NS_a/CR_b/C_c.1.x.3"), None);
    }

    // ----- integration tests on the reference data (LEAN11_WMI_REF)

    fn ref_dir() -> PathBuf {
        PathBuf::from(std::env::var_os("LEAN11_WMI_REF").expect("LEAN11_WMI_REF must point to reference/wmi"))
    }

    fn chunk(x: &[u8], i: usize) -> &[u8] {
        &x[(i * PAGE).min(x.len())..((i + 1) * PAGE).min(x.len())]
    }

    /// (differing pages, differing bytes incl. length difference)
    fn diff(a: &[u8], b: &[u8]) -> (usize, usize) {
        let nb = a.iter().zip(b).filter(|(x, y)| x != y).count() + a.len().abs_diff(b.len());
        let pages = (0..a.len().max(b.len()).div_ceil(PAGE)).filter(|&i| chunk(a, i) != chunk(b, i)).count();
        (pages, nb)
    }

    #[test]
    #[ignore = "needs the reference data in LEAN11_WMI_REF"]
    fn reference_roundtrip_base_is_byte_exact() {
        let base = ref_dir().join("base");
        let repo = Repository::open(&base).unwrap();
        for (name, bytes) in repo.to_files() {
            let orig = std::fs::read(base.join(name)).unwrap();
            assert_eq!(bytes.len(), orig.len(), "{name}: length");
            assert!(bytes == orig, "{name}: content differs");
        }
        // model level: every mapped page matches its CRC; index pages re-encode to themselves
        let raw = RawRepo::load(&base).unwrap();
        let cur = raw.current();
        assert_eq!(cur, 1);
        let mapped = |sec: &Section, pages: &[Vec<u8>]| {
            let mut n = 0;
            for e in sec.entries.iter().filter(|e| e[0] != NOPHYS) {
                let pg = &pages[e[0] as usize];
                assert_eq!(page_crc(pg), e[1], "crc");
                n += 1;
            }
            n
        };
        assert_eq!(mapped(&raw.maps[cur].secs[0], &raw.data), 2996);
        assert_eq!(mapped(&raw.maps[cur].secs[1], &raw.index), 340);
        for e in &raw.maps[cur].secs[1].entries {
            let pg = &raw.index[e[0] as usize];
            assert!(IndexPage::parse(pg).unwrap().encode().unwrap() == *pg);
        }
        // the tree holds 8189 data keys and 8181 relationship keys
        assert_eq!(repo.loc.len(), 8189);
        assert_eq!(repo.links.len(), 8181);
    }

    // --- replay of the DISM writes base -> ref (port of the Python replay's unit construction)

    type Table = HashMap<String, (u32, u32, u32)>;

    /// Epoch -> (MOF file, commits in the epoch); version deltas of the map files 336, 85, 27.
    const EPOCHS: [(&str, u32); 3] = [
        ("mof_new/DMWmiBridgeProv.mof", 336),
        ("mof_base/DMWmiBridgeProv1.mof", 85),
        ("mof_new/smbwmiv2.mof", 27),
    ];

    /// Object table (path -> location) of the index tree of map `slot`.
    fn object_table(raw: &RawRepo, slot: usize) -> Table {
        let mut t = Table::new();
        for k in tree_keys(&raw.maps[slot].secs[1], &raw.index, true).unwrap() {
            if let Some((n, l)) = parse_key(&from_latin1(&k).replace('\\', "/")) {
                t.insert(n, l);
            }
        }
        t
    }

    /// Read an object of the OBJECTS.DATA snapshot of map `slot`.
    fn snap_read(raw: &RawRepo, slot: usize, (page, rid, size): (u32, u32, u32)) -> Vec<u8> {
        let sec = &raw.maps[slot].secs[0];
        let get = |l: u32| &raw.data[sec.entries[l as usize][0] as usize];
        let size = size as usize;
        if size > MAX_SINGLE {
            let mut out = get(page)[0x20..].to_vec();
            let mut i = 1;
            while out.len() < size {
                out.extend_from_slice(get(page + i));
                i += 1;
            }
            out.truncate(size);
            return out;
        }
        let b = get(page);
        for i in 0..PAGE / 16 {
            let (r, o, z) = (rd32(b, 16 * i), rd32(b, 16 * i + 4) as usize, rd32(b, 16 * i + 8) as usize);
            if r == 0 && o == 0 && z == 0 {
                break;
            }
            if r == rid {
                return b[o..o + z].to_vec();
            }
        }
        panic!("object {rid} not in page {page}");
    }

    /// Key path (with `/`) of the instance a reference record belongs to: the fourth string.
    fn ref_owner(data: &[u8]) -> String {
        let mut q = 0;
        let mut ss = Vec::new();
        for _ in 0..4 {
            let n = rd32(data, q) as usize;
            let u: Vec<u16> =
                data[q + 4..q + 4 + 2 * n].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            ss.push(String::from_utf16_lossy(&u));
            q += 4 + 2 * n;
        }
        ss[3].replace('\\', "/")
    }

    /// Hashed class names (`CD_<SHA256 of the upper-case UTF-16LE name>`) in declaration order.
    fn mof_class_order(path: &Path) -> HashMap<String, usize> {
        use sha2::{Digest, Sha256};
        let mut order = HashMap::new();
        let Ok(bytes) = std::fs::read(path) else {
            return order;
        };
        let text = String::from_utf8_lossy(&bytes);
        let re = regex::Regex::new(r"(?m)^\s*class\s+(\w+)").unwrap();
        for m in re.captures_iter(&text) {
            let u: Vec<u8> = m[1].to_uppercase().encode_utf16().flat_map(u16::to_le_bytes).collect();
            let key = format!("CD_{}", hex::encode_upper(Sha256::digest(&u)));
            let n = order.len();
            order.entry(key).or_insert(n);
        }
        order
    }

    /// Operations of one epoch from the object tables before/after plus the snapshot after it:
    /// instances (with their reference records) ordered by their timestamp, then classes in MOF order.
    /// Record ids are left to the generator.
    fn build_ops(prev: &Table, new: &Table, raw: &RawRepo, slot: usize, mof: &Path) -> Vec<Op> {
        let mut ch: Vec<&String> = prev.keys().chain(new.keys()).collect();
        ch.sort();
        ch.dedup();
        ch.retain(|n| prev.get(n.as_str()) != new.get(n.as_str()));
        let tail = |s: &str, k: usize| s.rsplit('/').next().and_then(|t| t.get(k..)).unwrap_or("").to_string();

        // instances: (timestamp, op); the KI_/I_ key is the primary path, the CI_/IL_ key the link
        let mut insts: Vec<(u64, Op)> = Vec::new();
        let mut by_path: HashMap<String, usize> = HashMap::new();
        for n in &ch {
            if !(n.contains("/CI_") && n.contains("/IL_")) {
                continue;
            }
            let loc = new[n.as_str()];
            let ns = n.split('/').next().unwrap();
            let p2: Vec<&&String> = ch
                .iter()
                .filter(|m| {
                    m.contains("/KI_")
                        && m.contains("/I_")
                        && !m.contains("/IR_")
                        && new.get(m.as_str()) == Some(&loc)
                        && m.split('/').next() == Some(ns)
                        && tail(m, 2) == tail(n, 3)
                })
                .collect();
            assert_eq!(p2.len(), 1, "{n}");
            let data = snap_read(raw, slot, loc);
            let ts = u64::from_le_bytes(data[128..136].try_into().unwrap());
            by_path.insert(p2[0].to_string(), insts.len());
            insts.push((
                ts,
                Op::PutInstance {
                    path: p2[0].to_string(),
                    link: Some(n.to_string()),
                    data,
                    rid: None,
                    old_refs: Vec::new(),
                    refs: Vec::new(),
                },
            ));
        }
        for n in ch.iter().filter(|n| n.contains("/IR_")) {
            let Some(&loc) = new.get(n.as_str()) else { continue };
            let d = snap_read(raw, slot, loc);
            let i = by_path[&ref_owner(&d)];
            let Op::PutInstance { old_refs, refs, .. } = &mut insts[i].1 else { unreachable!() };
            if prev.contains_key(n.as_str()) {
                old_refs.push(n.to_string());
            }
            refs.push(RefRecord { path: n.to_string(), data: d, rid: None });
        }
        insts.sort_by_key(|(ts, _)| *ts);

        let order = mof_class_order(mof);
        let mut classes: Vec<(usize, Op)> = ch
            .iter()
            .filter(|n| {
                !n.contains("/CI_") && !n.contains("/KI_") && n.matches('/').count() == 1 && n.contains("/CD_")
            })
            .map(|n| {
                let cd = n.split('/').nth(1).unwrap().split('.').next().unwrap();
                let pos = order.get(cd).copied().unwrap_or(1 << 30);
                let data = snap_read(raw, slot, new[n.as_str()]);
                (pos, Op::PutClass { path: n.to_string(), data, rid: None })
            })
            .collect();
        classes.sort_by_key(|(pos, _)| *pos);
        insts.into_iter().map(|(_, o)| o).chain(classes.into_iter().map(|(_, o)| o)).collect()
    }

    #[test]
    #[ignore = "needs the reference data in LEAN11_WMI_REF"]
    fn reference_replay_base_to_ref_differs_only_in_uninitialized_bytes() {
        let dir = ref_dir();
        let (base, target) = (dir.join("base"), dir.join("ref"));
        let braw = RawRepo::load(&base).unwrap();
        let rraw = RawRepo::load(&target).unwrap();
        // snapshots: base current, then the three map files the driver wrote (slots 2, 0, 1)
        let slots = [(&braw, braw.current()), (&rraw, 2), (&rraw, 0), (&rraw, 1)];
        let tables: Vec<Table> = slots.iter().map(|(r, s)| object_table(r, *s)).collect();

        let mut repo = Repository::open(&base).unwrap();
        let mut counts = Vec::new();
        for (k, (mof, commits)) in EPOCHS.iter().enumerate() {
            let ops = build_ops(&tables[k], &tables[k + 1], slots[k + 1].0, slots[k + 1].1, &dir.join(mof));
            counts.push(ops.len());
            let unit = Unit { extra_commits: commits - ops.len() as u32, ops };
            let ids = &tables[k + 1];
            repo.apply_unit(&unit, &mut |p: &str| ids[p].1).unwrap();
        }
        repo.shutdown();
        assert_eq!(counts, [15, 11, 8]);
        assert_eq!(repo.version(), 10607);
        let log: Vec<(usize, u32)> = repo.checkpoints().iter().map(|&(s, v, _)| (s, v)).collect();
        assert_eq!(log, [(2, 10495), (0, 10580), (1, 10607)]);

        // per-file differences against the real result (the Python replay reaches exactly these)
        let got: Vec<(usize, usize)> = repo
            .to_files()
            .iter()
            .map(|(name, bytes)| {
                let want = std::fs::read(target.join(name)).unwrap();
                assert_eq!(bytes.len(), want.len(), "{name}: length");
                diff(bytes, &want)
            })
            .collect();
        let bytes_only: Vec<usize> = got[..3].iter().map(|d| d.1).collect();
        assert_eq!(bytes_only, [68, 88, 64], "map files (CRCs of pages with uninitialised bytes)");
        assert_eq!(got[3], (2, 4291), "OBJECTS.DATA");
        assert_eq!(got[4], (33, 83154), "INDEX.BTR");
    }

    /// Units (one per MOF file, no record ids) and the per-epoch record ids (path -> rid) of the replay
    /// base -> ref; shared with the installer tests (`install.rs`).
    pub(crate) fn replay_units(dir: &Path) -> (Vec<Unit>, Vec<HashMap<String, u32>>) {
        let (base, target) = (dir.join("base"), dir.join("ref"));
        let braw = RawRepo::load(&base).unwrap();
        let rraw = RawRepo::load(&target).unwrap();
        let slots = [(&braw, braw.current()), (&rraw, 2), (&rraw, 0), (&rraw, 1)];
        let tables: Vec<Table> = slots.iter().map(|(r, s)| object_table(r, *s)).collect();
        let mut units = Vec::new();
        let mut ids = Vec::new();
        for (k, (mof, commits)) in EPOCHS.iter().enumerate() {
            let ops = build_ops(&tables[k], &tables[k + 1], slots[k + 1].0, slots[k + 1].1, &dir.join(mof));
            units.push(Unit { extra_commits: commits - ops.len() as u32, ops });
            ids.push(tables[k + 1].iter().map(|(p, l)| (p.clone(), l.1)).collect());
        }
        (units, ids)
    }
}
