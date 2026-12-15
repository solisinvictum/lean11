//! Component-store FileMaps (`*.cdf-ms`, magic `PcmH`): reader and byte-exact writer.
//!
//! A FileMap is a generic "CDF" container (blob store with id tables) written by `wcp.dll`
//! (`CCdfBuilder::GenerateCdf`). One file describes one directory: its file records, the owning
//! component identity of every record and the directory path. The writer does not copy anything
//! from an existing file: it replays the builder's hash tables (blob ids, string ids and the blob
//! placement order all depend on bucket order), so `build(parse(x)) == x`.
//!
//! This is a port of the verified Python reference `reference/filemaps/pcm_parse.py`
//! (see `FORMAT.md` there for the decompiled-code evidence of every rule).

use std::collections::HashMap;

use anyhow::{Result, anyhow, bail, ensure};

// ---------------------------------------------------------------------------------------------
// Container layout constants
// ---------------------------------------------------------------------------------------------

/// Size of the fixed header.
const HEADER_SIZE: usize = 0x54;
/// File magic `PcmH`.
const MAGIC: &[u8; 4] = b"PcmH";
/// Container version (u64 at 0x04).
const VERSION: u64 = 1;
/// Offset of the u64 content hash (IHA8 over the whole file with these 8 bytes zeroed).
const OFF_HASH: usize = 0x0c;
/// Offset of the blob count; the blob table offset follows.
const OFF_BLOBS: usize = 0x14;
/// Offsets of the (count, offset) pairs of the string, guid, identity and appid tables.
const OFF_STRINGS: usize = 0x1c;
const OFF_GUIDS: usize = 0x24;
const OFF_IDENTS: usize = 0x2c;
const OFF_APPIDS: usize = 0x34;
/// Root blob id (the section table) and the unused second id (always 0xffffffff).
const OFF_ROOT: usize = 0x3c;
const OFF_AUX: usize = 0x40;
/// Format GUID of the FileMap format `{28351bff-d525-4155-acb0-6e7c64c725d8}` (raw bytes).
const OFF_GUID: usize = 0x44;
const FILEMAP_FORMAT_GUID: [u8; 16] = [
    0xff, 0x1b, 0x35, 0x28, 0x25, 0xd5, 0x55, 0x41, 0xac, 0xb0, 0x6e, 0x7c, 0x64, 0xc7, 0x25, 0xd8,
];

/// Blob types used by FileMaps.
const BLOB_WORDS: u8 = 1; // raw u32 words: records and the info blob
const BLOB_STRING: u8 = 2; // UTF-8 string bytes, no terminator
const BLOB_IDENTITY: u8 = 4; // u32 count + count * (namespace sid | -1, name sid, value sid)
const BLOB_STRTAB: u8 = 6; // BackCompat string table (section 0)
const BLOB_ULONG: u8 = 9; // ulong table (section table, root)

/// "No string" / "no namespace" marker and the constant record words.
const NONE: u32 = 0xffff_ffff;
/// Words per file record: `flags, name sid, 0, 0, -1, -1, identity index`.
const RECORD_WORDS: usize = 7;

/// Multiplier of the IHA8 hash and of the identity hash combination (`K`).
const K: u64 = 0x1_FFFF_FFF7;

/// Which MurmurHash3 variant the writer used for the blob and string tables.
/// The choice is not stored in the file; `parse` finds it by rebuilding with both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Flavor {
    /// `MurmurHash3_x64_64` (h1 ^ h2 of the 128-bit result), seed = length.
    X64,
    /// Standard `MurmurHash3_x86_32`, seed = length.
    X86,
}

/// One file record of a directory map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub name: String,
    /// Owner component identity: (namespace, attribute name, value) in stored order.
    pub identity: Vec<(Option<String>, String, String)>,
    /// Record word 0: 4 = hard-link destination, 2 = BootCritical component, 0 = otherwise.
    pub flags: u32,
}

/// A parsed directory FileMap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMap {
    /// Directory relative to the scope root, `\` separated, "" = root.
    pub path: String,
    /// 1 = Windows directory (`$$`), 2 = volume root.
    pub scope: u32,
    /// Records in record order (directory enumeration order).
    pub files: Vec<FileRecord>,
    pub flavor: Flavor,
}

type Attr = (Option<String>, String, String);

// ---------------------------------------------------------------------------------------------
// Hashes
// ---------------------------------------------------------------------------------------------

/// `RtlHashEncodedLBlob`: four interleaved 32-bit accumulators `h[i % 4] = h[i % 4] * 0x1003F + c`
/// combined modulo 2^64. `units` are 8-bit or UTF-16 code units; `ci` folds ASCII `A-Z` to lowercase.
fn lblob_hash<I: IntoIterator<Item = u32>>(units: I, ci: bool) -> u64 {
    let mut a = [0u32; 4];
    for (i, mut c) in units.into_iter().enumerate() {
        if ci && (0x41..=0x5a).contains(&c) {
            c += 0x20;
        }
        let h = &mut a[i % 4];
        *h = h.wrapping_mul(0x1003F).wrapping_add(c);
    }
    (a[0] as u64)
        .wrapping_mul(0x1E5_FFFF_FD27)
        .wrapping_add((a[1] as u64).wrapping_mul(0u64.wrapping_sub(0x23_FFFF_FFAF)))
        .wrapping_add((a[2] as u64).wrapping_mul(K))
        .wrapping_add(a[3] as u64)
}

/// Case-sensitive `RtlHashEncodedLBlob` over the upper-cased text as 8-bit units (Latin-1; a
/// character above U+00FF cannot occur in real names and is replaced by `?`). Used for the map file name.
pub fn lblob_hash_upper(s: &str) -> u64 {
    let units = s.to_uppercase().chars().map(|c| if (c as u32) < 256 { c as u32 } else { b'?' as u32 }).collect::<Vec<_>>();
    lblob_hash(units, false)
}

/// Case-insensitive lblob hash of the UTF-8 bytes (section-0 name hash).
fn lblob_ci_utf8(s: &str) -> u64 {
    lblob_hash(s.bytes().map(u32::from), true)
}

/// Case-insensitive lblob hash of the UTF-16 text (identity attribute names/values).
fn lblob_ci_utf16(s: &str) -> u64 {
    lblob_hash(s.encode_utf16().map(u32::from), true)
}

const C1: u64 = 0x87C3_7B91_1142_53D5;
const C2: u64 = 0x4CF5_AD43_2745_937F;

fn fmix64(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    k ^= k >> 33;
    k = k.wrapping_mul(0xC4CE_B9FE_1A85_EC53);
    k ^= k >> 33;
    k
}

/// `MurmurHash3_x64_64` of wcp.dll (0x18001ee60): the standard x64_128 algorithm with
/// h1 = h2 = seed, but the result is `h1 ^ h2` of the finished 128-bit value.
fn murmur3_x64_64(data: &[u8], seed: u64) -> u64 {
    let n = data.len();
    let mut h1 = seed;
    let mut h2 = seed;
    let mut blocks = data.chunks_exact(16);
    for blk in &mut blocks {
        let mut k1 = u64::from_le_bytes(blk[0..8].try_into().unwrap());
        let mut k2 = u64::from_le_bytes(blk[8..16].try_into().unwrap());
        k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1.rotate_left(27).wrapping_add(h2).wrapping_mul(5).wrapping_add(0x52DC_E729);
        k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 ^= k2;
        h2 = h2.rotate_left(31).wrapping_add(h1).wrapping_mul(5).wrapping_add(0x3849_5AB5);
    }
    let tail = blocks.remainder();
    let mut k1 = 0u64;
    let mut k2 = 0u64;
    for i in (8..tail.len()).rev() {
        k2 ^= (tail[i] as u64) << (8 * (i - 8));
    }
    if tail.len() > 8 {
        k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 ^= k2;
    }
    for i in (0..tail.len().min(8)).rev() {
        k1 ^= (tail[i] as u64) << (8 * i);
    }
    if !tail.is_empty() {
        k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 ^= k1;
    }
    h1 ^= n as u64;
    h2 ^= n as u64;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 = fmix64(h1);
    h2 = fmix64(h2);
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 ^ h2
}

/// Standard `MurmurHash3_x86_32`.
fn murmur3_x86_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xCC9E_2D51;
    const C2: u32 = 0x1B87_3593;
    let mut h = seed;
    let mut blocks = data.chunks_exact(4);
    for blk in &mut blocks {
        let mut k = u32::from_le_bytes(blk.try_into().unwrap());
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xE654_6B64);
    }
    let tail = blocks.remainder();
    if !tail.is_empty() {
        let mut k = 0u32;
        for i in (0..tail.len()).rev() {
            k ^= (tail[i] as u32) << (8 * i);
        }
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85EB_CA6B);
    h ^= h >> 13;
    h = h.wrapping_mul(0xC2B2_AE35);
    h ^= h >> 16;
    h
}

/// Bucket hash of the blob and string tables: seed = byte length, only the low 32 bits are used.
fn hash32(data: &[u8], flavor: &Flavor) -> u32 {
    match flavor {
        Flavor::X64 => murmur3_x64_64(data, data.len() as u64) as u32,
        Flavor::X86 => murmur3_x86_32(data, data.len() as u32),
    }
}

/// `RtlIHA8HashLBlob`: `h = h * 0x1FFFFFFF7 + word` over the u32 LE words, then over the remaining bytes.
fn iha8_hash(data: &[u8]) -> u64 {
    let mut h = 0u64;
    let mut words = data.chunks_exact(4);
    for w in &mut words {
        h = h.wrapping_mul(K).wrapping_add(u32::from_le_bytes(w.try_into().unwrap()) as u64);
    }
    for &b in words.remainder() {
        h = h.wrapping_mul(K).wrapping_add(b as u64);
    }
    h
}

/// Bucket hash of an identity in the identity table (flavor independent).
/// Per attribute `t = L(name) * K + L(value)` (a namespace adds `t * K + Lcs(ns)`), then
/// `acc = t0; acc = acc * K + t_i`; the bucket hash is the low 32 bits of `acc`.
/// `L` is the case-insensitive lblob hash of the UTF-16 text.
fn identity_key_hash(attrs: &[Attr]) -> u32 {
    let mut acc: Option<u64> = None;
    for (ns, name, value) in attrs {
        let mut t = lblob_ci_utf16(name).wrapping_mul(K).wrapping_add(lblob_ci_utf16(value));
        if let Some(ns) = ns {
            // namespaces are hashed case-sensitive
            t = t.wrapping_mul(K).wrapping_add(lblob_hash(ns.encode_utf16().map(u32::from), false));
        }
        acc = Some(match acc {
            None => t,
            Some(a) => a.wrapping_mul(K).wrapping_add(t),
        });
    }
    acc.unwrap_or(0) as u32
}

// ---------------------------------------------------------------------------------------------
// Map file name
// ---------------------------------------------------------------------------------------------

/// File name of the map of a directory.
/// `name` = lowercase(prefix + path) with every run of characters outside `[0-9a-z.$-]` replaced by one
/// `_`, cut to 100 chars; the prefix is `$$\` for scope 1 and empty for scope 2. If nothing had to be
/// replaced or cut (and the name is non-empty) the file is `name.cdf-ms`, otherwise
/// `name_<16 hex digits of the case-sensitive lblob hash of UPPER(prefix + path)>.cdf-ms`.
/// Scope 1 with an empty path is `$$.cdf-ms`.
pub fn file_name(path: &str, scope: u32) -> String {
    if scope == 1 && path.is_empty() {
        return "$$.cdf-ms".to_string();
    }
    let pre = if scope == 1 { "$$\\" } else { "" };
    let full = format!("{pre}{path}");
    let low = full.to_lowercase();
    let mut name = String::with_capacity(low.len());
    let mut in_run = false;
    for c in low.chars() {
        if matches!(c, '0'..='9' | 'a'..='z' | '.' | '$' | '-') {
            name.push(c);
            in_run = false;
        } else if !in_run {
            name.push('_');
            in_run = true;
        }
    }
    if name == low && !low.is_empty() && low.chars().count() <= 100 {
        return format!("{name}.cdf-ms");
    }
    let cut: String = name.chars().take(100).collect();
    format!("{cut}_{:016x}.cdf-ms", lblob_hash_upper(&full))
}

// ---------------------------------------------------------------------------------------------
// BUCL hash table (bucket order decides ids and file placement)
// ---------------------------------------------------------------------------------------------

struct Entry<T> {
    hash: u32,
    val: T,
}

/// `BUCL::HashTable::CTable`: starts with 7 buckets and threshold 35; bucket = `hash % bucket count`;
/// new entries are appended at the TAIL of the chain; after an insert, if `count > threshold` the table
/// is rebuilt with `2 * count` buckets (threshold `5 * buckets`), moving entries in old-bucket order,
/// each chain head to tail, appending at the tail of the new chain. Iteration is bucket 0..n, head to tail.
struct BucketTable<T> {
    buckets: Vec<Vec<Entry<T>>>,
    count: usize,
    threshold: usize,
}

impl<T> BucketTable<T> {
    fn new() -> Self {
        BucketTable { buckets: (0..7).map(|_| Vec::new()).collect(), count: 0, threshold: 35 }
    }

    fn append(&mut self, val: T, hash: u32) {
        let nb = self.buckets.len();
        self.buckets[hash as usize % nb].push(Entry { hash, val });
        self.count += 1;
        if self.count > self.threshold {
            self.resize();
        }
    }

    fn resize(&mut self) {
        let nb = self.count * 2;
        let old = std::mem::take(&mut self.buckets);
        let mut new: Vec<Vec<Entry<T>>> = (0..nb).map(|_| Vec::new()).collect();
        for e in old.into_iter().flatten() {
            new[e.hash as usize % nb].push(e);
        }
        self.buckets = new;
        self.threshold = nb * 5;
    }

    /// The chain a hash would land in.
    fn chain(&self, hash: u32) -> &[Entry<T>] {
        &self.buckets[hash as usize % self.buckets.len()]
    }

    fn iter(&self) -> impl Iterator<Item = &Entry<T>> {
        self.buckets.iter().flatten()
    }
}

// ---------------------------------------------------------------------------------------------
// BUCL quicksort (index-exact port, unstable: ties are decided by the algorithm)
// ---------------------------------------------------------------------------------------------

/// Port of `BUCL::Implementation::QuickSort` (0x1800b6bc0) with `InternalShortSort` (0x1800b7558)
/// for items `(key, payload)`; the comparator looks only at the key. Partitions of up to 8 elements
/// use a selection sort, larger ones a median-of-three partition with an explicit (lo, hi) stack.
/// Used to sort the section-0 table by name hash; the order of equal keys must be reproduced exactly.
fn bucl_quicksort<T: Clone>(items: &[(u32, T)]) -> Vec<(u32, T)> {
    let mut a: Vec<(u32, T)> = items.to_vec();
    let n = a.len();
    if n < 2 {
        return a;
    }
    // three-way compare of the keys at two indices
    fn cmp<T>(a: &[(u32, T)], x: isize, y: isize) -> i32 {
        let kx = a[x as usize].0;
        let ky = a[y as usize].0;
        (kx > ky) as i32 - (kx < ky) as i32
    }
    let mut stack: Vec<(isize, isize)> = Vec::new();
    let mut lo: isize = 0;
    let mut hi: isize = n as isize - 1;
    'outer: loop {
        let size = hi - lo + 1;
        if size > 8 {
            let mut mid = lo + (size >> 1);
            // median of three, in this order
            if cmp(&a, lo, mid) > 0 {
                a.swap(lo as usize, mid as usize);
            }
            if cmp(&a, lo, hi) > 0 {
                a.swap(lo as usize, hi as usize);
            }
            if cmp(&a, mid, hi) > 0 {
                a.swap(mid as usize, hi as usize);
            }
            let mut i = lo;
            let mut j = hi;
            let mut jp;
            loop {
                // A: advance i to the first element > pivot; reaching mid falls through to B
                let mut reached_mid = i >= mid;
                if !reached_mid {
                    loop {
                        i += 1;
                        let c = cmp(&a, i, mid);
                        if mid <= i {
                            reached_mid = true;
                            break;
                        }
                        if c > 0 {
                            break;
                        }
                    }
                }
                // B: (i++ happens again after reaching mid) skip elements <= pivot
                if reached_mid {
                    loop {
                        i += 1;
                        let c = cmp(&a, i, mid);
                        if !(i < hi && c <= 0) {
                            break;
                        }
                    }
                }
                // move j down to the first element <= pivot
                loop {
                    jp = j;
                    j -= 1;
                    let c = cmp(&a, j, mid);
                    if !(mid < j && c > 0) {
                        break;
                    }
                }
                if j < i {
                    break;
                }
                a.swap(i as usize, j as usize);
                if mid == j {
                    mid = i; // the pivot follows its element
                }
            }
            // p = last j before its final decrement; skip elements equal to the pivot downwards
            let mut p = jp;
            let mut second = true;
            if mid < p {
                loop {
                    p -= 1;
                    let c = cmp(&a, p, mid);
                    if p <= mid || c != 0 {
                        break;
                    }
                }
                second = p <= mid;
            }
            if second {
                loop {
                    p -= 1;
                    let c = cmp(&a, p, mid);
                    if !(lo < p && c == 0) {
                        break;
                    }
                }
            }
            // left part = [lo, p], right part = [i, hi]; the smaller part is processed first
            if p - lo < hi - i {
                if i < hi {
                    stack.push((i, hi));
                }
                hi = p;
                if lo < p {
                    continue 'outer;
                }
            } else {
                if lo < p {
                    stack.push((lo, p));
                }
                lo = i;
                if i < hi {
                    continue 'outer;
                }
            }
        } else {
            // InternalShortSort: selection sort from the top; the LAST of equal elements is the maximum
            let mut h = hi;
            while lo < h {
                let mut m = lo;
                for q in lo + 1..=h {
                    if cmp(&a, q, m) >= 0 {
                        m = q;
                    }
                }
                a.swap(m as usize, h as usize);
                h -= 1;
            }
        }
        match stack.pop() {
            Some((l, h)) => {
                lo = l;
                hi = h;
            }
            None => return a,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Little-endian helpers
// ---------------------------------------------------------------------------------------------

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn set_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn words_bytes(w: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(w.len() * 4);
    for &x in w {
        put_u32(&mut out, x);
    }
    out
}

fn rd_u32(d: &[u8], off: usize) -> Result<u32> {
    let end = off.checked_add(4).ok_or_else(|| anyhow!("offset overflow"))?;
    let b = d.get(off..end).ok_or_else(|| anyhow!("read beyond end of file at {off:#x}"))?;
    Ok(u32::from_le_bytes(b.try_into().unwrap()))
}

/// Read one table element of 2 or 4 bytes (caller checked the bounds).
fn rd_elem(b: &[u8], off: usize, size: usize) -> u32 {
    if size == 2 { u16::from_le_bytes([b[off], b[off + 1]]) as u32 } else { u32::from_le_bytes(b[off..off + 4].try_into().unwrap()) }
}

// ---------------------------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------------------------

/// Model of `CCdfBuilder`: blob table (ids = insertion counter, equal blobs shared) and string table
/// (ids = insertion counter, key = (wide?, text)); both are bucket tables keyed by the Murmur hash.
struct Builder {
    flavor: Flavor,
    blobs_t: BucketTable<u32>,
    blobs: Vec<(u8, Vec<u8>)>,
    str_t: BucketTable<u32>,
    /// sid -> (true = UTF-16 key, false = UTF-8 key; text)
    strs: Vec<(bool, String)>,
}

impl Builder {
    fn new(flavor: Flavor) -> Self {
        Builder { flavor, blobs_t: BucketTable::new(), blobs: Vec::new(), str_t: BucketTable::new(), strs: Vec::new() }
    }

    /// Add a blob (type, bytes); an equal blob is reused. Returns the blob id.
    fn add_blob(&mut self, ty: u8, data: Vec<u8>) -> u32 {
        let h = hash32(&data, &self.flavor);
        for e in self.blobs_t.chain(h) {
            if e.hash == h {
                let (t, d) = &self.blobs[e.val as usize];
                if *t == ty && *d == data {
                    return e.val;
                }
            }
        }
        let id = self.blobs.len() as u32;
        self.blobs.push((ty, data));
        self.blobs_t.append(id, h);
        id
    }

    /// Intern a string; the key is (kind, text): a UTF-16 and a UTF-8 key with the same text are
    /// different entries. The hash is taken over the UTF-16LE or the UTF-8 bytes. Returns the string id.
    fn intern(&mut self, wide: bool, text: &str) -> u32 {
        let raw: Vec<u8> = if wide { text.encode_utf16().flat_map(u16::to_le_bytes).collect() } else { text.as_bytes().to_vec() };
        let h = hash32(&raw, &self.flavor);
        for e in self.str_t.chain(h) {
            let (w, t) = &self.strs[e.val as usize];
            if *w == wide && t == text {
                return e.val;
            }
        }
        let sid = self.strs.len() as u32;
        self.strs.push((wide, text.to_string()));
        self.str_t.append(sid, h);
        sid
    }
}

/// Serialize the container like `GenerateCdf`: header, id tables, blob table (indexed by blob id), blob
/// data in `order` (each padded to 4 bytes; an empty blob gets the running position as offset).
fn serialize(strings: &[u32], idents: &[u32], blobs: &[(u8, Vec<u8>)], order: &[u32], root: u32) -> Vec<u8> {
    let (ns, ni, nb) = (strings.len(), idents.len(), blobs.len());
    let mut hdr = vec![0u8; HEADER_SIZE];
    hdr[0..4].copy_from_slice(MAGIC);
    hdr[4..12].copy_from_slice(&VERSION.to_le_bytes());
    // id tables follow each other; the offset of an empty table is stored as 0 (guid and appid tables are empty)
    let mut pos = HEADER_SIZE;
    let off_strings = if ns != 0 { pos } else { 0 };
    pos += ns * 4;
    let off_idents = if ni != 0 { pos } else { 0 };
    pos += ni * 4;
    let blob_off = pos;
    pos += 8 * nb;
    set_u32(&mut hdr, OFF_BLOBS, nb as u32);
    set_u32(&mut hdr, OFF_BLOBS + 4, blob_off as u32);
    set_u32(&mut hdr, OFF_STRINGS, ns as u32);
    set_u32(&mut hdr, OFF_STRINGS + 4, off_strings as u32);
    set_u32(&mut hdr, OFF_GUIDS, 0);
    set_u32(&mut hdr, OFF_GUIDS + 4, 0);
    set_u32(&mut hdr, OFF_IDENTS, ni as u32);
    set_u32(&mut hdr, OFF_IDENTS + 4, off_idents as u32);
    set_u32(&mut hdr, OFF_APPIDS, 0);
    set_u32(&mut hdr, OFF_APPIDS + 4, 0);
    set_u32(&mut hdr, OFF_ROOT, root);
    set_u32(&mut hdr, OFF_AUX, NONE);
    hdr[OFF_GUID..OFF_GUID + 16].copy_from_slice(&FILEMAP_FORMAT_GUID);

    let mut out = hdr;
    for &s in strings {
        put_u32(&mut out, s);
    }
    for &i in idents {
        put_u32(&mut out, i);
    }
    let mut table = vec![0u8; 8 * nb];
    let mut body: Vec<u8> = Vec::new();
    for &bid in order {
        let (ty, data) = &blobs[bid as usize];
        let offset = pos + body.len();
        set_u32(&mut table, 8 * bid as usize, data.len() as u32 | ((*ty as u32) << 24));
        set_u32(&mut table, 8 * bid as usize + 4, offset as u32);
        body.extend_from_slice(data);
        body.resize(body.len() + (align4(data.len()) - data.len()), 0);
    }
    out.extend_from_slice(&table);
    out.extend_from_slice(&body);
    // content hash over the whole file with the hash bytes zeroed
    let h = iha8_hash(&out);
    out[OFF_HASH..OFF_HASH + 8].copy_from_slice(&h.to_le_bytes());
    out
}

/// Build the complete `.cdf-ms` file of a directory map by replaying the builder:
/// 1. identity indices = first appearance in record order (identity table, bucket hash `identity_key_hash`);
/// 2. strings: record names (UTF-16 keys, record order); then the distinct names again as UTF-8 keys in
///    bucket order of a 7-bucket table keyed by the ci name hash (the `.` placeholder reuses its record sid);
///    then the directory path;
/// 3. blobs: records, section 0 (BackCompat string table sorted by name hash with `bucl_quicksort`),
///    info blob `{path sid, scope}`, section table `{0 -> S0, 1 -> info}` (the root);
/// 4. `GenerateCdf`: identities in bucket order (each interns its attribute strings and adds its type-4
///    blob), then the string table in bucket order (one type-2 blob per string);
/// 5. blobs are placed in bucket order of the blob table; the header hash is the IHA8 hash.
/// Lower-cased names in the iteration order of a map's section-0 name table (as `build` writes it:
/// first record per name, 7-bucket table by ci hash, then `bucl_quicksort` by the 32-bit hash).
pub fn name_table_order(files: &[FileRecord]) -> Vec<String> {
    let mut first: HashMap<&str, usize> = HashMap::new();
    for (i, f) in files.iter().enumerate() {
        first.entry(f.name.as_str()).or_insert(i);
    }
    let mut firsts: Vec<usize> = first.values().copied().collect();
    firsts.sort_unstable();
    let mut nt: BucketTable<usize> = BucketTable::new();
    for &i in &firsts {
        nt.append(i, lblob_ci_utf8(&files[i].name) as u32);
    }
    let nt_order: Vec<(u32, usize)> = nt.iter().map(|e| (e.hash, e.val)).collect();
    bucl_quicksort(&nt_order).into_iter().map(|(_, i)| files[i].name.to_lowercase()).collect()
}

/// Owner of the servicing stack: installed in its own (earlier) session.
fn is_early_owner(id: &[(Option<String>, String, String)]) -> bool {
    id.iter().any(|a| a.1.eq_ignore_ascii_case("name") && a.2 == "Microsoft-Windows-ServicingStack")
}

/// Record order of a map DISM rewrites (`LuaCdfContext::PortFileInformationBetweenCdfs`, see
/// docs/re/filemaps.md "Record order of updated maps"): unchanged records of the old map (same name
/// case-insensitively, owner identity and flags) are ported first, in the iteration order of the old
/// map's section-0 name table; every other record follows in directory enumeration order (`.` first,
/// then case-insensitive alphabetical). Servicing-stack records are written by an earlier session:
/// that session ports the map first, the update session then ports the intermediate map.
/// `base` = old records in record order, `new` = the new record set (any order). Verified 1895/1895
/// on the maps DISM changed for KB5043080 + KB5132057.
pub fn update_order(base: &[FileRecord], new: Vec<FileRecord>) -> Vec<FileRecord> {
    update_order_pass(base, new, true)
}

fn update_order_pass(base: &[FileRecord], new: Vec<FileRecord>, two_pass: bool) -> Vec<FileRecord> {
    let key = |r: &FileRecord| (r.name.to_lowercase(), r.identity.clone(), r.flags);
    let bset: std::collections::HashSet<_> = base.iter().map(key).collect();
    if two_pass {
        // changed servicing-stack records of the new set: the servicing-stack session writes them
        // first, each one replacing a dropped servicing-stack record of the same name (a map can
        // hold several records named alike, e.g. `.` of the x86 and the amd64 stack)
        let nset: std::collections::HashSet<_> = new.iter().map(key).collect();
        let mut cand: Vec<FileRecord> =
            new.iter().filter(|r| is_early_owner(&r.identity) && !bset.contains(&key(r))).cloned().collect();
        if !cand.is_empty() {
            let mut inter: Vec<FileRecord> = Vec::with_capacity(base.len() + cand.len());
            for b in base {
                if is_early_owner(&b.identity)
                    && !nset.contains(&key(b))
                    && let Some(p) = cand.iter().position(|c| c.name.eq_ignore_ascii_case(&b.name))
                {
                    inter.push(cand.remove(p));
                    continue;
                }
                inter.push(b.clone());
            }
            inter.extend(cand);
            let i1 = update_order_pass(base, inter, false);
            return update_order_pass(&i1, new, false);
        }
    }
    // (the servicing-stack session ports like any other: its changed records (poqexec) are not
    // ported but follow as new ones; the update session then ports them unchanged. 25H2 System32
    // KBDINMAR/KBDINORI and the 26H2 corpus' KBDKOR/KBDKNI, MSAlacEncoder/Decoder ties need it)
    let (mut ported, mut rest): (Vec<FileRecord>, Vec<FileRecord>) = new.into_iter().partition(|r| bset.contains(&key(r)));
    let rank: HashMap<String, usize> = name_table_order(base).into_iter().enumerate().map(|(i, n)| (n, i)).collect();
    ported.sort_by_key(|r| rank.get(&r.name.to_lowercase()).copied().unwrap_or(usize::MAX));
    rest.sort_by_key(|r| (r.name != ".", r.name.to_lowercase()));
    ported.extend(rest);
    ported
}

pub fn build(map: &FileMap) -> Vec<u8> {
    let mut b = Builder::new(map.flavor.clone());
    let files = &map.files;

    // 1. identity indices
    let mut id_t: BucketTable<usize> = BucketTable::new();
    let mut id_index: HashMap<&[Attr], usize> = HashMap::new();
    let mut id_attrs: Vec<&[Attr]> = Vec::new();
    let mut rec_ident: Vec<usize> = Vec::with_capacity(files.len());
    for f in files {
        let at: &[Attr] = &f.identity;
        let idx = match id_index.get(at) {
            Some(&i) => i,
            None => {
                let i = id_attrs.len();
                id_index.insert(at, i);
                id_attrs.push(at);
                id_t.append(i, identity_key_hash(at));
                i
            }
        };
        rec_ident.push(idx);
    }

    // 2a. record name strings (equal names share the sid)
    let rec_sid: Vec<u32> = files.iter().map(|f| b.intern(true, &f.name)).collect();
    // 2b. section-0 names: one entry per distinct name (first record wins), in a 7-bucket table by ci hash
    let mut first: HashMap<&str, usize> = HashMap::new();
    for (i, f) in files.iter().enumerate() {
        first.entry(f.name.as_str()).or_insert(i);
    }
    let mut firsts: Vec<usize> = first.values().copied().collect();
    firsts.sort_unstable();
    let mut nt: BucketTable<usize> = BucketTable::new();
    for &i in &firsts {
        nt.append(i, lblob_ci_utf8(&files[i].name) as u32);
    }
    let nt_order: Vec<(u32, usize)> = nt.iter().map(|e| (e.hash, e.val)).collect();
    let mut s0_sid = vec![0u32; files.len()];
    for &(_, i) in &nt_order {
        s0_sid[i] = if files[i].name == "." { rec_sid[i] } else { b.intern(false, &files[i].name) };
    }
    // 2c. directory path
    let path_sid = b.intern(true, &map.path);

    // 3. blobs: records, section 0, info, section table
    let rec_blob: Vec<u32> = (0..files.len())
        .map(|i| {
            let w = [files[i].flags, rec_sid[i], 0, 0, NONE, NONE, rec_ident[i] as u32];
            b.add_blob(BLOB_WORDS, words_bytes(&w))
        })
        .collect();
    let ents = bucl_quicksort(&nt_order);
    let mut s0 = Vec::with_capacity(4 + 12 * ents.len());
    put_u32(&mut s0, 1 | ((ents.len() as u32) << 8)); // flags = 1 (BackCompat), count
    for &(h, _) in &ents {
        put_u32(&mut s0, h);
    }
    for &(_, i) in &ents {
        put_u32(&mut s0, s0_sid[i]);
    }
    for &(_, i) in &ents {
        put_u32(&mut s0, rec_blob[i]);
    }
    let b_s0 = b.add_blob(BLOB_STRTAB, s0);
    let b_info = b.add_blob(BLOB_WORDS, words_bytes(&[path_sid, map.scope]));
    // ulong table: flags 0 | n << 8, keys {0, 1}, values {S0, info}
    let b_root = b.add_blob(BLOB_ULONG, words_bytes(&[2 << 8, 0, 1, b_s0, b_info]));

    // 4. GenerateCdf: identity table in bucket order, then the string table in bucket order
    let id_order: Vec<usize> = id_t.iter().map(|e| e.val).collect();
    let mut ident_blob = vec![0u32; id_attrs.len()];
    for idx in id_order {
        let attrs = id_attrs[idx];
        let mut w = vec![attrs.len() as u32];
        for (ns, name, value) in attrs {
            let ns_id = match ns {
                Some(ns) => b.intern(true, ns),
                None => NONE,
            };
            let name_id = b.intern(true, name);
            let value_id = b.intern(true, value);
            w.extend_from_slice(&[ns_id, name_id, value_id]);
        }
        ident_blob[idx] = b.add_blob(BLOB_IDENTITY, words_bytes(&w));
    }
    let str_order: Vec<u32> = b.str_t.iter().map(|e| e.val).collect();
    let mut str_blob = vec![0u32; b.strs.len()];
    for sid in str_order {
        let data = b.strs[sid as usize].1.as_bytes().to_vec();
        str_blob[sid as usize] = b.add_blob(BLOB_STRING, data);
    }

    // 5. container; blob data order = blob table bucket order
    let order: Vec<u32> = b.blobs_t.iter().map(|e| e.val).collect();
    serialize(&str_blob, &ident_blob, &b.blobs, &order, b_root)
}

// ---------------------------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------------------------

/// Decoded container: id tables and blobs as (type, data) slices.
struct Container<'a> {
    strings: Vec<u32>,
    idents: Vec<u32>,
    blobs: Vec<(u8, &'a [u8])>,
    root: u32,
}

fn read_table(d: &[u8], count: u32, off: u32, what: &str) -> Result<Vec<u32>> {
    if count == 0 {
        ensure!(off == 0, "empty {what} table with non-zero offset");
        return Ok(Vec::new());
    }
    let (count, off) = (count as usize, off as usize);
    ensure!(off + count * 4 <= d.len(), "{what} table beyond end of file");
    (0..count).map(|i| rd_u32(d, off + 4 * i)).collect()
}

fn read_container(d: &[u8]) -> Result<Container<'_>> {
    ensure!(d.len() >= HEADER_SIZE && &d[0..4] == MAGIC, "bad magic / too short");
    let n_blobs = rd_u32(d, OFF_BLOBS)?;
    let off_blobs = rd_u32(d, OFF_BLOBS + 4)? as usize;
    let strings = read_table(d, rd_u32(d, OFF_STRINGS)?, rd_u32(d, OFF_STRINGS + 4)?, "string")?;
    let idents = read_table(d, rd_u32(d, OFF_IDENTS)?, rd_u32(d, OFF_IDENTS + 4)?, "identity")?;
    let root = rd_u32(d, OFF_ROOT)?;
    let mut blobs = Vec::new();
    for i in 0..n_blobs as usize {
        let a = rd_u32(d, off_blobs + 8 * i)?;
        let off = rd_u32(d, off_blobs + 8 * i + 4)? as usize;
        let len = (a & 0xff_ffff) as usize;
        let data = d.get(off..off + len).ok_or_else(|| anyhow!("blob {i} beyond end of file"))?;
        blobs.push(((a >> 24) as u8, data));
    }
    Ok(Container { strings, idents, blobs, root })
}

impl Container<'_> {
    /// Text of a string id (`None` for the 0xffffffff marker); the blob must be a type-2 string.
    fn string(&self, sid: u32) -> Result<Option<String>> {
        if sid == NONE {
            return Ok(None);
        }
        let bid = *self.strings.get(sid as usize).ok_or_else(|| anyhow!("string id {sid} out of range"))?;
        let (ty, data) = self.blobs.get(bid as usize).ok_or_else(|| anyhow!("blob {bid} out of range"))?;
        ensure!(*ty == BLOB_STRING, "blob {bid} (string id {sid}) is not a string");
        Ok(Some(String::from_utf8_lossy(data).into_owned()))
    }

    fn text(&self, sid: u32) -> Result<String> {
        self.string(sid)?.ok_or_else(|| anyhow!("unexpected empty string id"))
    }

    fn blob(&self, bid: u32, ty: u8) -> Result<&[u8]> {
        let (t, data) = self.blobs.get(bid as usize).ok_or_else(|| anyhow!("blob {bid} out of range"))?;
        ensure!(*t == ty, "blob {bid} has type {t}, expected {ty}");
        Ok(*data)
    }
}

/// Words of a type-1 blob (length must be a multiple of 4).
fn words_of(b: &[u8]) -> Option<Vec<u32>> {
    if b.len() % 4 != 0 {
        return None;
    }
    Some(b.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect())
}

/// Decode a type-9 ulong table `hdr = flags | n << 8; keys; pad4; values` (flags 0x10/0x20: 16-bit keys/values).
fn decode_ulong(b: &[u8]) -> Option<(Vec<u32>, Vec<u32>)> {
    let h = u32::from_le_bytes(b.get(0..4)?.try_into().ok()?);
    let (flags, n) = (h & 0xff, (h >> 8) as usize);
    if flags & !0x30 != 0 {
        return None;
    }
    let ks = if flags & 0x10 != 0 { 2 } else { 4 };
    let vs = if flags & 0x20 != 0 { 2 } else { 4 };
    let vo = align4(4 + n * ks);
    if vo + n * vs != b.len() {
        return None;
    }
    Some(((0..n).map(|i| rd_elem(b, 4 + i * ks, ks)).collect(), (0..n).map(|i| rd_elem(b, vo + i * vs, vs)).collect()))
}

/// Decode the (id, value) columns of a hashed table (type 6): `hdr = flags | n << 8; [hash n*u32 unless
/// flags & 0x40]; ids; pad4; values`. FileMaps use the BackCompat variant (flags 1, hashes present).
fn decode_hash_table(b: &[u8]) -> Option<(Vec<u32>, Vec<u32>)> {
    let h = u32::from_le_bytes(b.get(0..4)?.try_into().ok()?);
    let (flags, n) = (h & 0xff, (h >> 8) as usize);
    if flags & !0x71 != 0 || flags & 0x40 != 0 {
        return None;
    }
    let ids_sz = if flags & 0x10 != 0 { 2 } else { 4 };
    let val_sz = if flags & 0x20 != 0 { 2 } else { 4 };
    let io = 4 + 4 * n;
    let vo = align4(io + n * ids_sz);
    if vo + n * val_sz != b.len() {
        return None;
    }
    Some(((0..n).map(|i| rd_elem(b, io + i * ids_sz, ids_sz)).collect(), (0..n).map(|i| rd_elem(b, vo + i * val_sz, val_sz)).collect()))
}

/// Parse a directory FileMap into its semantic model. The hash flavor is not stored in the file, so the
/// map is rebuilt with both flavors and the one that reproduces `data` is kept (X64 if neither does).
/// Records are all 7-word type-1 blobs in blob-id order; the section-0 table, the info blob and the
/// identities are only validated (names, record blobs and identity indices must resolve).
pub fn parse(data: &[u8]) -> Result<FileMap> {
    let c = read_container(data)?;
    // identities (identity index -> attributes)
    let mut identities: Vec<Vec<Attr>> = Vec::with_capacity(c.idents.len());
    for (idx, &bid) in c.idents.iter().enumerate() {
        let b = c.blob(bid, BLOB_IDENTITY).map_err(|e| anyhow!("identity {idx}: {e}"))?;
        let w = words_of(b).filter(|w| !w.is_empty() && w.len() == 1 + 3 * w[0] as usize);
        let w = w.ok_or_else(|| anyhow!("identity {idx} (blob {bid}) is malformed"))?;
        let mut attrs = Vec::new();
        for t in w[1..].chunks_exact(3) {
            attrs.push((c.string(t[0])?, c.text(t[1])?, c.text(t[2])?));
        }
        identities.push(attrs);
    }
    // section table
    let root = c.blob(c.root, BLOB_ULONG).map_err(|e| anyhow!("root blob: {e}"))?;
    let (keys, vals) = decode_ulong(root).ok_or_else(|| anyhow!("root blob {} is not a ulong table", c.root))?;
    let sections: HashMap<u32, u32> = keys.into_iter().zip(vals).collect();
    // info blob: { directory path sid, scope }
    let info_bid = *sections.get(&1).ok_or_else(|| anyhow!("no section 1"))?;
    let info = words_of(c.blob(info_bid, BLOB_WORDS)?).filter(|w| w.len() == 2).ok_or_else(|| anyhow!("section 1 is not a 2-word info blob"))?;
    let path = c.text(info[0])?;
    let scope = info[1];
    // section 0: file-name table; every entry must resolve to a record
    let s0_bid = *sections.get(&0).ok_or_else(|| anyhow!("no section 0"))?;
    let (ids, recs) = decode_hash_table(c.blob(s0_bid, BLOB_STRTAB)?).ok_or_else(|| anyhow!("section 0 is not a string table"))?;
    for (&sid, &rec) in ids.iter().zip(&recs) {
        c.text(sid)?;
        let w = words_of(c.blob(rec, BLOB_WORDS)?).filter(|w| w.len() == RECORD_WORDS);
        let w = w.ok_or_else(|| anyhow!("record blob {rec} is not a {RECORD_WORDS}-word record"))?;
        ensure!((w[6] as usize) < identities.len(), "record {rec}: identity index out of range");
    }
    // records in blob-id order
    let mut files = Vec::new();
    for (ty, b) in &c.blobs {
        if *ty != BLOB_WORDS || b.len() != RECORD_WORDS * 4 {
            continue;
        }
        let w = words_of(b).unwrap_or_default();
        let identity = identities.get(w[6] as usize).ok_or_else(|| anyhow!("record identity index {} out of range", w[6]))?.clone();
        files.push(FileRecord { name: c.text(w[1])?, identity, flags: w[0] });
    }
    if files.is_empty() {
        bail!("not a directory FileMap: no records");
    }
    let mut map = FileMap { path, scope, files, flavor: Flavor::X64 };
    for flavor in [Flavor::X64, Flavor::X86] {
        map.flavor = flavor;
        if build(&map) == data {
            return Ok(map);
        }
    }
    map.flavor = Flavor::X64;
    Ok(map)
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Record order of the maps DISM rewrote (reference/filemaps/{base,ref}, env LEAN11_FM_REF = that
    /// directory): `update_order(base, reversed ref set)` must give ref's order for every changed map.
    #[test]
    #[ignore]
    fn update_order_matches_dism() {
        let Ok(dir) = std::env::var("LEAN11_FM_REF") else { return };
        let dir = std::path::Path::new(&dir);
        let base: HashMap<String, std::path::PathBuf> =
            std::fs::read_dir(dir.join("base")).unwrap().flatten().map(|e| (e.file_name().to_string_lossy().to_lowercase(), e.path())).collect();
        let (mut n, mut ok) = (0, 0);
        for e in std::fs::read_dir(dir.join("ref")).unwrap().flatten() {
            let Some(b) = base.get(&e.file_name().to_string_lossy().to_lowercase()) else { continue };
            let (Ok(r), Ok(b)) = (parse(&std::fs::read(e.path()).unwrap()), parse(&std::fs::read(b).unwrap())) else { continue };
            if r.files == b.files {
                continue;
            }
            n += 1;
            let mut set = r.files.clone();
            if std::env::var("LEAN11_FM_REVERSE").is_ok() {
                set.reverse();
            }
            if update_order(&b.files, set) == r.files {
                ok += 1;
            } else if n - ok <= 3 {
                eprintln!("mismatch {}", e.file_name().to_string_lossy());
            }
        }
        eprintln!("{ok}/{n}");
        assert_eq!(ok, n);
        assert!(n > 1000);
    }

    /// `base_$$_tapi_401030b7a18c2556.cdf-ms` (560 bytes, directory `TAPI` without files: the `.` placeholder).
    const TAPI: [u8; 560] = [
        0x50, 0x63, 0x6d, 0x48, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa3, 0x4f, 0x67, 0x42,
        0x42, 0x7f, 0x68, 0x0e, 0x11, 0x00, 0x00, 0x00, 0x88, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00,
        0x54, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0x1b, 0x35, 0x28, 0x25, 0xd5, 0x55, 0x41, 0xac, 0xb0, 0x6e, 0x7c,
        0x64, 0xc7, 0x25, 0xd8, 0x0e, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00,
        0x0a, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x01, 0x4c, 0x01, 0x00, 0x00,
        0x10, 0x00, 0x00, 0x06, 0xcc, 0x01, 0x00, 0x00, 0x08, 0x00, 0x00, 0x01, 0x30, 0x01, 0x00, 0x00,
        0x14, 0x00, 0x00, 0x09, 0x98, 0x01, 0x00, 0x00, 0x40, 0x00, 0x00, 0x04, 0xec, 0x01, 0x00, 0x00,
        0x10, 0x00, 0x00, 0x02, 0x38, 0x01, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x02, 0x68, 0x01, 0x00, 0x00,
        0x15, 0x00, 0x00, 0x02, 0x10, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00, 0x02, 0xac, 0x01, 0x00, 0x00,
        0x0c, 0x00, 0x00, 0x02, 0xb0, 0x01, 0x00, 0x00, 0x06, 0x00, 0x00, 0x02, 0x28, 0x01, 0x00, 0x00,
        0x04, 0x00, 0x00, 0x02, 0x48, 0x01, 0x00, 0x00, 0x1d, 0x00, 0x00, 0x02, 0x78, 0x01, 0x00, 0x00,
        0x05, 0x00, 0x00, 0x02, 0xdc, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x02, 0x2c, 0x02, 0x00, 0x00,
        0x07, 0x00, 0x00, 0x02, 0xe4, 0x01, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x02, 0xbc, 0x01, 0x00, 0x00,
        0x50, 0x72, 0x6f, 0x63, 0x65, 0x73, 0x73, 0x6f, 0x72, 0x41, 0x72, 0x63, 0x68, 0x69, 0x74, 0x65,
        0x63, 0x74, 0x75, 0x72, 0x65, 0x00, 0x00, 0x00, 0x4e, 0x6f, 0x6e, 0x53, 0x78, 0x53, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x33, 0x31, 0x62, 0x66, 0x33, 0x38, 0x35, 0x36,
        0x61, 0x64, 0x33, 0x36, 0x34, 0x65, 0x33, 0x35, 0x54, 0x41, 0x50, 0x49, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x31, 0x30, 0x2e, 0x30, 0x2e, 0x32, 0x36, 0x31,
        0x30, 0x30, 0x2e, 0x39, 0x32, 0x37, 0x38, 0x00, 0x4d, 0x69, 0x63, 0x72, 0x6f, 0x73, 0x6f, 0x66,
        0x74, 0x2d, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2d, 0x54, 0x61, 0x70, 0x69, 0x53, 0x65,
        0x72, 0x76, 0x69, 0x63, 0x65, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x4e, 0x61, 0x6d, 0x65,
        0x56, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x53, 0x63, 0x6f, 0x70, 0x65, 0x50, 0x75, 0x62, 0x6c,
        0x69, 0x63, 0x4b, 0x65, 0x79, 0x54, 0x6f, 0x6b, 0x65, 0x6e, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x02, 0x7d, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61, 0x6d, 0x64, 0x36,
        0x34, 0x00, 0x00, 0x00, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x00, 0x05, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x06, 0x00, 0x00, 0x00,
        0x07, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x08, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0x0a, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x2e, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn names() {
        assert!(file_name("system32\\perceptionsimulation", 1).ends_with("_782fb292607e7bbe.cdf-ms"));
        assert!(file_name("logs\\uopproviders", 1).ends_with("_7e05e9ff56a3e413.cdf-ms"));
        assert_eq!(file_name("TAPI", 1), "$$_tapi_401030b7a18c2556.cdf-ms");
        assert_eq!(file_name("", 1), "$$.cdf-ms");
        assert_eq!(file_name("Users", 2), "users.cdf-ms");
    }

    #[test]
    fn roundtrip_tapi() {
        let m = parse(&TAPI).unwrap();
        assert_eq!(m.path, "TAPI");
        assert_eq!(m.scope, 1);
        assert_eq!(m.flavor, Flavor::X64);
        assert_eq!(m.files.len(), 1);
        assert_eq!(m.files[0].name, ".");
        assert_eq!(m.files[0].identity.len(), 5);
        assert_eq!(build(&m), TAPI.to_vec());
        assert_eq!(file_name(&m.path, m.scope), "$$_tapi_401030b7a18c2556.cdf-ms");
    }

    /// Rebuild real maps byte for byte: LEAN11_FM_RT=<file.cdf-ms>[;...]
    #[test]
    #[ignore]
    fn roundtrip_files() {
        let spec = std::env::var("LEAN11_FM_RT").expect("LEAN11_FM_RT");
        for f in spec.split(';') {
            let d = std::fs::read(f).unwrap();
            let m = parse(&d).unwrap();
            let b = build(&m);
            if b != d {
                let first = b.iter().zip(&d).position(|(x, y)| x != y).unwrap_or(b.len().min(d.len()));
                let (mine, theirs) = (name_table_order(&m.files), name_table_order(&parse(&b).unwrap().files));
                eprintln!("{f}: differs at 0x{first:x} (len {} vs {}), name order equal: {}", b.len(), d.len(), mine == theirs);
            }
            assert!(b == d, "{f}");
        }
    }

    #[test]
    fn x86_flavor_differs() {
        let mut m = parse(&TAPI).unwrap();
        m.flavor = Flavor::X86;
        // same content, other hash flavor: still parses back (maybe with another blob order)
        let again = parse(&build(&m)).unwrap();
        assert_eq!(again.files, m.files);
    }

    #[test]
    fn murmur_known_values() {
        // MurmurHash3_x86_32 reference vectors
        assert_eq!(murmur3_x86_32(b"", 0), 0);
        assert_eq!(murmur3_x86_32(b"", 1), 0x514E_28B7);
        assert_eq!(murmur3_x86_32(b"test", 0), 0xBA6B_D213);
    }

    #[test]
    fn quicksort_sorts() {
        let mut x = 12345u32;
        let items: Vec<(u32, usize)> = (0..200)
            .map(|i| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24, i)
            })
            .collect();
        let sorted = bucl_quicksort(&items);
        assert_eq!(sorted.len(), items.len());
        assert!(sorted.windows(2).all(|w| w[0].0 <= w[1].0));
    }
}
