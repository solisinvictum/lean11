//! Byte format of the objects stored in the WMI repository (`OBJECTS.DATA` records written by
//! `repdrvfs.dll` from `fastprox.dll` objects): class definitions (`CD_`), instances (`CI_/IL_`,
//! `KI_/I_`) and reverse reference records (`KI_/IR_/R_`).
//!
//! This is a port of the verified Python model `scripts/re/wmiobj.py` (format description and the
//! evidence per rule: `docs/re/wmi-objects.md`). Two directions exist for every object:
//! - [`serialize`] writes the *stored* bytes from a parsed model (all residue is kept in the model,
//!   `serialize(parse(x)) == x`).
//! - [`build`] writes the bytes from the *semantic* fields only, i.e. what a fresh compile produces
//!   (heap in allocation order, `__PARAMETERS` objects of methods from the fastprox heap
//!   simulation). Bytes that are uninitialised memory in the original writer (see section 8 of the
//!   document) are taken from the model and counted in a [`Report`].
//!
//! Objects that depend on class definitions (superclass slot layouts, instance property tables) are
//! parsed against a [`Repo`], a map from index key to object bytes (no repository file access).

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::OnceLock;

use anyhow::{Result, anyhow, bail, ensure};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------------------------
// Low level helpers
// ---------------------------------------------------------------------------------------------

/// CIM type flag: array.
const TYPE_ARRAY: u32 = 0x2000;
/// Known-string id of `CIMTYPE`.
const KNOWN_CIMTYPE: u32 = 10;
/// Known-string table of fastprox (`CKnownStringTable`), index 2 is unknown.
const KNOWN: [&str; 11] = [
    "", "key", "", "read", "write", "volatile", "provider", "dynamic", "CIMWIN32", "DWORD", "CIMTYPE",
];
/// Heap reference meaning "none".
const NO_REF: u32 = 0xffff_ffff;

/// Counters of the bytes that `build` had to take from the stored object (uninitialised memory in the
/// original writer) and of inferred hidden compiler inputs. Keys: `nd_pad_bits`, `method_pad3`,
/// `methods_pad2`, `null_slot_residue(slots)`, `emb_object_stored(flags!=5)`, `ref_tail8` (bytes),
/// `hidden_inputs_inferred(objects)`.
#[derive(Debug, Default, Clone)]
pub struct Report {
    /// Counter per kind.
    pub counts: BTreeMap<String, u64>,
}

impl Report {
    fn add(&mut self, key: &str, n: u64) {
        *self.counts.entry(key.to_string()).or_insert(0) += n;
    }

    /// Counter value (0 when absent).
    pub fn get(&self, key: &str) -> u64 {
        self.counts.get(key).copied().unwrap_or(0)
    }

    /// Add all counters of `other`.
    pub fn merge(&mut self, other: &Report) {
        for (k, v) in &other.counts {
            self.add(k, *v);
        }
    }
}

fn sl(b: &[u8], o: usize, n: usize) -> Result<&[u8]> {
    let e = o.checked_add(n).ok_or_else(|| anyhow!("offset overflow"))?;
    b.get(o..e).ok_or_else(|| anyhow!("truncated: {}+{} > {}", o, n, b.len()))
}

fn rd_u8(b: &[u8], o: usize) -> Result<u8> {
    Ok(sl(b, o, 1)?[0])
}

fn rd_u16(b: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(sl(b, o, 2)?.try_into()?))
}

fn rd_u32(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(sl(b, o, 4)?.try_into()?))
}

fn rd_u64(b: &[u8], o: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(sl(b, o, 8)?.try_into()?))
}

fn fixed<const N: usize>(raw: &[u8]) -> Result<[u8; N]> {
    <[u8; N]>::try_from(raw).map_err(|_| anyhow!("value slot of {} bytes, expected {}", raw.len(), N))
}

fn utf16le(b: &[u8]) -> Result<String> {
    ensure!(b.len().is_multiple_of(2), "odd UTF-16 byte length");
    let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Ok(String::from_utf16(&units)?)
}

fn put_utf16(out: &mut Vec<u8>, s: &str) {
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
}

fn utf16_len(s: &str) -> u32 {
    s.encode_utf16().count() as u32
}

/// Size of a value slot of the base type `b` (low byte of a CIM type word).
fn base_size(b: u32) -> Option<usize> {
    Some(match b {
        0x02 => 2,
        0x03 | 0x04 => 4,
        0x05 => 8,
        0x08 => 4,
        0x0b => 2,
        0x0d => 4,
        0x10 | 0x11 => 1,
        0x12 => 2,
        0x13 => 4,
        0x14 | 0x15 => 8,
        0x65 | 0x66 => 4,
        0x67 => 2,
        _ => return None,
    })
}

/// Types whose value is a heap string.
fn is_str(b: u32) -> bool {
    matches!(b, 0x08 | 0x65 | 0x66)
}

/// Size of the value-table / qualifier-value slot for the CIM type word `t` (4 for arrays and all
/// heap types).
pub fn tsize(t: u32) -> Result<usize> {
    if t & TYPE_ARRAY != 0 {
        Ok(4)
    } else {
        base_size(t & 0xff).ok_or_else(|| anyhow!("unknown CIM type {:#x}", t))
    }
}

/// Heap string: flag 0 = latin1 + NUL when all chars < 0x100, else flag 1 = UTF-16LE + 0000.
pub fn enc_str(s: &str) -> Vec<u8> {
    if s.chars().all(|c| (c as u32) < 0x100) {
        let mut v = vec![0u8];
        v.extend(s.chars().map(|c| c as u8));
        v.push(0);
        v
    } else {
        let mut v = vec![1u8];
        put_utf16(&mut v, s);
        v.extend_from_slice(&[0, 0]);
        v
    }
}

/// Decode a heap string at `o` -> (string, end offset).
pub fn dec_str(h: &[u8], o: usize) -> Result<(String, usize)> {
    let flag = *h.get(o).ok_or_else(|| anyhow!("string offset {} outside heap", o))?;
    let rest = &h[o + 1..];
    if flag == 0 {
        let n = rest.iter().position(|&c| c == 0).ok_or_else(|| anyhow!("unterminated string"))?;
        Ok((rest[..n].iter().map(|&c| c as char).collect(), o + 1 + n + 1))
    } else {
        let mut e = 0usize;
        loop {
            ensure!(e + 2 <= rest.len(), "unterminated UTF-16 string");
            if rest[e] == 0 && rest[e + 1] == 0 && e.is_multiple_of(2) {
                break;
            }
            e += 1;
        }
        Ok((utf16le(&rest[..e])?, o + 1 + e + 2))
    }
}

// ---------------------------------------------------------------------------------------------
// Values, names, qualifiers
// ---------------------------------------------------------------------------------------------

/// A CIM value (property default, instance value, qualifier value).
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// Signed integer types (sint8/16/32/64).
    Int(i64),
    /// Unsigned integer types and char16.
    UInt(u64),
    /// real32 / real64.
    Real(f64),
    /// boolean.
    Bool(bool),
    /// string, datetime, reference.
    Str(String),
    /// Array of the above.
    Array(Vec<Value>),
}

fn to_int(v: &Value) -> Result<i128> {
    Ok(match v {
        Value::Int(i) => *i as i128,
        Value::UInt(u) => *u as i128,
        Value::Bool(b) => *b as i128,
        _ => bail!("value {:?} is not an integer", v),
    })
}

fn to_real(v: &Value) -> Result<f64> {
    Ok(match v {
        Value::Real(f) => *f,
        Value::Int(i) => *i as f64,
        Value::UInt(u) => *u as f64,
        _ => bail!("value {:?} is not a number", v),
    })
}

/// Non-heap value -> slot bytes.
fn enc_val(t: u32, v: &Value) -> Result<Vec<u8>> {
    Ok(match t & 0xff {
        0x0b => {
            let truth = match v {
                Value::Bool(b) => *b,
                other => to_int(other)? != 0,
            };
            if truth { vec![0xff, 0xff] } else { vec![0, 0] }
        }
        0x02 => i16::try_from(to_int(v)?)?.to_le_bytes().to_vec(),
        0x03 => i32::try_from(to_int(v)?)?.to_le_bytes().to_vec(),
        0x10 => i8::try_from(to_int(v)?)?.to_le_bytes().to_vec(),
        0x11 => u8::try_from(to_int(v)?)?.to_le_bytes().to_vec(),
        0x12 | 0x67 => u16::try_from(to_int(v)?)?.to_le_bytes().to_vec(),
        0x13 => u32::try_from(to_int(v)?)?.to_le_bytes().to_vec(),
        0x14 => i64::try_from(to_int(v)?)?.to_le_bytes().to_vec(),
        0x15 => u64::try_from(to_int(v)?)?.to_le_bytes().to_vec(),
        0x04 => (to_real(v)? as f32).to_le_bytes().to_vec(),
        0x05 => to_real(v)?.to_le_bytes().to_vec(),
        b => bail!("no inline encoding for CIM type {:#x}", b),
    })
}

/// Slot bytes -> non-heap value.
fn dec_val(t: u32, raw: &[u8]) -> Result<Value> {
    Ok(match t & 0xff {
        0x0b => Value::Bool(fixed::<2>(raw)? != [0, 0]),
        0x02 => Value::Int(i16::from_le_bytes(fixed(raw)?) as i64),
        0x03 => Value::Int(i32::from_le_bytes(fixed(raw)?) as i64),
        0x10 => Value::Int(i8::from_le_bytes(fixed(raw)?) as i64),
        0x11 => Value::UInt(u8::from_le_bytes(fixed(raw)?) as u64),
        0x12 | 0x67 => Value::UInt(u16::from_le_bytes(fixed(raw)?) as u64),
        0x13 => Value::UInt(u32::from_le_bytes(fixed(raw)?) as u64),
        0x14 => Value::Int(i64::from_le_bytes(fixed(raw)?)),
        0x15 => Value::UInt(u64::from_le_bytes(fixed(raw)?)),
        0x04 => Value::Real(f32::from_le_bytes(fixed(raw)?) as f64),
        0x05 => Value::Real(f64::from_le_bytes(fixed(raw)?)),
        b => bail!("no inline decoding for CIM type {:#x}", b),
    })
}

/// Name of a property or qualifier: heap string or fastprox known-string id (name reference bit 31).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Name {
    /// Known-string id (1 key, 3 read, 4 write, 5 volatile, 6 provider, 7 dynamic, 10 CIMTYPE).
    Known(u32),
    /// Heap string.
    Text(String),
}

impl Name {
    /// Convenience constructor for a heap-string name.
    pub fn text(s: &str) -> Name {
        Name::Text(s.to_string())
    }

    /// The name as text (known ids by their table text).
    pub fn as_text(&self) -> String {
        match self {
            Name::Known(i) => KNOWN.get(*i as usize).copied().unwrap_or("").to_string(),
            Name::Text(s) => s.clone(),
        }
    }

    /// Name reference as stored: known id with bit 31, else the heap offset of the string.
    fn put(&self, hp: &mut Heap, name_ref: Option<u32>) -> Result<u32> {
        match self {
            Name::Known(i) => Ok(0x8000_0000 | *i),
            Name::Text(s) => hp.put(&enc_str(s), name_ref),
        }
    }
}

/// A qualifier. The `*_ref` fields are residue (heap offsets) used by [`serialize`] only.
#[derive(Debug, Clone, PartialEq)]
pub struct Qual {
    /// Qualifier name.
    pub name: Name,
    /// Flavor byte.
    pub flavor: u8,
    /// CIM type word.
    pub ty: u32,
    /// Value.
    pub value: Value,
    /// RAW: heap offset of the name string.
    pub name_ref: Option<u32>,
    /// RAW: heap offset of the value (string / array block).
    pub value_ref: Option<u32>,
    /// RAW: heap offsets of the array element strings.
    pub elem_refs: Option<Vec<u32>>,
}

impl Qual {
    /// Qualifier from its semantic fields.
    pub fn new(name: Name, flavor: u8, ty: u32, value: Value) -> Qual {
        Qual { name, flavor, ty, value, name_ref: None, value_ref: None, elem_refs: None }
    }
}

/// Heap writer. Replay mode (raw heap given): items are written at their recorded offsets into a copy
/// of the raw heap (residue preserved). Build mode: items are appended in call order.
struct Heap {
    replay: bool,
    b: Vec<u8>,
}

impl Heap {
    fn new(raw: Option<&[u8]>) -> Heap {
        Heap { replay: raw.is_some(), b: raw.map(|r| r.to_vec()).unwrap_or_default() }
    }

    fn write(&mut self, at: usize, data: &[u8]) -> Result<()> {
        ensure!(at <= self.b.len(), "heap write at {} beyond end {}", at, self.b.len());
        if at + data.len() > self.b.len() {
            self.b.resize(at + data.len(), 0);
        }
        self.b[at..at + data.len()].copy_from_slice(data);
        Ok(())
    }

    fn put(&mut self, data: &[u8], r: Option<u32>) -> Result<u32> {
        if self.replay {
            let r = r.ok_or_else(|| anyhow!("replay without heap reference"))?;
            self.write(r as usize, data)?;
            Ok(r)
        } else {
            let r = self.b.len() as u32;
            self.b.extend_from_slice(data);
            Ok(r)
        }
    }

    fn patch(&mut self, r: u32, data: &[u8]) -> Result<()> {
        self.write(r as usize, data)
    }
}

type HeapVal = (Value, Option<u32>, Option<Vec<u32>>);

/// Value from slot bytes `raw` (4 byte reference for strings and arrays) -> (value, ref, element refs).
fn dec_val_heap(h: &[u8], t: u32, raw: &[u8]) -> Result<HeapVal> {
    let b = t & 0xff;
    if t & TYPE_ARRAY != 0 {
        let r = rd_u32(raw, 0)? as usize;
        let cnt = rd_u32(h, r)? as usize;
        let sz = base_size(b).ok_or_else(|| anyhow!("unknown CIM type {:#x}", t))?;
        let mut vals = Vec::new();
        if is_str(b) {
            let mut er = Vec::new();
            for i in 0..cnt {
                let x = rd_u32(h, r + 4 + 4 * i)?;
                vals.push(Value::Str(dec_str(h, x as usize)?.0));
                er.push(x);
            }
            Ok((Value::Array(vals), Some(r as u32), Some(er)))
        } else {
            for i in 0..cnt {
                vals.push(dec_val(t, sl(h, r + 4 + sz * i, sz)?)?);
            }
            Ok((Value::Array(vals), Some(r as u32), None))
        }
    } else if is_str(b) {
        let r = rd_u32(raw, 0)?;
        Ok((Value::Str(dec_str(h, r as usize)?.0), Some(r), None))
    } else {
        Ok((dec_val(t, raw)?, None, None))
    }
}

/// Encode a value into the heap if needed; returns the slot bytes.
fn enc_val_heap(hp: &mut Heap, t: u32, v: &Value, r: Option<u32>, er: Option<&[u32]>) -> Result<Vec<u8>> {
    let b = t & 0xff;
    if t & TYPE_ARRAY != 0 {
        let items = match v {
            Value::Array(a) => a,
            _ => bail!("array type {:#x} with scalar value", t),
        };
        let cnt = items.len() as u32;
        if is_str(b) {
            let mut blk = cnt.to_le_bytes().to_vec();
            blk.resize(4 + 4 * items.len(), 0);
            let at = hp.put(&blk, r)?;
            let mut refs = Vec::new();
            for (i, s) in items.iter().enumerate() {
                let s = match s {
                    Value::Str(s) => s,
                    _ => bail!("string array with non-string element"),
                };
                refs.push(hp.put(&enc_str(s), er.and_then(|e| e.get(i).copied()))?);
            }
            let mut patch = cnt.to_le_bytes().to_vec();
            for x in refs {
                patch.extend_from_slice(&x.to_le_bytes());
            }
            hp.patch(at, &patch)?;
            Ok(at.to_le_bytes().to_vec())
        } else {
            let mut blk = cnt.to_le_bytes().to_vec();
            for x in items {
                blk.extend(enc_val(t, x)?);
            }
            let at = hp.put(&blk, r)?;
            Ok(at.to_le_bytes().to_vec())
        }
    } else if is_str(b) {
        match v {
            Value::Str(s) => Ok(hp.put(&enc_str(s), r)?.to_le_bytes().to_vec()),
            _ => bail!("string type with non-string value"),
        }
    } else {
        enc_val(t, v)
    }
}

/// Qualifier set at `b[o..]` with strings from heap `h` -> (qualifiers, end offset).
fn parse_qualset(b: &[u8], o: usize, h: &[u8]) -> Result<(Vec<Qual>, usize)> {
    let ql = rd_u32(b, o)? as usize;
    let end = o.checked_add(ql).ok_or_else(|| anyhow!("overflow"))?;
    let mut q = o + 4;
    let mut out = Vec::new();
    while q < end {
        let nr = rd_u32(b, q)?;
        let fl = rd_u8(b, q + 4)?;
        let ty = rd_u32(b, q + 5)?;
        q += 9;
        let sz = tsize(ty)?;
        let raw = sl(b, q, sz)?;
        q += sz;
        let (name, nref) = if nr >> 31 != 0 {
            (Name::Known(nr & 0x7fff_ffff), None)
        } else {
            (Name::Text(dec_str(h, nr as usize)?.0), Some(nr))
        };
        let (value, vref, er) = dec_val_heap(h, ty, raw)?;
        out.push(Qual { name, flavor: fl, ty, value, name_ref: nref, value_ref: vref, elem_refs: er });
    }
    ensure!(q == end, "qualifier set length mismatch");
    Ok((out, q))
}

fn enc_qualset(hp: &mut Heap, quals: &[Qual], replay: bool) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    for qu in quals {
        let nr = qu.name.put(hp, if replay { qu.name_ref } else { None })?;
        body.extend_from_slice(&nr.to_le_bytes());
        body.push(qu.flavor);
        body.extend_from_slice(&qu.ty.to_le_bytes());
        let slot = enc_val_heap(
            hp,
            qu.ty,
            &qu.value,
            if replay { qu.value_ref } else { None },
            if replay { qu.elem_refs.as_deref() } else { None },
        )?;
        body.extend(slot);
    }
    let mut out = ((4 + body.len()) as u32).to_le_bytes().to_vec();
    out.extend(body);
    Ok(out)
}

fn qs_size(quals: &[Qual]) -> Result<usize> {
    let mut n = 4;
    for q in quals {
        n += 9 + tsize(q.ty)?;
    }
    Ok(n)
}

// ---------------------------------------------------------------------------------------------
// Class part
// ---------------------------------------------------------------------------------------------

/// Property declared by a class part (or a `__PARAMETERS` parameter).
#[derive(Debug, Clone, PartialEq)]
pub struct Prop {
    /// Property name.
    pub name: Name,
    /// CIM type word.
    pub ty: u32,
    /// Slot index in the whole chain.
    pub index: usize,
    /// Offset of the slot in the value table.
    pub offset: usize,
    /// Inheritance level.
    pub level: u32,
    /// Property qualifiers.
    pub quals: Vec<Qual>,
    /// nd bits: bit0 NULL (no value), bit1 value inherited. 0 = own default value present.
    pub state: u8,
    /// Default value (state 0 only).
    pub default: Option<Value>,
    /// RAW: heap offset of the name.
    pub name_ref: Option<u32>,
    /// RAW: heap offset of the property info block.
    pub info_ref: Option<u32>,
    /// RAW: heap offset of the default value.
    pub default_ref: Option<u32>,
    /// RAW: heap offsets of default array elements.
    pub default_elem_refs: Option<Vec<u32>>,
    /// RAW: slot bytes (NULL slots may hold residue instead of FF).
    pub slot_raw: Option<Vec<u8>>,
}

impl Prop {
    /// Property from semantic fields: level 0, no qualifiers, NULL (state 1) until `state`/`default` are set.
    pub fn new(name: Name, ty: u32, index: usize, offset: usize) -> Prop {
        Prop {
            name,
            ty,
            index,
            offset,
            level: 0,
            quals: Vec::new(),
            state: 1,
            default: None,
            name_ref: None,
            info_ref: None,
            default_ref: None,
            default_elem_refs: None,
            slot_raw: None,
        }
    }
}

/// Slot of the inherited part of the value table (property declared in a superclass).
#[derive(Debug, Clone, PartialEq)]
pub struct InhSlot {
    /// Slot index.
    pub index: usize,
    /// CIM type word.
    pub ty: u32,
    /// Offset in the value table.
    pub offset: usize,
    /// nd bits.
    pub state: u8,
    /// Slot bytes (copy of the parent default; for heap types a stale reference).
    pub raw: Vec<u8>,
}

/// Class part of a class definition (also of `__PARAMETERS` objects).
#[derive(Debug, Clone, PartialEq)]
pub struct ClassPart {
    /// Class name (None for the empty parent part).
    pub name: Option<String>,
    /// Class qualifiers.
    pub quals: Vec<Qual>,
    /// Own properties in property-table order (sorted by lower-case name).
    pub props: Vec<Prop>,
    /// Slots of superclass properties.
    pub inh: Vec<InhSlot>,
    /// Derivation (superclass names, nearest first).
    pub deriv: Vec<String>,
    /// RAW: reserved byte after the part length.
    pub res: u8,
    /// RAW: heap offset of the class name.
    pub name_ref: u32,
    /// RAW: the stored heap.
    pub heap_raw: Vec<u8>,
    /// RAW: bit 31 of the heap size.
    pub heap_flag: u8,
    /// RAW: bytes between heap end and part end.
    pub pad: Vec<u8>,
    /// Context for the nd pad rule: (slot count of the superclass chain, its nd pad bits).
    pub parent_nd: Option<(usize, Option<u8>)>,
    /// Unused bit pairs of the last nd byte (uninitialised memory).
    pub nd_pad: Option<u8>,
    /// RAW: stored part length.
    pub el: Option<u32>,
}

impl ClassPart {
    /// Empty class part with the given name.
    pub fn new(name: Option<&str>) -> ClassPart {
        ClassPart {
            name: name.map(|s| s.to_string()),
            quals: Vec::new(),
            props: Vec::new(),
            inh: Vec::new(),
            deriv: Vec::new(),
            res: 0,
            name_ref: 0,
            heap_raw: Vec::new(),
            heap_flag: 1,
            pad: Vec::new(),
            parent_nd: None,
            nd_pad: None,
            el: None,
        }
    }
}

fn parse_deriv(b: &[u8]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut q = 4usize;
    while q < b.len() {
        let (s, e) = dec_str(b, q)?;
        ensure!(rd_u32(b, e)? as usize == e - q, "derivation size mismatch");
        out.push(s);
        q = e + 4;
    }
    ensure!(q == b.len(), "derivation length mismatch");
    Ok(out)
}

fn enc_deriv(names: &[String]) -> Vec<u8> {
    let mut body = Vec::new();
    for n in names {
        let s = enc_str(n);
        body.extend_from_slice(&s);
        body.extend_from_slice(&(s.len() as u32).to_le_bytes());
    }
    let mut out = ((4 + body.len()) as u32).to_le_bytes().to_vec();
    out.extend(body);
    out
}

/// (index, type, offset) of a slot of the superclass chain.
type SlotInfo = (usize, u32, usize);

/// Class part at `v[p..]`; `parent_slots` = slots of the whole superclass chain -> (part, end offset).
fn parse_cp(v: &[u8], p: usize, parent_slots: &[SlotInfo]) -> Result<(ClassPart, usize)> {
    let el = rd_u32(v, p)? as usize;
    let res = rd_u8(v, p + 4)?;
    let nameref = rd_u32(v, p + 5)?;
    let ndlen = rd_u32(v, p + 9)? as usize;
    let mut q = p + 13;
    let dl = rd_u32(v, q)? as usize;
    let deriv = parse_deriv(sl(v, q, dl)?)?;
    q += dl;
    let ql = rd_u32(v, q)? as usize;
    let qraw = sl(v, q, ql)?;
    q += ql;
    let pc = rd_u32(v, q)? as usize;
    q += 4;
    let mut ptab = Vec::new();
    for i in 0..pc {
        ptab.push((rd_u32(v, q + 8 * i)?, rd_u32(v, q + 8 * i + 4)?));
    }
    q += 8 * pc;
    let nd = sl(v, q, ndlen)?;
    q += ndlen;
    let hs = rd_u32(v, q)?;
    q += 4;
    let hl = (hs & 0x7fff_ffff) as usize;
    let heap = sl(v, q, hl)?;
    q += hl;
    let mut cp = ClassPart::new(None);
    cp.res = res;
    cp.heap_raw = heap.to_vec();
    cp.heap_flag = (hs >> 31) as u8;
    cp.deriv = deriv;
    cp.el = Some(el as u32);
    if nameref != NO_REF {
        cp.name = Some(dec_str(heap, nameref as usize)?.0);
    }
    cp.name_ref = nameref;
    cp.quals = parse_qualset(qraw, 0, heap)?.0;
    let mut own: HashMap<usize, usize> = HashMap::new();
    for (nr, ir) in ptab {
        let ir = ir as usize;
        let ty = rd_u32(heap, ir)?;
        let idx = rd_u16(heap, ir + 4)? as usize;
        let off = rd_u32(heap, ir + 6)? as usize;
        let lev = rd_u32(heap, ir + 10)?;
        let qs = parse_qualset(heap, ir + 14, heap)?.0;
        let mut pr = Prop::new(Name::Known(0), ty, idx, off);
        pr.level = lev;
        pr.quals = qs;
        pr.state = 0;
        pr.info_ref = Some(ir as u32);
        if nr >> 31 != 0 {
            pr.name = Name::Known(nr & 0x7fff_ffff);
        } else {
            pr.name = Name::Text(dec_str(heap, nr as usize)?.0);
            pr.name_ref = Some(nr);
        }
        own.insert(idx, cp.props.len());
        cp.props.push(pr);
    }
    let mut slots: BTreeMap<usize, (u32, usize)> = BTreeMap::new();
    for &(idx, t, off) in parent_slots {
        slots.insert(idx, (t, off));
    }
    for pr in &cp.props {
        slots.insert(pr.index, (pr.ty, pr.offset));
    }
    let n = slots.len();
    ensure!(slots.keys().copied().eq(0..n), "nonconsecutive slots");
    let nb = (2 * n).div_ceil(8);
    ensure!(nb <= nd.len(), "nd table truncated");
    let vt = &nd[nb..];
    let mut vsum = 0;
    for (t, _) in slots.values() {
        vsum += tsize(*t)?;
    }
    ensure!(nb + vsum == ndlen, "ndlen mismatch");
    for idx in 0..n {
        let st = (nd[idx / 4] >> (2 * (idx % 4))) & 3;
        let (t, off) = slots[&idx];
        let raw = sl(vt, off, tsize(t)?)?;
        if let Some(&pi) = own.get(&idx) {
            let pr = &mut cp.props[pi];
            pr.state = st;
            pr.slot_raw = Some(raw.to_vec());
            if st & 3 == 0 {
                let (val, r, er) = dec_val_heap(heap, t, raw)?;
                pr.default = Some(val);
                pr.default_ref = r;
                pr.default_elem_refs = er;
            }
        } else {
            cp.inh.push(InhSlot { index: idx, ty: t, offset: off, state: st, raw: raw.to_vec() });
        }
    }
    ensure!(q <= p + el, "class part longer than its length");
    cp.pad = sl(v, q, p + el - q)?.to_vec();
    if !n.is_multiple_of(4) {
        cp.nd_pad = Some(nd[nb - 1] >> (2 * (n % 4)));
    }
    Ok((cp, p + el))
}

fn set_nd(nd: &mut [u8], idx: usize, st: u8) -> Result<()> {
    let b = nd.get_mut(idx / 4).ok_or_else(|| anyhow!("slot index {} outside nd table", idx))?;
    let sh = 2 * (idx % 4);
    *b = (*b & !(3u8 << sh)) | ((st & 3) << sh);
    Ok(())
}

/// Class part -> bytes. `replay` uses all residue (stored form), otherwise the canonical fresh compile.
fn enc_cp(cp: &ClassPart, replay: bool, rep: &mut Report) -> Result<Vec<u8>> {
    let mut hp = Heap::new(if replay { Some(cp.heap_raw.as_slice()) } else { None });
    let nref = match &cp.name {
        None => NO_REF,
        Some(n) => hp.put(&enc_str(n), if replay { Some(cp.name_ref) } else { None })?,
    };
    let qs = enc_qualset(&mut hp, &cp.quals, replay)?;
    // index -> (type, offset, state, raw)
    let mut slots: BTreeMap<usize, (u32, usize, u8, Vec<u8>)> = BTreeMap::new();
    for s in &cp.inh {
        slots.insert(s.index, (s.ty, s.offset, s.state, s.raw.clone()));
    }
    let mut infos = Vec::new();
    for pr in &cp.props {
        let nr = pr.name.put(&mut hp, if replay { pr.name_ref } else { None })?;
        let ir = hp.put(&vec![0u8; 14 + qs_size(&pr.quals)?], if replay { pr.info_ref } else { None })?;
        let pq = enc_qualset(&mut hp, &pr.quals, replay)?;
        let mut info = pr.ty.to_le_bytes().to_vec();
        info.extend_from_slice(&u16::try_from(pr.index)?.to_le_bytes());
        info.extend_from_slice(&u32::try_from(pr.offset)?.to_le_bytes());
        info.extend_from_slice(&pr.level.to_le_bytes());
        info.extend(pq);
        hp.patch(ir, &info)?;
        infos.push((nr, ir));
    }
    for pr in &cp.props {
        let t = pr.ty;
        let raw = if pr.state & 3 == 0 {
            let d = pr.default.as_ref().ok_or_else(|| anyhow!("property without default value"))?;
            enc_val_heap(
                &mut hp,
                t,
                d,
                if replay { pr.default_ref } else { None },
                if replay { pr.default_elem_refs.as_deref() } else { None },
            )?
        } else if replay && pr.slot_raw.is_some() {
            pr.slot_raw.clone().unwrap_or_default()
        } else {
            let ff = vec![0xffu8; tsize(t)?];
            match &pr.slot_raw {
                Some(r) if *r != ff => {
                    rep.add("null_slot_residue(slots)", 1); // undefined: residue in a NULL slot
                    r.clone()
                }
                _ => ff,
            }
        };
        slots.insert(pr.index, (t, pr.offset, pr.state, raw));
    }
    let n = slots.len();
    ensure!(slots.keys().next_back().is_none_or(|&m| m < n), "nonconsecutive slots");
    let nb = (2 * n).div_ceil(8);
    // unused trailing bit pairs: 11 derived, 01 base (only visible when n % 4 == 0 never, kept for parity)
    let mut nd = vec![if cp.deriv.is_empty() { 0x55u8 } else { 0xffu8 }; nb];
    let mut vsz = 0;
    for (t, ..) in slots.values() {
        vsz += tsize(*t)?;
    }
    let mut vt = vec![0u8; vsz];
    for (idx, (t, off, st, raw)) in &slots {
        set_nd(&mut nd, *idx, *st)?;
        ensure!(
            off + raw.len() <= vt.len(),
            "slot {idx} (type {t:#x}, offset {off}, {} bytes) outside the value table of {} bytes",
            raw.len(),
            vt.len()
        );
        vt[*off..off + raw.len()].copy_from_slice(raw);
    }
    if !n.is_multiple_of(4) {
        let mut padv: u32 = match cp.nd_pad {
            Some(p) if replay => p as u32,
            _ => 0xff >> (2 * (n % 4)),
        };
        if !replay {
            if let Some((pn, pnd)) = cp.parent_nd
                && pn.div_ceil(4) == nb && pn < n {
                    let sh = (n % 4) as i64 - (pn % 4) as i64;
                    ensure!(sh >= 0, "negative nd pad shift");
                    padv = (pnd.unwrap_or(0) as u32) >> sh;
                }
            if let Some(np) = cp.nd_pad
                && np as u32 != padv {
                    padv = np as u32; // undefined: unused bit pairs of the last nd byte
                    rep.add("nd_pad_bits", 1);
                }
        }
        let sh = 2 * (n % 4);
        let last = nd[nb - 1] & (((1u32 << sh) - 1) as u8);
        // pad bits taken over from a parent or stored class with another slot count (a class the
        // update changed) can be wider than the free bit pairs: only those that fit are kept
        if !replay && padv << sh > 0xff {
            padv &= 0xff >> sh;
            rep.add("nd_pad_bits_cut", 1);
        }
        let v = (last as u32) | (padv << sh);
        ensure!(v <= 0xff, "nd pad bits do not fit");
        nd[nb - 1] = v as u8;
    }
    let heap = hp.b;
    let mut out = vec![cp.res];
    out.extend_from_slice(&nref.to_le_bytes());
    out.extend_from_slice(&((nb + vt.len()) as u32).to_le_bytes());
    out.extend(enc_deriv(&cp.deriv));
    out.extend(qs);
    out.extend_from_slice(&(cp.props.len() as u32).to_le_bytes());
    for (nr, ir) in infos {
        out.extend_from_slice(&nr.to_le_bytes());
        out.extend_from_slice(&ir.to_le_bytes());
    }
    out.extend(nd);
    out.extend(vt);
    out.extend_from_slice(&((heap.len() as u32) | ((cp.heap_flag as u32) << 31)).to_le_bytes());
    out.extend(heap);
    let el = if replay {
        out.extend_from_slice(&cp.pad);
        cp.el.ok_or_else(|| anyhow!("replay without part length"))?
    } else {
        4 + out.len() as u32
    };
    let mut res = el.to_le_bytes().to_vec();
    res.extend(out);
    Ok(res)
}

// ---------------------------------------------------------------------------------------------
// Methods part
// ---------------------------------------------------------------------------------------------

/// Methods part of a class definition or embedded object.
#[derive(Debug, Clone, PartialEq)]
pub struct MethodsPart {
    /// Methods in declaration order.
    pub methods: Vec<Method>,
    /// 2 bytes after the count (0000, 0x8000 or residue; undefined when != 0).
    pub pad: [u8; 2],
    /// RAW: stored heap.
    pub heap_raw: Vec<u8>,
    /// RAW: bit 31 of the heap size.
    pub heap_flag: u8,
}

impl Default for MethodsPart {
    fn default() -> Self {
        MethodsPart { methods: Vec::new(), pad: [0, 0], heap_raw: Vec::new(), heap_flag: 1 }
    }
}

/// A method. `inp`/`out` are `__PARAMETERS` objects.
#[derive(Debug, Clone, PartialEq)]
pub struct Method {
    /// Method name.
    pub name: String,
    /// Flags byte.
    pub flags: u8,
    /// Origin (class level of the declaration).
    pub origin: u32,
    /// Qualifier set (None = ref FFFFFFFF).
    pub quals: Option<Vec<Qual>>,
    /// In-parameters object.
    pub inp: Option<Box<EmbObj>>,
    /// Out-parameters object.
    pub out: Option<Box<EmbObj>>,
    /// 3 bytes after the flags (0 normally, else string residue = undefined).
    pub pad: [u8; 3],
    /// RAW: heap offsets.
    pub name_ref: Option<u32>,
    /// RAW.
    pub qual_ref: Option<u32>,
    /// RAW.
    pub in_ref: Option<u32>,
    /// RAW.
    pub out_ref: Option<u32>,
}

impl Method {
    /// Method from semantic fields (no qualifiers, no parameters).
    pub fn new(name: &str, flags: u8, origin: u32) -> Method {
        Method {
            name: name.to_string(),
            flags,
            origin,
            quals: None,
            inp: None,
            out: None,
            pad: [0; 3],
            name_ref: None,
            qual_ref: None,
            in_ref: None,
            out_ref: None,
        }
    }
}

fn parse_mp(v: &[u8], p: usize) -> Result<(MethodsPart, usize)> {
    let ml = rd_u32(v, p)? as usize;
    let cnt = rd_u16(v, p + 4)? as usize;
    let pad: [u8; 2] = fixed(sl(v, p + 6, 2)?)?;
    let mut q = p + 8;
    let mut descs = Vec::new();
    for _ in 0..cnt {
        descs.push((
            rd_u32(v, q)?,
            rd_u8(v, q + 4)?,
            fixed::<3>(sl(v, q + 5, 3)?)?,
            rd_u32(v, q + 8)?,
            rd_u32(v, q + 12)?,
            rd_u32(v, q + 16)?,
            rd_u32(v, q + 20)?,
        ));
        q += 24;
    }
    let hs = rd_u32(v, q)?;
    let hl = (hs & 0x7fff_ffff) as usize;
    let heap = sl(v, q + 4, hl)?;
    q += 4 + hl;
    ensure!(q == p + ml, "methods part length mismatch");
    let mut mp = MethodsPart { methods: Vec::new(), pad, heap_raw: heap.to_vec(), heap_flag: (hs >> 31) as u8 };
    for (name, fl, mpad, origin, qr, inp, out) in descs {
        let mut m = Method::new(&dec_str(heap, name as usize)?.0, fl, origin);
        m.pad = mpad;
        m.name_ref = Some(name);
        m.qual_ref = Some(qr);
        m.in_ref = Some(inp);
        m.out_ref = Some(out);
        if qr != NO_REF {
            m.quals = Some(parse_qualset(heap, qr as usize, heap)?.0);
        }
        if inp != NO_REF {
            m.inp = Some(Box::new(parse_emb(heap, inp as usize)?));
        }
        if out != NO_REF {
            m.out = Some(Box::new(parse_emb(heap, out as usize)?));
        }
        mp.methods.push(m);
    }
    Ok((mp, q))
}

fn enc_mp(mp: &MethodsPart, replay: bool, rep: &mut Report) -> Result<Vec<u8>> {
    let mut hp = Heap::new(if replay { Some(mp.heap_raw.as_slice()) } else { None });
    let mut descs = Vec::new();
    for m in &mp.methods {
        let nr = hp.put(&enc_str(&m.name), if replay { m.name_ref } else { None })?;
        let mut qr = NO_REF;
        if let Some(qs) = &m.quals {
            qr = hp.put(&vec![0u8; qs_size(qs)?], if replay { m.qual_ref } else { None })?;
            let e = enc_qualset(&mut hp, qs, replay)?;
            hp.patch(qr, &e)?;
        }
        let mut refs = [NO_REF; 2];
        for (i, (o, oref)) in [(&m.inp, m.in_ref), (&m.out, m.out_ref)].into_iter().enumerate() {
            if let Some(o) = o {
                let bytes = enc_emb(o, replay, rep)?;
                refs[i] = hp.put(&bytes, if replay { oref } else { None })?;
            }
        }
        if !replay && m.pad != [0, 0, 0] {
            rep.add("method_pad3", 1); // undefined: 3 pad bytes after the method flags
        }
        descs.extend_from_slice(&nr.to_le_bytes());
        descs.push(m.flags);
        descs.extend_from_slice(&m.pad);
        descs.extend_from_slice(&m.origin.to_le_bytes());
        descs.extend_from_slice(&qr.to_le_bytes());
        descs.extend_from_slice(&refs[0].to_le_bytes());
        descs.extend_from_slice(&refs[1].to_le_bytes());
    }
    let heap = hp.b;
    if !replay && mp.pad != [0, 0] && !mp.methods.is_empty() {
        rep.add("methods_pad2", 1); // undefined: 2 bytes after the method count
    }
    let mut body = (mp.methods.len() as u16).to_le_bytes().to_vec();
    body.extend_from_slice(&mp.pad);
    body.extend(descs);
    body.extend_from_slice(&((heap.len() as u32) | ((mp.heap_flag as u32) << 31)).to_le_bytes());
    body.extend(heap);
    let mut out = ((4 + body.len()) as u32).to_le_bytes().to_vec();
    out.extend(body);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Embedded objects (method signatures)
// ---------------------------------------------------------------------------------------------

/// Hidden compiler input per parameter (not derivable from the MOF text): whether the second CIMTYPE
/// set is absent, the first-set flavor of qualifiers whose final flavor differs, and where a heap
/// default value is allocated (0 after InsertProperty, 2 after the first CIMTYPE, 1 after all qualifiers).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hidden {
    /// CIMTYPE is not set a second time.
    pub noreset: bool,
    /// Qualifier name -> flavor at first set.
    pub flavors: BTreeMap<Name, u8>,
    /// Allocation position of a heap default.
    pub defpos: u8,
}

/// Embedded object = method signature (`__PARAMETERS` class object).
///
/// Semantic fields: `flags`/`server`/`ns` (decoration), `params` (parameters in ID order: name, type,
/// qualifiers with final flavors, state/default), `hidden`. The remaining fields are the parsed form.
#[derive(Debug, Clone, PartialEq)]
pub struct EmbObj {
    /// The object's own class part (parsed form).
    pub cp: Option<ClassPart>,
    /// Its methods part (parsed form).
    pub mp: Option<MethodsPart>,
    /// 1 = plain, 5 = server + namespace decoration.
    pub flags: u8,
    /// Server name (flags & 4).
    pub server: Option<String>,
    /// Namespace (flags & 4).
    pub ns: Option<String>,
    /// RAW: empty parent class part.
    pub pcp: Option<ClassPart>,
    /// RAW: empty parent methods part.
    pub pmp: Option<MethodsPart>,
    /// RAW: padding at the end of the object.
    pub tail: Vec<u8>,
    /// `u32 0` object (no parameters).
    pub empty: bool,
    /// Parameter list (index order).
    pub params: Option<Vec<Prop>>,
    /// Hidden inputs per parameter (inferred from the stored heap when absent).
    pub hidden: Option<Vec<Hidden>>,
}

impl Default for EmbObj {
    fn default() -> Self {
        EmbObj {
            cp: None,
            mp: None,
            flags: 1,
            server: None,
            ns: None,
            pcp: None,
            pmp: None,
            tail: Vec::new(),
            empty: false,
            params: None,
            hidden: None,
        }
    }
}

fn parse_emb(h: &[u8], o: usize) -> Result<EmbObj> {
    let ln = rd_u32(h, o)? as usize;
    if ln == 0 {
        return Ok(EmbObj { empty: true, ..EmbObj::default() });
    }
    let end = o + 4 + ln;
    let mut q = o + 4;
    let mut e = EmbObj { flags: rd_u8(h, q)?, ..EmbObj::default() };
    q += 1;
    if e.flags & 4 != 0 {
        let (s, q2) = dec_str(h, q)?;
        let (n, q3) = dec_str(h, q2)?;
        e.server = Some(s);
        e.ns = Some(n);
        q = q3;
    }
    let (pcp, q1) = parse_cp(h, q, &[])?;
    let (pmp, q2) = parse_mp(h, q1)?;
    let (cp, q3) = parse_cp(h, q2, &[])?;
    let (mp, q4) = parse_mp(h, q3)?;
    ensure!(q4 <= end, "embedded object overruns its length");
    e.tail = sl(h, q4, end - q4)?.to_vec();
    let mut params = cp.props.clone();
    params.sort_by_key(|p| p.index);
    e.params = Some(params);
    e.pcp = Some(pcp);
    e.pmp = Some(pmp);
    e.cp = Some(cp);
    e.mp = Some(mp);
    Ok(e)
}

/// Text of CIM base type for the CIMTYPE qualifier (`CType::GetSyntax`).
fn syntax(b: u32) -> Result<&'static str> {
    Ok(match b {
        2 => "sint16",
        3 => "sint32",
        4 => "real32",
        5 => "real64",
        8 => "string",
        0xb => "boolean",
        0xd => "object",
        0x10 => "sint8",
        0x11 => "uint8",
        0x12 => "uint16",
        0x13 => "uint32",
        0x14 => "sint64",
        0x15 => "uint64",
        0x65 => "datetime",
        0x66 => "ref",
        0x67 => "char16",
        _ => bail!("no CIM syntax for type {:#x}", b),
    })
}

/// One qualifier entry of the simulated property info block.
#[derive(Clone)]
struct Ent {
    name: Name,
    flavor: u8,
    ty: u32,
    slot: Vec<u8>,
    nr: u32,
}

/// Simulated state of one property while its qualifiers are added.
struct St {
    info: usize,
    len: usize,
    ents: Vec<Ent>,
    name_ref: Option<u32>,
    def_slot: Option<Vec<u8>>,
}

/// State of the `__PARAMETERS` CClassPart while the compiler adds the parameters (fastprox heap
/// simulation, docs/re/wmi-objects.md section 5.1).
#[derive(Clone)]
struct Ps {
    el: usize,
    h: usize,
    used: usize,
    heap: Vec<u8>,
    qset: usize,
    deriv: usize,
    n: usize,
    dlen: usize,
}

impl Ps {
    fn new() -> Ps {
        Ps {
            el: 64,
            h: 24,
            used: 24,
            heap: b"\0__PARAMETERS\0\0abstract\0".to_vec(),
            qset: 15,
            deriv: 4,
            n: 0,
            dlen: 0,
        }
    }

    fn t(&self, extra: usize) -> usize {
        21 + self.deriv + self.qset + 8 * self.n + self.dlen + self.h + extra
    }

    /// `CClassPart::ReallocAndCompact`: trim the heap capacity, the part only grows.
    fn realloc_and_compact(&mut self, total: usize) {
        self.h = self.used;
        if self.el < total {
            self.el = total;
        }
    }

    fn grow(&mut self) {
        if self.heap.len() < self.used {
            self.heap.resize(self.used, 0);
        }
    }

    /// `CClassPart::ExtendHeapSize`.
    fn ext_heap(&mut self, n: usize) {
        let extra = self.used + 0x20 + n;
        if (extra as i64) >= self.el as i64 - self.t(0) as i64 {
            let total = self.t(extra);
            self.realloc_and_compact(total);
        }
        self.h += extra;
        if self.heap.len() < self.h {
            self.heap.resize(self.h, 0);
        }
    }

    fn short_of(&self, n: usize) -> bool {
        (self.h as i64 - self.used as i64) < n as i64
    }

    /// `CFastHeap::Allocate`.
    fn alloc(&mut self, n: usize) -> usize {
        if self.short_of(n) {
            self.ext_heap(n);
        }
        let o = self.used;
        self.used += n;
        self.grow();
        o
    }

    fn set(&mut self, at: usize, data: &[u8]) {
        if self.heap.len() < at + data.len() {
            self.heap.resize(at + data.len(), 0);
        }
        self.heap[at..at + data.len()].copy_from_slice(data);
    }

    fn put(&mut self, data: &[u8]) -> usize {
        let o = self.alloc(data.len());
        self.set(o, data);
        o
    }

    /// `CFastHeap::Free`: only a block that ends at the heap end is released.
    fn free(&mut self, off: usize, n: usize) {
        if off + n == self.used {
            self.used = off;
        }
    }

    /// `CClassPQSContainer::ExtendQualifierSetSpace`.
    fn realloc_info(&mut self, off: usize, old: usize, new: usize) -> usize {
        if new <= old {
            return off;
        }
        if off + old != self.used || self.h < off + new {
            if self.short_of(new) {
                self.ext_heap(new);
            }
            let no = self.used;
            self.used += new;
            self.grow();
            let copy = self.heap[off..off + old].to_vec();
            self.heap[no..no + old].copy_from_slice(&copy);
            return no;
        }
        self.used = off + new;
        off
    }
}

fn sim_valslot(ps: &mut Ps, t: u32, v: &Value) -> Result<Vec<u8>> {
    let b = t & 0xff;
    if t & TYPE_ARRAY != 0 {
        let items = match v {
            Value::Array(a) => a,
            _ => bail!("array type with scalar value"),
        };
        let cnt = items.len();
        let esz = if is_str(b) { 4 } else { base_size(b).ok_or_else(|| anyhow!("unknown CIM type"))? };
        let mut blk = (cnt as u32).to_le_bytes().to_vec();
        blk.resize(4 + esz * cnt, 0);
        let r = ps.put(&blk);
        let mut data = (cnt as u32).to_le_bytes().to_vec();
        if b == 8 {
            for x in items {
                match x {
                    Value::Str(s) => {
                        let at = ps.put(&enc_str(s));
                        data.extend_from_slice(&(at as u32).to_le_bytes());
                    }
                    _ => bail!("string array with non-string element"),
                }
            }
        } else {
            for x in items {
                data.extend(enc_val(t, x)?);
            }
        }
        ps.set(r, &data);
        return Ok((r as u32).to_le_bytes().to_vec());
    }
    if b == 8 {
        return match v {
            Value::Str(s) => Ok((ps.put(&enc_str(s)) as u32).to_le_bytes().to_vec()),
            _ => bail!("string type with non-string value"),
        };
    }
    enc_val(t, v)
}

fn sim_rewrite(ps: &mut Ps, st: &St) {
    let mut body = Vec::new();
    for e in &st.ents {
        body.extend_from_slice(&e.nr.to_le_bytes());
        body.push(e.flavor);
        body.extend_from_slice(&e.ty.to_le_bytes());
        body.extend_from_slice(&e.slot);
    }
    let mut data = ((4 + body.len()) as u32).to_le_bytes().to_vec();
    data.extend(body);
    ps.set(st.info + 14, &data);
}

/// `CPropertyLookupTable::InsertProperty` incl. the table/data-table extension.
fn sim_add_prop(ps: &mut Ps, p: &Prop) -> Result<St> {
    let tsz = tsize(p.ty)?;
    let nd_old = (2 * ps.n).div_ceil(8);
    let nd_new = (2 * (ps.n + 1)).div_ceil(8);
    let total = ps.t(nd_new - nd_old + tsz);
    ps.realloc_and_compact(total);
    ps.dlen += nd_new - nd_old + tsz;
    if ps.short_of(0x12) {
        ps.ext_heap(0x12);
    }
    let info = ps.used;
    ps.used += 0x12;
    ps.grow();
    let mut ib = p.ty.to_le_bytes().to_vec();
    ib.extend_from_slice(&u16::try_from(p.index)?.to_le_bytes());
    ib.extend_from_slice(&u32::try_from(p.offset)?.to_le_bytes());
    ib.extend_from_slice(&p.level.to_le_bytes());
    ib.extend_from_slice(&4u32.to_le_bytes());
    ps.set(info, &ib);
    let mut name_ref = None;
    if let Name::Text(s) = &p.name {
        name_ref = Some(ps.put(&enc_str(s)) as u32);
    }
    let total = ps.t(8);
    ps.realloc_and_compact(total);
    ps.n += 1;
    Ok(St { info, len: 18, ents: Vec::new(), name_ref, def_slot: None })
}

/// `CClassPart::SetPropQualifier` (the value is allocated before the name).
fn sim_set_qual(ps: &mut Ps, st: &mut St, name: &Name, flavor: u8, ty: u32, value: &Value) -> Result<()> {
    let slot = sim_valslot(ps, ty, value)?;
    if let Some(i) = st.ents.iter().rposition(|e| e.name == *name) {
        if ty & 0xff == 8 {
            let r = rd_u32(&st.ents[i].slot, 0)? as usize;
            let (s, _) = dec_str(&ps.heap, r)?;
            ps.free(r, enc_str(&s).len());
        }
        let nr = st.ents[i].nr;
        st.ents[i] = Ent { name: name.clone(), flavor, ty, slot, nr };
    } else {
        let nr = match name {
            Name::Known(id) => 0x8000_0000 | *id,
            Name::Text(s) => ps.put(&enc_str(s)) as u32,
        };
        let new = st.len + 9 + slot.len();
        st.ents.push(Ent { name: name.clone(), flavor, ty, slot, nr });
        st.info = ps.realloc_info(st.info, st.len, new);
        st.len = new;
    }
    sim_rewrite(ps, st);
    Ok(())
}

/// Add one parameter to the simulated `__PARAMETERS` class part.
fn sim_param(ps: &mut Ps, p: &Prop, hv: &Hidden) -> Result<St> {
    let mut st = sim_add_prop(ps, p)?;
    let hasdef = p.state == 0;
    let default = p.default.as_ref();
    let setdef = |ps: &mut Ps, st: &mut St| -> Result<()> {
        let d = default.ok_or_else(|| anyhow!("parameter without default value"))?;
        st.def_slot = Some(sim_valslot(ps, p.ty, d)?);
        Ok(())
    };
    if hasdef && hv.defpos == 0 {
        setdef(ps, &mut st)?;
    }
    let cimtype = Name::Known(KNOWN_CIMTYPE);
    let ct = p.quals.iter().find(|q| q.name == cimtype).ok_or_else(|| anyhow!("parameter without CIMTYPE"))?;
    let syn = Value::Str(syntax(p.ty & 0xff)?.to_string());
    sim_set_qual(ps, &mut st, &cimtype, ct.flavor, ct.ty, &syn)?; // EnsureProperty
    if hasdef && hv.defpos == 2 {
        setdef(ps, &mut st)?;
    }
    let mut lst: Vec<(&Qual, bool)> = p.quals.iter().filter(|q| q.name != cimtype).map(|q| (q, false)).collect();
    if !hv.noreset {
        let at = if p.name == Name::text("ReturnValue") { 0 } else { lst.len() };
        lst.insert(at, (ct, true));
    }
    let fin: BTreeMap<Name, u8> = p.quals.iter().map(|q| (q.name.clone(), q.flavor)).collect();
    for (q, is_ct) in lst {
        let fl = hv.flavors.get(&q.name).copied().unwrap_or(q.flavor);
        sim_set_qual(ps, &mut st, &q.name, fl, q.ty, &q.value)?;
        if q.name == Name::text("ID") {
            // flavor rewrite when the ID is added
            for e in st.ents.iter_mut() {
                e.flavor = *fin.get(&e.name).ok_or_else(|| anyhow!("qualifier without final flavor"))?;
            }
            sim_rewrite(ps, &st);
        }
        if is_ct {
            ps.h = ps.used; // TRIM_AFTER_CIM
        }
    }
    if hasdef && hv.defpos == 1 {
        setdef(ps, &mut st)?;
    }
    Ok(st)
}

fn hidden_variants(p: &Prop) -> Vec<Hidden> {
    let cimtype = Name::Known(KNOWN_CIMTYPE);
    let id = Name::text("ID");
    let zero: Vec<Name> =
        p.quals.iter().filter(|q| q.flavor == 0 && q.name != id && q.name != cimtype).map(|q| q.name.clone()).collect();
    let mut fl: Vec<BTreeMap<Name, u8>> = vec![BTreeMap::new(), zero.iter().map(|n| (n.clone(), 2)).collect()];
    for n in &zero {
        fl.push(BTreeMap::from([(n.clone(), 2)]));
    }
    let heapdef = p.state == 0 && (p.ty & TYPE_ARRAY != 0 || is_str(p.ty & 0xff));
    let dps: &[u8] = if heapdef { &[2, 0, 1] } else { &[0] };
    let mut seen: Vec<Hidden> = Vec::new();
    for &dp in dps {
        for nr in [false, true] {
            for f in &fl {
                let h = Hidden { noreset: nr, flavors: f.clone(), defpos: dp };
                if !seen.contains(&h) {
                    seen.push(h);
                }
            }
        }
    }
    seen
}

/// Hidden inputs that make the simulator reproduce the stored heap (None = unexplained).
fn infer_hidden(params: &[Prop], heap: &[u8]) -> Option<Vec<Hidden>> {
    let mut ps = Ps::new();
    let mut out = Vec::new();
    for p in params {
        let mut found = false;
        for hv in hidden_variants(p) {
            let mut t = ps.clone();
            if sim_param(&mut t, p, &hv).is_err() {
                continue;
            }
            if heap.len() >= t.used && t.heap.len() >= t.used && t.heap[..t.used] == heap[..t.used] {
                ps = t;
                out.push(hv);
                found = true;
                break;
            }
        }
        if !found {
            return None;
        }
    }
    Some(out)
}

fn param_nd_pad(n: usize, b0: u8) -> Option<u8> {
    if n.is_multiple_of(4) {
        None
    } else if n < 4 {
        Some(0x18u8 >> (2 * n))
    } else {
        Some(b0 >> (2 * (n % 4)))
    }
}

fn cp_len(props: &[Prop], heap_len: usize) -> Result<usize> {
    let nb = (2 * props.len()).div_ceil(8);
    let mut vt = 0;
    for p in props {
        vt += tsize(p.ty)?;
    }
    Ok(4 + 9 + 4 + 15 + 4 + 8 * props.len() + nb + vt + 4 + heap_len)
}

/// `__PARAMETERS` class part from the semantic fields (`params`, `hidden`).
fn build_param_cp(e: &EmbObj, rep: &mut Report) -> Result<ClassPart> {
    let src = e.params.as_ref().ok_or_else(|| anyhow!("embedded object without parameters"))?;
    let mut params = Vec::new();
    let mut off = 0;
    for (i, p) in src.iter().enumerate() {
        let mut np = Prop::new(p.name.clone(), p.ty, i, off);
        np.quals = p.quals.clone();
        np.state = p.state;
        np.default = p.default.clone();
        params.push(np);
        off += tsize(p.ty)?;
    }
    let hidden = match &e.hidden {
        Some(h) => h.clone(),
        None => {
            rep.add("hidden_inputs_inferred(objects)", 1);
            let stored = e.cp.as_ref().map(|c| c.heap_raw.as_slice());
            stored
                .and_then(|h| infer_hidden(&params, h))
                .unwrap_or_else(|| vec![Hidden::default(); params.len()])
        }
    };
    ensure!(hidden.len() == params.len(), "hidden inputs do not match the parameters");
    let mut ps = Ps::new();
    let mut sts = Vec::new();
    for (p, hv) in params.iter().zip(&hidden) {
        sts.push(sim_param(&mut ps, p, hv)?);
    }
    let heap = ps.heap[..ps.used].to_vec();
    let mut props = Vec::new();
    let mut b0 = 0u8;
    for (p, st) in params.iter().zip(&sts) {
        let iref = st.info;
        let qs = parse_qualset(&heap, iref + 14, &heap)?.0;
        let mut np = Prop::new(p.name.clone(), p.ty, p.index, p.offset);
        np.quals = qs;
        np.state = p.state;
        np.default = p.default.clone();
        np.name_ref = st.name_ref;
        np.info_ref = Some(iref as u32);
        if p.state == 0
            && let Some(ds) = &st.def_slot {
                let (_, r, er) = dec_val_heap(&heap, p.ty, ds)?;
                np.default_ref = r;
                np.default_elem_refs = er;
            }
        if p.index == 0 {
            b0 = if p.state & 1 != 0 {
                0xff
            } else {
                match &st.def_slot {
                    Some(ds) => ds[0],
                    None => {
                        let d = p.default.as_ref().ok_or_else(|| anyhow!("parameter without default"))?;
                        enc_val(p.ty, d)?[0]
                    }
                }
            };
        }
        props.push(np);
    }
    let n = props.len();
    props.sort_by_key(|p| p.name.as_text().to_lowercase());
    let total = cp_len(&props, heap.len())?;
    ensure!(ps.el >= total, "simulated part length shorter than its content");
    let mut cp = ClassPart::new(Some("__PARAMETERS"));
    cp.quals = vec![{
        let mut q = Qual::new(Name::text("abstract"), 0, 0x0b, Value::Bool(true));
        q.name_ref = Some(14);
        q
    }];
    cp.props = props;
    cp.heap_raw = heap;
    cp.pad = vec![0; ps.el - total];
    cp.nd_pad = param_nd_pad(n, b0);
    cp.el = Some(ps.el as u32);
    Ok(cp)
}

fn enc_emb(e: &EmbObj, replay: bool, rep: &mut Report) -> Result<Vec<u8>> {
    if e.empty {
        return Ok(vec![0; 4]);
    }
    let mut body = vec![e.flags];
    if e.flags & 4 != 0 {
        body.extend(enc_str(e.server.as_deref().ok_or_else(|| anyhow!("flags 5 without server"))?));
        body.extend(enc_str(e.ns.as_deref().ok_or_else(|| anyhow!("flags 5 without namespace"))?));
    }
    // flags != 5 objects (10 in base) follow another compiler path that is not explained: stored bytes
    let stored = !replay && e.params.is_some() && e.flags != 5;
    if stored {
        rep.add("emb_object_stored(flags!=5)", 1);
    }
    let replay_cp = replay || stored;
    if replay_cp || e.params.is_none() {
        let miss = || anyhow!("embedded object without parsed parts");
        body.extend(enc_cp(e.pcp.as_ref().ok_or_else(miss)?, replay_cp, rep)?);
        body.extend(enc_mp(e.pmp.as_ref().ok_or_else(miss)?, replay_cp, rep)?);
        body.extend(enc_cp(e.cp.as_ref().ok_or_else(miss)?, replay_cp, rep)?);
        body.extend(enc_mp(e.mp.as_ref().ok_or_else(miss)?, replay_cp, rep)?);
        if replay_cp {
            body.extend_from_slice(&e.tail);
        }
    } else {
        let mut pcp = ClassPart::new(None);
        pcp.name_ref = NO_REF;
        pcp.el = Some(29);
        body.extend(enc_cp(&pcp, true, rep)?);
        body.extend(enc_mp(&MethodsPart::default(), true, rep)?);
        let cp = build_param_cp(e, rep)?;
        body.extend(enc_cp(&cp, true, rep)?);
        body.extend(enc_mp(&MethodsPart { pad: *b"__", ..MethodsPart::default() }, true, rep)?);
    }
    let mut out = (body.len() as u32).to_le_bytes().to_vec();
    out.extend(body);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Keys and hashes
// ---------------------------------------------------------------------------------------------

/// Hash name used in repository keys: SHA-256 of the upper-cased name as UTF-16LE, hex upper case.
pub fn sha(s: &str) -> String {
    let mut raw = Vec::new();
    put_utf16(&mut raw, &s.to_uppercase());
    hex::encode_upper(Sha256::digest(&raw))
}

/// Key component of the system namespace `NS_<sha(__SystemClass)>`.
pub fn sys_ns() -> &'static str {
    static NS: OnceLock<String> = OnceLock::new();
    NS.get_or_init(|| format!("NS_{}", sha("__SystemClass")))
}

/// Kind of a repository object (key path components).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyKind {
    /// `CD_<h>`: class definition.
    ClassDef,
    /// `CI_<h>/IL_<h>`: class-keyed instance.
    ClassInstance,
    /// `KI_<h>/I_<h>`: key-keyed instance.
    KeyInstance,
    /// `KI_<h>/IR_<h>/R_<h>`: reverse reference record.
    RefRecord,
}

impl KeyKind {
    /// Kind string of the Python model (`CD_`, `CI_/IL_`, `KI_/I_`, `KI_/IR_/R_`).
    pub fn as_str(self) -> &'static str {
        match self {
            KeyKind::ClassDef => "CD_",
            KeyKind::ClassInstance => "CI_/IL_",
            KeyKind::KeyInstance => "KI_/I_",
            KeyKind::RefRecord => "KI_/IR_/R_",
        }
    }
}

/// Kind of an index key `NS_<h>/<kind>...<page>.<rid>.<size>`; None for kinds without parsable data.
pub fn kind_of(key: &str) -> Option<KeyKind> {
    let path = key.split('.').next()?;
    let parts = path
        .split('/')
        .skip(1)
        .map(|p| p.find('_').map(|i| &p[..=i]))
        .collect::<Option<Vec<&str>>>()?
        .join("/");
    match parts.as_str() {
        "CD_" => Some(KeyKind::ClassDef),
        "CI_/IL_" => Some(KeyKind::ClassInstance),
        "KI_/I_" => Some(KeyKind::KeyInstance),
        "KI_/IR_/R_" => Some(KeyKind::RefRecord),
        _ => None,
    }
}

fn ns_of(key: &str) -> &str {
    key.split('/').next().unwrap_or("")
}

// ---------------------------------------------------------------------------------------------
// Class chain context
// ---------------------------------------------------------------------------------------------

/// Class-chain context: all objects by index key; resolves class definitions by (namespace, name) and
/// the slot layouts of superclass chains. Parsed class definitions are cached.
pub struct Repo {
    objs: BTreeMap<String, Vec<u8>>,
    cds: HashMap<(String, String), String>,
    cache: RefCell<HashMap<String, Rc<ClassDef>>>,
    desc: RefCell<Option<HashMap<String, Vec<String>>>>,
}

/// What a parse needs besides the bytes: the repository and the key of the object (its namespace and
/// the class component of instance keys).
pub struct ParseCtx<'a> {
    /// Class-chain context.
    pub repo: &'a Repo,
    /// Index key of the object.
    pub key: &'a str,
}

impl Repo {
    /// Context from (key, data) pairs. When two class definitions have the same (namespace, name), the
    /// later one wins.
    pub fn new<I: IntoIterator<Item = (String, Vec<u8>)>>(objs: I) -> Repo {
        let mut map = BTreeMap::new();
        let mut cds = HashMap::new();
        for (k, d) in objs {
            if let Some(i) = k.find("/CD_") {
                let mut it = k.split('/');
                if let (Some(ns), Some(cd)) = (it.next(), it.next())
                    && let Some(h) = cd.get(3..67) {
                        cds.insert((ns.to_string(), h.to_string()), k.clone());
                    }
                let _ = i;
            }
            map.insert(k, d);
        }
        Repo { objs: map, cds, cache: RefCell::new(HashMap::new()), desc: RefCell::new(None) }
    }

    /// Object bytes by key.
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.objs.get(key).map(|v| v.as_slice())
    }

    /// All object keys in sorted order.
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.objs.keys()
    }

    /// Find the class `name` in namespace `ns` or the system namespace -> (namespace, CD key).
    pub fn find_class(&self, ns: &str, name: &str) -> Result<(String, String)> {
        let h = sha(name);
        for n in [ns, sys_ns()] {
            if let Some(k) = self.cds.get(&(n.to_string(), h.clone())) {
                return Ok((n.to_string(), k.clone()));
            }
        }
        bail!("class {} not found", name)
    }

    /// Parsed class definition of a CD key (cached).
    pub fn class_for(&self, key: &str) -> Result<Rc<ClassDef>> {
        let hit = self.cache.borrow().get(key).cloned();
        if let Some(c) = hit {
            return Ok(c);
        }
        let data = self.objs.get(key).ok_or_else(|| anyhow!("no object {}", key))?;
        let ctx = ParseCtx { repo: self, key };
        let cd = Rc::new(parse_cd(data, Some(&ctx))?);
        self.cache.borrow_mut().insert(key.to_string(), cd.clone());
        Ok(cd)
    }

    /// Parsed class definition by name.
    pub fn parent_of(&self, ns: &str, name: &str) -> Result<Rc<ClassDef>> {
        let (_, k) = self.find_class(ns, name)?;
        self.class_for(&k)
    }

    /// (index, type, offset) of the slots of the whole chain of class `name` (empty for no class).
    pub fn slots(&self, ns: &str, name: &str) -> Result<Vec<SlotInfo>> {
        if name.is_empty() {
            return Ok(Vec::new());
        }
        let cd = self.parent_of(ns, name)?;
        let mut out: Vec<SlotInfo> = cd.cp.inh.iter().map(|s| (s.index, s.ty, s.offset)).collect();
        out.extend(cd.cp.props.iter().map(|p| (p.index, p.ty, p.offset)));
        Ok(out)
    }

    /// Keys of the CD objects of all classes derived (directly or not) from the class with CD key `key`.
    pub fn descendants(&self, key: &str) -> Result<Vec<String>> {
        if self.desc.borrow().is_none() {
            let mut map: HashMap<String, Vec<String>> = HashMap::new();
            let mut keys: Vec<&String> = self.cds.values().collect();
            keys.sort();
            for k in keys {
                let ns = ns_of(k);
                let Ok(cd) = self.class_for(k) else { continue };
                let mut p = cd.superclass.clone();
                let mut depth = 0;
                while !p.is_empty() && depth < 1000 {
                    depth += 1;
                    let Ok((_, pk)) = self.find_class(ns, &p) else { break };
                    map.entry(pk.clone()).or_default().push(k.clone());
                    match self.class_for(&pk) {
                        Ok(c) => p = c.superclass.clone(),
                        Err(_) => break,
                    }
                }
            }
            *self.desc.borrow_mut() = Some(map);
        }
        Ok(self.desc.borrow().as_ref().and_then(|m| m.get(key).cloned()).unwrap_or_default())
    }

    /// Properties (index -> (name, type, offset)) of the chain of class `name` (own declarations).
    fn chain_props(&self, ns: &str, name: &str, depth: usize) -> Result<BTreeMap<usize, (Name, u32, usize)>> {
        ensure!(depth < 1000, "class chain too deep");
        let cd = self.parent_of(ns, name)?;
        let mut out =
            if cd.superclass.is_empty() { BTreeMap::new() } else { self.chain_props(ns, &cd.superclass, depth + 1)? };
        for p in &cd.cp.props {
            out.insert(p.index, (p.name.clone(), p.ty, p.offset));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------
// Class definition
// ---------------------------------------------------------------------------------------------

/// Class definition (`CD_`): `nchars + superclass | FILETIME | ClassPart | MethodsPart`.
#[derive(Debug, Clone, PartialEq)]
pub struct ClassDef {
    /// Superclass name (empty = none).
    pub superclass: String,
    /// Class part.
    pub cp: ClassPart,
    /// Methods part.
    pub mp: MethodsPart,
    /// Compile time (FILETIME, build input).
    pub filetime: u64,
    /// RAW: bytes after the methods part.
    pub tail: Vec<u8>,
}

fn parse_cd(data: &[u8], ctx: Option<&ParseCtx>) -> Result<ClassDef> {
    let n = rd_u32(data, 0)? as usize;
    let sup = utf16le(sl(data, 4, 2 * n)?)?;
    let ft = rd_u64(data, 4 + 2 * n)?;
    let p = 12 + 2 * n;
    let mut parent_slots = Vec::new();
    let mut parent_nd = None;
    if let Some(c) = ctx {
        let ns = ns_of(c.key);
        parent_slots = c.repo.slots(ns, &sup)?;
        if !sup.is_empty() {
            let pc = c.repo.parent_of(ns, &sup)?;
            parent_nd = Some((pc.cp.inh.len() + pc.cp.props.len(), pc.cp.nd_pad));
        }
    }
    let (mut cp, p) = parse_cp(data, p, &parent_slots)?;
    cp.parent_nd = parent_nd;
    let (mp, p) = parse_mp(data, p)?;
    Ok(ClassDef { superclass: sup, cp, mp, filetime: ft, tail: data[p..].to_vec() })
}

fn serialize_cd(cd: &ClassDef, replay: bool, rep: &mut Report) -> Result<Vec<u8>> {
    let mut out = utf16_len(&cd.superclass).to_le_bytes().to_vec();
    put_utf16(&mut out, &cd.superclass);
    out.extend_from_slice(&cd.filetime.to_le_bytes());
    out.extend(enc_cp(&cd.cp, replay, rep)?);
    out.extend(enc_mp(&cd.mp, replay, rep)?);
    if replay {
        out.extend_from_slice(&cd.tail);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Instances
// ---------------------------------------------------------------------------------------------

/// Value of one property of an instance.
#[derive(Debug, Clone, PartialEq)]
pub struct InstValue {
    /// Property name.
    pub name: Name,
    /// CIM type word.
    pub ty: u32,
    /// Slot index.
    pub index: usize,
    /// Slot offset in the value table.
    pub offset: usize,
    /// nd bits: 0 value present, bit0 NULL, bit1 default (inherited from the class).
    pub state: u8,
    /// Value (state 0; None for embedded-object values, kept in `slot_raw` + heap).
    pub value: Option<Value>,
    /// RAW: slot bytes.
    pub slot_raw: Option<Vec<u8>>,
    /// RAW: heap offset of the value.
    pub value_ref: Option<u32>,
    /// RAW: heap offsets of array elements.
    pub elem_refs: Option<Vec<u32>>,
}

/// Instance: `hash(128) | ts1 | ts2 | len res nameref | nd | values | qualifiers | dyn | [prop quals] | heap`.
#[derive(Debug, Clone, PartialEq)]
pub struct Instance {
    /// Real class (class name stored in the heap; the key's class may be a superclass).
    pub classname: String,
    /// Values by index.
    pub values: Vec<InstValue>,
    /// Instance qualifiers.
    pub quals: Vec<Qual>,
    /// FILETIME 1 (build input).
    pub ts1: u64,
    /// FILETIME 2 (build input).
    pub ts2: u64,
    /// 1 = no dynamic properties, 2 = per-property qualifier sets follow.
    pub dyn_: u8,
    /// RAW: the 128 byte key hash as text.
    pub hash: String,
    /// RAW: reserved byte.
    pub res: u8,
    /// RAW: unused bit pairs of the last nd byte.
    pub nd_pad: Option<u8>,
    /// RAW: heap offset of the class name.
    pub name_ref: u32,
    /// RAW: stored heap.
    pub heap_raw: Vec<u8>,
    /// RAW: bit 31 of the heap size.
    pub heap_flag: u8,
    /// RAW.
    pub tail: Vec<u8>,
    /// dyn == 2: one qualifier list per property (index order).
    pub prop_quals: Option<Vec<Vec<Qual>>>,
}

fn parse_inst(data: &[u8], ctx: &ParseCtx) -> Result<Instance> {
    let ns = ns_of(ctx.key);
    let ts1 = rd_u64(data, 128)?;
    let ts2 = rd_u64(data, 136)?;
    let q0 = 144;
    let ln = rd_u32(data, q0)? as usize;
    let res = rd_u8(data, q0 + 4)?;
    let nameref = rd_u32(data, q0 + 5)?;
    let ck = ctx
        .key
        .split('/')
        .nth(1)
        .and_then(|c| c.get(3..67))
        .ok_or_else(|| anyhow!("instance key without class component"))?;
    let start = [ns, sys_ns()]
        .iter()
        .find_map(|n| ctx.repo.cds.get(&(n.to_string(), ck.to_string())).cloned())
        .ok_or_else(|| anyhow!("key class of instance not found"))?;
    // candidates: the key class and its descendants (the real class may be a subclass)
    let mut cands = vec![ctx.repo.class_for(&start)?];
    for k in ctx.repo.descendants(&start)? {
        cands.push(ctx.repo.class_for(&k)?);
    }
    for cand in cands {
        if let Ok(Some(mut inst)) = parse_inst_with(data, ctx.repo, ns, &cand, (ts1, ts2), ln, res, nameref, q0) {
            inst.hash = utf16le(sl(data, 0, 128)?)?;
            return Ok(inst);
        }
    }
    bail!("instance does not parse with any class")
}

#[allow(clippy::too_many_arguments)]
fn parse_inst_with(
    data: &[u8],
    repo: &Repo,
    ns: &str,
    cd: &ClassDef,
    ts: (u64, u64),
    ln: usize,
    res: u8,
    nameref: u32,
    q0: usize,
) -> Result<Option<Instance>> {
    let cname = cd.cp.name.clone().ok_or_else(|| anyhow!("class without name"))?;
    let props = repo.chain_props(ns, &cname, 0)?;
    let n = props.len();
    ensure!(props.keys().copied().eq(0..n), "nonconsecutive properties");
    let mut q = q0 + 9;
    let nb = (2 * n).div_ceil(8);
    let nd = sl(data, q, nb)?;
    q += nb;
    let mut vsz = 0;
    for (_, t, _) in props.values() {
        vsz += tsize(*t)?;
    }
    let vt = sl(data, q, vsz)?;
    q += vsz;
    let ql = rd_u32(data, q)? as usize;
    let qraw_at = q;
    q += ql;
    let dyn_ = rd_u8(data, q)?;
    q += 1;
    let pq_at = q;
    if dyn_ == 2 {
        for _ in 0..n {
            q += rd_u32(data, q)? as usize;
        }
    } else if dyn_ != 1 {
        return Ok(None);
    }
    let hs = rd_u32(data, q)?;
    let hl = (hs & 0x7fff_ffff) as usize;
    let heap = sl(data, q + 4, hl)?;
    q += 4 + hl;
    if q != data.len() || q0 + ln != data.len() {
        return Ok(None);
    }
    if dec_str(heap, nameref as usize)?.0 != cname {
        return Ok(None);
    }
    let mut inst = Instance {
        classname: cname,
        values: Vec::new(),
        quals: parse_qualset(data, qraw_at, heap)?.0,
        ts1: ts.0,
        ts2: ts.1,
        dyn_,
        hash: String::new(),
        res,
        nd_pad: None,
        name_ref: nameref,
        heap_raw: heap.to_vec(),
        heap_flag: (hs >> 31) as u8,
        tail: Vec::new(),
        prop_quals: None,
    };
    if dyn_ == 2 {
        let mut pqs = Vec::new();
        let mut p2 = pq_at;
        for _ in 0..n {
            let (qs, e) = parse_qualset(data, p2, heap)?;
            pqs.push(qs);
            p2 = e;
        }
        inst.prop_quals = Some(pqs);
    }
    for idx in 0..n {
        let (name, t, off) = props[&idx].clone();
        let st = (nd[idx / 4] >> (2 * (idx % 4))) & 3;
        let raw = sl(vt, off, tsize(t)?)?;
        let mut iv = InstValue {
            name,
            ty: t,
            index: idx,
            offset: off,
            state: st,
            value: None,
            slot_raw: Some(raw.to_vec()),
            value_ref: None,
            elem_refs: None,
        };
        if st == 0 && !(t & 0xff == 0x0d && t & TYPE_ARRAY == 0) {
            let (v, r, er) = dec_val_heap(heap, t, raw)?;
            iv.value = Some(v);
            iv.value_ref = r;
            iv.elem_refs = er;
        }
        inst.values.push(iv);
    }
    if n % 4 != 0 {
        inst.nd_pad = Some(nd[nb - 1] >> (2 * (n % 4)));
    }
    Ok(Some(inst))
}

fn enc_inst(inst: &Instance, replay: bool) -> Result<Vec<u8>> {
    let mut hp = Heap::new(if replay { Some(inst.heap_raw.as_slice()) } else { None });
    let nref = hp.put(&enc_str(&inst.classname), if replay { Some(inst.name_ref) } else { None })?;
    let n = inst.values.len();
    let nb = (2 * n).div_ceil(8);
    let mut nd = vec![0xffu8; nb];
    let mut vsz = 0;
    for v in &inst.values {
        vsz += tsize(v.ty)?;
    }
    let mut vt = vec![0u8; vsz];
    // CWbemInstance::Unmerge -> TranslateToNewHeap: values are re-allocated in property table order
    // (sorted by lower-case name) in a fresh compile
    let mut order: Vec<&InstValue> = inst.values.iter().collect();
    if !replay {
        order.sort_by_key(|v| v.name.as_text().to_lowercase());
    }
    for v in order {
        set_nd(&mut nd, v.index, v.state)?;
        let raw = match (&v.value, &v.slot_raw) {
            (Some(val), _) if v.state == 0 => enc_val_heap(
                &mut hp,
                v.ty,
                val,
                if replay { v.value_ref } else { None },
                if replay { v.elem_refs.as_deref() } else { None },
            )?,
            (_, Some(r)) if replay || v.state != 1 => r.clone(),
            _ => vec![0u8; tsize(v.ty)?], // state != 0 slots are zero in a spawned instance
        };
        ensure!(v.offset + raw.len() <= vt.len(), "slot outside value table");
        vt[v.offset..v.offset + raw.len()].copy_from_slice(&raw);
    }
    if !n.is_multiple_of(4) {
        let pv: u32 = if replay { inst.nd_pad.unwrap_or(0) as u32 } else { 0 };
        let sh = 2 * (n % 4);
        let v = ((nd[nb - 1] as u32) & ((1 << sh) - 1)) | (pv << sh);
        ensure!(v <= 0xff, "nd pad bits do not fit");
        nd[nb - 1] = v as u8;
    }
    let qs = enc_qualset(&mut hp, &inst.quals, replay)?;
    let mut body = vec![inst.res];
    body.extend_from_slice(&nref.to_le_bytes());
    body.extend(nd);
    body.extend(vt);
    body.extend(qs);
    body.push(inst.dyn_);
    if inst.dyn_ == 2 {
        let pqs = inst.prop_quals.as_ref().ok_or_else(|| anyhow!("dyn 2 without property qualifiers"))?;
        for pq in pqs {
            body.extend(enc_qualset(&mut hp, pq, replay)?);
        }
    }
    let heap = hp.b;
    body.extend_from_slice(&((heap.len() as u32) | ((inst.heap_flag as u32) << 31)).to_le_bytes());
    body.extend(heap);
    // first 128 bytes = sha256(CLASSNAME) hex as UTF-16 in a fresh compile
    let h = if replay { inst.hash.clone() } else { sha(&inst.classname) };
    let mut out = Vec::new();
    put_utf16(&mut out, &h);
    out.extend_from_slice(&inst.ts1.to_le_bytes());
    out.extend_from_slice(&inst.ts2.to_le_bytes());
    out.extend_from_slice(&((4 + body.len()) as u32).to_le_bytes());
    out.extend(body);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Reverse reference record
// ---------------------------------------------------------------------------------------------

/// Reverse reference record (`R_`): instance `path` of `cls` in `ns` references via property `prop`.
#[derive(Debug, Clone, PartialEq)]
pub struct RefRecord {
    /// Namespace.
    pub ns: String,
    /// Class.
    pub cls: String,
    /// Property.
    pub prop: String,
    /// `NS_<h>\KI_<h>\I_<h>` of the referencing object.
    pub path: String,
    /// 8 bytes of uninitialised memory (`CNamespaceHandle::WriteInstanceReference`).
    pub tail: [u8; 8],
}

fn parse_ref(data: &[u8]) -> Result<RefRecord> {
    let mut q = 0;
    let mut ss = Vec::new();
    for _ in 0..4 {
        let n = rd_u32(data, q)? as usize;
        ss.push(utf16le(sl(data, q + 4, 2 * n)?)?);
        q += 4 + 2 * n;
    }
    ensure!(data.len() - q == 8, "reference record tail is not 8 bytes");
    let tail = fixed(&data[q..])?;
    let mut it = ss.into_iter();
    let mut next = || it.next().unwrap_or_default();
    Ok(RefRecord { ns: next(), cls: next(), prop: next(), path: next(), tail })
}

fn enc_ref(r: &RefRecord, replay: bool, rep: &mut Report) -> Vec<u8> {
    let mut out = Vec::new();
    for s in [&r.ns, &r.cls, &r.prop, &r.path] {
        out.extend_from_slice(&utf16_len(s).to_le_bytes());
        put_utf16(&mut out, s);
    }
    if !replay && r.tail != [0; 8] {
        rep.add("ref_tail8", 8); // undefined: uninitialised tail
    }
    out.extend_from_slice(&r.tail);
    out
}

// ---------------------------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------------------------

/// A parsed repository object.
#[derive(Debug, Clone, PartialEq)]
pub enum Model {
    /// `CD_`.
    ClassDef(ClassDef),
    /// `CI_/IL_` or `KI_/I_`.
    Instance(Instance),
    /// `KI_/IR_/R_`.
    Ref(RefRecord),
}

/// Parse an object of the given kind. `ctx` (repository + key) is required for instances and gives the
/// superclass slot layout for class definitions (without it a class definition is parsed as if it had
/// no superclass); reference records need none.
pub fn parse(kind: KeyKind, data: &[u8], ctx: Option<&ParseCtx>) -> Result<Model> {
    match kind {
        KeyKind::ClassDef => Ok(Model::ClassDef(parse_cd(data, ctx)?)),
        KeyKind::ClassInstance | KeyKind::KeyInstance => {
            let ctx = ctx.ok_or_else(|| anyhow!("instances need a parse context"))?;
            Ok(Model::Instance(parse_inst(data, ctx)?))
        }
        KeyKind::RefRecord => Ok(Model::Ref(parse_ref(data)?)),
    }
}

/// Stored bytes from a parsed model including all residue: `serialize(parse(x)) == x`.
pub fn serialize(model: &Model) -> Result<Vec<u8>> {
    let mut rep = Report::default();
    match model {
        Model::ClassDef(cd) => serialize_cd(cd, true, &mut rep),
        Model::Instance(i) => enc_inst(i, true),
        Model::Ref(r) => Ok(enc_ref(r, true, &mut rep)),
    }
}

/// Bytes from the semantic fields only (what a fresh compile produces). Undefined bytes (uninitialised
/// memory of the original writer) are taken from the model and counted in `report`.
pub fn build(model: &Model, report: &mut Report) -> Result<Vec<u8>> {
    let mut rep = Report::default();
    let out = match model {
        Model::ClassDef(cd) => serialize_cd(cd, false, &mut rep)?,
        Model::Instance(i) => enc_inst(i, false)?,
        Model::Ref(r) => enc_ref(r, false, &mut rep),
    };
    report.merge(&rep);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn simple_class() -> ClassDef {
        let mut cp = ClassPart::new(Some("Foo"));
        cp.quals.push(Qual::new(Name::text("dynamic"), 0, 0x0b, Value::Bool(true)));
        let mut a = Prop::new(Name::text("A"), 0x13, 0, 0);
        a.state = 0;
        a.default = Some(Value::UInt(5));
        let mut b = Prop::new(Name::text("B"), 0x08, 1, 4);
        b.quals.push(Qual::new(Name::Known(1), 0, 0x0b, Value::Bool(true)));
        let mut c = Prop::new(Name::text("C"), 0x2008, 2, 8);
        c.state = 0;
        c.default = Some(Value::Array(vec![Value::Str("x".into()), Value::Str("\u{20ac}uro".into())]));
        cp.props = vec![a, b, c];
        ClassDef { superclass: String::new(), cp, mp: MethodsPart::default(), filetime: 0x01d0_0000_0000_0000, tail: vec![] }
    }

    #[test]
    fn strings_roundtrip() {
        for s in ["", "abc", "caf\u{e9}", "\u{20ac}uro \u{1f600}"] {
            let e = enc_str(s);
            let (d, end) = dec_str(&e, 0).unwrap();
            assert_eq!(d, s);
            assert_eq!(end, e.len());
        }
        assert_eq!(enc_str("ab"), vec![0, b'a', b'b', 0]);
        assert_eq!(enc_str("\u{20ac}")[0], 1);
        assert!(dec_str(&[0, b'a'], 0).is_err());
    }

    #[test]
    fn values_roundtrip() {
        let cases = [
            (0x02, Value::Int(-5)),
            (0x03, Value::Int(-70000)),
            (0x04, Value::Real(1.5)),
            (0x05, Value::Real(-2.25)),
            (0x0b, Value::Bool(true)),
            (0x0b, Value::Bool(false)),
            (0x10, Value::Int(-1)),
            (0x11, Value::UInt(255)),
            (0x12, Value::UInt(65535)),
            (0x13, Value::UInt(4_000_000_000)),
            (0x14, Value::Int(i64::MIN)),
            (0x15, Value::UInt(u64::MAX)),
            (0x67, Value::UInt(65)),
        ];
        for (t, v) in cases {
            let raw = enc_val(t, &v).unwrap();
            assert_eq!(raw.len(), tsize(t).unwrap());
            assert_eq!(dec_val(t, &raw).unwrap(), v, "type {:#x}", t);
        }
        assert_eq!(enc_val(0x0b, &Value::Bool(true)).unwrap(), vec![0xff, 0xff]);
        assert!(enc_val(0x11, &Value::UInt(256)).is_err());
        assert_eq!(tsize(0x2013).unwrap(), 4);
        assert_eq!(tsize(0x08).unwrap(), 4);
        assert!(tsize(0x99).is_err());
    }

    #[test]
    fn sha_and_kinds() {
        let h = sha("Win32_Process");
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c)));
        assert_eq!(h, sha("WIN32_PROCESS"));
        assert!(sys_ns().starts_with("NS_"));
        let ns = format!("NS_{}", sha("ROOT"));
        let cd = format!("{}/CD_{}.12.3.400", ns, sha("A"));
        assert_eq!(kind_of(&cd), Some(KeyKind::ClassDef));
        assert_eq!(kind_of(&format!("{}/CI_{}/IL_{}.1.2.3", ns, sha("A"), sha("B"))), Some(KeyKind::ClassInstance));
        assert_eq!(kind_of(&format!("{}/KI_{}/I_{}.1.2.3", ns, sha("A"), sha("B"))), Some(KeyKind::KeyInstance));
        assert_eq!(
            kind_of(&format!("{}/KI_{}/IR_{}/R_{}.1.2.3", ns, sha("A"), sha("B"), sha("C"))),
            Some(KeyKind::RefRecord)
        );
        assert_eq!(kind_of(&format!("{}/CR_{}/C_{}.1.2.3", ns, sha("A"), sha("B"))), None);
    }

    #[test]
    fn ref_record_roundtrip() {
        let r = RefRecord {
            ns: "ROOT".into(),
            cls: "Cls".into(),
            prop: "Prop".into(),
            path: "NS_x\\KI_y\\I_z".into(),
            tail: [1, 2, 3, 4, 5, 6, 7, 8],
        };
        let m = Model::Ref(r);
        let bytes = serialize(&m).unwrap();
        let mut rep = Report::default();
        assert_eq!(build(&m, &mut rep).unwrap(), bytes);
        assert_eq!(rep.get("ref_tail8"), 8);
        assert_eq!(parse(KeyKind::RefRecord, &bytes, None).unwrap(), m);
        assert!(parse(KeyKind::RefRecord, &bytes[..bytes.len() - 1], None).is_err());
    }

    #[test]
    fn class_build_parse_serialize() {
        let m = Model::ClassDef(simple_class());
        let mut rep = Report::default();
        let built = build(&m, &mut rep).unwrap();
        assert!(rep.counts.is_empty());
        let parsed = parse(KeyKind::ClassDef, &built, None).unwrap();
        assert_eq!(serialize(&parsed).unwrap(), built);
        assert_eq!(build(&parsed, &mut rep).unwrap(), built);
        assert!(rep.counts.is_empty());
        let Model::ClassDef(cd) = parsed else { panic!("not a class") };
        assert_eq!(cd.cp.name.as_deref(), Some("Foo"));
        assert_eq!(cd.cp.props.len(), 3);
        assert_eq!(cd.cp.props[0].default, Some(Value::UInt(5)));
        assert_eq!(cd.cp.props[1].state, 1);
        assert_eq!(cd.cp.props[2].default, simple_class().cp.props[2].default);
        assert_eq!(cd.filetime, 0x01d0_0000_0000_0000);
    }

    #[test]
    fn class_with_method_signature() {
        let mut p = Prop::new(Name::text("Arg"), 0x08, 0, 0);
        p.quals = vec![
            Qual::new(Name::Known(KNOWN_CIMTYPE), 3, 0x08, Value::Str("string".into())),
            Qual::new(Name::text("In"), 0, 0x0b, Value::Bool(true)),
            Qual::new(Name::text("ID"), 0, 0x03, Value::Int(0)),
        ];
        let emb = EmbObj {
            flags: 5,
            server: Some("SRV".into()),
            ns: Some("ROOT\\CIMV2".into()),
            params: Some(vec![p]),
            ..EmbObj::default()
        };
        let mut m1 = Method::new("Run", 0, 0);
        m1.inp = Some(Box::new(emb));
        m1.out = Some(Box::new(EmbObj { empty: true, ..EmbObj::default() }));
        let mut cd = simple_class();
        cd.mp.methods.push(m1);
        let m = Model::ClassDef(cd);
        let mut rep = Report::default();
        let built = build(&m, &mut rep).unwrap();
        assert_eq!(rep.get("hidden_inputs_inferred(objects)"), 1);
        let parsed = parse(KeyKind::ClassDef, &built, None).unwrap();
        assert_eq!(serialize(&parsed).unwrap(), built);
        let mut rep2 = Report::default();
        assert_eq!(build(&parsed, &mut rep2).unwrap(), built);
        let Model::ClassDef(cd) = parsed else { panic!("not a class") };
        let inp = cd.mp.methods[0].inp.as_ref().unwrap();
        assert_eq!(inp.params.as_ref().unwrap().len(), 1);
        assert_eq!(inp.cp.as_ref().unwrap().name.as_deref(), Some("__PARAMETERS"));
        assert!(cd.mp.methods[0].out.as_ref().unwrap().empty);
    }

    // ---- integration test against the reference corpus

    fn read_dump(path: &Path) -> Vec<(String, Vec<u8>)> {
        let b = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {}", path.display(), e));
        let mut out = Vec::new();
        let mut q = 0;
        while q < b.len() {
            let kl = rd_u32(&b, q).unwrap() as usize;
            let key = String::from_utf8(sl(&b, q + 4, kl).unwrap().to_vec()).unwrap();
            q += 4 + kl;
            let dl = rd_u32(&b, q).unwrap() as usize;
            out.push((key, sl(&b, q + 4, dl).unwrap().to_vec()));
            q += 4 + dl;
        }
        out
    }

    #[derive(Default, Debug)]
    struct Counts {
        total: usize,
        parse_ok: usize,
        ser_ok: usize,
        build_ok: usize,
        first_fail: Vec<String>,
    }

    fn check(repo: &Repo, items: &[(String, Vec<u8>)], rep: &mut Report) -> BTreeMap<KeyKind, Counts> {
        let mut out: BTreeMap<KeyKind, Counts> = BTreeMap::new();
        for (key, data) in items {
            let Some(kind) = kind_of(key) else { continue };
            let c = out.entry(kind).or_default();
            c.total += 1;
            let ctx = ParseCtx { repo, key };
            let m = match parse(kind, data, Some(&ctx)) {
                Ok(m) => m,
                Err(e) => {
                    if c.first_fail.len() < 3 {
                        c.first_fail.push(format!("parse {}: {:#}", key, e));
                    }
                    continue;
                }
            };
            c.parse_ok += 1;
            match serialize(&m) {
                Ok(s) if s == *data => c.ser_ok += 1,
                other => c.first_fail.push(format!("serialize {}: {:?}", key, other.map(|s| s.len()))),
            }
            match build(&m, rep) {
                Ok(b) if b == *data => c.build_ok += 1,
                Ok(b) => {
                    let d = b.iter().zip(data).position(|(x, y)| x != y).unwrap_or(b.len().min(data.len()));
                    c.first_fail.push(format!("build {}: diff@{} len {}/{}", key, d, b.len(), data.len()));
                }
                Err(e) => c.first_fail.push(format!("build {}: {:#}", key, e)),
            }
        }
        out
    }

    /// Needs `$LEAN11_WMI_REF/objects-base.bin`, `objects-ref.bin`, `objects-ref-chg.bin`.
    #[test]
    #[ignore]
    fn reference_corpus() {
        let dir = PathBuf::from(std::env::var("LEAN11_WMI_REF").expect("LEAN11_WMI_REF not set"));

        // base: the Python model reaches CD 5878/5878, CI 928/1011, KI 912/995, R 252/252
        let base = read_dump(&dir.join("objects-base.bin"));
        let repo = Repo::new(base.iter().cloned());
        let mut rep = Report::default();
        let st = check(&repo, &base, &mut rep);
        eprintln!("base: {:#?}\nreport: {:?}", st, rep.counts);
        let cd = &st[&KeyKind::ClassDef];
        assert_eq!((cd.total, cd.parse_ok, cd.ser_ok, cd.build_ok), (5878, 5878, 5878, 5878), "{:?}", cd.first_fail);
        for (kind, total, ok) in [(KeyKind::ClassInstance, 1011, 928), (KeyKind::KeyInstance, 995, 912)] {
            let c = &st[&kind];
            assert_eq!(c.total, total);
            assert_eq!((c.parse_ok, c.ser_ok, c.build_ok), (ok, ok, ok), "{:?} {:?}", kind, c.first_fail);
        }
        let r = &st[&KeyKind::RefRecord];
        assert_eq!((r.total, r.parse_ok, r.ser_ok, r.build_ok), (252, 252, 252, 252), "{:?}", r.first_fail);
        assert_eq!(rep.get("ref_tail8"), 1160);
        assert_eq!(rep.get("method_pad3"), 626);
        assert_eq!(rep.get("methods_pad2"), 106);
        assert_eq!(rep.get("null_slot_residue(slots)"), 52);
        assert_eq!(rep.get("hidden_inputs_inferred(objects)"), 5387);

        // ref.chg: 50 changed objects, class chains from the ref repository
        let refobjs = read_dump(&dir.join("objects-ref.bin"));
        let chg = read_dump(&dir.join("objects-ref-chg.bin"));
        assert_eq!(chg.len(), 50);
        let repo = Repo::new(refobjs);
        let mut rep = Report::default();
        let st = check(&repo, &chg, &mut rep);
        eprintln!("ref.chg: {:#?}\nreport: {:?}", st, rep.counts);
        let mut total = 0;
        for (kind, c) in &st {
            assert_eq!((c.parse_ok, c.ser_ok, c.build_ok), (c.total, c.total, c.total), "{:?} {:?}", kind, c.first_fail);
            total += c.total;
        }
        assert_eq!(total, 50);
        assert_eq!(rep.get("ref_tail8"), 56);
        assert_eq!(rep.get("method_pad3"), 1);
        assert_eq!(rep.get("hidden_inputs_inferred(objects)"), 16);
    }
}
