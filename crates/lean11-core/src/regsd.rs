//! regsd: predicts the security descriptors DISM assigns to registry keys of an offline-serviced hive.
//!
//! Port of `reference/regsd/` (`regsd_model.py`, `sdcodec.py`, `sdrules.py`, `sddlreg.py`, `mreg.py`,
//! `reference/sd/sddl.py`). The rules and their evidence are documented in `reference/regsd/REGSD.md` (F1..F6).
//!
//! Differences to the Python model (which was scored against a reference hive):
//! * the targets are the keys of the serviced hive (`out`) that are new vs `base`, plus existing keys whose
//!   manifest SDDL builds a DACL different from the base DACL (class `M:manifest-SDDL(chg)`);
//! * the `analog` statistics use the base keys that also exist in `out`;
//! * all paths are compared case-insensitively (lower-cased `root\...` strings).
//!
//! TODO (not done, no reference-free criterion yet): the classes `E:chg-owner-SY` (existing keys written by
//! `<instrumentation><events><provider>` blocks of changed manifests: only the owner/group changes BA -> SY) and
//! `D:chg-toSY(base)` (existing `DriverDatabase` keys of replaced driver packages: toSY(base SD)) are not applied.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::{Result, anyhow, bail};
use lean11_hive::{Hive, NodeH};

/// Result of [`apply_key_security`].
#[derive(Debug, Default, Clone)]
pub struct Stats {
    /// Number of keys whose security descriptor was actually changed.
    pub set: usize,
    /// The same, per model class (e.g. `"N:CBS-const-ab7b"`).
    pub by_class: BTreeMap<&'static str, usize>,
}

// ---------------------------------------------------------------------------------------------- constants

const SY: &str = "S-1-5-18";
const CO: &str = "S-1-3-0";
const TI: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

const OI: u8 = 0x01;
const CI: u8 = 0x02;
const NP: u8 = 0x04;
const IO: u8 = 0x08;
const ID: u8 = 0x10;
const GEN: u32 = 0xf000_0000;
/// Explicit access bits that survive in a registry SD (SDDL CR/LO/DT bits 0x1c0 are dropped).
const VALID: u32 = 0x011f_003f;

/// Constant SD of the CBS-owned trees and of all new COMPONENTS keys (sha1-12 ab7bfac41d76).
const SD_AB7B_HEX: &str = "01000480d8000000e400000000000000140000000200c40007000000000218001900020001020000000000052000000021020000000218003f000f0001020000000000052000000020020000000214003f000f00010100000000000512000000000014003f000f00010100000000000512000000000a14003f000f000101000000000003000000000002180019000200010200000000000f02000000010000000002380019000200010a00000000000f0300000000040000b031803f6cbc634c3ce050d1970ca1620f01cb197e7aa6c0fae697f119a30cce010100000000000512000000010100000000000512000000";
/// DriverDatabase: SY owner, D:(SY F)(OW 0x20000)(WD R) (eb627d3d7c4a).
const SD_EB627D_HEX: &str = "01000480580000006400000000000000140000000200440003000000000214003f000f0001010000000000051200000000021400000002000101000000000003040000000002140019000200010100000000000100000000010100000000000512000000010100000000000512000000";
/// DriverDatabase\...\Properties\{guid}[\*] (861f2a5a19a5).
const SD_861F2A_HEX: &str = "01000480300000003c000000000000001400000002001c0001000000000214003f000f00010100000000000512000000010100000000000512000000010100000000000512000000";
/// DriverDatabase\...\Properties (300b29d24295).
const SD_300B29_HEX: &str = "01000490300000003c000000000000001400000002001c0001000000000214003f000f00010100000000000512000000010100000000000512000000010100000000000512000000";

const WRP_SDDL: &str = concat!(
    "O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    "G:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    "D:P(A;CI;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)",
    "(A;CI;GR;;;SY)(A;CI;GR;;;BA)(A;CI;GR;;;BU)(A;CI;GR;;;S-1-15-2-1)",
    "(A;CI;GR;;;S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681)"
);

const CBS_PREFIXES_SOFTWARE: &[&str] = &[
    "root\\microsoft\\windows\\currentversion\\component based servicing",
    "root\\microsoft\\windows\\currentversion\\sidebyside\\winners",
    "root\\microsoft\\windows nt\\currentversion\\print\\packagestoadd",
];
const CBS_PREFIXES_SYSTEM: &[&str] = &["root\\controlset001\\control\\mediacategories"];
const NOFLAG10_SOFTWARE: &[&str] = &[
    "root\\microsoft\\windows\\currentversion\\winevt\\",
    "root\\microsoft\\windows nt\\currentversion\\schedule\\taskcache\\",
    "root\\microsoft\\.netframework\\ngenqueue",
    "root\\microsoft\\windows\\currentversion\\appx\\",
];
const CBS_MUM: &str = "root\\microsoft\\windows\\currentversion\\component based servicing\\mumxcontainers";

// ---------------------------------------------------------------------------------------------- SD model + codec

/// One ACE: (type, flags, mask, SID string). For types other than 0/1/2/3/0x11 `s` holds the opaque body
/// (everything behind the mask) as hex.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Ace {
    t: u8,
    f: u8,
    m: u32,
    s: String,
}

impl Ace {
    fn new(t: u8, f: u8, m: u32, s: &str) -> Self {
        Self { t, f, m, s: s.to_string() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Acl {
    rev: u8,
    aces: Vec<Ace>,
}

/// Decoded self-relative security descriptor. `order` is the body order ("dog", "sdog", ...).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sd {
    rev: u8,
    ctl: u16,
    owner: Option<String>,
    group: Option<String>,
    dacl: Option<Acl>,
    sacl: Option<Acl>,
    order: String,
}

fn has_sid(t: u8) -> bool {
    matches!(t, 0 | 1 | 2 | 3 | 0x11)
}

fn rd16(b: &[u8], o: usize) -> Result<u16> {
    let x = b.get(o..o + 2).ok_or_else(|| anyhow!("SD truncated at {o}"))?;
    Ok(u16::from_le_bytes([x[0], x[1]]))
}

fn rd32(b: &[u8], o: usize) -> Result<u32> {
    let x = b.get(o..o + 4).ok_or_else(|| anyhow!("SD truncated at {o}"))?;
    Ok(u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

/// SID at `b[o..]` -> (string form, byte length).
fn sid_s(b: &[u8], o: usize) -> Result<(String, usize)> {
    let h = b.get(o..o + 8).ok_or_else(|| anyhow!("SID truncated at {o}"))?;
    let n = usize::from(h[1]);
    let subs = b.get(o + 8..o + 8 + 4 * n).ok_or_else(|| anyhow!("SID truncated at {o}"))?;
    let auth = h[2..8].iter().fold(0u64, |a, &x| (a << 8) | u64::from(x));
    let mut s = format!("S-{}-{}", h[0], auth);
    for c in subs.chunks_exact(4) {
        s.push('-');
        s.push_str(&u32::from_le_bytes([c[0], c[1], c[2], c[3]]).to_string());
    }
    Ok((s, 8 + 4 * n))
}

/// String SID -> binary.
fn sid_b(s: &str) -> Result<Vec<u8>> {
    let p: Vec<&str> = s.split('-').collect();
    if p.len() < 3 || p[0] != "S" {
        bail!("bad SID {s:?}");
    }
    let rev: u8 = p[1].parse().map_err(|_| anyhow!("bad SID {s:?}"))?;
    let auth: u64 = p[2].parse().map_err(|_| anyhow!("bad SID {s:?}"))?;
    let subs = p[3..]
        .iter()
        .map(|x| x.parse::<u32>().map_err(|_| anyhow!("bad SID {s:?}")))
        .collect::<Result<Vec<u32>>>()?;
    let n = u8::try_from(subs.len()).map_err(|_| anyhow!("SID with too many sub-authorities"))?;
    if auth > 0xffff_ffff_ffff {
        bail!("SID authority of {s:?} exceeds 48 bits");
    }
    let mut out = vec![rev, n];
    out.extend_from_slice(&auth.to_be_bytes()[2..8]);
    for x in subs {
        out.extend_from_slice(&x.to_le_bytes());
    }
    Ok(out)
}

fn dec_acl(b: &[u8], o: usize) -> Result<Acl> {
    let rev = *b.get(o).ok_or_else(|| anyhow!("ACL truncated at {o}"))?;
    // (every ACE stays within the ACL's declared size)
    let acl_size = usize::from(rd16(b, o + 2)?);
    let end = o.checked_add(acl_size).filter(|&e| e <= b.len() && acl_size >= 8).ok_or_else(|| anyhow!("ACL size {acl_size} at {o}"))?;
    let b = &b[..end];
    let cnt = usize::from(rd16(b, o + 4)?);
    let mut p = o + 8;
    let mut aces = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        let t = *b.get(p).ok_or_else(|| anyhow!("ACE truncated at {p}"))?;
        let f = *b.get(p + 1).ok_or_else(|| anyhow!("ACE truncated at {p}"))?;
        let size = usize::from(rd16(b, p + 2)?);
        let m = rd32(b, p + 4)?;
        if size < 8 {
            bail!("ACE size {size} at {p}");
        }
        if has_sid(t) {
            let (sid, l) = sid_s(b, p + 8)?;
            if 8 + l != size {
                bail!("ACE size {size} does not match its SID at {p}");
            }
            aces.push(Ace { t, f, m, s: sid });
        } else {
            let body = b.get(p + 8..p + size).ok_or_else(|| anyhow!("ACE truncated at {p}"))?;
            aces.push(Ace { t, f, m, s: hex::encode(body) });
        }
        p += size;
    }
    Ok(Acl { rev, aces })
}

fn decode(b: &[u8]) -> Result<Sd> {
    if b.len() < 20 {
        bail!("SD too short ({} bytes)", b.len());
    }
    let (ctl, oo, go, so, d_o) = (
        rd16(b, 2)?,
        rd32(b, 4)? as usize,
        rd32(b, 8)? as usize,
        rd32(b, 12)? as usize,
        rd32(b, 16)? as usize,
    );
    let owner = if oo != 0 { Some(sid_s(b, oo)?.0) } else { None };
    let group = if go != 0 { Some(sid_s(b, go)?.0) } else { None };
    let dacl = if d_o != 0 { Some(dec_acl(b, d_o)?) } else { None };
    let sacl = if so != 0 { Some(dec_acl(b, so)?) } else { None };
    let mut offs: Vec<(usize, char)> = [('o', oo), ('g', go), ('s', so), ('d', d_o)]
        .into_iter()
        .filter(|x| x.1 != 0)
        .map(|x| (x.1, x.0))
        .collect();
    offs.sort();
    Ok(Sd { rev: b[0], ctl, owner, group, dacl, sacl, order: offs.into_iter().map(|x| x.1).collect() })
}

fn ace_b(a: &Ace) -> Result<Vec<u8>> {
    let sb = if has_sid(a.t) { sid_b(&a.s)? } else { hex::decode(&a.s)? };
    let size = u16::try_from(8 + sb.len()).map_err(|_| anyhow!("ACE too large"))?;
    let mut out = vec![a.t, a.f];
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&a.m.to_le_bytes());
    out.extend_from_slice(&sb);
    Ok(out)
}

fn acl_b(acl: &Acl) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    for a in &acl.aces {
        body.extend_from_slice(&ace_b(a)?);
    }
    let size = u16::try_from(8 + body.len()).map_err(|_| anyhow!("ACL too large"))?;
    let cnt = u16::try_from(acl.aces.len()).map_err(|_| anyhow!("too many ACEs"))?;
    let mut out = vec![acl.rev, 0];
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&cnt.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Registry layout: header(20), then the bodies in `order` ('s' SACL, 'd' DACL, 'o' owner, 'g' group); a body
/// that is absent (or whose letter is not in `order`) gets offset 0.
fn encode(d: &Sd, order: &str) -> Result<Vec<u8>> {
    let owner = match &d.owner {
        Some(s) => sid_b(s)?,
        None => Vec::new(),
    };
    let group = match &d.group {
        Some(s) => sid_b(s)?,
        None => Vec::new(),
    };
    let sacl = match &d.sacl {
        Some(a) => acl_b(a)?,
        None => Vec::new(),
    };
    let dacl = match &d.dacl {
        Some(a) => acl_b(a)?,
        None => Vec::new(),
    };
    let (mut oo, mut go, mut so, mut d_o) = (0u32, 0u32, 0u32, 0u32);
    let mut off = 20u32;
    let mut body = Vec::new();
    for c in order.chars() {
        let (blob, slot) = match c {
            'o' => (&owner, &mut oo),
            'g' => (&group, &mut go),
            's' => (&sacl, &mut so),
            'd' => (&dacl, &mut d_o),
            _ => bail!("bad SD order {order:?}"),
        };
        if !blob.is_empty() {
            *slot = off;
            off += u32::try_from(blob.len())?;
            body.extend_from_slice(blob);
        }
    }
    let mut out = vec![d.rev, 0];
    out.extend_from_slice(&d.ctl.to_le_bytes());
    for x in [oo, go, so, d_o] {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.extend_from_slice(&body);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------- sdrules

/// Generic mapping for registry keys; generic bits cleared, specific/standard bits kept.
fn kmap(m: u32) -> u32 {
    let mut r = m & 0x01ff_ffff;
    if m & 0x8000_0000 != 0 {
        r |= 0x20019;
    }
    if m & 0x4000_0000 != 0 {
        r |= 0x20006;
    }
    if m & 0x2000_0000 != 0 {
        r |= 0x20019;
    }
    if m & 0x1000_0000 != 0 {
        r |= 0xf003f;
    }
    r
}

/// ACEs a child key gets from `aces` of its parent (`inherited` = true: the ACEs get ID) - container object.
fn expand(aces: &[Ace], inherited: bool) -> Vec<Ace> {
    let mut out = Vec::new();
    let idf = if inherited { ID } else { 0 };
    for a in aces {
        let (t, f, m, s) = (a.t, a.f, a.m, a.s.as_str());
        if inherited {
            if f & (CI | OI) == 0 {
                continue;
            }
            if !matches!(t, 0 | 1 | 2 | 9) {
                continue;
            }
        }
        let keep = f & 0xc0;
        if f & NP != 0 && inherited {
            if f & IO != 0 && f & CI == 0 {
                continue;
            }
            out.push(Ace::new(t, keep | idf, kmap(m), s));
            continue;
        }
        if inherited && f & CI == 0 {
            // OI only on a container: propagate as inherit-only
            out.push(Ace::new(t, keep | idf | OI | IO, m, s));
            continue;
        }
        if f & (CI | OI) == 0 {
            out.push(a.clone());
            continue;
        }
        if s == CO {
            out.push(Ace::new(t, f | idf, m, s));
            continue;
        }
        if m & GEN != 0 {
            // effective copy: only the generic bits survive (0x111fffff -> f003f); raw inherit-only copy keeps all
            out.push(Ace::new(t, keep | idf, kmap(m & GEN), s));
            out.push(Ace::new(t, idf | (f & (CI | OI | NP)) | IO | keep, m, s));
        } else {
            out.push(Ace::new(t, f | idf, m, s));
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------- SDDL parser

struct ParsedSddl {
    owner: Option<String>,
    group: Option<String>,
    dacl: Option<Vec<Ace>>,
    sacl: Option<Vec<Ace>>,
    /// ACL control bits of the D: part (1 AI, 2 AR, 4 P).
    dfl: u8,
}

fn alias_sid(s: &str) -> Option<&'static str> {
    Some(match s {
        "SY" => "S-1-5-18",
        "BA" => "S-1-5-32-544",
        "BU" => "S-1-5-32-545",
        "BG" => "S-1-5-32-546",
        "WD" => "S-1-1-0",
        "CO" => "S-1-3-0",
        "CG" => "S-1-3-1",
        "AU" => "S-1-5-11",
        "LS" => "S-1-5-19",
        "NS" => "S-1-5-20",
        "NO" => "S-1-5-32-556",
        "OW" => "S-1-3-4",
        "PS" => "S-1-5-10",
        "IU" => "S-1-5-4",
        "AN" => "S-1-5-7",
        "RC" => "S-1-5-12",
        "SO" => "S-1-5-32-549",
        "PU" => "S-1-5-32-547",
        "AO" => "S-1-5-32-548",
        "BO" => "S-1-5-32-551",
        "RD" => "S-1-5-32-555",
        "LA" => "S-1-5-21-0-0-0-500",
        "NU" => "S-1-5-2",
        "SU" => "S-1-5-6",
        "ED" => "S-1-5-9",
        "AC" => "S-1-15-2-1",
        "LW" => "S-1-16-4096",
        "ME" => "S-1-16-8192",
        "HI" => "S-1-16-12288",
        "SI" => "S-1-16-16384",
        "CD" => "S-1-5-32-574",
        "RU" => "S-1-5-32-554",
        "MU" => "S-1-5-32-558",
        "LU" => "S-1-5-32-559",
        "CN" => "S-1-5-32-569",
        "IS" => "S-1-5-32-568",
        "ER" => "S-1-5-32-573",
        "RA" => "S-1-5-32-575",
        "ES" => "S-1-5-32-576",
        "MS" => "S-1-5-32-577",
        "HA" => "S-1-5-32-578",
        "AA" => "S-1-5-32-579",
        "RM" => "S-1-5-32-580",
        "UD" => "S-1-5-84-0-0-0-0-0",
        "WR" => "S-1-5-33",
        _ => return None,
    })
}

fn sddl_sid(s: &str) -> Result<String> {
    let s = s.trim();
    if let Some(a) = alias_sid(s) {
        return Ok(a.to_string());
    }
    if s.starts_with("S-") {
        return Ok(s.to_string());
    }
    bail!("unknown SDDL SID {s:?}")
}

/// Right abbreviations: sddl.py table with the registry overrides (CC/DC/LC/SW/RP/WP/DT/LO/CR/K*).
fn right_value(r: &str) -> Option<u32> {
    Some(match r {
        "GA" => 0x1000_0000,
        "GR" => 0x8000_0000,
        "GW" => 0x4000_0000,
        "GX" => 0x2000_0000,
        "FA" => 0x1f_01ff,
        "FR" => 0x12_0089,
        "FW" => 0x12_0116,
        "FX" => 0x12_00a0,
        "KA" => 0xf_003f,
        "KR" => 0x2_0019,
        "KW" => 0x2_0006,
        "KX" => 0x2_0019,
        "SD" => 0x1_0000,
        "RC" => 0x2_0000,
        "WD" => 0x4_0000,
        "WO" => 0x8_0000,
        "CC" => 1,
        "DC" => 2,
        "LC" => 4,
        "SW" => 8,
        "RP" => 0x10,
        "WP" => 0x20,
        "DT" => 0x40,
        "LO" => 0x80,
        "CR" => 0x100,
        "RS" => 1,
        _ => return None,
    })
}

fn sddl_rights(s: &str) -> Result<u32> {
    let s = s.trim();
    if s.get(..2).is_some_and(|x| x.eq_ignore_ascii_case("0x")) {
        return u32::from_str_radix(&s[2..], 16).map_err(|_| anyhow!("bad SDDL mask {s:?}"));
    }
    let mut m = 0u32;
    for c in s.as_bytes().chunks(2) {
        let r = std::str::from_utf8(c).ok().and_then(right_value);
        m |= r.ok_or_else(|| anyhow!("unknown SDDL right in {s:?}"))?;
    }
    Ok(m)
}

fn sddl_flags(s: &str) -> Result<u8> {
    let mut f = 0u8;
    for c in s.as_bytes().chunks(2) {
        f |= match c {
            b"CI" => CI,
            b"OI" => OI,
            b"NP" => NP,
            b"IO" => IO,
            b"ID" => ID,
            b"SA" => 0x40,
            b"FA" => 0x80,
            _ => bail!("unknown SDDL ACE flag in {s:?}"),
        };
    }
    Ok(f)
}

fn sddl_atype(s: &str) -> Option<u8> {
    Some(match s {
        "XA" => 9,
        "XD" => 10,
        "A" => 0,
        "D" => 1,
        "AU" => 2,
        "AL" => 3,
        "OA" => 5,
        "OD" => 6,
        "OU" => 7,
        "OL" => 8,
        "ML" => 0x11,
        _ => return None,
    })
}

/// Index just behind the parenthesis that closes the one at `k`.
fn close_paren(b: &[u8], k: usize) -> Result<usize> {
    let mut d = 0usize;
    for (i, &c) in b.iter().enumerate().skip(k) {
        if c == b'(' {
            d += 1;
        } else if c == b')' {
            d -= 1;
            if d == 0 {
                return Ok(i + 1);
            }
        }
    }
    bail!("unbalanced parenthesis in SDDL")
}

/// "[P][AI][AR]" prefix + ACEs -> (control bits, ACEs). ACE types with conditions/objects are not supported.
fn parse_acl(txt: &str) -> Result<(u8, Vec<Ace>)> {
    let mut rest = txt;
    let mut ctl = 0u8;
    let mut stop = false;
    loop {
        if let Some(r) = rest.strip_prefix("NO_ACCESS_CONTROL") {
            rest = r;
            stop = true;
        } else if let Some(r) = rest.strip_prefix("AI") {
            rest = r;
            if !stop {
                ctl |= 1;
            }
        } else if let Some(r) = rest.strip_prefix("AR") {
            rest = r;
            if !stop {
                ctl |= 2;
            }
        } else if let Some(r) = rest.strip_prefix('P') {
            rest = r;
            if !stop {
                ctl |= 4;
            }
        } else {
            break;
        }
    }
    let b = rest.as_bytes();
    let mut aces = Vec::new();
    let mut k = 0;
    while k < b.len() && b[k] == b'(' {
        let e = close_paren(b, k)?;
        let p: Vec<&str> = rest[k + 1..e - 1].split(';').collect();
        k = e;
        let Some(t) = sddl_atype(p[0]) else { continue };
        if !has_sid(t) {
            bail!("unsupported SDDL ACE type {:?}", p[0]);
        }
        if p.len() < 6 {
            bail!("short SDDL ACE");
        }
        aces.push(Ace { t, f: sddl_flags(p[1])?, m: sddl_rights(p[2])?, s: sddl_sid(p[5])? });
    }
    Ok((ctl, aces))
}

fn parse_sddl(s: &str) -> Result<ParsedSddl> {
    let b = s.as_bytes();
    let n = b.len();
    let mut out = ParsedSddl { owner: None, group: None, dacl: None, sacl: None, dfl: 0 };
    let mut i = 0;
    while i < n {
        let tag = b[i];
        if i + 1 >= n || b[i + 1] != b':' {
            bail!("bad SDDL at {i}: {s:?}");
        }
        let j = i + 2;
        match tag {
            b'O' | b'G' => {
                // the SID ends where the next "O:", "G:", "D:" or "S:" starts
                let e = (j..n)
                    .find(|&x| matches!(b[x], b'O' | b'G' | b'D' | b'S') && b.get(x + 1) == Some(&b':'))
                    .unwrap_or(n);
                let sid = sddl_sid(&s[j..e])?;
                if tag == b'O' {
                    out.owner = Some(sid);
                } else {
                    out.group = Some(sid);
                }
                i = e;
            }
            b'D' | b'S' => {
                let mut k = j;
                loop {
                    if b.get(k) == Some(&b'P') {
                        k += 1;
                    } else if b[k.min(n)..].starts_with(b"AI") || b[k.min(n)..].starts_with(b"AR") {
                        k += 2;
                    } else {
                        break;
                    }
                }
                while k < n && b[k] == b'(' {
                    k = close_paren(b, k)?;
                }
                let (c, aces) = parse_acl(&s[j..k])?;
                if tag == b'D' {
                    out.dacl = Some(aces);
                    out.dfl = c;
                } else {
                    out.sacl = Some(aces);
                }
                i = k;
            }
            _ => bail!("bad SDDL tag {:?}", tag as char),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------- sddlreg

/// Generic ACEs with CI/OI become effective ACE (mapped) + inherit-only raw copy; explicit masks are clamped.
fn split_generic(aces: &[Ace], owner: &str) -> Vec<Ace> {
    let mut out = Vec::new();
    for a in aces {
        let (t, f, m, s) = (a.t, a.f, a.m, a.s.as_str());
        if matches!(t, 0 | 1) && m & GEN != 0 {
            if f & (CI | OI) != 0 && f & IO == 0 {
                // the effective ACE of CREATOR OWNER takes the owner SID of the SD
                out.push(Ace::new(t, f & 0xc0, kmap(m), if s == CO { owner } else { s }));
                out.push(Ace::new(t, f | IO, m, s));
            } else if f & (CI | OI) != 0 {
                out.push(a.clone());
            } else {
                out.push(Ace::new(t, f, kmap(m), s));
            }
        } else if matches!(t, 0 | 1) {
            out.push(Ace::new(t, f, m & VALID, s));
        } else {
            out.push(a.clone());
        }
    }
    out
}

/// SDDL -> registry SD (DISM style). `parent`: decoded SD of the parent key, used for SDDLs without P
/// (explicit ACEs first, then the inherited ones).
fn build(sddl: &str, parent: Option<&Sd>, default_owner: &str) -> Result<Sd> {
    let d = parse_sddl(sddl.trim())?;
    let owner = d.owner.clone().unwrap_or_else(|| default_owner.to_string());
    let mut dacl = d.dacl.as_ref().map(|a| split_generic(a, &owner));
    if let (Some(v), Some(pd)) = (dacl.as_mut(), parent.and_then(|p| p.dacl.as_ref())) {
        if d.dfl & 4 == 0 {
            v.extend(expand(&pd.aces, true));
        }
    }
    let protected: u16 = if d.dfl & 4 != 0 { 0x1000 } else { 0 };
    let ctl: u16 = 0x8000 | protected | 0x0004 | 0x0400 | 0x0800 | 0x0010;
    let sacl: Option<Vec<Ace>> = d
        .sacl
        .as_ref()
        .filter(|v| !v.is_empty())
        .map(|v| v.iter().map(|a| Ace::new(a.t, a.f, kmap(a.m), &a.s)).collect());
    let order = if sacl.is_some() { "sdog" } else { "dog" };
    Ok(Sd {
        rev: 1,
        ctl,
        owner: Some(owner),
        group: Some(d.group.unwrap_or_else(|| default_owner.to_string())),
        dacl: dacl.map(|aces| Acl { rev: 2, aces }),
        sacl: sacl.map(|aces| Acl { rev: 2, aces }),
        order: order.to_string(),
    })
}

// ---------------------------------------------------------------------------------------------- manifests (mreg)

/// One `<registryKey>` of a manifest; `sddl` is the resolved (non-empty) SDDL of its `<securityDescriptor>`.
struct ManEntry {
    sddl: Option<String>,
    /// from a driver package manifest (`*_dual_*`)
    driver: bool,
}

/// Manifest keyName -> (hive, path below ROOT). Strips trailing backslashes (REGSD.md F6.1).
fn map_key(kn: &str) -> Option<(&'static str, Vec<String>)> {
    let mut it = kn.trim_end_matches('\\').split('\\');
    let root = it.next()?.to_uppercase();
    let rest: Vec<String> = it.map(str::to_string).collect();
    match root.as_str() {
        "HKEY_CLASSES_ROOT" => {
            let mut p = vec!["Classes".to_string()];
            p.extend(rest);
            Some(("SOFTWARE", p))
        }
        "HKEY_LOCAL_MACHINE" => {
            let h = rest.first()?.to_uppercase();
            match h.as_str() {
                "SOFTWARE" => Some(("SOFTWARE", rest[1..].to_vec())),
                "SYSTEM" => {
                    let mut r2 = rest[1..].to_vec();
                    if r2.first().is_some_and(|x| x.eq_ignore_ascii_case("CurrentControlSet")) {
                        r2[0] = "ControlSet001".to_string();
                    }
                    Some(("SYSTEM", r2))
                }
                "COMPONENTS" => Some(("COMPONENTS", rest[1..].to_vec())),
                _ => None,
            }
        }
        _ => None,
    }
}

fn is_elem(n: &roxmltree::Node, name: &str) -> bool {
    n.is_element() && n.tag_name().name() == name
}

/// lower-cased `root\...` path -> entries (manifests sorted by name), for one hive. WOW64 manifests
/// (`wow64_*`, `x86_*`) are redirected to `WOW6432Node` in SOFTWARE.
fn manifest_index(hive: &str, manifests: &[(String, String)]) -> HashMap<String, Vec<ManEntry>> {
    let mut sorted: Vec<&(String, String)> = manifests.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut idx: HashMap<String, Vec<ManEntry>> = HashMap::new();
    for (file, xml) in sorted {
        let doc = match roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')) {
            Ok(d) => d,
            Err(e) => {
                log::warn!("regsd: manifest {file} is not parseable: {e}");
                continue;
            }
        };
        let mut defs: HashMap<&str, &str> = HashMap::new();
        for n in doc.descendants().filter(|n| is_elem(n, "securityDescriptorDefinition")) {
            if let Some(name) = n.attribute("name") {
                defs.insert(name, n.attribute("sddl").unwrap_or(""));
            }
        }
        let fl = file.to_ascii_lowercase();
        let wow = fl.starts_with("wow64_") || fl.starts_with("x86_");
        for rk in doc.descendants().filter(|n| is_elem(n, "registryKey")) {
            let Some((h, mut p)) = map_key(rk.attribute("keyName").unwrap_or("")) else { continue };
            if h != hive {
                continue;
            }
            if wow && h == "SOFTWARE" && !p.is_empty() {
                if p[0].eq_ignore_ascii_case("classes") {
                    p.insert(1, "WOW6432Node".to_string());
                } else if !p[0].eq_ignore_ascii_case("wow6432node") {
                    p.insert(0, "WOW6432Node".to_string());
                }
            }
            let key = if p.is_empty() { "root".to_string() } else { format!("root\\{}", p.join("\\")).to_lowercase() };
            let sddl = rk
                .descendants()
                .find(|n| is_elem(n, "securityDescriptor"))
                .and_then(|n| n.attribute("name"))
                .and_then(|name| defs.get(name))
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            idx.entry(key).or_default().push(ManEntry { sddl, driver: fl.contains("_dual_") });
        }
    }
    idx
}

// ---------------------------------------------------------------------------------------------- model

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Software,
    System,
    Components,
}

fn to_sy(sd: Sd) -> Sd {
    Sd { owner: Some(SY.to_string()), group: Some(SY.to_string()), ..sd }
}

/// Lower-cased key with GUIDs replaced by `{g}` (analog statistics).
fn shape(k: &str) -> String {
    let b = k.as_bytes();
    let mut out = String::with_capacity(k.len());
    let mut i = 0;
    while i < b.len() {
        let guid = b[i] == b'{'
            && i + 38 <= b.len()
            && b[i + 37] == b'}'
            && b[i + 1..i + 37].iter().all(|c| c.is_ascii_hexdigit() || *c == b'-');
        if guid {
            out.push_str("{g}");
            i += 38;
        } else {
            let Some(ch) = k[i..].chars().next() else { break };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// `root\classes\[wow6432node\]interface\{GUID}[\child]` -> Some(child).
fn iface_match(l: &str) -> Option<Option<&str>> {
    let r = l.strip_prefix("root\\classes\\")?;
    let r = r.strip_prefix("wow6432node\\").unwrap_or(r);
    let r = r.strip_prefix("interface\\")?;
    let b = r.as_bytes();
    if b.len() < 38 || b[0] != b'{' || b[37] != b'}' || !b[1..37].iter().all(|c| c.is_ascii_hexdigit() || *c == b'-') {
        return None;
    }
    let rest = &r[38..];
    if rest.is_empty() {
        return Some(None);
    }
    let seg = rest.strip_prefix('\\')?;
    if seg.is_empty() || seg.contains('\\') {
        return None;
    }
    Some(Some(seg))
}

/// ACEs the child inherits from parent SD `p` (None when the parent passes nothing on).
fn inherit(p: Option<&Sd>, flag10: bool) -> Option<Sd> {
    let p = p?;
    let pd = p.dacl.as_ref()?;
    let mut aces = expand(&pd.aces, true);
    if aces.is_empty() {
        return None;
    }
    let (mut a, mut b) = (aces.clone(), pd.aces.clone());
    a.sort();
    b.sort();
    if a == b {
        // the parent already holds exactly the inherited form: its ACE order is kept (PolicyManager\default\*)
        aces = pd.aces.clone();
    }
    let sacl = p.sacl.as_ref().map(|s| expand(&s.aces, true)).unwrap_or_default();
    let order = if sacl.is_empty() { "dog" } else { "sdog" };
    Some(Sd {
        rev: 1,
        ctl: 0x8c04 | if flag10 { 0x10 } else { 0 },
        owner: Some(SY.to_string()),
        group: Some(SY.to_string()),
        dacl: Some(Acl { rev: 2, aces }),
        sacl: if sacl.is_empty() { None } else { Some(Acl { rev: 2, aces: sacl }) },
        order: order.to_string(),
    })
}

/// Descriptor DISM gives a key it creates under a key with descriptor `parent`: the inherited ACEs,
/// owner and group SYSTEM (None when the parent passes nothing on).
pub fn inherited_key_sd(parent: &[u8]) -> Result<Option<Vec<u8>>> {
    match inherit(Some(&decode(parent)?), false) {
        Some(sd) => Ok(Some(encode(&sd, &sd.order)?)),
        None => Ok(None),
    }
}

type Counter = HashMap<u32, usize>;

struct Model {
    kind: Kind,
    /// base keys (lower-case `root\...`) -> interned SD id
    base: HashMap<String, Option<u32>>,
    base_sds: Vec<Vec<u8>>,
    /// keys of the serviced hive (lower-case)
    out_keys: HashSet<String>,
    index: HashMap<String, Vec<ManEntry>>,
    /// every proper prefix of every manifest key path (implicit ancestors)
    anc: HashSet<String>,
    /// SDs assigned so far (children see the new SD of their parent)
    pred: HashMap<String, Sd>,
    const_ab7b: Sd,
    dd_eb627d: Sd,
    dd_861f2a: Sd,
    dd_300b29: Sd,
    stats: OnceCell<(HashMap<String, Counter>, HashMap<String, Counter>)>,
    oldpk: OnceCell<HashMap<String, BTreeSet<String>>>,
}

impl Model {
    fn base_sd(&self, k: &str) -> Option<Sd> {
        let id = (*self.base.get(k)?)?;
        decode(&self.base_sds[id as usize]).ok()
    }

    /// SD of parent key `p` as the model knows it.
    fn psd(&self, p: &str) -> Option<Sd> {
        match self.pred.get(p) {
            Some(s) => Some(s.clone()),
            None => self.base_sd(p),
        }
    }

    /// Shape statistics over base keys that also exist in the serviced hive.
    fn shape_stats(&self) -> &(HashMap<String, Counter>, HashMap<String, Counter>) {
        self.stats.get_or_init(|| {
            let mut shapes: HashMap<String, Counter> = HashMap::new();
            let mut wild: HashMap<String, Counter> = HashMap::new();
            for (k, id) in &self.base {
                let Some(id) = *id else { continue };
                if !self.out_keys.contains(k) {
                    continue;
                }
                *shapes.entry(shape(k)).or_default().entry(id).or_insert(0) += 1;
                if let Some((par, _)) = k.rsplit_once('\\') {
                    *wild.entry(format!("{}\\*", shape(par))).or_default().entry(id).or_insert(0) += 1;
                }
            }
            (shapes, wild)
        })
    }

    fn analog(&self, k: &str) -> Option<Sd> {
        let (shapes, wild) = self.shape_stats();
        let par = k.rsplit_once('\\').map_or(k, |x| x.0);
        let wkey = format!("{}\\*", shape(par));
        for (st, n) in [(shapes.get(&shape(k)), 3usize), (wild.get(&wkey), 5usize)] {
            let Some(st) = st else { continue };
            let tot: usize = st.values().sum();
            let Some((id, c)) = st.iter().max_by_key(|x| *x.1).map(|x| (*x.0, *x.1)) else { continue };
            if tot >= n && c as f64 / tot as f64 >= 0.95 {
                return decode(&self.base_sds[id as usize]).ok();
            }
        }
        None
    }

    fn predict(&self, l: &str, new: bool) -> (&'static str, Option<Sd>) {
        let p = l.rsplit_once('\\').map(|x| x.0);
        if self.kind == Kind::Components {
            if l == "root\\installers" || l.starts_with("root\\installers\\") {
                return ("C:Installers-child", p.and_then(|p| self.psd(p)));
            }
            return ("C:const-ab7b", Some(self.const_ab7b.clone()));
        }
        if self.kind == Kind::System && is_driverdatabase(l) {
            return self.predict_dd(l, new);
        }
        let man = self.index.get(l);
        // (an existing key: never a driver package manifest's SDDL, as in the target selection)
        let sddl = man.and_then(|v| v.iter().filter(|e| new || !e.driver).find_map(|e| e.sddl.as_deref()));
        if let Some(sddl) = sddl {
            // several manifests may disagree: the first SDDL (sorted by manifest name) wins
            let parent = p.and_then(|p| self.psd(p));
            return match build(sddl, parent.as_ref(), SY) {
                Ok(sd) => (if new { "M:manifest-SDDL" } else { "M:manifest-SDDL(chg)" }, Some(sd)),
                Err(e) => {
                    log::debug!("regsd: SDDL of {l} not buildable: {e}");
                    ("M:manifest-SDDL-ERR", None)
                }
            };
        }
        if !new {
            // TODO: touched existing key without manifest SD: DISM re-owns it to SY (toSY(base SD)); the selection
            // of these keys has no reference-free criterion yet
            return ("E:chg-owner-SY", None);
        }
        let software = self.kind == Kind::Software;
        if software && l.starts_with(CBS_MUM) {
            // created by CBS at run time: plain inheritance from the WRP parent
            let ps = p.and_then(|p| self.psd(p));
            return ("N:CBS-MumXContainers-inherit", inherit(ps.as_ref(), false));
        }
        let cbs: &[&str] = if software { CBS_PREFIXES_SOFTWARE } else { CBS_PREFIXES_SYSTEM };
        for pre in cbs {
            if l.strip_prefix(*pre).is_some_and(|r| r.starts_with('\\')) {
                return ("N:CBS-const-ab7b", Some(self.const_ab7b.clone()));
            }
        }
        if software && man.is_none() {
            if let Some(child) = iface_match(l) {
                match child {
                    None => {
                        return ("N:noman-Interface-WRP", build(WRP_SDDL, None, SY).ok());
                    }
                    Some(c) if c == "proxystubclsid32" => {
                        return ("N:noman-Interface-PSC-shareParent", p.and_then(|p| self.psd(p)));
                    }
                    Some(_) => {}
                }
            }
        }
        if software && l.contains("\\setup\\pnpresources\\") && man.is_none() {
            // PnP-written copies of event-channel keys: owner SY; new keys below a new key share it
            if let Some(s) = p.and_then(|p| self.pred.get(p)) {
                return ("N:PnpResources-shareParent", Some(s.clone()));
            }
            let a = self.analog(l).or_else(|| p.and_then(|p| self.base_sd(p)));
            if let Some(a) = a {
                return ("N:PnpResources-analog-toSY", Some(to_sy(a)));
            }
        }
        if man.is_none() {
            if let Some(a) = self.analog(l) {
                return ("N:analog(shape/sibling)", Some(a));
            }
        }
        let ps = p.and_then(|p| self.psd(p));
        if man.is_some() {
            return match inherit(ps.as_ref(), true) {
                Some(s) => ("N:man-noSD-inherit", Some(s)),
                None => ("N:man-noSD-shareParent", ps),
            };
        }
        // key without any manifest entry
        if software && !self.anc.contains(l) {
            let wrp = ps.as_ref().is_some_and(|pp| pp.owner.as_deref() == Some(TI) && pp.ctl & 0x1000 != 0);
            if wrp {
                // WRP-protected parent (e.g. ActivatableClassId\X)
                return ("N:noman-WRPparent-share", ps);
            }
        }
        let noflag10 = software && NOFLAG10_SOFTWARE.iter().any(|x| l.starts_with(*x));
        match inherit(ps.as_ref(), !noflag10) {
            Some(s) => ("N:noman-inherit", Some(s)),
            None => ("N:noman-shareParent", ps),
        }
    }

    fn predict_dd(&self, l: &str, new: bool) -> (&'static str, Option<Sd>) {
        if !new {
            // TODO: D:chg-toSY(base) - existing keys of replaced driver packages (toSY(base SD)); no criterion yet
            return ("D:chg-toSY(base)", None);
        }
        let parts: Vec<&str> = l.split('\\').collect();
        if parts.len() >= 4 && parts[2] == "driverpackages" {
            if let Some(a) = self.dd_analog(&parts) {
                return ("D:new-pkg-analog-toSY", Some(to_sy(a)));
            }
            let rel = &parts[4..];
            if rel.last() == Some(&"properties") && rel.len() >= 3 {
                return ("D:new-pkg-Properties", Some(self.dd_300b29.clone()));
            }
            if rel.len() >= 2 && rel[..rel.len() - 1].contains(&"properties") {
                return ("D:new-pkg-Properties\\{guid}[\\*]", Some(self.dd_861f2a.clone()));
            }
            return ("D:new-pkg-default", Some(self.dd_eb627d.clone()));
        }
        ("D:new-other", Some(self.dd_eb627d.clone()))
    }

    /// SD of the same relative key in the replaced (old) package with the same `<inf>_amd64_` prefix.
    fn dd_analog(&self, parts: &[&str]) -> Option<Sd> {
        let oldpk = self.oldpk.get_or_init(|| {
            let pre = "root\\driverdatabase\\driverpackages\\";
            let mut m: HashMap<String, BTreeSet<String>> = HashMap::new();
            for x in self.base.keys() {
                if x.starts_with(pre) && x.matches('\\').count() == 3 && !self.out_keys.contains(x) {
                    let name = &x[pre.len()..];
                    m.entry(pkg_prefix(name).to_string()).or_default().insert(name.to_string());
                }
            }
            m
        });
        let olds = oldpk.get(pkg_prefix(parts[3]))?;
        if olds.len() != 1 {
            return None;
        }
        let old = olds.iter().next()?;
        let mut ok: Vec<&str> = parts[..3].to_vec();
        ok.push(old);
        ok.extend_from_slice(&parts[4..]);
        self.base_sd(&ok.join("\\"))
    }
}

/// `<inf>_amd64_<hash>` -> `<inf>_amd64`
fn pkg_prefix(name: &str) -> &str {
    name.rsplit_once('_').map_or(name, |x| x.0)
}

// ---------------------------------------------------------------------------------------------- driver

#[derive(Default)]
struct Interner {
    ids: HashMap<Vec<u8>, u32>,
    list: Vec<Vec<u8>>,
}

impl Interner {
    fn intern(&mut self, b: Vec<u8>) -> u32 {
        if let Some(&i) = self.ids.get(&b) {
            return i;
        }
        let i = self.list.len() as u32;
        self.list.push(b.clone());
        self.ids.insert(b, i);
        i
    }
}

/// Depth-first walk over all keys: `f(path "ROOT\...", node, SD bytes)`.
fn walk(h: &Hive, mut f: impl FnMut(String, NodeH, Option<Vec<u8>>)) -> Result<()> {
    let mut stack = vec![(h.root(), "ROOT".to_string())];
    while let Some((n, path)) = stack.pop() {
        let sd = h.key_security(n)?;
        for (name, c) in h.children(n) {
            stack.push((c, format!("{path}\\{name}")));
        }
        f(path, n, sd);
    }
    Ok(())
}

struct OutKey {
    path: String,
    lower: String,
    node: NodeH,
    sd: Option<u32>,
}

fn hex_sd(h: &str) -> Sd {
    // the constants are compile-time literals
    decode(&hex::decode(h).expect("constant SD hex")).expect("constant SD")
}

/// Gives the keys of `out` (the serviced hive) the security descriptors DISM assigns: every key new vs `base`
/// (processed parents first: sorted by depth then path, like `regsd_model.run`) and the existing keys whose manifest
/// SDDL builds a DACL different from the base DACL (class `M:manifest-SDDL(chg)`; the DACL ACE lists are compared,
/// not owner/control). `hive` is "SOFTWARE", "SYSTEM" or "COMPONENTS". `manifests`: (manifest file name, plain XML)
/// of the update's planned components. The caller commits `out`.
///
/// `previous`: (manifest file name of the update, plain XML of the previous version's manifest of the same
/// family in the image). An existing key gets its manifest SDDL only when the previous version declared
/// the key with a different SDDL (KB5132057: 5/5 changed keys, 0 of 135 unchanged ones).
pub fn apply_key_security(
    hive: &str,
    base: &Hive,
    out: &mut Hive,
    manifests: &[(String, String)],
    previous: &[(String, String)],
) -> Result<Stats> {
    Ok(run(hive, base, out, manifests, previous)?.0)
}

/// Like [`apply_key_security`]; additionally returns every key the model assigned an SD to (`ROOT\...`, class).
fn run(
    hive: &str,
    base: &Hive,
    out: &mut Hive,
    manifests: &[(String, String)],
    previous: &[(String, String)],
) -> Result<(Stats, Vec<(String, &'static str)>)> {
    let (kind, hive_name) = match hive.to_ascii_uppercase().as_str() {
        "SOFTWARE" => (Kind::Software, "SOFTWARE"),
        "SYSTEM" => (Kind::System, "SYSTEM"),
        "COMPONENTS" => (Kind::Components, "COMPONENTS"),
        _ => bail!("regsd: unknown hive {hive:?} (expected SOFTWARE, SYSTEM or COMPONENTS)"),
    };

    let mut base_int = Interner::default();
    let mut base_map: HashMap<String, Option<u32>> = HashMap::new();
    walk(base, |path, _node, sd| {
        let id = sd.map(|b| base_int.intern(b));
        base_map.insert(path.to_lowercase(), id);
    })?;

    let mut out_int = Interner::default();
    let mut entries: Vec<OutKey> = Vec::new();
    walk(out, |path, node, sd| {
        let sd = sd.map(|b| out_int.intern(b));
        entries.push(OutKey { lower: path.to_lowercase(), path, node, sd });
    })?;

    let index = if kind == Kind::Components { HashMap::new() } else { manifest_index(hive_name, manifests) };
    let prev_index = if kind == Kind::Components { HashMap::new() } else { manifest_index(hive_name, previous) };
    let mut anc = HashSet::new();
    for k in index.keys() {
        let mut kk = k.as_str();
        while let Some((par, _)) = kk.rsplit_once('\\') {
            anc.insert(par.to_string());
            kk = par;
        }
    }

    let mut model = Model {
        kind,
        base: base_map,
        base_sds: base_int.list,
        out_keys: entries.iter().map(|e| e.lower.clone()).collect(),
        index,
        anc,
        pred: HashMap::new(),
        const_ab7b: hex_sd(SD_AB7B_HEX),
        dd_eb627d: hex_sd(SD_EB627D_HEX),
        dd_861f2a: hex_sd(SD_861F2A_HEX),
        dd_300b29: hex_sd(SD_300B29_HEX),
        stats: OnceCell::new(),
        oldpk: OnceCell::new(),
    };

    // targets: new keys + existing keys that have a manifest SDDL (not in COMPONENTS / DriverDatabase)
    let mut targets: Vec<usize> = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        if !model.base.contains_key(&e.lower) {
            targets.push(i);
            continue;
        }
        let special = kind == Kind::Components || (kind == Kind::System && is_driverdatabase(&e.lower));
        // (an existing key: only when the previous version declared it with another SDDL)
        // (driver package manifests do not count: DISM leaves Services\BTHPORT\Parameters alone although
        // dual_bth.inf's manifest declares another SDDL for it)
        let new_sddl = model.index.get(&e.lower).and_then(|v| v.iter().filter(|x| !x.driver).find_map(|x| x.sddl.as_deref()));
        let old_sddl = prev_index.get(&e.lower).and_then(|v| v.iter().find_map(|x| x.sddl.as_deref()));
        if !special && new_sddl.is_some() && old_sddl.is_some() && new_sddl != old_sddl {
            targets.push(i);
        }
    }
    targets.sort_by(|&a, &b| {
        let (x, y) = (&entries[a], &entries[b]);
        (x.path.matches('\\').count(), &x.path).cmp(&(y.path.matches('\\').count(), &y.path))
    });

    let mut stats = Stats::default();
    let mut assigned: Vec<(String, &'static str)> = Vec::new();
    for ix in targets {
        let e = &entries[ix];
        let new = !model.base.contains_key(&e.lower);
        let (class, sd) = model.predict(&e.lower, new);
        let Some(sd) = sd else { continue };
        if !new {
            // existing key: only a different DACL ACE list counts
            let old = model.base_sd(&e.lower);
            let old_aces = old.as_ref().and_then(|s| s.dacl.as_ref()).map(|a| &a.aces);
            if old_aces == sd.dacl.as_ref().map(|a| &a.aces) {
                continue;
            }
        }
        let bytes = match encode(&sd, &sd.order) {
            Ok(b) => b,
            Err(err) => {
                log::warn!("regsd: cannot encode SD of {}: {err}", e.path);
                continue;
            }
        };
        model.pred.insert(e.lower.clone(), sd);
        assigned.push((e.path.clone(), class));
        let current = e.sd.map(|i| out_int.list[i as usize].as_slice());
        if current != Some(bytes.as_slice()) {
            out.set_key_security(e.node, &bytes)?;
            stats.set += 1;
            *stats.by_class.entry(class).or_insert(0) += 1;
        }
    }
    log::info!("regsd {hive_name}: {} key security descriptors set ({} assigned)", stats.set, assigned.len());
    Ok((stats, assigned))
}

// ---------------------------------------------------------------------------------------------- tests

/// `root\driverdatabase` or a key below it (lower case).
fn is_driverdatabase(l: &str) -> bool {
    l == "root\\driverdatabase" || l.starts_with("root\\driverdatabase\\")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    // sample SDs of ksd-ref-SOFTWARE.tsv
    const SAMPLES: [&str; 5] = [
        "01001494c4000000d400000000000000140000000200b00006000000000218001900020001020000000000052000000021020000000218003f000f0001020000000000052000000020020000000214003f000f00010100000000000512000000000214003f000f000101000000000003000000000002180019000200010200000000000f02000000010000000002380019000200010a00000000000f0300000000040000b031803f6cbc634c3ce050d1970ca1620f01cb197e7aa6c0fae697f119a30cce01020000000000052000000020020000010100000000000512000000",
        "0100148cc4000000d000000000000000140000000200b00006000000001218001900020001020000000000052000000021020000001218003f000f0001020000000000052000000020020000001214003f000f00010100000000000512000000001a14003f000f000101000000000003000000000012180019000200010200000000000f02000000010000000012380019000200010a00000000000f0300000000040000b031803f6cbc634c3ce050d1970ca1620f01cb197e7aa6c0fae697f119a30cce010100000000000512000000010100000000000512000000",
        "0100148c94010000a00100000000000014000000020080010c000000001028003f000f00010600000000000550000000b589fb381984c2cb5c6c236d5700776ec0026487001a280000000010010600000000000550000000b589fb381984c2cb5c6c236d5700776ec00264870010140019000200010100000000000512000000001a140000000080010100000000000512000000001018001900020001020000000000052000000020020000001a18000000008001020000000000052000000020020000001018001900020001020000000000052000000021020000001a180000000080010200000000000520000000210200000010180019000200010200000000000f0200000001000000001a180000000080010200000000000f02000000010000000010380019000200010a00000000000f0300000000040000b031803f6cbc634c3ce050d1970ca1620f01cb197e7aa6c0fae697f119a30cce001a380000000080010a00000000000f0300000000040000b031803f6cbc634c3ce050d1970ca1620f01cb197e7aa6c0fae697f119a30cce010100000000000512000000010100000000000512000000",
        "0100149c94010000b40100000000000014000000020080010c000000000028003f000f00010600000000000550000000b589fb381984c2cb5c6c236d5700776ec0026487000a280000000010010600000000000550000000b589fb381984c2cb5c6c236d5700776ec00264870000140019000200010100000000000512000000000a140000000080010100000000000512000000000018001900020001020000000000052000000020020000000a18000000008001020000000000052000000020020000000018001900020001020000000000052000000021020000000a180000000080010200000000000520000000210200000000180019000200010200000000000f0200000001000000000a180000000080010200000000000f02000000010000000000380019000200010a00000000000f0300000000040000b031803f6cbc634c3ce050d1970ca1620f01cb197e7aa6c0fae697f119a30cce000a380000000080010a00000000000f0300000000040000b031803f6cbc634c3ce050d1970ca1620f01cb197e7aa6c0fae697f119a30cce010600000000000550000000b589fb381984c2cb5c6c236d5700776ec0026487010600000000000550000000b589fb381984c2cb5c6c236d5700776ec0026487",
        SD_AB7B_HEX,
    ];
    /// ROOT\Classes\Interface\{0279D42C-2D2C-547A-8087-83EE276A0FC6} of ksd-ref-SOFTWARE.tsv
    const IFACE_REF_HEX: &str = "0100149c94010000b40100000000000014000000020080010c000000000028003f000f00010600000000000550000000b589fb381984c2cb5c6c236d5700776ec0026487000a280000000010010600000000000550000000b589fb381984c2cb5c6c236d5700776ec00264870000140019000200010100000000000512000000000a140000000080010100000000000512000000000018001900020001020000000000052000000020020000000a18000000008001020000000000052000000020020000000018001900020001020000000000052000000021020000000a180000000080010200000000000520000000210200000000180019000200010200000000000f0200000001000000000a180000000080010200000000000f02000000010000000000380019000200010a00000000000f0300000000040000b031803f6cbc634c3ce050d1970ca1620f01cb197e7aa6c0fae697f119a30cce000a380000000080010a00000000000f0300000000040000b031803f6cbc634c3ce050d1970ca1620f01cb197e7aa6c0fae697f119a30cce010600000000000550000000b589fb381984c2cb5c6c236d5700776ec0026487010600000000000550000000b589fb381984c2cb5c6c236d5700776ec0026487";

    #[test]
    fn codec_round_trip() {
        for h in SAMPLES.into_iter().chain([SD_EB627D_HEX, SD_861F2A_HEX, SD_300B29_HEX]) {
            let raw = hex::decode(h).unwrap();
            let sd = decode(&raw).unwrap();
            assert_eq!(hex::encode(encode(&sd, &sd.order).unwrap()), h);
        }
    }

    #[test]
    fn wrp_sddl_matches_ref_interface_key() {
        let sd = build(WRP_SDDL, None, SY).unwrap();
        assert_eq!(sd.order, "dog");
        assert_eq!(hex::encode(encode(&sd, &sd.order).unwrap()), IFACE_REF_HEX);
    }

    #[test]
    fn shape_and_iface() {
        assert_eq!(shape("root\\a\\{0279d42c-2d2c-547a-8087-83ee276a0fc6}\\b"), "root\\a\\{g}\\b");
        assert_eq!(
            iface_match("root\\classes\\wow6432node\\interface\\{0279d42c-2d2c-547a-8087-83ee276a0fc6}\\proxystubclsid32"),
            Some(Some("proxystubclsid32"))
        );
        assert_eq!(map_key("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\x\\").unwrap().1[0], "ControlSet001");
    }

    fn env(k: &str) -> anyhow::Result<String> {
        std::env::var(k).map_err(|_| anyhow!("environment variable {k} is not set"))
    }

    /// L11_BASE, L11_OUT, L11_REF: hive files; L11_MAN: directory of manifests; L11_HIVE: SOFTWARE|SYSTEM|COMPONENTS.
    #[test]
    #[ignore]
    fn regsd_score() -> anyhow::Result<()> {
        let (base_p, out_p, ref_p, man_p, hive) =
            (env("L11_BASE")?, env("L11_OUT")?, env("L11_REF")?, env("L11_MAN")?, env("L11_HIVE")?);
        let mut manifests = Vec::new();
        for e in std::fs::read_dir(&man_p)? {
            let e = e?;
            if e.file_type()?.is_file() {
                let bytes = std::fs::read(e.path())?;
                manifests.push((e.file_name().to_string_lossy().into_owned(), String::from_utf8_lossy(&bytes).into_owned()));
            }
        }
        let tmp: PathBuf = std::env::temp_dir().join(format!("regsd_score_{}.hive", std::process::id()));
        std::fs::copy(&out_p, &tmp)?;
        let base = Hive::open(Path::new(&base_p), false)?;
        let mut out = Hive::open(&tmp, true)?;
        let refh = Hive::open(Path::new(&ref_p), false)?;
        // L11_PREVMAP (optional): TSV new manifest name -> previous manifest file in L11_PREVDIR
        let mut previous = Vec::new();
        if let (Ok(map), Ok(dir)) = (std::env::var("L11_PREVMAP"), std::env::var("L11_PREVDIR")) {
            for line in std::fs::read_to_string(map)?.lines() {
                if let Some((new, old)) = line.split_once('\t') {
                    let bytes = std::fs::read(Path::new(&dir).join(old))?;
                    previous.push((new.to_string(), String::from_utf8_lossy(&bytes).into_owned()));
                }
            }
        }
        let (stats, assigned) = run(&hive, &base, &mut out, &manifests, &previous)?;
        println!("set {} keys: {:?}", stats.set, stats.by_class);

        let mut table: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
        for (path, class) in &assigned {
            let rel = path.strip_prefix("ROOT").unwrap_or(path).trim_start_matches('\\');
            let got = match out.key(rel)? {
                Some(n) => out.key_security(n)?,
                None => None,
            };
            let want = match refh.key(rel)? {
                Some(n) => refh.key_security(n)?,
                None => None,
            };
            if want.is_none() {
                // (keys with random names: TaskCache GUIDs, PackagesToAdd, sessions)
                *table.entry("(not in the reference)").or_insert((0, 0)) = {
                    let t = table.get("(not in the reference)").copied().unwrap_or((0, 0));
                    (t.0 + 1, t.1)
                };
                continue;
            }
            let slot = table.entry(*class).or_insert((0, 0));
            slot.0 += 1;
            if got.is_some() && got == want {
                slot.1 += 1;
            }
        }
        println!("{:<11} {:<40} {:>7} {:>7} {:>7}", "hive", "class", "n", "exact", "pct");
        let (mut tn, mut te) = (0usize, 0usize);
        for (class, (n, ok)) in &table {
            println!("{:<11} {:<40} {:>7} {:>7} {:>6.1}%", hive, class, n, ok, 100.0 * *ok as f64 / (*n).max(1) as f64);
            tn += n;
            te += ok;
        }
        println!("TOTAL {hive:<11} {tn:>7} {te:>7} {:>6.2}%", 100.0 * te as f64 / tn.max(1) as f64);
        drop(out);
        let _ = std::fs::remove_file(&tmp);
        Ok(())
    }
}
