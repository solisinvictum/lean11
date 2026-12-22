//! Security descriptors of files and directories the way NTFS stores them (self-relative, layout
//! header, owner, group, DACL, SACL), for entries an edit creates:
//! - [`from_sddl`]: an explicit SDDL (component manifests: `<securityDescriptorDefinition sddl=..>`),
//!   as `CreateFile`/`CreateDirectory` with that descriptor by SYSTEM: generic rights of effective
//!   ACEs mapped to file rights, inheritance flags dropped on files (inherit-only ACEs too);
//! - [`inherit`]: no explicit descriptor, the object inherits from its parent folder
//!   (`CreatePrivateObjectSecurity` with auto-inheritance): object-inheritable ACEs for files,
//!   container-inheritable ones for folders, CREATOR OWNER/GROUP replaced, duplicates merged.

use anyhow::{Context, Result, anyhow, bail};

/// File generic mapping: read, write, execute, all.
const FMAP: [u32; 4] = [0x0012_0089, 0x0012_0116, 0x0012_00a0, 0x001f_01ff];
const OI: u8 = 0x1;
const CI: u8 = 0x2;
const NP: u8 = 0x4;
const IO: u8 = 0x8;
const ID: u8 = 0x10;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Ace {
    kind: u8,
    flags: u8,
    mask: u32,
    sid: Vec<u8>,
    /// application data of callback ACEs (conditional expression)
    extra: Vec<u8>,
}

fn gmap(mask: u32) -> u32 {
    let mut m = mask & !0xF000_0000;
    for (bit, i) in [(0x8000_0000u32, 0), (0x4000_0000, 1), (0x2000_0000, 2), (0x1000_0000, 3)] {
        if mask & bit != 0 {
            m |= FMAP[i];
        }
    }
    m
}

// ------------------------------------------------------------------ SIDs

fn alias(s: &str) -> Option<&'static str> {
    Some(match s {
        "SY" => "S-1-5-18",
        "BA" => "S-1-5-32-544",
        "BU" => "S-1-5-32-545",
        "BG" => "S-1-5-32-546",
        "PU" => "S-1-5-32-547",
        "WD" => "S-1-1-0",
        "CO" => "S-1-3-0",
        "CG" => "S-1-3-1",
        "OW" => "S-1-3-4",
        "AU" => "S-1-5-11",
        "IU" => "S-1-5-4",
        "SU" => "S-1-5-6",
        "NU" => "S-1-5-2",
        "AN" => "S-1-5-7",
        "LS" => "S-1-5-19",
        "NS" => "S-1-5-20",
        "RC" => "S-1-5-12",
        "PS" => "S-1-5-10",
        "AC" => "S-1-15-2-1",
        "LW" => "S-1-16-4096",
        "ME" => "S-1-16-8192",
        "HI" => "S-1-16-12288",
        "SI" => "S-1-16-16384",
        "RD" => "S-1-5-32-555",
        "RU" => "S-1-5-32-554",
        "NO" => "S-1-5-32-556",
        "LU" => "S-1-5-32-559",
        "MU" => "S-1-5-32-558",
        "IS" => "S-1-5-32-568",
        "ER" => "S-1-5-32-573",
        _ => return None,
    })
}

/// Binary SID from `S-1-...` or an SDDL alias.
pub fn sid_bytes(s: &str) -> Result<Vec<u8>> {
    let s = alias(s).unwrap_or(s);
    let p: Vec<&str> = s.split('-').collect();
    if p.len() < 3 || !p[0].eq_ignore_ascii_case("S") {
        bail!("no SID: {s}");
    }
    let rev: u8 = p[1].parse()?;
    let auth: u64 = p[2].parse()?;
    let subs: Vec<u32> = p[3..].iter().map(|x| x.parse::<u32>()).collect::<std::result::Result<_, _>>()?;
    if auth >= 1 << 48 || subs.len() > 15 {
        bail!("SID out of range: {s}");
    }
    let mut b = vec![rev, subs.len() as u8];
    b.extend_from_slice(&auth.to_be_bytes()[2..]);
    for x in subs {
        b.extend_from_slice(&x.to_le_bytes());
    }
    Ok(b)
}

fn sid_len(b: &[u8], o: usize) -> Result<usize> {
    let n = *b.get(o + 1).ok_or_else(|| anyhow!("truncated SID"))? as usize;
    let l = 8 + 4 * n;
    if o + l > b.len() {
        bail!("truncated SID");
    }
    Ok(l)
}

// ------------------------------------------------------------------ binary

fn rd16(b: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(b.get(o..o + 2).ok_or_else(|| anyhow!("truncated descriptor"))?.try_into()?))
}

fn rd32(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(b.get(o..o + 4).ok_or_else(|| anyhow!("truncated descriptor"))?.try_into()?))
}

/// `sd` (self-relative) with another owner and group (SID strings or SDDL aliases such as "SY"); the
/// control word and the ACL bytes stay as they are, in the NTFS layout (owner, group, DACL, SACL).
pub fn with_owner_group(sd: &[u8], owner: &str, group: &str) -> Result<Vec<u8>> {
    if sd.len() < 20 || sd[0] != 1 {
        bail!("no self-relative security descriptor");
    }
    let control = rd16(sd, 2)?;
    let raw_acl = |off: usize, present: bool| -> Result<Option<Vec<u8>>> {
        if !present || off == 0 {
            return Ok(None);
        }
        let n = rd16(sd, off + 2)? as usize;
        Ok(Some(sd.get(off..off + n).ok_or_else(|| anyhow!("truncated ACL"))?.to_vec()))
    };
    let dacl = raw_acl(rd32(sd, 16)? as usize, control & 0x4 != 0)?;
    let sacl = raw_acl(rd32(sd, 12)? as usize, control & 0x10 != 0)?;
    let (o, g) = (sid_bytes(owner)?, sid_bytes(group)?);
    let mut out = sd[..4].to_vec();
    let oo = 20u32;
    let og = oo + o.len() as u32;
    let od = og + g.len() as u32;
    let os = od + dacl.as_ref().map_or(0, |d| d.len() as u32);
    out.extend_from_slice(&oo.to_le_bytes());
    out.extend_from_slice(&og.to_le_bytes());
    out.extend_from_slice(&(if sacl.is_some() { os } else { 0 }).to_le_bytes());
    out.extend_from_slice(&(if dacl.is_some() { od } else { 0 }).to_le_bytes());
    out.extend(o);
    out.extend(g);
    out.extend(dacl.unwrap_or_default());
    out.extend(sacl.unwrap_or_default());
    Ok(out)
}

fn acl_of(b: &[u8], off: usize) -> Result<Option<Vec<Ace>>> {
    if off == 0 {
        return Ok(None);
    }
    let cnt = rd16(b, off + 4)? as usize;
    let mut p = off + 8;
    let mut out = Vec::new();
    for _ in 0..cnt {
        let kind = *b.get(p).ok_or_else(|| anyhow!("truncated ACE"))?;
        let flags = b[p + 1];
        let sz = rd16(b, p + 2)? as usize;
        let mask = rd32(b, p + 4)?;
        if sz < 8 || p + sz > b.len() {
            bail!("bad ACE size");
        }
        let (sid, extra) = if matches!(kind, 0..=3 | 9..=13 | 0x11..=0x13) {
            let l = sid_len(&b[..p + sz], p + 8)?;
            (b[p + 8..p + 8 + l].to_vec(), b[p + 8 + l..p + sz].to_vec())
        } else {
            (Vec::new(), b[p + 8..p + sz].to_vec())
        };
        out.push(Ace { kind, flags, mask, sid, extra });
        p += sz;
    }
    Ok(Some(out))
}

#[allow(dead_code)]
struct Parsed {
    control: u16,
    owner: Option<Vec<u8>>,
    group: Option<Vec<u8>>,
    dacl: Option<Vec<Ace>>,
    sacl: Option<Vec<Ace>>,
}

fn parse_bin(b: &[u8]) -> Result<Parsed> {
    if b.len() < 20 || b[0] != 1 {
        bail!("no self-relative security descriptor");
    }
    let control = rd16(b, 2)?;
    let (oo, og, os, od) = (rd32(b, 4)? as usize, rd32(b, 8)? as usize, rd32(b, 12)? as usize, rd32(b, 16)? as usize);
    let sid_at = |o: usize| -> Result<Option<Vec<u8>>> { if o == 0 { Ok(None) } else { Ok(Some(b[o..o + sid_len(b, o)?].to_vec())) } };
    Ok(Parsed {
        control,
        owner: sid_at(oo)?,
        group: sid_at(og)?,
        dacl: if control & 0x4 != 0 { acl_of(b, od)? } else { None },
        sacl: if control & 0x10 != 0 { acl_of(b, os)? } else { None },
    })
}

fn acl_bytes(aces: &[Ace]) -> Vec<u8> {
    let mut body = Vec::new();
    for a in aces {
        let sz = 8 + a.sid.len() + a.extra.len();
        body.push(a.kind);
        body.push(a.flags);
        body.extend_from_slice(&(sz as u16).to_le_bytes());
        body.extend_from_slice(&a.mask.to_le_bytes());
        body.extend_from_slice(&a.sid);
        body.extend_from_slice(&a.extra);
    }
    let mut v = vec![2u8, 0];
    v.extend_from_slice(&((8 + body.len()) as u16).to_le_bytes());
    v.extend_from_slice(&(aces.len() as u16).to_le_bytes());
    v.extend_from_slice(&[0, 0]);
    v.extend(body);
    v
}

/// NTFS layout: header, owner, group, DACL, SACL.
fn encode(control: u16, owner: &[u8], group: &[u8], dacl: Option<&[Ace]>, sacl: Option<&[Ace]>) -> Vec<u8> {
    let d = dacl.map(acl_bytes);
    let s = sacl.map(acl_bytes);
    let mut control = control | 0x8000;
    let mut out = vec![1u8, 0, 0, 0];
    let oo = 20u32;
    let og = oo + owner.len() as u32;
    let od = og + group.len() as u32;
    let os = od + d.as_ref().map_or(0, |x| x.len() as u32);
    if d.is_some() {
        control |= 0x4;
    }
    if s.is_some() {
        control |= 0x10;
    }
    out[2..4].copy_from_slice(&control.to_le_bytes());
    out.extend_from_slice(&oo.to_le_bytes());
    out.extend_from_slice(&og.to_le_bytes());
    out.extend_from_slice(&(if s.is_some() { os } else { 0 }).to_le_bytes());
    out.extend_from_slice(&(if d.is_some() { od } else { 0 }).to_le_bytes());
    out.extend_from_slice(owner);
    out.extend_from_slice(group);
    if let Some(d) = d {
        out.extend(d);
    }
    if let Some(s) = s {
        out.extend(s);
    }
    out
}

// ------------------------------------------------------------------ SDDL

struct Sddl {
    // ACL entries: flags, ACEs (None = NO_ACCESS_CONTROL, a null ACL)
    owner: Option<String>,
    group: Option<String>,
    dacl: Option<(String, Vec<Ace>)>,
    sacl: Option<(String, Vec<Ace>)>,
}

fn rights(s: &str) -> Result<u32> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return Ok(u32::from_str_radix(h, 16)?);
    }
    if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) {
        return Ok(s.parse()?);
    }
    let mut m = 0u32;
    // codes may be followed by a number (`WDWOSD0x1000000` = WD|WO|SD|0x1000000, as
    // ConvertStringSecurityDescriptorToSecurityDescriptorW reads it)
    let (codes, num) = match s.find("0x").or_else(|| s.find("0X")) {
        Some(i) if i % 2 == 0 && i > 0 => (&s[..i], Some(u32::from_str_radix(&s[i + 2..], 16)?)),
        _ => (s, None),
    };
    if let Some(n) = num {
        m |= n;
    }
    let b = codes.as_bytes();
    if !b.len().is_multiple_of(2) {
        bail!("bad rights {s}");
    }
    for c in b.chunks(2) {
        m |= match std::str::from_utf8(c)? {
            "GA" => 0x1000_0000,
            "GX" => 0x2000_0000,
            "GW" => 0x4000_0000,
            "GR" => 0x8000_0000,
            "FA" => 0x001f_01ff,
            "FR" => 0x0012_0089,
            "FW" => 0x0012_0116,
            "FX" => 0x0012_00a0,
            "KA" => 0x000f_003f,
            "KR" => 0x0002_0019,
            "KW" => 0x0002_0006,
            "KX" => 0x0002_0019,
            "SD" => 0x0001_0000,
            "RC" => 0x0002_0000,
            "WD" => 0x0004_0000,
            "WO" => 0x0008_0000,
            "CC" => 0x1,
            "DC" => 0x2,
            "LC" => 0x4,
            "SW" => 0x8,
            "RP" => 0x10,
            "WP" => 0x20,
            "DT" => 0x40,
            "LO" => 0x80,
            "CR" => 0x100,
            x => bail!("unknown right {x}"),
        };
    }
    Ok(m)
}

fn ace_flags(s: &str) -> Result<u8> {
    let mut f = 0u8;
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        bail!("bad ACE flags {s}");
    }
    for c in b.chunks(2) {
        f |= match std::str::from_utf8(c)? {
            "OI" => OI,
            "CI" => CI,
            "NP" => NP,
            "IO" => IO,
            "ID" => ID,
            "SA" => 0x40,
            "FA" => 0x80,
            x => bail!("unknown ACE flag {x}"),
        };
    }
    Ok(f)
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

/// Conditional expression of a callback ACE (MS-DTYP 2.4.4.17), for the forms component manifests use:
/// `(<attr> Contains "<s>")`, `(<attr> Contains {"<a>", "<b>"})`, `==`, combined with `||`/`&&`.
fn cond_expr(s: &str) -> Result<Vec<u8>> {
    let mut out = b"artx".to_vec();
    let toks = cond_tokens(s)?;
    let mut pos = 0;
    cond_or(&toks, &mut pos, &mut out)?;
    if pos != toks.len() {
        bail!("trailing tokens in condition {s}");
    }
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Open,
    Close,
    LBrace,
    RBrace,
    Comma,
    Str(String),
    Word(String),
    Op(&'static str),
}

fn cond_tokens(s: &str) -> Result<Vec<Tok>> {
    let s = s.replace("&quot;", "\"");
    let c: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut v = Vec::new();
    while i < c.len() {
        let ch = c[i];
        match ch {
            ' ' | '\t' => i += 1,
            '(' => {
                v.push(Tok::Open);
                i += 1
            }
            ')' => {
                v.push(Tok::Close);
                i += 1
            }
            '{' => {
                v.push(Tok::LBrace);
                i += 1
            }
            '}' => {
                v.push(Tok::RBrace);
                i += 1
            }
            ',' => {
                v.push(Tok::Comma);
                i += 1
            }
            '"' => {
                let j = c[i + 1..].iter().position(|&x| x == '"').ok_or_else(|| anyhow!("unterminated string"))? + i + 1;
                v.push(Tok::Str(c[i + 1..j].iter().collect()));
                i = j + 1;
            }
            '|' if c.get(i + 1) == Some(&'|') => {
                v.push(Tok::Op("||"));
                i += 2
            }
            '&' if c.get(i + 1) == Some(&'&') => {
                v.push(Tok::Op("&&"));
                i += 2
            }
            '=' if c.get(i + 1) == Some(&'=') => {
                v.push(Tok::Op("=="));
                i += 2
            }
            _ => {
                let j = c[i..].iter().position(|&x| matches!(x, ' ' | '(' | ')' | '{' | '}' | ',' | '"')).map_or(c.len(), |p| p + i);
                let w: String = c[i..j].iter().collect();
                if w.eq_ignore_ascii_case("contains") {
                    v.push(Tok::Op("Contains"));
                } else {
                    v.push(Tok::Word(w));
                }
                i = j;
            }
        }
    }
    Ok(v)
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    let b = utf16(s);
    out.push(0x10);
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend(b);
}

fn cond_or(t: &[Tok], p: &mut usize, out: &mut Vec<u8>) -> Result<()> {
    cond_and(t, p, out)?;
    while t.get(*p) == Some(&Tok::Op("||")) {
        *p += 1;
        cond_and(t, p, out)?;
        out.push(0xa1);
    }
    Ok(())
}

fn cond_and(t: &[Tok], p: &mut usize, out: &mut Vec<u8>) -> Result<()> {
    cond_atom(t, p, out)?;
    while t.get(*p) == Some(&Tok::Op("&&")) {
        *p += 1;
        cond_atom(t, p, out)?;
        out.push(0xa0);
    }
    Ok(())
}

fn cond_atom(t: &[Tok], p: &mut usize, out: &mut Vec<u8>) -> Result<()> {
    if t.get(*p) != Some(&Tok::Open) {
        bail!("condition: ( expected");
    }
    *p += 1;
    if t.get(*p) == Some(&Tok::Open) {
        cond_or(t, p, out)?;
    } else {
        let Some(Tok::Word(attr)) = t.get(*p).cloned() else { bail!("condition: attribute expected") };
        *p += 1;
        let (prefix, name) = if let Some(n) = attr.strip_prefix("@User.") {
            (0xf9u8, n.to_string())
        } else if let Some(n) = attr.strip_prefix("@Resource.") {
            (0xfa, n.to_string())
        } else if let Some(n) = attr.strip_prefix("@Device.") {
            (0xfb, n.to_string())
        } else {
            (0xf8, attr.clone())
        };
        let nb = utf16(&name);
        out.push(prefix);
        out.extend_from_slice(&(nb.len() as u32).to_le_bytes());
        out.extend(nb);
        let op = match t.get(*p) {
            Some(Tok::Op("Contains")) => 0x86u8,
            Some(Tok::Op("==")) => 0x80,
            x => bail!("condition: unsupported operator {x:?}"),
        };
        *p += 1;
        match t.get(*p).cloned() {
            Some(Tok::Str(s)) => {
                push_str(out, &s);
                *p += 1;
            }
            Some(Tok::LBrace) => {
                *p += 1;
                let mut inner = Vec::new();
                loop {
                    match t.get(*p).cloned() {
                        Some(Tok::Str(s)) => push_str(&mut inner, &s),
                        x => bail!("condition: string expected in set, got {x:?}"),
                    }
                    *p += 1;
                    match t.get(*p) {
                        Some(Tok::Comma) => *p += 1,
                        Some(Tok::RBrace) => {
                            *p += 1;
                            break;
                        }
                        x => bail!("condition: , or }} expected, got {x:?}"),
                    }
                }
                out.push(0x50);
                out.extend_from_slice(&(inner.len() as u32).to_le_bytes());
                out.extend(inner);
            }
            x => bail!("condition: value expected, got {x:?}"),
        }
        out.push(op);
    }
    if t.get(*p) != Some(&Tok::Close) {
        bail!("condition: ) expected");
    }
    *p += 1;
    Ok(())
}

fn split_aces(s: &str) -> Result<Vec<String>> {
    // top-level parenthesized groups; conditions nest parentheses
    let mut v = Vec::new();
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < b.len() {
        if b[i] != '(' {
            bail!("ACE expected at {}", b[i..].iter().collect::<String>());
        }
        let mut depth = 0;
        let mut in_str = false;
        let mut j = i;
        loop {
            let c = *b.get(j).ok_or_else(|| anyhow!("unbalanced ACE"))?;
            if c == '"' {
                in_str = !in_str;
            } else if !in_str && c == '(' {
                depth += 1;
            } else if !in_str && c == ')' {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            j += 1;
        }
        v.push(b[i + 1..j].iter().collect());
        i = j + 1;
    }
    Ok(v)
}

fn parse_acl(s: &str) -> Result<(String, Vec<Ace>)> {
    let k = s.find('(').unwrap_or(s.len());
    let flags = s[..k].to_string();
    let mut aces = Vec::new();
    for a in split_aces(&s[k..])? {
        let f: Vec<&str> = a.splitn(7, ';').collect();
        if f.len() < 6 {
            bail!("bad ACE ({a})");
        }
        let kind = match f[0] {
            "A" => 0u8,
            "D" => 1,
            "AU" => 2,
            "AL" => 3,
            "XA" => 9,
            "XD" => 10,
            "ML" => 0x11,
            x => bail!("unsupported ACE type {x}"),
        };
        if !f[3].is_empty() || !f[4].is_empty() {
            bail!("object ACEs are not supported ({a})");
        }
        let extra = match (kind, f.get(6)) {
            (9 | 10, Some(c)) => cond_expr(c)?,
            _ => Vec::new(),
        };
        aces.push(Ace { kind, flags: ace_flags(f[1])?, mask: rights(f[2])?, sid: sid_bytes(f[5])?, extra });
    }
    Ok((flags, aces))
}

fn parse_sddl(s: &str) -> Result<Sddl> {
    let s = s.replace("&quot;", "\"");
    let mut parts: Vec<(char, String)> = Vec::new();
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut depth = 0;
    let mut in_str = false;
    let mut start: Option<(char, usize)> = None;
    while i < b.len() {
        let c = b[i];
        if c == '"' {
            in_str = !in_str;
        } else if !in_str && c == '(' {
            depth += 1;
        } else if !in_str && c == ')' {
            depth -= 1;
        } else if depth == 0 && !in_str && matches!(c, 'O' | 'G' | 'D' | 'S') && b.get(i + 1) == Some(&':') {
            if let Some((k, st)) = start {
                parts.push((k, b[st..i].iter().collect()));
            }
            start = Some((c, i + 2));
            i += 2;
            continue;
        }
        i += 1;
    }
    if let Some((k, st)) = start {
        parts.push((k, b[st..].iter().collect()));
    }
    if depth != 0 || in_str {
        bail!("unbalanced SDDL");
    }
    if parts.is_empty() || !s.trim_start().starts_with(['O', 'G', 'D', 'S']) {
        bail!("no SDDL sections");
    }
    let mut seen = std::collections::HashSet::new();
    for (k, _) in &parts {
        if !seen.insert(*k) {
            bail!("duplicate SDDL section {k}:");
        }
    }
    let mut r = Sddl { owner: None, group: None, dacl: None, sacl: None };
    for (k, v) in parts {
        match k {
            'O' => r.owner = Some(v),
            'G' => r.group = Some(v),
            'D' => r.dacl = Some(parse_acl(&v)?),
            _ => r.sacl = Some(parse_acl(&v)?),
        }
    }
    Ok(r)
}

fn acl_control(flags: &str, sacl: bool) -> u16 {
    let mut c = 0u16;
    let (prot, inh, req) = if sacl { (0x2000, 0x0800, 0x0200) } else { (0x1000, 0x0400, 0x0100) };
    let f = flags.replace("NO_ACCESS_CONTROL", "");
    if f.contains('P') {
        c |= prot;
    }
    if f.contains("AI") {
        c |= inh;
    }
    if f.contains("AR") {
        c |= req;
    }
    c
}

/// Explicit ACEs as stored on a new object: generic rights of effective ACEs mapped; on files the
/// inheritance flags go (and inherit-only ACEs with them).
fn store_explicit(aces: &[Ace], dir: bool) -> Vec<Ace> {
    let mut v = Vec::new();
    for a in aces {
        if !dir {
            if a.flags & IO == 0 {
                v.push(Ace { flags: a.flags & !(OI | CI | NP | IO), mask: gmap(a.mask), ..a.clone() });
            }
        } else if a.flags & IO != 0 {
            v.push(a.clone());
        } else if a.flags & (OI | CI) != 0 && a.flags & NP == 0 && a.mask & 0xF000_0000 != 0 {
            // a new folder: the effective right plus an inherit-only copy keeping the generic form
            // (CreateDirectory with `(A;CI;GA;;;x)` stores `(A;;FA;;;x)(A;CIIO;GA;;;x)`)
            v.push(Ace { flags: a.flags & !(OI | CI | NP), mask: gmap(a.mask), ..a.clone() });
            v.push(Ace { flags: a.flags | IO, ..a.clone() });
        } else {
            v.push(Ace { mask: gmap(a.mask), ..a.clone() });
        }
    }
    v
}

/// Descriptor of a new file or directory created with the SDDL by SYSTEM. Without owner/group in the
/// SDDL they are SYSTEM; a DACL that is not protected also receives the parent's inheritable ACEs.
pub fn from_sddl(sddl: &str, dir: bool, parent: Option<&[u8]>) -> Result<Vec<u8>> {
    let c = parse_sddl(sddl).with_context(|| format!("SDDL {sddl}"))?;
    let sy = sid_bytes("S-1-5-18")?;
    let owner = match &c.owner {
        Some(o) => sid_bytes(o)?,
        None => sy.clone(),
    };
    let group = match &c.group {
        Some(g) => sid_bytes(g)?,
        None => sy.clone(),
    };
    let par = parent.map(parse_bin).transpose()?;
    let mut control = 0u16;
    let mut null_dacl = false;
    let dacl = match &c.dacl {
        Some((fl, aces)) if fl.contains("NO_ACCESS_CONTROL") => {
            if !aces.is_empty() {
                bail!("NO_ACCESS_CONTROL with ACEs: {sddl}");
            }
            null_dacl = true;
            None
        }
        Some((fl, aces)) => {
            control |= acl_control(fl, false);
            if dir {
                // (CreateDirectory with a descriptor marks the DACL auto-inherited)
                control |= 0x0400;
            }
            let mut v = store_explicit(aces, dir);
            if control & 0x1000 == 0
                && let Some(p) = &par
            {
                // (a file's descriptor set by CSI carries no auto-inherited flag: shortcut files
                // `D:AI` end up 0x8004 in DISM's images)
                if dir {
                    control |= 0x0400;
                } else {
                    control &= !0x0400;
                }
                v.extend(inherited(p.dacl.as_deref().unwrap_or_default(), dir, &owner, &group));
                dedupe(&mut v);
            }
            Some(v)
        }
        None => {
            // no D: section: the parent's inheritable ACEs
            let p = par.as_ref().with_context(|| format!("SDDL without DACL and no parent: {sddl}"))?;
            control |= 0x0400;
            let mut v = inherited(p.dacl.as_deref().unwrap_or_default(), dir, &owner, &group);
            dedupe(&mut v);
            Some(v)
        }
    };
    let parent_sacl = |own: &[u8], grp: &[u8]| -> Vec<Ace> {
        let mut v = par.as_ref().map(|p| inherited(p.sacl.as_deref().unwrap_or_default(), dir, own, grp)).unwrap_or_default();
        dedupe(&mut v);
        v
    };
    let sacl = match &c.sacl {
        Some((fl, aces)) if fl.contains("NO_ACCESS_CONTROL") => {
            if !aces.is_empty() {
                bail!("NO_ACCESS_CONTROL with ACEs: {sddl}");
            }
            None
        }
        Some((fl, aces)) => {
            control |= acl_control(fl, true);
            let mut v = store_explicit(aces, dir);
            if control & 0x2000 == 0 {
                let inh = parent_sacl(&owner, &group);
                if !inh.is_empty() {
                    if dir {
                        control |= 0x0800;
                    }
                    v.extend(inh);
                    dedupe(&mut v);
                }
            }
            if !dir && v.is_empty() {
                // (an empty SACL is not stored on a file)
                control &= !0x0800;
                None
            } else {
                Some(v)
            }
        }
        None => {
            let inh = parent_sacl(&owner, &group);
            if inh.is_empty() {
                None
            } else {
                control |= 0x0800;
                Some(inh)
            }
        }
    };
    let mut sd = encode(control, &owner, &group, dacl.as_deref(), sacl.as_deref());
    if null_dacl {
        // DACL present with a null ACL (offset 0)
        let c = u16::from_le_bytes([sd[2], sd[3]]) | 0x4;
        sd[2..4].copy_from_slice(&c.to_le_bytes());
    }
    Ok(sd)
}

fn inherited(parent: &[Ace], dir: bool, owner: &[u8], group: &[u8]) -> Vec<Ace> {
    let co = sid_bytes("S-1-3-0").unwrap_or_default();
    let cg = sid_bytes("S-1-3-1").unwrap_or_default();
    let subst = |s: &Vec<u8>| -> Vec<u8> {
        if *s == co {
            owner.to_vec()
        } else if *s == cg {
            group.to_vec()
        } else {
            s.clone()
        }
    };
    let audit = |f: u8| f & 0xc0;
    let mut v = Vec::new();
    for a in parent {
        let (oi, ci, np) = (a.flags & OI != 0, a.flags & CI != 0, a.flags & NP != 0);
        if !dir {
            if oi {
                v.push(Ace { flags: ID | audit(a.flags), mask: gmap(a.mask), sid: subst(&a.sid), ..a.clone() });
            }
        } else if ci {
            if np {
                v.push(Ace { flags: ID | audit(a.flags), mask: gmap(a.mask), sid: subst(&a.sid), ..a.clone() });
            } else if a.mask & 0xF000_0000 != 0 || a.sid == co || a.sid == cg {
                // effective copy plus an inherit-only copy that keeps the generic form
                v.push(Ace { flags: ID | audit(a.flags), mask: gmap(a.mask), sid: subst(&a.sid), ..a.clone() });
                v.push(Ace { flags: (a.flags & (OI | CI)) | IO | ID | audit(a.flags), ..a.clone() });
            } else {
                v.push(Ace { flags: (a.flags & (OI | CI)) | ID | audit(a.flags), ..a.clone() });
            }
        } else if oi && !np {
            v.push(Ace { flags: OI | IO | ID | audit(a.flags), ..a.clone() });
        }
    }
    v
}

fn dedupe(v: &mut Vec<Ace>) {
    let mut seen: Vec<Ace> = Vec::new();
    v.retain(|a| {
        if seen.contains(a) {
            false
        } else {
            seen.push(a.clone());
            true
        }
    });
}

/// Descriptor of a new file or directory without an explicit one, created by SYSTEM in a folder with
/// descriptor `parent`: owner and group SYSTEM, the parent's inheritable ACEs.
pub fn inherit(parent: &[u8], dir: bool) -> Result<Vec<u8>> {
    let p = parse_bin(parent)?;
    let sy = sid_bytes("S-1-5-18")?;
    let mut dacl = inherited(&p.dacl.unwrap_or_default(), dir, &sy, &sy);
    dedupe(&mut dacl);
    let mut control = 0x0400u16;
    let sacl = {
        let mut s = inherited(&p.sacl.unwrap_or_default(), dir, &sy, &sy);
        dedupe(&mut s);
        if s.is_empty() {
            None
        } else {
            control |= 0x0800;
            Some(s)
        }
    };
    Ok(encode(control, &sy, &sy, Some(&dacl), sacl.as_deref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    const TI: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    #[test]
    fn rights_codes_followed_by_a_number() {
        // ConvertStringSecurityDescriptorToSecurityDescriptorW on Windows 26300: 0x010d0000
        assert_eq!(rights("WDWOSD0x1000000").unwrap(), 0x010d_0000);
        assert_eq!(rights("0x10d0000").unwrap(), 0x010d_0000);
        assert_eq!(rights("WDWOSD").unwrap(), 0x000d_0000);
    }

    #[test]
    fn wrp_file_default_with_conditional_ace() {
        // DISM (refn2): SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\...\excel-logo.svg
        let sddl = format!(
            "O:{TI}G:{TI}D:P(A;;FA;;;{TI})(A;;GRGX;;;BA)(A;;GRGX;;;SY)(A;;GRGX;;;BU)(A;;GRGX;;;S-1-15-2-1)(A;;GRGX;;;S-1-15-2-2)(XA;OICI;0x1200A9;;;BU;(WIN://SYSAPPID Contains &quot;MicrosoftWindows.Client.CBS_cw5n1h2txyewy&quot;))S:(AU;FASA;0x000D0116;;;WD)"
        );
        let got = from_sddl(&sddl, false, None).unwrap();
        let want = hex(include_str!("../testdata/sd-cbs-svg.hex").trim());
        assert_eq!(hex_of(&got), hex_of(&want));
    }

    #[test]
    fn wrp_file_default() {
        // DISM (refn2): WinSxS\amd64_microsoft-aifabric-cbs-1-6_...\workloads.dio.json
        let sddl = format!(
            "O:{TI}G:{TI}D:P(A;;FA;;;{TI})(A;;GRGX;;;BA)(A;;GRGX;;;SY)(A;;GRGX;;;BU)(A;;GRGX;;;S-1-15-2-1)(A;;GRGX;;;S-1-15-2-2)S:(AU;FASA;0x000D0116;;;WD)"
        );
        let got = from_sddl(&sddl, false, None).unwrap();
        let want = hex(include_str!("../testdata/sd-wrp-file.hex").trim());
        assert_eq!(hex_of(&got), hex_of(&want));
    }

    #[test]
    fn inherit_platform_folder() {
        // refd: a new folder under ...\Windows Defender\Platform has the parent's descriptor, a new
        // file the object-inheritable ACEs with the file rights
        let parent = hex(
            "010004841400000020000000000000002c0000000101000000000005120000000101000000000005120000000200b0000600000000102800ff011f00010600000000000550000000b589fb381984c2cb5c6c236d5700776ec0026487001b280000000010010600000000000550000000b589fb381984c2cb5c6c236d5700776ec002648700101400ff011f00010100000000000512000000001b14000000001001010000000000051200000000101800ff011f0001020000000000052000000020020000001b18000000001001020000000000052000000020020000",
        );
        assert_eq!(hex_of(&inherit(&parent, true).unwrap()), hex_of(&parent));
        let f = parse_bin(&inherit(&parent, false).unwrap()).unwrap();
        let d = f.dacl.unwrap();
        assert_eq!(d.len(), 3);
        assert!(d.iter().all(|a| a.flags == ID && a.mask == 0x1f01ff));
        assert_eq!(f.control, 0x8404);
    }

    fn hex_of(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
