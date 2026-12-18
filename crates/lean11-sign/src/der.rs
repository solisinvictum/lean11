//! Minimal DER reader for the structures of X.509, PKCS#7/CMS, Authenticode and catalogs.
//!
//! All input is untrusted. Only definite lengths, single-byte tags and lengths up to 4 bytes are
//! accepted; every element must fit inside its parent. The reader never recurses on its own, the
//! callers walk the known structure, so nesting depth is bounded by the code.

use std::fmt;

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTF8_STRING: u8 = 0x0c;
pub const PRINTABLE_STRING: u8 = 0x13;
pub const T61_STRING: u8 = 0x14;
pub const IA5_STRING: u8 = 0x16;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const BMP_STRING: u8 = 0x1e;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

/// Context-specific constructed tag `[n]`.
pub const fn ctx(n: u8) -> u8 {
    0xa0 | n
}
/// Context-specific primitive tag `[n]`.
pub const fn ctx_prim(n: u8) -> u8 {
    0x80 | n
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error(msg.into()))
}

/// One element: tag byte, content bytes and the full encoding (tag + length + content).
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub raw: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// Parses exactly one element that must fill `b`.
    pub fn parse_all(b: &'a [u8]) -> Result<Tlv<'a>> {
        let mut r = Reader::new(b);
        let t = r.read()?;
        if !r.is_empty() {
            return err("trailing data after DER element");
        }
        Ok(t)
    }

    pub fn reader(&self) -> Reader<'a> {
        Reader::new(self.content)
    }

    pub fn expect(self, tag: u8) -> Result<Self> {
        if self.tag != tag {
            return err(format!("expected tag {tag:#04x}, found {:#04x}", self.tag));
        }
        Ok(self)
    }
}

#[derive(Debug, Clone)]
pub struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b }
    }

    pub fn is_empty(&self) -> bool {
        self.b.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.b.first().copied()
    }

    pub fn read(&mut self) -> Result<Tlv<'a>> {
        let b = self.b;
        let tag = *b.first().ok_or_else(|| Error("unexpected end of DER data".into()))?;
        if tag & 0x1f == 0x1f {
            return err("multi-byte DER tags are not supported");
        }
        let l0 = *b.get(1).ok_or_else(|| Error("truncated DER length".into()))? as usize;
        let (len, hdr) = if l0 < 0x80 {
            (l0, 2)
        } else {
            let n = l0 & 0x7f;
            if n == 0 {
                return err("indefinite DER length");
            }
            if n > 4 {
                return err("DER length too large");
            }
            let bytes = b.get(2..2 + n).ok_or_else(|| Error("truncated DER length".into()))?;
            (bytes.iter().fold(0usize, |a, &x| (a << 8) | x as usize), 2 + n)
        };
        let end = hdr.checked_add(len).ok_or_else(|| Error("DER length overflow".into()))?;
        if end > b.len() {
            return err("DER element exceeds its parent");
        }
        self.b = &b[end..];
        Ok(Tlv { tag, content: &b[hdr..end], raw: &b[..end] })
    }

    /// Reads the next element and checks its tag.
    pub fn expect(&mut self, tag: u8) -> Result<Tlv<'a>> {
        self.read()?.expect(tag)
    }

    /// Reads the next element only if it has `tag`.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>> {
        if self.peek_tag() == Some(tag) { self.read().map(Some) } else { Ok(None) }
    }

    /// Fails when elements are left over.
    pub fn finish(&self) -> Result<()> {
        if self.b.is_empty() { Ok(()) } else { err("unexpected trailing DER elements") }
    }
}

/// Dotted text form of an OID's content bytes.
pub fn oid_string(c: &[u8]) -> Result<String> {
    if c.is_empty() {
        return err("empty OID");
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut v: u64 = 0;
    for (i, &x) in c.iter().enumerate() {
        if v > (u64::MAX >> 7) {
            return err("OID arc too large");
        }
        v = (v << 7) | (x & 0x7f) as u64;
        if x & 0x80 == 0 {
            if arcs.is_empty() {
                let (a, b) = if v < 40 {
                    (0, v)
                } else if v < 80 {
                    (1, v - 40)
                } else {
                    (2, v - 80)
                };
                arcs.push(a);
                arcs.push(b);
            } else {
                arcs.push(v);
            }
            v = 0;
        } else if i + 1 == c.len() {
            return err("truncated OID");
        }
    }
    Ok(arcs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("."))
}

pub fn read_oid(r: &mut Reader) -> Result<String> {
    oid_string(r.expect(OID)?.content)
}

/// AlgorithmIdentifier: returns the OID and the raw parameters (if any).
pub fn read_alg<'a>(r: &mut Reader<'a>) -> Result<(String, Option<Tlv<'a>>)> {
    let seq = r.expect(SEQUENCE)?;
    let mut s = seq.reader();
    let oid = read_oid(&mut s)?;
    let params = if s.is_empty() { None } else { Some(s.read()?) };
    s.finish()?;
    Ok((oid, params))
}

/// Unsigned big-endian integer bytes without leading zeros (DER INTEGER content).
pub fn uint_bytes(c: &[u8]) -> Result<&[u8]> {
    if c.is_empty() {
        return err("empty INTEGER");
    }
    if c[0] & 0x80 != 0 {
        return err("negative INTEGER");
    }
    let mut c = c;
    while c.len() > 1 && c[0] == 0 {
        c = &c[1..];
    }
    Ok(c)
}

/// Small non-negative INTEGER (versions, path lengths).
pub fn small_uint(c: &[u8]) -> Result<u64> {
    let c = uint_bytes(c)?;
    if c.len() > 8 {
        return err("INTEGER too large");
    }
    Ok(c.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
}

/// BIT STRING content without unused bits.
pub fn bit_string(c: &[u8]) -> Result<&[u8]> {
    match c.split_first() {
        Some((0, rest)) => Ok(rest),
        Some(_) => err("BIT STRING with unused bits"),
        None => err("empty BIT STRING"),
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn digits(s: &[u8]) -> Result<i64> {
    if s.is_empty() || !s.iter().all(|c| c.is_ascii_digit()) {
        return err("invalid time digits");
    }
    Ok(s.iter().fold(0i64, |a, &c| a * 10 + (c - b'0') as i64))
}

/// DER BOOLEAN: exactly one content byte, 0x00 or 0xFF.
pub fn boolean(t: &Tlv) -> Result<bool> {
    match t.content {
        [0x00] => Ok(false),
        [0xFF] => Ok(true),
        _ => err("malformed BOOLEAN"),
    }
}

/// UTCTime or GeneralizedTime (UTC, "Z") as Unix seconds. Fractions are dropped.
pub fn time(t: &Tlv) -> Result<i64> {
    let s = t.content;
    let (year, rest) = match t.tag {
        UTC_TIME => {
            let yy = digits(s.get(0..2).ok_or_else(|| Error("short UTCTime".into()))?)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        GENERALIZED_TIME => {
            (digits(s.get(0..4).ok_or_else(|| Error("short GeneralizedTime".into()))?)?, &s[4..])
        }
        _ => return err("expected a time"),
    };
    if rest.len() < 9 || *rest.last().unwrap() != b'Z' {
        return err("time is not in UTC (Z)");
    }
    let mo = digits(&rest[0..2])?;
    let d = digits(&rest[2..4])?;
    let h = digits(&rest[4..6])?;
    let mi = digits(&rest[6..8])?;
    let body = &rest[8..rest.len() - 1];
    // DER: seconds are always present; only GeneralizedTime may carry a fraction of digits
    if body.len() < 2 {
        return err("time without seconds");
    }
    let sec = digits(&body[0..2])?;
    if body.len() > 2 {
        let frac = &body[3..];
        if t.tag != GENERALIZED_TIME || body[2] != b'.' || frac.is_empty() || !frac.iter().all(|c| c.is_ascii_digit()) {
            return err("invalid time suffix");
        }
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let mdays = match mo {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=12).contains(&mo) || d < 1 || d > mdays || h > 23 || mi > 59 || sec > 60 {
        return err("time out of range");
    }
    Ok(days_from_civil(year, mo, d) * 86400 + h * 3600 + mi * 60 + sec)
}

/// Unix seconds as "YYYY-MM-DD hh:mm:ss UTC".
pub fn fmt_time(t: i64) -> String {
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", secs / 3600, secs / 60 % 60, secs % 60)
}

/// Decodes the directory string types used in names and catalog attributes.
pub fn string(t: &Tlv) -> Option<String> {
    match t.tag {
        UTF8_STRING | PRINTABLE_STRING | IA5_STRING => std::str::from_utf8(t.content).ok().map(str::to_owned),
        T61_STRING => Some(t.content.iter().map(|&c| c as char).collect()),
        BMP_STRING => {
            if !t.content.len().is_multiple_of(2) {
                return None;
            }
            let u: Vec<u16> = t.content.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16(&u).ok()
        }
        _ => None,
    }
}

/// UTF-16LE bytes (catalog member tags and name/value strings), trailing NULs removed.
pub fn utf16le(b: &[u8]) -> Option<String> {
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let mut u: Vec<u16> = b.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    while u.last() == Some(&0) {
        u.pop();
    }
    String::from_utf16(&u).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_and_time() {
        assert_eq!(oid_string(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]).unwrap(), "1.2.840.113549.1.7.2");
        let t = Tlv { tag: UTC_TIME, content: b"260722133642Z", raw: &[] };
        assert_eq!(fmt_time(time(&t).unwrap()), "2026-07-22 13:36:42 UTC");
        let g = Tlv { tag: GENERALIZED_TIME, content: b"20260722130852.123Z", raw: &[] };
        assert_eq!(fmt_time(time(&g).unwrap()), "2026-07-22 13:08:52 UTC");
    }

    #[test]
    fn strict_time_and_boolean() {
        let bad = [
            (UTC_TIME, &b"2607221336Z"[..]),
            (UTC_TIME, b"26072213365Z"),
            (UTC_TIME, b"260722133642.5Z"),
            (GENERALIZED_TIME, b"20260722130852.Z"),
            (GENERALIZED_TIME, b"20260722130852.1aZ"),
            (GENERALIZED_TIME, b"20260231120000Z"),
        ];
        for (tag, s) in bad {
            assert!(time(&Tlv { tag, content: s, raw: &[] }).is_err(), "{}", String::from_utf8_lossy(s));
        }
        assert!(boolean(&Tlv { tag: BOOLEAN, content: &[0xff], raw: &[] }).unwrap());
        assert!(!boolean(&Tlv { tag: BOOLEAN, content: &[0], raw: &[] }).unwrap());
        for c in [&[][..], &[1], &[0, 0]] {
            assert!(boolean(&Tlv { tag: BOOLEAN, content: c, raw: &[] }).is_err());
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        assert!(Tlv::parse_all(&[0x30, 0x05, 0x01]).is_err());
        assert!(Tlv::parse_all(&[0x30, 0x80, 0x00, 0x00]).is_err());
        assert!(Tlv::parse_all(&[0x30, 0x85, 1, 1, 1, 1, 1]).is_err());
        assert!(Tlv::parse_all(&[0x1f, 0x01, 0x00]).is_err());
        assert!(Tlv::parse_all(&[0x30, 0x00, 0x00]).is_err());
    }
}
