//! The Task Scheduler advanced installer as it runs offline (wmicmiplugin.dll): TaskCache entries
//! for the `<taskScheduler><Task>` sections of a component manifest. The task XML is re-serialized
//! like wcp's `XmlParserGenerator::GetXml`, hashed (SHA-256 of UTF-16LE, CRC-32 without final xor)
//! and turned into the `Triggers`/`Actions` blobs of the scheduler's job store. Padding bytes that
//! Windows copies from uninitialized structs are written as zero. Rules: docs/re/updates.md.

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};


/// One task as the offline installer registers it.
#[derive(Debug, Clone)]
pub struct TaskReg {
    /// `RegistrationInfo/URI` as written.
    pub uri: String,
    /// Tree path with a leading backslash.
    pub path: String,
    pub hash: [u8; 32],
    pub triggers: Vec<u8>,
    pub actions: Vec<u8>,
    /// 1 Boot, 2 Logon, 3 Plain.
    pub index: u32,
    pub maintenance: bool,
    pub sddl: Option<String>,
    /// Verbatim RegistrationInfo values (Author, Date, Description, Documentation,
    /// SecurityDescriptor, Source, Version).
    pub values: Vec<(String, String)>,
    /// `Schema` from `Task@version` (0x000M000N).
    pub schema: Option<u32>,
}

/// The tasks a manifest declares.
pub fn manifest_tasks(xml: &str) -> Result<Vec<TaskReg>> {
    let opts = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(xml, opts).context("manifest XML")?;
    let mut out = Vec::new();
    for task in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "Task") {
        if !task.ancestors().any(|a| a.is_element() && a.tag_name().name() == "taskScheduler") {
            continue;
        }
        out.push(task_reg(task, xml)?);
    }
    Ok(out)
}

fn task_reg(task: roxmltree::Node, src: &str) -> Result<TaskReg> {
    let mut x = String::new();
    get_xml(task, src, 0, "", &mut x);
    let u16le: Vec<u8> = x.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let hash: [u8; 32] = Sha256::digest(&u16le).into();
    let crc = crc32_noxor(&u16le);
    let t = Task { node: task, src };
    let ri = t.child(task, "RegistrationInfo");
    let uri = ri.and_then(|r| t.text(r, "URI")).context("task without URI")?;
    let path = if uri.starts_with('\\') { uri.clone() } else { format!("\\{uri}") };
    let mut values = Vec::new();
    for n in ["Author", "Date", "Description", "Documentation", "SecurityDescriptor", "Source", "Version"] {
        if let Some(v) = ri.and_then(|r| t.text(r, n)) {
            values.push((n.to_string(), v));
        }
    }
    let schema = task.attribute("version").and_then(|v| {
        let (a, b) = v.split_once('.')?;
        Some((a.trim().parse::<u32>().ok()? << 16) | b.trim().parse::<u32>().ok()?)
    });
    let triggers_el: Vec<roxmltree::Node> = t.child(task, "Triggers").map(|n| t.kids(n)).unwrap_or_default();
    let kinds: Vec<&str> = triggers_el.iter().map(|n| n.tag_name().name()).collect();
    let index = if kinds.contains(&"BootTrigger") {
        1
    } else if kinds.contains(&"LogonTrigger") {
        2
    } else {
        3
    };
    let maintenance = t.child(task, "Settings").and_then(|s| t.child(s, "MaintenanceSettings")).is_some();
    Ok(TaskReg {
        uri,
        path,
        hash,
        triggers: t.triggers(crc)?,
        actions: t.actions()?,
        index,
        maintenance,
        sddl: ri.and_then(|r| t.text(r, "SecurityDescriptor")),
        values,
        schema,
    })
}

// ---------------------------------------------------------------------------------------------
// GetXml

fn escape_into(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '"' => out.push_str("&quot;"),
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&apos;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
}

/// Text content of a leaf element as wcp's DOM keeps it: entities and CDATA decoded, comments
/// dropped, line endings NOT normalized.
fn raw_text(n: roxmltree::Node, src: &str) -> String {
    let s = &src[n.range()];
    // end of the start tag (attribute values may contain '>')
    let b = s.as_bytes();
    let mut i = 0;
    let mut quote = 0u8;
    while i < b.len() {
        let c = b[i];
        if quote != 0 {
            if c == quote {
                quote = 0;
            }
        } else if c == b'"' || c == b'\'' {
            quote = c;
        } else if c == b'>' {
            break;
        }
        i += 1;
    }
    if i == 0 || i >= b.len() || b[i - 1] == b'/' {
        return String::new();
    }
    let Some(end) = s.rfind("</") else { return String::new() };
    if end <= i {
        return String::new();
    }
    let body = &s[i + 1..end];
    let mut out = String::new();
    let mut rest = body;
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let e = r.find("]]>").unwrap_or(r.len());
            out.push_str(&r[..e]);
            rest = r.get(e + 3..).unwrap_or("");
        } else if let Some(r) = rest.strip_prefix("<!--") {
            let e = r.find("-->").unwrap_or(r.len());
            rest = r.get(e + 3..).unwrap_or("");
        } else if rest.starts_with('&') {
            let e = rest.find(';').unwrap_or(0);
            let ent = &rest[1..e.max(1)];
            let c = match ent {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            match (c, e) {
                (Some(c), e) if e > 0 => {
                    out.push(c);
                    rest = &rest[e + 1..];
                }
                _ => {
                    out.push('&');
                    rest = &rest[1..];
                }
            }
        } else {
            let e = rest.find(['&', '<']).unwrap_or(rest.len());
            let e = if e == 0 { rest.char_indices().nth(1).map_or(rest.len(), |x| x.0) } else { e };
            out.push_str(&rest[..e]);
            rest = &rest[e..];
        }
    }
    out
}

/// `XmlParserGenerator::GetXml` (RtlTraceFormat_Internal of a DOM element).
fn get_xml(n: roxmltree::Node, src: &str, depth: usize, parent_ns: &str, out: &mut String) {
    let ind = " ".repeat(depth);
    let ns = n.tag_name().namespace().unwrap_or("");
    out.push_str(&ind);
    out.push('<');
    out.push_str(n.tag_name().name());
    if ns != parent_ns {
        out.push_str(" xmlns=\"");
        out.push_str(ns);
        out.push('"');
    }
    for a in n.attributes() {
        out.push(' ');
        if let Some(ans) = a.namespace() {
            if !ans.is_empty() && ans != ns {
                out.push_str(ans);
                out.push(':');
            }
        }
        out.push_str(a.name());
        out.push_str("=\"");
        escape_into(a.value(), out);
        out.push('"');
    }
    let kids: Vec<roxmltree::Node> = n.children().filter(|c| c.is_element()).collect();
    if kids.is_empty() {
        let t = raw_text(n, src);
        if t.trim().is_empty() {
            out.push_str("/>\n");
            return;
        }
        out.push('>');
        escape_into(&t, out);
    } else {
        out.push_str(">\n");
        for c in kids {
            get_xml(c, src, depth + 2, ns, out);
        }
        out.push_str(&ind);
    }
    out.push_str("</");
    out.push_str(n.tag_name().name());
    out.push_str(">\n");
}

/// CRC-32 (IEEE table, init 0xFFFFFFFF) without the final xor, as JobStore::ComputeHash.
pub fn crc32_noxor(data: &[u8]) -> u32 {
    if data.is_empty() {
        return 0xFFFF_FFFF;
    }
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    c
}

// ---------------------------------------------------------------------------------------------
// Triggers / Actions

struct Task<'a, 'i> {
    node: roxmltree::Node<'a, 'i>,
    src: &'a str,
}

/// Byte writer for the job store blobs (buffer pre-filled with 0x48 by Windows).
#[derive(Default)]
struct W(Vec<u8>);
impl W {
    fn put(&mut self, d: &[u8]) {
        self.0.extend_from_slice(d);
    }
    fn u32(&mut self, v: u32) {
        self.put(&v.to_le_bytes());
    }
    fn fill(&mut self, n: usize) {
        self.0.extend(std::iter::repeat(0x48).take(n));
    }
    fn zero(&mut self, n: usize) {
        self.0.extend(std::iter::repeat(0).take(n));
    }
    /// u8 value + 7 bytes (zero when written by Windows, 0x48 fill otherwise)
    fn u1a(&mut self, v: u8, zero_pad: bool) {
        self.0.push(v);
        if zero_pad {
            self.zero(7)
        } else {
            self.fill(7)
        }
    }
    fn u4a(&mut self, v: u32) {
        self.u32(v);
        self.fill(4);
    }
    /// DataAligner::WriteVarSize
    fn varsize(&mut self, d: &[u8]) {
        self.u4a(d.len() as u32);
        if !d.is_empty() {
            self.put(d);
            self.fill((8 - d.len() % 8) % 8);
        }
    }
    /// JobStore::StreamOutBSTR + padding to 8
    fn bstr(&mut self, s: &str) {
        let d: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        self.u32(d.len() as u32);
        self.put(&d);
        self.fill((8 - (d.len() + 4) % 8) % 8);
    }
    fn tstime(&mut self, t: (u8, u64)) {
        self.0.push(t.0);
        self.zero(7);
        self.put(&t.1.to_le_bytes());
    }
    /// counted string of the event trigger (u32 chars, 4 zero bytes, chars + NUL, padded)
    fn estr(&mut self, s: &str) {
        let u: Vec<u16> = s.encode_utf16().collect();
        self.u32(u.len() as u32);
        self.zero(4);
        if !u.is_empty() {
            let d: Vec<u8> = u.iter().chain(std::iter::once(&0)).flat_map(|c| c.to_le_bytes()).collect();
            self.put(&d);
            self.fill((8 - d.len() % 8) % 8);
        }
    }
}

const NO_START: (u8, u64) = (0, 0);
const NO_END: (u8, u64) = (0, u64::MAX);

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// ISO 8601 duration in seconds (months as 30 days, years as 365).
fn duration(t: &str) -> Result<u32> {
    let t = t.trim();
    let Some(mut r) = t.strip_prefix('P') else { bail!("bad duration {t}") };
    let mut secs: u64 = 0;
    let mut time = false;
    while !r.is_empty() {
        if let Some(x) = r.strip_prefix('T') {
            time = true;
            r = x;
            continue;
        }
        let e = r.find(|c: char| !c.is_ascii_digit()).with_context(|| format!("bad duration {t}"))?;
        let v: u64 = r[..e].parse().with_context(|| format!("bad duration {t}"))?;
        let unit = r.as_bytes()[e];
        secs += v * match (time, unit) {
            (false, b'Y') => 365 * 86400,
            (false, b'M') => 30 * 86400,
            (false, b'W') => 7 * 86400,
            (false, b'D') => 86400,
            (true, b'H') => 3600,
            (true, b'M') => 60,
            (true, b'S') => 1,
            _ => bail!("bad duration {t}"),
        };
        r = &r[e + 1..];
    }
    Ok(secs.min(u32::MAX as u64) as u32)
}

/// TSTIMEPERIOD (year, month, week, day, hour, minute, second) of a duration.
fn period(t: &str) -> Result<[u16; 7]> {
    let t = t.trim();
    let Some(mut r) = t.strip_prefix('P') else { bail!("bad period {t}") };
    let mut p = [0u16; 7];
    let mut time = false;
    while !r.is_empty() {
        if let Some(x) = r.strip_prefix('T') {
            time = true;
            r = x;
            continue;
        }
        let e = r.find(|c: char| !c.is_ascii_digit()).with_context(|| format!("bad period {t}"))?;
        let v: u16 = r[..e].parse()?;
        let i = match (time, r.as_bytes()[e]) {
            (false, b'Y') => 0,
            (false, b'M') => 1,
            (false, b'W') => 2,
            (false, b'D') => 3,
            (true, b'H') => 4,
            (true, b'M') => 5,
            (true, b'S') => 6,
            _ => bail!("bad period {t}"),
        };
        p[i] = v;
        r = &r[e + 1..];
    }
    Ok(p)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// StartBoundary/EndBoundary -> (localized flag, FILETIME); without zone the wall clock is kept.
fn boundary(t: &str) -> Result<(u8, u64)> {
    let t = t.trim();
    let num = |a: usize, b: usize| -> Result<i64> { t.get(a..b).and_then(|x| x.parse().ok()).with_context(|| format!("bad time {t}")) };
    let (y, mo, d, h, mi, s) = (num(0, 4)?, num(5, 7)?, num(8, 10)?, num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let mut rest = &t[19..];
    if let Some(r) = rest.strip_prefix('.') {
        rest = r.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let mut secs = (days_from_civil(y, mo, d) - days_from_civil(1601, 1, 1)) * 86400 + h * 3600 + mi * 60 + s;
    let loc = if rest.is_empty() {
        1
    } else {
        if rest != "Z" {
            let sign = if rest.starts_with('+') { 1 } else { -1 };
            let oh: i64 = rest.get(1..3).and_then(|x| x.parse().ok()).with_context(|| format!("bad zone {t}"))?;
            let om: i64 = rest.get(4..6).and_then(|x| x.parse().ok()).with_context(|| format!("bad zone {t}"))?;
            secs -= sign * (oh * 3600 + om * 60);
        }
        0
    };
    Ok((loc, (secs as u64) * 10_000_000))
}

pub fn sid_of(x: &str) -> String {
    match x.to_ascii_lowercase().as_str() {
        "nt authority\\system" | "system" | "localsystem" => "S-1-5-18".into(),
        "nt authority\\localservice" | "localservice" => "S-1-5-19".into(),
        "nt authority\\networkservice" | "networkservice" => "S-1-5-20".into(),
        _ => x.to_string(),
    }
}

/// SID string -> binary SID.
pub fn sid_bytes(s: &str) -> Result<Vec<u8>> {
    let p: Vec<&str> = s.split('-').collect();
    if p.len() < 3 || !p[0].eq_ignore_ascii_case("S") {
        bail!("bad SID {s}");
    }
    let subs: Vec<u32> = p[3..].iter().map(|x| x.parse::<u32>()).collect::<Result<_, _>>().with_context(|| format!("bad SID {s}"))?;
    let mut b = vec![p[1].parse::<u8>()?, subs.len() as u8];
    b.extend_from_slice(&p[2].parse::<u64>()?.to_be_bytes()[2..]);
    for x in subs {
        b.extend_from_slice(&x.to_le_bytes());
    }
    Ok(b)
}

const MAGIC: &[(&str, u32)] = &[
    ("WnfStateChangeTrigger", 0x6666),
    ("SessionStateChangeTrigger", 0x7777),
    ("RegistrationTrigger", 0x8888),
    ("LogonTrigger", 0xAAAA),
    ("EventTrigger", 0xCCCC),
    ("TimeTrigger", 0xDDDD),
    ("CalendarTrigger", 0xDDDD),
    ("IdleTrigger", 0xEEEE),
    ("BootTrigger", 0xFFFF),
];
const SESSION: &[(&str, u32)] = &[
    ("ConsoleConnect", 1),
    ("ConsoleDisconnect", 2),
    ("RemoteConnect", 3),
    ("RemoteDisconnect", 4),
    ("SessionLock", 7),
    ("SessionUnlock", 8),
];
const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const PRIVS: [&str; 37] = [
    "", "", "SeCreateTokenPrivilege", "SeAssignPrimaryTokenPrivilege", "SeLockMemoryPrivilege", "SeIncreaseQuotaPrivilege",
    "SeMachineAccountPrivilege", "SeTcbPrivilege", "SeSecurityPrivilege", "SeTakeOwnershipPrivilege", "SeLoadDriverPrivilege",
    "SeSystemProfilePrivilege", "SeSystemtimePrivilege", "SeProfileSingleProcessPrivilege", "SeIncreaseBasePriorityPrivilege",
    "SeCreatePagefilePrivilege", "SeCreatePermanentPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeShutdownPrivilege",
    "SeDebugPrivilege", "SeAuditPrivilege", "SeSystemEnvironmentPrivilege", "SeChangeNotifyPrivilege", "SeRemoteShutdownPrivilege",
    "SeUndockPrivilege", "SeSyncAgentPrivilege", "SeEnableDelegationPrivilege", "SeManageVolumePrivilege", "SeImpersonatePrivilege",
    "SeCreateGlobalPrivilege", "SeTrustedCredManAccessPrivilege", "SeRelabelPrivilege", "SeIncreaseWorkingSetPrivilege",
    "SeTimeZonePrivilege", "SeCreateSymbolicLinkPrivilege", "SeDelegateSessionUserImpersonatePrivilege",
];

impl<'a, 'i> Task<'a, 'i> {
    fn kids(&self, n: roxmltree::Node<'a, 'i>) -> Vec<roxmltree::Node<'a, 'i>> {
        n.children().filter(|c| c.is_element()).collect()
    }
    fn child(&self, n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
        n.children().find(|c| c.is_element() && c.tag_name().name() == name)
    }
    /// value of a child element as the scheduler reads it (XML line endings, trimmed)
    fn text(&self, n: roxmltree::Node<'a, 'i>, name: &str) -> Option<String> {
        self.child(n, name).map(|c| self.value(c))
    }
    fn value(&self, c: roxmltree::Node) -> String {
        raw_text(c, self.src).replace("\r\n", "\n").replace('\r', "\n").trim().to_string()
    }
    fn opt_text(&self, n: Option<roxmltree::Node<'a, 'i>>, name: &str) -> Option<String> {
        n.and_then(|n| self.text(n, name))
    }
    fn boolv(&self, n: Option<roxmltree::Node<'a, 'i>>, name: &str, default: bool) -> bool {
        match self.opt_text(n, name) {
            Some(t) => t.eq_ignore_ascii_case("true") || t == "1",
            None => default,
        }
    }
    fn principal(&self) -> Option<roxmltree::Node<'a, 'i>> {
        self.child(self.node, "Principals").and_then(|p| self.child(p, "Principal"))
    }
    fn principal_sid(&self) -> Option<String> {
        let pr = self.principal()?;
        self.text(pr, "UserId").or_else(|| self.text(pr, "GroupId")).map(|s| sid_of(&s))
    }

    fn user(&self, w: &mut W, sid: Option<String>) -> Result<()> {
        let Some(sid) = sid.map(|s| sid_of(&s)) else {
            w.u1a(1, false);
            return Ok(());
        };
        w.u1a(0, false);
        w.u1a(0, false);
        // SID_NAME_USE: aliases (BUILTIN) 4, well-known groups/accounts 5
        w.u4a(if sid.starts_with("S-1-5-32-") { 4 } else { 5 });
        w.varsize(&sid_bytes(&sid)?);
        w.zero(4);
        w.fill(4);
        Ok(())
    }

    fn dur_or(&self, n: Option<roxmltree::Node<'a, 'i>>, name: &str, default: u32) -> Result<u32> {
        match self.opt_text(n, name) {
            Some(t) if !t.is_empty() => duration(&t),
            _ => Ok(default),
        }
    }

    fn generic(&self, w: &mut W, t: roxmltree::Node<'a, 'i>, tid: &str) -> Result<((u8, u64), (u8, u64))> {
        let st = match self.text(t, "StartBoundary") {
            Some(s) => boundary(&s)?,
            None => NO_START,
        };
        let en = match self.text(t, "EndBoundary") {
            Some(s) => boundary(&s)?,
            None => NO_END,
        };
        w.tstime(st);
        w.tstime(en);
        let rep = self.child(t, "Repetition");
        w.u32(self.dur_or(Some(t), "Delay", 0)?);
        w.u32(self.dur_or(Some(t), "ExecutionTimeLimit", 0xFFFF_FFFF)?);
        w.u32(self.dur_or(rep, "Interval", 0)?);
        let rd = self.dur_or(rep, "Duration", 0)?;
        w.u32(rd);
        w.u32(rd);
        w.0.push(self.boolv(rep, "StopAtDurationEnd", false) as u8);
        w.zero(3);
        w.0.push(self.boolv(Some(t), "Enabled", true) as u8);
        w.zero(7);
        w.zero(8);
        w.bstr(tid);
        Ok((st, en))
    }

    fn time_trigger(&self, w: &mut W, t: roxmltree::Node<'a, 'i>, tid: &str) -> Result<((u8, u64), (u8, u64))> {
        let st = match self.text(t, "StartBoundary") {
            Some(s) => boundary(&s)?,
            None => NO_START,
        };
        let en_txt = self.text(t, "EndBoundary");
        let en = match &en_txt {
            Some(s) => boundary(s)?,
            None => NO_START,
        };
        w.tstime(st);
        w.tstime(en);
        w.tstime(NO_START);
        let rep = self.child(t, "Repetition");
        w.u32(self.dur_or(rep, "Interval", 0)?);
        w.u32(self.dur_or(rep, "Duration", 0)?);
        w.u32(self.dur_or(Some(t), "ExecutionTimeLimit", 0xFFFF_FFFF)?);
        let (mut mode, mut d1, mut d2, mut d3) = (0u32, 0u16, 0u16, 0u16);
        if let Some(sd) = self.child(t, "ScheduleByDay") {
            mode = 1;
            d1 = self.text(sd, "DaysInterval").and_then(|v| v.parse().ok()).unwrap_or(1);
        } else if let Some(sw) = self.child(t, "ScheduleByWeek") {
            mode = 2;
            d1 = self.text(sw, "WeeksInterval").and_then(|v| v.parse().ok()).unwrap_or(1);
            for x in self.child(sw, "DaysOfWeek").map(|n| self.kids(n)).unwrap_or_default() {
                if let Some(i) = DAYS.iter().position(|d| *d == x.tag_name().name()) {
                    d2 |= 1 << i;
                }
            }
        } else if let Some(sm) = self.child(t, "ScheduleByMonth") {
            mode = 3;
            let mut days = 0u32;
            for x in self.child(sm, "DaysOfMonth").map(|n| self.kids(n)).unwrap_or_default() {
                let v = self.value(x);
                days |= if v == "Last" { 1 << 31 } else { 1 << (v.parse::<u32>().context("day of month")? - 1) };
            }
            d1 = (days & 0xFFFF) as u16;
            d2 = (days >> 16) as u16;
            for x in self.child(sm, "Months").map(|n| self.kids(n)).unwrap_or_default() {
                if let Some(i) = MONTHS.iter().position(|m| *m == x.tag_name().name()) {
                    d3 |= 1 << i;
                }
            }
        } else if self.child(t, "ScheduleByMonthDayOfWeek").is_some() {
            bail!("ScheduleByMonthDayOfWeek is not supported yet");
        }
        w.u32(mode);
        for v in [d1, d2, d3, 0] {
            w.put(&v.to_le_bytes());
        }
        w.0.push(self.boolv(rep, "StopAtDurationEnd", false) as u8);
        w.0.push(self.boolv(Some(t), "Enabled", true) as u8);
        w.zero(2);
        w.zero(4);
        w.u32(self.dur_or(Some(t), "RandomDelay", 0)?);
        w.zero(4);
        w.bstr(tid);
        Ok((st, if en_txt.is_some() { en } else { NO_END }))
    }

    fn trigger(&self, w: &mut W, t: roxmltree::Node<'a, 'i>) -> Result<((u8, u64), (u8, u64))> {
        let kind = t.tag_name().name();
        let magic = MAGIC.iter().find(|(k, _)| *k == kind).map(|x| x.1).with_context(|| format!("unknown trigger {kind}"))?;
        w.u32(magic);
        w.zero(4);
        let tid = t.attribute("id").unwrap_or("");
        if kind == "TimeTrigger" || kind == "CalendarTrigger" {
            return self.time_trigger(w, t, tid);
        }
        let b = self.generic(w, t, tid)?;
        match kind {
            "WnfStateChangeTrigger" => {
                let state = self.text(t, "StateName").context("WNF trigger without StateName")?;
                w.put(&hex(&state)?);
                let data = match self.text(t, "Data") {
                    Some(d) if !d.is_empty() => hex(&d)?,
                    _ => Vec::new(),
                };
                w.u32(data.len() as u32);
                w.u32(self.text(t, "DataOffset").and_then(|v| v.parse().ok()).unwrap_or(0));
                w.put(&data);
            }
            "SessionStateChangeTrigger" => {
                let s = self.text(t, "StateChange").unwrap_or_default();
                w.u32(SESSION.iter().find(|(k, _)| *k == s).map(|x| x.1).with_context(|| format!("unknown session state {s}"))?);
                w.zero(4);
                self.user(w, self.text(t, "UserId"))?;
            }
            "LogonTrigger" => self.user(w, self.text(t, "UserId"))?,
            "EventTrigger" => {
                w.estr(&self.text(t, "Subscription").unwrap_or_default());
                w.u32(0);
                w.u32(0);
                w.estr("");
                let vq = self.child(t, "ValueQueries").map(|n| self.kids(n)).unwrap_or_default();
                w.u32(vq.len() as u32);
                w.zero(4);
                for q in vq {
                    w.estr(q.attribute("name").unwrap_or(""));
                    w.estr(&self.value(q));
                }
            }
            _ => {}
        }
        Ok(b)
    }

    fn job_flags(&self) -> u32 {
        let s = self.child(self.node, "Settings");
        let idle = s.and_then(|s| self.child(s, "IdleSettings"));
        let pr = self.principal();
        let mut f = 0u32;
        let set = |f: &mut u32, b: bool, bit: u32| {
            if b {
                *f |= bit
            }
        };
        set(&mut f, self.boolv(s, "RunOnlyIfIdle", false), 0x2);
        set(&mut f, self.boolv(idle, "RestartOnIdle", false), 0x4);
        set(&mut f, self.boolv(idle, "StopOnIdleEnd", true), 0x8);
        set(&mut f, self.boolv(s, "DisallowStartIfOnBatteries", true), 0x10);
        set(&mut f, self.boolv(s, "StopIfGoingOnBatteries", true), 0x20);
        set(&mut f, self.boolv(s, "StartWhenAvailable", false), 0x40);
        set(&mut f, self.boolv(s, "RunOnlyIfNetworkAvailable", false), 0x80);
        set(&mut f, self.boolv(s, "AllowStartOnDemand", true), 0x100);
        set(&mut f, self.boolv(s, "WakeToRun", false), 0x200);
        f |= match self.opt_text(s, "MultipleInstancesPolicy").as_deref() {
            Some("Parallel") => 0x400,
            Some("StopExisting") => 0x800,
            Some("Queue") => 0x1000,
            _ => 0x2000,
        };
        set(&mut f, self.boolv(s, "Enabled", true), 0x40_0000);
        set(&mut f, self.boolv(s, "Hidden", false), 0x80_0000);
        set(&mut f, self.opt_text(pr, "RunLevel").as_deref() == Some("HighestAvailable"), 0x100_0000);
        match self.principal_sid().as_deref() {
            Some("S-1-5-18" | "S-1-5-19" | "S-1-5-20") => f |= 0x2_0000,
            _ if self.opt_text(pr, "GroupId").is_some() => f |= 0x8000,
            _ => {}
        }
        f |= 0x200_0000;
        set(&mut f, self.boolv(s, "DisallowStartOnRemoteAppSession", false), 0x400_0000);
        set(&mut f, self.boolv(s, "AllowHardTerminate", true), 0x4000_0000);
        f
    }

    fn opt_settings(&self, w: &mut W) -> Result<()> {
        let s = self.child(self.node, "Settings");
        let idle = s.and_then(|s| self.child(s, "IdleSettings"));
        let mut v = [0u32, 0xFFFF_FFFF, 0x3F480, 0xFFFF_FFFF, 7, 0, 0];
        if let Some(t) = self.opt_text(idle, "Duration") {
            v[0] = duration(&t)?;
        }
        if let Some(t) = self.opt_text(idle, "WaitTimeout") {
            v[1] = duration(&t)?;
        }
        if let Some(t) = self.opt_text(s, "ExecutionTimeLimit") {
            v[2] = duration(&t)?;
        }
        if let Some(t) = self.opt_text(s, "DeleteExpiredTaskAfter") {
            v[3] = duration(&t)?;
        }
        if let Some(t) = self.opt_text(s, "Priority") {
            v[4] = t.parse().context("Priority")?;
        }
        let rf = s.and_then(|s| self.child(s, "RestartOnFailure"));
        if let Some(rf) = rf {
            v[5] = duration(&self.text(rf, "Interval").unwrap_or_default())?;
            v[6] = self.text(rf, "Count").and_then(|c| c.parse().ok()).unwrap_or(0);
        }
        let mut privs = 0u64;
        if let Some(rp) = self.principal().and_then(|p| self.child(p, "RequiredPrivileges")) {
            for p in self.kids(rp) {
                let n = self.value(p);
                let i = PRIVS.iter().position(|x| x.eq_ignore_ascii_case(&n)).with_context(|| format!("unknown privilege {n}"))?;
                privs |= 1 << i;
            }
        }
        let ms = s.and_then(|s| self.child(s, "MaintenanceSettings"));
        let present = self.opt_text(idle, "Duration").is_some()
            || self.opt_text(idle, "WaitTimeout").is_some()
            || ["ExecutionTimeLimit", "DeleteExpiredTaskAfter", "Priority", "RestartOnFailure", "NetworkSettings", "MaintenanceSettings"]
                .iter()
                .any(|n| s.and_then(|s| self.child(s, n)).is_some())
            || privs != 0;
        if !present {
            w.zero(4);
            w.fill(4);
            return Ok(());
        }
        let size: u32 = if ms.is_some() {
            0x58
        } else if privs != 0 {
            0x38
        } else {
            0x2C
        };
        w.u4a(size);
        for x in v {
            w.u32(x);
        }
        w.zero(16);
        if size > 0x2C {
            w.zero(4);
            w.put(&privs.to_le_bytes());
        }
        if let Some(ms) = ms {
            for name in ["Period", "Deadline"] {
                for x in period(&self.text(ms, name).unwrap_or_else(|| "P0D".into()))? {
                    w.put(&x.to_le_bytes());
                }
            }
            w.0.push(self.boolv(Some(ms), "Exclusive", false) as u8);
            w.zero(3);
        }
        w.fill(((8 - size % 8) % 8) as usize);
        Ok(())
    }

    fn triggers(&self, crc: u32) -> Result<Vec<u8>> {
        let mut tw = W::default();
        let mut bounds = Vec::new();
        for t in self.child(self.node, "Triggers").map(|n| self.kids(n)).unwrap_or_default() {
            bounds.push(self.trigger(&mut tw, t)?);
        }
        let mut w = W::default();
        w.u1a(0x17, true);
        w.tstime(bounds.iter().map(|b| b.0).min_by_key(|x| x.1).unwrap_or(NO_END));
        w.tstime(bounds.iter().map(|b| b.1).max_by_key(|x| x.1).unwrap_or(NO_START));
        w.u4a(self.job_flags());
        w.u4a(crc);
        let pr = self.principal();
        let pid = pr.and_then(|p| p.attribute("id")).unwrap_or("");
        if pid.is_empty() {
            w.varsize(&[]);
        } else {
            w.varsize(&utf16(&format!("{pid}\0")));
        }
        w.zero(4);
        w.fill(4);
        self.user(&mut w, self.principal_sid())?;
        self.opt_settings(&mut w)?;
        w.put(&tw.0);
        Ok(w.0)
    }

    fn actions(&self) -> Result<Vec<u8>> {
        let a = self.child(self.node, "Actions").context("task without Actions")?;
        let mut out = 3u16.to_le_bytes().to_vec();
        let bs = |out: &mut Vec<u8>, s: &str| {
            let d = utf16(s);
            out.extend_from_slice(&(d.len() as u32).to_le_bytes());
            out.extend_from_slice(&d);
        };
        bs(&mut out, a.attribute("Context").unwrap_or("").trim());
        for x in self.kids(a) {
            let id = x.attribute("id").unwrap_or("");
            match x.tag_name().name() {
                "Exec" => {
                    out.extend_from_slice(&0x6666u16.to_le_bytes());
                    bs(&mut out, id);
                    for n in ["Command", "Arguments", "WorkingDirectory"] {
                        bs(&mut out, &self.text(x, n).unwrap_or_default());
                    }
                    out.extend_from_slice(&0u16.to_le_bytes());
                }
                "ComHandler" => {
                    out.extend_from_slice(&0x7777u16.to_le_bytes());
                    bs(&mut out, id);
                    let clsid = uuid::Uuid::parse_str(self.text(x, "ClassId").unwrap_or_default().trim_matches(|c| c == '{' || c == '}'))
                        .context("ComHandler ClassId")?;
                    out.extend_from_slice(&clsid.to_bytes_le());
                    bs(&mut out, &self.text(x, "Data").unwrap_or_default());
                }
                other => bail!("task action {other} is not supported"),
            }
        }
        Ok(out)
    }
}

fn hex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        bail!("bad hex {s}");
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).with_context(|| format!("bad hex {s}"))).collect()
}

// ---------------------------------------------------------------------------------------------
// Security descriptors (SDDL + RtlNewSecurityObjectEx inheritance as used for TaskCache\Tree\SD)

const ALIAS: &[(&str, &str)] = &[
    ("AU", "S-1-5-11"), ("SY", "S-1-5-18"), ("BA", "S-1-5-32-544"), ("BU", "S-1-5-32-545"), ("LS", "S-1-5-19"),
    ("NS", "S-1-5-20"), ("SU", "S-1-5-6"), ("IU", "S-1-5-4"), ("WD", "S-1-1-0"), ("CO", "S-1-3-0"), ("CG", "S-1-3-1"),
    ("AC", "S-1-15-2-1"), ("BG", "S-1-5-32-546"), ("NU", "S-1-5-2"), ("BO", "S-1-5-32-551"), ("PU", "S-1-5-32-547"),
    ("SO", "S-1-5-32-549"), ("AO", "S-1-5-32-548"), ("RD", "S-1-5-32-555"), ("NO", "S-1-5-32-556"), ("MU", "S-1-5-32-558"),
    ("LU", "S-1-5-32-559"), ("IS", "S-1-5-32-568"), ("OW", "S-1-3-4"), ("RC", "S-1-5-12"), ("AN", "S-1-5-7"), ("ED", "S-1-5-9"),
    ("PS", "S-1-5-10"), ("LW", "S-1-16-4096"), ("ME", "S-1-16-8192"), ("HI", "S-1-16-12288"), ("SI", "S-1-16-16384"),
    ("ER", "S-1-5-32-573"), ("RA", "S-1-5-32-575"), ("RM", "S-1-5-32-580"),
    // remaining well-known (non-domain) aliases of the Windows SDDL table
    ("AA", "S-1-5-32-579"), ("AS", "S-1-18-1"), ("CD", "S-1-5-32-574"), ("CY", "S-1-5-32-569"), ("ES", "S-1-5-32-576"),
    ("HA", "S-1-5-32-578"), ("MP", "S-1-16-8448"), ("MS", "S-1-5-32-577"), ("PO", "S-1-5-32-550"), ("RE", "S-1-5-32-552"),
    ("RU", "S-1-5-32-554"), ("SS", "S-1-18-2"), ("UD", "S-1-5-84-0-0-0-0-0"), ("WR", "S-1-5-33"),
];
const RIGHTS: &[(&str, u32)] = &[
    ("GA", 0x1000_0000), ("GR", 0x8000_0000), ("GW", 0x4000_0000), ("GX", 0x2000_0000), ("FA", 0x1F01FF), ("FR", 0x120089),
    ("FW", 0x120116), ("FX", 0x1200A0), ("KA", 0xF003F), ("KR", 0x20019), ("KW", 0x20006), ("KX", 0x20019), ("RC", 0x20000),
    ("SD", 0x10000), ("WD", 0x40000), ("WO", 0x80000), ("RP", 0x10), ("WP", 0x20), ("CC", 0x1), ("DC", 0x2), ("LC", 0x4),
    ("SW", 0x8), ("LO", 0x80), ("DT", 0x40), ("CR", 0x100),
];
const ACE_FLAGS: &[(&str, u8)] = &[("OI", 0x1), ("CI", 0x2), ("NP", 0x4), ("IO", 0x8), ("ID", 0x10), ("SA", 0x40), ("FA", 0x80)];
/// generic mapping of tasks (read, write, execute, all)
const MAP: [u32; 4] = [0x120089, 0x120116, 0x1200A0, 0x1F01FF];

#[derive(Clone, PartialEq, Debug)]
struct Ace {
    kind: u8,
    flags: u8,
    mask: u32,
    sid: Vec<u8>,
}

#[derive(Default)]
struct Sddl {
    owner: Option<String>,
    group: Option<String>,
    dacl: Option<(String, Vec<(u8, u8, u32, String)>)>,
    sacl: Option<(String, Vec<(u8, u8, u32, String)>)>,
}

fn sid_alias(s: &str) -> Result<Vec<u8>> {
    match ALIAS.iter().find(|(a, _)| *a == s) {
        Some((_, sid)) => sid_bytes(sid),
        None if s.len() == 2 => bail!("SDDL SID alias {s} is not supported"),
        None => sid_bytes(s),
    }
}

fn parse_sddl(s: &str) -> Result<Sddl> {
    let mut out = Sddl::default();
    let b = s.trim();
    // split into O:/G:/D:/S: parts (a part ends where the next "X:" starts outside parentheses)
    let mut parts: Vec<(char, String)> = Vec::new();
    let mut depth = 0;
    let chars: Vec<char> = b.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if depth == 0 && i + 1 < chars.len() && chars[i + 1] == ':' && "OGDS".contains(c) {
            parts.push((c, String::new()));
            i += 2;
            continue;
        }
        if c == '(' {
            // a stray extra "(" (tolerated by Windows) does not open a level
            if depth != 0 || chars.get(i + 1) != Some(&'(') {
                depth += 1;
            }
        } else if c == ')' {
            depth -= 1;
        }
        match parts.last_mut() {
            Some(p) => p.1.push(c),
            None => bail!("bad SDDL {s}"),
        }
        i += 1;
    }
    for (k, v) in parts {
        match k {
            'O' => out.owner = Some(v),
            'G' => out.group = Some(v),
            _ => {
                let fl: String = v.chars().take_while(|c| *c != '(').collect();
                let mut aces = Vec::new();
                for a in ace_groups(&v[fl.len()..]) {
                    let f: Vec<&str> = a.splitn(7, ';').collect();
                    if f.len() < 6 {
                        bail!("bad ACE {a} in {s}");
                    }
                    let kind = match f[0] {
                        "A" => 0,
                        "D" => 1,
                        "AU" => 2,
                        "XA" => 9,
                        "XD" => 10,
                        "XU" => 13,
                        x => bail!("ACE type {x} is not supported"),
                    };
                    let mut flags = 0u8;
                    for j in (0..f[1].len()).step_by(2) {
                        let t = &f[1][j..(j + 2).min(f[1].len())];
                        flags |= ACE_FLAGS.iter().find(|(n, _)| *n == t).with_context(|| format!("ACE flag {t}"))?.1;
                    }
                    let mut r = f[2];
                    let mut mask = 0u32;
                    if let Some(p) = r.find("0x").or_else(|| r.find("0X")) {
                        mask = u32::from_str_radix(&r[p + 2..], 16).with_context(|| format!("ACE rights {r}"))?;
                        r = &r[..p];
                    }
                    for j in (0..r.len()).step_by(2) {
                        let t = &r[j..(j + 2).min(r.len())];
                        mask |= RIGHTS.iter().find(|(n, _)| *n == t).with_context(|| format!("ACE right {t}"))?.1;
                    }
                    // callback ACEs carry their condition after the SID (see ace_sid)
                    let sid = match f.get(6) {
                        Some(c) if kind >= 9 => format!("{}\u{1}{}", f[5], c),
                        _ => f[5].to_string(),
                    };
                    aces.push((kind, flags, mask, sid));
                }
                if k == 'D' {
                    out.dacl = Some((fl, aces));
                } else {
                    out.sacl = Some((fl, aces));
                }
            }
        }
    }
    Ok(out)
}

fn gmap(mask: u32, keep: u32) -> u32 {
    let mut m = mask & !0xF000_0000;
    for (bit, i) in [(0x8000_0000u32, 0), (0x4000_0000, 1), (0x2000_0000, 2), (0x1000_0000, 3)] {
        if mask & bit != 0 {
            m |= MAP[i];
        }
    }
    m & (MAP[3] | keep)
}

fn acl_bytes(aces: &[Ace]) -> Vec<u8> {
    let mut body = Vec::new();
    for a in aces {
        body.push(a.kind);
        body.push(a.flags);
        body.extend_from_slice(&((8 + a.sid.len()) as u16).to_le_bytes());
        body.extend_from_slice(&a.mask.to_le_bytes());
        body.extend_from_slice(&a.sid);
    }
    let mut out = vec![2, 0];
    out.extend_from_slice(&((8 + body.len()) as u16).to_le_bytes());
    out.extend_from_slice(&(aces.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend(body);
    out
}

fn dacl_of(sd: &[u8]) -> Vec<Ace> {
    let mut out = Vec::new();
    let Some(off) = sd.get(16..20).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize) else { return out };
    if off == 0 || off + 8 > sd.len() {
        return out;
    }
    let cnt = u16::from_le_bytes([sd[off + 4], sd[off + 5]]) as usize;
    let mut p = off + 8;
    for _ in 0..cnt {
        if p + 8 > sd.len() {
            break;
        }
        let sz = u16::from_le_bytes([sd[p + 2], sd[p + 3]]) as usize;
        if sz < 8 || p + sz > sd.len() {
            break;
        }
        out.push(Ace { kind: sd[p], flags: sd[p + 1], mask: u32::from_le_bytes([sd[p + 4], sd[p + 5], sd[p + 6], sd[p + 7]]), sid: sd[p + 8..p + sz].to_vec() });
        p += sz;
    }
    out
}

/// Security descriptor of a new TaskCache entry: RtlNewSecurityObjectEx(parent, creator = SDDL,
/// auto-inherit) with owner/group from the creating token (SYSTEM under DISM). `container` is
/// for new Tree folders (inheritance rules of Windows, not verified against DISM yet).
pub fn new_object_sd(sddl: Option<&str>, parent: Option<&[u8]>, owner: &str, group: &str, container: bool) -> Result<Vec<u8>> {
    let c = match sddl {
        Some(s) if !s.trim().is_empty() => parse_sddl(s)?,
        _ => Sddl::default(),
    };
    let own = sid_alias(c.owner.as_deref().unwrap_or(owner))?;
    let grp = sid_alias(c.group.as_deref().unwrap_or(group))?;
    let co = sid_bytes("S-1-3-0")?;
    let cg = sid_bytes("S-1-3-1")?;
    let mut ctl: u16 = 0x8000 | 0x800 | 0x400 | 0x4;
    let explicit_of = |aces: &[(u8, u8, u32, String)], keep: u32| -> Result<Vec<Ace>> {
        let mut v = Vec::new();
        for (k, f, m, s) in aces {
            if f & 0x10 != 0 || (!container && f & 0x8 != 0) {
                continue;
            }
            let flags = if container { *f } else { f & 0xC0 };
            let mask = if container && f & 0x8 != 0 { *m } else { gmap(*m, keep) };
            v.push(Ace { kind: *k, flags, mask, sid: ace_sid(s)? });
        }
        Ok(v)
    };
    let mut protected = false;
    let mut aces = Vec::new();
    if let Some((fl, a)) = &c.dacl {
        protected = fl.contains('P');
        aces = explicit_of(a, 0)?;
    }
    if !protected {
        for a in parent.map(dacl_of).unwrap_or_default() {
            let (oi, ci, np) = (a.flags & 1 != 0, a.flags & 2 != 0, a.flags & 4 != 0);
            let subst = |sid: &Vec<u8>| -> Vec<u8> {
                if *sid == co {
                    own.clone()
                } else if *sid == cg {
                    grp.clone()
                } else {
                    sid.clone()
                }
            };
            if !container {
                if oi {
                    aces.push(Ace { kind: a.kind, flags: 0x10, mask: gmap(a.mask, 0), sid: subst(&a.sid) });
                }
            } else if ci {
                if np {
                    aces.push(Ace { kind: a.kind, flags: 0x10, mask: gmap(a.mask, 0), sid: subst(&a.sid) });
                } else if a.mask & 0xF000_0000 != 0 || a.sid == co || a.sid == cg {
                    // effective copy plus an inherit-only copy that keeps the generic form; the
                    // effective copy is left out when an effective ACE with the same rights for the
                    // same SID is inherited already (TaskCache folders below Microsoft\Windows:
                    // CREATOR OWNER -> SYSTEM, which has 0x1F01FF; DISM 24H2 Hotpatch, WindowsAI, ...)
                    let eff = Ace { kind: a.kind, flags: 0x10, mask: gmap(a.mask, 0), sid: subst(&a.sid) };
                    if !aces.iter().any(|x| x.kind == eff.kind && x.mask == eff.mask && x.sid == eff.sid && x.flags & 0x10 != 0 && x.flags & 0x8 == 0) {
                        aces.push(eff);
                    }
                    aces.push(Ace { kind: a.kind, flags: (a.flags & 0x3) | 0x8 | 0x10, mask: a.mask, sid: a.sid.clone() });
                } else {
                    aces.push(Ace { kind: a.kind, flags: (a.flags & 0x3) | 0x10, mask: a.mask, sid: a.sid.clone() });
                }
            } else if oi && !np {
                aces.push(Ace { kind: a.kind, flags: 0x1 | 0x8 | 0x10, mask: a.mask, sid: a.sid.clone() });
            }
        }
    }
    if protected {
        ctl |= 0x1000;
    }
    let mut sacl = Vec::new();
    if let Some((fl, a)) = &c.sacl {
        ctl |= 0x10;
        if fl.contains('P') {
            ctl |= 0x2000;
        }
        sacl = acl_bytes(&explicit_of(a, 0x100_0000)?);
    }
    let dacl = acl_bytes(&aces);
    let h = 20u32;
    let mut sd = vec![1u8, 0];
    sd.extend_from_slice(&ctl.to_le_bytes());
    let (ls, ld, lo) = (sacl.len() as u32, dacl.len() as u32, own.len() as u32);
    for v in [h + ls + ld, h + ls + ld + lo, if sacl.is_empty() { 0 } else { h }, h + ls] {
        sd.extend_from_slice(&v.to_le_bytes());
    }
    sd.extend(sacl);
    sd.extend(dacl);
    sd.extend(own);
    sd.extend(grp);
    Ok(sd)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BITLOCKER: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v3"><taskScheduler>
    <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
      <RegistrationInfo>
        <URI>\Microsoft\Windows\BitLocker\BitLocker PIN Protector Required</URI>
        <SecurityDescriptor>D:P(A;;FRFX;;;AU)(A;;FA;;;SY)</SecurityDescriptor>
      </RegistrationInfo>
      <Triggers>
        <WnfStateChangeTrigger>
          <StateName>7580bca32b188341</StateName>
        </WnfStateChangeTrigger>
      </Triggers>
      <Principals>
        <Principal id="Users">
          <GroupId>S-1-5-4</GroupId>
          <RunLevel>LeastPrivilege</RunLevel>
        </Principal>
      </Principals>
      <Settings>
        <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
        <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
        <StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>
        <AllowHardTerminate>true</AllowHardTerminate>
        <StartWhenAvailable>false</StartWhenAvailable>
        <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
        <IdleSettings>
          <StopOnIdleEnd>true</StopOnIdleEnd>
          <RestartOnIdle>false</RestartOnIdle>
        </IdleSettings>
        <AllowStartOnDemand>true</AllowStartOnDemand>
        <Enabled>true</Enabled>
        <Hidden>false</Hidden>
        <RunOnlyIfIdle>false</RunOnlyIfIdle>
        <DisallowStartOnRemoteAppSession>false</DisallowStartOnRemoteAppSession>
        <UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>
        <WakeToRun>false</WakeToRun>
        <ExecutionTimeLimit>PT72H</ExecutionTimeLimit>
        <Priority>7</Priority>
      </Settings>
      <Actions Context="Users">
        <ComHandler>
          <ClassId>{492efed4-8549-4b30-a53e-7bd4560e954c}</ClassId>
          <Data>BitLockerPinRequired</Data>
        </ComHandler>
      </Actions>
    </Task>
</taskScheduler></assembly>"#;

    #[test]
    fn bitlocker_task_matches_dism() {
        let t = &manifest_tasks(BITLOCKER).unwrap()[0];
        // values of the DISM reference image
        assert_eq!(hexs(&t.hash), "af0818dac51062f675bf763e84b81f5561f68f04c661e3f58cbe3240ec8c114f");
        assert_eq!(&t.triggers[0x28..0x2C], &0x4240a128u32.to_le_bytes());
        assert_eq!(&t.triggers[0x30..0x34], &0x6387d96bu32.to_le_bytes());
        assert_eq!(
            hexs(&t.actions),
            "03000a00000055007300650072007300777700000000d4fe2e494985304ba53e7bd4560e954c280000004200690074004c006f0063006b0065007200500069006e0052006500710075006900720065006400"
        );
        assert_eq!(t.index, 3);
        let sd = new_object_sd(t.sddl.as_deref(), None, "S-1-5-18", "S-1-5-18", false).unwrap();
        assert_eq!(sd.len(), 92);
        assert_eq!(&sd[..4], &[1, 0, 0x04, 0x9c]);
    }

    fn hexs(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

/// Self-relative security descriptor of a service (`Services\<svc>\Security\Security`) from the
/// manifest SDDL, as the service installer writes it: generic rights mapped with the service
/// mapping (read 0x2008d, write 0x20002, execute 0x20170, all 0xf01ff) except on inherit-only ACEs,
/// owner and group SYSTEM unless given, layout header, SACL, DACL, owner, group.
pub fn service_sd(sddl: &str) -> Result<Vec<u8>> {
    const SMAP: [u32; 4] = [0x2008d, 0x20002, 0x20170, 0xf01ff];
    let map = |mask: u32, flags: u8| -> u32 {
        if flags & 0x8 != 0 {
            return mask;
        }
        let mut m = mask & !0xF000_0000;
        for (bit, i) in [(0x8000_0000u32, 0), (0x4000_0000, 1), (0x2000_0000, 2), (0x1000_0000, 3)] {
            if mask & bit != 0 {
                m |= SMAP[i];
            }
        }
        // only service rights survive (SYNCHRONIZE and other bits are dropped)
        m & SMAP[3]
    };
    let c = parse_sddl(sddl)?;
    let own = sid_alias(c.owner.as_deref().unwrap_or("SY"))?;
    let grp = sid_alias(c.group.as_deref().unwrap_or("SY"))?;
    let mut ctl: u16 = 0x8000;
    let acl = |aces: &[(u8, u8, u32, String)]| -> Result<Vec<u8>> {
        let v: Vec<Ace> = aces.iter().map(|(k, f, m, s)| Ok(Ace { kind: *k, flags: *f, mask: map(*m, *f), sid: ace_sid(s)? })).collect::<Result<_>>()?;
        Ok(acl_bytes(&v))
    };
    let sacl = match &c.sacl {
        Some((fl, a)) => {
            ctl |= 0x10;
            if fl.contains('P') {
                ctl |= 0x2000;
            }
            if fl.contains("AR") {
                ctl |= 0x200;
            }
            if fl.contains("AI") {
                ctl |= 0x800;
            }
            Some(acl(a)?)
        }
        None => None,
    };
    let dacl = match &c.dacl {
        Some((fl, a)) => {
            ctl |= 0x4;
            if fl.contains('P') {
                ctl |= 0x1000;
            }
            if fl.contains("AR") {
                ctl |= 0x100;
            }
            if fl.contains("AI") {
                ctl |= 0x400;
            }
            Some(acl(a)?)
        }
        None => None,
    };
    let mut out = vec![1u8, 0];
    out.extend_from_slice(&ctl.to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);
    let put = |out: &mut Vec<u8>, at: usize, data: &[u8]| {
        let off = out.len() as u32;
        out[at..at + 4].copy_from_slice(&off.to_le_bytes());
        out.extend_from_slice(data);
    };
    if let Some(s) = &sacl {
        put(&mut out, 12, s);
    }
    if let Some(d) = &dacl {
        put(&mut out, 16, d);
    }
    put(&mut out, 4, &own);
    put(&mut out, 8, &grp);
    Ok(out)
}

/// Self-relative security descriptor of an SDDL string without any rights mapping (generic
/// rights stay generic), owner and group only when the SDDL names them: the form PnP stores for
/// a device's Security property (DEVPKEY_Device_Security).
pub fn plain_sd(sddl: &str) -> Result<Vec<u8>> {
    let c = parse_sddl(sddl)?;
    let mut ctl: u16 = 0x8000;
    let acl = |aces: &[(u8, u8, u32, String)]| -> Result<Vec<u8>> {
        let v: Vec<Ace> = aces.iter().map(|(k, f, m, s)| Ok(Ace { kind: *k, flags: *f, mask: *m, sid: ace_sid(s)? })).collect::<Result<_>>()?;
        Ok(acl_bytes(&v))
    };
    let mut part = |acl_part: &Option<(String, Vec<(u8, u8, u32, String)>)>, present: u16, prot: u16, ar: u16, ai: u16| -> Result<Option<Vec<u8>>> {
        let Some((fl, a)) = acl_part else { return Ok(None) };
        ctl |= present;
        if fl.contains('P') {
            ctl |= prot;
        }
        if fl.contains("AR") {
            ctl |= ar;
        }
        if fl.contains("AI") {
            ctl |= ai;
        }
        Ok(Some(acl(a)?))
    };
    let sacl = part(&c.sacl, 0x10, 0x2000, 0x200, 0x800)?;
    let dacl = part(&c.dacl, 0x4, 0x1000, 0x100, 0x400)?;
    let mut out = vec![1u8, 0];
    out.extend_from_slice(&ctl.to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);
    let put = |out: &mut Vec<u8>, at: usize, data: &[u8]| {
        let off = out.len() as u32;
        out[at..at + 4].copy_from_slice(&off.to_le_bytes());
        out.extend_from_slice(data);
    };
    if let Some(s) = &sacl {
        put(&mut out, 12, s);
    }
    if let Some(d) = &dacl {
        put(&mut out, 16, d);
    }
    if let Some(o) = &c.owner {
        put(&mut out, 4, &sid_alias(o)?);
    }
    if let Some(g) = &c.group {
        put(&mut out, 8, &sid_alias(g)?);
    }
    Ok(out)
}

/// The top-level "(…)" ACE strings of an ACL part (nested parentheses of conditions kept; a stray
/// extra "(" before an ACE, tolerated by Windows, is skipped).
fn ace_groups(s: &str) -> Vec<String> {
    let c: Vec<char> = s.chars().collect();
    let (mut out, mut cur, mut depth) = (Vec::new(), String::new(), 0i32);
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if depth == 0 {
            if ch == '(' && c.get(i + 1) != Some(&'(') {
                depth = 1;
                cur.clear();
            }
        } else if ch == '(' {
            depth += 1;
            cur.push(ch);
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 {
                out.push(cur.clone());
            } else {
                cur.push(ch);
            }
        } else {
            cur.push(ch);
        }
        i += 1;
    }
    out
}

/// SID bytes of an ACE; for callback ACEs ("SID\x01condition") followed by the binary condition
/// ("artx" + postfix tokens, MS-DTYP 2.4.4.17), padded to 4 bytes.
fn ace_sid(s: &str) -> Result<Vec<u8>> {
    let Some((sid, cond)) = s.split_once('\u{1}') else { return sid_alias(s) };
    let mut out = sid_alias(sid)?;
    out.extend_from_slice(b"artx");
    let toks = cond_tokens(cond)?;
    let mut pos = 0;
    cond_or(&toks, &mut pos, &mut out)?;
    if pos != toks.len() {
        bail!("unparsed condition {cond}");
    }
    while out.len() % 4 != 0 {
        out.push(0);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
enum CondTok {
    Open,
    Close,
    Not,
    And,
    Or,
    Word(String),
    Str(String),
}

fn cond_tokens(s: &str) -> Result<Vec<CondTok>> {
    let s = s.replace("&quot;", "\"");
    let c: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            ' ' | '\t' => i += 1,
            '(' => {
                out.push(CondTok::Open);
                i += 1
            }
            ')' => {
                out.push(CondTok::Close);
                i += 1
            }
            '!' if c.get(i + 1) != Some(&'=') => {
                out.push(CondTok::Not);
                i += 1
            }
            '&' if c.get(i + 1) == Some(&'&') => {
                out.push(CondTok::And);
                i += 2
            }
            '|' if c.get(i + 1) == Some(&'|') => {
                out.push(CondTok::Or);
                i += 2
            }
            '"' => {
                let end = c[i + 1..].iter().position(|&x| x == '"').map(|p| i + 1 + p).ok_or_else(|| anyhow::anyhow!("unterminated string in condition {s}"))?;
                out.push(CondTok::Str(c[i + 1..end].iter().collect()));
                i = end + 1;
            }
            _ => {
                let start = i;
                while i < c.len() && !" \t()!&|\"".contains(c[i]) {
                    i += 1;
                }
                out.push(CondTok::Word(c[start..i].iter().collect()));
            }
        }
    }
    Ok(out)
}

fn cond_push_name(out: &mut Vec<u8>, tag: u8, name: &str) {
    let u: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    out.push(tag);
    out.extend_from_slice(&(u.len() as u32).to_le_bytes());
    out.extend_from_slice(&u);
}

fn cond_or(t: &[CondTok], p: &mut usize, out: &mut Vec<u8>) -> Result<()> {
    cond_and(t, p, out)?;
    while t.get(*p) == Some(&CondTok::Or) {
        *p += 1;
        cond_and(t, p, out)?;
        out.push(0xa1);
    }
    Ok(())
}

fn cond_and(t: &[CondTok], p: &mut usize, out: &mut Vec<u8>) -> Result<()> {
    cond_unary(t, p, out)?;
    while t.get(*p) == Some(&CondTok::And) {
        *p += 1;
        cond_unary(t, p, out)?;
        out.push(0xa0);
    }
    Ok(())
}

fn cond_unary(t: &[CondTok], p: &mut usize, out: &mut Vec<u8>) -> Result<()> {
    match t.get(*p) {
        Some(CondTok::Not) => {
            *p += 1;
            cond_unary(t, p, out)?;
            out.push(0xa2);
        }
        Some(CondTok::Open) => {
            *p += 1;
            cond_or(t, p, out)?;
            if t.get(*p) != Some(&CondTok::Close) {
                bail!("missing ) in condition");
            }
            *p += 1;
        }
        Some(CondTok::Word(w)) if w.eq_ignore_ascii_case("exists") => {
            *p += 1;
            let Some(CondTok::Word(a)) = t.get(*p) else { bail!("exists without attribute") };
            cond_push_name(out, 0xf8, a);
            *p += 1;
            out.push(0x87);
        }
        Some(CondTok::Word(a)) => {
            cond_push_name(out, 0xf8, a);
            *p += 1;
            // relational operators with a literal operand
            if let Some(CondTok::Word(op)) = t.get(*p) {
                let code = match op.to_ascii_lowercase().as_str() {
                    "contains" => 0x86,
                    "any_of" => 0x88,
                    "==" => 0x80,
                    "!=" => 0x81,
                    _ => bail!("condition operator {op} is not supported"),
                };
                *p += 1;
                match t.get(*p) {
                    Some(CondTok::Str(v)) => cond_push_name(out, 0x10, v),
                    other => bail!("condition operand {other:?} is not supported"),
                }
                *p += 1;
                out.push(code);
            }
        }
        other => bail!("unexpected {other:?} in condition"),
    }
    Ok(())
}

#[cfg(test)]
mod service_sd_tests {
    #[test]
    fn conditional_aces_match_dism() {
        // lfsvc (geolocation service): conditional ACEs "(!(WIN://ISMULTISESSIONSKU))"
        let sddl = r#"O:SYG:SYD:(A;;GRCR;;;IU)(A;;GRCR;;;SU)(A;;0x111FFFFF;;;SY)(A;;0x111FFFFF;;;BA)(A;;RPLC;;;S-1-15-3-1024-2158456844-3754929254-744589270-3611187126-2481208986-30837703-3416168463-2437063433)(A;;RPLC;;;IU)(A;;RPLC;;;S-1-5-32-2158456844-3754929254-744589270-3611187126-2481208986-30837703-3416168463-2437063433)(XA;;RPWPLC;;;S-1-15-3-1024-3842824567-178914259-466740046-159386189-4235713590-3349026085-1947878110-3889710422;(!(WIN://ISMULTISESSIONSKU)))(XA;;RPWPLC;;;IU;(!(WIN://ISMULTISESSIONSKU)))(XA;;RPWPLC;;;S-1-5-32-3842824567-178914259-466740046-159386189-4235713590-3349026085-1947878110-3889710422;(!(WIN://ISMULTISESSIONSKU)))"#;
        let want = "0100048018020000240200000000000014000000020004020a000000000014008d010200010100000000000504000000000014008d01020001010000000000050600000000001400ff010f0001010000000000051200000000001800ff010f00010200000000000520000000200200000000380014000000010a00000000000f03000000000400000c70a78066accfdfd687612cb6573ed79a3ee493c78bd6010f989ecb09a34291000014001400000001010000000000050400000000003400140000000109000000000005200000000c70a78066accfdfd687612cb6573ed79a3ee493c78bd6010f989ecb09a342910900700034000000010a00000000000f030000000004000077d90ce5d303aa0a4ee3d11b4d0a800936dc77fc25159ec7de421a745645d8e761727478f82e000000570049004e003a002f002f00490053004d0055004c0054004900530045005300530049004f004e0053004b005500a209004c003400000001010000000000050400000061727478f82e000000570049004e003a002f002f00490053004d0055004c0054004900530045005300530049004f004e0053004b005500a209006c003400000001090000000000052000000077d90ce5d303aa0a4ee3d11b4d0a800936dc77fc25159ec7de421a745645d8e761727478f82e000000570049004e003a002f002f00490053004d0055004c0054004900530045005300530049004f004e0053004b005500a2010100000000000512000000010100000000000512000000";
        let got: String = super::service_sd(sddl).unwrap().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, want);
    }
}
