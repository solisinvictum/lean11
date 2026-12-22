//! Performance counter providers of a component manifest (`<counters>`, the Counters advanced
//! installer = lodctr /m) and the registry they register under
//! `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Perflib\_V2Providers\{provider}\{counterset}`.
//!
//! Rules, checked against every counter set of the DISM references (25H2: 121 sets of 46
//! providers, 3144 counters):
//! - provider key: ApplicationIdentity (REG_EXPAND_SZ, as written), InstallType 1, ProviderName
//!   (`providerName`, when present), ProviderType (kernelMode 1, else 0);
//! - counter set key: CounterBlock (one 56-byte record per counter), CounterCount, NameResource /
//!   ExplainResource, First / Last Counter (allocated by the caller), InstanceType (winperf
//!   PERF_COUNTERSET_*), NeutralName (the set's name);
//! - string resource ids: a schemaVersion 2.0 manifest's nameID / descriptionID as they are;
//!   older schemas (1.0, 1.1, none) are numbered anew per provider in document order, name before
//!   description, 1, 3, 5, ... (counters without name, base counters, take none);
//! - counter record (14 DWORDs): id, type (winperf PERF_* constant), attributes (reference 1,
//!   noDisplay 2, noDigitGrouping 4, displayAsReal 8, displayAsHex 0x10), 0, detail level
//!   (standard 100, advanced 200), defaultScale, name and help resource (0xffffffff without),
//!   aggregate (undefined 0, sum 1, avg 2, min 3, max 4; default sum in a multipleAggregate set),
//!   baseID, perfTimeID, perfFreqID, multiCounterID (0xffffffff when absent), 0.

use anyhow::Result;

#[derive(Debug, Clone, PartialEq)]
pub struct Counter {
    pub id: u32,
    pub ctype: u32,
    pub attrib: u32,
    pub detail: u32,
    pub scale: i32,
    pub name_res: u32,
    pub help_res: u32,
    pub aggregate: u32,
    pub base: u32,
    pub perf_time: u32,
    pub perf_freq: u32,
    pub multi: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CounterSet {
    /// lower case, with braces
    pub guid: String,
    pub name: String,
    pub instance_type: u32,
    pub name_res: u32,
    pub explain_res: u32,
    pub counters: Vec<Counter>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Provider {
    /// lower case, with braces
    pub guid: String,
    pub app_identity: String,
    pub name: Option<String>,
    pub kernel: bool,
    pub sets: Vec<CounterSet>,
}

impl CounterSet {
    /// The CounterBlock value.
    pub fn block(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(56 * self.counters.len());
        for c in &self.counters {
            for w in [c.id, c.ctype, c.attrib, 0, c.detail, c.scale as u32, c.name_res, c.help_res, c.aggregate, c.base, c.perf_time, c.perf_freq, c.multi, 0] {
                b.extend(w.to_le_bytes());
            }
        }
        b
    }
}

/// winperf.h counter type of a manifest `type` name.
pub fn counter_type(name: &str) -> Option<u32> {
    Some(match name.to_ascii_lowercase().as_str() {
        "perf_counter_counter" => 0x1041_0400,
        "perf_counter_timer" => 0x2041_0500,
        "perf_counter_queuelen_type" => 0x0045_0400,
        "perf_counter_large_queuelen_type" => 0x0045_0500,
        "perf_counter_100ns_queuelen_type" => 0x0055_0500,
        "perf_counter_obj_time_queuelen_type" => 0x0065_0500,
        "perf_counter_bulk_count" => 0x1041_0500,
        "perf_counter_text" => 0x0000_0b00,
        "perf_counter_rawcount" => 0x0001_0000,
        "perf_counter_large_rawcount" => 0x0001_0100,
        "perf_counter_rawcount_hex" => 0x0000_0000,
        "perf_counter_large_rawcount_hex" => 0x0000_0100,
        "perf_sample_fraction" => 0x20c2_0400,
        "perf_sample_counter" => 0x0041_0400,
        "perf_counter_nodata" => 0x4000_0200,
        "perf_counter_timer_inv" => 0x2141_0500,
        "perf_sample_base" => 0x4003_0401,
        "perf_average_timer" => 0x3002_0400,
        "perf_average_base" => 0x4003_0402,
        "perf_average_bulk" => 0x4002_0500,
        "perf_obj_time_timer" => 0x2061_0500,
        "perf_100nsec_timer" => 0x2051_0500,
        "perf_100nsec_timer_inv" => 0x2151_0500,
        "perf_counter_multi_timer" => 0x2241_0500,
        "perf_counter_multi_timer_inv" => 0x2341_0500,
        "perf_counter_multi_base" => 0x4203_0500,
        "perf_100nsec_multi_timer" => 0x2251_0500,
        "perf_100nsec_multi_timer_inv" => 0x2351_0500,
        "perf_raw_fraction" => 0x2002_0400,
        "perf_large_raw_fraction" => 0x2002_0500,
        "perf_raw_base" => 0x4003_0403,
        "perf_large_raw_base" => 0x4003_0500,
        "perf_elapsed_time" => 0x3024_0500,
        "perf_counter_histogram_type" => 0x8000_0000,
        "perf_counter_delta" => 0x0040_0400,
        "perf_counter_large_delta" => 0x0040_0500,
        "perf_precision_system_timer" => 0x2047_0500,
        "perf_precision_100ns_timer" => 0x2057_0500,
        "perf_precision_object_timer" => 0x2067_0500,
        _ => return None,
    })
}

fn instance_type(name: &str) -> u32 {
    match name.to_ascii_lowercase().as_str() {
        "multiple" => 2,
        "globalaggregate" => 4,
        "multipleaggregate" => 6,
        "globalaggregatehistory" => 12,
        "instanceaggregate" => 22,
        _ => 0,
    }
}

/// The `<counters>` element of a manifest as text (to see whether an update changed it), found
/// by parsing (any prefix or formatting of the start tag).
pub fn counters_text(xml: &str) -> Option<&str> {
    if !xml.contains("counters") {
        return None;
    }
    let body = xml.trim_start_matches('\u{feff}');
    let off = xml.len() - body.len();
    let doc = roxmltree::Document::parse(body).ok()?;
    let r = doc.descendants().find(|n| n.is_element() && n.tag_name().name() == "counters")?.range();
    xml.get(off + r.start..off + r.end)
}

/// The counter providers a component manifest declares.
pub fn manifest_providers(xml: &str) -> Result<Vec<Provider>> {
    let Some(text) = counters_text(xml) else { return Ok(Vec::new()) };
    let doc = roxmltree::Document::parse(text)?;
    let root = doc.root_element();
    let v2 = root.attribute("schemaVersion").is_some_and(|v| v.trim().starts_with('2'));
    let num = |s: Option<&str>| -> Option<u32> {
        let t = s?.trim();
        match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            Some(h) => u32::from_str_radix(h, 16).ok(),
            None => t.parse::<i64>().ok().map(|x| x as u32),
        }
    };
    let mut out = Vec::new();
    for p in root.children().filter(|n| n.has_tag_name("provider")) {
        let Some(guid) = p.attribute("providerGuid") else { continue };
        let mut res = 1u32;
        let mut next = |has: bool| -> (u32, u32) {
            if !has {
                return (u32::MAX, u32::MAX);
            }
            let r = (res, res + 2);
            res += 4;
            r
        };
        let mut sets = Vec::new();
        for cs in p.children().filter(|n| n.has_tag_name("counterSet")) {
            let (sn, sd) = if v2 {
                (num(cs.attribute("nameID")).unwrap_or(u32::MAX), num(cs.attribute("descriptionID")).unwrap_or(u32::MAX))
            } else {
                next(true)
            };
            let inst = instance_type(cs.attribute("instances").unwrap_or("single"));
            let mut counters = Vec::new();
            for c in cs.children().filter(|n| n.has_tag_name("counter")) {
                let named = c.attribute("name").is_some() || c.attribute("nameID").is_some();
                let (cn, cd) = if v2 {
                    (num(c.attribute("nameID")).unwrap_or(u32::MAX), num(c.attribute("descriptionID")).unwrap_or(u32::MAX))
                } else {
                    next(named)
                };
                let mut attrib = 0u32;
                for a in c.descendants().filter(|n| n.has_tag_name("counterAttribute")) {
                    attrib |= match a.attribute("name").unwrap_or("").to_ascii_lowercase().as_str() {
                        "reference" => 1,
                        "nodisplay" => 2,
                        "nodigitgrouping" => 4,
                        "displayasreal" => 8,
                        "displayashex" => 0x10,
                        _ => 0,
                    };
                }
                let aggregate = match c.attribute("aggregate").map(str::to_ascii_lowercase).as_deref() {
                    Some("sum") => 1,
                    Some("avg") => 2,
                    Some("min") => 3,
                    Some("max") => 4,
                    Some(_) => 0,
                    None if inst == 6 => 1,
                    None => 0,
                };
                let id = num(c.attribute("id")).ok_or_else(|| anyhow::anyhow!("counter without a valid id in set {}", cs.attribute("guid").unwrap_or("?")))?;
                let ctype = match c.attribute("type") {
                    Some(t) => counter_type(t).unwrap_or_else(|| {
                        log::warn!("unknown performance counter type {t} (counter {id}), stored as 0");
                        0
                    }),
                    None => anyhow::bail!("counter {id} without a type in set {}", cs.attribute("guid").unwrap_or("?")),
                };
                counters.push(Counter {
                    id,
                    ctype,
                    attrib,
                    detail: if c.attribute("detailLevel").is_some_and(|d| d.eq_ignore_ascii_case("advanced")) { 200 } else { 100 },
                    scale: c.attribute("defaultScale").and_then(|s| s.trim().parse::<i32>().ok()).unwrap_or(0),
                    name_res: cn,
                    help_res: cd,
                    aggregate,
                    base: num(c.attribute("baseID")).unwrap_or(u32::MAX),
                    perf_time: num(c.attribute("perfTimeID")).unwrap_or(u32::MAX),
                    perf_freq: num(c.attribute("perfFreqID")).unwrap_or(u32::MAX),
                    multi: num(c.attribute("multiCounterID")).unwrap_or(u32::MAX),
                });
            }
            sets.push(CounterSet {
                guid: cs.attribute("guid").unwrap_or("").to_ascii_lowercase(),
                name: cs.attribute("name").unwrap_or("").to_string(),
                instance_type: inst,
                name_res: sn,
                explain_res: sd,
                counters,
            });
        }
        out.push(Provider {
            guid: guid.to_ascii_lowercase(),
            app_identity: p.attribute("applicationIdentity").unwrap_or("").to_string(),
            name: p.attribute("providerName").map(str::to_string),
            kernel: p.attribute("providerType").is_some_and(|t| t.eq_ignore_ascii_case("kernelMode")),
            sets,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_element_found_by_parsing() {
        let x = "\u{feff}<assembly xmlns:c=\"urn:c\"><!-- <counters x> --><c:counters>\n<provider/></c:counters></assembly>";
        assert_eq!(counters_text(x), Some("<c:counters>\n<provider/></c:counters>"));
        assert_eq!(counters_text("<assembly><file name=\"counters.dll\"/></assembly>"), None);
    }

    #[test]
    fn schema_1_renumbers_and_2_keeps_ids() {
        let v1 = r#"<assembly><counters xmlns="http://schemas.microsoft.com/win/2005/12/counters" schemaVersion="1.1">
          <provider applicationIdentity="rdpcorets.dll" providerGuid="{57683F06-A08B-4708-8825-5C26F410744B}" providerType="userMode">
            <counterSet guid="{E0E99BEB-F7D6-4402-AB36-E510D7048F22}" instances="multiple" name="RemoteFX Graphics" nameID="3" descriptionID="5">
              <counter id="1" type="perf_counter_counter" detailLevel="standard" defaultScale="1" name="a" nameID="7" descriptionID="9"/>
              <counter id="2" type="perf_sample_base" detailLevel="advanced"><counterAttributes><counterAttribute name="noDisplay"/></counterAttributes></counter>
              <counter id="3" type="perf_sample_fraction" baseID="2" name="b" nameID="31" descriptionID="33"/>
            </counterSet>
          </provider></counters></assembly>"#;
        let p = manifest_providers(v1).unwrap();
        assert_eq!(p[0].guid, "{57683f06-a08b-4708-8825-5c26f410744b}");
        let s = &p[0].sets[0];
        assert_eq!((s.name_res, s.explain_res, s.instance_type), (1, 3, 2));
        assert_eq!((s.counters[0].name_res, s.counters[0].help_res, s.counters[0].scale), (5, 7, 1));
        assert_eq!((s.counters[1].name_res, s.counters[1].attrib, s.counters[1].detail), (u32::MAX, 2, 200));
        assert_eq!((s.counters[2].name_res, s.counters[2].base, s.counters[2].ctype), (9, 2, 0x20c2_0400));
        assert_eq!(&s.block()[..8], &[1, 0, 0, 0, 0x00, 0x04, 0x41, 0x10]);
        let v2 = v1.replace("schemaVersion=\"1.1\"", "schemaVersion=\"2.0\"").replace("instances=\"multiple\"", "instances=\"multipleAggregate\"");
        let p = manifest_providers(&v2).unwrap();
        let s = &p[0].sets[0];
        assert_eq!((s.name_res, s.explain_res, s.instance_type), (3, 5, 6));
        assert_eq!((s.counters[2].name_res, s.counters[2].help_res, s.counters[2].aggregate), (31, 33, 1));
    }
}

/// Text of a legacy counter INI or symbol file: UTF-16LE with BOM, else UTF-8 (lossy).
pub fn ini_text(b: &[u8]) -> String {
    match b.strip_prefix(&[0xff, 0xfe]) {
        Some(r) => String::from_utf16_lossy(&r.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()),
        None => String::from_utf8_lossy(b.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(b)).into_owned(),
    }
}

/// The sections of an INI: lowercase section name -> (key, value) in file order (comments and
/// lines without `=` dropped).
pub fn ini_sections(t: &str) -> std::collections::HashMap<String, Vec<(String, String)>> {
    let mut s: std::collections::HashMap<String, Vec<(String, String)>> = Default::default();
    let mut cur: Option<String> = None;
    for l in t.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with(';') {
            continue;
        }
        if let Some(n) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            let n = n.trim().to_ascii_lowercase();
            s.entry(n.clone()).or_default();
            cur = Some(n);
            continue;
        }
        if let (Some(c), Some((k, v))) = (&cur, l.split_once('=')) {
            s.entry(c.clone()).or_default().push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    s
}

/// (names, helps) of one language: (index, text).
pub type LangStrings = (Vec<(u32, String)>, Vec<(u32, String)>);

/// A legacy (lodctr INI) counter driver ready to register at `base` (Perflib Last Counter + 2):
/// its object indexes, the last index and per language code (`009`) the name and help strings
/// sorted by index.
pub struct LegacyDriver {
    pub name: String,
    pub objects: Vec<u32>,
    pub last: u32,
    pub strings: std::collections::BTreeMap<String, LangStrings>,
}

/// Lays out a legacy counter INI (`[info] drivername/symbolfile`, `[objects]`, `[text]`
/// SYMBOL_LLL_NAME/HELP) with its symbol file (`#define SYMBOL offset`) from index `base`: a
/// symbol's name gets base + offset, its help base + offset + 1; the first value of a key counts;
/// a symbol without text in a language gets no string there. The driver's last index is the
/// highest name index. Checked byte for byte against DISM's lodctr of the six WCF/WWF 3.0
/// drivers (NetFx3 on 26H2: perfc/perfh 009 and 007).
pub fn legacy_driver(ini: &str, symbols: &str, base: u32) -> Option<LegacyDriver> {
    let s = ini_sections(ini);
    let info: std::collections::HashMap<String, String> = s.get("info")?.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect();
    let name = info.get("drivername")?.clone();
    let mut sym: Vec<(String, u32)> = Vec::new();
    for l in symbols.lines() {
        let mut w = l.split_whitespace();
        if w.next() != Some("#define") {
            continue;
        }
        let (Some(k), Some(v)) = (w.next(), w.next()) else { continue };
        if let Ok(o) = v.trim_end_matches(';').parse::<u32>() {
            sym.push((k.to_ascii_uppercase(), o));
        }
    }
    let offset = |k: &str| sym.iter().find(|(n, _)| n == k).map(|(_, o)| *o);
    let mut text: std::collections::HashMap<String, String> = Default::default();
    for (k, v) in s.get("text").into_iter().flatten() {
        text.entry(k.to_ascii_uppercase()).or_insert_with(|| v.clone());
    }
    let mut objects: Vec<u32> = Vec::new();
    for (k, _) in s.get("objects").into_iter().flatten() {
        let k = k.to_ascii_uppercase();
        if let Some(o) = k.strip_suffix("_009_NAME").and_then(offset)
            && let Some(i) = base.checked_add(o)
            && !objects.contains(&i)
        {
            objects.push(i);
        }
    }
    let langs: Vec<String> = s.get("languages").into_iter().flatten().map(|(k, _)| k.to_ascii_uppercase()).collect();
    let mut last = base;
    let mut strings: std::collections::BTreeMap<String, LangStrings> = Default::default();
    for lang in &langs {
        let (mut names, mut helps) = (Vec::new(), Vec::new());
        for (k, o) in &sym {
            let Some(n) = base.checked_add(*o) else { continue };
            if let Some(v) = text.get(&format!("{k}_{lang}_NAME")) {
                names.push((n, v.clone()));
                last = last.max(n);
            }
            if let (Some(v), Some(h)) = (text.get(&format!("{k}_{lang}_HELP")), n.checked_add(1)) {
                helps.push((h, v.clone()));
            }
        }
        names.sort();
        helps.sort();
        strings.insert(lang.clone(), (names, helps));
    }
    Some(LegacyDriver { name, objects, last, strings })
}

/// Appends strings to a perfcLLL/perfhLLL.dat (UTF-16LE `index\0text\0`..., closed by one more
/// `\0`).
pub fn append_perf_strings(data: &[u8], add: &[(u32, String)]) -> Vec<u8> {
    // only the closing empty string goes: the last text's own terminator stays
    let mut v = if data == [0, 0] { Vec::new() } else { data.strip_suffix(&[0, 0, 0, 0]).map(|d| [d, &[0, 0]].concat()).unwrap_or_else(|| data.to_vec()) };
    for (i, t) in add {
        for s in [i.to_string(), t.clone()] {
            v.extend(s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        }
    }
    v.extend([0, 0]);
    v
}

#[cfg(test)]
mod legacy_tests {
    use super::*;

    #[test]
    fn append_keeps_the_last_terminator() {
        let u = |t: &str| t.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let want = u("1\0A\x002\0B\0\0");
        // closed file, file without the closing empty string, empty file
        assert_eq!(append_perf_strings(&u("1\0A\0\0"), &[(2, "B".into())]), want);
        assert_eq!(append_perf_strings(&u("1\0A\0"), &[(2, "B".into())]), want);
        assert_eq!(append_perf_strings(&[0, 0], &[(2, "B".into())]), u("2\0B\0\0"));
    }

    #[test]
    fn legacy_driver_layout_and_append() {
        let ini = "[info]\r\ndrivername=Demo 3.0.0.0\r\nsymbolfile=demo.h\r\n\r\n[languages]\r\n009=English\r\n007=German\r\n\r\n[objects]\r\nDEMO_OBJ_009_NAME=Demo\r\nDEMO_OBJ_007_NAME=Demo\r\n\r\n[text]\r\nDEMO_OBJ_009_NAME=Demo\r\nDEMO_OBJ_009_HELP=Demo help\r\nDEMO_CALLS_009_NAME=Calls\r\nDEMO_CALLS_009_HELP=Number of calls\r\nDEMO_CALLS_009_NAME=ignored\r\nDEMO_OBJ_007_NAME=Demo\r\nDEMO_OBJ_007_HELP=Demo Hilfe\r\n";
        let h = "#define DEMO_OBJ 0;\r\n#define DEMO_CALLS 2;\r\n";
        let d = legacy_driver(ini, h, 100).unwrap();
        assert_eq!(d.name, "Demo 3.0.0.0");
        assert_eq!(d.objects, vec![100]);
        assert_eq!(d.last, 102);
        let (n, hl) = &d.strings["009"];
        assert_eq!(n, &vec![(100, "Demo".to_string()), (102, "Calls".to_string())]);
        assert_eq!(hl, &vec![(101, "Demo help".to_string()), (103, "Number of calls".to_string())]);
        assert_eq!(d.strings["007"].0, vec![(100, "Demo".to_string())]);
        let base: Vec<u8> = "1\0x\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let out = append_perf_strings(&base, &[(100, "Demo".into())]);
        let want: Vec<u8> = "1\0x\x00100\0Demo\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(out, want);
    }
}
