//! The Events advanced installer (eventsinstaller.dll): `<instrumentation><events><provider>` of a
//! manifest -> `SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{guid}` and
//! `...\WINEVT\Channels\<name>`. Rules (checked on all 916 publishers of the base image):
//! docs/re/updates.md.

use anyhow::{bail, Context, Result};

/// Registry value as (name, REG type, data).
pub type Value = (String, u32, Vec<u8>);

#[derive(Debug, Clone)]
pub struct Provider {
    /// lower case, with braces (also the key name)
    pub guid: String,
    pub values: Vec<Value>,
    /// ChannelReferences: (channel name, id, flags)
    pub refs: Vec<(String, u32, u32)>,
    /// channels this provider owns: (name, values)
    pub channels: Vec<(String, Vec<Value>)>,
}

pub const ACCESS_SYSTEM: &str = "O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x3;;;BO)(A;;0x5;;;SO)(A;;0x1;;;IU)(A;;0x3;;;SU)(A;;0x1;;;S-1-5-3)(A;;0x2;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)";
pub const ACCESS_APPLICATION: &str = "O:BAG:SYD:(A;;0x2;;;S-1-15-2-1)(A;;0x2;;;S-1-15-3-1024-3153509613-960666767-3724611135-2725662640-12138253-543910227-1950414635-4190290187)(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x7;;;SO)(A;;0x3;;;IU)(A;;0x3;;;SU)(A;;0x3;;;S-1-5-3)(A;;0x3;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)";

fn sz(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect()
}
fn dw(v: u32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}
fn num(t: &str) -> Result<u64> {
    let t = t.trim();
    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => t.parse(),
    }
    .with_context(|| format!("bad number {t}"))
}

/// The event providers a manifest declares.
pub fn manifest_providers(xml: &str) -> Result<Vec<Provider>> {
    let opts = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(xml, opts).context("manifest XML")?;
    let mut out = Vec::new();
    // driver packages get their event providers from the driver installation (DriverStore paths)
    let ident = doc.root_element().children().find(|n| n.is_element() && n.tag_name().name() == "assemblyIdentity");
    if ident.and_then(|a| a.attribute("type")).is_some_and(|t| t.eq_ignore_ascii_case("dualModeDriver")) {
        return Ok(out);
    }
    for p in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "provider") {
        if p.parent_element().map(|e| e.tag_name().name()) != Some("events") {
            continue;
        }
        let Some(guid) = p.attribute("guid") else { continue };
        let guid = guid.to_ascii_lowercase();
        let mut values: Vec<Value> = vec![(String::new(), 1, sz(p.attribute("name").unwrap_or("")))];
        for (a, n) in [("resourceFileName", "ResourceFileName"), ("messageFileName", "MessageFileName"), ("parameterFileName", "ParameterFileName")] {
            if let Some(v) = p.attribute(a) {
                values.push((n.to_string(), 2, sz(v)));
            }
        }
        let mut refs = Vec::new();
        let mut channels = Vec::new();
        let mut next = 16u32;
        if let Some(chs) = p.children().find(|c| c.is_element() && c.tag_name().name() == "channels") {
            for c in chs.children().filter(|c| c.is_element()) {
                let name = c.attribute("name").unwrap_or("").to_string();
                match c.tag_name().name() {
                    "importChannel" => {
                        let id = match name.as_str() {
                            "System" => 8,
                            "Application" => 9,
                            "Security" => 10,
                            _ => {
                                next += 1;
                                next - 1
                            }
                        };
                        refs.push((name, id, 1));
                    }
                    "channel" => {
                        let id = match c.attribute("value") {
                            Some(v) => num(v)? as u32,
                            None => {
                                next += 1;
                                next - 1
                            }
                        };
                        refs.push((name.clone(), id, 0));
                        let iso = c.attribute("isolation").unwrap_or("Application");
                        let mut v: Vec<Value> = vec![
                            ("OwningPublisher".into(), 1, sz(&guid)),
                            ("Enabled".into(), 4, dw((c.attribute("enabled") == Some("true")) as u32)),
                            (
                                "Isolation".into(),
                                4,
                                dw(match iso {
                                    "System" => 1,
                                    "Custom" => 2,
                                    _ => 0,
                                }),
                            ),
                            (
                                "Type".into(),
                                4,
                                dw(match c.attribute("type").unwrap_or("") {
                                    "Admin" => 0,
                                    "Operational" => 1,
                                    "Analytic" => 2,
                                    "Debug" => 3,
                                    t => bail!("channel {name}: unknown type {t}"),
                                }),
                            ),
                            (
                                "ChannelAccess".into(),
                                1,
                                sz(c.attribute("access").unwrap_or(if iso == "System" { ACCESS_SYSTEM } else { ACCESS_APPLICATION })),
                            ),
                        ];
                        for sec in c.children().filter(|x| x.is_element()) {
                            for e in sec.children().filter(|x| x.is_element()) {
                                let t = e.text().unwrap_or("").trim();
                                let n = e.tag_name().name();
                                match n {
                                    "maxSize" => {
                                        let x = num(t)?;
                                        v.push(("MaxSize".into(), 4, dw(x as u32)));
                                        v.push(("MaxSizeUpper".into(), 4, dw((x >> 32) as u32)));
                                    }
                                    "keywords" => {
                                        let x = num(t)?;
                                        v.push(("KeywordsLower".into(), 4, dw(x as u32)));
                                        v.push(("KeywordsUpper".into(), 4, dw((x >> 32) as u32)));
                                    }
                                    "retention" => v.push(("Retention".into(), 4, dw(if t == "true" { 0xFFFF_FFFF } else { 0 }))),
                                    "autoBackup" => v.push(("AutoBackupLogFiles".into(), 4, dw((t == "true") as u32))),
                                    "controlGuid" => v.push(("ControlGuid".into(), 1, sz(&t.to_ascii_lowercase()))),
                                    "clockType" => v.push((
                                        "ClockType".into(),
                                        4,
                                        dw(match t {
                                            "QPC" => 1,
                                            "SystemTime" => 0,
                                            _ => bail!("channel {name}: clockType {t}"),
                                        }),
                                    )),
                                    "level" | "bufferSize" | "minBuffers" | "maxBuffers" | "latency" => {
                                        let mut k = n.to_string();
                                        k[..1].make_ascii_uppercase();
                                        v.push((k, 4, dw(num(t)? as u32)));
                                    }
                                    other => bail!("channel {name}: <{other}> is not supported"),
                                }
                            }
                        }
                        channels.push((name, v));
                    }
                    _ => {}
                }
            }
        }
        out.push(Provider { guid, values, refs, channels });
    }
    Ok(out)
}
