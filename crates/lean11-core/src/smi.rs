//! The settings schema store (`System32\SMI\Store\Machine\SCHEMA.DAT`): one
//! `wcm://<name>?version=...&scope=allUsers` root per component with an
//! `<configuration><configurationSchema>` (WCM), compiled from the manifest's XSD.
//!
//! Value types: 0x10000000 | code; code = base type (0x01 hexBinary, 0x05 unsigned, 0x06 signed,
//! 0x08 64 bit, 0x0b boolean, 0x0c string, 0x10 complex) | 0x2000 (derived simple type) | 0x8000
//! (list) | 0x0100 (binary); `@default` is typed like the element (`0x10000000 | @_type`).

use anyhow::Result;
use std::collections::HashMap;

/// One key below a root: path relative to the root ("" = root, `metadata\elements\X`), values.
#[derive(Debug, Clone, PartialEq)]
pub struct SmiKey {
    pub path: String,
    pub values: Vec<(String, u32, Vec<u8>)>,
}

const XSD: &str = "http://www.w3.org/2001/XMLSchema";
const WCM: &str = "http://schemas.microsoft.com/WMIConfig/2002/State";

fn sz(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

fn multi(items: &[String]) -> Vec<u8> {
    let mut v: Vec<u8> = items.iter().flat_map(|s| sz(s)).collect();
    v.extend([0, 0]);
    v
}

/// Root key name of a manifest identity; the versionScope part only when the identity has one
/// (NetFx-mscorsvw has none: `...&publicKeyToken=b03f5f7f11d50a3a&scope=allUsers`).
pub fn root_name(name: &str, version: &str, arch: &str, token: &str, scope: Option<&str>) -> String {
    let vs = scope.map(|s| format!("&versionScope={s}")).unwrap_or_default();
    format!("wcm://{name}?version={version}&language=neutral&processorArchitecture={arch}&publicKeyToken={token}{vs}&scope=allUsers")
}

/// Base type code of an XSD / WCM type name (without derived/list flags).
fn builtin(t: &str) -> Option<u32> {
    Some(match t.trim_start_matches("xsd:") {
        "string" | "anyURI" | "token" | "normalizedString" | "dateTime" | "date" | "time" | "duration" | "QName" => 0x0c,
        "boolean" => 0x0b,
        "unsignedInt" | "positiveInteger" | "nonNegativeInteger" | "unsignedShort" | "unsignedByte" => 0x05,
        "int" | "integer" | "short" | "byte" | "negativeInteger" | "nonPositiveInteger" => 0x06,
        "long" | "unsignedLong" => 0x08,
        "hexBinary" | "base64Binary" => 0x8101,
        "wcm:multiString" | "multiString" => 0xa00c,
        _ => return None,
    })
}

struct Ctx<'a> {
    simple: HashMap<String, roxmltree::Node<'a, 'a>>,
    complex: HashMap<String, roxmltree::Node<'a, 'a>>,
}

impl<'a> Ctx<'a> {
    /// (@_type, @_hint) of a type name.
    fn type_of(&self, t: &str) -> (u32, Option<u32>) {
        let local = t.rsplit(':').next().unwrap_or(t);
        if let Some(b) = builtin(t) {
            return (b, None);
        }
        if let Some(s) = self.simple.get(local) {
            let (base, hint) = simple_info(*s);
            let b = builtin(&base).unwrap_or(0x0c);
            return (b | 0x2000, hint);
        }
        if self.complex.contains_key(local) {
            return (0x10, None);
        }
        (0x0c, None)
    }
}

/// Base type and facet hint of a simple type: 1 length facets, 2 enumeration, 4/8 min/max.
fn simple_info(s: roxmltree::Node) -> (String, Option<u32>) {
    let Some(r) = s.children().find(|c| c.has_tag_name((XSD, "restriction"))) else { return ("xsd:string".into(), None) };
    let base = r.attribute("base").unwrap_or("xsd:string").to_string();
    let mut hint = 0u32;
    for f in r.children().filter(|c| c.is_element()) {
        hint |= match f.tag_name().name() {
            "maxLength" | "minLength" | "length" => 1,
            "enumeration" => 2,
            "minInclusive" | "minExclusive" => 8,
            "maxInclusive" | "maxExclusive" => 4,
            _ => 0,
        };
    }
    (base, (hint != 0).then_some(hint))
}

/// Typed data of a value given as text.
fn typed(code: u32, text: &str) -> Vec<u8> {
    match code & 0xff {
        0x0b => vec![(text.eq_ignore_ascii_case("true") || text == "1") as u8],
        0x05 | 0x06 => {
            let t = text.trim();
            let v = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                Some(h) => u32::from_str_radix(h, 16).unwrap_or(0),
                None => t.parse::<i64>().map(|x| x as u32).unwrap_or(0),
            };
            v.to_le_bytes().to_vec()
        }
        0x08 => {
            let t = text.trim();
            let v = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16).unwrap_or(0),
                None => t.parse::<i64>().map(|x| x as u64).unwrap_or(0),
            };
            v.to_le_bytes().to_vec()
        }
        // hexBinary: byte pairs (no slicing inside a multi-byte character)
        0x01 => text.as_bytes().as_chunks::<2>().0.iter().filter_map(|c| std::str::from_utf8(c).ok().and_then(|h| u8::from_str_radix(h, 16).ok())).collect(),
        _ if code & 0x8000 != 0 => multi(&text.split('\u{0}').filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>()),
        _ => sz(text),
    }
}

/// The element / member attributes of `e` (an `xsd:element`) as values.
fn element_values(ctx: &Ctx, e: roxmltree::Node) -> Vec<(String, u32, Vec<u8>)> {
    let mut v = Vec::new();
    let t = e.attribute("type").unwrap_or("xsd:string");
    let (mut code, hint) = ctx.type_of(t);
    // a repeated member / element (maxOccurs > 1) is a collection
    if e.attribute("maxOccurs").is_some_and(|m| m != "1" && m != "0") {
        code |= 0x4000;
    }
    if let Some(h) = hint {
        v.push(("@_hint".into(), 0x1000_0006, h.to_le_bytes().to_vec()));
    }
    v.push(("@_type".into(), 0x1000_0005, code.to_le_bytes().to_vec()));
    for a in e.attributes() {
        let (ns, n) = (a.namespace(), a.name());
        let val = a.value();
        match (ns, n) {
            (None, "name") | (None, "type") => {}
            (None, "default") | (Some(WCM), "default") => {
                // a multi-string default lists its strings separated by blanks (roxmltree has already
                // decoded character references, so an escaped blank splits as well)
                let data = if code & 0x8000 != 0 && code & 0xff == 0x0c { multi(&val.split_whitespace().map(str::to_string).collect::<Vec<_>>()) } else { typed(code, val) };
                v.push(("@default".into(), 0x1000_0000 | code, data))
            }
            (None, "minOccurs") | (None, "maxOccurs") => {
                if val != "1" {
                    let x = if val == "unbounded" { u32::MAX } else { val.parse::<u32>().unwrap_or(0) };
                    v.push((format!("@xsd:{n}"), 0x1000_0006, x.to_le_bytes().to_vec()));
                }
            }
            (None, "nillable") => v.push(("@xsd:nillable".into(), 0x1000_000b, typed(0x0b, val))),
            (Some(WCM), n) => {
                let b = matches!(n, "dataOnly" | "visible");
                if b {
                    v.push((format!("@{n}"), 0x1000_000b, typed(0x0b, val)));
                } else {
                    v.push((format!("@{n}"), 0x1000_000c, sz(val)));
                }
            }
            (None, n) => v.push((format!("@{n}"), 0x1000_000c, sz(val))),
            _ => {}
        }
    }
    v.push(("@xsd:type".into(), 0x1000_000c, sz(&type_name(t))));
    v
}

/// The stored type name: XSD and WCM types keep their prefix, schema-local ones lose it.
fn type_name(t: &str) -> String {
    match t.split_once(':') {
        Some((p, l)) if p != "xsd" && p != "wcm" => l.to_string(),
        _ => t.to_string(),
    }
}

/// Key names escape '#' and '/' as XML character references.
fn key_escape(s: &str) -> String {
    s.replace('#', "&#x23;").replace('/', "&#x2f;")
}

/// The wcm: attributes of a type definition (description ...).
fn wcm_attrs(n: roxmltree::Node) -> Vec<(String, u32, Vec<u8>)> {
    n.attributes()
        .filter(|a| a.namespace() == Some(WCM))
        .map(|a| {
            if matches!(a.name(), "dataOnly" | "visible") {
                (format!("@{}", a.name()), 0x1000_000b, typed(0x0b, a.value()))
            } else {
                (format!("@{}", a.name()), 0x1000_000c, sz(a.value()))
            }
        })
        .collect()
}

/// Member definition `name` of a complex type.
fn member<'a>(ctx: &Ctx<'a>, ctype: &str, name: &str) -> Option<roxmltree::Node<'a, 'a>> {
    let local = ctype.rsplit(':').next().unwrap_or(ctype);
    ctx.complex.get(local)?.descendants().find(|d| d.has_tag_name((XSD, "element")) && d.attribute("name") == Some(name))
}

/// Keys of the instance values below `base` (`<GroupOrderList><BL wcm:keyValue="EMS">..</BL>`,
/// `<AutoProxy><AutoProxyListItem><Name>..</Name>..`).
fn instance_keys(ctx: &Ctx, keys: &mut Vec<SmiKey>, base: &str, ctype: &str, inst: roxmltree::Node) {
    for c in inst.children().filter(|c| c.is_element()) {
        let mname = c.tag_name().name();
        let Some(mdef) = member(ctx, ctype, mname) else { continue };
        let mtype = mdef.attribute("type").unwrap_or("xsd:string");
        let (mut code, _) = ctx.type_of(mtype);
        if mdef.attribute("maxOccurs").is_some_and(|m| m != "1" && m != "0") {
            code |= 0x4000;
        }
        let mpath = format!("{base}\\{mname}");
        if !keys.iter().any(|k| k.path == mpath) {
            keys.push(SmiKey { path: mpath.clone(), values: vec![] });
        }
        let text = c.text().unwrap_or("").trim();
        if code & 0xff == 0x10 {
            // a keyed complex member: [<key>="<value>"], one key per sub-member
            let kname = mdef.attribute((WCM, "key")).unwrap_or("");
            let kval = c.children().find(|g| g.is_element() && g.tag_name().name() == kname).and_then(|g| g.text()).unwrap_or("").trim().to_string();
            let ipath = format!("{mpath}\\[{kname}=\"{}\"]", key_escape(&kval));
            keys.push(SmiKey { path: ipath.clone(), values: vec![("@_valid".into(), 0x1000_0001, vec![0])] });
            for g in c.children().filter(|g| g.is_element()) {
                let gname = g.tag_name().name();
                let Some(gdef) = member(ctx, mtype, gname) else { continue };
                let (gcode, _) = ctx.type_of(gdef.attribute("type").unwrap_or("xsd:string"));
                let gt = g.text().unwrap_or("").trim();
                let mut v = Vec::new();
                if gname == kname {
                    v.push((String::new(), 0x1000_000c, sz(gt)));
                }
                v.push(("@default".into(), 0x1000_0000 | gcode, typed(gcode, gt)));
                keys.push(SmiKey { path: format!("{ipath}\\{gname}"), values: v });
            }
        } else if let Some(kv) = c.attribute((WCM, "keyValue")) {
            keys.push(SmiKey {
                path: format!("{mpath}\\[@keyValue=\"{}\"]", key_escape(kv)),
                values: vec![("@_valid".into(), 0x1000_0001, vec![0]), ("@default".into(), 0x1000_0000 | code, typed(code, text))],
            });
        }
    }
}

/// Compile the configuration schema of a manifest: (root name, keys), or None without one.
/// `sd_names`: the security definitions to store (an updated root keeps its predecessor's
/// selection; None = every definition of the manifest).
pub fn schema_tree(xml: &str, sd_names: Option<&[String]>) -> Result<Option<(String, Vec<SmiKey>)>> {
    if !xml.contains("configurationSchema") {
        return Ok(None);
    }
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let root = doc.root_element();
    let Some(id) = root.children().find(|c| c.has_tag_name("assemblyIdentity")) else { return Ok(None) };
    let Some(schema) = doc.descendants().find(|n| n.has_tag_name((XSD, "schema"))) else { return Ok(None) };
    let conf = schema.ancestors().find(|a| a.tag_name().name() == "configuration");
    let conf_meta = conf.and_then(|c| c.children().find(|m| m.is_element() && m.tag_name().name() == "metadata"));
    let attr = |n: &str| id.attribute(n).unwrap_or("").to_string();
    let name = root_name(&attr("name"), &attr("version"), &attr("processorArchitecture"), &attr("publicKeyToken"), id.attribute("versionScope"));
    let mut ctx = Ctx { simple: HashMap::new(), complex: HashMap::new() };
    let (mut simples, mut complexes, mut elements) = (Vec::new(), Vec::new(), Vec::new());
    for c in schema.children().filter(|c| c.is_element()) {
        let n = c.attribute("name").unwrap_or("").to_string();
        match c.tag_name().name() {
            "simpleType" => {
                ctx.simple.insert(n.clone(), c);
                simples.push(c);
            }
            "complexType" => {
                ctx.complex.insert(n.clone(), c);
                complexes.push(c);
            }
            "element" => elements.push(c),
            _ => {}
        }
    }
    let names = |v: &[roxmltree::Node]| v.iter().map(|c| c.attribute("name").unwrap_or("").to_string()).collect::<Vec<_>>();
    // a schema that uses wcm:multiString gets that simple type
    let uses_multi = schema.descendants().any(|d| d.attribute("type") == Some("wcm:multiString"));
    let mut keys = vec![SmiKey { path: String::new(), values: vec![] }];
    let mut meta = Vec::new();
    if !complexes.is_empty() {
        meta.push(("@_complexTypesList".to_string(), 0x1000_800c, multi(&names(&complexes))));
    }
    if !elements.is_empty() {
        meta.push(("@_elementsList".to_string(), 0x1000_800c, multi(&names(&elements))));
    }
    let n_handlers = schema.descendants().filter(|d| d.attribute((WCM, "handler")).is_some_and(|h| matches!(h.split('(').next().unwrap_or("").trim(), "regkey" | "regtree")))
        .count() as u32;
    if n_handlers > 0 {
        meta.push(("@_legacyHandler".to_string(), 0x1000_0005, n_handlers.to_le_bytes().to_vec()));
    }
    // (the implicit wcm:multiString is not listed)
    let simple_names = names(&simples);
    if !simple_names.is_empty() {
        meta.push(("@_simpleTypesList".to_string(), 0x1000_800c, multi(&simple_names)));
    }
    let typed_schema = uses_multi || !simple_names.is_empty() || !complexes.is_empty();
    meta.push(("@_targetNamespace".to_string(), 0x1000_000c, sz(schema.attribute("targetNamespace").unwrap_or(""))));
    meta.push(("@language".to_string(), 0x1000_000c, sz("neutral")));
    meta.push(("@processorArchitecture".to_string(), 0x1000_000c, sz(&attr("processorArchitecture"))));
    meta.push(("@publicKeyToken".to_string(), 0x1000_000c, sz(&attr("publicKeyToken"))));
    meta.push(("@version".to_string(), 0x1000_000c, sz(&attr("version"))));
    if let Some(vs) = id.attribute("versionScope") {
        meta.push(("@versionScope".to_string(), 0x1000_000c, sz(vs)));
    }
    meta.push(("@xmlns:asmv3".to_string(), 0x1000_000c, sz("urn:schemas-microsoft-com:asm.v3")));
    meta.push(("@xmlns:wcm".to_string(), 0x1000_000c, sz(WCM)));
    meta.push(("@xmlns:xmlns".to_string(), 0x1000_000c, sz("http://www.w3.org/2000/xmlns/")));
    meta.push(("@xmlns:xsd".to_string(), 0x1000_000c, sz(XSD)));
    keys.push(SmiKey { path: "metadata".into(), values: meta });
    if typed_schema {
        keys.push(SmiKey { path: "metadata\\complexTypes".into(), values: vec![] });
        for c in &complexes {
            let cn = c.attribute("name").unwrap_or("");
            let members: Vec<roxmltree::Node> = c.descendants().filter(|d| d.has_tag_name((XSD, "element"))).collect();
            let mut cv = vec![("@_MemberList".to_string(), 0x1000_800c, multi(&names(&members))), ("@_valid".to_string(), 0x1000_0001, vec![0])];
            cv.extend(wcm_attrs(*c));
            keys.push(SmiKey { path: format!("metadata\\complexTypes\\{cn}"), values: cv });
            for m in members {
                keys.push(SmiKey { path: format!("metadata\\complexTypes\\{cn}\\{}", m.attribute("name").unwrap_or("")), values: element_values(&ctx, m) });
            }
        }
    }
    keys.push(SmiKey { path: "metadata\\elements".into(), values: vec![] });
    for e in &elements {
        keys.push(SmiKey { path: format!("metadata\\elements\\{}", e.attribute("name").unwrap_or("")), values: element_values(&ctx, *e) });
    }
    // instance defaults from the configuration's metadata block
    if let Some(els) = conf_meta.and_then(|m| m.children().find(|c| c.is_element() && c.tag_name().name() == "elements")) {
        for inst in els.children().filter(|c| c.is_element()) {
            let ename = inst.tag_name().name();
            let Some(edef) = elements.iter().find(|e| e.attribute("name") == Some(ename)) else { continue };
            let base = format!("metadata\\elements\\{ename}");
            instance_keys(&ctx, &mut keys, &base, edef.attribute("type").unwrap_or(""), inst);
        }
    }
    // security descriptor definitions of the manifest
    let sds: Vec<roxmltree::Node> = doc
        .descendants()
        .filter(|n| n.has_tag_name("securityDescriptorDefinition"))
        .filter(|n| sd_names.is_none_or(|l| l.iter().any(|x| x.eq_ignore_ascii_case(n.attribute("name").unwrap_or("")))))
        .collect();
    // (a configuration with its own metadata block has the key even without definitions)
    let any_sd = doc.descendants().any(|n| n.has_tag_name("securityDescriptorDefinition")) || conf_meta.is_some();
    if any_sd {
        keys.push(SmiKey { path: "metadata\\securityDefinitions".into(), values: vec![] });
        for s in sds {
            keys.push(SmiKey {
                path: format!("metadata\\securityDefinitions\\securityDefinition[@name=\"{}\"]", key_escape(s.attribute("name").unwrap_or(""))),
                values: vec![(String::new(), 0x1000_000c, sz(s.attribute("sddl").unwrap_or("")))],
            });
        }
    }
    if uses_multi {
        keys.push(SmiKey {
            path: "metadata\\simpleTypes\\wcm:multiString".into(),
            values: vec![
                ("@_type".into(), 0x1000_0005, 0xa00cu32.to_le_bytes().to_vec()),
                ("@description".into(), 0x1000_000c, sz("Use this type for a multi string setting")),
                ("@xsd:type".into(), 0x1000_000c, sz("xsd:string")),
            ],
        });
        keys.push(SmiKey { path: "metadata\\simpleTypes\\wcm:multiString\\restriction".into(), values: vec![] });
    }
    if typed_schema {
        keys.push(SmiKey { path: "metadata\\simpleTypes".into(), values: vec![] });
        for s in &simples {
            let sn = s.attribute("name").unwrap_or("");
            let (base, hint) = simple_info(*s);
            let code = builtin(&base).unwrap_or(0x0c) | 0x2000;
            let mut v = Vec::new();
            if let Some(h) = hint {
                v.push(("@_hint".into(), 0x1000_0006, h.to_le_bytes().to_vec()));
            }
            v.push(("@_type".into(), 0x1000_0005, code.to_le_bytes().to_vec()));
            v.push(("@xsd:type".into(), 0x1000_000c, sz(&base)));
            v.extend(wcm_attrs(*s));
            keys.push(SmiKey { path: format!("metadata\\simpleTypes\\{sn}"), values: v });
            if let Some(r) = s.children().find(|c| c.has_tag_name((XSD, "restriction"))) {
                keys.push(SmiKey { path: format!("metadata\\simpleTypes\\{sn}\\restriction"), values: vec![] });
                let mut facets: Vec<(String, Vec<String>)> = Vec::new();
                for f in r.children().filter(|c| c.is_element()) {
                    let fname = f.tag_name().name().to_string();
                    let val = f.attribute("value").unwrap_or("").to_string();
                    match facets.iter_mut().find(|(n, _)| *n == fname) {
                        Some((_, l)) => l.push(val),
                        None => facets.push((fname, vec![val])),
                    }
                }
                for (fname, vals) in facets {
                    let (t, data) = if fname == "enumeration" {
                        let data = match code & 0xff {
                            0x05 | 0x06 | 0x08 | 0x0b | 0x01 => vals.iter().flat_map(|v| typed(code & !0x8000, v)).collect(),
                            _ => multi(&vals),
                        };
                        (0x1000_8000 | code, data)
                    } else if matches!(fname.as_str(), "maxLength" | "minLength" | "length") {
                        (0x1000_0005, typed(0x05, &vals[0]))
                    } else {
                        (0x1000_0000 | code, typed(code, &vals[0]))
                    };
                    keys.push(SmiKey { path: format!("metadata\\simpleTypes\\{sn}\\restriction\\{fname}"), values: vec![(String::new(), t, data)] });
                }
            }
        }
    }
    Ok(Some((name, keys)))
}
