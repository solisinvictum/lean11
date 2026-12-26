//! Windows INF files as SetupAPI / drvstore read them: sections, lines with an optional key and
//! comma-separated fields, `;` comments outside quotes, `\` line continuation, quoted fields with
//! `""` escapes, `%token%` substitution from `[Strings]` (or a localized string table such as a
//! DriverStore `<inf>_loc` file), `Include=` / `Needs=` resolution for install sections.

use std::collections::HashMap;

/// One INF line: `key = f1, f2, …` or just `f1, f2, …` (fields keep their raw text with
/// `%tokens%` unresolved; `fields_raw` marks which fields were quoted).
#[derive(Debug, Clone, PartialEq)]
pub struct InfLine {
    pub key: Option<String>,
    pub fields: Vec<String>,
    pub quoted: Vec<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct Inf {
    /// Sections in file order (a section that appears twice is merged into the first one, as
    /// SetupAPI does).
    pub sections: Vec<(String, Vec<InfLine>)>,
    index: HashMap<String, usize>,
    /// `[Strings]`, built on first use (the driver database generator looks it up per section: HL-313)
    strings: std::sync::OnceLock<HashMap<String, String>>,
}

/// Decodes INF bytes: UTF-16LE (with or without BOM), UTF-8 with BOM, else Windows-1252-ish
/// (bytes as Latin-1, which is what inbox INFs use).
pub fn decode(raw: &[u8]) -> String {
    if raw.starts_with(&[0xff, 0xfe]) {
        return String::from_utf16_lossy(&raw[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>());
    }
    if raw.starts_with(&[0xef, 0xbb, 0xbf]) {
        return String::from_utf8_lossy(&raw[3..]).into_owned();
    }
    // UTF-16LE without BOM: every second byte zero in the first characters
    if raw.len() >= 4 && raw[1] == 0 && raw[3] == 0 {
        return String::from_utf16_lossy(&raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>());
    }
    raw.iter().map(|&b| b as char).collect()
}

impl Inf {
    pub fn parse(text: &str) -> Inf {
        let mut inf = Inf::default();
        let mut cur: Option<usize> = None;
        // join continuation lines first ("\" as the last non-blank character outside quotes)
        let mut logical: Vec<String> = Vec::new();
        let mut pending = String::new();
        for raw in text.lines() {
            let (body, cont) = strip_comment(raw);
            if cont {
                pending.push_str(&body);
                continue;
            }
            pending.push_str(&body);
            logical.push(std::mem::take(&mut pending));
        }
        if !pending.is_empty() {
            logical.push(pending);
        }
        for line in logical {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if t.starts_with('[') {
                if let Some(end) = t.find(']') {
                    let name = t[1..end].trim().to_string();
                    let key = name.to_ascii_lowercase();
                    cur = Some(match inf.index.get(&key) {
                        Some(&i) => i,
                        None => {
                            inf.sections.push((name, Vec::new()));
                            inf.index.insert(key, inf.sections.len() - 1);
                            inf.sections.len() - 1
                        }
                    });
                }
                continue;
            }
            let Some(i) = cur else { continue };
            inf.sections[i].1.push(parse_line(t));
        }
        inf
    }

    pub fn from_bytes(raw: &[u8]) -> Inf {
        Inf::parse(&decode(raw))
    }

    /// Section names in file order.
    pub fn section_names(&self) -> Vec<String> {
        self.sections.iter().map(|(n, _)| n.clone()).collect()
    }

    pub fn section(&self, name: &str) -> Option<&[InfLine]> {
        self.index.get(&name.to_ascii_lowercase()).map(|&i| self.sections[i].1.as_slice())
    }

    /// The `[Strings]` table (keys lowercased); `[Strings.<lcid hex>]` sections are separate.
    pub fn strings(&self) -> &HashMap<String, String> {
        self.strings.get_or_init(|| self.string_section("Strings"))
    }

    pub fn string_section(&self, name: &str) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for l in self.section(name).unwrap_or_default() {
            if let (Some(k), Some(v)) = (&l.key, l.fields.first()) {
                out.insert(k.to_ascii_lowercase(), v.clone());
            }
        }
        out
    }

    /// Value of `key` in `[Version]` (first field, raw).
    pub fn version_value(&self, key: &str) -> Option<&str> {
        self.section("Version")?.iter().find(|l| l.key.as_deref().is_some_and(|k| k.eq_ignore_ascii_case(key))).and_then(|l| l.fields.first()).map(String::as_str)
    }

    /// Lines of `section` whose key equals `key` (case-insensitive).
    pub fn directives<'a>(&'a self, section: &str, key: &'a str) -> impl Iterator<Item = &'a InfLine> + 'a {
        self.section(section).unwrap_or_default().iter().filter(move |l| l.key.as_deref().is_some_and(|k| k.eq_ignore_ascii_case(key)))
    }

    /// All values of `key` directives in `section`, split at commas (e.g. AddReg = a, b).
    pub fn directive_values(&self, section: &str, key: &str) -> Vec<String> {
        self.directives(section, key).flat_map(|l| l.fields.iter().map(|f| f.trim().to_string())).filter(|f| !f.is_empty()).collect()
    }
}

/// Replaces `%token%` by its string (case-insensitive lookup), `%%` by `%`; unknown tokens stay.
pub fn subst(s: &str, strings: &HashMap<String, String>) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%') {
            Some(0) => {
                out.push('%');
                rest = &after[1..];
            }
            Some(j) => {
                let tok = &after[..j];
                match strings.get(&tok.to_ascii_lowercase()) {
                    Some(v) => out.push_str(v),
                    None => {
                        out.push('%');
                        out.push_str(tok);
                        out.push('%');
                    }
                }
                rest = &after[j + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Removes a `;` comment outside quotes; returns the text and whether it ends with a
/// continuation backslash (removed).
fn strip_comment(raw: &str) -> (String, bool) {
    let mut out = String::new();
    let mut inq = false;
    for ch in raw.chars() {
        match ch {
            '"' => {
                inq = !inq;
                out.push(ch);
            }
            ';' if !inq => break,
            _ => out.push(ch),
        }
    }
    let t = out.trim_end();
    if let Some(stripped) = t.strip_suffix('\\') {
        return (stripped.to_string(), true);
    }
    (out, false)
}

/// Splits one logical line into key and fields. The key is the text before the first `=` outside
/// quotes; fields are split at commas outside quotes, quotes removed (`""` inside = `"`).
fn parse_line(t: &str) -> InfLine {
    let chars: Vec<char> = t.chars().collect();
    let mut eq = None;
    let mut inq = false;
    for (i, &c) in chars.iter().enumerate() {
        if c == '"' {
            inq = !inq;
        } else if c == '=' && !inq {
            eq = Some(i);
            break;
        }
    }
    let (key, body): (Option<String>, String) = match eq {
        Some(i) => (Some(unquote(chars[..i].iter().collect::<String>().trim()).0), chars[i + 1..].iter().collect()),
        None => (None, t.to_string()),
    };
    let mut fields = Vec::new();
    let mut quoted = Vec::new();
    let mut cur = String::new();
    let mut inq = false;
    let mut was_quoted = false;
    let bc: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < bc.len() {
        let c = bc[i];
        if c == '"' {
            if inq && bc.get(i + 1) == Some(&'"') {
                cur.push('"');
                i += 2;
                continue;
            }
            inq = !inq;
            was_quoted = true;
        } else if c == ',' && !inq {
            fields.push(if was_quoted { cur.clone() } else { cur.trim().to_string() });
            quoted.push(was_quoted);
            cur.clear();
            was_quoted = false;
        } else if inq {
            cur.push(c);
        } else if c.is_whitespace() && (cur.is_empty() || was_quoted) {
            // blanks before a field and after a closing quote do not belong to it
        } else {
            cur.push(c);
        }
        i += 1;
    }
    fields.push(if was_quoted { cur } else { cur.trim().to_string() });
    quoted.push(was_quoted);
    InfLine { key, fields, quoted }
}

fn unquote(s: &str) -> (String, bool) {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        return (t[1..t.len() - 1].replace("\"\"", "\""), true);
    }
    (t.to_string(), false)
}

/// An install section with its `Include=`/`Needs=` expansion: `(inf name, section name)` pairs in
/// processing order (the section itself first, then each needed section of the included INFs).
pub fn needed_sections<R: std::ops::Deref<Target = Inf>>(inf_name: &str, inf: &Inf, section: &str, load: &dyn Fn(&str) -> Option<R>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    expand_needs(inf_name, inf, section, load, 0, &mut seen, &mut out);
    out
}

/// An INF handed out by a loader: borrowed (the INF being generated) or shared from a cache, so
/// expanding `Include=`/`Needs=` never copies a parsed INF.
#[derive(Clone)]
pub enum InfRef<'a> {
    Borrowed(&'a Inf),
    Shared(std::rc::Rc<Inf>),
}

impl std::ops::Deref for InfRef<'_> {
    type Target = Inf;
    fn deref(&self) -> &Inf {
        match self {
            InfRef::Borrowed(i) => i,
            InfRef::Shared(i) => i,
        }
    }
}

/// Deepest `Needs=` chain followed; real INFs use one level, a cycle (A needs B needs A) must not recurse forever.
const MAX_NEEDS_DEPTH: usize = 8;

fn expand_needs<R: std::ops::Deref<Target = Inf>>(
    inf_name: &str,
    inf: &Inf,
    section: &str,
    load: &dyn Fn(&str) -> Option<R>,
    depth: usize,
    seen: &mut std::collections::HashSet<(String, String)>,
    out: &mut Vec<(String, String)>,
) {
    let entry = (inf_name.to_ascii_lowercase(), section.to_string());
    // each section once: a cycle or a diamond adds nothing new
    if !seen.insert((entry.0.clone(), section.to_ascii_lowercase())) {
        return;
    }
    out.push(entry);
    if depth >= MAX_NEEDS_DEPTH {
        return;
    }
    let includes: Vec<String> = inf.directive_values(section, "Include").into_iter().map(|s| s.to_ascii_lowercase()).collect();
    let needs = inf.directive_values(section, "Needs");
    if needs.is_empty() {
        return;
    }
    let loaded: Vec<(String, R)> = includes.iter().filter_map(|n| load(n).map(|i| (n.clone(), i))).collect();
    for need in needs {
        // a needed section comes from the first included INF that has it (or this INF)
        if let Some((n, i)) = loaded.iter().find(|(_, i)| i.section(&need).is_some()) {
            expand_needs(n, i, &need, load, depth + 1, seen, out);
        } else if inf.section(&need).is_some() {
            expand_needs(inf_name, inf, &need, load, depth + 1, seen, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_cycle_terminates() {
        let inf = Inf::parse("[A]\nNeeds=B\n[B]\nNeeds=A,B\nX=1\n");
        let v = needed_sections::<std::rc::Rc<Inf>>("x.inf", &inf, "A", &|_| None);
        assert_eq!(v, vec![("x.inf".to_string(), "A".to_string()), ("x.inf".to_string(), "B".to_string())]);
    }

    #[test]
    fn lines_fields_comments_continuation() {
        let inf = Inf::parse(
            "; header\n[Version]\nSignature=\"$Windows NT$\" ; c\nClass = MEDIA\n\n[A.AddReg]\nHKLM,%MC%\\%G%,Name,,%N% ; x\nHKR,,\"Quoted, comma\",0x10001,1\nHKR,,Multi,\\\n  0x10000,\"a\",\"b\"\n[Strings]\nMC=\"SYSTEM\\CurrentControlSet\\Control\\MediaCategories\"\nG=\"{00DFF077-96E3-11d2-AC4C-00C04F8EFB68}\"\nN=\"Stereo Mix\"\n",
        );
        assert_eq!(inf.version_value("class"), Some("MEDIA"));
        assert_eq!(inf.version_value("Signature"), Some("$Windows NT$"));
        let s = inf.section("a.addreg").unwrap();
        assert_eq!(s.len(), 3);
        assert_eq!(s[0].fields, vec!["HKLM", "%MC%\\%G%", "Name", "", "%N%"]);
        assert_eq!(s[1].fields[2], "Quoted, comma");
        assert_eq!(s[2].fields, vec!["HKR", "", "Multi", "0x10000", "a", "b"]);
        let st = inf.strings();
        assert_eq!(subst(&s[0].fields[1], st), "SYSTEM\\CurrentControlSet\\Control\\MediaCategories\\{00DFF077-96E3-11d2-AC4C-00C04F8EFB68}");
        assert_eq!(subst("100%%", st), "100%");
    }
}
