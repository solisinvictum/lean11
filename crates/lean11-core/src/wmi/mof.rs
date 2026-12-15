//! MOF compiler model: what `mofd.dll` produces from MOF text, as models of [`super::object`].
//!
//! Port of the verified Python model `scripts/re/mofc.py`. Pipeline:
//! - [`read_mof`]: bytes -> text (UTF-16 BOM, UTF-8 BOM, UTF-8, else CP1252);
//! - [`lex`] / [`Parser`]: tokens and syntax tree (pragmas, `#include`, qualifier declarations, classes,
//!   instances, aliases);
//! - [`Compiler`]: the semantics (flavors, qualifier propagation, ID qualifiers, `__PARAMETERS` objects of
//!   methods, CIMTYPE qualifiers, `NamespaceSecuritySDDL` -> `__thisNAMESPACE`, value conversion) producing
//!   `(namespace, Item)` pairs;
//! - checker helpers ([`fill_undefined`], [`class_compare`], [`check_compiled`], ...) that compare compiled
//!   objects with the objects of a stored repository.
//!
//! Not ported: `hidden_diff` (needs the private `infer_hidden` of `object`; the compiler always gives
//! default hidden inputs, exactly as the Python model does).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use anyhow::{Result, anyhow, bail};

use super::object::{
    ClassDef, ClassPart, EmbObj, Hidden, InhSlot, InstValue, Instance, KeyKind, Method, MethodsPart, Model, Name,
    ParseCtx, Prop, Qual, Repo, Report, Value, build, parse, sha, tsize,
};

// =============================================================================================
// Reading and lexer
// =============================================================================================

/// CP1252 mapping of the bytes 0x80..=0x9f (0 = undefined -> U+FFFD).
const CP1252_HIGH: [u16; 32] = [
    0x20ac, 0, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017d, 0,
    0, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0, 0x017e,
    0x0178,
];

/// Decode the bytes of a MOF file: UTF-16 with BOM, UTF-8 with BOM, UTF-8, else ANSI (CP1252).
pub fn read_mof(raw: &[u8]) -> Result<String> {
    if raw.starts_with(&[0xff, 0xfe]) || raw.starts_with(&[0xfe, 0xff]) {
        let le = raw[0] == 0xff;
        let units: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) })
            .collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    if raw.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Ok(String::from_utf8(raw[3..].to_vec())?);
    }
    match std::str::from_utf8(raw) {
        Ok(s) => Ok(s.to_string()),
        Err(_) => Ok(raw
            .iter()
            .map(|&b| {
                if (0x80..0xa0).contains(&b) {
                    let u = CP1252_HIGH[(b - 0x80) as usize];
                    char::from_u32(if u == 0 { 0xfffd } else { u as u32 }).unwrap_or('\u{fffd}')
                } else {
                    b as char
                }
            })
            .collect()),
    }
}

/// [`read_mof`] of a file.
pub fn read_mof_file(path: &Path) -> Result<String> {
    let raw = std::fs::read(path).map_err(|e| anyhow!("{}: {}", path.display(), e))?;
    read_mof(&raw)
}

/// Token kind with its value.
#[derive(Debug, Clone, PartialEq)]
pub enum Tk {
    /// `#word` (lower case word without `#`).
    Pragma(String),
    /// Double-quoted string (escapes resolved).
    Str(String),
    /// Single-quoted character literal.
    Char(String),
    /// `$alias` (without `$`).
    Alias(String),
    /// Integer literal (decimal, octal, hex, binary).
    Int(i128),
    /// Real literal.
    Real(f64),
    /// Identifier or keyword.
    Id(String),
    /// Punctuation `{}[]();:=,-+.`.
    P(char),
    /// End of input.
    Eof,
}

/// Token with its line number.
#[derive(Debug, Clone, PartialEq)]
pub struct Tok {
    /// Kind and value.
    pub k: Tk,
    /// 1-based line.
    pub line: usize,
}

fn is_id_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || ('\u{80}'..='\u{ffff}').contains(&c)
}

fn is_id_char(c: char) -> bool {
    is_id_start(c) || c.is_ascii_digit()
}

/// Lex a string literal; `t[i]` is the opening quote `q`. -> (string, index after the closing quote).
fn lex_string(t: &[char], i: usize, q: char) -> Result<(String, usize)> {
    let mut i = i + 1;
    let mut out = String::new();
    loop {
        let Some(&c) = t.get(i) else { bail!("unterminated string") };
        if c == q {
            return Ok((out, i + 1));
        }
        if c == '\\' {
            i += 1;
            let Some(&c) = t.get(i) else { bail!("unterminated string") };
            if c == 'x' || c == 'X' {
                let mut n = 0;
                let mut v = 0u32;
                while n < 4 {
                    match t.get(i + 1 + n).and_then(|d| d.to_digit(16)) {
                        Some(d) => v = v * 16 + d,
                        None => break,
                    }
                    n += 1;
                }
                if n > 0 {
                    out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
                    i += 1 + n;
                    continue;
                }
            }
            out.push(match c {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'b' => '\u{8}',
                'f' => '\u{c}',
                other => other,
            });
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
}

/// `\` followed by optional blanks and a newline (line continuation) at `i`?
fn is_continuation(t: &[char], i: usize) -> bool {
    let mut j = i + 1;
    while matches!(t.get(j), Some(' ') | Some('\t')) {
        j += 1;
    }
    if t.get(j) == Some(&'\r') {
        j += 1;
    }
    t.get(j) == Some(&'\n')
}

fn starts_with_at(t: &[char], i: usize, s: &str) -> bool {
    s.chars().enumerate().all(|(k, c)| t.get(i + k) == Some(&c))
}

/// Number at `i` (first char is a digit) -> (token, end index).
fn lex_number(t: &[char], i: usize) -> Result<(Tk, usize)> {
    let n = t.len();
    let digit = |j: usize| t.get(j).is_some_and(|c| c.is_ascii_digit());
    // hexadecimal
    if t[i] == '0' && matches!(t.get(i + 1), Some('x') | Some('X')) && t.get(i + 2).is_some_and(|c| c.is_ascii_hexdigit())
    {
        let mut j = i + 2;
        while j < n && t[j].is_ascii_hexdigit() {
            j += 1;
        }
        let s: String = t[i + 2..j].iter().collect();
        return Ok((Tk::Int(i128::from_str_radix(&s, 16)?), j));
    }
    let mut j = i;
    while digit(j) {
        j += 1;
    }
    let int_end = j;
    // exponent `[eE][+-]?[0-9]+` starting at p -> end
    let exp_at = |p: usize| -> Option<usize> {
        if !matches!(t.get(p), Some('e') | Some('E')) {
            return None;
        }
        let mut q = p + 1;
        if matches!(t.get(q), Some('+') | Some('-')) {
            q += 1;
        }
        if !digit(q) {
            return None;
        }
        while digit(q) {
            q += 1;
        }
        Some(q)
    };
    let real = |end: usize| -> Result<(Tk, usize)> {
        let s: String = t[i..end].iter().collect();
        Ok((Tk::Real(s.parse::<f64>()?), end))
    };
    if t.get(int_end) == Some(&'.') {
        let mut q = int_end + 1;
        while digit(q) {
            q += 1;
        }
        if let Some(e) = exp_at(q) {
            q = e;
        }
        return real(q);
    }
    if let Some(e) = exp_at(int_end) {
        return real(e);
    }
    let s: String = t[i..int_end].iter().collect();
    // binary `[01]+[bB]` followed by a non-word character
    let mut k = i;
    while matches!(t.get(k), Some('0') | Some('1')) {
        k += 1;
    }
    if k > i && matches!(t.get(k), Some('b') | Some('B')) && k + 1 - i > s.len() && !t.get(k + 1).is_some_and(|c| is_id_char(*c))
    {
        let b: String = t[i..k].iter().collect();
        return Ok((Tk::Int(i128::from_str_radix(&b, 2)?), k + 1));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Ok((Tk::Int(i128::from_str_radix(&s, 8)?), int_end));
    }
    Ok((Tk::Int(s.parse::<i128>()?), int_end))
}

/// Tokenize MOF text (comments, line continuations, strings with escapes, `#pragma`/`#include`).
pub fn lex(text: &str) -> Result<Vec<Tok>> {
    let t: Vec<char> = text.chars().collect();
    let n = t.len();
    let mut toks = Vec::new();
    let mut i = 0;
    let mut line = 1usize;
    while i < n {
        let c = t[i];
        if c == '\n' {
            line += 1;
            i += 1;
        } else if matches!(c, ' ' | '\t' | '\r' | '\u{feff}' | '\0') {
            i += 1;
        } else if c == '\\' && is_continuation(&t, i) {
            i += 1;
        } else if starts_with_at(&t, i, "//") {
            while i < n && t[i] != '\n' {
                i += 1;
            }
        } else if starts_with_at(&t, i, "/*") {
            let mut j = i + 2;
            let mut end = n;
            while j + 1 < n {
                if t[j] == '*' && t[j + 1] == '/' {
                    end = j + 2;
                    break;
                }
                j += 1;
            }
            line += t[i..end].iter().filter(|&&x| x == '\n').count();
            i = end;
        } else if c == '#' {
            let mut j = i + 1;
            while j < n && t[j].is_whitespace() {
                j += 1;
            }
            let s0 = j;
            while j < n && t[j].is_ascii_alphabetic() {
                j += 1;
            }
            if j == s0 {
                bail!("bad # at line {}", line);
            }
            let w: String = t[s0..j].iter().collect();
            toks.push(Tok { k: Tk::Pragma(w.to_lowercase()), line });
            i = j;
        } else if c == '"' {
            let (s, j) = lex_string(&t, i, '"')?;
            toks.push(Tok { k: Tk::Str(s), line });
            i = j;
        } else if c == '\'' {
            let (s, j) = lex_string(&t, i, '\'')?;
            toks.push(Tok { k: Tk::Char(s), line });
            i = j;
        } else if c == '$' {
            if !t.get(i + 1).is_some_and(|c| is_id_start(*c)) {
                bail!("bad alias at line {}", line);
            }
            let mut j = i + 1;
            while j < n && is_id_char(t[j]) {
                j += 1;
            }
            toks.push(Tok { k: Tk::Alias(t[i + 1..j].iter().collect()), line });
            i = j;
        } else if c.is_ascii_digit() {
            let (k, j) = lex_number(&t, i)?;
            toks.push(Tok { k, line });
            i = j;
        } else if is_id_start(c) {
            let mut j = i;
            while j < n && is_id_char(t[j]) {
                j += 1;
            }
            toks.push(Tok { k: Tk::Id(t[i..j].iter().collect()), line });
            i = j;
        } else if "{}[]();:=,-+.".contains(c) {
            toks.push(Tok { k: Tk::P(c), line });
            i += 1;
        } else {
            bail!("bad character {:?} at line {}", c, line);
        }
    }
    toks.push(Tok { k: Tk::Eof, line });
    Ok(toks)
}

// =============================================================================================
// Syntax tree
// =============================================================================================

/// A literal value as written.
#[derive(Debug, Clone, PartialEq)]
pub enum Lit {
    /// String (adjacent literals concatenated).
    Str(String),
    /// Integer.
    Int(i128),
    /// Real.
    Real(f64),
    /// `TRUE` / `FALSE`.
    Bool(bool),
    /// `NULL`.
    Null,
    /// `$alias` reference.
    Alias(String),
    /// Character literal.
    Char(String),
    /// Embedded `instance of ...` object.
    Object(Box<InstDecl>),
}

/// A value: one literal or a `{ ... }` list.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    /// Scalar.
    One(Lit),
    /// Array initializer.
    List(Vec<Lit>),
}

/// Qualifier as written: `value` None = no value given (boolean TRUE); flavor operations in order.
#[derive(Debug, Clone, PartialEq)]
pub struct Q {
    /// Name as written.
    pub name: String,
    /// Value.
    pub value: Option<Val>,
    /// Flavor words (`ti`, `ts`, `do`, `eo`, `nti`, `nts`, `res`, `am`).
    pub ops: Vec<&'static str>,
    /// Line.
    pub line: usize,
}

/// Property, method or method parameter declaration.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PropDecl {
    /// Qualifiers.
    pub quals: Vec<Q>,
    /// Lower-case base type (`string`, `object`, `void`, ...).
    pub ty: String,
    /// `ref`.
    pub is_ref: bool,
    /// Referenced / embedded class.
    pub cls: Option<String>,
    /// Type name as written.
    pub tname: String,
    /// Name.
    pub name: String,
    /// Array.
    pub array: bool,
    /// Initializer.
    pub value: Option<Val>,
    /// Line.
    pub line: usize,
    /// Parameters (methods only).
    pub params: Option<Vec<PropDecl>>,
}

/// Class declaration.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClassDecl {
    /// Class qualifiers.
    pub quals: Vec<Q>,
    /// Name.
    pub name: String,
    /// Superclass.
    pub sup: Option<String>,
    /// Properties and methods.
    pub members: Vec<PropDecl>,
    /// `as $alias`.
    pub alias: Option<String>,
    /// Line.
    pub line: usize,
}

/// `instance of` declaration.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct InstDecl {
    /// Instance qualifiers.
    pub quals: Vec<Q>,
    /// Class name.
    pub cls: String,
    /// Alias.
    pub alias: Option<String>,
    /// (name, value, qualifiers) of the assigned properties.
    pub props: Vec<(String, Option<Val>, Vec<Q>)>,
    /// Line.
    pub line: usize,
}

/// `qualifier` declaration (parsed, not compiled).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct QualDecl {
    /// Name.
    pub name: String,
    /// Lower-case type.
    pub ty: String,
    /// Array type.
    pub array: bool,
    /// Default value.
    pub value: Option<Val>,
    /// Scopes (lower case).
    pub scope: Vec<String>,
    /// Flavor words.
    pub ops: Vec<&'static str>,
    /// Only a flavor declaration (`qualifier X : ToSubclass;`).
    pub only_flavor: bool,
}

/// `#pragma name(args)` or `#include("file")`.
#[derive(Debug, Clone, PartialEq)]
pub struct PragmaNode {
    /// Lower-case name (`namespace`, `include`, `deleteclass`, ...).
    pub name: String,
    /// Arguments as text.
    pub args: Vec<String>,
    /// Line.
    pub line: usize,
}

/// Top-level construct.
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    /// Pragma / include.
    Pragma(PragmaNode),
    /// Class.
    Class(ClassDecl),
    /// Instance.
    Inst(InstDecl),
    /// Qualifier declaration.
    Qual(QualDecl),
}

/// CIM type word of a base type name (lower case).
fn base_type(n: &str) -> Option<u32> {
    Some(match n {
        "sint8" => 0x10,
        "uint8" => 0x11,
        "sint16" => 2,
        "uint16" => 0x12,
        "sint32" => 3,
        "uint32" => 0x13,
        "sint64" => 0x14,
        "uint64" => 0x15,
        "real32" => 4,
        "real64" => 5,
        "boolean" => 0xb,
        "string" => 8,
        "char16" => 0x67,
        "datetime" => 0x65,
        _ => return None,
    })
}

fn flavor_word(w: &str) -> Option<&'static str> {
    Some(match w {
        "toinstance" => "ti",
        "tosubclass" => "ts",
        "disableoverride" => "do",
        "enableoverride" => "eo",
        "nottoinstance" => "nti",
        "nottosubclass" => "nts",
        "restricted" => "res",
        "amended" => "am",
        _ => return None,
    })
}

fn tok_text(k: &Tk) -> String {
    match k {
        Tk::Pragma(s) | Tk::Str(s) | Tk::Char(s) | Tk::Alias(s) | Tk::Id(s) => s.clone(),
        Tk::Int(i) => i.to_string(),
        Tk::Real(f) => py_float(*f),
        Tk::P(c) => c.to_string(),
        Tk::Eof => String::new(),
    }
}

/// Python-like `str(float)`.
fn py_float(f: f64) -> String {
    if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e16 { format!("{:.1}", f) } else { format!("{}", f) }
}

/// Recursive descent parser of MOF text.
pub struct Parser {
    t: Vec<Tok>,
    i: usize,
}

impl Parser {
    /// Lex `text` and prepare parsing.
    pub fn new(text: &str) -> Result<Parser> {
        Ok(Parser { t: lex(text)?, i: 0 })
    }

    fn tok(&self) -> &Tok {
        &self.t[self.i.min(self.t.len() - 1)]
    }

    fn next(&mut self) -> Result<Tok> {
        let t = self.t.get(self.i).cloned().ok_or_else(|| anyhow!("unexpected end of input"))?;
        self.i += 1;
        Ok(t)
    }

    fn next_text(&mut self) -> Result<String> {
        Ok(tok_text(&self.next()?.k))
    }

    fn err<T>(&self, msg: &str) -> Result<T> {
        bail!("line {}: {} (at {:?})", self.tok().line, msg, self.tok().k)
    }

    fn isp(&self, c: char) -> bool {
        self.tok().k == Tk::P(c)
    }

    /// Current token is the identifier `v` (case-insensitive).
    fn isid(&self, v: &str) -> bool {
        matches!(&self.tok().k, Tk::Id(s) if s.eq_ignore_ascii_case(v))
    }

    fn expect(&mut self, c: char) -> Result<Tok> {
        if !self.isp(c) {
            return self.err(&format!("expected {:?}", c));
        }
        self.next()
    }

    // ---- values

    fn literal(&mut self) -> Result<Lit> {
        if let Tk::Str(_) = self.tok().k {
            let mut v = String::new();
            while let Tk::Str(s) = &self.tok().k {
                v.push_str(s);
                self.i += 1;
            }
            return Ok(Lit::Str(v));
        }
        let mut sign = 1i128;
        let mut t = self.tok().k.clone();
        if self.isp('-') || self.isp('+') {
            sign = if self.next()?.k == Tk::P('-') { -1 } else { 1 };
            t = self.tok().k.clone();
            if !matches!(t, Tk::Int(_) | Tk::Real(_)) {
                return self.err("number expected");
            }
        }
        match t {
            Tk::Int(v) => {
                self.next()?;
                Ok(Lit::Int(sign * v))
            }
            Tk::Real(v) => {
                self.next()?;
                Ok(Lit::Real(sign as f64 * v))
            }
            Tk::Char(s) => {
                self.next()?;
                Ok(Lit::Char(s))
            }
            Tk::Alias(s) => {
                self.next()?;
                Ok(Lit::Alias(s))
            }
            Tk::Id(s) => match s.to_lowercase().as_str() {
                "true" => {
                    self.next()?;
                    Ok(Lit::Bool(true))
                }
                "false" => {
                    self.next()?;
                    Ok(Lit::Bool(false))
                }
                "null" => {
                    self.next()?;
                    Ok(Lit::Null)
                }
                "instance" => Ok(Lit::Object(Box::new(self.instance()?))),
                _ => self.err("value expected"),
            },
            _ => self.err("value expected"),
        }
    }

    fn value(&mut self) -> Result<Val> {
        if self.isp('{') {
            self.next()?;
            let mut items = Vec::new();
            while !self.isp('}') {
                items.push(self.literal()?);
                if self.isp(',') {
                    self.next()?;
                } else {
                    break;
                }
            }
            self.expect('}')?;
            return Ok(Val::List(items));
        }
        Ok(Val::One(self.literal()?))
    }

    // ---- qualifiers

    fn flavors(&mut self) -> Result<Vec<&'static str>> {
        let mut ops = Vec::new();
        while self.isp(':') {
            self.next()?;
        }
        while let Tk::Id(s) = &self.tok().k {
            let Some(w) = flavor_word(&s.to_lowercase()) else { break };
            ops.push(w);
            self.i += 1;
        }
        Ok(ops)
    }

    fn qualifiers(&mut self) -> Result<Vec<Q>> {
        let mut qs = Vec::new();
        if !self.isp('[') {
            return Ok(qs);
        }
        self.next()?;
        loop {
            let line = self.tok().line;
            let Tk::Id(name) = self.tok().k.clone() else { return self.err("qualifier name expected") };
            self.next()?;
            let mut value = None;
            if self.isp('(') {
                self.next()?;
                let v = self.literal()?;
                self.expect(')')?;
                value = Some(Val::One(v));
            } else if self.isp('{') {
                value = Some(self.value()?);
            }
            let mut ops = Vec::new();
            if self.isp(':') {
                self.next()?;
                ops = self.flavors()?;
            }
            qs.push(Q { name, value, ops, line });
            if self.isp(',') {
                self.next()?;
                continue;
            }
            break;
        }
        self.expect(']')?;
        Ok(qs)
    }

    // ---- top level

    /// Parse the whole text into top-level nodes.
    pub fn parse(&mut self) -> Result<Vec<Node>> {
        let mut out = Vec::new();
        while self.tok().k != Tk::Eof {
            if let Tk::Pragma(_) = self.tok().k {
                out.push(Node::Pragma(self.pragma()?));
                continue;
            }
            if self.isp(';') {
                self.next()?;
                continue;
            }
            let quals = self.qualifiers()?;
            if self.isid("class") {
                out.push(Node::Class(self.class_decl(quals)?));
            } else if self.isid("instance") {
                let mut inst = self.instance()?;
                inst.quals = quals;
                self.expect(';')?;
                out.push(Node::Inst(inst));
            } else if self.isid("qualifier") && quals.is_empty() {
                out.push(Node::Qual(self.qual_decl()?));
            } else {
                return self.err("class, instance or qualifier expected");
            }
        }
        Ok(out)
    }

    fn pragma(&mut self) -> Result<PragmaNode> {
        let t = self.next()?;
        let Tk::Pragma(w) = &t.k else { return self.err("pragma expected") };
        let name = if w == "pragma" {
            let Tk::Id(n) = self.tok().k.clone() else { return self.err("pragma name") };
            self.next()?;
            n
        } else {
            w.clone()
        };
        let mut args = Vec::new();
        if self.isp('(') {
            self.next()?;
            while !self.isp(')') {
                if matches!(self.tok().k, Tk::Str(_) | Tk::Int(_) | Tk::Id(_)) {
                    args.push(self.next_text()?);
                } else {
                    return self.err("pragma argument");
                }
                if self.isp(',') {
                    self.next()?;
                }
            }
            self.expect(')')?;
        }
        Ok(PragmaNode { name: name.to_lowercase(), args, line: t.line })
    }

    fn qual_decl(&mut self) -> Result<QualDecl> {
        self.next()?;
        let mut d = QualDecl { name: self.next_text()?, ..QualDecl::default() };
        if self.isp(':') {
            if let Some(Tok { k: Tk::Id(s), .. }) = self.t.get(self.i + 1) {
                if flavor_word(&s.to_lowercase()).is_some() {
                    self.next()?;
                    d.ops = self.flavors()?;
                    d.only_flavor = true;
                    self.expect(';')?;
                    return Ok(d);
                }
            }
        }
        self.expect(':')?;
        d.ty = self.next_text()?.to_lowercase();
        if self.isp('[') {
            self.next()?;
            self.expect(']')?;
            d.array = true;
        }
        if self.isp('=') {
            self.next()?;
            d.value = Some(self.value()?);
        }
        while self.isp(',') {
            self.next()?;
            let kw = self.next_text()?.to_lowercase();
            self.expect('(')?;
            if kw == "scope" {
                while !self.isp(')') {
                    d.scope.push(self.next_text()?.to_lowercase());
                    if self.isp(',') {
                        self.next()?;
                    }
                }
            } else if kw == "flavor" {
                while !self.isp(')') {
                    let w = self.next_text()?.to_lowercase();
                    if let Some(f) = flavor_word(&w) {
                        d.ops.push(f);
                    }
                    if self.isp(',') {
                        self.next()?;
                    }
                }
            }
            self.expect(')')?;
        }
        self.expect(';')?;
        Ok(d)
    }

    fn instance(&mut self) -> Result<InstDecl> {
        let mut d = InstDecl { line: self.tok().line, ..InstDecl::default() };
        self.next()?;
        if !self.isid("of") {
            return self.err("'of' expected");
        }
        self.next()?;
        d.cls = self.next_text()?;
        if self.isid("as") {
            self.next()?;
            d.alias = Some(self.next_text()?);
        }
        self.expect('{')?;
        while !self.isp('}') {
            let quals = self.qualifiers()?;
            let name = self.next_text()?;
            let mut val = None;
            if self.isp('=') {
                self.next()?;
                val = Some(self.value()?);
            }
            self.expect(';')?;
            d.props.push((name, val, quals));
        }
        self.expect('}')?;
        Ok(d)
    }

    fn class_decl(&mut self, quals: Vec<Q>) -> Result<ClassDecl> {
        let mut d = ClassDecl { quals, line: self.tok().line, ..ClassDecl::default() };
        self.next()?;
        d.name = self.next_text()?;
        if self.isp(':') {
            self.next()?;
            d.sup = Some(self.next_text()?);
        }
        if self.isid("as") {
            self.next()?;
            d.alias = Some(self.next_text()?);
        }
        self.expect('{')?;
        while !self.isp('}') {
            d.members.push(self.member()?);
        }
        self.expect('}')?;
        self.expect(';')?;
        Ok(d)
    }

    /// `type [ref] name` -> fills type, class, ref and name of `p`.
    fn decl_type(&mut self, p: &mut PropDecl) -> Result<()> {
        let tn = self.next_text()?;
        let lt = tn.to_lowercase();
        p.cls = None;
        p.tname = tn.clone();
        if base_type(&lt).is_some() {
            p.ty = lt.clone();
        } else if lt == "void" {
            p.ty = "void".into();
        } else if lt == "object" && !self.isid("ref") {
            p.ty = "object".into();
        } else {
            p.cls = Some(tn);
            p.ty = "object".into();
        }
        if self.isid("ref") {
            self.next()?;
            p.is_ref = true;
            if lt == "object" {
                p.cls = None;
            }
        }
        p.name = self.next_text()?;
        Ok(())
    }

    /// Optional `[ n ]` after a name.
    fn array_suffix(&mut self) -> Result<bool> {
        if self.isp('[') {
            self.next()?;
            if matches!(self.tok().k, Tk::Int(_)) {
                self.next()?;
            }
            self.expect(']')?;
            return Ok(true);
        }
        Ok(false)
    }

    fn member(&mut self) -> Result<PropDecl> {
        let mut p = PropDecl { quals: self.qualifiers()?, line: self.tok().line, ..PropDecl::default() };
        self.decl_type(&mut p)?;
        if self.isp('(') {
            self.next()?;
            let mut params = Vec::new();
            while !self.isp(')') {
                let mut a = PropDecl { quals: self.qualifiers()?, line: self.tok().line, ..PropDecl::default() };
                self.decl_type(&mut a)?;
                a.array = self.array_suffix()?;
                if self.isp('=') {
                    self.next()?;
                    a.value = Some(self.value()?);
                }
                params.push(a);
                if self.isp(',') {
                    self.next()?;
                }
            }
            self.expect(')')?;
            self.expect(';')?;
            p.params = Some(params);
            return Ok(p);
        }
        p.array = self.array_suffix()?;
        if self.isp('=') {
            self.next()?;
            p.value = Some(self.value()?);
        }
        self.expect(';')?;
        Ok(p)
    }
}

/// Parse MOF text into nodes.
pub fn parse_mof(text: &str) -> Result<Vec<Node>> {
    Parser::new(text)?.parse()
}

// =============================================================================================
// SDDL -> self-relative security descriptor
// =============================================================================================

/// Well-known SID abbreviations of SDDL.
fn sid_alias(s: &str) -> &str {
    match s {
        "BA" => "S-1-5-32-544",
        "SY" => "S-1-5-18",
        "AU" => "S-1-5-11",
        "WD" => "S-1-1-0",
        "BU" => "S-1-5-32-545",
        "BG" => "S-1-5-32-546",
        "LS" => "S-1-5-19",
        "NS" => "S-1-5-20",
        "IU" => "S-1-5-4",
        "NU" => "S-1-5-2",
        "AN" => "S-1-5-7",
        "PU" => "S-1-5-32-547",
        "SO" => "S-1-5-32-549",
        "AO" => "S-1-5-32-548",
        "BO" => "S-1-5-32-551",
        "RD" => "S-1-5-32-555",
        "RU" => "S-1-5-32-554",
        "LU" => "S-1-5-32-559",
        "MU" => "S-1-5-32-558",
        "SU" => "S-1-5-6",
        "CO" => "S-1-3-0",
        "CG" => "S-1-3-1",
        "OW" => "S-1-3-4",
        "ER" => "S-1-5-32-573",
        "RC" => "S-1-5-12",
        "NO" => "S-1-5-32-556",
        "AC" => "S-1-15-2-1",
        "RS" => "S-1-5-32-575",
        "WR" => "S-1-5-33",
        "IS" => "S-1-5-32-568",
        other => other,
    }
}

fn ace_type(s: &str) -> Result<u8> {
    Ok(match s {
        "A" => 0,
        "D" => 1,
        "AU" => 2,
        "AL" => 3,
        "OA" => 5,
        "OD" => 6,
        _ => bail!("unknown ACE type {:?}", s),
    })
}

fn ace_flag(s: &str) -> Result<u8> {
    Ok(match s {
        "CI" => 2,
        "OI" => 1,
        "NP" => 4,
        "IO" => 8,
        "ID" => 0x10,
        "SA" => 0x40,
        "FA" => 0x80,
        _ => bail!("unknown ACE flag {:?}", s),
    })
}

fn right_bits(s: &str) -> Result<u32> {
    Ok(match s {
        "GA" => 0x1000_0000,
        "GR" => 0x8000_0000,
        "GW" => 0x4000_0000,
        "GX" => 0x2000_0000,
        "RC" => 0x20000,
        "SD" => 0x10000,
        "WD" => 0x40000,
        "WO" => 0x80000,
        "RP" => 0x10,
        "WP" => 0x20,
        "CC" => 1,
        "DC" => 2,
        "LC" => 4,
        "SW" => 8,
        "LO" => 0x80,
        "DT" => 0x40,
        "CR" => 0x100,
        "FA" => 0x1f01ff,
        "FR" => 0x120089,
        "FW" => 0x120116,
        "FX" => 0x1200a0,
        "KA" => 0xf003f,
        "KR" => 0x20019,
        "KW" => 0x20006,
        "KX" => 0x20019,
        _ => bail!("unknown right {:?}", s),
    })
}

/// Non-overlapping two-letter upper-case groups of `s` (`re.findall('[A-Z]{2}', s)`).
fn pairs(s: &str) -> Vec<String> {
    let c: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < c.len() {
        if c[i].is_ascii_uppercase() && c[i + 1].is_ascii_uppercase() {
            out.push(c[i..i + 2].iter().collect());
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

/// Binary SID of a SID string (`S-1-5-18`) or SDDL alias (`BA`).
pub fn sid_bytes(sid: &str) -> Result<Vec<u8>> {
    let sid = sid_alias(sid);
    let p = sid
        .split('-')
        .skip(1)
        .map(|x| x.trim().parse::<u64>().map_err(|e| anyhow!("bad SID {:?}: {}", sid, e)))
        .collect::<Result<Vec<u64>>>()?;
    if p.len() < 2 {
        bail!("bad SID {:?}", sid);
    }
    let subs = &p[2..];
    let mut out = vec![p[0] as u8, subs.len() as u8];
    out.extend_from_slice(&p[1].to_be_bytes()[2..]);
    for x in subs {
        out.extend_from_slice(&(*x as u32).to_le_bytes());
    }
    Ok(out)
}

fn le16(b: &[u8], o: usize) -> Result<usize> {
    let s = b.get(o..o + 2).ok_or_else(|| anyhow!("security descriptor truncated"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]) as usize)
}

fn le32(b: &[u8], o: usize) -> Result<usize> {
    let s = b.get(o..o + 4).ok_or_else(|| anyhow!("security descriptor truncated"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
}

/// SDDL string -> self-relative SECURITY_DESCRIPTOR bytes (layout DACL, SACL, owner, group as written by
/// advapi32). With `parent_sd` the inheritable ACEs of the parent namespace's DACL are appended to an
/// unprotected DACL (wbemcore behaviour).
pub fn sddl_to_sd(sddl: &str, parent_sd: Option<&[u8]>) -> Result<Vec<u8>> {
    let ch: Vec<char> = sddl.chars().collect();
    let mut idx: Vec<(usize, char)> = Vec::new();
    let mut i = 0;
    while i + 1 < ch.len() {
        let prev_ok = i == 0 || {
            let p = ch[i - 1];
            p == ')' || p.is_ascii_uppercase() || p.is_ascii_digit() || p == '-'
        };
        if "OGDS".contains(ch[i]) && ch[i + 1] == ':' && prev_ok {
            idx.push((i, ch[i]));
            i += 2;
        } else {
            i += 1;
        }
    }
    let mut parts: HashMap<char, String> = HashMap::new();
    for (n, (pos, k)) in idx.iter().enumerate() {
        let end = idx.get(n + 1).map(|x| x.0).unwrap_or(ch.len());
        parts.insert(*k, ch[pos + 2..end].iter().collect());
    }
    let mut control: u32 = 0x8000;
    let mut dacl: Vec<u8> = Vec::new();
    let mut sacl: Vec<u8> = Vec::new();
    for k in ['D', 'S'] {
        let Some(body) = parts.get(&k) else { continue };
        let fl: String = body.chars().take_while(|c| c.is_ascii_uppercase()).collect();
        let rest = &body[fl.len()..];
        let mut aces: Vec<u8> = Vec::new();
        let mut n = 0u16;
        let mut pos = 0;
        while let Some(o) = rest[pos..].find('(') {
            let st = pos + o + 1;
            let Some(c) = rest[st..].find(')') else { break };
            let a = &rest[st..st + c];
            pos = st + c + 1;
            let f: Vec<&str> = a.split(';').collect();
            if f.len() < 6 {
                bail!("bad ACE {:?}", a);
            }
            let typ = ace_type(f[0])?;
            let mut af = 0u8;
            for x in pairs(f[1]) {
                af |= ace_flag(&x)?;
            }
            let r: u32 = if f[2].to_lowercase().starts_with("0x") {
                u32::from_str_radix(&f[2][2..], 16)?
            } else {
                let mut r = 0u32;
                for x in pairs(f[2]) {
                    r |= right_bits(&x)?;
                }
                r
            };
            let sb = sid_bytes(f[5])?;
            aces.push(typ);
            aces.push(af);
            aces.extend_from_slice(&((8 + sb.len()) as u16).to_le_bytes());
            aces.extend_from_slice(&r.to_le_bytes());
            aces.extend_from_slice(&sb);
            n += 1;
        }
        let mut acl = vec![2u8, 0];
        acl.extend_from_slice(&((8 + aces.len()) as u16).to_le_bytes());
        acl.extend_from_slice(&n.to_le_bytes());
        acl.extend_from_slice(&[0, 0]);
        acl.extend_from_slice(&aces);
        if k == 'D' {
            dacl = acl;
            control |= 4;
            if fl.contains('P') {
                control |= 0x1000;
            }
            if fl.contains("AI") {
                control |= 0x400;
            }
            if fl.contains("AR") {
                control |= 0x200;
            }
        } else {
            sacl = acl;
            control |= 0x10;
            if fl.contains('P') {
                control |= 0x2000;
            }
        }
    }
    if let (Some(d), Some(parent)) = (parts.get(&'D'), parent_sd) {
        let protected = d.chars().take_while(|c| c.is_ascii_uppercase()).any(|c| c == 'P');
        if !protected {
            let pd = le32(parent, 16)?;
            if pd != 0 {
                let n = le16(parent, pd + 4)?;
                let mut q = pd + 8;
                let mut inh: Vec<u8> = Vec::new();
                let mut k = 0usize;
                for _ in 0..n {
                    let sz = le16(parent, q + 2)?;
                    let flags = *parent.get(q + 1).ok_or_else(|| anyhow!("security descriptor truncated"))?;
                    if flags & 3 != 0 {
                        inh.extend_from_slice(parent.get(q..q + sz).ok_or_else(|| anyhow!("security descriptor truncated"))?);
                        k += 1;
                    }
                    q += sz;
                }
                let nn = le16(&dacl, 4)?;
                let mut nd = vec![2u8, 0];
                nd.extend_from_slice(&((dacl.len() + inh.len()) as u16).to_le_bytes());
                nd.extend_from_slice(&((nn + k) as u16).to_le_bytes());
                nd.extend_from_slice(&[0, 0]);
                nd.extend_from_slice(&dacl[8..]);
                nd.extend_from_slice(&inh);
                dacl = nd;
            }
        }
    }
    let owner = match parts.get(&'O') {
        Some(s) => sid_bytes(s)?,
        None => Vec::new(),
    };
    let group = match parts.get(&'G') {
        Some(s) => sid_bytes(s)?,
        None => Vec::new(),
    };
    let mut off = 20u32;
    let mut place = |len: usize| -> u32 {
        let o = if len > 0 { off } else { 0 };
        off += len as u32;
        o
    };
    let o_dacl = place(dacl.len());
    let o_sacl = place(sacl.len());
    let o_owner = place(owner.len());
    let o_group = place(group.len());
    let mut out = vec![1u8, 0];
    out.extend_from_slice(&(control as u16).to_le_bytes());
    for v in [o_owner, o_group, o_sacl, o_dacl] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&dacl);
    out.extend_from_slice(&sacl);
    out.extend_from_slice(&owner);
    out.extend_from_slice(&group);
    Ok(out)
}

// =============================================================================================
// Semantics: values, qualifiers
// =============================================================================================

/// Known-string id of a qualifier / property name (case-insensitive) else the text as written.
fn known_name(n: &str) -> Name {
    match n.to_lowercase().as_str() {
        "key" => Name::Known(1),
        "read" => Name::Known(3),
        "write" => Name::Known(4),
        "volatile" => Name::Known(5),
        "provider" => Name::Known(6),
        "dynamic" => Name::Known(7),
        "cimtype" => Name::Known(10),
        _ => Name::Text(n.to_string()),
    }
}

/// Flavor byte of a qualifier from its flavor words (CMoQualifier::SetFlag + fixups of
/// CQualifierSet::SetQualifierValue: key/singleton/indexed -> 0x13, dynamic |= 1, CIMTYPE = 3).
pub fn flavor_of(name: &str, ops: &[&str]) -> u8 {
    let mut f: u8 = 0;
    for o in ops {
        match *o {
            "ti" => f |= 1,
            "ts" => f |= 2,
            "do" => f |= 0x10,
            "eo" => f &= !0x10,
            "nti" => f &= !1,
            "nts" => f &= !2,
            "res" => f &= !0xf,
            _ => {}
        }
    }
    match name.to_lowercase().as_str() {
        "key" | "singleton" | "indexed" => f = 0x13,
        "dynamic" => f |= 1,
        "cimtype" => f = 3,
        _ => {}
    }
    f
}

/// Python `str(literal)`.
fn lit_str(l: &Lit) -> String {
    match l {
        Lit::Str(s) | Lit::Char(s) | Lit::Alias(s) => s.clone(),
        Lit::Int(i) => i.to_string(),
        Lit::Real(f) => py_float(*f),
        Lit::Bool(b) => (if *b { "True" } else { "False" }).to_string(),
        Lit::Null => "None".to_string(),
        Lit::Object(_) => String::new(),
    }
}

/// (CIM type word, value) of a qualifier as written.
fn qual_value(q: &Q) -> (u32, Value) {
    match &q.value {
        None => (0xb, Value::Bool(true)),
        Some(Val::List(items)) => {
            if items.is_empty() {
                return (0x2008, Value::Array(vec![]));
            }
            let all = |f: fn(&Lit) -> bool| items.iter().all(f);
            if all(|l| matches!(l, Lit::Int(_))) {
                let v = items.iter().map(|l| if let Lit::Int(i) = l { Value::Int(*i as i64) } else { unreachable!() });
                (0x2003, Value::Array(v.collect()))
            } else if all(|l| matches!(l, Lit::Int(_) | Lit::Real(_))) {
                let v = items.iter().map(|l| match l {
                    Lit::Int(i) => Value::Real(*i as f64),
                    Lit::Real(f) => Value::Real(*f),
                    _ => unreachable!(),
                });
                (0x2005, Value::Array(v.collect()))
            } else if all(|l| matches!(l, Lit::Bool(_))) {
                let v = items.iter().map(|l| if let Lit::Bool(b) = l { Value::Bool(*b) } else { unreachable!() });
                (0x200b, Value::Array(v.collect()))
            } else {
                (0x2008, Value::Array(items.iter().map(|l| Value::Str(lit_str(l))).collect()))
            }
        }
        Some(Val::One(l)) => match l {
            Lit::Str(s) | Lit::Char(s) | Lit::Alias(s) => (8, Value::Str(s.clone())),
            Lit::Int(i) => (3, Value::Int(*i as i64)),
            Lit::Real(f) => (5, Value::Real(*f)),
            Lit::Bool(b) => (0xb, Value::Bool(*b)),
            Lit::Null | Lit::Object(_) => (8, Value::Str(String::new())),
        },
    }
}

/// Qualifiers as written -> model qualifiers (known names, flavors, values).
pub fn make_quals(qs: &[Q]) -> Vec<Qual> {
    qs.iter()
        .map(|q| {
            let (t, v) = qual_value(q);
            Qual::new(known_name(&q.name), flavor_of(&q.name, &q.ops), t, v)
        })
        .collect()
}

/// Python `int(s, 0)`.
fn py_int(s: &str) -> Result<i128> {
    let t = s.trim();
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let (radix, digits) = if let Some(r) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        (16, r)
    } else if let Some(r) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        (8, r)
    } else if let Some(r) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        (2, r)
    } else {
        if t.len() > 1 && t.starts_with('0') && t.chars().any(|c| c != '0') {
            bail!("invalid integer literal {:?}", s);
        }
        (10, t)
    };
    let v = i128::from_str_radix(digits, radix).map_err(|e| anyhow!("invalid integer {:?}: {}", s, e))?;
    Ok(if neg { -v } else { v })
}

/// Convert a literal to the model value of CIM base type `t` (None = NULL).
pub fn conv(t: u32, l: &Lit) -> Result<Option<Value>> {
    if matches!(l, Lit::Null) {
        return Ok(None);
    }
    let b = t & 0xff;
    Ok(Some(match b {
        0x10 | 0x11 | 2 | 0x12 | 3 | 0x13 | 0x14 | 0x15 => {
            let v: i128 = match l {
                Lit::Str(s) | Lit::Char(s) | Lit::Alias(s) => py_int(s)?,
                Lit::Int(i) => *i,
                Lit::Real(f) => *f as i128,
                Lit::Bool(x) => *x as i128,
                _ => bail!("cannot convert {:?} to an integer", l),
            };
            let (bits, signed) = match b {
                0x10 => (8, true),
                0x11 => (8, false),
                2 => (16, true),
                0x12 => (16, false),
                3 => (32, true),
                0x13 => (32, false),
                0x14 => (64, true),
                _ => (64, false),
            };
            let mut v = v & ((1i128 << bits) - 1);
            if signed && v >= 1i128 << (bits - 1) {
                v -= 1i128 << bits;
            }
            if signed { Value::Int(v as i64) } else { Value::UInt(v as u64) }
        }
        4 | 5 => Value::Real(match l {
            Lit::Str(s) | Lit::Char(s) | Lit::Alias(s) => s.trim().parse::<f64>()?,
            Lit::Int(i) => *i as f64,
            Lit::Real(f) => *f,
            Lit::Bool(x) => *x as i32 as f64,
            _ => bail!("cannot convert {:?} to a real", l),
        }),
        0xb => Value::Bool(match l {
            Lit::Str(s) | Lit::Char(s) | Lit::Alias(s) => s.to_lowercase() == "true",
            Lit::Int(i) => *i != 0,
            Lit::Real(f) => *f != 0.0,
            Lit::Bool(x) => *x,
            _ => bail!("cannot convert {:?} to a boolean", l),
        }),
        0x67 => Value::UInt(match l {
            Lit::Str(s) | Lit::Char(s) | Lit::Alias(s) => {
                let mut it = s.chars();
                match (it.next(), it.next()) {
                    (Some(c), None) => c as u64,
                    _ => bail!("char16 needs exactly one character: {:?}", s),
                }
            }
            Lit::Int(i) => (*i & 0xffff) as u64,
            _ => bail!("cannot convert {:?} to char16", l),
        }),
        _ => {
            if let Lit::Object(_) = l {
                bail!("embedded object values not supported");
            }
            Value::Str(lit_str(l))
        }
    }))
}

/// Default value of a property declaration -> (state, value); state 0 = value, 1 = NULL.
pub fn conv_default(ty: u32, decl: Option<&Val>) -> Result<(u8, Option<Value>)> {
    let Some(v) = decl else { return Ok((1, None)) };
    match v {
        Val::List(items) => {
            if ty & 0x2000 == 0 {
                bail!("array initializer for scalar");
            }
            let mut out = Vec::new();
            for l in items {
                out.push(conv(ty, l)?.ok_or_else(|| anyhow!("NULL array element"))?);
            }
            Ok((0, Some(Value::Array(out))))
        }
        Val::One(Lit::Null) => Ok((1, None)),
        Val::One(l) => {
            let x = conv(ty, l)?.ok_or_else(|| anyhow!("NULL value"))?;
            Ok((0, Some(if ty & 0x2000 != 0 { Value::Array(vec![x]) } else { x })))
        }
    }
}

fn to_i128(v: &Value) -> Result<i128> {
    Ok(match v {
        Value::Int(i) => *i as i128,
        Value::UInt(u) => *u as i128,
        Value::Bool(b) => *b as i128,
        _ => bail!("value {:?} is not an integer", v),
    })
}

fn to_f64(v: &Value) -> Result<f64> {
    Ok(match v {
        Value::Real(f) => *f,
        Value::Int(i) => *i as f64,
        Value::UInt(u) => *u as f64,
        _ => bail!("value {:?} is not a number", v),
    })
}

/// Non-heap value -> slot bytes (as `object::enc_val`).
fn enc_inline(t: u32, v: &Value) -> Result<Vec<u8>> {
    Ok(match t & 0xff {
        0x0b => {
            let truth = match v {
                Value::Bool(b) => *b,
                o => to_i128(o)? != 0,
            };
            if truth { vec![0xff, 0xff] } else { vec![0, 0] }
        }
        0x02 => i16::try_from(to_i128(v)?)?.to_le_bytes().to_vec(),
        0x03 => i32::try_from(to_i128(v)?)?.to_le_bytes().to_vec(),
        0x10 => i8::try_from(to_i128(v)?)?.to_le_bytes().to_vec(),
        0x11 => u8::try_from(to_i128(v)?)?.to_le_bytes().to_vec(),
        0x12 | 0x67 => u16::try_from(to_i128(v)?)?.to_le_bytes().to_vec(),
        0x13 => u32::try_from(to_i128(v)?)?.to_le_bytes().to_vec(),
        0x14 => i64::try_from(to_i128(v)?)?.to_le_bytes().to_vec(),
        0x15 => u64::try_from(to_i128(v)?)?.to_le_bytes().to_vec(),
        0x04 => (to_f64(v)? as f32).to_le_bytes().to_vec(),
        0x05 => to_f64(v)?.to_le_bytes().to_vec(),
        b => bail!("no inline encoding for CIM type {:#x}", b),
    })
}

/// Qualifier set of a property/class that inherits qualifiers: the propagated (ToSubclass) qualifiers of
/// the parent form the skeleton; a qualifier set by the MOF replaces its entry in place, others are
/// appended. -> (effective list, stored list = entries that are not merely propagated).
pub fn merge_quals(skel: &[Qual], own: &[Qual]) -> (Vec<Qual>, Vec<Qual>) {
    let lc = |q: &Qual| q.name.as_text().to_lowercase();
    let mut eff: Vec<(Qual, bool)> = skel.iter().cloned().map(|q| (q, false)).collect();
    for q in own {
        let mut matched = false;
        for e in eff.iter_mut() {
            if lc(&e.0) == lc(q) {
                matched = true;
                // DisableOverride (key, ...): the propagated qualifier stays and is not stored
                if e.0.flavor & 0x10 == 0 {
                    *e = (q.clone(), true);
                }
                break;
            }
        }
        if !matched {
            eff.push((q.clone(), true));
        }
    }
    let all = eff.iter().map(|(q, _)| q.clone()).collect();
    let stored = eff.into_iter().filter(|(_, o)| *o).map(|(q, _)| q).collect();
    (all, stored)
}

fn propagated(q: &[Qual]) -> Vec<Qual> {
    q.iter().filter(|x| x.flavor & 2 != 0).cloned().collect()
}

/// Property of the class chain: slot layout plus effective qualifiers.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Name.
    pub name: Name,
    /// CIM type (without the 0x4000 override flag).
    pub ty: u32,
    /// Slot offset.
    pub offset: usize,
    /// Level.
    pub level: u32,
    /// nd state.
    pub state: u8,
    /// Slot bytes.
    pub raw: Option<Vec<u8>>,
    /// Default value.
    pub default: Option<Value>,
    /// Effective qualifiers.
    pub eff: Vec<Qual>,
}

/// Result of compiling one construct that is not a class or an instance.
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    /// Class definition.
    Class(ClassDef),
    /// Instance.
    Instance(Instance),
    /// Non-object operation (`#pragma deleteclass(...)`, `deleteinstance(...)`).
    Delete {
        /// Pragma name.
        pragma: String,
        /// Arguments.
        args: Vec<String>,
    },
}

// =============================================================================================
// Compiler
// =============================================================================================

/// Bytes of an unsigned-integer array value (`SECURITY_DESCRIPTOR`).
fn value_bytes(v: &Value) -> Option<Vec<u8>> {
    let Value::Array(a) = v else { return None };
    a.iter()
        .map(|x| match x {
            Value::UInt(u) => Some(*u as u8),
            Value::Int(i) => Some(*i as u8),
            _ => None,
        })
        .collect()
}

/// A stored key-keyed instance key: `<ns>/KI_<h>/I_<h>.<page>.<rid>.<size>`.
fn is_ki_key(k: &str) -> bool {
    k.contains("/KI_") && k.contains("/I_") && !k.contains("/IR_")
}

/// MOF compiler (model of mofd.dll). `server` is the server name decorating `__PARAMETERS` objects,
/// `repo` the repository holding parent classes and the namespace objects (or None).
pub struct Compiler<'a> {
    /// Server name written into method parameter objects.
    pub server: String,
    repo: Option<&'a Repo>,
    /// Current namespace path as written in the last `#pragma namespace` (initially `ROOT`).
    pub ns: String,
    classes: HashMap<(String, String), Rc<ClassDef>>,
    aliases: HashMap<String, String>,
    /// Compiled items with their namespace, in order.
    pub out: Vec<(String, Item)>,
    /// Warnings (e.g. `#include` not found).
    pub warn: Vec<String>,
    /// Last `#pragma classflags` argument.
    pub classflags: Option<String>,
    /// Last `#pragma locale` argument.
    pub locale: Option<String>,
    /// Directories searched (case-insensitively, by file name) for `#include`.
    pub include_dirs: Vec<PathBuf>,
    depth_guard: usize,
}

impl<'a> Compiler<'a> {
    /// New compiler in namespace `ROOT`.
    pub fn new(server: &str, repo: Option<&'a Repo>) -> Compiler<'a> {
        Compiler {
            server: server.to_string(),
            repo,
            ns: "ROOT".to_string(),
            classes: HashMap::new(),
            aliases: HashMap::new(),
            out: Vec::new(),
            warn: Vec::new(),
            classflags: None,
            locale: None,
            include_dirs: Vec::new(),
            depth_guard: 0,
        }
    }

    /// Compile MOF text; results are appended to [`Compiler::out`].
    pub fn compile(&mut self, text: &str) -> Result<()> {
        for node in parse_mof(text)? {
            self.node(&node)?;
        }
        Ok(())
    }

    fn node(&mut self, node: &Node) -> Result<()> {
        match node {
            Node::Pragma(p) => self.do_pragma(p),
            Node::Class(d) => self.do_class(d),
            Node::Inst(d) => self.do_instance(d).map(|_| ()),
            Node::Qual(_) => Ok(()), // qualifier declarations: no repository object in the dump
        }
    }

    // ---- repository access

    fn get_cd(&self, ns: &str, name: &str) -> Result<Option<Rc<ClassDef>>> {
        let k = (ns.to_uppercase(), name.to_uppercase());
        if let Some(c) = self.classes.get(&k) {
            return Ok(Some(c.clone()));
        }
        if let Some(repo) = self.repo {
            if let Ok((_, key)) = repo.find_class(&format!("NS_{}", sha(ns)), name) {
                return Ok(Some(repo.class_for(&key)?));
            }
        }
        Ok(None)
    }

    /// Slot index -> [`Entry`] of the whole chain of class `name`.
    pub fn table(&self, ns: &str, name: &str) -> Result<BTreeMap<usize, Entry>> {
        let cd = self.get_cd(ns, name)?.ok_or_else(|| anyhow!("class {} not found in {}", name, ns))?;
        let mut t = if cd.superclass.is_empty() { BTreeMap::new() } else { self.table(ns, &cd.superclass)? };
        for sl in &cd.cp.inh {
            if let Some(e) = t.get_mut(&sl.index) {
                e.raw = Some(sl.raw.clone());
            }
        }
        for p in &cd.cp.props {
            let eff = match t.get(&p.index) {
                Some(old) if p.ty & 0x4000 != 0 => merge_quals(&propagated(&old.eff), &p.quals).0,
                _ => p.quals.clone(),
            };
            t.insert(
                p.index,
                Entry {
                    name: p.name.clone(),
                    ty: p.ty & !0x4000,
                    offset: p.offset,
                    level: p.level,
                    state: p.state,
                    raw: p.slot_raw.clone(),
                    default: p.default.clone(),
                    eff,
                },
            );
        }
        Ok(t)
    }

    /// Effective class qualifiers (own + propagated from the superclasses).
    fn class_eff(&self, ns: &str, name: &str) -> Result<Vec<Qual>> {
        let Some(cd) = self.get_cd(ns, name)? else { return Ok(Vec::new()) };
        if cd.superclass.is_empty() {
            return Ok(cd.cp.quals.clone());
        }
        let parent = self.class_eff(ns, &cd.superclass)?;
        Ok(merge_quals(&propagated(&parent), &cd.cp.quals).0)
    }

    fn depth(&self, ns: &str, name: &str) -> Result<u32> {
        let mut n = 0;
        let mut name = name.to_string();
        loop {
            match self.get_cd(ns, &name)? {
                Some(cd) if !cd.superclass.is_empty() => {
                    n += 1;
                    name = cd.superclass.clone();
                }
                _ => return Ok(n),
            }
        }
    }

    // ---- types

    fn prop_type(&self, d: &PropDecl) -> Result<u32> {
        let mut t = if d.is_ref {
            0x66
        } else if d.ty == "object" {
            0xd
        } else {
            base_type(&d.ty).ok_or_else(|| anyhow!("type {:?} not allowed here (line {})", d.ty, d.line))?
        };
        if d.array {
            t |= 0x2000;
        }
        Ok(t)
    }

    fn cimtype_str(&self, d: &PropDecl) -> String {
        if d.is_ref {
            return match &d.cls {
                Some(c) => format!("ref:{}", c),
                None => "ref".to_string(),
            };
        }
        if d.ty == "object" {
            return match &d.cls {
                Some(c) => format!("object:{}", c),
                None => d.tname.clone(),
            };
        }
        d.tname.clone()
    }

    // ---- pragmas

    fn do_pragma(&mut self, p: &PragmaNode) -> Result<()> {
        match p.name.as_str() {
            "namespace" => {
                let a = p.args.first().ok_or_else(|| anyhow!("line {}: namespace pragma without argument", p.line))?;
                let mut ns = a.replace('/', "\\");
                if ns.starts_with("\\\\") && ns.matches('\\').count() >= 3 {
                    ns = ns.splitn(4, '\\').nth(3).unwrap_or("").to_string();
                }
                self.ns = ns;
            }
            "classflags" => self.classflags = p.args.first().cloned(),
            "include" => {
                let a = p.args.first().ok_or_else(|| anyhow!("line {}: include without file", p.line))?;
                let f = a.replace('\\', "/");
                let f = f.rsplit('/').next().unwrap_or("").to_lowercase();
                let mut found: Option<PathBuf> = None;
                'dirs: for d in &self.include_dirs {
                    let Ok(rd) = std::fs::read_dir(d) else { continue };
                    for e in rd.flatten() {
                        if e.file_name().to_string_lossy().to_lowercase() == f {
                            found = Some(e.path());
                            break 'dirs;
                        }
                    }
                }
                match found {
                    Some(path) => {
                        if self.depth_guard > 32 {
                            bail!("#include nesting too deep ({})", a);
                        }
                        self.depth_guard += 1;
                        let r = (|| -> Result<()> {
                            for node in parse_mof(&read_mof_file(&path)?)? {
                                self.node(&node)?;
                            }
                            Ok(())
                        })();
                        self.depth_guard -= 1;
                        r?;
                    }
                    None => self.warn.push(format!("include not found: {}", a)),
                }
            }
            "locale" => self.locale = p.args.first().cloned(),
            "deleteclass" | "deleteinstance" => {
                self.out.push((self.ns.clone(), Item::Delete { pragma: p.name.clone(), args: p.args.clone() }))
            }
            _ => {} // autorecover, amendment, instancelocale, ...: no object content
        }
        Ok(())
    }

    // ---- classes

    fn eff_nd_pad(cd: &ClassDef, n: usize) -> Option<u8> {
        if cd.cp.nd_pad.is_some() {
            return cd.cp.nd_pad;
        }
        if n % 4 == 0 { None } else { Some((0xffu32 >> (2 * (n % 4))) as u8) }
    }

    fn do_class(&mut self, d: &ClassDecl) -> Result<()> {
        enum NewProp {
            Over(Prop),
            New { name: Name, ty: u32, quals: Vec<Qual>, state: u8, dflt: Option<Value> },
        }
        let ns = self.ns.clone();
        let mut sup = d.sup.clone().unwrap_or_default();
        if !sup.is_empty() {
            if let Some(p0) = self.get_cd(&ns, &sup)? {
                if let Some(n) = &p0.cp.name {
                    sup = n.clone(); // the real name (case) of the superclass is stored
                }
            }
        }
        let depth: u32 = if sup.is_empty() { 0 } else { self.depth(&ns, &sup)? + 1 };
        let ent = if sup.is_empty() { BTreeMap::new() } else { self.table(&ns, &sup)? };
        let n0 = ent.len();
        let mut new_props: Vec<NewProp> = Vec::new();
        let mut overridden: std::collections::HashSet<usize> = std::collections::HashSet::new();
        for m in &d.members {
            if m.params.is_some() {
                continue;
            }
            let ty = self.prop_type(m)?;
            let mlc = m.name.to_lowercase();
            let ex = ent.iter().find(|(_, e)| e.name.as_text().to_lowercase() == mlc).map(|(i, _)| *i);
            let (state, dflt) = conv_default(ty, m.value.as_ref())?;
            let mut quals = vec![Qual::new(Name::Known(10), 3, 8, Value::Str(self.cimtype_str(m)))];
            quals.extend(make_quals(&m.quals));
            if let Some(ix) = ex {
                let e = &ent[&ix];
                let quals = merge_quals(&propagated(&e.eff), &quals).1;
                let mut p = Prop::new(known_name(&m.name), ty | 0x4000, ix, e.offset);
                p.level = e.level;
                p.quals = quals;
                p.state = state;
                p.default = dflt;
                overridden.insert(ix);
                new_props.push(NewProp::Over(p));
            } else {
                new_props.push(NewProp::New { name: known_name(&m.name), ty, quals, state, dflt });
            }
        }
        // indices / offsets of the new properties in declaration order
        let mut props: Vec<Prop> = Vec::new();
        let mut nxt = n0;
        let mut off = 0usize;
        for e in ent.values() {
            off = off.max(e.offset + tsize(e.ty)?);
        }
        for x in new_props {
            match x {
                NewProp::Over(p) => props.push(p),
                NewProp::New { name, ty, quals, state, dflt } => {
                    let mut p = Prop::new(name, ty, nxt, off);
                    p.level = depth;
                    p.quals = quals;
                    p.state = state;
                    p.default = dflt;
                    nxt += 1;
                    off += tsize(ty)?;
                    props.push(p);
                }
            }
        }
        let mut inh: Vec<InhSlot> = Vec::new();
        for (i, e) in &ent {
            if overridden.contains(i) {
                continue;
            }
            let has = e.state & 1 == 0;
            let mut raw = match &e.raw {
                Some(r) => r.clone(),
                None => vec![0xffu8; tsize(e.ty)?],
            };
            let st = if has { 2 } else { 3 };
            if has && !matches!(e.ty & 0xff, 0x08 | 0x65 | 0x66 | 0x0d) && e.ty & 0x2000 == 0 {
                if let Some(v) = &e.default {
                    raw = enc_inline(e.ty, v)?;
                }
            }
            inh.push(InhSlot { index: *i, ty: e.ty, offset: e.offset, state: st, raw });
        }
        let mut cq = make_quals(&d.quals);
        if !sup.is_empty() {
            cq = merge_quals(&propagated(&self.class_eff(&ns, &sup)?), &cq).1;
        }
        props.sort_by_key(|p| p.name.as_text().to_lowercase()); // property table sorted by name
        let mut cp = ClassPart::new(Some(&d.name));
        cp.quals = cq;
        cp.props = props;
        cp.inh = inh;
        if !sup.is_empty() {
            cp.deriv = vec![sup.clone()];
            let pcd = self.get_cd(&ns, &sup)?.ok_or_else(|| anyhow!("class {} not found in {}", sup, ns))?;
            let pn = pcd.cp.inh.len() + pcd.cp.props.len();
            cp.parent_nd = Some((pn, Self::eff_nd_pad(&pcd, pn)));
        }
        let methods = self.do_methods(d, &ns, depth, &sup)?;
        let mp = MethodsPart { methods, ..MethodsPart::default() };
        let cd = Rc::new(ClassDef { superclass: sup, cp, mp, filetime: 0, tail: Vec::new() });
        self.classes.insert((ns.to_uppercase(), d.name.to_uppercase()), cd.clone());
        self.out.push((ns, Item::Class((*cd).clone())));
        Ok(())
    }

    fn do_methods(&self, d: &ClassDecl, ns: &str, depth: u32, sup: &str) -> Result<Vec<Method>> {
        let mut res = Vec::new();
        for m in &d.members {
            let Some(params) = &m.params else { continue };
            let quals = make_quals(&m.quals);
            let mut ins: Vec<Prop> = Vec::new();
            let mut outs: Vec<Prop> = Vec::new();
            let mut idcount = 0i64;
            for a in params {
                let names: Vec<String> = a.quals.iter().map(|q| q.name.to_lowercase()).collect();
                let isin = names.iter().any(|n| n == "in");
                let isout = names.iter().any(|n| n == "out");
                let explicit_id = names.iter().any(|n| n == "id");
                let ty = self.prop_type(a)?;
                let (state, dflt) = conv_default(ty, a.value.as_ref())?;
                let mut qs = vec![Qual::new(Name::Known(10), 3, 8, Value::Str(self.cimtype_str(a)))];
                qs.extend(make_quals(&a.quals));
                if !explicit_id {
                    qs.push(Qual::new(Name::text("ID"), 0x11, 3, Value::Int(idcount)));
                }
                idcount += 1;
                let mut pr = Prop::new(known_name(&a.name), ty, 0, 0);
                pr.quals = qs;
                pr.state = state;
                pr.default = dflt;
                // CreateArgQualifierList: the In object copy drops 'Out', the Out object copy drops 'In'
                if isin {
                    let mut pi = pr.clone();
                    pi.quals.retain(|q| q.name.as_text().to_lowercase() != "out");
                    ins.push(pi);
                }
                if isout {
                    let mut po = pr.clone();
                    po.quals.retain(|q| q.name.as_text().to_lowercase() != "in");
                    outs.push(po);
                }
            }
            if m.ty != "void" {
                let ty = self.prop_type(m)?;
                let mut p = Prop::new(Name::text("ReturnValue"), ty, 0, 0);
                p.quals = vec![
                    Qual::new(Name::Known(10), 3, 8, Value::Str(self.cimtype_str(m))),
                    Qual::new(Name::text("out"), 0, 0xb, Value::Bool(true)),
                ];
                outs.push(p);
            }
            let (mut flags, mut origin) = (0u8, depth);
            if let Some(o) = self.find_method(ns, sup, &m.name)? {
                flags = 0x20; // overriding an inherited method (CMethodPart::SetMethodOrigin)
                origin = o;
            }
            let mut method = Method::new(&m.name, flags, origin);
            method.quals = Some(quals);
            let empty = || Box::new(EmbObj { empty: true, ..EmbObj::default() });
            method.inp = Some(if ins.is_empty() { empty() } else { Box::new(self.emb(ins, ns)) });
            method.out = Some(if outs.is_empty() { empty() } else { Box::new(self.emb(outs, ns)) });
            res.push(method);
        }
        Ok(res)
    }

    /// Origin of the method `mname` declared in the chain starting at `cname`.
    fn find_method(&self, ns: &str, cname: &str, mname: &str) -> Result<Option<u32>> {
        let mut cname = cname.to_string();
        while !cname.is_empty() {
            let Some(cd) = self.get_cd(ns, &cname)? else { return Ok(None) };
            if let Some(m) = cd.mp.methods.iter().find(|m| m.name.to_lowercase() == mname.to_lowercase()) {
                return Ok(Some(m.origin));
            }
            cname = cd.superclass.clone();
        }
        Ok(None)
    }

    fn emb(&self, mut params: Vec<Prop>, ns: &str) -> EmbObj {
        for (i, p) in params.iter_mut().enumerate() {
            p.index = i;
        }
        let n = params.len();
        EmbObj {
            flags: 5,
            server: Some(self.server.clone()),
            ns: Some(ns.to_string()),
            hidden: Some(vec![Hidden::default(); n]),
            params: Some(params),
            ..EmbObj::default()
        }
    }

    // ---- instances

    fn do_instance(&mut self, d: &InstDecl) -> Result<Instance> {
        let ns = self.ns.clone();
        let cd = self
            .get_cd(&ns, &d.cls)?
            .ok_or_else(|| anyhow!("class {} not found for instance (line {})", d.cls, d.line))?;
        let ent = self.table(&ns, &d.cls)?;
        let mut given: HashMap<String, &Option<Val>> = HashMap::new();
        for (name, val, _) in &d.props {
            given.insert(name.to_lowercase(), val);
        }
        let mut vals: Vec<InstValue> = Vec::new();
        for (i, e) in &ent {
            let mut iv = new_inst_value(e, *i);
            match given.get(&e.name.as_text().to_lowercase()) {
                Some(val) => match val {
                    None | Some(Val::One(Lit::Null)) => {}
                    Some(v) => {
                        iv.state = 0;
                        iv.value = Some(self.inst_value(e.ty, v)?);
                    }
                },
                None => iv.state = if e.state & 1 == 0 { 2 } else { 3 },
            }
            vals.push(iv);
        }
        let is_sddl = |q: &&Q| q.name.to_lowercase() == "namespacesecuritysddl";
        let sddl: Vec<&Q> = d.quals.iter().filter(is_sddl).collect();
        let rest: Vec<Q> = d.quals.iter().filter(|q| !is_sddl(q)).cloned().collect();
        let inst = new_instance(cd.cp.name.clone().unwrap_or_default(), vals, make_quals(&rest));
        if !sddl.is_empty() && d.cls.to_lowercase() == "__namespace" {
            // wbemcore: NamespaceSecuritySDDL on an __NAMESPACE instance is not stored as qualifier; the new
            // namespace gets a __thisNAMESPACE instance holding the binary security descriptor
            let nsname = d
                .props
                .iter()
                .find(|(n, _, _)| n.to_lowercase() == "name")
                .and_then(|(_, v, _)| match v {
                    Some(Val::One(Lit::Str(s))) => Some(s.clone()),
                    _ => None,
                })
                .ok_or_else(|| anyhow!("__NAMESPACE instance without Name (line {})", d.line))?;
            let sub = format!("{}\\{}", ns, nsname);
            if self.get_cd(&sub, "__thisNAMESPACE")?.is_some() {
                let tent = self.table(&sub, "__thisNAMESPACE")?;
                let sddl_text = match &sddl[0].value {
                    Some(Val::One(Lit::Str(s))) => s.clone(),
                    _ => bail!("NamespaceSecuritySDDL needs a string (line {})", d.line),
                };
                let sd = sddl_to_sd(&sddl_text, self.parent_sd(&ns)?.as_deref())?;
                let mut tv = Vec::new();
                for (i, e) in &tent {
                    let mut iv = new_inst_value(e, *i);
                    if e.name.as_text().to_uppercase() == "SECURITY_DESCRIPTOR" {
                        iv.state = 0;
                        iv.value = Some(Value::Array(sd.iter().map(|b| Value::UInt(*b as u64)).collect()));
                    } else {
                        iv.state = if e.state & 1 == 0 { 2 } else { 3 };
                    }
                    tv.push(iv);
                }
                self.out.push((ns.clone(), Item::Instance(inst.clone())));
                self.out.push((sub, Item::Instance(new_instance("__thisNAMESPACE".to_string(), tv, Vec::new()))));
                if let Some(a) = &d.alias {
                    let path = self.object_path(&ns, &cd, &ent, &inst.values);
                    self.aliases.insert(a.to_lowercase(), path);
                }
                return Ok(inst);
            }
        }
        if let Some(a) = &d.alias {
            let path = self.object_path(&ns, &cd, &ent, &inst.values);
            self.aliases.insert(a.to_lowercase(), path);
        }
        self.out.push((ns, Item::Instance(inst.clone())));
        Ok(inst)
    }

    /// Security descriptor of the `__thisNAMESPACE` instance of namespace `ns`: compiled earlier or stored.
    fn parent_sd(&self, ns: &str) -> Result<Option<Vec<u8>>> {
        for (n, item) in self.out.iter().rev() {
            if let Item::Instance(m) = item {
                if m.classname == "__thisNAMESPACE" && n.to_uppercase() == ns.to_uppercase() {
                    return Ok(m.values.first().and_then(|v| v.value.as_ref()).and_then(value_bytes));
                }
            }
        }
        if let Some(repo) = self.repo {
            let prefix = format!("NS_{}/", sha(ns));
            for k in repo.keys() {
                if !k.starts_with(&prefix) || !is_ki_key(k) {
                    continue;
                }
                let Some(data) = repo.get(k) else { continue };
                let ctx = ParseCtx { repo, key: k };
                let Ok(Model::Instance(sm)) = parse(KeyKind::KeyInstance, data, Some(&ctx)) else { continue };
                if sm.classname == "__thisNAMESPACE" {
                    return Ok(sm.values.first().and_then(|v| v.value.as_ref()).and_then(value_bytes));
                }
            }
        }
        Ok(None)
    }

    fn inst_value(&self, t: u32, v: &Val) -> Result<Value> {
        match v {
            Val::List(items) => {
                let mut out = Vec::new();
                for l in items {
                    out.push(self.inst_scalar(t, l)?);
                }
                Ok(Value::Array(out))
            }
            Val::One(l) => {
                let x = self.inst_scalar(t, l)?;
                Ok(if t & 0x2000 != 0 { Value::Array(vec![x]) } else { x })
            }
        }
    }

    fn inst_scalar(&self, t: u32, l: &Lit) -> Result<Value> {
        match l {
            Lit::Alias(a) => Ok(Value::Str(self.aliases.get(&a.to_lowercase()).cloned().unwrap_or_else(|| format!("${}", a)))),
            Lit::Object(_) => bail!("embedded object values not supported"),
            _ => conv(t, l)?.ok_or_else(|| anyhow!("NULL array element")),
        }
    }

    /// Object path of an instance (for `$alias` references).
    fn object_path(&self, ns: &str, cd: &ClassDef, ent: &BTreeMap<usize, Entry>, vals: &[InstValue]) -> String {
        let cname = cd.cp.name.clone().unwrap_or_default();
        let kn = self.key_names(ns, &cname);
        let mut keys: Vec<(String, &InstValue)> = vals
            .iter()
            .filter_map(|iv| ent.get(&iv.index).map(|e| (e.name.as_text(), iv)))
            .collect();
        keys.sort_by_key(|(n, _)| n.to_lowercase());
        let mut kp: Vec<String> = Vec::new();
        for (nm, iv) in keys {
            if kn.contains(&nm.to_lowercase()) {
                let v = match &iv.value {
                    Some(Value::Str(s)) => format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")),
                    Some(Value::Bool(b)) => (if *b { "TRUE" } else { "FALSE" }).to_string(),
                    Some(Value::Int(i)) => i.to_string(),
                    Some(Value::UInt(u)) => u.to_string(),
                    Some(Value::Real(f)) => py_float(*f),
                    Some(Value::Array(_)) => "[...]".to_string(),
                    None => "None".to_string(),
                };
                kp.push(format!("{}={}", nm, v));
            }
        }
        if kp.is_empty() { format!("\\\\.\\{}:{}=@", ns, cname) } else { format!("\\\\.\\{}:{}.{}", ns, cname, kp.join(",")) }
    }

    /// Lower-case names of the key properties of the chain of `cname`.
    fn key_names(&self, ns: &str, cname: &str) -> std::collections::HashSet<String> {
        let mut out = std::collections::HashSet::new();
        let mut cname = cname.to_string();
        while !cname.is_empty() {
            let Ok(Some(cd)) = self.get_cd(ns, &cname) else { break };
            for p in &cd.cp.props {
                for q in &p.quals {
                    if q.name.as_text().to_lowercase() == "key" && q.value == Value::Bool(true) {
                        out.insert(p.name.as_text().to_lowercase());
                    }
                }
            }
            cname = cd.superclass.clone();
        }
        out
    }
}

/// Instance value slot for a table entry: NULL (state 1), no value.
fn new_inst_value(e: &Entry, index: usize) -> InstValue {
    InstValue {
        name: e.name.clone(),
        ty: e.ty,
        index,
        offset: e.offset,
        state: 1,
        value: None,
        slot_raw: None,
        value_ref: None,
        elem_refs: None,
    }
}

/// Fresh instance (all residue fields empty).
fn new_instance(classname: String, values: Vec<InstValue>, quals: Vec<Qual>) -> Instance {
    Instance {
        classname,
        values,
        quals,
        ts1: 0,
        ts2: 0,
        dyn_: 1,
        hash: String::new(),
        res: 0,
        nd_pad: None,
        name_ref: 0,
        heap_raw: Vec::new(),
        heap_flag: 1,
        tail: Vec::new(),
        prop_quals: None,
    }
}

/// Compile `text` in a fresh compiler (namespace `ns`) -> the compiler with its [`Compiler::out`].
pub fn compile<'a>(text: &str, server: &str, repo: Option<&'a Repo>, ns: &str) -> Result<Compiler<'a>> {
    let mut c = Compiler::new(server, repo);
    c.ns = ns.to_string();
    c.compile(text)?;
    Ok(c)
}

// =============================================================================================
// Checker: comparison of compiled objects with a stored repository
// =============================================================================================

/// Counters of a check run (`classes`, `class_found`, `class_equal`, `instances`, ...).
pub type Stats = BTreeMap<String, u64>;

/// One finding: (label, class name, message).
pub type Finding = (String, String, String);

/// Classes of the other MOFs: (NS upper, class upper) -> [(file, compiled class)].
pub type Others = HashMap<(String, String), Vec<(String, ClassDef)>>;

fn bump(stats: &mut Stats, key: &str) {
    *stats.entry(key.to_string()).or_insert(0) += 1;
}

fn qkey(q: &Qual) -> String {
    format!("{}|{}|{}|{:?}", q.name.as_text().to_lowercase(), q.flavor, q.ty, q.value)
}

fn qkeys(qs: &[Qual]) -> Vec<String> {
    qs.iter().map(qkey).collect()
}

/// Comparable fields of a property: `[name, type, index, offset, level, state, default, quals]`.
fn pkey(p: &Prop) -> [String; 8] {
    [
        p.name.as_text(),
        p.ty.to_string(),
        p.index.to_string(),
        p.offset.to_string(),
        p.level.to_string(),
        p.state.to_string(),
        format!("{:?}", p.default),
        format!("{:?}", qkeys(&p.quals)),
    ]
}

fn emb_params_key(e: &EmbObj) -> Vec<String> {
    e.params
        .iter()
        .flatten()
        .map(|p| format!("{}|{}|{}|{:?}|{:?}", p.name.as_text(), p.ty, p.state, p.default, qkeys(&p.quals)))
        .collect()
}

/// First semantic difference of two class definitions, or None.
pub fn sem_diff(a: &ClassDef, b: &ClassDef) -> Option<String> {
    if a.superclass != b.superclass {
        return Some(format!("superclass {:?} != {:?}", a.superclass, b.superclass));
    }
    if a.cp.name != b.cp.name || a.cp.deriv != b.cp.deriv {
        return Some(format!("name/deriv {:?} {:?} != {:?} {:?}", a.cp.name, a.cp.deriv, b.cp.name, b.cp.deriv));
    }
    let (qa, qb) = (qkeys(&a.cp.quals), qkeys(&b.cp.quals));
    if qa != qb {
        return Some(format!("class quals {:?} != {:?}", qa, qb));
    }
    let pa: BTreeMap<usize, &Prop> = a.cp.props.iter().map(|p| (p.index, p)).collect();
    let pb: BTreeMap<usize, &Prop> = b.cp.props.iter().map(|p| (p.index, p)).collect();
    if !pa.keys().eq(pb.keys()) {
        return Some(format!(
            "prop indices {:?} != {:?}",
            pa.keys().collect::<Vec<_>>(),
            pb.keys().collect::<Vec<_>>()
        ));
    }
    const FIELDS: [&str; 8] = ["name", "type", "index", "offset", "level", "state", "default", "quals"];
    for (i, p) in &pa {
        let (x, y) = (pkey(p), pkey(pb[i]));
        if x != y {
            for n in 0..8 {
                if x[n] != y[n] {
                    return Some(format!("prop {}.{}: {} != {}", x[0], FIELDS[n], x[n], y[n]));
                }
            }
        }
    }
    let ia: Vec<(usize, usize, u8)> = a.cp.inh.iter().map(|s| (s.index, s.offset, s.state)).collect();
    let ib: Vec<(usize, usize, u8)> = b.cp.inh.iter().map(|s| (s.index, s.offset, s.state)).collect();
    if ia != ib {
        return Some(format!(
            "inherited slots {:?}.. != {:?}..",
            &ia[..ia.len().min(6)],
            &ib[..ib.len().min(6)]
        ));
    }
    let (ma, mb) = (&a.mp.methods, &b.mp.methods);
    let na: Vec<&str> = ma.iter().map(|m| m.name.as_str()).collect();
    let nb: Vec<&str> = mb.iter().map(|m| m.name.as_str()).collect();
    if na != nb {
        return Some(format!("methods {:?} != {:?}", na, nb));
    }
    for (x, y) in ma.iter().zip(mb) {
        if (x.flags, x.origin) != (y.flags, y.origin) {
            return Some(format!(
                "method {} flags/origin {:?} != {:?}",
                x.name,
                (x.flags, x.origin),
                (y.flags, y.origin)
            ));
        }
        let (xq, yq) = (x.quals.as_deref().map(qkeys), y.quals.as_deref().map(qkeys));
        if xq != yq {
            return Some(format!("method {} quals {:?} != {:?}", x.name, xq, yq));
        }
        for (w, u, v) in [("in", &x.inp, &y.inp), ("out", &x.out, &y.out)] {
            let (u, v) = match (u, v) {
                (None, None) => continue,
                (Some(u), Some(v)) => (u, v),
                _ => return Some(format!("method {} {} object presence", x.name, w)),
            };
            if u.empty != v.empty {
                return Some(format!("method {} {} emptiness {} != {}", x.name, w, u.empty, v.empty));
            }
            if u.empty {
                continue;
            }
            let (ku, kv) = (emb_params_key(u), emb_params_key(v));
            if ku != kv {
                if ku.len() != kv.len() {
                    return Some(format!("method {} {} params count {} != {}", x.name, w, ku.len(), kv.len()));
                }
                for (p, q) in ku.iter().zip(&kv) {
                    if p != q {
                        return Some(format!("method {} {} param {} != {}", x.name, w, p, q));
                    }
                }
            }
        }
    }
    None
}

/// Copy the fields that are undefined or decoration (uninitialised memory / build host) from the stored
/// class `s` into the compiled class `c`. `stats` counts `emb_flags!=5` and `inh_ref_raw`.
pub fn fill_undefined(c: &mut ClassDef, s: &ClassDef, stats: &mut Stats) {
    c.filetime = s.filetime;
    if c.cp.nd_pad.is_none()
        && s.cp.nd_pad.is_some()
        && c.cp.props.len() + c.cp.inh.len() == s.cp.props.len() + s.cp.inh.len()
    {
        c.cp.nd_pad = s.cp.nd_pad;
    }
    c.mp.pad = s.mp.pad;
    let sm: HashMap<&str, &Method> = s.mp.methods.iter().map(|m| (m.name.as_str(), m)).collect();
    for m in c.mp.methods.iter_mut() {
        let Some(o) = sm.get(m.name.as_str()) else { continue };
        m.pad = o.pad;
        for w in 0..2 {
            let (e, so) = if w == 0 { (&mut m.inp, &o.inp) } else { (&mut m.out, &o.out) };
            let (Some(e), Some(so)) = (e.as_mut(), so.as_ref()) else { continue };
            if e.empty || so.empty {
                continue;
            }
            e.server = so.server.clone();
            e.ns = so.ns.clone();
            if so.flags != 5 {
                bump(stats, "emb_flags!=5");
                e.flags = so.flags;
                e.cp = so.cp.clone();
                e.mp = so.mp.clone();
                e.pcp = so.pcp.clone();
                e.pmp = so.pmp.clone();
                e.tail = so.tail.clone();
            } else {
                e.cp = so.cp.clone(); // only used for the heap of infer_hidden (not for hidden given)
            }
        }
    }
    let sp: HashMap<usize, &Prop> = s.cp.props.iter().map(|p| (p.index, p)).collect();
    // (only a slot of the same type: a class the update changed has other properties at the index)
    for p in c.cp.props.iter_mut() {
        if let Some(o) = sp.get(&p.index) {
            if o.state & 1 != 0 && o.slot_raw.is_some() && o.ty == p.ty {
                p.slot_raw = o.slot_raw.clone();
            } else if o.state & 1 != 0 && o.slot_raw.is_some() {
                bump(stats, "null_slot_residue_type_changed");
            }
        }
    }
    let si: HashMap<usize, &InhSlot> = s.cp.inh.iter().map(|x| (x.index, x)).collect();
    for x in c.cp.inh.iter_mut() {
        if let Some(o) = si.get(&x.index)
            && o.ty == x.ty
            && o.raw.len() == x.raw.len()
        {
            let reftype = matches!(x.ty & 0xff, 0x08 | 0x65 | 0x66 | 0x0d);
            if (x.raw != o.raw && reftype) || x.ty & 0x2000 != 0 {
                x.raw = o.raw.clone(); // stale heap ref of an inherited slot (undefined)
                bump(stats, "inh_ref_raw");
            }
        }
    }
}

/// Index of the first differing byte (or the shorter length).
pub fn firstdiff(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()))
}

/// Compiled class `m` vs stored class `sd` (CD key `key`) -> (equal, difference text).
pub fn class_compare(m: &ClassDef, sd: &ClassDef, key: &str, repo: &Repo) -> (bool, Option<String>) {
    let mut c = m.clone();
    fill_undefined(&mut c, sd, &mut Stats::new());
    let model = Model::ClassDef(c);
    let b = match build(&model, &mut Report::default()) {
        Ok(b) => b,
        Err(e) => return (false, Some(format!("build error {:#}", e).chars().take(150).collect())),
    };
    let Some(stored) = repo.get(key) else { return (false, Some(format!("no stored object {}", key))) };
    if b == stored {
        return (true, None);
    }
    let Model::ClassDef(c) = &model else { unreachable!() };
    let d = sem_diff(c, sd)
        .unwrap_or_else(|| format!("bytes differ @{} len {}/{}", firstdiff(&b, stored), b.len(), stored.len()));
    (false, Some(d))
}

/// Cache of parsed stored key-keyed instances per namespace key.
#[derive(Default)]
pub struct InstCache {
    parsed: HashMap<String, Option<Rc<Instance>>>,
    by_ns: HashMap<String, Vec<String>>,
}

impl InstCache {
    /// Empty cache.
    pub fn new() -> InstCache {
        InstCache::default()
    }

    fn keys_of(&mut self, repo: &Repo, nskey: &str) -> Vec<String> {
        self.by_ns
            .entry(nskey.to_string())
            .or_insert_with(|| {
                let prefix = format!("{}/", nskey);
                repo.keys().filter(|k| k.starts_with(&prefix) && is_ki_key(k)).cloned().collect()
            })
            .clone()
    }

    fn get(&mut self, repo: &Repo, key: &str) -> Option<Rc<Instance>> {
        if let Some(v) = self.parsed.get(key) {
            return v.clone();
        }
        let r = repo.get(key).and_then(|data| {
            let ctx = ParseCtx { repo, key };
            match parse(KeyKind::KeyInstance, data, Some(&ctx)) {
                Ok(Model::Instance(i)) => Some(Rc::new(i)),
                _ => None,
            }
        });
        self.parsed.insert(key.to_string(), r.clone());
        r
    }
}

/// Stored key-keyed instance equal to the compiled one in every given (state 0) property.
pub fn find_instance(repo: &Repo, cache: &mut InstCache, nskey: &str, m: &Instance) -> Option<(String, Rc<Instance>)> {
    for k in cache.keys_of(repo, nskey) {
        let Some(sm) = cache.get(repo, &k) else { continue };
        if sm.classname.to_lowercase() != m.classname.to_lowercase() || sm.values.len() != m.values.len() {
            continue;
        }
        if m.values
            .iter()
            .zip(&sm.values)
            .all(|(a, b)| a.state != 0 || (b.state == 0 && (a.value == b.value || a.value.is_none())))
        {
            return Some((k, sm));
        }
    }
    None
}

fn inst_diff(c: &Instance, s: &Instance) -> String {
    for (a, b) in c.values.iter().zip(&s.values) {
        if (a.state, &a.value) != (b.state, &b.value) {
            return format!("{} {:?} != {:?}", a.name.as_text(), (a.state, &a.value), (b.state, &b.value));
        }
    }
    if qkeys(&c.quals) != qkeys(&s.quals) {
        return "quals".to_string();
    }
    "layout".to_string()
}

/// Compare compiled `(namespace, item)` pairs with the stored repository (`check_compiled` of the Python
/// model). `others`: the classes of the other MOFs (a later MOF may have redefined a class). Counters in
/// `stats`: `superseded_in_mof`, `ops`, `classes`, `class_found`, `class_equal`, `class_not_found`,
/// `class_equal_in_other_mof`, `class_parent_layout_differs`, `class_build_error`, `class_bytediff`,
/// `class_semdiff`, `instances`, `inst_found`, `inst_equal`, `inst_not_found`, `inst_build_error`, `inst_diff`.
pub fn check_compiled(
    items: &[(String, Item)],
    repo: &Repo,
    cache: &mut InstCache,
    stats: &mut Stats,
    first: &mut Vec<Finding>,
    label: &str,
    others: Option<&Others>,
) -> Result<()> {
    let layout_re = regex::Regex::new(r"^prop \S+\.(name|type|offset|index|level)\b")?;
    let mut last: HashMap<(String, String), usize> = HashMap::new();
    for (n, (ns, it)) in items.iter().enumerate() {
        if let Item::Class(m) = it {
            last.insert((ns.to_uppercase(), m.cp.name.clone().unwrap_or_default().to_uppercase()), n);
        }
    }
    for (n, (ns, it)) in items.iter().enumerate() {
        let nskey = format!("NS_{}", sha(ns));
        match it {
            Item::Class(m) => {
                let cname = m.cp.name.clone().unwrap_or_default();
                if last[&(ns.to_uppercase(), cname.to_uppercase())] != n {
                    bump(stats, "superseded_in_mof");
                    continue;
                }
                bump(stats, "classes");
                let key = match repo.find_class(&nskey, &cname) {
                    Ok((nk, key)) if nk == nskey => key,
                    _ => {
                        bump(stats, "class_not_found");
                        first.push((
                            label.to_string(),
                            cname,
                            "class not in repository (deleted by a later MOF / other namespace)".to_string(),
                        ));
                        continue;
                    }
                };
                bump(stats, "class_found");
                let sd = repo.class_for(&key)?;
                let (eq, d) = class_compare(m, &sd, &key, repo);
                if eq {
                    bump(stats, "class_equal");
                    continue;
                }
                let d = d.unwrap_or_default();
                let mut alt: Option<String> = None;
                if let Some(list) = others.and_then(|o| o.get(&(ns.to_uppercase(), cname.to_uppercase()))) {
                    for (f2, m2) in list {
                        if f2 != label && class_compare(m2, &sd, &key, repo).0 {
                            alt = Some(f2.clone());
                            break;
                        }
                    }
                }
                let cat = if alt.is_some() {
                    "class_equal_in_other_mof" // stored object comes from another MOF (later one wins)
                } else if d.starts_with("inherited slots") || d.starts_with("prop indices") || layout_re.is_match(&d) {
                    "class_parent_layout_differs" // parent in the repository is not the parent of the time
                } else if d.starts_with("build error") {
                    "class_build_error"
                } else if d.starts_with("bytes differ") {
                    "class_bytediff"
                } else {
                    "class_semdiff"
                };
                bump(stats, cat);
                if alt.is_none() {
                    first.push((label.to_string(), cname, d));
                }
            }
            Item::Delete { .. } => bump(stats, "ops"),
            Item::Instance(m) => {
                bump(stats, "instances");
                let Some((key, sm)) = find_instance(repo, cache, &nskey, m) else {
                    bump(stats, "inst_not_found");
                    first.push((label.to_string(), m.classname.clone(), "instance not found".to_string()));
                    continue;
                };
                bump(stats, "inst_found");
                let mut c = m.clone();
                c.ts1 = sm.ts1;
                c.ts2 = sm.ts2;
                c.nd_pad = sm.nd_pad;
                c.hash = sm.hash.clone();
                for (a, b) in c.values.iter_mut().zip(&sm.values) {
                    if a.state == 0 && b.state == 0 && a.value.is_none() {
                        a.value = b.value.clone();
                    }
                    if a.state != 0 {
                        a.slot_raw = None;
                    }
                }
                let model = Model::Instance(c);
                let b = match build(&model, &mut Report::default()) {
                    Ok(b) => b,
                    Err(e) => {
                        bump(stats, "inst_build_error");
                        let msg: String = format!("build error {:#}", e).chars().take(120).collect();
                        first.push((label.to_string(), m.classname.clone(), msg));
                        continue;
                    }
                };
                let stored = repo.get(&key).unwrap_or(&[]);
                if b == stored {
                    bump(stats, "inst_equal");
                } else {
                    bump(stats, "inst_diff");
                    let Model::Instance(c) = &model else { unreachable!() };
                    first.push((
                        label.to_string(),
                        m.classname.clone(),
                        format!("instance bytes differ @{}: {}", firstdiff(&b, stored), inst_diff(c, &sm)),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Printable one-line summary of the counters.
pub fn format_stats(label: &str, stats: &Stats) -> String {
    format!("{}: {}", label, stats.iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join(", "))
}

// =============================================================================================
// Tests
// =============================================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(s: &str) -> Vec<Tk> {
        lex(s).unwrap().into_iter().map(|t| t.k).collect()
    }

    #[test]
    fn lexer_basics() {
        let t = toks("class A { [key] uint8 x = 0x1F; }; \"a\\x41b\\n\" 07 101b 1.5e3 12. $al // c\n/* x\ny */ 'c'");
        assert_eq!(t[0], Tk::Id("class".into()));
        assert_eq!(t[9], Tk::Int(31));
        assert_eq!(t[13], Tk::Str("a\u{41b}\n".into()));
        assert_eq!(t[14], Tk::Int(7));
        assert_eq!(t[15], Tk::Int(5));
        assert_eq!(t[16], Tk::Real(1500.0));
        assert_eq!(t[17], Tk::Real(12.0));
        assert_eq!(t[18], Tk::Alias("al".into()));
        assert_eq!(t[19], Tk::Char("c".into()));
        assert_eq!(t[20], Tk::Eof);
    }

    #[test]
    fn lexer_lines_pragmas_errors() {
        let t = lex("#pragma namespace(\"root\")\n/* a\nb */\nx").unwrap();
        assert_eq!(t[0], Tok { k: Tk::Pragma("pragma".into()), line: 1 });
        assert_eq!(t.last().unwrap().line, 4);
        assert_eq!(t[t.len() - 2], Tok { k: Tk::Id("x".into()), line: 4 });
        assert!(lex("\"open").is_err());
        assert!(lex("@").is_err());
        assert_eq!(toks("\"a\\\"b\\\\\""), vec![Tk::Str("a\"b\\".into()), Tk::Eof]);
    }

    #[test]
    fn read_mof_encodings() {
        assert_eq!(read_mof(&[0xff, 0xfe, b'a', 0, 0xe9, 0]).unwrap(), "a\u{e9}");
        assert_eq!(read_mof(&[0xef, 0xbb, 0xbf, b'a']).unwrap(), "a");
        assert_eq!(read_mof("\u{20ac}".as_bytes()).unwrap(), "\u{20ac}");
        assert_eq!(read_mof(&[b'a', 0x80, 0xe9]).unwrap(), "a\u{20ac}\u{e9}");
    }

    #[test]
    fn parser_class_and_instance() {
        let src = "#pragma namespace(\"\\\\\\\\.\\\\root\\\\x\")\n\
            [dynamic, Description(\"a\" \"b\"): ToSubclass] class A : B as $a {\n\
              [key] string Name; uint8 Data[] = { 1, 2 }; object ref R;\n\
              [implemented] uint32 Run([in] string P, [out] uint32 Q[]);\n\
            };\n\
            instance of A as $i { Name = \"n\"; Data = { 3 }; R = $a; };\n\
            qualifier Foo : ToSubclass;";
        let nodes = parse_mof(src).unwrap();
        assert_eq!(nodes.len(), 4);
        let Node::Pragma(p) = &nodes[0] else { panic!() };
        assert_eq!(p.name, "namespace");
        assert_eq!(p.args, vec!["\\\\.\\root\\x".to_string()]);
        let Node::Class(c) = &nodes[1] else { panic!() };
        assert_eq!((c.name.as_str(), c.sup.as_deref(), c.alias.as_deref()), ("A", Some("B"), Some("a")));
        assert_eq!(c.quals.len(), 2);
        assert_eq!(c.quals[1].value, Some(Val::One(Lit::Str("ab".into()))));
        assert_eq!(c.quals[1].ops, vec!["ts"]);
        assert_eq!(c.members.len(), 4);
        assert!(c.members[1].array);
        assert_eq!(c.members[1].value, Some(Val::List(vec![Lit::Int(1), Lit::Int(2)])));
        assert!(c.members[2].is_ref && c.members[2].cls.is_none());
        assert_eq!(c.members[3].params.as_ref().unwrap().len(), 2);
        let Node::Inst(i) = &nodes[2] else { panic!() };
        assert_eq!(i.cls, "A");
        assert_eq!(i.props.len(), 3);
        assert_eq!(i.props[2].1, Some(Val::One(Lit::Alias("a".into()))));
        assert!(matches!(nodes[3], Node::Qual(_)));
        assert!(parse_mof("class A { uint32 x }").is_err());
    }

    #[test]
    fn sddl_and_sid() {
        assert_eq!(hex::encode(sid_bytes("BA").unwrap()), "01020000000000052000000020020000");
        assert_eq!(hex::encode(sid_bytes("S-1-5-21-1-2-3").unwrap()), "010400000000000515000000010000000200000003000000");
        let sd = sddl_to_sd("O:BAG:BAD:(A;;0x1;;;S-1-5-18)", None).unwrap();
        assert_eq!(
            hex::encode(&sd),
            "010004803000000040000000000000001400000002001c000100000000001400010000000101000000000005120000000102000000000005200000002002000001020000000000052000000020020000"
        );
        let parent = sddl_to_sd("D:(A;CIOI;0x1;;;BA)(A;;0x2;;;SY)", None).unwrap();
        let sd = sddl_to_sd("O:BAD:(A;;0x4;;;WD)", Some(&parent)).unwrap();
        assert_eq!(
            hex::encode(&sd),
            "01000480480000000000000000000000140000000200340002000000000014000400000001010000000000010000000000031800010000000102000000000005200000002002000001020000000000052000000020020000"
        );
        assert!(sddl_to_sd("D:(X;;0x1;;;WD)", None).is_err());
    }

    #[test]
    fn flavors_and_conversion() {
        assert_eq!(flavor_of("Key", &[]), 0x13);
        assert_eq!(flavor_of("dynamic", &[]), 1);
        assert_eq!(flavor_of("CIMTYPE", &["ts"]), 3);
        assert_eq!(flavor_of("x", &["ti", "ts", "do"]), 0x13);
        assert_eq!(flavor_of("x", &["ti", "ts", "res"]), 0);
        assert_eq!(flavor_of("x", &["ts", "nts"]), 0);
        assert_eq!(conv(0x13, &Lit::Int(-1)).unwrap(), Some(Value::UInt(0xffff_ffff)));
        assert_eq!(conv(3, &Lit::Int(0xffff_ffff)).unwrap(), Some(Value::Int(-1)));
        assert_eq!(conv(0x11, &Lit::Str("0x10".into())).unwrap(), Some(Value::UInt(16)));
        assert_eq!(conv(0xb, &Lit::Str("TRUE".into())).unwrap(), Some(Value::Bool(true)));
        assert_eq!(conv(0x67, &Lit::Char("A".into())).unwrap(), Some(Value::UInt(65)));
        assert_eq!(conv(8, &Lit::Int(5)).unwrap(), Some(Value::Str("5".into())));
        assert_eq!(conv(8, &Lit::Null).unwrap(), None);
        assert_eq!(conv_default(0x2003, Some(&Val::One(Lit::Int(1)))).unwrap(), (0, Some(Value::Array(vec![Value::Int(1)]))));
        assert_eq!(conv_default(3, None).unwrap(), (1, None));
        assert!(conv_default(3, Some(&Val::List(vec![]))).is_err());
    }

    #[test]
    fn merge_quals_rules() {
        let q = |n: &str, fl: u8, v: i64| Qual::new(Name::text(n), fl, 3, Value::Int(v));
        let skel = vec![q("a", 2, 1), Qual::new(Name::Known(1), 0x13, 0xb, Value::Bool(true))];
        let own = vec![q("A", 2, 2), q("key", 0x13, 0), q("c", 0, 3)];
        let (eff, stored) = merge_quals(&skel, &own);
        assert_eq!(eff.len(), 3);
        assert_eq!(eff[0].value, Value::Int(2));
        assert_eq!(eff[1].value, Value::Bool(true)); // DisableOverride: propagated entry stays
        assert_eq!(stored.len(), 2);
    }

    #[test]
    fn compile_classes_methods_instances() {
        let src = "[dynamic, provider(\"X\")] class A { [key] string Name; uint32 N = 5; \
                     uint32 Run([in] string P, [out] uint32 Q); };\n\
                   class B : A { uint32 N = 7; string S[]; uint32 Run([in] string P); };\n\
                   instance of B { Name = \"x\"; };";
        let c = compile(src, "SRV", None, "ROOT\\X").unwrap();
        assert_eq!(c.out.len(), 3);
        let Item::Class(a) = &c.out[0].1 else { panic!() };
        assert_eq!(c.out[0].0, "ROOT\\X");
        assert_eq!(a.cp.quals.len(), 2);
        assert_eq!(a.cp.quals[0].name, Name::Known(7));
        assert_eq!(a.cp.quals[0].flavor, 1);
        let names: Vec<String> = a.cp.props.iter().map(|p| p.name.as_text()).collect();
        assert_eq!(names, vec!["N", "Name"]); // table sorted by name
        let name = a.cp.props.iter().find(|p| p.name.as_text() == "Name").unwrap();
        assert_eq!((name.index, name.offset, name.ty, name.state), (0, 0, 8, 1));
        assert_eq!(name.quals[0], Qual::new(Name::Known(10), 3, 8, Value::Str("string".into())));
        assert_eq!(name.quals[1], Qual::new(Name::Known(1), 0x13, 0xb, Value::Bool(true)));
        let n = a.cp.props.iter().find(|p| p.name.as_text() == "N").unwrap();
        assert_eq!((n.index, n.offset, n.state, n.default.clone()), (1, 4, 0, Some(Value::UInt(5))));
        let run = &a.mp.methods[0];
        assert_eq!((run.flags, run.origin), (0, 0));
        let inp = run.inp.as_ref().unwrap();
        let ps = inp.params.as_ref().unwrap();
        assert_eq!(ps.len(), 1);
        assert_eq!(ps[0].quals.last().unwrap(), &Qual::new(Name::text("ID"), 0x11, 3, Value::Int(0)));
        assert_eq!((inp.flags, inp.server.as_deref(), inp.ns.as_deref()), (5, Some("SRV"), Some("ROOT\\X")));
        let outs = run.out.as_ref().unwrap().params.as_ref().unwrap();
        assert_eq!(outs.iter().map(|p| p.name.as_text()).collect::<Vec<_>>(), vec!["Q", "ReturnValue"]);
        assert_eq!(outs[1].index, 1);

        let Item::Class(b) = &c.out[1].1 else { panic!() };
        assert_eq!(b.superclass, "A");
        assert_eq!(b.cp.deriv, vec!["A".to_string()]);
        assert!(b.cp.quals.is_empty()); // dynamic is not propagated (flavor 1)
        let bn = b.cp.props.iter().find(|p| p.name.as_text() == "N").unwrap();
        assert_eq!((bn.ty, bn.index, bn.offset, bn.level), (0x13 | 0x4000, 1, 4, 0));
        let bs = b.cp.props.iter().find(|p| p.name.as_text() == "S").unwrap();
        assert_eq!((bs.ty, bs.index, bs.offset, bs.level), (0x2008, 2, 8, 1));
        assert_eq!(b.cp.inh.len(), 1);
        assert_eq!((b.cp.inh[0].index, b.cp.inh[0].state), (0, 3));
        assert_eq!(b.cp.parent_nd, Some((2, Some(0xff >> 4))));
        let brun = &b.mp.methods[0];
        assert_eq!((brun.flags, brun.origin), (0x20, 0));

        let Item::Instance(i) = &c.out[2].1 else { panic!() };
        assert_eq!(i.classname, "B");
        let st: Vec<(String, u8)> = i.values.iter().map(|v| (v.name.as_text(), v.state)).collect();
        assert_eq!(st, vec![("Name".to_string(), 0), ("N".to_string(), 2), ("S".to_string(), 3)]);
        assert_eq!(i.values[0].value, Some(Value::Str("x".into())));
    }

    #[test]
    fn compile_pragmas_and_errors() {
        let c = compile("#pragma namespace(\"\\\\\\\\.\\\\root\\\\cimv2\")\n#pragma deleteclass(\"X\", NOFAIL)\n", "S", None, "ROOT").unwrap();
        assert_eq!(c.ns, "root\\cimv2");
        assert_eq!(c.out.len(), 1);
        assert_eq!(c.out[0].0, "root\\cimv2");
        assert!(matches!(&c.out[0].1, Item::Delete { pragma, args } if pragma == "deleteclass" && args.len() == 2));
        assert!(compile("instance of Nope { };", "S", None, "ROOT").is_err());
        assert!(compile("class A : Nope { };", "S", None, "ROOT").is_err());
    }

    // ---- integration tests against the reference corpus

    fn ref_dir() -> PathBuf {
        PathBuf::from(std::env::var("LEAN11_WMI_REF").expect("LEAN11_WMI_REF not set"))
    }

    fn read_dump(path: &Path) -> Vec<(String, Vec<u8>)> {
        let b = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {}", path.display(), e));
        let u32at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as usize;
        let mut out = Vec::new();
        let mut q = 0;
        while q < b.len() {
            let kl = u32at(q);
            let key = String::from_utf8(b[q + 4..q + 4 + kl].to_vec()).unwrap();
            q += 4 + kl;
            let dl = u32at(q);
            out.push((key, b[q + 4..q + 4 + dl].to_vec()));
            q += 4 + dl;
        }
        out
    }

    fn get(stats: &Stats, k: &str) -> u64 {
        stats.get(k).copied().unwrap_or(0)
    }

    /// `python3 mofc.py --check-ref`: Python result classes=420 class_found=420 class_equal=420
    /// instances=16 inst_found=16 inst_equal=16 superseded_in_mof=6.
    #[test]
    #[ignore]
    fn check_ref() {
        let dir = ref_dir();
        let base = Repo::new(read_dump(&dir.join("objects-base.bin")));
        let refrepo = Repo::new(read_dump(&dir.join("objects-ref.bin")));
        let mut comp = Compiler::new("T11TEST", Some(&base));
        comp.include_dirs = vec![dir.join("mof_base"), dir.join("mof_new")];
        for f in ["mof_new/DMWmiBridgeProv.mof", "mof_new/smbwmiv2.mof", "mof_base/DMWmiBridgeProv1.mof"] {
            comp.ns = "ROOT".to_string();
            comp.compile(&read_mof_file(&dir.join(f)).unwrap()).unwrap_or_else(|e| panic!("{}: {:#}", f, e));
        }
        let mut stats = Stats::new();
        let mut first = Vec::new();
        let mut cache = InstCache::new();
        check_compiled(&comp.out, &refrepo, &mut cache, &mut stats, &mut first, "ref", None).unwrap();
        eprintln!("{}", format_stats("check-ref", &stats));
        for f in first.iter().take(5) {
            eprintln!("   {}: {}: {}", f.0, f.1, f.2.chars().take(300).collect::<String>());
        }
        let got = |k: &str| get(&stats, k);
        assert_eq!(
            (got("classes"), got("class_found"), got("class_equal")),
            (420, 420, 420),
            "{:?}",
            first.iter().take(3).collect::<Vec<_>>()
        );
        assert_eq!((got("instances"), got("inst_found"), got("inst_equal")), (16, 16, 16));
        assert_eq!(got("superseded_in_mof"), 6);
    }

    /// `python3 mofc.py --check-base`: Python TOTAL instances 535, inst_found 497, inst_equal 494,
    /// classes 4299, class_found 4282, class_equal 3778, class_equal_in_other_mof 140, files 265.
    #[test]
    #[ignore]
    fn check_base() {
        let dir = ref_dir();
        let base = Repo::new(read_dump(&dir.join("objects-base.bin")));
        let mut files: Vec<String> = std::fs::read_dir(dir.join("mof_base"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        files.sort();
        let mut tot = Stats::new();
        let mut compiled: Vec<(String, Vec<(String, Item)>)> = Vec::new();
        let mut others: Others = HashMap::new();
        for f in &files {
            let text = match read_mof_file(&dir.join("mof_base").join(f)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("{}: READ ERROR {:#}", f, e);
                    bump(&mut tot, "files_failed");
                    continue;
                }
            };
            let mut comp = Compiler::new("ANY", Some(&base));
            comp.include_dirs = vec![dir.join("mof_base"), dir.join("mof_new")];
            if let Err(e) = comp.compile(&text) {
                eprintln!("{}: COMPILE ERROR {:#}", f, e);
                bump(&mut tot, "files_failed");
                continue;
            }
            for (ns, it) in &comp.out {
                if let Item::Class(m) = it {
                    let k = (ns.to_uppercase(), m.cp.name.clone().unwrap_or_default().to_uppercase());
                    others.entry(k).or_default().push((f.clone(), m.clone()));
                }
            }
            compiled.push((f.clone(), comp.out));
        }
        let mut cache = InstCache::new();
        for (f, items) in &compiled {
            let mut stats = Stats::new();
            let mut first = Vec::new();
            check_compiled(items, &base, &mut cache, &mut stats, &mut first, f, Some(&others)).unwrap();
            if stats.keys().any(|k| k.contains("diff") || k.contains("error") || k.contains("not_found")) {
                eprintln!("{}", format_stats(f, &stats));
                for x in first.iter().take(2) {
                    eprintln!("   {}: {}: {}", x.0, x.1, x.2.chars().take(300).collect::<String>());
                }
            }
            for (k, v) in stats {
                *tot.entry(k).or_insert(0) += v;
            }
            bump(&mut tot, "files");
        }
        eprintln!("TOTAL {:?}", tot);
        let got = |k: &str| get(&tot, k);
        assert!(got("class_equal") >= 3778, "class_equal {}", got("class_equal"));
        assert!(got("inst_equal") >= 494, "inst_equal {}", got("inst_equal"));
        assert!(got("class_equal_in_other_mof") >= 140, "class_equal_in_other_mof {}", got("class_equal_in_other_mof"));
        assert_eq!(got("files") + got("files_failed"), 265);
    }
}
