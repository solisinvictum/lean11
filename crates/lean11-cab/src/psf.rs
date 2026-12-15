//! PSF payload and its index (`express.psf.cix.xml`).
//!
//! Every indexed file is a component file path (`<component dir>\f\<name>`, `\n\<name>` or a plain file)
//! with the SHA-256 of its content and one source range in the PSF: `RAW` bytes or a `PA30`/`PA31` delta
//! without basis (compression only). The content is what CBS keeps in the component folder: for `f\` a
//! forward delta from the component's base version, for `n\` a delta against nothing, else the file.

use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Raw,
    Pa30,
    Pa31,
}

#[derive(Debug, Clone)]
pub struct Source {
    pub kind: SourceKind,
    pub offset: u64,
    pub length: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct IndexedFile {
    /// Path as in the index, with `\`.
    pub name: String,
    pub length: u64,
    /// FILETIME
    pub time: u64,
    pub attr: u32,
    pub sha256: [u8; 32],
    pub source: Source,
}

impl IndexedFile {
    /// Component folder, delta kind (`f`, `n` or none) and file name.
    pub fn parts(&self) -> (&str, Option<&str>, &str) {
        let Some((comp, rest)) = self.name.split_once('\\') else { return (&self.name, None, "") };
        match rest.split_once('\\') {
            Some((k, f)) if k == "f" || k == "n" => (comp, Some(k), f),
            _ => (comp, None, rest),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Index {
    /// Length of the PSF the index describes.
    pub length: u64,
    pub files: Vec<IndexedFile>,
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

fn hash32(hex_str: &str) -> Result<[u8; 32]> {
    let v = hex::decode(hex_str).with_context(|| format!("bad SHA-256 {hex_str}"))?;
    v.try_into().map_err(|_| anyhow!("bad SHA-256 length {hex_str}"))
}

/// Parses the index (a large XML file; scanned, not built into a tree).
pub fn parse_index(xml: &str) -> Result<Index> {
    let container = Regex::new(r#"<Container\s[^>]*\btype="PSF"[^>]*\blength="(\d+)""#).unwrap();
    let length = container.captures(xml).ok_or_else(|| anyhow!("not a PSF index (no <Container type=\"PSF\">)"))?[1].parse()?;
    let file = Regex::new(
        r#"(?s)<File\s+id="\d+"\s+name="([^"]*)"\s+length="(\d+)"\s+time="(\d+)"\s+attr="(\d+)"\s*>\s*<Hash alg="SHA256" value="([0-9A-Fa-f]{64})"\s*/>\s*<Delta>\s*<Source type="([A-Z0-9]+)" offset="(\d+)" length="(\d+)"\s*>\s*<Hash alg="SHA256" value="([0-9A-Fa-f]{64})"\s*/>\s*</Source>\s*</Delta>\s*</File>"#,
    )
    .unwrap();
    let mut files = Vec::new();
    for c in file.captures_iter(xml) {
        let kind = match &c[6] {
            "RAW" => SourceKind::Raw,
            "PA30" => SourceKind::Pa30,
            "PA31" => SourceKind::Pa31,
            k => bail!("unknown PSF source type {k} for {}", &c[1]),
        };
        files.push(IndexedFile {
            name: unescape(&c[1]),
            length: c[2].parse()?,
            time: c[3].parse()?,
            attr: c[4].parse()?,
            sha256: hash32(&c[5])?,
            source: Source { kind, offset: c[7].parse()?, length: c[8].parse()?, sha256: hash32(&c[9])? },
        });
    }
    let declared = xml.matches("<File ").count();
    if declared != files.len() {
        bail!("the PSF index has {declared} files, {} of them in a known form", files.len());
    }
    for f in &files {
        if f.source.offset.checked_add(f.source.length).is_none_or(|e| e > length) {
            bail!("{}: source beyond the PSF", f.name);
        }
    }
    Ok(Index { length, files })
}

/// The content of an indexed file from its source bytes; both hashes are checked.
pub fn content(f: &IndexedFile, source: &[u8]) -> Result<Vec<u8>> {
    if <[u8; 32]>::from(Sha256::digest(source)) != f.source.sha256 {
        bail!("{}: the PSF source bytes do not match their hash", f.name);
    }
    let data = match f.source.kind {
        SourceKind::Raw => source.to_vec(),
        SourceKind::Pa30 | SourceKind::Pa31 => msdelta::pa30::apply(&[], source).map_err(|e| anyhow!("{}: {e:?}", f.name))?,
    };
    if data.len() as u64 != f.length || <[u8; 32]>::from(Sha256::digest(&data)) != f.sha256 {
        bail!("{}: the unpacked content does not match its length or hash", f.name);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_and_raw_content() {
        let data = b"hello delta";
        let h = hex::encode(Sha256::digest(data));
        let xml = format!(
            r#"<?xml version="1.0"?><Container name="x.psf" type="PSF" length="100" version="1" xmlns="urn:ContainerIndex"><Files>
    <File id="1" name="amd64_a_31bf3856ad364e35_10.0.1.1_none_0\f\a&amp;b.dll" length="11" time="5" attr="128">
      <Hash alg="SHA256" value="{h}" />
      <Delta>
        <Source type="RAW" offset="7" length="11">
          <Hash alg="SHA256" value="{h}" />
        </Source>
      </Delta>
    </File></Files></Container>"#
        );
        let i = parse_index(&xml).unwrap();
        assert_eq!(i.length, 100);
        let f = &i.files[0];
        assert_eq!(f.parts(), ("amd64_a_31bf3856ad364e35_10.0.1.1_none_0", Some("f"), "a&b.dll"));
        assert_eq!(content(f, data).unwrap(), data);
        assert!(content(f, b"hello deltX").is_err());
        let bad = xml.replace("length=\"100\"", "length=\"10\"");
        assert!(parse_index(&bad).is_err());
    }
}
