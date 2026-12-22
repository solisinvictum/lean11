//! Microsoft's release information page and the Microsoft Update Catalog.
//! The catalog has no API: its search page and download dialog are parsed, and any change of their
//! layout ends in a clear error instead of a wrong pick.

use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;

use crate::{Arch, get_page};

const RELEASE_INFO: &str = "https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information";
const CATALOG: &str = "https://www.catalog.update.microsoft.com";
const HOSTS: &[&str] = &["learn.microsoft.com", "www.catalog.update.microsoft.com"];

/// A row of the "current versions" table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// `26H2`
    pub version: String,
    /// `KB5132057`
    pub kb: String,
    /// `26300.10075`
    pub latest_build: String,
    /// `2026-11-19`
    pub date: String,
}

pub fn release_information(agent: &ureq::Agent) -> Result<Vec<Release>> {
    let html = get_page(agent, RELEASE_INFO, HOSTS).context("reading Microsoft's Windows 11 release information")?;
    parse_release_information(&html)
}

fn text(cell: &str) -> String {
    let tags = Regex::new(r"<[^>]+>").unwrap();
    unescape(tags.replace_all(cell, "").split_whitespace().collect::<Vec<_>>().join(" ").trim())
}

fn unescape(s: &str) -> String {
    let numeric = Regex::new(r"&#(x[0-9a-fA-F]+|\d+);").unwrap();
    let s = numeric.replace_all(s, |c: &regex::Captures| {
        let v = &c[1];
        let n = if let Some(h) = v.strip_prefix('x') { u32::from_str_radix(h, 16).ok() } else { v.parse().ok() };
        n.and_then(char::from_u32).map(String::from).unwrap_or_default()
    });
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&nbsp;", " ").replace("&amp;", "&")
}

pub fn parse_release_information(html: &str) -> Result<Vec<Release>> {
    // the first table: Version | Servicing option | Availability | End (Home/Pro) | End (Enterprise) | Latest update | Latest revision date | Latest build
    let start = html.find("<th>Latest build</th>").ok_or_else(|| anyhow!("the release information page changed (no 'Latest build' column)"))?;
    let end = html[start..].find("</table>").map(|e| start + e).unwrap_or(html.len());
    let row = Regex::new(r"(?s)<tr[^>]*>(.*?)</tr>").unwrap();
    let cell = Regex::new(r"(?s)<td[^>]*>(.*?)</td>").unwrap();
    let kb = Regex::new(r"support\.microsoft\.com/help/(\d{6,8})").unwrap();
    let mut out = Vec::new();
    for r in row.captures_iter(&html[start..end]) {
        let cells: Vec<&str> = cell.captures_iter(&r[1]).map(|c| c.get(1).unwrap().as_str()).collect();
        if cells.len() < 8 {
            continue;
        }
        let Some(k) = kb.captures(cells[5]) else { continue };
        let build = text(cells[7]);
        static BUILD: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| Regex::new(r"^\d{5}\.\d+$").unwrap());
        if !BUILD.is_match(&build) {
            continue;
        }
        out.push(Release { version: text(cells[0]), kb: format!("KB{}", &k[1]), latest_build: build, date: text(cells[6]) });
    }
    if out.is_empty() {
        bail!("the release information page changed (no versions found)");
    }
    Ok(out)
}

/// A search result row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub title: String,
    pub classification: String,
    /// `YYYY-MM-DD`
    pub date: String,
}

impl Entry {
    /// The entry is for this Windows 11 version and architecture (x64 titles say "x64-based Systems" or,
    /// for .NET, "for x64").
    pub fn matches(&self, version: &str, arch: Arch) -> bool {
        // language-independent: "Windows 11", the version and the architecture as a whole word
        let t = self.title.to_lowercase();
        let a = match arch {
            Arch::X64 => "x64",
            Arch::Arm64 => "arm64",
        };
        let word = Regex::new(&format!(r"(^|[^a-z0-9]){a}([^a-z0-9]|$)")).unwrap();
        t.contains("windows 11") && t.contains(&version.to_lowercase()) && word.is_match(&t)
    }
    pub fn kb(&self) -> Option<String> {
        Regex::new(r"\((KB\d{6,8})\)").unwrap().captures(&self.title).map(|c| c[1].to_string())
    }
}

/// (the catalog now and then answers with an empty result page: an empty result is asked again
/// twice before it counts)
pub fn search(agent: &ureq::Agent, query: &str) -> Result<Vec<Entry>> {
    let url = format!("{CATALOG}/Search.aspx?q={}", urlencode(query));
    let mut out = Vec::new();
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_secs(3 << attempt));
        }
        let html = get_page(agent, &url, HOSTS).with_context(|| format!("searching the Update Catalog for {query:?}"))?;
        out = parse_search(&html)?;
        if !out.is_empty() {
            break;
        }
    }
    Ok(out)
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            b' ' => "+".into(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn parse_search(html: &str) -> Result<Vec<Entry>> {
    let row = Regex::new(r#"(?s)<tr id="([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})_R\d+"[^>]*>(.*?)</tr>"#).unwrap();
    let cell = Regex::new(r"(?s)<td[^>]*>(.*?)</td>").unwrap();
    let mut out = Vec::new();
    for r in row.captures_iter(html) {
        let cells: Vec<String> = cell.captures_iter(&r[2]).map(|c| text(&c[1])).collect();
        // checkbox | title | products | classification | last updated | version | size | download
        if cells.len() < 5 {
            bail!("the Update Catalog changed its result layout");
        }
        out.push(Entry { id: r[1].to_string(), title: cells[1].clone(), classification: cells[3].clone(), date: us_date(&cells[4]).unwrap_or_default() });
    }
    Ok(out)
}

/// `11/19/2026` → `2026-11-19`
fn us_date(s: &str) -> Option<String> {
    let mut p = s.trim().split('/');
    let (m, d, y) = (p.next()?.parse::<u32>().ok()?, p.next()?.parse::<u32>().ok()?, p.next()?.parse::<u32>().ok()?);
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

/// The newest entry of a kind (e.g. "Setup Dynamic Update") for a version and architecture. The search
/// names the month, from the current one back, so a long result list never hides the newest entry.
pub fn newest(agent: &ureq::Agent, kind: &str, version: &str, arch: Arch) -> Result<Option<Entry>> {
    let (mut y, mut m) = year_month(crate::now());
    for _ in 0..6 {
        let q = format!("{y:04}-{m:02} {kind} Windows 11 version {version} {}", arch.name());
        let mut found: Vec<Entry> = search(agent, &q)?
            .into_iter()
            // "Cumulative Update Preview for .NET Framework" is that kind too
            .filter(|e| e.matches(version, arch) && e.title.to_ascii_lowercase().replace(" preview", "").contains(&kind.to_ascii_lowercase()) && !e.title.contains("Server"))
            .collect();
        // a "Preview" .NET update is still the newest one
        found.sort_by(|a, b| b.date.cmp(&a.date).then(b.title.cmp(&a.title)));
        if let Some(e) = found.into_iter().next() {
            return Ok(Some(e));
        }
        (y, m) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    }
    Ok(None)
}

/// Civil year and month of a Unix time (UTC).
fn year_month(secs: u64) -> (i64, u32) {
    // Howard Hinnant's days-to-civil
    let z = (secs / 86400) as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m)
}

/// A file of a catalog entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub url: String,
    pub file_name: String,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
}

pub fn files(agent: &ureq::Agent, id: &str) -> Result<Vec<File>> {
    if !Regex::new(r"^[0-9a-f-]{36}$").unwrap().is_match(id) {
        bail!("bad catalog update id {id}");
    }
    let body = format!(r#"[{{"size":0,"languages":"","uidInfo":"{id}","updateID":"{id}"}}]"#);
    let mut resp = agent
        .post(format!("{CATALOG}/DownloadDialog.aspx"))
        .header("Accept-Language", "en-US,en;q=0.9")
        .send_form([("updateIDs", body.as_str())])
        .context("asking the Update Catalog for download links")?;
    if !resp.status().is_success() {
        bail!("the Update Catalog answered HTTP {}", resp.status());
    }
    let html = resp.body_mut().with_config().limit(crate::MAX_PAGE).read_to_string()?;
    let out = parse_files(&html)?;
    if out.is_empty() {
        bail!("the Update Catalog offered no files for update {id}");
    }
    Ok(out)
}

pub fn parse_files(html: &str) -> Result<Vec<File>> {
    let field = Regex::new(r"downloadInformation\[0\]\.files\[(\d+)\]\.(url|fileName|digest|sha256)\s*=\s*'([^']*)'").unwrap();
    let mut by: std::collections::BTreeMap<usize, File> = Default::default();
    for c in field.captures_iter(html) {
        let i: usize = c[1].parse()?;
        let f = by.entry(i).or_insert_with(|| File { url: String::new(), file_name: String::new(), sha1: None, sha256: None });
        let v = c[3].to_string();
        match &c[2] {
            "url" => f.url = v,
            "fileName" => f.file_name = v,
            "digest" => f.sha1 = b64_hex(&v, 20),
            _ => f.sha256 = b64_hex(&v, 32),
        }
    }
    let mut out = Vec::new();
    for (_, f) in by {
        if f.url.is_empty() || f.file_name.is_empty() {
            bail!("the Update Catalog's download dialog changed its layout");
        }
        if f.file_name.contains(['/', '\\']) || f.file_name.starts_with('.') {
            bail!("unexpected file name {:?} in the Update Catalog", f.file_name);
        }
        crate::check_download_url(&f.url)?;
        out.push(f);
    }
    Ok(out)
}

/// Base64 digest → lower-case hex (only when it has the expected length).
fn b64_hex(s: &str, len: usize) -> Option<String> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (out.len() == len).then(|| hex::encode(out))
}

/// `KB5043080` from `windows11.0-kb5043080-x64_….msu`.
pub fn kb_of(file_name: &str) -> Option<String> {
    Regex::new(r"(?i)-kb(\d{6,8})").unwrap().captures(file_name).map(|c| format!("KB{}", &c[1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_table() {
        let html = r#"<table><tbody><tr><th>Version</th><th>Servicing option</th><th>Availability date</th><th>a</th><th>b</th><th>Latest update</th><th>Latest revision date</th><th>Latest build</th></tr>
<tr class="highlight">
<td>26H2</td>
<td align="left">General Availability Channel</td>
<td nowrap="">2026-09-29</td><td>x</td><td>y</td>
<td nowrap=""><a href="https://support.microsoft.com/help/5132057" target="_blank">2026-11 D</a></td>
<td nowrap="">2026-11-19</td>
<td nowrap="">26300.10075</td>
</tr></tbody></table>"#;
        let r = parse_release_information(html).unwrap();
        assert_eq!(r, vec![Release { version: "26H2".into(), kb: "KB5132057".into(), latest_build: "26300.10075".into(), date: "2026-11-19".into() }]);
    }

    #[test]
    fn search_rows_and_files() {
        let html = r#"<tr id="53612418-fbc2-4470-b250-6a1cbcf6e0a5_R4"><td>c</td><td><a>
            2026-11 Cumulative Update Preview for Windows 11, version 26H2 for x64-based Systems (KB5132057) (26300.10075)
        </a></td><td>Windows 11</td><td>Updates</td><td>11/19/2026</td><td>n/a</td><td>5044.1 MB</td><td>d</td></tr>"#;
        let e = parse_search(html).unwrap();
        assert_eq!(e[0].id, "53612418-fbc2-4470-b250-6a1cbcf6e0a5");
        assert_eq!(e[0].date, "2026-11-19");
        assert!(e[0].matches("26H2", Arch::X64) && !e[0].matches("26H2", Arch::Arm64) && !e[0].matches("25H2", Arch::X64));
        let pt = Entry { title: unescape("2026-11 Pr&#233;-visualiza&#231;&#227;o do Windows 11, version 25H2 para sistemas baseados em x64 (KB5132057) (26200.10075)"), ..e[0].clone() };
        assert!(pt.title.contains("Pré-visualização") && pt.matches("25H2", Arch::X64) && !pt.matches("25H2", Arch::Arm64));
        assert_eq!(e[0].kb().as_deref(), Some("KB5132057"));
        let dl = r#"downloadInformation[0].files[0].url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/d8b7/public/windows11.0-kb5043080-x64_9534.msu';
downloadInformation[0].files[0].digest = 'lTRJZyBz+PuZuttMxtXXhJucg+g=';
downloadInformation[0].files[0].sha256 = 'gZYyYQoQGvEccpB/sT/wW1+0IiwOJj7poDvMHR1fJqQ=';
downloadInformation[0].files[0].fileName = 'windows11.0-kb5043080-x64_9534.msu';"#;
        let f = parse_files(dl).unwrap();
        assert_eq!(f[0].sha256.as_deref(), Some("819632610a101af11c72907fb13ff05b5fb4222c0e263ee9a03bcc1d1d5f26a4"));
        assert_eq!(f[0].sha1.as_deref(), Some("953449672073f8fb99badb4cc6d5d7849b9c83e8"));
        assert_eq!(kb_of(&f[0].file_name).as_deref(), Some("KB5043080"));
        let bad = dl.replace("catalog.sf.dl.delivery.mp.microsoft.com", "evil.example");
        assert!(parse_files(&bad).is_err());
    }

    #[test]
    fn months() {
        assert_eq!(year_month(1795474592), (2026, 11));
        assert_eq!(year_month(0), (1970, 1));
        assert_eq!(us_date("9/29/2026").as_deref(), Some("2026-09-29"));
    }
}
