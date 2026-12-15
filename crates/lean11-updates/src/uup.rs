//! UUP dump (uupdump.net) as a second source: only to cross-check the newest build Microsoft names.
//! Nothing is downloaded through it.

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::Arch;

#[derive(Deserialize)]
struct List {
    response: Resp,
}
#[derive(Deserialize)]
struct Resp {
    builds: serde_json::Value,
}
#[derive(Deserialize)]
struct Build {
    title: String,
    build: String,
    arch: String,
}

/// The newest released build of a build line UUP dump knows ("Windows 11, version …" entries only).
pub fn newest_build(agent: &ureq::Agent, build_line: u32, arch: Arch) -> Result<Option<String>> {
    let url = format!("https://api.uupdump.net/listid.php?search={build_line}&sortByDate=1");
    let body = crate::get_page(agent, &url, &["api.uupdump.net"]).context("asking UUP dump")?;
    newest_in(&body, build_line, arch)
}

pub fn newest_in(json: &str, build_line: u32, arch: Arch) -> Result<Option<String>> {
    let l: List = serde_json::from_str(json).context("UUP dump answered something unexpected")?;
    let items: Vec<Build> = match l.response.builds {
        serde_json::Value::Object(m) => m.into_values().filter_map(|v| serde_json::from_value(v).ok()).collect(),
        serde_json::Value::Array(a) => a.into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect(),
        _ => Vec::new(),
    };
    let a = match arch {
        Arch::X64 => "amd64",
        Arch::Arm64 => "arm64",
    };
    let rev = |b: &str| b.split('.').nth(1).and_then(|r| r.parse::<u32>().ok()).unwrap_or(0);
    Ok(items
        .into_iter()
        .filter(|b| b.arch == a && b.title.starts_with("Windows 11, version") && b.build.split('.').next() == Some(&build_line.to_string()))
        .max_by_key(|b| rev(&b.build))
        .map(|b| b.build))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest() {
        let j = r#"{"response":{"builds":{"0":{"title":"Windows 11, version 26H2 (26300.10075)","build":"26300.10075","arch":"amd64"},
            "1":{"title":".NET Framework Preview Update for Windows 11 - KB5137006 (26300.10009)","build":"26300.10109","arch":"amd64"},
            "2":{"title":"Windows 11, version 26H2 (26300.10066)","build":"26300.10066","arch":"amd64"},
            "3":{"title":"Windows 11, version 26H2 (26300.10099)","build":"26300.10099","arch":"arm64"}}}}"#;
        assert_eq!(newest_in(j, 26300, Arch::X64).unwrap().as_deref(), Some("26300.10075"));
        assert_eq!(newest_in(j, 26300, Arch::Arm64).unwrap().as_deref(), Some("26300.10099"));
        assert_eq!(newest_in(j, 26200, Arch::X64).unwrap(), None);
    }
}
