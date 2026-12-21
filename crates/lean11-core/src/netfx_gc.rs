//! The effect of the .NET Framework 3.5 generic commands, written offline.
//!
//! DISM offline does not run a component's `<genericCommand>`s: enabling NetFx3 queues eight of
//! them in pending.xml (InstallerQueue, installer {81a34a10-4256-436a-89d6-794b97ca407c}) for the
//! first boot: SMConfigInstaller.exe (WCF-GenericCommands), WFServicesReg.exe
//! (NetFx35CDF-CDF_GenericCommands), LinqWebConfig.exe (NETFX35LinqComp) and aspnet_regiis.exe
//! (NETFXCoreComp-AspNet-GC), each x86 and amd64. lean11 writes no pending.xml: it writes what they
//! leave behind (oracle: refnfx-a.wim booted, 26100 de-DE, 20.12.2026):
//! - Framework{,64}\v2.0.50727\CONFIG machine.config, web.config, web_hightrust.config and
//!   web_mediumtrust.config, rewritten by System.Xml (sections added, layout of XmlDocument); both
//!   architectures end the same. The result is taken as a whole where the file is the one the
//!   components ship (by its SHA-256), a changed file stays.
//! - SYSTEM EventLog\Application\ASP.NET 2.0.50727.0 (aspnet_regiis, the amd64 run last).
//!
//! The rest of their first boot is runtime state (NGen queues, native image index, X: -> C: path
//! fixups of Setup) that every first boot writes.

use anyhow::Result;
use lean11_hive::RegData;

/// (file name, SHA-256 of the shipped file, the file after the generic commands)
const CONFIGS: [(&str, &str, &[u8]); 4] = [
    ("machine.config", "c14c2b2c1738c9cc19fdb149bfe4146a0ed0c4a2a46f98316906c5273ebda2d1", include_bytes!("../data/netfx3-gc/machine.config")),
    ("web.config", "07998bfa87295494071ff4774eb6ee106de9a7467f20e715c781c9e531e25148", include_bytes!("../data/netfx3-gc/web.config")),
    ("web_hightrust.config", "86e6025be12f771baef5538344e3792d68d2ac1232712e742f11fdc82b1ea6c7", include_bytes!("../data/netfx3-gc/web_hightrust.config")),
    ("web_mediumtrust.config", "01cf17689c8add881da4326c76703026d42539637d365c1ec136e4646aafde94", include_bytes!("../data/netfx3-gc/web_mediumtrust.config")),
];

/// The component whose generic command is aspnet_regiis (`…-netfxcorecomp-aspnet-gc`, the key
/// name abbreviates it to `microsoft-windows-n..xcorecomp-aspnet-gc`).
fn is_aspnet_gc(c: &str) -> bool {
    c.to_ascii_lowercase().contains("xcorecomp-aspnet-gc_")
}

fn sha256_hex(d: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(d).iter().map(|b| format!("{b:02x}")).collect()
}

/// Writes the generic commands' effect when the session installs the ASP.NET 2.0 generic command
/// component (`comps`: the components the session installs). `root` is the image, `out` the
/// session's output tree (its files win over the image's).
pub fn write_generic_command_effects(root: &std::path::Path, out: &std::path::Path, comps: &[String]) -> Result<String> {
    if !comps.iter().any(|c| is_aspnet_gc(c)) {
        return Ok("none".into());
    }
    let mut n_files = 0usize;
    let mut kept = Vec::new();
    for fw in ["Framework", "Framework64"] {
        let dir = format!("Windows/Microsoft.NET/{fw}/v2.0.50727/CONFIG");
        for (name, before, after) in CONFIGS {
            let rel = format!("{dir}/{name}");
            let cur = lean11_wim::resolve_ci(out, &rel).or_else(|| lean11_wim::resolve_ci(root, &rel));
            let Some(cur) = cur.and_then(|p| std::fs::read(p).ok()) else { continue };
            if cur == after {
                continue;
            }
            if sha256_hex(&cur) != before {
                kept.push(rel);
                continue;
            }
            // (the output keeps the image's case of the path)
            let dest = lean11_wim::resolve_ci(out, &rel).unwrap_or_else(|| {
                lean11_wim::resolve_ci(root, &rel).and_then(|p| p.strip_prefix(root).ok().map(|r| out.join(r))).unwrap_or_else(|| out.join(&rel))
            });
            std::fs::create_dir_all(dest.parent().unwrap())?;
            std::fs::write(&dest, after)?;
            n_files += 1;
        }
    }
    // event source of ASP.NET 2.0: its messages are aspnet_rc.dll of the UI language when the
    // image has one (aspnet_regiis: Framework64\v2.0.50727\de\aspnet_rc.dll on de-DE)
    let v2 = "Windows/Microsoft.NET/Framework64/v2.0.50727";
    let mut langs: Vec<String> = Vec::new();
    for base in [out, root] {
        if let Some(d) = lean11_wim::resolve_ci(base, v2) {
            for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
                let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                if e.path().is_dir() && lean11_wim::resolve_ci(&e.path(), "aspnet_rc.dll").is_some() && !langs.contains(&n) {
                    langs.push(n);
                }
            }
        }
    }
    let rc = match langs.as_slice() {
        [one] => format!(r"%SystemRoot%\Microsoft.NET\Framework64\v2.0.50727\{one}\aspnet_rc.dll"),
        _ => r"%SystemRoot%\Microsoft.NET\Framework64\v2.0.50727\aspnet_rc.dll".to_string(),
    };
    let mut sys = lean11_hive::Hive::open(&out.join("Windows/System32/config/SYSTEM"), true)?;
    let ccs = format!("ControlSet{:03}", sys.get("Select", "Current")?.and_then(|d| d.as_dword()).unwrap_or(1));
    let key = format!(r"{ccs}\Services\EventLog\Application\ASP.NET 2.0.50727.0");
    let mut expand = RegData::sz(&rc);
    expand.kind = 2;
    for (name, d) in [
        ("CategoryCount", RegData::dword(5)),
        ("CategoryMessageFile", expand.clone()),
        ("EventMessageFile", expand),
        ("TypesSupported", RegData::dword(7)),
    ] {
        if sys.get(&key, name)?.as_ref() != Some(&d) {
            sys.set(&key, name, &d)?;
        }
    }
    sys.commit()?;
    let mut r = format!("{n_files} v2.0.50727 config files, event source ASP.NET 2.0.50727.0 ({rc})");
    if !kept.is_empty() {
        r.push_str(&format!("; changed in the image, kept: {kept:?}"));
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aspnet_gc_component_names() {
        assert!(is_aspnet_gc("amd64_microsoft-windows-n..xcorecomp-aspnet-gc_31bf3856ad364e35_10.0.26100.1_none_9ba4205513844c21"));
        assert!(is_aspnet_gc("x86_microsoft-windows-n..xcorecomp-aspnet-gc_31bf3856ad364e35_10.0.26100.1_none_3f8584d15b26daeb"));
        assert!(!is_aspnet_gc("amd64_netfx35linq-linqwebconfig_31bf3856ad364e35_10.0.26100.1_none_54005e095094fede"));
    }

    #[test]
    fn embedded_configs_differ_from_their_source() {
        for (name, before, after) in CONFIGS {
            assert_ne!(sha256_hex(after), before, "{name}");
            // (the trust level files have no XML declaration)
            assert!(after.starts_with(b"<?xml") || after.starts_with(b"<configuration>"), "{name}");
        }
    }
}
