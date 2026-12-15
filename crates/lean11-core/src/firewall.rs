//! Windows Firewall rules of a component manifest (`<firewallRule .../>`, the firewall advanced
//! installer) as the rule strings it stores below
//! `SYSTEM\CurrentControlSet\Services\SharedAccess\{Parameters,Defaults}\FirewallPolicy\FirewallRules`.
//! Grammar v2.33, checked against every rule of the DISM references (24H2 196, 25H2 137):
//! `v2.33|Action=|Active=|Dir=|Protocol=|Profile=*|LPort=*|RPort=*|ICMP4=|ICMP6=|RA4=*|RA6=*|App=|
//! Svc=|Name=|Desc=|LUAuth=|EmbedCtxt=|Edge=TRUE|Defer=|TTK=|`; protocol names as numbers, one
//! Profile per profile (none when all three), one port per entry with port ranges as `LPort2_10`
//! and the newer keywords versioned (Ply2Disc `LPort2_20`, Ply2Renders `RA42`, IntraNet `RA43`,
//! WFDDisplay `TTK2_22`, WFDKmDriver `TTK2_27`).

/// (internal name as written, rule string) of every rule a manifest declares (a manifest that
/// does not parse is an error, not "no rules").
pub fn manifest_rules(xml: &str) -> anyhow::Result<Vec<(String, String)>> {
    if !xml.contains("firewallRule") {
        return Ok(Vec::new());
    }
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
    let mut out = Vec::new();
    for n in doc.descendants().filter(|n| n.tag_name().name() == "firewallRule") {
        let attrs: Vec<(String, String)> = n.attributes().map(|a| (a.name().to_ascii_lowercase(), a.value().to_string())).collect();
        let Some(name) = attrs.iter().find(|(k, _)| k == "internalname").map(|(_, v)| v.clone()) else { continue };
        out.push((name, rule_string(&attrs)));
    }
    Ok(out)
}

fn cap(s: &str) -> String {
    let l = s.to_ascii_lowercase();
    let mut c = l.chars();
    match c.next() {
        Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
        None => String::new(),
    }
}

fn port(base: &str, p: &str) -> String {
    if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
        return format!("{base}={p}");
    }
    if let Some((a, b)) = p.split_once('-')
        && !a.is_empty()
        && !b.is_empty()
        && a.bytes().chain(b.bytes()).all(|x| x.is_ascii_digit())
    {
        return format!("{base}2_10={p}");
    }
    let l = p.to_ascii_lowercase();
    if l == "ply2disc" {
        return format!("{base}2_20=Ply2Disc");
    }
    let kw = match l.as_str() {
        "rpc" => "RPC",
        "rpc-epmap" => "RPC-EPMap",
        "iphttps" => "IPHTTPS",
        "iphttpsin" => "IPHTTPSIn",
        "iphttpsout" => "IPHTTPSOut",
        "teredo" => "Teredo",
        "mdns" => "mDNS",
        _ => p,
    };
    format!("{base}={kw}")
}

/// The rule string of one `<firewallRule>` (attribute names lower case).
pub fn rule_string(a: &[(String, String)]) -> String {
    let get = |k: &str| a.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let list = |k: &str| -> Vec<String> { get(k).unwrap_or("").split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect() };
    let mut f: Vec<String> = vec!["v2.33".into()];
    if let Some(v) = get("action") {
        f.push(format!("Action={}", cap(v)));
    }
    if let Some(v) = get("active") {
        f.push(format!("Active={}", v.to_ascii_uppercase()));
    }
    if let Some(v) = get("dir") {
        f.push(format!("Dir={}", cap(v)));
    }
    if let Some(v) = get("protocol") {
        let p = match v.to_ascii_lowercase().as_str() {
            "tcp" => "6".to_string(),
            "udp" => "17".to_string(),
            "icmpv4" => "1".to_string(),
            "icmpv6" => "58".to_string(),
            _ => v.to_string(),
        };
        f.push(format!("Protocol={p}"));
    }
    let prof = list("profile");
    let mut sorted: Vec<String> = prof.iter().map(|p| p.to_ascii_lowercase()).collect();
    sorted.sort();
    if !prof.is_empty() && sorted != ["domain", "private", "public"] {
        for p in &prof {
            f.push(format!("Profile={}", cap(p)));
        }
    }
    for p in list("lport") {
        f.push(port("LPort", &p));
    }
    for p in list("rport") {
        f.push(port("RPort", &p));
    }
    if let Some(v) = get("icmp4") {
        f.push(format!("ICMP4={v}"));
    }
    if let Some(v) = get("icmp6") {
        f.push(format!("ICMP6={v}"));
    }
    for (k, six) in [("ra4", false), ("ra6", true)] {
        for x in list(k) {
            let (suffix, val) = match x.to_ascii_lowercase().as_str() {
                "localsubnet" => ("", "LocalSubnet".to_string()),
                "dns" => ("", "DNS".to_string()),
                "dhcp" => ("", "DHCP".to_string()),
                "wins" => ("", "WINS".to_string()),
                "defaultgateway" => ("", "DefaultGateway".to_string()),
                "ply2renders" => ("2", "Ply2Renders".to_string()),
                "intranet" => ("3", "IntraNet".to_string()),
                "rmtintranet" => ("3", "RmtIntraNet".to_string()),
                "internet" => ("3", "Internet".to_string()),
                _ => ("", x.clone()),
            };
            f.push(format!("RA{}{suffix}={val}", if six { 6 } else { 4 }));
        }
    }
    for (k, n) in [("binary", "App"), ("svc", "Svc"), ("name", "Name"), ("desc", "Desc"), ("luauth", "LUAuth"), ("group", "EmbedCtxt")] {
        if let Some(v) = get(k) {
            f.push(format!("{n}={v}"));
        }
    }
    if get("edge").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        f.push("Edge=TRUE".into());
    }
    if let Some(d) = get("edgedefer").filter(|d| !d.eq_ignore_ascii_case("none")) {
        f.push(format!("Defer={d}"));
    }
    if let Some(t) = get("ttk") {
        let k = match t.to_ascii_lowercase().as_str() {
            "wfddisplay" => "TTK2_22",
            "wfdkmdriver" => "TTK2_27",
            _ => "TTK",
        };
        f.push(format!("{k}={t}"));
    }
    f.join("|") + "|"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_strings_as_dism_writes_them() {
        let x = r#"<assembly><firewallRule Action="Allow" Active="True" Binary="%systemroot%\system32\svchost.exe" Dir="In" LPort="7235" Protocol="UDP" RA4="localsubnet" RA6="localsubnet" RPort="7235" Svc="WlanSvc" internalName="W" />
          <firewallRule Action="Allow" Active="TRUE" Binary="%SystemRoot%\system32\svchost.exe" Dir="In" LPort="2177" Profile="Private,Public" Protocol="17" RA4="Ply2Renders" RA6="Ply2Renders" Svc="Qwave" Name="n" Desc="d" group="g" internalName="Q" />
          <firewallRule Action="Allow" Active="TRUE" Binary="x.exe" Dir="Out" LPort="49152-65535" Protocol="TCP" Rport="80,443" Profile="Domain, Private, Public" internalName="R" /></assembly>"#;
        let r = manifest_rules(x).unwrap();
        assert_eq!(r[0], ("W".into(), r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=7235|RPort=7235|RA4=LocalSubnet|RA6=LocalSubnet|App=%systemroot%\system32\svchost.exe|Svc=WlanSvc|".into()));
        assert_eq!(r[1].1, r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Private|Profile=Public|LPort=2177|RA42=Ply2Renders|RA62=Ply2Renders|App=%SystemRoot%\system32\svchost.exe|Svc=Qwave|Name=n|Desc=d|EmbedCtxt=g|");
        assert_eq!(r[2].1, "v2.33|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|LPort2_10=49152-65535|RPort=80|RPort=443|App=x.exe|");
    }
}
