//! GAC assemblies of a manifest as wcp's CGacPrimitiveInstaller sees them: `<file><gac>` (managed
//! identity, change notification) and `<file><ngen>` (NGen queue entries). Rules: docs/re/updates.md.

use anyhow::{Context, Result};

#[derive(Debug, Clone)]
pub struct GacAssembly {
    pub name: String,
    pub version: String,
    /// managedculture ("" = neutral)
    pub culture: String,
    pub token: String,
    pub arch: String,
    /// processorArchitecture as the manifest has it (wow64 components get no NGen queue entries)
    pub manifest_arch: String,
    /// the manifest names `<gac clrarch>` itself (.NET Framework assemblies)
    pub clrarch_given: bool,
    /// `<ngen>`: (managedversion, parameter, win64targetarch)
    pub ngen: Option<(String, String, Option<String>)>,
    /// `<gac clrversion="4.0">`: the assembly lives in Microsoft.NET\assembly (else CLR 2:
    /// Windows\assembly)
    pub clr4: bool,
    /// the manifest has a `<gac>` element (not only `<ngen>`)
    pub in_gac: bool,
    /// `<gac fileCopy="false">`: the installer copies nothing into the GAC folder; the file reaches
    /// it through the manifest's own `<link>` projection (.NET Framework CU, KB5137006)
    pub file_copy: bool,
}

impl GacAssembly {
    /// Value name under Fusion\GACChangeNotification\Default.
    pub fn notification_name(&self) -> String {
        format!("{},{},{},{},{}", self.name, self.version, self.culture, self.token, self.arch)
    }

    /// FormatAssemblyNameForReferencesKey: the quoted identity of the NGen queue commands.
    pub fn ngen_identity(&self, version: &str) -> String {
        let culture = if self.culture.is_empty() { "Neutral" } else { self.culture.as_str() };
        format!("{}, Version={version}, Culture={culture}, PublicKeyToken={}, processorArchitecture={}", self.name, self.token, self.arch)
    }

    /// The GAC folder of the assembly, relative to the image root ('/' separated).
    pub fn gac_dir(&self) -> String {
        let arch = match self.arch.to_ascii_lowercase().as_str() {
            "x86" => "GAC_32",
            "amd64" => "GAC_64",
            "arm64" => "GAC_ARM64",
            _ => "GAC_MSIL",
        };
        if self.clr4 {
            format!("Windows/Microsoft.NET/assembly/{arch}/{}/v4.0_{}_{}_{}", self.name, self.version, self.culture, self.token)
        } else {
            format!("Windows/assembly/{arch}/{}/{}_{}_{}", self.name, self.version, self.culture, self.token)
        }
    }

    /// NGen queues (WIN32/WIN64/WINARM64) the assembly goes to.
    pub fn ngen_queues(&self) -> Vec<&'static str> {
        let Some((_, _, target)) = &self.ngen else { return Vec::new() };
        // (a .NET Framework 4 assembly the GAC holds as MSIL (`<gac clrarch="msil">`) is queued for
        // both bitnesses, whatever its manifest's architecture: KB5137006's amd64 manifests, 324
        // entries in WIN32 and WIN64 each; wow64 components still get none)
        let m = self.manifest_arch.to_ascii_lowercase();
        let msil = self.in_gac && self.arch.eq_ignore_ascii_case("msil") && m != "wow64" && m != "arm64";
        // (a wow64 .NET 4 assembly of the 32-bit GAC goes to WIN32: System.Web 4.0 of KB5137006)
        // (only with an explicit clrarch: the LCU's wow64 PowerShell modules are not queued)
        if m == "wow64" && self.in_gac && self.clr4 && self.clrarch_given && self.arch.eq_ignore_ascii_case("x86") {
            return vec!["WIN32"];
        }
        match if msil { "msil" } else { m.as_str() } {
            "x86" => vec!["WIN32"],
            "amd64" | "ia64" => vec!["WIN64"],
            "arm64" => vec!["WINARM64"],
            "msil" => match target.as_deref().map(str::to_ascii_lowercase).as_deref() {
                Some("64bitonly") => vec!["WIN64"],
                Some("32bitonly") => vec!["WIN32"],
                _ => vec!["WIN32", "WIN64"],
            },
            _ => Vec::new(),
        }
    }
}

/// The GAC assembly a component manifest installs (None for non-GAC components).
pub fn manifest_gac(xml: &str) -> Result<Option<GacAssembly>> {
    if !xml.contains("<gac") && !xml.contains("<ngen") {
        return Ok(None);
    }
    let opts = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(xml, opts).context("manifest XML")?;
    let root = doc.root_element();
    let Some(id) = root.children().find(|n| n.is_element() && n.tag_name().name() == "assemblyIdentity") else { return Ok(None) };
    let mut gac = None;
    let mut ngen = None;
    for f in root.children().filter(|n| n.is_element() && n.tag_name().name() == "file") {
        for c in f.children().filter(|n| n.is_element()) {
            match c.tag_name().name() {
                "gac" if gac.is_none() => gac = Some(c),
                "ngen" if ngen.is_none() => ngen = Some(c),
                _ => {}
            }
        }
    }
    let Some(g) = gac.or(ngen) else { return Ok(None) };
    Ok(Some(GacAssembly {
        name: id.attribute("name").unwrap_or("").to_string(),
        version: g.attribute("managedversion").unwrap_or("").to_string(),
        culture: gac.and_then(|g| g.attribute("managedculture")).filter(|c| !c.eq_ignore_ascii_case("neutral")).unwrap_or("").to_string(),
        token: id.attribute("publicKeyToken").unwrap_or("").to_string(),
        manifest_arch: id.attribute("processorArchitecture").unwrap_or("").to_string(),
        clrarch_given: gac.and_then(|g| g.attribute("clrarch")).is_some(),
        // `<gac clrarch>` names the GAC folder (an amd64 component may hold an MSIL assembly);
        // without it the component's architecture, WOW64 components being x86 assemblies
        arch: match (gac.and_then(|g| g.attribute("clrarch")), id.attribute("processorArchitecture").unwrap_or("")) {
            (Some(c), _) => c.to_string(),
            (None, a) if a.eq_ignore_ascii_case("wow64") => "x86".to_string(),
            (None, a) => a.to_string(),
        },
        clr4: gac.and_then(|g| g.attribute("clrversion")).is_some_and(|v| v.starts_with('4')),
        in_gac: gac.is_some(),
        file_copy: !gac.and_then(|g| g.attribute("fileCopy")).is_some_and(|v| v.eq_ignore_ascii_case("false")),
        ngen: ngen.map(|n| {
            (n.attribute("managedversion").unwrap_or("").to_string(), n.attribute("parameter").unwrap_or("").to_string(), n.attribute("win64targetarch").map(str::to_string))
        }),
    }))
}

/// Hash of a string as BUCL's case-insensitive string tables compute it (wcp.dll
/// `RtlHashEncodedLBlob` with `RtlDowncaseUCSCharacter`): four 32-bit lanes, character i goes into
/// lane i % 4 as `lane * 0x1003f + c`, the lanes combined with fixed multipliers. Non-ASCII
/// characters are lower-cased with Unicode rules (assembly names are ASCII).
pub fn rtl_hash_encoded_lblob(s: &str) -> u64 {
    let mut l = [0u32; 4];
    for (i, u) in s.encode_utf16().enumerate() {
        let c = char::from_u32(u32::from(u)).map(|c| c.to_lowercase().next().unwrap_or(c) as u32).unwrap_or(u32::from(u));
        let k = i % 4;
        l[k] = l[k].wrapping_mul(0x1003f).wrapping_add(c);
    }
    (u64::from(l[0]).wrapping_mul(0x1e5_ffff_fd27))
        .wrapping_add(u64::from(l[1]).wrapping_mul(0x23_ffff_ffafu64.wrapping_neg()))
        .wrapping_add(u64::from(l[2]).wrapping_mul(0x1_ffff_fff7))
        .wrapping_add(u64::from(l[3]))
}

/// Bucket of an assembly name in the GAC primitive installer's change table (`buckets` = 7 for up
/// to 35 names): the NGen queue lists the assemblies bucket by bucket.
pub fn ngen_bucket(name: &str, buckets: u64) -> u64 {
    rtl_hash_encoded_lblob(name) % buckets
}

#[cfg(test)]
mod ngen_order_tests {
    use super::*;

    /// DISM's queue order for KB5132057 visits the buckets 0,0,0,0,0,1,1,1,1,1,2,2,4,4,5,5,5,5,5,5,6,6.
    #[test]
    fn buckets_of_the_reference_queue_are_monotone() {
        let names = [
            "Microsoft.Management.Infrastructure.Native", "Microsoft.PowerShell.Commands.Diagnostics", "Microsoft.ConfigCI.Commands",
            "Microsoft.PowerShell.ConsoleHost", "Microsoft.SecureBoot.Commands", "Microsoft.PowerShell.Commands.Management",
            "Microsoft.KeyDistributionService.Cmdlets", "Microsoft.PowerShell.Cmdletization.OData", "MiguiControls",
            "Microsoft.PowerShell.Workflow.ServiceCore", "Microsoft.GroupPolicy.Reporting", "System.Management.Automation",
            "Microsoft.WindowsAuthenticationProtocols.Commands", "Microsoft.PowerShell.Commands.Utility", "Microsoft.GroupPolicy.AdmTmplEditor",
            "Microsoft.CertificateServices.PKIClient.Cmdlets", "napcrypt", "Microsoft.Windows.DSC.CoreConfProviders", "Microsoft.Ink",
            "Microsoft.PowerShell.GPowerShell", "Microsoft.GroupPolicy.Interop", "Microsoft.WSMan.Management",
        ];
        assert_eq!(rtl_hash_encoded_lblob("napcrypt"), 0xc441_0836_e19e_75c5);
        let b: Vec<u64> = names.iter().map(|n| ngen_bucket(n, 7)).collect();
        assert_eq!(b, [0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 2, 2, 4, 4, 5, 5, 5, 5, 5, 5, 6, 6]);
    }
}
