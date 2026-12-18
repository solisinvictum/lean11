//! Additional software: programs from `data/software.toml` added to the image and installed silently at
//! the end of setup.
//!
//! At build time every selected program is resolved in the winget catalog (latest version, the vendor's
//! download URL, SHA-256, silent switches; see `lean11_msdl::winget`), downloaded and verified, then placed
//! in `Windows\Setup\Files\Software` with a list (`software.json`). `SetupComplete.cmd` runs the install
//! script as SYSTEM: each installer is checked against its SHA-256 again, run with a time limit, logged to
//! `C:\Windows\Logs\lean11-software.log` and deleted. Scoop is per user: a Run entry sets it up at each
//! account's sign-in until it succeeded (it needs internet).
//!
//! Installers the user adds (`--installer`) take the same way. Their bytes are checked at build time
//! (EXE or MSI by content, size, sha256, Authenticode of EXEs) and staged under a neutral name
//! (`installer-N.exe|msi`), so nothing the user's file is called reaches a script. Arguments go to
//! `Start-Process` / `msiexec` as one command line (CreateProcess, no shell); control characters are
//! rejected. The install script limits the folder to SYSTEM and Administrators before anything runs.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

const DATA: &str = include_str!("../data/software.toml");
/// Scoop's official installer script.
pub const SCOOP_INSTALLER_URL: &str = "https://raw.githubusercontent.com/ScoopInstaller/Install/master/install.ps1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProgramKind {
    #[default]
    Winget,
    Scoop,
    /// An installer from the latest stable GitHub release of `github` (owner/name), the file matching `asset`.
    Github,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub id: String,
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub kind: ProgramKind,
    #[serde(default)]
    pub winget: Vec<String>,
    #[serde(default)]
    pub extra_args: String,
    /// kind = "github": repository (owner/name), release file pattern (one `*`) and silent install arguments
    #[serde(default)]
    pub github: String,
    #[serde(default)]
    pub asset: String,
    #[serde(default)]
    pub args: String,
    pub description: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    program: Vec<Program>,
}

pub fn catalog() -> &'static [Program] {
    static C: OnceLock<Vec<Program>> = OnceLock::new();
    C.get_or_init(|| parse(DATA).expect("data/software.toml is invalid"))
}

fn parse(text: &str) -> Result<Vec<Program>> {
    let f: File = toml::from_str(text).context("software catalog")?;
    for p in &f.program {
        if p.kind == ProgramKind::Winget && p.winget.is_empty() {
            bail!("software {}: no winget id", p.id);
        }
        let repo_ok = p.github.split_once('/').is_some_and(|(o, n)| !o.is_empty() && !n.is_empty() && !n.contains('/'));
        if p.kind == ProgramKind::Github && (!repo_ok || p.asset.is_empty() || p.args.is_empty()) {
            bail!("software {}: kind github needs github = \"owner/name\", asset and args", p.id);
        }
    }
    Ok(f.program)
}

pub fn program(id: &str) -> Option<&'static Program> {
    catalog().iter().find(|p| p.id == id)
}

/// Checks a selection: known ids, no duplicates.
pub fn validate(ids: &[String]) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for id in ids {
        if program(id).is_none() {
            bail!("unknown software {id:?}; see `lean11 software list`");
        }
        if !seen.insert(id) {
            bail!("software {id:?} is selected twice");
        }
    }
    Ok(())
}

/// One staged installer as recorded in `software.json` and the build report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Staged {
    pub id: String,
    pub name: String,
    pub version: String,
    pub winget_id: String,
    pub url: String,
    pub sha256: String,
    /// msi, nullsoft, inno, burn, exe or scoop.
    pub kind: String,
    pub args: String,
    pub file: String,
}

/// An installer the user adds to the image (`--installer FILE [--installer-args ARGS]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallerSpec {
    pub path: PathBuf,
    /// Command line for the installer (None: the vendor table, `/qn /norestart` for MSI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<String>,
    /// Binds the file (hex sha256); a different file stops the build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Signature state of a user installer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum InstallerSignature {
    /// Valid Authenticode signature; `anchor` names where the chain ends: "microsoft" (embedded
    /// Microsoft roots), "public" (embedded public code-signing roots: Sectigo, USERTrust,
    /// DigiCert) or "none" (self-signed or unknown root: anyone can make such a signature).
    Signed { signer: String, organization: Option<String>, anchor: String },
    Unsigned,
    /// MSI signatures are not checked.
    NotChecked,
}

impl InstallerSignature {
    /// A signature whose chain ends at an embedded root (the signer's name is vouched for).
    pub fn anchored(&self) -> bool {
        matches!(self, InstallerSignature::Signed { anchor, .. } if anchor == "microsoft" || anchor == "public")
    }

    pub fn label(&self) -> String {
        match self {
            InstallerSignature::Signed { signer, anchor, .. } if anchor == "microsoft" => format!("signed by {signer} (Microsoft chain)"),
            InstallerSignature::Signed { signer, anchor, .. } if anchor == "public" => format!("signed by {signer} (public code-signing CA)"),
            InstallerSignature::Signed { signer, .. } => format!("signed by {signer}, but the chain ends at an unknown root (anyone can make such a signature)"),
            InstallerSignature::Unsigned => "unsigned".into(),
            InstallerSignature::NotChecked => "signature not checked (MSI)".into(),
        }
    }
}

/// A checked user installer, ready to be staged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreparedInstaller {
    pub staged: Staged,
    pub path: PathBuf,
    pub signature: InstallerSignature,
    /// Where the arguments came from: "user", the vendor's name or "msi default".
    pub args_from: String,
}

/// Largest installer taken (GPU packages are about 1 GB).
const MAX_INSTALLER: u64 = 4 << 30;
/// Longest installer command line taken.
const MAX_ARGS: usize = 4096;

/// Installer arguments end up on one command line: no control characters (a line break would
/// start a second log line or confuse parsers), bounded length.
pub fn check_args(a: &str) -> Result<()> {
    if a.len() > MAX_ARGS {
        bail!("installer arguments longer than {MAX_ARGS} characters");
    }
    if let Some(c) = a.chars().find(|c| c.is_control()) {
        bail!("installer arguments contain the control character U+{:04X}", c as u32);
    }
    Ok(())
}

/// Silent switches of known vendors' driver installers: (vendor, signer organization or CN
/// fragment, file name fragments (any, lowercase), arguments). A match needs a signature anchored
/// at an embedded root (a self-signed "NVIDIA Corporation" gets nothing), the vendor as the
/// certificate's organization or CN and the download's file name.
///
/// Sources (12/2026): NVIDIA driver installation guide (`-s` silent, `-n` no reboot; documented for
/// the package's setup.exe, which its self-extractor starts with the arguments), Intel
/// articles 000055825 (Wi-Fi driver EXE `-q`) and Intel graphics installer (`-s`), AMD chipset
/// software (`/S`). Left out on purpose: AMD Adrenalin (switches only for the unpacked
/// Setup.exe), Intel Ethernet (SetupBD/DxSetup inside the archive), Intel Bluetooth (`/quiet`
/// restarts by itself), Realtek (OEM packages differ): those need --installer-args.
const VENDOR_SWITCHES: &[(&str, &str, &[&str], &str)] = &[
    ("NVIDIA graphics driver", "NVIDIA Corporation", &["-desktop-win", "-notebook-win"], "-s -n"),
    ("Intel graphics driver", "Intel Corporation", &["gfx_win_"], "-s"),
    ("Intel Wi-Fi driver", "Intel Corporation", &["-driver64-win10-win11"], "-q"),
    ("AMD chipset software", "Advanced Micro Devices", &["amd_chipset_software"], "/S"),
    // (an AMD certificate names "Advanced Micro Devices, Inc.", matched with the ", Inc" suffix)
];

fn vendor_args(sig: &InstallerSignature, file_name: &str) -> Option<(&'static str, &'static str)> {
    if !sig.anchored() {
        return None;
    }
    let InstallerSignature::Signed { signer, organization, .. } = sig else { return None };
    let name = file_name.to_ascii_lowercase();
    // the organization (or CN) must be the vendor's, not merely contain it
    let is = |v: &str, want: &str| {
        let v = v.trim().trim_end_matches('.').to_ascii_lowercase();
        let want = want.to_ascii_lowercase();
        v == want || v == format!("{want}, inc") || v == format!("{want} inc")
    };
    VENDOR_SWITCHES
        .iter()
        .find(|(_, org, names, _)| (is(signer, org) || organization.as_deref().is_some_and(|o| is(o, org))) && names.iter().any(|n| name.contains(n)))
        .map(|(v, _, _, a)| (*v, *a))
}

/// Checks a user installer (`n` numbers it from 1) and picks its arguments.
pub fn prepare_installer(n: usize, spec: &InstallerSpec) -> Result<PreparedInstaller> {
    let shown = spec.path.display().to_string();
    let md = fs::symlink_metadata(&spec.path).with_context(|| format!("installer {shown}"))?;
    if !md.is_file() {
        bail!("installer {shown} is not a regular file");
    }
    // one handle, read with a cap (the file may change after the metadata check)
    let mut bytes = Vec::new();
    {
        use std::io::Read;
        let f = fs::File::open(&spec.path).with_context(|| format!("reading installer {shown}"))?;
        if !f.metadata()?.is_file() {
            bail!("installer {shown} is not a regular file");
        }
        f.take(MAX_INSTALLER + 1).read_to_end(&mut bytes).with_context(|| format!("reading installer {shown}"))?;
    }
    if bytes.len() as u64 > MAX_INSTALLER {
        bail!("installer {shown} is larger than 4 GiB");
    }
    let kind = if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        "msi"
    } else if lean11_sign::authenticode::is_pe(&bytes) {
        "exe"
    } else {
        bail!("installer {shown} is neither a Windows executable nor an MSI package");
    };
    let sha = lean11_msdl::winget::sha256_hex(&bytes);
    if let Some(want) = &spec.sha256
        && !want.eq_ignore_ascii_case(&sha)
    {
        bail!("installer {shown}: sha256 {sha} does not match the expected {want}");
    }
    let signature = if kind == "msi" {
        InstallerSignature::NotChecked
    } else {
        let check = |store: &lean11_sign::TrustStore| -> Result<Option<lean11_sign::Signature>> {
            let sigs = lean11_sign::authenticode::verify_pe(&bytes, store, lean11_sign::unix_now(), &[lean11_sign::x509::EKU_CODE_SIGNING])
                .map_err(|e| anyhow!("installer {shown}: unreadable signature: {e}"))?;
            match sigs.into_iter().next() {
                None => Ok(None),
                // a signature that does not verify means a modified or broken file: never staged
                Some(Err(e)) => bail!("installer {shown}: invalid signature: {e}"),
                Some(Ok(s)) => Ok(Some(s)),
            }
        };
        match check(&lean11_sign::TrustStore::microsoft())? {
            None => InstallerSignature::Unsigned,
            Some(s) if s.chain.trust == lean11_sign::Trust::Microsoft => InstallerSignature::Signed { signer: s.signer, organization: s.signer_org, anchor: "microsoft".into() },
            Some(s) => {
                let public = check(&lean11_sign::TrustStore::public_code_signing())?.is_some_and(|p| p.chain.trust == lean11_sign::Trust::Microsoft);
                InstallerSignature::Signed { signer: s.signer, organization: s.signer_org, anchor: if public { "public" } else { "none" }.into() }
            }
        }
    };
    let original = spec.path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
    let (args, args_from) = match (&spec.args, vendor_args(&signature, &original)) {
        (Some(a), _) => (a.trim().to_string(), "user".to_string()),
        (None, Some((vendor, a))) => (a.to_string(), vendor.to_string()),
        (None, None) if kind == "msi" => ("/qn /norestart".to_string(), "msi default".to_string()),
        (None, None) => bail!(
            "installer {shown}: no silent switches known for this program; give them with --installer-args (an installer without them would wait for input and block the end of setup). Known: signed NVIDIA, Intel graphics and Wi-Fi drivers, AMD chipset software; AMD Adrenalin, Intel Ethernet and Realtek packages need their switches given"
        ),
    };
    check_args(&args).with_context(|| format!("installer {shown}"))?;
    let file = format!("installer-{n}.{kind}");
    Ok(PreparedInstaller {
        staged: Staged {
            id: format!("installer-{n}"),
            name: crate::drivers::printable(&original),
            version: String::new(),
            winget_id: String::new(),
            url: String::new(),
            sha256: sha,
            kind: kind.into(),
            args,
            file,
        },
        path: spec.path.clone(),
        signature,
        args_from,
    })
}

/// FirstLogonCommands fallback: installs at the first sign-in when SetupComplete.cmd did not run (Windows skips
/// it when setup uses an OEM product key), in a visible window with a progress bar; the script does nothing when
/// SetupComplete already ran it.
pub const FIRST_LOGON_COMMAND: &str =
    r#"powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SystemRoot%\Setup\Files\Software\lean11-software.ps1" -Visible"#;

/// `SetupComplete.cmd` line for the install script.
pub const SETUPCOMPLETE_LINE: &str = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%SystemRoot%\\Setup\\Files\\Software\\lean11-software.ps1\" >\"%SystemRoot%\\Temp\\lean11-software.out\" 2>&1\r\n";

/// Resolves, downloads and stages the selection into the image's `Windows\Setup\Files\Software`
/// (`files`), writes the list and the scripts. Returns what was staged.
/// `local` are installers already on disk (virtio guest programs), checked against their sha256
/// and installed first.
pub fn stage(ids: &[String], local: &[(Staged, PathBuf)], arch: &str, lang: &str, files: &Path, log: &mut dyn FnMut(&str)) -> Result<Vec<Staged>> {
    validate(ids)?;
    fs::create_dir_all(files)?;
    let mut staged = Vec::new();
    for (st, path) in local {
        crate::drivers::check_component(&st.file)?;
        let to = lean11_wim::resolve_or_new(files, &st.file)?;
        fs::copy(path, &to).with_context(|| format!("cannot stage {}", st.file))?;
        let sha = lean11_msdl::sha256_file(&to, &mut |_, _| {})?;
        if !sha.eq_ignore_ascii_case(&st.sha256) {
            bail!("{}: sha256 changed since it was collected", st.file);
        }
        log(&format!("{} {} ({})", st.name, st.version, st.file));
        staged.push(st.clone());
    }
    let needs_index = ids.iter().any(|id| program(id).is_some_and(|p| p.kind == ProgramKind::Winget));
    let index = if needs_index { Some(lean11_msdl::winget::Index::load(log)?) } else { None };
    for id in ids {
        let p = program(id).ok_or_else(|| anyhow!("unknown software {id}"))?;
        match p.kind {
            ProgramKind::Winget => {
                let ids: Vec<&str> = p.winget.iter().map(String::as_str).collect();
                let ins = lean11_msdl::winget::resolve(index.as_ref().unwrap(), &ids, arch, lang)
                    .with_context(|| format!("cannot resolve {}", p.name))?;
                let path = lean11_msdl::winget::download(&ins, log)?;
                fs::copy(&path, lean11_wim::resolve_or_new(files, &ins.file_name)?).with_context(|| format!("cannot stage {}", ins.file_name))?;
                let args = if p.extra_args.is_empty() { ins.args.clone() } else { format!("{} {}", ins.args, p.extra_args) };
                log(&format!("{} {} ({}, {} installer, {})", p.name, ins.version, ins.id, ins.kind, ins.architecture));
                staged.push(Staged {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    version: ins.version,
                    winget_id: ins.id,
                    url: ins.url,
                    sha256: ins.sha256,
                    kind: ins.kind,
                    args,
                    file: ins.file_name,
                });
            }
            ProgramKind::Github => {
                let ins = lean11_msdl::github::resolve(&p.github, &p.asset, &p.name, &p.args)
                    .with_context(|| format!("cannot resolve {}", p.name))?;
                let path = lean11_msdl::winget::download(&ins, log)?;
                fs::copy(&path, lean11_wim::resolve_or_new(files, &ins.file_name)?).with_context(|| format!("cannot stage {}", ins.file_name))?;
                log(&format!("{} {} (GitHub release of {}, {})", p.name, ins.version, p.github, ins.file_name));
                staged.push(Staged {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    version: ins.version,
                    winget_id: String::new(),
                    url: ins.url,
                    sha256: ins.sha256,
                    kind: ins.kind,
                    args: ins.args,
                    file: ins.file_name,
                });
            }
            ProgramKind::Scoop => {
                let script = lean11_msdl::winget::fetch_text(SCOOP_INSTALLER_URL).context("cannot download Scoop's installer")?;
                if !script.contains("scoop") {
                    bail!("{SCOOP_INSTALLER_URL} does not look like Scoop's installer");
                }
                fs::write(lean11_wim::resolve_or_new(files, "scoop-install.ps1")?, &script)?;
                fs::write(lean11_wim::resolve_or_new(files, "scoop-user.ps1")?, SCOOP_USER_SCRIPT)?;
                let sha = lean11_msdl::winget::sha256_hex(script.as_bytes());
                log(&format!("{}: installer script {} (set up at sign-in)", p.name, &sha[..12]));
                staged.push(Staged {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    version: "latest at sign-in".into(),
                    winget_id: String::new(),
                    url: SCOOP_INSTALLER_URL.into(),
                    sha256: sha,
                    kind: "scoop".into(),
                    args: String::new(),
                    file: "scoop-install.ps1".into(),
                });
            }
        }
    }
    for st in &staged {
        check_args(&st.args).with_context(|| st.name.clone())?;
    }
    fs::write(lean11_wim::resolve_or_new(files, "software.json")?, serde_json::to_string_pretty(&staged)?)?;
    fs::write(lean11_wim::resolve_or_new(files, "lean11-software.ps1")?, INSTALL_SCRIPT)?;
    Ok(staged)
}

/// Run as SYSTEM from SetupComplete.cmd: installs every staged program.
pub const INSTALL_SCRIPT: &str = r#"param([switch]$Visible)
$ErrorActionPreference = 'Continue'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = "$env:SystemRoot\Logs\lean11-software.log"
function Log($m) {
    "$(Get-Date -Format s) $m" | Out-File $log -Append -Encoding utf8
    if ($Visible) { Write-Host $m }
}
# Descendants of a process (bootstrappers start the real installer and may exit first). Windows keeps the
# parent id of orphans, so the tree is found from the first pid even after it exited.
function Get-Tree([int]$root) {
    $all = @(Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId)
    $ids = @($root); $found = @()
    while ($ids.Count -gt 0) {
        $kids = @($all | Where-Object { $ids -contains $_.ParentProcessId -and $found -notcontains $_.ProcessId } | ForEach-Object { $_.ProcessId })
        $found += $kids; $ids = $kids
    }
    $found
}
# Waits for the installer (stopping its whole tree after $seconds), then up to $grace seconds for the processes
# it started (bootstrappers hand over to the real installer); helpers that keep running (Firefox leaves one
# behind) are left alone after that.
# Returns 'done', 'timeout' or the names of the processes still running.
function Wait-Tree($p, [int]$seconds, [int]$grace) {
    $deadline = (Get-Date).AddSeconds($seconds)
    $known = @()
    while (-not $p.HasExited) {
        $known = @(@($known) + @(Get-Tree $p.Id) | Select-Object -Unique)
        if ((Get-Date) -gt $deadline) {
            foreach ($id in @($p.Id) + $known) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
            return 'timeout'
        }
        Start-Sleep -Seconds 2
    }
    $until = (Get-Date).AddSeconds($grace)
    while ((Get-Date) -lt $until) {
        $known = @(@($known) + @(Get-Tree $p.Id) | Select-Object -Unique)
        if (@($known | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue }).Count -eq 0) { return 'done' }
        Start-Sleep -Seconds 2
    }
    return (@($known | ForEach-Object { (Get-Process -Id $_ -ErrorAction SilentlyContinue).ProcessName } | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
}
$done = Join-Path $dir 'software.done'
if (Test-Path $done) { exit 0 }
# only SYSTEM and Administrators may read the installers and their command lines (SIDs: group
# names are localized); before the first sign-in nobody else is there yet
# (SetupComplete ran it already, this is the first sign-in's fallback call). The folder gets the two entries,
# its files inherit them: icacls /T with (OI)(CI) leaves files with an empty DACL nobody can read.
& icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /C /Q 2>&1 | Out-Null
$rc = $LASTEXITCODE
if ($rc -eq 0) { & icacls.exe (Join-Path $dir '*') /reset /T /C /Q 2>&1 | Out-Null; $rc = $LASTEXITCODE }
# fail closed: without the lock-down nothing runs as SYSTEM from this folder
if ($rc -ne 0) { Log "icacls failed (exit $rc): nothing installed"; exit 1 }
if ($Visible) {
    $Host.UI.RawUI.WindowTitle = 'lean11: installing additional software'
    Write-Host 'lean11 is installing the additional software chosen for this image.'
    Write-Host 'Please leave this window open; it closes by itself when everything is installed.'
    Write-Host ''
}
Log "lean11 software installation ($env:USERNAME)"
# PowerShell 5.1 passes a JSON array on as one object: enumerate it explicitly
try {
    $list = @((Get-Content (Join-Path $dir 'software.json') -Raw -ErrorAction Stop | ConvertFrom-Json) | ForEach-Object { $_ })
} catch {
    # unreadable list: leave everything in place for the next attempt instead of marking it done
    Log "cannot read software.json: $_"; exit 1
}
$i = 0
foreach ($s in $list) {
    $i++
    if ($Visible) {
        Write-Progress -Activity 'lean11: installing additional software' -Status "$i of $($list.Count): $($s.name)" -PercentComplete ([int](100 * ($i - 1) / $list.Count))
    }
    $f = $null
    try {
        if ($s.kind -eq 'scoop') {
            $cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + (Join-Path $dir 'scoop-user.ps1') + '"'
            New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'lean11-scoop' -Value $cmd -PropertyType String -Force | Out-Null
            Log "$($s.name): set up at each account's sign-in"
            continue
        }
        # payloads lie directly in this folder: a name with a path in it is not one of them
        if ([string]::IsNullOrEmpty($s.file) -or $s.file -match '[\\/:]' -or $s.file.StartsWith('.')) { Log "$($s.name): invalid file name, not installed"; continue }
        $f = Join-Path $dir $s.file
        # an earlier, interrupted run handled it (installers are deleted after their run)
        if (-not (Test-Path $f)) { Log "$($s.name): handled by an earlier run"; continue }
        $h = (Get-FileHash $f -Algorithm SHA256).Hash
        if ($h -ne $s.sha256) { Log "$($s.name): SHA-256 $h does not match $($s.sha256), not installed"; continue }
        Log "$($s.name) $($s.version): installing ($($s.kind))"
        if ($s.kind -eq 'msi') {
            $p = Start-Process msiexec.exe -PassThru -ArgumentList ('/i "' + $f + '" ' + $s.args + ' /l*v "' + "$env:SystemRoot\Logs\lean11-$($s.id)-msi.log" + '"')
        } else {
            # Start-Process refuses an empty argument list
            if ([string]::IsNullOrWhiteSpace($s.args)) { $p = Start-Process $f -PassThru }
            else { $p = Start-Process $f -PassThru -ArgumentList $s.args }
        }
        $null = $p.Handle  # keeps the handle, so ExitCode is available after the exit
        $w = Wait-Tree $p 1800 120
        if ($w -eq 'timeout') { Log "$($s.name): timed out after 30 min, its processes were stopped"; continue }
        $p.WaitForExit()
        $note = if ($w -and $w -ne 'done') { ", still running: $w" } else { '' }
        if ($p.ExitCode -in 0, 1641, 3010) { Log "$($s.name): done (exit $($p.ExitCode)$note)" }
        else { Log "$($s.name): failed with exit code $($p.ExitCode)$note" }
    } catch {
        Log "$($s.name): $_"
    } finally {
        # only a payload that passed the name check: never a path the list points at
        if ($f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
}
New-Item -ItemType File -Force $done | Out-Null
# the list holds the installers' command lines (they may carry keys): gone once all ran
Remove-Item (Join-Path $dir 'software.json') -Force -ErrorAction SilentlyContinue
Log "finished"
if ($Visible) {
    Write-Progress -Activity 'lean11: installing additional software' -Completed
    Write-Host ''
    Write-Host "Done. Log: $log. This window closes in 15 seconds."
    Start-Sleep -Seconds 15
}
"#;

/// Run at each sign-in (HKLM Run, the user's own non-elevated session) until Scoop is set up.
pub const SCOOP_USER_SCRIPT: &str = r#"$state = Join-Path $env:LOCALAPPDATA 'lean11'
$marker = Join-Path $state 'scoop.done'
if (Test-Path $marker) { exit 0 }
New-Item -ItemType Directory -Force $state | Out-Null
$log = Join-Path $state 'scoop-install.log'
if (Test-Path (Join-Path $env:USERPROFILE 'scoop\shims\scoop.ps1')) { New-Item -ItemType File -Force $marker | Out-Null; exit 0 }
try {
    "$(Get-Date -Format s) installing Scoop" | Out-File $log -Append -Encoding utf8
    & (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'scoop-install.ps1') *>&1 | Out-File $log -Append -Encoding utf8
    if (Test-Path (Join-Path $env:USERPROFILE 'scoop\shims\scoop.ps1')) { New-Item -ItemType File -Force $marker | Out-Null }
} catch {
    "$(Get-Date -Format s) $_" | Out-File $log -Append -Encoding utf8
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_catalog_parses() {
        let c = catalog();
        assert!(c.len() >= 14);
        let mut ids: Vec<&str> = c.iter().map(|p| p.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), c.len(), "duplicate software ids");
    }

    #[test]
    fn vendor_table_needs_signer_and_name() {
        let nv = InstallerSignature::Signed { signer: "NVIDIA Corporation".into(), organization: Some("NVIDIA Corporation".into()), anchor: "public".into() };
        assert_eq!(vendor_args(&nv, "581.57-desktop-win10-win11-64bit-international-dch-whql.exe"), Some(("NVIDIA graphics driver", "-s -n")));
        assert_eq!(vendor_args(&nv, "setup.exe"), None);
        assert_eq!(vendor_args(&InstallerSignature::Unsigned, "581.57-desktop-win10-win11-64bit-international-dch-whql.exe"), None);
        let other = InstallerSignature::Signed { signer: "Evil Ltd".into(), organization: None, anchor: "public".into() };
        assert_eq!(vendor_args(&other, "gfx_win_101.6979.exe"), None);
        // a self-signed certificate with the vendor's name gets nothing
        let fake = InstallerSignature::Signed { signer: "NVIDIA Corporation".into(), organization: Some("NVIDIA Corporation".into()), anchor: "none".into() };
        assert_eq!(vendor_args(&fake, "581.57-desktop-win10-win11-64bit-international-dch-whql.exe"), None);
        let lookalike = InstallerSignature::Signed { signer: "Not NVIDIA Corporation Ltd".into(), organization: None, anchor: "public".into() };
        assert_eq!(vendor_args(&lookalike, "581.57-desktop-win10-win11-64bit-international-dch-whql.exe"), None);
        let amd = InstallerSignature::Signed { signer: "Advanced Micro Devices, Inc.".into(), organization: None, anchor: "public".into() };
        assert_eq!(vendor_args(&amd, "AMD_Chipset_Software.exe").map(|v| v.1), Some("/S"));
        let intel = InstallerSignature::Signed { signer: "Intel Corporation".into(), organization: None, anchor: "public".into() };
        assert_eq!(vendor_args(&intel, "WiFi-24.10.0-Driver64-Win10-Win11.exe").map(|v| v.1), Some("-q"));
    }

    #[test]
    fn installer_args_checked() {
        assert!(check_args("/S /D=C:\\Program Files\\X").is_ok());
        assert!(check_args("-s -noreboot \"INSTALLDIR=C:\\a b\"").is_ok());
        assert!(check_args("/quiet\r\nexit").is_err());
        assert!(check_args("a\0b").is_err());
        assert!(check_args(&"x".repeat(5000)).is_err());
    }

    #[test]
    fn user_installers() {
        let d = std::env::temp_dir().join(format!("lean11-inst-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        let spec = |p: &Path, a: Option<&str>| InstallerSpec { path: p.to_path_buf(), args: a.map(str::to_string), sha256: None };
        // MSI by content: default switches, named neutrally
        let msi = d.join("Vendor & Setup '1'.msi"); // '"' is not allowed in Windows names
        let mut b = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        b.extend_from_slice(&[0; 600]);
        fs::write(&msi, &b).unwrap();
        let p = prepare_installer(1, &spec(&msi, None)).unwrap();
        assert_eq!((p.staged.file.as_str(), p.staged.kind.as_str(), p.staged.args.as_str()), ("installer-1.msi", "msi", "/qn /norestart"));
        assert_eq!(p.signature, InstallerSignature::NotChecked);
        // sha256 binding
        let mut wrong = spec(&msi, None);
        wrong.sha256 = Some("00".repeat(32));
        assert!(prepare_installer(1, &wrong).is_err());
        // neither PE nor MSI
        let txt = d.join("setup.exe");
        fs::write(&txt, b"@echo off").unwrap();
        assert!(prepare_installer(2, &spec(&txt, Some("/S"))).is_err());
        // a PE: unknown program needs arguments; a broken signature is never staged
        let sys = fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../lean11-sign/tests/data/pvpanic/pvpanic.sys")).unwrap();
        let exe = d.join("tool.exe");
        fs::write(&exe, &sys).unwrap();
        assert!(prepare_installer(3, &spec(&exe, None)).unwrap_err().to_string().contains("--installer-args"));
        let p = prepare_installer(3, &spec(&exe, Some("/S"))).unwrap();
        assert_eq!((p.staged.file.as_str(), p.args_from.as_str()), ("installer-3.exe", "user"));
        if matches!(p.signature, InstallerSignature::Signed { .. }) {
            let mut t = sys.clone();
            t[0x400] ^= 0xff;
            fs::write(&exe, &t).unwrap();
            assert!(prepare_installer(3, &spec(&exe, Some("/S"))).unwrap_err().to_string().contains("invalid signature"));
        }
        fs::remove_dir_all(&d).ok();
    }

    /// LEAN11_VENDOR_EXE=<signed vendor installer> cargo test -- --ignored vendor_exe
    #[test]
    #[ignore]
    fn vendor_exe() {
        let p = PathBuf::from(std::env::var("LEAN11_VENDOR_EXE").unwrap());
        let r = prepare_installer(1, &InstallerSpec { path: p, args: None, sha256: None });
        println!("{r:?}");
        let r = r.unwrap();
        assert!(r.signature.anchored(), "{:?}", r.signature);
    }

    #[test]
    fn validation() {
        assert!(validate(&["vlc".into(), "scoop".into()]).is_ok());
        assert!(validate(&["nope".into()]).is_err());
        let v = program("vibepollo").unwrap();
        assert_eq!((v.kind, v.github.as_str(), v.args.as_str()), (ProgramKind::Github, "Nonary/Vibepollo", "/qn /norestart"));
        assert!(validate(&["vlc".into(), "vlc".into()]).is_err());
    }
}
