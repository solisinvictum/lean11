use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use lean11_core::catalog::{self, Mode};
use lean11_core::update_apply::*;
use lean11_msdl::{Arch, Catalog};

mod picker;
mod term;
mod tui;
mod usb;
use usb::UsbArgs;

#[derive(Parser)]
#[command(name = "lean11", version, about = "Build trimmed, private Windows 11 ISOs")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once from the command line
enum Cmd {
    /// Download the latest Windows 11 ISO from Microsoft
    Download {
        /// Language name ("German") or locale ("de-DE"); default: $LANG
        #[arg(long)]
        lang: Option<String>,
        /// x64 (Intel/AMD PCs) or arm64 (ARM PCs); default x64, whatever machine lean11 runs on
        #[arg(long)]
        arch: Option<String>,
        /// Target directory
        #[arg(long, short, default_value = ".")]
        out: PathBuf,
        /// Only list the available languages
        #[arg(long)]
        list_languages: bool,
        /// Only print the resolved link as JSON, do not download
        #[arg(long)]
        resolve_only: bool,
        /// Manual official link (other languages, Insider media); only Microsoft hosts are accepted
        #[arg(long, conflicts_with = "list_languages")]
        url: Option<String>,
        /// Published SHA-256 to verify a manual link against
        #[arg(long, requires = "url")]
        sha256: Option<String>,
    },
    /// Interactive wizard in the terminal
    Tui {
        /// Preselected ISO or media directory
        source: Option<PathBuf>,
    },
    /// Build a trimmed ISO
    Build(BuildArgs),
    /// List provisioned apps of a mounted image directory or an offline SOFTWARE hive
    Apps {
        path: PathBuf,
        /// Remove the apps of these catalog options (mounted image directory only)
        #[arg(long, value_delimiter = ',')]
        remove: Vec<String>,
    },
    /// Show the editions of an ISO, media directory or WIM
    Info { source: PathBuf },
    /// Developer tool: extract one WIM image into a directory with the native WIM code
    #[command(hide = true)]
    WimExtract { wim: PathBuf, index: u32, dir: PathBuf },
    /// Developer tool: export one WIM image with the native writer (fast, lzx, maximum, recovery)
    #[command(hide = true)]
    WimExport { src: PathBuf, index: u32, dest: PathBuf, compression: String },
    /// Developer tool: split a (non-solid) WIM into SWM parts of at most <MIB> MiB
    #[command(hide = true)]
    WimSplit { src: PathBuf, first: PathBuf, #[arg(default_value_t = 3800)] mib: u64 },
    /// Developer tool: list an update package (MSU/CAB) and check its PSF payload (#13)
    #[command(hide = true)]
    UpdatePkg {
        pkg: PathBuf,
        /// Unpack every PSF entry and check its hashes
        #[arg(long)]
        check_psf: bool,
        /// Write the PSF entries whose name contains this text into --out
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Developer tool: f-deltas of an update against components the image already has in that version:
    /// base = r(full), f(base) must give the full file again (#13)
    #[command(hide = true)]
    UpdateHydrateTest {
        wim: PathBuf,
        index: u32,
        pkg: PathBuf,
        #[arg(long, default_value_t = 0)]
        limit: usize,
        /// Write every failing case (full file, r and f delta) into this directory
        #[arg(long)]
        dump: Option<PathBuf>,
        /// Checkpoint cumulative update the package builds on (its f-deltas are the middle step)
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        /// Output directory of `update-plan`: phase 2 only checks the planned components
        #[arg(long)]
        plan: Option<PathBuf>,
    },
    /// Developer tool: which packages and components of an update apply to an image (#13 M3).
    /// ROOT = image directory (hives, servicing\Packages, WinSxS manifests and servicing stack),
    /// META = extracted metadata WIM of the update
    #[command(hide = true)]
    UpdatePlan {
        root: PathBuf,
        meta: PathBuf,
        /// Write packages.txt, deployments.txt, components.txt, kept.txt, skipped.txt here
        #[arg(long)]
        out: Option<PathBuf>,
        /// Only decode every component manifest of META into this directory (plain XML) and exit
        #[arg(long)]
        decode_to: Option<PathBuf>,
        /// Further session root staged after the update (package identity, its .mum in META)
        #[arg(long)]
        stage: Vec<String>,
    },
    /// Developer tool: hydrate the payload of every planned component into OUT/<component>/ (#13 M4)
    #[command(hide = true)]
    UpdatePayload {
        root: PathBuf,
        pkg: PathBuf,
        /// Output directory of `update-plan`
        plan: PathBuf,
        out: PathBuf,
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
    /// Developer tool: install a cumulative update (MSU) into an extracted image directory in place
    /// (plan, payload, merge; plans and reports stay in WORK) (#13 M6)
    #[command(hide = true)]
    UpdateInstall {
        root: PathBuf,
        pkg: PathBuf,
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        /// optional feature to turn on (DISM /Enable-Feature), repeatable
        #[arg(long)]
        enable: Vec<String>,
        #[arg(long)]
        work: PathBuf,
    },
    /// Developer tool: the update stage on a WIM image (native workspace): optional cumulative update
    /// (+ checkpoint), .NET CU and Defender kit, then commit; for security descriptor checks (#13)
    #[command(hide = true)]
    UpdateWim {
        wim: PathBuf,
        #[arg(long, default_value_t = 1)]
        index: u32,
        /// NetFx3 OnDemand CAB (sources\sxs): .NET Framework 3.5 turned on before the updates (#22)
        #[arg(long)]
        netfx3: Option<PathBuf>,
        #[arg(long)]
        lcu: Option<PathBuf>,
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        #[arg(long)]
        ndp: Option<PathBuf>,
        #[arg(long)]
        defender: Option<PathBuf>,
        #[arg(long)]
        msrt: Option<PathBuf>,
        /// SecurityHealthSetup.exe (Windows Security app update)
        #[arg(long)]
        secapp: Option<PathBuf>,
        /// Safe OS Dynamic Update CAB (for winre.wim, after --lcu)
        #[arg(long)]
        safeos: Option<PathBuf>,
        /// WinPE images: component cleanup /ResetBase (Microsoft's media procedure) at the end
        #[arg(long)]
        reset_base: bool,
        #[arg(long)]
        work: PathBuf,
    },
    /// Developer tool: copy a Setup Dynamic Update cabinet over the sources folder of extracted media
    #[command(hide = true)]
    SetupDuAdd {
        media: PathBuf,
        cab: PathBuf,
        #[arg(long)]
        work: PathBuf,
    },
    /// Developer tool: add the Malicious Software Removal Tool (KB890830 installer) to an extracted image
    #[command(hide = true)]
    MsrtAdd {
        root: PathBuf,
        exe: PathBuf,
        #[arg(long)]
        work: PathBuf,
    },
    /// Developer tool: apply the Microsoft Defender image kit (KB4568292 zip) to an extracted image
    /// directory like DefenderUpdateWinImage.ps1 -Action AddUpdate (#13 M5)
    #[command(hide = true)]
    DefenderAdd {
        root: PathBuf,
        kit: PathBuf,
        #[arg(long, default_value = "amd64")]
        arch: String,
        #[arg(long)]
        work: PathBuf,
    },
    /// Developer tool: give every key of HIVE that REFERENCE also has the reference's security
    /// descriptor (diagnosis of key security differences, #13)
    #[command(hide = true)]
    HiveCopySd { hive: PathBuf, reference: PathBuf },
    /// Developer tool: generate the DriverDatabase configurations of every package of an image
    /// from its INF and compare them with the image's SYSTEM/DRIVERS hives
    #[command(hide = true)]
    DrvdbCheck {
        root: PathBuf,
        /// only packages whose name contains this
        filter: Option<String>,
        /// examples per category
        #[arg(long, default_value_t = 3)]
        examples: usize,
    },
    /// Developer tool: compile the configuration schemas of an image's components and compare them
    /// with its SMI SCHEMA.DAT
    #[command(hide = true)]
    SmiCheck {
        root: PathBuf,
        /// only roots whose name contains this
        filter: Option<String>,
        /// examples per category
        #[arg(long, default_value_t = 2)]
        examples: usize,
    },
    /// Developer tool: parse and rebuild every FileMap (*.cdf-ms) of DIR byte for byte
    #[command(hide = true)]
    FilemapCheck { dir: PathBuf },
    /// Developer tool: TaskCache encoding of every task in the manifests of DIR (TSV on stdout)
    #[command(hide = true)]
    TaskDump { dir: PathBuf },
    /// Developer tool: extract an image, run a shell command on it ($WS = directory), commit it back
    #[command(hide = true)]
    WimEdit { wim: PathBuf, index: u32, dir: PathBuf, command: String },
    /// Inspect, extract or create installation ISOs
    Iso {
        #[command(subcommand)]
        cmd: IsoCmd,
    },
    /// Servicing store of a mounted image directory: list or remove features, capabilities, packages
    Cbs {
        path: PathBuf,
        /// What to list: features, capabilities or packages
        #[arg(long, default_value = "features")]
        list: String,
        /// Remove these optional features (Disable-Feature /Remove)
        #[arg(long, value_delimiter = ',')]
        remove_feature: Vec<String>,
        /// Disable these optional features and keep their payload (Disable-Feature)
        #[arg(long, value_delimiter = ',')]
        disable_feature: Vec<String>,
        /// Remove these capabilities (name or prefix, e.g. App.StepsRecorder)
        #[arg(long, value_delimiter = ',')]
        remove_capability: Vec<String>,
        /// Remove these packages (name or full identity)
        #[arg(long, value_delimiter = ',')]
        remove_package: Vec<String>,
        /// Only show what would be removed
        #[arg(long)]
        dry_run: bool,
        /// Print the decoded manifest of a WinSxS component (name or unique prefix)
        #[arg(long)]
        show_manifest: Option<String>,
    },
    /// Inventory of an edition (apps, features, capabilities, packages, services, system apps, WinSxS
    /// payloads) for Custom-mode expert actions; source: ISO, media directory, WIM/ESD or mounted image
    Inventory {
        source: PathBuf,
        /// Image index, name or edition id (default Professional)
        #[arg(long)]
        edition: Option<String>,
        /// Only this kind (app, system-app, feature, capability, package, service, payload)
        #[arg(long)]
        kind: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
        /// Working directory for the extracted install image (default: next to the source)
        #[arg(long)]
        work: Option<PathBuf>,
    },
    /// Write Windows installation media (a built ISO, any Windows 11 ISO or a media folder) to a bootable
    /// USB stick (UEFI with Secure Boot and BIOS) or a disk image; copies the ISO onto a Ventoy stick instead
    Usb(UsbArgs),
    /// Helper for `usb` with administrator rights (internal)
    #[command(hide = true)]
    UsbWrite {
        plan: PathBuf,
        /// SHA-256 of the plan file (set by lean11 when it starts the helper)
        #[arg(long)]
        sha256: String,
        #[arg(long)]
        log: Option<PathBuf>,
    },
    /// List unfinished jobs (a working directory or one job folder) and release their leftover mounts;
    /// --discard removes their working copies (logs, recipe and reports stay)
    Recover {
        work: PathBuf,
        #[arg(long)]
        discard: bool,
    },
    /// Privacy settings catalog: list, verify against an image, VM check script
    Privacy {
        #[command(subcommand)]
        cmd: PrivacyCmd,
    },
    /// Dry run for driver packages: collect folders/archives, show which INFs would be integrated
    Drivers {
        /// Folders, INF files or archives (ZIP, CAB, 7z, 7z self-extractor)
        #[arg(required_unless_present = "virtio")]
        paths: Vec<PathBuf>,
        /// Image architecture (amd64 or arm64)
        #[arg(long, default_value = "amd64")]
        arch: String,
        /// Also the virtio-win drivers: stable (default), latest or a virtio-win ISO
        #[arg(long, num_args = 0..=1, default_missing_value = "stable", value_name = "stable|latest|ISO")]
        virtio: Option<String>,
        /// Job folder for the collected files (default: a temporary folder, removed afterwards)
        #[arg(long)]
        work: Option<PathBuf>,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
        /// Fail when a package is unsigned or its signature is invalid
        #[arg(long)]
        strict_signatures: bool,
    },
    /// Developer tool: import driver packages into an extracted image (native DISM /Add-Driver)
    #[command(hide = true)]
    DriversImport {
        /// Extracted image root
        root: PathBuf,
        /// Folders, INF files or archives
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long, default_value = "amd64")]
        arch: String,
        /// Job folder for the collected files (must not exist)
        #[arg(long)]
        work: PathBuf,
        /// Import time as Unix milliseconds (default: now)
        #[arg(long)]
        now_ms: Option<u64>,
    },
    /// Additional software: list the catalog, resolve the current versions in the winget catalog
    Software {
        #[command(subcommand)]
        cmd: SoftwareCmd,
    },
    /// The current Windows updates of a build line from Microsoft (Update Catalog), e.g. 26300 or 10.0.26300.9457
    Updates {
        #[command(subcommand)]
        cmd: UpdatesCmd,
    },
    /// List the removal and settings catalog
    Catalog {
        /// Show which options a mode selects
        #[arg(long, value_enum)]
        mode: Option<ModeArg>,
    },
}

#[derive(Subcommand)]
enum UpdatesCmd {
    /// Show the newest updates (cumulative incl. checkpoints and previews, .NET, Setup and Safe OS dynamic updates)
    List {
        build: String,
        /// x64 or arm64 (default x64)
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Download them into the lean11 cache (hash checked, reused, older ones removed)
    Download {
        build: String,
        #[arg(long)]
        arch: Option<String>,
    },
}

#[derive(Subcommand)]
enum SoftwareCmd {
    /// List the programs that can be added (id, category, name)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Resolve programs in the winget catalog: version, installer, URL, SHA-256 and dependencies (no download)
    Resolve {
        /// Comma separated ids (default: all, or none when --winget is given)
        ids: Option<String>,
        /// Also resolve winget packages by their id, e.g. 7zip.7zip (repeatable or comma separated)
        #[arg(long, value_delimiter = ',', value_name = "ID")]
        winget: Vec<String>,
        #[arg(long, default_value = "x64")]
        arch: String,
        #[arg(long, default_value = "en-US")]
        lang: String,
    },
}

#[derive(Subcommand)]
enum PrivacyCmd {
    /// List the settings (category, level, id, title)
    List {
        /// Only settings of this preset (recommended, strict)
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Developer tool: check every setting against an extracted image (ADMX policies, hives, services, tasks)
    Verify {
        /// Extracted install image (e.g. from `lean11 wim-extract`)
        image: PathBuf,
        /// Show all findings, not only problems
        #[arg(long)]
        all: bool,
        /// Check this catalog file instead of the built-in one (curation drafts)
        #[arg(long)]
        catalog: Option<PathBuf>,
        /// Additional ADMX folders (Edge, Chrome, Firefox templates), repeatable
        #[arg(long = "admx-dir")]
        admx_dirs: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Developer tool: search the image's ADMX policies (key, value name, policy or display name)
    Admx {
        image: PathBuf,
        /// Case-insensitive substring
        pattern: String,
        /// Additional ADMX folders, repeatable
        #[arg(long = "admx-dir")]
        admx_dirs: Vec<PathBuf>,
    },
    /// Developer tool: PowerShell that reads the settings back on an installed system
    CheckScript {
        /// Preset (recommended, strict) or comma separated ids
        #[arg(default_value = "strict")]
        which: String,
    },
    /// Batch script that SetupComplete.cmd runs for the values Windows setup resets (empty when none)
    AfterSetupScript {
        /// Preset (recommended, strict) or comma separated ids
        #[arg(default_value = "strict")]
        which: String,
    },
}

#[derive(clap::Args)]
struct BuildArgs {
    /// Windows 11 ISO or extracted media directory
    source: Option<PathBuf>,
    /// Output ISO
    #[arg(long, short)]
    out: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "lean")]
    mode: ModeArg,
    /// Image index, name or edition id (default: Professional)
    #[arg(long)]
    edition: Option<String>,
    /// Working directory (needs ~40 GiB; default: next to the output)
    #[arg(long)]
    work: Option<PathBuf>,
    /// Final compression (default recovery)
    #[arg(long, value_enum, conflicts_with = "resume")]
    compression: Option<CompArg>,
    /// Level of the final compression, 1-100 (default 50; 100 with maximum). Lower is faster and
    /// gives a larger image: with recovery, 20 compresses about a third faster for ~4 % more size
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=100), conflicts_with = "resume")]
    compress_level: Option<u32>,
    /// Add catalog options (comma separated ids, see `lean11 catalog`)
    #[arg(long, value_delimiter = ',')]
    enable: Vec<String>,
    /// Remove catalog options from the mode's selection
    #[arg(long, value_delimiter = ',')]
    disable: Vec<String>,
    /// Do not prefer a local account during setup
    #[arg(long)]
    no_local_account: bool,
    /// Do not use compact installation
    #[arg(long)]
    no_compact: bool,
    /// UEFI boot without "press any key"
    #[arg(long)]
    no_prompt: bool,
    #[arg(long)]
    keep_work: bool,
    /// Leave sources\sxs (.NET 3.5 payload) out of the ISO
    #[arg(long)]
    omit_sxs: bool,
    /// Turn on .NET Framework 3.5 in the image (from the source's sources\sxs, x64 24H2/25H2/26H2)
    #[arg(long)]
    netfx3: bool,
    /// Remove offline caches, archived logs and crash reports from the image
    #[arg(long)]
    remove_redundant_data: bool,
    /// Let Windows setup ask for region, keyboard, network, account and privacy as usual (by default lean11
    /// answers these pages)
    #[arg(long)]
    ask_setup_questions: bool,
    /// Region and formats for setup, e.g. en-GB (default: the language of the ISO)
    #[arg(long, value_name = "LANG-REGION")]
    locale: Option<String>,
    /// Keyboard for setup: de-CH or 0807:00000807, several separated by ; (default: the locale)
    #[arg(long, value_name = "KEYBOARD")]
    keyboard: Option<String>,
    /// Create this local administrator account during setup (skips the account pages)
    #[arg(long, value_name = "NAME")]
    account: Option<String>,
    /// Password of --account from the first line of this file (without it the account has no password);
    /// it is readable in autounattend.xml on the ISO or stick
    #[arg(long, value_name = "FILE")]
    account_password_file: Option<PathBuf>,
    /// Install an OpenSSH server and authorize the public keys of this file for the built-in Administrator
    /// (elevated SSH access right after setup; downloads the OpenSSH installer). Repeatable; a file may hold
    /// several keys, one per line
    #[arg(long, value_name = "PUBKEY")]
    ssh_key: Vec<PathBuf>,
    /// Custom expert action on an inventory item: kind:identity[:disable|remove] (repeatable),
    /// kinds: app, system-app, feature, capability, package, service, payload (see `lean11 inventory`)
    #[arg(long = "action")]
    actions: Vec<String>,
    /// Turbo mode: fast intermediate image for Core, fast output or WinSxS actions (final compression unchanged)
    #[arg(long)]
    turbo: bool,
    /// Add Core's irreversible removals to a Custom build (needs --accept-core)
    #[arg(long)]
    core: bool,
    /// Accept that Core loses updates, recovery and antivirus protection (required for --mode core, --core
    /// and the irreversible options remove-winre and trim-winsxs, also when they come from --recipe or
    /// --template: an acknowledgement saved there is not reused)
    #[arg(long)]
    accept_core: bool,
    /// Privacy settings preset: recommended, strict or none (see `lean11 privacy list`)
    #[arg(long, value_name = "PRESET")]
    privacy: Option<String>,
    /// Add privacy settings (comma separated ids)
    #[arg(long, value_delimiter = ',', value_name = "IDS")]
    privacy_enable: Vec<String>,
    /// Remove privacy settings from the preset
    #[arg(long, value_delimiter = ',', value_name = "IDS")]
    privacy_disable: Vec<String>,
    /// Accept that expert actions can make the image unbootable (required with --action)
    #[arg(long)]
    accept_expert: bool,
    /// Accept choices rated red (they break setup or Windows; see the ratings in `lean11 catalog` and the TUI)
    #[arg(long)]
    accept_breaking: bool,
    /// Add programs, installed at the end of setup (comma separated ids, see `lean11 software list`)
    #[arg(long, value_delimiter = ',', value_name = "IDS")]
    software: Vec<String>,
    /// Add winget packages by their id (e.g. 7zip.7zip; repeatable or comma separated), installed like --software
    /// with their winget dependencies. Only machine-wide installers with a silent switch work; they run as SYSTEM at
    /// the end of setup, so add only packages you trust
    #[arg(long, value_delimiter = ',', value_name = "ID")]
    winget: Vec<String>,
    /// Volume label (default: the source's)
    #[arg(long)]
    label: Option<String>,
    /// Load the recipe from a JSON file (other options are ignored except the driver and compression options; a SOURCE
    /// given replaces the recipe's ISO, a missing ISO is offered for download)
    #[arg(long)]
    recipe: Option<PathBuf>,
    /// Start from a template (the choice saved with --save-template or in the TUI, also a recipe file);
    /// its mode replaces --mode, the other options add to or change it. Custom actions are matched to
    /// this image by name.
    #[arg(long, value_name = "FILE")]
    template: Option<PathBuf>,
    /// Accept driver, virtio or installer paths of --recipe/--template that lie outside the file's
    /// folder (absolute paths, .. or links leading out)
    #[arg(long)]
    allow_external_paths: bool,
    /// Only save the resulting choice as a template (no source needed) and exit
    #[arg(long, value_name = "FILE", conflicts_with = "resume")]
    save_template: Option<PathBuf>,
    /// Only write the recipe as JSON to stdout
    #[arg(long)]
    print_recipe: bool,
    /// Resume an interrupted job (its directory)
    #[arg(long)]
    resume: Option<PathBuf>,
    /// Also write the result to a bootable USB stick (asks for the drive when none is given)
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "DEVICE")]
    usb: Option<String>,
    /// Only write the USB stick, no ISO file (with --usb)
    #[arg(long)]
    usb_only: bool,
    /// Integrate the current cumulative update with its servicing stack (x64; downloaded from
    /// Microsoft into the cache)
    #[arg(long)]
    updates: bool,
    /// Integrate drivers: a folder (searched recursively for .inf), an INF file or a ZIP/CAB/7z archive;
    /// repeatable. Setup and WinRE get the storage, network and input classes only.
    #[arg(long, value_name = "PATH")]
    drivers: Vec<PathBuf>,
    /// Put all driver classes into the setup image and WinRE too
    #[arg(long)]
    drivers_all_images: bool,
    /// Stop when a driver package is unsigned or has an invalid signature
    #[arg(long)]
    strict_signatures: bool,
    /// virtio-win drivers for KVM/QEMU/Proxmox guests: stable (default), latest or a virtio-win ISO
    #[arg(long, num_args = 0..=1, default_missing_value = "stable", value_name = "stable|latest|ISO")]
    virtio: Option<String>,
    /// Pin the virtio-win ISO by its sha256
    #[arg(long, value_name = "HEX", requires = "virtio")]
    virtio_sha256: Option<String>,
    /// Guest programs with --virtio: comma list of qemu-ga, spice, guest-tools, winfsp, or none
    /// (default qemu-ga,spice)
    #[arg(long, value_name = "LIST", requires = "virtio")]
    virtio_tools: Option<String>,
    /// Add an installer (EXE or MSI) that runs silently as SYSTEM at the end of setup; repeatable.
    /// Known driver installers (NVIDIA, AMD, Intel, Realtek) get their silent switches, MSI gets
    /// /qn /norestart; other EXEs need --installer-args
    #[arg(long, value_name = "FILE")]
    installer: Vec<PathBuf>,
    /// Command line for the --installer given before it
    #[arg(long, value_name = "ARGS", allow_hyphen_values = true)]
    installer_args: Vec<String>,
    /// --installer with its --installer-args, paired by position on the command line
    #[arg(skip)]
    installer_pairs: Vec<(PathBuf, Option<String>)>,
    /// Do not ask before erasing the USB stick
    #[arg(long)]
    yes: bool,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum CompArg {
    Recovery,
    Maximum,
    Fast,
}

#[derive(Subcommand)]
enum IsoCmd {
    /// List files of a UDF ISO
    Ls { iso: PathBuf },
    /// Extract a UDF ISO into a directory
    Extract { iso: PathBuf, dest: PathBuf },
    /// Create a bootable ISO from a media directory (like oscdimg -u2 -udfver102)
    Make {
        dir: PathBuf,
        out: PathBuf,
        #[arg(long, default_value = "LEAN11")]
        label: String,
        /// Use efisys_noprompt.bin (no "press any key" on UEFI boot)
        #[arg(long)]
        no_prompt: bool,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ModeArg {
    Lean,
    Core,
    Custom,
}

/// Without a command in an interactive terminal (a double-click in a file manager, Explorer or Finder
/// opens one) lean11 starts the wizard: printing the help would leave a window that shows the help
/// and then does nothing, or closes at once. Elsewhere (pipes, scripts) the help stays as before.
fn args_or_wizard(mut args: Vec<std::ffi::OsString>) -> Vec<std::ffi::OsString> {
    use std::io::IsTerminal;
    if args.len() == 1 && std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        args.push("tui".into());
    }
    args
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let matches = <Cli as clap::CommandFactory>::command().get_matches_from(args_or_wizard(std::env::args_os().collect()));
    let mut cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    if let (Cmd::Build(b), Some(("build", m))) = (&mut cli.cmd, matches.subcommand()) {
        b.installer_pairs = pair_installers(m, &b.installer, &b.installer_args)?;
    }
    // listing commands end quietly when their reader goes away (`lean11 catalog | head`); builds,
    // downloads and the TUI keep Rust's default so a closed pipe never kills a mounted image operation
    // (no SIGPIPE on Windows: a closed pipe is a write error there)
    #[cfg(unix)]
    if !matches!(cli.cmd, Cmd::Build(_) | Cmd::Tui { .. } | Cmd::Download { .. } | Cmd::Cbs { .. } | Cmd::Apps { .. } | Cmd::Recover { .. } | Cmd::WimExport { .. } | Cmd::WimEdit { .. } | Cmd::WimExtract { .. } | Cmd::Usb(_) | Cmd::UsbWrite { .. }) {
        unsafe {
            signal(13, 0);
        }
    }
    match cli.cmd {
        Cmd::WimSplit { src, first, mib } => {
            let parts = lean11_wim::split::split(&src, &first, mib << 20, &mut |l| eprintln!("{l}"))?;
            for p in parts {
                println!("{}", p.display());
            }
            Ok(())
        }
        Cmd::WimExport { src, index, dest, compression } => {
            let t = std::time::Instant::now();
            let c = match compression.as_str() {
                "fast" => lean11_wim::Compression::Fast,
                "lzx" => lean11_wim::Compression::Lzx,
                "maximum" => lean11_wim::Compression::Maximum,
                "recovery" => lean11_wim::Compression::Recovery,
                "none" => lean11_wim::Compression::Stored,
                o => anyhow::bail!("unknown compression {o}"),
            };
            // (index 0: every image, boot index kept)
            if index == 0 {
                lean11_wim::write::export_images(&src, &[], &dest, c, &mut |l| eprintln!("{l}"))?;
            } else {
                lean11_wim::write::export(&src, index, &dest, c, &mut |l| eprintln!("{l}"))?;
            }
            eprintln!("{:.1} s, {} bytes", t.elapsed().as_secs_f64(), std::fs::metadata(&dest)?.len());
            Ok(())
        }
        Cmd::WimEdit { wim, index, dir, command } => {
            let t = std::time::Instant::now();
            let ws = lean11_wim::workspace::Workspace::rw(&wim, index, &dir, &mut |l| eprintln!("{l}"))?;
            eprintln!("extracted in {:.1} s", t.elapsed().as_secs_f64());
            let st = std::process::Command::new("bash").arg("-c").arg(&command).env("WS", &ws.dir).status()?;
            if !st.success() {
                ws.discard(&mut |l| eprintln!("{l}"))?;
                anyhow::bail!("edit command failed: {st}");
            }
            let t = std::time::Instant::now();
            ws.commit(&mut |l| eprintln!("{l}"))?;
            eprintln!("committed in {:.1} s", t.elapsed().as_secs_f64());
            Ok(())
        }
        Cmd::WimExtract { wim, index, dir } => {
            let t = std::time::Instant::now();
            let w = lean11_wim::native::Wim::open(&wim)?;
            let x = lean11_wim::native::extract(&w, index, &dir, &mut |l| eprintln!("{l}"))?;
            eprintln!("{} nodes, {:.1} s", x.nodes.len(), t.elapsed().as_secs_f64());
            Ok(())
        }
        Cmd::Download { lang, arch, out, list_languages, resolve_only, url, sha256 } => match url {
            Some(u) => {
                let media = lean11_msdl::manual(&u, sha256.as_deref())?;
                if resolve_only {
                    println!("{}", serde_json::to_string_pretty(&media)?);
                    Ok(())
                } else {
                    fetch(media, out)
                }
            }
            None => download(lang, arch, out, list_languages, resolve_only),
        },
        Cmd::Iso { cmd } => iso(cmd),
        Cmd::Build(a) => build(a),
        Cmd::Tui { source } => tui::run(source),
        Cmd::Info { source } => info(source),
        Cmd::Usb(a) => usb::usb_cmd(a),
        Cmd::UsbWrite { plan, sha256, log } => usb::usb_write_cmd(&plan, &sha256, log.as_deref()),
        Cmd::Recover { work, discard } => {
            let jobs = lean11_core::build::recover(&work, discard, &mut |l| eprintln!("{l}"))?;
            for (dir, stage) in &jobs {
                println!("{stage:<14} {}", dir.display());
            }
            if jobs.is_empty() {
                println!("no unfinished jobs in {}", work.display());
            } else if !discard {
                println!("resume with: lean11 build --resume <dir>   or discard the working copy with: lean11 recover <dir> --discard");
            }
            Ok(())
        }
        Cmd::Inventory { source, edition, kind, json, work } => inventory_cmd(source, edition, kind, json, work),
        Cmd::Apps { path, remove } if !remove.is_empty() => {
            // option ids, or pkg:<DisplayName> for a single package (testing)
            let opts: Vec<&'static catalog::CleanupOption> = remove
                .iter()
                .map(|id| match id.strip_prefix("pkg:") {
                    Some(name) => {
                        let targets: &'static [&'static str] = Box::leak(vec![&*Box::leak(name.to_string().into_boxed_str())].into_boxed_slice());
                        Ok(&*Box::leak(Box::new(catalog::CleanupOption {
                            id: "custom", title: "custom", description: "", kind: catalog::Kind::App, balanced: false, minimal: false, targets,
                        })))
                    }
                    None => catalog::option(id).ok_or_else(|| anyhow::anyhow!("unknown option {id}")),
                })
                .collect::<Result<_>>()?;
            let removed = lean11_core::appx::remove_provisioned(&path, &opts, &mut |m| eprintln!("{m}"))?;
            println!("{} packages removed", removed.len());
            Ok(())
        }
        Cmd::Apps { path, .. } => {
            let apps = if path.is_dir() { lean11_core::appx::list(&path)? } else { lean11_core::appx::list_from_hive(&lean11_hive::Hive::open(&path, false)?)? };
            let opts: Vec<_> = catalog::OPTIONS.iter().filter(|o| o.kind == catalog::Kind::App).collect();
            for a in &apps {
                let by = opts.iter().find(|o| catalog::matches_app(o, &a.display_name, &a.package_name)).map(|o| o.id).unwrap_or("-");
                println!("{:<16} {}  (+{} deps)", by, a.package_name, a.dependencies.len());
            }
            Ok(())
        }
        Cmd::Cbs { path, list, remove_feature, disable_feature, remove_capability, remove_package, dry_run, show_manifest } => {
            use lean11_core::cbs::{self, Target};
            if let Some(c) = show_manifest {
                print!("{}", cbs::manifest_text(&path, &c)?);
                return Ok(());
            }
            let store = cbs::Store::open(&path)?;
            let targets: Vec<Target> = remove_feature
                .into_iter()
                .map(Target::Feature)
                .chain(disable_feature.into_iter().map(Target::DisableFeature))
                .chain(remove_capability.into_iter().map(Target::Capability))
                .chain(remove_package.into_iter().map(Target::Package))
                .collect();
            if !targets.is_empty() {
                let plan = store.plan(&targets)?;
                for m in &plan.missing {
                    eprintln!("not present: {m}");
                }
                for p in &plan.packages {
                    println!("remove {p}");
                }
                for p in &plan.pairs {
                    println!("remove content {p}");
                }
                for p in &plan.stage {
                    println!("stage {p}");
                }
                if !dry_run {
                    let r = cbs::remove(&store, &plan, &mut |m| eprintln!("{m}"))?;
                    println!("{r:?}");
                    let (f, c) = cbs::verify(&path, &plan)?;
                    for x in &f {
                        println!("verified feature {} => {}", x.name, x.describe());
                    }
                    for x in &c {
                        println!("verified capability {} => {}", x.name, x.describe());
                    }
                }
                return Ok(());
            }
            match list.as_str() {
                "features" => {
                    for f in store.features() {
                        println!("{:<60} {}", f.name, f.state);
                    }
                }
                "capabilities" => {
                    for c in store.capabilities() {
                        println!("{:<70} {}", c.name, if c.installed { "Installed" } else { "Not Present" });
                    }
                }
                "packages" => {
                    for p in store.packages.values() {
                        println!("{:<110} 0x{:02x}", p.identity, p.state);
                    }
                }
                other => anyhow::bail!("unknown list {other} (features, capabilities, packages)"),
            }
            Ok(())
        }
        Cmd::Privacy { cmd } => privacy_cmd(cmd),
        Cmd::Software { cmd } => software_cmd(cmd),
        Cmd::Drivers { paths, arch, virtio, work, json, strict_signatures } => drivers_cmd(&paths, &arch, virtio.as_deref(), work, json, strict_signatures),
        Cmd::DriversImport { root, paths, arch, work, now_ms } => (|| -> Result<()> {
            use lean11_core::{driver_import, drivers};
            let arch = drivers::Arch::parse(&arch)?;
            let snap = drivers::collect(&paths, &work, drivers::Limits::default(), &mut |m| eprintln!("{}", drivers::printable(m)))?;
            let (mut pkgs, skipped) = drivers::scan(&snap, arch);
            for s in &skipped {
                eprintln!("skipped {}: {}", drivers::printable(&s.inf), drivers::printable(&s.reason));
            }
            drivers::check_signatures(&snap, &mut pkgs, lean11_sign::unix_now());
            let now = match now_ms {
                Some(ms) => std::time::UNIX_EPOCH + std::time::Duration::from_millis(ms),
                None => std::time::SystemTime::now(),
            };
            let opt = driver_import::Options { oem_root: "X:\\lean11\\drivers".into(), now };
            let res = driver_import::import(&root, &snap, &pkgs, arch, &opt)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        })(),
        Cmd::Updates { cmd } => updates_cmd(cmd),
        Cmd::DrvdbCheck { root, filter, examples } => drvdb_check(&root, filter.as_deref(), examples),
        Cmd::SmiCheck { root, filter, examples } => smi_check(&root, filter.as_deref(), examples),
        Cmd::FilemapCheck { dir } => filemap_check(&dir),
        Cmd::UpdatePayload { root, pkg, plan, out, checkpoint } => update_payload_cmd(&root, &pkg, &plan, &out, checkpoint.as_deref()).inspect(|_| lean11_core::bg_remove::wait_all()),
        Cmd::HiveCopySd { hive, reference } => hive_copy_sd(&hive, &reference),
        Cmd::UpdateWim { wim, index, netfx3, lcu, checkpoint, ndp, defender, msrt, secapp, safeos, reset_base, work } => (|| -> anyhow::Result<()> {
            let mut log = |l: &str| eprintln!("{l}");
            let mut mount = lean11_wim::Mount::rw(&wim, index, &work.join("mount"), &mut log)?;
            let mut run = || -> anyhow::Result<()> {
                if let Some(c) = &netfx3 {
                    println!("{}", lean11_core::update_apply::install_package_enable(&mount.dir, c, &work.join("nfx-work"), &["NetFx3".to_string()])?);
                    lean11_core::filesec::apply_security_plan(&mut mount, lean11_core::filesec::read_security_plan(&work.join("nfx-work")));
                }
                if let Some(l) = &lcu {
                    // (with a Safe OS update the image is WinRE: only the servicing stack, as the build does)
                    println!("{}", lean11_core::update_apply::install_update_ext(&mount.dir, l, checkpoint.as_deref(), &work.join("lcu-work"), safeos.is_some())?);
                    lean11_core::filesec::apply_security_plan(&mut mount, lean11_core::filesec::read_security_plan(&work.join("lcu-work")));
                }
                if let Some(n) = &ndp {
                    println!("{}", install_update(&mount.dir, n, None, &work.join("ndp-work"))?);
                    lean11_core::filesec::apply_security_plan(&mut mount, lean11_core::filesec::read_security_plan(&work.join("ndp-work")));
                }
                if let Some(d) = &defender {
                    println!("{}", lean11_core::defender::add_defender_kit(&mount.dir, d, "amd64", &work.join("def-work"))?);
                }
                if let Some(s) = &safeos {
                    println!("{}", install_update(&mount.dir, s, None, &work.join("safeos-work"))?);
                    if let Some(rev) = lean11_core::dynamic::safeos_revision(&lean11_core::update_apply::update_meta_dir(&work.join("safeos-work"))) {
                        mount.set_service_pack_build(rev);
                    }
                    lean11_core::filesec::apply_security_plan(&mut mount, lean11_core::filesec::read_security_plan(&work.join("safeos-work")));
                }
                if let Some(m) = &msrt {
                    println!("{}", lean11_core::defender::add_msrt(&mount.dir, m, &work.join("msrt-work"))?);
                }
                if reset_base {
                    println!("{}", lean11_core::update_apply::reset_base_winpe(&mount.dir)?.unwrap_or_else(|| "reset base: nothing to do".into()));
                }
                if let Some(s) = &secapp {
                    match lean11_core::secapp::update_security_app(&mount.dir, s, "x64")? {
                        lean11_core::secapp::SecAppOutcome::Replaced(r) => {
                            let sd = lean11_core::secapp::apply_security(&mut mount, &r)?;
                            println!("{} (folder descriptor {})", r.summary, if sd { "set" } else { "not settable" });
                        }
                        lean11_core::secapp::SecAppOutcome::Current => println!("the Windows Security app is already current"),
                        lean11_core::secapp::SecAppOutcome::Deferred(why) => println!("the Windows Security app is left to its installer (only a build stages it to run at the end of setup): {why}"),
                    }
                }
                Ok(())
            };
            match run() {
                Ok(()) => mount.commit(&mut log),
                Err(e) => {
                    let _ = mount.discard(&mut log);
                    Err(e)
                }
            }
        })(),
        Cmd::SetupDuAdd { media, cab, work } => lean11_core::dynamic::apply_setup_du(&media, &cab, &work).map(|w| {
            for r in &w {
                println!("{r}");
            }
            eprintln!("{} files", w.len());
        }),
        Cmd::MsrtAdd { root, exe, work } => lean11_core::defender::add_msrt(&root, &exe, &work).map(|s| println!("{s}")),
        Cmd::DefenderAdd { root, kit, arch, work } => lean11_core::defender::add_defender_kit(&root, &kit, &arch, &work).map(|s| println!("{s}")),
        Cmd::UpdateInstall { root, pkg, checkpoint, enable, work } => if enable.is_empty() {
            install_update(&root, &pkg, checkpoint.as_deref(), &work)
        } else {
            lean11_core::update_apply::install_package_enable(&root, &pkg, &work, &enable)
        }
        .map(|s| println!("{s}")),
        Cmd::TaskDump { dir } => task_dump(&dir),
        Cmd::UpdatePlan { root, meta, out, decode_to, stage } => match decode_to {
            Some(dir) => decode_manifests_cmd(&root, &meta, &dir),
            None => update_plan_cmd(&root, &meta, out.as_deref(), &stage),
        },
        Cmd::UpdateHydrateTest { wim, index, pkg, limit, dump, checkpoint, plan } => {
            update_hydrate_test(&wim, index, &pkg, limit, dump.as_deref(), checkpoint.as_deref(), plan.as_deref())
        }
        Cmd::UpdatePkg { pkg, check_psf, filter, out } => update_pkg_cmd(&pkg, check_psf, filter.as_deref(), out.as_deref()),
        Cmd::Catalog { mode } => {
            let selected = mode.map(|m| {
                catalog::for_mode(match m {
                    ModeArg::Lean => Mode::Lean,
                    ModeArg::Core => Mode::Core,
                    ModeArg::Custom => Mode::Custom,
                })
            });
            for o in catalog::OPTIONS {
                let mark = match &selected {
                    Some(s) if s.contains(&o.id) => "[x] ",
                    Some(_) => "[ ] ",
                    None => "",
                };
                let r = lean11_core::knowledge::option_rating(o.id).map(|r| r.label()).unwrap_or("-");
                println!("{mark}{:<22} {:<11} {:<8} {}", o.id, format!("{:?}", o.kind).to_lowercase(), r, o.title);
            }
            Ok(())
        }
    }
}

fn hive_copy_sd(hive: &std::path::Path, reference: &std::path::Path) -> Result<()> {
    let r = lean11_hive::Hive::open(reference, false)?;
    let mut h = lean11_hive::Hive::open(hive, true)?;
    let (mut same, mut set, mut missing) = (0usize, 0usize, 0usize);
    let mut stack = vec![(r.root(), h.root(), String::new())];
    while let Some((rn, hn, path)) = stack.pop() {
        let sd = r.key_security(rn)?;
        match sd {
            Some(sd) if h.key_security(hn)?.as_deref() != Some(&sd[..]) => {
                let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
                eprintln!("{path}\t{}\t{}", hex(&h.key_security(hn)?.unwrap_or_default()), hex(&sd));
                h.set_key_security(hn, &sd)?;
                set += 1;
            }
            _ => same += 1,
        }
        for (name, rc) in r.children(rn) {
            match h.child(hn, &name)? {
                Some(hc) => stack.push((rc, hc, format!(r"{path}\{name}"))),
                None => missing += 1,
            }
        }
    }
    h.commit()?;
    println!("{set} keys got the reference's security descriptor, {same} unchanged, {missing} reference keys missing");
    Ok(())
}

fn decode_manifests_cmd(root: &std::path::Path, meta: &std::path::Path, out: &std::path::Path) -> Result<()> {
    let (ok, bad) = decode_manifests(root, meta, out)?;
    println!("{ok} decoded, {bad} failed");
    Ok(())
}

fn update_plan_cmd(root: &std::path::Path, meta: &std::path::Path, out: Option<&std::path::Path>, stage: &[String]) -> Result<()> {
    let tmp;
    let dir = match out {
        Some(d) => d,
        None => {
            tmp = std::env::temp_dir().join(format!("lean11-plan-{}", std::process::id()));
            &tmp
        }
    };
    let extra: Vec<_> = stage.iter().map(|s| (s.clone(), lean11_core::servicing::State::Staged)).collect();
    println!("{}", lean11_core::update_apply::write_plan_with(root, meta, dir, &extra)?);
    if out.is_none() {
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

fn download(lang: Option<String>, arch: Option<String>, out: PathBuf, list: bool, resolve_only: bool) -> Result<()> {
    // the PC that gets installed decides, not the build machine (an ARM Mac builds for x64 PCs too)
    let explicit = arch.is_some();
    let arch = match arch {
        Some(a) => Arch::parse(&a)?,
        None => Arch::X64,
    };
    let catalog = Catalog::open(arch)?;
    if list {
        for sku in catalog.languages()? {
            println!("{}", sku.language);
        }
        return Ok(());
    }
    let lang = lang
        .or_else(|| std::env::var("LANG").ok().map(|l| l.split('.').next().unwrap_or("en_US").to_string()))
        .unwrap_or_else(|| "en-US".into());
    // like the TUI: a language without an ISO falls back to English
    let media = catalog.resolve(&lang, true)?;
    if resolve_only {
        println!("{}", serde_json::to_string_pretty(&media)?);
        return Ok(());
    }
    eprintln!("{} ({}, {:?})", media.description, media.language, media.arch);
    if !explicit {
        eprintln!("x64 ISO for Intel/AMD PCs; --arch arm64 downloads the one for ARM PCs.");
    }
    fetch(media, out)
}

fn fetch(media: lean11_msdl::OfficialMedia, out: PathBuf) -> Result<()> {
    fetch_path(media, out).map(|_| ())
}

/// Downloads the ISO into `out` and returns its path.
fn fetch_path(media: lean11_msdl::OfficialMedia, out: PathBuf) -> Result<PathBuf> {
    let dest = out.join(&media.file_name);
    let mut last = std::time::Instant::now();
    let (path, hash) = lean11_msdl::download(&media, &dest, &mut |done, total| {
        if last.elapsed().as_millis() >= 1000 {
            last = std::time::Instant::now();
            match total {
                Some(t) => eprint!("\r{:>7.1} / {:.1} MiB ({:.0} %)   ", done as f64 / 1048576.0, t as f64 / 1048576.0, done as f64 * 100.0 / t as f64),
                None => eprint!("\r{:>7.1} MiB   ", done as f64 / 1048576.0),
            }
            let _ = std::io::stderr().flush();
        }
    })?;
    eprintln!();
    println!("{}  {}", hash, path.display());
    Ok(path)
}

fn bar(label: &str, done: u64, total: u64, last: &mut std::time::Instant) {
    if last.elapsed().as_millis() >= 1000 || done == total {
        *last = std::time::Instant::now();
        eprint!("\r{label}: {:.1} / {:.1} GiB ({:.0} %)   ", done as f64 / 1073741824.0, total as f64 / 1073741824.0,
            if total == 0 { 100.0 } else { done as f64 * 100.0 / total as f64 });
        let _ = std::io::stderr().flush();
    }
}

fn iso(cmd: IsoCmd) -> Result<()> {
    match cmd {
        IsoCmd::Ls { iso } => {
            let r = lean11_iso::UdfReader::open(&iso)?;
            for e in r.walk()? {
                if e.is_dir { println!("{:>14}  {}/", "", e.path) } else { println!("{:>14}  {}", e.size, e.path) }
            }
        }
        IsoCmd::Extract { iso, dest } => {
            let r = lean11_iso::UdfReader::open(&iso)?;
            let total: u64 = r.walk()?.iter().map(|e| e.size).sum();
            let mut done = 0;
            let mut last = std::time::Instant::now();
            r.extract(&dest, &|_| false, &mut |_, n| { done += n; bar("extract", done, total, &mut last) })?;
            eprintln!();
        }
        IsoCmd::Make { dir, out, label, no_prompt } => {
            if out.exists() { anyhow::bail!("{} exists", out.display()); }
            let has = |p: &str| dir.join(p).is_file();
            let uefi = if no_prompt && has(lean11_iso::UEFI_BOOT_NOPROMPT) { lean11_iso::UEFI_BOOT_NOPROMPT } else { lean11_iso::UEFI_BOOT };
            let opts = lean11_iso::WriteOptions {
                label,
                bios_image: has(lean11_iso::BIOS_BOOT).then(|| lean11_iso::BIOS_BOOT.to_string()),
                uefi_image: has(uefi).then(|| uefi.to_string()),
            };
            let mut last = std::time::Instant::now();
            lean11_iso::write_iso(&dir, &out, &opts, &mut |d, t| bar("write", d, t, &mut last))?;
            eprintln!();
        }
    }
    Ok(())
}

fn mode_of(m: ModeArg) -> Mode {
    match m {
        ModeArg::Lean => Mode::Lean,
        ModeArg::Core => Mode::Core,
        ModeArg::Custom => Mode::Custom,
    }
}

static STOP: std::sync::OnceLock<std::sync::Arc<std::sync::atomic::AtomicBool>> = std::sync::OnceLock::new();

const STOP_MSG: &[u8] = b"\nStopping after the current stage; the job stays resumable.\n";

#[cfg(unix)]
unsafe extern "C" {
    /// `sighandler_t signal(int, sighandler_t)`; the handler as an address so SIG_DFL (0) fits.
    fn signal(sig: i32, handler: usize) -> usize;
    fn write(fd: i32, buf: *const std::ffi::c_void, n: usize) -> isize;
}

/// Ctrl+C: stop at the next stage boundary (job stays resumable). A running image
/// operation is never killed, so later presses only repeat the notice (async-signal-safe `write`).
#[cfg(unix)]
extern "C" fn on_sigint(_: i32) {
    if let Some(f) = STOP.get() {
        f.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    unsafe {
        write(2, STOP_MSG.as_ptr().cast(), STOP_MSG.len());
    }
}

/// Windows console Ctrl+C / Ctrl+Break: the same, handled on the console's own thread.
#[cfg(windows)]
unsafe extern "system" fn on_ctrl(kind: u32) -> windows_sys::core::BOOL {
    // CTRL_C_EVENT 0, CTRL_BREAK_EVENT 1; closing the window is not intercepted
    if kind > 1 {
        return 0;
    }
    if let Some(f) = STOP.get() {
        f.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let _ = std::io::Write::write_all(&mut std::io::stderr(), STOP_MSG);
    1
}

fn stop_flag() -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    let f = STOP.get_or_init(|| std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))).clone();
    #[cfg(unix)]
    unsafe {
        signal(2, on_sigint as extern "C" fn(i32) as usize);
    }
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(on_ctrl), 1);
    }
    f
}

/// Pairs each --installer-args with the --installer right before it on the command line.
fn pair_installers(m: &clap::ArgMatches, files: &[PathBuf], args: &[String]) -> Result<Vec<(PathBuf, Option<String>)>> {
    let fi: Vec<usize> = m.indices_of("installer").map(|i| i.collect()).unwrap_or_default();
    let ai: Vec<usize> = m.indices_of("installer_args").map(|i| i.collect()).unwrap_or_default();
    let mut out: Vec<(PathBuf, Option<String>)> = files.iter().map(|f| (f.clone(), None)).collect();
    for (k, idx) in ai.iter().enumerate() {
        let Some(owner) = fi.iter().rposition(|&f| f < *idx) else { anyhow::bail!("--installer-args {:?} comes before any --installer", args[k]) };
        if out[owner].1.is_some() {
            anyhow::bail!("--installer {} has more than one --installer-args", out[owner].0.display());
        }
        out[owner].1 = Some(args[k].clone());
    }
    Ok(out)
}

/// `--compression` and `--compress-level` over a recipe's or template's settings, where given.
fn compression_flags(a: &BuildArgs, r: &mut lean11_core::build::Recipe) {
    if let Some(c) = a.compression {
        r.compression = match c {
            CompArg::Recovery => lean11_wim::Compression::Recovery,
            CompArg::Maximum => lean11_wim::Compression::Maximum,
            CompArg::Fast => lean11_wim::Compression::Fast,
        };
    }
    if a.compress_level.is_some() {
        r.compress_level = a.compress_level;
    }
}

fn build(a: BuildArgs) -> Result<()> {
    use lean11_core::build::{Builder, Recipe, recipe_for};
    // a closed stderr must not panic a running build: write errors are ignored
    let mut sink = |m: &str| {
        let _ = writeln!(std::io::stderr(), "{m}");
    };
    if let Some(dir) = &a.resume {
        // the drive is chosen and confirmed now, not after the build
        let target = usb_target(&a)?;
        let mut b = Builder::resume(dir, a.out.clone(), &mut sink)?;
        b.cancel = Some(stop_flag());
        if let Some(t) = target {
            b.set_usb(usb_writer(t));
        }
        let out = b.run()?;
        return finish_build(&a, &out, false);
    }
    let mut recipe: Recipe = if let Some(r) = &a.recipe {
        // modified preset recipes load as Custom (Core's removals kept)
        // a saved acknowledgement was given for another build: irreversible options, custom actions and
        // red choices are accepted again on this command line (load() drops them)
        let mut r = Recipe::load(r, &external_allow(a.allow_external_paths))?;
        r.normalize_mode();
        r.core_acknowledged = a.accept_core;
        r.expert_acknowledged = a.accept_expert;
        r.breaking_acknowledged = a.accept_breaking;
        // given compression flags replace the recipe's (a saved recipe is a starting point, like a template)
        compression_flags(&a, &mut r);
        if let Some(s) = &a.source {
            r.source = s.clone();
        } else if !r.source.exists() {
            r.source = download_recipe_iso(&r, a.work.as_deref())?;
        }
        r
    } else {
        // a template needs no source when it is only saved
        let source = match (&a.source, &a.save_template) {
            (Some(s), _) => s.clone(),
            (None, Some(_)) => PathBuf::new(),
            (None, None) => anyhow::bail!("source ISO or directory missing"),
        };
        let mut r = recipe_for(mode_of(a.mode), source, PathBuf::new());
        if let Some(t) = &a.template {
            for n in lean11_core::template::Template::load(t, &external_allow(a.allow_external_paths))?.apply(&mut r) {
                eprintln!("template: {n}");
            }
        }
        // the default name follows the mode that applies (a template's mode replaces --mode)
        r.output = a.out.clone().unwrap_or_else(|| PathBuf::from(if r.is_core() { "lean11-core.iso" } else { "lean11.iso" }));
        for id in &a.enable {
            if catalog::option(id).is_none() { anyhow::bail!("unknown option {id} (see `lean11 catalog`)"); }
            if !r.options.contains(id) { r.options.push(id.clone()); }
        }
        for id in &a.disable {
            if catalog::option(id).is_none() { anyhow::bail!("unknown option {id} (see `lean11 catalog`)"); }
            r.options.retain(|o| o != id);
        }
        r.edition = a.edition.clone();
        // flags change a template's settings only where they are given
        compression_flags(&a, &mut r);
        r.local_account &= !a.no_local_account;
        r.compact &= !a.no_compact;
        r.no_prompt |= a.no_prompt;
        r.keep_work = a.keep_work;
        r.omit_sxs |= a.omit_sxs;
        r.netfx3 |= a.netfx3;
        r.remove_redundant_data |= a.remove_redundant_data;
        let sa = &mut r.setup_answers;
        sa.enabled &= !a.ask_setup_questions;
        if a.locale.is_some() {
            sa.locale = a.locale.clone();
        }
        if a.keyboard.is_some() {
            sa.keyboard = a.keyboard.clone();
        }
        if let Some(n) = &a.account {
            if sa.account.as_ref() != Some(n) {
                sa.password = None;
            }
            sa.account = Some(n.clone());
        }
        // naming a setup answer means answering (also when a template had the answers off)
        if !a.ask_setup_questions && (a.locale.is_some() || a.keyboard.is_some() || a.account.is_some()) {
            sa.enabled = true;
        }
        if let Some(f) = &a.account_password_file {
            if sa.account.is_none() {
                anyhow::bail!("--account-password-file needs an account (--account NAME or one from the template)");
            }
            let t = std::fs::read_to_string(f).with_context(|| format!("cannot read the password file {}", f.display()))?;
            sa.password = Some(t.lines().next().unwrap_or("").to_string());
        }
        sa.validate()?;
        if a.ask_setup_questions && (a.locale.is_some() || a.keyboard.is_some() || a.account.is_some()) {
            anyhow::bail!("--ask-setup-questions leaves these pages to Windows setup: drop --locale, --keyboard and --account");
        }
        if !a.ssh_key.is_empty() {
            let mut keys: Vec<String> = Vec::new();
            for k in &a.ssh_key {
                let text = std::fs::read_to_string(k).with_context(|| format!("cannot read the SSH key {}", k.display()))?;
                let found = lean11_core::ssh::authorized_keys(&text)
                    .ok_or_else(|| anyhow::anyhow!("{} is not a valid OpenSSH public key file (one key per line)", k.display()))?;
                for f in found {
                    if !keys.contains(&f) {
                        keys.push(f);
                    }
                }
            }
            r.ssh_authorized_key = Some(keys.join("\n"));
        }
        let cli_actions: Vec<lean11_core::inventory::Action> = a.actions.iter().map(|x| x.parse()).collect::<Result<_>>()?;
        r.actions.extend(cli_actions);
        r.core_acknowledged |= a.accept_core;
        r.turbo |= a.turbo;
        r.updates |= a.updates;
        r.expert_acknowledged |= a.accept_expert;
        r.breaking_acknowledged |= a.accept_breaking;
        if a.label.is_some() {
            r.label = a.label.clone();
        }
        r.core |= a.core;
        for id in &a.software {
            if lean11_core::software::program(id).is_none() { anyhow::bail!("unknown software {id} (see `lean11 software list`)"); }
            if !r.software.contains(id) { r.software.push(id.clone()); }
        }
        for id in &a.winget {
            let id = id.trim();
            lean11_core::software::check_winget_id(id).context("--winget")?;
            if !r.winget.iter().any(|w| w.eq_ignore_ascii_case(id)) { r.winget.push(id.to_string()); }
        }
        // --privacy replaces the template's selection, --privacy-enable/-disable change it
        let mut privacy = match &a.privacy {
            Some(p) => lean11_core::privacy::preset(p)?,
            None => std::mem::take(&mut r.privacy),
        };
        for id in &a.privacy_enable {
            if lean11_core::privacy::setting(id).is_none() { anyhow::bail!("unknown privacy setting {id} (see `lean11 privacy list`)"); }
            if !privacy.contains(id) { privacy.push(id.clone()); }
        }
        for id in &a.privacy_disable {
            if lean11_core::privacy::setting(id).is_none() { anyhow::bail!("unknown privacy setting {id} (see `lean11 privacy list`)"); }
            privacy.retain(|x| x != id);
        }
        // hidden settings (component removed or already set) are dropped with a note; a saved template
        // keeps the whole choice (the build skips what does not apply)
        r.privacy = privacy;
        let mut kept = Vec::new();
        if a.save_template.is_some() {
            kept = std::mem::take(&mut r.privacy);
        }
        for id in std::mem::take(&mut r.privacy) {
            match lean11_core::privacy::setting(&id).map(|s| lean11_core::privacy::status(s, &r)) {
                Some(lean11_core::privacy::Status::Hidden(why)) => eprintln!("privacy: {id} skipped ({why})"),
                _ => kept.push(id),
            }
        }
        r.privacy = kept;
        let preset = r.mode;
        r.normalize_mode();
        if r.mode != preset {
            eprintln!("The {preset:?} removal set was changed: building as Custom{}.", if r.core { " with Core's removals" } else { "" });
        }
        if a.core && r.mode != lean11_core::catalog::Mode::Custom && preset != lean11_core::catalog::Mode::Core {
            r.mode = lean11_core::catalog::Mode::Custom;
        }
        r
    };
    // drivers and installers of a loaded file: the consent to unsigned code is never carried over
    if (a.recipe.is_some() || a.template.is_some()) && (recipe.has_drivers() || !recipe.installers.is_empty()) && !recipe.strict_signatures && !a.strict_signatures {
        eprintln!(
            "note: the loaded file adds drivers or installers (kernel and SYSTEM code); unsigned ones are integrated with a warning, --strict-signatures refuses them"
        );
    }
    // driver options add to a loaded recipe as well (--strict-signatures must never be ignored)
    for d in &a.drivers {
        let p = std::path::absolute(d).with_context(|| format!("{}", d.display()))?;
        if !p.exists() {
            anyhow::bail!("driver path {} not found", d.display());
        }
        if !recipe.drivers.contains(&p) {
            recipe.drivers.push(p);
        }
    }
    recipe.drivers_all_images |= a.drivers_all_images;
    recipe.strict_signatures |= a.strict_signatures;
    if let Some(v) = &a.virtio {
        recipe.virtio = Some(match v.as_str() {
            "stable" | "latest" => v.clone(),
            p => {
                let p = std::path::absolute(p).with_context(|| p.to_string())?;
                if !p.is_file() {
                    anyhow::bail!("--virtio: {} is not a file (stable, latest or a virtio-win ISO)", p.display());
                }
                p.display().to_string()
            }
        });
    }
    if let Some(h) = &a.virtio_sha256 {
        if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            anyhow::bail!("--virtio-sha256 needs 64 hex digits");
        }
        recipe.virtio_sha256 = Some(h.to_lowercase());
    }
    if let Some(t) = &a.virtio_tools {
        recipe.virtio_tools = Some(lean11_core::virtio::parse_tools(t)?);
    }
    for (f, args) in &a.installer_pairs {
        let path = std::path::absolute(f).with_context(|| format!("{}", f.display()))?;
        if !path.is_file() {
            anyhow::bail!("installer {} not found", f.display());
        }
        if let Some(a) = args {
            lean11_core::software::check_args(a).with_context(|| format!("--installer-args for {}", f.display()))?;
        }
        recipe.installers.push(lean11_core::software::InstallerSpec { path, args: args.clone(), sha256: None });
    }
    if let Some(path) = &a.save_template {
        if recipe.setup_answers.has_password() {
            eprintln!("note: templates carry no account password; give it with --account-password-file when building");
        }
        lean11_core::template::Template::from_recipe(&recipe).save(path)?;
        println!("{}", path.display());
        return Ok(());
    }
    if a.print_recipe {
        let mut shown = recipe.clone();
        if shown.setup_answers.password.take().is_some_and(|p| !p.is_empty()) {
            eprintln!("note: the account password is left out of the printed recipe");
        }
        println!("{}", serde_json::to_string_pretty(&shown)?);
        return Ok(());
    }
    let out_abs = std::path::absolute(&recipe.output)?;
    let work = match &a.work {
        Some(w) => w.clone(),
        None => out_abs.parent().unwrap_or(std::path::Path::new(".")).join("lean11-work"),
    };
    recipe.no_iso = a.usb_only;
    // refused acknowledgements are reported before a USB stick is asked for
    recipe.validate()?;
    if recipe.trims_winsxs() && !recipe.is_core() {
        eprintln!("note: trim-winsxs turns Windows Update off as well (a trimmed component store cannot take updates)");
    }
    let target = usb_target(&a)?;
    let mut b = Builder::new(&work, recipe, &mut sink)?;
    b.cancel = Some(stop_flag());
    let usb_done = target.is_some();
    if let Some(t) = target {
        b.set_usb(usb_writer(t));
    }
    eprintln!("Ctrl+C stops after the current stage; the job stays resumable.");
    let out = b.run()?;
    finish_build(&a, &out, usb_done)
}

fn external_allow(all: bool) -> lean11_core::recipe_paths::Allow {
    if all { lean11_core::recipe_paths::Allow::All } else { lean11_core::recipe_paths::Allow::No }
}

/// The recipe's ISO is not here (a recipe from another machine): on a terminal offer to download the ISO its
/// file name names (language, architecture), into `<work>/downloads`.
fn download_recipe_iso(r: &lean11_core::build::Recipe, work: Option<&std::path::Path>) -> Result<PathBuf> {
    use std::io::IsTerminal;
    let name = r.source.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let dir = work.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("lean11-work")).join("downloads");
    // downloaded here before
    if !name.is_empty() && dir.join(&name).is_file() {
        eprintln!("The recipe's ISO {} is missing; using {}.", r.source.display(), dir.join(&name).display());
        return Ok(dir.join(&name));
    }
    let Some((lang, arch)) = lean11_msdl::media_from_file_name(&name) else {
        anyhow::bail!("the recipe's ISO {} is missing; give the ISO to use: lean11 build <ISO> --recipe <file>", r.source.display());
    };
    let hint = format!("lean11 download --lang {lang} --arch {}, then lean11 build <ISO> --recipe <file>", arch.name());
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("the recipe's ISO {} is missing ({hint})", r.source.display());
    }
    eprint!("The recipe's ISO {} is missing. Download Windows 11 {lang} {} from Microsoft (the latest version)? [Y/n] ", r.source.display(), arch.name());
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    if matches!(s.trim().to_lowercase().as_str(), "n" | "no" | "nein") {
        anyhow::bail!("cancelled ({hint})");
    }
    std::fs::create_dir_all(&dir)?;
    let media = Catalog::open(arch)?.resolve(&lang, true)?;
    eprintln!("{} ({}, {:?})", media.description, media.language, media.arch);
    fetch_path(media, dir)
}

/// The USB stick of `build --usb`, chosen and confirmed before the build starts.
fn usb_target(a: &BuildArgs) -> Result<Option<lean11_usb::Target>> {
    if a.usb_only && a.usb.is_none() {
        anyhow::bail!("--usb-only needs --usb [DEVICE]");
    }
    let Some(dev) = &a.usb else { return Ok(None) };
    // tests: write a disk image file instead of a drive (no root, no drive needed)
    if let Some(img) = std::env::var_os("LEAN11_TEST_USB_IMAGE") {
        return Ok(Some(lean11_usb::Target::Image(img.into())));
    }
    let d = usb::choose_device(Some(dev.as_str()).filter(|s| !s.is_empty()))?;
    if !a.yes && !usb::confirm_erase(&d)? {
        anyhow::bail!("cancelled, nothing was built");
    }
    Ok(Some(lean11_usb::Target::of(&d)))
}

fn usb_writer<'a>(t: lean11_usb::Target) -> lean11_core::build::UsbWriter<'a> {
    Box::new(move |media: &std::path::Path, log: &mut dyn FnMut(&str)| usb::write_media_log(media, t.clone(), true, media.parent(), log))
}

/// Prints the result; after an ISO build on a terminal offers to write it to a USB stick.
fn finish_build(a: &BuildArgs, out: &std::path::Path, usb_done: bool) -> Result<()> {
    use std::io::IsTerminal;
    if a.usb_only {
        eprintln!("The USB stick is ready (no ISO was written).");
        return Ok(());
    }
    println!("{}", out.display());
    if usb_done || a.yes || !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Ok(());
    }
    eprint!("Write it to a USB stick now? [y/N] ");
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    if matches!(s.trim().to_lowercase().as_str(), "y" | "yes" | "j" | "ja") {
        usb::usb_cmd(usb::UsbArgs { source: Some(out.to_path_buf()), ..Default::default() })?;
    }
    Ok(())
}

fn update_pkg_cmd(pkg: &std::path::Path, check_psf: bool, filter: Option<&str>, out: Option<&std::path::Path>) -> Result<()> {
    use lean11_cab::{Package, psf};
    let p = Package::open(pkg)?;
    for e in p.entries() {
        println!("{:>12}  {}", e.size, e.name);
    }
    if !check_psf && filter.is_none() {
        return Ok(());
    }
    // the metadata WIM next to the PSF holds the index
    let psf_name = p.entries().iter().find(|e| e.name.to_ascii_lowercase().ends_with(".psf")).map(|e| e.name.clone()).ok_or_else(|| anyhow::anyhow!("no PSF in the package"))?;
    let meta_name = psf_name[..psf_name.len() - 4].to_string() + ".wim";
    let tmp = std::env::temp_dir().join(format!("lean11-meta-{}.wim", std::process::id()));
    p.extract(&meta_name, &tmp)?;
    let meta = Package::open(&tmp)?;
    let xml = String::from_utf8(meta.read("express.psf.cix.xml")?)?;
    let _ = std::fs::remove_file(&tmp);
    let index = psf::parse_index(&xml)?;
    let psf_entry = p.find(&psf_name).unwrap();
    // the PSF may carry a trailer after the indexed range
    if psf_entry.size < index.length {
        anyhow::bail!("the PSF has {} bytes, its index expects {}", psf_entry.size, index.length);
    }
    eprintln!("{} indexed files in {} ({} MiB)", index.files.len(), psf_name, index.length >> 20);
    let (mut ok, mut bytes) = (0usize, 0u64);
    let start = std::time::Instant::now();
    for f in &index.files {
        let wanted = filter.is_some_and(|t| f.name.to_ascii_lowercase().contains(&t.to_ascii_lowercase()));
        if !check_psf && !wanted {
            continue;
        }
        let src = p.read_range(&psf_name, f.source.offset..f.source.offset + f.source.length)?;
        let data = psf::content(f, &src)?;
        if wanted && let Some(dir) = out {
            let dest = dir.join(f.name.replace('\\', "/"));
            std::fs::create_dir_all(dest.parent().unwrap())?;
            std::fs::write(&dest, &data)?;
        }
        ok += 1;
        bytes += data.len() as u64;
    }
    eprintln!("{ok} entries unpacked and hash-checked ({} MiB) in {:.1} s", bytes >> 20, start.elapsed().as_secs_f64());
    Ok(())
}

/// The PSF index of an update package and the name of its PSF.
fn load_psf(p: &lean11_cab::Package) -> Result<(lean11_cab::psf::Index, String)> {
    let psf_name = p.entries().iter().find(|e| e.name.to_ascii_lowercase().ends_with(".psf")).map(|e| e.name.clone()).ok_or_else(|| anyhow::anyhow!("no PSF in the package"))?;
    let meta_name = psf_name[..psf_name.len() - 4].to_string() + ".wim";
    let tmp = std::env::temp_dir().join(format!("lean11-meta-{}.wim", std::process::id()));
    p.extract(&meta_name, &tmp)?;
    let meta = lean11_cab::Package::open(&tmp);
    let xml = meta.and_then(|m| Ok(String::from_utf8(m.read("express.psf.cix.xml")?)?));
    let _ = std::fs::remove_file(&tmp);
    Ok((lean11_cab::psf::parse_index(&xml?)?, psf_name))
}

/// A stored WinSxS delta: 4-byte checksum, then the PA30/PA31 delta.
fn sxs_delta(b: &[u8]) -> Result<&[u8]> {
    match b.get(4..8) {
        Some(m) if m == b"PA30" || m == b"PA31" => Ok(&b[4..]),
        _ => anyhow::bail!("not a WinSxS delta"),
    }
}

fn update_hydrate_test(
    wim: &std::path::Path,
    index: u32,
    pkg: &std::path::Path,
    limit: usize,
    dump: Option<&std::path::Path>,
    checkpoint: Option<&std::path::Path>,
    plan_dir: Option<&std::path::Path>,
) -> Result<()> {
    // planned components (deployments.txt, components.txt of update-plan): key -> state
    let plan: Option<std::collections::HashMap<String, String>> = match plan_dir {
        Some(d) => {
            let mut m = std::collections::HashMap::new();
            for f in ["deployments.txt", "components.txt"] {
                for line in std::fs::read_to_string(d.join(f))?.lines() {
                    let mut it = line.split('\t');
                    if let (Some(k), Some(st)) = (it.next(), it.next()) {
                        m.insert(k.to_ascii_lowercase(), st.to_string());
                    }
                }
            }
            Some(m)
        }
        None => None,
    };
    use sha2::{Digest, Sha256};
    let p = lean11_cab::Package::open(pkg)?;
    let (idx, psf_name) = load_psf(&p)?;
    let w = lean11_wim::native::Wim::open(wim)?;
    let files: std::collections::HashMap<String, lean11_wim::native::FileEntry> =
        lean11_wim::native::files(&w, index)?.into_iter().filter(|f| f.path.to_ascii_lowercase().starts_with("windows/winsxs/")).map(|f| (f.path.to_ascii_lowercase(), f)).collect();
    let view = w.view()?;
    let (mut ok, mut bad, mut skipped) = (0usize, 0usize, 0usize);
    let mut errors: Vec<String> = Vec::new();
    let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
    let mut case = 0usize;
    for f in &idx.files {
        let (comp, kind, name) = f.parts();
        if kind != Some("f") {
            continue;
        }
        let base = format!("windows/winsxs/{}/", comp.to_ascii_lowercase());
        let (Some(full), Some(r)) = (files.get(&format!("{base}{}", name.to_ascii_lowercase().replace('\\', "/"))), files.get(&format!("{base}r/{}", name.to_ascii_lowercase().replace('\\', "/")))) else {
            skipped += 1;
            continue;
        };
        let full_b = lean11_wim::native::read_file(&view, full)?;
        let r_b = lean11_wim::native::read_file(&view, r)?;
        let fd = lean11_cab::psf::content(f, &p.read_range(&psf_name, f.source.offset..f.source.offset + f.source.length)?)?;
        let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let res = (|| -> Result<bool> {
            let plain = lean11_cab::sxs::plain(&full_b)?;
            let full_b = plain.as_ref();
            let base_b = msdelta::pa30::apply(full_b, sxs_delta(&r_b)?).map_err(|e| anyhow::anyhow!("r: {e:?}"))?;
            let new_b = msdelta::pa30::apply(&base_b, sxs_delta(&fd)?).map_err(|e| anyhow::anyhow!("f: {e:?}"))?;
            Ok(Sha256::digest(&new_b) == Sha256::digest(full_b))
        })();
        let kind_of = |e: &str| {
            let step = if e.starts_with("r:") { "r" } else if e.starts_with("f:") { "f" } else { "?" };
            let what = e.split_once(": ").map(|x| x.1).unwrap_or(e).split([' ', '(', '{']).next().unwrap_or("").to_string();
            format!("{step} {what}")
        };
        match &res {
            Ok(true) => *kinds.entry(format!("ok .{ext}")).or_default() += 1,
            Ok(false) => *kinds.entry(format!("differs .{ext}")).or_default() += 1,
            Err(e) => *kinds.entry(format!("{} .{ext}", kind_of(&format!("{e:#}")))).or_default() += 1,
        }
        if !matches!(res, Ok(true)) && let Some(d) = dump {
            let c = d.join(format!("{case:05}"));
            std::fs::create_dir_all(&c)?;
            let plain = lean11_cab::sxs::plain(&full_b)?;
            std::fs::write(c.join("full"), plain.as_ref())?;
            if let Ok(base) = msdelta::pa30::apply(plain.as_ref(), sxs_delta(&r_b).unwrap_or(&r_b)) {
                std::fs::write(c.join("base"), base)?;
            }
            std::fs::write(c.join("r.delta"), sxs_delta(&r_b).unwrap_or(&r_b))?;
            std::fs::write(c.join("f.delta"), sxs_delta(&fd).unwrap_or(&fd))?;
            std::fs::write(c.join("name.txt"), format!("{}\n{}\n", f.name, res.as_ref().err().map(|e| format!("{e:#}")).unwrap_or_else(|| "differs".into())))?;
            case += 1;
        }
        match res {
            Ok(true) => ok += 1,
            Ok(false) => {
                bad += 1;
                if errors.len() < 8 {
                    errors.push(format!("{}: result differs", f.name));
                }
            }
            Err(e) => {
                bad += 1;
                if errors.len() < 8 {
                    errors.push(format!("{}: {e:#}", f.name));
                }
            }
        }
        if limit > 0 && ok + bad >= limit {
            break;
        }
    }
    for e in &errors {
        eprintln!("  {e}");
    }
    for (k, n) in &kinds {
        println!("{n:>7}  {k}");
    }
    println!("f-deltas against the image's own version: {ok} ok, {bad} failed, {skipped} without that version or r-delta in the image");
    let cp = match checkpoint {
        Some(c) => {
            let cp = lean11_cab::Package::open(c)?;
            let (cidx, cname) = load_psf(&cp)?;
            Some((cp, cidx, cname))
        }
        None => None,
    };
    hydrate_other_versions(&p, &idx, &psf_name, &files, &view, limit, cp.as_ref(), dump, plan.as_ref())?;
    Ok(())
}

/// Component key of a WinSxS directory name without version and trailing hash:
/// `amd64_name_31bf3856ad364e35_10.0.26100.1882_none_b0f6…` -> `amd64_name_31bf3856ad364e35_none`.
fn sxs_component_key(dir: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = dir.split('_').collect();
    if parts.len() < 6 {
        return None;
    }
    let n = parts.len();
    let version = parts[n - 3].to_string();
    let key = format!("{}_{}", parts[..n - 3].join("_"), parts[n - 2]);
    Some((key.to_ascii_lowercase(), version))
}

/// Second hydration phase: f-deltas of components the image does not carry in that version.
/// Base candidates in order: r(installed file) (RTM base), the installed file itself (no r-delta),
/// the checkpoint's f-delta applied to the RTM base, an empty source (new component/file).
/// The f-delta's source and target hashes decide.
#[allow(clippy::too_many_arguments)]
fn hydrate_other_versions(
    p: &lean11_cab::Package,
    idx: &lean11_cab::psf::Index,
    psf_name: &str,
    files: &std::collections::HashMap<String, lean11_wim::native::FileEntry>,
    view: &lean11_wim::native::WimView,
    limit: usize,
    checkpoint: Option<&(lean11_cab::Package, lean11_cab::psf::Index, String)>,
    dump: Option<&std::path::Path>,
    plan: Option<&std::collections::HashMap<String, String>>,
) -> Result<()> {
    let mut not_planned = 0usize;
    if let Some(pl) = plan {
        // planned components with payload in the package, and which of them carry no f-delta at all
        let mut with_payload: std::collections::HashSet<String> = Default::default();
        for f in &idx.files {
            with_payload.insert(f.parts().0.to_ascii_lowercase());
        }
        let planned_payload = pl.keys().filter(|k| with_payload.contains(*k)).count();
        println!("plan: {} components, {} with payload in the package", pl.len(), planned_payload);
    }
    // key -> installed component dirs (lower case)
    let mut installed: std::collections::HashMap<String, Vec<String>> = Default::default();
    for path in files.keys() {
        let Some(rest) = path.strip_prefix("windows/winsxs/") else { continue };
        let Some((dir, _)) = rest.split_once('/') else { continue };
        if let Some((key, _)) = sxs_component_key(dir) {
            let v = installed.entry(key).or_default();
            if !v.iter().any(|d| d == dir) {
                v.push(dir.to_string());
            }
        }
    }
    // (files is a HashMap: a fixed order keeps runs comparable)
    for v in installed.values_mut() {
        v.sort();
    }
    // checkpoint f-deltas by (component key, file name)
    let mut cp_f: std::collections::HashMap<(String, String), &lean11_cab::psf::IndexedFile> = Default::default();
    if let Some((_, cidx, _)) = checkpoint {
        for f in &cidx.files {
            let (comp, kind, name) = f.parts();
            if kind == Some("f") && let Some((key, _)) = sxs_component_key(&comp.to_ascii_lowercase()) {
                cp_f.insert((key, name.to_ascii_lowercase().replace('\\', "/")), f);
            }
        }
    }
    // n-entries (full file as delta against nothing) by (component key, file name)
    let mut n_by_key: std::collections::HashMap<(String, String), Vec<&lean11_cab::psf::IndexedFile>> = Default::default();
    for f in &idx.files {
        let (comp, kind, name) = f.parts();
        if kind == Some("n") && let Some((key, _)) = sxs_component_key(&comp.to_ascii_lowercase()) {
            n_by_key.entry((key, name.to_ascii_lowercase().replace('\\', "/"))).or_default().push(f);
        }
    }
    let n_count = n_by_key.values().map(|v| v.len()).sum::<usize>();
    // image languages: language fields of installed component dirs
    let mut langs: std::collections::BTreeSet<String> = Default::default();
    for dirs in installed.values() {
        for d in dirs {
            let parts: Vec<&str> = d.split('_').collect();
            if parts.len() >= 6 {
                langs.insert(parts[parts.len() - 2].to_string());
            }
        }
    }
    println!("image languages: {langs:?}");
    let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
    let mut errors: Vec<String> = Vec::new();
    let (mut ok, mut bad, mut same) = (0usize, 0usize, 0usize);
    let mut case = 0usize;
    for f in &idx.files {
        let (comp, kind, name) = f.parts();
        if kind != Some("f") {
            continue;
        }
        let comp_l = comp.to_ascii_lowercase();
        // image paths use '/', package names '\' for subdirectories (f\amd64\tsprint.dll)
        let name_l = name.to_ascii_lowercase().replace('\\', "/");
        if files.contains_key(&format!("windows/winsxs/{comp_l}/{name_l}")) {
            same += 1; // covered by phase 1
            continue;
        }
        if plan.is_some_and(|pl| !pl.contains_key(&comp_l)) {
            not_planned += 1;
            continue;
        }
        let key = sxs_component_key(&comp_l).map(|k| k.0).unwrap_or_default();
        let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let fd = lean11_cab::psf::content(f, &p.read_range(psf_name, f.source.offset..f.source.offset + f.source.length)?)?;
        let fd = sxs_delta(&fd)?.to_vec();
        // installed file + optional r-delta
        // every installed version of the component that carries the file
        let insts: Vec<_> = installed.get(&key).map(|dirs| {
            dirs.iter().filter_map(|d| files.get(&format!("windows/winsxs/{d}/{name_l}")).map(|full| (full, files.get(&format!("windows/winsxs/{d}/r/{name_l}"))))).collect()
        }).unwrap_or_default();
        let inst = insts.first().copied();
        let lang = comp_l.split('_').rev().nth(1).unwrap_or("").to_string();
        let foreign_lang = !langs.contains(&lang);
        let situation = match (installed.contains_key(&key), inst) {
            (false, _) if foreign_lang => "component not installed, foreign language",
            (false, _) => "component not installed",
            (true, None) => "file not in installed version",
            (true, Some((_, None))) => "installed without r",
            (true, Some((_, Some(_)))) => "installed with r",
        };
        let mut rtm: Option<Vec<u8>> = None;
        let mut candidates: Vec<(&str, Vec<u8>)> = Vec::new();
        for (full, r) in &insts {
            let full_b = lean11_wim::native::read_file(view, full)?;
            let plain = lean11_cab::sxs::plain(&full_b)?.into_owned();
            match r {
                Some(r) => {
                    let r_b = lean11_wim::native::read_file(view, r)?;
                    if let Ok(base) = msdelta::pa30::apply(&plain, sxs_delta(&r_b)?) {
                        rtm.get_or_insert_with(|| base.clone());
                        candidates.push(("rtm", base));
                    }
                }
                None => {
                    rtm.get_or_insert_with(|| plain.clone());
                    candidates.push(("installed", plain));
                }
            }
        }
        if let Some((cp, _, cname)) = checkpoint
            && let Some(cf) = cp_f.get(&(key.clone(), name_l.clone()))
        {
            let cd = lean11_cab::psf::content(cf, &cp.read_range(cname, cf.source.offset..cf.source.offset + cf.source.length)?)?;
            let empty: Vec<u8> = Vec::new();
            let start = rtm.as_ref().unwrap_or(&empty);
            match msdelta::pa30::apply(start, sxs_delta(&cd)?) {
                Ok(mid) => candidates.push((if rtm.is_some() { "checkpoint" } else { "checkpoint from empty" }, mid)),
                Err(e) => {
                    *kinds.entry(format!("checkpoint f fails [{situation}]: {}", format!("{e:?}").split([' ', '(', '{']).next().unwrap_or(""))).or_default() += 1;
                }
            }
        } else if checkpoint.is_some() && rtm.is_none() {
            *kinds.entry(format!("no checkpoint f [{situation}]")).or_default() += 1;
        }
        candidates.push(("empty", Vec::new()));
        // full file of another version of this component (n-entry): the base of post-RTM components
        if let Some(nfs) = n_by_key.get(&(key.clone(), name_l.clone())) {
            for nf in nfs {
                let nd = lean11_cab::psf::content(nf, &p.read_range(psf_name, nf.source.offset..nf.source.offset + nf.source.length)?)?;
                if let Ok(full) = msdelta::pa30::apply(&[], sxs_delta(&nd)?) {
                    candidates.push(("n-entry", full));
                }
            }
        }
        let mut outcome: Result<&str, String> = Err("no base".into());
        let mut last_err = String::new();
        for (label, base) in &candidates {
            match msdelta::pa30::apply(base, &fd) {
                Ok(_) => {
                    outcome = Ok(label);
                    break;
                }
                Err(msdelta::Error::SourceHashMismatch { .. }) => last_err = "SourceHashMismatch".into(),
                Err(e) => {
                    last_err = format!("{e:?}").split([' ', '(', '{']).next().unwrap_or("").to_string();
                    // the source matched but the decode failed: keep the case
                    if let Some(d) = dump {
                        let c = d.join(format!("p2-{case:05}"));
                        std::fs::create_dir_all(&c)?;
                        std::fs::write(c.join("base"), base)?;
                        std::fs::write(c.join("f.delta"), &fd)?;
                        std::fs::write(c.join("name.txt"), format!("{}\n{label}: {e:?}\n", f.name))?;
                        case += 1;
                    }
                    break;
                }
            }
        }
        match outcome {
            Ok(label) => {
                ok += 1;
                *kinds.entry(format!("ok [{situation}] base={label}")).or_default() += 1;
            }
            Err(_) => {
                bad += 1;
                *kinds.entry(format!("FAIL [{situation}] {last_err} .{ext}")).or_default() += 1;
                if errors.len() < 8 || situation.starts_with("installed") || (situation == "file not in installed version" && errors.len() < 40) {
                    let dirs = installed.get(&key).map(|v| v.join(",")).unwrap_or_default();
                    errors.push(format!("[{situation}] {}: {last_err} installed={dirs}", f.name));
                }
            }
        }
        if limit > 0 && ok + bad >= limit {
            break;
        }
    }
    for e in &errors {
        eprintln!("  {e}");
    }
    for (k, n) in &kinds {
        println!("{n:>7}  {k}");
    }
    println!("phase 2 (f-deltas without the same version in the image): {ok} ok, {bad} failed; {same} same version (phase 1); {not_planned} of components not planned; package has {n_count} n-entries");
    Ok(())
}

fn updates_cmd(cmd: UpdatesCmd) -> Result<()> {
    let line_arch = |build: &str, arch: &Option<String>| -> Result<(u32, lean11_updates::Arch)> {
        let line = lean11_updates::build_line(build).ok_or_else(|| anyhow::anyhow!("{build} is no Windows build (e.g. 26300 or 10.0.26300.9457)"))?;
        let arch = arch.as_deref().map(lean11_updates::Arch::parse).transpose()?.unwrap_or(lean11_updates::Arch::X64);
        Ok((line, arch))
    };
    match cmd {
        UpdatesCmd::List { build, arch, json } => {
            let (line, arch) = line_arch(&build, &arch)?;
            if json {
                let set = lean11_updates::resolve(line, arch, &mut |m| eprintln!("{m}"))?;
                println!("{}", serde_json::to_string_pretty(&set)?);
                return Ok(());
            }
            let p = lean11_updates::preview(line, arch, &|_| true, &mut |m| eprintln!("{m}"))?;
            for l in p.lines() {
                println!("{l}");
            }
            let set = &p.set;
            for f in &set.files {
                println!("  {:<10} {}  {}", f.kb, f.date, f.file_name);
            }
            for n in &set.notes {
                println!("note: {n}");
            }
            Ok(())
        }
        UpdatesCmd::Download { build, arch } => {
            let (line, arch) = line_arch(&build, &arch)?;
            let mut last = std::time::Instant::now();
            let (set, dir) = lean11_updates::fetch(
                line,
                arch,
                &|_| true,
                &mut |m| eprintln!("{m}"),
                &mut |name, done, total| {
                    if last.elapsed().as_secs() >= 5 || total == Some(done) {
                        last = std::time::Instant::now();
                        match total {
                            Some(t) if t > 0 => eprintln!("   {name}: {} of {} MiB ({} %)", done >> 20, t >> 20, done * 100 / t),
                            _ => eprintln!("   {name}: {} MiB", done >> 20),
                        }
                    }
                },
                None,
            )?;
            println!("{} ({} files, {} MiB) for build {}", dir.display(), set.files.len(), set.total_size(&dir) >> 20, set.target_build);
            Ok(())
        }
    }
}

fn drivers_cmd(paths: &[PathBuf], arch: &str, virtio: Option<&str>, work: Option<PathBuf>, json: bool, strict: bool) -> Result<()> {
    use lean11_core::drivers;
    let arch = drivers::Arch::parse(arch)?;
    let (job, temp) = match work {
        Some(w) => (w, false),
        None => (std::env::temp_dir().join(format!("lean11-drivers-{}", uuid::Uuid::new_v4())), true),
    };
    let virtio_dir = PathBuf::from(format!("{}-virtio", job.display()));
    let res = (|| -> Result<()> {
        let mut paths = paths.to_vec();
        if let Some(v) = virtio {
            let prep = lean11_core::virtio::prepare(v, None, &[], arch, &virtio_dir, &mut |m| eprintln!("{}", drivers::printable(m)))?;
            eprintln!("virtio-win {} sha256 {} ({})", prep.version, prep.sha256, prep.source);
            paths.push(prep.drivers);
        }
        let snap = drivers::collect(&paths, &job, drivers::Limits::default(), &mut |m| eprintln!("{}", drivers::printable(m)))?;
        let pr = drivers::printable;
        let (mut pkgs, skipped) = drivers::scan(&snap, arch);
        drivers::check_signatures(&snap, &mut pkgs, lean11_sign::unix_now());
        let bad: Vec<&drivers::Package> = pkgs
            .iter()
            .filter(|p| p.signature.as_ref().is_some_and(|s| matches!(s.status, lean11_sign::Status::Unsigned | lean11_sign::Status::Invalid)))
            .collect();
        if json {
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "arch": arch, "packages": pkgs, "skipped": skipped, "notes": snap.notes }))?);
        } else {
            for n in &snap.notes {
                println!("note: {}", pr(n));
            }
            println!("{} package(s) for {}:", pkgs.len(), arch.name());
            for p in &pkgs {
                let sig = p.signature.as_ref();
                let status = sig.map(|s| s.status.label()).unwrap_or("not checked");
                println!("  {:<14} {:<28} {:<34} {:>3} dev  {}", pr(&p.class), pr(&p.provider), pr(&p.driver_ver), p.devices, pr(&p.inf));
                let mut line = format!("      signature: {status}");
                if let Some(s) = sig {
                    if let Some(si) = &s.signature {
                        line.push_str(&format!(" by {} (root {})", pr(&si.signer), pr(&si.chain.root)));
                        match &si.timestamp {
                            Some(t) => line.push_str(&format!(", timestamp {}", t.time_text)),
                            None => line.push_str(", no timestamp"),
                        }
                    }
                    if let Some(r) = &s.reason {
                        line.push_str(&format!(": {}", pr(r)));
                    }
                }
                println!("{line}");
                if let Some(s) = sig {
                    for f in s.files.iter().filter(|f| !f.ok) {
                        println!("      not in catalog: {} ({})", pr(&f.path), pr(f.detail.as_deref().unwrap_or("")));
                    }
                    for w in &s.weak {
                        println!("      weak: {}", pr(w));
                    }
                }
                for w in &p.warnings {
                    println!("      warning: {}", pr(w));
                }
            }
            if !skipped.is_empty() {
                println!("{} INF(s) skipped:", skipped.len());
                for s in &skipped {
                    println!("  {}: {}", pr(&s.inf), pr(&s.reason));
                }
            }
            if !bad.is_empty() {
                println!(
                    "{} package(s) unsigned or with an invalid signature: with Secure Boot on their driver loads only \
                     if its own files carry a Microsoft signature; revocation is not checked",
                    bad.len()
                );
            }
        }
        if strict && !bad.is_empty() {
            anyhow::bail!("--strict-signatures: {} package(s) unsigned or with an invalid signature", bad.len());
        }
        Ok(())
    })();
    if temp {
        std::fs::remove_dir_all(&job).ok();
        std::fs::remove_dir_all(&virtio_dir).ok();
    }
    // error texts may quote names from the packages
    res.map_err(|e| anyhow::anyhow!(drivers::printable(&format!("{e:#}"))))
}

fn software_cmd(cmd: SoftwareCmd) -> Result<()> {
    use lean11_core::software;
    match cmd {
        SoftwareCmd::List { json } => {
            if json {
                println!("{}", serde_json::to_string_pretty(software::catalog())?);
            } else {
                for p in software::catalog() {
                    println!("{:<12} {:<20} {}", p.id, p.category, p.name);
                }
            }
        }
        SoftwareCmd::Resolve { ids, winget, arch, lang } => {
            let winget: Vec<String> = winget.iter().map(|w| w.trim().to_string()).collect();
            software::validate_winget(&winget)?;
            let list: Vec<&software::Program> = match ids {
                Some(s) => s.split(',').map(|id| software::program(id.trim()).ok_or_else(|| anyhow::anyhow!("unknown software {id}"))).collect::<Result<_>>()?,
                None if winget.is_empty() => software::catalog().iter().collect(),
                None => Vec::new(),
            };
            // the winget index only when a winget package is listed
            let index = if !winget.is_empty() || list.iter().any(|p| p.kind == software::ProgramKind::Winget) {
                Some(lean11_msdl::winget::Index::load(&mut |m| eprintln!("{m}"))?)
            } else {
                None
            };
            let mut failed = 0;
            for p in list {
                if p.kind == software::ProgramKind::Scoop {
                    println!("{:<12} script  {}", p.id, software::SCOOP_INSTALLER_URL);
                    continue;
                }
                if p.kind == software::ProgramKind::Github {
                    match lean11_msdl::github::resolve(&p.github, &p.asset, &p.name, &p.args) {
                        Ok(i) => println!("{:<12} {} {} [github] {}\n             args: {}  sha256 {}", p.id, p.github, i.version, i.url, i.args, i.sha256),
                        Err(e) => {
                            failed += 1;
                            println!("{:<12} ERROR {e:#}", p.id)
                        }
                    }
                    continue;
                }
                let ids: Vec<&str> = p.winget.iter().map(String::as_str).collect();
                let Some(index) = &index else { continue };
                match lean11_msdl::winget::resolve(index, &ids, &arch, &lang) {
                    Ok(i) => {
                        println!("{:<12} {} {} [{} {}] {}\n             args: {}  sha256 {}", p.id, i.id, i.version, i.kind, i.architecture, i.url, i.args, i.sha256);
                        failed += print_winget_dependencies(index, &i, &arch, &lang);
                    }
                    Err(e) => {
                        failed += 1;
                        println!("{:<12} ERROR {e:#}", p.id)
                    }
                }
            }
            for w in &winget {
                let Some(index) = &index else { continue };
                if let Some(p) = software::catalog().iter().find(|p| p.winget.iter().any(|c| c.eq_ignore_ascii_case(w))) {
                    println!("{w}: in the catalog as {} (--software {})", p.name, p.id);
                }
                match lean11_msdl::winget::resolve(index, &[w.as_str()], &arch, &lang) {
                    Ok(i) => {
                        println!("{} {} {} [{} {}] {}\n             args: {}  sha256 {}", i.id, i.name, i.version, i.kind, i.architecture, i.url, i.args, i.sha256);
                        failed += print_winget_dependencies(index, &i, &arch, &lang);
                    }
                    Err(e) => {
                        failed += 1;
                        println!("{w} ERROR {e:#}")
                    }
                }
            }
            if failed > 0 {
                anyhow::bail!("{failed} programs could not be resolved");
            }
        }
    }
    Ok(())
}

/// Prints what a resolved winget installer needs (resolving each dependency and checking its minimum
/// version, as a build does) and returns how many of them fail.
fn print_winget_dependencies(index: &lean11_msdl::winget::Index, ins: &lean11_msdl::winget::Installer, arch: &str, lang: &str) -> usize {
    let mut failed = 0;
    for note in &ins.notes {
        println!("             note: needs {note}");
    }
    for d in &ins.dependencies {
        let min = d.min_version.as_deref().map(|m| format!(" >= {m}")).unwrap_or_default();
        let checked = lean11_core::software::check_winget_id(&d.id).and_then(|_| lean11_msdl::winget::resolve(index, &[d.id.as_str()], arch, lang));
        match checked {
            Ok(r) if d.min_version.as_deref().is_some_and(|m| lean11_msdl::winget::version_cmp(&r.version, m) == std::cmp::Ordering::Less) => {
                failed += 1;
                println!("             needs {}{min}: ERROR the winget catalog has {} only", d.id, r.version);
            }
            Ok(r) => {
                println!("             needs {}{min}: {} [{} {}], installed first", d.id, r.version, r.kind, r.architecture);
                for second in &r.dependencies {
                    println!("               warning: {} needs {} too, lean11 adds dependencies one level deep only", r.id, second.id);
                }
            }
            Err(e) => {
                failed += 1;
                println!("             needs {}{min}: ERROR {e:#}", d.id);
            }
        }
    }
    failed
}

fn privacy_cmd(cmd: PrivacyCmd) -> Result<()> {
    use lean11_core::privacy;
    let pick = |which: &str| -> Result<Vec<&'static privacy::Setting>> {
        let ids = if matches!(which, "recommended" | "strict") {
            privacy::preset(which)?
        } else if which == "all" {
            privacy::catalog().setting.iter().map(|s| s.id.clone()).collect()
        } else {
            which.split(',').map(str::to_string).collect()
        };
        ids.iter().map(|id| privacy::setting(id).ok_or_else(|| anyhow::anyhow!("unknown privacy setting {id}"))).collect()
    };
    match cmd {
        PrivacyCmd::List { preset, json } => {
            let list = pick(preset.as_deref().unwrap_or("all"))?;
            if json {
                let v: Vec<_> = list
                    .iter()
                    .map(|s| serde_json::json!({"id": s.id, "category": privacy::category_path(&s.category), "level": s.level, "title": s.title,
                        "description": s.description, "sources": s.sources, "verified": s.verified, "hidden_if": s.hidden_if, "conflicts": s.conflicts,
                        "rating": lean11_core::knowledge::privacy_rating(s)}))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                let mut last = String::new();
                for s in &list {
                    let cat = privacy::category_path(&s.category);
                    if cat != last {
                        println!("\n{cat}");
                        last = cat;
                    }
                    let lvl = format!("{:?}", s.level).to_lowercase();
                    println!("  {:<12} {:<44} {}", lvl, s.id, s.title);
                }
                eprintln!("\n{} settings", list.len());
            }
        }
        PrivacyCmd::Verify { image, all, json, catalog, admx_dirs } => {
            let draft = catalog.map(|p| std::fs::read_to_string(&p).map_err(anyhow::Error::from).and_then(|t| privacy::parse_catalog(&t))).transpose()?;
            let list: Vec<&privacy::Setting> = match &draft {
                Some(c) => c.setting.iter().collect(),
                None => pick("all")?,
            };
            let found = privacy::verify(&image, &list, &admx_dirs)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&found)?);
            } else {
                for f in found.iter().filter(|f| all || !matches!(f.status, "ok" | "info")) {
                    println!("{:<13} {:<40} {}\n              {}", f.status, f.setting, f.op, f.detail);
                }
            }
            let mut counts = std::collections::BTreeMap::new();
            for f in &found {
                *counts.entry(f.status).or_insert(0) += 1;
            }
            eprintln!("{} ops: {counts:?}", found.len());
        }
        PrivacyCmd::Admx { image, pattern, admx_dirs } => {
            let mut pol = lean11_core::admx::Policies::load(&image)?;
            for d in &admx_dirs {
                pol.add_dir(d)?;
            }
            let pat = pattern.to_lowercase();
            let mut rows: Vec<String> = Vec::new();
            for ((key, name), vals) in &pol.values {
                for v in vals {
                    let line = format!("{key}!{name}  [{}] {} \"{}\" {:?}", v.class, v.policy, v.display, v.allowed);
                    if line.to_lowercase().contains(&pat) {
                        rows.push(line);
                    }
                }
            }
            rows.sort();
            for r in &rows {
                println!("{r}");
            }
            eprintln!("{} matches in {} ADMX files", rows.len(), pol.files);
        }
        PrivacyCmd::CheckScript { which } => print!("{}", privacy::check_script(&pick(&which)?)),
        PrivacyCmd::AfterSetupScript { which } => print!("{}", privacy::after_setup_script(&pick(&which)?).unwrap_or_default()),
    }
    Ok(())
}

fn inventory_cmd(source: PathBuf, edition: Option<String>, kind: Option<String>, json: bool, work: Option<PathBuf>) -> Result<()> {
    use lean11_core::inventory;
    let filter: Option<inventory::Kind> = kind.map(|k| k.parse()).transpose()?;
    let work = work.unwrap_or_else(|| source.parent().unwrap_or(std::path::Path::new(".")).to_path_buf());
    let items = inventory::read_source(&source, edition.as_deref(), &work, &mut |l| eprintln!("{l}"))?;
    let items: Vec<_> = items.into_iter().filter(|i| filter.is_none_or(|k| i.kind == k)).collect();
    if json {
        // each item with its knowledge entry (rating, what, effect, verified), if there is one
        let v: Vec<serde_json::Value> = items
            .iter()
            .map(|i| {
                let mut o = serde_json::to_value(i).unwrap_or_default();
                if let (Some(e), Some(m)) = (lean11_core::knowledge::item(i), o.as_object_mut()) {
                    m.insert("rating".into(), serde_json::json!(e.rating));
                    m.insert("what".into(), serde_json::json!(e.what));
                    m.insert("effect".into(), serde_json::json!(e.effect));
                    m.insert("verified_rating".into(), serde_json::json!(e.verified));
                }
                o
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        for i in &items {
            let r = lean11_core::knowledge::item(i).map(|e| e.rating.label()).unwrap_or("-");
            println!("{:<17} {} {:<8} {:<60} {}  [{}]", format!("{:?}", i.kind), if i.protected { "P" } else { " " }, r, i.label(), i.identity, i.detail);
        }
        eprintln!("{} items (P = protected; rating safe/limited/breaks, - = not rated)", items.len());
    }
    Ok(())
}

fn info(source: PathBuf) -> Result<()> {
    let images = if source.is_dir() {
        let wim = lean11_wim::resolve_ci_user(&source, "sources/install.wim").or_else(|| lean11_wim::resolve_ci_user(&source, "sources/install.esd"))
            .ok_or_else(|| anyhow::anyhow!("no sources/install.wim|esd"))?;
        lean11_wim::info(&wim)?
    } else if source.extension().is_some_and(|e| e.eq_ignore_ascii_case("iso")) {
        let r = lean11_iso::UdfReader::open(&source)?;
        let e = r.find("sources/install.wim")?.or(r.find("sources/install.esd")?).ok_or_else(|| anyhow::anyhow!("no install image in ISO"))?;
        lean11_wim::info_from_header(&mut |o, l| r.read_range(&e, o, l))?
    } else {
        lean11_wim::info(&source)?
    };
    for i in images {
        println!("[{}] {}  ({}, {}, {}, {:.1} GiB)", i.index, i.name, i.edition_id, i.arch(), i.version(), i.total_bytes as f64 / 1073741824.0);
    }
    Ok(())
}
