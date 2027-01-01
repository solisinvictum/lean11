//! The build pipeline: media → working image → removals and settings → compression → boot image → ISO.
//!
//! Each finished stage is recorded in `job.json`, so an interrupted build resumes after the last
//! completed stage (`lean11 build --resume <job dir>`).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use lean11_hive::{Hive, RegData};
use lean11_wim::{Compression, ImageInfo, Mount};

use crate::catalog::{self, Hive as H, Kind, Mode, RegOp, Value};
use crate::iso_output;
use crate::ssh;
use crate::{appx, cbs, inventory, offline, unattend};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recipe {
    /// Windows ISO or extracted media directory.
    pub source: PathBuf,
    /// Image index, name or edition id; default Professional.
    pub edition: Option<String>,
    pub mode: Mode,
    /// Core's irreversible removals; set by the Core preset or chosen in Custom.
    #[serde(default)]
    pub core: bool,
    /// Selected catalog option ids.
    pub options: Vec<String>,
    pub compression: Compression,
    /// Level of the final compression (1-100, wimlib's scale; none: the codec's default, 50 for
    /// recovery and fast, 100 for maximum). Lower is faster and gives a larger image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compress_level: Option<u32>,
    pub local_account: bool,
    pub compact: bool,
    /// Add an OpenSSH server and these authorized keys (built-in Administrator); one key per line.
    #[serde(default)]
    pub ssh_authorized_key: Option<String>,
    pub output: PathBuf,
    pub label: Option<String>,
    /// UEFI boot without "press any key".
    pub no_prompt: bool,
    pub keep_work: bool,
    /// Do not stage sources\sxs (.NET 3.5 payload) into the output media.
    pub omit_sxs: bool,
    /// Turn on .NET Framework 3.5 (NetFx3) in the image from the source's sources\sxs CAB, before the
    /// updates (#22).
    #[serde(default)]
    pub netfx3: bool,
    /// Remove offline caches, archived logs and crash reports.
    #[serde(default)]
    pub remove_redundant_data: bool,
    /// Custom-mode expert actions on inventory items.
    #[serde(default)]
    pub actions: Vec<inventory::Action>,
    /// Turbo mode: a fast-compressed working image for Core, fast output or WinSxS actions.
    #[serde(default)]
    pub turbo: bool,
    /// The user accepted Core's loss of updates, recovery and antivirus protection.
    #[serde(default)]
    pub core_acknowledged: bool,
    /// The user accepted that expert actions can make the image unbootable.
    #[serde(default)]
    pub expert_acknowledged: bool,
    /// Selected privacy settings (ids of `data/privacy.toml`).
    #[serde(default)]
    pub privacy: Vec<String>,
    /// The custom actions come from a template made on another image: they are matched to this image's
    /// inventory by name without version (unmatched ones are skipped) instead of requiring the exact
    /// identity.
    #[serde(default)]
    pub adapt_actions: bool,
    /// Additional programs (ids of `data/software.toml`), installed at the end of setup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub software: Vec<String>,
    /// Packages from the winget catalog by id (`Publisher.Package`), installed like the catalog's programs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub winget: Vec<String>,
    /// The user accepted choices rated `breaks` (setup or Windows fails with them).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub breaking_acknowledged: bool,
    /// Only write a USB stick (the "Write USB stick" stage), no ISO file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_iso: bool,
    /// Answers for the questions Windows setup asks after the first reboot (on unless switched off).
    #[serde(default)]
    pub setup_answers: unattend::SetupAnswers,
    /// Integrate the current cumulative update (with its servicing stack) into the image (#13).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub updates: bool,
    /// Driver folders, INF files or archives to integrate (#18).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drivers: Vec<PathBuf>,
    /// Put every driver class into the setup image and WinRE too (default: storage, network and
    /// input classes only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drivers_all_images: bool,
    /// Unsigned or invalidly signed driver packages stop the build.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict_signatures: bool,
    /// virtio-win drivers for KVM/QEMU guests: `stable`, `latest` or the path of a virtio-win ISO.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio: Option<String>,
    /// Pins the virtio-win ISO (sha256, hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio_sha256: Option<String>,
    /// Guest programs with virtio (None: the default, QEMU and SPICE agents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio_tools: Option<Vec<crate::virtio::Tool>>,
    /// Installers (EXE/MSI) run silently as SYSTEM at the end of setup (#18).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installers: Vec<crate::software::InstallerSpec>,
}

impl Recipe {
    /// The driver, virtio and installer inputs (paths saved relative to the recipe, see `recipe_paths`).
    pub fn driver_inputs(&mut self) -> crate::recipe_paths::Inputs<'_> {
        crate::recipe_paths::Inputs { drivers: &mut self.drivers, virtio: &mut self.virtio, installers: &mut self.installers }
    }

    /// Reads a saved recipe: driver and installer paths resolved against its folder (paths outside it
    /// only as `allow` permits, installers checked against their sha256), acknowledgements dropped.
    pub fn load(path: &Path, allow: &crate::recipe_paths::Allow) -> Result<Recipe> {
        let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        let mut r: Recipe = serde_json::from_slice(&bytes).with_context(|| format!("{} is not a valid lean11 recipe", path.display()))?;
        crate::recipe_paths::resolve(path, r.driver_inputs(), allow)?;
        r.forget_acknowledgements();
        Ok(r)
    }

    /// Saves the recipe for a later build (owner-only file, it may hold the account password): driver and
    /// installer paths relative to its folder where they lie inside it, installers bound by sha256.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut r = self.clone();
        crate::recipe_paths::store(path, r.driver_inputs())?;
        write_private(path, &serde_json::to_vec_pretty(&r)?).with_context(|| format!("cannot write {}", path.display()))
    }

    /// Drivers to integrate (own packages or virtio-win).
    pub fn has_drivers(&self) -> bool {
        !self.drivers.is_empty() || self.virtio.is_some()
    }

    /// Whether the build stages installers for the end of setup (catalog programs, virtio guest
    /// programs, the user's installers).
    pub fn stages_software(&self) -> bool {
        !self.software.is_empty() || !self.winget.is_empty() || !self.virtio_tools().is_empty() || !self.installers.is_empty()
    }

    /// The virtio guest programs of this recipe.
    pub fn virtio_tools(&self) -> Vec<crate::virtio::Tool> {
        if self.virtio.is_none() {
            return Vec::new();
        }
        self.virtio_tools.clone().unwrap_or_else(|| crate::virtio::DEFAULT_TOOLS.to_vec())
    }

    /// Core pruning, Core registry changes and the legacy installer apply.
    pub fn is_core(&self) -> bool {
        self.core || self.mode == Mode::Core
    }

    fn has(&self, id: &str) -> bool {
        self.options.iter().any(|o| o == id)
    }

    /// Core's four parts, each also selectable on its own in Custom.
    pub fn disables_defender(&self) -> bool {
        self.is_core() || self.has("disable-defender")
    }
    /// A trimmed component store cannot take updates, so Windows Update is off with it (else it
    /// retries the same updates forever, 0x800F081F / 0x80073712).
    pub fn disables_updates(&self) -> bool {
        self.is_core() || self.has("disable-windows-update") || self.has("trim-winsxs")
    }
    /// The update roles a build with `updates` integrates (`lean11_updates::fetch` downloads only
    /// these): no Defender parts when Defender is disabled, no Safe OS update without WinRE.
    pub fn update_roles(&self) -> impl Fn(lean11_updates::Role) -> bool + use<> {
        use lean11_updates::Role;
        let (defender, winre) = (!self.disables_defender(), !self.removes_winre());
        move |r| match r {
            Role::Defender | Role::Msrt | Role::SecurityPlatform => defender,
            Role::SafeOsDynamic => winre,
            _ => true,
        }
    }

    pub fn removes_winre(&self) -> bool {
        self.is_core() || self.has("remove-winre")
    }
    pub fn trims_winsxs(&self) -> bool {
        self.is_core() || self.has("trim-winsxs")
    }

    /// The irreversible choices of this recipe ("Core" or the ids of `catalog::IRREVERSIBLE`); each
    /// needs the acknowledgement given for this build, never one saved in a recipe or template.
    pub fn irreversible_choices(&self) -> Vec<&'static str> {
        if self.is_core() {
            return vec!["Core"];
        }
        catalog::IRREVERSIBLE.iter().copied().filter(|id| self.has(id)).collect()
    }

    /// Drops the acknowledgements a loaded recipe or template carries: they were given for another
    /// build and are asked again (CLI `--accept-*`, wizard prompt).
    pub fn forget_acknowledgements(&mut self) {
        self.core_acknowledged = false;
        self.expert_acknowledged = false;
        self.breaking_acknowledged = false;
    }

    /// `trim-winsxs` turns `disable-windows-update` on (see `disables_updates`); returns whether it was added.
    pub fn imply_update_off(&mut self) -> bool {
        if self.has("trim-winsxs") && !self.has("disable-windows-update") {
            self.options.push("disable-windows-update".into());
            return true;
        }
        false
    }

    /// A preset whose removal set was changed becomes Custom, keeping Core's removals when they were on.
    pub fn normalize_mode(&mut self) {
        self.imply_update_off();
        if self.mode == Mode::Custom {
            return;
        }
        let preset: std::collections::BTreeSet<&str> = catalog::for_mode(self.mode).into_iter().collect();
        let chosen: std::collections::BTreeSet<&str> = self.options.iter().map(String::as_str).collect();
        // remote access is a Custom addition too
        if preset != chosen
            || !self.actions.is_empty()
            || (self.mode == Mode::Lean && self.core)
            || self.ssh_authorized_key.is_some()
            || !self.privacy.is_empty()
            || !self.software.is_empty()
            || !self.winget.is_empty()
        {
            self.core = self.is_core();
            self.mode = Mode::Custom;
        }
    }

    /// Checks the recipe before a build.
    pub fn validate(&self) -> Result<()> {
        if self.compression == Compression::Stored {
            bail!("Uncompressed output is not supported; choose recovery, maximum or fast compression.");
        }
        if let Some(l) = self.compress_level
            && !(1..=100).contains(&l) {
                bail!("The compression level must be between 1 and 100 (got {l}).");
            }
        if self.mode != Mode::Custom {
            let preset: std::collections::BTreeSet<&str> = catalog::for_mode(self.mode).into_iter().collect();
            let chosen: std::collections::BTreeSet<&str> = self.options.iter().map(String::as_str).collect();
            if (self.mode == Mode::Lean && self.core) || !self.actions.is_empty() || preset != chosen {
                bail!("Use Custom for changes to the Lean11 or Lean11 Core removal sets.");
            }
            if self.ssh_authorized_key.is_some() {
                bail!("The SSH server option is part of Custom.");
            }
            if !self.privacy.is_empty() {
                bail!("Privacy settings are part of Custom.");
            }
            if !self.software.is_empty() || !self.winget.is_empty() {
                bail!("Additional software is part of Custom.");
            }
        }
        crate::software::validate(&self.software)?;
        crate::software::validate_winget(&self.winget)?;
        let breaking = crate::knowledge::breaking_choices(self, None);
        if !breaking.is_empty() && !self.breaking_acknowledged {
            bail!("These choices break setup or Windows (red): {}. Accept with --accept-breaking.", breaking.join(", "));
        }
        if self.is_core() && !self.core_acknowledged {
            bail!("Core requires acknowledgement of the loss of updates, recovery and antivirus protection.");
        }
        crate::privacy::resolve(self, &mut |_| {})?;
        if self.netfx3 && self.trims_winsxs() {
            bail!(".NET Framework 3.5 cannot be combined with Core or WinSxS trimming.");
        }
        // NetFx3 leaves pending operations, which the component payload removal refuses (service_mounted)
        if self.netfx3 && self.actions.iter().any(|a| a.kind == inventory::Kind::ComponentPayload && a.mode == inventory::Mode::Remove) {
            bail!(".NET Framework 3.5 cannot be combined with removing component payloads (it leaves pending operations).");
        }
        if (self.removes_winre() || self.trims_winsxs()) && !self.core_acknowledged {
            bail!("Irreversible on the installed system, acknowledgement required (--accept-core): {}.", self.irreversible_choices().join(", "));
        }
        if !self.actions.is_empty() && !self.expert_acknowledged {
            bail!("Custom removals require acknowledgement of the risk of an unbootable image.");
        }
        self.setup_answers.validate()?;
        if let Some(k) = &self.ssh_authorized_key
            && ssh::authorized_keys(k).is_none() {
                bail!("The SSH key is not a valid OpenSSH public key (expected one key per line, e.g. 'ssh-ed25519 AAAA... comment').");
            }
        let mut seen = std::collections::HashSet::new();
        for a in &self.actions {
            if !seen.insert((a.kind, a.identity.clone())) {
                bail!("Duplicate custom image actions.");
            }
            inventory::check_action(a)?;
        }
        let mut ids = std::collections::HashSet::new();
        for id in &self.options {
            if !ids.insert(id) {
                bail!("Invalid image index or duplicate cleanup options.");
            }
            if catalog::option(id).is_none() {
                bail!("Unknown cleanup option: {id}");
            }
        }
        Ok(())
    }
}

// Older builds recorded AppX failures as warnings and could checkpoint a partial removal.
const LEGACY_APPX_WARNING: &str = "provisioned apps were not removed:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    Start,
    Media,
    Exported,
    Drivers,
    Updated,
    Serviced,
    Compressed,
    BootImage,
    Iso,
    Usb,
    Done,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub recipe: Recipe,
    pub stage: Stage,
    pub image: Option<ImageInfo>,
    pub label: String,
    pub warnings: Vec<String>,
    pub removed: Vec<String>,
    pub registry_values: usize,
    pub sha256: Option<String>,
    pub timings: Vec<(String, f64)>,
    /// Saved progress that resume verifies.
    #[serde(default)]
    pub checkpoint: Checkpoint,
    /// Operation history.
    #[serde(default)]
    pub operations: Vec<Operation>,
    /// Redundant-data outcomes.
    #[serde(default)]
    pub cleanup: Vec<offline::CleanupResult>,
    #[serde(default)]
    pub features: Vec<cbs::FeatureCheck>,
    #[serde(default)]
    pub capabilities: Vec<cbs::CapabilityCheck>,
    /// Stage the job was resumed from.
    #[serde(default)]
    pub resumed_from: Option<String>,
    /// Setup files left out of the media by omit_sxs.
    #[serde(default)]
    pub omitted_setup_bytes: u64,
    /// The working copy was discarded by `recover --discard`; logs and reports stay.
    #[serde(default)]
    pub discarded: bool,
    /// Updates integrated into the image (KB, role, build).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub updates: Vec<IntegratedUpdate>,
    /// Outcome of turning on .NET Framework 3.5 (recipe netfx3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netfx3: Option<String>,
    /// Driver packages chosen for the build and the images they went into.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drivers: Vec<IntegratedDriver>,
    /// The virtio-win ISO and guest programs taken from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio: Option<crate::virtio::Prepared>,
    /// The user's installers as checked for this build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installers: Vec<crate::software::PreparedInstaller>,
}

/// One driver package of the build.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct IntegratedDriver {
    /// INF path in the collected snapshot.
    pub inf: String,
    pub class: String,
    pub provider: String,
    pub version: String,
    /// Signature status label (signed by Microsoft, signed by a third party, unsigned, invalid).
    pub signature: String,
    /// Images it was imported into (install.wim, WinRE, boot.wim), with the published oemN.inf.
    pub images: Vec<String>,
    /// Why it was left out or what to know about it.
    pub notes: Vec<String>,
}

/// Driver classes the setup image and WinRE get without `drivers_all_images`: what setup and recovery
/// need to see disks, reach the network and take input.
pub const BOOT_DRIVER_CLASSES: &[&str] = &["SCSIAdapter", "HDC", "Net", "Keyboard", "Mouse", "HIDClass"];

/// One update the build integrated.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct IntegratedUpdate {
    pub kb: String,
    pub role: String,
    pub title: String,
    pub file: String,
    /// Build the image has afterwards, e.g. 26100.10075.
    pub build: String,
}

/// One entry of the operation history.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Operation {
    pub id: String,
    pub stage: String,
    pub title: String,
    /// Pending, Running, Completed, Skipped, Failed
    pub state: String,
    pub detail: Option<String>,
    pub duration_milliseconds: Option<f64>,
}

/// Unfinished jobs in a work directory: (job directory, stage). Their leftover mounts are released;
/// with `discard` the job directories are deleted.
pub fn recover(target: &Path, discard: bool, log: &mut dyn FnMut(&str)) -> Result<Vec<(PathBuf, String)>> {
    let is_owned = |name: &str| {
        name.strip_prefix("lean11-").is_some_and(|id| id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()))
            || name.starts_with("lean11-inventory-")
    };
    // a single job folder or a whole working directory
    let name_of = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let dirs: Vec<PathBuf> = if is_owned(&name_of(target)) {
        vec![target.to_path_buf()]
    } else {
        let mut v: Vec<PathBuf> = fs::read_dir(target)?.flatten().map(|e| e.path()).filter(|p| is_owned(&name_of(p))).collect();
        v.sort();
        v
    };
    let mut out = Vec::new();
    for dir in dirs {
        let name = name_of(&dir);
        if !dir.is_dir() || dir.symlink_metadata()?.file_type().is_symlink() {
            continue;
        }
        let inventory = name.starts_with("lean11-inventory-");
        // active jobs are refused: the owner holds the lock (taken before reading the saved state)
        let Some(_lock) = lock_dir(&dir) else {
            log(&format!("{} is in use by a running build or inventory; skipped", dir.display()));
            out.push((dir, "Active".into()));
            continue;
        };
        let mut job: Option<Job> = fs::read(dir.join("job.json")).ok().and_then(|b| serde_json::from_slice(&b).ok());
        if job.as_ref().is_some_and(|j| j.stage == Stage::Done || j.discarded) {
            continue;
        }
        for (wim, m) in [(dir.join("install-work.wim"), dir.join("mount")), (dir.join("setup/boot.wim"), dir.join("mount-boot")), (dir.join("inventory.wim"), dir.join("mount"))] {
            lean11_wim::release_stale(&wim, &m, log)?;
        }
        let stage = if inventory { "Inventory".to_string() } else { job.as_ref().map(|j| format!("{:?}", j.stage)).unwrap_or_else(|| "Start".into()) };
        if discard {
            if inventory {
                fs::remove_dir_all(&dir)?;
            } else {
                // only the working copy goes; source, logs, recipe, reports and any output stay
                for sub in ["media", "mount", "mount-boot", "setup", "compress", "install-work.wim", "source-install.wim", "source-install.esd"] {
                    let p = dir.join(sub);
                    if lean11_wim::is_mountpoint(&p) {
                        bail!("{} is still mounted", p.display());
                    }
                    if p.is_dir() {
                        fs::remove_dir_all(&p)?;
                    } else if p.exists() {
                        fs::remove_file(&p)?;
                    }
                }
                if let Some(j) = job.as_mut() {
                    j.discarded = true;
                    fs::write(dir.join("job.json"), serde_json::to_vec_pretty(j)?)?;
                }
            }
            log(&format!("discarded the working copy of {}", dir.display()));
        }
        out.push((dir, stage));
    }
    Ok(out)
}

/// Length and SHA-256 of the files a resumed job relies on.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Checkpoint {
    /// SHA-256 of the recipe without its output path: resume refuses changed removal choices.
    #[serde(default)]
    pub recipe: Option<String>,
    /// Working image after export or commit.
    pub working: Option<(u64, String)>,
    /// Staged media files (relative path → length, SHA-256); nothing else may be present.
    pub media: std::collections::BTreeMap<String, (u64, String)>,
    /// The .NET Framework 3.5 OnDemand CAB copied into the job directory (length, SHA-256).
    #[serde(default)]
    pub netfx3_cab: Option<(u64, String)>,
}

/// The .NET Framework 3.5 OnDemand CAB of the setup media (x64), and its copy in the job directory.
const NETFX3_CAB: &str = "sources/sxs/Microsoft-Windows-NetFx3-OnDemand-Package~31bf3856ad364e35~amd64~~.cab";
const NETFX3_CAB_LOCAL: &str = "netfx3-ondemand.cab";

/// .NET Framework 3.5 is built in for x64 images of the 26100 line (24H2, 25H2, 26H2), the builds the
/// DISM comparison covers (#22).
fn netfx3_supported(img: &ImageInfo) -> Result<()> {
    let build: u32 = img.build.parse().unwrap_or(0);
    if img.arch() != "x64" || !(26100..=26300).contains(&build) {
        bail!(".NET Framework 3.5 is only available for x64 images of Windows 11 24H2, 25H2 and 26H2 (this image: {} build {build}).", img.arch());
    }
    Ok(())
}

/// Windows 11 client, build 22621 or newer.
fn validate_image(img: &ImageInfo) -> Result<()> {
    let build: u32 = img.build.parse().unwrap_or(0);
    if build < 22621 {
        bail!("{} is build {build}; Windows 11 22H2 (22621) or newer is required", img.name);
    }
    if img.installation_type != "Client" && !img.installation_type.is_empty() {
        bail!("{} is a {} image; only Windows client images are supported", img.name, img.installation_type);
    }
    Ok(())
}

/// An installation-image export must contain the selected image at its new index 1.
/// Missing optional source metadata supplies no expectation; known metadata must survive.
fn validate_install_image<'a>(images: &'a [ImageInfo], expected: &ImageInfo, compare_revision: bool) -> Result<&'a ImageInfo> {
    let [actual] = images else {
        bail!("Installation image count: expected 1, found {}", images.len());
    };
    if actual.index != 1 {
        bail!("Installation image index: expected 1, found {}", actual.index);
    }
    for (field, want, got) in [
        ("build", expected.build.as_str(), actual.build.as_str()),
        ("architecture", expected.arch(), actual.arch()),
    ] {
        if want != got {
            bail!("Installation image {field}: expected {want:?}, found {got:?}");
        }
    }
    for (field, want, got) in [
        ("edition ID", &expected.edition_id, &actual.edition_id),
        ("installation type", &expected.installation_type, &actual.installation_type),
        ("product type", &expected.product_type, &actual.product_type),
        ("major version", &expected.major, &actual.major),
        ("minor version", &expected.minor, &actual.minor),
        ("default language", &expected.default_language, &actual.default_language),
    ] {
        if !want.is_empty() && want != got {
            bail!("Installation image {field}: expected {want:?}, found {got:?}");
        }
    }
    if compare_revision && !expected.service_pack_build.is_empty() && actual.service_pack_build != expected.service_pack_build {
        bail!("Installation image version revision: expected {:?}, found {:?}", expected.service_pack_build, actual.service_pack_build);
    }
    Ok(actual)
}

/// Editions of an ISO (read from the install image header, no extraction) or a media directory.
pub fn source_images(source: &Path) -> Result<Vec<ImageInfo>> {
    let images = if source.is_dir() {
        let wim = lean11_wim::resolve_ci_user(source, "sources/install.wim")
            .or_else(|| lean11_wim::resolve_ci_user(source, "sources/install.esd"))
            .ok_or_else(|| anyhow!("source has no sources/install.wim or install.esd"))?;
        lean11_wim::info(&wim)?
    } else if source.is_file() {
        let r = lean11_iso::UdfReader::open(source)?;
        let e = r
            .find("sources/install.wim")?
            .or(r.find("sources/install.esd")?)
            .ok_or_else(|| anyhow!("the ISO has no sources/install.wim or install.esd"))?;
        lean11_wim::info_from_header(&mut |o, l| r.read_range(&e, o, l))?
    } else {
        bail!("source {} not found", source.display());
    };
    if images.is_empty() {
        bail!("no images found in the source");
    }
    Ok(images)
}

/// Hash of the removal choices (everything but the output name, which a resume may change).
fn recipe_digest(r: &Recipe) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut r = r.clone();
    r.output = PathBuf::new();
    r.no_iso = false;
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&r)?)))
}

/// Exclusive lock on an owned folder (`job.lock`); `None` while another process holds it.
pub fn lock_dir(dir: &Path) -> Option<fs::File> {
    let lock = fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("job.lock")).ok()?;
    lock.try_lock().ok().map(|()| lock)
}

use lean11_wim::platform::FsKind;

/// (file-system kind, bytes available) of the file system holding `p`.
fn fs_info(p: &Path) -> Result<(FsKind, u64)> {
    lean11_wim::platform::fs_info(p).with_context(|| format!("cannot inspect {}", p.display()))
}

const GIB: u64 = 1 << 30;

/// Host checks: workspace on a file system that can hold WIM staging data and enough free
/// space, output not on FAT32 and at least 12 GiB free on another drive.
fn check_host(work: &Path, output: &Path, required: u64) -> Result<()> {
    let (wtype, wfree) = fs_info(work)?;
    if wtype != FsKind::Other {
        bail!("The workspace cannot be on FAT or exFAT: image extraction needs hard links and files over 4 GiB.");
    }
    if wfree < required {
        bail!("The workspace needs at least {} GiB free for this image.", required.div_ceil(GIB));
    }
    if let Some(max) = name_limit(work) {
        bail!(
            "The workspace file system only allows file names up to {max} characters, but Windows images contain names up to {NAME_MAX}. \
             This is typical for an encrypted home folder (eCryptfs allows 143). \
             Choose a workspace on another file system (--work, or \"Working directory\" in the TUI settings), e.g. /var/tmp or an unencrypted drive."
        );
    }
    let out_dir = std::path::absolute(output)?.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
    let (otype, ofree) = fs_info(&out_dir)?;
    if otype == FsKind::Fat {
        bail!("The output drive cannot be FAT32; Windows ISOs commonly exceed its 4 GiB limit.");
    }
    let same = lean11_wim::platform::volume_id(work).is_some() && lean11_wim::platform::volume_id(work) == lean11_wim::platform::volume_id(&out_dir);
    if !same && ofree < 12 * GIB {
        bail!("The output drive needs at least 12 GiB free.");
    }
    Ok(())
}

/// Longest file name component Windows images use (NTFS limit).
const NAME_MAX: usize = 255;

/// `Some(longest accepted length)` when `dir` rejects file names of `NAME_MAX` characters
/// (eCryptfs with encrypted names stops at 143); `None` when they fit or the probe is inconclusive.
fn name_limit(dir: &Path) -> Option<usize> {
    let fits = |n: usize| -> Option<bool> {
        let mut name = format!(".lean11-probe-{}-", std::process::id());
        name.extend(std::iter::repeat_n('x', n.saturating_sub(name.len())));
        let p = dir.join(&name);
        match fs::OpenOptions::new().write(true).create_new(true).open(&p) {
            Ok(_) => {
                let _ = fs::remove_file(&p);
                Some(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidFilename => Some(false),
            Err(_) => None,
        }
    };
    if fits(NAME_MAX)? {
        return None;
    }
    // binary search for the real limit, only to name it in the message
    let (mut lo, mut hi) = (32, NAME_MAX);
    while lo + 1 < hi {
        let mid = (lo + hi) / 2;
        if fits(mid).unwrap_or(false) { lo = mid } else { hi = mid }
    }
    Some(lo)
}

fn file_digest(p: &Path) -> Result<(u64, String)> {
    Ok((fs::metadata(p)?.len(), sha256(p)?))
}

/// Chunk size of `checkpoint_digest`.
const CHECKPOINT_CHUNK: u64 = 16 << 20;

/// Length and digest of a big job file for the resume checks: `t16:` + SHA-256 over the SHA-256
/// of each 16 MiB piece, the pieces hashed on several threads (a plain SHA-256 of the working image
/// takes about 40 s on one core without SHA instructions). Only the job compares it.
fn checkpoint_digest(p: &Path) -> Result<(u64, String)> {
    checkpoint_digest_prefix(p, None)
}

/// `checkpoint_digest` of the first `limit` bytes (the whole file without a limit).
fn checkpoint_digest_prefix(p: &Path, limit: Option<u64>) -> Result<(u64, String)> {
    use lean11_wim::platform::ReadExactAt;
    use sha2::{Digest, Sha256};
    let f = fs::File::open(p).with_context(|| format!("reading {}", p.display()))?;
    let len = f.metadata()?.len();
    let len = limit.map_or(len, |l| l.min(len));
    let n = usize::try_from(len.div_ceil(CHECKPOINT_CHUNK))?;
    let parts: Vec<std::sync::Mutex<Option<std::io::Result<[u8; 32]>>>> = (0..n).map(|_| std::sync::Mutex::new(None)).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|sc| {
        for _ in 0..crate::prefetch::threads().min(n) {
            sc.spawn(lean11_wim::prio::inherit(|| {
                let mut buf = vec![0u8; CHECKPOINT_CHUNK as usize];
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    let at = i as u64 * CHECKPOINT_CHUNK;
                    let l = (len - at).min(CHECKPOINT_CHUNK) as usize;
                    let r = f.read_exact_at(&mut buf[..l], at).map(|()| {
                        let d = ring::digest::digest(&ring::digest::SHA256, &buf[..l]);
                        let mut a = [0u8; 32];
                        a.copy_from_slice(d.as_ref());
                        a
                    });
                    *parts[i].lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(r);
                }
            }));
        }
    });
    let mut all = Sha256::new();
    for m in parts {
        let d = m.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner).ok_or_else(|| anyhow!("{} was not read completely", p.display()))?;
        all.update(d.with_context(|| format!("reading {}", p.display()))?);
    }
    Ok((len, format!("t16:{}", hex::encode(all.finalize()))))
}

/// Whether a file still has the recorded length and digest (a `checkpoint_digest` or, from older
/// jobs and for small files, a plain SHA-256).
fn digest_matches(p: &Path, want: &(u64, String)) -> Result<bool> {
    if fs::metadata(p)?.len() != want.0 {
        return Ok(false);
    }
    let got = if want.1.starts_with("t16:") { checkpoint_digest(p)? } else { file_digest(p)? };
    Ok(got == *want)
}

/// Relative paths of every file below `root` (`/` separated).
fn list_files(root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d)? {
            let e = e?;
            let t = e.file_type()?;
            if t.is_dir() {
                stack.push(e.path());
            } else if t.is_symlink() {
                bail!("the staged media contains a symbolic link: {}", e.path().display());
            } else {
                out.push(e.path().strip_prefix(root)?.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// `rel` (`/` separated) with every existing part spelled as on disk. On a case-insensitive file
/// system (Windows, macOS) a write through `SOURCES/AcRes.dll` reaches `sources/acres.dll`, and the
/// checkpoint has to name the file as `list_files` sees it.
fn on_disk_rel(root: &Path, rel: &str) -> Result<String> {
    let mut cur = root.to_path_buf();
    let mut out: Vec<String> = Vec::new();
    for part in rel.split(['/', '\\']).filter(|p| !p.is_empty()) {
        let mut name = part.to_string();
        if cur.is_dir() {
            let mut exact = false;
            let mut folded = None;
            for e in fs::read_dir(&cur).with_context(|| format!("reading {}", cur.display()))? {
                let n = e?.file_name().to_string_lossy().into_owned();
                if n == part {
                    exact = true;
                    break;
                }
                if folded.is_none() && n.eq_ignore_ascii_case(part) {
                    folded = Some(n);
                }
            }
            if !exact && let Some(n) = folded {
                name = n;
            }
        }
        cur.push(&name);
        out.push(name);
    }
    Ok(out.join("/"))
}

/// Jobs saved before `on_disk_rel` can name one file twice on a case-insensitive file system: as
/// listed after "Prepare media" (`sources/acres.dll`, the original digest) and in the Setup Dynamic
/// Update's spelling (`sources/AcRes.dll`, the digest written over it). Records that reach the same
/// file on disk become one record in its on-disk spelling, with the digest the file has now when that
/// is one of the recorded digests; otherwise the file changed after it was saved. Separate files that
/// differ only in letter case (a case-sensitive file system) stay separate.
fn merge_media_spellings(media: &Path, recorded: &mut std::collections::BTreeMap<String, (u64, String)>) -> Result<()> {
    let mut by_disk: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
    for k in recorded.keys() {
        by_disk.entry(on_disk_rel(media, k)?).or_default().push(k.clone());
    }
    for (disk, keys) in by_disk {
        if keys.len() == 1 && keys[0] == disk {
            continue;
        }
        let digests: Vec<(u64, String)> = keys.iter().filter_map(|k| recorded.remove(k)).collect();
        let keep = if digests.len() == 1 {
            digests.into_iter().next()
        } else {
            let now = media.join(&disk);
            let now = if now.is_file() { Some(file_digest(&now)?) } else { None };
            now.filter(|d| digests.contains(d))
        };
        let Some(d) = keep else {
            bail!("The staged file {disk} changed after it was saved, so the job cannot be resumed. Start a new build.");
        };
        recorded.insert(disk, d);
    }
    Ok(())
}

/// The staged media holds exactly the recorded files (letter case ignored, the records are in the
/// on-disk spelling after `merge_media_spellings`).
fn same_media_files<'k>(present: &[String], recorded: impl Iterator<Item = &'k String>) -> bool {
    let fold = |v: &mut Vec<String>| {
        v.iter_mut().for_each(|s| s.make_ascii_lowercase());
        v.sort();
    };
    let mut a = present.to_vec();
    let mut b: Vec<String> = recorded.cloned().collect();
    fold(&mut a);
    fold(&mut b);
    a == b
}

pub struct Builder<'a> {
    pub dir: PathBuf,
    pub job: Job,
    /// Exclusive lock on the job directory while this process owns it.
    _lock: fs::File,
    /// Set from another thread to stop at the next stage boundary; the job stays resumable.
    pub cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    current_stage: String,
    log_file: std::cell::RefCell<fs::File>,
    sink: std::cell::RefCell<&'a mut dyn FnMut(&str)>,
    /// Writes the finished media folder to a USB stick (set by the CLI or TUI, which handle the drive
    /// choice and administrator rights); runs as the stage after the ISO.
    usb: Option<UsbWriter<'a>>,
    /// The working image's mount after the updates' commit, taken over by the removals (HL-313:
    /// extracting the image it just committed again took ~60 s); dropped with the builder.
    kept_mount: Option<Mount>,
}

/// Called with the media folder and a log function.
pub type UsbWriter<'a> = Box<dyn FnMut(&Path, &mut dyn FnMut(&str)) -> Result<()> + 'a>;

pub fn is_root() -> bool {
    lean11_wim::platform::is_admin()
}

/// Only the wimlib fallback (`LEAN11_WIMLIB=1`) mounts images through FUSE and needs root.
pub fn lacks_privileges() -> bool {
    !lean11_wim::native() && !is_root()
}

impl<'a> Builder<'a> {
    pub fn new(work: &Path, recipe: Recipe, sink: &'a mut dyn FnMut(&str)) -> Result<Self> {
        recipe.validate()?;
        iso_output::require_absent(&recipe.output, "choose another output name")?;
        // preflight: the edition, its build and the room it needs
        fs::create_dir_all(work)?;
        let images = source_images(&recipe.source)?;
        let img = lean11_wim::select(&images, recipe.edition.as_deref())?;
        validate_image(img)?;
        if recipe.netfx3 {
            netfx3_supported(img)?;
        }
        check_host(work, &recipe.output, (40 * GIB).max(img.total_bytes.saturating_mul(3) + 10 * GIB))?;
        let digest = recipe_digest(&recipe)?;
        let dir = work.join(format!("lean11-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir(&dir)?;
        // the recipe may hold an account password: the job folder is the user's alone
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        // locked before anything else is written, so `recover` never sees it unlocked
        let lock = lock_dir(&dir).ok_or_else(|| anyhow!("cannot lock the new job folder"))?;
        write_private(&dir.join("recipe.json"), &serde_json::to_vec_pretty(&recipe)?)?;
        let job = Job {
            recipe,
            stage: Stage::Start,
            image: None,
            label: String::new(),
            warnings: Vec::new(),
            removed: Vec::new(),
            registry_values: 0,
            sha256: None,
            timings: Vec::new(),
            checkpoint: Checkpoint { recipe: Some(digest), ..Checkpoint::default() },
            operations: Vec::new(),
            cleanup: Vec::new(),
            features: Vec::new(),
            capabilities: Vec::new(),
            resumed_from: None,
            omitted_setup_bytes: 0,
            discarded: false,
            updates: Vec::new(),
            netfx3: None,
            drivers: Vec::new(),
            virtio: None,
            installers: Vec::new(),
        };
        Self::with(dir, job, lock, sink)
    }

    /// Continues a stopped job; `output` gives it a new ISO name when the saved one exists by now.
    pub fn resume(dir: &Path, output: Option<PathBuf>, sink: &'a mut dyn FnMut(&str)) -> Result<Self> {
        if !dir.join("job.json").is_file() {
            bail!("{} is not a lean11 job folder (no job.json)", dir.display());
        }
        // lock first, then read the saved state
        let lock = lock_dir(dir).ok_or_else(|| anyhow!("This job is already running in another process."))?;
        let mut job: Job = serde_json::from_slice(&fs::read(dir.join("job.json")).context("no job.json in that directory")?)?;
        if job.stage == Stage::Done {
            bail!("this job already finished");
        }
        if job.discarded {
            bail!("This job's working copy was discarded; start a new build.");
        }
        if job.stage >= Stage::Serviced && job.warnings.iter().any(|w| w.starts_with(LEGACY_APPX_WARNING)) {
            bail!("This job's saved servicing stage recorded an AppX removal failure and may contain partial changes. Start a new build.");
        }
        job.recipe.validate()?;
        if let Some(want) = &job.checkpoint.recipe
            && *want != recipe_digest(&job.recipe)?
        {
            bail!("The saved removal choices of this job changed after it was saved; start a new build.");
        }
        let renamed = output.is_some();
        if let Some(o) = output {
            job.recipe.output = o;
        }
        // the ISO of this job exists and only the USB stick is left: keep the ISO
        let iso_done = job.stage == Stage::Iso
            && !renamed
            && job.sha256.as_ref().is_some_and(|want| file_digest(&job.recipe.output).is_ok_and(|(_, got)| &got == want));
        if !job.recipe.no_iso && !iso_done {
            iso_output::require_absent(&job.recipe.output, "resume with --out <new name>")?;
        }
        // the ISO stage finished but its output is not there (new name or removed): write it again
        if job.stage == Stage::Iso && !iso_done {
            job.stage = Stage::BootImage;
        }
        check_host(dir, &job.recipe.output, 0)?;
        let mut b = Self::with(dir.to_path_buf(), job, lock, sink)?;
        b.verify_checkpoint()?;
        b.job.resumed_from = Some(format!("{:?}", b.job.stage));
        Ok(b)
    }

    /// Resume checks: the saved working image and the staged media must be exactly what was recorded.
    fn verify_checkpoint(&mut self) -> Result<()> {
        // a mount or wimlib staging data left by the interrupted run is discarded first
        for (wim, dir) in [(self.working_wim(), self.dir.join("mount")), (self.dir.join("setup/boot.wim"), self.dir.join("mount-boot"))] {
            lean11_wim::release_stale(&wim, &dir, &mut |l| self.log(l))?;
        }
        if self.job.stage >= Stage::Exported && self.job.stage < Stage::Compressed {
            let (len, sha) = self.job.checkpoint.working.clone().ok_or_else(|| anyhow!("this job has no saved working image record; start a new build"))?;
            self.log("Verifying the saved Windows image…");
            // a commit interrupted before its header was written appended data the saved image does
            // not reference (lean11_wim appends to the uncompressed working image); drop it
            let w = self.working_wim();
            // only when the saved image is still intact below that length: a commit that already
            // rewrote the header left a different image, which a truncation would break
            if fs::metadata(&w).is_ok_and(|m| m.len() > len) && sha.starts_with("t16:") && checkpoint_digest_prefix(&w, Some(len))? == (len, sha.clone()) {
                self.log("   dropping data an interrupted commit appended to the working image");
                fs::OpenOptions::new().write(true).open(&w)?.set_len(len)?;
            }
            if !digest_matches(&w, &(len, sha))? {
                bail!("The saved working image changed after it was saved (its SHA-256 differs), so it cannot be trusted. Start a new build.");
            }
        }
        if self.job.stage >= Stage::Media && self.job.stage < Stage::Iso {
            self.log("Verifying the staged media…");
            let media = self.media();
            let present = list_files(&media)?;
            merge_media_spellings(&media, &mut self.job.checkpoint.media)?;
            if !same_media_files(&present, self.job.checkpoint.media.keys()) {
                bail!("The staged media differs from the saved progress (files added or missing). Start a new build.");
            }
            for (rel, want) in self.job.checkpoint.media.clone() {
                if !digest_matches(&media.join(&rel), &want)? {
                    bail!("The staged file {rel} changed after it was saved, so the job cannot be resumed. Start a new build.");
                }
            }
        }
        self.log("Saved progress verified.");
        Ok(())
    }

    fn record_media(&mut self, rel: &str) -> Result<()> {
        let rel = on_disk_rel(&self.media(), rel)?;
        let d = file_digest(&self.media().join(&rel))?;
        self.job.checkpoint.media.insert(rel, d);
        Ok(())
    }

    fn with(dir: PathBuf, job: Job, lock: fs::File, sink: &'a mut dyn FnMut(&str)) -> Result<Self> {
        let log_file = fs::OpenOptions::new().create(true).append(true).open(dir.join("build.log"))?;
        let b = Builder { dir, job, _lock: lock, cancel: None, current_stage: "Prepare".into(), log_file: log_file.into(), sink: std::cell::RefCell::new(sink), usb: None, kept_mount: None };
        b.save()?;
        Ok(b)
    }

    pub fn log(&self, msg: &str) {
        let _ = writeln!(self.log_file.borrow_mut(), "{msg}");
        (self.sink.borrow_mut())(msg);
    }

    /// Records an operation outcome.
    fn op(&mut self, id: String, title: String, state: &str, detail: Option<String>, ms: Option<f64>) {
        let stage = self.current_stage.clone();
        self.job.operations.retain(|o| o.id != id);
        self.job.operations.push(Operation { id, stage, title, state: state.into(), detail, duration_milliseconds: ms });
    }

    fn warn(&mut self, msg: String) {
        self.log(&format!("WARNING: {msg}"));
        self.job.warnings.push(msg);
    }

    fn save(&self) -> Result<()> {
        let saved = (|| -> Result<()> {
            let tmp = self.dir.join("job.json.new");
            write_private(&tmp, &serde_json::to_vec_pretty(&self.job)?)?;
            fs::rename(tmp, self.dir.join("job.json"))?;
            Ok(())
        })();
        if self.job.stage >= Stage::Iso && !self.job.recipe.no_iso && self.job.sha256.is_some() {
            saved.with_context(|| {
                format!(
                    "The ISO was published at {}. Could not save the job checkpoint",
                    self.job.recipe.output.display()
                )
            })
        } else {
            saved
        }
    }

    fn media(&self) -> PathBuf {
        self.dir.join("media")
    }
    fn working_wim(&self) -> PathBuf {
        self.dir.join("install-work.wim")
    }
    fn source_install(&self) -> Result<PathBuf> {
        for name in ["source-install.wim", "source-install.esd"] {
            let p = self.dir.join(name);
            if p.exists() {
                return Ok(p);
            }
        }
        let src = &self.job.recipe.source;
        if src.is_dir() {
            for name in ["sources/install.wim", "sources/install.esd"] {
                if let Some(p) = lean11_wim::resolve_ci_user(src, name).filter(|p| p.is_file()) {
                    return Ok(p);
                }
            }
        }
        bail!("source has no sources/install.wim or install.esd")
    }

    fn stage<F: FnOnce(&mut Self) -> Result<()>>(&mut self, stage: Stage, title: &str, f: F) -> Result<()> {
        if self.job.stage >= stage {
            self.log(&format!("== {title}: already done"));
            return Ok(());
        }
        if self.cancel.as_ref().is_some_and(|c| c.load(std::sync::atomic::Ordering::SeqCst)) {
            self.log(&format!("Stopped before \"{title}\"."));
            bail!("Stopped at a safe boundary before \"{title}\". Resume with: lean11 build --resume {}", self.dir.display());
        }
        self.log(&format!("== {title}"));
        self.current_stage = title.to_string();
        let id = format!("stage:{stage:?}");
        let t = Instant::now();
        if let Err(e) = f(self) {
            self.op(id, title.to_string(), "Failed", Some(format!("{e:#}")), Some(t.elapsed().as_secs_f64() * 1000.0));
            let _ = self.save();
            return Err(e);
        }
        let secs = t.elapsed().as_secs_f64();
        let previous = self.job.stage;
        self.job.timings.push((title.to_string(), secs));
        self.op(id, title.to_string(), "Completed", None, Some(secs * 1000.0));
        self.job.stage = stage;
        if let Err(e) = self.save() {
            if stage == Stage::Compressed {
                // run() retries save on error. Restore the prior state before it can do so.
                self.job.stage = previous;
                self.job.timings.pop();
                let error = e.context("Could not save the compressed image checkpoint");
                self.log(&format!("{error:#}. Rolling back compression."));
                let error = match self.rollback_compression() {
                    Ok(()) => error,
                    Err(rollback) => error.context(format!("Compression rollback failed: {rollback:#}")),
                };
                self.op(format!("stage:{stage:?}"), title.to_string(), "Failed", Some(format!("{error:#}")), Some(secs * 1000.0));
                return Err(error);
            }
            return Err(e);
        }
        if stage == Stage::Compressed {
            if let Err(e) = self.clean_compression() {
                self.log(&format!("Could not clean up after compression: {e:#}"));
            }
            if !self.job.recipe.keep_work {
                let _ = fs::remove_file(self.working_wim());
            }
        }
        self.log(&format!("   {title} done in {secs:.0} s"));
        // (development: stop after a stage to rerun the next ones from a copy of the job, HL-313)
        if std::env::var("LEAN11_STOP_AFTER").is_ok_and(|s| s.eq_ignore_ascii_case(&format!("{stage:?}"))) {
            bail!("Stopped after \"{title}\" (LEAN11_STOP_AFTER). Resume with: lean11 build --resume {}", self.dir.display());
        }
        Ok(())
    }

    /// Adds the "Write USB stick" stage.
    pub fn set_usb(&mut self, w: UsbWriter<'a>) {
        self.usb = Some(w);
    }

    pub fn run(&mut self) -> Result<PathBuf> {
        if self.job.recipe.no_iso && self.usb.is_none() {
            bail!("This build writes no ISO, so it needs a USB stick to write to (--usb).");
        }
        if lacks_privileges() {
            bail!("building with LEAN11_WIMLIB=1 needs root (WIM images are mounted read-write through FUSE)");
        }
        self.log(&format!("job directory: {}", self.dir.display()));
        if let Err(e) = self.run_stages() {
            // failure path: keep the operation history and timings, point at resume
            self.drop_kept_mount();
            let cancelled = self.cancel.as_ref().is_some_and(|c| c.load(std::sync::atomic::Ordering::SeqCst));
            let _ = self.save();
            let _ = self.write_history();
            let kind = if cancelled { "cancelled" } else { "failed" };
            // Compression can have placed a file before its checkpoint failed.
            let (e, resumable) = if self.job.stage == Stage::Serviced
                && let Err(check) = self.verify_checkpoint().and_then(|_| {
                    iso_output::require_absent(&self.dir.join("compress"), "inspect the compression files before retrying")
                })
            {
                (e.context(format!("Cannot verify the serviced checkpoint: {check:#}")), false)
            } else {
                (e, self.job.stage > Stage::Start)
            };
            self.log(&format!("Build {kind}: {e:#}"));
            return Err(e.context(format!(
                "Build {kind}. The source was not changed. Working files and logs are retained at {}.{}",
                self.dir.display(),
                if resumable { " Resume with lean11 build --resume <dir> to verify and continue from saved progress." } else { "" }
            )));
        }
        let out = self.job.recipe.output.clone();
        // a report problem never turns a published ISO into a failure
        if let Err(e) = self.write_reports() {
            self.warn(format!("The build report could not be written: {e:#}"));
        }
        self.job.stage = Stage::Done;
        self.save()?;
        self.cleanup_work();
        Ok(out)
    }

    fn run_stages(&mut self) -> Result<()> {
        // installers are checked before any long work (and again on resume: the files may have changed)
        self.prepare_installers()?;
        self.stage(Stage::Media, "Prepare media", |b| {
            b.prepare_media()?;
            for rel in list_files(&b.media())? {
                b.record_media(&rel)?;
            }
            Ok(())
        })?;
        self.stage(Stage::Exported, "Export edition", |b| {
            b.export_edition()?;
            b.job.checkpoint.working = Some(checkpoint_digest(&b.working_wim())?);
            Ok(())
        })?;
        if self.job.recipe.has_drivers() {
            self.stage(Stage::Drivers, "Collect drivers", Self::collect_drivers)?;
        }
        if self.job.recipe.updates || self.job.recipe.netfx3 {
            let title = if self.job.recipe.updates { "Integrate updates" } else { "Turn on .NET Framework 3.5" };
            self.stage(Stage::Updated, title, |b| {
                let decoded = b.dir.join("decoded-manifests");
                crate::update_apply::set_decoded_cache(&decoded);
                let r = b.update_image();
                crate::bg_remove::wait_all();
                crate::update_apply::clear_decoded_cache(&decoded, b.job.recipe.keep_work);
                r?;
                b.log("Hashing the committed image…");
                b.job.checkpoint.working = Some(checkpoint_digest(&b.working_wim())?);
                Ok(())
            })?;
        }
        self.stage(Stage::Serviced, "Remove components and apply settings", |b| {
            b.service()?;
            b.log("Hashing the committed image…");
            b.job.checkpoint.working = Some(checkpoint_digest(&b.working_wim())?);
            Ok(())
        })?;
        self.stage(Stage::Compressed, "Compress image", Self::compress)?;
        self.stage(Stage::BootImage, "Setup image", Self::boot_image)?;
        if !self.job.recipe.no_iso {
            self.stage(Stage::Iso, "Create ISO", Self::make_iso)?;
        }
        if let Some(mut w) = self.usb.take() {
            // a finished USB stage of an earlier run is written again: the drive may have changed
            if self.job.stage >= Stage::Usb {
                self.job.stage = if self.job.recipe.no_iso { Stage::BootImage } else { Stage::Iso };
            }
            let media = self.media();
            // without an ISO stage nothing has written the answer file yet
            let r = self.stage(Stage::Usb, "Write USB stick", |b| {
                if b.job.recipe.no_iso {
                    b.write_unattend()?;
                }
                w(&media, &mut |l| b.log(l))
            });
            self.usb = Some(w);
            r?;
        }
        Ok(())
    }

    fn cleanup_work(&mut self) {
        if !self.job.recipe.keep_work {
            // Compression removes its own files at checkpoint time.
            for p in [
                self.media(),
                self.working_wim(),
                self.dir.join("source-install.wim"),
                self.dir.join("source-install.esd"),
                self.dir.join("setup"),
                self.dir.join("update"),
                self.dir.join(NETFX3_CAB_LOCAL),
            ] {
                if p.is_dir() {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
            // mount points only when empty: never recurse into something still mounted
            for d in ["mount", "mount-boot"] {
                let _ = fs::remove_dir(self.dir.join(d));
            }
        }
    }

    /// report.json, operations.json and timings.json in the job directory.
    fn write_reports(&mut self) -> Result<()> {
        let r = &self.job.recipe;
        let legacy = r.trims_winsxs()
            || r.actions.iter().any(|a| a.kind == inventory::Kind::ComponentPayload && a.mode == inventory::Mode::Remove);
        let removed_bytes: u64 = self.job.cleanup.iter().map(|c| c.logical_bytes).sum();
        let output_bytes = fs::metadata(&r.output).map(|m| m.len()).ok();
        let report = serde_json::json!({
            "SchemaVersion": 1,
            "CompletedUtc": chrono_now(),
            "Image": self.job.image,
            "Flavor": if r.is_core() { "Core" } else { "Regular" },
            "Mode": r.mode,
            "LegacyInstallerEnabled": legacy,
            "SelectedOptions": r.options,
            "ExpertActions": r.actions,
            "Compression": r.compression,
            "CompressionLevel": r.compress_level,
            "TurboMode": r.turbo,
            "RemoveRedundantData": r.remove_redundant_data,
            "OmitNetFx3SetupPayload": r.omit_sxs,
            "NetFx3": self.job.netfx3,
            "SetupMedia": { "OmittedBytes": self.job.omitted_setup_bytes },
            "RedundantData": self.job.cleanup,
            "RemovedLogicalBytes": removed_bytes,
            "IntegratedUpdates": self.job.updates,
            "IntegratedDrivers": self.job.drivers,
            "Virtio": self.job.virtio,
            "Installers": self.job.installers,
            "OptionalFeatures": self.job.features,
            "Capabilities": self.job.capabilities,
            "Resumed": self.job.resumed_from.is_some(),
            "ResumedFrom": self.job.resumed_from,
            "Output": r.output,
            "Sha256": self.job.sha256,
            "BootValidated": false,
            "OperationLog": "operations.json",
            "TimingLog": "timings.json",
            "OutputBytes": output_bytes,
            "Warnings": self.job.warnings,
            "Notes": [
                "Consult build.log for every applied, missing or failed operation.",
                "Offline registry writes do not prove policy enforcement by this Windows build/edition.",
                "Core/expert and unsupported-hardware images require isolated VM boot testing."
            ],
        });
        fs::write(self.dir.join("report.json"), serde_json::to_vec_pretty(&report)?)?;
        self.write_history()
    }

    /// operations.json and timings.json (also written when a build fails or is stopped).
    fn write_history(&self) -> Result<()> {
        let r = &self.job.recipe;
        let total_ms: f64 = self.job.timings.iter().map(|(_, s)| s * 1000.0).sum();
        fs::write(self.dir.join("operations.json"), serde_json::to_vec_pretty(&self.job.operations)?)?;
        let stages: Vec<serde_json::Value> = self
            .job
            .operations
            .iter()
            .filter(|o| o.id.starts_with("stage:"))
            .map(|o| serde_json::json!({ "Stage": o.stage, "State": o.state, "Milliseconds": o.duration_milliseconds }))
            .collect();
        let timings = serde_json::json!({
            "TurboMode": r.turbo,
            "TotalMilliseconds": total_ms,
            "Resumed": self.job.resumed_from.is_some(),
            "ResumedFrom": self.job.resumed_from,
            "Stages": stages,
        });
        fs::write(self.dir.join("timings.json"), serde_json::to_vec_pretty(&timings)?)?;
        Ok(())
    }

    // ---------------------------------------------------------------- media

    fn prepare_media(&mut self) -> Result<()> {
        let media = self.media();
        if media.exists() {
            fs::remove_dir_all(&media)?;
        }
        let src = self.job.recipe.source.clone();
        let omit_sxs = self.job.recipe.omit_sxs;
        let is_install = |p: &str| {
            let l = p.to_ascii_lowercase();
            l == "sources/install.wim" || l == "sources/install.esd" || l == "sources/install.swm"
        };
        let skip = |p: &str| is_install(p) || (omit_sxs && p.to_ascii_lowercase().starts_with("sources/sxs/"));
        if src.is_file() {
            let r = lean11_iso::UdfReader::open(&src)?;
            self.job.label = r.label().unwrap_or_default();
            let entries = r.walk()?;
            if entries.iter().any(|e| e.path.eq_ignore_ascii_case("sources/install.swm")) {
                bail!("split install.swm media is not supported");
            }
            let total: u64 = entries.iter().filter(|e| !skip(&e.path)).map(|e| e.size).sum();
            if omit_sxs {
                self.job.omitted_setup_bytes =
                    entries.iter().filter(|e| e.path.to_ascii_lowercase().starts_with("sources/sxs/")).map(|e| e.size).sum();
            }
            self.log(&format!("extracting {:.1} GiB of setup files", total as f64 / 1073741824.0));
            r.extract(&media, &skip, &mut |_, _| {})?;
            if self.job.recipe.netfx3 {
                let cab = entries
                    .iter()
                    .find(|e| !e.is_dir && e.path.eq_ignore_ascii_case(NETFX3_CAB))
                    .ok_or_else(|| anyhow!("the ISO has no {NETFX3_CAB} (needed for .NET Framework 3.5)"))?;
                let mut f = std::io::BufWriter::new(fs::File::create(self.dir.join(NETFX3_CAB_LOCAL))?);
                r.copy_file(cab, &mut f)?;
                f.flush()?;
                drop(f);
                self.job.checkpoint.netfx3_cab = Some(file_digest(&self.dir.join(NETFX3_CAB_LOCAL))?);
            }
            let inst = entries
                .iter()
                .find(|e| is_install(&e.path) && !e.is_dir)
                .ok_or_else(|| anyhow!("the ISO has no sources/install.wim or install.esd"))?;
            let ext = if inst.path.to_ascii_lowercase().ends_with(".esd") { "esd" } else { "wim" };
            let dest = self.dir.join(format!("source-install.{ext}"));
            self.log(&format!("extracting {} ({:.1} GiB)", inst.path, inst.size as f64 / 1073741824.0));
            let mut f = std::io::BufWriter::with_capacity(8 << 20, fs::File::create(&dest)?);
            r.copy_file(inst, &mut f)?;
            f.flush()?;
        } else if src.is_dir() {
            self.job.label = src.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if omit_sxs && let Some(sxs) = lean11_wim::resolve_ci_user(&src, "sources/sxs") {
                self.job.omitted_setup_bytes = dir_size(&sxs);
            }
            copy_tree(&src, &media, "", &skip)?;
            if self.job.recipe.netfx3 {
                let cab = lean11_wim::resolve_ci_user(&src, NETFX3_CAB)
                    .ok_or_else(|| anyhow!("the source has no {NETFX3_CAB} (needed for .NET Framework 3.5)"))?;
                fs::copy(&cab, self.dir.join(NETFX3_CAB_LOCAL))?;
                self.job.checkpoint.netfx3_cab = Some(file_digest(&self.dir.join(NETFX3_CAB_LOCAL))?);
            }
        } else {
            bail!("source {} not found", src.display());
        }
        for need in ["sources/boot.wim", "efi/microsoft/boot/efisys.bin"] {
            if lean11_wim::resolve_ci(&media, need).is_none() {
                bail!("installation media is incomplete: {need} missing");
            }
        }
        if let Some(l) = self.job.recipe.label.clone() {
            self.job.label = l;
        }
        Ok(())
    }

    // ---------------------------------------------------------------- export

    fn export_edition(&mut self) -> Result<()> {
        let src = self.source_install()?;
        let images = lean11_wim::info(&src)?;
        for i in &images {
            self.log(&format!("  [{}] {} ({}, {}, {})", i.index, i.name, i.edition_id, i.arch(), i.version()));
        }
        let img = lean11_wim::select(&images, self.job.recipe.edition.as_deref())?.clone();
        validate_image(&img)?;
        self.log(&format!("selected [{}] {} {} {}", img.index, img.name, img.arch(), img.version()));
        let work = self.working_wim();
        let _ = fs::remove_file(&work);
        // uncompressed working image: committing it encodes nothing and mounting/compressing it decodes
        // nothing (HL-313); Turbo keeps XPRESS for tiny11's choices (fast output reuses its blobs as they are)
        let r = &self.job.recipe;
        let fast_working = r.turbo
            && (r.trims_winsxs()
                || r.compression == Compression::Fast
                || r.actions.iter().any(|a| a.kind == inventory::Kind::ComponentPayload));
        let working = if fast_working { Compression::Fast } else { Compression::Stored };
        // (development: LEAN11_WORKING_COMPRESSION=fast|lzx|none measures the choice, HL-313)
        let working = match std::env::var("LEAN11_WORKING_COMPRESSION").as_deref() {
            Ok("fast") => Compression::Fast,
            Ok("lzx") => Compression::Lzx,
            Ok("none") => Compression::Stored,
            _ => working,
        };
        if fast_working {
            self.log("Turbo: using fast intermediate compression to accelerate commit. Final compression remains as selected.");
        }
        lean11_wim::export(&src, img.index, &work, working, &mut |l| self.log(l))?;
        validate_install_image(&lean11_wim::info(&work)?, &img, true).context("Checking the exported installation image")?;
        self.job.image = Some(img);
        Ok(())
    }

    // ---------------------------------------------------------------- service

    /// Installs the current cumulative update with its servicing stack natively, the way DISM does
    /// (#13; crate::update_apply). The update files come from the cache (downloaded when missing).
    /// Turns on .NET Framework 3.5 from the source's OnDemand CAB (copied by prepare_media) like DISM
    /// /Enable-Feature /FeatureName:NetFx3 /All /Source /LimitAccess (#22, crate::update_apply).
    fn enable_netfx3(&mut self, mount: &mut Mount) -> Result<()> {
        let cab = self.dir.join(NETFX3_CAB_LOCAL);
        if !cab.is_file() {
            bail!("{} is missing (prepared from the source's {NETFX3_CAB})", cab.display());
        }
        // a resumed job only installs the CAB it copied itself
        if self.job.checkpoint.netfx3_cab.as_ref() != Some(&file_digest(&cab)?) {
            bail!("{} changed after it was prepared, so it cannot be trusted. Start a new build.", cab.display());
        }
        let work = self.dir.join("update-nfx");
        let _ = fs::remove_dir_all(&work);
        self.log("   turning on .NET Framework 3.5 (NetFx3) from sources\\sxs");
        let summary = crate::update_apply::install_package_enable(&mount.dir, &cab, &work, &["NetFx3".to_string()])
            .context("turning on .NET Framework 3.5")?;
        self.log(&format!("   {summary}"));
        crate::filesec::apply_security_plan(mount, crate::filesec::read_security_plan(&work));
        self.op("feature:NetFx3".into(), "Turn on .NET Framework 3.5".into(), "Completed", Some(summary.clone()), None);
        self.job.netfx3 = Some(summary);
        if !self.job.recipe.keep_work {
            let _ = fs::remove_dir_all(&work);
        }
        Ok(())
    }

    /// Discards the workspace an earlier stage kept; a failure is logged and the mount directory
    /// released, so the next stage can mount the image afresh.
    fn drop_kept_mount(&mut self) {
        if let Some(m) = self.kept_mount.take() {
            let dir = m.dir.clone();
            if let Err(e) = m.discard(&mut |l| self.log(l)) {
                self.log(&format!("Could not discard the kept workspace: {e:#}"));
                if let Err(e) = lean11_wim::release_stale(&self.working_wim(), &dir, &mut |l| self.log(l)) {
                    self.log(&format!("Could not release {}: {e:#}", dir.display()));
                }
            }
        }
    }

    fn update_image(&mut self) -> Result<()> {
        use lean11_updates::Role;
        // (a retried stage: the mount an earlier attempt kept)
        self.drop_kept_mount();
        self.job.updates.clear();
        self.job.netfx3 = None;
        let img = self.job.image.clone().ok_or_else(|| anyhow!("the image information is missing"))?;
        if self.job.recipe.netfx3 {
            netfx3_supported(&img)?;
        }
        if !self.job.recipe.updates {
            let mount_dir = self.dir.join("mount");
            let mut mount = Mount::rw(&self.working_wim(), 1, &mount_dir, &mut |l| self.log(l))?;
            if let Err(e) = self.enable_netfx3(&mut mount) {
                let _ = mount.discard(&mut |_| {});
                return Err(e);
            }
            self.kept_mount = mount.commit_keep(&mut |l| self.log(l))?;
            if self.kept_mount.is_none() && !lean11_wim::is_mountpoint(&mount_dir) {
                let _ = lean11_wim::release_stale(&self.working_wim(), &mount_dir, &mut |_| {});
            }
            return Ok(());
        }
        if img.arch() != "x64" {
            bail!("Integrating updates is only available for x64 images so far ({} image).", img.arch());
        }
        let line = lean11_updates::build_line(&img.build).ok_or_else(|| anyhow!("{} is no known Windows build", img.build))?;
        let arch = lean11_updates::Arch::parse(img.arch())?;
        let cancel = self.cancel.clone();
        let mut last = 0u64;
        let want = self.job.recipe.update_roles();
        // the Windows image is extracted while the update catalog is asked and the cache is checked
        // (both take a minute or more and neither needs the other, HL-313)
        let parallel = parallel_images();
        if !parallel {
            self.log("   little memory: the images are serviced one after the other");
        }
        let mount_dir = self.dir.join("mount");
        let early_mount = {
            let (wim, dir) = (self.working_wim(), mount_dir.clone());
            Background::spawn(parallel, false, "mount", move |lines| {
                let _ph = crate::timing::Phase::new("install.wim: mount");
                Mount::rw(&wim, 1, &dir, &mut |l| lines.push(l.to_string()))
            })
        };
        let (set, cache) = lean11_updates::fetch(line, arch, &want, &mut |m| self.log(&format!("   {m}")), &mut |name, done, total| {
            // a line per 10 % (or per 200 MB without a known size)
            let step = total.map(|t| (t / 10).max(1)).unwrap_or(200 << 20);
            if done < last || done >= last + step || Some(done) == total {
                last = done;
                let pct = total.map(|t| format!(" ({}%)", done * 100 / t.max(1))).unwrap_or_default();
                self.log(&format!("   {name}: {} MB{pct}", done >> 20));
            }
        }, cancel.as_deref())?;
        // (an error from here on drops early_mount, whose workspace removes itself)
        let lcu = set.of(Role::Cumulative).next().cloned().ok_or_else(|| anyhow!("no cumulative update for build {line}"))?;
        let target_rev = set.target_build.rsplit('.').next().and_then(|r| r.parse::<u32>().ok()).unwrap_or(0);
        let image_rev = img.service_pack_build.parse::<u32>().unwrap_or(0);
        // an image already at the target build skips only its cumulative update: WinRE, boot.wim and
        // the media's dynamic updates are serviced on their own (each step skips what is already there)
        let lcu_current = image_rev >= target_rev && target_rev > 0;
        for f in set.files.iter().filter(|f| !matches!(f.role, Role::Checkpoint | Role::Cumulative | Role::DotNet | Role::Defender | Role::Msrt | Role::SecurityPlatform | Role::SetupDynamic | Role::SafeOsDynamic)) {
            self.log(&format!("   {} {}: not integrated yet", f.kb, f.role.title()));
        }
        let checkpoint = set.of(Role::Checkpoint).next().cloned();
        let cp = checkpoint.as_ref().map(|c| cache.join(&c.file_name));
        let lcu_file = cache.join(&lcu.file_name);
        // boot.wim and WinRE are serviced on their own threads next to the Windows image (HL-313);
        // their inputs are the media's boot.wim and the image's original Winre.wim either way
        let boot = {
            let (job, media, keep) = (self.dir.clone(), self.media(), self.job.recipe.keep_work);
            let (l, c) = (lcu_file.clone(), cp.clone());
            let du = set.of(Role::SetupDynamic).next().map(|s| cache.join(&s.file_name));
            Background::spawn(parallel, true, "boot.wim", move |lines| service_boot(&job, &media, keep, &l, c.as_deref(), du.as_deref(), target_rev, lines))
        };
        let work = self.dir.join("update");
        let _ = fs::remove_dir_all(&work);
        let mut ph = crate::timing::Phase::new("install.wim: mount (wait)");
        let (lines, mounted) = early_mount.join();
        for l in &lines {
            self.log(l);
        }
        let mut mount = mounted?;
        // the recovery environment (Windows\System32\Recovery\Winre.wim): the cumulative update's
        // servicing stack and the Safe OS Dynamic Update, like Microsoft's media dynamic update
        // procedure (WinPE takes only the SSU of the cumulative update)
        let safeos_file = set.of(Role::SafeOsDynamic).next().cloned();
        let winre = match &safeos_file {
            Some(s) if !self.job.recipe.removes_winre() => match lean11_wim::resolve_ci(&mount.dir, "Windows/System32/Recovery/Winre.wim") {
                Some(target) => {
                    let copy = self.dir.join("winre.wim");
                    let before = fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
                    if let Err(e) = fs::copy(&target, &copy).context("copying Winre.wim") {
                        let _ = mount.discard(&mut |_| {});
                        return Err(e.context(format!("updating WinRE with {}", s.kb)));
                    }
                    let (job, keep, l, c, so) = (self.dir.clone(), self.job.recipe.keep_work, lcu_file.clone(), cp.clone(), cache.join(&s.file_name));
                    let cc = copy.clone();
                    Some((target, copy, before, Background::spawn(parallel, true, "WinRE", move |lines| service_winre(&job, keep, &cc, &l, c.as_deref(), &so, lines))))
                }
                None => None,
            },
            _ => None,
        };
        ph.next("install.wim: netfx3");
        // .NET Framework 3.5 first, so the cumulative updates service its packages too (DISM order)
        if self.job.recipe.netfx3
            && let Err(e) = self.enable_netfx3(&mut mount) {
                let _ = mount.discard(&mut |_| {});
                return Err(e);
            }
        if lcu_current {
            self.log(&format!("   The image is already at build {}.{image_rev} ({} brings {}): its cumulative update is skipped", img.build, lcu.kb, set.target_build));
        } else {
            // an image older than the checkpoint (24H2 RTM 26100.1 below 26100.1742): the cumulative
            // update's parents are the edition packages at the checkpoint build, so the checkpoint is
            // installed first, like DISM does with both packages in one folder
            // (an image older than the checkpoint gets it staged in the same session, install_update)
            ph.next("install.wim: cumulative update");
            self.log(&format!("   installing {} ({}) on build {}.{image_rev}", lcu.kb, lcu.title, img.build));
            let r = crate::update_apply::install_update(&mount.dir, &lcu_file, cp.as_deref(), &work);
            let summary = match r {
                Ok(s) => s,
                Err(e) => {
                    let _ = mount.discard(&mut |_| {});
                    return Err(e.context(format!("installing {}", lcu.kb)));
                }
            };
            // a Windows image the cumulative update does not apply to would end up without it while
            // the build reports success (only WinRE/WinPE take just the servicing stack)
            if summary.contains(crate::update_apply::SSU_ONLY) {
                let _ = mount.discard(&mut |_| {});
                bail!("{} does not apply to this image (build {}.{image_rev}): {summary}", lcu.kb, img.build);
            }
            self.log(&format!("   {summary}"));
            // the file security descriptors the update gives its files (crate::filesec)
            ph.next("install.wim: security plan");
            crate::filesec::apply_security_plan(&mut mount, crate::filesec::read_security_plan(&work));
        }
        // then the .NET Framework cumulative update (an express CAB without servicing stack, one
        // DISM session) on top of the updated image, like DISM /Add-Package after the LCU
        let ndp = set.of(Role::DotNet).next().cloned();
        // (the cumulative update's heavy disk work is done: the side jobs, which would otherwise be
        // waited for at the end, compete with normal priority from here on, HL-313)
        boot.raise_priority();
        if let Some((.., task)) = &winre {
            task.raise_priority();
        }
        ph.next("install.wim: .NET update");
        if let Some(n) = &ndp {
            let ndp_work = self.dir.join("update-ndp");
            let _ = fs::remove_dir_all(&ndp_work);
            self.log(&format!("   installing {} ({})", n.kb, n.title));
            match crate::update_apply::install_update(&mount.dir, &cache.join(&n.file_name), None, &ndp_work) {
                Ok(s) => self.log(&format!("   {s}")),
                Err(e) => {
                    let _ = mount.discard(&mut |_| {});
                    return Err(e.context(format!("installing {}", n.kb)));
                }
            }
            crate::filesec::apply_security_plan(&mut mount, crate::filesec::read_security_plan(&ndp_work));
            if !self.job.recipe.keep_work {
                let _ = fs::remove_dir_all(&ndp_work);
            }
        }
        // the recovery environment (Windows\System32\Recovery\Winre.wim): the cumulative update's
        // servicing stack and the Safe OS Dynamic Update, like Microsoft's media dynamic update
        // procedure (WinPE takes only the SSU of the cumulative update)
        let mut safeos = None;
        ph.next("WinRE (wait)");
        if let Some(s) = safeos_file {
            if self.job.recipe.removes_winre() {
                self.log(&format!("   {} {}: left out, the build removes WinRE", s.kb, s.role.title()));
            } else if let Some((target, copy, before, task)) = winre {
                let (lines, r) = task.join();
                for l in &lines {
                    self.log(l);
                }
                let r = r.and_then(|(summary, fresh)| {
                    replace_file(&fresh, &target).context("writing Winre.wim back")?;
                    for f in [&copy, &fresh] {
                        let _ = fs::remove_file(f);
                    }
                    log::debug!("WinRE: {summary}");
                    let after = fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
                    Ok(format!("WinRE updated ({} MB -> {} MB)", before >> 20, after >> 20))
                });
                match r {
                    Ok(summary) => {
                        self.log(&format!("   {} {}: {summary}", s.kb, s.role.title()));
                        safeos = Some(s);
                    }
                    Err(e) => {
                        let _ = mount.discard(&mut |_| {});
                        return Err(e.context(format!("updating WinRE with {}", s.kb)));
                    }
                }
            } else {
                self.log(&format!("   {} {}: the image has no WinRE", s.kb, s.role.title()));
            }
        }
        // Microsoft Defender platform, engine and signatures for images (KB4568292 kit, like
        // DefenderUpdateWinImage.ps1 AddUpdate); left out when the build turns Defender off
        let mut defender = None;
        ph.next("install.wim: defender, msrt, security app");
        if let Some(d) = set.of(Role::Defender).next().cloned() {
            if self.job.recipe.disables_defender() {
                self.log(&format!("   {} {}: left out, the build turns Microsoft Defender off", d.kb, d.role.title()));
            } else {
                match crate::defender::add_defender_kit(&mount.dir, &cache.join(&d.file_name), "amd64", &self.dir.join("update-defender")) {
                    Ok(s) => {
                        self.log(&format!("   {s}"));
                        defender = Some(d);
                    }
                    Err(e) => {
                        let _ = mount.discard(&mut |_| {});
                        return Err(e.context(format!("adding {}", d.kb)));
                    }
                }
            }
        }
        // the Malicious Software Removal Tool, likewise only when Defender stays
        let mut msrt = None;
        if let Some(m) = set.of(Role::Msrt).next().cloned() {
            if self.job.recipe.disables_defender() {
                self.log(&format!("   {} {}: left out, the build turns Microsoft Defender off", m.kb, m.role.title()));
            } else {
                match crate::defender::add_msrt(&mount.dir, &cache.join(&m.file_name), &self.dir.join("update-msrt")) {
                    Ok(s) => {
                        self.log(&format!("   {} {}: {s}", m.kb, m.role.title()));
                        msrt = Some(m);
                    }
                    Err(e) => {
                        let _ = mount.discard(&mut |_| {});
                        return Err(e.context(format!("adding {}", m.kb)));
                    }
                }
            }
        }
        // the Windows Security app update (one installer per architecture), likewise only with Defender
        let mut secapp = None;
        let sec_files: Vec<_> = set.of(Role::SecurityPlatform).cloned().collect();
        if let Some(first) = sec_files.first() {
            if self.job.recipe.disables_defender() {
                self.log(&format!("   {} {}: left out, the build turns Microsoft Defender off", first.kb, first.role.title()));
            } else if let Some(s) = sec_files.iter().find(|f| crate::secapp::pe_arch(&cache.join(&f.file_name)) == Some("x64")) {
                // the app offline (as DISM provisions it), the platform by its installer at the end of setup
                let exe = cache.join(&s.file_name);
                let r = crate::secapp::has_app(&mount.dir).and_then(|has| {
                    if !has {
                        return Ok(None);
                    }
                    crate::secapp::stage_platform(&mount.dir, &exe)?;
                    add_setupcomplete(&mount.dir, crate::secapp::PLATFORM_SETUPCOMPLETE_LINE)?;
                    Ok(Some(()))
                });
                match r {
                    Ok(Some(())) => {
                        self.log(&format!("   {} Windows Security platform: installer staged, runs once at the end of setup", s.kb));
                        secapp = Some(s.clone());
                    }
                    Ok(None) => self.log(&format!("   {} {}: the image provisions no Windows Security app, left out", s.kb, s.role.title())),
                    Err(e) => {
                        let _ = mount.discard(&mut |_| {});
                        return Err(e.context(format!("staging {}", s.kb)));
                    }
                }
                let r = crate::secapp::update_security_app(&mount.dir, &exe, "x64").and_then(|r| match r {
                    crate::secapp::SecAppOutcome::Replaced(r) => crate::secapp::apply_security(&mut mount, &r).map(|set| {
                        Some(if set { r.summary } else { format!("{} (the mount cannot set the folder's security descriptor)", r.summary) })
                    }),
                    crate::secapp::SecAppOutcome::Current => Ok(None),
                    crate::secapp::SecAppOutcome::Deferred(why) => Ok(Some(format!("app left to the installer ({why})"))),
                });
                match r {
                    Ok(Some(summary)) => self.log(&format!("   {} {}: {summary}", s.kb, s.role.title())),
                    Ok(None) => self.log(&format!("   {} {}: nothing to do (the image has this version or no provisioned app)", s.kb, s.role.title())),
                    Err(e) => {
                        let _ = mount.discard(&mut |_| {});
                        return Err(e.context(format!("adding {}", s.kb)));
                    }
                }
            } else {
                self.log(&format!("   {} {}: no installer for x64", first.kb, first.role.title()));
            }
        }
        ph.next("install.wim: commit");
        self.kept_mount = mount.commit_keep(&mut |l| self.log(l))?;
        if self.kept_mount.is_none() && !lean11_wim::is_mountpoint(&mount_dir) {
            let _ = lean11_wim::release_stale(&self.working_wim(), &mount_dir, &mut |_| {});
        }
        ph.next("boot.wim (wait)");
        // boot.wim (WinPE and Windows Setup): the cumulative update in every image, like Microsoft's
        // media dynamic update procedure; Windows Setup's setup binaries and boot manager files are kept
        // for the media
        let (lines, r) = boot.join();
        for l in &lines {
            self.log(l);
        }
        let (saved, rel) = r.with_context(|| format!("updating boot.wim with {}", lcu.kb))?;
        self.record_media(&rel)?;
        // the Setup Dynamic Update: setup files copied over the media's sources folder (only together
        // with the serviced boot.wim: its SetupPlatform needs Windows Setup's setuphost.exe after the
        // cumulative update, an unserviced one fails with 0xC1900100, VM test upd11)
        ph.next("setup dynamic update, media files");
        let mut setup_du = None;
        if let Some(s) = set.of(Role::SetupDynamic).next().cloned() {
            let written = crate::dynamic::apply_setup_du(&self.media(), &cache.join(&s.file_name), &self.dir.join("update-setupdu"))
                .with_context(|| format!("adding {}", s.kb))?;
            for rel in &written {
                self.record_media(rel)?;
            }
            self.log(&format!("   {} {}: {} files in the media's sources folder", s.kb, s.role.title(), written.len()));
            setup_du = Some(s);
        }
        // setup.exe and setuphost.exe have to match Windows Setup in boot.wim (else Setup fails, "a
        // media driver your computer needs is missing"), the boot manager files come from there too:
        // Microsoft's procedure copies them over the media after the Setup Dynamic Update
        let written = self.media_files_from_boot(&saved)?;
        self.log(&format!("   from boot.wim's Windows Setup: {}", written.join(", ")));
        let build = format!("{}.{}", img.build, target_rev);
        let lcu_done: Vec<&lean11_updates::UpdateFile> = if lcu_current { Vec::new() } else { checkpoint.iter().chain(std::iter::once(&lcu)).collect() };
        for f in lcu_done.into_iter().chain(ndp.iter()).chain(safeos.iter()).chain(defender.iter()).chain(msrt.iter()).chain(secapp.iter()).chain(setup_du.iter()) {
            self.job.updates.push(IntegratedUpdate { kb: f.kb.clone(), role: f.role.title().into(), title: f.title.clone(), file: f.file_name.clone(), build: build.clone() });
            self.op(format!("update:{}", f.kb), format!("Integrate {}: {}", f.role.title(), f.kb), "Completed", Some(f.title.clone()), None);
        }
        if let Some(i) = self.job.image.as_mut() {
            i.service_pack_build = target_rev.to_string();
        }
        // the update's package manifests stay for the removals (the image keeps them only in
        // servicing\MumX); the rest of the work goes
        cbs::add_mum_source(&crate::update_apply::update_meta_dir(&work));
        if !self.job.recipe.keep_work {
            for d in ["out", "lcu-xml", "ssu", "tmp"] {
                let _ = fs::remove_dir_all(work.join(d));
            }
        }
        Ok(())
    }

    fn service(&mut self) -> Result<()> {
        // (a resumed build: the integrated update's package manifests, see update_image)
        let lcu = crate::update_apply::update_meta_dir(&self.dir.join("update"));
        if lcu.is_dir() {
            cbs::add_mum_source(&lcu);
        }
        // a retried stage starts from the exported image again: forget the outcomes of the failed attempt
        let title = self.current_stage.clone();
        self.job.operations.retain(|o| o.stage != title || o.id.starts_with("stage:"));
        self.job.features.clear();
        self.job.capabilities.clear();
        self.job.cleanup.clear();
        self.job.removed.clear();
        self.job.warnings.retain(|w| !w.starts_with(LEGACY_APPX_WARNING));
        let mount_dir = self.dir.join("mount");
        let mount = match self.kept_mount.take() {
            Some(m) if m.dir == mount_dir && m.is_current(&self.working_wim(), 1) => m,
            other => {
                self.kept_mount = other;
                self.drop_kept_mount();
                Mount::rw(&self.working_wim(), 1, &mount_dir, &mut |l| self.log(l))?
            }
        };
        let result = self.service_mounted(&mount);
        let r = match result {
            Ok(()) => mount.commit(&mut |l| self.log(l)),
            Err(e) => {
                if let Err(discard) = mount.discard(&mut |l| self.log(l)) {
                    self.log(&format!("Could not discard the servicing workspace: {discard:#}"));
                }
                Err(e)
            }
        };
        // wimlib can leave its staging directory (~140 MB) next to the WIM after unmounting
        if r.is_ok() && !lean11_wim::is_mountpoint(&mount_dir) {
            let _ = lean11_wim::release_stale(&self.working_wim(), &mount_dir, &mut |_| {});
        }
        r
    }

    /// Removes optional features (with payload) and capabilities like DISM; see cbs.rs.
    fn remove_components(&mut self, root: &Path, targets: &[cbs::Target]) -> Result<usize> {
        let store = cbs::Store::open(root)?;
        let plan = store.plan(targets)?;
        for m in &plan.missing {
            self.log(&format!("   not in this image: {m}"));
        }
        if plan.packages.is_empty() && plan.pairs.is_empty() {
            return Ok(0);
        }
        self.log(&format!("   removing {} packages ({} features, {} capabilities)", plan.packages.len(), plan.features.len(), plan.capabilities.len()));
        let report = cbs::remove(&store, &plan, &mut |s| self.log(&format!("   {s}")))?;
        let (features, capabilities) = cbs::verify(root, &plan)?;
        for f in &features {
            self.log(&format!("Feature removal outcome: {} => {}.", f.name, f.describe()));
            self.op(format!("feature:{}", f.name), format!("Remove optional feature: {}", f.name), "Completed", Some(format!("Verified {}.", f.describe())), None);
        }
        for c in &capabilities {
            self.log(&format!("Capability removal outcome: {} => {}.", c.name, c.describe()));
            self.op(format!("capability:{}", c.name), format!("Request capability removal: {}", c.name), "Completed", Some(format!("Verified {}.", c.describe())), None);
        }
        self.job.features.extend(features);
        self.job.capabilities.extend(capabilities);
        Ok(report.packages)
    }

    fn selected(&self, id: &str) -> bool {
        self.job.recipe.options.iter().any(|o| o == id)
    }

    fn service_mounted(&mut self, m: &Mount) -> Result<()> {
        let root = m.dir.clone();
        let arch = self.job.image.as_ref().map(|i| i.arch().to_string()).unwrap_or_default();

        // custom servicing: expert actions, validated against this image's inventory first
        let mut actions = self.job.recipe.actions.clone();
        if !actions.is_empty() {
            self.log("Revalidating expert actions against the actual mounted image.");
            let items = inventory::read(&root)?;
            if self.job.recipe.adapt_actions {
                // template actions: matched by name, the result is what this job (and a resume) uses
                let (adapted, notes) = inventory::adapt(&actions, &items);
                for n in &notes {
                    self.log(&format!("template action: {n}"));
                }
                actions = adapted;
                self.job.recipe.actions = actions.clone();
                self.job.recipe.adapt_actions = false;
                // the adapted actions are this job's choice now, also for a resume's integrity check
                self.job.checkpoint.recipe = Some(recipe_digest(&self.job.recipe)?);
                self.save()?;
            }
            inventory::validate(&actions, &items)?;
            // with the real inventory the readable names are known too
            let breaking = crate::knowledge::breaking_choices(&self.job.recipe, Some(&items));
            if !breaking.is_empty() && !self.job.recipe.breaking_acknowledged {
                bail!("These custom actions break setup or Windows (red): {}. Accept with --accept-breaking.", breaking.join(", "));
            }
            let res = inventory::apply_servicing(&root, &actions, &mut |s| self.log(&format!("   {s}")))?;
            self.job.removed.push(format!("{} expert servicing actions", res.done));
            for a in actions.iter().filter(|a| matches!(a.kind, inventory::Kind::ProvisionedApp | inventory::Kind::Package | inventory::Kind::Capability | inventory::Kind::Feature)) {
                self.op(format!("expert:{:?}:{}", a.kind, a.identity), format!("Expert {:?}: {:?} {}", a.mode, a.kind, a.identity), "Completed", None, None);
            }
            self.job.features.extend(res.features);
            self.job.capabilities.extend(res.capabilities);
        }

        // provisioned apps
        let app_targets: Vec<&'static catalog::CleanupOption> = self
            .job
            .recipe
            .options
            .iter()
            .filter_map(|id| catalog::option(id))
            .filter(|o| o.kind == Kind::App)
            .collect();
        if !app_targets.is_empty() {
            let removed = appx::remove_provisioned(&root, &app_targets, &mut |s| self.log(s));
            match removed {
                Ok(list) if list.is_empty() => {
                    self.op("appx".into(), "Remove provisioned apps".into(), "Skipped", Some("No matching provisioned apps.".into()), None);
                }
                Ok(list) => {
                    for p in &list {
                        self.op(format!("app:{p}"), format!("Remove provisioned app: {p}"), "Completed", None, None);
                    }
                    self.job.removed.extend(list.into_iter().map(|p| format!("app {p}")));
                }
                Err(e) => {
                    self.op("appx".into(), "Remove provisioned apps".into(), "Failed", Some(format!("{e:#}")), None);
                    return Err(e.context("AppX removal failed"));
                }
            }
        }

        // features, capabilities, packages
        let cbs_targets: Vec<cbs::Target> = self
            .job
            .recipe
            .options
            .iter()
            .filter_map(|id| catalog::option(id))
            .flat_map(|o| {
                o.targets.iter().filter_map(move |t| match o.kind {
                    Kind::Feature => Some(cbs::Target::Feature(t.to_string())),
                    Kind::Capability => Some(cbs::Target::Capability(t.to_string())),
                    _ => None,
                })
            })
            .collect();
        // WebView2 is the hidden FOD capability Edge.Webview2.Platform: removing it through the store
        // keeps the component store healthy (deleting its files makes ScanHealth report 426 corrupt files)
        let mut cbs_targets = cbs_targets;
        if self.selected("edge-files") {
            cbs_targets.push(cbs::Target::Capability("Edge.Webview2.Platform".into()));
        }
        if !cbs_targets.is_empty() {
            // a failure may leave the servicing store half edited: fail the stage so the mount is discarded
            let n = self.remove_components(&root, &cbs_targets).context("removing features and capabilities")?;
            self.job.removed.push(format!("{n} servicing packages"));
        }

        // files
        let mut targets: Vec<String> = Vec::new();
        for id in self.job.recipe.options.clone() {
            targets.extend(catalog::file_targets(&id).into_iter().map(str::to_string));
        }
        for t in targets {
            match lean11_wim::resolve_ci(&root, &t) {
                Some(p) => {
                    remove_path(&p).with_context(|| format!("cannot remove {t}"))?;
                    self.log(&format!("removed {t}"));
                    self.op(format!("file:{t}"), format!("Remove {t}"), "Completed", None, None);
                    self.job.removed.push(t);
                }
                None => {
                    self.log(&format!("not present: {t}"));
                    self.op(format!("file:{t}"), format!("Remove {t}"), "Skipped", Some("Not present.".into()), None);
                }
            }
        }
        let removes_payload = self.job.recipe.trims_winsxs()
            || actions.iter().any(|a| a.kind == inventory::Kind::ComponentPayload && a.mode == inventory::Mode::Remove);
        if removes_payload {
            // no pending operations allowed: Core would delete the files pending operations need
            let pending = offline::pending_operations(&root)?;
            if !pending.is_empty() {
                for p in &pending {
                    self.log(&format!("Pending operation: {p}"));
                }
                bail!(
                    "Core stopped before trimming any component: the image has pending operations, and Core would delete the files \
                     needed to finish them at first boot. Build a serviceable Lean11, which keeps those files."
                );
            }
            self.log("No pending operations found.");
        }
        if self.job.recipe.trims_winsxs() {
            self.trim_winsxs(&root, &arch)?;
        }
        if self.job.recipe.removes_winre() {
            self.remove_winre(&root)?;
        }
        if !actions.is_empty() {
            let n = inventory::apply_native(&root, &actions, &mut |s| self.log(&format!("   {s}")))?;
            if n > 0 {
                self.job.removed.push(format!("{n} expert native actions"));
            }
        }
        if self.job.recipe.remove_redundant_data {
            let results = offline::clean_redundant_data(&root, &mut |s| self.log(s))?;
            let (files, bytes) = results.iter().fold((0, 0), |(f, b), r| (f + r.files, b + r.logical_bytes));
            self.job.removed.push(format!("redundant data: {files} files, {bytes} bytes"));
            for r in &results {
                self.op(format!("cleanup:{}", r.path), format!("Clean {}", r.path), &r.state.clone(), Some(r.detail.clone()), None);
            }
            self.job.cleanup = results;
        }

        // third-party drivers: the installed system and its recovery environment
        if self.job.recipe.has_drivers() {
            self.import_drivers(&root, "install.wim", false)?;
            if !self.job.recipe.removes_winre() {
                self.drivers_winre(&root)?;
            }
        }

        // registry
        self.apply_registry(&root)?;

        // optional remote access
        self.inject_ssh(&root, &arch)?;
        // additional software
        self.inject_software(&root, &arch)?;
        Ok(())
    }

    /// Resolves, downloads and stages the selected programs; SetupComplete.cmd installs them as SYSTEM.
    /// Checks the user's installers: content type, sha256, signature, arguments.
    fn prepare_installers(&mut self) -> Result<()> {
        self.job.installers.clear();
        let specs = self.job.recipe.installers.clone();
        for (i, spec) in specs.iter().enumerate() {
            let p = crate::software::prepare_installer(i + 1, spec)?;
            let shown = crate::drivers::printable(&p.staged.name);
            let sig = p.signature.label();
            // (the arguments themselves stay out of the log: they may carry keys or passwords)
            self.log(&format!("installer {shown}: {} {}, {sig}, arguments from {}", p.staged.kind, &p.staged.sha256[..12], p.args_from));
            if !p.signature.anchored() {
                if self.job.recipe.strict_signatures {
                    bail!("--strict-signatures: installer {shown} is {sig}");
                }
                self.warn(format!("Installer {shown}: {sig}. It runs as SYSTEM at the end of setup; only you vouch for it (sha256 {}).", p.staged.sha256));
            }
            self.job.installers.push(p);
        }
        Ok(())
    }

    fn inject_software(&mut self, root: &Path, arch: &str) -> Result<()> {
        let mut ids = self.job.recipe.software.clone();
        let tools = self.job.recipe.virtio_tools();
        if tools.contains(&crate::virtio::Tool::Winfsp) && !ids.iter().any(|i| i == "winfsp") {
            ids.push("winfsp".into());
        }
        let local: Vec<(crate::software::Staged, PathBuf)> = self
            .job
            .virtio
            .as_ref()
            .map(|v| {
                v.tools
                    .iter()
                    .map(|t| {
                        let st = crate::software::Staged {
                            id: format!("virtio-{}", t.tool.name()),
                            name: t.name.clone(),
                            version: t.version.clone(),
                            winget_id: String::new(),
                            url: t.url.clone(),
                            sha256: t.sha256.clone(),
                            kind: t.kind.clone(),
                            args: t.args.clone(),
                            file: t.file.clone(),
                        };
                        (st, t.path.clone())
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
            .into_iter()
            // the user's installers after the guest programs, before the catalog's programs
            .chain(self.job.installers.iter().map(|p| (p.staged.clone(), p.path.clone())))
            .collect::<Vec<_>>();
        if ids.is_empty() && local.is_empty() && self.job.recipe.winget.is_empty() {
            return Ok(());
        }
        let lang = self.job.image.as_ref().map(|i| i.default_language.clone()).filter(|l| !l.is_empty()).unwrap_or_else(|| "en-US".into());
        let names: Vec<String> = local.iter().map(|(s, _)| s.id.clone()).chain(ids.iter().cloned()).chain(self.job.recipe.winget.iter().cloned()).collect();
        self.log(&format!("Adding software ({}), language {lang}", names.join(", ")));
        lean11_wim::resolve_ci(root, "Windows").ok_or_else(|| anyhow!("image has no Windows directory"))?;
        // one lookup: parts missing in the image (Setup\Files without SSH) are created below
        let dir = lean11_wim::resolve_or_new(root, "Windows/Setup/Files/Software")?;
        fs::create_dir_all(&dir)?;
        let staged = crate::software::stage(&ids, &self.job.recipe.winget.clone(), &local, arch, &lang, &dir, &mut |m| self.log(&format!("   {m}")))?;
        add_setupcomplete(root, crate::software::SETUPCOMPLETE_LINE)?;
        for st in &staged {
            self.op(
                format!("software:{}", st.id),
                format!("Add {} {}", st.name, st.version),
                "Completed",
                Some(format!("{} {} sha256 {}", st.kind, st.url, st.sha256)),
                None,
            );
        }
        self.job.removed.push(format!("added software: {}", staged.iter().map(|s| format!("{} {}", s.name, s.version)).collect::<Vec<_>>().join(", ")));
        Ok(())
    }

    /// Adds an OpenSSH server and the authorized key so the installed Windows is reachable over SSH
    /// right after setup (built-in Administrator, elevated). Offline via SetupComplete.cmd (runs as SYSTEM).
    fn inject_ssh(&mut self, root: &Path, arch: &str) -> Result<()> {
        let Some(key) = self.job.recipe.ssh_authorized_key.clone() else { return Ok(()) };
        self.log("Adding the OpenSSH server and the authorized key (built-in Administrator).");
        let msi = lean11_msdl::openssh::msi(arch, &mut |m| self.log(m))?;
        lean11_wim::resolve_ci(root, "Windows").ok_or_else(|| anyhow!("image has no Windows directory"))?;
        let setup = lean11_wim::resolve_or_new(root, "Windows/Setup")?;
        // existing directories in any letter case are reused (the image is case-insensitive)
        let files = lean11_wim::resolve_or_new(&setup, "Files")?;
        fs::create_dir_all(&files)?;
        fs::copy(&msi, lean11_wim::resolve_or_new(&files, "OpenSSH.msi")?).with_context(|| "cannot stage OpenSSH.msi")?;
        let keys = ssh::authorized_keys(&key).ok_or_else(|| anyhow!("the SSH key is not a valid OpenSSH public key"))?;
        self.log(&format!("authorized keys: {}", ssh::key_summary(&key)));
        fs::write(lean11_wim::resolve_or_new(&files, "lean11_authorized_key.pub")?, keys.iter().map(|k| format!("{k}\r\n")).collect::<String>())?;
        fs::write(lean11_wim::resolve_or_new(&files, "lean11-ssh-setup.ps1")?, ssh::setup_script())?;
        fs::write(lean11_wim::resolve_or_new(&files, "lean11.psm1")?, ssh::MODULE_PSM1)?;
        add_setupcomplete(root, ssh::SETUPCOMPLETE_LINE)?;
        self.op("ssh".into(), "Add OpenSSH server and authorized key (Administrator)".into(), "Completed", None, None);
        self.job.removed.push("added OpenSSH server + authorized key (Administrator)".into());
        Ok(())
    }

    fn trim_winsxs(&mut self, root: &Path, arch: &str) -> Result<()> {
        let sxs = lean11_wim::resolve_ci(root, "Windows/WinSxS").ok_or_else(|| anyhow!("image has no WinSxS"))?;
        let keep = regex::Regex::new(catalog::CORE_KEEP_PATTERN).unwrap();
        let native = if arch == "arm64" { "arm64_" } else { "amd64_" };
        let names: Vec<String> = fs::read_dir(&sxs)?.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        for family in ["common-controls", "gdiplus", "servicing"] {
            if !names.iter().any(|n| n.to_ascii_lowercase().starts_with(native) && n.to_ascii_lowercase().contains(family)) {
                bail!("Core cannot identify the {arch} {family} runtime in this build; nothing was pruned");
            }
        }
        let mut count = 0usize;
        for n in &names {
            let path = sxs.join(n);
            if !path.is_dir() || catalog::CORE_KEEP_DIRS.iter().any(|k| k.eq_ignore_ascii_case(n)) || keep.is_match(n) {
                continue;
            }
            remove_path(&path)?;
            count += 1;
        }
        self.log(&format!("removed {count} WinSxS component directories (component store trimmed)"));
        self.job.removed.push(format!("{count} WinSxS component directories"));
        Ok(())
    }

    /// Copies the files kept from boot.wim's Windows Setup image over the media: sources\setup.exe
    /// and sources\setuphost.exe, bootmgfw.efi over every bootmgfw/bootx64/bootia32/bootaa64.efi,
    /// bootmgr.efi over every bootmgr.efi, boot.stl to efi\microsoft\boot\boot.stl.
    fn media_files_from_boot(&mut self, saved: &Path) -> Result<Vec<String>> {
        let media = self.media();
        let mut targets: Vec<(PathBuf, PathBuf)> = Vec::new();
        for name in ["setup.exe", "setuphost.exe"] {
            if saved.join(name).is_file() {
                let dst = lean11_wim::resolve_or_new(&media, &format!("sources/{name}"))?;
                targets.push((saved.join(name), dst));
            }
        }
        let mut stack = vec![media.clone()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d)?.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                let src = match n.as_str() {
                    "bootmgfw.efi" | "bootx64.efi" | "bootia32.efi" | "bootaa64.efi" => "bootmgfw.efi",
                    "bootmgr.efi" => "bootmgr.efi",
                    _ => continue,
                };
                if saved.join(src).is_file() {
                    targets.push((saved.join(src), p));
                }
            }
        }
        if saved.join("boot.stl").is_file() {
            let dst = lean11_wim::resolve_or_new(&media, "efi/microsoft/boot/boot.stl")?;
            targets.push((saved.join("boot.stl"), dst));
        }
        let mut out = Vec::new();
        for (src, dst) in targets {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&src, &dst).with_context(|| format!("copying {}", src.display()))?;
            let rel = dst.strip_prefix(&media)?.to_string_lossy().replace('\\', "/");
            self.record_media(&rel)?;
            out.push(rel);
        }
        Ok(out)
    }

    fn remove_winre(&mut self, root: &Path) -> Result<()> {
        if let Some(p) = lean11_wim::resolve_ci(root, "Windows/System32/Recovery/winre.wim") {
            remove_path(&p)?;
            self.log("removed Windows/System32/Recovery/winre.wim (no recovery environment)");
            self.job.removed.push("Windows/System32/Recovery/winre.wim".into());
        }
        Ok(())
    }

    // ---------------------------------------------------------------- drivers

    fn drivers_dir(&self) -> PathBuf {
        self.dir.join("drivers")
    }

    fn driver_arch(&self) -> Result<crate::drivers::Arch> {
        let img = self.job.image.as_ref().ok_or_else(|| anyhow!("the job has no selected image yet"))?;
        crate::drivers::Arch::parse(img.arch()).map_err(|_| anyhow!("drivers cannot be integrated into a {} image", img.arch()))
    }

    /// Copies the driver inputs into the job (archives opened, limits and path checks applied),
    /// picks the packages for the image's architecture and checks their signatures. Later stages
    /// import exactly these bytes (re-verified against the snapshot manifest).
    fn collect_drivers(&mut self) -> Result<()> {
        use crate::drivers;
        let arch = self.driver_arch()?;
        let dir = self.drivers_dir();
        // a retried stage collects again from the inputs
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        let mut inputs = self.job.recipe.drivers.clone();
        let virtio_dir = self.dir.join("virtio");
        if virtio_dir.exists() {
            fs::remove_dir_all(&virtio_dir)?;
        }
        self.job.virtio = None;
        if let Some(src) = self.job.recipe.virtio.clone() {
            let tools = self.job.recipe.virtio_tools();
            let want = self.job.recipe.virtio_sha256.clone();
            let prep = crate::virtio::prepare(&src, want.as_deref(), &tools, arch, &virtio_dir, &mut |m| self.log(&drivers::printable(m)))?;
            if !prep.reproducible {
                self.warn(format!("virtio-win latest ({}) follows new releases: a rebuild may get other drivers", prep.version));
            }
            for n in &prep.notes {
                self.warn(format!("virtio: {}", drivers::printable(n)));
            }
            inputs.push(prep.drivers.clone());
            self.job.virtio = Some(prep);
        }
        let snap = drivers::collect(&inputs, &dir, drivers::Limits::default(), &mut |m| self.log(&drivers::printable(m)))?;
        let (pkgs, skipped) = self.driver_packages(&snap, arch);
        // virtio drivers are attestation/WHQL signed by Microsoft: a broken signature means a changed
        // ISO (stop), other signers (smbus 2017 is signed by Red Hat only) are left out
        let mut virtio_excluded = Vec::new();
        if let Some(prep) = self.job.virtio.clone() {
            let vdir = snap
                .sources
                .iter()
                .find(|s| s.input == prep.drivers)
                .map(|s| format!("{}/", s.dir))
                .filter(|d| d.len() > 1)
                .ok_or_else(|| anyhow!("virtio-win: the collected drivers are not in the snapshot"))?;
            for p in pkgs.iter().filter(|p| p.inf.starts_with(&vdir)) {
                match p.signature.as_ref().map(|s| s.status) {
                    Some(lean11_sign::Status::SignedMicrosoft) => {}
                    Some(lean11_sign::Status::Invalid) => {
                        bail!("virtio-win {}: {} has an invalid signature; the ISO is not the published one", prep.version, drivers::printable(&p.inf))
                    }
                    st => {
                        let st = st.map(|s| s.label()).unwrap_or("not checked");
                        self.warn(format!("virtio-win {}: {} is {st}, not signed by Microsoft: left out", prep.version, drivers::printable(&p.inf)));
                        virtio_excluded.push(p.inf.clone());
                    }
                }
            }
            if !pkgs.iter().any(|p| {
                p.inf.starts_with(&vdir) && p.signature.as_ref().map(|s| s.status) == Some(lean11_sign::Status::SignedMicrosoft)
            }) {
                bail!("virtio-win {}: no Microsoft-signed driver package for {} found", prep.version, arch.name());
            }
            // guest installers: virtio-win 0.1.302 ships them unsigned
            let mut unsigned = Vec::new();
            for t in &prep.tools {
                match crate::virtio::installer_signature(t) {
                    Some(signer) => self.log(&format!("virtio: {} signed by {}", t.file, drivers::printable(&signer))),
                    None => unsigned.push(t.file.clone()),
                }
            }
            if !unsigned.is_empty() {
                if self.job.recipe.strict_signatures {
                    bail!("--strict-signatures: the virtio guest installers {} carry no verified signature", unsigned.join(", "));
                }
                self.warn(format!(
                    "The virtio guest installers {} carry no verified signature (MSI signatures are not checked; virtio-win {} ships them unsigned). They run as SYSTEM after setup; integrity rests on HTTPS{}.",
                    unsigned.join(", "),
                    prep.version,
                    if self.job.recipe.virtio_sha256.is_some() { " and the pinned sha256" } else { " (pin the ISO with --virtio-sha256)" }
                ));
            }
            if let Some(v) = &mut self.job.virtio {
                v.excluded = virtio_excluded.clone();
            }
        }
        for n in &snap.notes {
            self.log(&format!("drivers: {}", drivers::printable(n)));
        }
        for s in &skipped {
            self.log(&format!("drivers: skipped {}: {}", drivers::printable(&s.inf), drivers::printable(&s.reason)));
        }
        self.job.drivers.clear();
        let mut bad = Vec::new();
        for p in &pkgs {
            let status = p.signature.as_ref().map(|s| s.status);
            let mut notes: Vec<String> = p.warnings.iter().map(|w| drivers::printable(w)).collect();
            if virtio_excluded.contains(&p.inf) {
                notes.push("left out: virtio-win drivers must be signed by Microsoft".into());
            }
            match status {
                Some(lean11_sign::Status::Unsigned) => {
                    bad.push(p.inf.clone());
                    notes.push("unsigned: Windows loads it only with Secure Boot and driver signature enforcement off".into());
                }
                Some(lean11_sign::Status::Invalid) => {
                    bad.push(p.inf.clone());
                    let why = p.signature.as_ref().and_then(|s| s.reason.clone()).unwrap_or_default();
                    notes.push(format!("invalid signature, not integrated: {}", drivers::printable(&why)));
                }
                Some(lean11_sign::Status::SignedMicrosoft | lean11_sign::Status::SignedThirdParty) => {}
                None => {
                    bad.push(p.inf.clone());
                    notes.push("signature not checked".into());
                }
            }
            self.log(&format!(
                "drivers: {} ({}, {}, {}): {}",
                drivers::printable(&p.inf),
                drivers::printable(&p.class),
                drivers::printable(&p.provider),
                drivers::printable(&p.driver_ver),
                status.map(|s| s.label()).unwrap_or("not checked")
            ));
            self.job.drivers.push(IntegratedDriver {
                inf: drivers::printable(&p.inf),
                class: drivers::printable(&p.class),
                provider: drivers::printable(&p.provider),
                version: drivers::printable(&p.driver_ver),
                signature: status.map(|s| s.label()).unwrap_or("not checked").to_string(),
                images: Vec::new(),
                notes,
            });
        }
        if self.job.recipe.strict_signatures && !bad.is_empty() {
            bail!("--strict-signatures: {} driver package(s) not validly signed: {}", bad.len(), drivers::printable(&bad.join(", ")));
        }
        if !bad.is_empty() {
            self.warn(format!(
                "{} driver package(s) are not validly signed (with Secure Boot on, an unsigned package's driver loads only if its own files carry a Microsoft signature; invalid ones are left out): {}",
                bad.len(),
                drivers::printable(&bad.join(", "))
            ));
        }
        if pkgs.is_empty() {
            self.warn(format!("No driver package for {} was found in the given driver paths.", arch.name()));
        }
        Ok(())
    }

    fn driver_packages(&self, snap: &crate::drivers::Snapshot, arch: crate::drivers::Arch) -> (Vec<crate::drivers::Package>, Vec<crate::drivers::Skipped>) {
        let (mut pkgs, skipped) = crate::drivers::scan(snap, arch);
        crate::drivers::check_signatures(snap, &mut pkgs, lean11_sign::unix_now());
        (pkgs, skipped)
    }

    /// Imports the collected packages into a mounted image (`setup` limits them to the boot classes
    /// unless the recipe asks for all). Packages with an invalid signature are never imported.
    fn import_drivers(&mut self, root: &Path, image: &str, setup: bool) -> Result<usize> {
        use crate::{driver_import, drivers};
        let arch = self.driver_arch()?;
        let raw = fs::read(self.drivers_dir().join("manifest.json")).context("the job has no driver snapshot; start a new build")?;
        let snap: drivers::Snapshot = serde_json::from_slice(&raw).context("reading the driver snapshot")?;
        if snap.policy != drivers::POLICY_VERSION || snap.root != self.drivers_dir().join("src") {
            bail!("The driver snapshot of this job was made by another lean11 version or moved; start a new build.");
        }
        snap.verify_all().context("the collected driver files changed after they were collected; start a new build")?;
        let (pkgs, _) = self.driver_packages(&snap, arch);
        let all = self.job.recipe.drivers_all_images;
        let strict = self.job.recipe.strict_signatures;
        let excluded = self.job.virtio.as_ref().map(|v| v.excluded.clone()).unwrap_or_default();
        let pkgs: Vec<drivers::Package> = pkgs
            .into_iter()
            .filter(|p| !excluded.contains(&p.inf))
            .filter(|p| {
                let st = p.signature.as_ref().map(|s| s.status);
                match st {
                    Some(lean11_sign::Status::Invalid) => false,
                    // the snapshot was checked when collected; strict imports only signed packages
                    Some(lean11_sign::Status::SignedMicrosoft | lean11_sign::Status::SignedThirdParty) => true,
                    _ => !strict,
                }
            })
            .filter(|p| !setup || all || BOOT_DRIVER_CLASSES.iter().any(|c| c.eq_ignore_ascii_case(p.class.trim())))
            .collect();
        // a retried stage imports again into a fresh image
        for d in &mut self.job.drivers {
            d.images.retain(|i| !i.starts_with(&format!("{image} ")));
        }
        if pkgs.is_empty() {
            self.log(&format!("{image}: no driver package for this image"));
            return Ok(0);
        }
        let opt = driver_import::Options { oem_root: "X:\\lean11\\drivers".into(), now: std::time::SystemTime::now() };
        let res = driver_import::import(root, &snap, &pkgs, arch, &opt).with_context(|| format!("importing drivers into {image}"))?;
        // the report shows the signature as checked at this import (it was checked again above)
        let labels: std::collections::HashMap<String, &'static str> = pkgs
            .iter()
            .map(|p| (drivers::printable(&p.inf), p.signature.as_ref().map(|s| s.status.label()).unwrap_or("not checked")))
            .collect();
        let mut n = 0;
        for r in &res {
            let inf = drivers::printable(&r.inf);
            match &r.skipped {
                Some(why) => self.log(&format!("{image}: {inf} not imported: {}", drivers::printable(why))),
                None => {
                    n += 1;
                    self.log(&format!("{image}: {inf} -> {} ({})", drivers::printable(&r.oem), drivers::printable(&r.store)));
                    for w in &r.warnings {
                        self.warn(format!("{image}: {inf}: {}", drivers::printable(w)));
                    }
                    if let Some(d) = self.job.drivers.iter_mut().find(|d| d.inf == inf) {
                        if let Some(l) = labels.get(&inf) {
                            d.signature = l.to_string();
                        }
                        d.images.push(format!("{image} {}", drivers::printable(&r.oem)));
                    }
                }
            }
        }
        self.op(format!("drivers:{image}"), format!("Import drivers into {image}"), "Completed", Some(format!("{n} of {} package(s) imported.", pkgs.len())), None);
        Ok(n)
    }

    /// Imports the boot-class drivers into the WinRE image inside the mounted install image.
    fn drivers_winre(&mut self, root: &Path) -> Result<()> {
        let Some(target) = lean11_wim::resolve_ci(root, "Windows/System32/Recovery/Winre.wim") else {
            self.log("WinRE: not in this image, no drivers to add");
            return Ok(());
        };
        let (copy, fresh) = (self.dir.join("winre.wim"), self.dir.join("winre-new.wim"));
        let mount_dir = self.dir.join("mount-winre");
        for f in [&copy, &fresh] {
            let _ = fs::remove_file(f);
        }
        fs::copy(&target, &copy).context("copying Winre.wim")?;
        let mount = Mount::rw(&copy, 1, &mount_dir, &mut |l| self.log(l))?;
        let dir = mount.dir.clone();
        match self.import_drivers(&dir, "WinRE", true) {
            Ok(0) => {
                // nothing for WinRE: leave Winre.wim as it is
                mount.discard(&mut |l| self.log(l))?;
                let _ = fs::remove_file(&copy);
                return Ok(());
            }
            Ok(_) => {}
            Err(e) => {
                let _ = mount.discard(&mut |_| {});
                return Err(e);
            }
        }
        mount.commit(&mut |l| self.log(l))?;
        if !lean11_wim::is_mountpoint(&mount_dir) {
            let _ = lean11_wim::release_stale(&copy, &mount_dir, &mut |_| {});
        }
        lean11_wim::export(&copy, 1, &fresh, Compression::Lzx, &mut |l| self.log(l))?;
        replace_file(&fresh, &target).context("writing Winre.wim back")?;
        for f in [&copy, &fresh] {
            let _ = fs::remove_file(f);
        }
        Ok(())
    }

    fn apply_registry(&mut self, root: &Path) -> Result<()> {
        let path = |rel: &str| lean11_wim::resolve_ci(root, rel).ok_or_else(|| anyhow!("image has no {rel}"));
        let mut software = Hive::open(&path("Windows/System32/config/SOFTWARE")?, true)?;
        let mut system = Hive::open(&path("Windows/System32/config/SYSTEM")?, true)?;
        let mut user = Hive::open(&path("Users/Default/NTUSER.DAT")?, true)?;
        let mut dot_default = Hive::open(&path("Windows/System32/config/DEFAULT")?, true)?;
        let current = system.get("Select", "Current")?.and_then(|d| d.as_dword()).filter(|c| (1..1000).contains(c)).unwrap_or(1);
        let control_set = format!("ControlSet{current:03}");

        let mut ops: Vec<RegOp> = Vec::new();
        for id in self.job.recipe.options.clone() {
            ops.extend(catalog::registry_ops(&id));
        }
        if self.job.recipe.local_account {
            ops.extend(catalog::local_account_ops());
        }
        if self.job.recipe.is_core() {
            ops.extend(catalog::core_policy_ops());
        } else if self.job.recipe.disables_updates() && !self.job.recipe.options.iter().any(|o| o == "disable-windows-update") {
            // trim-winsxs of a recipe made before it implied disable-windows-update
            ops.extend(catalog::update_policy_ops());
        }
        let mut count = 0;
        for op in ops {
            match op {
                RegOp::Set(v) => {
                    let key = v.key.replace("{ControlSet}", &control_set);
                    let hive = match v.hive {
                        H::Software => &mut software,
                        H::System => &mut system,
                        H::DefaultUser => &mut user,
                        H::DotDefault => &mut dot_default,
                    };
                    // never create service registrations that do not exist
                    if v.hive == H::System && key.contains("\\Services\\") && hive.key(&key)?.is_none() {
                        self.log(&format!("not present: SYSTEM\\{key}"));
                        continue;
                    }
                    let data = match v.value {
                        Value::Dword(d) => RegData::dword(d),
                        Value::Sz(s) => RegData::sz(s),
                    };
                    hive.set(&key, v.name, &data)?;
                    count += 1;
                }
                RegOp::DeleteKey { hive, key } => {
                    let h = match hive {
                        H::Software => &mut software,
                        H::System => &mut system,
                        H::DefaultUser => &mut user,
                        H::DotDefault => &mut dot_default,
                    };
                    if h.delete_key(key)? {
                        self.log(&format!("deleted key {key}"));
                    }
                }
            }
        }
        // Edge's installed-program entry goes after its files:
        // only "Microsoft Edge" with the expected identity; Edge Update and WebView2 entries stay.
        if self.selected("edge-files") {
            for pf in ["Program Files", "Program Files (x86)"] {
                if lean11_wim::resolve_ci(root, &format!("{pf}/Microsoft/Edge")).is_some() {
                    bail!("Edge files remain in the offline image. Its installed-program entry was not removed.");
                }
            }
            for path in [r"Microsoft\Windows\CurrentVersion\Uninstall", r"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"] {
                let key = format!(r"{path}\Microsoft Edge");
                let Some(node) = software.key(&key)? else { continue };
                let s = |n: &str| software.value(node, n).ok().flatten().and_then(|d| d.as_string()).unwrap_or_default();
                if !s("DisplayName").eq_ignore_ascii_case("Microsoft Edge") || !s("Publisher").eq_ignore_ascii_case("Microsoft Corporation") {
                    self.log(&format!("Retained offline uninstall entry with an unexpected identity: {key}"));
                    continue;
                }
                software.delete_key(&key)?;
                if software.key(&key)?.is_some() {
                    bail!("The offline Edge installed-program entry could not be removed.");
                }
                self.log(&format!("Removed offline Edge uninstall entry: {key}"));
            }
        }
        let mut off: Vec<&str> = Vec::new();
        if self.job.recipe.disables_updates() {
            off.extend(catalog::UPDATE_SERVICES);
        }
        if self.job.recipe.disables_defender() {
            off.extend(catalog::DEFENDER_SERVICES);
        }
        if !off.is_empty() {
            let sets: Vec<String> = system.children(system.root()).into_iter().map(|(n, _)| n).filter(|n| is_control_set(n)).collect();
            for cs in sets {
                for svc in &off {
                    let key = format!(r"{cs}\Services\{svc}");
                    if system.key(&key)?.is_some() {
                        system.set(&key, "Start", &RegData::dword(4))?;
                        count += 1;
                        self.log(&format!("disabled service {key}"));
                    }
                }
            }
        }
        // privacy settings
        let privacy = crate::privacy::resolve(&self.job.recipe, &mut |m| self.log(m))?;
        let mut privacy_hosts = std::collections::BTreeSet::new();
        if !privacy.is_empty() {
            let sets: Vec<String> = system.children(system.root()).into_iter().map(|(n, _)| n).filter(|n| is_control_set(n)).collect();
            let mut hv = crate::privacy::Hives { software: &mut software, system: &mut system, user: &mut user, dot_default: &mut dot_default };
            let a = crate::privacy::apply_registry(root, &privacy, &mut hv, &sets, &control_set)?;
            for sk in &a.skipped {
                self.log(&format!("privacy: {sk}"));
            }
            let mut tasks = 0;
            for t in &a.tasks {
                if crate::privacy::disable_task(root, &mut software, t)? {
                    tasks += 1;
                } else {
                    self.log(&format!("privacy: task {t} not in the image"));
                }
            }
            if tasks > 0 {
                self.log(&format!("privacy: {tasks} scheduled tasks disabled"));
            }
            self.log(&format!("privacy: {} settings, {} registry values, {} services, {} hosts entries", privacy.len(), a.registry, a.services, a.hosts.len()));
            count += a.registry + a.services;
            privacy_hosts = a.hosts;
        }
        if crate::privacy::after_setup_user_script(&privacy).is_some() {
            let k = format!(r"Microsoft\Active Setup\Installed Components\{}", crate::privacy::ACTIVE_SETUP_ID);
            software.set(&k, "", &RegData::sz("lean11 privacy settings"))?;
            software.set(
                &k,
                "StubPath",
                &RegData {
                    kind: lean11_hive::REG_EXPAND_SZ,
                    data: RegData::sz(&format!(r"%SystemRoot%\System32\cmd.exe /c call %SystemRoot%\Setup\Scripts\{}", crate::privacy::AFTER_SETUP_USER_SCRIPT)).data,
                },
            )?;
            software.set(&k, "Version", &RegData::sz("1,0"))?;
            software.set(&k, "IsInstalled", &RegData::dword(1))?;
        }
        for h in [&mut software, &mut system, &mut user, &mut dot_default] {
            h.commit()?;
        }
        if !privacy_hosts.is_empty() {
            let hosts = lean11_wim::resolve_ci(root, "Windows/System32/drivers/etc/hosts").ok_or_else(|| anyhow!("image has no hosts file"))?;
            let old = fs::read(&hosts)?;
            let text = String::from_utf8(old).map_err(|_| anyhow!("the image's hosts file is not UTF-8"))?;
            fs::write(&hosts, crate::privacy::hosts_file(&text, &privacy_hosts))?;
            self.log(&format!("privacy: {} host names blocked in the hosts file", privacy_hosts.len()));
        }
        // values that setup itself resets (security template, language setup) are written again after
        // it: once at the first sign-in (answer file FirstLogonCommands), per account by Active Setup,
        // and HKLM ones on every start by the local Group Policy (Registry.pol)
        if crate::privacy::needs_after_setup(&privacy) {
            let scripts = setup_scripts_dir(root)?;
            let put = |name: &str, text: Option<String>| -> Result<()> {
                if let Some(t) = text {
                    let path = lean11_wim::resolve_or_new(&scripts, name)?;
                    fs::write(path, t)?;
                }
                Ok(())
            };
            put(crate::privacy::AFTER_SETUP_SCRIPT, crate::privacy::after_setup_script(&privacy))?;
            put(crate::privacy::AFTER_SETUP_USER_SCRIPT, crate::privacy::after_setup_user_script(&privacy))?;
            if let Some(entries) = crate::privacy::registry_pol_entries(&privacy) {
                let sys32 = lean11_wim::resolve_ci(root, "Windows/System32").ok_or_else(|| anyhow!("image has no System32"))?;
                let gp = lean11_wim::resolve_or_new(&sys32, "GroupPolicy")?;
                let machine = lean11_wim::resolve_or_new(&gp, "Machine")?;
                fs::create_dir_all(&machine)?;
                let pol = lean11_wim::resolve_or_new(&machine, "Registry.pol")?;
                let old = if pol.is_file() { Some(fs::read(&pol)?) } else { None };
                let new = crate::privacy::registry_pol(old.as_deref(), &entries)?;
                let changed = old.as_deref() != Some(new.as_slice());
                if changed {
                    fs::write(&pol, new)?;
                }
                // gpt.ini must name the registry extension; the version only rises when the policy changed
                let ini = lean11_wim::resolve_or_new(&gp, "gpt.ini")?;
                let (old_ini, utf16) = if ini.is_file() {
                    let b = fs::read(&ini)?;
                    match b.strip_prefix(&[0xff, 0xfe]) {
                        Some(body) if body.len() % 2 == 0 => {
                            let u: Vec<u16> = body.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                            (Some(String::from_utf16(&u).map_err(|_| anyhow!("the image's gpt.ini is not valid UTF-16"))?), true)
                        }
                        _ => (Some(String::from_utf8(b).map_err(|_| anyhow!("the image's gpt.ini is neither UTF-8 nor UTF-16"))?), false),
                    }
                } else {
                    (None, false)
                };
                let has_ext = old_ini.as_deref().is_some_and(|t| t.to_ascii_uppercase().contains("{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}"));
                if changed || !has_ext {
                    let text = crate::privacy::gpt_ini(old_ini.as_deref());
                    let bytes = if utf16 {
                        [0xff, 0xfe].into_iter().chain(text.encode_utf16().flat_map(|c| c.to_le_bytes())).collect()
                    } else {
                        text.into_bytes()
                    };
                    fs::write(&ini, bytes)?;
                }
            }
            if self.job.recipe.ssh_authorized_key.is_some() {
                add_setupcomplete(root, crate::privacy::SETUPCOMPLETE_COMMAND)?;
            }
            self.log("privacy: values reset by setup are written again at the first sign-in, per account (Active Setup) and by the local Group Policy");
        }
        self.log(&format!("registry: {count} values written and verified"));
        self.job.registry_values = count;
        self.op("registry".into(), "Apply registry settings".into(), "Completed", Some(format!("{count} values written.")), None);
        Ok(())
    }

    // ---------------------------------------------------------------- compress

    fn compress(&mut self) -> Result<()> {
        let dir = self.dir.join("compress");
        fs::create_dir(&dir).context("creating a fresh compression directory")?;
        // the compressor threads are counted from the memory left: give back what the earlier stages
        // kept (manifest texts, freed heap pages) and log the room, so a slow compression shows why
        let gib = |b: Option<u64>| b.map_or_else(|| "?".to_string(), |b| format!("{:.1}", b as f64 / (1u64 << 30) as f64));
        let before = lean11_wim::platform::available_memory();
        crate::servicing::drop_mum_texts();
        lean11_wim::platform::release_free_heap();
        let after = lean11_wim::platform::available_memory();
        self.log(&format!("Memory available for compression: {} GiB ({} GiB before releasing caches)", gib(after), gib(before)));
        let result = self.place_compressed_image();
        if result.is_err() && let Err(e) = self.clean_compression() {
            self.log(&format!("Could not clean up after compression: {e:#}"));
        }
        result
    }

    fn clean_compression(&self) -> Result<()> {
        let dir = self.dir.join("compress");
        let partial = dir.join(self.job.recipe.compression.file_name());
        if partial.try_exists()? {
            fs::remove_file(&partial).with_context(|| format!("removing {}", partial.display()))?;
        }
        fs::remove_dir(&dir).with_context(|| format!("removing {}", dir.display()))
    }

    fn place_compressed_image(&mut self) -> Result<()> {
        let comp = self.job.recipe.compression;
        let want = self.job.image.as_ref().ok_or_else(|| anyhow!("the job has no image record"))?;
        let working = lean11_wim::info(&self.working_wim())?;
        // Servicing may change the revision, including when the saved update target differs from
        // the already installed revision. Compression must preserve the actual working revision.
        let current = validate_install_image(&working, want, false).context("Checking the serviced installation image")?;
        let partial = self.dir.join("compress").join(comp.file_name());
        lean11_wim::export_level(&self.working_wim(), 1, &partial, comp, self.job.recipe.compress_level, &mut |l| self.log(l))?;
        let images = lean11_wim::info(&partial)?;
        validate_install_image(&images, current, true).context("Checking the final installation image")?;
        self.log("Hashing the compressed image…");
        let digest = checkpoint_digest(&partial)?;
        self.log(&format!("{}: {:.2} GiB", comp.file_name(), digest.0 as f64 / 1073741824.0));
        let media = self.media();
        let present = list_files(&media)?;
        if !same_media_files(&present, self.job.checkpoint.media.keys())
            || present.iter().any(|p| p.eq_ignore_ascii_case("sources/install.wim") || p.eq_ignore_ascii_case("sources/install.esd"))
        {
            bail!("Unexpected files in staged media before compression placement. Check the job directory.");
        }
        let rel = format!("sources/{}", comp.file_name());
        // No replacement. Keep the private name until save so rollback can check file identity.
        fs::hard_link(&partial, media.join(&rel)).context("placing the compressed installation image")?;
        self.job.checkpoint.media.insert(rel, digest);
        Ok(())
    }

    fn rollback_compression(&mut self) -> Result<()> {
        let name = self.job.recipe.compression.file_name();
        let rel = format!("sources/{name}");
        let expected = self.job.checkpoint.media.remove(&rel).context("missing compressed image record")?;
        let dest = self.media().join(rel);
        let partial = self.dir.join("compress").join(name);
        let identity = |path: &Path| -> Result<_> {
            let meta = fs::symlink_metadata(path)?;
            if !meta.is_file() {
                bail!("{} is no longer a regular file", path.display());
            }
            let stat = lean11_wim::platform::stat_of(path, &meta)?;
            Ok((stat.dev, stat.ino))
        };
        if !digest_matches(&partial, &expected)? || identity(&partial)? != identity(&dest)? {
            bail!("{} changed during compression. Leaving both files for inspection.", dest.display());
        }
        fs::remove_file(&dest).with_context(|| format!("removing {}", dest.display()))?;
        self.clean_compression()
    }

    // ---------------------------------------------------------------- boot.wim

    fn boot_image(&mut self) -> Result<()> {
        let bypass = self.selected("hardware-bypass");
        // legacy installer: Core, an explicit WinSxS payload removal, or no WinRE (the current setup extracts
        // Windows\System32\Recovery\winre.wim from install.wim as its SafeOS and fails with 0x80070003 without it)
        let legacy = self.job.recipe.trims_winsxs()
            || self.job.recipe.removes_winre()
            || self.job.recipe.actions.iter().any(|a| a.kind == inventory::Kind::ComponentPayload && a.mode == inventory::Mode::Remove);
        let drivers = self.job.recipe.has_drivers();
        if !bypass && !legacy && !drivers {
            self.log("setup image unchanged");
            return Ok(());
        }
        // edit a private copy; the staged boot.wim is replaced only after the copy committed and validated
        let staged = lean11_wim::resolve_ci(&self.media(), "sources/boot.wim").ok_or_else(|| anyhow!("the media has no sources/boot.wim"))?;
        let private_dir = self.dir.join("setup");
        let _ = fs::remove_dir_all(&private_dir);
        fs::create_dir_all(&private_dir)?;
        let boot = private_dir.join("boot.wim");
        fs::copy(&staged, &boot)?;
        let images = lean11_wim::info(&boot)?;
        let setup = images
            .iter()
            .find(|i| i.name.to_ascii_lowercase().contains("setup"))
            .or_else(|| images.iter().find(|i| i.index == 2))
            .ok_or_else(|| anyhow!("Cannot identify Windows Setup in boot.wim."))?
            .index;
        let mount_dir = self.dir.join("mount-boot");
        let m = Mount::rw(&boot, setup, &mount_dir, &mut |l| self.log(l))?;
        let r = (|| -> Result<()> {
            if bypass {
                let p = lean11_wim::resolve_ci(&m.dir, "Windows/System32/config/SYSTEM").ok_or_else(|| anyhow!("setup image has no SYSTEM hive"))?;
                let mut system = Hive::open(&p, true)?;
                for op in catalog::setup_bypass_ops() {
                    if let RegOp::Set(v) = op {
                        let Value::Dword(d) = v.value else { continue };
                        system.set(v.key, v.name, &RegData::dword(d))?;
                    }
                }
                system.commit()?;
                self.log("setup image: hardware checks bypassed");
            }
            if legacy {
                let exe = ["sources/setup_old.exe", "sources/setup.exe"]
                    .into_iter()
                    .find(|p| lean11_wim::resolve_ci(&m.dir, p).and_then(|f| f.metadata().ok()).is_some_and(|x| x.len() > 0))
                    .ok_or_else(|| anyhow!("This Windows Setup image has no usable legacy installer. Core/component-store removals require media containing sources\\setup.exe."))?;
                let sys32 = lean11_wim::resolve_ci(&m.dir, "Windows/System32").ok_or_else(|| anyhow!("the Windows Setup image has no Windows\\System32"))?;
                let content = format!("[LaunchApps]\r\n%SYSTEMROOT%\\System32\\wpeinit.exe\r\n%SYSTEMDRIVE%\\{}\r\n", exe.replace('/', "\\"));
                let ini = lean11_wim::resolve_or_new(&sys32, "winpeshl.ini")?;
                fs::write(&ini, &content)?;
                self.log(&format!("setup image: legacy installer {exe}"));
            }
            if drivers {
                self.import_drivers(&m.dir, "boot.wim", true)?;
            }
            Ok(())
        })();
        match r {
            Ok(()) => m.commit(&mut |l| self.log(l))?,
            Err(e) => {
                let _ = m.discard(&mut |_| {});
                return Err(e);
            }
        }
        let edited = lean11_wim::info(&boot)?;
        let idx = |v: &[ImageInfo]| v.iter().map(|i| i.index).collect::<Vec<_>>();
        if idx(&edited) != idx(&images) {
            let _ = fs::remove_dir_all(&private_dir);
            bail!("The edited Windows Setup image no longer lists its original indexes. The staged boot.wim was left unchanged.");
        }
        fs::rename(&boot, &staged)?;
        // media paths are recorded with '/' on every platform (list_files, the ISO writer)
        let rel = staged.strip_prefix(self.media())?.to_string_lossy().replace('\\', "/");
        self.record_media(&rel)?;
        let _ = fs::remove_dir_all(&private_dir);
        Ok(())
    }

    // ---------------------------------------------------------------- iso

    /// Writes `autounattend.xml` to the media root: both the ISO and the USB stick need it (without it setup
    /// asks every question and neither the first-sign-in scripts nor SetupComplete's fallbacks run).
    fn write_unattend(&mut self) -> Result<()> {
        let media = self.media();
        let arch = self.job.image.as_ref().map(|i| i.arch().to_string()).unwrap_or_else(|| "x64".into());
        let xml = unattend::build(&unattend::UnattendOptions {
            arch: if arch == "arm64" { "arm64" } else { "amd64" },
            compact: self.job.recipe.compact,
            local_account: self.job.recipe.local_account,
            answers: unattend::Answers::resolve(
                &self.job.recipe.setup_answers,
                self.job.image.as_ref().map(|i| i.default_language.as_str()).unwrap_or(""),
            ),
            first_logon: crate::privacy::resolve(&self.job.recipe, &mut |_| {})?
                .iter()
                .any(|s| s.ops.iter().any(|o| o.after_setup))
                .then_some((crate::privacy::FIRST_LOGON_COMMAND, "lean11 privacy settings"))
                .into_iter()
                // SetupComplete.cmd is skipped when setup uses an OEM product key: the first sign-in sets up SSH and
                // installs the software then (each script does nothing when SetupComplete ran it)
                .chain(self.job.recipe.ssh_authorized_key.is_some().then_some((ssh::FIRST_LOGON_COMMAND, "lean11 SSH access")))
                .chain(self.job.recipe.stages_software().then_some((crate::software::FIRST_LOGON_COMMAND, "lean11 software")))
                .chain(
                    self.job.updates.iter().any(|u| u.kb == "KB5007651").then_some((crate::secapp::PLATFORM_FIRST_LOGON_COMMAND, "lean11 Windows Security platform")),
                )
                .collect(),
        });
        let a = &self.job.recipe.setup_answers;
        if a.enabled {
            let what = match &a.account {
                Some(n) if a.has_password() => format!("account {n} with a password (readable in autounattend.xml on the media)"),
                Some(n) => format!("account {n} without a password"),
                None => "the account is asked for".into(),
            };
            self.log(&format!("setup answers: region, keyboard, network and privacy pages answered; {what}"));
        }
        fs::write(media.join("autounattend.xml"), xml)?;
        self.record_media("autounattend.xml")?;
        self.save()
    }

    fn make_iso(&mut self) -> Result<()> {
        self.write_unattend()?;
        let media = self.media();
        let arch = self.job.image.as_ref().map(|i| i.arch().to_string()).unwrap_or_else(|| "x64".into());
        let has = |p: &str| lean11_wim::resolve_ci(&media, p).is_some_and(|f| f.is_file());
        let uefi = if self.job.recipe.no_prompt && has(lean11_iso::UEFI_BOOT_NOPROMPT) { lean11_iso::UEFI_BOOT_NOPROMPT } else { lean11_iso::UEFI_BOOT };
        let rel = |p: &str| -> Option<String> {
            let real = lean11_wim::resolve_ci(&media, p)?;
            Some(real.strip_prefix(&media).ok()?.to_string_lossy().replace('\\', "/"))
        };
        let opts = lean11_iso::WriteOptions {
            label: if self.job.label.is_empty() { "LEAN11".into() } else { self.job.label.clone() },
            // BIOS boot entry on x64 when the source has it
            bios_image: if arch == "x64" && has(lean11_iso::BIOS_BOOT) { rel(lean11_iso::BIOS_BOOT) } else { None },
            uefi_image: rel(uefi),
        };
        let out = self.job.recipe.output.clone();
        let mut last = Instant::now();
        let iso = iso_output::write_and_publish(&out, |file| {
            lean11_iso::write_iso_to_file(&media, file, &opts, &mut |d, t| {
                if last.elapsed().as_secs() >= 10 {
                    last = Instant::now();
                    self.log(&format!(
                        "   ISO {:.1} / {:.1} GiB",
                        d as f64 / GIB as f64,
                        t as f64 / GIB as f64
                    ));
                }
            })
        })?;
        if let Some(warning) = iso.cleanup_warning {
            self.warn(warning);
        }
        self.log(&format!(
            "ISO: {} ({:.2} GiB)\nSHA-256: {}",
            out.display(),
            iso.len as f64 / GIB as f64,
            iso.sha256
        ));
        self.job.sha256 = Some(iso.sha256);
        Ok(())
    }
}


/// `Windows/Setup/Scripts` of the image (existing directories in any letter case are reused).
fn setup_scripts_dir(root: &Path) -> Result<PathBuf> {
    lean11_wim::resolve_ci(root, "Windows").ok_or_else(|| anyhow!("image has no Windows directory"))?;
    let setup = lean11_wim::resolve_or_new(root, "Windows/Setup")?;
    let scripts = lean11_wim::resolve_or_new(&setup, "Scripts")?;
    fs::create_dir_all(&scripts)?;
    Ok(scripts)
}

/// Adds a line to the image's SetupComplete.cmd: ours go first (an existing script may end with `exit`);
/// its own commands are kept, an unreadable one stops the build instead of being replaced.
fn add_setupcomplete(root: &Path, line: &str) -> Result<()> {
    let scripts = setup_scripts_dir(root)?;
    let sc = lean11_wim::resolve_or_new(&scripts, "SetupComplete.cmd")?;
    let existing = if sc.is_file() {
        let bytes = fs::read(&sc).with_context(|| format!("cannot read {}", sc.display()))?;
        Some(String::from_utf8(bytes).map_err(|_| anyhow!("the image's SetupComplete.cmd is not ASCII/UTF-8; it was left unchanged"))?)
    } else {
        None
    };
    fs::write(&sc, ssh::setupcomplete_with(existing.as_deref(), line))?;
    Ok(())
}

fn is_control_set(n: &str) -> bool {
    let b = n.as_bytes();
    b.len() == 13 && b[..10].eq_ignore_ascii_case(b"ControlSet") && b[10..].iter().all(|c| c.is_ascii_digit())
}

fn dir_size(p: &Path) -> u64 {
    let Ok(m) = p.symlink_metadata() else { return 0 };
    if !m.is_dir() {
        return m.len();
    }
    fs::read_dir(p).map(|rd| rd.flatten().map(|e| dir_size(&e.path())).sum()).unwrap_or(0)
}

fn remove_path(p: &Path) -> Result<()> {
    let meta = p.symlink_metadata()?;
    if meta.is_dir() { fs::remove_dir_all(p)? } else { fs::remove_file(p)? }
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path, rel: &str, skip: &dyn Fn(&str) -> bool) -> Result<()> {
    fs::create_dir_all(dst)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        let r = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
        let ft = e.file_type()?;
        if ft.is_dir() {
            copy_tree(&e.path(), &dst.join(&name), &r, skip)?;
        } else if ft.is_file() && !skip(&r) {
            fs::copy(e.path(), dst.join(&name))?;
        }
    }
    Ok(())
}

/// Current UTC time as RFC 3339 (`2026-10-23T19:50:57Z`).
fn chrono_now() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil-from-days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

pub fn sha256(p: &Path) -> Result<String> {
    iso_output::sha256_reader(&mut fs::File::open(p)?)
}

/// Writes a file only its owner can read (Unix 0600, also when it exists): recipes and job state may hold an
/// account password.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        o.mode(0o600);
        let f = o.open(path)?;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        (&f).write_all(data)
    }
    #[cfg(not(unix))]
    {
        o.open(path)?.write_all(data)
    }
}

/// Default recipe for a mode.
pub fn recipe_for(mode: Mode, source: PathBuf, output: PathBuf) -> Recipe {
    Recipe {
        source,
        edition: None,
        mode,
        core: mode == Mode::Core,
        options: catalog::for_mode(mode).into_iter().map(str::to_string).collect(),
        compression: Compression::Recovery,
        compress_level: None,
        local_account: true,
        compact: true,
        ssh_authorized_key: None,
        output,
        label: None,
        no_prompt: false,
        keep_work: false,
        omit_sxs: false,
        netfx3: false,
        remove_redundant_data: false,
        actions: Vec::new(),
        turbo: false,
        core_acknowledged: false,
        expert_acknowledged: false,
        privacy: Vec::new(),
        adapt_actions: false,
        software: Vec::new(),
        winget: Vec::new(),
        breaking_acknowledged: false,
        no_iso: false,
        setup_answers: unattend::SetupAnswers::default(),
        updates: false,
        drivers: Vec::new(),
        drivers_all_images: false,
        strict_signatures: false,
        virtio: None,
        virtio_sha256: None,
        virtio_tools: None,
        installers: Vec::new(),
    }
}

/// Installs the cumulative update into every image of the media's boot.wim (WinPE takes the whole
/// update here: both images carry Package_for_RollupFix), on its own thread (Background). Returns the
/// folder with the files kept from Windows Setup's image (index 2): sources\setup.exe,
/// sources\setuphost.exe and Windows\Boot\EFI\{bootmgfw.efi, bootmgr.efi, boot.stl}, and the media
/// path of the boot.wim written back (to record).
#[allow(clippy::too_many_arguments)]
fn service_boot(job: &Path, media: &Path, keep_work: bool, lcu: &Path, checkpoint: Option<&Path>, setup_du: Option<&Path>, target_rev: u32, lines: &mut Vec<String>) -> Result<(PathBuf, String)> {
    let mut log = |l: &str| lines.push(l.to_string());
    let staged = lean11_wim::resolve_ci(media, "sources/boot.wim").ok_or_else(|| anyhow!("the media has no sources/boot.wim"))?;
    let dir = job.join("update-boot");
    let _ = fs::remove_dir_all(&dir);
    let saved = dir.join("saved");
    fs::create_dir_all(&saved)?;
    let copy = dir.join("boot.wim");
    fs::copy(&staged, &copy).context("copying boot.wim")?;
    let images = lean11_wim::info(&copy)?;
    // Windows Setup: the image named so, else index 2 (as boot_image finds it)
    let setup_index = images
        .iter()
        .find(|i| i.name.to_ascii_lowercase().contains("setup"))
        .or_else(|| images.iter().find(|i| i.index == 2))
        .map(|i| i.index)
        .ok_or_else(|| anyhow!("Cannot identify Windows Setup in boot.wim."))?;
    let mount_dir = job.join("mount-boot");
    for img in &images {
        if let Ok(have) = img.service_pack_build.parse::<u32>()
            && target_rev > 0
            && have >= target_rev
        {
            log(&format!("   boot.wim image {} ({}): already at revision {have}", img.index, img.name));
            if img.index == setup_index {
                let mount = Mount::ro(&copy, img.index, &mount_dir, &mut log)?;
                // the mount is released also when a copy fails
                let copied = ["sources/setup.exe", "sources/setuphost.exe", "Windows/Boot/EFI/bootmgfw.efi", "Windows/Boot/EFI/bootmgr.efi", "Windows/Boot/EFI/boot.stl"]
                    .iter()
                    .try_for_each(|rel| -> Result<()> {
                        if let Some(src) = image_entry(&mount.dir, rel, false)? {
                            fs::copy(&src, saved.join(rel.rsplit('/').next().unwrap_or(rel)))?;
                        }
                        Ok(())
                    });
                let discarded = mount.discard(&mut |_| {});
                copied?;
                discarded?;
            }
            continue;
        }
        let work = dir.join(format!("work{}", img.index));
        let mut ph = crate::timing::Phase::new(format!("boot.wim {}: mount", img.index));
        let mut mount = Mount::rw(&copy, img.index, &mount_dir, &mut log)?;
        ph.next(format!("boot.wim {}: service", img.index));
        // Windows Setup's own binaries before servicing: media whose Setup image lacks the WinPE
        // Setup packages (UUP dump's converter builds it from WinRE plus copied files) has no
        // component owning sources\setup.exe and setuphost.exe, the cumulative update leaves them
        // at the base build and copying them over the Setup Dynamic Update's newer SetupHost.exe
        // mixes builds (SetupHost dies when relaunched from $Windows.~BT, 24H2 RTM test)
        let setup_bins = ["sources/setup.exe", "sources/setuphost.exe"];
        let before: Vec<Option<Vec<u8>>> = if img.index == setup_index {
            let read = setup_bins
                .iter()
                .map(|rel| image_entry(&mount.dir, rel, false)?.map(|p| fs::read(p).map_err(anyhow::Error::from)).transpose())
                .collect::<Result<Vec<_>>>();
            match read {
                Ok(v) => v,
                Err(e) => {
                    let _ = mount.discard(&mut |_| {});
                    return Err(e.context("reading Windows Setup's setup binaries"));
                }
            }
        } else {
            Vec::new()
        };
        let mut unserviced: Vec<&str> = Vec::new();
        let r = (|| -> Result<String> {
            let mut s = crate::update_apply::install_update(&mount.dir, lcu, checkpoint, &work)?;
            crate::filesec::apply_security_plan(&mut mount, crate::filesec::read_security_plan(&work));
            // component cleanup /ResetBase as in Microsoft's procedure
            if let Some(c) = crate::update_apply::reset_base_winpe(&mount.dir)? {
                s.push_str(&format!("; {c}"));
            }
            // setup files the cumulative update did not service (see dynamic::refresh_setup_sources)
            if img.index == setup_index
                && let Some(du) = setup_du
                && let Some(host) = image_entry(&mount.dir, "sources/setuphost.exe", false)?
                && before.get(1).and_then(|b| b.as_deref()) == Some(fs::read(&host)?.as_slice())
                && let Some(src_dir) = image_entry(&mount.dir, "sources", true)?
            {
                let n = crate::dynamic::refresh_setup_sources(&src_dir, du, &work.join("setupdu"))?;
                s.push_str(&format!("; Windows Setup's sources not serviced by the cumulative update: {n} files from the Setup Dynamic Update"));
            }
            if img.index == setup_index {
                for rel in ["sources/setup.exe", "sources/setuphost.exe", "Windows/Boot/EFI/bootmgfw.efi", "Windows/Boot/EFI/bootmgr.efi", "Windows/Boot/EFI/boot.stl"] {
                    if let Some(src) = image_entry(&mount.dir, rel, false)? {
                        let name = rel.rsplit('/').next().unwrap_or(rel);
                        if let Some(i) = setup_bins.iter().position(|b| b == &rel)
                            && before.get(i).and_then(|b| b.as_deref()) == Some(fs::read(&src)?.as_slice())
                        {
                            // not serviced: kept aside only to prove Windows Setup has it
                            fs::create_dir_all(saved.join("unserviced"))?;
                            fs::copy(&src, saved.join("unserviced").join(name))?;
                            unserviced.push(name);
                            continue;
                        }
                        fs::copy(&src, saved.join(name))?;
                    }
                }
            }
            Ok(s)
        })();
        match r {
            Ok(s) => {
                ph.next(format!("boot.wim {}: commit", img.index));
                mount.commit(&mut log)?;
                drop(ph);
                log(&format!("   boot.wim image {} ({}): {s}", img.index, img.name));
                if !unserviced.is_empty() {
                    log(&format!(
                        "   boot.wim's Windows Setup: {} not serviced by the cumulative update (no component owns them), the media keeps its own",
                        unserviced.join(", ")
                    ));
                }
            }
            Err(e) => {
                let _ = mount.discard(&mut |_| {});
                return Err(e.context(format!("boot.wim image {}", img.index)));
            }
        }
        if !lean11_wim::is_mountpoint(&mount_dir) {
            let _ = lean11_wim::release_stale(&copy, &mount_dir, &mut |_| {});
        }
        if !keep_work {
            let _ = fs::remove_dir_all(&work);
        }
    }
    // (the Setup Dynamic Update needs Windows Setup's own setup binaries on the media)
    for name in ["setup.exe", "setuphost.exe"] {
        if !saved.join(name).is_file() && !saved.join("unserviced").join(name).is_file() {
            bail!("Windows Setup in boot.wim has no sources\\{name}");
        }
    }
    let after = lean11_wim::info(&copy)?;
    if after.iter().map(|i| i.index).collect::<Vec<_>>() != images.iter().map(|i| i.index).collect::<Vec<_>>() {
        bail!("the serviced boot.wim no longer lists its original images");
    }
    // a fresh WIM without the replaced data, boot index kept (Export-WindowsImage in Microsoft's procedure)
    let fresh = dir.join("boot-new.wim");
    let _ = fs::remove_file(&fresh);
    lean11_wim::export_all(&copy, &fresh, Compression::Lzx, &mut log)?;
    let before = fs::metadata(&staged).map(|m| m.len()).unwrap_or(0);
    replace_file(&fresh, &staged).context("writing boot.wim back")?;
    let after = fs::metadata(&staged).map(|m| m.len()).unwrap_or(0);
    log(&format!("   boot.wim: {} MB -> {} MB", before >> 20, after >> 20));
    for f in [&copy, &fresh] {
        let _ = fs::remove_file(f);
    }
    let rel = staged.strip_prefix(media)?.to_string_lossy().replace('\\', "/");
    Ok((saved, rel))
}


/// Updates a copy of the image's Winre.wim, on its own thread (Background): the copy is mounted, gets
/// the cumulative update (of which WinPE takes the servicing stack) and the Safe OS Dynamic Update and
/// is exported to a fresh WIM. Returns the summary and the fresh WIM to write back.
fn service_winre(job: &Path, keep_work: bool, copy: &Path, lcu: &Path, checkpoint: Option<&Path>, safeos: &Path, lines: &mut Vec<String>) -> Result<(String, PathBuf)> {
    let mut log = |l: &str| lines.push(l.to_string());
    let fresh = job.join("winre-new.wim");
    let (mount_dir, work) = (job.join("mount-winre"), job.join("update-winre"));
    let _ = fs::remove_file(&fresh);
    let _ = fs::remove_dir_all(&work);
    let mut ph = crate::timing::Phase::new("WinRE: mount");
    let mut mount = Mount::rw(copy, 1, &mount_dir, &mut log)?;
    ph.next("WinRE: service");
    let run = |mount: &mut Mount| -> Result<String> {
        let a = crate::update_apply::install_update_ext(&mount.dir, lcu, checkpoint, &work.join("lcu"), true)?;
        crate::filesec::apply_security_plan(mount, crate::filesec::read_security_plan(&work.join("lcu")));
        let b = crate::update_apply::install_update(&mount.dir, safeos, None, &work.join("safeos"))?;
        if let Some(rev) = crate::dynamic::safeos_revision(&crate::update_apply::update_meta_dir(&work.join("safeos"))) {
            mount.set_service_pack_build(rev);
        }
        crate::filesec::apply_security_plan(mount, crate::filesec::read_security_plan(&work.join("safeos")));
        // component cleanup /ResetBase as in Microsoft's procedure (the previous servicing stack goes)
        let c = crate::update_apply::reset_base_winpe(&mount.dir)?.unwrap_or_default();
        Ok(format!("{a}; {b}; {c}"))
    };
    let summary = match run(&mut mount) {
        Ok(s) => s,
        Err(e) => {
            let _ = mount.discard(&mut |_| {});
            return Err(e);
        }
    };
    ph.next("WinRE: commit");
    mount.commit(&mut log)?;
    if !lean11_wim::is_mountpoint(&mount_dir) {
        let _ = lean11_wim::release_stale(copy, &mount_dir, &mut |_| {});
    }
    // a fresh WIM without the replaced data (Export-WindowsImage in Microsoft's procedure)
    ph.next("WinRE: export");
    lean11_wim::export(copy, 1, &fresh, Compression::Lzx, &mut log)?;
    if !keep_work {
        let _ = fs::remove_dir_all(&work);
    }
    Ok((summary, fresh))
}

/// Whether boot.wim and WinRE are serviced next to the Windows image (HL-313): each servicing holds
/// its image's component store in memory, so not on small hosts; `LEAN11_PARALLEL_IMAGES=0|1` decides.
fn parallel_images() -> bool {
    if let Ok(v) = std::env::var("LEAN11_PARALLEL_IMAGES") {
        return v != "0";
    }
    lean11_wim::platform::available_memory().is_none_or(|b| b >= PARALLEL_IMAGES_MEMORY)
}

/// Available memory below which the images are serviced one after the other.
const PARALLEL_IMAGES_MEMORY: u64 = 12 << 30;

/// A step on its own thread whose log lines are shown when it is joined. Dropping it waits for the
/// thread, so an error path leaves no servicing running in the job directory. Without `parallel` the
/// step runs right away on the calling thread. `background` runs the thread in background mode (see
/// `lean11_wim::prio`; side jobs that have time to spare, not the critical path).
struct Background<T: Send + 'static> {
    name: &'static str,
    handle: Option<std::thread::JoinHandle<(Vec<String>, Result<T>)>>,
    done: Option<(Vec<String>, Result<T>)>,
    /// (ends the background mode once someone waits for the step)
    boost: lean11_wim::prio::Boost,
}

impl<T: Send + 'static> Background<T> {
    fn spawn(parallel: bool, background: bool, name: &'static str, f: impl FnOnce(&mut Vec<String>) -> Result<T> + Send + 'static) -> Self {
        let run = move || {
            let mut lines = Vec::new();
            let r = f(&mut lines);
            (lines, r)
        };
        let boost = lean11_wim::prio::Boost::new();
        let b = boost.clone();
        if parallel {
            let handle = std::thread::Builder::new().name(name.into()).spawn(move || if background { lean11_wim::prio::background_until(b, run)() } else { run() }).ok();
            if handle.is_some() {
                return Background { name, handle, done: None, boost };
            }
            // (no thread available: run it here)
            return Background { name, handle: None, done: Some((Vec::new(), Err(anyhow!("could not start a thread for {name}")))), boost };
        }
        Background { name, handle: None, done: Some(run()), boost }
    }

    /// Ends the step's background mode before it is joined.
    fn raise_priority(&self) {
        self.boost.raise();
    }

    fn join(mut self) -> (Vec<String>, Result<T>) {
        if let Some(d) = self.done.take() {
            return d;
        }
        let name = self.name;
        self.boost.raise();
        match self.handle.take().map(|h| h.join()) {
            Some(Ok(d)) => d,
            Some(Err(_)) => (Vec::new(), Err(anyhow!("servicing {name} stopped unexpectedly (thread panicked)"))),
            None => (Vec::new(), Err(anyhow!("servicing {name} has no result"))),
        }
    }
}

impl<T: Send + 'static> Drop for Background<T> {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            self.boost.raise();
            let _ = h.join();
        }
    }
}

/// Replaces `dst` with a copy of `src` without leaving a truncated `dst` behind on failure: the copy is
/// written next to it and renamed over it.
/// An entry of an extracted image, found case-insensitively, that is a real file (or directory with
/// `dir`) inside `root`: a link of a foreign image (a boot.wim off the media) is refused, so copying or
/// writing through it cannot reach files outside the image.
fn image_entry(root: &Path, rel: &str, dir: bool) -> Result<Option<PathBuf>> {
    // a link anywhere below root is an error (resolve_or_new), a missing entry is None
    let p = lean11_wim::resolve_or_new(root, rel).with_context(|| format!("the image's {rel}"))?;
    let Ok(meta) = fs::symlink_metadata(&p) else { return Ok(None) };
    let inside = fs::canonicalize(&p)?.starts_with(fs::canonicalize(root)?);
    if meta.file_type().is_symlink() || !inside || (if dir { !meta.is_dir() } else { !meta.is_file() }) {
        bail!("the image's {rel} is a link or not a regular {}; refusing to use it", if dir { "folder" } else { "file" });
    }
    Ok(Some(p))
}

fn replace_file(src: &Path, dst: &Path) -> Result<()> {
    let tmp = dst.with_file_name(format!("{}.lean11-new", dst.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
    if let Err(e) = fs::copy(src, &tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    fs::rename(&tmp, dst).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(())
}

#[cfg(test)]
mod metadata_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn image_entries_do_not_follow_links_out_of_the_image() {
        let base = std::env::temp_dir().join(format!("lean11-imgentry-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let (root, outside) = (base.join("mount"), base.join("secret"));
        fs::create_dir_all(root.join("sources")).unwrap();
        fs::create_dir_all(root.join("Windows/Boot")).unwrap();
        fs::write(&outside, b"host file").unwrap();
        fs::write(root.join("sources/setup.exe"), b"MZ").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("sources/setuphost.exe")).unwrap();
        std::os::unix::fs::symlink(&base, root.join("Windows/Boot/EFI")).unwrap();
        // case-insensitive file systems (macOS) keep the asked spelling, so compare without case
        let lower = |p: Option<PathBuf>| p.map(|p| p.to_string_lossy().to_lowercase());
        assert_eq!(lower(image_entry(&root, "Sources/Setup.exe", false).unwrap()), lower(Some(root.join("sources/setup.exe"))));
        assert!(image_entry(&root, "sources/setuphost.exe", false).is_err());
        // a linked folder: the entry below it resolves outside the image
        fs::write(base.join("bootmgfw.efi"), b"x").unwrap();
        assert!(image_entry(&root, "Windows/Boot/EFI/bootmgfw.efi", false).is_err());
        assert!(image_entry(&root, "sources", true).unwrap().is_some());
        assert!(image_entry(&root, "sources/setup.exe", true).is_err());
        assert_eq!(image_entry(&root, "sources/missing.exe", false).unwrap(), None);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn media_paths_are_recorded_as_spelled_on_disk() {
        let root = std::env::temp_dir().join(format!("lean11-ondisk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sources/de-de")).unwrap();
        fs::write(root.join("sources/acres.dll"), b"x").unwrap();
        fs::write(root.join("sources/de-de/AcRes.dll.mui"), b"x").unwrap();
        // a Setup Dynamic Update names the files in its own spelling
        assert_eq!(on_disk_rel(&root, "Sources/AcRes.dll").unwrap(), "sources/acres.dll");
        assert_eq!(on_disk_rel(&root, "sources/DE-DE/acres.dll.MUI").unwrap(), "sources/de-de/AcRes.dll.mui");
        // a new file keeps its name, below the existing folders' spelling
        assert_eq!(on_disk_rel(&root, "SOURCES/New/File.txt").unwrap(), "sources/New/File.txt");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn old_records_of_one_file_in_two_spellings_are_merged() {
        let root = std::env::temp_dir().join(format!("lean11-spellings-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sources")).unwrap();
        fs::write(root.join("sources/acres.dll"), b"new").unwrap();
        fs::write(root.join("setup.exe"), b"MZ").unwrap();
        let (new, old, mz) = (file_digest(&root.join("sources/acres.dll")).unwrap(), (3u64, "0ld".to_string()), file_digest(&root.join("setup.exe")).unwrap());
        let mut rec: std::collections::BTreeMap<String, (u64, String)> =
            [("sources/acres.dll".to_string(), old.clone()), ("sources/AcRes.dll".to_string(), new.clone()), ("setup.exe".to_string(), mz.clone())].into();
        merge_media_spellings(&root, &mut rec).unwrap();
        assert_eq!(rec, [("sources/acres.dll".to_string(), new.clone()), ("setup.exe".to_string(), mz)].into());
        // neither recorded digest is the file's: it changed after it was saved
        let mut bad: std::collections::BTreeMap<String, (u64, String)> = [("sources/acres.dll".to_string(), old.clone()), ("sources/ACRES.DLL".to_string(), old)].into();
        assert!(merge_media_spellings(&root, &mut bad).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn separate_files_differing_in_case_stay_separate() {
        let root = std::env::temp_dir().join(format!("lean11-casefiles-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a.txt"), b"1").unwrap();
        fs::write(root.join("A.txt"), b"2").unwrap();
        let mut rec: std::collections::BTreeMap<String, (u64, String)> =
            [("a.txt".to_string(), file_digest(&root.join("a.txt")).unwrap()), ("A.txt".to_string(), file_digest(&root.join("A.txt")).unwrap())].into();
        let before = rec.clone();
        merge_media_spellings(&root, &mut rec).unwrap();
        assert_eq!(rec, before);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn media_comparison_ignores_letter_case_only() {
        let present: Vec<String> = ["sources/acres.dll", "setup.exe"].map(String::from).to_vec();
        let recorded = |v: &[&str]| v.iter().map(|s| (s.to_string(), ())).collect::<std::collections::BTreeMap<String, ()>>();
        assert!(same_media_files(&present, recorded(&["setup.exe", "sources/AcRes.dll"]).keys()));
        assert!(!same_media_files(&present, recorded(&["setup.exe"]).keys()));
        assert!(!same_media_files(&present, recorded(&["setup.exe", "sources/acres.dll", "sources/install.esd"]).keys()));
    }

    #[test]
    fn long_names_fit_in_a_normal_workspace() {
        let dir = std::env::temp_dir().join(format!("lean11-namelimit-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(name_limit(&dir), None);
        // the probe leaves nothing behind
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir(&dir).unwrap();
    }
}

#[cfg(test)]
mod checkpoint_tests;
