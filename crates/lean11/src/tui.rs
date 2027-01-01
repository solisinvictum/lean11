//! Terminal wizard: mode → source → edition → components → privacy → custom (inventory) → software →
//! drivers → settings → review → build.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use anyhow::Result;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;
use crate::term::{self, Term};
use lean11_core::build::{Builder, Recipe, recipe_for};
use lean11_core::unattend::SetupAnswers;
use lean11_core::catalog::{self, CleanupOption, Kind, Mode};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use lean11_core::inventory::{self, Action, Item, Kind as ItemKind, Mode as ActMode};
use lean11_core::knowledge::{self, Rating};
use lean11_wim::{Compression, ImageInfo};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Mode,
    Source,
    Edition,
    Components,
    Privacy,
    Custom,
    Software,
    Drivers,
    Settings,
    Review,
    Build,
}

const STEPS: [(Step, &str); 11] = [
    (Step::Mode, "Mode"),
    (Step::Source, "Source"),
    (Step::Edition, "Edition"),
    (Step::Components, "Components"),
    (Step::Privacy, "Privacy"),
    (Step::Custom, "Custom"),
    (Step::Software, "Software"),
    (Step::Drivers, "Drivers"),
    (Step::Settings, "Settings"),
    (Step::Review, "Review"),
    (Step::Build, "Build"),
];

const MODES: [(Mode, &str, &str); 3] = [
    (Mode::Lean, "Lean11", "Removes bundled apps and unwanted features while keeping updates, Defender and recovery."),
    (Mode::Core, "Lean11 Core", "Trims further: removes the component store and recovery, disables Windows Update and Defender. Not serviceable, for test VMs only."),
    (Mode::Custom, "Custom", "Starts with nothing selected; choose individual apps, features and settings."),
];

enum Msg {
    Line(String),
    Progress(u64, Option<u64>),
    Done(std::result::Result<PathBuf, String>),
    /// The build reached "Write USB stick": the UI writes the media folder (outside the full-screen
    /// view, where sudo can ask for a password) and answers on the channel.
    Usb(PathBuf, mpsc::Sender<std::result::Result<(), String>>),
}

/// Writing a USB stick, done by `run_app` with the terminal handed back.
struct UsbJob {
    source: PathBuf,
    target: lean11_usb::Target,
    work: PathBuf,
    /// copy the ISO onto this Ventoy data partition instead of erasing the stick
    ventoy: Option<String>,
    reply: Option<mpsc::Sender<std::result::Result<(), String>>>,
}

/// What the drive chooser is for.
#[derive(Clone, Copy, PartialEq)]
enum UsbPick {
    /// the USB output of the build (Settings)
    Setting,
    /// writing the finished ISO
    After,
}

struct Task {
    rx: Receiver<Msg>,
    /// Stop request for a build (checked at stage boundaries).
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    lines: Vec<String>,
    progress: Option<(u64, Option<u64>)>,
    result: Option<std::result::Result<PathBuf, String>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Source,
    Output,
    Work,
    Language,
    Filter,
    SaveRecipe,
    LoadRecipe,
    SshKey,
    PrivacyFilter,
    SaveTemplate,
    LoadTemplate,
    Locale,
    Keyboard,
    Account,
    Password,
    /// A driver folder, INF file or archive to add
    DriverPath,
    /// A virtio-win ISO
    VirtioIso,
    VirtioSha,
    /// An installer (EXE/MSI) to add
    Installer,
    /// Arguments of the installer `App::args_idx`
    InstallerArgs,
    /// A winget package id to add in the Software step
    WingetId,
}

/// A row of the Drivers step.
#[derive(Clone, Copy, PartialEq)]
enum DrvRow {
    AddDriver,
    Driver(usize),
    AllImages,
    Strict,
    Virtio,
    VirtioSha,
    VirtioTool(lean11_core::virtio::Tool),
    AddInstaller,
    Installer(usize),
}

const VIRTIO_TOOLS: [(lean11_core::virtio::Tool, &str); 4] = [
    (lean11_core::virtio::Tool::QemuGa, "QEMU guest agent (Proxmox sees the IP, clean shutdown, backup freeze)"),
    (lean11_core::virtio::Tool::Spice, "SPICE agent (clipboard, display resize)"),
    (lean11_core::virtio::Tool::GuestTools, "virtio-win guest tools installer (drivers and both agents in one)"),
    (lean11_core::virtio::Tool::Winfsp, "WinFsp (for the virtiofs service)"),
];

/// A row of the privacy step: a category heading or a setting with its state for the current recipe.
enum PrivRow {
    Head(&'static lean11_core::privacy::Category, String),
    Item(&'static lean11_core::privacy::Setting, lean11_core::privacy::Status),
}

const ITEM_KINDS: [(ItemKind, &str); 7] = [
    (ItemKind::ProvisionedApp, "Apps"),
    (ItemKind::Feature, "Features"),
    (ItemKind::Capability, "Capabilities"),
    (ItemKind::Package, "Packages"),
    (ItemKind::Service, "Services"),
    (ItemKind::SystemApp, "System apps"),
    (ItemKind::ComponentPayload, "WinSxS payloads"),
];

struct App {
    step: Step,
    mode: Mode,
    mode_state: ListState,
    core_ack: bool,
    confirm_core: bool,
    /// Index of an irreversible option waiting for confirmation
    confirm_option: Option<usize>,
    /// The build waits for the acknowledgement of irreversible choices (loaded from a recipe or template)
    confirm_irreversible: bool,
    /// Core's removals added to a Custom build.
    core_removals: bool,
    source: String,
    language: String,
    editions: Vec<ImageInfo>,
    ed_state: ListState,
    options: Vec<(&'static CleanupOption, bool)>,
    opt_state: ListState,
    compression: Compression,
    /// (from a loaded recipe or template; no field of its own)
    compress_level: Option<u32>,
    local_account: bool,
    compact: bool,
    no_prompt: bool,
    omit_sxs: bool,
    netfx3: bool,
    remove_redundant_data: bool,
    /// Answers for the Windows setup pages (region, keyboard, network, account, privacy)
    answers: SetupAnswers,
    /// Public key file for the OpenSSH option (Custom); empty = off
    ssh_key: String,
    /// Key text from a loaded recipe (when no file is chosen)
    ssh_key_text: Option<String>,
    turbo: bool,
    updates: bool,
    /// What the updates option integrates and downloads for the chosen image (#13), and the
    /// background lookup for it.
    upd_preview: Option<(UpdKey, std::result::Result<String, String>)>,
    upd_task: Option<(UpdKey, Receiver<std::result::Result<String, String>>)>,
    keep_work: bool,
    output: String,
    work: String,
    set_state: ListState,
    inv: Vec<Item>,
    inv_task: Option<Receiver<InvResult>>,
    /// Source and edition the inventory and custom actions belong to.
    inv_key: Option<ImageKey>,
    inv_kind: usize,
    inv_filter: String,
    inv_state: ListState,
    actions: Vec<Action>,
    /// Custom actions of an imported template: matched to the image's inventory once it is read (and
    /// again after the image changes)
    template_actions: Option<Vec<Action>>,
    /// `actions` still hold the template's identities (no inventory to match them yet)
    actions_pending: bool,
    /// Chosen privacy setting ids; settings hidden by the current Components choice stay chosen
    /// but are left out of the recipe
    privacy: Vec<String>,
    priv_filter: String,
    priv_state: ListState,
    /// Chosen additional programs (ids of the software catalog)
    software: Vec<String>,
    /// Packages added by their winget id (#31), after the catalog's programs
    winget: Vec<String>,
    /// What the winget catalog says about them: lowercase id -> (arch, lang, "name version" or the error)
    wg_info: std::collections::HashMap<String, (String, String, std::result::Result<String, String>)>,
    wg_tx: mpsc::Sender<(String, String, String, std::result::Result<String, String>)>,
    wg_rx: Receiver<(String, String, String, std::result::Result<String, String>)>,
    sw_state: ListState,
    /// Drivers step (#18): own packages, virtio-win, installers
    drivers: Vec<PathBuf>,
    drivers_all_images: bool,
    strict_signatures: bool,
    virtio: Option<String>,
    virtio_sha256: Option<String>,
    virtio_tools: Vec<lean11_core::virtio::Tool>,
    installers: Vec<lean11_core::software::InstallerSpec>,
    drv_state: ListState,
    /// Installer whose arguments are edited
    args_idx: usize,
    /// Unsigned drivers and installers were accepted for exactly this driver choice (its fingerprint;
    /// never taken from a file, void once the choice changes)
    drivers_ack: Option<String>,
    confirm_drivers: bool,
    /// A recipe or template names paths outside its folder: (load field, file, the paths shown); the
    /// confirmation permits exactly these paths, a file changed meanwhile is asked again
    confirm_external: Option<(Field, String, Vec<String>)>,
    expert_ack: bool,
    confirm_expert: bool,
    /// Red choices were accepted (popup before the build).
    breaking_ack: bool,
    confirm_breaking: bool,
    editing: Option<(Field, String)>,
    /// File browser for a path field
    picker: Option<(Field, crate::picker::Picker)>,
    message: Option<String>,
    download: Option<Task>,
    build: Option<Task>,
    /// 0 = ISO file, 1 = USB stick only, 2 = ISO file and USB stick
    usb_out: u8,
    usb_dev: Option<lean11_usb::Device>,
    /// Drive chooser: drives, selection, purpose
    usb_pick: Option<(Vec<lean11_usb::Device>, ListState, UsbPick)>,
    /// Erase confirmation for this drive and purpose
    confirm_usb: Option<(lean11_usb::Device, UsbPick)>,
    usb_ack: bool,
    usb_job: Option<UsbJob>,
    /// Architecture of the ISO download (the PC to install, not this machine)
    dl_arch: lean11_msdl::Arch,
    /// A recipe whose ISO is missing: offer to download it (recipe, language, architecture, missing path)
    confirm_recipe_dl: Option<(Recipe, String, lean11_msdl::Arch, String)>,
    /// Recipe loaded once its ISO is downloaded
    recipe_wait: Option<Recipe>,
    quit: bool,
}

impl App {
    fn new(source: Option<PathBuf>) -> Self {
        let lang = std::env::var("LANG").ok().and_then(|l| l.split('.').next().map(|s| s.replace('_', "-"))).unwrap_or_else(|| "en-US".into());
        let (wg_tx, wg_rx) = mpsc::channel();
        let mut a = App {
            step: Step::Mode,
            mode: Mode::Lean,
            mode_state: ListState::default().with_selected(Some(0)),
            core_ack: false,
            confirm_core: false,
            confirm_option: None,
            confirm_irreversible: false,
            core_removals: false,
            source: source.map(|p| p.display().to_string()).unwrap_or_default(),
            language: lang,
            editions: Vec::new(),
            ed_state: ListState::default(),
            options: catalog::OPTIONS.iter().map(|o| (o, false)).collect(),
            opt_state: ListState::default().with_selected(Some(0)),
            compression: Compression::Recovery,
            compress_level: None,
            local_account: true,
            answers: SetupAnswers::default(),
            compact: true,
            no_prompt: false,
            omit_sxs: false,
            netfx3: false,
            remove_redundant_data: false,
            ssh_key: String::new(),
            ssh_key_text: None,
            turbo: false,
            updates: false,
            upd_preview: None,
            upd_task: None,
            keep_work: false,
            output: "lean11.iso".into(),
            work: String::new(),
            set_state: ListState::default().with_selected(Some(0)),
            inv: Vec::new(),
            inv_task: None,
            inv_key: None,
            inv_kind: 0,
            inv_filter: String::new(),
            inv_state: ListState::default().with_selected(Some(0)),
            actions: Vec::new(),
            template_actions: None,
            actions_pending: false,
            privacy: Vec::new(),
            priv_filter: String::new(),
            priv_state: ListState::default().with_selected(Some(0)),
            software: Vec::new(),
            sw_state: ListState::default().with_selected(Some(0)),
            winget: Vec::new(),
            wg_info: std::collections::HashMap::new(),
            wg_tx,
            wg_rx,
            drivers: Vec::new(),
            drivers_all_images: false,
            strict_signatures: false,
            virtio: None,
            virtio_sha256: None,
            virtio_tools: lean11_core::virtio::DEFAULT_TOOLS.to_vec(),
            installers: Vec::new(),
            drv_state: ListState::default().with_selected(Some(0)),
            args_idx: 0,
            drivers_ack: None,
            confirm_drivers: false,
            confirm_external: None,
            expert_ack: false,
            confirm_expert: false,
            breaking_ack: false,
            confirm_breaking: false,
            editing: None,
            picker: None,
            message: None,
            download: None,
            build: None,
            usb_out: 0,
            usb_dev: None,
            usb_pick: None,
            confirm_usb: None,
            usb_ack: false,
            usb_job: None,
            dl_arch: lean11_msdl::Arch::X64,
            confirm_recipe_dl: None,
            recipe_wait: None,
            quit: false,
        };
        a.apply_mode(Mode::Lean);
        a
    }

    fn apply_mode(&mut self, mode: Mode) {
        self.mode = mode;
        self.core_removals = false;
        let sel = catalog::for_mode(mode);
        for (o, on) in self.options.iter_mut() {
            *on = sel.contains(&o.id);
        }
        self.output = if mode == Mode::Core { "lean11-core.iso".into() } else { "lean11.iso".into() };
        // (validate refuses .NET 3.5 with Core: do not carry a stale choice into it)
        if mode == Mode::Core {
            self.netfx3 = false;
        }
    }

    /// Why .NET Framework 3.5 cannot be turned on with the current choices (the checks of
    /// `Recipe::validate` and the build's image check), shown at once instead of at build time.
    fn netfx3_blocked(&self) -> Option<String> {
        let r = self.recipe_with(false);
        if r.trims_winsxs() {
            return Some(".NET Framework 3.5 cannot be combined with Core or WinSxS trimming (trim-winsxs).".into());
        }
        if r.actions.iter().any(|a| a.kind == lean11_core::inventory::Kind::ComponentPayload && a.mode == lean11_core::inventory::Mode::Remove) {
            return Some(".NET Framework 3.5 cannot be combined with removing component payloads.".into());
        }
        let ed = self.ed_state.selected().and_then(|i| self.editions.get(i))?;
        let build: u32 = ed.build.parse().unwrap_or(0);
        if ed.arch() != "x64" || !(26100..=26300).contains(&build) {
            return Some(format!(".NET Framework 3.5 needs an x64 image of Windows 11 24H2, 25H2 or 26H2 (this edition: {} build {build}).", ed.arch()));
        }
        None
    }

    fn recipe(&self) -> Recipe {
        let mut r = self.recipe_with(true);
        r.no_iso = self.usb_out == 1;
        r
    }

    /// `read_key = false` skips reading the SSH key file (privacy status checks run on every frame and do
    /// not depend on it).
    fn recipe_with(&self, read_key: bool) -> Recipe {
        let mut r = recipe_for(self.mode, PathBuf::from(&self.source), PathBuf::from(&self.output));
        r.options = self.options.iter().filter(|(_, on)| *on).map(|(o, _)| o.id.to_string()).collect();
        r.edition = self.ed_state.selected().and_then(|i| self.editions.get(i)).map(|e| e.index.to_string());
        r.compression = self.compression;
        r.compress_level = self.compress_level;
        r.local_account = self.local_account;
        r.setup_answers = self.answers.clone();
        r.compact = self.compact;
        r.no_prompt = self.no_prompt;
        r.omit_sxs = self.omit_sxs;
        r.netfx3 = self.netfx3;
        r.remove_redundant_data = self.remove_redundant_data;
        if self.mode == Mode::Custom && read_key {
            if !self.ssh_key.trim().is_empty() {
                // an unreadable file shows up as an invalid key in validation
                r.ssh_authorized_key = Some(std::fs::read_to_string(self.ssh_key.trim()).map(|k| k.trim().to_string()).unwrap_or_default());
            } else {
                r.ssh_authorized_key = self.ssh_key_text.clone();
            }
        }
        r.core_acknowledged = self.core_ack;
        r.core = self.mode == Mode::Core || (self.mode == Mode::Custom && self.core_removals);
        r.turbo = self.turbo;
        r.updates = self.updates;
        r.actions = self.actions.clone();
        // template actions not yet matched to an inventory are matched by the build
        r.adapt_actions = self.actions_pending;
        r.expert_acknowledged = self.expert_ack;
        r.breaking_acknowledged = self.breaking_ack;
        r.keep_work = self.keep_work;
        // catalog order; settings pointless for this recipe (component gone, already set) are left out
        r.privacy = lean11_core::privacy::catalog()
            .setting
            .iter()
            .filter(|s| self.privacy.contains(&s.id) && lean11_core::privacy::status(s, &r) == lean11_core::privacy::Status::Available)
            .map(|s| s.id.clone())
            .collect();
        // catalog order
        r.software = lean11_core::software::catalog().iter().filter(|p| self.software.contains(&p.id)).map(|p| p.id.clone()).collect();
        r.winget = self.winget.clone();
        r.drivers = self.drivers.clone();
        r.drivers_all_images = self.drivers_all_images;
        r.strict_signatures = self.strict_signatures;
        r.virtio = self.virtio.clone();
        r.virtio_sha256 = self.virtio_sha256.clone().filter(|_| self.virtio.is_some());
        r.virtio_tools = self.virtio.is_some().then(|| VIRTIO_TOOLS.iter().map(|t| t.0).filter(|t| self.virtio_tools.contains(t)).collect());
        r.installers = self.installers.clone();
        r
    }

    /// Takes over the driver inputs of a loaded recipe or template; unsigned code is accepted again.
    fn take_drivers(&mut self, r: &Recipe) {
        self.drivers = r.drivers.clone();
        self.drivers_all_images = r.drivers_all_images;
        self.strict_signatures = r.strict_signatures;
        self.virtio = r.virtio.clone();
        self.virtio_sha256 = r.virtio_sha256.clone();
        self.virtio_tools = r.virtio_tools.clone().unwrap_or_else(|| lean11_core::virtio::DEFAULT_TOOLS.to_vec());
        self.installers = r.installers.clone();
        self.drivers_ack = None;
    }

    /// Identifies the driver choice the unsigned-code consent was given for.
    fn drivers_fingerprint(&self) -> String {
        let r = self.recipe_with(false);
        serde_json::to_string(&(&r.drivers, &r.virtio, &r.virtio_sha256, &r.virtio_tools, &r.installers, r.drivers_all_images)).unwrap_or_default()
    }

    fn drv_rows(&self) -> Vec<DrvRow> {
        let mut v = vec![DrvRow::AddDriver];
        v.extend((0..self.drivers.len()).map(DrvRow::Driver));
        v.extend([DrvRow::AllImages, DrvRow::Strict, DrvRow::Virtio]);
        if self.virtio.is_some() {
            v.push(DrvRow::VirtioSha);
            v.extend(VIRTIO_TOOLS.iter().map(|t| DrvRow::VirtioTool(t.0)));
        }
        v.push(DrvRow::AddInstaller);
        v.extend((0..self.installers.len()).map(DrvRow::Installer));
        v
    }

    fn drv_selected(&self) -> Option<DrvRow> {
        self.drv_state.selected().and_then(|i| self.drv_rows().get(i).copied())
    }

    /// Space in the Drivers step.
    fn drivers_activate(&mut self) {
        match self.drv_selected() {
            Some(DrvRow::AddDriver) => self.browse(Field::DriverPath),
            Some(DrvRow::AllImages) => self.drivers_all_images = !self.drivers_all_images,
            Some(DrvRow::Strict) => self.strict_signatures = !self.strict_signatures,
            Some(DrvRow::Virtio) => {
                self.virtio = match self.virtio.as_deref() {
                    None => Some("stable".into()),
                    Some("stable") => Some("latest".into()),
                    _ => None,
                };
                if self.virtio.is_none() {
                    self.virtio_sha256 = None;
                }
            }
            Some(DrvRow::VirtioSha) => self.editing = Some((Field::VirtioSha, self.virtio_sha256.clone().unwrap_or_default())),
            Some(DrvRow::VirtioTool(t)) => {
                if self.virtio_tools.contains(&t) {
                    self.virtio_tools.retain(|x| *x != t);
                } else {
                    self.virtio_tools.push(t);
                }
            }
            Some(DrvRow::AddInstaller) => self.browse(Field::Installer),
            Some(DrvRow::Installer(i)) => {
                self.args_idx = i;
                self.editing = Some((Field::InstallerArgs, self.installers[i].args.clone().unwrap_or_default()));
            }
            Some(DrvRow::Driver(_)) | None => {}
        }
    }

    /// Delete in the Drivers step: removes the driver path or installer under the cursor.
    fn drivers_remove(&mut self) {
        match self.drv_selected() {
            Some(DrvRow::Driver(i)) => {
                self.drivers.remove(i);
            }
            Some(DrvRow::Installer(i)) => {
                self.installers.remove(i);
            }
            Some(DrvRow::Virtio) => {
                self.virtio = None;
                self.virtio_sha256 = None;
            }
            _ => return,
        }
        let n = self.drv_rows().len();
        if self.drv_state.selected().is_some_and(|i| i >= n) {
            self.drv_state.select(Some(n.saturating_sub(1)));
        }
    }

    /// Space in the Software step: adds or removes the program under the cursor (a preset becomes Custom).
    fn toggle_software(&mut self) {
        let Some(p) = self.sw_state.selected().and_then(|i| lean11_core::software::catalog().get(i)) else { return };
        self.make_custom();
        if self.software.contains(&p.id) {
            self.software.retain(|x| x != &p.id);
        } else {
            self.software.push(p.id.clone());
        }
    }

    /// Architecture and language the winget packages are looked up for: the chosen edition's.
    fn winget_target(&self) -> (String, String) {
        let ed = self.ed_state.selected().and_then(|i| self.editions.get(i));
        let arch = ed.map(|e| e.arch().to_string()).filter(|a| a == "arm64").unwrap_or_else(|| "x64".into());
        let lang = ed.map(|e| e.default_language.clone()).filter(|l| !l.is_empty()).unwrap_or_else(|| "en-US".into());
        (arch, lang)
    }

    /// Looks the winget packages up in the background (again when the edition's arch or language changed).
    fn resolve_winget(&mut self) {
        let (arch, lang) = self.winget_target();
        for id in &self.winget {
            let key = id.to_ascii_lowercase();
            if self.wg_info.get(&key).is_some_and(|(a, l, _)| *a == arch && *l == lang) {
                continue;
            }
            self.wg_info.insert(key.clone(), (arch.clone(), lang.clone(), Err("looking it up in the winget catalog…".into())));
            let (tx, id, arch, lang) = (self.wg_tx.clone(), id.clone(), arch.clone(), lang.clone());
            std::thread::spawn(move || {
                let r = lean11_msdl::winget::Index::load(&mut |_| {})
                    .and_then(|index| {
                        let i = lean11_msdl::winget::resolve(&index, &[id.as_str()], &arch, &lang)?;
                        let mut s = format!("{} {} ({} {})", i.name, i.version, i.kind, i.architecture);
                        if !i.dependencies.is_empty() {
                            let deps: Vec<&str> = i.dependencies.iter().map(|d| d.id.as_str()).collect();
                            s.push_str(&format!(", installs {} first", deps.join(", ")));
                        }
                        Ok(s)
                    })
                    .map_err(|e| format!("{e:#}"));
                tx.send((key, arch, lang, r)).ok();
            });
        }
    }

    /// Adds a winget package typed in the Software step.
    fn add_winget(&mut self, text: &str) {
        let id = text.trim();
        if id.is_empty() {
            return;
        }
        if let Err(e) = lean11_core::software::check_winget_id(id) {
            self.message = Some(format!("{e:#}"));
            return;
        }
        if self.winget.iter().any(|w| w.eq_ignore_ascii_case(id)) {
            self.message = Some(format!("{id} is added already."));
            return;
        }
        if let Some(p) = lean11_core::software::catalog().iter().find(|p| p.winget.iter().any(|w| w.eq_ignore_ascii_case(id))) {
            self.message = Some(format!("{id} is in the catalog: tick {} in the list instead.", p.name));
            return;
        }
        self.make_custom();
        self.winget.push(id.to_string());
        // the cursor stays on the add row for the next one
        self.sw_state.select(Some(lean11_core::software::catalog().len() + self.winget.len()));
        // poll() looks it up
        self.message = Some(format!("Added {id}; it runs as SYSTEM at the end of setup, so add only packages you trust."));
    }

    /// A changed preset becomes Custom and keeps Core's removals if they were on.
    fn make_custom(&mut self) {
        if self.mode != Mode::Custom {
            self.core_removals = self.mode == Mode::Core;
            self.mode = Mode::Custom;
            self.mode_state.select(MODES.iter().position(|(m, ..)| *m == Mode::Custom));
            self.message = Some("Changed selection: building as Custom.".into());
        }
    }

    fn privacy_rows(&self) -> Vec<PrivRow> {
        use lean11_core::privacy;
        let r = self.recipe_with(false);
        let f = self.priv_filter.trim().to_lowercase();
        let mut rows = Vec::new();
        for c in &privacy::catalog().category {
            let path = privacy::category_path(&c.id);
            let items: Vec<PrivRow> = privacy::catalog()
                .setting
                .iter()
                .filter(|s| s.category == c.id)
                .filter(|s| {
                    f.is_empty() || [&s.id, &s.title, &s.description, &path].iter().any(|t| t.to_lowercase().contains(&f))
                })
                .map(|s| PrivRow::Item(s, privacy::status(s, &r)))
                .collect();
            if !items.is_empty() {
                rows.push(PrivRow::Head(c, path));
                rows.extend(items);
            }
        }
        rows
    }

    /// Selects one setting and drops the ones it contradicts.
    fn privacy_on(&mut self, s: &lean11_core::privacy::Setting) {
        if self.privacy.contains(&s.id) {
            return;
        }
        let dropped: Vec<String> = self.privacy.iter().filter(|o| s.conflicts.contains(*o) || lean11_core::privacy::setting(o).is_some_and(|x| x.conflicts.contains(&s.id))).cloned().collect();
        self.privacy.retain(|o| !dropped.contains(o));
        self.privacy.push(s.id.clone());
        if !dropped.is_empty() {
            self.message = Some(format!("Turned off {} (contradicts {}).", dropped.join(", "), s.id));
        }
    }

    fn toggle_privacy(&mut self) {
        use lean11_core::privacy::Status;
        let rows = self.privacy_rows();
        let Some(i) = self.priv_state.selected() else { return };
        match rows.get(i) {
            Some(PrivRow::Item(_, Status::Hidden(why))) => self.message = Some(format!("Not available: {why}.")),
            Some(PrivRow::Item(s, Status::Available)) => {
                self.make_custom();
                if self.privacy.contains(&s.id) {
                    self.privacy.retain(|o| o != &s.id);
                } else {
                    self.privacy_on(s);
                }
            }
            Some(PrivRow::Head(c, _)) => {
                // the category's visible, available settings: all off when any is on, else the
                // recommended and strict ones on (optional ones only one by one)
                let ids: Vec<&lean11_core::privacy::Setting> = rows
                    .iter()
                    .filter_map(|r| match r {
                        PrivRow::Item(s, Status::Available) if s.category == c.id => Some(*s),
                        _ => None,
                    })
                    .collect();
                if ids.is_empty() {
                    return;
                }
                self.make_custom();
                if ids.iter().any(|s| self.privacy.contains(&s.id)) {
                    self.privacy.retain(|o| !ids.iter().any(|s| &s.id == o));
                } else {
                    for s in ids.into_iter().filter(|s| s.level != lean11_core::privacy::Level::Optional) {
                        self.privacy_on(s);
                    }
                }
            }
            None => {}
        }
    }

    fn privacy_preset(&mut self, name: &str) {
        let ids = lean11_core::privacy::preset(name).unwrap_or_default();
        if ids.is_empty() && self.privacy.is_empty() {
            return;
        }
        if !ids.is_empty() {
            self.make_custom();
        }
        self.privacy = ids;
        let n = self.recipe().privacy.len();
        self.message = Some(format!("Privacy preset {name}: {n} settings apply to this build."));
    }

    /// Restores a saved recipe into the wizard and opens the review.
    fn apply_recipe(&mut self, mut r: Recipe) -> Result<()> {
        // everything fallible first, so a failed import leaves the wizard unchanged; a modified
        // preset loads as Custom with Core's removals kept
        r.normalize_mode();
        // the saved acknowledgements belong to the build the recipe was made for: they are asked again
        // before this build, so only the rest of the recipe is checked here
        let mut check = r.clone();
        (check.core_acknowledged, check.expert_acknowledged, check.breaking_acknowledged) = (true, true, true);
        check.validate()?;
        r.forget_acknowledgements();
        self.breaking_ack = false;
        let source = r.source.display().to_string();
        let editions = read_editions(&source)?;
        // a saved edition that no longer exists falls back to the default
        let pick = lean11_wim::select(&editions, r.edition.as_deref()).or_else(|_| lean11_wim::select(&editions, None))?.index;
        self.mode = r.mode;
        self.mode_state.select(MODES.iter().position(|(m, ..)| *m == r.mode));
        self.core_ack = r.core_acknowledged;
        self.core_removals = r.mode == Mode::Custom && r.core;
        self.source = source;
        self.ed_state.select(editions.iter().position(|i| i.index == pick));
        self.editions = editions;
        self.inv.clear();
        self.inv_key = Some(self.image_key());
        self.take_drivers(&r);
        for (o, on) in self.options.iter_mut() {
            *on = r.options.iter().any(|id| id == o.id);
        }
        self.compression = r.compression;
        self.compress_level = r.compress_level;
        self.local_account = r.local_account;
        self.answers = r.setup_answers.clone();
        self.compact = r.compact;
        self.no_prompt = r.no_prompt;
        self.omit_sxs = r.omit_sxs;
        self.netfx3 = r.netfx3;
        self.remove_redundant_data = r.remove_redundant_data;
        self.turbo = r.turbo;
        self.updates = r.updates;
        self.keep_work = r.keep_work;
        self.ssh_key.clear();
        self.ssh_key_text = r.ssh_authorized_key.clone();
        self.output = r.output.display().to_string();
        self.actions = r.actions;
        self.actions_pending = r.adapt_actions;
        self.template_actions = None;
        self.privacy = r.privacy;
        self.software = r.software;
        self.winget = r.winget;
        self.expert_ack = r.expert_acknowledged;
        self.step = Step::Review;
        self.auto_inventory();
        Ok(())
    }

    /// Takes over a template's choice (source, edition and output stay).
    fn apply_template(&mut self, t: lean11_core::template::Template) {
        let mut r = self.recipe();
        let mut notes = t.apply(&mut r);
        // apply() drops the acknowledgements: loaded choices are confirmed again before the build
        self.breaking_ack = false;
        self.take_drivers(&r);
        self.mode = r.mode;
        self.mode_state.select(MODES.iter().position(|(m, ..)| *m == r.mode));
        self.core_ack = r.core_acknowledged;
        self.core_removals = r.mode == Mode::Custom && r.core;
        for (o, on) in self.options.iter_mut() {
            *on = r.options.iter().any(|id| id == o.id);
        }
        self.privacy = r.privacy;
        self.software = r.software.clone();
        self.winget = r.winget.clone();
        if !r.winget.is_empty() {
            notes.push(format!("adds winget packages {} (run as SYSTEM at the end of setup; see Software)", r.winget.join(", ")));
        }
        self.compression = r.compression;
        self.compress_level = r.compress_level;
        self.local_account = r.local_account;
        self.answers = r.setup_answers.clone();
        self.compact = r.compact;
        self.no_prompt = r.no_prompt;
        self.omit_sxs = r.omit_sxs;
        self.netfx3 = r.netfx3;
        self.remove_redundant_data = r.remove_redundant_data;
        self.turbo = r.turbo;
        self.updates = r.updates;
        self.ssh_key.clear();
        self.ssh_key_text = r.ssh_authorized_key;
        self.expert_ack = r.expert_acknowledged;
        self.template_actions = (!r.actions.is_empty()).then(|| r.actions.clone());
        self.actions = r.actions;
        self.actions_pending = self.template_actions.is_some();
        if self.actions_pending && !self.inv.is_empty() {
            notes.extend(self.match_template_actions());
        }
        let skipped = notes.iter().filter(|n| n.contains("skipped") || n.contains("left out")).count();
        let msg = if notes.is_empty() {
            "Template loaded.".into()
        } else if skipped > 0 {
            format!("Template loaded; {skipped} entries do not fit this image or version (first: {}).", notes.iter().find(|n| n.contains("skipped") || n.contains("left out")).unwrap())
        } else {
            format!("Template loaded; {} custom actions matched to this image.", notes.len())
        };
        let note = self.irreversible_note();
        self.message = Some(if note.is_empty() { msg } else { format!("{}{note}", msg.trim_end_matches('.')) });
    }

    /// The irreversible choices a loaded recipe or template turned on, appended to the load message
    /// (empty when there are none or they are acknowledged in this session).
    fn irreversible_note(&self) -> String {
        let r = self.recipe();
        let ids = r.irreversible_choices();
        if ids.is_empty() || self.core_ack {
            return String::new();
        }
        format!("; it turns on irreversible choices ({}), you confirm them before the build.", ids.join(", "))
    }

    /// Enter in Review: the acknowledgements still missing are asked one after the other, then the build starts.
    fn try_build(&mut self) {
        if lean11_core::build::lacks_privileges() {
            self.message = Some("With LEAN11_WIMLIB=1 building needs root: start the wizard with sudo.".into());
        } else if self.usb_out != 1 && PathBuf::from(&self.output).exists() {
            self.message = Some(format!("{} exists; choose another output name in Settings.", self.output));
        } else if !self.core_ack && !self.recipe().irreversible_choices().is_empty() {
            self.confirm_irreversible = true;
        } else if !self.expert_ack && !self.actions.is_empty() {
            self.confirm_expert = true;
        } else if !self.breaking_ack
            && !lean11_core::knowledge::breaking_choices(&self.recipe(), (!self.inv.is_empty()).then_some(self.inv.as_slice())).is_empty()
        {
            self.confirm_breaking = true;
        } else if !self.strict_signatures
            && (!self.drivers.is_empty() || self.virtio.is_some() || !self.installers.is_empty())
            && self.drivers_ack.as_deref() != Some(self.drivers_fingerprint().as_str())
        {
            self.confirm_drivers = true;
        } else {
            self.begin_build();
        }
    }

    /// Matches the imported template's actions to the loaded inventory; returns the notes.
    fn match_template_actions(&mut self) -> Vec<String> {
        let Some(t) = &self.template_actions else { return Vec::new() };
        let (adapted, notes) = inventory::adapt(t, &self.inv);
        self.actions = adapted;
        self.actions_pending = false;
        notes
    }

    /// Reads the inventory in the background as soon as source and edition are known.
    fn auto_inventory(&mut self) {
        if self.inv.is_empty() && self.inv_task.is_none() && self.ed_state.selected().is_some() && !self.editions.is_empty() {
            if lean11_core::build::lacks_privileges() {
                self.message = Some("With LEAN11_WIMLIB=1 the inventory needs root: start the wizard with sudo, or press l in Custom later.".into());
            } else {
                self.start_inventory();
            }
        }
    }

    fn load_source(&mut self) -> Result<()> {
        let images = read_editions(&self.source)?;
        let default = lean11_wim::select(&images, None).map(|i| i.index).unwrap_or(1);
        self.ed_state.select(images.iter().position(|i| i.index == default));
        self.editions = images;
        Ok(())
    }

    fn image_key(&self) -> ImageKey {
        let edition = self.ed_state.selected().and_then(|i| self.editions.get(i)).map(|e| e.index.to_string());
        (self.source.trim().to_string(), edition)
    }

    /// Inventory and custom actions chosen for another source or edition are dropped.
    fn check_image_key(&mut self) {
        if self.inv_key.as_ref().is_some_and(|k| *k != self.image_key()) {
            let had = !self.actions.is_empty();
            self.inv.clear();
            self.actions.clear();
            self.inv_key = None;
            // a running inventory keeps its receiver; its result is dropped because the key differs
            if let Some(t) = &self.template_actions {
                // a template's actions are matched to the new image once its inventory is read
                self.actions = t.clone();
                self.actions_pending = true;
            } else if had {
                self.message = Some("The image changed: its inventory and custom actions were cleared.".into());
            }
        }
    }
}

type ImageKey = (String, Option<String>);
/// Build line, architecture and the update roles a build takes (Defender parts, Safe OS update).
type UpdKey = (u32, String, bool, bool);

fn read_editions(source: &str) -> Result<Vec<ImageInfo>> {
    lean11_core::build::source_images(&PathBuf::from(source.trim()))
}

impl App {
    fn start_inventory(&mut self) {
        let source = PathBuf::from(self.source.trim());
        let edition = self.ed_state.selected().and_then(|i| self.editions.get(i)).map(|e| e.index.to_string());
        let work = self.work_dir();
        let (tx, rx) = mpsc::channel();
        let key = self.image_key();
        self.inv_key = Some(key.clone());
        std::thread::spawn(move || {
            let r = inventory::read_source(&source, edition.as_deref(), &work, &mut |_| {}).map_err(|e| format!("{e:#}"));
            tx.send((key, r)).ok();
        });
        self.inv_task = Some(rx);
        self.message = Some("Reading the image inventory in the background (a few minutes); you can go on choosing…".into());
    }

    /// Items of the current kind matching the filter.
    fn inv_view(&self) -> Vec<&Item> {
        let kind = ITEM_KINDS[self.inv_kind].0;
        let f = self.inv_filter.to_lowercase();
        self.inv
            .iter()
            .filter(|i| {
                i.kind == kind
                    && (f.is_empty()
                        || i.name.to_lowercase().contains(&f)
                        || i.identity.to_lowercase().contains(&f)
                        || i.detail.to_lowercase().contains(&f))
            })
            .collect()
    }

    fn action_of(&self, i: &Item) -> Option<ActMode> {
        self.actions.iter().find(|a| a.kind == i.kind && a.identity == i.identity).map(|a| a.mode)
    }

    /// Space cycles none → remove → disable (features, services) → none.
    fn toggle_action(&mut self) {
        let Some(item) = self.inv_state.selected().and_then(|n| self.inv_view().get(n).map(|i| (*i).clone())) else { return };
        let next = match self.action_of(&item) {
            None => Some(ActMode::Remove),
            Some(ActMode::Remove) if matches!(item.kind, ItemKind::Feature | ItemKind::Service) => Some(ActMode::Disable),
            _ => None,
        };
        self.actions.retain(|a| !(a.kind == item.kind && a.identity == item.identity));
        if let Some(mode) = next {
            self.actions.push(Action { kind: item.kind, identity: item.identity.clone(), mode });
        }
    }

    fn start_download(&mut self) {
        let (tx, rx) = mpsc::channel();
        let lang = self.language.clone();
        let arch = self.dl_arch;
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = cancel.clone();
        // downloads go into the workspace's downloads directory
        let folder = self.work_dir().join("downloads");
        std::thread::spawn(move || {
            let r = (|| -> Result<PathBuf> {
                tx.send(Msg::Line("Contacting Microsoft…".into())).ok();
                // a link is a manual official download; otherwise resolve the language, and unsupported
                // languages fall back to English with an explicit status
                let media = if lang.trim().starts_with("https://") {
                    lean11_msdl::manual(lang.trim(), None)?
                } else {
                    lean11_msdl::Catalog::open(arch)?.resolve(&lang, true)?
                };
                tx.send(Msg::Line(format!("{} ({})", media.description, media.language))).ok();
                let dest = folder.join(&media.file_name);
                let (p, hash) = lean11_msdl::download_cancellable(
                    &media,
                    &dest,
                    &mut |d, t| {
                        tx.send(Msg::Progress(d, t)).ok();
                    },
                    Some(&flag),
                )?;
                tx.send(Msg::Line(format!("SHA-256 {hash}"))).ok();
                Ok(std::path::absolute(p)?)
            })();
            tx.send(Msg::Done(r.map_err(|e| format!("{e:#}")))).ok();
        });
        self.download = Some(Task { rx, cancel: Some(cancel), lines: Vec::new(), progress: None, result: None });
    }

    /// Working directory: the chosen one, else `lean11-work` next to the output ISO.
    fn work_dir(&self) -> PathBuf {
        if self.work.trim().is_empty() {
            std::path::absolute(&self.output).ok().and_then(|p| p.parent().map(|d| d.join("lean11-work"))).unwrap_or_else(|| "lean11-work".into())
        } else {
            PathBuf::from(self.work.trim())
        }
    }

    /// Asks before erasing the USB stick, then builds.
    fn begin_build(&mut self) {
        // a winget package the lookup refused would stop the build at staging: say so now
        let failed: Vec<(String, String)> = self
            .winget
            .iter()
            .filter_map(|id| match self.wg_info.get(&id.to_ascii_lowercase()) {
                Some((_, _, Err(e))) if !e.ends_with('…') => Some((id.clone(), e.clone())),
                _ => None,
            })
            .collect();
        if let Some((id, e)) = failed.first() {
            // look them up again, the failure may have been the network
            for (id, _) in &failed {
                self.wg_info.remove(&id.to_ascii_lowercase());
            }
            self.resolve_winget();
            self.message = Some(format!("{id} cannot be installed: {e}. Remove it with d, or build again after the new lookup."));
            self.step = Step::Software;
            return;
        }
        if self.usb_out > 0 {
            match &self.usb_dev {
                None => {
                    self.message = Some("Choose the USB stick in Settings (or set Output to ISO file).".into());
                    self.step = Step::Settings;
                    return;
                }
                Some(d) if !self.usb_ack => {
                    self.confirm_usb = Some((d.clone(), UsbPick::Setting));
                    return;
                }
                _ => {}
            }
        }
        self.start_build();
    }

    fn open_usb_pick(&mut self, purpose: UsbPick) {
        match lean11_usb::devices::list() {
            Ok(list) if list.is_empty() => self.message = Some("No USB or removable drive found. Plug in a stick and try again.".into()),
            Ok(list) => self.usb_pick = Some((list, ListState::default().with_selected(Some(0)), purpose)),
            Err(e) => self.message = Some(format!("Cannot list the drives: {e:#}")),
        }
    }

    fn start_build(&mut self) {
        let recipe = self.recipe();
        let want_usb = self.usb_out > 0;
        let work = self.work_dir();
        let (tx, rx) = mpsc::channel();
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = cancel.clone();
        std::thread::spawn(move || {
            let tx2 = tx.clone();
            let mut sink = move |m: &str| {
                tx2.send(Msg::Line(m.to_string())).ok();
            };
            let usb_tx = tx.clone();
            let r = Builder::new(&work, recipe, &mut sink).and_then(|mut b| {
                b.cancel = Some(flag);
                if want_usb {
                    b.set_usb(Box::new(move |media: &std::path::Path, log: &mut dyn FnMut(&str)| {
                        log("Writing the USB stick: lean11 leaves the full-screen view for a moment (administrator rights)…");
                        let (rtx, rrx) = mpsc::channel();
                        usb_tx.send(Msg::Usb(media.to_path_buf(), rtx)).ok();
                        match rrx.recv() {
                            Ok(Ok(())) => {
                                log("USB stick written and checked.");
                                Ok(())
                            }
                            Ok(Err(e)) => anyhow::bail!("writing the USB stick failed: {e}"),
                            Err(_) => anyhow::bail!("writing the USB stick was interrupted"),
                        }
                    }));
                }
                b.run()
            });
            tx.send(Msg::Done(r.map_err(|e| format!("{e:#}")))).ok();
        });
        self.build = Some(Task { rx, cancel: Some(cancel), lines: Vec::new(), progress: None, result: None });
        self.step = Step::Build;
    }

    /// Writes the finished ISO to `d` (or copies it onto its Ventoy partition).
    fn write_iso_to(&mut self, d: lean11_usb::Device, ventoy: Option<String>) {
        let Some(Some(Ok(iso))) = self.build.as_ref().map(|b| b.result.clone()) else { return };
        self.usb_job = Some(UsbJob { source: iso, target: lean11_usb::Target::of(&d), work: self.work_dir(), ventoy, reply: None });
    }

    /// The update set for the chosen image, looked up in the background while the option is on.
    fn update_key(&self) -> Option<std::result::Result<UpdKey, String>> {
        let img = self.ed_state.selected().and_then(|i| self.editions.get(i))?;
        if img.arch() != "x64" {
            return Some(Err(format!("x64 only, this image is {}", img.arch())));
        }
        let Some(line) = lean11_updates::build_line(&img.build) else {
            return Some(Err(format!("no update information for build {}", img.build)));
        };
        let want = self.recipe_with(false).update_roles();
        Some(Ok((line, img.arch().to_string(), want(lean11_updates::Role::Defender), want(lean11_updates::Role::SafeOsDynamic))))
    }

    fn auto_update_preview(&mut self) {
        if let Some((k, rx)) = &self.upd_task {
            match rx.try_recv() {
                Ok(r) => {
                    self.upd_preview = Some((k.clone(), r));
                    self.upd_task = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.upd_preview = Some((k.clone(), Err("the lookup stopped unexpectedly".into())));
                    self.upd_task = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if !self.updates {
            return;
        }
        let Some(Ok(key)) = self.update_key() else { return };
        // a lookup for another image or role choice is dropped (its thread ends on its own)
        if self.upd_task.as_ref().is_some_and(|(k, _)| *k == key) || self.upd_preview.as_ref().is_some_and(|(k, _)| *k == key) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let want = self.recipe_with(false).update_roles();
        let line = key.0;
        std::thread::spawn(move || {
            let r = lean11_updates::preview(line, lean11_updates::Arch::X64, &want, &mut |_| {}).map(|p| p.short()).map_err(|e| format!("{e:#}"));
            tx.send(r).ok();
        });
        self.upd_task = Some((key, rx));
    }

    /// The settings row of the updates option.
    fn updates_row(&self) -> String {
        if !self.updates {
            return "no".into();
        }
        match self.update_key() {
            None => "yes".into(),
            Some(Err(e)) => format!("yes ({e})"),
            Some(Ok(key)) => match &self.upd_preview {
                Some((k, Ok(s))) if *k == key => format!("yes: {s}"),
                Some((k, Err(e))) if *k == key => format!("yes (the updates cannot be listed: {e})"),
                _ => "yes (asking Microsoft for the current updates…)".into(),
            },
        }
    }

    fn poll(&mut self) {
        self.auto_update_preview();
        // looks up added or loaded packages, again for another edition
        self.resolve_winget();
        while let Ok((key, arch, lang, r)) = self.wg_rx.try_recv() {
            // a result for an id removed meanwhile or another edition is dropped
            if self.wg_info.get(&key).is_some_and(|(a, l, _)| *a == arch && *l == lang) {
                self.wg_info.insert(key, (arch, lang, r));
            }
        }
        if let Some(rx) = &self.inv_task
            && let Ok((key, r)) = rx.try_recv()
        {
            let stale = key != self.image_key();
            match r {
                // a result for an image that is no longer selected is dropped
                _ if stale => {}
                Ok(items) => {
                    let mut items = items;
                    // readable order: by kind, then by the name shown
                    items.sort_by_cached_key(|i| (i.kind, i.label().to_lowercase()));
                    self.inv = items;
                    self.inv_state.select(Some(0));
                    let mut msg = format!("Inventory read: {} items", self.inv.len());
                    if self.actions_pending {
                        let notes = self.match_template_actions();
                        let skipped = notes.iter().filter(|n| n.contains("skipped")).count();
                        msg.push_str(&format!("; template actions: {} matched, {skipped} not in this image", self.actions.len()));
                    }
                    self.message = Some(msg);
                }
                Err(e) => self.message = Some(format!("Inventory failed (press l in Custom to retry): {e}")),
            }
            self.inv_task = None;
            // the image changed while reading: read the new one (failures wait for l)
            if stale && self.step != Step::Build {
                self.auto_inventory();
            }
        }
        for t in [&mut self.download, &mut self.build].into_iter().flatten() {
            while let Ok(m) = t.rx.try_recv() {
                match m {
                    Msg::Line(l) => t.lines.push(l),
                    Msg::Progress(d, total) => t.progress = Some((d, total)),
                    Msg::Done(r) => t.result = Some(r),
                    Msg::Usb(media, reply) => {
                        if let Some(d) = &self.usb_dev {
                            let work = media.parent().map(PathBuf::from).unwrap_or_else(|| media.clone());
                            self.usb_job = Some(UsbJob { source: media, target: lean11_usb::Target::of(d), work, ventoy: None, reply: Some(reply) });
                        } else {
                            reply.send(Err("no USB stick chosen".into())).ok();
                        }
                    }
                }
            }
        }
        if let Some(d) = &self.download
            && let Some(r) = &d.result
        {
            match r {
                Ok(p) => {
                    self.source = p.display().to_string();
                    self.message = Some(format!("Downloaded {}", self.source));
                    if let Some(mut r) = self.recipe_wait.take() {
                        r.source = p.clone();
                        self.message = Some(match self.apply_recipe(r) {
                            Ok(()) => format!("Downloaded {}; the recipe is loaded with it{}", self.source, self.irreversible_note()),
                            Err(e) => format!("Downloaded {}, but the recipe cannot be loaded: {e:#}", self.source),
                        });
                    }
                }
                Err(e) if e.contains("download cancelled") => {
                    self.recipe_wait = None;
                    self.message = Some("Download cancelled; the partial file is kept and resumes on the next download.".into())
                }
                Err(e) => {
                    self.recipe_wait = None;
                    self.message = Some(format!("Download failed: {e}"))
                }
            }
            self.download = None;
        }
    }

    fn settings_rows(&self) -> Vec<(String, String)> {
        let yn = |b: bool| if b { "yes" } else { "no" }.to_string();
        vec![
            ("Output".into(), ["ISO file", "USB stick only (no ISO)", "ISO file and USB stick"][self.usb_out as usize].into()),
            ("USB stick".into(), match (&self.usb_dev, self.usb_out) {
                (_, 0) => "(not used)".into(),
                (Some(d), _) => d.title(),
                (None, _) => "(press space to choose)".into(),
            }),
            ("Output ISO".into(), if self.usb_out == 1 { "(none)".into() } else { self.output.clone() }),
            ("Working directory".into(), if self.work.is_empty() { "(next to the output)".into() } else { self.work.clone() }),
            ("Turbo mode".into(), yn(self.turbo)),
            ("Compression".into(), match self.compression {
                Compression::Recovery => "recovery (install.esd, smallest, slowest)".into(),
                Compression::Maximum => "maximum (install.wim LZX)".into(),
                _ => "fast (install.wim XPRESS)".into(),
            }),
            ("Prefer local account".into(), yn(self.local_account)),
            ("Compact installation".into(), yn(self.compact)),
            ("UEFI boot without key press".into(), yn(self.no_prompt)),
            ("Omit .NET 3.5 payload (sources\\sxs)".into(), yn(self.omit_sxs)),
            ("Remove redundant data (caches, logs, crash reports)".into(), yn(self.remove_redundant_data)),
            ("Keep working files".into(), yn(self.keep_work)),
            ("SSH access (key, Administrator)".into(), if self.mode != Mode::Custom {
                "(Custom only)".into()
            } else if self.ssh_key.is_empty() {
                if self.ssh_key_text.is_some() { "(key from the loaded recipe)".into() } else { "off".into() }
            } else {
                self.ssh_key.clone()
            }),
            ("Answer setup questions (region, keyboard, network, privacy)".into(), yn(self.answers.enabled)),
            ("   Region and formats".into(), self.answer_row(self.answers.locale.clone(), || format!("as the ISO ({})", self.image_language()))),
            ("   Keyboard".into(), self.answer_row(self.answers.keyboard.clone(), || "as the region".into())),
            ("   Local account".into(), self.answer_row(self.answers.account.clone(), || "asked during setup".into())),
            ("   Account password".into(), if !self.answers.enabled || self.answers.account.is_none() {
                "(no account)".into()
            } else if self.answers.has_password() {
                "set (readable in autounattend.xml on the media)".into()
            } else {
                "none".into()
            }),
            ("Integrate current updates (x64)".into(), self.updates_row()),
            (".NET Framework 3.5 (x64, from the ISO)".into(), yn(self.netfx3)),
        ]
    }

    /// A setup-answer value, its default, or "(off)".
    fn answer_row(&self, v: Option<String>, default: impl FnOnce() -> String) -> String {
        if !self.answers.enabled {
            "(Windows asks)".into()
        } else {
            v.unwrap_or_else(default)
        }
    }

    /// Language of the chosen edition (the display language Windows will have).
    fn image_language(&self) -> String {
        self.ed_state
            .selected()
            .and_then(|i| self.editions.get(i))
            .map(|e| e.default_language.clone())
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| "language of the ISO".into())
    }

    /// Takes over a typed or picked value.
    fn commit_field(&mut self, field: Field, text: String) {
        // typed paths may start with ~ like in a shell
        let text = match field {
            Field::Source
            | Field::Output
            | Field::Work
            | Field::SshKey
            | Field::SaveTemplate
            | Field::LoadTemplate
            | Field::SaveRecipe
            | Field::LoadRecipe
            | Field::DriverPath
            | Field::VirtioIso
            | Field::Installer => expand_home(&text),
            _ => text,
        };
        match field {
            Field::Source => self.source = text,
            Field::Output => self.output = text,
            Field::Work => self.work = text,
            Field::SshKey => {
                let t = text.trim().to_string();
                if t.is_empty() {
                    self.ssh_key.clear();
                    self.ssh_key_text = None;
                } else {
                    match std::fs::read_to_string(&t) {
                        Ok(k) if lean11_core::ssh::authorized_keys(&k).is_some() => self.ssh_key = t,
                        Ok(_) => self.message = Some(format!("{t} holds no valid OpenSSH public key (.pub, one key per line)")),
                        Err(e) => self.message = Some(format!("Cannot read {t}: {e}")),
                    }
                }
            }
            Field::Language => {
                self.language = text;
                self.start_download();
            }
            Field::Locale | Field::Keyboard | Field::Account => {
                let t = text.trim().to_string();
                let v = (!t.is_empty()).then_some(t.clone());
                let check = match field {
                    Field::Locale if !t.is_empty() && !lean11_core::unattend::valid_locale(&t) => Err(format!("{t} is not a language tag like de-DE or en-GB")),
                    Field::Keyboard if !t.is_empty() && !lean11_core::unattend::valid_keyboard(&t) => {
                        Err(format!("{t} is not a keyboard like de-DE, de-CH or 0407:00000407"))
                    }
                    Field::Account if !t.is_empty() => lean11_core::unattend::check_account(&t).map_err(|e| e.to_string()),
                    _ => Ok(()),
                };
                match check {
                    Err(m) => self.message = Some(m),
                    Ok(()) => match field {
                        Field::Locale => self.answers.locale = v,
                        Field::Keyboard => self.answers.keyboard = v,
                        _ => {
                            if v != self.answers.account {
                                self.answers.password = None;
                            }
                            self.answers.account = v;
                        }
                    },
                }
            }
            Field::Password => {
                if let Err(e) = lean11_core::unattend::check_password(&text) {
                    self.message = Some(e.to_string());
                } else {
                    self.answers.password = (!text.is_empty()).then_some(text);
                }
            }
            Field::Filter => {
                self.inv_filter = text;
                self.inv_state.select(Some(0));
            }
            Field::PrivacyFilter => {
                self.priv_filter = text;
                self.priv_state.select(Some(0));
            }
            Field::SaveTemplate => {
                // the whole privacy choice, also settings the current Components choice hides
                let mut t = lean11_core::template::Template::from_recipe(&self.recipe());
                t.privacy = lean11_core::privacy::catalog().setting.iter().filter(|s| self.privacy.contains(&s.id)).map(|s| s.id.clone()).collect();
                if let Some(ta) = &self.template_actions
                    && self.actions_pending
                {
                    t.actions = ta.clone();
                }
                let r = t.save(std::path::Path::new(text.trim()));
                self.message = Some(match r {
                    Ok(()) => format!("Template saved to {}", text.trim()),
                    Err(e) => format!("Cannot save the template: {e:#}"),
                });
            }
            Field::LoadTemplate => self.load_template_file(text.trim(), &lean11_core::recipe_paths::Allow::No),
            Field::SaveRecipe => {
                let recipe = self.recipe();
                let r = recipe.validate().and_then(|()| recipe.save(std::path::Path::new(&text)));
                self.message = Some(match r {
                    Ok(()) if recipe.setup_answers.has_password() => {
                        format!("Recipe saved to {text} (it holds the account password; only you can read the file)")
                    }
                    Ok(()) => format!("Recipe saved to {text}"),
                    Err(e) => format!("Cannot save the recipe: {e:#}"),
                });
            }
            Field::LoadRecipe => self.load_recipe_file(&text, &lean11_core::recipe_paths::Allow::No),
            Field::DriverPath => {
                let p = std::path::absolute(text.trim()).unwrap_or_else(|_| PathBuf::from(text.trim()));
                if text.trim().is_empty() {
                } else if !p.exists() {
                    self.message = Some(format!("{} not found", p.display()));
                } else if !self.drivers.contains(&p) {
                    self.drivers.push(p);
                }
            }
            Field::VirtioIso => {
                let p = std::path::absolute(text.trim()).unwrap_or_else(|_| PathBuf::from(text.trim()));
                if p.is_file() {
                    self.virtio = Some(p.display().to_string());
                } else if !text.trim().is_empty() {
                    self.message = Some(format!("{} is not a file", p.display()));
                }
            }
            Field::VirtioSha => {
                let t = text.trim().to_lowercase();
                if t.is_empty() {
                    self.virtio_sha256 = None;
                } else if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) {
                    self.virtio_sha256 = Some(t);
                } else {
                    self.message = Some("The sha256 needs 64 hex digits.".into());
                }
            }
            Field::Installer => {
                let p = std::path::absolute(text.trim()).unwrap_or_else(|_| PathBuf::from(text.trim()));
                if p.is_file() {
                    self.installers.push(lean11_core::software::InstallerSpec { path: p, args: None, sha256: None });
                    self.args_idx = self.installers.len() - 1;
                    // EXEs without a known vendor need arguments; asked right away (empty = vendor table / MSI default)
                    self.editing = Some((Field::InstallerArgs, String::new()));
                } else if !text.trim().is_empty() {
                    self.message = Some(format!("{} is not a file", p.display()));
                }
            }
            Field::InstallerArgs => {
                let t = text.trim().to_string();
                if let Some(spec) = self.installers.get_mut(self.args_idx) {
                    match lean11_core::software::check_args(&t) {
                        Err(e) if !t.is_empty() => self.message = Some(format!("{e:#}")),
                        _ => spec.args = (!t.is_empty()).then_some(t),
                    }
                }
            }
            Field::WingetId => self.add_winget(&text),
        }
    }

    /// Appended to a load message when the loaded file brings drivers or installers.
    fn drivers_note(&self) -> &'static str {
        if self.drivers.is_empty() && self.virtio.is_none() && self.installers.is_empty() {
            ""
        } else {
            " It adds drivers or installers: check them on the Drivers page."
        }
    }

    /// Notes appended to "Recipe loaded from …": irreversible choices, drivers and installers.
    fn load_suffix(&self) -> String {
        let (irr, drv) = (self.irreversible_note(), self.drivers_note());
        match (irr.is_empty(), drv.is_empty()) {
            (_, true) => irr,
            (true, false) => format!(".{drv}"),
            (false, false) => format!("{irr}{drv}"),
        }
    }

    /// Loads a template; paths outside its folder are confirmed first.
    fn load_template_file(&mut self, text: &str, allow: &lean11_core::recipe_paths::Allow) {
        match lean11_core::template::Template::load(std::path::Path::new(text), allow) {
            Ok(t) => {
                self.apply_template(t);
                let note = self.drivers_note();
                if !note.is_empty() {
                    self.message = Some(format!("{}{note}", self.message.take().unwrap_or_default()));
                }
                if self.step == Step::Mode {
                    self.step = Step::Source;
                }
            }
            Err(e) => match e.downcast_ref::<lean11_core::recipe_paths::ExternalPaths>() {
                Some(x) => self.confirm_external = Some((Field::LoadTemplate, text.to_string(), x.0.clone())),
                _ => self.message = Some(format!("Cannot load the template: {e:#}")),
            },
        }
    }

    /// Loads a recipe; paths outside its folder are confirmed first, a missing ISO is offered for download.
    fn load_recipe_file(&mut self, text: &str, allow: &lean11_core::recipe_paths::Allow) {
        let r = Recipe::load(std::path::Path::new(text), allow);
        if let Err(e) = &r
            && let Some(x) = e.downcast_ref::<lean11_core::recipe_paths::ExternalPaths>()
        {
            self.confirm_external = Some((Field::LoadRecipe, text.to_string(), x.0.clone()));
            return;
        }
        // the ISO the recipe names is not here (e.g. a recipe from another machine): offer the download
        if let Ok(rec) = &r
            && !rec.source.exists()
        {
            let name = rec.source.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            // downloaded into this workspace before: use that copy
            let here = self.work_dir().join("downloads").join(&name);
            if !name.is_empty() && here.is_file() {
                let mut rec = rec.clone();
                rec.source = here.clone();
                self.message = Some(match self.apply_recipe(rec) {
                    Ok(()) => format!("Recipe loaded from {text}, with {} (the recipe's ISO is not here){}", here.display(), self.load_suffix()),
                    Err(e) => format!("Cannot load the recipe: {e:#}"),
                });
                return;
            }
            let (lang, arch) = lean11_msdl::media_from_file_name(&name).unwrap_or((self.language.clone(), self.dl_arch));
            self.confirm_recipe_dl = Some((rec.clone(), lang, arch, rec.source.display().to_string()));
            return;
        }
        let r = r.and_then(|r| self.apply_recipe(r));
        self.message = Some(match r {
            Ok(()) => format!("Recipe loaded from {text}{}", self.load_suffix()),
            Err(e) => format!("Cannot load the recipe: {e:#}"),
        });
    }

    /// Opens the file browser for a path field.
    fn browse(&mut self, field: Field) {
        use crate::picker::{Kind, Picker};
        let p = match field {
            Field::Source => Picker::new(Kind::Source, "Choose a Windows 11 ISO or media folder", &self.source, &["Downloads", "Desktop"]),
            Field::SshKey => Picker::new(Kind::PubKey, "Choose the public SSH key (.pub)", &self.ssh_key, &[".ssh"]),
            Field::LoadRecipe => Picker::new(Kind::Recipe, "Choose a recipe (.json)", "", &["Downloads", "Desktop"]),
            Field::LoadTemplate => Picker::new(Kind::Recipe, "Choose a template (.json)", "", &["Downloads", "Desktop"]),
            Field::SaveTemplate => {
                let mut p = Picker::new(Kind::SaveIn, "Choose where to save the template", "", &["Downloads", "Desktop"]);
                p.save_name = "lean11-template.json".into();
                p
            }
            Field::Work => Picker::new(Kind::Dir, "Choose the working directory", &self.work, &[]),
            Field::DriverPath => Picker::new(Kind::Driver, "Choose a driver folder, INF file or archive (ZIP, CAB, 7z, SFX)", "", &["Downloads", "Desktop"]),
            Field::VirtioIso => {
                let cur = self.virtio.clone().filter(|v| v != "stable" && v != "latest").unwrap_or_default();
                Picker::new(Kind::Iso, "Choose a virtio-win ISO", &cur, &["Downloads", "Desktop"])
            }
            Field::Installer => Picker::new(Kind::Installer, "Choose an installer (EXE or MSI)", "", &["Downloads", "Desktop"]),
            Field::Output => {
                let mut p = Picker::new(Kind::SaveIn, "Choose where to save the ISO", &self.output, &["Downloads", "Desktop"]);
                p.save_name = PathBuf::from(&self.output).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "lean11.iso".into());
                p
            }
            _ => return,
        };
        self.picker = Some((field, p));
    }

    fn key(&mut self, code: KeyCode, mods: KeyModifiers) {
        self.message = None;
        if code == KeyCode::Char('c') && mods.contains(KeyModifiers::CONTROL) {
            if self.build.as_ref().is_some_and(|b| b.result.is_none()) {
                self.message = Some("A build is running: press s to stop it after the current stage.".into());
            } else if self.inv_task.is_some() {
                self.message = Some("The inventory is reading a mounted image; wait until it finishes.".into());
            } else {
                self.quit = true;
            }
            return;
        }
        if let Some((field, mut p)) = self.picker.take() {
            use crate::picker::Outcome;
            match p.key(code) {
                Outcome::Stay => self.picker = Some((field, p)),
                Outcome::Cancel => {}
                Outcome::Pick(path) => self.commit_field(field, path.display().to_string()),
                Outcome::Type(text) => self.editing = Some((field, text)),
                Outcome::Clear => self.commit_field(field, String::new()),
            }
            return;
        }
        if let Some((field, mut text)) = self.editing.take() {
            match code {
                KeyCode::Enter => {
                    self.commit_field(field, text);
                    return;
                }
                KeyCode::Esc => return,
                KeyCode::Backspace => {
                    text.pop();
                }
                KeyCode::Char(c) => text.push(c),
                _ => {}
            }
            self.editing = Some((field, text));
            return;
        }
        if let Some((list, st, purpose)) = &mut self.usb_pick {
            match code {
                KeyCode::Up => st.select_previous(),
                KeyCode::Down => st.select_next(),
                KeyCode::Esc | KeyCode::Char('q') => self.usb_pick = None,
                KeyCode::Char('r') => {
                    let p = *purpose;
                    self.usb_pick = None;
                    self.open_usb_pick(p);
                }
                KeyCode::Enter | KeyCode::Char(' ') => {
                    let d = st.selected().and_then(|i| list.get(i)).cloned();
                    let p = *purpose;
                    self.usb_pick = None;
                    if let Some(d) = d {
                        if p == UsbPick::Setting {
                            self.usb_dev = Some(d);
                            self.usb_ack = false;
                        } else {
                            self.confirm_usb = Some((d, p));
                        }
                    }
                }
                _ => {}
            }
            return;
        }
        if let Some((r, lang, arch, _)) = self.confirm_recipe_dl.clone() {
            match code {
                KeyCode::Char('y') => {
                    self.confirm_recipe_dl = None;
                    self.language = lang;
                    self.dl_arch = arch;
                    self.recipe_wait = Some(r);
                    self.step = Step::Source;
                    self.start_download();
                }
                KeyCode::Char('a') => {
                    let other = if arch == lean11_msdl::Arch::X64 { lean11_msdl::Arch::Arm64 } else { lean11_msdl::Arch::X64 };
                    if let Some(c) = &mut self.confirm_recipe_dl {
                        c.2 = other;
                    }
                }
                KeyCode::Char('n') | KeyCode::Esc => {
                    self.confirm_recipe_dl = None;
                    self.message = Some("Recipe not loaded. t loads it as a template: the whole choice without the ISO.".into());
                }
                _ => {}
            }
            return;
        }
        if let Some((d, purpose)) = self.confirm_usb.clone() {
            let ventoy = d.ventoy_writable().map(str::to_string).filter(|_| purpose == UsbPick::After);
            match code {
                KeyCode::Char('y') => {
                    self.confirm_usb = None;
                    match purpose {
                        UsbPick::Setting => {
                            self.usb_ack = true;
                            self.start_build();
                        }
                        UsbPick::After => self.write_iso_to(d, None),
                    }
                }
                KeyCode::Char('c') if ventoy.is_some() => {
                    self.confirm_usb = None;
                    self.write_iso_to(d, ventoy);
                }
                KeyCode::Char('n') | KeyCode::Esc => self.confirm_usb = None,
                _ => {}
            }
            return;
        }
        if let Some((field, file, shown)) = self.confirm_external.clone() {
            match code {
                KeyCode::Char('y') => {
                    self.confirm_external = None;
                    let allow = lean11_core::recipe_paths::Allow::Listed(shown);
                    if field == Field::LoadRecipe {
                        self.load_recipe_file(&file, &allow);
                    } else {
                        self.load_template_file(&file, &allow);
                    }
                }
                KeyCode::Char('n') | KeyCode::Esc => {
                    self.confirm_external = None;
                    self.message = Some("Not loaded.".into());
                }
                _ => {}
            }
            return;
        }
        if self.confirm_drivers {
            match code {
                KeyCode::Char('y') => {
                    self.drivers_ack = Some(self.drivers_fingerprint());
                    self.confirm_drivers = false;
                    self.begin_build();
                }
                KeyCode::Char('s') => {
                    self.strict_signatures = true;
                    self.confirm_drivers = false;
                    self.begin_build();
                }
                KeyCode::Char('n') | KeyCode::Esc => self.confirm_drivers = false,
                _ => {}
            }
            return;
        }
        if self.confirm_breaking {
            if code == KeyCode::Char('y') {
                self.breaking_ack = true;
                self.confirm_breaking = false;
                self.begin_build();
            } else if matches!(code, KeyCode::Char('n') | KeyCode::Esc) {
                self.confirm_breaking = false;
            }
            return;
        }
        if self.confirm_irreversible {
            if code == KeyCode::Char('y') {
                self.core_ack = true;
                self.confirm_irreversible = false;
                self.try_build();
            } else if matches!(code, KeyCode::Char('n') | KeyCode::Esc) {
                self.confirm_irreversible = false;
            }
            return;
        }
        if self.confirm_expert {
            if code == KeyCode::Char('y') {
                self.expert_ack = true;
                self.confirm_expert = false;
                if self.step == Step::Review {
                    self.try_build();
                } else {
                    self.step = Step::Software;
                }
            } else if matches!(code, KeyCode::Char('n') | KeyCode::Esc) {
                self.confirm_expert = false;
            }
            return;
        }
        if let Some(i) = self.confirm_option {
            if code == KeyCode::Char('y') {
                self.core_ack = true;
                self.options[i].1 = true;
                self.confirm_option = None;
                if self.options[i].0.id == "trim-winsxs"
                    && let Some(u) = self.options.iter_mut().find(|(o, _)| o.id == "disable-windows-update")
                    && !u.1
                {
                    u.1 = true;
                    self.message = Some("Windows Update is turned off too: a trimmed component store cannot take updates.".into());
                }
                if self.options[i].0.id == "trim-winsxs" && self.netfx3 {
                    self.netfx3 = false;
                    self.message = Some(".NET Framework 3.5 is turned off: it needs the full component store (trim-winsxs).".into());
                }
            } else if matches!(code, KeyCode::Char('n') | KeyCode::Esc) {
                self.confirm_option = None;
            }
            return;
        }
        if self.confirm_core {
            if code == KeyCode::Char('y') {
                self.core_ack = true;
                self.confirm_core = false;
                if self.step == Step::Components {
                    self.core_removals = true;
                } else {
                    self.apply_mode(Mode::Core);
                    self.step = Step::Source;
                }
            } else if matches!(code, KeyCode::Char('n') | KeyCode::Esc) {
                self.confirm_core = false;
            }
            return;
        }
        let back = matches!(code, KeyCode::Esc | KeyCode::Left);
        if back && self.step != Step::Build && self.step != Step::Mode {
            self.step = STEPS[STEPS.iter().position(|s| s.0 == self.step).unwrap() - 1].0;
            return;
        }
        if code == KeyCode::Char('q') && self.step != Step::Build {
            if self.inv_task.is_some() {
                // quitting would leave the inventory's mount and extracted image behind
                self.message = Some("The inventory is reading a mounted image; wait until it finishes.".into());
            } else {
                self.quit = true;
            }
            return;
        }
        // templates: import (t) and export (x) wherever the choice is made
        if matches!(self.step, Step::Mode | Step::Components | Step::Privacy | Step::Software | Step::Drivers | Step::Settings | Step::Review) {
            match code {
                KeyCode::Char('t') => return self.browse(Field::LoadTemplate),
                KeyCode::Char('x') => return self.browse(Field::SaveTemplate),
                _ => {}
            }
        }
        match self.step {
            Step::Mode => match code {
                KeyCode::Char('r') if self.download.is_some() => {
                    self.message = Some("A download is running; import the recipe after it finished.".into());
                }
                KeyCode::Char('r') => self.browse(Field::LoadRecipe),
                KeyCode::Up => self.mode_state.select_previous(),
                KeyCode::Down => self.mode_state.select_next(),
                KeyCode::Enter | KeyCode::Right => {
                    let m = MODES[self.mode_state.selected().unwrap_or(0).min(2)].0;
                    if m == Mode::Core && !self.core_ack {
                        self.confirm_core = true;
                    } else {
                        self.apply_mode(m);
                        self.step = Step::Source;
                    }
                }
                _ => {}
            },
            Step::Source => match code {
                KeyCode::Char('b') | KeyCode::Char('e') => self.browse(Field::Source),
                KeyCode::Char('t') | KeyCode::Char('i') => self.editing = Some((Field::Source, self.source.clone())),
                KeyCode::Char('d') if self.download.is_none() => self.editing = Some((Field::Language, self.language.clone())),
                KeyCode::Char('a') if self.download.is_none() => {
                    self.dl_arch = if self.dl_arch == lean11_msdl::Arch::X64 { lean11_msdl::Arch::Arm64 } else { lean11_msdl::Arch::X64 }
                }
                KeyCode::Char('x') if self.download.is_some() => {
                    if let Some(c) = self.download.as_ref().and_then(|t| t.cancel.as_ref()) {
                        c.store(true, std::sync::atomic::Ordering::SeqCst);
                        self.message = Some("Cancelling the download; the partial file is kept for a later resume…".into());
                    }
                }
                KeyCode::Enter | KeyCode::Right if self.download.is_none() => match self.load_source() {
                    Ok(()) => self.step = Step::Edition,
                    Err(e) => self.message = Some(format!("{e:#}")),
                },
                _ => {}
            },
            Step::Edition => match code {
                KeyCode::Up => self.ed_state.select_previous(),
                KeyCode::Down => self.ed_state.select_next(),
                KeyCode::Enter | KeyCode::Right => {
                    self.check_image_key();
                    self.step = Step::Components;
                    self.auto_inventory();
                }
                _ => {}
            },
            Step::Components => match code {
                KeyCode::Up => self.opt_state.select_previous(),
                KeyCode::Down => self.opt_state.select_next(),
                KeyCode::Char(' ') => {
                    let to_custom = |app: &mut Self| app.make_custom();
                    match self.opt_state.selected() {
                        Some(i) if i < self.options.len() => {
                            to_custom(self);
                            // every irreversible option is confirmed on its own, also after another one was
                            let irreversible = lean11_core::catalog::IRREVERSIBLE.contains(&self.options[i].0.id);
                            let needs_update_off = self.options[i].0.id == "disable-windows-update"
                                && self.options.iter().any(|(o, on)| o.id == "trim-winsxs" && *on);
                            if !self.options[i].1 && irreversible {
                                self.confirm_option = Some(i);
                            } else if self.options[i].1 && needs_update_off {
                                self.message = Some("Windows Update stays off while the component store is trimmed (trim-winsxs).".into());
                            } else {
                                self.options[i].1 = !self.options[i].1;
                            }
                        }
                        Some(i) if i == self.options.len() => {
                            if self.core_removals || self.mode == Mode::Core {
                                to_custom(self);
                                self.core_removals = false;
                            } else {
                                // Core's removals are confirmed every time they are added
                                to_custom(self);
                                self.confirm_core = true;
                            }
                        }
                        _ => {}
                    }
                }
                KeyCode::Enter | KeyCode::Right => {
                    self.check_image_key();
                    self.step = Step::Privacy;
                }
                _ => {}
            },
            Step::Privacy => match code {
                KeyCode::Up => self.priv_state.select_previous(),
                KeyCode::Down => self.priv_state.select_next(),
                KeyCode::PageUp => self.priv_state.scroll_up_by(20),
                KeyCode::PageDown => self.priv_state.scroll_down_by(20),
                KeyCode::Home => self.priv_state.select_first(),
                KeyCode::End => self.priv_state.select_last(),
                KeyCode::Char(' ') => self.toggle_privacy(),
                KeyCode::Char('r') => self.privacy_preset("recommended"),
                KeyCode::Char('s') => self.privacy_preset("strict"),
                KeyCode::Char('n') => self.privacy_preset("none"),
                KeyCode::Char('/') => self.editing = Some((Field::PrivacyFilter, self.priv_filter.clone())),
                KeyCode::Enter | KeyCode::Right => self.step = Step::Custom,
                _ => {}
            },
            Step::Custom => match code {
                KeyCode::Up => self.inv_state.select_previous(),
                KeyCode::Down => self.inv_state.select_next(),
                KeyCode::PageUp => self.inv_state.scroll_up_by(20),
                KeyCode::PageDown => self.inv_state.scroll_down_by(20),
                KeyCode::Tab => {
                    self.inv_kind = (self.inv_kind + 1) % ITEM_KINDS.len();
                    self.inv_state.select(Some(0));
                }
                KeyCode::BackTab => {
                    self.inv_kind = (self.inv_kind + ITEM_KINDS.len() - 1) % ITEM_KINDS.len();
                    self.inv_state.select(Some(0));
                }
                KeyCode::Char('l') if self.inv_task.is_none() => {
                    if lean11_core::build::lacks_privileges() {
                        self.message = Some("With LEAN11_WIMLIB=1 the inventory mounts the image and needs root: start the wizard with sudo.".into());
                    } else {
                        self.start_inventory();
                    }
                }
                KeyCode::Char('/') => self.editing = Some((Field::Filter, self.inv_filter.clone())),
                KeyCode::Char(' ') => self.toggle_action(),
                KeyCode::Enter | KeyCode::Right => {
                    if !self.actions.is_empty() && !self.expert_ack {
                        self.confirm_expert = true;
                    } else {
                        self.step = Step::Software;
                    }
                }
                _ => {}
            },
            Step::Software => {
                let n = lean11_core::software::catalog().len();
                let sel = self.sw_state.selected().unwrap_or(0);
                let on_add = sel == n + self.winget.len();
                match code {
                    KeyCode::Up => self.sw_state.select_previous(),
                    KeyCode::Down => self.sw_state.select(Some((sel + 1).min(n + self.winget.len()))),
                    KeyCode::Home => self.sw_state.select_first(),
                    KeyCode::End => self.sw_state.select(Some(n + self.winget.len())),
                    KeyCode::Char(' ') | KeyCode::Char('a') | KeyCode::Enter if on_add => self.editing = Some((Field::WingetId, String::new())),
                    KeyCode::Char('a') => {
                        self.sw_state.select(Some(n + self.winget.len()));
                        self.editing = Some((Field::WingetId, String::new()));
                    }
                    KeyCode::Char(' ') => self.toggle_software(),
                    KeyCode::Char('d') | KeyCode::Delete | KeyCode::Backspace if (n..n + self.winget.len()).contains(&sel) => {
                        let id = self.winget.remove(sel - n);
                        self.wg_info.remove(&id.to_ascii_lowercase());
                        self.make_custom();
                        self.message = Some(format!("Removed {id}."));
                    }
                    KeyCode::Enter | KeyCode::Right => self.step = Step::Drivers,
                    _ => {}
                }
            }
            Step::Drivers => match code {
                KeyCode::Up => self.drv_state.select_previous(),
                KeyCode::Down => self.drv_state.select_next(),
                KeyCode::Home => self.drv_state.select_first(),
                KeyCode::End => self.drv_state.select_last(),
                KeyCode::Char(' ') | KeyCode::Char('e') => self.drivers_activate(),
                KeyCode::Char('b') if self.drv_selected() == Some(DrvRow::Virtio) => self.browse(Field::VirtioIso),
                KeyCode::Char('d') | KeyCode::Delete | KeyCode::Backspace => self.drivers_remove(),
                KeyCode::Enter | KeyCode::Right => self.step = Step::Settings,
                _ => {}
            },
            Step::Settings => match code {
                KeyCode::Up => self.set_state.select_previous(),
                KeyCode::Down => self.set_state.select_next(),
                KeyCode::Char(' ') | KeyCode::Char('e') => match self.set_state.selected().unwrap_or(0) {
                    0 => {
                        self.usb_out = (self.usb_out + 1) % 3;
                        self.usb_ack = false;
                    }
                    1 if self.usb_out > 0 => self.open_usb_pick(UsbPick::Setting),
                    2 if self.usb_out != 1 => self.browse(Field::Output),
                    3 => self.browse(Field::Work),
                    4 => self.turbo = !self.turbo,
                    5 => {
                        self.compression = match self.compression {
                            Compression::Recovery => Compression::Maximum,
                            Compression::Maximum => Compression::Fast,
                            _ => Compression::Recovery,
                        }
                    }
                    6 => self.local_account = !self.local_account,
                    7 => self.compact = !self.compact,
                    8 => self.no_prompt = !self.no_prompt,
                    9 => self.omit_sxs = !self.omit_sxs,
                    10 => self.remove_redundant_data = !self.remove_redundant_data,
                    11 => self.keep_work = !self.keep_work,
                    12 if self.mode == Mode::Custom => self.browse(Field::SshKey),
                    13 => self.answers.enabled = !self.answers.enabled,
                    14 if self.answers.enabled => self.editing = Some((Field::Locale, self.answers.locale.clone().unwrap_or_default())),
                    15 if self.answers.enabled => self.editing = Some((Field::Keyboard, self.answers.keyboard.clone().unwrap_or_default())),
                    16 if self.answers.enabled => self.editing = Some((Field::Account, self.answers.account.clone().unwrap_or_default())),
                    17 if self.answers.enabled && self.answers.account.is_some() => self.editing = Some((Field::Password, String::new())),
                    18 => self.updates = !self.updates,
                    19 => match self.netfx3_blocked() {
                        Some(why) if !self.netfx3 => self.message = Some(why),
                        _ => self.netfx3 = !self.netfx3,
                    },
                    _ => {}
                },
                KeyCode::Enter | KeyCode::Right => self.step = Step::Review,
                _ => {}
            },
            Step::Review => {
                if code == KeyCode::Char('s') {
                    self.editing = Some((Field::SaveRecipe, format!("{}.recipe.json", self.output.trim_end_matches(".iso"))));
                    return;
                }
                if matches!(code, KeyCode::Enter | KeyCode::Char('b')) {
                    self.try_build();
                }
            }
            Step::Build => {
                let running = self.build.as_ref().is_some_and(|b| b.result.is_none());
                let iso_done = self.build.as_ref().is_some_and(|b| matches!(b.result, Some(Ok(_)))) && self.usb_out == 0;
                if iso_done && code == KeyCode::Char('u') {
                    self.open_usb_pick(UsbPick::After);
                } else if !running && matches!(code, KeyCode::Char('q') | KeyCode::Enter | KeyCode::Esc) {
                    self.quit = true;
                } else if running
                    && code == KeyCode::Char('s')
                    && let Some(c) = self.build.as_ref().and_then(|b| b.cancel.as_ref())
                {
                    c.store(true, std::sync::atomic::Ordering::SeqCst);
                    self.message = Some("Stopping after the current stage; the job stays resumable…".into());
                }
            }
        }
    }
}

fn render(f: &mut Frame, app: &mut App) {
    let [head, body, foot] = Layout::vertical([Constraint::Length(3), Constraint::Fill(1), Constraint::Length(2)]).areas(f.area());
    let crumbs: Vec<Span> = STEPS
        .iter()
        .enumerate()
        .flat_map(|(i, (s, name))| {
            let style = if *s == app.step {
                Style::new().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else if *s < app.step {
                Style::new().fg(Color::Green)
            } else {
                Style::new().fg(Color::DarkGray)
            };
            let mut v = vec![Span::styled(format!(" {} {} ", i + 1, name), style)];
            if i + 1 < STEPS.len() {
                v.push(Span::raw(" › ").dark_gray());
            }
            v
        })
        .collect();
    f.render_widget(Paragraph::new(Line::from(crumbs)).block(Block::bordered().title(" lean11 ".bold())), head);

    match app.step {
        Step::Mode => {
            let items: Vec<ListItem> = MODES
                .iter()
                .map(|(_, t, d)| ListItem::new(vec![Line::from(t.bold()), Line::from(format!("  {d}")).dark_gray(), Line::raw("")]))
                .collect();
            let list = List::new(items).block(Block::bordered().title(" Choose your build ")).highlight_symbol("▶ ").highlight_style(Style::new().fg(Color::Cyan));
            f.render_stateful_widget(list, body, &mut app.mode_state);
        }
        Step::Source => {
            let mut lines = vec![
                Line::from("Windows 11 ISO or extracted media directory:".bold()),
                Line::raw(""),
                Line::from(format!("  {}", if app.source.is_empty() { "(none)" } else { &app.source })).cyan(),
                Line::raw(""),
                Line::raw("b: browse for the ISO    t: type a path    d: download the latest ISO from Microsoft    Enter: continue"),
                Line::raw(""),
                Line::from(vec![
                    "Download for: ".into(),
                    match app.dl_arch {
                        lean11_msdl::Arch::X64 => "x64 (Intel/AMD PCs)".bold(),
                        lean11_msdl::Arch::Arm64 => "arm64 (ARM PCs, e.g. Snapdragon)".bold(),
                    },
                    "    a: switch".dark_gray(),
                ]),
            ];
            if let Some(d) = &app.download {
                lines.push(Line::raw(""));
                lines.extend(d.lines.iter().map(|l| Line::raw(l.clone())));
            }
            let [top, bar] = Layout::vertical([Constraint::Fill(1), Constraint::Length(3)]).areas(body);
            f.render_widget(Paragraph::new(lines).block(Block::bordered().title(" Source ")).wrap(Wrap { trim: false }), top);
            if let Some((done, total)) = app.download.as_ref().and_then(|d| d.progress) {
                let ratio = total.map(|t| done as f64 / t.max(1) as f64).unwrap_or(0.0).clamp(0.0, 1.0);
                f.render_widget(
                    Gauge::default().block(Block::bordered().title(" Download ")).ratio(ratio).label(format!("{:.1} GiB", done as f64 / 1073741824.0)),
                    bar,
                );
            }
        }
        Step::Edition => {
            let items: Vec<ListItem> = app
                .editions
                .iter()
                .map(|i| ListItem::new(format!("[{}] {}  ({}, {}, {})", i.index, i.name, i.edition_id, i.arch(), i.version())))
                .collect();
            let list = List::new(items).block(Block::bordered().title(" Edition ")).highlight_symbol("▶ ").highlight_style(Style::new().fg(Color::Cyan));
            f.render_stateful_widget(list, body, &mut app.ed_state);
        }
        Step::Components => {
            let [list_area, desc] = Layout::vertical([Constraint::Fill(1), Constraint::Length(7)]).areas(body);
            let items: Vec<ListItem> = app
                .options
                .iter()
                .map(|(o, on)| {
                    let kind = match o.kind {
                        Kind::App => "app",
                        Kind::File => "files",
                        Kind::Capability => "capability",
                        Kind::Feature => "feature",
                        Kind::Policy => "setting",
                        Kind::System => "system",
                    };
                    let r = knowledge::option_rating(o.id);
                    let spans = vec![
                        Span::raw(if *on { "[x] " } else { "[ ] " }),
                        rating_dot(r),
                        Span::raw(format!("{:<11}", kind)).dark_gray(),
                        Span::styled(o.title, rating_style(r)),
                    ];
                    ListItem::new(Line::from(spans))
                })
                .chain(std::iter::once(ListItem::new(Line::from(vec![
                    Span::raw(if app.core_removals || app.mode == Mode::Core { "[x] " } else { "[ ] " }),
                    rating_dot(Some(Rating::Limited)),
                    Span::raw(format!("{:<11}", "core")).dark_gray(),
                    Span::styled(
                        "Core removals: component store, recovery, Windows Update and Defender (irreversible)",
                        rating_style(Some(Rating::Limited)),
                    ),
                ]))))
                .collect();
            let title = format!(" Components: {} ({} selected) ", mode_name(app.mode), app.options.iter().filter(|o| o.1).count());
            // reversed instead of a highlight color: the row keeps its traffic-light color when selected
            let list = List::new(items).block(Block::bordered().title(title)).highlight_symbol("▶ ").highlight_style(Style::new().add_modifier(Modifier::REVERSED));
            f.render_stateful_widget(list, list_area, &mut app.opt_state);
            let d: Vec<Line> = match app.opt_state.selected() {
                Some(i) if i == app.options.len() => vec![Line::raw(
                    "Deletes the WinSxS component folders except common controls, GDI+, CRT and servicing, removes WinRE and \
                     disables Windows Update and Defender. The image cannot be updated or repaired. Test VMs only.",
                )],
                i => match i.and_then(|i| app.options.get(i)) {
                    Some((o, _)) => match knowledge::lookup(knowledge::Subject::Option, &[o.id]) {
                        Some(e) => knowledge_lines(e),
                        None => vec![Line::raw(o.description)],
                    },
                    None => Vec::new(),
                },
            };
            f.render_widget(Paragraph::new(d).wrap(Wrap { trim: true }).block(Block::bordered().title(rating_legend())), desc);
        }
        Step::Privacy => {
            use lean11_core::privacy::{Level, Status};
            let [list_area, desc] = Layout::vertical([Constraint::Fill(1), Constraint::Length(7)]).areas(body);
            let rows = app.privacy_rows();
            let inner = list_area.width.saturating_sub(4) as usize;
            let items: Vec<ListItem> = rows
                .iter()
                .map(|row| match row {
                    PrivRow::Head(_, path) => ListItem::new(Line::from(path.clone().bold().cyan())),
                    PrivRow::Item(s, st) => {
                        let on = app.privacy.contains(&s.id);
                        let lvl = match s.level {
                            Level::Recommended => "recommended",
                            Level::Strict => "strict     ",
                            Level::Optional => "optional   ",
                        };
                        let lst = Style::new().fg(Color::DarkGray);
                        match st {
                            Status::Available => {
                                let r = Some(knowledge::privacy_rating(s));
                                ListItem::new(Line::from(vec![
                                    Span::raw(if on { "  [x] " } else { "  [ ] " }),
                                    rating_dot(r),
                                    Span::styled(lvl, lst),
                                    Span::raw("  "),
                                    Span::styled(fit(&s.title, inner.saturating_sub(23)), rating_style(r)),
                                ]))
                            }
                            Status::Hidden(why) => {
                                let t = format!("{}  ({why})", s.title);
                                ListItem::new(Line::from(vec![Span::raw("   -  "), Span::raw("  "), Span::raw(lvl), Span::raw("  "), Span::raw(fit(&t, inner.saturating_sub(23)))]).dark_gray())
                            }
                        }
                    }
                })
                .collect();
            let n = app.recipe_with(false).privacy.len();
            let title = format!(" Privacy settings: {n} apply, filter: {} ", if app.priv_filter.is_empty() { "-" } else { &app.priv_filter });
            let desc_block = Block::bordered().title(rating_legend());
            let list = List::new(items).block(Block::bordered().title(title)).highlight_symbol("▶ ").highlight_style(Style::new().add_modifier(Modifier::REVERSED));
            f.render_stateful_widget(list, list_area, &mut app.priv_state);
            let d: Vec<Line> = match app.priv_state.selected().and_then(|i| rows.get(i)) {
                Some(PrivRow::Head(c, path)) => vec![
                    Line::from(path.clone().bold()),
                    Line::raw(if c.description.is_empty() { String::new() } else { c.description.clone() }),
                    Line::from("Space: the category's recommended and strict settings on, or all off".dark_gray()),
                ],
                Some(PrivRow::Item(s, st)) => {
                    let pr = knowledge::privacy_rating(s);
                    let word = match pr {
                        Rating::Safe => "Safe: ",
                        Rating::Limited => "Limited: ",
                        Rating::Breaks => "Breaks Windows: ",
                    };
                    let rst = rating_style(Some(pr));
                    let mut l = vec![
                        Line::from(vec![Span::raw(s.title.clone()).bold(), Span::raw(format!("   {}", s.id)).dark_gray()]),
                        Line::from(vec![Span::styled(word, rst.add_modifier(Modifier::BOLD)), Span::raw(s.description.clone())]),
                    ];
                    if let Status::Hidden(why) = st {
                        l.push(Line::from(format!("Not available: {why}.").yellow()));
                    }
                    if !s.conflicts.is_empty() {
                        l.push(Line::from(format!("Contradicts: {}", s.conflicts.join(", ")).yellow()));
                    }
                    if !s.note.is_empty() {
                        l.push(Line::raw(format!("Note: {}", s.note)));
                    }
                    l.push(Line::from(format!("Verified: {}", s.verified).dark_gray()));
                    l
                }
                None => Vec::new(),
            };
            f.render_widget(Paragraph::new(d).wrap(Wrap { trim: true }).block(desc_block), desc);
        }
        Step::Custom => {
            let [tabs, list_area, desc] = Layout::vertical([Constraint::Length(1), Constraint::Fill(1), Constraint::Length(7)]).areas(body);
            let tab_spans: Vec<Span> = ITEM_KINDS
                .iter()
                .enumerate()
                .flat_map(|(n, (k, name))| {
                    let count = app.inv.iter().filter(|i| i.kind == *k).count();
                    let sel = app.actions.iter().filter(|a| a.kind == *k).count();
                    let label = if sel > 0 { format!(" {name} {count} ({sel}) ") } else { format!(" {name} {count} ") };
                    let st = if n == app.inv_kind { Style::new().fg(Color::Black).bg(Color::Cyan) } else { Style::new().fg(Color::Gray) };
                    [Span::styled(label, st), Span::raw(" ")]
                })
                .collect();
            f.render_widget(Paragraph::new(Line::from(tab_spans)), tabs);
            let view = app.inv_view();
            let kind = ITEM_KINDS[app.inv_kind].0;
            // only apps mix safe and protected entries; every other tab is protected as a whole
            let mark_protected = kind == ItemKind::ProvisionedApp;
            let d: Vec<Line> = app
                .inv_state
                .selected()
                .and_then(|n| view.get(n))
                .map(|i| {
                    let mut l = vec![Line::from(vec![Span::raw(i.label().to_string()).bold(), Span::raw(format!("   {}", i.identity)).dark_gray()])];
                    if let Some(e) = knowledge::item(i) {
                        l.extend(knowledge_lines(e));
                        if matches!(i.kind, ItemKind::Feature | ItemKind::Package) {
                            l.push(Line::from(format!("State: {}", i.detail).dark_gray()));
                        }
                        return l;
                    }
                    let mut text = i.description.clone();
                    if matches!(i.kind, ItemKind::Feature | ItemKind::Package) {
                        text = if text.is_empty() { format!("State: {}", i.detail) } else { format!("{text} (state: {})", i.detail) };
                    }
                    if i.protected {
                        text.push_str(if text.is_empty() { "" } else { "  " });
                        text.push_str("Protected: removal can break boot, servicing, security or the shell.");
                    }
                    l.push(Line::from(text));
                    l.push(Line::from("Not rated yet: no verified description of what removing it does.".dark_gray()));
                    l
                })
                .unwrap_or_default();
            let inner = list_area.width.saturating_sub(4) as usize;
            // column fits 95 % of the names; the few longer ones are cut with "…"
            // display cells, not chars: CJK names take two cells per character
            let mut lens: Vec<usize> = view.iter().map(|i| UnicodeWidthStr::width(i.label())).collect();
            lens.sort_unstable();
            let p95 = lens.get(lens.len().saturating_sub(1) * 95 / 100).copied().unwrap_or(0);
            let name_w = p95.min(inner.saturating_sub(18) * 3 / 5).max(10);
            let items: Vec<ListItem> = view
                .iter()
                .map(|i| {
                    let act = app.action_of(i);
                    // the chosen action is marked in bold magenta, so red, yellow and green stay the rating
                    let (mark, tag, style) = match act {
                        Some(ActMode::Remove) => ("[x] ", "remove  ", Style::new().fg(Color::Indexed(201)).add_modifier(Modifier::BOLD)),
                        Some(ActMode::Disable) => ("[-] ", "disable ", Style::new().fg(Color::Indexed(201)).add_modifier(Modifier::BOLD)),
                        None => ("[ ] ", "", Style::new()),
                    };
                    let r = knowledge::item(i).map(|e| e.rating);
                    let label = fit(i.label(), name_w);
                    let mut spans = vec![Span::styled(mark, style), rating_dot(r), Span::styled(label, rating_style(r)), Span::raw("  ")];
                    if !tag.is_empty() {
                        spans.push(Span::styled(tag, style.add_modifier(Modifier::BOLD)));
                    }
                    if mark_protected {
                        spans.push(Span::raw(if i.protected { "protected  " } else { "           " }).dark_gray().italic());
                    }
                    let id = lean11_core::names::short_id(i.kind, &i.identity);
                    if id != i.label() {
                        spans.push(Span::raw(id).dark_gray());
                    }
                    ListItem::new(Line::from(spans))
                })
                .collect();
            let title = if app.inv.is_empty() {
                if app.inv_task.is_some() {
                    let pending = if app.actions_pending { format!(", {} template actions wait for it", app.actions.len()) } else { String::new() };
                    format!(" Custom actions: reading the inventory in the background{pending}… ")
                } else {
                    " Custom actions (optional): press l to read the image inventory ".to_string()
                }
            } else {
                format!(
                    " Custom actions: {} selected, filter: {}{} ",
                    app.actions.len(),
                    if app.inv_filter.is_empty() { "-" } else { &app.inv_filter },
                    if mark_protected { "" } else { "   (all protected: removal can break the image)" }
                )
            };
            let list = List::new(items).block(Block::bordered().title(title)).highlight_symbol("▶ ").highlight_style(Style::new().add_modifier(Modifier::REVERSED));
            f.render_stateful_widget(list, list_area, &mut app.inv_state);
            f.render_widget(Paragraph::new(d).wrap(Wrap { trim: true }).block(Block::bordered().title(rating_legend())), desc);
        }
        Step::Software => {
            let [list_area, desc] = Layout::vertical([Constraint::Fill(1), Constraint::Length(6)]).areas(body);
            let catalog = lean11_core::software::catalog();
            let mut items: Vec<ListItem> = catalog
                .iter()
                .map(|p| {
                    ListItem::new(Line::from(vec![
                        Span::raw(if app.software.contains(&p.id) { "[x] " } else { "[ ] " }),
                        Span::raw(format!("{:<20}", p.category)).dark_gray(),
                        Span::raw(p.name.clone()),
                    ]))
                })
                .collect();
            for id in &app.winget {
                let (state, style) = match app.wg_info.get(&id.to_ascii_lowercase()).map(|(_, _, r)| r) {
                    Some(Ok(s)) => (s.clone(), Style::new().dark_gray()),
                    Some(Err(e)) if e.ends_with('…') => (e.clone(), Style::new().dark_gray()),
                    Some(Err(e)) => (format!("ERROR {e}"), Style::new().red()),
                    None => (String::new(), Style::new()),
                };
                items.push(ListItem::new(Line::from(vec![
                    Span::raw("[x] "),
                    Span::raw(format!("{:<20}", "winget")).dark_gray(),
                    Span::raw(format!("{id}  ")),
                    Span::styled(state, style),
                ])));
            }
            items.push(ListItem::new(Line::from("+ Add a winget package by its id".bold())));
            let title = format!(" Software: {} selected, installed at the end of setup ", app.software.len() + app.winget.len());
            let list = List::new(items).block(Block::bordered().title(title)).highlight_symbol("▶ ").highlight_style(Style::new().fg(Color::Cyan));
            f.render_stateful_widget(list, list_area, &mut app.sw_state);
            let sel = app.sw_state.selected().unwrap_or(0);
            let d: Vec<Line> = match catalog.get(sel) {
                None if sel < catalog.len() + app.winget.len() => {
                    let id = &app.winget[sel - catalog.len()];
                    let state = match app.wg_info.get(&id.to_ascii_lowercase()) {
                        Some((arch, lang, Ok(s))) => format!("{s}, for {arch} {lang}"),
                        Some((_, _, Err(e))) => e.clone(),
                        None => String::new(),
                    };
                    vec![
                        Line::from(vec![Span::raw(id.clone()).bold(), Span::raw("   winget package, d removes it").dark_gray()]),
                        Line::raw(state),
                        Line::from("Latest version from the winget catalog with its dependencies, checked by SHA-256 at build time; runs as SYSTEM at the end of setup.".dark_gray()),
                    ]
                }
                None => vec![
                    Line::from("Add a winget package by its id".bold()),
                    Line::raw("Any package of the winget catalog (winget.run, winstall.app, `winget search`), e.g. 7zip.7zip or Microsoft.PowerToys."),
                    Line::from("Only machine-wide installers with a silent switch work. They run as SYSTEM at the end of setup: add only packages you trust.".dark_gray()),
                ],
                Some(p) => vec![
                    Line::from(vec![Span::raw(p.name.clone()).bold(), Span::raw(format!("   {}", p.id)).dark_gray()]),
                    Line::raw(p.description.clone()),
                    Line::from(
                        if p.kind == lean11_core::software::ProgramKind::Scoop {
                            "Set up per account at sign-in (needs internet then).".to_string()
                        } else if p.kind == lean11_core::software::ProgramKind::Github {
                            format!("Latest stable release from github.com/{}, checked by SHA-256 at build time.", p.github)
                        } else {
                            format!("Latest version from the winget catalog ({}), vendor download checked by SHA-256 at build time.", p.winget.join(" / "))
                        }
                        .dark_gray(),
                    ),
                ],
            };
            f.render_widget(Paragraph::new(d).wrap(Wrap { trim: true }).block(Block::bordered()), desc);
        }
        Step::Drivers => {
            let [list_area, desc] = Layout::vertical([Constraint::Fill(1), Constraint::Length(6)]).areas(body);
            let rows = app.drv_rows();
            let on = |b: bool| if b { "[x] " } else { "[ ] " };
            let items: Vec<ListItem> = rows
                .iter()
                .map(|row| {
                    let line = match *row {
                        DrvRow::AddDriver => Line::from("+ Add drivers (folder, INF file or archive)".bold()),
                        DrvRow::Driver(i) => Line::from(vec![Span::raw("    "), Span::raw(app.drivers[i].display().to_string()).cyan()]),
                        DrvRow::AllImages => Line::raw(format!("{}All driver classes in setup and WinRE too (default: storage, network, input)", on(app.drivers_all_images))),
                        DrvRow::Strict => Line::raw(format!("{}Strict signatures: refuse unsigned drivers and installers", on(app.strict_signatures))),
                        DrvRow::Virtio => Line::from(vec![
                            Span::raw("virtio-win (KVM/QEMU/Proxmox): "),
                            Span::raw(match app.virtio.as_deref() {
                                None => "off".to_string(),
                                Some("stable") => "stable channel".into(),
                                Some("latest") => "latest channel".into(),
                                Some(p) => p.to_string(),
                            })
                            .cyan(),
                        ]),
                        DrvRow::VirtioSha => Line::from(vec![
                            Span::raw("    sha256 pin: "),
                            Span::raw(app.virtio_sha256.clone().unwrap_or_else(|| "-".into())).cyan(),
                        ]),
                        DrvRow::VirtioTool(t) => {
                            let d = VIRTIO_TOOLS.iter().find(|x| x.0 == t).map_or("", |x| x.1);
                            Line::raw(format!("    {}{d}", on(app.virtio_tools.contains(&t))))
                        }
                        DrvRow::AddInstaller => Line::from("+ Add installer (EXE or MSI, runs silently as SYSTEM at the end of setup)".bold()),
                        DrvRow::Installer(i) => {
                            let s = &app.installers[i];
                            Line::from(vec![
                                Span::raw("    "),
                                Span::raw(s.path.display().to_string()).cyan(),
                                Span::raw(match &s.args {
                                    Some(a) => format!("   {a}"),
                                    None => "   (default arguments)".into(),
                                })
                                .dark_gray(),
                            ])
                        }
                    };
                    ListItem::new(line)
                })
                .collect();
            let title = format!(
                " Drivers: {} paths, virtio {}, {} installers ",
                app.drivers.len(),
                if app.virtio.is_some() { "on" } else { "off" },
                app.installers.len()
            );
            let list = List::new(items).block(Block::bordered().title(title)).highlight_symbol("▶ ").highlight_style(Style::new().fg(Color::Cyan));
            f.render_stateful_widget(list, list_area, &mut app.drv_state);
            let d: &str = match app.drv_selected() {
                Some(DrvRow::AddDriver | DrvRow::Driver(_)) => {
                    "Folders are searched for .inf files; ZIP, CAB, 7z and 7-Zip SFX archives are read, never run. \
                     install.wim gets every class, setup and WinRE storage, network and input drivers. d removes an entry."
                }
                Some(DrvRow::AllImages) => "Also GPU, audio and other classes into boot.wim and WinRE (larger setup and recovery images).",
                Some(DrvRow::Strict) => "Unsigned or invalidly signed driver packages and installers stop the build instead of a warning.",
                Some(DrvRow::Virtio | DrvRow::VirtioSha) => {
                    "Space: off, stable, latest (downloaded from fedorapeople.org); b: a local virtio-win ISO. \
                     Its drivers must be Microsoft-signed. The sha256 pin checks the ISO."
                }
                Some(DrvRow::VirtioTool(_)) => "Guest programs from the virtio-win ISO, installed at the end of setup (the MSIs are unsigned).",
                Some(DrvRow::AddInstaller | DrvRow::Installer(_)) => {
                    "Space edits the arguments. Known vendors (NVIDIA, AMD, Intel) get their silent switches when the \
                     signature matches, MSI /qn /norestart; other EXEs need arguments. Saved recipes bind it by sha256."
                }
                None => "",
            };
            f.render_widget(Paragraph::new(d).wrap(Wrap { trim: true }).block(Block::bordered()), desc);
        }
        Step::Settings => {
            let rows = app.settings_rows();
            let w = rows.iter().map(|(k, _)| k.chars().count()).max().unwrap_or(0) + 3;
            let items: Vec<ListItem> = rows.into_iter().map(|(k, v)| ListItem::new(Line::from(vec![Span::raw(format!("{k:<w$}")), Span::raw(v).cyan()]))).collect();
            let list = List::new(items).block(Block::bordered().title(" Settings ")).highlight_symbol("▶ ").highlight_style(Style::new().add_modifier(Modifier::BOLD));
            f.render_stateful_widget(list, body, &mut app.set_state);
        }
        Step::Review => {
            let r = app.recipe();
            let ed = app.ed_state.selected().and_then(|i| app.editions.get(i)).map(|e| format!("{} {} {}", e.name, e.arch(), e.version())).unwrap_or_default();
            let mut lines = vec![
                Line::from(vec!["Mode:        ".into(), mode_name(app.mode).bold()]),
                Line::from(format!("Source:      {}", app.source)),
                Line::from(format!("Edition:     {ed}")),
                Line::from(format!(
                    "Output:      {}",
                    match (app.usb_out, &app.usb_dev) {
                        (0, _) => app.output.clone(),
                        (1, Some(d)) => format!("USB stick {}", d.title()),
                        (_, Some(d)) => format!("{} and USB stick {}", app.output, d.title()),
                        (1, None) => "USB stick (not chosen yet)".into(),
                        (_, None) => format!("{} and USB stick (not chosen yet)", app.output),
                    }
                )),
                Line::from(format!("Compression: {:?}", r.compression)),
                Line::from(format!(
                    "Setup:       {}",
                    match (r.setup_answers.enabled, &r.setup_answers.account) {
                        (false, _) => "Windows asks for region, keyboard, network, account and privacy".to_string(),
                        (true, None) => "region, keyboard, network and privacy answered; setup asks for the account".into(),
                        (true, Some(n)) => format!(
                            "region, keyboard, network and privacy answered; account {n} {}",
                            if r.setup_answers.has_password() { "with a password (readable on the media)" } else { "without a password" }
                        ),
                    }
                )),
            ];
            if let Some(k) = &r.ssh_authorized_key {
                let n = lean11_core::ssh::authorized_keys(k).map_or(0, |v| v.len());
                lines.push(Line::from(vec![
                    "Remote:      ".into(),
                    format!(
                        "OpenSSH on port 22, {} {} for the built-in Administrator (full rights)",
                        if n == 1 { "key" } else { "keys" },
                        lean11_core::ssh::key_summary(k)
                    )
                    .bold(),
                ]));
            }
            if !r.software.is_empty() {
                let names: Vec<&str> = r.software.iter().filter_map(|id| lean11_core::software::program(id)).map(|p| p.name.as_str()).collect();
                lines.push(Line::from(vec!["Software:    ".into(), Span::raw(names.join(", "))]));
            }
            if !r.winget.is_empty() {
                lines.push(Line::from(vec!["winget:      ".into(), Span::raw(r.winget.join(", ")), " (run as SYSTEM)".dark_gray()]));
            }
            if r.has_drivers() || !r.installers.is_empty() {
                let mut parts = Vec::new();
                if !r.drivers.is_empty() {
                    parts.push(format!("{} driver paths", r.drivers.len()));
                }
                if let Some(v) = &r.virtio {
                    let tools: Vec<&str> = r.virtio_tools().iter().map(|t| t.name()).collect();
                    parts.push(format!("virtio-win {v}{}", if tools.is_empty() { String::new() } else { format!(" with {}", tools.join(", ")) }));
                }
                if !r.installers.is_empty() {
                    parts.push(format!("{} installers", r.installers.len()));
                }
                parts.push(if r.strict_signatures { "strict signatures".into() } else { "unsigned ones with a warning".into() });
                lines.push(Line::from(vec!["Drivers:     ".into(), Span::raw(parts.join(", "))]));
            }
            if !r.privacy.is_empty() {
                use lean11_core::privacy::Level;
                let count = |l: Level| r.privacy.iter().filter_map(|id| lean11_core::privacy::setting(id)).filter(|s| s.level == l).count();
                lines.push(Line::from(vec![
                    "Privacy:     ".into(),
                    Span::raw(format!(
                        "{} settings ({} recommended, {} strict, {} optional)",
                        r.privacy.len(),
                        count(Level::Recommended),
                        count(Level::Strict),
                        count(Level::Optional)
                    )),
                ]));
            }
            lines.push(Line::raw(""));
            lines.push(Line::from("Selected:".bold()));
            for (o, on) in &app.options {
                if *on {
                    lines.push(Line::raw(format!("  • {}", o.title)));
                }
            }
            if !app.actions.is_empty() {
                lines.push(Line::raw(""));
                lines.push(Line::from("Custom actions:".bold()));
                for a in &app.actions {
                    lines.push(Line::raw(format!("  • {:?} {:?}: {}", a.mode, a.kind, a.identity)));
                }
            }
            let irreversible: Vec<&str> = lean11_core::catalog::IRREVERSIBLE
                .iter()
                .filter(|id| r.options.iter().any(|o| o == *id))
                .filter_map(|id| lean11_core::catalog::option(id).map(|o| o.title))
                .collect();
            if !irreversible.is_empty() && !r.is_core() {
                lines.push(Line::raw(""));
                lines.push(Line::styled("Irreversible (cannot be undone on the installed system):", rating_style(Some(Rating::Breaks)).add_modifier(Modifier::BOLD)));
                for t in &irreversible {
                    lines.push(Line::styled(format!("  • {t}"), rating_style(Some(Rating::Breaks))));
                }
                if r.trims_winsxs() {
                    lines.push(Line::styled("  Windows Update is off: the trimmed system cannot be updated or repaired.", rating_style(Some(Rating::Breaks))));
                }
            }
            if app.mode == Mode::Core || app.core_removals {
                lines.push(Line::raw(""));
                if app.mode != Mode::Core {
                    lines.push(Line::styled("  • Core removals: component store, recovery, Windows Update and Defender", rating_style(Some(Rating::Breaks))));
                }
                lines.push(Line::styled("Core images cannot be updated or serviced. Use them only in test VMs.", rating_style(Some(Rating::Breaks)).add_modifier(Modifier::BOLD)));
            }
            let red = lean11_core::knowledge::breaking_choices(&r, (!app.inv.is_empty()).then_some(app.inv.as_slice()));
            if !red.is_empty() {
                lines.push(Line::raw(""));
                lines.push(Line::styled(format!("Red (setup or Windows fails): {}", red.join(", ")), rating_style(Some(Rating::Breaks)).add_modifier(Modifier::BOLD)));
            }
            lines.push(Line::raw(""));
            lines.push(Line::from("Enter: build".green().bold()));
            f.render_widget(Paragraph::new(lines).block(Block::bordered().title(" Review ")).wrap(Wrap { trim: false }), body);
        }
        Step::Build => {
            let t = app.build.as_ref();
            let lines: Vec<Line> = t
                .map(|t| {
                    // a log entry may hold several lines
                    let all: Vec<&str> = t.lines.iter().flat_map(|l| l.lines()).collect();
                    let h = body.height.saturating_sub(2) as usize;
                    let skip = all.len().saturating_sub(h);
                    all[skip..]
                        .iter()
                        .map(|l| {
                            let l = l.to_string();
                            if l.starts_with("== ") {
                                Line::from(l.bold())
                            } else if l.starts_with("WARNING") {
                                Line::from(l.yellow())
                            } else {
                                Line::raw(l)
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            let title = match t.and_then(|t| t.result.as_ref()) {
                None => Line::raw(" Building… "),
                Some(Ok(_)) if app.usb_out == 1 => Line::styled(" Done: USB stick written (q to quit) ", rating_style(Some(Rating::Safe)).add_modifier(Modifier::BOLD)),
                Some(Ok(p)) => Line::styled(format!(" Done: {} (q to quit) ", p.display()), rating_style(Some(Rating::Safe)).add_modifier(Modifier::BOLD)),
                Some(Err(_)) => Line::styled(" Failed (q to quit) ", rating_style(Some(Rating::Breaks)).add_modifier(Modifier::BOLD)),
            };
            f.render_widget(Paragraph::new(lines).block(Block::bordered().title(title)), body);
            if let Some(Err(e)) = t.and_then(|t| t.result.as_ref()) {
                popup(f, "Build failed", e);
            }
        }
    }

    let help = match app.step {
        Step::Mode => "↑↓ choose   Enter next   r load recipe   t load template   q quit",
        Step::Review => "Enter build   s save recipe   x save template   t load template   Esc back   q quit",
        Step::Source => "b browse   t type   d download (x cancels)   a x64/arm64   Enter next   Esc back",
        Step::Components => "↑↓ move   Space toggle   t/x load/save template   Enter next   Esc back",
        Step::Privacy => "↑↓ move   Space toggle   r recommended   s strict   n none   / filter   t/x template   Enter next   Esc back",
        Step::Custom => "l reload   Tab kind   / filter   Space remove/disable/none   Enter next   Esc back",
        Step::Software => "↑↓ move   Space toggle   a add winget package   d remove it   t/x load/save template   Enter next   Esc back",
        Step::Drivers => "↑↓ move   Space add/change/edit   d remove   b virtio ISO   t/x template   Enter next   Esc back",
        Step::Settings => "↑↓ move   Space change/edit   t/x load/save template   Enter next   Esc back",
        Step::Build if app.usb_out == 0 && app.build.as_ref().is_some_and(|b| matches!(b.result, Some(Ok(_)))) => "u write the ISO to a USB stick   q quit",
        Step::Build if app.build.as_ref().is_some_and(|b| b.result.is_some()) => "q quit",
        Step::Build => "s stop after the current stage (resumable)",
        _ => "↑↓ move   Enter next   Esc back   q quit",
    };
    let footer = match &app.message {
        Some(m) => Line::from(m.clone().yellow()),
        None => Line::from(help.dark_gray()),
    };
    f.render_widget(Paragraph::new(footer), foot);

    if let Some(i) = app.confirm_option {
        let o = app.options[i].0;
        popup(
            f,
            o.title,
            &format!("{}\n\nThis cannot be undone on the installed system. Use it only where you accept that.\n\nPress y to accept, n to go back.", o.description),
        );
    }
    if app.confirm_irreversible {
        let r = app.recipe();
        let names: Vec<String> = r
            .irreversible_choices()
            .iter()
            .map(|id| lean11_core::catalog::option(id).map_or_else(|| "Lean11 Core (component store, recovery, Windows Update, Defender)".to_string(), |o| o.title.to_string()))
            .collect();
        popup(
            f,
            "Irreversible choices",
            &format!(
                "This build turns on choices that cannot be undone on the installed system:\n\n  {}\n\n\
                 They came with the loaded recipe or template; their saved acknowledgement is not reused. \
                 A trimmed component store cannot take updates, so Windows Update stays off.\n\nPress y to accept and build, n to go back.",
                names.join("\n  ")
            ),
        );
    }
    if app.confirm_core {
        popup(
            f,
            "Lean11 Core",
            "Core removes the component store and Windows recovery and disables Windows Update and Defender. \
             The result cannot be updated, serviced or repaired, and features cannot be added later. \
             Use it only for test VMs.\n\nPress y to accept, n to go back.",
        );
    }
    if let Some((list, st, _)) = &mut app.usb_pick {
        let a = f.area();
        let w = a.width.saturating_sub(8).min(90);
        let h = (list.len() as u16 + 4).min(a.height.saturating_sub(4)).max(5);
        let r = Rect::new(a.x + (a.width - w) / 2, a.y + (a.height - h) / 2, w, h);
        let items: Vec<ListItem> = list
            .iter()
            .map(|d| ListItem::new(format!("{}{}", d.title(), if d.ventoy_mount().is_some() { "  (Ventoy)" } else { "" })))
            .collect();
        f.render_widget(Clear, r);
        f.render_stateful_widget(
            List::new(items).highlight_style(Style::new().reversed()).highlight_symbol("▶ ").block(Block::bordered().title(" USB stick (Enter choose, r refresh, Esc back) ").yellow()),
            r,
            st,
        );
    }
    if let Some((d, purpose)) = &app.confirm_usb {
        let ventoy = d.ventoy_writable().is_some() && *purpose == UsbPick::After;
        let parts = d.part_lines();
        let mut text = format!("ALL DATA on {} will be erased:\n\n  {}\n\n", d.title(), if parts.is_empty() { "(no partitions)".to_string() } else { parts.join("\n  ") });
        if ventoy {
            text += "This is a Ventoy stick: press c to copy the ISO onto it and keep everything, y to erase it, n to go back.";
        } else {
            text += "Press y to erase it and write the installation media, n to go back.";
        }
        popup(f, "Erase USB stick?", &text);
    }
    if let Some((_, lang, arch, path)) = &app.confirm_recipe_dl {
        popup(
            f,
            "ISO of the recipe not found",
            &format!(
                "The recipe names an ISO that is not here:\n\n  {path}\n\nDownload Windows 11 {lang} {} from Microsoft (the latest version, it may be newer) and load the recipe with it?\n\ny download   a switch x64/arm64   n cancel",
                arch.name()
            ),
        );
    }
    if app.confirm_breaking {
        let names = lean11_core::knowledge::breaking_choices(&app.recipe(), (!app.inv.is_empty()).then_some(app.inv.as_slice()));
        popup(
            f,
            "Red choices",
            &format!(
                "These choices are rated red: setup or Windows fails with them.\n\n  {}\n\nBuild anyway? Press y to accept, n to go back.",
                names.join("\n  ")
            ),
        );
    }
    if let Some((_, file, paths)) = &app.confirm_external {
        popup(
            f,
            "Paths outside the file's folder",
            &format!(
                "{file} names drivers or installers outside its folder:\n\n  {}\n\n\
                 They run as kernel or SYSTEM code in the installed Windows. Load them only if you know these files.\n\n\
                 Press y to load, n to cancel.",
                paths.join("\n  ")
            ),
        );
    }
    if app.confirm_drivers {
        popup(
            f,
            "Drivers and installers",
            "Drivers run as kernel code and installers as SYSTEM in the installed Windows. Unsigned or invalidly \
             signed driver packages and installers are integrated with a warning (with Secure Boot on, an unsigned \
             driver loads only if its own files carry a Microsoft signature); the build report lists them.\n\n\
             Press y to accept and build, s to refuse unsigned ones (strict signatures) and build, n to go back.",
        );
    }
    if app.confirm_expert {
        popup(
            f,
            "Custom actions",
            "Custom removals act on protected parts of the image. They can make it unbootable or unable to update, \
             recover or protect itself. Test the result in an isolated VM.\n\nPress y to accept, n to go back.",
        );
    }
    if let Some((field, text)) = &app.editing {
        let title = match field {
            Field::Source => "Path to ISO or media directory",
            Field::Output => "Output ISO",
            Field::Work => "Working directory (empty = next to the output)",
            Field::Language => "Download language (e.g. de-DE, English) or an official Microsoft ISO link",
            Field::Filter => "Filter (part of the name, empty = all)",
            Field::SaveRecipe => "Save the recipe as",
            Field::LoadRecipe => "Load a recipe from",
            Field::SshKey => "Public key file (.pub) for the built-in Administrator, empty = off",
            Field::PrivacyFilter => "Filter privacy settings (part of the title, id or category, empty = all)",
            Field::SaveTemplate => "Save the template (your choice without source and output) as",
            Field::LoadTemplate => "Load a template from",
            Field::Locale => "Region and formats for setup, e.g. de-DE or en-GB (empty = as the ISO)",
            Field::Keyboard => "Keyboard, e.g. de-DE, de-CH or 0407:00000407, several separated by ; (empty = as the region)",
            Field::Account => "Local administrator account created by setup (empty = setup asks)",
            Field::Password => "Password of the account (empty = none); it is readable in autounattend.xml on the media",
            Field::DriverPath => "Driver folder, INF file or archive",
            Field::VirtioIso => "virtio-win ISO",
            Field::VirtioSha => "sha256 of the virtio-win ISO (64 hex digits, empty = not pinned)",
            Field::Installer => "Installer (EXE or MSI)",
            Field::InstallerArgs => "Installer arguments (empty = known vendor switches, MSI /qn /norestart; other EXEs need them)",
            Field::WingetId => "winget package id, e.g. 7zip.7zip (runs as SYSTEM at the end of setup)",
        };
        let shown = if matches!(field, Field::Password) { "•".repeat(text.chars().count()) } else { text.clone() };
        popup(f, title, &format!("{shown}▏\n\nEnter accept, Esc cancel"));
    }
    if let Some((_, p)) = &mut app.picker {
        p.render(f);
    }
}

/// Replaces a leading `~` (alone or followed by a path separator) with the home directory, as a shell would.
fn expand_home(text: &str) -> String {
    let t = text.trim();
    let rest = match t.strip_prefix('~') {
        Some(r) if r.is_empty() || r.starts_with('/') || r.starts_with('\\') => r,
        _ => return text.to_string(),
    };
    match std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).filter(|h| !h.is_empty()) {
        Some(h) => format!("{}{rest}", h.to_string_lossy()),
        None => text.to_string(),
    }
}

/// Traffic-light color of a rating. Fixed colors of the 256-color palette (pure green, gold, pure red, grey):
/// terminal themes recolor the 16 named colors, often into pastels that are hard to tell apart.
fn rating_color(r: Option<Rating>) -> Color {
    match r {
        Some(Rating::Safe) => Color::Indexed(46),
        Some(Rating::Limited) => Color::Indexed(220),
        Some(Rating::Breaks) => Color::Indexed(196),
        None => Color::Indexed(244),
    }
}

/// Style for a rated row or word: its traffic-light color.
fn rating_style(r: Option<Rating>) -> Style {
    Style::new().fg(rating_color(r))
}

/// Colored dot for a rating (grey = not rated yet).
fn rating_dot(r: Option<Rating>) -> Span<'static> {
    Span::styled("● ", rating_style(r))
}

/// Legend for the description boxes.
fn rating_legend() -> Line<'static> {
    Line::from(vec![
        Span::raw(" "),
        Span::styled("● safe ", rating_style(Some(Rating::Safe))),
        Span::styled("● limited ", rating_style(Some(Rating::Limited))),
        Span::styled("● breaks Windows ", rating_style(Some(Rating::Breaks))),
        Span::styled("● not rated ", rating_style(None)),
    ])
}

/// Description lines of a knowledge entry: rating with what it is, the effect, the evidence.
fn knowledge_lines(e: &knowledge::Entry) -> Vec<Line<'static>> {
    let word = match e.rating {
        Rating::Safe => "Safe",
        Rating::Limited => "Limited",
        Rating::Breaks => "Breaks Windows",
    };
    let st = rating_style(Some(e.rating));
    vec![
        Line::from(vec![Span::styled(format!("{word}: "), st.add_modifier(Modifier::BOLD)), Span::raw(e.what.clone())]),
        Line::from(vec![Span::raw("If removed: ").bold(), Span::raw(e.effect.clone())]),
        Line::from(format!("Verified: {}", e.verified).dark_gray()),
    ]
}

fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::Lean => "Lean11",
        Mode::Core => "Lean11 Core",
        Mode::Custom => "Custom",
    }
}

/// `s` cut (with "…") or padded to exactly `w` display cells.
fn fit(s: &str, w: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    if UnicodeWidthStr::width(s) <= w {
        out.push_str(s);
        used = UnicodeWidthStr::width(s);
    } else {
        for c in s.chars() {
            let cw = UnicodeWidthChar::width(c).unwrap_or(0);
            if used + cw + 1 > w {
                break;
            }
            out.push(c);
            used += cw;
        }
        out.push('…');
        used += 1;
    }
    out.extend(std::iter::repeat_n(' ', w.saturating_sub(used)));
    out
}

fn popup(f: &mut Frame, title: &str, text: &str) {
    let a = f.area();
    let w = (a.width * 3 / 4).max(40).min(a.width);
    // height from the wrapped text (plus borders), so the y/n line is never cut off
    let inner = w.saturating_sub(2).max(1) as usize;
    let rows: usize = text.split('\n').map(|l| UnicodeWidthStr::width(l).div_ceil(inner).max(1)).sum();
    // +1: word wrapping can need a line more than the character count suggests
    let h = ((rows + 3).min(u16::MAX as usize) as u16).max(5).min(a.height);
    let r = Rect::new(a.x + (a.width - w) / 2, a.y + (a.height - h) / 2, w, h);
    f.render_widget(Clear, r);
    f.render_widget(Paragraph::new(text.to_string()).wrap(Wrap { trim: false }).block(Block::bordered().title(format!(" {title} ")).yellow()), r);
}

/// Inventory of one source and edition, or the error text.
type InvResult = (ImageKey, std::result::Result<Vec<Item>, String>);

fn run_app(terminal: &mut Term, mut app: App) -> Result<()> {
    while !app.quit {
        app.poll();
        if let Some(job) = app.usb_job.take() {
            // the terminal goes back to normal: sudo/pkexec/UAC can ask, the progress is visible
            term::restore();
            eprintln!("\n== Write USB stick: {}", job.target.describe());
            let r = match &job.ventoy {
                Some(m) => crate::usb::copy_to_ventoy(&job.source, m).map(|p| eprintln!("Copied to {}.", p.display())),
                None => crate::usb::write_media(&job.source, job.target.clone(), true, Some(&job.work)),
            };
            if let Err(e) = &r {
                eprintln!("Error: {e:#}");
            }
            eprint!("\nPress Enter to return to lean11 ");
            let mut s = String::new();
            let _ = std::io::stdin().read_line(&mut s);
            let reinit = term::init();
            app.message = Some(match &r {
                Ok(()) => "The USB stick is ready.".into(),
                Err(e) => format!("Writing the USB stick failed: {e:#}"),
            });
            if let Some(tx) = job.reply {
                tx.send(r.map_err(|e| format!("{e:#}"))).ok();
            }
            *terminal = reinit?;
        }
        terminal.draw(|f| render(f, &mut app))?;
        if event::poll(Duration::from_millis(200))?
            && let Event::Key(k) = event::read()?
            && k.kind == KeyEventKind::Press
        {
            app.key(k.code, k.modifiers);
        }
    }
    Ok(())
}

pub fn run(source: Option<PathBuf>) -> Result<()> {
    term::set_panic_hook();
    let mut terminal = term::init()?;
    let r = run_app(&mut terminal, App::new(source));
    term::restore();
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_cells() {
        assert_eq!(fit("abc", 5), "abc  ");
        assert_eq!(fit("abcdef", 4), "abc…");
        assert_eq!(UnicodeWidthStr::width(fit("服务主机本地系统", 7).as_str()), 7);
    }

    #[test]
    fn winget_packages_in_the_software_step() {
        let mut app = App::new(None);
        app.step = Step::Software;
        let n = lean11_core::software::catalog().len();
        let typed = |app: &mut App, s: &str| {
            app.key(KeyCode::Char('a'), KeyModifiers::NONE);
            for c in s.chars() {
                app.key(KeyCode::Char(c), KeyModifiers::NONE);
            }
            app.key(KeyCode::Enter, KeyModifiers::NONE);
        };
        typed(&mut app, "7zip.7zip");
        assert_eq!(app.winget, ["7zip.7zip"]);
        assert_eq!(app.mode, Mode::Custom);
        for bad in ["bad/id", "7ZIP.7zip", "Deskflow.Deskflow"] {
            typed(&mut app, bad);
            assert_eq!(app.winget.len(), 1, "{bad} was taken");
            assert!(app.message.is_some());
        }
        typed(&mut app, "Microsoft.PowerToys");
        assert_eq!(app.recipe_with(false).winget, ["7zip.7zip", "Microsoft.PowerToys"]);
        // the add row is last; Enter there opens the input, elsewhere it goes on
        assert_eq!(app.sw_state.selected(), Some(n + 2));
        let backend = ratatui::backend::TestBackend::new(140, 50);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| render(f, &mut app)).unwrap();
        let screen: String = terminal.backend().buffer().content().iter().map(|c| c.symbol()).collect();
        assert!(screen.contains("Add a winget package"), "{screen}");
        app.sw_state.select(Some(n));
        app.key(KeyCode::Char('d'), KeyModifiers::NONE);
        assert_eq!(app.winget, ["Microsoft.PowerToys"]);
        // d on a catalog row removes nothing
        app.sw_state.select(Some(0));
        app.key(KeyCode::Char('d'), KeyModifiers::NONE);
        assert_eq!(app.winget.len(), 1);
        app.key(KeyCode::Enter, KeyModifiers::NONE);
        assert!(app.step == Step::Drivers);
        // a refused package stops the build before it starts and leads back to the Software step
        app.wg_info.insert("microsoft.powertoys".into(), ("x64".into(), "en-US".into(), Err("no machine-wide installer".into())));
        app.step = Step::Review;
        app.begin_build();
        assert!(app.step == Step::Software);
        assert!(app.message.as_deref().is_some_and(|m| m.contains("cannot be installed")), "{:?}", app.message);
        assert!(app.build.is_none());
    }

    #[test]
    fn home_expansion() {
        assert_eq!(expand_home("/data/win.iso"), "/data/win.iso");
        assert_eq!(expand_home("~user/win.iso"), "~user/win.iso");
        if let Some(h) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            let h = h.to_string_lossy().into_owned();
            assert_eq!(expand_home("~/Downloads/win.iso"), format!("{h}/Downloads/win.iso"));
            assert_eq!(expand_home(" ~ "), h);
        }
    }
}
