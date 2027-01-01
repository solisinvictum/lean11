//! Templates: everything chosen for a build (mode, Components options, privacy settings, custom actions
//! and settings) without the source, edition and output, so the same choice can be applied to another
//! ISO. Recipes stay the full, image-bound record of one build.

use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::build::Recipe;
use crate::catalog::{self, Mode};
use crate::inventory::Action;
use lean11_wim::Compression;

/// Format version written into every template.
pub const VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    /// Marks the file as a lean11 template (format version).
    pub lean11_template: u32,
    pub mode: Mode,
    /// Core's removals in a Custom build.
    #[serde(default)]
    pub core: bool,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub privacy: Vec<String>,
    /// Additional programs (ids of `data/software.toml`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub software: Vec<String>,
    /// Packages from the winget catalog by id.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub winget: Vec<String>,
    /// Custom actions; on another image they are matched by name without version (see
    /// `inventory::adapt`).
    #[serde(default)]
    pub actions: Vec<Action>,
    pub compression: Compression,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compress_level: Option<u32>,
    pub local_account: bool,
    pub compact: bool,
    #[serde(default)]
    pub no_prompt: bool,
    #[serde(default)]
    pub omit_sxs: bool,
    // added after format 1: omitted when off so older builds still load the template
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub netfx3: bool,
    #[serde(default)]
    pub remove_redundant_data: bool,
    #[serde(default)]
    pub turbo: bool,
    /// Integrate the current cumulative update.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub updates: bool,
    #[serde(default)]
    pub ssh_authorized_key: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    /// Acknowledgements written by lean11 before 0.4.2; read for compatibility, never applied (a
    /// loaded choice is acknowledged again for the build it is used in).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub core_acknowledged: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expert_acknowledged: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub breaking_acknowledged: bool,
    /// Setup answers without the account password (templates are meant to be passed on).
    #[serde(default)]
    pub setup_answers: crate::unattend::SetupAnswers,
    /// Driver folders, INF files or archives; saved relative to the template's folder (#18).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drivers: Vec<std::path::PathBuf>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drivers_all_images: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict_signatures: bool,
    /// `stable`, `latest` or a virtio-win ISO (relative to the template's folder).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio_tools: Option<Vec<crate::virtio::Tool>>,
    /// Installers, each bound by its sha256.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installers: Vec<crate::software::InstallerSpec>,
}

impl Template {
    pub fn from_recipe(r: &Recipe) -> Self {
        // a changed preset is saved as what it builds (Custom), like a build would treat it
        let mut n = r.clone();
        n.normalize_mode();
        let r = &n;
        Template {
            lean11_template: VERSION,
            mode: r.mode,
            core: r.core,
            options: r.options.clone(),
            privacy: r.privacy.clone(),
            software: r.software.clone(),
            winget: r.winget.clone(),
            actions: r.actions.clone(),
            compression: r.compression,
            compress_level: r.compress_level,
            local_account: r.local_account,
            compact: r.compact,
            no_prompt: r.no_prompt,
            omit_sxs: r.omit_sxs,
            netfx3: r.netfx3,
            remove_redundant_data: r.remove_redundant_data,
            turbo: r.turbo,
            updates: r.updates,
            ssh_authorized_key: r.ssh_authorized_key.clone(),
            label: r.label.clone(),
            core_acknowledged: false,
            expert_acknowledged: false,
            breaking_acknowledged: false,
            setup_answers: crate::unattend::SetupAnswers { password: None, ..r.setup_answers.clone() },
            drivers: r.drivers.clone(),
            drivers_all_images: r.drivers_all_images,
            strict_signatures: r.strict_signatures,
            virtio: r.virtio.clone(),
            virtio_sha256: r.virtio_sha256.clone(),
            virtio_tools: r.virtio_tools.clone(),
            installers: r.installers.clone(),
        }
    }

    fn driver_inputs(&mut self) -> crate::recipe_paths::Inputs<'_> {
        crate::recipe_paths::Inputs { drivers: &mut self.drivers, virtio: &mut self.virtio, installers: &mut self.installers }
    }

    /// Whether the template brings drivers or programs that run as kernel or SYSTEM code.
    pub fn has_driver_inputs(&self) -> bool {
        !self.drivers.is_empty() || self.virtio.is_some() || !self.installers.is_empty() || !self.winget.is_empty()
    }

    /// Puts the template's choice into a recipe (source, edition, output and working options stay).
    /// Ids this version does not know are left out and named in the returned notes; custom actions are
    /// marked for matching against the image the build uses.
    pub fn apply(&self, r: &mut Recipe) -> Vec<String> {
        let mut notes = Vec::new();
        r.mode = self.mode;
        r.core = self.core;
        r.options = self
            .options
            .iter()
            .filter(|id| {
                let known = catalog::option(id).is_some();
                if !known {
                    notes.push(format!("unknown Components option {id} left out"));
                }
                known
            })
            .cloned()
            .collect();
        r.privacy = self
            .privacy
            .iter()
            .filter(|id| {
                let known = crate::privacy::setting(id).is_some();
                if !known {
                    notes.push(format!("unknown privacy setting {id} left out"));
                }
                known
            })
            .cloned()
            .collect();
        r.software = self
            .software
            .iter()
            .filter(|id| {
                let known = crate::software::program(id).is_some();
                if !known {
                    notes.push(format!("unknown software {id} left out"));
                }
                known
            })
            .cloned()
            .collect();
        r.winget = Vec::new();
        for id in &self.winget {
            if crate::software::check_winget_id(id).is_err() {
                notes.push(format!("invalid winget id {id:?} left out"));
            } else if !r.winget.iter().any(|w| w.eq_ignore_ascii_case(id)) {
                r.winget.push(id.clone());
            }
        }
        r.actions = self.actions.clone();
        r.adapt_actions = !self.actions.is_empty();
        r.compression = self.compression;
        r.compress_level = self.compress_level;
        r.local_account = self.local_account;
        r.compact = self.compact;
        r.no_prompt = self.no_prompt;
        r.omit_sxs = self.omit_sxs;
        r.netfx3 = self.netfx3;
        r.remove_redundant_data = self.remove_redundant_data;
        r.turbo = self.turbo;
        r.updates = self.updates;
        r.ssh_authorized_key = self.ssh_authorized_key.clone();
        r.label = self.label.clone();
        r.drivers = self.drivers.clone();
        r.drivers_all_images = self.drivers_all_images;
        r.strict_signatures = self.strict_signatures;
        r.virtio = self.virtio.clone();
        r.virtio_sha256 = self.virtio_sha256.clone();
        r.virtio_tools = self.virtio_tools.clone();
        r.installers = self.installers.clone();
        r.forget_acknowledgements();
        // the password stays when the template names the account the recipe already has
        let keep = (self.setup_answers.account.is_some() && self.setup_answers.account == r.setup_answers.account)
            .then(|| r.setup_answers.password.clone())
            .flatten();
        r.setup_answers = crate::unattend::SetupAnswers { password: keep, ..self.setup_answers.clone() };
        r.normalize_mode();
        notes
    }

    /// Reads a template; a saved recipe is accepted too (its source, edition and output are ignored).
    /// Driver and installer paths are resolved against the file's folder; paths outside it need
    /// `allow` (else the error is a `recipe_paths::ExternalPaths`).
    pub fn load(path: &Path, allow: &crate::recipe_paths::Allow) -> Result<Self> {
        let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        let v: serde_json::Value = serde_json::from_slice(&bytes).with_context(|| format!("{} is not JSON", path.display()))?;
        if let Some(format) = v.get("lean11_template") {
            // the format is checked before the fields: a newer template may carry fields this build
            // does not know, and the strict parse would hide the real reason behind a generic error
            if let Some(n) = format.as_u64().filter(|&n| n > VERSION as u64) {
                bail!("{} is a template of a newer lean11 (format {n}); update lean11", path.display());
            }
            let mut t: Template = serde_json::from_value(v).with_context(|| format!("{} is not a valid lean11 template", path.display()))?;
            crate::recipe_paths::resolve(path, t.driver_inputs(), allow)?;
            Ok(t)
        } else if v.get("source").is_some() {
            Ok(Template::from_recipe(&Recipe::load(path, allow)?))
        } else {
            bail!("{} is not a lean11 template", path.display())
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        // a template never carries a password, also not one from a hand-edited file it was loaded from
        let mut t = self.clone();
        t.setup_answers.password = None;
        crate::recipe_paths::store(path, t.driver_inputs())?;
        std::fs::write(path, serde_json::to_vec_pretty(&t)?).with_context(|| format!("cannot write {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::recipe_for;
    use crate::inventory::{Kind, Mode as ActMode};
    use std::path::PathBuf;

    #[test]
    fn round_trip_keeps_the_choice_not_the_image() {
        let mut r = recipe_for(Mode::Lean, PathBuf::from("/a/old.iso"), PathBuf::from("/a/old-out.iso"));
        r.options.push("disable-defender".into());
        r.privacy = vec!["diagnostic-data-off".into()];
        r.actions = vec![Action { kind: Kind::Service, identity: "DiagTrack".into(), mode: ActMode::Disable }];
        r.expert_acknowledged = true;
        r.netfx3 = true;
        let t = Template::from_recipe(&r);
        assert_eq!(t.mode, Mode::Custom);
        let json = serde_json::to_string(&t).unwrap();
        assert!(!json.contains("old.iso") && !json.contains("old-out"));
        let mut n = recipe_for(Mode::Lean, PathBuf::from("/b/new.iso"), PathBuf::from("/b/out.iso"));
        let back: Template = serde_json::from_str(&json).unwrap();
        let notes = back.apply(&mut n);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(n.source, PathBuf::from("/b/new.iso"));
        assert_eq!(n.mode, Mode::Custom);
        assert_eq!(n.privacy, r.privacy);
        assert_eq!(n.actions, r.actions);
        assert!(n.netfx3);
        assert!(n.adapt_actions && !n.expert_acknowledged);
        assert!(n.validate().is_err(), "custom actions of a template need a fresh acknowledgement");
        n.expert_acknowledged = true;
        n.validate().unwrap();
        // .NET 3.5 needs the WinSxS payload Core trims
        n.options.push("trim-winsxs".into());
        n.core_acknowledged = true;
        assert!(n.validate().unwrap_err().to_string().contains(".NET Framework 3.5"));
    }

    #[test]
    fn irreversible_options_need_a_fresh_acknowledgement() {
        // a template or recipe file written by lean11 0.4.1 carries the acknowledgement
        let mut r = recipe_for(Mode::Custom, PathBuf::from("x.iso"), PathBuf::from("y.iso"));
        r.options.extend(["trim-winsxs".to_string(), "remove-winre".to_string()]);
        let mut t = Template::from_recipe(&r);
        t.core_acknowledged = true;
        t.expert_acknowledged = true;
        t.breaking_acknowledged = true;
        let json = serde_json::to_string(&t).unwrap();
        let mut n = recipe_for(Mode::Lean, PathBuf::from("a.iso"), PathBuf::from("b.iso"));
        n.core_acknowledged = true;
        serde_json::from_str::<Template>(&json).unwrap().apply(&mut n);
        assert!(!n.core_acknowledged && !n.expert_acknowledged && !n.breaking_acknowledged);
        assert_eq!(n.irreversible_choices(), vec!["remove-winre", "trim-winsxs"]);
        // trimming the component store turns Windows Update off, visibly in the options
        assert!(n.options.iter().any(|o| o == "disable-windows-update") && n.disables_updates());
        let e = n.validate().unwrap_err().to_string();
        assert!(e.contains("--accept-core") && e.contains("trim-winsxs"), "{e}");
        n.core_acknowledged = true;
        n.validate().unwrap();
        // a new template does not write the acknowledgements at all
        let saved = serde_json::to_string(&Template::from_recipe(&n)).unwrap();
        assert!(!saved.contains("acknowledged"), "{saved}");
    }

    #[test]
    fn trim_winsxs_alone_turns_updates_off() {
        let mut r = recipe_for(Mode::Custom, PathBuf::from("x.iso"), PathBuf::from("y.iso"));
        r.options.push("trim-winsxs".into());
        assert!(r.disables_updates());
        assert!(r.imply_update_off());
        assert!(!r.imply_update_off());
    }

    #[test]
    fn compress_level_follows_the_template() {
        let mut r = recipe_for(Mode::Lean, PathBuf::from("x.iso"), PathBuf::from("y.iso"));
        // (an unset level is left out, so older recipes and their digests stay the same)
        assert!(!serde_json::to_string(&Template::from_recipe(&r)).unwrap().contains("compress_level"));
        r.compress_level = Some(20);
        let t: Template = serde_json::from_str(&serde_json::to_string(&Template::from_recipe(&r)).unwrap()).unwrap();
        let mut other = recipe_for(Mode::Lean, PathBuf::from("a.iso"), PathBuf::from("b.iso"));
        t.apply(&mut other);
        assert_eq!(other.compress_level, Some(20));
        other.compress_level = Some(0);
        assert!(other.validate().is_err());
        other.compress_level = Some(101);
        assert!(other.validate().is_err());
    }

    #[test]
    fn label_follows_the_template() {
        let mut r = recipe_for(Mode::Custom, PathBuf::from("x.iso"), PathBuf::from("y.iso"));
        r.label = Some("OLD".into());
        let mut t = Template::from_recipe(&r);
        t.label = None;
        t.apply(&mut r);
        assert_eq!(r.label, None);
    }

    #[test]
    fn driver_inputs_travel_with_the_template_folder() {
        let base = std::env::temp_dir().join(format!("lean11-tpl-drv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let a = base.join("a");
        std::fs::create_dir_all(a.join("drv")).unwrap();
        std::fs::write(a.join("tool.msi"), b"msi").unwrap();
        let mut r = recipe_for(Mode::Custom, PathBuf::from("x.iso"), PathBuf::from("y.iso"));
        r.drivers = vec![a.join("drv")];
        r.virtio = Some("stable".into());
        r.installers = vec![crate::software::InstallerSpec { path: a.join("tool.msi"), args: Some("/qn".into()), sha256: None }];
        Template::from_recipe(&r).save(&a.join("t.json")).unwrap();
        let saved = std::fs::read_to_string(a.join("t.json")).unwrap();
        assert!(saved.contains("\"drv\"") && saved.contains("\"tool.msi\"") && saved.contains("sha256"), "{saved}");
        // the whole folder moved: still loads, without confirmation
        let b = base.join("b");
        std::fs::rename(&a, &b).unwrap();
        let t = Template::load(&b.join("t.json"), &crate::recipe_paths::Allow::No).unwrap();
        let mut n = recipe_for(Mode::Lean, PathBuf::from("n.iso"), PathBuf::from("o.iso"));
        t.apply(&mut n);
        let b = std::fs::canonicalize(&b).unwrap();
        assert_eq!(n.drivers, vec![b.join("drv")]);
        assert_eq!(n.installers[0].path, b.join("tool.msi"));
        assert_eq!(n.virtio.as_deref(), Some("stable"));
        // a changed installer is refused
        std::fs::write(b.join("tool.msi"), b"other").unwrap();
        assert!(Template::load(&b.join("t.json"), &crate::recipe_paths::Allow::No).unwrap_err().to_string().contains("does not match"));
    }

    #[test]
    fn newer_format_names_the_version_not_the_unknown_field() {
        let dir = std::env::temp_dir().join(format!("lean11-tpl-new-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.json");
        std::fs::write(&p, format!("{{\"lean11_template\": {}, \"future_field\": 1}}", VERSION + 1)).unwrap();
        let e = Template::load(&p, &crate::recipe_paths::Allow::No).unwrap_err().to_string();
        assert!(e.contains("update lean11"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_ids_are_reported() {
        let mut r = recipe_for(Mode::Custom, PathBuf::from("x.iso"), PathBuf::from("y.iso"));
        let mut t = Template::from_recipe(&r);
        t.options.push("no-such-option".into());
        t.privacy.push("no-such-setting".into());
        let notes = t.apply(&mut r);
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(!r.options.iter().any(|o| o == "no-such-option"));
    }

    #[test]
    fn winget_ids_travel_and_are_checked() {
        let mut r = recipe_for(Mode::Custom, PathBuf::from("x.iso"), PathBuf::from("y.iso"));
        // without own packages the field is left out, so older lean11 versions load the template
        assert!(!serde_json::to_string(&Template::from_recipe(&r)).unwrap().contains("winget"));
        r.winget = vec!["Deskflow.Deskflow".into(), "7zip.7zip".into()];
        let t = Template::from_recipe(&r);
        assert_eq!(t.mode, Mode::Custom);
        let mut back: Template = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        back.winget.push("bad/id".into());
        back.winget.push("deskflow.deskflow".into());
        let mut n = recipe_for(Mode::Lean, PathBuf::from("x.iso"), PathBuf::from("y.iso"));
        let notes = back.apply(&mut n);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(n.winget, r.winget);
        assert_eq!(n.mode, Mode::Custom);
    }
}
