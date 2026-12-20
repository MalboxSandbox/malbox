//! Profile instances: the resolved names of one snapshot and of one task.

use crate::profile::slot::{Scope, Slot};
use crate::profile::template::slot_error;
use crate::profile::{GuestPlatform, ProfileError, fnv1a64};
use crate::rng::SplitMix64;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Redraws of one plugin's slots before a clash is an error.
const MAX_REDRAWS: usize = 16;

/// Longest sanitised path component.
const MAX_NAME_CHARS: usize = 100;

/// Address family the guest agent binds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Bind {
    /// `0.0.0.0`.
    #[default]
    Any,
    /// The machine's IP address as recorded in the database.
    MachineIp,
}

/// Guest account the agent runs as.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestUser {
    /// Account name.
    pub name: String,
    /// Password (Windows only).
    pub password: Option<String>,
}

/// The agent's directories, native absolute paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestDirs {
    /// Samples are staged here.
    pub sample: String,
    /// Artifacts are collected from here.
    pub artifact: String,
    /// Large results awaiting pull.
    pub stash: String,
    /// The agent's own logs.
    pub log: String,
    /// External tool logs.
    pub external_log: String,
}

/// Frozen per-plugin slot specs of a snapshot's platform table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginPatterns {
    /// Binary path.
    pub file: Slot,
    /// Scheduled task folder (Windows).
    pub task_folder: Option<Slot>,
    /// Scheduled task name (Windows).
    pub task_name: Option<Slot>,
    /// Scheduled task description (Windows).
    pub task_description: Option<Slot>,
    /// Firewall rule name (Windows).
    pub firewall_rule: Option<Slot>,
    /// Autostart script path (Linux).
    pub autostart: Option<Slot>,
}

/// Frozen task-scope slot specs (`[stage]` and `[sample]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetonationPatterns {
    /// `[stage] dir`.
    pub stage_dir: Slot,
    /// `[stage] helper`.
    pub helper: Slot,
    /// `[stage] spec`.
    pub spec: Slot,
    /// `[sample] dir`.
    pub sample_dir: Slot,
    /// `[sample] name`.
    pub sample_name: Slot,
}

/// Resolved names of one guest plugin in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSlots {
    /// Plugin name.
    pub name: String,
    /// Deployment index; never reused within a snapshot lineage.
    pub index: u32,
    /// Port the plugin's agent listens on.
    pub port: u16,
    /// Native absolute path of the binary.
    pub file: String,
    /// Scheduled task folder, `\`-delimited (Windows).
    pub task_folder: Option<String>,
    /// Scheduled task name (Windows).
    pub task_name: Option<String>,
    /// Scheduled task description (Windows).
    pub task_description: Option<String>,
    /// Firewall rule name (Windows).
    pub firewall_rule: Option<String>,
    /// Autostart script path (Linux).
    pub autostart: Option<String>,
}

/// A guest profile resolved for one snapshot; stored with the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileInstance {
    /// Template the instance came from.
    pub template: String,
    /// Seed of every draw in this instance.
    pub seed: u64,
    /// Guest platform.
    pub platform: GuestPlatform,
    /// `{machine_label}` the instance was resolved with.
    pub machine_label: String,
    /// Resolved `[vars]`.
    pub vars: BTreeMap<String, String>,
    /// TLS server name of the guest agents.
    pub server_name: String,
    /// Bind address family.
    pub bind: Bind,
    /// Port of the plugin with index 0.
    pub port_base: u16,
    /// Guest account.
    pub user: GuestUser,
    /// Agent directories.
    pub dirs: GuestDirs,
    /// Guest plugins in deployment order.
    pub plugins: Vec<PluginSlots>,
    /// Build preset whose variants are deployed.
    pub build_preset: Option<String>,
    /// Per-plugin slot specs, for plugins added later.
    pub plugin_patterns: PluginPatterns,
    /// Task-scope slot specs.
    pub task: DetonationPatterns,
}

/// Names one detonation uses; stored with the job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetonationNames {
    /// Template of the profile instance.
    pub template: String,
    /// Seed of this task's draws.
    pub seed: u64,
    /// Native absolute staging directory for helper plugins.
    pub stage_dir: String,
    /// Helper file stem (`.exe` is appended on Windows).
    pub helper_stem: String,
    /// Launch spec file name.
    pub spec_name: String,
    /// Native absolute sample directory; `None` = the agent's sample dir.
    pub sample_root: Option<String>,
    /// `/`-separated sample path relative to the sample root.
    pub sample_name: String,
}

impl GuestPlatform {
    /// Whether two native paths name the same file (case-insensitive on Windows).
    pub(crate) fn same_path(self, a: &str, b: &str) -> bool {
        match self {
            Self::Windows => a.eq_ignore_ascii_case(b),
            Self::Linux => a == b,
        }
    }

    fn separators(self) -> &'static [char] {
        match self {
            Self::Windows => &['/', '\\'],
            Self::Linux => &['/'],
        }
    }

    fn to_native(self, path: &str) -> String {
        match self {
            Self::Windows => path.replace('/', "\\"),
            Self::Linux => path.to_string(),
        }
    }
}

/// `path` as a native absolute path, or why it is not one.
pub(crate) fn absolute_path(platform: GuestPlatform, path: &str) -> Result<String, String> {
    let absolute = match platform {
        GuestPlatform::Windows => {
            let b = path.as_bytes();
            b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && matches!(b[2], b'/' | b'\\')
        }
        GuestPlatform::Linux => path.starts_with('/'),
    };
    if !absolute {
        let form = match platform {
            GuestPlatform::Windows => "X:/",
            GuestPlatform::Linux => "/",
        };
        return Err(format!("'{path}' must be absolute ({form}...)"));
    }
    if path.split(platform.separators()).any(|c| c == "..") {
        return Err(format!("'{path}' must not contain '..'"));
    }
    let mut parts = path.split(platform.separators()).filter(|c| !c.is_empty());
    let (mut out, sep) = match platform {
        // The first non-empty component is the drive (`C:`).
        GuestPlatform::Windows => (parts.next().unwrap_or_default().to_string(), '\\'),
        GuestPlatform::Linux => (String::new(), '/'),
    };
    out.push(sep);
    for (i, part) in parts.enumerate() {
        if i > 0 {
            out.push(sep);
        }
        out.push_str(part);
    }
    Ok(out)
}

/// Whether `name` is a DNS name of `[a-z0-9-]` labels.
pub(crate) fn is_valid_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// One path component with everything outside `[A-Za-z0-9._-]` as `_`.
fn sanitize_component(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(MAX_NAME_CHARS)
        .collect()
}

/// A single file name: non-empty, no separators, not `.`/`..`.
fn file_name(value: String) -> Result<String, String> {
    if value.is_empty() || value.contains(['/', '\\']) || value == "." || value == ".." {
        return Err(format!("'{value}' must be a single file name"));
    }
    Ok(value)
}

impl ProfileInstance {
    /// Slots of guest plugin `name`.
    #[must_use]
    pub fn plugin(&self, name: &str) -> Option<&PluginSlots> {
        self.plugins.iter().find(|p| p.name == name)
    }

    /// Add `names` that are not present yet; present plugins keep their slots.
    ///
    /// # Errors
    ///
    /// [`ProfileError::Invalid`] when a slot fails to render or validate, or
    /// the port range is exhausted; [`ProfileError::Clash`] when a plugin's
    /// slots still collide with another plugin's after 16 redraws.
    pub fn add_plugins(&mut self, names: &[String]) -> Result<(), ProfileError> {
        for name in names {
            if self.plugin(name).is_some() {
                continue;
            }
            let index = self.plugins.iter().map(|p| p.index + 1).max().unwrap_or(0);
            let port = u16::try_from(u32::from(self.port_base) + index).map_err(|_| {
                ProfileError::Invalid {
                    template: self.template.clone(),
                    message: format!(
                        "port_base {} + plugin index {index} exceeds 65535",
                        self.port_base
                    ),
                }
            })?;
            let mut rng = SplitMix64::new(self.seed ^ fnv1a64(name));
            let mut clash = None;
            for _ in 0..=MAX_REDRAWS {
                let slots = self.render_plugin(name, index, port, &mut rng)?;
                match self.clash(&slots) {
                    None => {
                        self.plugins.push(slots);
                        clash = None;
                        break;
                    }
                    found => clash = found,
                }
            }
            if let Some((slot, other)) = clash {
                return Err(ProfileError::Clash {
                    template: self.template.clone(),
                    slot,
                    a: other,
                    b: name.clone(),
                });
            }
        }
        Ok(())
    }

    fn render_plugin(
        &self,
        name: &str,
        index: u32,
        port: u16,
        rng: &mut SplitMix64,
    ) -> Result<PluginSlots, ProfileError> {
        let extra = [
            ("machine_label", self.machine_label.clone()),
            ("plugin", name.to_string()),
            ("index", index.to_string()),
            ("port", port.to_string()),
        ];
        let scope = Scope {
            vars: &self.vars,
            extra: &extra,
            folders: None,
        };
        let invalid = |slot: &str, message: String| ProfileError::Invalid {
            template: self.template.clone(),
            message: format!("slot {slot}: {message}"),
        };
        let mut render = |slot_name: &str, slot: &Slot| -> Result<String, ProfileError> {
            let value = slot
                .render(&scope, rng)
                .map_err(|e| slot_error(&self.template, slot_name, e))?;
            if value.is_empty() {
                return Err(invalid(slot_name, "must not be empty".to_string()));
            }
            Ok(value)
        };
        let patterns = &self.plugin_patterns;

        let file = render("file", &patterns.file)?;
        let file = absolute_path(self.platform, &file).map_err(|e| invalid("file", e))?;
        if self.platform == GuestPlatform::Windows && !file.to_ascii_lowercase().ends_with(".exe") {
            return Err(invalid("file", format!("'{file}' must end in .exe")));
        }
        let task_folder = match &patterns.task_folder {
            Some(slot) => {
                let folder = render("task_folder", slot)?;
                if !folder.starts_with('/') || !folder.ends_with('/') {
                    return Err(invalid(
                        "task_folder",
                        format!("'{folder}' must start and end with '/'"),
                    ));
                }
                Some(self.platform.to_native(&folder))
            }
            None => None,
        };
        let mut optional = |slot_name: &str, slot: Option<&Slot>| {
            slot.map(|slot| render(slot_name, slot)).transpose()
        };
        let task_name = optional("task_name", patterns.task_name.as_ref())?;
        let task_description = optional("task_description", patterns.task_description.as_ref())?;
        let firewall_rule = optional("firewall_rule", patterns.firewall_rule.as_ref())?;
        let autostart = optional("autostart", patterns.autostart.as_ref())?
            .map(|path| absolute_path(self.platform, &path))
            .transpose()
            .map_err(|e| invalid("autostart", e))?;

        Ok(PluginSlots {
            name: name.to_string(),
            index,
            port,
            file,
            task_folder,
            task_name,
            task_description,
            firewall_rule,
            autostart,
        })
    }

    /// First slot of `slots` that equals another plugin's, with that plugin.
    fn clash(&self, slots: &PluginSlots) -> Option<(&'static str, String)> {
        let same = |a: Option<&str>, b: Option<&str>| match (a, b) {
            (Some(a), Some(b)) => self.platform.same_path(a, b),
            _ => false,
        };
        let task = |p: &PluginSlots| {
            p.task_name
                .as_ref()
                .map(|name| format!("{}{name}", p.task_folder.as_deref().unwrap_or_default()))
        };
        self.plugins.iter().find_map(|other| {
            let slot = if same(Some(&other.file), Some(&slots.file)) {
                "file"
            } else if same(task(other).as_deref(), task(slots).as_deref()) {
                "task_name"
            } else if same(
                other.firewall_rule.as_deref(),
                slots.firewall_rule.as_deref(),
            ) {
                "firewall_rule"
            } else if same(other.autostart.as_deref(), slots.autostart.as_deref()) {
                "autostart"
            } else {
                return None;
            };
            Some((slot, other.name.clone()))
        })
    }

    /// Variables for provisioning playbooks: template, account and dirs.
    #[must_use]
    pub fn playbook_vars(&self) -> serde_json::Value {
        serde_json::json!({
            "template": self.template,
            "user": { "name": self.user.name, "password": self.user.password },
            "dirs": {
                "sample": self.dirs.sample,
                "artifact": self.dirs.artifact,
                "stash": self.dirs.stash,
                "log": self.dirs.log,
                "external_log": self.dirs.external_log,
            },
        })
    }

    /// Resolve the task-scope names for one detonation.
    ///
    /// `original_name` is the sample's `/`-separated relative guest path;
    /// `folders` is the agent's `GetFolders` answer.
    ///
    /// # Errors
    ///
    /// [`ProfileError::Folder`] when a folder token is missing from
    /// `folders`; [`ProfileError::Invalid`] when a slot fails to render or a
    /// resolved name is not of the required form.
    pub fn task(
        &self,
        seed: u64,
        original_name: &str,
        folders: &BTreeMap<String, String>,
    ) -> Result<DetonationNames, ProfileError> {
        let mut rng = SplitMix64::new(seed);
        let base = [("machine_label", self.machine_label.clone())];
        let invalid = |slot: &str, message: String| ProfileError::Invalid {
            template: self.template.clone(),
            message: format!("slot {slot}: {message}"),
        };
        let render = |slot_name: &str, slot: &Slot, scope: &Scope<'_>, rng: &mut SplitMix64| {
            slot.render(scope, rng)
                .map_err(|e| slot_error(&self.template, slot_name, e))
        };
        let with_folders = Scope {
            vars: &self.vars,
            extra: &base,
            folders: Some(folders),
        };
        let plain = Scope {
            vars: &self.vars,
            extra: &base,
            folders: None,
        };
        let task = &self.task;

        let stage_dir = render("stage.dir", &task.stage_dir, &with_folders, &mut rng)?;
        let stage_dir =
            absolute_path(self.platform, &stage_dir).map_err(|e| invalid("stage.dir", e))?;
        let helper_stem = file_name(render("stage.helper", &task.helper, &plain, &mut rng)?)
            .map_err(|e| invalid("stage.helper", e))?;
        let spec_name = file_name(render("stage.spec", &task.spec, &plain, &mut rng)?)
            .map_err(|e| invalid("stage.spec", e))?;
        let sample_root = if task.sample_dir.is_only("sample_dir") {
            None
        } else {
            let dir = render("sample.dir", &task.sample_dir, &with_folders, &mut rng)?;
            Some(absolute_path(self.platform, &dir).map_err(|e| invalid("sample.dir", e))?)
        };

        let last = original_name.rsplit('/').next().unwrap_or(original_name);
        let (stem, ext) = match last.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() => (stem.to_string(), format!(".{ext}")),
            _ => (last.to_string(), String::new()),
        };
        let sample_extra = [
            ("machine_label", self.machine_label.clone()),
            ("original_name", original_name.to_string()),
            ("original_stem", stem),
            ("ext", ext),
        ];
        let sample_scope = Scope {
            vars: &self.vars,
            extra: &sample_extra,
            folders: None,
        };
        let name = render("sample.name", &task.sample_name, &sample_scope, &mut rng)?;
        let sample_name = relative_name(&name).map_err(|e| invalid("sample.name", e))?;

        Ok(DetonationNames {
            template: self.template.clone(),
            seed,
            stage_dir,
            helper_stem,
            spec_name,
            sample_root,
            sample_name,
        })
    }
}

/// `name` as a sanitised `/`-separated relative path.
fn relative_name(name: &str) -> Result<String, String> {
    let b = name.as_bytes();
    if name.starts_with(['/', '\\']) || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
    {
        return Err(format!("'{name}' must be relative"));
    }
    let mut parts = Vec::new();
    for component in name.split(['/', '\\']) {
        if component == ".." {
            return Err(format!("'{name}' must not contain '..'"));
        }
        if component.is_empty() || component == "." {
            continue;
        }
        parts.push(sanitize_component(component));
    }
    if parts.is_empty() {
        return Err(format!("'{name}' names no file"));
    }
    Ok(parts.join("/"))
}
