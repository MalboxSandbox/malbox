//! Guest profile templates: parsing, validation and snapshot instantiation.

use crate::profile::instance::{
    Bind, DetonationPatterns, GuestDirs, GuestUser, PluginPatterns, ProfileInstance, absolute_path,
    is_valid_dns_name,
};
use crate::profile::slot::{FOLDER_TOKENS, RenderError, Scope, Slot, is_identifier};
use crate::profile::{GuestPlatform, ProfileError};
use crate::rng::SplitMix64;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// Variable names patterns get from malbox; templates cannot define them.
const RESERVED: [&str; 7] = [
    "machine_label",
    "plugin",
    "index",
    "port",
    "original_name",
    "original_stem",
    "ext",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTemplate {
    profile: RawProfile,
    #[serde(default)]
    vars: toml::Table,
    agent: RawAgent,
    stage: RawStage,
    sample: RawSample,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    name: String,
    #[serde(default)]
    build_preset: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAgent {
    port_base: toml::Value,
    #[serde(default)]
    bind: Bind,
    server_name: toml::Value,
    #[serde(default)]
    windows: Option<RawWindows>,
    #[serde(default)]
    linux: Option<RawLinux>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWindows {
    user: toml::Value,
    password: toml::Value,
    sample_dir: toml::Value,
    artifact_dir: toml::Value,
    stash_dir: toml::Value,
    log_dir: toml::Value,
    external_log_dir: toml::Value,
    file: toml::Value,
    task_folder: toml::Value,
    task_name: toml::Value,
    task_description: toml::Value,
    firewall_rule: toml::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLinux {
    user: toml::Value,
    sample_dir: toml::Value,
    artifact_dir: toml::Value,
    stash_dir: toml::Value,
    log_dir: toml::Value,
    external_log_dir: toml::Value,
    file: toml::Value,
    autostart: toml::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStage {
    dir: toml::Value,
    helper: toml::Value,
    spec: toml::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSample {
    dir: toml::Value,
    name: toml::Value,
}

/// Compiled slots of one platform table.
#[derive(Debug, Clone)]
struct PlatformSpec {
    user: Slot,
    password: Option<Slot>,
    dirs: [Slot; 5],
    plugin: PluginPatterns,
}

type Compile<'a> = dyn Fn(&str, &toml::Value) -> Result<Slot, ProfileError> + 'a;

impl PlatformSpec {
    fn windows(w: &RawWindows, compile: &Compile<'_>) -> Result<Self, ProfileError> {
        Ok(Self {
            user: compile("user", &w.user)?,
            password: Some(compile("password", &w.password)?),
            dirs: [
                compile("sample_dir", &w.sample_dir)?,
                compile("artifact_dir", &w.artifact_dir)?,
                compile("stash_dir", &w.stash_dir)?,
                compile("log_dir", &w.log_dir)?,
                compile("external_log_dir", &w.external_log_dir)?,
            ],
            plugin: PluginPatterns {
                file: compile("file", &w.file)?,
                task_folder: Some(compile("task_folder", &w.task_folder)?),
                task_name: Some(compile("task_name", &w.task_name)?),
                task_description: Some(compile("task_description", &w.task_description)?),
                firewall_rule: Some(compile("firewall_rule", &w.firewall_rule)?),
                autostart: None,
            },
        })
    }

    fn linux(l: &RawLinux, compile: &Compile<'_>) -> Result<Self, ProfileError> {
        Ok(Self {
            user: compile("user", &l.user)?,
            password: None,
            dirs: [
                compile("sample_dir", &l.sample_dir)?,
                compile("artifact_dir", &l.artifact_dir)?,
                compile("stash_dir", &l.stash_dir)?,
                compile("log_dir", &l.log_dir)?,
                compile("external_log_dir", &l.external_log_dir)?,
            ],
            plugin: PluginPatterns {
                file: compile("file", &l.file)?,
                task_folder: None,
                task_name: None,
                task_description: None,
                firewall_rule: None,
                autostart: Some(compile("autostart", &l.autostart)?),
            },
        })
    }
}

const DIR_SLOTS: [&str; 5] = [
    "sample_dir",
    "artifact_dir",
    "stash_dir",
    "log_dir",
    "external_log_dir",
];

/// A parsed, validated guest profile template.
#[derive(Debug, Clone)]
pub struct Template {
    name: String,
    build_preset: Option<String>,
    vars: Vec<(String, Slot)>,
    port_base: Slot,
    bind: Bind,
    server_name: Slot,
    windows: Option<PlatformSpec>,
    linux: Option<PlatformSpec>,
    task: DetonationPatterns,
}

impl Template {
    /// Parse and validate template `name` from `text`; `wordlist_dir` anchors
    /// `wordlist` generators.
    ///
    /// Validation instantiates the template once per platform table with
    /// machine label `m`, plugins `p0` and `p1` and seed 0, and resolves one
    /// detonation names against placeholder folders.
    ///
    /// # Errors
    ///
    /// [`ProfileError::Invalid`] for malformed TOML, a name differing from
    /// `name`, bad slot syntax or a failed validation instantiation;
    /// [`ProfileError::Clash`] when per-plugin slots cannot differ.
    pub fn parse(name: &str, text: &str, wordlist_dir: &Path) -> Result<Self, ProfileError> {
        let invalid = |message: String| ProfileError::Invalid {
            template: name.to_string(),
            message,
        };
        let raw: RawTemplate = toml::from_str(text).map_err(|e| invalid(e.to_string()))?;
        if raw.profile.name != name {
            return Err(invalid(format!(
                "[profile] name '{}' must equal the file stem '{name}'",
                raw.profile.name
            )));
        }
        let compile = |slot: &str, value: &toml::Value| {
            Slot::compile(value, wordlist_dir).map_err(|e| invalid(format!("slot {slot}: {e}")))
        };

        let order = vars_in_file_order(text).map_err(invalid)?;
        if order.len() != raw.vars.len() || order.iter().any(|v| !raw.vars.contains_key(v)) {
            return Err(invalid(
                "[vars] keys disagree between the toml and toml_edit parses".to_string(),
            ));
        }
        let mut vars = Vec::with_capacity(raw.vars.len());
        for var in order {
            if !is_identifier(&var)
                || RESERVED.contains(&var.as_str())
                || FOLDER_TOKENS.contains(&var.as_str())
            {
                return Err(invalid(format!("[vars] {var}: not a usable variable name")));
            }
            let slot = compile(&format!("vars.{var}"), &raw.vars[&var])?;
            vars.push((var, slot));
        }

        let windows = raw
            .agent
            .windows
            .as_ref()
            .map(|w| PlatformSpec::windows(w, &compile))
            .transpose()?;
        let linux = raw
            .agent
            .linux
            .as_ref()
            .map(|l| PlatformSpec::linux(l, &compile))
            .transpose()?;
        if windows.is_none() && linux.is_none() {
            return Err(invalid(
                "define at least one of [agent.windows] and [agent.linux]".to_string(),
            ));
        }
        let port_base = match &raw.agent.port_base {
            toml::Value::Integer(value) => Slot::Number { value: *value },
            other => compile("port_base", other)?,
        };

        let template = Self {
            name: name.to_string(),
            build_preset: raw.profile.build_preset,
            vars,
            port_base,
            bind: raw.agent.bind,
            server_name: compile("server_name", &raw.agent.server_name)?,
            windows,
            linux,
            task: DetonationPatterns {
                stage_dir: compile("stage.dir", &raw.stage.dir)?,
                helper: compile("stage.helper", &raw.stage.helper)?,
                spec: compile("stage.spec", &raw.stage.spec)?,
                sample_dir: compile("sample.dir", &raw.sample.dir)?,
                sample_name: compile("sample.name", &raw.sample.name)?,
            },
        };
        template.validate()?;
        Ok(template)
    }

    fn validate(&self) -> Result<(), ProfileError> {
        for platform in [GuestPlatform::Windows, GuestPlatform::Linux] {
            if self.spec(platform).is_err() {
                continue;
            }
            let mut instance = self.instantiate(platform, "m", 0)?;
            instance.add_plugins(&["p0".to_string(), "p1".to_string()])?;
            let folders: BTreeMap<String, String> = FOLDER_TOKENS
                .iter()
                .map(|token| {
                    let path = match platform {
                        GuestPlatform::Windows => format!("C:\\folders\\{token}"),
                        GuestPlatform::Linux => format!("/folders/{token}"),
                    };
                    ((*token).to_string(), path)
                })
                .collect();
            instance.task(0, "dir/sample.exe", &folders)?;
        }
        Ok(())
    }

    /// Template name (the file stem).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    fn spec(&self, platform: GuestPlatform) -> Result<&PlatformSpec, ProfileError> {
        match platform {
            GuestPlatform::Windows => self.windows.as_ref(),
            GuestPlatform::Linux => self.linux.as_ref(),
        }
        .ok_or_else(|| ProfileError::Invalid {
            template: self.name.clone(),
            message: format!("no [agent.{}] table", platform.as_str()),
        })
    }

    /// `[vars]` resolved in file order.
    fn resolve_vars(
        &self,
        extra: &[(&'static str, String)],
        rng: &mut SplitMix64,
    ) -> Result<BTreeMap<String, String>, ProfileError> {
        let mut vars = BTreeMap::new();
        for (i, (var, slot)) in self.vars.iter().enumerate() {
            let scope = Scope {
                vars: &vars,
                extra,
                folders: None,
            };
            let value = slot.render(&scope, rng).map_err(|e| match e {
                RenderError::UnknownVar(name) if name == *var => ProfileError::Invalid {
                    template: self.name.clone(),
                    message: format!("slot vars.{var}: {{{name}}} refers to itself"),
                },
                RenderError::UnknownVar(name)
                    if self.vars[i + 1..].iter().any(|(later, _)| *later == name) =>
                {
                    ProfileError::Invalid {
                        template: self.name.clone(),
                        message: format!(
                            "slot vars.{var}: {{{name}}} is defined later in [vars]; variables resolve in file order"
                        ),
                    }
                }
                other => slot_error(&self.name, &format!("vars.{var}"), other),
            })?;
            vars.insert(var.clone(), value);
        }
        Ok(vars)
    }

    /// Resolve the snapshot-scope slots for a machine of `platform`.
    ///
    /// The instance has no plugins yet; add them with
    /// [`ProfileInstance::add_plugins`].
    ///
    /// # Errors
    ///
    /// [`ProfileError::Invalid`] when the platform table is missing, a slot
    /// fails to render or a resolved value breaks a validation rule.
    pub fn instantiate(
        &self,
        platform: GuestPlatform,
        machine_label: &str,
        seed: u64,
    ) -> Result<ProfileInstance, ProfileError> {
        let spec = self.spec(platform)?;
        let invalid = |message: String| ProfileError::Invalid {
            template: self.name.clone(),
            message,
        };
        let mut rng = SplitMix64::new(seed);
        let extra = [("machine_label", machine_label.to_string())];

        let vars = self.resolve_vars(&extra, &mut rng)?;

        let scope = Scope {
            vars: &vars,
            extra: &extra,
            folders: None,
        };
        let mut render = |slot_name: &str, slot: &Slot| {
            slot.render(&scope, &mut rng)
                .map_err(|e| slot_error(&self.name, slot_name, e))
        };

        let port_text = render("port_base", &self.port_base)?;
        let port_base = port_text
            .parse::<u16>()
            .ok()
            .filter(|port| *port >= 1024)
            .ok_or_else(|| {
                invalid(format!(
                    "slot port_base: {port_text} is not in 1024..=65535"
                ))
            })?;
        let server_name = render("server_name", &self.server_name)?;
        if !is_valid_dns_name(&server_name) {
            return Err(invalid(format!(
                "slot server_name: '{server_name}' is not a valid DNS name"
            )));
        }
        let user = render("user", &spec.user)?;
        if user.is_empty() {
            return Err(invalid("slot user: must not be empty".to_string()));
        }
        let password = spec
            .password
            .as_ref()
            .map(|slot| render("password", slot))
            .transpose()?;
        if password.as_deref() == Some("") {
            return Err(invalid("slot password: must not be empty".to_string()));
        }
        let mut dirs: [String; 5] = Default::default();
        for ((slot_name, slot), dir) in DIR_SLOTS.iter().zip(&spec.dirs).zip(&mut dirs) {
            let value = render(slot_name, slot)?;
            *dir = absolute_path(platform, &value)
                .map_err(|e| invalid(format!("slot {slot_name}: {e}")))?;
        }
        for (i, a) in dirs.iter().enumerate() {
            for (j, b) in dirs.iter().enumerate().skip(i + 1) {
                if platform.same_path(a, b) {
                    return Err(invalid(format!(
                        "slots {} and {} resolve to the same directory {a}",
                        DIR_SLOTS[i], DIR_SLOTS[j]
                    )));
                }
            }
        }
        let [sample, artifact, stash, log, external_log] = dirs;

        Ok(ProfileInstance {
            template: self.name.clone(),
            seed,
            platform,
            machine_label: machine_label.to_string(),
            vars,
            server_name,
            bind: self.bind,
            port_base,
            user: GuestUser {
                name: user,
                password,
            },
            dirs: GuestDirs {
                sample,
                artifact,
                stash,
                log,
                external_log,
            },
            plugins: Vec::new(),
            build_preset: self.build_preset.clone(),
            plugin_patterns: spec.plugin.clone(),
            task: self.task.clone(),
        })
    }
}

/// `ProfileError` for a slot that failed to render.
pub(crate) fn slot_error(template: &str, slot: &str, error: RenderError) -> ProfileError {
    match error {
        RenderError::Folder(token) => ProfileError::Folder { token },
        RenderError::UnknownVar(name) => ProfileError::Invalid {
            template: template.to_string(),
            message: format!("slot {slot}: unknown variable {{{name}}}"),
        },
        RenderError::Invalid(message) => ProfileError::Invalid {
            template: template.to_string(),
            message: format!("slot {slot}: {message}"),
        },
    }
}

/// Keys of `[vars]` in the order the file lists them (`toml` sorts tables).
fn vars_in_file_order(text: &str) -> Result<Vec<String>, String> {
    let doc = text
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| e.to_string())?;
    match doc.get("vars") {
        None => Ok(Vec::new()),
        Some(item) => item
            .as_table_like()
            .map(|vars| vars.iter().map(|(key, _)| key.to_string()).collect())
            .ok_or_else(|| "[vars] must be a table".to_string()),
    }
}
