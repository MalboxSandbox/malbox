//! Build preset files and the build preset directory.

use crate::build::PresetError;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Built-in `default` preset; an operator `default.toml` replaces it.
pub const DEFAULT_PRESET: &str = include_str!("default.toml");

/// Guest platforms build presets build for.
pub const PLATFORMS: [&str; 2] = ["windows-x64", "linux-x64"];

/// A parsed build preset.
#[derive(Debug, Clone)]
pub struct Preset {
    /// Build preset name (the file stem).
    pub name: String,
    /// Cargo build settings.
    pub cargo: CargoSection,
    /// `CMake` build settings.
    pub cmake: CmakeSection,
    /// Operator hooks, in file order.
    pub hooks: Vec<Hook>,
    /// Binary validation settings.
    pub validate: Validation,
    /// File text, for [`Preset::sha256`].
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresetFile {
    preset: PresetInfo,
    #[serde(default)]
    cargo: CargoSection,
    #[serde(default)]
    cmake: CmakeSection,
    #[serde(default)]
    hook: Vec<Hook>,
    #[serde(default)]
    validate: Validation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresetInfo {
    name: String,
}

/// `[cargo]`: settings of cargo builds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CargoSection {
    /// Release profile overrides.
    #[serde(default)]
    pub profile: Profile,
    /// Remap source, registry and toolchain paths to neutral prefixes.
    #[serde(default = "yes")]
    pub remap_paths: bool,
    /// Cargo features to enable (`--features`).
    #[serde(default)]
    pub features: Vec<String>,
}

impl Default for CargoSection {
    fn default() -> Self {
        Self {
            profile: Profile::default(),
            remap_paths: true,
            features: Vec::new(),
        }
    }
}

const fn yes() -> bool {
    true
}

/// Release profile overrides, passed as `CARGO_PROFILE_RELEASE_*`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// `strip`.
    pub strip: Option<Strip>,
    /// `debug`.
    pub debug: Option<bool>,
    /// `lto`.
    pub lto: Option<Lto>,
    /// `codegen-units`.
    pub codegen_units: Option<u32>,
    /// `opt-level`: `"0"` to `"3"`, `"s"` or `"z"`.
    pub opt_level: Option<String>,
    /// `panic`.
    pub panic: Option<PanicMode>,
}

/// What the linker strips.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Strip {
    /// Nothing.
    None,
    /// Debug info.
    Debuginfo,
    /// Debug info and the symbol table.
    Symbols,
}

/// Link-time optimisation: a bool or a mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum Lto {
    /// `true` (fat) or `false` (thin-local).
    Bool(bool),
    /// A named mode.
    Mode(LtoMode),
}

/// Named LTO mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum LtoMode {
    /// `thin`.
    Thin,
    /// `fat`.
    Fat,
    /// `off`.
    Off,
}

/// Panic strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum PanicMode {
    /// `unwind`.
    Unwind,
    /// `abort`.
    Abort,
}

impl Profile {
    /// The `CARGO_PROFILE_RELEASE_*` variables for the set keys.
    #[must_use]
    pub fn env(&self) -> Vec<(String, String)> {
        let mut env = Vec::new();
        let mut set = |key: &str, value: String| {
            env.push((format!("CARGO_PROFILE_RELEASE_{key}"), value));
        };
        if let Some(strip) = self.strip {
            let v = match strip {
                Strip::None => "none",
                Strip::Debuginfo => "debuginfo",
                Strip::Symbols => "symbols",
            };
            set("STRIP", v.to_string());
        }
        if let Some(debug) = self.debug {
            set("DEBUG", debug.to_string());
        }
        if let Some(lto) = self.lto {
            let v = match lto {
                Lto::Bool(b) => b.to_string(),
                Lto::Mode(LtoMode::Thin) => "thin".to_string(),
                Lto::Mode(LtoMode::Fat) => "fat".to_string(),
                Lto::Mode(LtoMode::Off) => "off".to_string(),
            };
            set("LTO", v);
        }
        if let Some(units) = self.codegen_units {
            set("CODEGEN_UNITS", units.to_string());
        }
        if let Some(level) = &self.opt_level {
            set("OPT_LEVEL", level.clone());
        }
        if let Some(panic) = self.panic {
            let v = match panic {
                PanicMode::Unwind => "unwind",
                PanicMode::Abort => "abort",
            };
            set("PANIC", v.to_string());
        }
        env
    }
}

/// `[cmake]`: settings of `CMake` builds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmakeSection {
    /// `CMAKE_BUILD_TYPE`.
    #[serde(default = "release")]
    pub build_type: String,
    /// Extra `-D<key>=<value>` definitions.
    #[serde(default)]
    pub defines: BTreeMap<String, String>,
    /// C++ SDK distribution per platform (`CMAKE_PREFIX_PATH`).
    #[serde(default)]
    pub sdk_dir: BTreeMap<String, PathBuf>,
}

impl Default for CmakeSection {
    fn default() -> Self {
        Self {
            build_type: release(),
            defines: BTreeMap::new(),
            sdk_dir: BTreeMap::new(),
        }
    }
}

fn release() -> String {
    "Release".to_string()
}

/// One `[[hook]]`: an operator host command.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    /// When the hook runs.
    pub stage: HookStage,
    /// Platforms it runs for; `None` = all.
    #[serde(default)]
    pub platforms: Option<Vec<String>>,
    /// Command and arguments, with placeholders.
    pub run: Vec<String>,
}

impl Hook {
    /// Whether the hook runs at `stage` for `platform`.
    #[must_use]
    pub fn applies(&self, stage: HookStage, platform: &str) -> bool {
        self.stage == stage
            && self
                .platforms
                .as_ref()
                .is_none_or(|p| p.iter().any(|p| p == platform))
    }
}

/// When a hook runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum HookStage {
    /// After each variant is linked (`malbox daemon guest build`).
    PostLink,
    /// After a variant is bound for a snapshot (the daemon, at provisioning).
    PostConfigure,
}

impl HookStage {
    /// `post-link` or `post-configure`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PostLink => "post-link",
            Self::PostConfigure => "post-configure",
        }
    }
}

/// `[validate]`: binary validation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validation {
    /// Strings that must not occur (case-insensitive, ASCII and UTF-16LE).
    #[serde(default = "default_deny")]
    pub deny: Vec<String>,
}

impl Default for Validation {
    fn default() -> Self {
        Self {
            deny: default_deny(),
        }
    }
}

fn default_deny() -> Vec<String> {
    vec!["malbox".to_string(), "mbxp".to_string()]
}

impl Preset {
    /// Parse preset `name` from `text`.
    ///
    /// # Errors
    ///
    /// [`PresetError::Invalid`] for malformed TOML, a `[preset] name` other
    /// than `name`, an unknown platform, an empty hook command, an unknown
    /// placeholder or an invalid `opt_level`.
    pub fn parse(name: &str, text: &str) -> Result<Self, PresetError> {
        let invalid = |message: String| PresetError::Invalid {
            preset: name.to_string(),
            message,
        };
        let file: PresetFile = toml::from_str(text).map_err(|e| invalid(e.to_string()))?;
        if file.preset.name != name {
            return Err(invalid(format!(
                "[preset] name '{}' must equal the file name",
                file.preset.name
            )));
        }
        if let Some(level) = &file.cargo.profile.opt_level
            && !matches!(level.as_str(), "0" | "1" | "2" | "3" | "s" | "z")
        {
            return Err(invalid(format!(
                "[cargo] profile opt_level '{level}' is not one of 0-3, s, z"
            )));
        }
        let unknown = |p: &String| !PLATFORMS.contains(&p.as_str());
        if let Some(p) = file.cmake.sdk_dir.keys().find(|p| unknown(p)) {
            return Err(invalid(format!("[cmake] sdk_dir: unknown platform '{p}'")));
        }
        for hook in &file.hook {
            if let Some(p) = hook.platforms.iter().flatten().find(|p| unknown(p)) {
                return Err(invalid(format!(
                    "[[hook]] platforms: unknown platform '{p}'"
                )));
            }
            if hook.run.is_empty() {
                return Err(invalid("[[hook]] run must not be empty".to_string()));
            }
            for arg in &hook.run {
                crate::build::hook::check(arg, hook.stage).map_err(&invalid)?;
            }
        }
        Ok(Self {
            name: file.preset.name,
            cargo: file.cargo,
            cmake: file.cmake,
            hooks: file.hook,
            validate: file.validate,
            text: text.to_string(),
        })
    }

    /// Hex SHA-256 of the preset file.
    #[must_use]
    pub fn sha256(&self) -> String {
        hex::encode(Sha256::digest(self.text.as_bytes()))
    }

    /// Whether the cargo profile strips the symbol table.
    #[must_use]
    pub fn strips_symbols(&self) -> bool {
        self.cargo.profile.strip == Some(Strip::Symbols)
    }
}

/// Build presets in a directory, plus the built-in `default`.
#[derive(Debug, Clone)]
pub struct PresetStore {
    dir: PathBuf,
}

impl PresetStore {
    /// Store over `dir` (need not exist).
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Directory of the store; hooks run in it.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Load preset `name`: `<dir>/<name>.toml`, else the built-in for
    /// `default`.
    ///
    /// # Errors
    ///
    /// [`PresetError::NotFound`] when there is no such preset,
    /// [`PresetError::Io`] when the file cannot be read, and any error of
    /// [`Preset::parse`].
    pub fn load(&self, name: &str) -> Result<Preset, PresetError> {
        let not_found = || PresetError::NotFound {
            name: name.to_string(),
            dir: self.dir.clone(),
        };
        let usable = !name.is_empty()
            && !name.starts_with('.')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !usable {
            return Err(not_found());
        }
        let path = self.dir.join(format!("{name}.toml"));
        match std::fs::read_to_string(&path) {
            Ok(text) => Preset::parse(name, &text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if name == "default" {
                    Preset::parse(name, DEFAULT_PRESET)
                } else {
                    Err(not_found())
                }
            }
            Err(source) => Err(PresetError::Io {
                preset: name.to_string(),
                path,
                source,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_recipe_parses() {
        let store = PresetStore::new("/nonexistent");
        let preset = store.load("default").unwrap();
        assert!(preset.strips_symbols());
        assert!(preset.cargo.remap_paths);
        assert_eq!(preset.validate.deny, ["malbox", "mbxp"]);
        assert_eq!(preset.cmake.build_type, "Release");
        assert_eq!(
            preset.cargo.profile.env(),
            [
                (
                    "CARGO_PROFILE_RELEASE_STRIP".to_string(),
                    "symbols".to_string()
                ),
                (
                    "CARGO_PROFILE_RELEASE_DEBUG".to_string(),
                    "false".to_string()
                ),
            ]
        );
        assert_eq!(preset.sha256().len(), 64);
        assert!(matches!(
            store.load("hardened"),
            Err(PresetError::NotFound { .. })
        ));
    }

    #[test]
    fn preset_rules_are_checked() {
        let bad = [
            ("[preset]\nname = \"other\"\n", "must equal the file name"),
            (
                "[preset]\nname = \"r\"\n[cargo]\nprofile = { opt_level = \"4\" }\n",
                "opt_level",
            ),
            (
                "[preset]\nname = \"r\"\n[[hook]]\nstage = \"post-link\"\nrun = [\"sign\", \"{profile}\"]\n",
                "{profile}",
            ),
            (
                "[preset]\nname = \"r\"\n[[hook]]\nstage = \"post-link\"\nplatforms = [\"macos\"]\nrun = [\"x\"]\n",
                "unknown platform 'macos'",
            ),
            (
                "[preset]\nname = \"r\"\n[cargo]\nlto = true\n",
                "unknown field",
            ),
        ];
        for (text, needle) in bad {
            let err = Preset::parse("r", text).unwrap_err().to_string();
            assert!(err.contains(needle), "{text}: {err}");
        }
        let ok = Preset::parse(
            "r",
            "[preset]\nname = \"r\"\n[cargo]\nprofile = { lto = \"fat\", codegen_units = 1 }\n",
        )
        .unwrap();
        assert_eq!(
            ok.cargo.profile.env(),
            [
                ("CARGO_PROFILE_RELEASE_LTO".to_string(), "fat".to_string()),
                (
                    "CARGO_PROFILE_RELEASE_CODEGEN_UNITS".to_string(),
                    "1".to_string()
                ),
            ]
        );
    }
}
