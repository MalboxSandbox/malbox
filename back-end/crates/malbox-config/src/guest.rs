use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Where guest profiles, build presets and built guest variants live (`[guest]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GuestConfig {
    /// Guest profile templates, `<dir>/<name>.toml`.
    pub profiles_dir: PathBuf,
    /// Build presets, `<dir>/<name>.toml`.
    pub build_presets_dir: PathBuf,
    /// Built guest variants, `<dir>/<plugin>/<platform>/<build_preset>/<id>/`.
    pub variants_dir: PathBuf,
    /// Guest profile used when provisioning names none.
    pub default_profile: String,
    /// Build preset used by `malbox daemon guest build` when none is named.
    pub default_build_preset: String,
}

impl Default for GuestConfig {
    fn default() -> Self {
        let dirs = directories::ProjectDirs::from("org", "malbox", "malbox");
        let config = |name: &str, fallback: &str| {
            dirs.as_ref().map_or_else(
                || PathBuf::from(fallback),
                |dirs| dirs.config_dir().join(name),
            )
        };
        Self {
            profiles_dir: config("guest-profiles", "/etc/malbox/guest-profiles"),
            build_presets_dir: config("build-presets", "/etc/malbox/build-presets"),
            variants_dir: dirs.as_ref().map_or_else(
                || PathBuf::from("/var/lib/malbox/guest-variants"),
                |dirs| dirs.data_dir().join("guest-variants"),
            ),
            default_profile: "default".to_string(),
            default_build_preset: "default".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_guest_section_uses_defaults() {
        let cfg: GuestConfig =
            toml::from_str("profiles_dir = \"/srv/guest-profiles\"").expect("parse");
        assert_eq!(cfg.profiles_dir, PathBuf::from("/srv/guest-profiles"));
        let defaults = GuestConfig::default();
        assert_eq!(cfg.build_presets_dir, defaults.build_presets_dir);
        assert_eq!(cfg.variants_dir, defaults.variants_dir);
        assert_eq!(cfg.default_profile, "default");
        assert_eq!(cfg.default_build_preset, "default");
    }

    #[test]
    fn rejects_unknown_guest_key() {
        let err = toml::from_str::<GuestConfig>("persona_dir = \"/x\"")
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown field `persona_dir`"), "{err}");
    }
}
