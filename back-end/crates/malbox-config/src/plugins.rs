use crate::error::ConfigError;
use malbox_plugin_core::data::parse_egress;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Where plugins live on disk and how they are discovered and fetched.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginsConfig {
    #[serde(default = "default_directory")]
    /// Directory scanned for installed plugins.
    pub directory: PathBuf,

    #[serde(default = "default_watch")]
    /// Watch `directory` and load added, changed or removed plugins while
    /// the daemon runs; when off, plugins are loaded only at startup.
    pub watch: bool,

    #[serde(default)]
    /// Plugin registries, in lookup order. `None` uses the official
    /// registry; an empty list disables registry installs.
    pub registries: Option<Vec<RegistrySourceConfig>>,

    #[serde(default = "default_cache_dir")]
    /// Directory holding the fetched copies of git registries.
    pub registry_cache_dir: PathBuf,

    #[serde(default = "default_registry_refresh_secs")]
    /// Seconds after which a fetched registry is fetched again; 0 fetches
    /// only on an explicit update.
    pub registry_refresh_secs: u64,

    #[serde(default = "default_true")]
    /// Allow installing straight from a GitHub `owner/repo`.
    pub allow_direct: bool,

    #[serde(default)]
    /// Only install registry releases built by the shared release workflow.
    pub require_verified_build: bool,

    #[serde(default)]
    /// Where release archives are looked up by SHA-256 before their own URL:
    /// a directory or an `http(s)` base URL.
    pub asset_mirror: Option<String>,

    #[serde(default)]
    /// Pool settings applied to every host plugin.
    pub defaults: PluginDefaults,

    #[serde(default)]
    /// Limits and directories of WASM plugins.
    pub wasm: WasmConfig,

    #[serde(default)]
    /// Per-plugin overrides of `defaults`, keyed by plugin name.
    pub overrides: BTreeMap<String, PluginOverride>,
}

/// `[[plugins.registries]]`: one plugin registry, a git repository or a
/// local directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrySourceConfig {
    /// Name the registry is referred to by (`--registry <name>`).
    pub name: String,
    /// Git URL of the registry repository; exclusive with `path`.
    #[serde(default)]
    pub git: Option<String>,
    /// Branch to follow; `main` when neither `branch` nor `rev` is set.
    #[serde(default)]
    pub branch: Option<String>,
    /// Commit to pin the registry to, 40 lowercase hex digits.
    #[serde(default)]
    pub rev: Option<String>,
    /// Local registry directory; exclusive with `git`.
    #[serde(default)]
    pub path: Option<PathBuf>,
}

impl RegistrySourceConfig {
    /// The official malbox plugin registry.
    #[must_use]
    pub fn official() -> Self {
        Self {
            name: "official".to_string(),
            git: Some("https://github.com/MalboxSandbox/malbox-plugin-registry".to_string()),
            branch: None,
            rev: None,
            path: None,
        }
    }
}

impl PluginsConfig {
    /// The registries to use: the configured ones, else the official one.
    #[must_use]
    pub fn effective_registries(&self) -> Vec<RegistrySourceConfig> {
        self.registries
            .clone()
            .unwrap_or_else(|| vec![RegistrySourceConfig::official()])
    }
}

/// `[plugins.defaults]`: settings for host plugins without an override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PluginDefaults {
    /// Instances kept running per persistent plugin.
    pub instances_min: u32,
    /// Maximum concurrent instances per plugin.
    pub instances_max: u32,
    /// Restart a persistent instance after this many tasks; 0 never recycles.
    pub recycle_after_tasks: u32,
}

/// `[plugins.wasm]`: limits and directories of WASM plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WasmConfig {
    /// Cap in MiB for a plugin's `[capabilities] memory_mb` request.
    pub memory_mb: u32,
    /// Compiled-code cache; `None` uses `<paths.cache_dir>/wasm`.
    pub cache_dir: Option<PathBuf>,
    /// Secret files, one directory per plugin; `None` uses
    /// `<paths.config_dir>/secrets`.
    pub secrets_dir: Option<PathBuf>,
}

impl Default for WasmConfig {
    fn default() -> Self {
        Self {
            memory_mb: 512,
            cache_dir: None,
            secrets_dir: None,
        }
    }
}

/// `[plugins.overrides.<name>]`: per-plugin replacements of `defaults`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PluginOverride {
    /// Instances kept running.
    pub instances_min: Option<u32>,
    /// Maximum concurrent instances.
    pub instances_max: Option<u32>,
    /// Tasks before a persistent instance is recycled; 0 never recycles.
    pub recycle_after_tasks: Option<u32>,
    /// `host:port` destinations a WASM plugin may reach. `None` grants its
    /// manifest's list; a list grants the intersection with it, so
    /// `egress = []` denies all.
    pub egress: Option<Vec<String>>,
    /// Values of the plugin's `scope = "admin"` parameters, replacing their
    /// manifest defaults. Checked against the manifest when it is scanned.
    pub parameters: BTreeMap<String, toml::Value>,
    /// Seconds a found answer of an indicator connector stays fresh,
    /// replacing its `[connector] ttl_secs`.
    pub enrichment_ttl_secs: Option<u32>,
    /// Seconds a not-found or failed answer of an indicator connector stays
    /// fresh, replacing its `[connector] ttl_missing_secs`.
    pub enrichment_ttl_missing_secs: Option<u32>,
}

fn default_directory() -> PathBuf {
    directories::ProjectDirs::from("org", "malbox", "malbox").map_or_else(
        || PathBuf::from("/var/lib/malbox/plugins"),
        |dirs| dirs.config_dir().join("plugins"),
    )
}

fn default_watch() -> bool {
    true
}

fn default_true() -> bool {
    true
}

fn default_registry_refresh_secs() -> u64 {
    21_600
}

fn default_cache_dir() -> PathBuf {
    directories::ProjectDirs::from("org", "malbox", "malbox").map_or_else(
        || PathBuf::from("/var/cache/malbox/registry"),
        |dirs| dirs.cache_dir().join("registry"),
    )
}

impl Default for PluginsConfig {
    fn default() -> Self {
        Self {
            directory: default_directory(),
            watch: true,
            registries: None,
            registry_cache_dir: default_cache_dir(),
            registry_refresh_secs: default_registry_refresh_secs(),
            allow_direct: true,
            require_verified_build: false,
            asset_mirror: None,
            defaults: PluginDefaults::default(),
            wasm: WasmConfig::default(),
            overrides: BTreeMap::new(),
        }
    }
}

impl Default for PluginDefaults {
    fn default() -> Self {
        Self {
            instances_min: 1,
            instances_max: 1,
            recycle_after_tasks: 0,
        }
    }
}

fn invalid(field: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::InvalidValue {
        field: field.into(),
        message: message.into(),
    }
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `[[plugins.registries]]` and `asset_mirror` rules.
fn validate_registries(cfg: &PluginsConfig) -> Result<(), ConfigError> {
    let mut seen = std::collections::BTreeSet::new();
    for source in cfg.registries.iter().flatten() {
        let name = source.name.as_str();
        let field = format!("plugins.registries.{name}");
        let fail = |message: &str| Err(invalid(field.clone(), message));
        let mut chars = name.chars();
        let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
        if !chars.next().is_some_and(plain) || !chars.all(|c| plain(c) || c == '_' || c == '-') {
            return fail("name must match ^[a-z0-9][a-z0-9_-]*$");
        }
        if !seen.insert(name) {
            return fail("registry names must be unique");
        }
        match (&source.git, &source.path) {
            (Some(_), Some(_)) | (None, None) => {
                return fail("set exactly one of git and path");
            }
            (Some(git), None) => {
                if !["https://", "ssh://", "git@", "file://"]
                    .iter()
                    .any(|scheme| git.starts_with(scheme))
                {
                    return fail("git must start with https://, ssh://, git@ or file://");
                }
                if source.branch.is_some() && source.rev.is_some() {
                    return fail("set at most one of branch and rev");
                }
                if source
                    .rev
                    .as_ref()
                    .is_some_and(|rev| !is_lower_hex(rev, 40))
                {
                    return fail("rev must be a full commit: 40 lowercase hex digits");
                }
            }
            (None, Some(path)) => {
                if source.branch.is_some() || source.rev.is_some() {
                    return fail("branch and rev only apply to git registries");
                }
                if !path.is_absolute() {
                    return fail("path must be absolute");
                }
            }
        }
    }
    if let Some(mirror) = &cfg.asset_mirror
        && !(mirror.starts_with("http://")
            || mirror.starts_with("https://")
            || std::path::Path::new(mirror).is_absolute())
    {
        return Err(invalid(
            "plugins.asset_mirror",
            "must be an absolute path or an http(s) URL",
        ));
    }
    Ok(())
}

/// Checks the `[plugins]` registries, defaults, WASM limits and overrides
/// for consistency.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidValue`] when a registry is misconfigured
/// (bad or duplicate name, not exactly one of `git` and `path`, a `branch`
/// or `rev` that does not apply, a relative `path`), `asset_mirror` is
/// neither an absolute path nor an `http(s)` URL, `instances_max` is 0 or below
/// `instances_min` (in the defaults or an override's effective values),
/// `wasm.memory_mb` is below 16, or an override has a malformed name or
/// egress entry.
pub fn validate_plugins(cfg: &PluginsConfig) -> Result<(), ConfigError> {
    validate_registries(cfg)?;
    let defaults = &cfg.defaults;
    if defaults.instances_max < 1 {
        return Err(invalid(
            "plugins.defaults.instances_max",
            "must be at least 1",
        ));
    }
    if defaults.instances_min > defaults.instances_max {
        return Err(invalid(
            "plugins.defaults.instances_min",
            "must not exceed instances_max",
        ));
    }

    if cfg.wasm.memory_mb < 16 {
        return Err(invalid("plugins.wasm.memory_mb", "must be at least 16"));
    }

    for (name, o) in &cfg.overrides {
        let field = format!("plugins.overrides.{name}");
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
        {
            return Err(invalid(
                field,
                "plugin name may only contain alphanumerics, '_' and '-'",
            ));
        }
        let min = o.instances_min.unwrap_or(defaults.instances_min);
        let max = o.instances_max.unwrap_or(defaults.instances_max);
        if max < 1 {
            return Err(invalid(field, "instances_max must be at least 1"));
        }
        if min > max {
            return Err(invalid(
                field,
                format!("instances_min ({min}) must not exceed instances_max ({max})"),
            ));
        }
        for e in o.egress.iter().flatten() {
            parse_egress(e).map_err(|reason| {
                invalid(
                    format!("{field}.egress"),
                    format!("invalid egress entry '{e}': {reason}"),
                )
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field_of(cfg: &PluginsConfig) -> String {
        match validate_plugins(cfg) {
            Err(ConfigError::InvalidValue { field, .. }) => field,
            other => panic!("expected InvalidValue, got {other:?}"),
        }
    }

    #[test]
    fn defaults_are_valid_and_match_plan() {
        let cfg = PluginsConfig::default();
        validate_plugins(&cfg).unwrap();
        assert_eq!(cfg.wasm.memory_mb, 512);
        assert_eq!(cfg.wasm.cache_dir, None);
        assert_eq!(cfg.wasm.secrets_dir, None);
    }

    #[test]
    fn parses_sections() {
        let cfg: PluginsConfig = toml::from_str(
            r#"
[defaults]
instances_max = 4

[wasm]
memory_mb = 64

[overrides.capa]
egress = ["example.com:443"]

[overrides.quiet]
egress = []

[overrides.quiet.parameters]
target = "user@10.0.0.5"
passwords = ["a", "b"]
ratio = 0.5
"#,
        )
        .unwrap();
        assert!(cfg.overrides["capa"].parameters.is_empty());
        assert_eq!(
            cfg.overrides["quiet"].parameters,
            BTreeMap::from([
                ("passwords".to_owned(), toml::Value::from(vec!["a", "b"])),
                ("ratio".to_owned(), toml::Value::Float(0.5)),
                ("target".to_owned(), toml::Value::from("user@10.0.0.5")),
            ])
        );
        assert_eq!(cfg.defaults.instances_min, 1);
        assert_eq!(cfg.defaults.instances_max, 4);
        assert_eq!(cfg.wasm.memory_mb, 64);
        assert_eq!(
            cfg.overrides["capa"].egress.as_deref(),
            Some(&["example.com:443".to_owned()][..])
        );
        assert_eq!(cfg.overrides["quiet"].egress.as_deref(), Some(&[][..]));
        validate_plugins(&cfg).unwrap();
        assert!(toml::from_str::<PluginsConfig>("[wasm]\nbogus = 1").is_err());
        assert!(
            toml::from_str::<PluginsConfig>("[registry]\nrepository = \"o/r\"").is_err(),
            "the single-registry table was replaced by [[plugins.registries]]"
        );
        let cfg: PluginsConfig = toml::from_str(
            "registry_refresh_secs = 0\n[[registries]]\nname = \"team\"\ngit = \"https://example.com/r.git\"\nbranch = \"stable\"\n",
        )
        .unwrap();
        assert_eq!(cfg.registry_refresh_secs, 0);
        assert_eq!(
            cfg.effective_registries()[0].branch.as_deref(),
            Some("stable")
        );
        validate_plugins(&cfg).unwrap();
        assert!(toml::from_str::<PluginsConfig>("[containers]\nmemory_mb = 1").is_err());
    }

    #[test]
    fn registries_are_validated() {
        let git = |name: &str| RegistrySourceConfig {
            name: name.into(),
            ..RegistrySourceConfig::official()
        };
        let with = |sources: Vec<RegistrySourceConfig>| PluginsConfig {
            registries: Some(sources),
            ..PluginsConfig::default()
        };
        assert_eq!(
            PluginsConfig::default().effective_registries(),
            [RegistrySourceConfig::official()]
        );
        assert_eq!(with(Vec::new()).effective_registries(), []);
        validate_plugins(&with(vec![git("official"), git("team_2")])).unwrap();

        assert_eq!(field_of(&with(vec![git("Bad")])), "plugins.registries.Bad");
        assert_eq!(
            field_of(&with(vec![git("a"), git("a")])),
            "plugins.registries.a"
        );
        let both = RegistrySourceConfig {
            path: Some("/srv/registry".into()),
            ..git("both")
        };
        assert_eq!(field_of(&with(vec![both])), "plugins.registries.both");
        let short_rev = RegistrySourceConfig {
            rev: Some("abc123".into()),
            ..git("pinned")
        };
        assert_eq!(
            field_of(&with(vec![short_rev])),
            "plugins.registries.pinned"
        );
        let http = RegistrySourceConfig {
            git: Some("http://example.com/r.git".into()),
            ..git("plain")
        };
        assert_eq!(field_of(&with(vec![http])), "plugins.registries.plain");
        let local = |path: &str, branch: Option<&str>| RegistrySourceConfig {
            name: "local".into(),
            git: None,
            branch: branch.map(Into::into),
            rev: None,
            path: Some(path.into()),
        };
        validate_plugins(&with(vec![local("/srv/registry", None)])).unwrap();
        assert_eq!(
            field_of(&with(vec![local("registry", None)])),
            "plugins.registries.local"
        );
        assert_eq!(
            field_of(&with(vec![local("/srv/registry", Some("main"))])),
            "plugins.registries.local"
        );

        let mirror = |m: &str| PluginsConfig {
            asset_mirror: Some(m.into()),
            ..PluginsConfig::default()
        };
        validate_plugins(&mirror("/srv/mirror")).unwrap();
        validate_plugins(&mirror("https://mirror.example/assets")).unwrap();
        assert_eq!(field_of(&mirror("mirror")), "plugins.asset_mirror");
    }

    #[test]
    fn rejects_bad_defaults() {
        let mut cfg = PluginsConfig::default();
        cfg.defaults.instances_max = 0;
        cfg.defaults.instances_min = 0;
        assert_eq!(field_of(&cfg), "plugins.defaults.instances_max");

        let mut cfg = PluginsConfig::default();
        cfg.defaults.instances_min = 2;
        assert_eq!(field_of(&cfg), "plugins.defaults.instances_min");
    }

    #[test]
    fn rejects_wasm_memory_below_minimum() {
        let mut cfg = PluginsConfig::default();
        cfg.wasm.memory_mb = 15;
        assert_eq!(field_of(&cfg), "plugins.wasm.memory_mb");
        cfg.wasm.memory_mb = 16;
        validate_plugins(&cfg).unwrap();
    }

    #[test]
    fn rejects_bad_overrides() {
        let with = |name: &str, o: PluginOverride| {
            let mut cfg = PluginsConfig::default();
            cfg.overrides.insert(name.into(), o);
            cfg
        };
        assert_eq!(
            field_of(&with("bad name", PluginOverride::default())),
            "plugins.overrides.bad name"
        );
        let min_over_effective_max = PluginOverride {
            instances_min: Some(2),
            ..PluginOverride::default()
        };
        assert_eq!(
            field_of(&with("echo", min_over_effective_max)),
            "plugins.overrides.echo"
        );
        let zero_max = PluginOverride {
            instances_min: Some(0),
            instances_max: Some(0),
            ..PluginOverride::default()
        };
        assert_eq!(field_of(&with("echo", zero_max)), "plugins.overrides.echo");
        let bad_egress = PluginOverride {
            egress: Some(vec!["example.com".into()]),
            ..PluginOverride::default()
        };
        assert_eq!(
            field_of(&with("echo", bad_egress)),
            "plugins.overrides.echo.egress"
        );
        let ok = PluginOverride {
            instances_min: Some(2),
            instances_max: Some(3),
            egress: Some(vec!["Example.com:443".into(), "10.0.0.1:80".into()]),
            ..PluginOverride::default()
        };
        validate_plugins(&with("echo", ok)).unwrap();
    }

    #[test]
    fn egress_overrides_refuse_host_local_destinations() {
        for bad in [
            "localhost:80",
            "127.0.0.1:80",
            "169.254.169.254:80",
            "0.0.0.0:1",
        ] {
            let mut cfg = PluginsConfig::default();
            cfg.overrides.insert(
                "echo".into(),
                PluginOverride {
                    egress: Some(vec![bad.into()]),
                    ..PluginOverride::default()
                },
            );
            assert_eq!(
                field_of(&cfg),
                "plugins.overrides.echo.egress",
                "{bad} accepted"
            );
        }
    }

    #[test]
    fn override_names_allow_unicode_alphanumerics() {
        let mut cfg = PluginsConfig::default();
        cfg.overrides
            .insert("échø_1".into(), PluginOverride::default());
        validate_plugins(&cfg).unwrap();
    }
}
