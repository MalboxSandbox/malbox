use crate::error::ConfigError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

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
    /// Remote plugin registry; `None` disables registry installs.
    pub registry: Option<RegistryConfig>,

    #[serde(default)]
    /// Isolation and pool settings applied to every host plugin.
    pub defaults: PluginDefaults,

    #[serde(default)]
    /// Container engine and sandbox limits for restricted plugins.
    pub containers: ContainersConfig,

    #[serde(default)]
    /// Per-plugin overrides of `defaults`, keyed by plugin name.
    pub overrides: BTreeMap<String, PluginOverride>,
}

/// Remote plugin registry location and local cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryConfig {
    #[serde(default = "default_registry_repo")]
    /// GitHub `owner/repo` hosting the registry index.
    pub repository: String,

    #[serde(default = "default_cache_dir")]
    /// Local directory caching downloaded registry data.
    pub cache_dir: PathBuf,
}

/// `[plugins.defaults]`: settings for host plugins without an override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PluginDefaults {
    /// Isolation of plugins that do not require one themselves.
    pub isolation: IsolationLevel,
    /// Instances kept running per persistent plugin.
    pub instances_min: u32,
    /// Maximum concurrent instances per plugin.
    pub instances_max: u32,
    /// Restart a persistent instance after this many tasks; 0 never recycles.
    pub recycle_after_tasks: u32,
}

/// How a host plugin process is isolated from the host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "matched exhaustively by registry isolation resolution"
)]
pub enum IsolationLevel {
    /// A native process with the daemon user's privileges.
    #[default]
    Privileged,
    /// A hardened rootless-Podman container.
    Restricted,
}

/// `[plugins.containers]`: the engine and limits restricted plugins run with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ContainersConfig {
    /// Rootless Podman API socket as a `unix://` URI; `None` uses the user socket.
    pub socket: Option<String>,
    /// How container users map to host users.
    pub user_mapping: UserMapping,
    /// Image for restricted plugins that do not ship their own.
    pub base_image: String,
    /// Memory limit cap in MiB.
    pub memory_mb: u32,
    /// CPU count cap.
    pub cpus: u32,
    /// Process count cap.
    pub pids: u32,
    /// Size of the `/tmp` tmpfs in MiB.
    pub tmp_mb: u32,
    /// Refuse to install plugin images without a verified signature.
    pub require_signatures: bool,
}

/// Container user mapping for restricted plugins.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "matched exhaustively by the restricted runtime"
)]
pub enum UserMapping {
    /// The container user is the daemon user (`--userns keep-id`).
    #[default]
    KeepId,
    /// The container runs as `nobody` in a subordinate UID range.
    Subuid,
}

/// `[plugins.overrides.<name>]`: per-plugin replacements of `defaults`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PluginOverride {
    /// Isolation for this plugin.
    pub isolation: Option<IsolationLevel>,
    /// Instances kept running.
    pub instances_min: Option<u32>,
    /// Maximum concurrent instances.
    pub instances_max: Option<u32>,
    /// Tasks before a persistent instance is recycled; 0 never recycles.
    pub recycle_after_tasks: Option<u32>,
    /// `host:port` destinations granted; the plugin gets the intersection with
    /// what its manifest requests.
    pub egress: Vec<String>,
}

impl ContainersConfig {
    /// The engine socket URI: `socket` if set, else the user's rootless Podman
    /// socket under [`runtime_dir`](crate::storage::runtime_dir).
    ///
    /// # Errors
    ///
    /// Fails when `socket` is unset and no private runtime directory can be
    /// found or created.
    pub fn socket_uri(&self) -> std::io::Result<String> {
        match &self.socket {
            Some(socket) => Ok(socket.clone()),
            None => crate::storage::runtime_dir().map(|dir| self.socket_uri_in(&dir)),
        }
    }

    fn socket_uri_in(&self, runtime_dir: &Path) -> String {
        self.socket
            .clone()
            .unwrap_or_else(|| format!("unix://{}/podman/podman.sock", runtime_dir.display()))
    }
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

fn default_registry_repo() -> String {
    "MalboxSandbox/malbox-plugin-registry".to_string()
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
            registry: None,
            defaults: PluginDefaults::default(),
            containers: ContainersConfig::default(),
            overrides: BTreeMap::new(),
        }
    }
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            repository: default_registry_repo(),
            cache_dir: default_cache_dir(),
        }
    }
}

impl Default for PluginDefaults {
    fn default() -> Self {
        Self {
            isolation: IsolationLevel::Privileged,
            instances_min: 1,
            instances_max: 1,
            recycle_after_tasks: 0,
        }
    }
}

impl Default for ContainersConfig {
    fn default() -> Self {
        Self {
            socket: None,
            user_mapping: UserMapping::KeepId,
            base_image: "localhost/malbox-plugin-base:1".to_string(),
            memory_mb: 1024,
            cpus: 2,
            pids: 128,
            tmp_mb: 512,
            require_signatures: false,
        }
    }
}

fn invalid(field: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::InvalidValue {
        field: field.into(),
        message: message.into(),
    }
}

/// Checks the `[plugins]` defaults, container limits and overrides for consistency.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidValue`] when `instances_max` is 0 or below
/// `instances_min` (in the defaults or an override's effective values), a container
/// limit is below its minimum, `socket` is not a `unix://` URI, `base_image` is
/// empty, or an override has a malformed name or egress entry.
pub fn validate_plugins(cfg: &PluginsConfig) -> Result<(), ConfigError> {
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

    let c = &cfg.containers;
    for (field, value, min) in [
        ("plugins.containers.memory_mb", c.memory_mb, 64),
        ("plugins.containers.cpus", c.cpus, 1),
        ("plugins.containers.pids", c.pids, 16),
        ("plugins.containers.tmp_mb", c.tmp_mb, 16),
    ] {
        if value < min {
            return Err(invalid(field, format!("must be at least {min}")));
        }
    }
    if c.socket
        .as_deref()
        .is_some_and(|s| !s.starts_with("unix://"))
    {
        return Err(invalid(
            "plugins.containers.socket",
            "must start with unix://",
        ));
    }
    if c.base_image.trim().is_empty() {
        return Err(invalid(
            "plugins.containers.base_image",
            "must not be empty",
        ));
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
        for e in &o.egress {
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

/// `host:port` with a DNS name or IPv4 host and a port 1–65535. Same rules as
/// the plugin manifest's egress parser, which this crate cannot depend on.
fn parse_egress(entry: &str) -> Result<(String, u16), String> {
    let (host, port) = entry
        .rsplit_once(':')
        .ok_or_else(|| "expected host:port".to_string())?;
    let port = Some(port)
        .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or_else(|| format!("port '{port}' must be a number from 1 to 65535"))?;
    let host = host.to_ascii_lowercase();
    if !is_dns_name(&host) && host.parse::<Ipv4Addr>().is_err() {
        return Err(format!(
            "host '{host}' must be a DNS name or an IPv4 address"
        ));
    }
    Ok((host, port))
}

fn is_dns_name(host: &str) -> bool {
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(label_ok)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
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
        assert_eq!(cfg.defaults.isolation, IsolationLevel::Privileged);
        assert_eq!(cfg.containers.base_image, "localhost/malbox-plugin-base:1");
    }

    #[test]
    fn parses_sections() {
        let cfg: PluginsConfig = toml::from_str(
            r#"
[defaults]
isolation = "restricted"
instances_max = 4

[containers]
user_mapping = "subuid"

[overrides.capa]
isolation = "privileged"
egress = ["example.com:443"]
"#,
        )
        .unwrap();
        assert_eq!(cfg.defaults.isolation, IsolationLevel::Restricted);
        assert_eq!(cfg.defaults.instances_min, 1);
        assert_eq!(cfg.defaults.instances_max, 4);
        assert_eq!(cfg.containers.user_mapping, UserMapping::Subuid);
        assert_eq!(cfg.containers.memory_mb, 1024);
        let o = &cfg.overrides["capa"];
        assert_eq!(o.isolation, Some(IsolationLevel::Privileged));
        assert_eq!(o.egress, ["example.com:443"]);
        validate_plugins(&cfg).unwrap();
        assert!(toml::from_str::<PluginsConfig>("[containers]\nbogus = 1").is_err());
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
    fn rejects_container_limits_below_minimum() {
        type Mutate = fn(&mut ContainersConfig);
        let cases: [(Mutate, &str); 6] = [
            (|c| c.memory_mb = 63, "plugins.containers.memory_mb"),
            (|c| c.cpus = 0, "plugins.containers.cpus"),
            (|c| c.pids = 15, "plugins.containers.pids"),
            (|c| c.tmp_mb = 15, "plugins.containers.tmp_mb"),
            (
                |c| c.socket = Some("/run/podman.sock".into()),
                "plugins.containers.socket",
            ),
            (
                |c| c.base_image = " ".into(),
                "plugins.containers.base_image",
            ),
        ];
        for (mutate, field) in cases {
            let mut cfg = PluginsConfig::default();
            mutate(&mut cfg.containers);
            assert_eq!(field_of(&cfg), field);
        }
        let mut cfg = PluginsConfig::default();
        cfg.containers.socket = Some("unix:///run/podman.sock".into());
        cfg.containers.memory_mb = 64;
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
            egress: vec!["example.com".into()],
            ..PluginOverride::default()
        };
        assert_eq!(
            field_of(&with("echo", bad_egress)),
            "plugins.overrides.echo.egress"
        );
        let ok = PluginOverride {
            instances_min: Some(2),
            instances_max: Some(3),
            egress: vec!["Example.com:443".into(), "10.0.0.1:80".into()],
            ..PluginOverride::default()
        };
        validate_plugins(&with("echo", ok)).unwrap();
    }

    #[test]
    fn egress_rules() {
        assert_eq!(
            parse_egress("GitHub.com:443").unwrap(),
            ("github.com".to_string(), 443)
        );
        for bad in [
            "a.com:0",
            "a.com:x",
            "a.com:+443",
            "a_b.com:1",
            "1.2.3.999:1",
            "a.com",
        ] {
            assert!(parse_egress(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn socket_uri_falls_back_to_xdg_runtime_dir() {
        let xdg = Path::new("/xdg/rt");
        let mut c = ContainersConfig::default();
        assert_eq!(c.socket_uri_in(xdg), "unix:///xdg/rt/podman/podman.sock");
        c.socket = Some("unix:///srv/podman.sock".into());
        assert_eq!(c.socket_uri_in(xdg), "unix:///srv/podman.sock");
    }

    #[test]
    fn override_names_allow_unicode_alphanumerics() {
        let mut cfg = PluginsConfig::default();
        cfg.overrides
            .insert("échø_1".into(), PluginOverride::default());
        validate_plugins(&cfg).unwrap();
    }
}
