use std::path::{Path, PathBuf};

use crate::error::ConfigError;
use crate::storage::PathConfig;
use serde::{Deserialize, Serialize};

/// Configuration for the `malbox` CLI client, read from `cli.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliConfig {
    /// How the CLI reaches the daemon's HTTP API.
    pub api: ApiConfig,
}

/// Connection settings for the daemon HTTP API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// Base URL of the daemon API, e.g. `http://127.0.0.1:8080`.
    #[serde(default = "default_api_url")]
    pub url: String,
    /// File holding the API key the CLI authenticates with. A leading `~/` expands to
    /// the home directory and a relative path is resolved against the config directory.
    /// Unset falls back to `<config_dir>/secrets/cli-token`, which the daemon writes on
    /// first start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
}

fn default_api_url() -> String {
    "http://127.0.0.1:8080".to_string()
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            api: ApiConfig {
                url: default_api_url(),
                token_file: None,
            },
        }
    }
}

/// Load the CLI config from `~/.config/malbox/cli.toml`.
/// Returns default config if file does not exist.
///
/// # Errors
///
/// Returns [`ConfigError::PathError`] when XDG directories cannot be determined and
/// [`ConfigError::Parse`] when the file exists but cannot be read or parsed.
pub fn load_cli_config() -> Result<CliConfig, ConfigError> {
    let paths = PathConfig::new()?;
    let config_path = paths.config_dir.join("cli.toml");

    if !config_path.exists() {
        return Ok(CliConfig::default());
    }

    let content = std::fs::read_to_string(&config_path).map_err(|e| ConfigError::Parse {
        file: config_path.display().to_string(),
        error: e.to_string(),
    })?;

    toml::from_str(&content).map_err(|e| ConfigError::Parse {
        file: config_path.display().to_string(),
        error: e.to_string(),
    })
}

/// Where the API base URL the CLI talks to came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiUrlSource {
    /// `api.url` from `cli.toml` (or its default).
    ConfigFile,
    /// An explicit override such as `--api-url`, which may point at another host.
    Override,
}

/// Resolves the API key the CLI sends to the daemon.
///
/// Order: the `MALBOX_TOKEN` environment variable, then the file named by
/// `api.token_file`, then `<config_dir>/secrets/cli-token` when it exists, then `None`.
/// The token files are only consulted for [`ApiUrlSource::ConfigFile`]: they hold keys
/// for the configured daemon (the default file is its administrator key), so an
/// [`ApiUrlSource::Override`] URL only ever receives `MALBOX_TOKEN`.
/// The value is trimmed; an empty or whitespace-only value counts as no token.
///
/// # Errors
///
/// Returns [`ConfigError::PathError`] when the home or XDG directories cannot be
/// determined or a token file that should be used cannot be read.
pub fn load_api_token(
    cli: &CliConfig,
    url_source: ApiUrlSource,
) -> Result<Option<String>, ConfigError> {
    resolve_api_token(
        cli,
        url_source,
        std::env::var("MALBOX_TOKEN").ok().as_deref(),
        || {
            let home_dir = directories::BaseDirs::new()
                .ok_or_else(|| ConfigError::PathError {
                    message: "Failed to determine the home directory".into(),
                    path: PathBuf::new(),
                })?
                .home_dir()
                .to_path_buf();
            Ok(TokenDirs {
                config_dir: PathConfig::new()?.config_dir,
                home_dir,
            })
        },
    )
}

/// Directories token file paths are resolved against.
struct TokenDirs {
    config_dir: PathBuf,
    home_dir: PathBuf,
}

/// [`load_api_token`] with the environment and directory lookups injected.
fn resolve_api_token(
    cli: &CliConfig,
    url_source: ApiUrlSource,
    env_token: Option<&str>,
    dirs: impl FnOnce() -> Result<TokenDirs, ConfigError>,
) -> Result<Option<String>, ConfigError> {
    if let Some(token) = env_token.and_then(non_empty) {
        return Ok(Some(token));
    }
    if url_source == ApiUrlSource::Override {
        return Ok(None);
    }
    let dirs = dirs()?;
    if let Some(path) = &cli.api.token_file {
        let path = match path.strip_prefix("~") {
            Ok(rest) => dirs.home_dir.join(rest),
            Err(_) => dirs.config_dir.join(path),
        };
        return read_token_file(&path);
    }
    let default_path = dirs.config_dir.join("secrets/cli-token");
    if default_path.exists() {
        return read_token_file(&default_path);
    }
    Ok(None)
}

fn non_empty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn read_token_file(path: &Path) -> Result<Option<String>, ConfigError> {
    std::fs::read_to_string(path)
        .map(|content| non_empty(&content))
        .map_err(|e| ConfigError::PathError {
            message: format!("cannot read the API token file: {e}"),
            path: path.to_path_buf(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory with `home/` and `config/secrets/cli-token` holding `admin-key`.
    fn fixture(name: &str) -> TokenDirs {
        let root =
            std::env::temp_dir().join(format!("malbox-cli-token-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dirs = TokenDirs {
            config_dir: root.join("config"),
            home_dir: root.join("home"),
        };
        std::fs::create_dir_all(dirs.config_dir.join("secrets")).unwrap();
        std::fs::create_dir_all(&dirs.home_dir).unwrap();
        std::fs::write(dirs.config_dir.join("secrets/cli-token"), "admin-key\n").unwrap();
        dirs
    }

    fn config_with_token_file(path: &str) -> CliConfig {
        let mut cli = CliConfig::default();
        cli.api.token_file = Some(PathBuf::from(path));
        cli
    }

    #[test]
    fn token_file_expands_tilde_to_home() {
        let dirs = fixture("tilde");
        std::fs::write(dirs.home_dir.join("key"), " user-key \n").unwrap();
        let token = resolve_api_token(
            &config_with_token_file("~/key"),
            ApiUrlSource::ConfigFile,
            None,
            || Ok(dirs),
        )
        .unwrap();
        assert_eq!(token.as_deref(), Some("user-key"));
    }

    #[test]
    fn whitespace_only_token_file_is_no_token() {
        let dirs = fixture("empty");
        std::fs::write(dirs.config_dir.join("key"), " \n").unwrap();
        let token = resolve_api_token(
            &config_with_token_file("key"),
            ApiUrlSource::ConfigFile,
            Some("  "),
            || Ok(dirs),
        )
        .unwrap();
        assert_eq!(token, None);
    }

    #[test]
    fn url_override_ignores_token_files() {
        let dirs = fixture("override");
        let cli = CliConfig::default();
        let token = resolve_api_token(&cli, ApiUrlSource::Override, None, || Ok(dirs)).unwrap();
        assert_eq!(token, None);

        let dirs = fixture("override-env");
        let token =
            resolve_api_token(&cli, ApiUrlSource::Override, Some("env-key"), || Ok(dirs)).unwrap();
        assert_eq!(token.as_deref(), Some("env-key"));
    }

    #[test]
    fn config_url_falls_back_to_default_token_file() {
        let dirs = fixture("default");
        let token = resolve_api_token(
            &CliConfig::default(),
            ApiUrlSource::ConfigFile,
            None,
            || Ok(dirs),
        )
        .unwrap();
        assert_eq!(token.as_deref(), Some("admin-key"));
    }
}
