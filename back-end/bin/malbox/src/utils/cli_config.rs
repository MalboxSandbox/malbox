//! Edits of `cli.toml` made by `malbox auth login` and `logout`.

use crate::api::is_loopback;
use crate::error::{CliError, Result};
use malbox_config::storage::PathConfig;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use toml_edit::{DocumentMut, Item, Table, value};

/// Where login stores the key, relative to the config directory. Not
/// `cli-token`: that file is the local daemon's administrator key.
const KEY_FILE: &str = "secrets/api-key";

/// `cli.toml` with its comments and formatting.
#[derive(Debug)]
pub(crate) struct CliConfigEdit {
    config_dir: PathBuf,
    doc: DocumentMut,
}

/// What [`CliConfigEdit::log_out`] did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LoggedOut {
    /// Whether login had saved a key.
    pub removed_key: bool,
    /// The remote daemon that is no longer the default.
    pub forgotten_url: Option<String>,
}

impl CliConfigEdit {
    /// Loads `cli.toml`, or starts an empty one.
    pub(crate) fn load() -> Result<Self> {
        Self::load_from(PathConfig::new()?.config_dir)
    }

    fn load_from(config_dir: PathBuf) -> Result<Self> {
        let path = config_dir.join("cli.toml");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(source) => return Err(file_error(&path, source)),
        };
        let doc = text.parse().map_err(|e: toml_edit::TomlError| {
            CliError::CommandFailed(format!("{}: {e}", path.display()))
        })?;
        Ok(Self { config_dir, doc })
    }

    /// Stores `token` in a file only the user can read and makes it and `url`
    /// the default. Returns the key's path.
    pub(crate) fn log_in(mut self, url: &str, token: &str) -> Result<PathBuf> {
        let key_path = self.config_dir.join(KEY_FILE);
        write_private(&key_path, token).map_err(|e| file_error(&key_path, e))?;
        let api = self.api()?;
        api["url"] = value(url);
        api["token_file"] = value(KEY_FILE);
        self.save()?;
        Ok(key_path)
    }

    /// Removes the key [`Self::log_in`] saved.
    ///
    /// A remote URL goes with it: without a key file, the CLI falls back to
    /// the local daemon's administrator key, which must not reach another host.
    pub(crate) fn log_out(mut self) -> Result<LoggedOut> {
        let key_path = self.config_dir.join(KEY_FILE);
        let api = self.api()?;
        let removed_key = api.get("token_file").and_then(Item::as_str) == Some(KEY_FILE);
        let mut forgotten_url = None;
        if removed_key {
            api.remove("token_file");
            let url = api.get("url").and_then(Item::as_str).map(str::to_owned);
            if let Some(url) =
                url.filter(|url| !reqwest::Url::parse(url).is_ok_and(|url| is_loopback(&url)))
            {
                api.remove("url");
                forgotten_url = Some(url);
            }
            self.save()?;
            match fs::remove_file(&key_path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(file_error(&key_path, e));
                }
                _ => {}
            }
        }
        Ok(LoggedOut {
            removed_key,
            forgotten_url,
        })
    }

    fn api(&mut self) -> Result<&mut Table> {
        self.doc
            .entry("api")
            .or_insert_with(|| Item::Table(Table::new()))
            .as_table_mut()
            .ok_or_else(|| CliError::CommandFailed("cli.toml: api is not a table".into()))
    }

    fn save(&self) -> Result<()> {
        let path = self.config_dir.join("cli.toml");
        fs::create_dir_all(&self.config_dir)
            .and_then(|()| fs::write(&path, self.doc.to_string()))
            .map_err(|e| file_error(&path, e))
    }
}

fn file_error(path: &Path, source: std::io::Error) -> CliError {
    CliError::File {
        path: path.display().to_string(),
        source,
    }
}

/// Atomically replaces `path` with a file only the user can read.
fn write_private(path: &Path, content: &str) -> std::io::Result<()> {
    let staged = path.with_extension("new");
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&staged)?;
    // `mode` applies only on creation; tighten a leftover file too.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    fs::rename(staged, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edit(dir: &tempfile::TempDir) -> CliConfigEdit {
        CliConfigEdit::load_from(dir.path().to_path_buf()).unwrap()
    }

    #[test]
    fn login_saves_a_private_key_and_keeps_comments() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("cli.toml");
        fs::write(&config, "# mine\n[api]\nurl = \"http://127.0.0.1:8080\"\n").unwrap();
        let key = edit(&dir)
            .log_in("https://malbox.example.com", "mbx_secret")
            .unwrap();

        assert_eq!(fs::read_to_string(&key).unwrap(), "mbx_secret");
        let mode = fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let text = fs::read_to_string(&config).unwrap();
        assert!(text.starts_with("# mine\n"), "{text}");
        assert!(!text.contains("mbx_secret"), "{text}");
        let parsed: malbox_config::CliConfig = toml::from_str(&text).unwrap();
        assert_eq!(parsed.api.url, "https://malbox.example.com");
        assert_eq!(parsed.api.token_file.as_deref(), Some(Path::new(KEY_FILE)));
    }

    #[test]
    fn logout_forgets_a_remote_daemon_but_not_a_local_one() {
        for (url, forgotten) in [
            ("https://malbox.example.com", true),
            ("http://127.0.0.1:9000", false),
            ("http://[::1]:9000", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let key = edit(&dir).log_in(url, "mbx_secret").unwrap();
            let outcome = edit(&dir).log_out().unwrap();
            assert!(outcome.removed_key, "{url}");
            assert_eq!(outcome.forgotten_url.is_some(), forgotten, "{url}");
            assert!(!key.exists(), "{url}");
            let text = fs::read_to_string(dir.path().join("cli.toml")).unwrap();
            let parsed: malbox_config::CliConfig = toml::from_str(&text).unwrap();
            assert_eq!(parsed.api.token_file, None);
            assert_eq!(parsed.api.url == url, !forgotten, "{text}");
        }
    }

    #[test]
    fn logout_leaves_a_key_file_it_did_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let text = "[api]\nurl = \"https://h\"\ntoken_file = \"~/key\"\n";
        fs::write(dir.path().join("cli.toml"), text).unwrap();
        assert!(!edit(&dir).log_out().unwrap().removed_key);
        assert_eq!(
            fs::read_to_string(dir.path().join("cli.toml")).unwrap(),
            text
        );
    }
}
