use crate::error::{InstallError, Step, StepCtx};
use crate::manifest::{SearchManifest, StorageManifest};
use crate::progress::ProgressObserver;
use malbox_config::core::{DATABASE_NAME, DatabaseConfig};
use malbox_config::{
    CliConfig, Config, Environment, OpenSearchConfig, PathConfig, S3StorageConfig,
    SearchBackendKind, SearchConfig, StorageBackendKind, StorageConfig,
};
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Writes the default daemon `malbox.toml` (and CLI config) into `config_dir`, returning
/// the daemon config path.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when paths cannot be resolved, the config cannot
/// be serialized, or files cannot be written.
pub async fn execute(
    config_dir: &Path,
    providers: &[String],
    postgres_url: &str,
    web_dir: &Path,
    search: &SearchConfig,
    storage: &StorageConfig,
    observer: &dyn ProgressObserver,
) -> crate::Result<PathBuf> {
    observer.step_started("Generating default configuration");

    tokio::fs::create_dir_all(config_dir).await?;

    let config_path = config_dir.join("malbox.toml");

    if config_path.exists() {
        observer.build_output("Keeping existing configuration");
        observer.step_completed(
            "Generating default configuration",
            "existing config preserved",
        );
        return Ok(config_path);
    }

    let paths = PathConfig::new().step_ctx(Step::Config, "failed to resolve XDG paths")?;
    let mut config = Config::with_defaults(paths);
    config.general.environment = Environment::Production;
    config.http.web_dir = Some(web_dir.display().to_string());
    config.http.cors_origins.clear();
    config.database = database_config(postgres_url)?;
    config.providers.enabled = providers.to_vec();
    config.providers.default = providers.first().cloned();
    config.search = search.clone();
    config.storage = storage.clone();

    let config_toml =
        toml::to_string_pretty(&config).step_ctx(Step::Config, "failed to serialize config")?;
    tokio::fs::write(&config_path, config_toml)
        .await
        .step_ctx(Step::Config, "failed to write config")?;

    let cli_config_path = config_dir.join("cli.toml");
    if !cli_config_path.exists() {
        let cli_toml = toml::to_string_pretty(&CliConfig::default())
            .step_ctx(Step::Config, "failed to serialize CLI config")?;
        tokio::fs::write(&cli_config_path, cli_toml).await?;
    }

    observer.step_completed("Generating default configuration", "");
    Ok(config_path)
}

/// Builds the `[search]` section for the search choice recorded in a manifest.
#[must_use]
pub fn search_config_from(m: &SearchManifest) -> SearchConfig {
    match m.strategy.as_str() {
        "existing" | "setup" => SearchConfig {
            backend: SearchBackendKind::Opensearch,
            opensearch: Some(OpenSearchConfig {
                url: m
                    .url
                    .clone()
                    .unwrap_or_else(|| super::opensearch::OPENSEARCH_LOCAL_URL.to_string()),
                username: m.username.clone(),
                password_file: m.password_file.clone(),
                ca_cert: m.ca_cert.clone(),
                index_prefix: "malbox".to_string(),
                shards: 1,
                replicas: 0,
            }),
            ..SearchConfig::default()
        },
        _ => SearchConfig::default(),
    }
}

/// Builds the `[storage]` section for the storage choice recorded in a manifest.
#[must_use]
pub fn storage_config_from(m: &StorageManifest) -> StorageConfig {
    match m.backend.as_str() {
        "s3" => StorageConfig {
            backend: StorageBackendKind::S3,
            s3: Some(S3StorageConfig {
                bucket: m.bucket.clone().unwrap_or_default(),
                endpoint: m.endpoint.clone(),
                region: m.region.clone().unwrap_or_else(|| "us-east-1".to_string()),
                access_key_id: m.access_key_id.clone(),
                secret_access_key_file: m.secret_access_key_file.clone(),
                prefix: String::new(),
                allow_http: m.allow_http,
                virtual_hosted_style: false,
                cache_max_bytes: 10 * 1024 * 1024 * 1024,
            }),
        },
        _ => StorageConfig::default(),
    }
}

/// Points `[search]` in the daemon config at `path` to the search choice in
/// `m`. The backend and connection settings come from the manifest; tuning
/// already in the file (index prefix, shards, replicas, `[search.postgres]`)
/// is kept, as are comments and the rest of the file.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when the file cannot be read, parsed,
/// or written, or its current `[search]` section is invalid.
pub fn write_search_section(path: &Path, m: &SearchManifest) -> crate::Result<()> {
    let content = read_config(path)?;
    let existing: SearchConfig = current_section(path, &content, "search")?;
    let mut search = search_config_from(m);
    search.postgres = existing.postgres;
    if let (Some(new), Some(old)) = (search.opensearch.as_mut(), existing.opensearch) {
        new.index_prefix = old.index_prefix;
        new.shards = old.shards;
        new.replicas = old.replicas;
    }
    write_config_section(path, &content, "search", &search)
}

/// Points `[storage]` in the daemon config at `path` to the storage choice in
/// `m`. The backend, bucket, endpoint, region and credentials come from the
/// manifest; tuning already in the file (key prefix, virtual-hosted style,
/// cache size) is kept, as are comments and the rest of the file.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when the file cannot be read, parsed,
/// or written, or its current `[storage]` section is invalid.
pub fn write_storage_section(path: &Path, m: &StorageManifest) -> crate::Result<()> {
    let content = read_config(path)?;
    let existing: StorageConfig = current_section(path, &content, "storage")?;
    let mut storage = storage_config_from(m);
    if let (Some(new), Some(old)) = (storage.s3.as_mut(), existing.s3) {
        new.prefix = old.prefix;
        new.virtual_hosted_style = old.virtual_hosted_style;
        new.cache_max_bytes = old.cache_max_bytes;
    }
    write_config_section(path, &content, "storage", &storage)
}

fn read_config(path: &Path) -> crate::Result<String> {
    std::fs::read_to_string(path)
        .step_ctx(Step::Config, &format!("failed to read {}", path.display()))
}

/// Deserializes the top-level table `name` of `content`; defaults when absent.
fn current_section<T: serde::de::DeserializeOwned + Default>(
    path: &Path,
    content: &str,
    name: &str,
) -> crate::Result<T> {
    let mut doc = toml::from_str::<toml::Table>(content)
        .step_ctx(Step::Config, &format!("failed to parse {}", path.display()))?;
    doc.remove(name).map_or_else(
        || Ok(T::default()),
        |section| {
            section.try_into().step_ctx(
                Step::Config,
                &format!("invalid [{name}] in {}", path.display()),
            )
        },
    )
}

/// Merges the serialized `value` into the top-level table `name` of
/// `content` and atomically writes the result to `path`. Keys and comments
/// of the existing section are updated in place; keys `value` lacks are
/// dropped, since every section field is known and carried in `value`.
fn write_config_section(
    path: &Path,
    content: &str,
    name: &str,
    value: &impl serde::Serialize,
) -> crate::Result<()> {
    let mut doc = content
        .parse::<toml_edit::DocumentMut>()
        .step_ctx(Step::Config, &format!("failed to parse {}", path.display()))?;
    let mut table = toml::to_string(value)
        .step_ctx(Step::Config, &format!("failed to serialize [{name}]"))?
        .parse::<toml_edit::DocumentMut>()
        .step_ctx(Step::Config, &format!("failed to render [{name}]"))?
        .as_table()
        .clone();
    clear_positions(&mut table);
    match doc.get_mut(name) {
        Some(toml_edit::Item::Table(existing)) => merge_table(existing, &table),
        _ => doc[name] = toml_edit::Item::Table(table),
    }
    write_atomic(path, &doc.to_string())
}

/// Updates `dst` to hold exactly the keys of `src`, keeping the decor
/// (comments, whitespace) of entries that already exist.
fn merge_table(dst: &mut toml_edit::Table, src: &toml_edit::Table) {
    dst.retain(|key, _| src.contains_key(key));
    for (key, item) in src {
        match (dst.get_mut(key), item) {
            (Some(toml_edit::Item::Table(d)), toml_edit::Item::Table(s)) => merge_table(d, s),
            (Some(toml_edit::Item::Value(d)), toml_edit::Item::Value(s)) => {
                let decor = d.decor().clone();
                *d = s.clone();
                *d.decor_mut() = decor;
            }
            (Some(slot), _) => *slot = item.clone(),
            (None, _) => {
                dst.insert(key, item.clone());
            }
        }
    }
}

/// Drops document positions taken from the scratch document so inserted
/// tables render next to their parent instead of at foreign offsets.
fn clear_positions(table: &mut toml_edit::Table) {
    table.set_position(None);
    for (_, item) in table.iter_mut() {
        if let toml_edit::Item::Table(t) = item {
            clear_positions(t);
        }
    }
}

/// Replaces `path` with `content` via a temp file in the same directory,
/// keeping the original file's permissions (and following a symlink).
fn write_atomic(path: &Path, content: &str) -> crate::Result<()> {
    let what = format!("failed to write {}", path.display());
    let target = std::fs::canonicalize(path).step_ctx(Step::Config, &what)?;
    let permissions = std::fs::metadata(&target)
        .step_ctx(Step::Config, &what)?
        .permissions();
    let dir = target.parent().unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir).step_ctx(Step::Config, &what)?;
    tmp.write_all(content.as_bytes())
        .step_ctx(Step::Config, &what)?;
    tmp.as_file()
        .set_permissions(permissions)
        .step_ctx(Step::Config, &what)?;
    tmp.as_file().sync_all().step_ctx(Step::Config, &what)?;
    tmp.persist(&target)
        .map_err(|e| e.error)
        .step_ctx(Step::Config, &what)?;
    Ok(())
}

fn database_config(url: &str) -> crate::Result<DatabaseConfig> {
    let parsed = url::Url::parse(url).map_err(|e| invalid_url(url, &e.to_string()))?;

    if !matches!(parsed.scheme(), "postgres" | "postgresql") {
        return Err(invalid_url(url, "expected a postgres:// URL"));
    }
    if parsed.query().is_some() {
        return Err(invalid_url(
            url,
            "query parameters are not supported; TLS is negotiated automatically",
        ));
    }
    let path = parsed.path().trim_start_matches('/');
    if !path.is_empty() && path != DATABASE_NAME {
        return Err(invalid_url(
            url,
            &format!(
                "the database name is not configurable; the daemon always uses \
                 \"{DATABASE_NAME}\" - drop the '/{path}' suffix"
            ),
        ));
    }

    let mut database = DatabaseConfig::default();
    if let Some(host) = parsed.host_str() {
        database.host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
    }
    if let Some(port) = parsed.port() {
        database.port = port;
    }
    if !parsed.username().is_empty() {
        database.user = Some(parsed.username().to_string());
    }
    database.password = parsed.password().map(str::to_string);

    Ok(database)
}

fn invalid_url(url: &str, reason: &str) -> InstallError {
    InstallError::StepFailed {
        step: Step::Config,
        message: format!("invalid PostgreSQL URL '{url}': {reason}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_config_section_merges_and_keeps_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("malbox.toml");
        let content = "# keep me\n[http]\nport = 8080\n\n[search]\nbackend = \"opensearch\" # engine\n\n[search.opensearch]\nurl = \"http://x:9200\"\nusername = \"old\"\n";
        std::fs::write(&path, content).unwrap();

        write_config_section(&path, content, "search", &SearchConfig::default()).unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.contains("# keep me"));
        assert!(written.contains("port = 8080"));
        assert!(written.contains("# engine"));
        assert!(!written.contains("username"));
        let parsed: toml::Table = written.parse().unwrap();
        assert_eq!(parsed["search"]["backend"].as_str(), Some("postgres"));
        assert_eq!(
            parsed["search"]["postgres"]["facet_window_days"].as_integer(),
            Some(90)
        );
        assert!(parsed["search"].get("opensearch").is_none());
    }
}
