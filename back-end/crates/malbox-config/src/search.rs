use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Which engine serves `/v1/search`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum SearchBackendKind {
    /// Queries run directly against `PostgreSQL`; no extra service.
    #[default]
    Postgres,
    /// An `OpenSearch` cluster holds derived search indices.
    Opensearch,
}

impl SearchBackendKind {
    /// Lowercase name as written in `malbox.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Opensearch => "opensearch",
        }
    }
}

/// The `[search]` section.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct SearchConfig {
    /// Search engine; defaults to `PostgreSQL`.
    pub backend: SearchBackendKind,
    /// `PostgreSQL` backend settings.
    pub postgres: PostgresSearchConfig,
    /// `OpenSearch` settings; required when `backend = "opensearch"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opensearch: Option<OpenSearchConfig>,
}

/// The `[search.postgres]` section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PostgresSearchConfig {
    /// Facet counts and histograms cover this many recent days.
    pub facet_window_days: u32,
}

impl Default for PostgresSearchConfig {
    fn default() -> Self {
        Self {
            facet_window_days: 90,
        }
    }
}

/// The `[search.opensearch]` section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenSearchConfig {
    /// Node or load-balancer URL, e.g. `https://localhost:9200`.
    pub url: String,
    /// Basic-auth username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// File holding the basic-auth password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
    /// PEM CA certificate used to verify the cluster; system roots otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<PathBuf>,
    /// Prefix of the index names (`{prefix}-samples`, ...); defaults to `malbox`.
    #[serde(default = "default_index_prefix")]
    pub index_prefix: String,
    /// Primary shards per index; defaults to 1.
    #[serde(default = "one")]
    pub shards: u32,
    /// Replicas per shard; defaults to 0.
    #[serde(default)]
    pub replicas: u32,
}

fn default_index_prefix() -> String {
    "malbox".to_string()
}

fn one() -> u32 {
    1
}

fn invalid(field: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::InvalidValue {
        field: field.into(),
        message: message.into(),
    }
}

/// Checks the `[search]` section for consistency.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidValue`] when `facet_window_days` is outside 1..=3650,
/// `backend = "opensearch"` has no `[search.opensearch]`, the URL is not an http(s)
/// URL, a password file is set without a username, the index prefix is not
/// `^[a-z0-9][a-z0-9_-]{0,63}$`, or `shards` is zero.
pub fn validate_search(cfg: &SearchConfig) -> Result<(), ConfigError> {
    if !(1..=3650).contains(&cfg.postgres.facet_window_days) {
        return Err(invalid(
            "search.postgres.facet_window_days",
            "must be between 1 and 3650",
        ));
    }
    let os = match (cfg.backend, &cfg.opensearch) {
        (SearchBackendKind::Opensearch, None) => {
            return Err(invalid(
                "search.opensearch",
                "required when backend = \"opensearch\"",
            ));
        }
        (_, Some(os)) => os,
        (_, None) => return Ok(()),
    };
    match url::Url::parse(&os.url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => {}
        Ok(_) => return Err(invalid("search.opensearch.url", "must be an http(s) URL")),
        Err(e) => return Err(invalid("search.opensearch.url", e.to_string())),
    }
    if os.password_file.is_some() && os.username.is_none() {
        return Err(invalid(
            "search.opensearch.password_file",
            "requires username",
        ));
    }
    let prefix_ok = regex::Regex::new(r"^[a-z0-9][a-z0-9_-]{0,63}$")
        .map_err(|e| ConfigError::Internal(e.to_string()))?
        .is_match(&os.index_prefix);
    if !prefix_ok {
        return Err(invalid(
            "search.opensearch.index_prefix",
            "use lowercase letters, digits, `_` and `-`, starting with a letter or digit, at most 64 characters",
        ));
    }
    if os.shards == 0 {
        return Err(invalid("search.opensearch.shards", "must be at least 1"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os() -> OpenSearchConfig {
        OpenSearchConfig {
            url: "http://127.0.0.1:9200".into(),
            username: None,
            password_file: None,
            ca_cert: None,
            index_prefix: default_index_prefix(),
            shards: 1,
            replicas: 0,
        }
    }

    fn with_os(os: OpenSearchConfig) -> SearchConfig {
        SearchConfig {
            backend: SearchBackendKind::Opensearch,
            opensearch: Some(os),
            ..Default::default()
        }
    }

    #[test]
    fn default_is_valid() {
        validate_search(&SearchConfig::default()).unwrap();
        validate_search(&with_os(os())).unwrap();
    }

    #[test]
    fn rejects_opensearch_without_section() {
        let cfg = SearchConfig {
            backend: SearchBackendKind::Opensearch,
            ..Default::default()
        };
        assert!(validate_search(&cfg).is_err());
    }

    #[test]
    fn rejects_bad_prefix() {
        for prefix in ["Malbox", "-x", "", "a.b"] {
            let mut c = os();
            c.index_prefix = prefix.into();
            assert!(validate_search(&with_os(c)).is_err(), "{prefix}");
        }
    }

    #[test]
    fn rejects_password_file_without_username() {
        let mut c = os();
        c.password_file = Some("/tmp/pw".into());
        assert!(validate_search(&with_os(c)).is_err());
    }

    #[test]
    fn rejects_bad_url_and_window() {
        let mut c = os();
        c.url = "ftp://x".into();
        assert!(validate_search(&with_os(c)).is_err());
        let mut cfg = SearchConfig::default();
        cfg.postgres.facet_window_days = 0;
        assert!(validate_search(&cfg).is_err());
    }

    #[test]
    fn partial_section_uses_defaults() {
        let cfg: SearchConfig = toml::from_str(
            "backend = \"opensearch\"\n[opensearch]\nurl = \"https://os.example:9200\"\n",
        )
        .unwrap();
        let os = cfg.opensearch.as_ref().unwrap();
        assert_eq!(os.index_prefix, "malbox");
        assert_eq!(os.shards, 1);
        assert_eq!(os.replicas, 0);
        assert_eq!(cfg.postgres.facet_window_days, 90);
        validate_search(&cfg).unwrap();
    }

    #[test]
    fn rejects_unknown_key() {
        assert!(toml::from_str::<SearchConfig>("bogus = 1").is_err());
        assert!(toml::from_str::<SearchConfig>("[postgres]\nbogus = 1").is_err());
        assert!(
            toml::from_str::<SearchConfig>("[opensearch]\nurl = \"http://x\"\nbogus = 1").is_err()
        );
    }
}
