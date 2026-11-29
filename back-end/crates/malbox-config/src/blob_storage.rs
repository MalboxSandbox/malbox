use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Where samples, artifacts and plugin reports are stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum StorageBackendKind {
    /// Files under the daemon's data directory.
    #[default]
    Local,
    /// An S3-compatible object store.
    S3,
}

/// The `[storage]` section: blob store for samples, artifacts and reports.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct StorageConfig {
    /// Which backend holds the blobs; defaults to local disk.
    pub backend: StorageBackendKind,
    /// S3 settings; required when `backend = "s3"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3: Option<S3StorageConfig>,
}

/// The `[storage.s3]` section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3StorageConfig {
    /// Bucket name.
    pub bucket: String,
    /// Custom endpoint URL (`MinIO`, Ceph, ...); `None` targets AWS S3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Region; defaults to `us-east-1`.
    #[serde(default = "default_region")]
    pub region: String,
    /// Access key ID. When unset (together with the secret file), credentials
    /// come from the AWS environment or instance metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<String>,
    /// File holding the secret access key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_access_key_file: Option<PathBuf>,
    /// Key prefix inside the bucket; empty for none.
    #[serde(default)]
    pub prefix: String,
    /// Permit plain `http://` endpoints.
    #[serde(default)]
    pub allow_http: bool,
    /// Use virtual-hosted-style requests instead of path-style.
    #[serde(default)]
    pub virtual_hosted_style: bool,
    /// Size limit of the local cache of materialized blobs, in bytes.
    #[serde(default = "default_cache_max_bytes")]
    pub cache_max_bytes: u64,
}

const GIB: u64 = 1024 * 1024 * 1024;

fn default_region() -> String {
    "us-east-1".to_string()
}

fn default_cache_max_bytes() -> u64 {
    10 * GIB
}

fn invalid(field: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::InvalidValue {
        field: field.into(),
        message: message.into(),
    }
}

/// Checks the `[storage]` section for consistency.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidValue`] when `backend = "s3"` has no `[storage.s3]`,
/// the bucket is empty, only one of key ID / secret file is set, the endpoint is not
/// an `http(s)://` URL, an `http://` endpoint lacks `allow_http`, or the cache limit is
/// below 1 GiB.
pub fn validate_storage(cfg: &StorageConfig) -> Result<(), ConfigError> {
    let s3 = match (&cfg.backend, &cfg.s3) {
        (StorageBackendKind::S3, None) => {
            return Err(invalid("storage.s3", "required when backend = \"s3\""));
        }
        (_, Some(s3)) => s3,
        (_, None) => return Ok(()),
    };
    if s3.bucket.trim().is_empty() {
        return Err(invalid("storage.s3.bucket", "must not be empty"));
    }
    if s3.access_key_id.is_some() != s3.secret_access_key_file.is_some() {
        return Err(invalid(
            "storage.s3.access_key_id",
            "access_key_id and secret_access_key_file must be set together",
        ));
    }
    if let Some(endpoint) = &s3.endpoint {
        if endpoint.starts_with("http://") {
            if !s3.allow_http {
                return Err(invalid(
                    "storage.s3.endpoint",
                    "http:// endpoints require allow_http = true",
                ));
            }
        } else if !endpoint.starts_with("https://") {
            return Err(invalid(
                "storage.s3.endpoint",
                "must start with http:// or https://",
            ));
        }
    }
    if s3.cache_max_bytes < GIB {
        return Err(invalid(
            "storage.s3.cache_max_bytes",
            "must be at least 1 GiB",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s3() -> S3StorageConfig {
        S3StorageConfig {
            bucket: "b".into(),
            endpoint: None,
            region: default_region(),
            access_key_id: None,
            secret_access_key_file: None,
            prefix: String::new(),
            allow_http: false,
            virtual_hosted_style: false,
            cache_max_bytes: default_cache_max_bytes(),
        }
    }

    fn with_s3(s3: S3StorageConfig) -> StorageConfig {
        StorageConfig {
            backend: StorageBackendKind::S3,
            s3: Some(s3),
        }
    }

    #[test]
    fn default_is_valid() {
        validate_storage(&StorageConfig::default()).unwrap();
        validate_storage(&with_s3(s3())).unwrap();
    }

    #[test]
    fn rejects_s3_backend_without_section() {
        let cfg = StorageConfig {
            backend: StorageBackendKind::S3,
            s3: None,
        };
        assert!(validate_storage(&cfg).is_err());
    }

    #[test]
    fn rejects_key_id_without_secret_file() {
        let mut c = s3();
        c.access_key_id = Some("id".into());
        assert!(validate_storage(&with_s3(c)).is_err());
    }

    #[test]
    fn rejects_http_endpoint_without_allow_http() {
        let mut c = s3();
        c.endpoint = Some("http://127.0.0.1:9000".into());
        assert!(validate_storage(&with_s3(c.clone())).is_err());
        c.allow_http = true;
        validate_storage(&with_s3(c)).unwrap();
    }

    #[test]
    fn rejects_small_cache() {
        let mut c = s3();
        c.cache_max_bytes = 1024;
        assert!(validate_storage(&with_s3(c)).is_err());
    }

    #[test]
    fn rejects_unknown_key() {
        assert!(toml::from_str::<StorageConfig>("bogus = 1").is_err());
        assert!(toml::from_str::<StorageConfig>("[s3]\nbucket = \"b\"\nbogus = 1").is_err());
    }

    #[test]
    fn partial_s3_section_uses_defaults() {
        let cfg: StorageConfig =
            toml::from_str("backend = \"s3\"\n[s3]\nbucket = \"b\"\n").unwrap();
        let s3 = cfg.s3.as_ref().unwrap();
        assert_eq!(cfg.backend, StorageBackendKind::S3);
        assert_eq!(s3.region, "us-east-1");
        assert_eq!(s3.prefix, "");
        assert!(!s3.allow_http);
        assert!(!s3.virtual_hosted_style);
        assert_eq!(s3.cache_max_bytes, 10 * GIB);
        validate_storage(&cfg).unwrap();
    }
}
