use crate::github::Channel;
use crate::manifest::StorageManifest;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Everything the installer needs to know to perform a fresh install.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallConfig {
    /// Virtualization providers enabled in the generated daemon config
    /// (e.g. "libvirt").
    pub providers: Vec<String>,
    /// Machine provisioners compiled into the daemon (e.g. "ansible").
    pub provisioners: Vec<String>,
    /// Cargo feature set the daemon binaries carry. Recorded in the manifest
    /// so upgrades can replay a from-source build with identical features.
    pub features: Vec<String>,
    /// Release channel this installation tracks.
    pub channel: Channel,
    /// Where the daemon binaries come from.
    pub daemon: DaemonSource,
    /// Where the front-end bundle comes from.
    pub frontend: FrontendSource,
    /// Which database to use.
    pub postgres: PostgresStrategy,
    /// Install and enable systemd user services.
    pub systemd: bool,
    /// Which search backend the daemon uses.
    pub search: SearchStrategy,
    /// Where samples and reports are stored.
    pub storage: StorageStrategy,
}

/// Origin of the daemon binaries.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DaemonSource {
    /// Download a prebuilt release archive.
    Prebuilt {
        /// Download URL of the release asset.
        url: String,
    },
    /// Build from the release source tarball with `InstallConfig::features`.
    Compile,
}

/// Origin of the front-end bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum FrontendSource {
    /// Download a prebuilt bundle.
    Prebuilt {
        /// Download URL of the release asset.
        url: String,
    },
    /// Build the bundle from the release source tarball.
    Compile,
}

/// How a service the installer manages itself is run.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ManagedRuntime {
    /// Installed and run directly on the host.
    Native,
    /// Run in a podman/docker container.
    Container,
}

impl ManagedRuntime {
    /// Manifest spelling: `native` or `container`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Container => "container",
        }
    }

    /// Parses the manifest spelling written by [`Self::as_str`].
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "native" => Some(Self::Native),
            "container" => Some(Self::Container),
            _ => None,
        }
    }
}

/// Which managed runtimes this host can offer for one service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeAvailability {
    /// The native runtime's prerequisites are present.
    pub native: bool,
    /// Detected container engine (`podman` preferred over `docker`).
    pub container_engine: Option<&'static str>,
}

impl RuntimeAvailability {
    /// Availability for a managed `PostgreSQL`: native needs `initdb`/`psql`.
    #[must_use]
    pub fn postgres() -> Self {
        Self {
            native: crate::steps::postgres::detect_setup_tools(),
            container_engine: crate::steps::container::detect_container_engine(),
        }
    }

    /// Availability for a managed `OpenSearch`: native needs a supported architecture.
    #[must_use]
    pub fn opensearch() -> Self {
        Self {
            native: crate::steps::opensearch::native_supported(),
            container_engine: crate::steps::container::detect_container_engine(),
        }
    }

    /// Preferred runtime: native when available, else container, else none.
    #[must_use]
    pub fn default_runtime(self) -> Option<ManagedRuntime> {
        if self.native {
            Some(ManagedRuntime::Native)
        } else if self.container_engine.is_some() {
            Some(ManagedRuntime::Container)
        } else {
            None
        }
    }

    /// Whether `runtime` can be offered on this host.
    #[must_use]
    pub fn offers(self, runtime: ManagedRuntime) -> bool {
        match runtime {
            ManagedRuntime::Native => self.native,
            ManagedRuntime::Container => self.container_engine.is_some(),
        }
    }
}

/// How the daemon's `PostgreSQL` database is provided.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PostgresStrategy {
    /// Use an existing server.
    Existing {
        /// Connection URL of the server.
        url: String,
    },
    /// Provision a managed local server.
    Setup {
        /// Whether the server runs natively or in a container.
        runtime: ManagedRuntime,
    },
}

/// How the daemon's search backend is provided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SearchStrategy {
    /// Built-in `PostgreSQL` search; no extra service.
    Postgres,
    /// Use an existing `OpenSearch` cluster.
    Existing {
        /// Base URL of the cluster.
        url: String,
        /// Basic-auth user name.
        username: Option<String>,
        /// File holding the basic-auth password.
        password_file: Option<PathBuf>,
        /// PEM CA certificate used to verify the cluster.
        ca_cert: Option<PathBuf>,
    },
    /// Run a managed local `OpenSearch` instance.
    Setup {
        /// Whether the instance runs natively or in a container.
        runtime: ManagedRuntime,
    },
}

/// Where the daemon stores sample and report blobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum StorageStrategy {
    /// Local disk under the data directory.
    Local,
    /// An S3-compatible bucket.
    S3 {
        /// Bucket name.
        bucket: String,
        /// Custom endpoint URL; `None` means AWS S3.
        endpoint: Option<String>,
        /// Bucket region.
        region: String,
        /// Access key id; `None` uses AWS environment/instance credentials.
        access_key_id: Option<String>,
        /// File holding the secret access key.
        secret_access_key_file: Option<PathBuf>,
        /// Permit a plain-HTTP endpoint.
        allow_http: bool,
    },
}

/// Reconstructs the storage choice recorded in a manifest.
#[must_use]
pub fn storage_strategy_from(m: &StorageManifest) -> StorageStrategy {
    match m.backend.as_str() {
        "s3" => StorageStrategy::S3 {
            bucket: m.bucket.clone().unwrap_or_default(),
            endpoint: m.endpoint.clone(),
            region: m.region.clone().unwrap_or_else(|| "us-east-1".to_string()),
            access_key_id: m.access_key_id.clone(),
            secret_access_key_file: m.secret_access_key_file.clone(),
            allow_http: m.allow_http,
        },
        _ => StorageStrategy::Local,
    }
}

/// Options controlling an upgrade.
#[derive(Debug, Clone)]
pub struct UpgradeConfig {
    /// Reinstall even when already on the latest version.
    pub force: bool,
    /// New install choices to apply; `None` keeps the manifest's.
    pub reconfigure: Option<InstallConfig>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_runtime_prefers_native_then_container() {
        let both = RuntimeAvailability {
            native: true,
            container_engine: Some("podman"),
        };
        assert_eq!(both.default_runtime(), Some(ManagedRuntime::Native));
        let container = RuntimeAvailability {
            native: false,
            container_engine: Some("docker"),
        };
        assert_eq!(container.default_runtime(), Some(ManagedRuntime::Container));
        assert!(!container.offers(ManagedRuntime::Native));
        let none = RuntimeAvailability {
            native: false,
            container_engine: None,
        };
        assert_eq!(none.default_runtime(), None);
    }

    #[test]
    fn runtime_round_trips_manifest_spelling() {
        for runtime in [ManagedRuntime::Native, ManagedRuntime::Container] {
            assert_eq!(ManagedRuntime::parse(runtime.as_str()), Some(runtime));
        }
        assert_eq!(ManagedRuntime::parse("vm"), None);
    }
}
