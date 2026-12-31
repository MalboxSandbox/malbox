//! Docker/Podman container provider for malbox.
//!
//! Runs Linux machines as containers through the Docker Engine API (Podman's
//! compat API works too). Snapshots are committed images, so a revert is a
//! container recreate that takes well under a second.
//!
//! Host requirements: rootful Docker or rootful Podman (rootless container
//! IPs are not reachable from the host). Only Linux machines are supported.
//!
//! With `[hardened]`, containers instead run on a rootless engine with no
//! network, a read-only root, no capabilities, the malbox seccomp profile and
//! hard limits (for untrusted tools).

use std::collections::HashMap;
use std::path::PathBuf;

use bollard::Docker;
use malbox_machinery::provider::TomlValue;
use malbox_machinery::{LinkMode, MachineId};

mod capabilities;
mod engine;
mod error;
/// Locked-down container specs for untrusted workloads.
pub mod hardened;
mod image;
mod network;
mod seccomp;
mod session;
mod spec;

pub use error::ContainerError;

use network::{NetworkSpec, Subnets};

/// Label marking containers and networks managed by malbox (value `"true"`).
pub(crate) const LABEL_MANAGED: &str = "malbox.managed";
/// Label carrying the machine id.
pub(crate) const LABEL_MACHINE: &str = "malbox.machine";
/// Label carrying the JSON [`spec::ContainerSpec`].
pub(crate) const LABEL_SPEC: &str = "malbox.spec";
/// Label carrying a snapshot's human-readable name.
pub(crate) const LABEL_SNAPSHOT_NAME: &str = "malbox.snapshot-name";

/// Repository for committed snapshot images.
pub(crate) const SNAPSHOT_REPO: &str = "malbox-snapshot";
/// Repository for loaded base image archives.
pub(crate) const BASE_REPO: &str = "malbox-base";

/// `inspect_image` with the engine's default options; names the type the
/// `None` stands for.
pub(crate) const NO_INSPECT_OPTIONS: Option<bollard::query_parameters::InspectImageOptions> = None;

/// Container provider (Docker/Podman Engine API).
pub struct ContainerProvider {
    /// Un-negotiated client built by [`ContainerProvider::new`].
    base: Docker,
    /// Version-negotiated client and hardened-mode state, created once the
    /// engine is checked and the network (if any) is ensured.
    ready: tokio::sync::OnceCell<Ready>,
    config: ContainerProviderConfig,
    /// Subnet of each link; `None` for hardened containers, which have no
    /// network.
    subnets: Option<Subnets>,
    /// Serialises IP allocation with container creation.
    alloc_lock: tokio::sync::Mutex<()>,
    /// Serialises image archive loading.
    image_lock: tokio::sync::Mutex<()>,
}

malbox_machinery::register_provider!(
    ContainerProvider,
    name = "container",
    capabilities = [Snapshot, GuestAccess, NetworkControl]
);

/// Which engine answers the Docker API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EngineKind {
    Docker,
    /// Podman's compatible API, which lacks Docker's bridge options.
    Podman,
}

/// The provider once its engine is reachable.
pub(crate) struct Ready {
    /// Version-negotiated client.
    pub(crate) docker: Docker,
    /// Seccomp profile of hardened containers; `None` outside hardened mode.
    pub(crate) seccomp_profile: Option<PathBuf>,
    pub(crate) engine: EngineKind,
    /// Link modes the engine can enforce.
    pub(crate) links: Vec<LinkMode>,
}

impl std::fmt::Debug for ContainerProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainerProvider")
            .field("config", &self.config)
            .field("subnets", &self.subnets)
            .finish_non_exhaustive()
    }
}

/// `[providers.container]` configuration.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerProviderConfig {
    /// Engine socket URL.
    #[serde(default = "default_socket")]
    pub socket: String,
    /// Bridge network machines attach to; created if missing.
    #[serde(default = "default_network")]
    pub network: String,
    /// IPv4 subnet of the network; machine IPs are assigned from it.
    #[serde(default = "default_subnet")]
    pub subnet: String,
    /// Subnet of machines on the closed link, of the same size as `subnet`;
    /// the block after it when unset.
    #[serde(default)]
    pub closed_subnet: Option<String>,
    /// Subnet of machines on the gateway link, of the same size as `subnet`;
    /// the second block after it when unset.
    #[serde(default)]
    pub gateway_subnet: Option<String>,
    /// Create the network as Docker `internal` (no egress).
    #[serde(default)]
    pub internal: bool,
    /// Default OCI runtime, e.g. `"runsc"`.
    #[serde(default)]
    pub runtime: Option<String>,
    /// Locked-down, network-less containers for untrusted tools (rootless
    /// engine only). `network`, the subnets and `internal` are ignored when
    /// set.
    #[serde(default)]
    pub hardened: Option<HardenedConfig>,
}

/// `[providers.container.hardened]` configuration.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct HardenedConfig {
    /// Directory the seccomp profile is written to; created if missing.
    pub seccomp_dir: PathBuf,
    /// Default process limit per container.
    #[serde(default = "default_pids")]
    pub pids: u32,
    /// Default `/tmp` tmpfs size in MiB.
    #[serde(default = "default_tmp_mb")]
    pub tmp_mb: u32,
}

/// Process limit of a hardened container when none is configured.
pub(crate) const DEFAULT_PIDS: u32 = 128;
/// `/tmp` size in MiB of a hardened container when none is configured.
pub(crate) const DEFAULT_TMP_MB: u32 = 512;

fn default_pids() -> u32 {
    DEFAULT_PIDS
}

fn default_tmp_mb() -> u32 {
    DEFAULT_TMP_MB
}

fn default_socket() -> String {
    "unix:///var/run/docker.sock".to_string()
}

fn default_network() -> String {
    "malbox".to_string()
}

fn default_subnet() -> String {
    "172.30.0.0/24".to_string()
}

/// Per-machine overrides from `[machines.provider_config]`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerOverrides {
    /// OCI runtime; overrides the provider default.
    pub runtime: Option<String>,
    /// Extra Linux capabilities.
    #[serde(default)]
    pub cap_add: Vec<String>,
    /// Full argv; replaces the default autostart command.
    pub command: Option<Vec<String>>,
    /// Registry image reference, pulled if missing; replaces `base_image`.
    pub image: Option<String>,
    /// `host:container[:opts]` bind mounts.
    #[serde(default)]
    pub binds: Vec<String>,
    /// Process limit; hardened only, defaults to `[hardened] pids`.
    pub pids: Option<u32>,
    /// `/tmp` size in MiB; hardened only, defaults to `[hardened] tmp_mb`.
    pub tmp_mb: Option<u32>,
}

impl ContainerProvider {
    /// Create the provider from its TOML configuration.
    ///
    /// Makes no engine calls; the client is version-negotiated on first use.
    ///
    /// # Errors
    ///
    /// Fails if `config` is not a valid `[providers.container]` table, its
    /// subnets are invalid, or the engine client cannot be constructed.
    pub fn new(config: &TomlValue) -> Result<Self, ContainerError> {
        let config: ContainerProviderConfig =
            malbox_machinery::provider::config::deserialize(config).map_err(|e| {
                ContainerError::Config(format!("invalid [providers.container]: {e}"))
            })?;

        if !config.socket.starts_with("unix://") {
            return Err(ContainerError::Config(
                "socket must be a unix:// URL".to_string(),
            ));
        }

        let subnets = match config.hardened {
            Some(_) => None,
            None => Some(Subnets::from_config(&config)?),
        };
        let base = Docker::connect_with_unix(&config.socket, 120, bollard::API_DEFAULT_VERSION)?;

        Ok(Self {
            base,
            ready: tokio::sync::OnceCell::new(),
            config,
            subnets,
            alloc_lock: tokio::sync::Mutex::new(()),
            image_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Engine client, negotiated to the server's API version, with the
    /// machine network in place.
    pub(crate) async fn docker(&self) -> Result<&Docker, ContainerError> {
        Ok(&self.ready().await?.docker)
    }

    /// The checked engine: negotiated client plus, in hardened mode, the
    /// seccomp profile; otherwise the machine network is ensured.
    pub(crate) async fn ready(&self) -> Result<&Ready, ContainerError> {
        self.ready
            .get_or_try_init(|| async {
                let docker = self.base.clone().negotiate_version().await?;
                let version = docker.version().await?;
                let engine = if version
                    .components
                    .iter()
                    .flatten()
                    .any(|c| c.name.contains("Podman"))
                {
                    EngineKind::Podman
                } else {
                    EngineKind::Docker
                };
                let links = if self.config.hardened.is_some() {
                    vec![LinkMode::Closed]
                } else {
                    engine_links(engine, version.api_version.as_deref())
                };
                let seccomp_profile = if let Some(hardened) = &self.config.hardened {
                    let info = crate::engine::Engine::from_docker(docker.clone())
                        .info()
                        .await?;
                    if !info.rootless {
                        return Err(ContainerError::Config(format!(
                            "hardened containers need a rootless engine; {} is rootful",
                            self.config.socket
                        )));
                    }
                    std::fs::create_dir_all(&hardened.seccomp_dir)?;
                    Some(crate::seccomp::write_profile(&hardened.seccomp_dir)?)
                } else {
                    if let Some(open) = self.network_spec(LinkMode::Open, engine) {
                        network::ensure(&docker, &open).await?;
                    }
                    None
                };
                Ok(Ready {
                    docker,
                    seccomp_profile,
                    engine,
                    links,
                })
            })
            .await
    }

    /// The network of `link`; `None` for hardened containers.
    pub(crate) fn network_spec(&self, link: LinkMode, engine: EngineKind) -> Option<NetworkSpec> {
        self.subnets
            .as_ref()
            .map(|subnets| NetworkSpec::new(&self.config, subnets, link, engine))
    }
}

/// First Docker API version with `gateway_mode_ipv4=routed` (Docker 27).
const ROUTED_API: (u32, u32) = (1, 46);

/// Link modes an engine can enforce. Podman's networks always masquerade and
/// have no switch for traffic between containers, so it has no gateway link.
fn engine_links(engine: EngineKind, api_version: Option<&str>) -> Vec<LinkMode> {
    let mut links = vec![LinkMode::Closed, LinkMode::Open];
    let api = api_version.and_then(|v| {
        let (major, minor) = v.split_once('.')?;
        Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?))
    });
    if engine == EngineKind::Docker && api.is_some_and(|api| api >= ROUTED_API) {
        links.push(LinkMode::Gateway);
    }
    links
}

/// Engine container name for a machine id.
pub(crate) fn container_name(id: &MachineId) -> String {
    format!("malbox-{id}")
}

/// Machine names become container names and label values.
pub(crate) fn validate_name(name: &str) -> Result<(), ContainerError> {
    let valid = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(ContainerError::Config(format!(
            "machine name '{name}' must match ^[A-Za-z0-9_.-]+$"
        )))
    }
}

/// List filter selecting malbox-managed containers.
pub(crate) fn managed_filter() -> HashMap<String, Vec<String>> {
    HashMap::from([("label".to_string(), vec![format!("{LABEL_MANAGED}=true")])])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_docker_with_routed_bridges_offers_the_gateway_link() {
        let gateway =
            |engine, api: &str| engine_links(engine, Some(api)).contains(&LinkMode::Gateway);
        assert!(gateway(EngineKind::Docker, "1.46"));
        assert!(gateway(EngineKind::Docker, "2.0"));
        assert!(!gateway(EngineKind::Docker, "1.45"));
        assert!(!gateway(EngineKind::Podman, "1.46"));
        assert!(!engine_links(EngineKind::Docker, None).contains(&LinkMode::Gateway));
    }
}
