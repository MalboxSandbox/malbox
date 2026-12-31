use async_trait::async_trait;
use malbox_machinery::{Exposure, LinkInfo, LinkMode, Machine, NetworkControl, NetworkError};
use tracing::info;

use crate::spec::{ContainerSpec, read_spec};
use crate::{ContainerError, ContainerProvider, EngineKind, container_name, network};

/// Capabilities that let a guest forge its address or change its network.
const NETWORK_CAPABILITIES: [&str; 4] = ["NET_RAW", "NET_ADMIN", "SYS_ADMIN", "ALL"];

/// `StartedAt` of a container that never ran.
const NEVER_STARTED: &str = "0001-01-01";

impl From<ContainerError> for NetworkError {
    fn from(error: ContainerError) -> Self {
        Self::Provider(Box::new(error))
    }
}

/// The entry of `cap_add` that rules out a restricted link, if any.
fn forbidden_capability(cap_add: &[String]) -> Option<&String> {
    cap_add.iter().find(|cap| {
        let name = cap.to_ascii_uppercase();
        let name = name.strip_prefix("CAP_").unwrap_or(&name);
        NETWORK_CAPABILITIES.contains(&name)
    })
}

/// What a guest on `link` still reaches. The engine does not filter traffic to
/// the host's own addresses, and Podman none between containers.
fn exposures(link: LinkMode, engine: EngineKind) -> Vec<Exposure> {
    match link {
        LinkMode::Closed if engine == EngineKind::Podman => vec![Exposure::Host, Exposure::Peers],
        LinkMode::Closed => vec![Exposure::Host],
        LinkMode::Gateway | LinkMode::Open => Vec::new(),
    }
}

impl ContainerProvider {
    /// Recreate a container that never ran on the network of `link`.
    async fn connect(&self, machine: &Machine, link: LinkMode) -> Result<LinkInfo, NetworkError> {
        let ready = self.ready().await?;
        if !ready.links.contains(&link) {
            return Err(NetworkError::Unsupported {
                link,
                reason: if self.config.hardened.is_some() {
                    "hardened containers have no network"
                } else if ready.engine == EngineKind::Podman {
                    "Podman cannot route container traffic without masquerading it"
                } else {
                    "it needs Docker 27 or later"
                }
                .to_string(),
            });
        }
        // Hardened containers have no network to connect.
        let Some(network) = self.network_spec(link, ready.engine) else {
            return Ok(LinkInfo::default());
        };

        let cname = container_name(machine.id());
        let container = ready
            .docker
            .inspect_container(&cname, None)
            .await
            .map_err(ContainerError::from)?;
        let config = container.config.unwrap_or_default();
        let spec = read_spec(&config.labels.unwrap_or_default())?;
        let info = LinkInfo {
            interface: network.bridge.clone(),
            exposures: exposures(link, ready.engine),
        };
        if spec.link == link {
            return Ok(info);
        }
        if link != LinkMode::Open
            && let Some(cap) = forbidden_capability(&spec.cap_add)
        {
            return Err(NetworkError::Unsupported {
                link,
                reason: format!("the machine's cap_add grants {cap}"),
            });
        }
        if container
            .state
            .and_then(|state| state.started_at)
            .is_some_and(|at| !at.starts_with(NEVER_STARTED))
        {
            return Err(NetworkError::NotPristine(machine.id().clone()));
        }
        let image = config
            .image
            .ok_or_else(|| ContainerError::Image(format!("container {cname} names no image")))?;

        {
            // Two machines may need the network for the first time at once.
            let _guard = self.alloc_lock.lock().await;
            network::ensure(&ready.docker, &network).await?;
        }
        let spec = ContainerSpec { link, ..spec };
        let body = self.body(&spec, &image).await?;
        self.recreate(&cname, body).await?;
        info!(container = %cname, %link, network = %network.name, "Container connected");
        Ok(info)
    }
}

#[async_trait]
impl NetworkControl for ContainerProvider {
    async fn supported_links(&self) -> Result<Vec<LinkMode>, NetworkError> {
        Ok(self.ready().await?.links.clone())
    }

    async fn set_link(&self, machine: &Machine, link: LinkMode) -> Result<LinkInfo, NetworkError> {
        self.connect(machine, link).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_capabilities_are_found_in_every_spelling() {
        for cap in ["NET_RAW", "CAP_NET_ADMIN", "cap_sys_admin", "all"] {
            let caps = ["SYS_PTRACE".to_string(), cap.to_string()];
            assert_eq!(forbidden_capability(&caps), Some(&caps[1]), "{cap}");
        }
        assert_eq!(forbidden_capability(&["SYS_PTRACE".to_string()]), None);
    }
}
