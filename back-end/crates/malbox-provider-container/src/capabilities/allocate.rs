use std::collections::HashSet;
use std::error::Error;
use std::net::Ipv4Addr;

use async_trait::async_trait;
use bollard::models::ContainerSummaryStateEnum;
use bollard::query_parameters::{
    CreateContainerOptions, ListContainersOptions, RemoveContainerOptions, RemoveImageOptions,
    StopContainerOptions,
};
use malbox_machinery::{
    Allocate, CreateMachineParams, LinkMode, Machine, MachineEndpoint, MachineId, MachineState,
    ManagementAccess, Platform, StopMode,
};
use tracing::{debug, info, warn};

use crate::error::tolerate;
use crate::network::pick_ip;
use crate::spec::{ContainerSpec, read_spec};
use crate::{
    ContainerError, ContainerOverrides, ContainerProvider, LABEL_MACHINE, container_name,
    managed_filter, validate_name,
};

/// Runtime machine handle, with its endpoint set when it has an IP.
fn machine_handle(id: &str, ip: Option<Ipv4Addr>) -> Machine {
    let mut machine = Machine::new(MachineId(id.to_string()));
    machine.set_endpoint(ip.map(|ip| endpoint(id, ip)));
    machine
}

fn endpoint(id: &str, ip: Ipv4Addr) -> MachineEndpoint {
    MachineEndpoint {
        address: ip.into(),
        id: id.to_string(),
        platform: Platform::Linux,
    }
}

fn map_state(state: Option<ContainerSummaryStateEnum>) -> MachineState {
    match state {
        Some(ContainerSummaryStateEnum::RUNNING) => MachineState::Running,
        Some(ContainerSummaryStateEnum::PAUSED) => MachineState::Suspended,
        Some(ContainerSummaryStateEnum::RESTARTING) => MachineState::Starting,
        Some(ContainerSummaryStateEnum::REMOVING | ContainerSummaryStateEnum::STOPPING) => {
            MachineState::Stopping
        }
        Some(ContainerSummaryStateEnum::DEAD) => MachineState::Failed,
        // Podman reports `stopped` between stopping and cleanup.
        Some(
            ContainerSummaryStateEnum::STOPPED
            | ContainerSummaryStateEnum::EXITED
            | ContainerSummaryStateEnum::CREATED
            | ContainerSummaryStateEnum::EMPTY,
        )
        | None => MachineState::Stopped,
    }
}

impl ContainerProvider {
    /// The image a machine runs: its archive loaded, or its registry
    /// reference pulled and pinned. Hardened images must declare no volumes.
    async fn machine_image(
        &self,
        archive: Option<&str>,
        reference: Option<&str>,
    ) -> Result<String, ContainerError> {
        let image = match (archive, reference) {
            (Some(_), Some(_)) => {
                return Err(ContainerError::Config(
                    "set either base_image or provider_config image, not both".to_string(),
                ));
            }
            (None, None) => {
                return Err(ContainerError::Config(
                    "container machines need base_image (an image archive) or provider_config image (a registry reference)"
                        .to_string(),
                ));
            }
            (Some(archive), None) => self.ensure_image(archive).await?,
            (None, Some(reference)) => {
                crate::engine::Engine::from_docker(self.docker().await?.clone())
                    .ensure_image(reference)
                    .await?
            }
        };
        if self.config.hardened.is_some() {
            let volumes = crate::engine::image::volumes(self.docker().await?, &image).await?;
            if !volumes.is_empty() {
                return Err(ContainerError::Config(format!(
                    "image {image} declares VOLUME {volumes:?}; hardened containers cannot run images with volumes"
                )));
            }
        }
        Ok(image)
    }

    async fn create_machine(
        &self,
        params: &CreateMachineParams,
    ) -> Result<Machine, ContainerError> {
        if params.platform != Platform::Linux {
            return Err(ContainerError::Unsupported(
                "container provider only supports Linux machines".to_string(),
            ));
        }
        validate_name(&params.name)?;

        let overrides: ContainerOverrides = match &params.provider_config {
            Some(value) => malbox_machinery::provider::config::deserialize(value).map_err(|e| {
                ContainerError::Config(format!(
                    "invalid provider_config for machine '{}': {e}",
                    params.name
                ))
            })?,
            None => ContainerOverrides::default(),
        };

        let hardened = self.config.hardened.as_ref();
        if hardened.is_none() && (overrides.pids.is_some() || overrides.tmp_mb.is_some()) {
            return Err(ContainerError::Config(
                "pids and tmp_mb need [hardened]".to_string(),
            ));
        }
        let image = self
            .machine_image(params.base_image.as_deref(), overrides.image.as_deref())
            .await?;
        let docker = self.docker().await?;
        let cname = container_name(&MachineId(params.name.clone()));

        if let Some(existing) = tolerate(docker.inspect_container(&cname, None).await, &[404])? {
            warn!(container = %cname, "Container already exists, reusing");
            let labels = existing.config.and_then(|c| c.labels).unwrap_or_default();
            let spec = read_spec(&labels)?;
            return Ok(machine_handle(&params.name, self.address(&spec)));
        }

        debug!(
            machine = %params.name,
            disk_size_mb = params.disk_size_mb,
            "Ignoring disk_size_mb; container storage quotas need overlay2 on xfs+pquota"
        );

        // Network machines hold the allocation lock until their container
        // (and so their IP) exists.
        let (_guard, ip) = if let Some(subnets) = &self.subnets {
            let guard = self.alloc_lock.lock().await;
            let containers = docker
                .list_containers(Some(ListContainersOptions {
                    all: true,
                    filters: Some(managed_filter()),
                    ..Default::default()
                }))
                .await?;
            let taken: HashSet<Ipv4Addr> = containers
                .iter()
                .filter_map(|c| c.labels.as_ref())
                .filter_map(|labels| read_spec(labels).ok())
                .filter_map(|spec| spec.ip)
                .collect();
            let ip = pick_ip(subnets.open, &taken)
                .ok_or_else(|| ContainerError::Config("subnet exhausted".to_string()))?;
            (Some(guard), Some(ip))
        } else {
            (None, None)
        };

        let spec = ContainerSpec {
            name: params.name.clone(),
            ip,
            link: LinkMode::Open,
            cpus: params.cpus,
            memory_mb: params.memory_mb,
            runtime: overrides.runtime.or_else(|| self.config.runtime.clone()),
            cap_add: overrides.cap_add,
            command: overrides.command,
            binds: overrides.binds,
            pids: hardened.map(|h| overrides.pids.unwrap_or(h.pids)),
            tmp_mb: hardened.map(|h| overrides.tmp_mb.unwrap_or(h.tmp_mb)),
        };
        docker
            .create_container(
                Some(CreateContainerOptions {
                    name: Some(cname.clone()),
                    ..Default::default()
                }),
                self.body(&spec, &image).await?,
            )
            .await?;
        info!(container = %cname, ip = ?ip, %image, runtime = ?spec.runtime, "Container created");

        Ok(machine_handle(&params.name, ip))
    }

    async fn destroy_machine(&self, machine: &Machine) -> Result<(), ContainerError> {
        let docker = self.docker().await?;
        let cname = container_name(machine.id());
        tolerate(
            docker
                .remove_container(
                    &cname,
                    Some(RemoveContainerOptions {
                        force: true,
                        v: true,
                        ..Default::default()
                    }),
                )
                .await,
            &[404],
        )?;

        for (tag, _) in self.snapshot_images(machine.id()).await? {
            tolerate(
                docker
                    .remove_image(
                        &tag,
                        Some(RemoveImageOptions {
                            force: true,
                            ..Default::default()
                        }),
                        None,
                    )
                    .await,
                &[404],
            )?;
        }
        info!(container = %cname, "Container and snapshots removed");
        Ok(())
    }

    async fn start_machine(&self, machine: &Machine) -> Result<(), ContainerError> {
        let docker = self.docker().await?;
        tolerate(
            docker
                .start_container(&container_name(machine.id()), None)
                .await,
            &[304],
        )?;
        Ok(())
    }

    async fn stop_machine(&self, machine: &Machine, mode: StopMode) -> Result<(), ContainerError> {
        let docker = self.docker().await?;
        let cname = container_name(machine.id());
        if mode == StopMode::Force {
            tolerate(docker.kill_container(&cname, None).await, &[304, 409])?;
        } else {
            tolerate(
                docker
                    .stop_container(
                        &cname,
                        Some(StopContainerOptions {
                            t: Some(5),
                            signal: None,
                        }),
                    )
                    .await,
                &[304],
            )?;
        }
        Ok(())
    }

    async fn list_machines(&self) -> Result<Vec<Machine>, ContainerError> {
        let docker = self.docker().await?;
        let containers = docker
            .list_containers(Some(ListContainersOptions {
                all: true,
                filters: Some(managed_filter()),
                ..Default::default()
            }))
            .await?;

        Ok(containers
            .into_iter()
            .filter_map(|c| {
                let labels = c.labels.unwrap_or_default();
                let id = labels.get(LABEL_MACHINE)?.clone();
                let mut machine = Machine::new(MachineId(id.clone()));
                machine.set_state(map_state(c.state));
                match read_spec(&labels) {
                    Ok(spec) => {
                        machine.set_endpoint(self.address(&spec).map(|ip| endpoint(&id, ip)));
                    }
                    Err(e) => warn!(machine = %id, error = %e, "Container has no usable spec"),
                }
                Some(machine)
            })
            .collect())
    }

    async fn endpoint(&self, machine: &Machine) -> Result<Option<MachineEndpoint>, ContainerError> {
        let docker = self.docker().await?;
        let Some(info) = tolerate(
            docker
                .inspect_container(&container_name(machine.id()), None)
                .await,
            &[404],
        )?
        else {
            return Ok(None);
        };
        let labels = info.config.and_then(|c| c.labels).unwrap_or_default();
        let spec = read_spec(&labels)?;
        Ok(self.address(&spec).map(|ip| endpoint(&machine.id().0, ip)))
    }
}

#[async_trait]
impl Allocate for ContainerProvider {
    /// Create (but do not start) a container with a static IP on the
    /// provider network.
    async fn create(
        &self,
        params: &CreateMachineParams,
    ) -> Result<Machine, Box<dyn Error + Send + Sync>> {
        Ok(self.create_machine(params).await?)
    }

    async fn destroy(&self, machine: &Machine) -> Result<(), Box<dyn Error + Send + Sync>> {
        Ok(self.destroy_machine(machine).await?)
    }

    async fn start(&self, machine: &Machine) -> Result<(), Box<dyn Error + Send + Sync>> {
        Ok(self.start_machine(machine).await?)
    }

    async fn stop(
        &self,
        machine: &Machine,
        mode: StopMode,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        Ok(self.stop_machine(machine, mode).await?)
    }

    async fn list(&self) -> Result<Vec<Machine>, Box<dyn Error + Send + Sync>> {
        Ok(self.list_machines().await?)
    }

    async fn resolve_endpoint(
        &self,
        machine: &Machine,
    ) -> Result<Option<MachineEndpoint>, Box<dyn Error + Send + Sync>> {
        Ok(self.endpoint(machine).await?)
    }

    fn management_access(&self, machine: &Machine, _platform: Platform) -> ManagementAccess {
        ManagementAccess::ContainerEngine {
            container: container_name(machine.id()),
            engine_host: self.config.socket.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_machinery::Arch;
    use malbox_machinery::provider::TomlValue;

    fn table(entries: &[(&str, TomlValue)]) -> TomlValue {
        let mut value = TomlValue::from(std::collections::BTreeMap::<String, TomlValue>::new());
        let table = value.as_table_mut().expect("a table");
        for (key, entry) in entries {
            table.insert((*key).to_string(), entry.clone());
        }
        value
    }

    #[test]
    fn podman_stopped_container_lists_as_stopped() {
        // Podman's compat API reports `stopped` while a container shuts
        // down; one such container must not fail the whole listing.
        let summaries: Vec<bollard::models::ContainerSummary> =
            serde_json::from_str(r#"[{"Id":"a","State":"stopped"},{"Id":"b","State":"running"}]"#)
                .expect("a Podman container list decodes");
        let states: Vec<MachineState> = summaries.into_iter().map(|c| map_state(c.state)).collect();
        assert_eq!(states, [MachineState::Stopped, MachineState::Running]);
    }

    #[test]
    fn factory_preserves_capabilities_and_guest_access() {
        // Constructing the provider must not contact the engine.
        let socket = tempfile::NamedTempFile::new().unwrap();
        let provider = malbox_machinery::create_provider(
            "container",
            &table(&[(
                "socket",
                TomlValue::String(format!("unix://{}", socket.path().display())),
            )]),
        )
        .unwrap();
        assert_eq!(
            provider.list_capabilities(),
            ["allocate", "snapshot", "guest_access", "network_control"]
        );
        assert!(
            provider
                .guest_access()
                .expect("container supports guest access")
                .supported_transports()
                .contains(&"docker-exec")
        );
    }

    #[test]
    fn factory_preserves_config_errors() {
        let err = malbox_machinery::create_provider(
            "container",
            &table(&[("socket", TomlValue::String("http://invalid".into()))]),
        )
        .unwrap_err();
        assert!(
            matches!(err.downcast_ref::<ContainerError>(), Some(ContainerError::Config(message)) if message.contains("unix://")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn conflicting_image_sources_are_rejected() {
        // Never dialed: the conflict is rejected before any engine call.
        let socket = tempfile::NamedTempFile::new().unwrap();
        let provider = ContainerProvider::new(&table(&[(
            "socket",
            TomlValue::String(format!("unix://{}", socket.path().display())),
        )]))
        .unwrap();
        let params = CreateMachineParams {
            name: "conflict".to_string(),
            platform: Platform::Linux,
            arch: Arch::X64,
            cpus: 1,
            memory_mb: 256,
            disk_size_mb: 0,
            base_image: Some("/images/alpine.tar".to_string()),
            provider_config: Some(table(&[(
                "image",
                TomlValue::String("docker.io/library/alpine:3.20".into()),
            )])),
        };
        let err = provider.create_machine(&params).await.unwrap_err();
        assert!(
            matches!(&err, ContainerError::Config(m) if m.contains("not both")),
            "{err}"
        );
    }
}
