use super::network_control::{self, CLOSED_FILTER};
use crate::{LibvirtError, LibvirtProvider, domain_xml::Domain as XmlDomain};
use async_trait::async_trait;
use malbox_machinery::provider::TomlValue;
use malbox_machinery::{
    Allocate, CreateMachineParams, LinkMode, Machine, MachineEndpoint, MachineId, MachineState,
    NetworkError, Platform, StopMode,
};
use std::error::Error;
use std::time::{Duration, Instant};
use tracing::warn;
use virt::domain::Domain;

/// How long a graceful stop waits for the guest to power off. A Windows 10
/// guest takes about half a minute; killing it earlier loses changes it has
/// not flushed (registry hives, files), and a provisioning snapshot of that
/// disk misses them.
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(180);
const STOP_POLL: Duration = Duration::from_millis(500);

/// Libvirt machines have no per-machine settings; ignoring one silently would
/// leave a machine on a network its operator did not choose.
fn reject_provider_config(config: Option<&TomlValue>) -> Result<(), LibvirtError> {
    let Some(table) = config.and_then(TomlValue::as_table) else {
        return Ok(());
    };
    if table.is_empty() {
        return Ok(());
    }
    let keys: Vec<&str> = table.keys().map(String::as_str).collect();
    Err(LibvirtError::Config(format!(
        "libvirt machines take no provider_config (found: {}); set the network under [providers.libvirt]",
        keys.join(", ")
    )))
}

/// A host that cannot install the filter of the machine's link does not
/// support the link; libvirt names only its own failing function. A failing
/// `ebtables` command is reported by its firewall code, not the filter driver.
fn start_error(domain: &Domain, error: virt::error::Error) -> Box<dyn Error + Send + Sync> {
    use virt::error::ErrorDomain;

    if !matches!(
        error.domain(),
        ErrorDomain::Nwfilter | ErrorDomain::Firewall
    ) {
        return LibvirtError::from(error).into();
    }
    let xml = domain
        .get_xml_desc(virt::sys::VIR_DOMAIN_XML_INACTIVE)
        .unwrap_or_default();
    let link = if xml.contains(CLOSED_FILTER) {
        LinkMode::Closed
    } else if xml.contains("<filterref") {
        LinkMode::Gateway
    } else {
        return LibvirtError::from(error).into();
    };
    NetworkError::Unsupported {
        link,
        reason: format!(
            "libvirt cannot install its network filters; \
             'ebtables -t nat -L' must work on this host ({error})"
        ),
    }
    .into()
}

#[async_trait]
impl Allocate for LibvirtProvider {
    /// Create a libvirt domain with a COW disk overlay.
    ///
    /// Defines the domain in libvirt but does **not** boot it.
    /// Call [`start`] to boot.
    async fn create(
        &self,
        params: &CreateMachineParams,
    ) -> Result<Machine, Box<dyn Error + Send + Sync>> {
        reject_provider_config(params.provider_config.as_ref())?;
        let domain_name = format!("malbox-{}", params.name);
        let id = params.name.clone();

        // Create a qcow2 overlay disk (backed by the base image if provided)
        let capacity_bytes = params.disk_size_mb * 1024 * 1024;
        let disk_path =
            self.create_disk(&domain_name, params.base_image.as_deref(), capacity_bytes)?;

        // Generate the libvirt domain XML
        let xml = Self::build_domain_xml(&domain_name, params, &disk_path, &self.config.network)?;

        // Register the domain in libvirt (persistent, not started)
        let domain = if let Ok(existing) = Domain::lookup_by_name(self.connection(), &domain_name) {
            tracing::warn!(domain = %domain_name, "Domain already exists, reusing");
            existing
        } else {
            Domain::define_xml(self.connection(), &xml).map_err(LibvirtError::from)?
        };

        // Store the machine name in domain metadata so we can link back
        // to the DB record when reconstructing Machine structs on restart.
        domain
            .set_metadata(
                virt::sys::VIR_DOMAIN_METADATA_DESCRIPTION.cast_signed(),
                Some(&params.name),
                None,
                None,
                0,
            )
            .map_err(LibvirtError::from)?;

        self.allocated()
            .write()
            .expect("allocated-machines lock poisoned")
            .insert(MachineId(id.clone()));

        // Return the machine in Stopped state — caller must call start()
        let machine = Machine::new(MachineId(id));
        Ok(machine)
    }

    /// Tear down a libvirt domain and all its resources.
    ///
    /// Force-stops the domain if running, deletes all snapshots, removes the
    /// domain definition, and deletes the disk volume.
    async fn destroy(&self, machine: &Machine) -> Result<(), Box<dyn Error + Send + Sync>> {
        let domain_name = format!("malbox-{}", machine.id());

        let domain =
            Domain::lookup_by_name(self.connection(), &domain_name).map_err(LibvirtError::from)?;

        // Force-stop if running
        if domain.is_active().unwrap_or(false) {
            let _ = domain.destroy();
        }

        // Capture the disk path before we remove the domain definition
        let xml_desc = domain.get_xml_desc(0).map_err(LibvirtError::from)?;

        let domain_info = XmlDomain::from_xml(&xml_desc)
            .map_err(|e| LibvirtError::Libvirt(format!("Failed to parse domain XML: {e}")))?;
        let disk_path = domain_info.disk_path();

        // Remove all libvirt snapshots
        if let Ok(snapshots) = domain.list_all_snapshots(0) {
            for snapshot in snapshots {
                let _ = snapshot.delete(0);
            }
        }

        // Remove the domain definition from libvirt
        domain.undefine().map_err(LibvirtError::from)?;

        if let Some(mac) = &domain_info.devices.interface.mac {
            network_control::release(
                self.connection(),
                &self.config,
                &self.link_setup,
                &mac.address,
            );
        }

        // Delete the disk volume from the storage pool
        if let Ok(vol) =
            virt::storage_vol::StorageVol::lookup_by_path(self.connection(), &disk_path)
        {
            let _ = vol.delete(0);
        }

        self.allocated()
            .write()
            .expect("allocated-machines lock poisoned")
            .remove(machine.id());
        Ok(())
    }

    /// Boot a stopped libvirt domain.
    ///
    /// Uses `domain.create()` which is libvirt's API for starting a defined
    /// but inactive domain. Its NIC stays where `NetworkControl::set_link`
    /// connected it. No-op if already running.
    async fn start(&self, machine: &Machine) -> Result<(), Box<dyn Error + Send + Sync>> {
        let domain_name = format!("malbox-{}", machine.id());

        let domain =
            Domain::lookup_by_name(self.connection(), &domain_name).map_err(LibvirtError::from)?;

        if !domain.is_active().map_err(LibvirtError::from)? {
            // libvirt calls this "create" — it boots an already-defined domain
            domain.create().map_err(|e| start_error(&domain, e))?;
        }

        Ok(())
    }

    /// Shut down a running libvirt domain.
    ///
    /// With [`StopMode::Graceful`], sends an ACPI shutdown signal and waits up
    /// to [`GRACEFUL_STOP_TIMEOUT`] for the guest to power off. Falls back to
    /// force-kill if it doesn't.
    /// With [`StopMode::Force`], kills immediately.
    async fn stop(
        &self,
        machine: &Machine,
        mode: StopMode,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let domain_name = format!("malbox-{}", machine.id());

        let domain =
            Domain::lookup_by_name(self.connection(), &domain_name).map_err(LibvirtError::from)?;

        if !domain.is_active().unwrap_or(false) {
            return Ok(());
        }

        if mode == StopMode::Force {
            domain.destroy().map_err(LibvirtError::from)?;
        } else {
            // Try ACPI shutdown, fall back to force-kill
            if domain.shutdown().is_ok() {
                let deadline = Instant::now() + GRACEFUL_STOP_TIMEOUT;
                while domain.is_active().unwrap_or(false) && Instant::now() < deadline {
                    tokio::time::sleep(STOP_POLL).await;
                }
            }
            if domain.is_active().unwrap_or(false) {
                warn!(
                    domain = %domain_name,
                    timeout_secs = GRACEFUL_STOP_TIMEOUT.as_secs(),
                    "guest did not power off; forcing it off"
                );
                domain.destroy().map_err(LibvirtError::from)?;
            }
        }

        Ok(())
    }

    /// List all malbox-managed libvirt domains.
    ///
    /// Filters to domains with the `malbox-` name prefix. The machine name
    /// stored in domain metadata links back to the DB record.
    async fn list(&self) -> Result<Vec<Machine>, Box<dyn Error + Send + Sync>> {
        let domains = self
            .connection()
            .list_all_domains(0)
            .map_err(LibvirtError::from)?;

        let mut machines = Vec::new();

        for domain in domains {
            let name = domain.get_name().map_err(LibvirtError::from)?;

            // Only include domains managed by malbox
            let Some(id) = name.strip_prefix("malbox-") else {
                continue;
            };
            let id = id.to_string();

            let (state_code, _reason) = domain.get_state().map_err(LibvirtError::from)?;

            let state = match state_code {
                virt::sys::VIR_DOMAIN_RUNNING => MachineState::Running,
                virt::sys::VIR_DOMAIN_PAUSED => MachineState::Suspended,
                // VIR_DOMAIN_SHUTOFF and unknown states both map to Stopped.
                virt::sys::VIR_DOMAIN_CRASHED => MachineState::Failed,
                virt::sys::VIR_DOMAIN_SHUTDOWN => MachineState::Stopping,
                _ => MachineState::Stopped,
            };

            let mut machine = Machine::new(MachineId(id));
            machine.set_state(state);

            // Resolve IP if the domain is running
            if matches!(state, MachineState::Running)
                && let Ok(ip) = Self::get_domain_ip(&domain)
            {
                machine.set_endpoint(Some(MachineEndpoint {
                    address: ip,
                    id: machine.id().to_string(),
                    platform: Platform::Windows, // TODO: store platform in domain metadata
                }));
            }

            machines.push(machine);
        }

        Ok(machines)
    }

    /// Resolve IP address for a domain via DHCP lease lookup.
    async fn resolve_endpoint(
        &self,
        machine: &Machine,
    ) -> Result<Option<MachineEndpoint>, Box<dyn Error + Send + Sync>> {
        let domain_name = format!("malbox-{}", machine.id());

        let Ok(domain) = Domain::lookup_by_name(self.connection(), &domain_name) else {
            return Ok(None);
        };

        match Self::get_domain_ip(&domain) {
            Ok(ip) => Ok(Some(MachineEndpoint {
                address: ip,
                id: machine.id().to_string(),
                platform: Platform::Windows, // TODO: store platform in domain metadata
            })),
            Err(_) => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn provider_config_is_rejected_by_key() {
        let config = TomlValue::from(BTreeMap::from([("network", "lab")]));
        let error = reject_provider_config(Some(&config))
            .unwrap_err()
            .to_string();
        assert!(error.contains("(found: network)"), "{error}");

        let empty = TomlValue::from(BTreeMap::<String, TomlValue>::new());
        assert!(reject_provider_config(Some(&empty)).is_ok());
        assert!(reject_provider_config(None).is_ok());
    }
}
