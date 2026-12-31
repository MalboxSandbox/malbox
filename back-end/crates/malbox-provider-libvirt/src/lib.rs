//! Libvirt/KVM machinery provider: defines, boots, snapshots and clones VMs.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, RwLock};
use tracing::{debug, error, warn};
use virt::{connect::Connect, storage_pool::StoragePool};

mod capabilities;
mod domain_xml;
mod error;
mod snapshot_xml;

pub use error::LibvirtError;

use domain_xml::Domain as XmlDomain;
use malbox_machinery::{CreateMachineParams, MachineId};

/// Libvirt/KVM provider for managing virtual machines.
///
/// This provider uses libvirt to manage KVM virtual machines. It supports:
/// - Machine allocation and deallocation (via `Allocate` capability)
/// - VM snapshots (via Snapshot capability)
/// - VM cloning (via Clone capability)
/// - Per-detonation packet capture (via `PacketCapture` capability)
/// - Per-boot network selection (via `NetworkControl` capability)
pub struct LibvirtProvider {
    conn: Arc<Connect>,
    config: LibvirtConfig,
    storage_pool: Arc<StoragePool>,
    allocated: Arc<RwLock<HashSet<MachineId>>>,
    /// Serialises creating the closed and gateway networks and filter.
    link_setup: Arc<Mutex<()>>,
}

malbox_machinery::register_provider!(
    LibvirtProvider,
    name = "libvirt",
    capabilities = [Snapshot, Clone, PacketCapture, NetworkControl]
);

impl std::fmt::Debug for LibvirtProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LibvirtProvider")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Configuration for `LibvirtProvider`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct LibvirtConfig {
    /// Libvirt connection URI, e.g. `qemu:///system`.
    pub uri: String,
    /// Storage pool holding machine disks (defaults to `default`).
    #[serde(default = "default_storage_pool")]
    pub storage_pool: String,
    /// Libvirt network of machines on the `open` link (defaults to `default`,
    /// libvirt's NAT network). Provisioning always uses it.
    #[serde(default = "default_network")]
    pub network: String,
    /// Networks of the `closed` and `gateway` links
    /// (`[providers.libvirt.links]`).
    #[serde(default)]
    pub links: LinksConfig,
    /// Per-detonation packet capture (`[providers.libvirt.capture]`).
    #[serde(default)]
    pub capture: CaptureConfig,
}

fn default_storage_pool() -> String {
    "default".to_string()
}

fn default_network() -> String {
    "default".to_string()
}

/// Libvirt networks for machines that must not reach the internet directly.
/// Both are created on first use.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LinksConfig {
    /// Isolated network without forwarding.
    pub closed_network: String,
    /// Its IPv4 `/24`, used when the network is created.
    pub closed_subnet: String,
    /// Network whose traffic the malbox gateway routes.
    pub gateway_network: String,
    /// Its IPv4 `/24`, used when the network is created.
    pub gateway_subnet: String,
}

impl Default for LinksConfig {
    fn default() -> Self {
        Self {
            closed_network: "malbox-closed".to_string(),
            closed_subnet: "192.168.160.0/24".to_string(),
            gateway_network: "malbox-gateway".to_string(),
            gateway_subnet: "192.168.161.0/24".to_string(),
        }
    }
}

impl LinksConfig {
    fn validate(&self) -> Result<(), LibvirtError> {
        parse_slash_24("links.closed_subnet", &self.closed_subnet)?;
        parse_slash_24("links.gateway_subnet", &self.gateway_subnet)?;
        Ok(())
    }
}

/// The network address of `subnet`, which must be an IPv4 `/24`.
pub(crate) fn parse_slash_24(key: &str, subnet: &str) -> Result<Ipv4Addr, LibvirtError> {
    subnet
        .strip_suffix("/24")
        .and_then(|address| address.parse::<Ipv4Addr>().ok())
        .filter(|address| address.octets()[3] == 0)
        .ok_or_else(|| {
            LibvirtError::Config(format!(
                "{key} '{subnet}' must be an IPv4 /24 network such as 192.168.160.0/24"
            ))
        })
}

/// Packet capture of a running domain's tap device with `tcpdump`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureConfig {
    /// Capture each detonation's traffic. Off by default.
    pub enabled: bool,
    /// The `tcpdump` binary; it needs `cap_net_raw,cap_net_admin`.
    pub tcpdump: std::path::PathBuf,
    /// Maximum pcap size in bytes, including headers. Keep below
    /// `orchestration.max_file_size` so truncated captures can be analysed.
    pub max_bytes: u64,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            tcpdump: "tcpdump".into(),
            max_bytes: 64 * 1024 * 1024,
        }
    }
}

impl LibvirtProvider {
    /// Create a new `LibvirtProvider` from configuration.
    ///
    /// Takes a TOML value and deserializes it to `LibvirtConfig`.
    ///
    /// # Errors
    ///
    /// Fails if the config is malformed, the libvirt connection cannot be
    /// opened, or the storage pool cannot be found, activated or enumerated.
    pub fn new(config: &malbox_machinery::provider::TomlValue) -> Result<Self, LibvirtError> {
        // Use machinery's config helper to deserialize without depending on toml directly
        let config: LibvirtConfig = malbox_machinery::provider::config::deserialize(config)
            .map_err(|e| LibvirtError::Libvirt(format!("Failed to deserialize config: {e}")))?;
        config.links.validate()?;

        Self::with_config(config)
    }

    /// Create a new `LibvirtProvider` with custom configuration.
    fn with_config(config: LibvirtConfig) -> Result<Self, LibvirtError> {
        // Route libvirt's C-level error output through tracing instead of stderr.
        install_libvirt_error_handler();

        let conn = Arc::new(Connect::open(Some(&config.uri))?);

        let storage_pool = StoragePool::lookup_by_name(&conn, &config.storage_pool)?;

        if !storage_pool.is_active()? {
            // Flags: https://libvirt.org/html/libvirt-libvirt-storage.html#virStoragePoolCreateFlags
            // Flag `0`: Create the pool but do not perform pool build
            storage_pool.create(0)?;
        }

        // Track existing malbox-managed domains
        let mut allocated = HashSet::new();
        // Flags: https://libvirt.org/html/libvirt-libvirt-domain.html#virConnectListAllDomainsFlags
        let domains = conn.list_all_domains(0)?;

        for domain in domains {
            let name = domain.get_name()?;

            if let Some(id) = name.strip_prefix("malbox-") {
                allocated.insert(MachineId(id.to_string()));
            }
        }

        Ok(Self {
            conn,
            config,
            storage_pool: Arc::new(storage_pool),
            allocated: Arc::new(RwLock::new(allocated)),
            link_setup: Arc::new(Mutex::new(())),
        })
    }

    /// Get the libvirt connection.
    pub fn connection(&self) -> &Arc<Connect> {
        &self.conn
    }

    /// Get the storage pool.
    pub fn storage_pool(&self) -> &Arc<StoragePool> {
        &self.storage_pool
    }

    /// Get the allocated machines tracking set.
    pub fn allocated(&self) -> &Arc<RwLock<HashSet<MachineId>>> {
        &self.allocated
    }
}

/// Helper methods for `LibvirtProvider`.
impl LibvirtProvider {
    /// Create a qcow2 disk volume for a machine.
    ///
    /// If `base_image` is provided, creates a COW overlay backed by it.
    /// Otherwise creates a blank 64GB qcow2 disk.
    pub(crate) fn create_disk(
        &self,
        name: &str,
        base_image: Option<&str>,
        capacity_bytes: u64,
    ) -> Result<String, LibvirtError> {
        use virt::storage_vol::StorageVol;

        let vol_name = format!("{name}.qcow2");

        let vol_xml = if let Some(base_image_path) = base_image {
            // Create qcow2 overlay with backing file
            format!(
                r"<volume>
  <name>{vol_name}</name>
  <capacity unit='bytes'>{capacity_bytes}</capacity>
  <target>
    <format type='qcow2'/>
  </target>
  <backingStore>
    <path>{base_image_path}</path>
    <format type='qcow2'/>
  </backingStore>
</volume>"
            )
        } else {
            // Create blank disk
            format!(
                r"<volume>
  <name>{vol_name}</name>
  <capacity unit='bytes'>{capacity_bytes}</capacity>
  <target>
    <format type='qcow2'/>
  </target>
</volume>"
            )
        };

        let vol = if let Ok(existing) = StorageVol::lookup_by_name(&self.storage_pool, &vol_name) {
            warn!(volume = %vol_name, "Storage volume already exists, reusing");
            existing
        } else {
            StorageVol::create_xml(&self.storage_pool, &vol_xml, 0)?
        };
        let path = vol.get_path()?;
        Ok(path)
    }

    /// Get IP address from a domain via DHCP lease lookup.
    ///
    /// Requires a libvirt-managed DHCP network (e.g. the default NAT network).
    /// Does not need anything installed inside the guest.
    pub(crate) fn get_domain_ip(
        domain: &virt::domain::Domain,
    ) -> Result<std::net::IpAddr, LibvirtError> {
        if let Ok(interfaces) =
            domain.interface_addresses(virt::sys::VIR_DOMAIN_INTERFACE_ADDRESSES_SRC_LEASE, 0)
        {
            for iface in &interfaces {
                for addr in &iface.addrs {
                    if let Ok(ip) = addr.addr.parse::<std::net::IpAddr>()
                        && !ip.is_loopback()
                    {
                        return Ok(ip);
                    }
                }
            }
        }

        Err(LibvirtError::Libvirt(
            "No DHCP lease available yet".to_string(),
        ))
    }

    /// Build domain XML from creation parameters, with the NIC on `network`.
    pub(crate) fn build_domain_xml(
        name: &str,
        params: &CreateMachineParams,
        disk_path: &str,
        network: &str,
    ) -> Result<String, LibvirtError> {
        let domain =
            XmlDomain::from_params(name.to_string(), params, disk_path.to_string(), network);
        domain
            .to_xml()
            .map_err(|e| LibvirtError::Libvirt(format!("XML serialization error: {e}")))
    }
}

/// Replace libvirt's default stderr error handler with one that logs through tracing.
fn install_libvirt_error_handler() {
    extern "C" fn libvirt_error_handler(_data: *mut std::ffi::c_void, err: virt::sys::virErrorPtr) {
        if err.is_null() {
            return;
        }

        // SAFETY: libvirt passes a valid, non-null (checked above) error
        // pointer that stays alive for the duration of this callback.
        let error = unsafe { &*err };

        let message = if error.message.is_null() {
            "unknown libvirt error".to_string()
        } else {
            // SAFETY: `message` is non-null and points to a NUL-terminated
            // C string owned by libvirt for the duration of the callback.
            unsafe { std::ffi::CStr::from_ptr(error.message) }
                .to_string_lossy()
                .trim()
                .to_string()
        };

        // "Not found" errors are expected during existence checks
        let is_not_found = u32::try_from(error.code).is_ok_and(|code| {
            matches!(
                code,
                virt::sys::VIR_ERR_NO_DOMAIN
                    | virt::sys::VIR_ERR_NO_STORAGE_VOL
                    | virt::sys::VIR_ERR_NO_DOMAIN_SNAPSHOT
                    | virt::sys::VIR_ERR_NO_NETWORK
                    | virt::sys::VIR_ERR_NO_NWFILTER
            )
        });

        if is_not_found {
            debug!(target: "libvirt", "{message}");
        } else {
            match error.level {
                virt::sys::VIR_ERR_WARNING => {
                    warn!(target: "libvirt", "{message}");
                }
                virt::sys::VIR_ERR_ERROR => {
                    error!(target: "libvirt", "{message}");
                }
                _ => {
                    debug!(target: "libvirt", "{message}");
                }
            }
        }
    }

    // SAFETY: registering a handler with a null user-data pointer is valid;
    // the handler is a `'static` function that never dereferences `_data`.
    unsafe {
        virt::sys::virSetErrorFunc(std::ptr::null_mut(), Some(libvirt_error_handler));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_machinery::provider::TomlValue;

    #[test]
    fn factory_preserves_malformed_config_error() {
        // Deserialization fails before a libvirt connection is attempted.
        let err = malbox_machinery::create_provider("libvirt", &TomlValue::String(String::new()))
            .unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<LibvirtError>(),
                Some(LibvirtError::Libvirt(_))
            ),
            "{err}"
        );
    }

    #[test]
    fn link_subnets_must_be_slash_24_networks() {
        assert!(LinksConfig::default().validate().is_ok());
        for subnet in ["192.168.160.0/16", "192.168.160.5/24", "nope", "::/24"] {
            let links = LinksConfig {
                closed_subnet: subnet.to_string(),
                ..LinksConfig::default()
            };
            let error = links.validate().unwrap_err().to_string();
            assert!(error.contains("links.closed_subnet"), "{subnet}: {error}");
        }
    }
}
