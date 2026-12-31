//! Per-boot network selection: moving the domain's NIC between libvirt
//! networks and filters.

use crate::domain_xml::{Domain as XmlDomain, LinkFilter, LinkTarget};
use crate::{LibvirtConfig, LibvirtError, LibvirtProvider, parse_slash_24};
use async_trait::async_trait;
use malbox_machinery::{Exposure, LinkInfo, LinkMode, Machine, NetworkControl, NetworkError};
use serde::Deserialize;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use tracing::{debug, info, warn};
use virt::connect::Connect;
use virt::domain::Domain;
use virt::network::Network;
use virt::nwfilter::NWFilter;

/// Filter of the closed link: DHCP and TCP connections made to the guest pass,
/// everything the guest starts is dropped. libvirt tracks connections, so
/// replies to an accepted incoming connection get out.
pub(super) const CLOSED_FILTER: &str = "malbox-closed";
const CLOSED_FILTER_XML: &str = "<filter name='malbox-closed' chain='root'>
  <filterref filter='clean-traffic'/>
  <rule action='accept' direction='out' priority='400'><udp srcportstart='68' dstportstart='67'/></rule>
  <rule action='accept' direction='in' priority='400'><udp srcportstart='67' dstportstart='68'/></rule>
  <rule action='accept' direction='in' priority='500'><tcp/></rule>
  <rule action='drop' direction='inout' priority='1000'><all/></rule>
</filter>";
/// libvirt's own filter against forged MAC, IP and ARP addresses; it also
/// drops IPv6.
const GATEWAY_FILTER: &str = "clean-traffic";

const CLOSED_BRIDGE: &str = "virbr-mbx-c";
const GATEWAY_BRIDGE: &str = "virbr-mbx-g";

/// First libvirt release that isolates bridge ports (6.1.0).
const PORT_ISOLATION_VERSION: u32 = 6_001_000;
const BRIDGE_NF: &str = "/proc/sys/net/bridge/bridge-nf-call-iptables";

fn provider_error(error: impl std::error::Error + Send + Sync + 'static) -> NetworkError {
    NetworkError::Provider(Box::new(error))
}

/// Which of the two networks malbox creates itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Managed {
    Closed,
    Gateway,
}

impl Managed {
    fn name(self, config: &LibvirtConfig) -> &str {
        match self {
            Self::Closed => &config.links.closed_network,
            Self::Gateway => &config.links.gateway_network,
        }
    }

    fn xml(self, config: &LibvirtConfig) -> Result<String, LibvirtError> {
        let (key, subnet, bridge, options) = match self {
            Self::Closed => (
                "links.closed_subnet",
                &config.links.closed_subnet,
                CLOSED_BRIDGE,
                "<dns enable='no'/>",
            ),
            // dnsmasq must name the bridge as DNS server: the malbox gateway
            // redirects those queries.
            Self::Gateway => (
                "links.gateway_subnet",
                &config.links.gateway_subnet,
                GATEWAY_BRIDGE,
                "<forward mode='open'/>",
            ),
        };
        let [a, b, c, _] = parse_slash_24(key, subnet)?.octets();
        let name = quick_xml::escape::escape(self.name(config));
        Ok(format!(
            "<network><name>{name}</name>{options}\
             <bridge name='{bridge}' stp='on' delay='0'/><port isolated='yes'/>\
             <ip address='{a}.{b}.{c}.1' netmask='255.255.255.0'><dhcp>\
             <range start='{a}.{b}.{c}.10' end='{a}.{b}.{c}.254'/></dhcp></ip></network>"
        ))
    }

    /// Refuse an existing network that forwards guest traffic elsewhere.
    fn verify(self, name: &str, xml: &str) -> Result<(), LibvirtError> {
        match (self, NetworkXml::parse(xml)?.forward) {
            (Self::Closed, None) => Ok(()),
            (Self::Gateway, Some(forward)) if forward.mode.as_deref() == Some("open") => Ok(()),
            (Self::Closed, Some(_)) => Err(LibvirtError::Config(format!(
                "network '{name}' must be isolated"
            ))),
            (Self::Gateway, _) => Err(LibvirtError::Config(format!(
                "network '{name}' must use forward mode 'open'"
            ))),
        }
    }

    /// The active network, created on first use.
    fn ensure(self, conn: &Connect, config: &LibvirtConfig) -> Result<Network, LibvirtError> {
        let name = self.name(config);
        let network = if let Ok(network) = Network::lookup_by_name(conn, name) {
            self.verify(name, &network.get_xml_desc(0)?)?;
            network
        } else {
            let network = Network::define_xml(conn, &self.xml(config)?)?;
            network.set_autostart(true)?;
            info!(network = name, "Created libvirt network");
            network
        };
        if !network.is_active()? {
            network.create()?;
        }
        Ok(network)
    }
}

#[derive(Debug, Deserialize)]
struct NetworkXml {
    #[serde(default)]
    forward: Option<Forward>,
    #[serde(default)]
    ip: Vec<NetworkIp>,
}

#[derive(Debug, Deserialize)]
struct NetworkIp {
    #[serde(default)]
    dhcp: Option<Dhcp>,
}

#[derive(Debug, Deserialize)]
struct Dhcp {
    #[serde(default)]
    range: Vec<DhcpRange>,
    #[serde(default)]
    host: Vec<DhcpHost>,
}

#[derive(Debug, Deserialize)]
struct DhcpRange {
    #[serde(rename = "@start")]
    start: String,
    #[serde(rename = "@end")]
    end: String,
}

/// A DHCP reservation.
#[derive(Debug, Deserialize)]
struct DhcpHost {
    #[serde(rename = "@mac", default)]
    mac: Option<String>,
    #[serde(rename = "@ip", default)]
    ip: Option<String>,
}

impl NetworkXml {
    fn parse(xml: &str) -> Result<Self, LibvirtError> {
        quick_xml::de::from_str(xml)
            .map_err(|e| LibvirtError::Libvirt(format!("Failed to parse network XML: {e}")))
    }

    fn dhcp(&self) -> impl Iterator<Item = &Dhcp> {
        self.ip.iter().filter_map(|ip| ip.dhcp.as_ref())
    }

    /// The address reserved for `mac`.
    fn reserved(&self, mac: &str) -> Option<Ipv4Addr> {
        self.dhcp()
            .flat_map(|dhcp| &dhcp.host)
            .find(|host| {
                host.mac
                    .as_ref()
                    .is_some_and(|m| m.eq_ignore_ascii_case(mac))
            })
            .and_then(|host| host.ip.as_ref()?.parse().ok())
    }

    /// The first address of the DHCP range neither reserved nor `leased`:
    /// the server ignores a reservation while another NIC holds the address,
    /// even that of a deleted machine.
    fn unreserved(&self, leased: Vec<Ipv4Addr>) -> Option<Ipv4Addr> {
        let mut taken = leased;
        taken.extend(
            self.dhcp()
                .flat_map(|dhcp| &dhcp.host)
                .filter_map(|host| host.ip.as_ref()?.parse::<Ipv4Addr>().ok()),
        );
        self.dhcp()
            .flat_map(|dhcp| &dhcp.range)
            .filter_map(|range| {
                let start: Ipv4Addr = range.start.parse().ok()?;
                let end: Ipv4Addr = range.end.parse().ok()?;
                Some(u32::from(start)..=u32::from(end))
            })
            .flatten()
            .map(Ipv4Addr::from)
            .find(|address| !taken.contains(address))
    }
}

/// IPv4 addresses with a current lease on `network`.
fn leases(network: &Network) -> Result<Vec<Ipv4Addr>, virt::error::Error> {
    let mut list: *mut virt::sys::virNetworkDHCPLeasePtr = std::ptr::null_mut();
    // SAFETY: the network handle is valid, a null MAC asks for every lease,
    // and libvirt stores a newly allocated array in `list`.
    let count = unsafe {
        virt::sys::virNetworkGetDHCPLeases(network.as_ptr(), std::ptr::null(), &raw mut list, 0)
    };
    let Ok(count) = usize::try_from(count) else {
        return Err(virt::error::Error::last_error());
    };
    let mut addresses = Vec::with_capacity(count);
    for index in 0..count {
        // SAFETY: the array holds `count` pointers.
        let entry = unsafe { list.add(index) };
        // SAFETY: `entry` is within the array.
        let pointer = unsafe { *entry };
        // SAFETY: each points to a lease that stays valid until freed below.
        let address = unsafe { (*pointer).ipaddr };
        if !address.is_null() {
            // SAFETY: a non-null address is a NUL-terminated string.
            let address = unsafe { std::ffi::CStr::from_ptr(address) };
            addresses.extend(
                address
                    .to_str()
                    .ok()
                    .and_then(|a| a.parse::<Ipv4Addr>().ok()),
            );
        }
        // SAFETY: the lease is ours and nothing borrows it any more.
        unsafe { virt::sys::virNetworkDHCPLeaseFree(pointer) };
    }
    // SAFETY: libvirt allocated the array with malloc; null is allowed.
    unsafe { libc::free(list.cast()) };
    Ok(addresses)
}

/// Add or delete, by `command`, the reservation of `address` for `mac`.
fn update_reservation(
    network: &Network,
    command: virt::sys::virNetworkUpdateCommand,
    mac: &str,
    address: Ipv4Addr,
) -> Result<(), virt::error::Error> {
    network.update(
        command,
        virt::sys::VIR_NETWORK_SECTION_IP_DHCP_HOST,
        -1,
        &format!("<host mac='{mac}' ip='{address}'/>"),
        virt::sys::VIR_NETWORK_UPDATE_AFFECT_LIVE | virt::sys::VIR_NETWORK_UPDATE_AFFECT_CONFIG,
    )
}

/// The address `mac` always gets on `network`, reserved on first use, so that
/// the filter can name it.
fn reserve(network: &Network, name: &str, mac: &str) -> Result<Ipv4Addr, LibvirtError> {
    let xml = NetworkXml::parse(&network.get_xml_desc(0)?)?;
    if let Some(address) = xml.reserved(mac) {
        return Ok(address);
    }
    let address = xml.unreserved(leases(network)?).ok_or_else(|| {
        LibvirtError::Config(format!(
            "network '{name}' needs a DHCP range with a free address"
        ))
    })?;
    update_reservation(
        network,
        virt::sys::VIR_NETWORK_UPDATE_COMMAND_ADD_LAST,
        mac,
        address,
    )?;
    Ok(address)
}

/// Give up the addresses reserved for a deleted machine's NIC.
pub(super) fn release(conn: &Connect, config: &LibvirtConfig, setup: &Mutex<()>, mac: &str) {
    let _guard = setup.lock().expect("link setup lock poisoned");
    for managed in [Managed::Closed, Managed::Gateway] {
        let Ok(network) = Network::lookup_by_name(conn, managed.name(config)) else {
            continue;
        };
        let address = network
            .get_xml_desc(0)
            .map_err(LibvirtError::from)
            .and_then(|xml| NetworkXml::parse(&xml));
        if let Ok(Some(address)) = address.map(|xml| xml.reserved(mac))
            && let Err(e) = update_reservation(
                &network,
                virt::sys::VIR_NETWORK_UPDATE_COMMAND_DELETE,
                mac,
                address,
            )
        {
            warn!(network = managed.name(config), %mac, error = %e, "Failed to release address");
        }
    }
}

#[derive(Debug, Deserialize)]
struct Forward {
    #[serde(rename = "@mode", default)]
    mode: Option<String>,
}

/// Make sure filter `name` exists, defining `xml` when it is ours.
fn ensure_filter(conn: &Connect, name: &str, xml: Option<&str>) -> Result<(), NetworkError> {
    let Err(missing) = NWFilter::lookup_by_name(conn, name) else {
        return Ok(());
    };
    let result = match xml {
        Some(xml) => NWFilter::define_xml(conn, xml).map(|_| ()),
        None => Err(missing),
    };
    result.map_err(|e| {
        provider_error(LibvirtError::Libvirt(format!(
            "nwfilter unavailable; install libvirt's nwfilter driver and default filters ({e})"
        )))
    })
}

/// Whether the hypervisor behind connection `uri` runs on this host: the URI
/// names no other.
fn is_local(uri: &str) -> bool {
    uri.split_once("://")
        .map_or("", |(_, rest)| rest)
        .split(['/', '?'])
        .next()
        .is_none_or(|host| host.is_empty() || host == "localhost")
}

/// Create what `link` needs for the NIC `mac` and return the NIC target and
/// link description.
fn prepare(
    conn: &Connect,
    config: &LibvirtConfig,
    link: LinkMode,
    mac: &str,
) -> Result<(LinkTarget, LinkInfo), NetworkError> {
    let (managed, filter, xml) = match link {
        LinkMode::Open => {
            let target = LinkTarget {
                network: config.network.clone(),
                filter: None,
                isolated: false,
            };
            return Ok((target, LinkInfo::default()));
        }
        LinkMode::Closed => (Managed::Closed, CLOSED_FILTER, Some(CLOSED_FILTER_XML)),
        LinkMode::Gateway => (Managed::Gateway, GATEWAY_FILTER, None),
    };
    let local = is_local(&conn.get_uri().map_err(provider_error)?);
    if link == LinkMode::Gateway && !local {
        return Err(NetworkError::Unsupported {
            link,
            reason: "the network gateway cannot route machines of a remote libvirt host"
                .to_string(),
        });
    }
    ensure_filter(conn, filter, xml)?;
    let network = managed.ensure(conn, config).map_err(provider_error)?;
    let interface = network.get_bridge_name().map_err(provider_error)?;
    let address = reserve(&network, managed.name(config), mac).map_err(provider_error)?;

    let mut exposures = Vec::new();
    // Without bridge netfilter, libvirt's IP rules do not see what the guest
    // sends to the host over the bridge. A remote host cannot be asked.
    let filtered =
        local && std::fs::read_to_string(BRIDGE_NF).is_ok_and(|value| value.trim() == "1");
    if link == LinkMode::Closed && !filtered {
        exposures.push(Exposure::Host);
    }
    if conn.get_lib_version().map_err(provider_error)? < PORT_ISOLATION_VERSION {
        exposures.push(Exposure::Peers);
    }
    Ok((
        LinkTarget {
            network: managed.name(config).to_string(),
            filter: Some(LinkFilter {
                name: filter,
                address,
            }),
            isolated: true,
        },
        LinkInfo {
            interface: local.then_some(interface),
            exposures,
        },
    ))
}

fn connect_domain(
    conn: &Connect,
    config: &LibvirtConfig,
    setup: &Mutex<()>,
    domain_name: &str,
    link: LinkMode,
) -> Result<LinkInfo, NetworkError> {
    let domain = Domain::lookup_by_name(conn, domain_name).map_err(provider_error)?;
    let active = domain.is_active().map_err(provider_error)?;
    // The live definition of a running domain, else the one it boots with.
    let flags = if active {
        0
    } else {
        virt::sys::VIR_DOMAIN_XML_INACTIVE
    };
    let xml = domain.get_xml_desc(flags).map_err(provider_error)?;
    let nic = XmlDomain::from_xml(&xml)
        .map_err(provider_error)?
        .devices
        .interface;
    let mac = nic
        .mac
        .as_ref()
        .ok_or_else(|| NetworkError::Provider("the machine's NIC has no MAC address".into()))?;
    let (target, info) = {
        let _guard = setup.lock().expect("link setup lock poisoned");
        prepare(conn, config, link, &mac.address)?
    };
    let device = nic.on_link(&target).map_err(provider_error)?;
    if let Some(device) = device {
        if active {
            return Err(NetworkError::Provider("machine is running".into()));
        }
        debug!(domain = %domain_name, %link, network = %target.network, "Connecting NIC");
        domain
            .update_device_flags(&device, virt::sys::VIR_DOMAIN_AFFECT_CONFIG)
            .map_err(provider_error)?;
    }
    Ok(info)
}

#[async_trait]
impl NetworkControl for LibvirtProvider {
    async fn supported_links(&self) -> Result<Vec<LinkMode>, NetworkError> {
        let mut links = vec![LinkMode::Closed, LinkMode::Open];
        if is_local(&self.connection().get_uri().map_err(provider_error)?) {
            links.push(LinkMode::Gateway);
        }
        Ok(links)
    }

    async fn set_link(&self, machine: &Machine, link: LinkMode) -> Result<LinkInfo, NetworkError> {
        let conn = Arc::clone(self.connection());
        let config = self.config.clone();
        let setup = Arc::clone(&self.link_setup);
        let domain_name = format!("malbox-{}", machine.id());
        tokio::task::spawn_blocking(move || {
            connect_domain(&conn, &config, &setup, &domain_name, link)
        })
        .await
        .map_err(provider_error)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_nic_keeps_an_address_of_its_own() {
        let network = |hosts: &str| {
            NetworkXml::parse(&format!(
                "<network><name>n</name><bridge name='b'/>\
                 <ip address='10.1.0.1' netmask='255.255.255.0'><dhcp>\
                 <range start='10.1.0.10' end='10.1.0.11'/>{hosts}</dhcp></ip></network>"
            ))
            .expect("parses")
        };
        let first = "<host mac='52:54:00:00:00:0a' ip='10.1.0.10'/>";
        let second = "<host mac='52:54:00:00:00:0b' ip='10.1.0.11'/>";

        let empty = network("");
        assert_eq!(empty.reserved("52:54:00:00:00:0A"), None);
        assert_eq!(empty.unreserved(vec![]), Some(Ipv4Addr::new(10, 1, 0, 10)));

        let one = network(first);
        assert_eq!(
            one.reserved("52:54:00:00:00:0A"),
            Some(Ipv4Addr::new(10, 1, 0, 10))
        );
        assert_eq!(one.unreserved(vec![]), Some(Ipv4Addr::new(10, 1, 0, 11)));
        // A deleted machine still holds the last one.
        assert_eq!(one.unreserved(vec![Ipv4Addr::new(10, 1, 0, 11)]), None);
        assert_eq!(
            network(&format!("{first}{second}")).unreserved(vec![]),
            None
        );
    }

    #[test]
    fn only_a_uri_naming_another_host_is_remote() {
        for local in [
            "qemu:///system",
            "qemu+unix:///system?socket=/run/s",
            "qemu://localhost/system",
        ] {
            assert!(is_local(local), "{local}");
        }
        for remote in [
            "qemu+ssh://root@lab.example/system",
            "qemu+tls://10.0.0.5:16514/system",
        ] {
            assert!(!is_local(remote), "{remote}");
        }
    }

    #[test]
    fn existing_networks_must_not_forward_elsewhere() {
        let isolated = "<network><name>n</name><bridge name='b'/></network>";
        let open = "<network><name>n</name><forward mode='open'/><bridge name='b'/></network>";
        let nat = "<network><name>n</name><forward mode='nat'><nat><port start='1' end='2'/></nat></forward></network>";

        assert!(Managed::Closed.verify("n", isolated).is_ok());
        assert!(Managed::Gateway.verify("n", open).is_ok());
        for (managed, xml, expected) in [
            (Managed::Closed, nat, "network 'n' must be isolated"),
            (Managed::Closed, open, "network 'n' must be isolated"),
            (Managed::Gateway, nat, "must use forward mode 'open'"),
            (Managed::Gateway, isolated, "must use forward mode 'open'"),
        ] {
            let error = managed.verify("n", xml).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }
}
