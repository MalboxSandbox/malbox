use malbox_machinery::machine::{Arch, CreateMachineParams};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Domain structure that serializes/deserializes to/from libvirt XML format.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename = "domain")]
pub(crate) struct Domain {
    #[serde(rename = "@type")]
    pub kind: String,
    pub name: String,
    pub memory: Memory,
    pub vcpu: Vcpu,
    pub os: Os,
    pub features: Features,
    pub cpu: Cpu,
    pub clock: Clock,
    pub on_poweroff: String,
    pub on_reboot: String,
    pub on_crash: String,
    pub devices: Devices,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Memory {
    #[serde(rename = "@unit")]
    pub unit: String,
    #[serde(rename = "$text")]
    pub value: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Vcpu {
    #[serde(rename = "@placement")]
    pub placement: String,
    #[serde(rename = "$text")]
    pub count: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Os {
    #[serde(rename = "type")]
    pub os_type: OsType,
    pub boot: Boot,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct OsType {
    #[serde(rename = "@arch")]
    pub arch: String,
    #[serde(rename = "@machine")]
    pub machine: String,
    #[serde(rename = "$text")]
    pub value: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Boot {
    #[serde(rename = "@dev")]
    pub dev: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Features {
    pub acpi: EmptyElement,
    pub apic: EmptyElement,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct EmptyElement {}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Cpu {
    #[serde(rename = "@mode")]
    pub mode: String,
    #[serde(rename = "@check")]
    pub check: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Clock {
    #[serde(rename = "@offset")]
    pub offset: String,
    #[serde(rename = "timer")]
    pub timers: Vec<Timer>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Timer {
    #[serde(rename = "@name")]
    pub name: String,
    #[serde(rename = "@tickpolicy", skip_serializing_if = "Option::is_none")]
    pub tickpolicy: Option<String>,
    #[serde(rename = "@present", skip_serializing_if = "Option::is_none")]
    pub present: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Devices {
    pub emulator: String,
    pub disk: Disk,
    pub interface: Interface,
    pub console: Console,
    pub channel: Channel,
    pub graphics: Graphics,
    pub video: Video,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Disk {
    #[serde(rename = "@type")]
    pub kind: String,
    #[serde(rename = "@device")]
    pub device: String,
    pub driver: DiskDriver,
    pub source: DiskSource,
    pub target: DiskTarget,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct DiskDriver {
    #[serde(rename = "@name")]
    pub name: String,
    #[serde(rename = "@type")]
    pub driver_type: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct DiskSource {
    #[serde(rename = "@file")]
    pub file: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct DiskTarget {
    #[serde(rename = "@dev")]
    pub dev: String,
    #[serde(rename = "@bus")]
    pub bus: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Interface {
    #[serde(rename = "@type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<MacAddress>,
    pub source: InterfaceSource,
    /// Host tap device of a running domain; libvirt assigns it at start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<InterfaceTarget>,
    pub model: InterfaceModel,
    /// Network filter applied to the NIC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filterref: Option<FilterRef>,
    /// Bridge port options.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<PortOptions>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct FilterRef {
    #[serde(rename = "@filter")]
    pub filter: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameter: Vec<FilterParameter>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct FilterParameter {
    #[serde(rename = "@name")]
    pub name: String,
    #[serde(rename = "@value")]
    pub value: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct PortOptions {
    /// `yes` keeps the port from exchanging frames with other isolated ports.
    #[serde(rename = "@isolated", default, skip_serializing_if = "Option::is_none")]
    pub isolated: Option<String>,
}

/// The network filter of a link and the only address it lets the guest use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkFilter {
    pub name: &'static str,
    pub address: Ipv4Addr,
}

/// Where a NIC is to be connected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkTarget {
    /// Libvirt network name.
    pub network: String,
    /// Network filter, or `None` for unfiltered traffic.
    pub filter: Option<LinkFilter>,
    /// Whether the NIC is kept from other isolated ports of the bridge.
    pub isolated: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct InterfaceTarget {
    #[serde(rename = "@dev")]
    pub dev: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct MacAddress {
    #[serde(rename = "@address")]
    pub address: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct InterfaceSource {
    #[serde(rename = "@network", skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(rename = "@bridge", skip_serializing_if = "Option::is_none")]
    pub bridge: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct InterfaceModel {
    #[serde(rename = "@type")]
    pub model_type: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Console {
    #[serde(rename = "@type")]
    pub console_type: String,
    pub target: ConsoleTarget,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ConsoleTarget {
    #[serde(rename = "@type")]
    pub target_type: String,
    #[serde(rename = "@port")]
    pub port: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Channel {
    #[serde(rename = "@type")]
    pub channel_type: String,
    pub target: ChannelTarget,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ChannelTarget {
    #[serde(rename = "@type")]
    pub target_type: String,
    #[serde(rename = "@name")]
    pub name: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Graphics {
    #[serde(rename = "@type")]
    pub kind: String,
    #[serde(rename = "@port")]
    pub port: String,
    #[serde(rename = "@autoport")]
    pub autoport: String,
    #[serde(rename = "@listen")]
    pub listen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_element: Option<ListenElement>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename = "listen")]
pub(crate) struct ListenElement {
    #[serde(rename = "@type")]
    pub listen_type: String,
    #[serde(rename = "@address")]
    pub address: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Video {
    pub model: VideoModel,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct VideoModel {
    #[serde(rename = "@type")]
    pub model_type: String,
    /// QXL only.
    #[serde(rename = "@ram", skip_serializing_if = "Option::is_none")]
    pub ram: Option<String>,
    #[serde(rename = "@vram")]
    pub vram: String,
    /// QXL only.
    #[serde(rename = "@vgamem", skip_serializing_if = "Option::is_none")]
    pub vgamem: Option<String>,
    #[serde(rename = "@heads")]
    pub heads: String,
}

impl Domain {
    /// Build a libvirt domain XML from machine creation parameters.
    ///
    /// Uses sensible defaults for disk format (qcow2) and device models, with
    /// the NIC on libvirt network `network`. The disk bus is set to virtio and
    /// the NIC model to e1000.
    pub(crate) fn from_params(
        name: String,
        params: &CreateMachineParams,
        disk_path: String,
        network: &str,
    ) -> Self {
        let (os_type, arch_str, machine_type) = match params.arch {
            Arch::X64 => ("hvm", "x86_64", "pc-q35-5.2"),
            Arch::X86 => ("hvm", "i686", "pc-i440fx-5.2"),
        };

        let emulator = match params.arch {
            Arch::X64 => "/usr/bin/qemu-system-x86_64",
            Arch::X86 => "/usr/bin/qemu-system-i386",
        };

        Domain {
            kind: "kvm".to_string(),
            name,
            memory: Memory {
                unit: "MiB".to_string(),
                value: params.memory_mb,
            },
            vcpu: Vcpu {
                placement: "static".to_string(),
                count: params.cpus,
            },
            os: Os {
                os_type: OsType {
                    arch: arch_str.to_string(),
                    machine: machine_type.to_string(),
                    value: os_type.to_string(),
                },
                boot: Boot {
                    dev: "hd".to_string(),
                },
            },
            features: Features {
                acpi: EmptyElement {},
                apic: EmptyElement {},
            },
            cpu: Cpu {
                mode: "host-passthrough".to_string(),
                check: "none".to_string(),
            },
            clock: Clock::default_timers(),
            on_poweroff: "destroy".to_string(),
            on_reboot: "restart".to_string(),
            on_crash: "destroy".to_string(),
            devices: Devices::defaults(emulator.to_string(), disk_path, network),
        }
    }

    /// Serialize to XML string.
    pub(crate) fn to_xml(&self) -> Result<String, quick_xml::SeError> {
        quick_xml::se::to_string(self)
    }

    /// Deserialize from XML string.
    pub(crate) fn from_xml(xml: &str) -> Result<Self, quick_xml::DeError> {
        quick_xml::de::from_str(xml)
    }

    /// Extract disk file path from domain.
    pub(crate) fn disk_path(&self) -> String {
        self.devices.disk.source.file.clone()
    }

    /// Update the disk file path in domain.
    pub(crate) fn update_disk_path(&mut self, new_path: &str) {
        self.devices.disk.source.file = new_path.to_string();
    }
}

impl Clock {
    /// UTC clock with Windows-friendly RTC/PIT tick policies and HPET disabled.
    fn default_timers() -> Self {
        Clock {
            offset: "utc".to_string(),
            timers: vec![
                Timer {
                    name: "rtc".to_string(),
                    tickpolicy: Some("catchup".to_string()),
                    present: None,
                },
                Timer {
                    name: "pit".to_string(),
                    tickpolicy: Some("delay".to_string()),
                    present: None,
                },
                Timer {
                    name: "hpet".to_string(),
                    tickpolicy: None,
                    present: Some("no".to_string()),
                },
            ],
        }
    }
}

impl Interface {
    /// Device XML connecting this NIC to `link`, for
    /// `virDomainUpdateDeviceFlags`; `None` when it already is.
    ///
    /// Keeps the MAC address (libvirt matches the device by it) and model.
    pub(crate) fn on_link(&self, link: &LinkTarget) -> Result<Option<String>, quick_xml::SeError> {
        let isolated = self
            .port
            .as_ref()
            .is_some_and(|p| p.isolated.as_deref() == Some("yes"));
        // Never libvirt's own address learning: it remembers a guest's lease
        // when the guest moves to another network, and then blocks the guest.
        let filterref = link.filter.map(|filter| FilterRef {
            filter: filter.name.to_string(),
            parameter: vec![FilterParameter {
                name: "IP".to_string(),
                value: filter.address.to_string(),
            }],
        });
        if self.kind == "network"
            && self.source.network.as_deref() == Some(link.network.as_str())
            && self.filterref == filterref
            && isolated == link.isolated
        {
            return Ok(None);
        }
        let moved = Interface {
            kind: "network".to_string(),
            mac: self.mac.as_ref().map(|m| MacAddress {
                address: m.address.clone(),
            }),
            source: InterfaceSource {
                network: Some(link.network.clone()),
                bridge: None,
            },
            target: None,
            model: InterfaceModel {
                model_type: self.model.model_type.clone(),
            },
            filterref,
            port: link.isolated.then(|| PortOptions {
                isolated: Some("yes".to_string()),
            }),
        };
        quick_xml::se::to_string_with_root("interface", &moved).map(Some)
    }
}

impl Devices {
    /// Default device set: virtio qcow2 disk, e1000 NIC on `network`, serial
    /// console, guest-agent channel, localhost VNC and standard VGA video. QXL
    /// is not used: distribution QEMU builds (RHEL 9, Fedora) no longer
    /// include it.
    fn defaults(emulator: String, disk_path: String, network: &str) -> Self {
        Devices {
            emulator,
            disk: Disk {
                kind: "file".to_string(),
                device: "disk".to_string(),
                driver: DiskDriver {
                    name: "qemu".to_string(),
                    driver_type: "qcow2".to_string(),
                },
                source: DiskSource { file: disk_path },
                target: DiskTarget {
                    dev: "vda".to_string(),
                    bus: "virtio".to_string(),
                },
            },
            interface: Interface {
                kind: "network".to_string(),
                mac: None,
                source: InterfaceSource {
                    network: Some(network.to_string()),
                    bridge: None,
                },
                target: None,
                model: InterfaceModel {
                    model_type: "e1000".to_string(),
                },
                filterref: None,
                port: None,
            },
            console: Console {
                console_type: "pty".to_string(),
                target: ConsoleTarget {
                    target_type: "serial".to_string(),
                    port: "0".to_string(),
                },
            },
            channel: Channel {
                channel_type: "unix".to_string(),
                target: ChannelTarget {
                    target_type: "virtio".to_string(),
                    name: "org.qemu.guest_agent.0".to_string(),
                },
            },
            graphics: Graphics {
                kind: "vnc".to_string(),
                port: "-1".to_string(),
                autoport: "yes".to_string(),
                listen: "127.0.0.1".to_string(),
                listen_element: Some(ListenElement {
                    listen_type: "address".to_string(),
                    address: "127.0.0.1".to_string(),
                }),
            },
            video: Video {
                model: VideoModel {
                    model_type: "vga".to_string(),
                    ram: None,
                    vram: "16384".to_string(),
                    vgamem: None,
                    heads: "1".to_string(),
                },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_machinery::machine::Platform;

    fn plain(network: &str) -> LinkTarget {
        LinkTarget {
            network: network.to_string(),
            filter: None,
            isolated: false,
        }
    }

    #[test]
    fn live_interface_exposes_its_tap_device() {
        let xml = "<interface type='network'><source network='default'/>\
                   <target dev='vnet7'/><model type='e1000'/></interface>";
        let iface: Interface = quick_xml::de::from_str(xml).expect("parse interface");
        assert_eq!(iface.target.expect("target").dev, "vnet7");
    }

    #[test]
    fn live_vga_video_parses_without_qxl_attributes() {
        let xml = "<video><model type='vga' vram='16384' heads='1' primary='yes'/></video>";
        let video: Video = quick_xml::de::from_str(xml).expect("parse video");
        assert_eq!(video.model.model_type, "vga");
        assert!(video.model.ram.is_none() && video.model.vgamem.is_none());
    }

    #[test]
    fn defined_domains_carry_no_interface_target() {
        let params = CreateMachineParams {
            name: "vm".to_string(),
            platform: Platform::Windows,
            arch: Arch::X64,
            cpus: 2,
            memory_mb: 2048,
            disk_size_mb: 1024,
            base_image: None,
            provider_config: None,
        };
        let domain = Domain::from_params(
            "malbox-vm".to_string(),
            &params,
            "/d.qcow2".to_string(),
            "malbox-isolated",
        );
        let xml = domain.to_xml().expect("serialise domain");
        let start = xml.find("<interface").expect("interface element");
        let end = xml.find("</interface>").expect("interface end");
        assert!(!xml[start..end].contains("<target"), "{xml}");
        let parsed = Domain::from_xml(&xml).expect("round trip");
        assert!(parsed.devices.interface.target.is_none());
        assert_eq!(
            parsed.devices.interface.source.network.as_deref(),
            Some("malbox-isolated")
        );
    }

    #[test]
    fn nic_on_another_network_moves_keeping_mac_and_model() {
        let xml = "<interface type='network'><mac address='52:54:00:1e:e8:b5'/>\
                   <source network='default'/><model type='e1000'/></interface>";
        let iface: Interface = quick_xml::de::from_str(xml).expect("parse interface");

        let device = iface
            .on_link(&plain("malbox-isolated"))
            .expect("serialise")
            .expect("NIC must move");
        let moved: Interface = quick_xml::de::from_str(&device).expect("parse device");

        assert!(
            device.starts_with("<interface type=\"network\">"),
            "{device}"
        );
        assert_eq!(moved.source.network.as_deref(), Some("malbox-isolated"));
        assert_eq!(moved.mac.expect("mac").address, "52:54:00:1e:e8:b5");
        assert_eq!(moved.model.model_type, "e1000");
        assert!(moved.source.bridge.is_none() && moved.target.is_none());
    }

    #[test]
    fn nic_already_on_the_network_stays() {
        let xml = "<interface type='network'><source network='malbox-isolated'/>\
                   <model type='e1000'/></interface>";
        let iface: Interface = quick_xml::de::from_str(xml).expect("parse interface");
        assert!(
            iface
                .on_link(&plain("malbox-isolated"))
                .expect("serialise")
                .is_none()
        );
    }

    #[test]
    fn filter_and_isolation_survive_a_round_trip() {
        let xml = "<interface type='network'><mac address='52:54:00:1e:e8:b5'/>\
                   <source network='default'/><model type='e1000'/></interface>";
        let iface: Interface = quick_xml::de::from_str(xml).expect("parse interface");
        let closed = LinkTarget {
            network: "malbox-closed".to_string(),
            filter: Some(LinkFilter {
                name: "malbox-closed",
                address: Ipv4Addr::new(192, 168, 160, 10),
            }),
            isolated: true,
        };

        let device = iface
            .on_link(&closed)
            .expect("serialise")
            .expect("NIC must move");
        let moved: Interface = quick_xml::de::from_str(&device).expect("parse device");

        let filterref = moved.filterref.as_ref().expect("filter");
        assert_eq!(filterref.filter, "malbox-closed");
        let parameter = filterref.parameter.first().expect("filter parameter");
        assert_eq!(
            (parameter.name.as_str(), parameter.value.as_str()),
            ("IP", "192.168.160.10")
        );
        assert!(moved.on_link(&closed).expect("serialise").is_none());

        // A filter for another address would block the guest.
        let readdressed = LinkTarget {
            filter: Some(LinkFilter {
                name: "malbox-closed",
                address: Ipv4Addr::new(192, 168, 160, 11),
            }),
            ..closed
        };
        assert!(moved.on_link(&readdressed).expect("serialise").is_some());

        // Same network without filter or isolation is another link.
        let device = moved
            .on_link(&plain("malbox-closed"))
            .expect("serialise")
            .expect("NIC must change");
        assert!(
            !device.contains("filterref") && !device.contains("<port"),
            "{device}"
        );
    }

    #[test]
    fn bridged_nic_moves_to_the_network() {
        let xml = "<interface type='bridge'><source bridge='br0'/>\
                   <model type='virtio'/></interface>";
        let iface: Interface = quick_xml::de::from_str(xml).expect("parse interface");
        let device = iface
            .on_link(&plain("default"))
            .expect("serialise")
            .expect("NIC must move");
        let moved: Interface = quick_xml::de::from_str(&device).expect("parse device");
        assert_eq!(moved.kind, "network");
        assert!(moved.source.bridge.is_none());
        assert_eq!(moved.model.model_type, "virtio");
    }
}
