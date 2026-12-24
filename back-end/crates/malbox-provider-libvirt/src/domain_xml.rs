use malbox_machinery::machine::{Arch, CreateMachineParams};
use serde::{Deserialize, Serialize};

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
    /// Uses sensible defaults for disk format (qcow2), network (NAT via
    /// libvirt's default network), and device models. The disk bus is set
    /// to virtio and the NIC model to e1000.
    pub(crate) fn from_params(
        name: String,
        params: &CreateMachineParams,
        disk_path: String,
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
            devices: Devices::defaults(emulator.to_string(), disk_path),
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

impl Devices {
    /// Default device set: virtio qcow2 disk, NAT e1000 NIC, serial console,
    /// guest-agent channel, localhost VNC and standard VGA video. QXL is not
    /// used: distribution QEMU builds (RHEL 9, Fedora) no longer include it.
    fn defaults(emulator: String, disk_path: String) -> Self {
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
            // Default: NAT via libvirt's "default" network with e1000 NIC
            interface: Interface {
                kind: "network".to_string(),
                mac: None,
                source: InterfaceSource {
                    network: Some("default".to_string()),
                    bridge: None,
                },
                target: None,
                model: InterfaceModel {
                    model_type: "e1000".to_string(),
                },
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
        let domain = Domain::from_params("malbox-vm".to_string(), &params, "/d.qcow2".to_string());
        let xml = domain.to_xml().expect("serialise domain");
        let start = xml.find("<interface").expect("interface element");
        let end = xml.find("</interface>").expect("interface end");
        assert!(!xml[start..end].contains("<target"), "{xml}");
        let parsed = Domain::from_xml(&xml).expect("round trip");
        assert!(parsed.devices.interface.target.is_none());
    }
}
