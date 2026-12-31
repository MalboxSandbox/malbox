//! Machine bridge networks, one per link mode, and static IP assignment.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::Ipv4Addr;

use bollard::Docker;
use bollard::models::{Ipam, IpamConfig, NetworkCreateRequest, NetworkInspect};
use malbox_machinery::LinkMode;
use sha2::{Digest, Sha256};
use tracing::info;

use crate::error::status;
use crate::{ContainerError, ContainerProviderConfig, EngineKind, LABEL_MANAGED};

/// Docker bridge option naming the host interface.
const OPTION_BRIDGE_NAME: &str = "com.docker.network.bridge.name";
/// Docker bridge option for traffic between containers of the network.
const OPTION_ICC: &str = "com.docker.network.bridge.enable_icc";
/// Docker bridge option choosing between NAT and plain routing. In `nat` mode
/// Docker drops packets to container addresses that do not arrive on the
/// bridge, which includes the replies of the malbox gateway.
const OPTION_GATEWAY_MODE: &str = "com.docker.network.bridge.gateway_mode_ipv4";

/// IPv4 network in CIDR form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ipv4Subnet {
    network: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Subnet {
    /// Parse `a.b.c.d/p` with `p` in `8..=29` and no host bits set.
    pub(crate) fn parse(s: &str) -> Result<Self, ContainerError> {
        let invalid = || {
            ContainerError::Config(format!(
                "invalid subnet '{s}': expected an IPv4 network address with prefix 8..=29"
            ))
        };
        let (addr, prefix) = s.split_once('/').ok_or_else(invalid)?;
        let addr: Ipv4Addr = addr.parse().map_err(|_| invalid())?;
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        if !(8..=29).contains(&prefix) {
            return Err(invalid());
        }
        let subnet = Self {
            network: addr,
            prefix,
        };
        if u32::from(addr) & !subnet.mask() != 0 {
            return Err(invalid());
        }
        Ok(subnet)
    }

    fn mask(self) -> u32 {
        u32::MAX << (32 - self.prefix)
    }

    fn broadcast(self) -> u32 {
        u32::from(self.network) | !self.mask()
    }

    /// The `n`th block of the same size after this one, unless it lies past
    /// the end of the address space.
    fn following(self, n: u32) -> Option<Self> {
        let size = 1u32 << (32 - self.prefix);
        let network = n
            .checked_mul(size)
            .and_then(|offset| u32::from(self.network).checked_add(offset))?;
        Some(Self {
            network: network.into(),
            prefix: self.prefix,
        })
    }

    fn overlaps(self, other: Self) -> bool {
        u32::from(self.network) <= other.broadcast() && u32::from(other.network) <= self.broadcast()
    }

    fn is_private(self) -> bool {
        self.network.is_private() && Ipv4Addr::from(self.broadcast()).is_private()
    }

    /// First host address, used as the bridge gateway.
    pub(crate) fn gateway(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) + 1)
    }

    /// Assignable machine addresses: after the gateway, before broadcast.
    pub(crate) fn hosts(self) -> impl Iterator<Item = Ipv4Addr> {
        (u32::from(self.network) + 2..self.broadcast()).map(Ipv4Addr::from)
    }
}

impl fmt::Display for Ipv4Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// The subnet of each link mode. All have the same size, so a machine keeps
/// its host number in every mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Subnets {
    pub(crate) open: Ipv4Subnet,
    closed: Ipv4Subnet,
    gateway: Ipv4Subnet,
}

impl Subnets {
    /// The configured subnets; the closed and gateway ones default to the two
    /// blocks after the open one.
    pub(crate) fn from_config(cfg: &ContainerProviderConfig) -> Result<Self, ContainerError> {
        let open = Ipv4Subnet::parse(&cfg.subnet)?;
        let resolve = |key: &str, configured: Option<&str>, n: u32| match configured {
            Some(subnet) => Ipv4Subnet::parse(subnet),
            None => open
                .following(n)
                .filter(|subnet| subnet.is_private())
                .ok_or_else(|| {
                    ContainerError::Config(format!(
                        "no private block follows subnet '{open}'; set {key}"
                    ))
                }),
        };
        let closed = resolve("closed_subnet", cfg.closed_subnet.as_deref(), 1)?;
        let gateway = resolve("gateway_subnet", cfg.gateway_subnet.as_deref(), 2)?;
        let named = [
            ("subnet", open),
            ("closed_subnet", closed),
            ("gateway_subnet", gateway),
        ];
        for (i, (key, subnet)) in named.into_iter().enumerate() {
            if !subnet.is_private() {
                return Err(ContainerError::Config(format!(
                    "{key} '{subnet}' must be a private IPv4 network"
                )));
            }
            if subnet.prefix != open.prefix {
                return Err(ContainerError::Config(format!(
                    "{key} '{subnet}' must have the prefix length of subnet '{open}'"
                )));
            }
            if let Some((other, _)) = named[..i].iter().find(|(_, s)| s.overlaps(subnet)) {
                return Err(ContainerError::Config(format!(
                    "{key} '{subnet}' overlaps {other}; set another {key}"
                )));
            }
        }
        Ok(Self {
            open,
            closed,
            gateway,
        })
    }

    pub(crate) fn of(&self, link: LinkMode) -> Ipv4Subnet {
        match link {
            LinkMode::Open => self.open,
            LinkMode::Closed => self.closed,
            LinkMode::Gateway => self.gateway,
        }
    }

    /// The address a machine with open address `ip` has on `link`.
    pub(crate) fn address(&self, ip: Ipv4Addr, link: LinkMode) -> Ipv4Addr {
        let host = u32::from(ip) & !self.open.mask();
        Ipv4Addr::from(u32::from(self.of(link).network) | host)
    }
}

/// The network of a link mode as malbox creates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetworkSpec {
    pub(crate) name: String,
    subnet: Ipv4Subnet,
    /// No route to anything but the host.
    internal: bool,
    options: HashMap<String, String>,
    /// Host bridge interface, when malbox names it.
    pub(crate) bridge: Option<String>,
    engine: EngineKind,
}

impl NetworkSpec {
    /// The network of `link`. Podman knows none of Docker's bridge
    /// options but the interface name.
    pub(crate) fn new(
        cfg: &ContainerProviderConfig,
        subnets: &Subnets,
        link: LinkMode,
        engine: EngineKind,
    ) -> Self {
        let name = network_name(&cfg.network, link);
        let subnet = subnets.of(link);
        let suffix = match link {
            LinkMode::Open => {
                return Self {
                    name,
                    subnet,
                    internal: cfg.internal,
                    options: HashMap::new(),
                    bridge: None,
                    engine,
                };
            }
            LinkMode::Closed => 'c',
            LinkMode::Gateway => 'g',
        };
        // Interface names hold 15 bytes, fewer than a network name may have.
        let digest = hex::encode(Sha256::digest(cfg.network.as_bytes()));
        let bridge = format!("mbx-{}{suffix}", &digest[..8]);
        let mut options = HashMap::from([(OPTION_BRIDGE_NAME.to_string(), bridge.clone())]);
        if engine == EngineKind::Docker {
            options.insert(OPTION_ICC.to_string(), "false".to_string());
        }
        if link == LinkMode::Gateway {
            options.insert(OPTION_GATEWAY_MODE.to_string(), "routed".to_string());
        }
        Self {
            name,
            subnet,
            internal: link == LinkMode::Closed,
            options,
            bridge: Some(bridge),
            engine,
        }
    }

    /// Refuse an existing network that would let guest traffic out: malbox
    /// must have created it, or it must be configured the same.
    fn verify(&self, existing: &NetworkInspect) -> Result<(), ContainerError> {
        let expected = self.subnet.to_string();
        let same_subnet = existing
            .ipam
            .as_ref()
            .and_then(|ipam| ipam.config.as_deref())
            .unwrap_or_default()
            .iter()
            .any(|c| c.subnet.as_deref() == Some(expected.as_str()));
        if !same_subnet {
            return Err(ContainerError::Config(format!(
                "network '{}' exists with a different subnet; expected {expected}",
                self.name
            )));
        }
        // The open network is the operator's: only its addresses matter.
        if self.bridge.is_none() {
            return Ok(());
        }
        if self.internal && existing.internal != Some(true) {
            return Err(ContainerError::Config(format!(
                "network '{}' exists but is not internal; remove it",
                self.name
            )));
        }
        // Podman applies the options but does not report them.
        if self.engine == EngineKind::Podman {
            return Ok(());
        }
        for key in [OPTION_BRIDGE_NAME, OPTION_ICC, OPTION_GATEWAY_MODE] {
            let Some(value) = self.options.get(key) else {
                continue;
            };
            let actual = existing.options.as_ref().and_then(|o| o.get(key));
            if actual != Some(value) {
                return Err(ContainerError::Config(format!(
                    "network '{}' exists without {key}={value}; remove it",
                    self.name
                )));
            }
        }
        Ok(())
    }
}

/// Name of the network `link` uses when the open one is called `network`.
pub(crate) fn network_name(network: &str, link: LinkMode) -> String {
    match link {
        LinkMode::Open => network.to_string(),
        LinkMode::Closed | LinkMode::Gateway => format!("{network}-{link}"),
    }
}

/// Lowest host address of `subnet` not in `taken`.
pub(crate) fn pick_ip(subnet: Ipv4Subnet, taken: &HashSet<Ipv4Addr>) -> Option<Ipv4Addr> {
    subnet.hosts().find(|ip| !taken.contains(ip))
}

/// Create the network if missing; verify it otherwise.
pub(crate) async fn ensure(docker: &Docker, spec: &NetworkSpec) -> Result<(), ContainerError> {
    match docker.inspect_network(&spec.name, None).await {
        Ok(network) => spec.verify(&network),
        Err(e) if status(&e) == Some(404) => {
            docker
                .create_network(NetworkCreateRequest {
                    name: spec.name.clone(),
                    driver: Some("bridge".to_string()),
                    internal: Some(spec.internal),
                    options: (!spec.options.is_empty()).then(|| spec.options.clone()),
                    // Daemons can enable IPv6 by default; ours must not have it.
                    enable_ipv6: spec.bridge.is_some().then_some(false),
                    ipam: Some(Ipam {
                        config: Some(vec![IpamConfig {
                            subnet: Some(spec.subnet.to_string()),
                            gateway: Some(spec.subnet.gateway().to_string()),
                            ..Default::default()
                        }]),
                        ..Default::default()
                    }),
                    labels: Some(HashMap::from([(
                        LABEL_MANAGED.to_string(),
                        "true".to_string(),
                    )])),
                    ..Default::default()
                })
                .await?;
            info!(network = %spec.name, subnet = %spec.subnet, internal = spec.internal, "Created container network");
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn config(toml: &[(&str, &str)]) -> ContainerProviderConfig {
        let table: std::collections::BTreeMap<_, _> = toml.iter().copied().collect();
        malbox_machinery::provider::config::deserialize(&table.into()).unwrap()
    }

    #[test]
    fn machines_keep_their_host_number_on_every_link() {
        let subnets = Subnets::from_config(&config(&[])).unwrap();
        let open = ip("172.30.0.7");
        assert_eq!(subnets.address(open, LinkMode::Open), open);
        assert_eq!(subnets.address(open, LinkMode::Closed), ip("172.30.1.7"));
        assert_eq!(subnets.address(open, LinkMode::Gateway), ip("172.30.2.7"));
    }

    #[test]
    fn unusable_link_subnets_name_the_key_to_set() {
        for (entries, expected) in [
            (
                &[("closed_subnet", "172.30.0.0/24")][..],
                "closed_subnet '172.30.0.0/24' overlaps subnet",
            ),
            (
                &[("gateway_subnet", "172.30.1.0/24")],
                "gateway_subnet '172.30.1.0/24' overlaps closed_subnet",
            ),
            (
                &[("closed_subnet", "10.0.0.0/16")],
                "closed_subnet '10.0.0.0/16' must have the prefix length",
            ),
            (
                &[("gateway_subnet", "8.8.8.0/24")],
                "gateway_subnet '8.8.8.0/24' must be a private",
            ),
            // The block after next is 172.32.0.0/16, which is public.
            (&[("subnet", "172.30.0.0/16")], "set gateway_subnet"),
        ] {
            let error = Subnets::from_config(&config(entries))
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{entries:?}: {error}");
        }
    }

    #[test]
    fn existing_networks_that_leak_are_refused() {
        let cfg = config(&[]);
        let subnets = Subnets::from_config(&cfg).unwrap();
        let existing = |subnet: &str, internal, options: &[(&str, &str)]| NetworkInspect {
            internal: Some(internal),
            ipam: Some(Ipam {
                config: Some(vec![IpamConfig {
                    subnet: Some(subnet.to_string()),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            options: Some(
                options
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
            ),
            ..Default::default()
        };

        let closed = NetworkSpec::new(&cfg, &subnets, LinkMode::Closed, EngineKind::Docker);
        let icc = (OPTION_ICC, "false");
        let bridge = closed.bridge.as_deref().unwrap();
        let ours = [icc, (OPTION_BRIDGE_NAME, bridge)];
        assert!(
            closed
                .verify(&existing("172.30.1.0/24", true, &ours))
                .is_ok()
        );
        assert!(
            closed
                .verify(&existing("172.30.1.0/24", false, &ours))
                .is_err()
        );
        // The gateway would guard an interface nobody is on.
        let unnamed = closed.verify(&existing("172.30.1.0/24", true, &[icc]));
        let error = unnamed.unwrap_err().to_string();
        assert!(error.contains("bridge.name"), "{error}");

        let gateway = NetworkSpec::new(&cfg, &subnets, LinkMode::Gateway, EngineKind::Docker);
        let bridge = gateway.bridge.as_deref().unwrap();
        let nat = existing("172.30.2.0/24", false, &[icc, (OPTION_BRIDGE_NAME, bridge)]);
        let error = gateway.verify(&nat).unwrap_err().to_string();
        assert!(error.contains("gateway_mode_ipv4=routed"), "{error}");

        let open = NetworkSpec::new(&cfg, &subnets, LinkMode::Open, EngineKind::Docker);
        assert!(open.verify(&existing("172.30.0.0/24", false, &[])).is_ok());
    }

    #[test]
    fn parse_and_gateway() {
        let subnet = Ipv4Subnet::parse("172.30.0.0/24").unwrap();
        assert_eq!(subnet.gateway(), ip("172.30.0.1"));
        assert_eq!(subnet.to_string(), "172.30.0.0/24");
    }

    #[test]
    fn pick_ip_takes_lowest_free_host() {
        let subnet = Ipv4Subnet::parse("172.30.0.0/24").unwrap();
        assert_eq!(pick_ip(subnet, &HashSet::new()), Some(ip("172.30.0.2")));
        let taken = HashSet::from([ip("172.30.0.2"), ip("172.30.0.3")]);
        assert_eq!(pick_ip(subnet, &taken), Some(ip("172.30.0.4")));
    }

    #[test]
    fn pick_ip_exhausted() {
        // /30 is rejected by `parse`; build it directly to exercise exhaustion.
        let subnet = Ipv4Subnet {
            network: ip("10.0.0.0"),
            prefix: 30,
        };
        assert_eq!(pick_ip(subnet, &HashSet::from([ip("10.0.0.2")])), None);
    }

    #[test]
    fn parse_rejects_invalid() {
        assert!(Ipv4Subnet::parse("::/64").is_err());
        assert!(Ipv4Subnet::parse("10.0.0.0/31").is_err());
        assert!(Ipv4Subnet::parse("10.0.0.5/24").is_err());
    }
}
