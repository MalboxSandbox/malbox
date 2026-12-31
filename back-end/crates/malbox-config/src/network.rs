use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::orchestration::OrchestrationConfig;

/// Built-in route that lets nothing out of the machine's network.
pub const DROP_ROUTE: &str = "drop";
/// Built-in route using the provider's normal network, usually the internet.
pub const OPEN_ROUTE: &str = "open";

/// The `[network]` section: what a detonated sample can reach.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct NetworkConfig {
    /// Route of detonations whose submission and profile name none.
    pub default_route: String,
    /// The `malbox-gateway` daemon; required by every configured route.
    pub gateway: Option<GatewayConfig>,
    /// Routes through the gateway, by name.
    pub routes: BTreeMap<String, RouteConfig>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            default_route: DROP_ROUTE.to_string(),
            gateway: None,
            routes: BTreeMap::new(),
        }
    }
}

/// How the daemon reaches `malbox-gateway`, and limits it applies to live
/// routes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct GatewayConfig {
    /// Unix socket of the gateway.
    pub socket: PathBuf,
    /// Asked for the public address of each live route; empty disables it.
    pub exit_ip_url: String,
    /// Destination ports dropped on live routes.
    pub blocked_ports: Vec<u16>,
    /// Megabytes one detonation may send before it is cut off.
    pub max_upload_mb: u64,
    /// New connections per second a live route accepts.
    pub max_connections_per_sec: u32,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            socket: PathBuf::from("/run/malbox-gateway/gateway.sock"),
            exit_ip_url: "https://api.ipify.org".to_string(),
            blocked_ports: vec![25, 135, 139, 445, 465, 587],
            max_upload_mb: 256,
            max_connections_per_sec: 50,
        }
    }
}

/// One `[network.routes.<name>]` entry. Files are names in the gateway's own
/// configuration directory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
#[expect(
    clippy::exhaustive_enums,
    reason = "malbox-scheduler must translate every kind for the gateway"
)]
pub enum RouteConfig {
    /// A network simulator the gateway starts for each detonation.
    Simulator {
        /// Backend definition, such as `fakenet-ng`.
        backend: String,
        /// Configuration file replacing the backend's own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config: Option<String>,
        /// Address the simulator resolves every name to.
        #[serde(default = "default_dns_response")]
        dns_response: String,
    },
    /// A machine running its own simulator, such as an `INetSim` box.
    External {
        /// Its IPv4 address.
        address: String,
    },
    /// The internet through a `WireGuard` tunnel.
    WireGuard {
        /// `wg-quick` configuration file.
        config: String,
        /// Where the tunnel exits, shown in reports.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        country: Option<String>,
    },
    /// The internet through a SOCKS5 proxy.
    Socks5 {
        /// `host:port` of the proxy.
        address: String,
        /// File with one `user:password` line.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credentials: Option<String>,
        /// DNS server asked over TCP through the proxy.
        #[serde(default = "default_dns")]
        dns: String,
        /// Where the proxy exits, shown in reports.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        country: Option<String>,
    },
    /// The internet through Tor.
    Tor {},
}

fn default_dns_response() -> String {
    "23.192.228.80".to_string()
}

fn default_dns() -> String {
    "1.1.1.1".to_string()
}

impl RouteConfig {
    /// Whether samples on this route reach real systems on the internet.
    #[must_use]
    pub fn is_live(&self) -> bool {
        match self {
            Self::Simulator { .. } | Self::External { .. } => false,
            Self::WireGuard { .. } | Self::Socks5 { .. } | Self::Tor {} => true,
        }
    }

    /// Where the route exits, when configured.
    #[must_use]
    pub fn country(&self) -> Option<&str> {
        match self {
            Self::WireGuard { country, .. } | Self::Socks5 { country, .. } => country.as_deref(),
            Self::Simulator { .. } | Self::External { .. } | Self::Tor {} => None,
        }
    }
}

/// A route looked up by name with [`NetworkConfig::route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "malbox-scheduler must pick a link for every route"
)]
pub enum Route<'a> {
    /// Nothing leaves the machine's network.
    Drop,
    /// The provider's normal network.
    Open,
    /// Through the gateway.
    Gateway(&'a RouteConfig),
}

impl Route<'_> {
    /// Whether samples on this route reach real systems on the internet.
    #[must_use]
    pub fn is_live(self) -> bool {
        match self {
            Self::Drop => false,
            Self::Open => true,
            Self::Gateway(route) => route.is_live(),
        }
    }
}

impl NetworkConfig {
    /// The route called `name`, built-in or configured.
    #[must_use]
    pub fn route(&self, name: &str) -> Option<Route<'_>> {
        match name {
            DROP_ROUTE => Some(Route::Drop),
            OPEN_ROUTE => Some(Route::Open),
            name => self.routes.get(name).map(Route::Gateway),
        }
    }

    /// Every route a detonation can name: the built-in ones first, then the
    /// configured ones in name order.
    pub fn route_names(&self) -> impl Iterator<Item = &str> {
        [DROP_ROUTE, OPEN_ROUTE]
            .into_iter()
            .chain(self.routes.keys().map(String::as_str))
    }
}

fn invalid(field: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::InvalidValue {
        field: field.into(),
        message: message.into(),
    }
}

/// Longest route name.
const MAX_NAME: usize = 32;

fn is_route_name(name: &str) -> bool {
    name.len() <= MAX_NAME
        && !name.starts_with('-')
        && !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A name in the gateway's directory that cannot leave it.
fn is_file_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

fn is_host_port(address: &str) -> bool {
    address.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty()
            && !host.contains(|c: char| c == ':' || c == '/' || c.is_whitespace())
            && port.parse::<u16>().is_ok_and(|port| port != 0)
    })
}

/// Checks routes, their gateway, and every reference to a route.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidValue`] when a route has a reserved or
/// malformed name, a value the gateway cannot use, or no `[network.gateway]`;
/// when `default_route` or a detonation profile names an unknown route; or
/// when a gateway limit is zero.
pub fn validate_network(
    cfg: &NetworkConfig,
    orchestration: &OrchestrationConfig,
) -> Result<(), ConfigError> {
    for (name, route) in &cfg.routes {
        let field = format!("network.routes.{name}");
        if name == DROP_ROUTE || name == OPEN_ROUTE {
            return Err(invalid(field, "name is reserved"));
        }
        if !is_route_name(name) {
            return Err(invalid(
                field,
                "names have at most 32 lowercase letters, digits and '-', and do not start with '-'",
            ));
        }
        if cfg.gateway.is_none() {
            return Err(invalid(field, "needs a [network.gateway] section"));
        }
        validate_route(&field, route)?;
    }
    if let Some(gateway) = &cfg.gateway {
        if gateway.max_upload_mb < 1 {
            return Err(invalid(
                "network.gateway.max_upload_mb",
                "must be at least 1",
            ));
        }
        if gateway.max_connections_per_sec < 1 {
            return Err(invalid(
                "network.gateway.max_connections_per_sec",
                "must be at least 1",
            ));
        }
    }
    let unknown = |field: String, name: &str| {
        let available: Vec<&str> = cfg.route_names().collect();
        invalid(
            field,
            format!(
                "unknown route '{name}'; available: {}",
                available.join(", ")
            ),
        )
    };
    if cfg.route(&cfg.default_route).is_none() {
        return Err(unknown(
            "network.default_route".to_string(),
            &cfg.default_route,
        ));
    }
    for profile in &orchestration.detonation_profiles {
        if let Some(route) = &profile.route
            && cfg.route(route).is_none()
        {
            return Err(unknown(
                format!("orchestration.detonation_profiles.{}.route", profile.name),
                route,
            ));
        }
    }
    Ok(())
}

fn validate_route(field: &str, route: &RouteConfig) -> Result<(), ConfigError> {
    let file = |key: &str, name: &str| {
        if is_file_name(name) {
            Ok(())
        } else {
            Err(invalid(
                format!("{field}.{key}"),
                "must be the name of a file in the gateway's configuration directory",
            ))
        }
    };
    let ipv4 = |key: &str, address: &str| match address.parse::<Ipv4Addr>() {
        Ok(_) => Ok(()),
        Err(_) => Err(invalid(format!("{field}.{key}"), "must be an IPv4 address")),
    };
    match route {
        RouteConfig::Simulator {
            backend,
            config,
            dns_response,
        } => {
            file("backend", backend)?;
            if let Some(config) = config {
                file("config", config)?;
            }
            ipv4("dns_response", dns_response)
        }
        RouteConfig::External { address } => ipv4("address", address),
        RouteConfig::WireGuard { config, .. } => file("config", config),
        RouteConfig::Socks5 {
            address,
            credentials,
            dns,
            ..
        } => {
            if !is_host_port(address) {
                return Err(invalid(format!("{field}.address"), "must be host:port"));
            }
            if let Some(credentials) = credentials {
                file("credentials", credentials)?;
            }
            ipv4("dns", dns)
        }
        RouteConfig::Tor {} => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = r#"
default_route = "fakenet"
[gateway]
max_upload_mb = 16
[routes.fakenet]
kind = "simulator"
backend = "fakenet-ng"
[routes.lab]
kind = "external"
address = "10.20.0.5"
[routes.vpn-de]
kind = "wireguard"
config = "vpn-de.conf"
country = "DE"
[routes.residential]
kind = "socks5"
address = "proxy.example:1080"
credentials = "residential.txt"
[routes.tor]
kind = "tor"
"#;

    fn parse(toml: &str) -> NetworkConfig {
        toml::from_str(toml).expect("parses")
    }

    fn check(cfg: &NetworkConfig) -> Result<(), String> {
        validate_network(cfg, &OrchestrationConfig::default()).map_err(|e| e.to_string())
    }

    #[test]
    fn every_route_kind_parses_and_validates() {
        let cfg = parse(FULL);
        check(&cfg).expect("valid");
        let live: Vec<&str> = cfg
            .route_names()
            .filter(|name| cfg.route(name).expect("listed route").is_live())
            .collect();
        assert_eq!(live, ["open", "residential", "tor", "vpn-de"]);
        assert_eq!(cfg.routes["vpn-de"].country(), Some("DE"));
        assert!(matches!(
            &cfg.routes["residential"],
            RouteConfig::Socks5 { dns, .. } if dns == "1.1.1.1"
        ));
        assert_eq!(cfg.gateway.as_ref().expect("gateway").max_upload_mb, 16);

        let text = toml::to_string(&cfg).expect("serialises");
        assert_eq!(parse(&text), cfg);
    }

    #[test]
    fn nothing_leaves_by_default() {
        let cfg = NetworkConfig::default();
        check(&cfg).expect("valid");
        assert_eq!(cfg.route(&cfg.default_route), Some(Route::Drop));
    }

    #[test]
    fn typos_in_a_route_are_rejected() {
        let error = toml::from_str::<NetworkConfig>(
            "[routes.lab]\nkind = \"external\"\naddress = \"10.0.0.1\"\ncuntry = \"DE\"\n",
        )
        .expect_err("unknown key")
        .to_string();
        assert!(error.contains("cuntry"), "{error}");
    }

    #[test]
    fn unusable_routes_are_rejected_by_field() {
        let route = |name: &str, body: &str| format!("[gateway]\n[routes.{name}]\n{body}\n");
        for (toml, field) in [
            (route("open", "kind = \"tor\""), "network.routes.open"),
            (route("Tor", "kind = \"tor\""), "network.routes.Tor"),
            (route("-a", "kind = \"tor\""), "network.routes.-a"),
            (
                "[routes.tor]\nkind = \"tor\"\n".to_string(),
                "[network.gateway]",
            ),
            (
                route("a", "kind = \"external\"\naddress = \"lab.example\""),
                "network.routes.a.address",
            ),
            (
                route("a", "kind = \"wireguard\"\nconfig = \"../wg.conf\""),
                "network.routes.a.config",
            ),
            (
                route(
                    "a",
                    "kind = \"socks5\"\naddress = \"h:1\"\ncredentials = \"..\"",
                ),
                "network.routes.a.credentials",
            ),
            (
                route("a", "kind = \"socks5\"\naddress = \"proxy.example\""),
                "network.routes.a.address",
            ),
            (
                "default_route = \"nope\"".to_string(),
                "network.default_route",
            ),
            (
                "[gateway]\nmax_connections_per_sec = 0".to_string(),
                "network.gateway.max_connections_per_sec",
            ),
        ] {
            let error = check(&parse(&toml)).expect_err(&toml);
            assert!(error.contains(field), "{toml}: {error}");
        }
    }

    #[test]
    fn profiles_must_name_known_routes() {
        let orchestration: OrchestrationConfig = toml::from_str(
            "[[detonation_profiles]]\nname = \"win\"\naccepts = \".*\"\nplatform = \"windows\"\nroute = \"lab\"\n",
        )
        .expect("parses");
        assert!(validate_network(&parse(FULL), &orchestration).is_ok());
        let error = validate_network(&NetworkConfig::default(), &orchestration)
            .expect_err("no such route")
            .to_string();
        assert!(
            error.contains("detonation_profiles.win.route")
                && error.contains("available: drop, open"),
            "{error}"
        );
    }
}
