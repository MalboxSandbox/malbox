//! Ways out of a session namespace: an external tool, or a live exit to the
//! internet that sessions of the same route share.

pub mod external;
pub mod socks5;
pub mod tor;
pub mod wireguard;

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use malbox_gateway_api::proto::open_request::Target;
use sha2::{Digest, Sha256};

use crate::netns::Namespace;
use crate::process::Process;
use crate::{Fault, host};

/// Destinations no live exit forwards to: private, local, documentation and
/// multicast networks.
const RESERVED: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, \
     172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, \
     198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3";
/// Name of the nft table inside namespaces.
const TABLE: &str = "malbox_exit";
/// New connections allowed at once above the per-second rate.
const BURST: u32 = 200;

/// Time limit of the request for the public address, in seconds.
const EXIT_IP_SECS: &str = "15";

/// What guests may do on a live exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Destination ports that are dropped.
    pub blocked_ports: Vec<u16>,
    /// New connections per second.
    pub max_connections_per_sec: u32,
}

/// `meta l4proto { tcp, udp } th dport { ... } drop`, or nothing when no port
/// is blocked: an empty set is a syntax error.
fn blocked_rule(limits: &Limits) -> String {
    if limits.blocked_ports.is_empty() {
        return String::new();
    }
    let ports: Vec<String> = limits.blocked_ports.iter().map(u16::to_string).collect();
    format!(
        "iifname \"eth0\" meta l4proto {{ tcp, udp }} th dport {{ {} }} drop",
        ports.join(", ")
    )
}

fn rate_rule(limits: &Limits) -> String {
    format!(
        "iifname \"eth0\" ct state new limit rate over {}/second burst {BURST} packets drop",
        limits.max_connections_per_sec
    )
}

fn reserved_set() -> String {
    format!("set reserved {{ type ipv4_addr; flags interval; elements = {{ {RESERVED} }}; }}")
}

/// Rules of an exit that forwards guest packets to interface `out`. Guests may
/// ask `resolver`; `redirects` are rules of the nat prerouting chain.
#[must_use]
pub fn forwarding_rules(out: &str, resolver: Ipv4Addr, redirects: &str, limits: &Limits) -> String {
    format!(
        r#"table inet {TABLE} {{
  {reserved}
  chain pre {{ type nat hook prerouting priority dstnat; policy accept;
    {redirects}
  }}
  chain forward {{ type filter hook forward priority filter; policy drop;
    tcp flags syn tcp option maxseg size set rt mtu
    ct state established,related accept
    iifname "eth0" ip daddr {resolver} meta l4proto {{ tcp, udp }} th dport 53 accept
    iifname "eth0" ip daddr @reserved drop
    {blocked}
    {rate}
    iifname "eth0" oifname "{out}" accept
  }}
  chain post {{ type nat hook postrouting priority srcnat; policy accept;
    oifname "{out}" masquerade
  }}
}}
"#,
        reserved = reserved_set(),
        blocked = blocked_rule(limits),
        rate = rate_rule(limits),
    )
}

/// What a live route goes through, with the operator's files read.
#[derive(Debug, Clone)]
enum Kind {
    /// A `WireGuard` tunnel.
    WireGuard(wireguard::Tunnel),
    /// A SOCKS5 proxy.
    Socks5(socks5::Proxy),
    /// The Tor network.
    Tor,
}

/// A live route: what it goes through and what guests may do on it.
#[derive(Debug, Clone)]
pub struct Definition {
    kind: Kind,
    limits: Limits,
    /// Changes whenever the definition does.
    fingerprint: String,
}

impl Definition {
    /// The live exit `target` describes, or `None` when it is not one.
    ///
    /// # Errors
    ///
    /// [`Fault::Invalid`] when a file is missing or wrong,
    /// [`Fault::Unavailable`] when the proxy's name does not resolve.
    pub async fn load(
        target: &Target,
        limits: Limits,
        config_dir: &Path,
    ) -> Result<Option<Self>, Fault> {
        let mut hash = Sha256::new();
        let kind = match target {
            Target::Wireguard(wireguard) => {
                let text = crate::files::read(config_dir, &wireguard.config).await?;
                hash.update(&text);
                Kind::WireGuard(
                    wireguard::parse(&text)
                        .map_err(|e| Fault::Invalid(format!("{}: {e}", wireguard.config)))?,
                )
            }
            Target::Socks5(socks5) => {
                let credentials = match socks5.credentials.as_str() {
                    "" => None,
                    name => Some(crate::files::read(config_dir, name).await?),
                };
                hash.update(credentials.as_deref().unwrap_or_default());
                Kind::Socks5(
                    socks5::Proxy::resolve(&socks5.address, credentials.as_deref(), &socks5.dns)
                        .await?,
                )
            }
            Target::Tor(_) => Kind::Tor,
            Target::Simulator(_) | Target::External(_) => return Ok(None),
        };
        hash.update(format!("{target:?}{limits:?}"));
        Ok(Some(Self {
            kind,
            limits,
            fingerprint: format!("{:x?}", hash.finalize()),
        }))
    }

    /// Whether `exit` was started from the same definition.
    #[must_use]
    pub fn started(&self, exit: &Exit) -> bool {
        self.fingerprint == exit.fingerprint
    }

    /// What the namespace must reach through the host, as a CIDR block.
    #[must_use]
    pub fn uplink(&self) -> Option<String> {
        match &self.kind {
            // Its encrypted socket stays in the host's namespace.
            Kind::WireGuard(_) => None,
            Kind::Socks5(proxy) => Some(proxy.address().ip().to_string()),
            Kind::Tor => Some("0.0.0.0/0".to_string()),
        }
    }

    /// Start the exit in the created `namespace`, whose uplink is installed,
    /// keeping its files in `dir`.
    ///
    /// # Errors
    ///
    /// [`Fault::Unavailable`] when the tunnel, proxy client or Tor does not
    /// come up.
    pub async fn start(&self, namespace: Namespace, dir: &Path) -> Result<Exit, Fault> {
        let mut exit = Exit {
            lease: Arc::new(Lease {
                namespace,
                ended: OnceLock::new(),
            }),
            fingerprint: self.fingerprint.clone(),
            processes: Vec::new(),
            tunnel: None,
            resolver: None,
            proxy: None,
            notes: Vec::new(),
        };
        match &self.kind {
            Kind::WireGuard(tunnel) => tunnel.start(&mut exit, &self.limits).await?,
            Kind::Socks5(proxy) => proxy.start(&mut exit, dir, &self.limits).await?,
            Kind::Tor => tor::start(&mut exit, dir, &self.limits).await?,
        }
        if let Some(resolver) = exit.resolver {
            // `ip netns exec` puts this over /etc/resolv.conf.
            let etc = etc_dir(exit.namespace());
            tokio::fs::create_dir_all(&etc).await?;
            tokio::fs::write(etc.join("resolv.conf"), format!("nameserver {resolver}\n")).await?;
        }
        Ok(exit)
    }
}

fn etc_dir(namespace: &Namespace) -> std::path::PathBuf {
    Path::new("/etc/netns").join(namespace.name())
}

/// A session's hold on an exit. It outlives the exit, whose namespace can
/// belong to another route by then.
#[derive(Debug)]
pub struct Lease {
    namespace: Namespace,
    /// Why the exit was stopped, once it was.
    ended: OnceLock<String>,
}

impl Lease {
    /// The namespace of the exit.
    ///
    /// # Errors
    ///
    /// Why the exit was stopped.
    pub fn namespace(&self) -> Result<&Namespace, &str> {
        match self.ended.get() {
            None => Ok(&self.namespace),
            Some(why) => Err(why),
        }
    }
}

/// A running live exit.
#[derive(Debug)]
pub struct Exit {
    lease: Arc<Lease>,
    /// Remarks for the reports of its sessions.
    pub notes: Vec<String>,
    fingerprint: String,
    processes: Vec<Process>,
    /// Interface that must exist for the exit to work.
    tunnel: Option<&'static str>,
    /// DNS server of the namespace's own programs.
    resolver: Option<Ipv4Addr>,
    /// SOCKS proxy its own programs must use.
    proxy: Option<&'static str>,
}

impl Exit {
    /// The namespace it runs in.
    #[must_use]
    pub fn namespace(&self) -> &Namespace {
        &self.lease.namespace
    }

    /// A hold on the exit for a session; it is in use until all are dropped.
    #[must_use]
    pub fn lease(&self) -> Arc<Lease> {
        Arc::clone(&self.lease)
    }

    /// Whether a session holds a lease.
    #[must_use]
    pub fn in_use(&self) -> bool {
        Arc::strong_count(&self.lease) > 1
    }

    /// Check that the exit's programs and tunnel exist.
    ///
    /// # Errors
    ///
    /// What is gone.
    pub async fn is_up(&mut self) -> Result<(), String> {
        for process in &mut self.processes {
            if let Some(why) = process.exited().await {
                return Err(why);
            }
        }
        if let Some(tunnel) = self.tunnel {
            self.namespace()
                .ip(&format!("link show {tunnel}"))
                .await
                .map_err(|e| e.detail().to_string())?;
        }
        Ok(())
    }

    /// Check that the exit works and return its public address, asking
    /// `url` unless it is empty.
    ///
    /// # Errors
    ///
    /// The reason the exit does not work, or `url` does not answer.
    pub async fn check(&mut self, url: &str) -> Result<Option<String>, String> {
        self.is_up().await?;
        if url.is_empty() {
            return Ok(None);
        }
        let mut args = vec!["-fsS", "--max-time", EXIT_IP_SECS];
        if let Some(proxy) = self.proxy {
            args.extend(["--socks5-hostname", proxy]);
        }
        args.extend(["--", url]);
        let answer = self
            .namespace()
            .run("curl", &args, None)
            .await
            .map_err(|e| e.detail().to_string())?;
        let address = answer
            .trim()
            .parse::<std::net::IpAddr>()
            .map_err(|_| format!("{url} did not answer with an address"))?
            .to_string();
        Ok(Some(address))
    }

    /// Stop the exit because of `why` and remove its namespace.
    pub async fn stop(self, why: &str) {
        // First, so that no session is connected to a namespace being removed.
        // Nothing else ends a lease, so it cannot have ended before.
        let _ = self.lease.ended.set(why.to_string());
        for process in self.processes {
            process.interrupt();
            process.finish(Duration::from_secs(2)).await;
        }
        remove(&self.lease.namespace).await;
    }
}

/// Remove the namespace of an exit, started or not.
pub async fn remove(namespace: &Namespace) {
    namespace.delete().await;
    let _ = tokio::fs::remove_dir_all(etc_dir(namespace)).await;
}

/// A default route through the host, for exits whose own program needs one.
async fn route_through_host(namespace: &Namespace, to: &str) -> Result<(), Fault> {
    let via = host::veth_address(namespace.slot());
    namespace.ip(&format!("route add {to} via {via}")).await?;
    Ok(())
}
