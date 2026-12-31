//! Live exit through a `WireGuard` tunnel.

use std::fmt::Write;
use std::net::Ipv4Addr;

use super::{Exit, Limits, forwarding_rules};
use crate::Fault;
use crate::cmd;
use crate::host::DNS_ADDRESS;

const INTERFACE: &str = "wg0";
/// What `wg-quick` uses on an ordinary Ethernet uplink.
const DEFAULT_MTU: u16 = 1420;

/// A parsed `wg-quick` configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct Tunnel {
    /// `address/prefix` of the interface.
    address: String,
    dns: Ipv4Addr,
    mtu: u16,
    /// What `wg setconf` takes. Holds the private key.
    conf: String,
    notes: Vec<String>,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("address", &self.address)
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Interface,
    Peer,
}

/// An IPv4 `address/prefix`; a bare address is a `/32`.
fn ipv4_cidr(text: &str) -> Option<String> {
    let (address, prefix) = text.split_once('/').unwrap_or((text, "32"));
    let address: Ipv4Addr = address.trim().parse().ok()?;
    let prefix: u8 = prefix.trim().parse().ok().filter(|p| *p <= 32)?;
    Some(format!("{address}/{prefix}"))
}

/// Parse a `wg-quick` file.
///
/// # Errors
///
/// Names the first line that is malformed, or the key that is missing.
pub fn parse(text: &str) -> Result<Tunnel, String> {
    let mut section = Section::None;
    let mut conf = String::new();
    let mut address = None;
    let mut dns = None;
    let mut mtu = DEFAULT_MTU;
    let mut ignored: Vec<String> = Vec::new();
    let mut has_key = false;
    let mut has_endpoint = false;
    for (number, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = match line.to_ascii_lowercase().as_str() {
                "[interface]" => Section::Interface,
                "[peer]" => Section::Peer,
                _ => return Err(format!("line {}: unknown section {line}", number + 1)),
            };
            writeln!(conf, "{line}").expect("writing to a String");
            continue;
        }
        let Some((key, value)) = line.split_once('=').filter(|_| section != Section::None) else {
            return Err(format!("line {}: expected `key = value`", number + 1));
        };
        let (key, value) = (key.trim(), value.trim());
        let lower = key.to_ascii_lowercase();
        let known = match section {
            Section::Interface => match lower.as_str() {
                "address" => {
                    address =
                        address.or_else(|| value.split(',').find_map(|a| ipv4_cidr(a.trim())));
                    continue;
                }
                // Search domains can stand next to the servers.
                "dns" => {
                    dns = dns.or_else(|| value.split(',').find_map(|d| d.trim().parse().ok()));
                    continue;
                }
                "mtu" => {
                    mtu = value
                        .parse()
                        .ok()
                        .filter(|mtu| (576..=9000).contains(mtu))
                        .ok_or_else(|| format!("line {}: invalid MTU", number + 1))?;
                    continue;
                }
                "privatekey" => {
                    has_key = true;
                    true
                }
                "listenport" | "fwmark" => true,
                _ => false,
            },
            Section::Peer => match lower.as_str() {
                "endpoint" => {
                    has_endpoint = true;
                    true
                }
                "publickey" | "presharedkey" | "allowedips" | "persistentkeepalive" => true,
                _ => false,
            },
            Section::None => false,
        };
        if known {
            writeln!(conf, "{key} = {value}").expect("writing to a String");
        } else if !ignored.iter().any(|i| i == key) {
            ignored.push(key.to_string());
        }
    }
    let missing = |what: &str| format!("{what} is missing");
    if !has_key {
        return Err(missing("PrivateKey in [Interface]"));
    }
    if !has_endpoint {
        return Err(missing("Endpoint in [Peer]"));
    }
    Ok(Tunnel {
        address: address.ok_or_else(|| missing("an IPv4 Address in [Interface]"))?,
        dns: dns.ok_or_else(|| missing("an IPv4 DNS server in [Interface]"))?,
        mtu,
        conf,
        notes: if ignored.is_empty() {
            Vec::new()
        } else {
            vec![format!(
                "ignored settings of the WireGuard file: {}",
                ignored.join(", ")
            )]
        },
    })
}

/// What `wg` said without the settings it quotes, which can be a mistyped key:
/// tasks show the message to their submitters.
fn without_values(detail: &str) -> String {
    let lines: Vec<&str> = detail
        .lines()
        .filter_map(|line| line.split('`').next())
        .map(|line| line.trim_end().trim_end_matches(':'))
        .collect();
    lines.join("; ")
}

impl Tunnel {
    pub(super) async fn start(&self, exit: &mut Exit, limits: &Limits) -> Result<(), Fault> {
        // Created in the host's namespace, where its encrypted socket stays:
        // the guests' namespace then has no way out but the tunnel. The host
        // may have a `wg0` of its own, so it is renamed when moved.
        let interface = format!("mbxw{}", exit.namespace().slot());
        cmd::words(&format!("ip link add {interface} type wireguard"))
            .await
            .map_err(|e| {
                Fault::Unavailable(format!(
                    "the host kernel has no WireGuard support ({})",
                    e.detail()
                ))
            })?;
        if let Err(e) = self.configure(&interface, exit).await {
            let _ = cmd::words(&format!("ip link del {interface}")).await;
            return Err(e);
        }
        let namespace = exit.namespace();
        namespace
            .ip(&format!("addr add {} dev {INTERFACE}", self.address))
            .await?;
        namespace
            .ip(&format!("link set {INTERFACE} mtu {} up", self.mtu))
            .await?;
        namespace
            .ip(&format!("route add default dev {INTERFACE}"))
            .await?;
        let dns = self.dns;
        let redirect = format!(
            "iifname \"eth0\" ip daddr {DNS_ADDRESS} meta l4proto {{ tcp, udp }} th dport 53 \
             dnat ip to {dns}:53"
        );
        namespace
            .nft(&forwarding_rules(INTERFACE, dns, &redirect, limits))
            .await?;
        exit.tunnel = Some(INTERFACE);
        exit.resolver = Some(dns);
        exit.notes.clone_from(&self.notes);
        Ok(())
    }

    async fn configure(&self, interface: &str, exit: &Exit) -> Result<(), Fault> {
        // A few attempts at resolving the endpoint, not minutes of them.
        cmd::run(
            "env",
            &[
                "WG_ENDPOINT_RESOLUTION_RETRIES=3",
                "wg",
                "setconf",
                interface,
                "/dev/stdin",
            ],
            Some(&self.conf),
        )
        .await
        .map_err(|e| {
            let detail = e.detail();
            if e.timed_out()
                || detail.contains("Name or service")
                || detail.contains("name resolution")
            {
                Fault::Unavailable(format!("wg setconf: {detail}"))
            } else {
                Fault::Invalid(format!("wg setconf: {}", without_values(detail)))
            }
        })?;
        cmd::words(&format!(
            "ip link set {interface} netns {} name {INTERFACE}",
            exit.namespace().name()
        ))
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = "\
[Interface]
PrivateKey = aGVsbG8=
Address = fd00::2/64, 10.66.0.2/32
DNS = corp.example, 10.64.0.1
PostUp = iptables -A FORWARD -j ACCEPT   # run by wg-quick
Table = off

[Peer]
PublicKey = d29ybGQ=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example:51820
";

    #[test]
    fn wg_quick_files_are_split_into_addresses_and_wg_settings() {
        let tunnel = parse(FULL).expect("valid");
        assert_eq!(tunnel.address, "10.66.0.2/32");
        assert_eq!(tunnel.dns, Ipv4Addr::new(10, 64, 0, 1));
        assert_eq!(tunnel.mtu, 1420);
        assert_eq!(
            tunnel.conf,
            "[Interface]\nPrivateKey = aGVsbG8=\n[Peer]\nPublicKey = d29ybGQ=\n\
             AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example:51820\n"
        );
        assert_eq!(
            tunnel.notes,
            ["ignored settings of the WireGuard file: PostUp, Table"]
        );
        assert!(!format!("{tunnel:?}").contains("aGVsbG8="));
    }

    #[test]
    fn mistyped_keys_are_not_quoted() {
        assert_eq!(
            without_values(
                "Key is not the correct length or format: `aGVsbG8='\nConfiguration parsing error"
            ),
            "Key is not the correct length or format; Configuration parsing error"
        );
    }

    #[test]
    fn missing_settings_are_named() {
        for (line, expected) in [
            ("PrivateKey = aGVsbG8=\n", "PrivateKey"),
            ("Address = fd00::2/64, 10.66.0.2/32\n", "IPv4 Address"),
            ("DNS = corp.example, 10.64.0.1\n", "DNS"),
            ("Endpoint = vpn.example:51820\n", "Endpoint"),
        ] {
            let error = parse(&FULL.replace(line, "")).expect_err(expected);
            assert!(error.contains(expected), "{error}");
        }
        assert!(parse("PrivateKey = x").is_err());
        assert!(parse("[Interface]\nMTU = big").is_err());
    }
}
