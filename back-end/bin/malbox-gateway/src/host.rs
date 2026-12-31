//! The host side: which guest packets go into which session namespace, and
//! everything they may not reach.
//!
//! Marks, tables and names are in ranges of our own, so leftovers of a
//! crashed gateway are recognised and removed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::Ipv4Addr;

use crate::cmd::{self, CmdError};

/// Marks are this plus the session slot.
pub const MARK_BASE: u32 = 0x4d42_0000;
/// The bits of a mark that identify it as ours.
const MARK_MASK: u32 = 0xffff_0000;
/// Routing tables are this plus the session slot.
const TABLE_BASE: u32 = 21_000;
/// Priority of our `ip rule`s: after `local`, before everything else.
const RULE_PRIORITY: u32 = 100;
/// Highest session and namespace slot.
pub const MAX_SLOT: u8 = 250;
/// Metric of the route that keeps a session closed once its namespace died.
const UNREACHABLE_METRIC: u32 = 4_278_198_272;
/// Address guests on container networks use for DNS. No host has it.
pub const DNS_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
/// Name of the host table.
pub const TABLE: &str = "malbox_gateway";
/// Name prefix of the per-session tables.
const SESSION_TABLE: &str = "malbox_session_";

/// The mark of packets of session `slot`.
#[must_use]
pub fn mark(slot: u8) -> u32 {
    MARK_BASE + u32::from(slot)
}

fn table(slot: u8) -> u32 {
    TABLE_BASE + u32::from(slot)
}

/// Host end of the veth pair of namespace `slot`.
#[must_use]
pub fn veth(slot: u8) -> String {
    format!("mbxg{slot}")
}

/// Host address of the veth pair of namespace `slot`.
#[must_use]
pub fn veth_address(slot: u8) -> Ipv4Addr {
    Ipv4Addr::new(198, 18, slot, 1)
}

/// Namespace address of the veth pair of namespace `slot`.
#[must_use]
pub fn peer_address(slot: u8) -> Ipv4Addr {
    Ipv4Addr::new(198, 18, slot, 2)
}

/// Whether `name` can be an interface name, and so stand quoted in a ruleset.
#[must_use]
pub fn is_interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Everything the host table is made of.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// Interfaces guests are on.
    pub guarded: BTreeSet<String>,
    /// What each namespace slot may reach through the host, as CIDR blocks.
    pub uplinks: BTreeMap<u8, String>,
    /// Session slot of each attached guest.
    pub sessions: BTreeMap<Ipv4Addr, u8>,
}

fn elements(items: impl IntoIterator<Item = String>) -> String {
    let items: Vec<String> = items.into_iter().collect();
    if items.is_empty() {
        String::new()
    } else {
        format!(" elements = {{ {} }};", items.join(", "))
    }
}

/// The complete host table for `state`, replacing the current one when loaded.
#[must_use]
pub fn render(state: &State) -> String {
    let guarded = elements(state.guarded.iter().map(|name| format!("\"{name}\"")));
    let uplinks = elements(
        state
            .uplinks
            .iter()
            .map(|(slot, to)| format!("\"{}\" . {to}", veth(*slot))),
    );
    let sessions = elements(
        state
            .sessions
            .iter()
            .map(|(guest, slot)| format!("{guest} : {:#x}", mark(*slot))),
    );
    // Looking a guest up in an empty map would be an error.
    let steer = if state.sessions.is_empty() {
        ""
    } else {
        "\n    iifname @guarded meta mark set ip saddr map @sessions ct mark set meta mark"
    };
    format!(
        r#"table inet {TABLE} {{}}
delete table inet {TABLE}
table inet {TABLE} {{
  set guarded {{ type ifname;{guarded} }}
  set uplinks {{ type ifname . ipv4_addr; flags interval;{uplinks} }}
  map sessions {{ type ipv4_addr : mark;{sessions} }}
  chain steer {{ type filter hook prerouting priority mangle; policy accept;
    iifname "mbxg*" ct direction reply meta mark set ct mark accept
    iifname @guarded meta nfproto ipv6 drop
    iifname @guarded udp dport 67 accept
    iifname @guarded ct direction reply accept
    iifname @guarded ip saddr != @sessions fib daddr type local drop{steer}
  }}
  chain dns {{ type nat hook prerouting priority dstnat; policy accept;
    iifname @guarded meta mark & {MARK_MASK:#x} == {MARK_BASE:#x} meta l4proto {{ tcp, udp }} th dport 53 fib daddr type local dnat ip to {DNS_ADDRESS}:53
  }}
  chain host {{ type filter hook input priority filter - 10; policy accept;
    iifname @guarded udp dport 67 accept
    iifname @guarded ct state established,related accept
    iifname @guarded drop
    iifname "mbxg*" ct state established,related accept
    iifname "mbxg*" drop
  }}
  chain transit {{ type filter hook forward priority filter - 10; policy accept;
    iifname @guarded ct direction reply accept
    iifname @guarded meta mark & {MARK_MASK:#x} != {MARK_BASE:#x} drop
    iifname "mbxg*" ct direction reply accept
    iifname . ip daddr @uplinks accept
    iifname "mbxg*" drop
  }}
  chain uplink {{ type nat hook postrouting priority srcnat; policy accept;
    ip saddr 198.18.0.0/15 oifname != "mbxg*" masquerade
  }}
}}
"#
    )
}

/// Load the host table for `state`, atomically replacing the current one.
///
/// # Errors
///
/// Fails when `nft` refuses the ruleset; the previous one stays active.
pub async fn apply(state: &State) -> Result<(), CmdError> {
    cmd::run("nft", &["-f", "-"], Some(&render(state)))
        .await
        .map(drop)
}

/// Whether the host table is loaded.
pub async fn is_loaded() -> bool {
    cmd::words(&format!("nft list table inet {TABLE}"))
        .await
        .is_ok()
}

/// A guest routed into a namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// The guest's address.
    pub guest: Ipv4Addr,
    /// The guarded interface it is on.
    pub interface: String,
}

/// Route marked packets of session `slot` into namespace `namespace` and the
/// namespace's replies back to the guest. Without the namespace they are
/// unroutable rather than sent to the host's own default route.
///
/// # Errors
///
/// Fails when a route or rule cannot be installed.
pub async fn attach(slot: u8, namespace: u8, to: &Attachment) -> Result<(), CmdError> {
    let table = table(slot);
    let Attachment { guest, interface } = to;
    cmd::words(&format!(
        "ip route replace unreachable default metric {UNREACHABLE_METRIC} table {table}"
    ))
    .await?;
    cmd::words(&format!(
        "ip route replace default via {} dev {} table {table}",
        peer_address(namespace),
        veth(namespace)
    ))
    .await?;
    cmd::words(&format!(
        "ip route replace {guest}/32 dev {interface} table {table}"
    ))
    .await?;
    // `ip rule add` does not refuse duplicates.
    let mark = mark(slot);
    let _ = cmd::words(&format!(
        "ip rule del fwmark {mark:#x} lookup {table} priority {RULE_PRIORITY}"
    ))
    .await;
    cmd::words(&format!(
        "ip rule add fwmark {mark:#x} lookup {table} priority {RULE_PRIORITY}"
    ))
    .await
    .map(drop)
}

/// Undo [`attach`], as far as it happened.
pub async fn detach(slot: u8) {
    let table = table(slot);
    let _ = cmd::words(&format!(
        "ip rule del fwmark {:#x} lookup {table} priority {RULE_PRIORITY}",
        mark(slot)
    ))
    .await;
    let _ = cmd::words(&format!("ip route flush table {table}")).await;
}

/// The table counting what a session uploads. It is separate from the host
/// table, whose replacement would reset the count.
fn render_quota(slot: u8, to: &Attachment, max_upload_mb: u64) -> String {
    let Attachment { guest, interface } = to;
    let mut text = String::new();
    writeln!(
        text,
        "table inet {SESSION_TABLE}{slot} {{}}\ndelete table inet {SESSION_TABLE}{slot}\n\
         table inet {SESSION_TABLE}{slot} {{\n  \
         chain forward {{ type filter hook forward priority filter - 9; policy accept;\n    \
         iifname \"{interface}\" ip saddr {guest} quota over {max_upload_mb} mbytes drop\n  }}\n}}"
    )
    .expect("writing to a String");
    text
}

/// Start counting the guest's upload against `max_upload_mb`.
///
/// # Errors
///
/// Fails when `nft` refuses the table.
pub async fn limit_upload(slot: u8, to: &Attachment, max_upload_mb: u64) -> Result<(), CmdError> {
    let rules = render_quota(slot, to, max_upload_mb);
    cmd::run("nft", &["-f", "-"], Some(&rules)).await.map(drop)
}

/// Remove the table of [`limit_upload`], if there is one.
pub async fn unlimit_upload(slot: u8) {
    let _ = cmd::words(&format!("nft delete table inet {SESSION_TABLE}{slot}")).await;
}

/// Remove rules, routing tables and per-session nft tables a previous gateway
/// left. The host table stays: it keeps running guests blocked.
pub async fn clean() {
    for slot in 1..=MAX_SLOT {
        // One rule per slot; deleting stops at the first slot without one only
        // for that slot.
        let rule = format!(
            "ip rule del fwmark {:#x} lookup {} priority {RULE_PRIORITY}",
            mark(slot),
            table(slot)
        );
        if cmd::words(&rule).await.is_ok() {
            let _ = cmd::words(&format!("ip route flush table {}", table(slot))).await;
        }
    }
    let Ok(tables) = cmd::words("nft list tables inet").await else {
        return;
    };
    for name in tables
        .split_whitespace()
        .filter(|word| word.starts_with(SESSION_TABLE))
    {
        let _ = cmd::words(&format!("nft delete table inet {name}")).await;
    }
}

/// Let the host forward, and keep the policy other software gave the
/// `FORWARD` chain (Docker: drop) from applying to our interfaces.
///
/// # Errors
///
/// Fails when forwarding cannot be enabled or `iptables` refuses the rules.
pub async fn enable_forwarding() -> Result<(), CmdError> {
    cmd::run(
        "sh",
        &["-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"],
        None,
    )
    .await?;
    accept_forwarding("iptables").await?;
    // Hosts mixing both back ends evaluate both.
    let legacy = tokio::fs::read_to_string("/proc/net/ip_tables_names")
        .await
        .is_ok_and(|names| names.lines().any(|name| name == "filter"));
    if legacy {
        accept_forwarding("iptables-legacy").await?;
    }
    Ok(())
}

async fn accept_forwarding(iptables: &str) -> Result<(), CmdError> {
    for direction in ["-i", "-o"] {
        let rule = format!("FORWARD {direction} mbxg+ -j ACCEPT");
        if cmd::words(&format!("{iptables} -C {rule}")).await.is_err() {
            cmd::words(&format!("{iptables} -I {rule}")).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guest(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 161, last)
    }

    fn line<'a>(rules: &'a str, needle: &str) -> &'a str {
        rules
            .lines()
            .find(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no '{needle}' in {rules}"))
            .trim()
    }

    #[test]
    fn without_sessions_nothing_is_steered() {
        let rules = render(&State::default());
        assert_eq!(line(&rules, "set guarded"), "set guarded { type ifname; }");
        assert_eq!(
            line(&rules, "map sessions"),
            "map sessions { type ipv4_addr : mark; }"
        );
        assert!(!rules.contains("map @sessions"), "{rules}");
        // Guests that are not attached are still dropped.
        assert!(rules.contains("meta mark & 0xffff0000 != 0x4d420000 drop"));
        assert!(
            rules.starts_with("table inet malbox_gateway {}\ndelete table inet malbox_gateway\n")
        );
    }

    #[test]
    fn sessions_are_steered_by_their_slot() {
        let mut state = State {
            guarded: BTreeSet::from(["virbr-mbx-g".to_string()]),
            uplinks: BTreeMap::from([(1, "10.20.0.5".to_string())]),
            sessions: BTreeMap::from([(guest(23), 1)]),
        };
        let rules = render(&state);
        assert_eq!(
            line(&rules, "set guarded"),
            r#"set guarded { type ifname; elements = { "virbr-mbx-g" }; }"#
        );
        assert_eq!(
            line(&rules, "set uplinks"),
            r#"set uplinks { type ifname . ipv4_addr; flags interval; elements = { "mbxg1" . 10.20.0.5 }; }"#
        );
        assert_eq!(
            line(&rules, "map sessions"),
            "map sessions { type ipv4_addr : mark; elements = { 192.168.161.23 : 0x4d420001 }; }"
        );
        assert_eq!(
            line(&rules, "map @sessions"),
            "iifname @guarded meta mark set ip saddr map @sessions ct mark set meta mark"
        );

        state.sessions.insert(guest(24), 250);
        assert_eq!(
            line(&render(&state), "map sessions"),
            "map sessions { type ipv4_addr : mark; elements = { 192.168.161.23 : 0x4d420001, 192.168.161.24 : 0x4d4200fa }; }"
        );
    }

    #[test]
    fn interface_names_cannot_break_out_of_the_ruleset() {
        assert!(is_interface_name("virbr-mbx-g"));
        for bad in ["", "a\"b", "a b", "0123456789abcdef", "a;b"] {
            assert!(!is_interface_name(bad), "{bad:?}");
        }
    }
}
