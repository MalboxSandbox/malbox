//! Network namespaces a target runs in, each with one veth pair to the host.

use std::net::Ipv4Addr;

use crate::cmd::{self, CmdError};
use crate::host;

/// Name prefix of every namespace the gateway creates.
const PREFIX: &str = "mbx-";

/// A network namespace of the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Namespace {
    slot: u8,
    name: String,
}

impl Namespace {
    /// The namespace of one session.
    #[must_use]
    pub fn for_session(slot: u8) -> Self {
        Self {
            slot,
            name: format!("{PREFIX}s{slot}"),
        }
    }

    /// The namespace of a live exit, shared by its sessions.
    #[must_use]
    pub fn for_exit(slot: u8) -> Self {
        Self {
            slot,
            name: format!("{PREFIX}x{slot}"),
        }
    }

    /// Number of the namespace, which its addresses and veth names carry.
    #[must_use]
    pub fn slot(&self) -> u8 {
        self.slot
    }

    /// Name, as `ip netns` knows it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Create the namespace with its veth pair. It forwards, but has no
    /// default route.
    ///
    /// # Errors
    ///
    /// Fails when the namespace or its interfaces cannot be created; call
    /// [`Self::delete`] to remove what was.
    pub async fn create(&self) -> Result<(), CmdError> {
        let Self { slot, name } = self;
        let veth = host::veth(*slot);
        cmd::words(&format!("ip netns add {name}")).await?;
        cmd::words(&format!(
            "ip link add {veth} type veth peer name eth0 netns {name}"
        ))
        .await?;
        cmd::words(&format!(
            "ip addr add {}/30 dev {veth}",
            host::veth_address(*slot)
        ))
        .await?;
        // Reverse path checks of replies must look at the guest's own table.
        cmd::run(
            "sh",
            &[
                "-c",
                &format!("echo 1 > /proc/sys/net/ipv4/conf/{veth}/src_valid_mark"),
            ],
            None,
        )
        .await?;
        cmd::words(&format!("ip link set {veth} up")).await?;
        self.ip(&format!(
            "addr add {}/30 dev eth0",
            host::peer_address(*slot)
        ))
        .await?;
        self.run(
            "sh",
            &[
                "-c",
                "echo 1 > /proc/sys/net/ipv4/ip_forward; \
                 for c in all default eth0; do \
                 echo 0 > /proc/sys/net/ipv4/conf/$c/rp_filter; \
                 echo 0 > /proc/sys/net/ipv4/conf/$c/send_redirects; done",
            ],
            None,
        )
        .await?;
        // FakeNet-NG reads queued packets into 4096 bytes and loses larger
        // ones, which loopback carries at its default of 64 KiB.
        self.ip("link set lo mtu 1500 up").await?;
        self.ip("link set eth0 up").await
    }

    /// Run `ip` inside the namespace with space-separated `args`.
    ///
    /// # Errors
    ///
    /// Fails when the command does.
    pub async fn ip(&self, args: &str) -> Result<(), CmdError> {
        cmd::words(&format!("ip -n {} {args}", self.name))
            .await
            .map(drop)
    }

    /// Run a program inside the namespace.
    ///
    /// # Errors
    ///
    /// Fails like [`cmd::run`].
    pub async fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<&str>,
    ) -> Result<String, CmdError> {
        let mut all = vec!["netns", "exec", &self.name, program];
        all.extend_from_slice(args);
        cmd::run("ip", &all, stdin).await
    }

    /// Load an nft ruleset inside the namespace.
    ///
    /// # Errors
    ///
    /// Fails when `nft` refuses it.
    pub async fn nft(&self, rules: &str) -> Result<(), CmdError> {
        self.run("nft", &["-f", "-"], Some(rules)).await.map(drop)
    }

    /// Send packets for `guest` back through the host.
    ///
    /// # Errors
    ///
    /// Fails when the route cannot be installed.
    pub async fn add_guest(&self, guest: Ipv4Addr) -> Result<(), CmdError> {
        self.ip(&format!(
            "route replace {guest}/32 via {}",
            host::veth_address(self.slot)
        ))
        .await
    }

    /// Forget `guest`.
    pub async fn remove_guest(&self, guest: Ipv4Addr) {
        let _ = self.ip(&format!("route del {guest}/32")).await;
    }

    /// Delete the namespace and its veth pair, as far as they exist.
    pub async fn delete(&self) {
        let _ = cmd::words(&format!("ip link del {}", host::veth(self.slot))).await;
        let _ = cmd::words(&format!("ip netns del {}", self.name)).await;
    }
}

/// Delete every namespace and veth pair a previous gateway left.
pub async fn clean() {
    if let Ok(names) = cmd::words("ip netns list").await {
        // Lines read `name (id: 0)`.
        for name in names.lines().filter_map(|l| l.split_whitespace().next()) {
            if name.starts_with(PREFIX) {
                let _ = cmd::words(&format!("ip netns del {name}")).await;
            }
        }
    }
    if let Ok(links) = cmd::words("ip -o link show type veth").await {
        // Lines read `7: mbxg1@if2: <...`.
        for name in links
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1))
            .filter_map(|n| n.split(['@', ':']).next())
            .filter(|n| n.starts_with("mbxg"))
        {
            let _ = cmd::words(&format!("ip link del {name}")).await;
        }
    }
}
