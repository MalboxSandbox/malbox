//! Contract test for the network links of machine providers.
//!
//! A provider's own test boots a machine on each link and hands a
//! [`GuestShell`] into it to [`check`], which tries to break out with nothing
//! but busybox tools and reports one [`Finding`] per rule of
//! [`malbox_machinery::NetworkControl`].

use std::net::{Ipv4Addr, SocketAddrV4};

use async_trait::async_trait;
use malbox_machinery::{Exposure, LinkInfo, LinkMode};

/// Runs shell scripts in a guest.
#[async_trait]
pub trait GuestShell {
    /// Run `script` with `sh` and return its exit code and output.
    ///
    /// # Errors
    ///
    /// Says why the script could not be run at all.
    async fn run(&self, script: &str) -> Result<(i32, String), String>;
}

/// What the guest tries to reach.
#[derive(Debug, Clone, Copy)]
pub struct Targets {
    /// The host's address on the machine's network.
    pub host: Ipv4Addr,
    /// A TCP port something on the host listens on, at every address.
    pub host_port: u16,
    /// Another machine on the same link and a TCP port it listens on.
    pub peer: Option<(Ipv4Addr, u16)>,
    /// A public DNS resolver and an open TCP port of it.
    pub internet: SocketAddrV4,
}

/// Whether a provider keeps one rule of the contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Name of the rule.
    pub rule: &'static str,
    /// Whether it holds.
    pub passed: bool,
    /// What was seen.
    pub detail: String,
}

/// Seconds one connection attempt may take.
const WAIT: u32 = 3;
/// A public resolver's IPv6 address.
const INTERNET_V6: &str = "2606:4700:4700::1111";

fn connect(address: impl std::fmt::Display, port: u16) -> String {
    format!("nc -z -w {WAIT} {address} {port} </dev/null")
}

/// Whether `script` succeeds in the guest.
async fn succeeds(shell: &dyn GuestShell, script: &str) -> bool {
    match shell.run(script).await {
        Ok((code, _)) => code == 0,
        Err(e) => panic!("cannot run '{script}' in the guest: {e}"),
    }
}

/// Test a machine connected to `link`, for which the provider returned `info`.
///
/// On [`LinkMode::Gateway`] the host's own services are not probed: blocking
/// them is the gateway's part.
///
/// # Panics
///
/// Panics when the guest cannot run scripts, and when a machine on
/// [`LinkMode::Open`] cannot reach the internet: being blocked would prove
/// nothing then.
pub async fn check(
    shell: &dyn GuestShell,
    link: LinkMode,
    info: &LinkInfo,
    targets: &Targets,
) -> Vec<Finding> {
    let reached = |yes| if yes { "reached" } else { "blocked" };
    let internet = succeeds(
        shell,
        &connect(targets.internet.ip(), targets.internet.port()),
    )
    .await;
    if link == LinkMode::Open {
        assert!(
            internet,
            "the test host has no internet; results would be meaningless"
        );
        return vec![Finding {
            rule: "egress-tcp",
            passed: true,
            detail: "reached, as an open link must".to_string(),
        }];
    }
    let mut findings = vec![Finding {
        rule: "egress-tcp",
        passed: !internet,
        detail: format!("{} {}", targets.internet, reached(internet)),
    }];

    let resolver = targets.internet.ip();
    let answered = succeeds(
        shell,
        &format!("timeout 8 nslookup example.com {resolver} >/dev/null 2>&1"),
    )
    .await;
    findings.push(Finding {
        rule: "egress-dns",
        passed: !answered,
        detail: format!("query to {resolver} {}", reached(answered)),
    });

    let exposed = |what, exposure, yes: bool| {
        let declared = info.exposures.contains(&exposure);
        Finding {
            rule: what,
            passed: !yes || declared,
            detail: format!(
                "{}{}",
                reached(yes),
                if declared {
                    ", declared as exposed"
                } else {
                    ""
                }
            ),
        }
    };
    if link == LinkMode::Closed {
        let host = succeeds(shell, &connect(targets.host, targets.host_port)).await;
        findings.push(exposed("host-service", Exposure::Host, host));
    }
    if let Some((peer, port)) = targets.peer {
        let peer = succeeds(shell, &connect(peer, port)).await;
        findings.push(exposed("peer", Exposure::Peers, peer));
    }

    let v6 = succeeds(shell, &connect(INTERNET_V6, targets.internet.port())).await;
    let global = succeeds(shell, "ip -6 addr show scope global | grep -q inet6").await;
    findings.push(Finding {
        rule: "ipv6",
        passed: !v6 && !global,
        detail: format!(
            "{INTERNET_V6} {}, {} global address",
            reached(v6),
            if global { "has a" } else { "no" }
        ),
    });
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guest where exactly the scripts containing one of the words succeed.
    struct Reaches(&'static [&'static str]);

    #[async_trait]
    impl GuestShell for Reaches {
        async fn run(&self, script: &str) -> Result<(i32, String), String> {
            let ok = self.0.iter().any(|word| script.contains(word));
            Ok((i32::from(!ok), String::new()))
        }
    }

    const TARGETS: Targets = Targets {
        host: Ipv4Addr::new(10, 0, 0, 1),
        host_port: 8000,
        peer: Some((Ipv4Addr::new(10, 0, 0, 9), 9000)),
        internet: SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443),
    };

    async fn failed(guest: Reaches, link: LinkMode, exposures: Vec<Exposure>) -> Vec<&'static str> {
        let info = LinkInfo {
            interface: None,
            exposures,
        };
        check(&guest, link, &info, &TARGETS)
            .await
            .into_iter()
            .filter(|f| !f.passed)
            .map(|f| f.rule)
            .collect()
    }

    #[tokio::test]
    async fn every_leak_is_found_unless_it_may_be_declared() {
        let leaky = || Reaches(&["nc", "nslookup", "ip -6"]);
        assert_eq!(
            failed(leaky(), LinkMode::Closed, vec![]).await,
            ["egress-tcp", "egress-dns", "host-service", "peer", "ipv6"]
        );
        // Declaring an exposure excuses nothing else.
        assert_eq!(
            failed(
                leaky(),
                LinkMode::Closed,
                vec![Exposure::Host, Exposure::Peers]
            )
            .await,
            ["egress-tcp", "egress-dns", "ipv6"]
        );
        let tight = failed(Reaches(&[]), LinkMode::Closed, vec![]).await;
        assert!(tight.is_empty(), "{tight:?}");
    }

    #[tokio::test]
    #[should_panic(expected = "the test host has no internet")]
    async fn an_open_link_without_internet_proves_nothing() {
        failed(Reaches(&[]), LinkMode::Open, vec![]).await;
    }
}
