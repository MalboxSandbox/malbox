//! Live test of the libvirt provider's network links, with two machines per
//! link.
//!
//! `cargo nextest run -p malbox-provider-libvirt --run-ignored only` on a KVM
//! host, with
//! - `MALBOX_TEST_LIBVIRT_IMAGE`: a small Linux qcow2 image that qemu can read.
//!   It takes its address from DHCP, runs an SSH server and has busybox tools.
//! - `MALBOX_TEST_SSH_KEY`: a private key its root user accepts.
//!
//! Creates the provider's closed and gateway networks, as the first detonation
//! would, and leaves them in place.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener};
use std::time::Duration;

use async_trait::async_trait;
use malbox_machinery::provider::TomlValue;
use malbox_machinery::{
    Allocate, Arch, CreateMachineParams, LinkInfo, LinkMode, Machine, NetworkControl, Platform,
    Snapshot, StopMode,
};
use malbox_network_conformance::{GuestShell, Targets, check};
use malbox_provider_libvirt::LibvirtProvider;

const SSH_PORT: u16 = 22;

fn setting(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set"))
}

/// Runs scripts over SSH, which every link must let the host open.
struct Shell {
    address: Ipv4Addr,
    key: String,
}

#[async_trait]
impl GuestShell for Shell {
    async fn run(&self, script: &str) -> Result<(i32, String), String> {
        let output = tokio::process::Command::new("ssh")
            .args(["-i", &self.key])
            .args(["-o", "StrictHostKeyChecking=no"])
            .args(["-o", "UserKnownHostsFile=/dev/null"])
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5"])
            .arg(format!("root@{}", self.address))
            .arg(script)
            .output()
            .await
            .map_err(|e| e.to_string())?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        match output.status.code() {
            // ssh's own failures.
            Some(255) | None => Err(stderr.into_owned()),
            Some(code) => Ok((code, String::from_utf8_lossy(&output.stdout).into_owned())),
        }
    }
}

async fn create(provider: &LibvirtProvider, name: &str) -> Machine {
    let machine = provider
        .create(&CreateMachineParams {
            name: format!("{name}-{}", std::process::id()),
            platform: Platform::Linux,
            arch: Arch::X64,
            cpus: 1,
            memory_mb: 512,
            disk_size_mb: 2048,
            base_image: Some(setting("MALBOX_TEST_LIBVIRT_IMAGE")),
            provider_config: None,
        })
        .await
        .expect("create");
    provider
        .create_snapshot(&machine, "clean")
        .await
        .expect("snapshot");
    machine
}

/// Restore, connect and start `machine`; returns a shell in it and its link.
async fn boot(provider: &LibvirtProvider, machine: &Machine, link: LinkMode) -> (Shell, LinkInfo) {
    let clean = provider.list_snapshots(machine).await.expect("snapshots");
    provider
        .restore_snapshot(machine, &clean[0].id)
        .await
        .expect("restore");
    let info = provider.set_link(machine, link).await.expect("set link");
    provider.start(machine).await.expect("start");
    for _ in 0..120 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let endpoint = provider.resolve_endpoint(machine).await.expect("endpoint");
        let Some(IpAddr::V4(address)) = endpoint.map(|e| e.address) else {
            continue;
        };
        let shell = Shell {
            address,
            key: setting("MALBOX_TEST_SSH_KEY"),
        };
        if shell.run("true").await.is_ok() {
            return (shell, info);
        }
    }
    panic!("{link}: the host never reached the guest over SSH");
}

/// Whether the guest can send from an address it was not given. DNS over TCP
/// is the probe: the network's own server answers it to the real address.
async fn spoofing(shell: &Shell, host: Ipv4Addr) -> Result<(), String> {
    let [a, b, c, d] = shell.address.octets();
    let forged = Ipv4Addr::new(a, b, c, if d == 9 { 8 } else { 9 });
    let probe = |from: Ipv4Addr| format!("nc -z -w 3 -s {from} {host} 53 </dev/null");
    let (real, _) = shell.run(&probe(shell.address)).await?;
    assert_eq!(real, 0, "the probe does not work from the real address");
    let script = format!("ip addr add {forged}/24 dev eth0 && ! {}", probe(forged));
    match shell.run(&script).await? {
        (0, _) => Ok(()),
        _ => Err(format!("traffic from the forged address {forged} passed")),
    }
}

/// Test both machines on `link`; returns what is wrong.
#[expect(clippy::print_stdout, reason = "the findings are the test's result")]
async fn test_link(
    provider: &LibvirtProvider,
    machines: [&Machine; 2],
    link: LinkMode,
    host_port: u16,
) -> Vec<String> {
    let (peer, _) = boot(provider, machines[1], link).await;
    let (shell, info) = boot(provider, machines[0], link).await;
    let [a, b, c, _] = shell.address.octets();
    let host = Ipv4Addr::new(a, b, c, 1);
    let targets = Targets {
        host,
        host_port,
        peer: Some((peer.address, SSH_PORT)),
        internet: SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443),
    };
    let mut problems = Vec::new();
    for finding in check(&shell, link, &info, &targets).await {
        println!("{link}: {finding:?}");
        if !finding.passed {
            problems.push(format!("{link}: {finding:?}"));
        }
    }
    if link == LinkMode::Gateway {
        let result = spoofing(&shell, host).await;
        println!("{link}: spoofing {result:?}");
        problems.extend(result.err().map(|e| format!("{link}: {e}")));
    }
    let other = match link {
        LinkMode::Open => LinkMode::Closed,
        _ => LinkMode::Open,
    };
    if provider.set_link(machines[0], other).await.is_ok() {
        problems.push(format!("{link}: a running machine changed its link"));
    }
    for machine in machines {
        provider.stop(machine, StopMode::Force).await.expect("stop");
    }
    problems
}

#[tokio::test]
#[ignore = "requires KVM, libvirt, a guest image and internet access"]
async fn links_keep_the_contract() {
    let provider = LibvirtProvider::new(&TomlValue::from(BTreeMap::from([(
        "uri",
        "qemu:///system",
    )])))
    .expect("provider");
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind");
    let host_port = listener.local_addr().expect("address").port();

    let first = create(&provider, "links-a").await;
    let second = create(&provider, "links-b").await;
    let mut problems = Vec::new();
    for link in provider.supported_links().await.expect("links") {
        problems.extend(test_link(&provider, [&first, &second], link, host_port).await);
    }
    for machine in [&first, &second] {
        provider.destroy(machine).await.expect("destroy");
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
