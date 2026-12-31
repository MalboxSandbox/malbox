//! Live test of the container provider's network links, with two machines per
//! link.
//!
//! Run as a user who may use the engine's socket:
//! `cargo nextest run -p malbox-provider-container --run-ignored only`.
//! `MALBOX_TEST_SOCKET` overrides the socket (e.g.
//! `unix:///run/podman/podman.sock`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener};

use async_trait::async_trait;
use malbox_machinery::provider::TomlValue;
use malbox_machinery::{
    Allocate, Arch, CreateMachineParams, ExecOptions, GuestAccess, GuestSession, LinkMode, Machine,
    NetworkControl, NetworkError, Platform, Snapshot, StopMode,
};
use malbox_network_conformance::{GuestShell, Targets, check};
use malbox_provider_container::ContainerProvider;

const NETWORK: &str = "malbox-links-test";
const SUBNET: &str = "172.31.240.0/24";
/// Port each guest listens on.
const GUEST_PORT: u16 = 7000;

fn socket() -> String {
    std::env::var("MALBOX_TEST_SOCKET").unwrap_or_else(|_| "unix:///var/run/docker.sock".into())
}

fn table(entries: &[(&str, TomlValue)]) -> TomlValue {
    TomlValue::from(
        entries
            .iter()
            .map(|(key, value)| ((*key).to_string(), value.clone()))
            .collect::<BTreeMap<_, _>>(),
    )
}

struct Shell(Box<dyn GuestSession>);

#[async_trait]
impl GuestShell for Shell {
    async fn run(&self, script: &str) -> Result<(i32, String), String> {
        let args = ["-c".to_string(), script.to_string()];
        let result = self
            .0
            .execute("sh", &args, ExecOptions::default())
            .await
            .map_err(|e| e.to_string())?;
        Ok((result.exit_code.unwrap_or(-1), format!("{result:?}")))
    }
}

async fn create(provider: &ContainerProvider, name: &str) -> Machine {
    let machine = provider
        .create(&CreateMachineParams {
            name: format!("{name}-{}", std::process::id()),
            platform: Platform::Linux,
            arch: Arch::X64,
            cpus: 1,
            memory_mb: 128,
            disk_size_mb: 0,
            base_image: None,
            provider_config: Some(table(&[
                (
                    "image",
                    TomlValue::String("docker.io/library/alpine:3.20".into()),
                ),
                (
                    "command",
                    TomlValue::from(vec![
                        "sh",
                        "-c",
                        "while true; do nc -l -p 7000 </dev/null >/dev/null; done",
                    ]),
                ),
            ])),
        })
        .await
        .expect("create");
    provider
        .create_snapshot(&machine, "clean")
        .await
        .expect("snapshot");
    machine
}

/// Restore, connect and start `machine`; returns its address and link.
async fn boot(
    provider: &ContainerProvider,
    machine: &Machine,
    link: LinkMode,
) -> (Ipv4Addr, malbox_machinery::LinkInfo) {
    let clean = provider.list_snapshots(machine).await.expect("snapshots");
    provider
        .restore_snapshot(machine, &clean[0].id)
        .await
        .expect("restore");
    let info = provider.set_link(machine, link).await.expect("set link");
    provider.start(machine).await.expect("start");
    let endpoint = provider.resolve_endpoint(machine).await.expect("endpoint");
    let IpAddr::V4(address) = endpoint.expect("an address").address else {
        panic!("machines have IPv4 addresses");
    };
    (address, info)
}

async fn accepts(address: Ipv4Addr) -> bool {
    for _ in 0..30 {
        if tokio::net::TcpStream::connect((address, GUEST_PORT))
            .await
            .is_ok()
        {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    false
}

/// Test both machines on `link`; returns what is wrong.
#[expect(clippy::print_stdout, reason = "the findings are the test's result")]
async fn test_link(
    provider: &ContainerProvider,
    machines: [&Machine; 2],
    link: LinkMode,
    host_port: u16,
) -> Vec<String> {
    let (peer, _) = boot(provider, machines[1], link).await;
    let (address, info) = boot(provider, machines[0], link).await;
    let mut problems = Vec::new();
    for guest in [address, peer] {
        if !accepts(guest).await {
            problems.push(format!("{link}: the daemon cannot connect to {guest}"));
        }
    }
    // Links are only changed on machines that did not run since their restore.
    let other = if link == LinkMode::Open {
        LinkMode::Closed
    } else {
        LinkMode::Open
    };
    if !matches!(
        provider.set_link(machines[0], other).await,
        Err(NetworkError::NotPristine(_))
    ) {
        problems.push(format!("{link}: a running machine changed its link"));
    }

    let empty = table(&[]);
    let shell = Shell(
        provider
            .open_session("docker-exec", machines[0], &empty)
            .await
            .expect("session"),
    );
    let [a, b, c, _] = address.octets();
    let targets = Targets {
        host: Ipv4Addr::new(a, b, c, 1),
        host_port,
        peer: Some((peer, GUEST_PORT)),
        internet: SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443),
    };
    for finding in check(&shell, link, &info, &targets).await {
        println!("{link}: {finding:?}");
        if !finding.passed {
            problems.push(format!("{link}: {finding:?}"));
        }
    }
    for machine in machines {
        provider.stop(machine, StopMode::Force).await.expect("stop");
    }
    problems
}

#[tokio::test]
#[ignore = "requires a rootful engine and internet access"]
async fn links_keep_the_contract() {
    let provider = ContainerProvider::new(&table(&[
        ("socket", TomlValue::String(socket())),
        ("network", TomlValue::String(NETWORK.into())),
        ("subnet", TomlValue::String(SUBNET.into())),
    ]))
    .expect("provider");
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind");
    let host_port = listener.local_addr().expect("address").port();

    let first = create(&provider, "links-a").await;
    let second = create(&provider, "links-b").await;
    let supported = provider.supported_links().await.expect("links");
    let mut problems = Vec::new();
    for link in &supported {
        problems.extend(test_link(&provider, [&first, &second], *link, host_port).await);
    }
    for machine in [&first, &second] {
        provider.destroy(machine).await.expect("destroy");
    }
    let engine = bollard::Docker::connect_with_unix(&socket(), 60, bollard::API_DEFAULT_VERSION)
        .expect("engine")
        .negotiate_version()
        .await
        .expect("version");
    for link in &supported {
        let name = match link {
            LinkMode::Open => NETWORK.to_string(),
            link => format!("{NETWORK}-{link}"),
        };
        engine.remove_network(&name).await.expect("remove network");
    }
    assert!(
        supported.contains(&LinkMode::Closed) && supported.contains(&LinkMode::Open),
        "{supported:?}"
    );
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
