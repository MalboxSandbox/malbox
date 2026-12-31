//! What guests reach through the kernel rules and routes, checked with real
//! packets in unprivileged namespaces.
//!
//! Needs user namespaces, `ip`, `nft`, `iptables` and `unshare`; run with
//! `cargo nextest run -p malbox-gateway --run-ignored only`.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use malbox_gateway::cmd;
use malbox_gateway::exit::{self, Limits};
use malbox_gateway::host::{self, Attachment};
use malbox_gateway::netns::Namespace;
use malbox_gateway::process::{Launch, Process};
use malbox_gateway::session::{Gateway, Recorded, RecordedFile, Settings};
use malbox_gateway_api::proto::open_request::Target;
use malbox_gateway_api::proto::{self, OpenRequest};
use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, setns};

const BRIDGE: &str = "br-guest";
const HOST: Ipv4Addr = Ipv4Addr::new(192, 168, 161, 1);
const GUEST: Ipv4Addr = Ipv4Addr::new(192, 168, 161, 23);
const OTHER: Ipv4Addr = Ipv4Addr::new(192, 168, 161, 24);
const INTERNET: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const PRIVATE: Ipv4Addr = Ipv4Addr::new(192, 168, 7, 7);
const TOOL: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 5);
const TIMEOUT: Duration = Duration::from_millis(700);

/// Set in the re-executed test process, to a directory for its files.
const INSIDE: &str = "MALBOX_STEERING_INSIDE";

/// Stands in for `wg`: takes any configuration unless the file `wg-fails`
/// exists.
const WG: &str = "#!/bin/sh\ncat >/dev/null\n[ ! -e \"$MALBOX_STEERING_INSIDE/wg-fails\" ]\n";
/// Stands in for `curl` asking for the public address: fails while the file
/// `lookup-fails` exists, and takes three seconds while `lookup-hangs` does.
const CURL: &str = "#!/bin/sh\ncd \"$MALBOX_STEERING_INSIDE\"\n[ -e lookup-hangs ] && sleep 3\n\
                    [ -e lookup-fails ] && exit 22\necho 203.0.113.9\n";

fn files() -> PathBuf {
    std::env::var_os(INSIDE)
        .expect("inside the namespaces")
        .into()
}

/// Run test `name` again as root of new user, network and mount namespaces.
/// Returns whether this process already is that one.
fn isolated(name: &str) -> bool {
    let private = |at: &str, kind: &str, options: Option<&str>| {
        mount(Some(kind), at, Some(kind), MsFlags::empty(), options)
            .unwrap_or_else(|e| panic!("mount a private {at}: {e}"));
    };
    if std::env::var_os(INSIDE).is_some() {
        // `ip netns` keeps its handles in /run/netns and reads /etc/netns.
        private("/run", "tmpfs", None);
        for dir in ["/run/etc", "/run/work"] {
            std::fs::create_dir(dir).expect("mkdir");
        }
        let layers = "lowerdir=/etc,upperdir=/run/etc,workdir=/run/work";
        private("/etc", "overlay", Some(layers));
        return true;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    for (program, script) in [("wg", WG), ("curl", CURL)] {
        let path = dir.path().join(program);
        std::fs::write(&path, script).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let mut path = dir.path().as_os_str().to_owned();
    path.push(":");
    path.push(std::env::var_os("PATH").expect("PATH"));
    let status = Command::new("unshare")
        .arg("-Urnm")
        .arg(std::env::current_exe().expect("test binary"))
        .args(["--ignored", "--exact", name, "--nocapture"])
        .env(INSIDE, dir.path())
        .env("PATH", path)
        .status()
        .expect("unshare");
    assert!(status.success(), "{name} failed inside the namespaces");
    false
}

async fn sh(script: &str) {
    if let Err(e) = cmd::run("sh", &["-ec", script], None).await {
        panic!("setup failed: {}", e.detail());
    }
}

/// Run `work` on a thread inside network namespace `name`, or in the host's
/// when it is empty.
fn inside<T: Send + 'static>(name: &str, work: impl FnOnce() -> T + Send + 'static) -> T {
    let name = name.to_string();
    std::thread::spawn(move || {
        if !name.is_empty() {
            let namespace = File::open(Path::new("/run/netns").join(name)).expect("namespace");
            setns(namespace, CloneFlags::CLONE_NEWNET).expect("enter the namespace");
        }
        work()
    })
    .join()
    .expect("probe thread")
}

/// Answer every TCP connection to and UDP packet on `address` and `port` in
/// namespace `name` with `answer`.
fn serve(name: &str, address: Ipv4Addr, port: u16, answer: &'static str) {
    let (tcp, udp) = inside(name, move || {
        (
            TcpListener::bind((address, port)).expect("bind TCP"),
            UdpSocket::bind((address, port)).expect("bind UDP"),
        )
    });
    std::thread::spawn(move || {
        for mut stream in tcp.incoming().flatten() {
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    std::thread::spawn(move || {
        let mut buffer = [0; 512];
        while let Ok((_, client)) = udp.recv_from(&mut buffer) {
            let _ = udp.send_to(answer.as_bytes(), client);
        }
    });
}

/// Who answers a TCP connection from namespace `name`; `None` when blocked.
fn tcp(name: &str, to: Ipv4Addr, port: u16) -> Option<String> {
    inside(name, move || {
        let mut stream = TcpStream::connect_timeout(&SocketAddr::from((to, port)), TIMEOUT).ok()?;
        stream.set_read_timeout(Some(TIMEOUT)).expect("timeout");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).ok()?;
        Some(answer)
    })
}

fn udp(name: &str, to: Ipv4Addr, port: u16) -> Option<String> {
    inside(name, move || {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind");
        socket.set_read_timeout(Some(TIMEOUT)).expect("timeout");
        socket.send_to(b"query", (to, port)).ok()?;
        let mut buffer = [0; 512];
        let len = socket.recv(&mut buffer).ok()?;
        Some(String::from_utf8_lossy(&buffer[..len]).into_owned())
    })
}

/// A host with a guest bridge, two guests and an uplink to an "internet" that
/// has every address the probes use, with the settings that break naive
/// designs: strict reverse path checks and a dropping `FORWARD` policy.
async fn topology() {
    sh("mount --make-rshared /run
        ip link set lo up
        echo 1 > /proc/sys/net/ipv4/conf/all/rp_filter
        echo 1 > /proc/sys/net/ipv4/conf/default/rp_filter
        iptables -P FORWARD DROP
        iptables -A FORWARD -i br-guest -j ACCEPT
        iptables -A FORWARD -o br-guest -j ACCEPT
        ip link add br-guest type bridge
        ip addr add 192.168.161.1/24 dev br-guest
        ip link set br-guest up
        for guest in 23 24; do
          ip netns add g$guest
          ip link add tap$guest type veth peer name eth0 netns g$guest
          ip link set tap$guest master br-guest up
          ip -n g$guest addr add 192.168.161.$guest/24 dev eth0
          ip -n g$guest link set eth0 up
          ip -n g$guest route add default via 192.168.161.1
        done
        ip netns add internet
        ip link add up0 type veth peer name eth0 netns internet
        ip addr add 100.70.0.1/24 dev up0
        ip link set up0 up
        ip -n internet addr add 100.70.0.2/24 dev eth0
        ip -n internet link set eth0 up
        ip -n internet link set lo up
        for address in 8.8.8.8 192.168.7.7 10.20.0.5; do
          ip -n internet addr add $address/32 dev lo
        done
        ip -n internet route add default via 100.70.0.1
        ip route add default via 100.70.0.2
        iptables -t nat -A POSTROUTING -o up0 -j MASQUERADE")
    .await;
    for address in [INTERNET, PRIVATE, TOOL] {
        for port in [80, 53, 587] {
            serve("internet", address, port, "uplink");
        }
    }
    serve("", HOST, 22, "host");
    serve("g23", GUEST, 50051, "agent");
}

fn attachment(guest: Ipv4Addr) -> Attachment {
    Attachment {
        guest,
        interface: BRIDGE.to_string(),
    }
}

#[test]
#[ignore = "needs user namespaces"]
fn guests_reach_only_their_session() {
    if !isolated("guests_reach_only_their_session") {
        return;
    }
    tokio::runtime::Runtime::new()
        .expect("runtime")
        .block_on(async {
            topology().await;
            host::enable_forwarding().await.expect("forwarding");
            let mut state = host::State::default();
            state.guarded.insert(BRIDGE.to_string());

            let session = Namespace::for_session(1);
            session.create().await.expect("namespace");
            session
                .nft(
                    "table ip target { chain pre { type nat hook prerouting priority dstnat; \
                     meta l4proto { tcp, udp } redirect to :8080; }; }",
                )
                .await
                .expect("target");
            serve(session.name(), Ipv4Addr::UNSPECIFIED, 8080, "target");
            host::attach(1, session.slot(), &attachment(GUEST))
                .await
                .expect("attach");
            session.add_guest(GUEST).await.expect("guest route");
            state.sessions.insert(GUEST, 1);
            host::apply(&state).await.expect("rules");

            let target = Some("target".to_string());
            assert_eq!(tcp("g23", INTERNET, 80), target);
            assert_eq!(udp("g23", HOST, 53), target, "DNS to the bridge address");
            assert_eq!(udp("g23", host::DNS_ADDRESS, 53), target);
            assert_eq!(tcp("g23", HOST, 22), None, "a service on the host");
            assert_eq!(tcp("", GUEST, 50051), Some("agent".to_string()));
            assert_eq!(tcp("g24", INTERNET, 80), None, "unregistered guest");
            assert_eq!(tcp("g24", HOST, 22), None);

            cmd::words("ip link del mbxg1").await.expect("delete");
            assert_eq!(tcp("g23", INTERNET, 80), None, "without its namespace");
            assert_eq!(tcp("", GUEST, 50051), Some("agent".to_string()));

            // The probes above can detect a leak.
            cmd::words("nft delete table inet malbox_gateway")
                .await
                .expect("delete");
            assert_eq!(tcp("g24", INTERNET, 80), Some("uplink".to_string()));
        });
}

#[test]
#[ignore = "needs user namespaces"]
fn live_exits_refuse_private_networks_and_blocked_ports() {
    if !isolated("live_exits_refuse_private_networks_and_blocked_ports") {
        return;
    }
    tokio::runtime::Runtime::new()
        .expect("runtime")
        .block_on(async {
            topology().await;
            host::enable_forwarding().await.expect("forwarding");
            let exit = Namespace::for_exit(2);
            exit.create().await.expect("namespace");
            // A second way to the internet stands in for the tunnel.
            sh(
                "ip link add wg0 netns mbx-x2 type veth peer name wg0 netns internet
                ip -n mbx-x2 addr add 10.66.0.2/24 dev wg0
                ip -n mbx-x2 link set wg0 up
                ip -n mbx-x2 route add default via 10.66.0.1
                ip -n internet addr add 10.66.0.1/24 dev wg0
                ip -n internet link set wg0 up",
            )
            .await;
            let limits = Limits {
                blocked_ports: vec![587],
                max_connections_per_sec: 50,
            };
            let dns = "iifname \"eth0\" ip daddr 192.0.2.53 udp dport 53 dnat ip to 8.8.8.8:53";
            exit.nft(&exit::forwarding_rules("wg0", INTERNET, dns, &limits))
                .await
                .expect("exit rules");
            let mut state = host::State::default();
            state.guarded.insert(BRIDGE.to_string());
            host::attach(1, exit.slot(), &attachment(GUEST))
                .await
                .expect("attach");
            exit.add_guest(GUEST).await.expect("guest route");
            state.sessions.insert(GUEST, 1);
            host::apply(&state).await.expect("rules");

            let uplink = Some("uplink".to_string());
            assert_eq!(tcp("g23", INTERNET, 80), uplink);
            assert_eq!(udp("g23", HOST, 53), uplink, "DNS through the exit");
            assert_eq!(tcp("g23", PRIVATE, 80), None, "a private address");
            assert_eq!(tcp("g23", INTERNET, 587), None, "a blocked port");

            // Counted on the host, so it holds for every kind of session.
            host::limit_upload(1, &attachment(GUEST), 1)
                .await
                .expect("quota");
            assert_eq!(tcp("g23", INTERNET, 80), uplink);
            inside("g23", || {
                let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind");
                for _ in 0..1200 {
                    let _ = socket.send_to(&[0; 1000], (INTERNET, 9));
                }
            });
            assert_eq!(tcp("g23", INTERNET, 80), None, "over its quota");
            host::unlimit_upload(1).await;
            assert_eq!(tcp("g23", INTERNET, 80), uplink);

            exit.ip("link del wg0").await.expect("delete");
            assert_eq!(tcp("g23", INTERNET, 80), None, "without the tunnel");
        });
}

fn request(route: &str, target: Target) -> OpenRequest {
    OpenRequest {
        route: route.to_string(),
        limits: Some(proto::Limits {
            blocked_ports: vec![25],
            max_upload_mb: 256,
            max_connections_per_sec: 50,
        }),
        exit_ip_url: String::new(),
        capture: true,
        ttl_secs: 600,
        target: Some(target),
    }
}

#[test]
#[ignore = "needs user namespaces and tcpdump"]
fn sessions_run_from_guard_to_close() {
    if !isolated("sessions_run_from_guard_to_close") {
        return;
    }
    tokio::runtime::Runtime::new()
        .expect("runtime")
        .block_on(async {
            topology().await;
            let dir = tempfile::tempdir().expect("tempdir");
            let config = dir.path().join("config");
            std::fs::create_dir_all(config.join("backends")).expect("mkdir");
            // The gateway's own relay stands in for a simulator.
            std::fs::write(
                config.join("backends/relay.toml"),
                format!(
                    "command = [{:?}, \"dns-relay\", \"--listen\", \"0.0.0.0:53\", \
                     \"--upstream\", \"{{dns_response}}:53\"]\n\
                     config_template = \"relay.txt\"\n\
                     capabilities = [\"net_bind_service\"]\n\
                     [ready]\nlisten = [\"udp:53\"]\n[[outputs]]\nglob = \"config\"\n",
                    env!("CARGO_BIN_EXE_malbox-gateway")
                ),
            )
            .expect("write");
            std::fs::write(config.join("backends/relay.txt"), "dir={dir}").expect("write");
            let settings = Settings {
                config_dir: config,
                state_dir: dir.path().join("state"),
                backends_dir: dir.path().to_path_buf(),
            };
            let gateway = Gateway::start(settings.clone()).await.expect("start");

            let uplink = Some("uplink".to_string());
            assert_eq!(tcp("g23", INTERNET, 80), uplink);
            gateway
                .guard(vec![BRIDGE.to_string()])
                .await
                .expect("guard");
            assert_eq!(tcp("g23", INTERNET, 80), None, "guarded");

            // An external tool gets everything, whatever the destination.
            let tool = request(
                "lab",
                Target::External(proto::External {
                    address: TOOL.to_string(),
                }),
            );
            let first = gateway.open(tool).await.expect("open").session;
            gateway
                .attach(&first, &GUEST.to_string(), "eth9")
                .await
                .expect_err("not guarded");
            gateway
                .attach(&first, &GUEST.to_string(), BRIDGE)
                .await
                .expect("attach");
            assert_eq!(tcp("g23", INTERNET, 80), uplink);
            let anywhere = Ipv4Addr::new(9, 9, 9, 9);
            assert_eq!(tcp("g23", anywhere, 80), uplink, "no such server");
            assert_eq!(tcp("g24", INTERNET, 80), None);

            // The guest got another address: the old one is cut off.
            gateway
                .attach(&first, &OTHER.to_string(), BRIDGE)
                .await
                .expect("attach again");
            assert_eq!(tcp("g23", INTERNET, 80), None);
            assert_eq!(tcp("g24", INTERNET, 80), uplink);

            // A simulator next to it.
            let simulator = |backend: &str| {
                request(
                    "sim",
                    Target::Simulator(proto::Simulator {
                        backend: backend.to_string(),
                        dns_response: "127.0.0.1".to_string(),
                        ..proto::Simulator::default()
                    }),
                )
            };
            gateway
                .open(simulator("missing"))
                .await
                .expect_err("no such backend");
            let second = gateway.open(simulator("relay")).await.expect("open");
            gateway
                .attach(&second.session, &GUEST.to_string(), BRIDGE)
                .await
                .expect("attach");
            assert_eq!(tcp("g23", INTERNET, 80), None, "simulators have no uplink");

            let recorded = gateway.close(&first).await.expect("close");
            assert_eq!(tcp("g24", INTERNET, 80), None, "closed");
            assert_eq!(recorded.summary.backend_error, "");
            let [RecordedFile { path, pcap: true }] = recorded.files.as_slice() else {
                panic!("a capture expected: {:?}", recorded.files);
            };
            assert!(std::fs::metadata(path).expect("capture").len() > 200);
            gateway.close(&first).await.expect_err("already closed");
            check_recording(gateway.close(&second.session).await.expect("close"));

            check_leftovers().await;
            check_restart(gateway, settings).await;
        });
}

/// The simulator's output and the capture are there until they are sent.
fn check_recording(recorded: Recorded) {
    assert_eq!(recorded.summary.backend_error, "", "it ran until the end");
    assert_eq!(recorded.files.len(), 2, "{:?}", recorded.files);
    let config = recorded.files[0].path.clone();
    let dir = config.parent().expect("the session's directory");
    let text = std::fs::read_to_string(&config).expect("config");
    assert_eq!(text, format!("dir={}", dir.display()), "filled in");
    drop(recorded);
    assert!(!config.exists(), "recordings are deleted once sent");
}

/// A session on a `WireGuard` route whose tunnel has `address`.
fn tunnel(route: &str, address: &str) -> OpenRequest {
    let config = format!("{route}.conf");
    std::fs::write(
        files().join(&config),
        format!(
            "[Interface]\nPrivateKey = a\nAddress = {address}\nDNS = 10.0.0.1\n\
             [Peer]\nPublicKey = b\nEndpoint = 100.70.0.2:51820\n"
        ),
    )
    .expect("write");
    OpenRequest {
        exit_ip_url: "http://address.example".to_string(),
        capture: false,
        ..request(route, Target::Wireguard(proto::WireGuard { config }))
    }
}

async fn gateway() -> Gateway {
    let gateway = Gateway::start(Settings {
        config_dir: files(),
        state_dir: files().join("state"),
        backends_dir: files(),
    })
    .await
    .expect("start");
    gateway
        .guard(vec![BRIDGE.to_string()])
        .await
        .expect("guard");
    gateway
}

/// Where packets of session `slot` go: the namespace's interface, or nothing.
async fn exit_of(slot: u8) -> Option<String> {
    let routes = cmd::words(&format!("ip route show table {}", 21_000 + u32::from(slot)))
        .await
        .unwrap_or_default();
    let route = routes.lines().find(|l| l.starts_with("default via"))?;
    route.split_whitespace().nth(4).map(str::to_string)
}

#[test]
#[ignore = "needs user namespaces and WireGuard"]
fn a_failing_exit_takes_only_its_own_route_down() {
    if !isolated("a_failing_exit_takes_only_its_own_route_down") {
        return;
    }
    tokio::runtime::Runtime::new()
        .expect("runtime")
        .block_on(async {
            topology().await;
            let gateway = std::sync::Arc::new(gateway().await);
            let flag = |name: &str| files().join(name);
            let vpn = || tunnel("vpn", "10.66.0.2");

            let running = gateway.open(vpn()).await.expect("open").session;
            gateway
                .attach(&running, &GUEST.to_string(), BRIDGE)
                .await
                .expect("attach");
            let booting = gateway.open(vpn()).await.expect("open").session;
            assert_eq!(exit_of(1).await.as_deref(), Some("mbxg1"));

            // The address service fails: only the new detonation does, too.
            std::fs::write(flag("lookup-fails"), "").expect("write");
            let error = gateway.open(vpn()).await.expect_err("no address");
            assert!(error.to_string().contains("'vpn' is down"), "{error}");
            assert_eq!(exit_of(1).await.as_deref(), Some("mbxg1"));
            std::fs::remove_file(flag("lookup-fails")).expect("remove");

            // Closing a session does not wait for another being opened.
            let idle = gateway.open(vpn()).await.expect("open").session;
            std::fs::write(flag("lookup-hangs"), "").expect("write");
            let opening = {
                let gateway = std::sync::Arc::clone(&gateway);
                tokio::spawn(async move { gateway.open(vpn()).await })
            };
            tokio::time::sleep(Duration::from_millis(500)).await;
            let started = Instant::now();
            let recorded = gateway.close(&idle).await.expect("close");
            assert!(started.elapsed() < Duration::from_secs(2));
            assert_eq!(recorded.summary.backend_error, "");
            let opened = opening.await.expect("no panic").expect("open").session;
            gateway.close(&opened).await.expect("close");
            std::fs::remove_file(flag("lookup-hangs")).expect("remove");

            // The tunnel dies and cannot be rebuilt. Another route gets the
            // namespace's number, but not the guest that was still booting.
            sh("ip -n mbx-x1 link del wg0").await;
            std::fs::write(flag("wg-fails"), "").expect("write");
            gateway.open(vpn()).await.expect_err("no tunnel");
            std::fs::remove_file(flag("wg-fails")).expect("remove");
            gateway
                .open(tunnel("other", "10.77.0.2"))
                .await
                .expect("open");
            sh("ip -n mbx-x1 addr show wg0 | grep -q 10.77.0.2").await;
            let error = gateway
                .attach(&booting, &OTHER.to_string(), BRIDGE)
                .await
                .expect_err("its exit is gone");
            assert!(error.to_string().contains("exit stopped"), "{error}");
            assert_eq!(exit_of(1).await, None);
            assert_eq!(exit_of(2).await, None);

            // Once the route works again, its sessions do.
            gateway.open(vpn()).await.expect("open");
            assert_eq!(exit_of(1).await.as_deref(), Some("mbxg2"));
            gateway
                .attach(&booting, &OTHER.to_string(), BRIDGE)
                .await
                .expect("attach");
            assert_eq!(exit_of(2).await.as_deref(), Some("mbxg2"));

            // The report tells whose network was interrupted.
            let recorded = gateway.close(&running).await.expect("close");
            let error = &recorded.summary.backend_error;
            assert!(error.contains("restarted"), "{error}");
            sh("ip -n mbx-x2 link del wg0").await;
            let recorded = gateway.close(&booting).await.expect("close");
            let error = &recorded.summary.backend_error;
            assert!(error.contains("wg0"), "{error}");

            gateway.shutdown().await;
            check_leftovers().await;
        });
}

#[test]
#[ignore = "needs user namespaces"]
fn failures_leave_nothing_behind() {
    if !isolated("failures_leave_nothing_behind") {
        return;
    }
    tokio::runtime::Runtime::new()
        .expect("runtime")
        .block_on(async {
            topology().await;
            let gateway = gateway().await;
            // More than nft can count.
            let mut unlimited = request(
                "lab",
                Target::External(proto::External {
                    address: TOOL.to_string(),
                }),
            );
            unlimited.limits.as_mut().expect("limits").max_upload_mb = u64::MAX;
            let session = gateway.open(unlimited).await.expect("open").session;
            gateway
                .attach(&session, &GUEST.to_string(), BRIDGE)
                .await
                .expect_err("no such quota");
            assert_eq!(exit_of(1).await, None);
            let rules = cmd::words("ip rule").await.expect("rules");
            assert!(!rules.contains("0x4d42"), "{rules}");
            assert_eq!(tcp("g23", INTERNET, 80), None);
            gateway.close(&session).await.expect("close");

            // A tool that crashes takes its children with it.
            let namespace = Namespace::for_session(9);
            namespace.create().await.expect("namespace");
            let argv = ["sh", "-c", "sleep 1000 & echo $!; exit 3"].map(str::to_string);
            let mut tool = Process::spawn(
                &namespace,
                &Launch {
                    argv: &argv,
                    capabilities: &[],
                    user: None,
                    dir: &files(),
                },
            )
            .expect("spawn");
            let why = loop {
                if let Some(why) = tool.exited().await {
                    break why;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            let (status, child) = why.rsplit_once(": ").expect("status and output");
            assert_eq!(status, "exit status: 3");
            tokio::time::sleep(Duration::from_millis(200)).await;
            let command = std::fs::read_to_string(format!("/proc/{child}/cmdline"));
            assert!(!command.is_ok_and(|c| c.contains("sleep")), "{child} runs");
            namespace.delete().await;
            check_leftovers().await;
        });
}

/// Nothing of the closed sessions may be left behind.
async fn check_leftovers() {
    let left = cmd::run(
        "sh",
        &["-c", "ip netns list; ip -o link; ip rule; nft list tables"],
        None,
    )
    .await
    .expect("list");
    for name in ["mbx-", "mbxg", "0x4d42", "malbox_session"] {
        assert!(!left.contains(name), "{name} left behind: {left}");
    }
}

/// Guests stay blocked when the rules are flushed and across a restart.
async fn check_restart(gateway: Gateway, settings: Settings) {
    let uplink = Some("uplink".to_string());
    cmd::words("nft delete table inet malbox_gateway")
        .await
        .expect("delete");
    assert_eq!(tcp("g23", INTERNET, 80), uplink, "the probe detects leaks");
    gateway.maintain().await;
    assert_eq!(tcp("g23", INTERNET, 80), None, "restored");
    drop(gateway);
    cmd::words("nft delete table inet malbox_gateway")
        .await
        .expect("delete");
    Gateway::start(settings).await.expect("restart");
    assert_eq!(tcp("g23", INTERNET, 80), None, "guarded after a restart");
}
