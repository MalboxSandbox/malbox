//! Live exit through Tor's transparent proxy. Guest packets are never
//! forwarded: Tor accepts their connections and DNS queries itself.

use std::path::Path;
use std::time::Duration;

use tokio::time::Instant;

use super::{Exit, Limits, TABLE, blocked_rule, rate_rule, reserved_set, route_through_host};
use crate::host::DNS_ADDRESS;
use crate::process::{Launch, Process};
use crate::{Fault, cmd};

/// Unprivileged user of Debian's `tor` package.
const USER: &str = "debian-tor";
const BOOTSTRAP: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(500);
const SOCKS: &str = "127.0.0.1:9050";
const TRANS_PORT: u16 = 9040;
const DNS_PORT: u16 = 5353;

/// Rules handing a guest's TCP connections and DNS queries to Tor and
/// dropping the rest.
#[must_use]
pub fn rules(limits: &Limits) -> String {
    format!(
        r#"table inet {TABLE} {{
  {reserved}
  chain allow {{ type filter hook prerouting priority mangle; policy accept;
    iifname != "eth0" accept
    ct state established,related accept
    ip daddr {DNS_ADDRESS} meta l4proto {{ tcp, udp }} th dport 53 accept
    ip daddr @reserved drop
    {blocked}
    udp dport != 53 drop
    meta l4proto != {{ tcp, udp }} drop
    {rate}
  }}
  chain pre {{ type nat hook prerouting priority dstnat; policy accept;
    iifname "eth0" udp dport 53 redirect to :{DNS_PORT}
    iifname "eth0" meta l4proto tcp redirect to :{TRANS_PORT}
  }}
  chain forward {{ type filter hook forward priority filter; policy drop; }}
}}
"#,
        reserved = reserved_set(),
        blocked = blocked_rule(limits),
        rate = rate_rule(limits),
    )
}

pub(super) async fn start(exit: &mut Exit, dir: &Path, limits: &Limits) -> Result<(), Fault> {
    let namespace = &exit.lease.namespace;
    namespace.nft(&rules(limits)).await?;
    route_through_host(namespace, "default").await?;

    let data = dir.join("data");
    tokio::fs::create_dir_all(&data).await?;
    let torrc = dir.join("torrc");
    tokio::fs::write(
        &torrc,
        format!(
            "TransPort 0.0.0.0:{TRANS_PORT}\nDNSPort 0.0.0.0:{DNS_PORT}\nSocksPort {SOCKS}\n\
             DataDirectory {}\nLog notice stdout\n",
            data.display()
        ),
    )
    .await?;
    cmd::run(
        "chown",
        &["-R", &format!("{USER}:{USER}"), &data.display().to_string()],
        None,
    )
    .await?;
    let argv = ["tor", "-f", &torrc.display().to_string()].map(str::to_string);
    let mut process = Process::spawn(
        namespace,
        &Launch {
            argv: &argv,
            capabilities: &[],
            user: Some(USER),
            dir,
        },
    )?;
    let deadline = Instant::now() + BOOTSTRAP;
    while !process.output().await.contains("Bootstrapped 100%") {
        if let Some(why) = process.exited().await {
            return Err(Fault::Unavailable(format!("Tor exited: {why}")));
        }
        if Instant::now() >= deadline {
            return Err(Fault::Unavailable(format!(
                "Tor did not connect within {} s: {}",
                BOOTSTRAP.as_secs(),
                process.tail().await
            )));
        }
        tokio::time::sleep(POLL).await;
    }
    exit.processes.push(process);
    exit.proxy = Some(SOCKS);
    exit.notes = vec![
        "Tor carries TCP and DNS only; other UDP was dropped".to_string(),
        "Tor changes circuits, so the exit address may differ per connection".to_string(),
    ];
    Ok(())
}
