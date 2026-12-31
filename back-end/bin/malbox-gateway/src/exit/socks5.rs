//! Live exit through a SOCKS5 proxy, with `tun2socks` turning the guests'
//! packets into proxied connections.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::time::Duration;

use super::{Exit, Limits, forwarding_rules, route_through_host};
use crate::host::DNS_ADDRESS;
use crate::process::{Launch, Process};
use crate::{Fault, files};

const INTERFACE: &str = "tun0";
const ADDRESS: &str = "198.18.255.1/30";
/// Time the tools get to fail, for instance on a bad argument.
const SETTLE: Duration = Duration::from_millis(500);

/// A resolved proxy.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    address: SocketAddrV4,
    credentials: Option<(String, String)>,
    dns: Ipv4Addr,
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("address", &self.address)
            .field("dns", &self.dns)
            .finish_non_exhaustive()
    }
}

/// `text` with everything but unreserved characters percent-encoded.
fn encode(text: &str) -> String {
    use std::fmt::Write;

    text.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            write!(out, "%{b:02X}").expect("writing to a String");
        }
        out
    })
}

impl Proxy {
    /// The proxy at `address` (`host:port`), with the content of its
    /// credentials file, asking `dns` for names.
    ///
    /// # Errors
    ///
    /// [`Fault::Invalid`] for malformed settings, [`Fault::Unavailable`] when
    /// the host has no IPv4 address right now.
    pub async fn resolve(
        address: &str,
        credentials: Option<&str>,
        dns: &str,
    ) -> Result<Self, Fault> {
        let credentials = credentials
            .map(|text| {
                text.lines()
                    .next()
                    .and_then(|line| line.trim_end().split_once(':'))
                    .map(|(user, password)| (user.to_string(), password.to_string()))
                    .ok_or_else(|| {
                        Fault::Invalid(
                            "the credentials file must hold one line user:password".to_string(),
                        )
                    })
            })
            .transpose()?;
        let dns = dns
            .parse()
            .map_err(|_| Fault::Invalid(format!("dns '{dns}' is not an IPv4 address")))?;
        let address = tokio::net::lookup_host(address)
            .await
            .map_err(|e| Fault::Unavailable(format!("cannot resolve proxy {address}: {e}")))?
            .find_map(|resolved| match resolved {
                SocketAddr::V4(v4) => Some(v4),
                SocketAddr::V6(_) => None,
            })
            .ok_or_else(|| Fault::Unavailable(format!("proxy {address} has no IPv4 address")))?;
        Ok(Self {
            address,
            credentials,
            dns,
        })
    }

    /// Resolved address of the proxy.
    #[must_use]
    pub fn address(&self) -> SocketAddrV4 {
        self.address
    }

    fn url(&self) -> String {
        match &self.credentials {
            Some((user, password)) => format!(
                "socks5://{}:{}@{}",
                encode(user),
                encode(password),
                self.address
            ),
            None => format!("socks5://{}", self.address),
        }
    }

    /// Configuration of `tun2socks`. The URL needs no escaping: `encode`
    /// leaves nothing in it that is special in YAML quotes.
    fn config(&self) -> String {
        format!(
            "device: tun://{INTERFACE}\nproxy: \"{}\"\nloglevel: warn\n",
            self.url()
        )
    }

    pub(super) async fn start(
        &self,
        exit: &mut Exit,
        dir: &Path,
        limits: &Limits,
    ) -> Result<(), Fault> {
        let namespace = &exit.lease.namespace;
        route_through_host(namespace, &format!("{}/32", self.address.ip())).await?;
        namespace
            .ip(&format!("tuntap add {INTERFACE} mode tun"))
            .await?;
        namespace
            .ip(&format!("addr add {ADDRESS} dev {INTERFACE}"))
            .await?;
        namespace.ip(&format!("link set {INTERFACE} up")).await?;
        namespace
            .ip(&format!("route add default dev {INTERFACE}"))
            .await?;
        let dns = self.dns;
        let redirects = format!(
            "iifname \"eth0\" udp dport 53 redirect to :53\n    \
             iifname \"eth0\" ip daddr {DNS_ADDRESS} tcp dport 53 dnat ip to {dns}:53"
        );
        namespace
            .nft(&forwarding_rules(INTERFACE, dns, &redirects, limits))
            .await?;

        // In a file, because any user can read the arguments of a process.
        let config = dir.join("tun2socks.yaml");
        files::write_private(&config, &self.config()).await?;
        let tunnel = vec![
            "tun2socks".to_string(),
            "--config".to_string(),
            config.display().to_string(),
        ];
        let relay = vec![
            std::env::current_exe()?.display().to_string(),
            "dns-relay".to_string(),
            "--listen".to_string(),
            "0.0.0.0:53".to_string(),
            "--upstream".to_string(),
            format!("{dns}:53"),
        ];
        for (name, argv, capability) in [
            ("tun2socks", tunnel, "net_admin"),
            ("dns-relay", relay, "net_bind_service"),
        ] {
            let dir = dir.join(name);
            tokio::fs::create_dir_all(&dir).await?;
            exit.processes.push(Process::spawn(
                namespace,
                &Launch {
                    argv: &argv,
                    capabilities: &[capability.to_string()],
                    user: None,
                    dir: &dir,
                },
            )?);
        }
        tokio::time::sleep(SETTLE).await;
        for process in &mut exit.processes {
            if let Some(why) = process.exited().await {
                return Err(Fault::Unavailable(why));
            }
        }
        exit.tunnel = Some(INTERFACE);
        exit.resolver = Some(Ipv4Addr::LOCALHOST);
        exit.notes = vec!["UDP depends on the proxy".to_string()];
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn credentials_are_encoded_into_the_url_but_not_logged() {
        let proxy = Proxy::resolve("127.0.0.1:1080", Some("user:p@ss:w/d\n"), "1.1.1.1")
            .await
            .expect("resolves");
        assert_eq!(proxy.url(), "socks5://user:p%40ss%3Aw%2Fd@127.0.0.1:1080");
        assert!(!format!("{proxy:?}").contains("p@ss"));

        let error = Proxy::resolve("127.0.0.1:1080", Some("nothing"), "1.1.1.1")
            .await
            .expect_err("no colon");
        assert!(matches!(error, Fault::Invalid(_)), "{error}");
    }
}
