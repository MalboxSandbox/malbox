//! Network side of a detonation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

use malbox_machinery::ControlChannel;
use tracing::debug;

/// The daemon's own connections to the guest at `guest` on `ports`.
pub(crate) fn control_channel(guest: IpAddr, ports: Vec<u16>) -> ControlChannel {
    match local_address(guest) {
        Ok(host) => ControlChannel { host, ports },
        Err(e) => {
            // Without a route the capture has nothing of ours to leave out.
            debug!(%guest, error = %e, "cannot tell the address the daemon reaches the guest from");
            ControlChannel {
                host: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                ports: Vec::new(),
            }
        }
    }
}

/// The local address packets to `remote` leave from. Connecting a UDP socket
/// only looks up the route; nothing is sent.
fn local_address(remote: IpAddr) -> std::io::Result<IpAddr> {
    /// Any port will do ("discard").
    const PORT: u16 = 9;
    let any: IpAddr = match remote {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0))?;
    socket.connect((remote, PORT))?;
    Ok(socket.local_addr()?.ip())
}
