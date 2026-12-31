//! A machine running its own network simulator.

use std::net::Ipv4Addr;

use super::TABLE;
use crate::cmd::CmdError;
use crate::netns::Namespace;

/// Rules sending everything a guest sends to `tool`, whatever the
/// destination, and nothing anywhere else.
#[must_use]
pub fn rules(tool: Ipv4Addr) -> String {
    format!(
        r#"table inet {TABLE} {{
  chain pre {{ type nat hook prerouting priority dstnat; policy accept;
    iifname "eth0" dnat ip to {tool}
  }}
  chain forward {{ type filter hook forward priority filter; policy drop;
    ct state established,related accept
    ip daddr {tool} accept
  }}
  chain post {{ type nat hook postrouting priority srcnat; policy accept;
    ip daddr {tool} masquerade
  }}
}}
"#
    )
}

/// Send guests of `namespace` to `tool`.
///
/// # Errors
///
/// Fails when a rule or route cannot be installed.
pub async fn start(namespace: &Namespace, tool: Ipv4Addr) -> Result<(), CmdError> {
    namespace.nft(&rules(tool)).await?;
    let via = crate::host::veth_address(namespace.slot());
    namespace
        .ip(&format!("route add {tool}/32 via {via}"))
        .await
}
