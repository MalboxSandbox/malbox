//! Per-boot choice of what a machine's network interface is connected to.

use crate::machine::{Machine, MachineId};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// What a machine's network interface is connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[expect(
    clippy::exhaustive_enums,
    reason = "every provider must decide about each mode"
)]
pub enum LinkMode {
    /// No packet of the guest leaves the provider's network.
    Closed,
    /// Everything except the control channel is routed to the host interface
    /// in [`LinkInfo::interface`], where the network gateway picks it up.
    Gateway,
    /// The provider's normal network, usually with internet access.
    #[default]
    Open,
}

impl std::fmt::Display for LinkMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Closed => "closed",
            Self::Gateway => "gateway",
            Self::Open => "open",
        })
    }
}

/// Something a guest can still reach although its [`LinkMode`] forbids it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Exposure {
    /// Services listening on the provider's host.
    Host,
    /// Other machines running on the same link.
    Peers,
}

/// The link a machine was connected to by [`NetworkControl::set_link`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkInfo {
    /// Host interface the machine's packets arrive on, when it is on this host.
    pub interface: Option<String>,
    /// What the guest can still reach although the mode says it should not.
    pub exposures: Vec<Exposure>,
}

/// Control over what a machine's network interface is connected to.
///
/// In every [`LinkMode`] the daemon can open TCP connections to the guest. In
/// [`LinkMode::Closed`] and [`LinkMode::Gateway`] the guest can neither forge
/// its source address nor use IPv6. A provider that cannot enforce one of
/// these rules, or the rule of the mode itself, returns
/// [`NetworkError::Unsupported`]; only a reachable host or peer may be reported
/// as an [`Exposure`] instead.
#[async_trait]
pub trait NetworkControl: Send + Sync {
    /// The modes [`Self::set_link`] accepts with the current configuration.
    ///
    /// A machine's own settings can still rule a mode out.
    ///
    /// # Errors
    ///
    /// Return [`NetworkError::Provider`] if the provider cannot be asked.
    async fn supported_links(&self) -> Result<Vec<LinkMode>, NetworkError>;

    /// Connect a stopped machine to `link`.
    ///
    /// The link is in effect before the guest's first instruction and lasts
    /// until the next call or snapshot restore. The machine's address may
    /// differ between modes.
    ///
    /// # Errors
    ///
    /// Return [`NetworkError::Unsupported`] when the mode's guarantees cannot
    /// be enforced for this machine, [`NetworkError::NotPristine`] when the
    /// machine must be restored first, and [`NetworkError::Provider`] for
    /// operational failures.
    async fn set_link(&self, machine: &Machine, link: LinkMode) -> Result<LinkInfo, NetworkError>;
}

/// Failure to connect a machine to a link.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NetworkError {
    /// The provider cannot enforce the mode for this machine.
    #[error("link mode {link} is not supported: {reason}")]
    Unsupported {
        /// The refused mode.
        link: LinkMode,
        /// What rules the mode out.
        reason: String,
    },
    /// Changing the link would discard what the machine did since its restore.
    #[error("machine {0} ran since its last restore")]
    NotPristine(MachineId),
    /// An operational provider error, preserving its original cause.
    #[error("network setup failed: {0}")]
    Provider(#[source] Box<dyn std::error::Error + Send + Sync>),
}
