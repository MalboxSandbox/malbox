//! `malbox-gateway`: connects detonated machines to network simulators and
//! live internet exits.
//!
//! Machine providers route guest traffic to a host interface. The gateway
//! blocks everything arriving there except packets of guests attached to a
//! session, which it steers into the session's network namespace, where a
//! simulator, an external tool, a VPN, a proxy or Tor takes over.

pub mod backend;
pub mod cmd;
pub mod dns_relay;
pub mod exit;
pub mod files;
pub mod host;
pub mod netns;
pub mod process;
pub mod service;
pub mod session;

/// Why the gateway could not do what the daemon asked.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Fault {
    /// The operator must fix the route or the gateway's files.
    #[error("{0}")]
    Invalid(String),
    /// Every slot is taken.
    #[error("{0}")]
    Exhausted(String),
    /// The route's target does not work right now.
    #[error("{0}")]
    Unavailable(String),
    /// No session has this id.
    #[error("unknown session {0}")]
    UnknownSession(String),
    /// A tool the gateway drives failed.
    #[error(transparent)]
    Command(#[from] cmd::CmdError),
    /// A file operation in the state directory failed.
    #[error("{0}")]
    Io(#[from] std::io::Error),
}
