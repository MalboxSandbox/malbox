//! Provider-bound targets for trusted host-side virtual machine introspection.

use crate::machine::{Machine, MachineId};
use async_trait::async_trait;

/// Access to live VM targets, independent of guest access.
///
/// Advertising this capability does not make every machine eligible. Providers
/// that cannot verify a VM's incarnation must not advertise it. Opening, querying
/// and closing a session never start, stop or restore the VM. Implementations
/// must release local guards without blocking on cancellation or drop.
#[async_trait]
pub trait Introspection: Send + Sync {
    /// Resolve the provider-owned running VM for [`Machine::id`] using current
    /// provider state, not the cached machine state or a numeric parse of the ID.
    /// Bind the session to that instance, tracking its incarnation privately.
    ///
    /// # Errors
    ///
    /// Return [`IntrospectionError::Unavailable`] for a missing, stopped, foreign
    /// or incompatible VM and [`IntrospectionError::Provider`] if the query fails.
    async fn open_session(
        &self,
        machine: &Machine,
    ) -> Result<Box<dyn IntrospectionSession>, IntrospectionError>;
}

/// A binding to one live VM incarnation.
///
/// Callers must retain the machine lease and finish using the target before
/// session teardown. Neither the borrow nor ID validation prevents hypervisor races.
#[async_trait]
pub trait IntrospectionSession: Send + Sync {
    /// Revalidate the original binding on every call. The returned target is
    /// usable only within this session; never redirect it to another instance.
    ///
    /// # Errors
    ///
    /// Return [`IntrospectionError::StaleTarget`] after loss, replacement or
    /// restore, even if the domain ID is reused. Report operational query failures
    /// as [`IntrospectionError::Provider`].
    async fn target(&self) -> Result<&IntrospectionTarget, IntrospectionError>;

    /// Release only this session's resources, even after invalidation.
    ///
    /// # Errors
    ///
    /// Return [`IntrospectionError::Provider`] if cleanup fails.
    async fn close(self: Box<Self>) -> Result<(), IntrospectionError>;
}

/// A session-scoped locator for a live VM.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IntrospectionTarget {
    /// A Xen guest domain.
    Xen {
        /// Current domain ID on the provider's host.
        domid: XenDomainId,
    },
}

/// A Xen guest locator, not authorization or a stable machine identity.
///
/// The [Xen public ABI](https://github.com/xen-project/xen/blob/master/xen/include/public/xen.h#L570-L621)
/// defines `domid_t` and its reserved range. Malbox also excludes dom0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XenDomainId(u16);

const DOMID_FIRST_RESERVED: u16 = 0x7ff0;

impl TryFrom<u16> for XenDomainId {
    type Error = IntrospectionError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        if (1..DOMID_FIRST_RESERVED).contains(&value) {
            Ok(Self(value))
        } else {
            Err(IntrospectionError::InvalidXenDomainId(value))
        }
    }
}

impl XenDomainId {
    /// Return the numeric domain ID.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Failure to identify or maintain a live introspection target.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IntrospectionError {
    /// The provider cannot open a session for this machine.
    #[error("machine {0} is unavailable for introspection")]
    Unavailable(MachineId),
    /// The session no longer identifies its original VM incarnation.
    #[error("introspection target for machine {0} is stale")]
    StaleTarget(MachineId),
    /// The supplied ID identifies dom0 or falls in Xen's reserved range.
    #[error("invalid Xen guest domain ID: {0}")]
    InvalidXenDomainId(u16),
    /// An operational provider error, preserving its original cause.
    #[error("introspection provider failed: {0}")]
    Provider(#[source] Box<dyn std::error::Error + Send + Sync>),
}
