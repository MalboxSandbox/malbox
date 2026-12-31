//! The API between the malbox daemon and `malbox-gateway`, the privileged
//! service that connects detonated machines to simulators and live exits.
//!
//! The daemon uses [`GatewayClient`] (feature `client`); the gateway
//! implements [`proto::gateway_server::Gateway`].

#[cfg(feature = "client")]
mod client;

#[cfg(feature = "client")]
pub use client::{ClosedSession, GatewayClient, GatewayError, SessionFile};

/// Generated protobuf types and service definitions.
#[expect(
    missing_docs,
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    clippy::as_conversions,
    clippy::clone_on_ref_ptr,
    clippy::default_trait_access,
    clippy::doc_markdown,
    clippy::exhaustive_enums,
    clippy::missing_errors_doc,
    clippy::too_many_lines,
    reason = "tonic/prost-generated code is not hand-editable"
)]
pub mod proto {
    tonic::include_proto!("malbox.gateway.v1");
}
