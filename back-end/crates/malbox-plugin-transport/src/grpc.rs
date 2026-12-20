//! Shared gRPC types: protobuf definitions and event conversions.
//!
//! The daemon-side client lives in [`crate::daemon`] and the plugin-side
//! server/emitter/receiver live in [`crate::plugin`].

pub mod conversions;

use malbox_plugin_core::api::ApiVersion;

/// Largest gRPC message either side decodes, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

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
    tonic::include_proto!("rpc.v1");
}

/// Build an [`ApiVersion`] from wire fields; components beyond `u16` saturate,
/// which no supported API can match.
fn api_from_wire(major: u32, minor: u32) -> ApiVersion {
    ApiVersion::new(
        u16::try_from(major).unwrap_or(u16::MAX),
        u16::try_from(minor).unwrap_or(u16::MAX),
    )
}

impl proto::InitializeRequest {
    /// Plugin API the host announced.
    #[must_use]
    pub fn host_api(&self) -> ApiVersion {
        api_from_wire(self.host_api_major, self.host_api_minor)
    }
}

impl proto::InitializeResponse {
    /// Plugin API the guest announced.
    #[must_use]
    pub fn plugin_api(&self) -> ApiVersion {
        api_from_wire(self.plugin_api_major, self.plugin_api_minor)
    }
}
