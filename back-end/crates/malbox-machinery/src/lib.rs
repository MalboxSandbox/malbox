//! Machinery interfaces — providers, provisioners, and machine types.
//!
//! This crate defines the traits and types that provider and provisioner
//! implementations depend on. Actual implementations live in separate
//! `malbox-provider-*` and `malbox-provisioner-*` crates.

#[doc(hidden)]
pub use inventory::submit as __submit_provider;

pub mod machine;
pub mod provider;
pub mod provisioner;

pub use machine::{
    Arch, CreateMachineParams, Machine, MachineEndpoint, MachineId, MachineState, ManagementAccess,
    Platform,
};
pub use provider::capabilities::{
    Allocate, CaptureError, CaptureSession, CaptureStats, Clone, ControlChannel, ExecOptions,
    ExecResult, Exposure, GuestAccess, GuestSession, GuestStatus, Introspection,
    IntrospectionError, IntrospectionSession, IntrospectionTarget, LinkInfo, LinkMode, Migrate,
    NetworkControl, NetworkError, PacketCapture, Snapshot, SnapshotId, SnapshotInfo, StopMode,
    XenDomainId,
};
pub use provider::{
    ProviderHandle, ProviderMetadata, create_provider, get_provider_metadata, list_providers,
};
pub use provisioner::{
    DeployedGuestPlugin, ProvisionContext, ProvisionResult, ProvisionStatus, Provisioner,
    ProvisionerMetadata, create_provisioner, get_provisioner_metadata, list_provisioners,
};
