//! Shared parser for `plugin.toml` manifests.
//!
//! Consumed by:
//! - `malbox-plugin-internal` at plugin-registry scan time
//! - `malbox-plugin-macros` at proc-macro expansion time
//! - `malbox-codegen` when emitting C++ runtime-config headers

/// Plugin API version types, re-exported so manifest consumers name the same version.
pub use malbox_plugin_transport::api;

/// Reading the plugin API from compiled plugin binaries.
#[cfg(feature = "binary")]
pub mod binary;
/// Manifest error type.
pub mod error;
/// `[isolation]`, `[package]` and `[data]` sections of host plugins.
pub mod isolation;
/// Top-level manifest schema, parsing and validation.
pub mod manifest;
/// Install-time pins of image digests and dataset hashes.
pub mod pins;
/// `[runtime]` section schema and default resolution.
pub mod runtime;

pub use error::ManifestError;
pub use isolation::{
    DatasetArchive, DatasetConfig, IsolationRequest, PackageConfig, RequiredIsolation,
    SignatureConfig, parse_egress,
};
pub use manifest::{
    ExecutionContextConfig, ParameterConfig, ParameterKind, PluginInfo, PluginManifest,
    PluginStateConfig, PluginTypeConfig, ResultConfig, RoutingConfig, ScopeConfig, Stage,
    parse_manifest, parse_manifest_unchecked, validate_manifest,
};
pub use pins::{PINS_FILE, Pins, read_pins, write_pins};
pub use runtime::{
    AutoCollectConfig, AutoCollectRuleConfig, AutoCollectSectionConfig, DEFAULT_REQUIRES_PYTHON,
    PYTHON_OCI_VENV_DIR, PYTHON_VENV_DIR, PathsConfig, PythonConfig, ResolvedAutoCollectRule,
    ResolvedAutoCollectSection, ResolvedRuntimeConfig, RuntimeConfig, StashConfig,
};
