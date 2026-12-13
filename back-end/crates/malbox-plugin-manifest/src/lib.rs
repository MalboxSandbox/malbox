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
/// `[capabilities]` of WASM plugins and rate entry parsing.
pub mod capabilities;
/// `[connector]` table of WASM plugins.
pub mod connector;
/// `[data]` section of host plugins and egress entry parsing.
pub mod data;
/// Manifest error type.
pub mod error;
/// Top-level manifest schema, parsing and validation.
pub mod manifest;
/// Install-time pins of dataset hashes.
pub mod pins;
/// `[runtime]` section schema and default resolution.
pub mod runtime;

pub use capabilities::{Capabilities, DEFAULT_WASM_MEMORY_MB, RateLimit, parse_rate};
pub use connector::ConnectorConfig;
pub use data::{DatasetArchive, DatasetConfig, parse_egress};
pub use error::ManifestError;
pub use manifest::{
    BuildConfig, DetonationConfig, DetonatorCapability, ExecutionContextConfig, ParameterConfig,
    ParameterKind, PluginInfo, PluginManifest, PluginStateConfig, PluginTypeConfig, ResultConfig,
    RoutingConfig, ScopeConfig, Stage, parse_manifest, parse_manifest_unchecked, validate_manifest,
};
pub use pins::{PINS_FILE, Pins, read_pins, write_pins};
pub use runtime::{
    AutoCollectConfig, AutoCollectRuleConfig, AutoCollectSectionConfig, DEFAULT_REQUIRES_PYTHON,
    PYTHON_VENV_DIR, PythonConfig, ResolvedAutoCollectRule, ResolvedAutoCollectSection,
    ResolvedRuntimeConfig, RuntimeConfig, StashConfig,
};
