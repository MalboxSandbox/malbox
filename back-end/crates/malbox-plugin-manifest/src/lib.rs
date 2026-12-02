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
/// Top-level manifest schema, parsing and validation.
pub mod manifest;
/// `[runtime]` section schema and default resolution.
pub mod runtime;

pub use error::ManifestError;
pub use manifest::{
    ExecutionContextConfig, ParameterConfig, ParameterKind, PluginInfo, PluginManifest,
    PluginStateConfig, PluginTypeConfig, ResultConfig, RoutingConfig, ScopeConfig, Stage,
    parse_manifest, parse_manifest_unchecked, validate_manifest,
};
pub use runtime::{
    AutoCollectConfig, AutoCollectRuleConfig, AutoCollectSectionConfig, DEFAULT_REQUIRES_PYTHON,
    PYTHON_VENV_DIR, PathsConfig, PythonConfig, ResolvedAutoCollectRule,
    ResolvedAutoCollectSection, ResolvedRuntimeConfig, RuntimeConfig, StashConfig,
};
