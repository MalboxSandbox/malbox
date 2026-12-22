use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// A single provisioning step in the pipeline.
///
/// Each step runs a provisioner. If `snapshot` is set, a provider-level
/// snapshot is created after the step completes successfully.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionStep {
    /// Provisioner type name (must match a registered provisioner, e.g., "ansible").
    #[serde(rename = "type")]
    pub provisioner_type: String,

    /// Optional snapshot name. When set, a snapshot is taken after this step
    /// and recorded in the `machine_snapshots` table.
    #[serde(default)]
    pub snapshot: Option<String>,

    /// Provisioner-specific configuration (passed through to the provisioner).
    #[serde(default = "default_step_config")]
    pub config: toml::Value,

    /// Guest plugin names deployed in this step.
    /// Stored in the snapshot's `guest_plugins` JSONB column.
    #[serde(default)]
    pub guest_plugins: Vec<String>,

    /// Guest profile template for the snapshot's guest names; `None` keeps
    /// the base snapshot's guest profile, else uses `[guest] default_profile`.
    #[serde(default)]
    pub guest_profile: Option<String>,

    /// Host binary of each guest plugin in `guest_plugins`, bound per
    /// snapshot before deployment.
    #[serde(default)]
    pub guest_binaries: BTreeMap<String, PathBuf>,

    /// Host asset directory of each guest plugin that declares `[build] assets`.
    #[serde(default)]
    pub guest_assets: BTreeMap<String, PathBuf>,
}

fn default_step_config() -> toml::Value {
    toml::Value::Table(toml::map::Map::new())
}
