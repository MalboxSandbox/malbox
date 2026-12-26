//! `[connector]` table: turns a WASM plugin into a connector.

use serde::Deserialize;

/// `[connector]`: makes a WASM plugin a connector and names its one trigger.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "trigger", rename_all = "lowercase", deny_unknown_fields)]
#[expect(
    clippy::exhaustive_enums,
    reason = "matched exhaustively by malbox-plugin-wasm, which builds one event per trigger"
)]
pub enum ConnectorConfig {
    /// Runs per artifact as `[routing]` says, on artifacts no deeper than `max_depth`.
    Artifact {
        /// Deepest artifact the connector runs on; 0 is the submitted sample,
        /// `None` is no limit.
        #[serde(default)]
        max_depth: Option<u32>,
    },
    /// Runs per artifact that has indicators of these kinds.
    Indicator {
        /// Indicator kinds the connector looks up, e.g. `network.domain`.
        kinds: Vec<String>,
        /// Seconds a found answer stays fresh; 0 looks it up again at every task.
        #[serde(default = "default_ttl_secs")]
        ttl_secs: u32,
        /// Seconds a not-found or failed answer stays fresh; 0 looks it up
        /// again at every task.
        #[serde(default = "default_ttl_missing_secs")]
        ttl_missing_secs: u32,
    },
    /// Runs once per completed task.
    // An empty struct variant, not a unit variant: a unit variant of an
    // internally tagged enum accepts stray keys.
    Task {},
    /// Fetches samples by hash; higher `priority` is asked first.
    Fetch {
        /// Order among fetch connectors; higher is asked first.
        #[serde(default)]
        priority: i32,
    },
}

fn default_ttl_secs() -> u32 {
    86_400
}

fn default_ttl_missing_secs() -> u32 {
    21_600
}

impl ConnectorConfig {
    /// `artifact`, `indicator`, `task` or `fetch`.
    #[must_use]
    pub fn trigger_name(&self) -> &'static str {
        match self {
            ConnectorConfig::Artifact { .. } => "artifact",
            ConnectorConfig::Indicator { .. } => "indicator",
            ConnectorConfig::Task {} => "task",
            ConnectorConfig::Fetch { .. } => "fetch",
        }
    }
}
