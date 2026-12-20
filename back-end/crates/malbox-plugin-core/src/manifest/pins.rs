//! `malbox-pins.json`: the dataset hashes an install pinned.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// File name of the pins record inside the plugin directory.
pub const PINS_FILE: &str = "malbox-pins.json";

/// What an install pinned for a plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pins {
    /// SHA-256 of each installed dataset, keyed by dataset name.
    #[serde(default)]
    pub datasets: BTreeMap<String, String>,
}
