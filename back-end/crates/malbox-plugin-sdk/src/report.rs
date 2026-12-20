//! The `Report` envelope - a structured, frontend-renderable result.
//!
//! The types live in [`malbox_plugin_core::report`] (re-exported here) so non-SDK
//! consumers, WASM guests included, share them; this module adds the
//! conversion into a [`PluginResult`].

pub use malbox_plugin_core::REPORT_RESULT_NAME;
pub use malbox_plugin_core::report::*;

use crate::error::Result;
use crate::result::PluginResult;

/// Turns a report into the `report` plugin result.
pub trait IntoPluginResult {
    /// Serialize into a [`PluginResult::Json`] named [`REPORT_RESULT_NAME`],
    /// ready for [`ResultSink::push`](crate::context::ResultSink::push).
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Serialization`](crate::SdkError) if the report
    /// cannot be encoded as JSON (e.g. `raw` holds a non-string map key).
    fn into_plugin_result(self) -> Result<PluginResult>;
}

impl IntoPluginResult for &Report {
    fn into_plugin_result(self) -> Result<PluginResult> {
        PluginResult::json(REPORT_RESULT_NAME, self)
    }
}

impl IntoPluginResult for Report {
    fn into_plugin_result(self) -> Result<PluginResult> {
        (&self).into_plugin_result()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn into_plugin_result_uses_well_known_name() {
        let r = ReportBuilder::new("test-plugin", "0.1.0").build();
        let pr = r.into_plugin_result().expect("serialize");
        match pr {
            PluginResult::Json { name, data } => {
                assert_eq!(name, REPORT_RESULT_NAME);
                let parsed: serde_json::Value = serde_json::from_slice(&data).unwrap();
                assert_eq!(parsed["schema_version"], SCHEMA_VERSION);
            }
            _ => panic!("expected Json variant"),
        }
    }
}
