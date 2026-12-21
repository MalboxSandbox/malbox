//! Plugin listing endpoints.

use super::ApiClient;
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A plugin known to the daemon, as returned by `GET /v1/plugins`.
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct PluginInfo {
    /// Unique plugin name.
    pub name: String,
    /// Plugin version string.
    pub version: String,
    /// Optional human-readable description from the manifest.
    pub description: Option<String>,
    /// Plugin category (for example analyzer or provider).
    pub plugin_type: String,
    /// Lifecycle state reported by the plugin manager.
    pub state: String,
    /// Plugin API the plugin targets (`MAJOR.MINOR`).
    pub api: String,
    /// Parameters a task may set for the plugin, by name; empty from
    /// daemons that do not list them.
    #[serde(default)]
    pub parameters: BTreeMap<String, ParameterInfo>,
}

/// A plugin parameter a task may set with `--param plugin.key=value`.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub(crate) struct ParameterInfo {
    /// Value type: `bool`, `int`, `string` or `list`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Value used when the task does not set one.
    pub default: serde_json::Value,
    /// What the parameter does.
    pub description: Option<String>,
}

impl ApiClient {
    /// Lists installed plugins, optionally filtered by plugin type.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Http`](crate::error::CliError::Http) if the request fails or the
    /// response cannot be decoded, and [`CliError::Api`](crate::error::CliError::Api) if
    /// the daemon answers with an error status.
    pub(crate) async fn list_plugins(&self, plugin_type: Option<&str>) -> Result<Vec<PluginInfo>> {
        let mut url = self.url("/v1/plugins");
        if let Some(t) = plugin_type {
            url = format!("{url}?type={t}");
        }
        let response = self.client()?.get(&url).send().await?;
        let response = self.check_response(response).await?;
        Ok(response.json().await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_optional_and_sorted() {
        let old: PluginInfo = serde_json::from_str(
            r#"{"name":"p","version":"1","description":null,"plugin_type":"host","state":"ephemeral","api":"3.1"}"#,
        )
        .unwrap();
        assert!(old.parameters.is_empty());

        let new: PluginInfo = serde_json::from_str(
            r#"{"name":"p","version":"1","description":null,"plugin_type":"guest","state":"ephemeral","api":"3.2",
                "parameters":{"zeta":{"type":"int","default":-7,"description":null},
                              "alpha":{"type":"bool","default":true,"description":"On"}}}"#,
        )
        .unwrap();
        let keys: Vec<&str> = new.parameters.keys().map(String::as_str).collect();
        assert_eq!(keys, ["alpha", "zeta"]);
        assert_eq!(
            new.parameters["alpha"],
            ParameterInfo {
                kind: "bool".into(),
                default: serde_json::Value::Bool(true),
                description: Some("On".into()),
            }
        );
    }
}
