//! Plugin listing endpoints.

use super::ApiClient;
use crate::error::Result;
use serde::Deserialize;

/// A plugin known to the daemon, as returned by `GET /v1/plugins`.
#[derive(Deserialize, Debug)]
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
