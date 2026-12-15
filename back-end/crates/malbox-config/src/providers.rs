//! Provider configuration management.
//!
//! This module handles configuration for virtualization providers (libvirt, `VMware`, `VirtualBox`, etc.).
//! Each provider can have its own configuration schema, which is stored as generic TOML values
//! and deserialized on-demand when the provider is initialized.

use crate::ConfigError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;

/// Configuration for all providers.
///
/// This structure manages which providers are enabled and stores provider-specific
/// configuration as generic TOML values that can be deserialized into provider-specific
/// config structs when needed.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProvidersConfig {
    /// List of enabled providers.
    ///
    /// These providers must be compiled into the daemon via Cargo features.
    /// Example: `["libvirt", "vmware"]`
    #[serde(default)]
    pub enabled: Vec<String>,

    /// Default provider to use when not explicitly specified.
    ///
    /// Must be one of the enabled providers.
    pub default: Option<String>,

    /// Provider-specific configurations stored as generic TOML values.
    ///
    /// Each provider defines its own config schema and deserializes it when needed.
    /// This allows extensibility without hardcoding provider types.
    ///
    /// Example in TOML:
    /// ```toml
    /// [providers.libvirt]
    /// uri = "qemu:///system"
    /// storage_pool = "default"
    /// ```
    #[serde(flatten)]
    pub configs: HashMap<String, toml::Value>,
}

impl ProvidersConfig {
    /// Get configuration for a specific provider.
    ///
    /// Deserializes the provider's configuration into the requested type.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ProviderNotConfigured`] when `name` has no section,
    /// [`ConfigError::Parse`] when the section cannot be re-serialized, and
    /// [`ConfigError::InvalidProviderConfig`] when it does not match `T`.
    pub fn get_provider_config<T>(&self, name: &str) -> Result<T, ConfigError>
    where
        T: serde::de::DeserializeOwned,
    {
        let value = self
            .configs
            .get(name)
            .ok_or_else(|| ConfigError::ProviderNotConfigured(name.to_string()))?;

        // Convert the TOML value to a string and deserialize it
        let toml_str = toml::to_string(value).map_err(|e| ConfigError::Parse {
            file: format!("providers.{name}"),
            error: e.to_string(),
        })?;

        toml::from_str(&toml_str).map_err(|e| ConfigError::InvalidProviderConfig {
            provider: name.to_string(),
            error: e.to_string(),
        })
    }

    /// Check if a provider is enabled.
    pub fn is_enabled(&self, name: &str) -> bool {
        self.enabled.iter().any(|p| p == name)
    }

    /// Get the default provider name.
    pub fn get_default(&self) -> Option<&str> {
        self.default.as_deref()
    }

    /// Add a provider to the enabled list.
    ///
    /// Returns `true` if the provider was added, `false` if it was already enabled.
    pub fn enable(&mut self, name: String) -> bool {
        if self.is_enabled(&name) {
            false
        } else {
            self.enabled.push(name);
            true
        }
    }

    /// Remove a provider from the enabled list.
    ///
    /// Returns `true` if the provider was removed, `false` if it wasn't enabled.
    pub fn disable(&mut self, name: &str) -> bool {
        if let Some(pos) = self.enabled.iter().position(|p| p == name) {
            self.enabled.remove(pos);
            // Clear default if we're disabling the default provider
            if self.default.as_deref() == Some(name) {
                self.default = None;
            }
            true
        } else {
            false
        }
    }

    /// Set the default provider.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ProviderNotEnabled`] when `name` is not in the enabled list.
    pub fn set_default(&mut self, name: String) -> Result<(), ConfigError> {
        if !self.is_enabled(&name) {
            return Err(ConfigError::ProviderNotEnabled(name));
        }
        self.default = Some(name);
        Ok(())
    }

    /// Checks the enabled providers against those compiled into the daemon.
    ///
    /// At least one provider must be enabled, every enabled provider must be compiled in, and
    /// `default`, when set, must be enabled. A daemon may compile in more providers than the
    /// config enables, so one build serves every provider choice.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidValue`] with a fix-it message for `providers.enabled`
    /// when no provider is enabled or an enabled provider is not in `compiled`, and for
    /// `providers.default` when `default` is not enabled.
    pub fn validate(&self, compiled: &[String]) -> Result<(), ConfigError> {
        if self.enabled.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "providers.enabled".to_string(),
                message: format!(
                    "No providers enabled\n\nProviders compiled into daemon:\n{}\n\
                     To fix this, enable one of them in your config file:\n\n\
                     [providers]\nenabled = [\"<name>\"]",
                    bullet_list(compiled)
                ),
            });
        }

        let missing: Vec<&str> = self
            .enabled
            .iter()
            .filter(|provider| !compiled.contains(provider))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "providers.enabled".to_string(),
                message: format!(
                    "Providers not compiled into daemon: {}\n\nProviders compiled into daemon:\n\
                     {}\nRemove them from [providers] enabled, or compile them in with \
                     `malbox daemon provider rebuild`.",
                    missing.join(", "),
                    bullet_list(compiled)
                ),
            });
        }

        if let Some(default) = &self.default
            && !self.is_enabled(default)
        {
            return Err(ConfigError::InvalidValue {
                field: "providers.default".to_string(),
                message: format!("Default provider '{default}' is not in [providers] enabled"),
            });
        }

        Ok(())
    }
}

/// Formats `providers` as sorted `  - name` lines for error messages.
fn bullet_list(providers: &[String]) -> String {
    let mut sorted: Vec<&str> = providers.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let mut list = String::new();
    for provider in sorted {
        writeln!(list, "  - {provider}").expect("writing to a String cannot fail");
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn providers(enabled: &[&str], default: Option<&str>) -> ProvidersConfig {
        ProvidersConfig {
            enabled: enabled.iter().map(ToString::to_string).collect(),
            default: default.map(ToString::to_string),
            configs: HashMap::new(),
        }
    }

    fn compiled() -> Vec<String> {
        vec!["container".to_string(), "libvirt".to_string()]
    }

    #[test]
    fn subset_of_compiled_providers_is_valid() {
        providers(&["libvirt"], None)
            .validate(&compiled())
            .expect("a subset of the compiled providers is valid");
    }

    #[test]
    fn installer_config_with_default_is_valid() {
        providers(&["container", "libvirt"], Some("libvirt"))
            .validate(&compiled())
            .expect("every compiled provider with an enabled default is valid");
    }

    #[test]
    fn no_enabled_provider_is_rejected() {
        let err = providers(&[], None)
            .validate(&compiled())
            .expect_err("an empty enabled list is rejected");
        assert!(err.to_string().contains("No providers enabled"), "{err}");
    }

    #[test]
    fn provider_missing_from_build_is_rejected() {
        let err = providers(&["vmware"], None)
            .validate(&compiled())
            .expect_err("a provider absent from the build is rejected");
        assert!(err.to_string().contains("vmware"), "{err}");
    }

    #[test]
    fn default_must_be_enabled() {
        let err = providers(&["libvirt"], Some("container"))
            .validate(&compiled())
            .expect_err("a default outside the enabled list is rejected");
        assert!(
            err.to_string().contains("Default provider 'container'"),
            "{err}"
        );
    }
}
