//! Operator settings the registry resolves every plugin against.

/// Operator configuration applied while scanning plugins.
#[derive(Debug, Clone, Default)]
pub struct RegistrySettings {
    /// The `[plugins]` section: isolation defaults, container limits and
    /// per-plugin overrides.
    pub plugins: malbox_config::plugins::PluginsConfig,
}
