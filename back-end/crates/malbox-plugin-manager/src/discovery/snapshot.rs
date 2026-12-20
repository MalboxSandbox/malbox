//! Immutable point-in-time views of the plugin registry.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;

use super::types::{PluginEntry, PluginId};
use malbox_plugin_core::manifest::{ExecutionContextConfig, PluginTypeConfig};

/// Immutable, cheaply cloneable snapshot of all registered plugins.
#[derive(Clone)]
pub struct PluginSnapshot {
    inner: Arc<PluginSnapshotInner>,
}

pub(crate) struct PluginSnapshotInner {
    pub(crate) plugins: HashMap<PluginId, Arc<PluginEntry>>,
    pub(crate) created_at: SystemTime,
}

impl std::fmt::Debug for PluginSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginSnapshot")
            .field("plugins", &self.inner.plugins.len())
            .field("created_at", &self.inner.created_at)
            .finish_non_exhaustive()
    }
}

impl PluginSnapshot {
    /// Build a snapshot directly from entries, keyed by their ids.
    pub fn from_entries(entries: Vec<PluginEntry>) -> Self {
        let plugins = entries
            .into_iter()
            .map(|e| (e.id.clone(), Arc::new(e)))
            .collect();

        Self {
            inner: Arc::new(PluginSnapshotInner {
                plugins,
                created_at: SystemTime::now(),
            }),
        }
    }

    pub(crate) fn from_inner(inner: Arc<PluginSnapshotInner>) -> Self {
        Self { inner }
    }

    /// Look up a plugin by id.
    pub fn get(&self, id: &PluginId) -> Option<&Arc<PluginEntry>> {
        self.inner.plugins.get(id)
    }

    /// Iterate over all plugins in unspecified order.
    pub fn list(&self) -> impl Iterator<Item = &Arc<PluginEntry>> {
        self.inner.plugins.values()
    }

    /// All plugins of the given type (host or guest).
    pub fn by_type(&self, t: PluginTypeConfig) -> Vec<&Arc<PluginEntry>> {
        self.inner
            .plugins
            .values()
            .filter(|e| e.manifest.plugin.plugin_type == t)
            .collect()
    }

    /// All plugins declaring the given execution context.
    pub fn by_execution_context(&self, ctx: ExecutionContextConfig) -> Vec<&Arc<PluginEntry>> {
        self.inner
            .plugins
            .values()
            .filter(|e| e.manifest.runtime.execution == ctx)
            .collect()
    }

    /// Number of plugins in the snapshot.
    pub fn len(&self) -> usize {
        self.inner.plugins.len()
    }

    /// Whether the snapshot contains no plugins.
    pub fn is_empty(&self) -> bool {
        self.inner.plugins.is_empty()
    }

    /// When this snapshot was built.
    pub fn created_at(&self) -> SystemTime {
        self.inner.created_at
    }
}

impl PluginSnapshotInner {
    pub(crate) fn new(plugins: HashMap<PluginId, Arc<PluginEntry>>) -> Self {
        Self {
            plugins,
            created_at: SystemTime::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_plugin_core::manifest::{
        ExecutionContextConfig, PluginInfo, PluginManifest, PluginStateConfig, PluginTypeConfig,
        RuntimeConfig,
    };
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::time::SystemTime;

    fn make_entry(
        name: &str,
        plugin_type: PluginTypeConfig,
        execution: ExecutionContextConfig,
    ) -> PluginEntry {
        use malbox_plugin_core::manifest::{ResolvedRuntimeConfig, StashConfig};
        let runtime = RuntimeConfig {
            state: PluginStateConfig::Ephemeral,
            execution,
            log_filter: None,
            analysis_timeout: None,
            stash: StashConfig::default(),
            auto_collect: malbox_plugin_core::manifest::AutoCollectConfig::default(),
            python: None,
        };
        PluginEntry {
            id: PluginId::new(name),
            runtime_config: ResolvedRuntimeConfig::from_raw(&runtime),
            manifest: PluginManifest {
                plugin: PluginInfo {
                    name: name.to_string(),
                    version: "1.0.0".to_string(),
                    description: None,
                    authors: vec![],
                    plugin_type,
                    binary: None,
                    api: None,
                    component: None,
                },
                scope: None,
                results: HashMap::new(),
                routing: None,
                parameters: std::collections::BTreeMap::default(),
                runtime,
                data: std::collections::BTreeMap::default(),
                capabilities: malbox_plugin_core::manifest::Capabilities::default(),
                connector: None,
                detonation: malbox_plugin_core::manifest::DetonationConfig::default(),
                build: None,
            },
            binary_path: PathBuf::from(format!("/plugins/{name}/{name}")),
            plugin_dir: PathBuf::from(format!("/plugins/{name}")),
            registered_at: SystemTime::now(),
            api: malbox_plugin_core::api::PLUGIN_API,
            launch: crate::discovery::types::Launch::Process {
                program: PathBuf::from(format!("/plugins/{name}/{name}")),
                interpreter: None,
            },
            pool: crate::discovery::types::PoolPolicy {
                min: 0,
                max: 1,
                recycle_after: None,
            },
            fingerprint: String::new(),
            pins: malbox_plugin_core::manifest::Pins::default(),
            jobs: std::collections::BTreeSet::from([
                malbox_plugin_core::jobs::PluginJob::AnalyzeArtifact,
            ]),
        }
    }

    #[test]
    fn empty_snapshot() {
        let snapshot = PluginSnapshot::from_entries(vec![]);
        assert_eq!(snapshot.len(), 0);
        assert!(snapshot.is_empty());
    }

    #[test]
    fn get_by_id() {
        let entries = vec![make_entry(
            "pe-parser",
            PluginTypeConfig::Host,
            ExecutionContextConfig::Parallel,
        )];
        let snapshot = PluginSnapshot::from_entries(entries);

        let id = PluginId::new("pe-parser");
        assert!(snapshot.get(&id).is_some());
        assert_eq!(snapshot.get(&id).unwrap().id.as_str(), "pe-parser");

        let missing = PluginId::new("nonexistent");
        assert!(snapshot.get(&missing).is_none());
    }

    #[test]
    fn list_all() {
        let entries = vec![
            make_entry(
                "a",
                PluginTypeConfig::Host,
                ExecutionContextConfig::Parallel,
            ),
            make_entry(
                "b",
                PluginTypeConfig::Guest,
                ExecutionContextConfig::Exclusive,
            ),
        ];
        let snapshot = PluginSnapshot::from_entries(entries);
        assert_eq!(snapshot.list().count(), 2);
    }

    #[test]
    fn filter_by_type() {
        let entries = vec![
            make_entry(
                "host-a",
                PluginTypeConfig::Host,
                ExecutionContextConfig::Parallel,
            ),
            make_entry(
                "host-b",
                PluginTypeConfig::Host,
                ExecutionContextConfig::Sequential,
            ),
            make_entry(
                "guest-a",
                PluginTypeConfig::Guest,
                ExecutionContextConfig::Parallel,
            ),
        ];
        let snapshot = PluginSnapshot::from_entries(entries);

        assert_eq!(snapshot.by_type(PluginTypeConfig::Host).len(), 2);
        assert_eq!(snapshot.by_type(PluginTypeConfig::Guest).len(), 1);
    }

    #[test]
    fn filter_by_execution_context() {
        let entries = vec![
            make_entry(
                "a",
                PluginTypeConfig::Host,
                ExecutionContextConfig::Parallel,
            ),
            make_entry(
                "b",
                PluginTypeConfig::Host,
                ExecutionContextConfig::Parallel,
            ),
            make_entry(
                "c",
                PluginTypeConfig::Host,
                ExecutionContextConfig::Exclusive,
            ),
        ];
        let snapshot = PluginSnapshot::from_entries(entries);

        assert_eq!(
            snapshot
                .by_execution_context(ExecutionContextConfig::Parallel)
                .len(),
            2
        );
        assert_eq!(
            snapshot
                .by_execution_context(ExecutionContextConfig::Exclusive)
                .len(),
            1
        );
        assert_eq!(
            snapshot
                .by_execution_context(ExecutionContextConfig::Sequential)
                .len(),
            0
        );
    }

    #[test]
    fn snapshot_is_clone_cheap() {
        let entries = vec![make_entry(
            "a",
            PluginTypeConfig::Host,
            ExecutionContextConfig::Parallel,
        )];
        let snapshot = PluginSnapshot::from_entries(entries);
        let cloned = snapshot.clone();
        assert_eq!(snapshot.len(), cloned.len());
    }
}
