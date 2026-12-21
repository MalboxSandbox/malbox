//! Process creators: the ways a session creates the sample process.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use malbox_database::repositories::machinery::MachinePlatform;
use malbox_guest::build::{VariantKind, VariantStore};
use malbox_guest::profile::fnv1a64;
use malbox_guest::rng::SplitMix64;
use malbox_plugin_core::jobs::PluginJob;
use malbox_plugin_core::manifest::PluginTypeConfig;
use malbox_plugin_manager::discovery::snapshot::PluginSnapshot;
use malbox_plugin_manager::discovery::types::PluginEntry;

use crate::capabilities::{self, Capabilities};

/// Time limit of a helper plugin's `launch` call.
pub(crate) const HELPER_EXEC_TIMEOUT: Duration = Duration::from_secs(30);
/// How much longer than its own timeout a process `wait` call may take.
pub(crate) const WAIT_SLACK: Duration = Duration::from_secs(5);

/// The guest agent's own process creator (`CreateProcess` over its RPC).
pub(crate) const AGENT: &str = "malbox.agent";
/// A plain background exec through the guest channel.
pub(crate) const EXEC: &str = "malbox.exec";

/// How the sample process is created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Detonator {
    /// Background exec through the guest channel; cannot create suspended.
    Exec,
    /// The guest agent creates, resumes, waits for and kills the process.
    Agent,
    /// A helper plugin binary speaking the `malbox_guest::launch::cli` protocol,
    /// staged in the guest under detonation guest profile names for its
    /// `launch` call.
    Helper {
        /// The helper on the host.
        host_file: PathBuf,
    },
    /// A guest plugin that reported the `create_process` job, by its index
    /// among the session's guest plugins.
    Guest(usize),
    /// A host plugin doing `create_process`, by its index among the
    /// session's participants.
    Host(usize),
}

/// A registered plugin that can create the sample process, and what it
/// provides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreatorPlugin {
    pub(crate) kind: CreatorKind,
    pub(crate) capabilities: Capabilities,
}

/// How a process creator plugin creates the sample process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CreatorKind {
    /// A guest plugin installed on the host only: helper binaries pushed
    /// per detonation, as guest platform key (`linux-x64`) to host file.
    Helper(BTreeMap<String, PathBuf>),
    /// A guest plugin baked into the snapshot, launching over RPC when it
    /// reports the `create_process` job.
    Guest,
    /// A host plugin doing `create_process`.
    Host,
}

/// The process creator `entry` may be: every guest plugin (a helper one
/// always creates; another one when it reports the job at READY) and host
/// plugins doing `create_process`. Its capabilities derive from its kind.
pub(crate) fn creator_plugin(entry: &PluginEntry) -> Option<CreatorPlugin> {
    let manifest = &entry.manifest;
    let detonation = &manifest.detonation;
    let kind = match manifest.plugin.plugin_type {
        PluginTypeConfig::Guest if detonation.helper.is_empty() => CreatorKind::Guest,
        PluginTypeConfig::Guest => CreatorKind::Helper(
            detonation
                .helper
                .iter()
                .map(|(platform, file)| (platform.clone(), entry.plugin_dir.join(file)))
                .collect(),
        ),
        PluginTypeConfig::Host if entry.jobs.contains(&PluginJob::CreateProcess) => {
            CreatorKind::Host
        }
        PluginTypeConfig::Host => return None,
    };
    let capabilities = capabilities::of_kind(&kind, &detonation.capabilities);
    Some(CreatorPlugin { kind, capabilities })
}

/// The process creator plugins among `snapshot`'s registered plugins, by
/// name.
pub(crate) fn creator_plugins(snapshot: &PluginSnapshot) -> BTreeMap<String, CreatorPlugin> {
    snapshot
        .list()
        .filter_map(|entry| {
            creator_plugin(entry).map(|plugin| (entry.manifest.plugin.name.clone(), plugin))
        })
        .collect()
}

/// Resolve a built-in process creator name; `None` when `name` is not built
/// in (a plugin name).
pub(crate) fn builtin(name: &str) -> Option<(Detonator, &'static str)> {
    match name {
        AGENT => Some((Detonator::Agent, AGENT)),
        EXEC => Some((Detonator::Exec, EXEC)),
        _ => None,
    }
}

/// Guest platform key of helper binaries on `platform` (`linux-x64`).
pub(crate) fn helper_key(platform: &MachinePlatform) -> String {
    format!("{}-x64", platform.as_str())
}

/// The helper variant process creator `name` stages on `platform` for
/// detonation names `seed`, picked from the variants built with `preset`.
/// `None` when `name` is not a helper plugin. The store is read on a
/// blocking thread.
pub(crate) async fn helper_variant(
    store: Arc<VariantStore>,
    preset: String,
    name: &str,
    plugins: &BTreeMap<String, CreatorPlugin>,
    platform: &MachinePlatform,
    seed: u64,
) -> Option<Result<PathBuf, String>> {
    if builtin(name).is_some() {
        return None;
    }
    let Some(CreatorKind::Helper(_)) = plugins.get(name).map(|plugin| &plugin.kind) else {
        return None;
    };
    let name = name.to_string();
    let key = helper_key(platform);
    let picked =
        tokio::task::spawn_blocking(move || pick_variant(&store, &preset, &name, &key, seed))
            .await
            .unwrap_or_else(|e| Err(format!("failed to read the helper variants: {e}")));
    Some(picked)
}

/// A helper variant of helper plugin `name` for `platform` built with `preset`,
/// picked by `seed`.
fn pick_variant(
    store: &VariantStore,
    preset: &str,
    name: &str,
    platform: &str,
    seed: u64,
) -> Result<PathBuf, String> {
    let list = store.list(name, platform, preset, VariantKind::Helper);
    let none = || {
        format!("no helper variants of '{name}' for {platform} built with build preset '{preset}'")
    };
    let len = u64::try_from(list.len()).map_err(|_| none())?;
    if len == 0 {
        return Err(none());
    }
    let pick = SplitMix64::new(seed ^ fnv1a64(name)).below(len);
    usize::try_from(pick)
        .ok()
        .and_then(|i| list.into_iter().nth(i))
        .map(|variant| variant.path)
        .ok_or_else(none)
}

#[cfg(test)]
mod registry_tests {
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::time::SystemTime;

    use malbox_plugin_core::api::PLUGIN_API;
    use malbox_plugin_core::manifest::{Pins, PluginManifest, ResolvedRuntimeConfig};
    use malbox_plugin_manager::discovery::types::{Launch, PluginEntry, PluginId, PoolPolicy};

    use super::*;
    use crate::routing::RoutingTable;
    use malbox_plugin_core::manifest::DetonatorCapability::{Exit, Kill, Pid};

    #[test]
    fn only_the_agent_and_exec_are_built_in() {
        assert_eq!(builtin(AGENT), Some((Detonator::Agent, AGENT)));
        assert_eq!(builtin(EXEC), Some((Detonator::Exec, EXEC)));
        assert_eq!(builtin("auto"), None);
        assert_eq!(builtin("some-plugin"), None);
    }

    fn entry(dir: &Path, name: &str, kind: &str, jobs: &[PluginJob], extra: &str) -> PluginEntry {
        let manifest: PluginManifest = toml::from_str(&format!(
            "[plugin]\nname = \"{name}\"\nversion = \"1.0.0\"\ntype = \"{kind}\"\napi = \"3.0\"\n\n\
             [runtime]\nstate = \"ephemeral\"\nexecution = \"exclusive\"\n\n{extra}"
        ))
        .expect("valid manifest");
        let launch = if kind == "host" {
            Launch::Process {
                program: dir.join(name).join(name),
                interpreter: None,
            }
        } else {
            Launch::Guest
        };
        PluginEntry {
            id: PluginId::new(name),
            runtime_config: ResolvedRuntimeConfig::from_raw(&manifest.runtime),
            binary_path: dir.join(name),
            plugin_dir: dir.join(name),
            registered_at: SystemTime::now(),
            api: PLUGIN_API,
            launch,
            pool: PoolPolicy {
                min: 0,
                max: 1,
                recycle_after: None,
            },
            fingerprint: String::new(),
            pins: Pins::default(),
            jobs: jobs.iter().copied().collect(),
            manifest,
        }
    }

    #[test]
    fn creator_plugins_come_from_the_registry() {
        let dir = Path::new("/plugins");
        let snapshot = PluginSnapshot::from_entries(vec![
            entry(
                dir,
                "injector",
                "guest",
                &[PluginJob::CreateProcess],
                "[detonation]\nhelper = { linux-x64 = \"bin/h\" }\n",
            ),
            entry(dir, "spawner", "guest", &[], ""),
            entry(dir, "static", "host", &[PluginJob::AnalyzeArtifact], ""),
        ]);
        assert_eq!(
            creator_plugins(&snapshot),
            BTreeMap::from([
                (
                    "injector".to_string(),
                    CreatorPlugin {
                        kind: CreatorKind::Helper(BTreeMap::from([(
                            "linux-x64".to_string(),
                            PathBuf::from("/plugins/injector/bin/h")
                        )])),
                        capabilities: Capabilities::from([Pid, Exit, Kill]),
                    }
                ),
                (
                    "spawner".to_string(),
                    CreatorPlugin {
                        kind: CreatorKind::Guest,
                        capabilities: Capabilities::from([Pid]),
                    }
                ),
            ])
        );

        let routing = RoutingTable::from_registry(&snapshot, &[]).expect("routing table");
        let creators: Vec<&str> = routing.creators().keys().map(String::as_str).collect();
        assert_eq!(
            creators,
            ["injector"],
            "guest creators report themselves at READY"
        );
        assert!(routing.is_guest_plugin("spawner"));
        assert!(routing.analyzer("static").is_some());
    }

    #[test]
    fn task_parameters_belong_to_task_capable_plugins() {
        let dir = Path::new("/plugins");
        let enabled = "[parameters.enabled]\ntype = \"bool\"\ndefault = true\n";
        let snapshot = PluginSnapshot::from_entries(vec![
            entry(dir, "tracer", "guest", &[], enabled),
            entry(dir, "plain", "guest", &[], ""),
            entry(
                dir,
                "injector",
                "guest",
                &[PluginJob::CreateProcess],
                &format!("{enabled}[detonation]\nhelper = {{ linux-x64 = \"bin/h\" }}\n"),
            ),
            entry(dir, "clicker", "host", &[PluginJob::RunDetonation], enabled),
        ]);
        let routing = RoutingTable::from_registry(&snapshot, &[]).expect("routing table");
        let declared = |name: &str| {
            routing
                .plugin_parameters(name)
                .map(|p| p.keys().cloned().collect::<Vec<_>>())
        };
        assert_eq!(declared("tracer"), Some(vec!["enabled".to_string()]));
        assert_eq!(declared("plain"), Some(Vec::new()));
        assert_eq!(declared("clicker"), Some(vec!["enabled".to_string()]));
        assert_eq!(declared("injector"), None, "launch helpers get no task");
        assert!(routing.is_guest_plugin("injector"));
        assert_eq!(declared("nope"), None);
    }

    #[test]
    fn host_plugins_analyse_only_with_the_analyze_job() {
        let dir = Path::new("/plugins");
        let snapshot = PluginSnapshot::from_entries(vec![
            entry(dir, "clicker", "host", &[PluginJob::RunDetonation], ""),
            entry(
                dir,
                "net",
                "host",
                &[PluginJob::AnalyzeArtifact],
                "[routing]\naccepts = \"executable/.*\"\n",
            ),
            entry(
                dir,
                "desktop",
                "host",
                &[PluginJob::CreateProcess],
                "[detonation]\ncapabilities = [\"suspend\"]\n",
            ),
            entry(dir, "quiet", "host", &[], ""),
        ]);
        let desktop = CreatorPlugin {
            kind: CreatorKind::Host,
            capabilities: Capabilities::from([
                malbox_plugin_core::manifest::DetonatorCapability::Suspend,
            ]),
        };
        assert_eq!(
            creator_plugins(&snapshot),
            BTreeMap::from([("desktop".to_string(), desktop.clone())])
        );

        let routing = RoutingTable::from_registry(&snapshot, &[]).expect("routing table");
        assert_eq!(
            routing.creators().get("desktop"),
            Some(&desktop.capabilities),
            "a host process creator provides what it declares"
        );
        assert!(routing.analyzer("net").is_some(), "net analyzes artifacts");
        for name in ["clicker", "desktop", "quiet"] {
            assert!(routing.analyzer(name).is_none(), "{name} is not planned");
        }
        for name in ["clicker", "desktop", "net", "quiet"] {
            assert!(routing.participant(name).is_some(), "{name} can take part");
        }
        assert_eq!(
            routing.participant("clicker").map(|p| p.jobs.clone()),
            Some(BTreeSet::from([PluginJob::RunDetonation]))
        );
    }

    #[test]
    fn plugin_lists_pick_one_runner_and_one_creator() {
        let dir = Path::new("/plugins");
        let snapshot = PluginSnapshot::from_entries(vec![
            entry(dir, "clicker", "host", &[PluginJob::RunDetonation], ""),
            entry(dir, "clicker2", "host", &[PluginJob::RunDetonation], ""),
            entry(dir, "desktop", "host", &[PluginJob::CreateProcess], ""),
            entry(dir, "net", "host", &[], ""),
            entry(
                dir,
                "injector",
                "guest",
                &[],
                "[detonation]\nhelper = { linux-x64 = \"bin/h\" }\n",
            ),
            entry(dir, "tracer", "guest", &[], ""),
        ]);
        let routing = RoutingTable::from_registry(&snapshot, &[]).expect("routing table");
        let check = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|n| (*n).to_string()).collect();
            routing.check_plugins(&names)
        };
        let choice = check(&["clicker", "net", "desktop", "net"]).expect("valid list");
        assert_eq!(choice.runner.as_deref(), Some("clicker"));
        assert_eq!(choice.creator.as_deref(), Some("desktop"));
        assert_eq!(choice.host, ["clicker", "net", "desktop"]);
        assert_eq!(
            check(&["injector"]).expect("helper").creator.as_deref(),
            Some("injector")
        );
        assert_eq!(
            check(&["malbox.exec"])
                .expect("built-in")
                .creator
                .as_deref(),
            Some("malbox.exec")
        );
        assert_eq!(check(&[]), Ok(crate::routing::PluginChoice::default()));
        for (names, error) in [
            (
                &["clicker", "clicker2"][..],
                "several plugins run the detonation: clicker, clicker2",
            ),
            (
                &["desktop", "malbox.agent"][..],
                "several plugins create the sample process: desktop, malbox.agent",
            ),
            (
                &["tracer"][..],
                "'tracer' is a guest plugin; list it in guest_plugins",
            ),
            (&["nope"][..], "unknown plugin 'nope'"),
        ] {
            assert_eq!(
                check(names).map_err(|e| e.to_string()),
                Err(error.to_string())
            );
        }
    }
}
