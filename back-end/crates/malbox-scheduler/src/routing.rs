//! Which analyzers run on which artifact types, and which detonation
//! profiles exist. Built once from the plugin registry and the config.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use malbox_config::{DetonationProfileConfig, NetworkConfig};
use malbox_database::repositories::machinery::{MachineArch, MachinePlatform};
use malbox_plugin_core::jobs::PluginJob;
use malbox_plugin_core::manifest::PluginTypeConfig;
use malbox_plugin_core::manifest::{ConnectorConfig, DetonatorCapability, ParameterConfig, Stage};
use malbox_plugin_manager::discovery::snapshot::PluginSnapshot;
use malbox_plugin_manager::discovery::types::Launch;
use regex::Regex;

use crate::capabilities::{self, Capabilities};
use crate::error::SchedulerError;
use crate::package::PackageSet;
use crate::session::detonator;

/// A plugin's parameter declarations, by parameter name.
pub type Declarations = BTreeMap<String, ParameterConfig>;

/// A host plugin as the orchestrator sees it.
#[derive(Debug, Clone)]
pub struct AnalyzerSpec {
    /// Plugin name; also the job's `analyzer`.
    pub name: String,
    /// Plugin version, `[plugin] version`.
    pub version: String,
    /// Plugin fingerprint (version, pinned image, pinned datasets), part of
    /// the result-cache key.
    pub fingerprint: String,
    /// Pipeline stage the plugin runs in.
    pub stage: Stage,
    /// Category used by recursion prevention to forbid plugins on descendants.
    pub category: String,
    /// Artifact types the plugin runs on (anchored regex).
    pub accepts: Regex,
    /// Artifact types excluded even when `accepts` matches.
    pub rejects: Option<Regex>,
    /// Plugins whose outputs this plugin must not analyse.
    pub sources_exclude: Vec<String>,
    /// Per-job time limit.
    pub timeout: Duration,
    /// Whether results may be cached and replayed.
    pub cacheable: bool,
    /// Categories forbidden on artifacts this plugin produces.
    pub recursion_prevention: Vec<String>,
    /// Whether the plugin reads task-wide indicators (makes results uncacheable).
    pub uses_indicators: bool,
    /// Shared-data keys whose change re-runs this plugin.
    pub monitored_keys: Vec<String>,
    /// Declared submission parameters, by name.
    pub parameters: Declarations,
    /// The connector trigger, for a WASM connector; `None` for a plugin.
    pub connector: Option<ConnectorConfig>,
}

impl AnalyzerSpec {
    /// `accepts` matches and `rejects` (if any) does not.
    pub fn routes(&self, artifact_type: &str) -> bool {
        self.accepts.is_match(artifact_type)
            && !self
                .rejects
                .as_ref()
                .is_some_and(|r| r.is_match(artifact_type))
    }

    /// Whether it runs once per task on the root artifact, after everything
    /// else: final-stage plugins and task connectors.
    pub fn once_per_task(&self) -> bool {
        self.stage == Stage::Final || self.connector == Some(ConnectorConfig::Task {})
    }

    /// Whether jobs are planned per artifact: every non-final plugin and the
    /// artifact and indicator connectors.
    pub fn per_artifact(&self) -> bool {
        !self.once_per_task() && !matches!(self.connector, Some(ConnectorConfig::Fetch { .. }))
    }
}

/// A configured detonation profile.
#[derive(Debug, Clone)]
pub struct DetonationProfile {
    /// Profile name, referenced by submissions and stored in jobs.
    pub name: String,
    /// Artifact types this profile detonates (anchored regex).
    pub accepts: Regex,
    /// Guest operating system of matching machines.
    pub platform: MachinePlatform,
    /// Required CPU architecture, if any.
    pub arch: Option<MachineArch>,
    /// Snapshot to restore before detonation.
    pub snapshot: Option<String>,
    /// Tags a machine must carry.
    pub tags: Vec<String>,
    /// Guest plugins run during detonation.
    pub guest_plugins: Vec<String>,
    /// Detonation time limit.
    pub timeout: Duration,
    /// Plugins taking part unless the submission lists its own.
    pub plugins: Vec<String>,
    /// Network route unless the submission names one.
    pub route: Option<String>,
}

/// A host plugin running as a process, which can take part in detonations.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ParticipantSpec {
    /// Plugin name.
    pub name: String,
    /// Jobs the plugin does on top of receiving events.
    pub jobs: BTreeSet<PluginJob>,
    /// Declared submission parameters, by name.
    pub parameters: Declarations,
    /// What the plugin provides when it creates the sample process.
    pub capabilities: BTreeSet<DetonatorCapability>,
}

impl ParticipantSpec {
    /// A participant named `name` doing `jobs`.
    pub fn new(
        name: impl Into<String>,
        jobs: BTreeSet<PluginJob>,
        parameters: Declarations,
        capabilities: BTreeSet<DetonatorCapability>,
    ) -> Self {
        Self {
            name: name.into(),
            jobs,
            parameters,
            capabilities,
        }
    }
}

/// Who does what in one detonation, from its plugin list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PluginChoice {
    /// The host plugin that runs the detonation; `None` runs the package.
    pub(crate) runner: Option<String>,
    /// Who creates the sample process: a built-in, a helper guest plugin
    /// or a host plugin; `None` leaves it to a guest plugin reporting the
    /// job, else the configured default.
    pub(crate) creator: Option<String>,
    /// The host plugins taking part, in list order.
    pub(crate) host: Vec<String>,
}

/// Why a detonation's plugin list cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum PluginListError {
    #[error("'{0}' is a guest plugin; list it in guest_plugins")]
    Guest(String),
    #[error("'{0}' cannot take part in detonations")]
    Analyzer(String),
    #[error("unknown plugin '{0}'")]
    Unknown(String),
    #[error("several plugins run the detonation: {}", .0.join(", "))]
    SeveralRunners(Vec<String>),
    #[error("several plugins create the sample process: {}", .0.join(", "))]
    SeveralCreators(Vec<String>),
}

impl PluginListError {
    /// Whether the list contradicts itself, whatever plugins are installed.
    pub(crate) fn contradicts_itself(&self) -> bool {
        matches!(self, Self::SeveralRunners(_) | Self::SeveralCreators(_))
    }
}

/// Lookup of host analyzers, guest plugins and detonation profiles.
#[derive(Debug, Clone)]
pub struct RoutingTable {
    analyzers: BTreeMap<String, AnalyzerSpec>,
    /// Guest plugins and their declared parameters, by name.
    guest_plugins: BTreeMap<String, Declarations>,
    profiles: Vec<DetonationProfile>,
    packages: Arc<PackageSet>,
    /// Registered process creator plugins (host plugins doing
    /// `create_process`, helper guest plugins) and what each provides.
    creators: BTreeMap<String, Capabilities>,
    /// Host plugins running as processes, which can take part in
    /// detonations.
    participants: BTreeMap<String, ParticipantSpec>,
    /// Network routes detonations can take.
    network: Arc<NetworkConfig>,
}

impl Default for RoutingTable {
    fn default() -> Self {
        Self::new(Vec::new(), BTreeMap::new(), Vec::new())
    }
}

fn profile_from_config(p: &DetonationProfileConfig) -> Result<DetonationProfile, SchedulerError> {
    Ok(DetonationProfile {
        name: p.name.clone(),
        accepts: anchored(&p.accepts).map_err(|e| {
            SchedulerError::Internal(format!(
                "detonation profile {}: invalid accepts: {e}",
                p.name
            ))
        })?,
        platform: MachinePlatform::from(p.platform),
        arch: p.arch.map(MachineArch::from),
        snapshot: p.snapshot.clone(),
        tags: p.tags.clone(),
        guest_plugins: p.guest_plugins.clone(),
        timeout: Duration::from_secs(p.timeout_secs),
        plugins: p.plugins.clone(),
        route: p.route.clone(),
    })
}

/// Compile a routing expression anchored to the whole artifact type.
///
/// # Errors
///
/// Fails when `expr` is not a valid regular expression.
pub fn anchored(expr: &str) -> Result<Regex, regex::Error> {
    Regex::new(&format!("^(?:{expr})$"))
}

impl RoutingTable {
    /// Build a table from already-resolved analyzers, guest plugins with
    /// their declared parameters, and profiles.
    #[must_use]
    pub fn new(
        analyzers: Vec<AnalyzerSpec>,
        guest_plugins: BTreeMap<String, Declarations>,
        profiles: Vec<DetonationProfile>,
    ) -> Self {
        Self {
            analyzers: analyzers.into_iter().map(|a| (a.name.clone(), a)).collect(),
            guest_plugins,
            profiles,
            packages: PackageSet::shared_stock(),
            creators: BTreeMap::new(),
            participants: BTreeMap::new(),
            network: Arc::default(),
        }
    }

    /// Build the table from the registered plugins and the configured
    /// detonation profiles.
    ///
    /// # Errors
    ///
    /// Fails when a plugin's `accepts`/`rejects` or a profile's `accepts` is an
    /// invalid regular expression.
    pub fn from_registry(
        snap: &PluginSnapshot,
        profiles: &[DetonationProfileConfig],
    ) -> Result<Self, SchedulerError> {
        let mut analyzers = Vec::new();
        let mut guest_plugins = BTreeMap::new();
        let mut creators = BTreeMap::new();
        let mut participants = BTreeMap::new();

        for entry in snap.list() {
            let manifest = &entry.manifest;
            let name = manifest.plugin.name.clone();
            // Guest plugins without a helper report their jobs when ready.
            if let Some(plugin) = detonator::creator_plugin(entry)
                && plugin.kind != detonator::CreatorKind::Guest
            {
                creators.insert(name.clone(), plugin.capabilities);
            }
            match manifest.plugin.plugin_type {
                PluginTypeConfig::Guest => {
                    guest_plugins.insert(name, manifest.parameters.clone());
                }
                PluginTypeConfig::Host => {
                    if matches!(entry.launch, Launch::Process { .. }) {
                        participants.insert(
                            name.clone(),
                            ParticipantSpec::new(
                                name.clone(),
                                entry.jobs.clone(),
                                manifest.parameters.clone(),
                                manifest.detonation.capabilities.clone(),
                            ),
                        );
                    }
                    let planned = matches!(entry.launch, Launch::Wasm(_))
                        || entry.jobs.contains(&PluginJob::AnalyzeArtifact);
                    if !planned {
                        continue;
                    }
                    let routing = manifest.routing();
                    let accepts = anchored(&routing.accepts).map_err(|e| {
                        SchedulerError::Internal(format!(
                            "plugin {name}: invalid routing.accepts: {e}"
                        ))
                    })?;
                    let rejects = if routing.rejects.is_empty() {
                        None
                    } else {
                        Some(anchored(&routing.rejects).map_err(|e| {
                            SchedulerError::Internal(format!(
                                "plugin {name}: invalid routing.rejects: {e}"
                            ))
                        })?)
                    };
                    let timeout_secs = routing
                        .timeout
                        .unwrap_or(entry.runtime_config.analysis_timeout);
                    analyzers.push(AnalyzerSpec {
                        fingerprint: entry.fingerprint.clone(),
                        // Task connectors run once the rest of the task is done.
                        stage: if manifest.connector == Some(ConnectorConfig::Task {}) {
                            Stage::Final
                        } else {
                            routing.stage
                        },
                        category: routing.category().to_string(),
                        accepts,
                        rejects,
                        sources_exclude: routing.sources_exclude.clone(),
                        timeout: Duration::from_secs(timeout_secs),
                        cacheable: routing.cacheable,
                        recursion_prevention: routing.recursion_prevention.clone(),
                        uses_indicators: routing.uses_indicators,
                        monitored_keys: routing.monitored_keys.clone(),
                        parameters: manifest.parameters.clone(),
                        connector: manifest.connector.clone(),
                        version: manifest.plugin.version.clone(),
                        name,
                    });
                }
            }
        }

        let profiles = profiles
            .iter()
            .map(profile_from_config)
            .collect::<Result<Vec<_>, SchedulerError>>()?;

        Ok(Self {
            creators,
            participants,
            ..Self::new(analyzers, guest_plugins, profiles)
        })
    }

    /// Replace the detonation packages (the stock set by default).
    #[must_use]
    pub fn with_packages(mut self, packages: Arc<PackageSet>) -> Self {
        self.packages = packages;
        self
    }

    /// Replace the network routes (only the built-in ones by default).
    #[must_use]
    pub fn with_network(mut self, network: Arc<NetworkConfig>) -> Self {
        self.network = network;
        self
    }

    /// Network routes detonations can take.
    pub fn network(&self) -> &NetworkConfig {
        &self.network
    }

    /// Detonation packages detonations choose from.
    pub fn packages(&self) -> &PackageSet {
        &self.packages
    }

    /// Registered process creator plugins and what each provides, by name:
    /// host plugins doing `create_process` and helper guest plugins.
    pub fn creators(&self) -> &BTreeMap<String, BTreeSet<DetonatorCapability>> {
        &self.creators
    }

    /// What process creator `name` provides, and how messages name it;
    /// `None` when no built-in or registered creator has that name.
    pub(crate) fn creator_capabilities(&self, name: &str) -> Option<(Capabilities, String)> {
        capabilities::builtin(name).or_else(|| {
            self.creators
                .get(name)
                .map(|capabilities| (capabilities.clone(), name.to_string()))
        })
    }

    /// Host plugin running as a process with the given plugin name.
    pub fn participant(&self, name: &str) -> Option<&ParticipantSpec> {
        self.participants.get(name)
    }

    /// Replace the detonation participants; the host process creators
    /// follow their jobs.
    #[must_use]
    pub fn with_participants(mut self, participants: Vec<ParticipantSpec>) -> Self {
        for p in self.participants.keys() {
            self.creators.remove(p);
        }
        for p in &participants {
            if p.jobs.contains(&PluginJob::CreateProcess) {
                self.creators.insert(p.name.clone(), p.capabilities.clone());
            }
        }
        self.participants = participants
            .into_iter()
            .map(|p| (p.name.clone(), p))
            .collect();
        self
    }

    /// Check one detonation's plugin list; the first problem as an error.
    ///
    /// `malbox.agent` and `malbox.exec` and helper guest plugins create the
    /// sample process; host plugins take part, running the detonation or
    /// creating the process when they do that job. At most one plugin may
    /// run the detonation and at most one may create the process. A name
    /// listed twice counts once.
    pub(crate) fn check_plugins(&self, names: &[String]) -> Result<PluginChoice, PluginListError> {
        let mut choice = PluginChoice::default();
        let mut runners: Vec<&str> = Vec::new();
        let mut creators: Vec<&str> = Vec::new();
        let mut seen = BTreeSet::new();
        for name in names {
            if !seen.insert(name.as_str()) {
                continue;
            }
            if capabilities::builtin(name).is_some() {
                creators.push(name);
            } else if let Some(spec) = self.participants.get(name) {
                choice.host.push(name.clone());
                if spec.jobs.contains(&PluginJob::RunDetonation) {
                    runners.push(name);
                }
                if spec.jobs.contains(&PluginJob::CreateProcess) {
                    creators.push(name);
                }
            } else if self.creators.contains_key(name) {
                creators.push(name);
            } else if self.guest_plugins.contains_key(name) {
                return Err(PluginListError::Guest(name.clone()));
            } else if self.analyzers.contains_key(name) {
                return Err(PluginListError::Analyzer(name.clone()));
            } else {
                return Err(PluginListError::Unknown(name.clone()));
            }
        }
        let owned = |names: &[&str]| names.iter().map(ToString::to_string).collect();
        if runners.len() > 1 {
            return Err(PluginListError::SeveralRunners(owned(&runners)));
        }
        if creators.len() > 1 {
            return Err(PluginListError::SeveralCreators(owned(&creators)));
        }
        choice.runner = runners.first().map(|name| (*name).to_string());
        choice.creator = creators.first().map(|name| (*name).to_string());
        Ok(choice)
    }

    /// Host analyzer with the given plugin name.
    pub fn analyzer(&self, name: &str) -> Option<&AnalyzerSpec> {
        self.analyzers.get(name)
    }

    /// Final-stage plugins and task connectors, in name order.
    pub fn final_analyzers(&self) -> impl Iterator<Item = &AnalyzerSpec> {
        self.analyzers.values().filter(|a| a.once_per_task())
    }

    /// Indicator connectors looking up `kind`, by name.
    pub fn indicator_connectors(&self, kind: &str) -> Vec<&AnalyzerSpec> {
        // `analyzers` is a name-ordered map.
        self.analyzers
            .values()
            .filter(|a| {
                matches!(&a.connector, Some(ConnectorConfig::Indicator { kinds, .. })
                    if kinds.iter().any(|k| k == kind))
            })
            .collect()
    }

    /// Fetch connectors, highest priority first, then by name.
    pub fn fetchers(&self) -> Vec<&AnalyzerSpec> {
        let mut fetchers: Vec<(i32, &AnalyzerSpec)> = self
            .analyzers
            .values()
            .filter_map(|a| match a.connector {
                Some(ConnectorConfig::Fetch { priority }) => Some((priority, a)),
                _ => None,
            })
            .collect();
        // Stable: equal priorities keep the map's name order.
        fetchers.sort_by_key(|(priority, _)| std::cmp::Reverse(*priority));
        fetchers.into_iter().map(|(_, a)| a).collect()
    }

    /// Host analyzers in name order.
    pub fn analyzers(&self) -> impl Iterator<Item = &AnalyzerSpec> {
        self.analyzers.values()
    }

    /// Whether `name` is a registered guest plugin.
    pub fn is_guest_plugin(&self, name: &str) -> bool {
        self.guest_plugins.contains_key(name)
    }

    /// Declared parameters of `name` when a task can set them: a host
    /// analyzer (not a fetch connector, which runs before any task), a host
    /// participant or a guest plugin (not a launch helper, which gets no
    /// task context). `None` for anything else.
    pub fn plugin_parameters(&self, name: &str) -> Option<&Declarations> {
        if let Some(spec) = self.analyzers.get(name) {
            return (!matches!(spec.connector, Some(ConnectorConfig::Fetch { .. })))
                .then_some(&spec.parameters);
        }
        if let Some(participant) = self.participants.get(name) {
            return Some(&participant.parameters);
        }
        self.guest_plugins
            .get(name)
            .filter(|_| !self.creators.contains_key(name))
    }

    /// Detonation profile with the given name.
    pub fn profile(&self, name: &str) -> Option<&DetonationProfile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    /// Detonation profiles in config order.
    pub fn profiles(&self) -> impl Iterator<Item = &DetonationProfile> {
        self.profiles.iter()
    }

    /// First profile, in config order, whose `accepts` matches.
    pub fn match_profile(&self, artifact_type: &str) -> Option<&DetonationProfile> {
        self.profiles
            .iter()
            .find(|p| p.accepts.is_match(artifact_type))
    }
}
