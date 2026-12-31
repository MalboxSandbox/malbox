//! Pure job planning for one analysed artifact.

use std::collections::{BTreeMap, BTreeSet};

use malbox_config::NetworkConfig;
use malbox_config::network::DROP_ROUTE;
use malbox_database::repositories::machinery::{MachineArch, MachinePlatform};
use malbox_plugin_core::manifest::{ConnectorConfig, Stage};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::params::{ChildDetonate, DetonateMode, DetonationOverrides, SubmissionParams};
use crate::recursion::DYNAMIC;
use crate::routing::{AnalyzerSpec, DetonationProfile, RoutingTable};

pub(crate) use malbox_config::orchestration::{SUBMISSION_PROFILE, UNMATCHED_PROFILE};

/// Whether a planned job runs on the host or detonates the artifact in a VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JobKindPlan {
    Host,
    Detonation,
}

impl JobKindPlan {
    /// The `job_kind` label.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Detonation => "detonation",
        }
    }
}

/// A resolved detonation, stored in `jobs.detonation`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DetonationRequest {
    /// Detonation profile name, or a sentinel for submission/unmatched requests.
    pub profile: String,
    /// Guest operating system the machine must run.
    pub platform: Option<MachinePlatform>,
    /// CPU architecture the machine must have.
    pub arch: Option<MachineArch>,
    /// Specific machine requested by the submission.
    pub machine_id: Option<i32>,
    /// Specific snapshot requested by the submission.
    pub snapshot_id: Option<Uuid>,
    /// Snapshot to restore, by name.
    pub snapshot_name: Option<String>,
    /// Tags the machine must carry.
    pub tags: Vec<String>,
    /// Guest plugins to run inside the VM.
    pub guest_plugins: Vec<String>,
    /// Detonation time limit, in seconds.
    pub timeout_secs: u64,
    /// Detonation package override (e.g. `exe`, `dll`).
    pub package: Option<String>,
    /// Values for the package's declared parameters.
    #[serde(default)]
    pub package_params: BTreeMap<String, Value>,
    /// Extra arguments appended to the package's command line.
    #[serde(default)]
    pub args: Vec<String>,
    /// Working directory of the sample instead of the package's.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Environment variables added for the sample.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Plugins taking part: the submission's, else the profile's; the
    /// package's are added when the launch is resolved.
    #[serde(default)]
    pub plugins: Vec<String>,
    /// Network route. Requests stored before routes existed run closed.
    #[serde(default = "drop_route")]
    pub route: String,
}

fn drop_route() -> String {
    DROP_ROUTE.to_string()
}

/// Network route of a detonation: the submission's, which applies to every
/// detonation of the task, else the profile's, else the configured default.
pub(crate) fn route_for(
    params: &SubmissionParams,
    profile: Option<&DetonationProfile>,
    network: &NetworkConfig,
) -> String {
    params
        .detonation
        .route
        .as_ref()
        .or_else(|| profile.and_then(|p| p.route.as_ref()))
        .unwrap_or(&network.default_route)
        .clone()
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TaskSelection {
    pub(crate) selected: Vec<String>,
    pub(crate) excluded: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct PlanInput<'a> {
    pub(crate) artifact_type: &'a str,
    /// Depth of the artifact in the task tree; 0 is the root.
    pub(crate) depth: u32,
    pub(crate) is_root: bool,
    pub(crate) task: &'a TaskSelection,
    pub(crate) params: &'a SubmissionParams,
    /// Categories this artifact may not run (`"dynamic"` = no detonation).
    pub(crate) forbidden: &'a BTreeSet<String>,
    /// Analyzers whose output produced this artifact.
    pub(crate) source_analyzers: &'a BTreeSet<String>,
    pub(crate) routing: &'a RoutingTable,
    /// Explicit root detonation from the submission.
    pub(crate) explicit: Option<&'a DetonationRequest>,
    /// Member detonated with the submission's settings: its artifact rule
    /// says `detonate = submission`, or it takes over the detonation of the
    /// archive it was extracted from.
    pub(crate) inherits: bool,
    /// How the artifact's rule lets it be detonated; `auto` for the root.
    pub(crate) detonate: ChildDetonate,
    /// Some artifact rule says `detonate = submission`: the root is not
    /// detonated.
    pub(crate) picks: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PlannedJob {
    pub(crate) kind: JobKindPlan,
    pub(crate) analyzer: String,
    pub(crate) stage: Stage,
    pub(crate) detonation: Option<DetonationRequest>,
}

/// Guest plugins named in the task selection.
pub(crate) fn selected_guest_plugins(
    selection: &TaskSelection,
    routing: &RoutingTable,
) -> Vec<String> {
    selection
        .selected
        .iter()
        .filter(|s| routing.is_guest_plugin(s))
        .cloned()
        .collect()
}

/// A detonation request from a configured profile. `root_overrides` carries the
/// submission's launch overrides and is `Some` only for the root or a member
/// inheriting them; the route is the one override taken from `params` for every
/// artifact.
pub(crate) fn request_from_profile(
    profile: &DetonationProfile,
    selection: &TaskSelection,
    routing: &RoutingTable,
    params: &SubmissionParams,
    root_overrides: Option<&DetonationOverrides>,
) -> DetonationRequest {
    let selected = selected_guest_plugins(selection, routing);
    let guest_plugins = if selected.is_empty() {
        profile.guest_plugins.clone()
    } else if profile.guest_plugins.is_empty() {
        selected
    } else {
        let both: Vec<String> = profile
            .guest_plugins
            .iter()
            .filter(|p| selected.contains(p))
            .cloned()
            .collect();
        if both.is_empty() { selected } else { both }
    };
    let overrides = root_overrides.cloned().unwrap_or_default();
    DetonationRequest {
        profile: profile.name.clone(),
        platform: Some(profile.platform.clone()),
        arch: profile.arch.clone(),
        machine_id: None,
        snapshot_id: None,
        snapshot_name: profile.snapshot.clone(),
        tags: profile.tags.clone(),
        guest_plugins,
        timeout_secs: profile.timeout.as_secs(),
        package: overrides.package,
        package_params: overrides.package_params,
        args: overrides.args,
        cwd: overrides.cwd,
        env: overrides.env,
        plugins: overrides.plugins.unwrap_or_else(|| profile.plugins.clone()),
        route: route_for(params, Some(profile), routing.network()),
    }
}

pub(crate) fn plan_artifact(input: &PlanInput<'_>) -> Vec<PlannedJob> {
    let routing = input.routing;
    let selection = input.task;
    let selects_host = selection
        .selected
        .iter()
        .any(|s| routing.analyzer(s).is_some_and(AnalyzerSpec::per_artifact));

    let mut jobs: Vec<PlannedJob> = routing
        .analyzers()
        .filter(|a| a.per_artifact())
        .filter(|a| {
            !matches!(a.connector, Some(ConnectorConfig::Artifact { max_depth: Some(d) }) if input.depth > d)
        })
        .filter(|a| !selects_host || selection.selected.contains(&a.name))
        .filter(|a| !selection.excluded.contains(&a.name))
        .filter(|a| !(input.params.ignore_filtering && a.stage == Stage::Filter))
        .filter(|a| !input.forbidden.contains(&a.category))
        .filter(|a| {
            !a.sources_exclude
                .iter()
                .any(|s| input.source_analyzers.contains(s))
        })
        .filter(|a| a.routes(input.artifact_type))
        .map(|a| PlannedJob {
            kind: JobKindPlan::Host,
            analyzer: a.name.clone(),
            stage: a.stage,
            detonation: None,
        })
        .collect();

    if let Some(request) = plan_detonation(input) {
        jobs.push(PlannedJob {
            kind: JobKindPlan::Detonation,
            analyzer: request.profile.clone(),
            stage: Stage::Dynamic,
            detonation: Some(request),
        });
    }
    jobs
}

fn plan_detonation(input: &PlanInput<'_>) -> Option<DetonationRequest> {
    let params = input.params;
    if params.detonate == DetonateMode::Never
        || input.detonate == ChildDetonate::Never
        || (input.forbidden.contains(DYNAMIC) && !input.inherits)
    {
        return None;
    }
    if input.is_root && input.picks {
        return None;
    }
    let overridden = input.is_root || input.inherits;
    if overridden && let Some(explicit) = input.explicit {
        return Some(explicit.clone());
    }
    let profile = match (&params.detonation.profile, overridden) {
        (Some(name), true) => input.routing.profile(name),
        _ => input.routing.match_profile(input.artifact_type),
    };
    if let Some(profile) = profile {
        return Some(request_from_profile(
            profile,
            input.task,
            input.routing,
            params,
            overridden.then_some(&params.detonation),
        ));
    }
    if (input.is_root && params.detonate == DetonateMode::Always) || input.inherits {
        return Some(DetonationRequest {
            profile: UNMATCHED_PROFILE.to_string(),
            platform: None,
            arch: None,
            machine_id: None,
            snapshot_id: None,
            snapshot_name: None,
            tags: Vec::new(),
            guest_plugins: selected_guest_plugins(input.task, input.routing),
            timeout_secs: 0,
            package: None,
            package_params: BTreeMap::new(),
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            plugins: Vec::new(),
            route: route_for(params, None, input.routing.network()),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::anchored;
    use std::collections::BTreeMap;
    use std::time::Duration;

    fn analyzer(name: &str, stage: Stage, accepts: &str) -> AnalyzerSpec {
        AnalyzerSpec {
            name: name.into(),
            version: "1.0.0".into(),
            fingerprint: "fp-1".into(),
            stage,
            category: stage.as_str().into(),
            accepts: anchored(accepts).unwrap(),
            rejects: None,
            sources_exclude: vec![],
            timeout: Duration::from_mins(1),
            cacheable: true,
            recursion_prevention: vec![],
            uses_indicators: false,
            monitored_keys: vec![],
            parameters: BTreeMap::new(),
            connector: None,
        }
    }

    fn profile(name: &str, accepts: &str) -> DetonationProfile {
        DetonationProfile {
            name: name.into(),
            accepts: anchored(accepts).unwrap(),
            platform: MachinePlatform::Windows,
            arch: None,
            snapshot: Some("snap".into()),
            tags: vec![],
            guest_plugins: vec!["mon".into()],
            timeout: Duration::from_mins(2),
            plugins: vec!["watch".into()],
            route: None,
        }
    }

    fn table(analyzers: Vec<AnalyzerSpec>, profiles: Vec<DetonationProfile>) -> RoutingTable {
        RoutingTable::new(
            analyzers,
            BTreeMap::from([("mon".to_string(), BTreeMap::new())]),
            profiles,
        )
    }

    struct Fixture {
        routing: RoutingTable,
        selection: TaskSelection,
        params: SubmissionParams,
        forbidden: BTreeSet<String>,
        sources: BTreeSet<String>,
        inherits: bool,
        detonate: ChildDetonate,
        picks: bool,
        depth: u32,
    }

    impl Fixture {
        fn new(routing: RoutingTable) -> Self {
            Self {
                routing,
                selection: TaskSelection::default(),
                params: SubmissionParams::default(),
                forbidden: BTreeSet::new(),
                sources: BTreeSet::new(),
                inherits: false,
                detonate: ChildDetonate::Auto,
                picks: false,
                depth: 0,
            }
        }

        #[expect(
            clippy::fn_params_excessive_bools,
            reason = "test fixture mirrors PlanInput::is_root"
        )]
        fn plan(
            &self,
            t: &str,
            is_root: bool,
            explicit: Option<&DetonationRequest>,
        ) -> Vec<PlannedJob> {
            plan_artifact(&PlanInput {
                artifact_type: t,
                depth: self.depth,
                is_root,
                task: &self.selection,
                params: &self.params,
                forbidden: &self.forbidden,
                source_analyzers: &self.sources,
                routing: &self.routing,
                explicit,
                inherits: self.inherits,
                detonate: self.detonate,
                picks: self.picks,
            })
        }

        #[expect(
            clippy::fn_params_excessive_bools,
            reason = "test fixture mirrors PlanInput::is_root"
        )]
        fn names(&self, t: &str, is_root: bool) -> Vec<String> {
            self.plan(t, is_root, None)
                .into_iter()
                .map(|j| j.analyzer)
                .collect()
        }
    }

    fn base() -> Fixture {
        Fixture::new(table(
            vec![
                analyzer("filter", Stage::Filter, ".*"),
                analyzer("pe", Stage::Static, "executable/.*"),
                analyzer("zip", Stage::Extract, "archive/zip"),
            ],
            vec![],
        ))
    }

    #[test]
    fn plugin_params_select_no_plugin() {
        let mut f = Fixture::new(RoutingTable::new(
            vec![
                analyzer("pe", Stage::Static, "executable/.*"),
                analyzer("zip", Stage::Extract, "archive/zip"),
            ],
            BTreeMap::from([
                ("mon".to_string(), BTreeMap::new()),
                ("other".to_string(), BTreeMap::new()),
            ]),
            vec![profile("win", "executable/.*")],
        ));
        let baseline = f.plan("executable/pe", true, None);
        for plugin in ["zip", "other"] {
            f.params
                .plugin_params
                .entry(plugin.into())
                .or_default()
                .insert("x".into(), serde_json::Value::from(true));
        }
        assert_eq!(f.plan("executable/pe", true, None), baseline);
        let guests: Vec<Vec<String>> = baseline
            .iter()
            .filter_map(|j| j.detonation.as_ref())
            .map(|d| d.guest_plugins.clone())
            .collect();
        assert_eq!(guests, [vec!["mon".to_string()]]);
        assert!(!baseline.iter().any(|j| j.analyzer == "zip"));
    }

    #[test]
    fn routes_by_regex() {
        let f = base();
        assert_eq!(
            f.names("executable/windows/pe32", false),
            vec!["filter", "pe"]
        );
        assert_eq!(f.names("archive/zip", false), vec!["filter", "zip"]);
        // Anchored: a prefix match is not enough.
        assert_eq!(f.names("xexecutable/windows/pe32", false), vec!["filter"]);
    }

    #[test]
    fn rejects_excluded() {
        let mut f = base();
        f.routing = table(
            vec![AnalyzerSpec {
                rejects: Some(anchored("executable/linux/.*").unwrap()),
                ..analyzer("pe", Stage::Static, "executable/.*")
            }],
            vec![],
        );
        assert_eq!(f.names("executable/windows/pe32", false), vec!["pe"]);
        assert_eq!(
            f.names("executable/linux/elf64", false),
            Vec::<String>::new()
        );
    }

    #[test]
    fn selection_limits_host_analyzers() {
        let mut f = base();
        f.selection.selected = vec!["pe".into(), "mon".into()];
        assert_eq!(f.names("executable/windows/pe32", false), vec!["pe"]);
        // Only guest plugins selected: every host analyzer is a candidate.
        f.selection.selected = vec!["mon".into()];
        assert_eq!(
            f.names("executable/windows/pe32", false),
            vec!["filter", "pe"]
        );
    }

    #[test]
    fn excluded_plugin_skipped() {
        let mut f = base();
        f.selection.excluded = vec!["pe".into()];
        assert_eq!(f.names("executable/windows/pe32", false), vec!["filter"]);
    }

    #[test]
    fn forbidden_category_skipped() {
        let mut f = base();
        f.forbidden.insert("static".into());
        assert_eq!(f.names("executable/windows/pe32", false), vec!["filter"]);
    }

    #[test]
    fn sources_exclude_skips() {
        let mut f = base();
        f.routing = table(
            vec![AnalyzerSpec {
                sources_exclude: vec!["zip".into()],
                ..analyzer("pe", Stage::Static, "executable/.*")
            }],
            vec![],
        );
        assert_eq!(f.names("executable/windows/pe32", false), vec!["pe"]);
        f.sources.insert("zip".into());
        assert_eq!(
            f.names("executable/windows/pe32", false),
            Vec::<String>::new()
        );
    }

    #[test]
    fn ignore_filtering_drops_filter_stage() {
        let mut f = base();
        f.params.ignore_filtering = true;
        assert_eq!(f.names("executable/windows/pe32", false), vec!["pe"]);
    }

    #[test]
    fn detonate_never() {
        let mut f = Fixture::new(table(vec![], vec![profile("win", ".*")]));
        assert_eq!(f.names("executable/windows/pe32", true), vec!["win"]);
        f.params.detonate = DetonateMode::Never;
        assert_eq!(
            f.names("executable/windows/pe32", true),
            Vec::<String>::new()
        );
    }

    #[test]
    fn dynamic_forbidden_skips_detonation() {
        let mut f = Fixture::new(table(vec![], vec![profile("win", ".*")]));
        f.forbidden.insert(DYNAMIC.into());
        assert_eq!(
            f.names("executable/windows/pe32", false),
            Vec::<String>::new()
        );
    }

    #[test]
    fn explicit_root_request_wins() {
        let f = Fixture::new(table(vec![], vec![profile("win", ".*")]));
        let explicit = DetonationRequest {
            profile: SUBMISSION_PROFILE.into(),
            platform: Some(MachinePlatform::Linux),
            arch: None,
            machine_id: Some(3),
            snapshot_id: None,
            snapshot_name: None,
            tags: vec![],
            guest_plugins: vec![],
            timeout_secs: 30,
            package: None,
            package_params: BTreeMap::new(),
            args: vec![],
            cwd: None,
            env: BTreeMap::new(),
            plugins: vec![],
            route: "drop".into(),
        };
        let jobs = f.plan("executable/windows/pe32", true, Some(&explicit));
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].analyzer, SUBMISSION_PROFILE);
        assert_eq!(jobs[0].stage, Stage::Dynamic);
        assert_eq!(jobs[0].detonation.as_ref(), Some(&explicit));
        // Children never use the explicit request.
        let jobs = f.plan("executable/windows/pe32", false, Some(&explicit));
        assert_eq!(jobs[0].analyzer, "win");
    }

    #[test]
    fn first_profile_match() {
        let f = Fixture::new(table(
            vec![],
            vec![
                profile("docs", "document/.*"),
                profile("exe1", "executable/.*"),
                profile("exe2", "executable/.*"),
            ],
        ));
        let jobs = f.plan("executable/windows/pe32", false, None);
        assert_eq!(jobs.len(), 1);
        let req = jobs[0].detonation.as_ref().unwrap();
        assert_eq!(req.profile, "exe1");
        assert_eq!(req.platform, Some(MachinePlatform::Windows));
        assert_eq!(req.snapshot_name.as_deref(), Some("snap"));
        assert_eq!(req.guest_plugins, vec!["mon"]);
        assert_eq!(req.timeout_secs, 120);
        assert_eq!(f.plan("text/plain", false, None), Vec::new());
    }

    #[test]
    fn root_profile_override() {
        let mut f = Fixture::new(table(
            vec![],
            vec![profile("exe", "executable/.*"), profile("other", "never")],
        ));
        f.params.detonation.profile = Some("other".into());
        let jobs = f.plan("executable/windows/pe32", true, None);
        assert_eq!(jobs[0].analyzer, "other");
    }

    #[test]
    fn always_without_match_is_unmatched() {
        let mut f = Fixture::new(table(vec![], vec![profile("exe", "executable/.*")]));
        f.params.detonate = DetonateMode::Always;
        let jobs = f.plan("text/plain", true, None);
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].analyzer, UNMATCHED_PROFILE);
        // Not for children.
        assert_eq!(f.plan("text/plain", false, None), Vec::new());
    }

    #[test]
    fn picked_child_without_profile_is_unmatched() {
        let mut f = Fixture::new(table(vec![], vec![profile("exe", "executable/.*")]));
        f.detonate = ChildDetonate::Submission;
        f.inherits = true;
        let jobs = f.plan("text/plain", false, None);
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].analyzer, UNMATCHED_PROFILE);
    }

    #[test]
    fn root_with_pick_not_detonated() {
        let mut f = Fixture::new(table(
            vec![analyzer("zip", Stage::Extract, "archive/zip")],
            vec![profile("win", ".*")],
        ));
        f.picks = true;
        let jobs = f.plan("archive/zip", true, None);
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].kind, JobKindPlan::Host);
    }

    #[test]
    fn never_rule_blocks_inherited_detonation() {
        let mut f = Fixture::new(table(vec![], vec![profile("win", ".*")]));
        f.inherits = true;
        assert_eq!(f.names("executable/windows/pe32", false), vec!["win"]);
        f.detonate = ChildDetonate::Never;
        assert_eq!(
            f.names("executable/windows/pe32", false),
            Vec::<String>::new()
        );
    }

    #[test]
    fn picked_child_ignores_dynamic_forbidden() {
        let mut f = Fixture::new(table(vec![], vec![profile("win", ".*")]));
        f.detonate = ChildDetonate::Submission;
        f.forbidden.insert(DYNAMIC.into());
        assert_eq!(
            f.names("executable/windows/pe32", false),
            Vec::<String>::new()
        );
        f.inherits = true;
        assert_eq!(f.names("executable/windows/pe32", false), vec!["win"]);
    }

    #[test]
    fn picked_child_receives_launch_overrides() {
        let mut f = Fixture::new(table(vec![], vec![profile("win", ".*")]));
        f.params.detonation.package = Some("dll".into());
        f.params.detonation.package_params =
            BTreeMap::from([("function".to_string(), serde_json::json!("Run"))]);
        f.params.detonation.args = vec!["--x".into()];
        f.params.detonation.plugins = Some(vec!["clicker".into()]);
        let unpicked = f.plan("executable/windows/dll32", false, None);
        assert_eq!(unpicked[0].detonation.as_ref().unwrap().package, None);
        f.inherits = true;
        let jobs = f.plan("executable/windows/dll32", false, None);
        let req = jobs[0].detonation.as_ref().unwrap();
        assert_eq!(req.package.as_deref(), Some("dll"));
        assert_eq!(
            req.package_params.get("function"),
            Some(&serde_json::json!("Run"))
        );
        assert_eq!(req.args, ["--x"]);
        // The submission's plugins replace the profile's.
        assert_eq!(req.plugins, ["clicker"]);
        let unpicked = unpicked[0].detonation.as_ref().unwrap();
        assert_eq!(unpicked.args, Vec::<String>::new());
        assert_eq!(unpicked.plugins, ["watch"]);
    }

    #[test]
    fn submission_route_wins_over_the_profile_and_reaches_children() {
        let network = NetworkConfig {
            default_route: "lab".into(),
            ..NetworkConfig::default()
        };
        let live = DetonationProfile {
            route: Some("open".into()),
            ..profile("live", "executable/.*")
        };
        let plain = profile("plain", "document/.*");
        let mut f = Fixture::new(
            table(vec![], vec![live, plain]).with_network(std::sync::Arc::new(network)),
        );
        let route = |f: &Fixture, t: &str, root| {
            let jobs = f.plan(t, root, None);
            jobs[0]
                .detonation
                .as_ref()
                .expect("detonated")
                .route
                .clone()
        };
        assert_eq!(route(&f, "executable/windows/pe32", true), "open");
        assert_eq!(route(&f, "document/pdf", true), "lab");

        f.params.detonation.route = Some("drop".into());
        assert_eq!(route(&f, "executable/windows/pe32", true), "drop");
        // A dropped file must not go live under its own profile.
        assert_eq!(route(&f, "executable/windows/pe32", false), "drop");

        f.params.detonate = DetonateMode::Always;
        assert_eq!(route(&f, "text/plain", true), "drop");
    }

    #[test]
    fn requests_stored_without_a_route_run_closed() {
        let f = Fixture::new(table(vec![], vec![profile("win", ".*")]));
        let jobs = f.plan("executable/windows/pe32", true, None);
        let mut stored = serde_json::to_value(jobs[0].detonation.as_ref()).expect("encodes");
        stored
            .as_object_mut()
            .expect("an object")
            .remove("route")
            .expect("route is stored");
        let request: DetonationRequest = serde_json::from_value(stored).expect("decodes");
        assert_eq!(request.route, "drop");
    }

    #[test]
    fn connectors_planned_by_trigger() {
        let connector = |name: &str, connector: ConnectorConfig| AnalyzerSpec {
            connector: Some(connector),
            ..analyzer(name, Stage::Static, ".*")
        };
        let mut f = Fixture::new(table(
            vec![
                connector("fetch", ConnectorConfig::Fetch { priority: 0 }),
                connector("lookup", ConnectorConfig::Artifact { max_depth: Some(0) }),
                connector("push", ConnectorConfig::Task {}),
            ],
            vec![],
        ));
        assert_eq!(f.names("executable/windows/pe32", true), vec!["lookup"]);
        f.depth = 1;
        assert_eq!(
            f.names("executable/windows/pe32", false),
            Vec::<String>::new()
        );
        // Selecting a task connector does not narrow the per-artifact plan.
        f.depth = 0;
        f.selection.selected = vec!["push".into()];
        assert_eq!(f.names("executable/windows/pe32", true), vec!["lookup"]);
    }
}
