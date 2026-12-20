//! The [`HostPlugin`] trait for plugins that run on the daemon host, and
//! the jobs a host plugin can do on top of receiving events.
//!
//! Every host plugin receives events through
//! [`on_event`](HostPlugin::on_event). A plugin that also does a job
//! implements its trait and lists it in [`jobs`](HostPlugin::jobs):
//!
//! - [`AnalyzeArtifact`] analyzes one artifact per task;
//! - [`RunDetonation`] runs a whole detonation;
//! - [`CreateProcess`] creates the sample process in the guest.
//!
//! The `#[malbox::handlers]` macro generates these impls from annotated
//! methods on your plugin struct.

use std::collections::{BTreeSet, HashMap};

use malbox_plugin_transport::jobs::PluginJob;

use crate::context::Context;
use crate::detonation::Detonation;
use crate::error::Result;
use crate::event::Event;
use crate::health::HealthStatus;

pub use malbox_guest::launch::{LaunchOutcome, LaunchSpec};

/// The trait every malbox host plugin implements.
///
/// All methods have defaults. A plugin that does more than receive events
/// implements a job trait ([`AnalyzeArtifact`], [`RunDetonation`],
/// [`CreateProcess`]) and lists it in [`jobs`](HostPlugin::jobs).
pub trait HostPlugin: Send + Sync + 'static {
    /// Called once when the plugin process starts. `config` contains any
    /// key-value settings the daemon passes to this plugin.
    ///
    /// # Errors
    ///
    /// Return an error to abort plugin startup (e.g. invalid config). The
    /// default implementation never fails.
    fn on_start(&self, config: &HashMap<String, String>) -> Result<()> {
        let _ = config;
        Ok(())
    }

    /// Called once when the daemon is shutting down this plugin. Use it
    /// to flush buffers, close connections, or clean up resources.
    ///
    /// # Errors
    ///
    /// An error is logged by the runtime; shutdown proceeds regardless.
    /// The default implementation never fails.
    fn on_stop(&self) -> Result<()> {
        Ok(())
    }

    /// Handle a system or detonation event.
    ///
    /// System events come with a plugin-level `ctx` that belongs to no
    /// task; detonation events come with the detonation task's `ctx`. The
    /// SDK tells the daemon the plugin is ready once the
    /// [`Event::DetonationStarted`] handler returns, and acknowledges the
    /// sample once the [`Event::SampleCreated`] handler returns.
    ///
    /// # Errors
    ///
    /// An error is logged (system events) or noted on the detonation
    /// timeline (detonation events); delivery continues. The default
    /// implementation never fails.
    fn on_event(&self, ctx: &Context, event: &Event) -> Result<()> {
        let _ = (ctx, event);
        Ok(())
    }

    /// Return the plugin's current health status. Defaults to ready.
    fn health_check(&self) -> HealthStatus {
        HealthStatus::ready()
    }

    /// The jobs this plugin does on top of receiving events. Defaults to
    /// none.
    fn jobs(&self) -> HostJobs<Self>
    where
        Self: Sized,
    {
        HostJobs::new()
    }
}

/// Job: analyze one artifact per task.
pub trait AnalyzeArtifact: HostPlugin {
    /// Analyze the artifact `ctx` describes.
    ///
    /// Emit results via [`Context::results().push()`](crate::context::ResultSink::push).
    /// The runtime sends a final marker automatically once this method returns.
    ///
    /// # Errors
    ///
    /// Return an error to mark the task failed; the runtime reports it to
    /// the daemon.
    fn analyze_artifact(&self, ctx: &Context) -> Result<()>;
}

/// Job: run the whole detonation; returning ends it.
pub trait RunDetonation: HostPlugin {
    /// Run the detonation through `detonation`: launch the sample (or run
    /// the detonation package), interact with the guest and decide when to
    /// stop. The detonation ends when this method returns.
    ///
    /// # Errors
    ///
    /// Return an error to mark the plugin's part failed; the error is noted
    /// on the detonation timeline.
    fn run_detonation(&self, ctx: &Context, detonation: &Detonation<'_>) -> Result<()>;
}

/// Job: create one process in the guest from outside it; you get the
/// command line and return the PID.
pub trait CreateProcess: HostPlugin {
    /// Create the process `spec` describes. Honour `spec.suspended` when
    /// possible and report the actual state in the outcome.
    ///
    /// # Errors
    ///
    /// Return an error if the process could not be created; the daemon
    /// reports it as the launch failure of the detonation.
    fn create_process(&self, ctx: &Context, spec: &LaunchSpec) -> Result<LaunchOutcome>;

    /// Resume process `pid`, which [`create_process`](Self::create_process)
    /// created suspended.
    ///
    /// # Errors
    ///
    /// Return an error if the process could not be resumed.
    fn resume_process(&self, ctx: &Context, pid: u32) -> Result<()>;
}

type AnalyzeFn<P> = fn(&P, &Context) -> Result<()>;
type RunFn<P> = for<'a> fn(&P, &Context, &Detonation<'a>) -> Result<()>;
type CreateFn<P> = fn(&P, &Context, &LaunchSpec) -> Result<LaunchOutcome>;
type ResumeFn<P> = fn(&P, &Context, u32) -> Result<()>;

/// The jobs a host plugin does, as returned by [`HostPlugin::jobs`].
///
/// Start from [`HostJobs::new`] and add each job the plugin implements:
/// `HostJobs::new().analyze_artifact()`.
pub struct HostJobs<P> {
    analyze_artifact: Option<AnalyzeFn<P>>,
    run_detonation: Option<RunFn<P>>,
    create_process: Option<(CreateFn<P>, ResumeFn<P>)>,
}

impl<P> std::fmt::Debug for HostJobs<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostJobs")
            .field("analyze_artifact", &self.analyze_artifact.is_some())
            .field("run_detonation", &self.run_detonation.is_some())
            .field("create_process", &self.create_process.is_some())
            .finish()
    }
}

impl<P: HostPlugin> Default for HostJobs<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: HostPlugin> HostJobs<P> {
    /// No jobs: the plugin only receives events.
    pub fn new() -> Self {
        Self {
            analyze_artifact: None,
            run_detonation: None,
            create_process: None,
        }
    }

    /// Add the [`AnalyzeArtifact`] job.
    #[must_use]
    pub fn analyze_artifact(mut self) -> Self
    where
        P: AnalyzeArtifact,
    {
        self.analyze_artifact = Some(<P as AnalyzeArtifact>::analyze_artifact);
        self
    }

    /// Add the [`RunDetonation`] job.
    #[must_use]
    pub fn run_detonation(mut self) -> Self
    where
        P: RunDetonation,
    {
        self.run_detonation = Some(<P as RunDetonation>::run_detonation);
        self
    }

    /// Add the [`CreateProcess`] job.
    #[must_use]
    pub fn create_process(mut self) -> Self
    where
        P: CreateProcess,
    {
        self.create_process = Some((
            <P as CreateProcess>::create_process,
            <P as CreateProcess>::resume_process,
        ));
        self
    }

    /// The jobs listed.
    pub fn list(&self) -> BTreeSet<PluginJob> {
        let mut jobs = BTreeSet::new();
        if self.analyze_artifact.is_some() {
            jobs.insert(PluginJob::AnalyzeArtifact);
        }
        if self.run_detonation.is_some() {
            jobs.insert(PluginJob::RunDetonation);
        }
        if self.create_process.is_some() {
            jobs.insert(PluginJob::CreateProcess);
        }
        jobs
    }

    /// The plugin's [`AnalyzeArtifact`] implementation, when listed.
    #[cfg_attr(
        not(any(test, feature = "host")),
        expect(dead_code, reason = "host runtime only")
    )]
    pub(crate) fn analyzer(&self) -> Option<AnalyzeFn<P>> {
        self.analyze_artifact
    }

    /// The plugin's [`RunDetonation`] implementation, when listed.
    #[cfg_attr(
        not(any(test, feature = "host")),
        expect(dead_code, reason = "host runtime only")
    )]
    pub(crate) fn runner(&self) -> Option<RunFn<P>> {
        self.run_detonation
    }

    /// The plugin's [`CreateProcess`] implementation, when listed.
    #[cfg_attr(
        not(any(test, feature = "host")),
        expect(dead_code, reason = "host runtime only")
    )]
    pub(crate) fn creator(&self) -> Option<(CreateFn<P>, ResumeFn<P>)> {
        self.create_process
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::result::PluginResult;
    use std::sync::Arc;

    struct MinimalPlugin;
    impl HostPlugin for MinimalPlugin {}

    #[test]
    fn minimal_plugin_defaults_work() {
        let plugin = MinimalPlugin;

        assert!(plugin.on_start(&HashMap::new()).is_ok());
        assert!(plugin.on_stop().is_ok());
        assert!(plugin.health_check().is_ready());
        assert!(plugin.jobs().list().is_empty());
        let ctx = Context::test_new(Arc::new(()));
        assert!(
            plugin
                .on_event(&ctx, &Event::TaskCreated { task_id: 42 })
                .is_ok()
        );
    }

    struct Analyzer;
    impl HostPlugin for Analyzer {
        fn jobs(&self) -> HostJobs<Self> {
            HostJobs::new().analyze_artifact()
        }
    }
    impl AnalyzeArtifact for Analyzer {
        fn analyze_artifact(&self, ctx: &Context) -> Result<()> {
            ctx.results()
                .push(PluginResult::bytes("hello", vec![1, 2, 3]))?;
            Ok(())
        }
    }

    #[test]
    fn listed_jobs_are_reported_and_callable() {
        let plugin = Analyzer;
        let jobs = plugin.jobs();
        assert_eq!(jobs.list(), BTreeSet::from([PluginJob::AnalyzeArtifact]));
        assert!(jobs.runner().is_none() && jobs.creator().is_none());

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let ctx = Context::test_new_with_tx(Arc::new(()), tx);
        let analyze = jobs.analyzer().expect("analyzer listed");
        analyze(&plugin, &ctx).expect("analyze_artifact should succeed");

        let msg = rx.try_recv().expect("one result expected");
        assert_eq!(msg.result_name, "hello");
        assert_eq!(msg.data, vec![1, 2, 3]);
    }
}
