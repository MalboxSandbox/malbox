//! The [`GuestPlugin`] trait for plugins that run inside an analysis VM.
//!
//! Per detonation, a guest plugin receives [`Event::DetonationStarted`]
//! (set up monitoring; the sample is not launched before the handler
//! returns), [`Event::SampleCreated`] (attach to the sample before it is
//! resumed) and [`Event::DetonationStopped`] (flush results and tear down).
//! A plugin that creates the sample process implements [`CreateProcess`]
//! and lists it in [`jobs`](GuestPlugin::jobs).
//!
//! [`Event::DetonationStarted`]: crate::Event::DetonationStarted
//! [`Event::SampleCreated`]: crate::Event::SampleCreated
//! [`Event::DetonationStopped`]: crate::Event::DetonationStopped

use std::collections::{BTreeSet, HashMap};

use malbox_plugin_transport::jobs::PluginJob;

use crate::context::Context;
use crate::error::{Result, SdkError};
use crate::event::Event;
use crate::health::HealthStatus;

pub use malbox_launch::{LaunchOutcome, LaunchSpec, PreparedLaunch};

/// Create the prepared process with the platform-native process creation
/// API, the way the stock launch helper does.
///
/// # Errors
///
/// Returns [`SdkError::Plugin`] if the process cannot be created.
pub fn default_create(launch: &PreparedLaunch) -> Result<LaunchOutcome> {
    malbox_launch::platform::create(launch).map_err(|e| SdkError::Plugin(Box::new(e)))
}

/// Resume a process [`default_create`] created suspended, through the
/// platform API.
///
/// # Errors
///
/// Returns [`SdkError::Plugin`] if the process cannot be resumed.
pub fn default_resume(pid: u32) -> Result<()> {
    malbox_launch::platform::resume(pid).map_err(|e| SdkError::Plugin(Box::new(e)))
}

/// The trait every malbox guest plugin implements.
///
/// All methods have defaults. Detonation work happens in
/// [`on_event`](GuestPlugin::on_event).
pub trait GuestPlugin: Send + Sync + 'static {
    /// Called once when the plugin process starts, before it serves the
    /// daemon. `config` is empty today.
    ///
    /// # Errors
    ///
    /// Return an error to abort startup; the plugin process exits with
    /// status 1. The default implementation never fails.
    fn on_start(&self, config: &HashMap<String, String>) -> Result<()> {
        let _ = config;
        Ok(())
    }

    /// Called once when the plugin process stops serving.
    ///
    /// # Errors
    ///
    /// An error is logged. The default implementation never fails.
    fn on_stop(&self) -> Result<()> {
        Ok(())
    }

    /// Handle a system or detonation event. Detonation events come with
    /// the detonation task's `ctx`, system events with a plugin-level one.
    ///
    /// # Errors
    ///
    /// An error is logged; delivery and the detonation continue. The
    /// default implementation never fails.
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
    fn jobs(&self) -> GuestJobs<Self>
    where
        Self: Sized,
    {
        GuestJobs::new()
    }
}

/// Job: create the sample process inside the guest.
pub trait CreateProcess: GuestPlugin {
    /// Create the process `launch` describes. The SDK interpreted the
    /// daemon's [`LaunchSpec`] with [`malbox_launch::platform::prepare`]:
    /// the program, arguments, environment and working directory are
    /// decided, and the plugin chooses only how the process is created.
    /// Honour `launch.suspended()` when possible and report the actual
    /// state in the outcome. [`default_create`] does what the stock helper
    /// does.
    ///
    /// # Errors
    ///
    /// Return an error if the process could not be created; the daemon
    /// reports it as the launch failure of the detonation.
    fn create_process(&self, ctx: &Context, launch: &PreparedLaunch) -> Result<LaunchOutcome>;

    /// Resume process `pid`, which [`create_process`](Self::create_process)
    /// created suspended. [`default_resume`] resumes through the platform
    /// API.
    ///
    /// # Errors
    ///
    /// Return an error if the process could not be resumed.
    fn resume_process(&self, ctx: &Context, pid: u32) -> Result<()>;
}

type CreateFn<P> = fn(&P, &Context, &PreparedLaunch) -> Result<LaunchOutcome>;
type ResumeFn<P> = fn(&P, &Context, u32) -> Result<()>;

/// The jobs a guest plugin does, as returned by [`GuestPlugin::jobs`].
pub struct GuestJobs<P> {
    create_process: Option<(CreateFn<P>, ResumeFn<P>)>,
}

impl<P> std::fmt::Debug for GuestJobs<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestJobs")
            .field("create_process", &self.create_process.is_some())
            .finish()
    }
}

impl<P: GuestPlugin> Default for GuestJobs<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: GuestPlugin> GuestJobs<P> {
    /// No jobs: the plugin only receives events.
    pub fn new() -> Self {
        Self {
            create_process: None,
        }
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
        self.create_process
            .map(|_| PluginJob::CreateProcess)
            .into_iter()
            .collect()
    }

    /// The plugin's [`CreateProcess`] implementation, when listed.
    #[cfg_attr(
        not(feature = "guest"),
        expect(dead_code, reason = "guest runtime only")
    )]
    pub(crate) fn creator(&self) -> Option<(CreateFn<P>, ResumeFn<P>)> {
        self.create_process
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MinimalGuestPlugin;
    impl GuestPlugin for MinimalGuestPlugin {}

    struct Creator;
    impl GuestPlugin for Creator {
        fn jobs(&self) -> GuestJobs<Self> {
            GuestJobs::new().create_process()
        }
    }
    impl CreateProcess for Creator {
        fn create_process(&self, _: &Context, _: &PreparedLaunch) -> Result<LaunchOutcome> {
            Ok(LaunchOutcome::new(7, false))
        }
        fn resume_process(&self, _: &Context, _: u32) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn jobs_list_what_the_plugin_lists() {
        assert!(MinimalGuestPlugin.health_check().is_ready());
        assert!(MinimalGuestPlugin.jobs().list().is_empty());
        assert_eq!(
            Creator.jobs().list(),
            BTreeSet::from([PluginJob::CreateProcess])
        );
    }
}
