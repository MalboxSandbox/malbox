//! Malbox Plugin SDK
//!
//! This crate is the foundation for building plugins for Malbox.
//!
//! Plugins come in two flavors, chosen with this crate's `host` or `guest`
//! cargo feature:
//!
//! - **Host plugins** run on the daemon host as a native process over IPC
//!   ([`HostPlugin`]).
//! - **Guest plugins** run inside an analysis VM and communicate over gRPC
//!   ([`GuestPlugin`]).
//!
//! Every plugin receives events through `on_event`. On top of that a plugin
//! can do jobs, one trait per job: host plugins [`AnalyzeArtifact`],
//! [`RunDetonation`] and [`plugin::host::CreateProcess`], guest plugins
//! [`plugin::guest::CreateProcess`].
//!
//! Annotate an impl block with [`#[malbox::handlers]`](macro@handlers) and
//! its methods with
//! [`#[malbox::analyze_artifact]`](macro@analyze_artifact),
//! [`#[malbox::run_detonation]`](macro@run_detonation),
//! [`#[malbox::create_process]`](macro@create_process),
//! [`#[malbox::on_event(...)]`](macro@on_event) and friends. The SDK
//! generates the trait impls, `fn main`, runtime setup, and result
//! transport. The plugin type must implement `Default`.
//!
//! # Example
//!
//! ```ignore
//! extern crate malbox_plugin_sdk as malbox;
//! use malbox::prelude::*;
//!
//! #[derive(Default)]
//! struct MyPlugin;
//!
//! #[malbox::handlers]
//! impl MyPlugin {
//!     #[malbox::analyze_artifact]
//!     fn analyze(&self, ctx: &Context) -> Result<()> {
//!         Ok(())
//!     }
//!
//!     #[malbox::on_event(DetonationStarted)]
//!     fn joined(&self, ctx: &Context) -> Result<()> {
//!         ctx.note("watching")
//!     }
//! }
//! ```

pub mod artifact;
pub mod context;
pub mod detonation;
pub mod error;
pub mod event;
pub mod health;
pub(crate) mod job_key;
pub mod meta;
pub mod paths;
pub mod plugin;
pub mod plugin_info;
pub mod report;
pub mod result;
pub mod runtime;

#[doc(hidden)]
pub mod internal;
#[doc(hidden)]
pub mod log;
#[cfg(feature = "rpc")]
pub(crate) mod stash;

#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

/// Everything a plugin needs in scope. Start with `use malbox::prelude::*;`.
pub mod prelude {
    pub use crate::artifact::{ArtifactOpts, ArtifactRelation, ArtifactSource};
    pub use crate::context::{AncestryEntry, ArtifactInfo, Context, ResultSink, TaskInfo};
    pub use crate::detonation::{Detonation, ExecOutput};
    pub use crate::error::{FailureCode, Result, SdkError, SessionErrorCode};
    pub use crate::event::{
        CustomEvent, DetonationStop, Event, ProcessExit, RebootPhase, SampleProcess,
    };
    pub use crate::health::HealthStatus;
    pub use crate::meta::{ExecutionContext, PluginMeta, PluginState};
    pub use crate::plugin::{
        AnalyzeArtifact, GuestJobs, GuestPlugin, HostJobs, HostPlugin, LaunchOutcome, LaunchSpec,
        PreparedLaunch, RunDetonation,
    };
    pub use crate::report::{
        ArtifactRef, Block, CalloutLevel, Classification, Column, Confidence, Gap, GapCode,
        GraphEdge, GraphNode, Indicator, IndicatorKind, IndicatorKindError, IntoPluginResult,
        KvPair, PluginInfo, REPORT_RESULT_NAME, Report, ReportBuilder, ReportSource, ReportView,
        SCHEMA_VERSION, Section, SectionBuilder, TimelineEvent, TreeNode, TreeStyle, Ttp, Verdict,
    };
    pub use crate::result::PluginResult;
    pub use malbox_plugin_core::jobs::PluginJob;

    pub use serde::{Deserialize, Serialize};
    pub use tracing::{debug, error, info, warn};
}

pub use malbox_plugin_macros::*;

pub use artifact::{ArtifactOpts, ArtifactRelation, ArtifactSource};
pub use context::{AncestryEntry, ArtifactInfo, Context, ResultSink, TaskInfo};
pub use detonation::{Detonation, ExecOutput};
pub use error::{FailureCode, Result, SdkError, SessionErrorCode};
pub use event::{CustomEvent, DetonationStop, Event, ProcessExit, RebootPhase, SampleProcess};
pub use health::HealthStatus;
pub use malbox_plugin_core::jobs::PluginJob;
pub use meta::{ExecutionContext, PluginMeta, PluginState};
pub use paths::{data_dir, guest_assets_dir, plugin_dir};
pub use plugin::{
    AnalyzeArtifact, GuestJobs, GuestPlugin, HostJobs, HostPlugin, LaunchOutcome, LaunchSpec,
    PreparedLaunch, RunDetonation,
};
pub use report::{
    CustomKind, Gap, GapCode, IndicatorKind, IndicatorKindError, IntoPluginResult,
    REPORT_RESULT_NAME, Report, ReportBuilder, SCHEMA_VERSION, SectionBuilder, Verdict,
};
pub use result::PluginResult;
#[cfg(feature = "host")]
pub use runtime::run_host;
