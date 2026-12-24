//! Plugin execution context.
//!
//! [`Context`] is the main handle plugins use during task execution.
//! It provides access to task metadata via [`TaskInfo`], result pushing
//! via [`ResultSink`], and progress reporting back to the daemon.

pub mod message;
mod result_sink;

pub use malbox_plugin_core::job_config::AncestryEntry;
pub use result_sink::ResultSink;

use crate::error::{Result, SdkError};
use crate::job_key::{JobKey, job_key};
use crate::result::PluginResult;
use message::{ResultFormat, ResultKind, TaskResultMessage};

use malbox_plugin_core::{
    DROP_RESULT_NAME, MAX_SESSION_EVENT_BYTES, SHARED_RESULT_NAME, job_config,
};
use malbox_plugin_transport::traits::TransportEmitter;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

#[cfg(feature = "rpc")]
use crate::stash::ResultStash;

#[derive(Serialize)]
struct ProgressPayload<'a> {
    progress: f64,
    message: &'a str,
}

/// Sender half of the result channel between a plugin and its runtime.
///
/// The runtime creates one of these per task and hands it to [`Context`].
/// During a task the context uses it to stream [`TaskResultMessage`]s
/// back to the daemon. It is `None` when no task is active.
pub type ResultSender = tokio::sync::mpsc::UnboundedSender<TaskResultMessage>;

pub(super) struct ContextInner {
    pub task_id: i32,
    pub sample_path: PathBuf,
    pub config: HashMap<String, String>,
    #[expect(
        dead_code,
        reason = "kept with the public Context constructors; no Context method emits through it"
    )]
    pub emitter: Arc<dyn TransportEmitter + Send + Sync>,
    pub result_tx: Mutex<Option<ResultSender>>,
    #[cfg(feature = "rpc")]
    pub stash: Option<Arc<ResultStash>>,
    pub claimed_paths: Mutex<HashSet<PathBuf>>,
    /// Analysed artifacts pushed so far (checked against `malbox.max_artifacts`).
    pub analysed_pushes: AtomicU64,
    /// Where [`Context::emit`] sends custom events without a session link.
    pub emit_route: EmitRoute,
    /// The detonation session of a host detonation task, while it runs.
    #[cfg(feature = "host")]
    pub link: Mutex<Option<crate::runtime::host::link::SessionLink>>,
    /// The session link of a final-stage job, while it analyzes; serves
    /// report requests only, so `emit` and `note` stay refused.
    #[cfg(feature = "host")]
    pub reports_link: Mutex<Option<crate::runtime::host::link::SessionLink>>,
}

/// Where [`Context::emit`] sends custom events when no host detonation
/// session is linked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EmitRoute {
    /// Nowhere: the context is outside a detonation.
    Refused,
    /// Through `result_tx`: a guest detonation task, whose result stream
    /// carries them.
    #[cfg_attr(
        not(any(test, feature = "guest", feature = "testkit")),
        expect(dead_code, reason = "only guest tasks route events through results")
    )]
    Results,
}

fn lock_or_err<T>(mutex: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>> {
    mutex
        .lock()
        .map_err(|_| SdkError::Channel("internal mutex poisoned".into()))
}

/// The main handle plugins interact with during task execution.
///
/// Provides access to task metadata, result pushing, and progress reporting.
/// `Context` is cheaply cloneable (it wraps an `Arc`) so you can share it
/// with background threads.
#[derive(Clone)]
pub struct Context {
    inner: Arc<ContextInner>,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("task_id", &self.inner.task_id)
            .field("sample_path", &self.inner.sample_path)
            .finish_non_exhaustive()
    }
}

impl Context {
    /// Create a new context with task data, a transport emitter, and an
    /// optional result channel.
    ///
    /// Used by the runtime; downstream test code should use
    /// [`Context::test_new`](crate::testkit) under the `testkit` feature.
    #[cfg(any(test, feature = "host", feature = "rpc", feature = "testkit"))]
    pub(crate) fn new(
        task_id: i32,
        sample_path: PathBuf,
        config: HashMap<String, String>,
        emitter: Arc<dyn TransportEmitter + Send + Sync>,
        result_tx: Option<ResultSender>,
        #[cfg(feature = "rpc")] stash: Option<Arc<ResultStash>>,
    ) -> Self {
        Self::build(
            task_id,
            sample_path,
            config,
            emitter,
            result_tx,
            #[cfg(feature = "rpc")]
            stash,
            EmitRoute::Refused,
        )
    }

    /// A guest detonation task's context: like [`new`](Self::new), and
    /// [`emit`](Self::emit) sends custom events through `result_tx`.
    #[cfg(any(test, feature = "guest", feature = "testkit"))]
    pub(crate) fn guest_task(
        task_id: i32,
        sample_path: PathBuf,
        config: HashMap<String, String>,
        emitter: Arc<dyn TransportEmitter + Send + Sync>,
        result_tx: ResultSender,
        #[cfg(feature = "rpc")] stash: Option<Arc<ResultStash>>,
    ) -> Self {
        Self::build(
            task_id,
            sample_path,
            config,
            emitter,
            Some(result_tx),
            #[cfg(feature = "rpc")]
            stash,
            EmitRoute::Results,
        )
    }

    #[cfg(any(test, feature = "host", feature = "rpc", feature = "testkit"))]
    fn build(
        task_id: i32,
        sample_path: PathBuf,
        config: HashMap<String, String>,
        emitter: Arc<dyn TransportEmitter + Send + Sync>,
        result_tx: Option<ResultSender>,
        #[cfg(feature = "rpc")] stash: Option<Arc<ResultStash>>,
        emit_route: EmitRoute,
    ) -> Self {
        Self {
            inner: Arc::new(ContextInner {
                task_id,
                sample_path,
                config,
                emitter,
                result_tx: Mutex::new(result_tx),
                #[cfg(feature = "rpc")]
                stash,
                claimed_paths: Mutex::new(HashSet::new()),
                analysed_pushes: AtomicU64::new(0),
                emit_route,
                #[cfg(feature = "host")]
                link: Mutex::new(None),
                #[cfg(feature = "host")]
                reports_link: Mutex::new(None),
            }),
        }
    }

    /// A context that belongs to no task, passed to `on_event` for system
    /// events: task id 0, no sample, no config, and no result channel, so
    /// pushing results fails.
    #[cfg(any(feature = "host", feature = "guest"))]
    pub(crate) fn plugin_level(emitter: Arc<dyn TransportEmitter + Send + Sync>) -> Self {
        Self::new(
            0,
            PathBuf::new(),
            HashMap::new(),
            emitter,
            None,
            #[cfg(feature = "rpc")]
            None,
        )
    }

    /// Route [`emit`](Self::emit) and [`note`](Self::note) through the
    /// detonation session `link`.
    #[cfg(feature = "host")]
    pub(crate) fn set_link(&self, link: crate::runtime::host::link::SessionLink) {
        if let Ok(mut guard) = self.inner.link.lock() {
            *guard = Some(link);
        }
    }

    /// The detonation is over: drop its session link.
    #[cfg(feature = "host")]
    pub(crate) fn clear_link(&self) {
        if let Ok(mut guard) = self.inner.link.lock() {
            *guard = None;
        }
    }

    /// The detonation session link, when this is a running host detonation.
    #[cfg(feature = "host")]
    fn link(&self) -> Result<Option<crate::runtime::host::link::SessionLink>> {
        Ok(lock_or_err(&self.inner.link)?.clone())
    }

    /// Serve [`TaskInfo::report_index`] and [`TaskInfo::report`] through the
    /// session `link` of a final-stage job until the returned guard drops.
    /// Dropping it drops the context's clone of `link`, even on unwind, so
    /// the pump serving it sees every link gone.
    #[cfg(feature = "host")]
    pub(crate) fn lend_reports_link(
        &self,
        link: crate::runtime::host::link::SessionLink,
    ) -> ReportsLinkGuard<'_> {
        *self
            .inner
            .reports_link
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(link);
        ReportsLinkGuard(&self.inner)
    }

    /// Get a read-only view of the current task's metadata.
    pub fn task(&self) -> TaskInfo<'_> {
        TaskInfo { inner: &self.inner }
    }

    /// Get a [`ResultSink`] for pushing results back to the daemon.
    pub fn results(&self) -> ResultSink<'_> {
        ResultSink { inner: &self.inner }
    }

    /// Report execution progress (0.0 to 1.0) with a status message.
    ///
    /// Progress updates are streamed to the daemon in real-time and can be
    /// shown in the UI. The `progress` value is clamped to `[0.0, 1.0]`.
    ///
    /// If a result channel is available, a PROGRESS-kind message is sent
    /// over it. Otherwise, just logs the progress.
    ///
    /// Never blocks: the result channel is unbounded.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Channel`] if the result channel's mutex is poisoned
    /// or the runtime has dropped the receiver, and
    /// [`SdkError::Serialization`] if the progress payload cannot be encoded.
    pub fn progress(&self, pct: f64, message: &str) -> Result<()> {
        let clamped = pct.clamp(0.0, 1.0);
        info!(kind = "progress", progress = clamped, %message, "Plugin progress");

        let tx = {
            let guard = lock_or_err(&self.inner.result_tx)?;
            guard.clone()
        };

        if let Some(tx) = tx {
            let progress_data = serde_json::to_vec(&ProgressPayload {
                progress: clamped,
                message,
            })?;

            let msg = TaskResultMessage {
                task_id: self.inner.task_id,
                result_name: String::new(),
                data: progress_data,
                format: ResultFormat::Json,
                is_final: false,
                kind: ResultKind::Progress,
                stash_handle: String::new(),
                stash_format: ResultFormat::Unspecified,
                stash_size: 0,
                artifact: None,
                log: false,
            };

            tx.send(msg)
                .map_err(|e| SdkError::Channel(format!("progress: {e}")))?;
        }

        Ok(())
    }

    /// Publish a custom event ([`Event::Custom`](crate::Event::Custom)) into
    /// the current detonation. All its plugins receive it, and detonation
    /// package rules can react to it. `kind` names the event (e.g.
    /// `window.opened`) and `data` is its payload.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::SessionEventTooLarge`] if the encoded `data` plus
    /// `kind` exceed
    /// [`MAX_SESSION_EVENT_BYTES`],
    /// [`SdkError::InvalidContext`] outside a detonation (a host plugin's
    /// `analyze_artifact` included),
    /// [`SdkError::Session`] if the daemon refuses the event,
    /// [`SdkError::Channel`] if the result channel's mutex is poisoned or the
    /// runtime has dropped the receiver, and [`SdkError::Serialization`] if
    /// `data` cannot be encoded.
    #[cfg_attr(
        not(feature = "host"),
        expect(
            clippy::needless_pass_by_value,
            reason = "host plugins move the payload into the session request"
        )
    )]
    pub fn emit(&self, kind: &str, data: serde_json::Value) -> Result<()> {
        let encoded = serde_json::to_vec(&data)?;
        let bytes = encoded.len().saturating_add(kind.len());
        if bytes > MAX_SESSION_EVENT_BYTES {
            return Err(SdkError::SessionEventTooLarge {
                bytes,
                limit: MAX_SESSION_EVENT_BYTES,
            });
        }
        #[cfg(feature = "host")]
        if let Some(link) = self.link()? {
            let request = malbox_plugin_transport::session::SessionRequest::Emit {
                kind: kind.to_owned(),
                data,
            };
            return link.command(&request);
        }
        let outside = || SdkError::InvalidContext("emit called outside a detonation");
        if self.inner.emit_route == EmitRoute::Refused {
            return Err(outside());
        }
        let tx = {
            let guard = lock_or_err(&self.inner.result_tx)?;
            guard.clone()
        };
        let tx = tx.ok_or_else(outside)?;
        let msg = TaskResultMessage {
            task_id: self.inner.task_id,
            result_name: kind.to_string(),
            data: encoded,
            format: ResultFormat::Json,
            is_final: false,
            kind: ResultKind::SessionEvent,
            stash_handle: String::new(),
            stash_format: ResultFormat::Unspecified,
            stash_size: 0,
            artifact: None,
            log: false,
        };
        tx.send(msg)
            .map_err(|e| SdkError::Channel(format!("session event: {e}")))
    }

    /// Add `<plugin>: <text>` to the detonation timeline. Host plugins only.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::InvalidContext`] outside a host detonation,
    /// [`SdkError::Session`] if the daemon refuses the note, and
    /// [`SdkError::Transport`] if it does not answer.
    pub fn note(&self, text: &str) -> Result<()> {
        #[cfg(feature = "host")]
        if let Some(link) = self.link()? {
            let request = malbox_plugin_transport::session::SessionRequest::Note {
                text: text.to_owned(),
            };
            return link.command(&request);
        }
        let _ = text;
        Err(SdkError::InvalidContext(
            "note is only available to host plugins during a detonation",
        ))
    }

    /// Merge `{key: value}` into the task-wide shared data. Arrays are
    /// unioned with the existing value; anything else overwrites it.
    ///
    /// # Errors
    ///
    /// Fails like [`ResultSink::push`] when the result cannot be delivered.
    pub fn shared_put(&self, key: &str, value: serde_json::Value) -> Result<()> {
        let mut obj = serde_json::Map::new();
        obj.insert(key.to_string(), value);
        self.results().push(PluginResult::Json {
            name: SHARED_RESULT_NAME.to_string(),
            data: serde_json::to_vec(&obj)?,
        })
    }

    /// Ask the daemon to skip this artifact's later stages.
    ///
    /// # Errors
    ///
    /// Fails like [`ResultSink::push`] when the result cannot be delivered.
    pub fn drop_artifact(&self) -> Result<()> {
        self.results().push(PluginResult::Json {
            name: DROP_RESULT_NAME.to_string(),
            data: b"{}".to_vec(),
        })
    }

    /// Emit a warning via `tracing` at the WARN level.
    ///
    /// For guest plugins, warnings are captured by the [`LogBus`](crate::log::LogBus)
    /// and streamed to the daemon. They appear in the log stream, not in the
    /// task report - use [`ResultSink::push`] for structured results.
    ///
    /// # Errors
    ///
    /// Never fails; the `Result` is kept for API stability.
    pub fn warn(&self, message: &str) -> Result<()> {
        warn!(kind = "warning", %message, "Plugin warning");
        Ok(())
    }

    /// Mark a file path as already handled so auto-collection skips it.
    ///
    /// Call this when your plugin reads a file from the artifacts directory
    /// and sends its own processed version as a result. Without this, the
    /// auto-collector would send the raw file as a duplicate.
    pub fn mark_collected(&self, path: impl AsRef<Path>) {
        if let Ok(canonical) = std::fs::canonicalize(path.as_ref())
            && let Ok(mut guard) = self.inner.claimed_paths.lock()
        {
            guard.insert(canonical);
        }
    }

    /// Close the result channel, preventing further pushes.
    ///
    /// Called by the runtime after `on_stop` to signal end-of-task.
    #[cfg_attr(
        not(any(test, feature = "host")),
        expect(dead_code, reason = "only the host runtimes close the channel")
    )]
    pub(crate) fn close_result_channel(&self) {
        if let Ok(mut guard) = self.inner.result_tx.lock() {
            *guard = None;
        }
    }

    /// Return a snapshot of all claimed file paths.
    ///
    /// Used internally by auto-collection to determine which files
    /// have already been explicitly sent or marked.
    #[cfg(feature = "guest")]
    pub(crate) fn claimed_paths(&self) -> HashSet<PathBuf> {
        self.inner
            .claimed_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Read-only view of task metadata: the task ID, sample file path, and
/// key-value configuration submitted with the task.
pub struct TaskInfo<'a> {
    inner: &'a ContextInner,
}

impl std::fmt::Debug for TaskInfo<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskInfo")
            .field("id", &self.inner.task_id)
            .field("sample_path", &self.inner.sample_path)
            .finish_non_exhaustive()
    }
}

impl TaskInfo<'_> {
    /// The task's numeric identifier, unique within a single daemon run.
    pub fn id(&self) -> i32 {
        self.inner.task_id
    }

    /// Path to the sample file on disk.
    pub fn sample_path(&self) -> &Path {
        &self.inner.sample_path
    }

    /// Read the entire sample file into memory. Be mindful of large samples.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Io`] if the sample file cannot be read.
    pub fn sample_bytes(&self) -> Result<Vec<u8>> {
        std::fs::read(&self.inner.sample_path).map_err(SdkError::Io)
    }

    /// The full key-value configuration map submitted with the task.
    pub fn config(&self) -> &HashMap<String, String> {
        &self.inner.config
    }

    /// Look up a single value from the task configuration. Returns `None`
    /// if the key is not present.
    pub fn config_value(&self, key: &str) -> Option<&str> {
        self.inner.config.get(key).map(String::as_str)
    }

    /// The orchestrator job id, when run by the daemon.
    pub fn job_id(&self) -> Option<i64> {
        self.job_value(job_key!(job_config::JOB_ID))?.parse().ok()
    }

    /// The artifact this job analyses. `None` unless the daemon sent
    /// `malbox.artifact_id`.
    pub fn artifact(&self) -> Option<ArtifactInfo> {
        let id = self
            .job_value(job_key!(job_config::ARTIFACT_ID))?
            .parse()
            .ok()?;
        let get = |k: JobKey| self.job_value(k).unwrap_or_default().to_string();
        Some(ArtifactInfo {
            id,
            sha256: get(job_key!(job_config::ARTIFACT_SHA256)),
            artifact_type: get(job_key!(job_config::ARTIFACT_TYPE)),
            name: get(job_key!(job_config::ARTIFACT_NAME)),
            depth: self
                .job_value(job_key!(job_config::ARTIFACT_DEPTH))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
        })
    }

    /// Whether the submitter asked for a deep scan.
    pub fn deep_scan(&self) -> bool {
        self.job_value(job_key!(job_config::DEEP_SCAN)) == Some("true")
    }

    /// Largest artifact size in bytes the daemon analyses. A daemon-provided
    /// limit; `None` outside the daemon.
    pub fn max_file_size(&self) -> Option<u64> {
        self.job_value(job_key!(job_config::MAX_FILE_SIZE))?
            .parse()
            .ok()
    }

    /// Bytes this task may still store. A daemon-provided limit; `None`
    /// outside the daemon.
    pub fn remaining_bytes(&self) -> Option<u64> {
        self.job_value(job_key!(job_config::REMAINING_BYTES))?
            .parse()
            .ok()
    }

    /// Ancestors of the current artifact, root first.
    pub fn ancestry(&self) -> Vec<AncestryEntry> {
        self.json_value(job_key!(job_config::ANCESTRY))
    }

    /// Task-wide shared data written by earlier plugins.
    pub fn shared(&self) -> serde_json::Map<String, serde_json::Value> {
        self.json_value(job_key!(job_config::SHARED))
    }

    /// Indicators reported earlier for this artifact and its ancestors.
    ///
    /// Entries this SDK version cannot parse (e.g. a kind added in a newer
    /// version) are skipped individually with a warning.
    pub fn indicators(&self) -> Vec<crate::report::Indicator> {
        let raw: Vec<serde_json::Value> = self.json_value(job_key!(job_config::INDICATORS));
        raw.into_iter()
            .filter_map(|v| {
                serde_json::from_value(v)
                    .inspect_err(|e| warn!(error = %e, "skipping unparseable upstream indicator"))
                    .ok()
            })
            .collect()
    }

    /// Resolved plugin parameters (manifest defaults plus submission overrides).
    pub fn params(&self) -> serde_json::Map<String, serde_json::Value> {
        self.json_value(job_key!(job_config::PARAMS))
    }

    /// Resolved plugin parameters decoded into `T`.
    ///
    /// A context without parameters decodes from `{}`, so `T` should give
    /// every field a serde default to run outside a task.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Serialization`] if the parameters are not valid
    /// JSON or do not match `T`.
    pub fn parse_params<T: DeserializeOwned>(&self) -> Result<T> {
        let raw = self.job_value(job_key!(job_config::PARAMS)).unwrap_or("{}");
        Ok(serde_json::from_str(raw)?)
    }

    /// Whether the daemon lets this job read the task's reports: a
    /// final-stage job.
    #[cfg(feature = "host")]
    pub(crate) fn reads_reports(&self) -> bool {
        self.job_value(job_key!(job_config::REPORTS)) == Some("true")
    }

    /// Every report of this task from the stages before `final`, ordered by
    /// artifact then plugin; final-stage plugins only. Fetch a report's
    /// content with [`report`](Self::report).
    ///
    /// # Errors
    ///
    /// [`SdkError::InvalidContext`] outside a final-stage job;
    /// [`SdkError::Session`] when the daemon refuses or fails the request.
    pub fn report_index(&self) -> Result<Vec<crate::report::ReportEntry>> {
        #[cfg(feature = "host")]
        {
            use malbox_plugin_transport::session::{SessionRequest, SessionResponse};
            match self
                .reports_link()?
                .call(&SessionRequest::ReportIndex, crate::detonation::CALL_SLACK)?
            {
                SessionResponse::ReportIndex { entries } => Ok(entries),
                _ => Err(crate::detonation::unexpected()),
            }
        }
        #[cfg(not(feature = "host"))]
        Err(no_reports())
    }

    /// The full report `id` from [`report_index`](Self::report_index).
    ///
    /// # Errors
    ///
    /// As [`report_json`](Self::report_json); [`SdkError::Serialization`]
    /// when the stored report does not decode as this SDK's
    /// [`Report`](crate::report::Report).
    pub fn report(&self, id: i32) -> Result<crate::report::Report> {
        Ok(serde_json::from_str(&self.report_json(id)?)?)
    }

    /// The full report `id` from [`report_index`](Self::report_index), as
    /// the stored JSON text. Unlike [`report`](Self::report) it keeps fields
    /// this SDK does not know.
    ///
    /// # Errors
    ///
    /// [`SdkError::InvalidContext`] outside a final-stage job;
    /// [`SdkError::Session`] when `id` is not in the index or the daemon
    /// fails the request.
    pub fn report_json(&self, id: i32) -> Result<String> {
        #[cfg(feature = "host")]
        {
            use malbox_plugin_transport::session::{SessionRequest, SessionResponse};
            match self.reports_link()?.call(
                &SessionRequest::Report { id },
                crate::detonation::CALL_SLACK,
            )? {
                SessionResponse::Report { report } => Ok(report),
                _ => Err(crate::detonation::unexpected()),
            }
        }
        #[cfg(not(feature = "host"))]
        {
            let _ = id;
            Err(no_reports())
        }
    }

    /// The report link of a running final-stage job.
    #[cfg(feature = "host")]
    fn reports_link(&self) -> Result<crate::runtime::host::link::SessionLink> {
        lock_or_err(&self.inner.reports_link)?
            .clone()
            .ok_or_else(no_reports)
    }

    /// The value of a daemon-owned key.
    fn job_value(&self, key: JobKey) -> Option<&str> {
        key.get(&self.inner.config)
    }

    fn json_value<T: DeserializeOwned + Default>(&self, key: JobKey) -> T {
        let Some(raw) = self.job_value(key) else {
            return T::default();
        };
        serde_json::from_str(raw).unwrap_or_else(|e| {
            warn!(?key, error = %e, "invalid JSON in job config");
            T::default()
        })
    }
}

/// Clears a context's report link on drop; see [`Context::lend_reports_link`].
#[cfg(feature = "host")]
pub(crate) struct ReportsLinkGuard<'a>(&'a ContextInner);

#[cfg(feature = "host")]
impl Drop for ReportsLinkGuard<'_> {
    fn drop(&mut self) {
        // Assigning `None` leaves the slot consistent whatever a panicking
        // holder did, so a poisoned lock is safe to reuse.
        *self
            .0
            .reports_link
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

fn no_reports() -> SdkError {
    SdkError::InvalidContext("reports are only available to final-stage plugins")
}

/// The artifact a job analyses.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct ArtifactInfo {
    /// Database id of the artifact.
    pub id: i64,
    /// Hex SHA-256 of the artifact's content.
    pub sha256: String,
    /// Detected artifact type.
    pub artifact_type: String,
    /// File name the artifact was submitted or pushed under.
    pub name: String,
    /// Distance from the submitted sample (the root is 0).
    pub depth: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn noop_emitter() -> Arc<dyn TransportEmitter + Send + Sync> {
        Arc::new(())
    }

    #[test]
    fn context_is_clone() {
        let ctx = Context::test_new(noop_emitter());
        let ctx2 = ctx.clone();
        assert_eq!(ctx.task().id(), ctx2.task().id());
    }

    #[test]
    fn context_progress_clamps_values() {
        let ctx = Context::test_new(noop_emitter());

        assert!(ctx.progress(-0.5, "negative").is_ok());
        assert!(ctx.progress(1.5, "over").is_ok());
        assert!(ctx.progress(0.5, "normal").is_ok());
    }

    #[test]
    fn context_warn_succeeds() {
        let ctx = Context::test_new(noop_emitter());
        assert!(ctx.warn("test warning").is_ok());
    }

    #[test]
    fn emit_and_note_outside_a_detonation_are_refused() {
        let ctx = Context::test_new(noop_emitter());
        assert!(matches!(
            ctx.emit("k", serde_json::Value::Null),
            Err(SdkError::InvalidContext("emit called outside a detonation"))
        ));
        // A host analyze task has a result channel but no detonation: the
        // event must be refused, not queued and dropped by the runtime.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let analyze = Context::new(
            1,
            PathBuf::from("/tmp/s.bin"),
            HashMap::new(),
            noop_emitter(),
            Some(tx),
            #[cfg(feature = "rpc")]
            None,
        );
        assert!(matches!(
            analyze.emit("k", serde_json::Value::Null),
            Err(SdkError::InvalidContext("emit called outside a detonation"))
        ));
        assert!(rx.try_recv().is_err(), "refused event not queued");
        // A guest task whose stream has closed is outside its detonation too.
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let guest = Context::guest_task(
            1,
            PathBuf::new(),
            HashMap::new(),
            noop_emitter(),
            tx,
            #[cfg(feature = "rpc")]
            None,
        );
        guest.close_result_channel();
        drop(rx);
        assert!(matches!(
            guest.emit("k", serde_json::Value::Null),
            Err(SdkError::InvalidContext("emit called outside a detonation"))
        ));
        assert!(matches!(
            ctx.note("hi"),
            Err(SdkError::InvalidContext(
                "note is only available to host plugins during a detonation"
            ))
        ));
    }

    fn params_ctx(params: Option<&str>) -> Context {
        let config = params
            .map_or_default(|p| HashMap::from([(job_config::PARAMS.to_string(), p.to_string())]));
        Context::new(
            1,
            PathBuf::new(),
            config,
            noop_emitter(),
            None,
            #[cfg(feature = "rpc")]
            None,
        )
    }

    #[derive(Debug, PartialEq, serde::Deserialize)]
    struct AllKinds {
        enabled: bool,
        limit: i64,
        label: String,
        items: Vec<String>,
    }

    #[test]
    fn task_params_decode_every_kind() {
        let ctx = params_ctx(Some(
            r#"{"enabled":false,"limit":-7,"label":"say \"hi\"\n","items":["a","b\\c"]}"#,
        ));
        assert_eq!(
            ctx.task().parse_params::<AllKinds>().unwrap(),
            AllKinds {
                enabled: false,
                limit: -7,
                label: "say \"hi\"\n".into(),
                items: vec!["a".into(), "b\\c".into()],
            }
        );
        assert_eq!(ctx.task().params()["limit"], serde_json::json!(-7));
    }

    #[test]
    fn task_params_absent_decode_from_an_empty_object() {
        #[derive(Debug, PartialEq, serde::Deserialize)]
        #[serde(default)]
        struct Opts {
            show: bool,
        }
        impl Default for Opts {
            fn default() -> Self {
                Self { show: true }
            }
        }
        let ctx = params_ctx(None);
        assert!(ctx.task().params().is_empty());
        assert_eq!(
            ctx.task().parse_params::<Opts>().unwrap(),
            Opts { show: true }
        );
        assert!(matches!(
            ctx.task().parse_params::<AllKinds>(),
            Err(SdkError::Serialization(_))
        ));
    }

    #[test]
    fn task_params_malformed_is_tolerant_only_for_the_map() {
        let ctx = params_ctx(Some("{not json"));
        assert!(ctx.task().params().is_empty());
        assert!(matches!(
            ctx.task().parse_params::<serde_json::Value>(),
            Err(SdkError::Serialization(_))
        ));
        let mistyped = params_ctx(Some(
            r#"{"enabled":"false","limit":1,"label":"","items":[]}"#,
        ));
        assert!(matches!(
            mistyped.task().parse_params::<AllKinds>(),
            Err(SdkError::Serialization(_))
        ));
    }

    #[test]
    fn task_params_are_per_task() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let config = |p: &str| HashMap::from([(job_config::PARAMS.to_string(), p.to_string())]);
        let a = Context::guest_task(
            1,
            PathBuf::new(),
            config(r#"{"enabled":true}"#),
            noop_emitter(),
            tx.clone(),
            #[cfg(feature = "rpc")]
            None,
        );
        let b = Context::guest_task(
            2,
            PathBuf::new(),
            config(r#"{"enabled":false}"#),
            noop_emitter(),
            tx,
            #[cfg(feature = "rpc")]
            None,
        );
        assert_eq!(a.task().params()["enabled"], serde_json::json!(true));
        assert_eq!(b.task().params()["enabled"], serde_json::json!(false));
    }

    #[test]
    fn task_info_accessors_work() {
        let mut config = HashMap::new();
        config.insert("k".to_string(), "v".to_string());
        let ctx = Context::new(
            7,
            PathBuf::from("/tmp/s.bin"),
            config,
            noop_emitter(),
            None,
            #[cfg(feature = "rpc")]
            None,
        );
        assert_eq!(ctx.task().id(), 7);
        assert_eq!(ctx.task().sample_path(), Path::new("/tmp/s.bin"));
        assert_eq!(ctx.task().config().get("k"), Some(&"v".to_string()));
        assert_eq!(ctx.task().config_value("k"), Some("v"));
        assert_eq!(ctx.task().config_value("missing"), None);
    }

    #[test]
    fn task_limits_parse_daemon_keys() {
        let ctx_with = |pairs: &[(&str, &str)]| {
            let config = pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            Context::new(
                1,
                PathBuf::from("/tmp/s.bin"),
                config,
                noop_emitter(),
                None,
                #[cfg(feature = "rpc")]
                None,
            )
        };
        let ctx = ctx_with(&[
            (job_config::MAX_FILE_SIZE, "1048576"),
            (job_config::REMAINING_BYTES, "4096"),
        ]);
        assert_eq!(ctx.task().max_file_size(), Some(1_048_576));
        assert_eq!(ctx.task().remaining_bytes(), Some(4096));
        let ctx = ctx_with(&[]);
        assert_eq!(ctx.task().max_file_size(), None);
        assert_eq!(ctx.task().remaining_bytes(), None);
    }

    #[test]
    fn emit_over_the_limit_is_refused() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let ctx = Context::guest_task(
            1,
            PathBuf::from("/tmp/s.bin"),
            HashMap::new(),
            noop_emitter(),
            tx,
            #[cfg(feature = "rpc")]
            None,
        );
        // The JSON string adds two quote bytes; the kind takes one more.
        let fits = "x".repeat(MAX_SESSION_EVENT_BYTES - 3);
        ctx.emit("k", serde_json::Value::String(fits))
            .expect("event at the limit");
        let sent = rx.try_recv().expect("event sent");
        assert_eq!(
            sent.data.len() + sent.result_name.len(),
            MAX_SESSION_EVENT_BYTES
        );

        let over = "x".repeat(MAX_SESSION_EVENT_BYTES - 2);
        let err = ctx
            .emit("k", serde_json::Value::String(over))
            .expect_err("event over the limit");
        assert!(matches!(
            err,
            SdkError::SessionEventTooLarge {
                bytes,
                limit: MAX_SESSION_EVENT_BYTES,
            } if bytes == MAX_SESSION_EVENT_BYTES + 1
        ));
        assert!(rx.try_recv().is_err(), "oversized event not sent");
    }

    #[test]
    fn indicators_skip_only_unparseable_entries() {
        let mut config = HashMap::new();
        config.insert(
            job_config::INDICATORS.to_string(),
            r#"[{"kind":"hash.sha256","value":"abc"},{"kind":"future.kind","value":"x"}]"#
                .to_string(),
        );
        let ctx = Context::new(
            1,
            PathBuf::from("/tmp/s.bin"),
            config,
            noop_emitter(),
            None,
            #[cfg(feature = "rpc")]
            None,
        );
        assert_eq!(
            ctx.task().indicators(),
            vec![crate::report::Indicator::new(
                crate::report::IndicatorKind::HashSha256,
                "abc"
            )]
        );
    }

    #[test]
    fn ancestry_keeps_root_and_unfamiliar_relations() {
        let mut config = HashMap::new();
        config.insert(
            job_config::ANCESTRY.to_string(),
            r#"[{"sha256":"aa","artifact_type":"pe","relation":"root"},
                {"sha256":"bb","artifact_type":"zip","relation":"teleported"}]"#
                .to_string(),
        );
        let ctx = Context::new(
            1,
            PathBuf::from("/tmp/s.bin"),
            config,
            noop_emitter(),
            None,
            #[cfg(feature = "rpc")]
            None,
        );
        assert_eq!(
            ctx.task().ancestry(),
            [
                AncestryEntry::new("aa".to_owned(), "pe".to_owned(), "root".to_owned()),
                AncestryEntry::new("bb".to_owned(), "zip".to_owned(), "teleported".to_owned()),
            ]
        );
    }
}
