//! Per-run host state and the `malbox:plugin/host` imports.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use malbox_plugin_core::DROP_RESULT_NAME;
use malbox_plugin_core::artifact::{ArtifactMeta, ArtifactRelation};
use malbox_plugin_core::failure::FailureCode;
use tracing::warn;
use wasmtime::ResourceLimiter;
use wasmtime::component::ResourceTable;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use crate::bindings::malbox::plugin::host::{
    self, HttpError, LogLevel, Relation, Request, Response,
};
use crate::http::{self, Secrets};
use crate::runtime::{HTTP_TIMEOUT, Shared};
use crate::{Grants, Output, OutputLimits};
use malbox_plugin_core::report::{ReportError, ReportReader};

/// Characters of one log line the host keeps.
const MAX_LOG_CHARS: usize = 4096;
/// Log lines one run may write.
const MAX_LOG_LINES: u32 = 1000;
/// Bytes of a progress message the host keeps.
const MAX_PROGRESS_BYTES: usize = 1024;
/// Largest `sample-read` chunk.
const MAX_SAMPLE_CHUNK: u32 = 8 << 20;
/// Largest key/value key, in bytes.
const MAX_KV_KEY: usize = 256;
/// Largest key/value value, in bytes.
const MAX_KV_VALUE: usize = 1 << 20;
/// Core instances one run may create (the plugin's modules and adapters).
const MAX_INSTANCES: usize = 64;
/// Linear memories one run may create.
const MAX_MEMORIES: usize = 64;
/// Tables one run may create.
const MAX_TABLES: usize = 256;
/// Elements of every table of one run together (each costs a pointer).
const MAX_TABLE_ELEMENTS: usize = 1 << 20;

/// Why the host refused or failed a call of the guest, with the code of a run
/// that fails because of it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HostError {
    code: FailureCode,
    pub(crate) reason: String,
}

impl HostError {
    fn new(code: FailureCode, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }

    /// The plugin called the host wrongly, or the host itself failed.
    pub(crate) fn plugin(reason: impl Into<String>) -> Self {
        Self::new(FailureCode::PluginError, reason)
    }

    /// A secret or capability the plugin needs is not set up.
    pub(crate) fn configuration(reason: impl Into<String>) -> Self {
        Self::new(FailureCode::Configuration, reason)
    }

    /// A limit of the host is reached.
    pub(crate) fn limit(reason: impl Into<String>) -> Self {
        Self::new(FailureCode::ResourceLimit, reason)
    }

    /// A service behind the call did not answer.
    pub(crate) fn unavailable(reason: impl Into<String>) -> Self {
        Self::new(FailureCode::Unavailable, reason)
    }

    /// The job's time ran out during the call.
    fn deadline() -> Self {
        Self::new(FailureCode::ToolTimeout, "job deadline reached")
    }
}

impl From<ReportError> for HostError {
    fn from(e: ReportError) -> Self {
        match e {
            ReportError::Failed(reason) => Self::unavailable(reason),
            other => Self::plugin(other.to_string()),
        }
    }
}

/// A resource limit of the run trapped the guest.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct LimitReached(String);

/// Bounds one run's resources in total, across every core instance of the
/// component: per-memory limits alone would multiply with the instance
/// count, which the component chooses.
pub(crate) struct RunLimits {
    memory_left: usize,
    table_elements_left: usize,
    memory_limit: usize,
}

impl RunLimits {
    /// Limits for a run granted `memory` bytes of linear memory in total.
    pub(crate) fn new(memory: usize) -> Self {
        Self {
            memory_left: memory,
            table_elements_left: MAX_TABLE_ELEMENTS,
            memory_limit: memory,
        }
    }
}

impl ResourceLimiter for RunLimits {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let delta = desired.saturating_sub(current);
        if delta > self.memory_left {
            let limit = self.memory_limit >> 20;
            return Err(LimitReached(format!("memory limit of {limit} MiB reached")).into());
        }
        self.memory_left -= delta;
        Ok(true)
    }

    fn memory_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        Err(error)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let delta = desired.saturating_sub(current);
        if delta > self.table_elements_left {
            return Err(LimitReached(format!(
                "table limit of {MAX_TABLE_ELEMENTS} elements reached"
            ))
            .into());
        }
        self.table_elements_left -= delta;
        Ok(true)
    }

    fn table_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        Err(error)
    }

    fn instances(&self) -> usize {
        MAX_INSTANCES
    }

    fn tables(&self) -> usize {
        MAX_TABLES
    }

    fn memories(&self) -> usize {
        MAX_MEMORIES
    }
}

/// Everything a store holds for one run.
pub(crate) struct State {
    wasi: WasiCtx,
    table: ResourceTable,
    pub(crate) limits: RunLimits,
    pub(crate) run: RunState,
}

impl State {
    pub(crate) fn new(limits: RunLimits, run: RunState) -> Self {
        let wasi = WasiCtx::builder()
            .allow_tcp(false)
            .allow_udp(false)
            .allow_ip_name_lookup(false)
            .build();
        Self {
            wasi,
            table: ResourceTable::new(),
            limits,
            run,
        }
    }
}

impl WasiView for State {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

/// The run's context and what the guest produced so far.
pub(crate) struct RunState {
    pub(crate) plugin: String,
    pub(crate) task_id: i32,
    pub(crate) grants: Grants,
    pub(crate) secrets: Secrets,
    pub(crate) shared: Arc<Shared>,
    pub(crate) handle: tokio::runtime::Handle,
    pub(crate) deadline: Instant,
    pub(crate) progress: Option<Arc<dyn Fn(f64, String) + Send + Sync>>,
    /// Reads the task's reports; `None` outside task connectors.
    pub(crate) reports: Option<Arc<dyn ReportReader>>,
    pub(crate) limits: OutputLimits,
    /// Analysed artifacts the job may still emit.
    pub(crate) max_artifacts: usize,
    pub(crate) sample_path: PathBuf,
    pub(crate) sample: Option<File>,
    pub(crate) outputs: Vec<Output>,
    pub(crate) total_bytes: u64,
    pub(crate) analysed: usize,
    pub(crate) log_lines: u32,
    /// The latest failure whose code is known, with its message: a host call
    /// that failed, or what the guest passed to `failure-code`.
    pub(crate) failure: Option<(FailureCode, String)>,
}

impl RunState {
    /// Account for an output of `len` bytes, or say which limit it breaks.
    pub(crate) fn admit(&mut self, len: usize) -> Result<(), String> {
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        if self.outputs.len() >= self.limits.max_outputs {
            return Err(format!(
                "output limit reached: at most {} outputs per job",
                self.limits.max_outputs
            ));
        }
        if len > self.limits.max_output_bytes {
            return Err(format!(
                "output of {len} bytes exceeds the {} byte limit",
                self.limits.max_output_bytes
            ));
        }
        let total = self.total_bytes.saturating_add(len);
        if total > self.limits.max_task_bytes {
            return Err(format!(
                "outputs exceed the {} byte limit per job",
                self.limits.max_task_bytes
            ));
        }
        self.total_bytes = total;
        Ok(())
    }

    /// Hand a failed host call to the guest as its reason, remembering the
    /// code in case the guest fails the run with it.
    fn explain(&mut self, e: HostError) -> String {
        self.failure = Some((e.code, e.reason.clone()));
        e.reason
    }

    /// The code of a run that returned `failed(message)`.
    pub(crate) fn failure_code(&self, message: &str) -> FailureCode {
        match &self.failure {
            Some((code, known)) if known == message => *code,
            _ => FailureCode::PluginError,
        }
    }

    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Run `future` on the host runtime; `None` once the job's deadline
    /// passes first. Epoch interruption does not reach into host calls, so
    /// every blocking host call goes through this.
    fn until_deadline<F: Future>(&self, future: F) -> Option<F::Output> {
        let remaining = self.remaining();
        self.handle
            .block_on(async { tokio::time::timeout(remaining, future).await.ok() })
    }

    /// Up to `len` bytes of the sample at `offset`.
    fn sample_read(&mut self, offset: u64, len: u32) -> Result<Vec<u8>, HostError> {
        if !self.grants.sample {
            return Err(HostError::configuration(
                "sample access not granted: set [capabilities] sample = true",
            ));
        }
        let file = match &self.sample {
            Some(file) => file,
            None => self.sample.insert(
                File::open(&self.sample_path)
                    .map_err(|e| HostError::plugin(format!("opening sample: {e}")))?,
            ),
        };
        let len = usize::try_from(len.min(MAX_SAMPLE_CHUNK)).unwrap_or(0);
        let mut buf = vec![0; len];
        let mut filled = 0;
        while filled < len {
            let at = offset.saturating_add(u64::try_from(filled).unwrap_or(u64::MAX));
            match file.read_at(&mut buf[filled..], at) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(HostError::plugin(format!("reading sample: {e}"))),
            }
        }
        buf.truncate(filled);
        Ok(buf)
    }

    /// Queue an emitted artifact.
    fn emit(&mut self, name: String, data: Vec<u8>, meta: ArtifactMeta) -> Result<(), HostError> {
        if meta.analyze && self.analysed >= self.max_artifacts {
            return Err(HostError::limit(format!(
                "artifact limit reached: this job may emit at most {} analysed artifacts",
                self.max_artifacts
            )));
        }
        self.admit(data.len()).map_err(HostError::limit)?;
        if meta.analyze {
            self.analysed += 1;
        }
        self.outputs.push(Output {
            name,
            data,
            json: false,
            artifact: Some(meta),
        });
        Ok(())
    }

    /// The live value of `key`.
    fn kv_get(&self, key: &str) -> Result<Option<Vec<u8>>, HostError> {
        check_key(key)?;
        self.until_deadline(self.shared.store.kv_get(&self.plugin, key))
            .ok_or_else(HostError::deadline)?
            .map_err(|e| HostError::unavailable(format!("key/value store: {e}")))
    }

    /// Store `value` under `key` for `ttl_secs`.
    fn kv_put(&self, key: &str, value: &[u8], ttl_secs: Option<u32>) -> Result<(), HostError> {
        check_key(key)?;
        if value.len() > MAX_KV_VALUE {
            return Err(HostError::limit(format!(
                "value larger than {MAX_KV_VALUE} bytes"
            )));
        }
        let ttl = ttl_secs.map(|s| Duration::from_secs(u64::from(s)));
        let stored = self
            .until_deadline(self.shared.store.kv_put(&self.plugin, key, value, ttl))
            .ok_or_else(HostError::deadline)?
            .map_err(|e| HostError::unavailable(format!("key/value store: {e}")))?;
        if stored {
            Ok(())
        } else {
            Err(HostError::limit("key/value store full"))
        }
    }

    /// The reader of the task's reports.
    fn reports(&self) -> Result<&dyn ReportReader, HostError> {
        self.reports
            .as_deref()
            .ok_or_else(|| HostError::plugin("reports are only available to task connectors"))
    }

    /// The report index as JSON.
    fn report_index(&self) -> Result<String, HostError> {
        let entries = self
            .until_deadline(self.reports()?.index())
            .ok_or_else(HostError::deadline)??;
        serde_json::to_string(&entries).map_err(|e| HostError::plugin(e.to_string()))
    }

    /// Report `id` as JSON.
    fn report(&self, id: i32) -> Result<String, HostError> {
        Ok(self
            .until_deadline(self.reports()?.report(id))
            .ok_or_else(HostError::deadline)??)
    }
}

/// Refuse a key/value key over [`MAX_KV_KEY`] bytes.
fn check_key(key: &str) -> Result<(), HostError> {
    if key.len() > MAX_KV_KEY {
        return Err(HostError::plugin(format!(
            "key longer than {MAX_KV_KEY} bytes"
        )));
    }
    Ok(())
}

/// `text` cut to at most `max` bytes on a character boundary.
fn truncate_bytes(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

fn relation(relation: Relation) -> ArtifactRelation {
    match relation {
        Relation::Extracted => ArtifactRelation::Extracted,
        Relation::Dropped => ArtifactRelation::Dropped,
        Relation::Unpacked => ArtifactRelation::Unpacked,
        Relation::Memdump => ArtifactRelation::Memdump,
        Relation::Downloaded => ArtifactRelation::Downloaded,
        Relation::Pcap => ArtifactRelation::Pcap,
        Relation::Output => ArtifactRelation::Output,
    }
}

/// The `types` interface holds only types.
impl crate::bindings::malbox::plugin::types::Host for State {}

/// The `connector-types` interface holds only types.
impl crate::bindings::connector::malbox::plugin::connector_types::Host for State {}

impl host::Host for State {
    fn log(&mut self, level: LogLevel, message: String) {
        let run = &mut self.run;
        if run.log_lines > MAX_LOG_LINES {
            return;
        }
        run.log_lines += 1;
        if run.log_lines > MAX_LOG_LINES {
            warn!(target: "malbox::plugin::wasm", plugin = %run.plugin, task_id = run.task_id, "log line limit reached; further plugin logs are dropped");
            return;
        }
        let line: String = run
            .secrets
            .redact(&message)
            .chars()
            .filter(|c| *c == '\t' || !c.is_control())
            .take(MAX_LOG_CHARS)
            .collect();
        let (plugin, task_id) = (&run.plugin, run.task_id);
        match level {
            LogLevel::Debug => {
                tracing::debug!(target: "malbox::plugin::wasm", plugin = %plugin, task_id, "{line}");
            }
            LogLevel::Info => {
                tracing::info!(target: "malbox::plugin::wasm", plugin = %plugin, task_id, "{line}");
            }
            LogLevel::Warn => {
                tracing::warn!(target: "malbox::plugin::wasm", plugin = %plugin, task_id, "{line}");
            }
            LogLevel::Error => {
                tracing::error!(target: "malbox::plugin::wasm", plugin = %plugin, task_id, "{line}");
            }
        }
    }

    fn progress(&mut self, fraction: f64, message: String) {
        if let Some(progress) = &self.run.progress {
            let message = self.run.secrets.redact(&message);
            progress(fraction, truncate_bytes(message, MAX_PROGRESS_BYTES));
        }
    }

    fn sample_read(&mut self, offset: u64, len: u32) -> Result<Vec<u8>, String> {
        let run = &mut self.run;
        run.sample_read(offset, len).map_err(|e| run.explain(e))
    }

    fn emit_artifact(
        &mut self,
        name: String,
        data: Vec<u8>,
        relation_kind: Relation,
        analyze: bool,
    ) -> Result<(), String> {
        let run = &mut self.run;
        let meta = ArtifactMeta {
            relation: relation(relation_kind),
            analyze,
            allow_dynamic_recursion: false,
        };
        run.emit(name, data, meta).map_err(|e| run.explain(e))
    }

    fn drop_artifact(&mut self) {
        let run = &mut self.run;
        if run.outputs.iter().any(|o| o.name == DROP_RESULT_NAME) {
            return;
        }
        run.outputs.push(Output {
            name: DROP_RESULT_NAME.to_owned(),
            data: b"{}".to_vec(),
            json: true,
            artifact: None,
        });
    }

    fn http(&mut self, req: Request) -> Result<Response, HttpError> {
        let run = &mut self.run;
        let prepared = http::prepare(req, &run.grants.egress, &run.secrets, &run.shared.redirect)
            .map_err(|e| HttpError::Denied(run.explain(e)))?;
        if !run.grants.rate.is_empty() {
            let store = &run.shared.store;
            let acquired = run
                .until_deadline(store.rate_acquire(&run.plugin, &run.grants.rate))
                .ok_or_else(HostError::deadline)
                .and_then(|acquired| {
                    acquired.map_err(|e| HostError::unavailable(format!("rate limit store: {e}")))
                });
            match acquired {
                Ok(None) => {}
                Ok(Some(secs)) => return Err(HttpError::Quota(secs)),
                Err(e) => return Err(HttpError::Network(run.explain(e))),
            }
        }
        let timeout = HTTP_TIMEOUT.min(run.remaining());
        run.until_deadline(http::send(
            &run.shared.client,
            prepared,
            timeout,
            &run.secrets,
        ))
        .unwrap_or_else(|| Err(HostError::deadline()))
        .map_err(|e| HttpError::Network(run.explain(e)))
    }

    fn kv_get(&mut self, key: String) -> Result<Option<Vec<u8>>, String> {
        let run = &mut self.run;
        run.kv_get(&key).map_err(|e| run.explain(e))
    }

    fn kv_put(&mut self, key: String, value: Vec<u8>, ttl_secs: Option<u32>) -> Result<(), String> {
        let run = &mut self.run;
        run.kv_put(&key, &value, ttl_secs)
            .map_err(|e| run.explain(e))
    }

    fn report_index(&mut self) -> Result<String, String> {
        let run = &mut self.run;
        run.report_index().map_err(|e| run.explain(e))
    }

    fn report_get(&mut self, id: i32) -> Result<String, String> {
        let run = &mut self.run;
        run.report(id).map_err(|e| run.explain(e))
    }

    fn failure_code(&mut self, code: String, message: String) {
        self.run.failure = Some((FailureCode::from_wire(&code), message));
    }
}

#[cfg(test)]
mod tests {
    use super::truncate_bytes;

    #[test]
    fn truncation_keeps_whole_characters() {
        assert_eq!(truncate_bytes("héllo".to_owned(), 2), "h");
        assert_eq!(truncate_bytes("abc".to_owned(), 5), "abc");
    }
}
