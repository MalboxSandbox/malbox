//! Per-run host state and the `malbox:plugin/host` imports.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use malbox_plugin_core::DROP_RESULT_NAME;
use malbox_plugin_core::artifact::{ArtifactMeta, ArtifactRelation};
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
use malbox_plugin_core::report::ReportReader;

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
            wasmtime::bail!("memory limit of {} MiB reached", self.memory_limit >> 20);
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
            wasmtime::bail!("table limit of {MAX_TABLE_ELEMENTS} elements reached");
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

/// Why a run without a report reader cannot read reports.
fn no_reports() -> String {
    "reports are only available to task connectors".to_owned()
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
        if !run.grants.sample {
            return Err("sample access not granted: set [capabilities] sample = true".to_owned());
        }
        if run.sample.is_none() {
            run.sample =
                Some(File::open(&run.sample_path).map_err(|e| format!("opening sample: {e}"))?);
        }
        let file = run.sample.as_ref().ok_or("sample is not open")?;
        let len = usize::try_from(len.min(MAX_SAMPLE_CHUNK)).unwrap_or(0);
        let mut buf = vec![0; len];
        let mut filled = 0;
        while filled < len {
            let at = offset.saturating_add(u64::try_from(filled).unwrap_or(u64::MAX));
            match file.read_at(&mut buf[filled..], at) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("reading sample: {e}")),
            }
        }
        buf.truncate(filled);
        Ok(buf)
    }

    fn emit_artifact(
        &mut self,
        name: String,
        data: Vec<u8>,
        relation_kind: Relation,
        analyze: bool,
    ) -> Result<(), String> {
        let run = &mut self.run;
        if analyze && run.analysed >= run.max_artifacts {
            return Err(format!(
                "artifact limit reached: this job may emit at most {} analysed artifacts",
                run.max_artifacts
            ));
        }
        run.admit(data.len())?;
        if analyze {
            run.analysed += 1;
        }
        run.outputs.push(Output {
            name,
            data,
            json: false,
            artifact: Some(ArtifactMeta {
                relation: relation(relation_kind),
                analyze,
                allow_dynamic_recursion: false,
            }),
        });
        Ok(())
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
        let run = &self.run;
        let prepared = http::prepare(req, &run.grants.egress, &run.secrets, &run.shared.redirect)?;
        let timeout = HTTP_TIMEOUT.min(run.remaining());
        let response = run.until_deadline(async {
            if !run.grants.rate.is_empty() {
                match run
                    .shared
                    .store
                    .rate_acquire(&run.plugin, &run.grants.rate)
                    .await
                {
                    Ok(None) => {}
                    Ok(Some(secs)) => return Err(HttpError::Quota(secs)),
                    Err(e) => return Err(HttpError::Network(format!("rate limit store: {e}"))),
                }
            }
            http::send(&run.shared.client, prepared, timeout, &run.secrets).await
        });
        response.unwrap_or_else(|| Err(HttpError::Network("job deadline reached".to_owned())))
    }

    fn kv_get(&mut self, key: String) -> Result<Option<Vec<u8>>, String> {
        if key.len() > MAX_KV_KEY {
            return Err(format!("key longer than {MAX_KV_KEY} bytes"));
        }
        let run = &self.run;
        match run.until_deadline(run.shared.store.kv_get(&run.plugin, &key)) {
            Some(Ok(value)) => Ok(value),
            Some(Err(e)) => Err(format!("key/value store: {e}")),
            None => Err("job deadline reached".to_owned()),
        }
    }

    fn kv_put(&mut self, key: String, value: Vec<u8>, ttl_secs: Option<u32>) -> Result<(), String> {
        if key.len() > MAX_KV_KEY {
            return Err(format!("key longer than {MAX_KV_KEY} bytes"));
        }
        if value.len() > MAX_KV_VALUE {
            return Err(format!("value larger than {MAX_KV_VALUE} bytes"));
        }
        let run = &self.run;
        let ttl = ttl_secs.map(|s| Duration::from_secs(u64::from(s)));
        match run.until_deadline(run.shared.store.kv_put(&run.plugin, &key, &value, ttl)) {
            Some(Ok(true)) => Ok(()),
            Some(Ok(false)) => Err("key/value store full".to_owned()),
            Some(Err(e)) => Err(format!("key/value store: {e}")),
            None => Err("job deadline reached".to_owned()),
        }
    }

    fn report_index(&mut self) -> Result<String, String> {
        let run = &self.run;
        let reader = run.reports.as_ref().ok_or_else(no_reports)?;
        match run.until_deadline(reader.index()) {
            Some(Ok(entries)) => serde_json::to_string(&entries).map_err(|e| e.to_string()),
            Some(Err(e)) => Err(e.to_string()),
            None => Err("job deadline reached".to_owned()),
        }
    }

    fn report_get(&mut self, id: i32) -> Result<String, String> {
        let run = &self.run;
        let reader = run.reports.as_ref().ok_or_else(no_reports)?;
        match run.until_deadline(reader.report(id)) {
            Some(Ok(report)) => Ok(report),
            Some(Err(e)) => Err(e.to_string()),
            None => Err("job deadline reached".to_owned()),
        }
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
