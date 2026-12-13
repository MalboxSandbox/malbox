//! `malbox-container-tools`: a host plugin that runs off-the-shelf analysis
//! tools, each defined by a file in the operator's tools directory, in
//! locked-down rootless
//! containers: no network, a read-only root, no capabilities, the malbox
//! seccomp profile and hard limits.
//!
//! The plugin needs the rootless Podman socket, so it runs privileged.

extern crate malbox_plugin_sdk as malbox;

mod config;
mod containers;
mod datasets;
mod outdir;
mod output;
mod placeholder;

#[cfg(test)]
mod filter_tests;
#[cfg(test)]
mod podman_tests;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use malbox::prelude::*;
use malbox_machinery::{ExecOptions, ExecResult};
use malbox_plugin_transport::job_config;
use malbox_provider_container::ContainerError;
use tokio::sync::Mutex;

use config::{Lifetime, OutputSource, Settings};
use containers::{Container, Containers, Instance, ToolRt};
use output::ToolOutcome;
use placeholder::Vars;

/// Plugin name: the package, binary and `plugin.toml` name.
pub(crate) const PLUGIN_NAME: &str = env!("CARGO_PKG_NAME");
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Analysis timeout when the job carries none, in seconds.
const DEFAULT_ANALYSIS_TIMEOUT: u64 = 1800;
/// Margin left between a tool's timeout and the analysis timeout.
const TIMEOUT_MARGIN_SECS: u64 = 10;
const WATCHDOG_INTERVAL: Duration = Duration::from_millis(500);
/// Longest stderr line logged, in bytes.
const STDERR_LINE_CAP: usize = 4096;
/// stderr logged per run, in bytes.
const STDERR_TOTAL_CAP: usize = 1024 * 1024;
/// stderr lines quoted in a failed run's error.
const STDERR_TAIL: usize = 20;

#[derive(Default)]
struct ToolsPlugin {
    tools: OnceLock<Tools>,
}

#[malbox::handlers]
impl ToolsPlugin {
    #[malbox::on_start]
    fn init(&self) -> Result<()> {
        let tools = Tools::start(Paths::resolve()?).map_err(SdkError::Init)?;
        self.tools
            .set(tools)
            .map_err(|_| SdkError::Init(format!("{PLUGIN_NAME} started twice")))
    }

    #[malbox::analyze_artifact]
    fn process(&self, ctx: &Context) -> Result<()> {
        match self.tools.get() {
            Some(tools) => tools.process(ctx),
            None => Err(SdkError::Init(format!("{PLUGIN_NAME} not started"))),
        }
    }

    #[malbox::on_stop]
    fn stop(&self) -> Result<()> {
        if let Some(tools) = self.tools.get() {
            tools.stop();
        }
        Ok(())
    }
}

/// Where the plugin finds tool files and keeps datasets and state.
#[derive(Debug, Clone)]
pub(crate) struct Paths {
    /// Tool files: `<directory of malbox.toml>/tools/`.
    pub(crate) config_dir: PathBuf,
    /// Datasets: `<data_dir>/tools/`.
    pub(crate) data_dir: PathBuf,
    /// Instance locks and container directories: `<state_dir>/tools/`.
    pub(crate) state_dir: PathBuf,
}

impl Paths {
    fn resolve() -> Result<Self> {
        let dirs = malbox_config::storage::PathConfig::new()
            .map_err(|e| SdkError::Init(format!("cannot resolve malbox paths: {e}")))?;
        let config_dir = malbox_config::config_file_path()
            .and_then(|file| file.parent().map(|dir| dir.join("tools")))
            .unwrap_or_else(|| dirs.config_dir.join("tools"));
        Ok(Self {
            config_dir,
            data_dir: dirs.data_dir.join("tools"),
            state_dir: dirs.state_dir.join("tools"),
        })
    }
}

/// The running plugin: valid tools, the container provider and the
/// persistent containers.
pub(crate) struct Tools {
    paths: Paths,
    settings: Settings,
    socket: String,
    /// Tools that passed validation, datasets and preflight.
    enabled: Vec<ToolRt>,
    containers: Containers,
    rt: tokio::runtime::Runtime,
    instance: Instance,
    /// The persistent container of each persistent tool, by tool name.
    persistent: HashMap<String, Mutex<Option<Arc<Container>>>>,
    /// Makes every run's staging directories unique: one task's jobs share
    /// its task id.
    runs: AtomicU64,
}

/// What one task's run needs from its context.
struct TaskInput {
    /// Unique per run: `<task id>-<n>`.
    key: String,
    sample: PathBuf,
    /// Name the sample is staged under.
    file_name: String,
    analysis_timeout: u64,
    max_file_size: Option<u64>,
}

/// One tool's result for a task.
struct ToolRun {
    name: String,
    outcome: std::result::Result<ToolOutcome, String>,
    /// `(artifact name, private copy)` to push.
    artifacts: Vec<(String, PathBuf)>,
    warnings: Vec<String>,
}

/// What a successful run produced.
struct RunOk {
    outcome: ToolOutcome,
    /// `(artifact name, private copy)` to push.
    artifacts: Vec<(String, PathBuf)>,
    warnings: Vec<String>,
}

/// A run's result.
type RunResult = std::result::Result<RunOk, RunFailure>;

/// Why a run failed, and whether its container is beyond reuse.
struct RunFailure {
    reason: String,
    teardown: bool,
}

impl RunFailure {
    fn keep(reason: String) -> Self {
        Self {
            reason,
            teardown: false,
        }
    }

    fn teardown(reason: String) -> Self {
        Self {
            reason,
            teardown: true,
        }
    }
}

/// Removes a run's artifact copies once its task returns.
struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Tools {
    /// Load the tool files and settings, claim an instance and set up the
    /// provider, without any engine call.
    pub(crate) fn new(paths: Paths) -> std::result::Result<Self, String> {
        let settings = config::load_settings(&paths.config_dir)?;
        let tools = config::load_tools(&paths.config_dir, &settings);
        let socket = match &settings.socket {
            Some(socket) => socket.clone(),
            None => malbox_config::storage::runtime_dir()
                .map(|d| format!("unix://{}/podman/podman.sock", d.display()))
                .map_err(|e| format!("cannot locate the rootless Podman socket: {e}"))?,
        };
        let instance = Instance::create(&paths.state_dir)?;
        // The instance exists from here on: remove it if the rest fails.
        let setup = || -> std::result::Result<_, String> {
            let provider_config =
                containers::provider_config(&settings, &socket, &instance.dir.join("seccomp"));
            let provider = malbox_machinery::create_provider("container", &provider_config)
                .map_err(|e| format!("cannot reach the container engine at {socket}: {e}"))?;
            let containers = Containers::new(&provider, &paths.state_dir, &instance, &settings)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|e| format!("cannot start the tools runtime: {e}"))?;
            Ok((containers, rt))
        };
        let (containers, rt) = match setup() {
            Ok(parts) => parts,
            Err(e) => {
                instance.remove();
                return Err(e);
            }
        };
        Ok(Self {
            paths,
            settings,
            socket,
            enabled: tools
                .into_iter()
                .map(|tool| ToolRt {
                    tool,
                    datasets: Vec::new(),
                })
                .collect(),
            containers,
            rt,
            instance,
            persistent: HashMap::new(),
            runs: AtomicU64::new(0),
        })
    }

    /// [`new`](Self::new), then sweep dead instances, install datasets and
    /// preflight every tool; tools that fail are disabled.
    pub(crate) fn start(paths: Paths) -> std::result::Result<Self, String> {
        let mut tools = Self::new(paths)?;
        let rt = tools.rt.handle().clone();
        if let Err(e) = rt.block_on(tools.prepare()) {
            tools.instance.remove();
            return Err(e);
        }
        Ok(tools)
    }

    async fn prepare(&mut self) -> std::result::Result<(), String> {
        containers::sweep(&self.paths.state_dir, self.containers.allocate.as_ref())
            .await
            .map_err(|e| format!("cannot reach the container engine at {}: {e}", self.socket))?;
        let candidates = std::mem::take(&mut self.enabled);
        for mut rt in candidates {
            if let Err(reason) = self.install_datasets(&mut rt).await {
                error!(tool = %rt.tool.name, %reason, "dataset unavailable; tool disabled");
                continue;
            }
            match self.preflight(&rt).await {
                Ok(persistent) => {
                    if let Some(container) = persistent {
                        self.persistent
                            .insert(rt.tool.name.clone(), Mutex::new(Some(Arc::new(container))));
                    }
                    info!(tool = %rt.tool.name, "tool ready");
                    self.enabled.push(rt);
                }
                Err(reason) => error!(tool = %rt.tool.name, %reason, "tool disabled"),
            }
        }
        Ok(())
    }

    async fn install_datasets(&self, rt: &mut ToolRt) -> std::result::Result<(), String> {
        for (name, dataset) in &rt.tool.file.data {
            let dir =
                datasets::ensure(&self.paths.data_dir, name, dataset, datasets::fetch).await?;
            rt.datasets.push((name.clone(), dir));
        }
        Ok(())
    }

    /// Check `rt`'s image runs (pulling it ahead of the first task); a
    /// persistent tool's container is started and returned.
    async fn preflight(&self, rt: &ToolRt) -> std::result::Result<Option<Container>, String> {
        match rt.tool.lifetime {
            Lifetime::Persistent => self.containers.start_persistent(rt).await.map(Some),
            Lifetime::Task => {
                let container = self.containers.start(rt).await?;
                let running = Containers::check_running(&container).await;
                self.containers.destroy(&container).await;
                running.map(|()| None)
            }
        }
    }

    /// Destroy every persistent container and the instance directory.
    pub(crate) fn stop(&self) {
        self.rt.block_on(async {
            for slot in self.persistent.values() {
                if let Some(container) = slot.lock().await.take() {
                    self.containers.destroy(&container).await;
                }
            }
        });
        self.instance.remove();
    }

    /// Run every tool accepting the task's artifact and push one combined
    /// report.
    pub(crate) fn process(&self, ctx: &Context) -> Result<()> {
        let Some(artifact) = ctx.task().artifact() else {
            return Ok(());
        };
        let matching: Vec<&ToolRt> = self
            .enabled
            .iter()
            .filter(|rt| rt.tool.matches(&artifact.artifact_type))
            .collect();
        if matching.is_empty() {
            return Ok(());
        }
        let task = ctx.task();
        let input = TaskInput {
            key: format!(
                "{}-{}",
                task.id(),
                self.runs.fetch_add(1, Ordering::Relaxed)
            ),
            sample: task.sample_path().to_path_buf(),
            file_name: staged_name(&artifact.name),
            analysis_timeout: task
                .config_value(job_config::ANALYSIS_TIMEOUT)
                .and_then(|v| v.parse().ok())
                .unwrap_or(DEFAULT_ANALYSIS_TIMEOUT),
            max_file_size: task.max_file_size(),
        };
        let _collect = RemoveOnDrop(self.collect_dir(&input));
        let runs = self.rt.block_on(futures::future::join_all(
            matching.iter().map(|rt| self.run(rt, &input)),
        ));

        if runs.iter().all(|r| r.outcome.is_err()) {
            let reasons: Vec<String> = runs
                .iter()
                .filter_map(|r| r.outcome.as_ref().err().map(|e| format!("{}: {e}", r.name)))
                .collect();
            return Err(SdkError::Plugin(
                format!("all tools failed: {}", reasons.join("; ")).into(),
            ));
        }
        let mut results = Vec::with_capacity(runs.len());
        let mut budget_spent = false;
        // join_all keeps the order of `matching`.
        for (run, rt) in runs.into_iter().zip(&matching) {
            for warning in &run.warnings {
                ctx.warn(warning)?;
            }
            for (name, path) in run.artifacts {
                if budget_spent {
                    break;
                }
                match ctx.results().push_artifact(
                    &name,
                    ArtifactSource::File(path),
                    ArtifactOpts::new(ArtifactRelation::Extracted),
                ) {
                    Ok(()) => {}
                    Err(SdkError::ArtifactLimit { limit }) => {
                        ctx.warn(&format!(
                            "artifact limit ({limit}) reached; remaining tool artifacts were not pushed"
                        ))?;
                        budget_spent = true;
                    }
                    Err(e) => return Err(e),
                }
            }
            results.push(output::ToolResult {
                name: run.name,
                version: output::image_tag(&rt.tool.file.image).map(str::to_owned),
                outcome: run.outcome,
            });
        }
        let report = output::combine(VERSION, results);
        ctx.results().push(report.into_plugin_result()?)
    }

    fn collect_dir(&self, input: &TaskInput) -> PathBuf {
        self.instance.dir.join("collect").join(&input.key)
    }

    /// Run `rt` on the task in a container of its lifetime.
    async fn run(&self, rt: &ToolRt, input: &TaskInput) -> ToolRun {
        let name = rt.tool.name.clone();
        let failed = |reason: String| ToolRun {
            name: name.clone(),
            outcome: Err(reason),
            artifacts: Vec::new(),
            warnings: Vec::new(),
        };
        match rt.tool.lifetime {
            Lifetime::Task => {
                let container = match self.containers.start(rt).await {
                    Ok(container) => container,
                    Err(e) => return failed(e),
                };
                let run = self.run_tool(rt, &container, input).await;
                self.containers.destroy(&container).await;
                into_tool_run(name, run)
            }
            Lifetime::Persistent => {
                let container = match self.persistent_container(rt).await {
                    Ok(container) => container,
                    Err(e) => return failed(e),
                };
                let run = self.run_tool(rt, &container, input).await;
                if let Err(failure) = &run
                    && failure.teardown
                {
                    self.retire(rt, &container).await;
                }
                into_tool_run(name, run)
            }
        }
    }

    /// The persistent container of `rt`, started (again) when it is gone or
    /// its server no longer answers. The readiness probe runs outside the
    /// slot lock so concurrent tasks of the tool don't queue behind it.
    async fn persistent_container(
        &self,
        rt: &ToolRt,
    ) -> std::result::Result<Arc<Container>, String> {
        let slot = self
            .persistent
            .get(&rt.tool.name)
            .ok_or("persistent tool has no container slot")?;
        let current = slot.lock().await.clone();
        if let Some(container) = current {
            if Containers::is_ready(rt, &container).await? {
                return Ok(container);
            }
            warn!(tool = %rt.tool.name, "tool server not ready; restarting its container");
            self.retire(rt, &container).await;
        }
        let mut guard = slot.lock().await;
        // Another task may have restarted it meanwhile.
        if let Some(container) = guard.as_ref() {
            return Ok(Arc::clone(container));
        }
        let container = Arc::new(self.containers.start_persistent(rt).await?);
        *guard = Some(Arc::clone(&container));
        Ok(container)
    }

    /// Destroy `container` unless another run already replaced it.
    async fn retire(&self, rt: &ToolRt, container: &Arc<Container>) {
        let Some(slot) = self.persistent.get(&rt.tool.name) else {
            return;
        };
        let mut current = slot.lock().await;
        if current.as_ref().is_some_and(|c| Arc::ptr_eq(c, container)) {
            *current = None;
            self.containers.destroy(container).await;
        }
    }

    /// One run of `rt` on the task inside `container`.
    async fn run_tool(&self, rt: &ToolRt, container: &Container, input: &TaskInput) -> RunResult {
        let in_dir = container.dir.join("in").join(&input.key);
        let out_dir = container.dir.join("out").join(&input.key);
        let result = self
            .run_staged(rt, container, input, &in_dir, &out_dir)
            .await;
        containers::remove_tree(in_dir).await;
        containers::remove_tree(out_dir).await;
        result
    }

    async fn run_staged(
        &self,
        rt: &ToolRt,
        container: &Container,
        input: &TaskInput,
        in_dir: &Path,
        out_dir: &Path,
    ) -> RunResult {
        let tool = &rt.tool;
        let file = &tool.file;
        let (sample_path, file_name) = (input.sample.clone(), input.file_name.clone());
        let (stage_in, stage_out) = (in_dir.to_path_buf(), out_dir.to_path_buf());
        blocking(move || stage(&sample_path, &file_name, &stage_in, &stage_out))
            .await
            .flatten()
            .map_err(RunFailure::keep)?;

        let sample = format!("/in/{}/{}", input.key, input.file_name);
        let out = format!("/out/{}", input.key);
        let vars = Vars {
            sample: Some(&sample),
            out: Some(&out),
        };
        let argv = file
            .command
            .iter()
            .map(|arg| placeholder::render(arg, &vars))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(RunFailure::keep)?;
        let timeout = file
            .timeout_secs
            .min(input.analysis_timeout.saturating_sub(TIMEOUT_MARGIN_SECS))
            .max(1);

        let result = self
            .exec_watched(container, &argv, timeout, out_dir)
            .await?;
        let tail = log_stderr(&tool.name, &result.stderr);
        let code = result
            .exit_code
            .ok_or_else(|| RunFailure::keep("tool exited without an exit code".into()))?;
        if !file.success_exit_codes.contains(&code) {
            let mut reason = format!("tool exited with code {code}: {}", tail.join("\n"));
            if code == 137 {
                let _ = write!(
                    reason,
                    " (killed; memory_mb = {} may be too low)",
                    self.containers.memory_mb(tool)
                );
            }
            return Err(RunFailure::keep(reason));
        }

        let bytes = match file.output.from {
            OutputSource::Stdout => result.stdout,
            OutputSource::File => {
                let path =
                    placeholder::render(file.output.path.as_deref().unwrap_or_default(), &vars)
                        .map_err(RunFailure::keep)?;
                read_output(&path, &out, out_dir, file.max_stdout_bytes)
                    .map_err(RunFailure::keep)?
            }
        };
        let outcome = output::map_output(tool, bytes, VERSION).map_err(RunFailure::keep)?;

        let (artifacts, warnings) = match &file.artifacts {
            Some(pattern) => {
                let rendered = placeholder::render(pattern, &vars).map_err(RunFailure::keep)?;
                let rel = rendered
                    .strip_prefix(&out)
                    .unwrap_or_default()
                    .trim_start_matches('/');
                self.collect_artifacts(&tool.name, &out_dir.join(rel), input)
                    .await
                    .map_err(RunFailure::keep)?
            }
            None => (Vec::new(), Vec::new()),
        };
        Ok(RunOk {
            outcome,
            artifacts,
            warnings,
        })
    }

    /// Copy the files below `source` out of the container's output, within
    /// the per-file and total budgets: `(artifact name, copy)` pairs and
    /// warnings for what was skipped.
    async fn collect_artifacts(
        &self,
        tool: &str,
        source: &Path,
        input: &TaskInput,
    ) -> std::result::Result<(Vec<(String, PathBuf)>, Vec<String>), String> {
        let (source, dest) = (source.to_path_buf(), self.collect_dir(input).join(tool));
        let limits = outdir::Limits {
            per_file: input.max_file_size.unwrap_or(u64::MAX),
            total: self.settings.max_out_mb.saturating_mul(1024 * 1024),
        };
        let collected = blocking(move || outdir::collect_files(&source, &dest, limits))
            .await?
            .map_err(|e| format!("cannot collect artifacts: {e}"))?;
        let mut warnings: Vec<String> = collected
            .oversized
            .iter()
            .map(|rel| format!("{tool}: artifact {rel} exceeds the maximum file size; skipped"))
            .collect();
        if collected.truncated {
            warnings.push(format!(
                "{tool}: artifact collection stopped at {} MiB or {} files; the rest were not collected",
                self.settings.max_out_mb,
                outdir::MAX_COLLECTED_FILES
            ));
        }
        let artifacts = collected
            .files
            .into_iter()
            .map(|(rel, path)| (format!("{tool}/{rel}"), path))
            .collect();
        Ok((artifacts, warnings))
    }

    /// Run `argv` in `container` within `timeout` seconds, failing once the
    /// run's output directory outgrows the disk cap.
    async fn exec_watched(
        &self,
        container: &Container,
        argv: &[String],
        timeout: u64,
        out_dir: &Path,
    ) -> std::result::Result<ExecResult, RunFailure> {
        let exec = container.session.execute(
            &argv[0],
            &argv[1..],
            ExecOptions {
                cwd: Some("/tmp".into()),
                env: vec![("HOME".into(), "/tmp".into())],
                timeout: Some(Duration::from_secs(timeout)),
                background: false,
            },
        );
        let cap_mb = self.settings.max_out_mb;
        let watchdog = async {
            loop {
                tokio::time::sleep(WATCHDOG_INTERVAL).await;
                let dir = out_dir.to_path_buf();
                let usage = tokio::task::spawn_blocking(move || outdir::disk_usage(&dir)).await;
                match usage {
                    Ok(Ok(bytes)) if bytes > cap_mb.saturating_mul(1024 * 1024) => {
                        return format!("output exceeded {cap_mb} MiB");
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => return format!("cannot measure the output: {e}"),
                    Err(e) => return format!("cannot measure the output: {e}"),
                }
            }
        };
        tokio::select! {
            result = exec => result.map_err(|e| {
                let reason = match e.downcast_ref::<ContainerError>() {
                    Some(ContainerError::Timeout { .. }) => format!("timed out after {timeout}s"),
                    Some(ContainerError::OutputLimit { limit }) => {
                        format!("output exceeded {limit} bytes")
                    }
                    _ => format!("exec failed: {e}"),
                };
                RunFailure::teardown(reason)
            }),
            reason = watchdog => Err(RunFailure::teardown(reason)),
        }
    }
}

fn into_tool_run(name: String, run: RunResult) -> ToolRun {
    match run {
        Ok(RunOk {
            outcome,
            artifacts,
            warnings,
        }) => ToolRun {
            name,
            outcome: Ok(outcome),
            artifacts,
            warnings,
        },
        Err(failure) => ToolRun {
            name,
            outcome: Err(failure.reason),
            artifacts: Vec::new(),
            warnings: Vec::new(),
        },
    }
}

/// The artifact's base name when it is a safe file name, else `sample`.
fn staged_name(artifact_name: &str) -> String {
    let base = artifact_name.rsplit(['/', '\\']).next().unwrap_or_default();
    let safe = base.len() <= 255
        && base
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if safe {
        base.to_owned()
    } else {
        "sample".to_owned()
    }
}

/// Run blocking `f` on Tokio's blocking pool instead of an async worker.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> std::result::Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("blocking task failed: {e}"))
}

/// Link (else copy) `sample` into the run's input directory as `file_name`
/// and create its output directory.
fn stage(
    sample: &Path,
    file_name: &str,
    in_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    let mkdir = |dir: &Path| {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))
    };
    mkdir(in_dir)?;
    mkdir(out_dir)?;
    let dst = in_dir.join(file_name);
    if std::fs::hard_link(sample, &dst).is_err() {
        std::fs::copy(sample, &dst).map_err(|e| format!("cannot stage the sample: {e}"))?;
    }
    Ok(())
}

/// The result file `path` (a container path below `out`) from `out_dir`.
fn read_output(
    path: &str,
    out: &str,
    out_dir: &Path,
    cap: u64,
) -> std::result::Result<Vec<u8>, String> {
    let rel = path
        .strip_prefix(out)
        .map(|rel| rel.trim_start_matches('/'))
        .ok_or_else(|| format!("{path} is not below {out}"))?;
    outdir::read_file(out_dir, Path::new(rel), cap).map_err(|e| match e {
        outdir::ReadError::NotFound => format!("tool did not write {path}"),
        outdir::ReadError::TooLarge => format!("{path} exceeds {cap} bytes"),
        outdir::ReadError::Io(e) => format!("{path}: {e}"),
    })
}

/// Log a tool's stderr line by line (sanitised and capped) and return its
/// last lines.
fn log_stderr(tool: &str, stderr: &[u8]) -> Vec<String> {
    let mut tail = VecDeque::with_capacity(STDERR_TAIL);
    let mut logged = 0usize;
    let stderr = stderr.strip_suffix(b"\n").unwrap_or(stderr);
    if stderr.is_empty() {
        return Vec::new();
    }
    for raw in stderr.split(|&b| b == b'\n') {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        let line = sanitize_line(raw);
        if logged < STDERR_TOTAL_CAP {
            logged += line.len();
            info!(target: "tool", tool = %tool, "{line}");
        }
        if tail.len() == STDERR_TAIL {
            tail.pop_front();
        }
        tail.push_back(line);
    }
    tail.into()
}

/// Lossy UTF-8 with control characters other than tab replaced by `?`,
/// capped at [`STDERR_LINE_CAP`] bytes.
fn sanitize_line(raw: &[u8]) -> String {
    let mut line: String = String::from_utf8_lossy(&raw[..raw.len().min(STDERR_LINE_CAP)])
        .chars()
        .map(|c| if c.is_control() && c != '\t' { '?' } else { c })
        .collect();
    if line.len() > STDERR_LINE_CAP {
        let mut end = STDERR_LINE_CAP;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
    }
    line
}
