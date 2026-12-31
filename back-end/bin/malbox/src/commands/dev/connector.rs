use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use crate::command::Command;
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use clap::Parser;
use malbox_config::storage::PathConfig;
use malbox_plugin_core::manifest::{ConnectorConfig, PluginManifest, parse_manifest};
use malbox_plugin_core::report::{Answers, Indicator, IndicatorKind, Report, TaskSummary};
use malbox_plugin_core::{
    ANSWERS_RESULT_NAME, DEFER_RESULT_NAME, DROP_RESULT_NAME, REPORT_RESULT_NAME,
    SAMPLE_RESULT_NAME, job_config,
};
use malbox_plugin_wasm::{
    Component, Grants, MemoryStore, Output, OutputLimits, RunError, RunRequest, Runtime,
    WasmSettings,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::commands::plugin::local::load_plugin_config;

/// Timeout when neither `--timeout` nor `[routing] timeout` sets one.
const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// Runs `--follow` makes before giving up on a connector that keeps deferring.
const MAX_FOLLOW_RUNS: u32 = 100;
/// Longest pause between two `--follow` runs.
const MAX_FOLLOW_WAIT_SECS: u64 = 2;

/// Run a connector once on this machine, through the daemon's WASM runtime.
#[derive(Parser)]
pub(crate) struct ConnectorCommand {
    /// Connector directory: `plugin.toml` and its component
    dir: PathBuf,

    /// Sample file: required for the artifact trigger, optional for indicator and task
    #[arg(long)]
    artifact: Option<PathBuf>,

    /// Artifact type passed with `--artifact`
    #[arg(long = "type", default_value = "unknown")]
    artifact_type: String,

    /// Indicator to look up, as KIND=VALUE (indicator trigger); repeatable
    #[arg(long = "indicator", value_name = "KIND=VALUE")]
    indicators: Vec<String>,

    /// Task summary JSON file (task trigger)
    #[arg(long, value_name = "FILE")]
    task: Option<PathBuf>,

    /// MD5, SHA-1 or SHA-256 to fetch (fetch trigger)
    #[arg(long, value_name = "HEX")]
    hash: Option<String>,

    /// Write a fetched sample to this file
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,

    /// JSON object overlaid on the manifest's `[parameters]` defaults
    #[arg(long, value_name = "JSON")]
    params: Option<String>,

    /// State of a previous deferral, as the connector returned it
    #[arg(long)]
    state: Option<String>,

    /// On a deferral, run again with the returned state until the connector stops deferring
    #[arg(long)]
    follow: bool,

    /// Send requests for a granted host to a local base URL instead, as HOST=URL; repeatable
    #[arg(long = "redirect", value_name = "HOST=URL")]
    redirects: Vec<String>,

    /// Secrets directory, read as `<DIR>/<plugin>/<name>`
    #[arg(long, value_name = "DIR")]
    secrets_dir: Option<PathBuf>,

    /// Time limit of one run in seconds
    #[arg(long, value_name = "SECS")]
    timeout: Option<u64>,
}

/// What one run ended with.
enum Outcome {
    Report(Box<Report>),
    Nothing,
    Deferred { state: String, after_secs: u64 },
    Sample(Vec<u8>),
    Answers(Answers),
}

/// An artifact the connector emitted.
struct Emitted {
    name: String,
    size: usize,
    analyze: bool,
}

/// Everything one run returned.
struct Run {
    outcome: Outcome,
    artifacts: Vec<Emitted>,
    drop: bool,
}

impl Command for ConnectorCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let manifest = parse_manifest(&self.dir.join("plugin.toml"))
            .map_err(|e| CliError::CommandFailed(e.to_string()))?;
        let Some(connector) = manifest.connector.clone() else {
            return Err(CliError::CommandFailed(
                "not a connector: plugin.toml has no [connector] table".into(),
            ));
        };
        self.check_trigger_flag(&connector)?;

        let component = self.load(&manifest).await?;
        let mut config = self.job_config(&manifest, &connector)?;
        let timeout = Duration::from_secs(
            self.timeout
                .or(manifest.routing().timeout)
                .unwrap_or(DEFAULT_TIMEOUT_SECS),
        );
        let sample_path = self.artifact.clone().unwrap_or_default();

        let mut runs = 0;
        let run = loop {
            runs += 1;
            let run = run_once(&component, &sample_path, config.clone(), timeout).await?;
            match &run.outcome {
                Outcome::Deferred { state, after_secs } if self.follow => {
                    if runs >= MAX_FOLLOW_RUNS {
                        return Err(CliError::CommandFailed(format!(
                            "still deferred after {MAX_FOLLOW_RUNS} runs"
                        )));
                    }
                    config.insert(job_config::CONTINUATION.to_owned(), state.clone());
                    tokio::time::sleep(Duration::from_secs(
                        (*after_secs).min(MAX_FOLLOW_WAIT_SECS),
                    ))
                    .await;
                }
                _ => break run,
            }
        };

        if let (Outcome::Sample(data), Some(out)) = (&run.outcome, &self.out) {
            std::fs::write(out, data)?;
        }
        if ctx.json() {
            print_json(&run_json(&run))
        } else {
            print_run(&run)
        }
    }
}

impl ConnectorCommand {
    /// Fail unless the flag of `connector`'s trigger was given.
    fn check_trigger_flag(&self, connector: &ConnectorConfig) -> Result<()> {
        let (given, flag) = match connector {
            ConnectorConfig::Artifact { .. } => (self.artifact.is_some(), "artifact"),
            ConnectorConfig::Indicator { .. } => (!self.indicators.is_empty(), "indicator"),
            ConnectorConfig::Task {} => (self.task.is_some(), "task"),
            ConnectorConfig::Fetch { .. } => (self.hash.is_some(), "hash"),
        };
        if given {
            Ok(())
        } else {
            Err(CliError::CommandFailed(format!(
                "this connector's trigger is {}: pass --{flag}",
                connector.trigger_name()
            )))
        }
    }

    /// The connector's component, compiled with its manifest's grants.
    async fn load(&self, manifest: &PluginManifest) -> Result<Component> {
        let paths = PathConfig::new()?;
        let secrets_dir = match &self.secrets_dir {
            Some(dir) => dir.clone(),
            None => load_plugin_config()
                .await?
                .wasm
                .secrets_dir
                .unwrap_or_else(|| paths.config_dir.join("secrets")),
        };
        let mut redirect = BTreeMap::new();
        for entry in &self.redirects {
            let (host, url) = entry.split_once('=').ok_or_else(|| {
                CliError::InvalidArgument(format!("--redirect {entry}: expected HOST=URL"))
            })?;
            redirect.insert(host.to_ascii_lowercase(), url.to_owned());
        }
        let runtime = Runtime::with_redirect(
            WasmSettings {
                cache_dir: paths.cache_dir.join("wasm"),
                secrets_dir,
                store: Arc::new(MemoryStore::new()),
            },
            redirect,
        )
        .map_err(|e| CliError::CommandFailed(e.to_string()))?;
        let grants = Grants::from_manifest(manifest, manifest.entry_point(&self.dir))
            .map_err(CliError::CommandFailed)?;
        runtime
            .load(&manifest.plugin.name, grants)
            .await
            .map_err(|e| CliError::CommandFailed(e.to_string()))
    }

    /// The job config the daemon would send for this trigger.
    fn job_config(
        &self,
        manifest: &PluginManifest,
        connector: &ConnectorConfig,
    ) -> Result<HashMap<String, String>> {
        let (sha256, name) = match &self.artifact {
            Some(path) => (
                hex::encode(Sha256::digest(std::fs::read(path)?)),
                path.file_name()
                    .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
            ),
            None => ("0".repeat(64), String::new()),
        };
        let mut config = HashMap::from([
            (job_config::JOB_ID.to_owned(), "1".to_owned()),
            (job_config::ARTIFACT_SHA256.to_owned(), sha256),
            (
                job_config::ARTIFACT_TYPE.to_owned(),
                self.artifact_type.clone(),
            ),
            (job_config::ARTIFACT_NAME.to_owned(), name),
            (job_config::ARTIFACT_DEPTH.to_owned(), "0".to_owned()),
            (job_config::MAX_ARTIFACTS.to_owned(), "100".to_owned()),
            (
                job_config::PARAMS.to_owned(),
                Value::Object(self.params(manifest)?).to_string(),
            ),
        ]);
        if let Some(state) = &self.state {
            config.insert(job_config::CONTINUATION.to_owned(), state.clone());
        }
        match connector {
            ConnectorConfig::Indicator { .. } => {
                config.insert(
                    job_config::INDICATORS.to_owned(),
                    serde_json::to_string(&self.indicators()?)?,
                );
            }
            ConnectorConfig::Task {} => {
                if let Some(path) = &self.task {
                    let summary: TaskSummary = serde_json::from_slice(&std::fs::read(path)?)
                        .map_err(|e| {
                            CliError::InvalidArgument(format!(
                                "--task {}: not a task summary: {e}",
                                path.display()
                            ))
                        })?;
                    config.insert(
                        job_config::TASK_SUMMARY.to_owned(),
                        serde_json::to_string(&summary)?,
                    );
                }
            }
            ConnectorConfig::Fetch { .. } => {
                if let Some(hash) = &self.hash {
                    config.insert(job_config::FETCH_HASH.to_owned(), hash.to_ascii_lowercase());
                }
            }
            ConnectorConfig::Artifact { .. } => {}
        }
        Ok(config)
    }

    /// The manifest's parameter defaults overlaid with `--params`.
    fn params(&self, manifest: &PluginManifest) -> Result<Map<String, Value>> {
        let mut params = Map::new();
        for (name, param) in &manifest.parameters {
            params.insert(name.clone(), serde_json::to_value(&param.default)?);
        }
        if let Some(raw) = &self.params {
            let Value::Object(overrides) = serde_json::from_str(raw)
                .map_err(|e| CliError::InvalidArgument(format!("--params: {e}")))?
            else {
                return Err(CliError::InvalidArgument(
                    "--params: expected a JSON object".into(),
                ));
            };
            params.extend(overrides);
        }
        Ok(params)
    }

    /// `--indicator` values as report indicators with canonical values, as
    /// the daemon sends them.
    fn indicators(&self) -> Result<Vec<Indicator>> {
        self.indicators
            .iter()
            .map(|entry| {
                let (kind, value) = entry.split_once('=').ok_or_else(|| {
                    CliError::InvalidArgument(format!("--indicator {entry}: expected KIND=VALUE"))
                })?;
                let kind = IndicatorKind::from_str(kind)
                    .map_err(|e| CliError::InvalidArgument(format!("--indicator {entry}: {e}")))?;
                let value = kind.canonical_value(value);
                Ok(Indicator::new(kind, value))
            })
            .collect()
    }
}

/// Run the component once and sort out what it returned.
async fn run_once(
    component: &Component,
    sample_path: &Path,
    config: HashMap<String, String>,
    timeout: Duration,
) -> Result<Run> {
    let outputs = component
        .run(RunRequest {
            task_id: 1,
            sample_path: sample_path.to_path_buf(),
            config,
            timeout,
            progress: None,
            reports: None,
            limits: OutputLimits::default(),
        })
        .await
        .map_err(|e| CliError::CommandFailed(run_error(&e, timeout)))?;
    collect(outputs)
}

/// The message of a failed run.
fn run_error(e: &RunError, timeout: Duration) -> String {
    match e {
        RunError::Transient { after, reason } => {
            format!("transient: retry in {}s: {reason}", after.as_secs())
        }
        RunError::Failed(code, message) => format!("failed ({code}): {message}"),
        RunError::Timeout => format!("timed out after {}s", timeout.as_secs()),
        RunError::Violation(message) => format!("violation: {message}"),
        other => other.to_string(),
    }
}

/// Sort a run's outputs into its outcome, emitted artifacts and drop request.
fn collect(outputs: Vec<Output>) -> Result<Run> {
    let mut run = Run {
        outcome: Outcome::Nothing,
        artifacts: Vec::new(),
        drop: false,
    };
    for output in outputs {
        if let Some(meta) = output.artifact {
            run.artifacts.push(Emitted {
                name: output.name,
                size: output.data.len(),
                analyze: meta.analyze,
            });
            continue;
        }
        match output.name.as_str() {
            REPORT_RESULT_NAME => {
                let report = serde_json::from_slice(&output.data)
                    .map_err(|e| CliError::CommandFailed(format!("invalid report: {e}")))?;
                run.outcome = Outcome::Report(Box::new(report));
            }
            DEFER_RESULT_NAME => {
                let deferral: Value = serde_json::from_slice(&output.data)?;
                run.outcome = Outcome::Deferred {
                    state: deferral["state"].as_str().unwrap_or_default().to_owned(),
                    after_secs: deferral["after_secs"].as_u64().unwrap_or(1),
                };
            }
            SAMPLE_RESULT_NAME => run.outcome = Outcome::Sample(output.data),
            ANSWERS_RESULT_NAME => {
                let answers = serde_json::from_slice(&output.data)
                    .map_err(|e| CliError::CommandFailed(format!("invalid answers: {e}")))?;
                run.outcome = Outcome::Answers(answers);
            }
            DROP_RESULT_NAME => run.drop = true,
            _ => {}
        }
    }
    Ok(run)
}

/// Lowercase hex SHA-256 of `data`.
fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn print_run(run: &Run) -> Result<()> {
    for a in &run.artifacts {
        let disposition = if a.analyze { "analyze" } else { "store" };
        println!("artifact: {} ({} bytes, {disposition})", a.name, a.size);
    }
    if run.drop {
        println!("drop requested");
    }
    match &run.outcome {
        Outcome::Report(report) => println!("{}", serde_json::to_string_pretty(report)?),
        Outcome::Nothing => println!("ok: nothing to report"),
        Outcome::Deferred { state, after_secs } => {
            println!("deferred: run again in {after_secs}s with --state '{state}'");
        }
        Outcome::Sample(data) => {
            println!(
                "ok: sample of {} bytes, sha256 {}",
                data.len(),
                sha256(data)
            );
        }
        Outcome::Answers(answers) => println!("{}", serde_json::to_string_pretty(answers)?),
    }
    Ok(())
}

fn run_json(run: &Run) -> Value {
    let mut out = match &run.outcome {
        Outcome::Report(report) => json!({"outcome": "report", "report": report}),
        Outcome::Nothing => json!({"outcome": "nothing"}),
        Outcome::Deferred { state, after_secs } => {
            json!({"outcome": "deferred", "state": state, "after_secs": after_secs})
        }
        Outcome::Sample(data) => {
            json!({"outcome": "sample", "size": data.len(), "sha256": sha256(data)})
        }
        Outcome::Answers(answers) => json!({"outcome": "answers", "answers": answers}),
    };
    out["artifacts"] = run
        .artifacts
        .iter()
        .map(|a| json!({"name": a.name, "size": a.size, "analyze": a.analyze}))
        .collect();
    out["drop"] = json!(run.drop);
    out
}
