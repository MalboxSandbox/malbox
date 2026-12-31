//! Plugin operations the daemon runs in the background.

use crate::api::{ApiClient, Query, ServerEvent};
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::format::{self, status};
use crate::output::table::Table;
use crate::output::text::{age, clean, view};
use crate::utils::install_renderer::InstallRenderer;
use malbox_installer::ProgressObserver;
use serde::Deserialize;
use serde_json::Value;
use std::time::Duration;

/// Pause between two reads of an operation whose event stream ended early.
const POLL: Duration = Duration::from_secs(1);

#[derive(Deserialize, Debug)]
pub(in crate::commands) struct Operation {
    pub(super) id: String,
    kind: String,
    plugin: String,
    status: String,
    error: Option<String>,
    version: Option<String>,
    requested_by: String,
    started_at: String,
}

impl Operation {
    fn finished(&self) -> bool {
        matches!(self.status.as_str(), "succeeded" | "failed")
    }

    /// How a finished operation ended: what it did, or why it failed.
    pub(super) fn outcome(&self) -> Result<String, String> {
        if self.status == "failed" {
            return Err(format!(
                "{} of {} failed: {}",
                self.kind,
                self.plugin,
                self.error.as_deref().unwrap_or("no reason given")
            ));
        }
        let version = self.version.as_deref().unwrap_or_default();
        Ok(match self.kind.as_str() {
            "update" => format!("{} is at {version}", self.plugin),
            "install" => format!("{} {version} installed", self.plugin).replace("  ", " "),
            _ => format!("{} {version} removed", self.plugin).replace("  ", " "),
        })
    }
}

/// One progress event.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Event {
    StepStarted {
        step: String,
    },
    StepCompleted {
        step: String,
        detail: String,
    },
    StepFailed {
        step: String,
        error: String,
    },
    BuildProgress {
        done: usize,
        total: usize,
        label: String,
    },
    BuildOutput {
        line: String,
    },
    DownloadProgress {
        done: u64,
        total: Option<u64>,
        label: String,
    },
    /// `finished`, and whatever a newer daemon adds.
    #[serde(other)]
    Other,
}

/// How far an operation is.
#[derive(Debug)]
pub(in crate::commands) struct Progress {
    pub(super) step: String,
    /// Share of the step done, from 0 to 1.
    pub(super) share: Option<f64>,
}

/// The progress an event reports, if it does.
#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "approximate shares drawn as a short bar"
)]
pub(super) fn progress(event: &ServerEvent) -> Option<Progress> {
    let (step, share) = match serde_json::from_str(&event.data).ok()? {
        Event::StepStarted { step } => (step, None),
        Event::BuildProgress { done, total, label } => {
            let share = Some(total).filter(|total| *total > 0);
            (
                format!("building {label}"),
                share.map(|total| (done as f64) / (total as f64)),
            )
        }
        Event::DownloadProgress { done, total, label } => (
            format!("downloading {label}"),
            total
                .filter(|total| *total > 0)
                .map(|total| (done as f64) / (total as f64)),
        ),
        _ => return None,
    };
    Some(Progress {
        step: clean(&step).replace('\n', " "),
        share,
    })
}

/// Waits until the operation `id` is over.
pub(super) async fn outcome_of(api: &ApiClient, id: &str) -> Result<Operation> {
    loop {
        let operation: Operation = view(&api.get(&["marketplace", "operations", id]).await?)?;
        if operation.finished() {
            return Ok(operation);
        }
        tokio::time::sleep(POLL).await;
    }
}

impl Event {
    fn show(&self, renderer: &InstallRenderer) {
        match self {
            Self::StepStarted { step } => renderer.step_started(step),
            Self::StepCompleted { step, detail } => renderer.step_completed(step, detail),
            Self::StepFailed { step, error } => renderer.step_failed(step, error),
            Self::BuildProgress { done, total, label } => {
                renderer.build_progress(*done, *total, label);
            }
            Self::BuildOutput { line } => renderer.build_output(&clean(line)),
            Self::DownloadProgress { done, total, label } => {
                renderer.download_progress(*done, *total, label);
            }
            Self::Other => {}
        }
    }
}

/// Shows an operation's progress until it finished, and returns it as the
/// daemon then describes it. Leaving early does not stop the operation.
pub(super) async fn follow(ctx: &Context, operation: Value) -> Result<Value> {
    let op: Operation = view(&operation)?;
    if op.finished() {
        return Ok(operation);
    }
    let path = ["marketplace", "operations", &op.id];
    if !ctx.json() {
        let verb = match op.kind.as_str() {
            "install" => "Installing",
            "update" => "Updating",
            _ => "Removing",
        };
        let renderer = InstallRenderer::new(format!("{verb} {}", op.plugin));
        let events = ["marketplace", "operations", &op.id, "events"];
        let mut stream = ctx.api.events(&events, &Query::default()).await?;
        // A broken stream only costs progress: the operation is read below.
        while let Ok(Some(event)) = stream.next().await {
            if let Ok(event) = serde_json::from_str::<Event>(&event.data) {
                event.show(&renderer);
            }
        }
    }
    loop {
        let operation = ctx.api.get(&path).await?;
        if view::<Operation>(&operation)?.finished() {
            return Ok(operation);
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Prints how a finished operation ended; an error if it failed.
pub(super) fn report(ctx: &Context, operation: &Value) -> Result<()> {
    if ctx.json() {
        print_json(operation)?;
    }
    outcome(ctx, operation)
}

fn outcome(ctx: &Context, operation: &Value) -> Result<()> {
    let message = view::<Operation>(operation)?
        .outcome()
        .map_err(CliError::CommandFailed)?;
    if !ctx.json() {
        format::success(message);
    }
    Ok(())
}

/// Starts each request in turn and waits for it; failures do not stop the rest.
pub(super) async fn run_all(
    ctx: &Context,
    requests: impl Iterator<Item = (&'static str, Value)>,
) -> Result<()> {
    let mut finished = Vec::new();
    let mut failed = Vec::new();
    for (kind, body) in requests {
        let result = async {
            let operation = ctx.api.post(&["marketplace", kind], &body).await?;
            let operation = follow(ctx, operation).await?;
            let outcome = outcome(ctx, &operation);
            finished.push(operation);
            outcome
        }
        .await;
        match result {
            Ok(()) => {}
            Err(
                e @ (CliError::CommandFailed(_) | CliError::Api { .. } | CliError::NotFound(_)),
            ) => {
                failed.push(e);
            }
            Err(e) => return Err(e),
        }
    }
    if ctx.json() {
        print_json(&finished)?;
    }
    if failed.is_empty() {
        return Ok(());
    }
    let messages: Vec<String> = failed.iter().map(ToString::to_string).collect();
    Err(CliError::CommandFailed(messages.join("\n")))
}

/// Prints the daemon's recent operations.
pub(super) async fn list(ctx: &Context) -> Result<()> {
    let value = ctx.api.get(&["marketplace", "operations"]).await?;
    ctx.render(&value, |operations: Vec<Operation>| {
        if operations.is_empty() {
            format::note("No plugin operations since the daemon started.");
            return;
        }
        let mut table = Table::new(&[
            "ID", "KIND", "PLUGIN", "STATUS", "VERSION", "BY", "STARTED", "ERROR",
        ]);
        table.pin(0);
        for op in &operations {
            table.row([
                op.id.clone(),
                op.kind.clone(),
                op.plugin.clone(),
                status(&op.status),
                op.version.clone().unwrap_or_else(|| "-".into()),
                op.requested_by.clone(),
                age(&op.started_at),
                op.error.clone().unwrap_or_default(),
            ]);
        }
        table.print();
    })
}
