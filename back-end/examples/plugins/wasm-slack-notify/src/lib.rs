//! Example task connector: posts each finished task whose verdict is at
//! least `min_verdict` to a Slack channel through an incoming webhook.
//!
//! It runs once per completed task, after every other plugin. The webhook's
//! secret path never enters the component: the URL names it as
//! `{secret.webhook_path}` and the host fills it in.

use std::fmt::Write as _;

use malbox_wasm_sdk::connector::{Connector, Context, Outcome};
use malbox_wasm_sdk::http::Request;
use malbox_wasm_sdk::report::{Classification, TaskSummary};
use malbox_wasm_sdk::Failure;
use serde::Deserialize;

const WEBHOOK: &str = "https://hooks.slack.com/services/{secret.webhook_path}";

/// Indicators listed in the message at most.
const MAX_LISTED: usize = 10;

#[derive(Deserialize)]
struct Params {
    min_verdict: Classification,
    ui_url: String,
}

struct SlackNotify;

impl Connector for SlackNotify {
    fn task(ctx: &Context, task: &TaskSummary) -> Result<Outcome, Failure> {
        let params: Params = ctx.params()?;
        let Some(verdict) = task.verdict else {
            return Ok(Outcome::Nothing);
        };
        if verdict.severity() < params.min_verdict.severity() {
            return Ok(Outcome::Nothing);
        }
        Request::post(WEBHOOK)
            .json(&serde_json::json!({ "text": message(task, verdict, &params.ui_url) }))?
            .send()?
            .raise_for_status()?;
        Ok(ctx
            .report()
            .summary(format!("Posted to Slack as {}", label(verdict)))
            .build()
            .into())
    }
}

/// The Slack message (`mrkdwn`) for `task`.
fn message(task: &TaskSummary, verdict: Classification, ui_url: &str) -> String {
    let mut text = format!(
        "*Malbox task {}*: `{}` is *{}*",
        task.task_id,
        escape(&task.target),
        label(verdict)
    );
    if let Some(score) = task.score {
        let _ = write!(text, " (score {score})");
    }
    let _ = write!(text, "\nSHA-256: `{}`", task.sha256);
    if !task.labels.is_empty() {
        let _ = write!(text, "\nLabels: {}", escape(&task.labels.join(", ")));
    }
    if !task.indicators.is_empty() {
        let _ = write!(text, "\nIndicators ({}):", task.indicators.len());
        for indicator in task.indicators.iter().take(MAX_LISTED) {
            let _ = write!(
                text,
                "\n• {}: `{}`",
                indicator.kind,
                escape(&indicator.value)
            );
        }
    }
    if !ui_url.is_empty() {
        let _ = write!(
            text,
            "\n<{}/submissions/{}|Open in Malbox>",
            ui_url.trim_end_matches('/'),
            task.task_id
        );
    }
    text
}

fn label(verdict: Classification) -> &'static str {
    match verdict {
        Classification::Clean => "clean",
        Classification::Unknown => "unknown",
        Classification::Suspicious => "suspicious",
        Classification::Malicious => "malicious",
    }
}

/// `text` with the characters Slack treats as markup escaped, so sample
/// names and indicators cannot inject links or mentions.
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

malbox_wasm_sdk::export_connector!(SlackNotify);
