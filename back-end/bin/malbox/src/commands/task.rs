pub(crate) mod artifacts;
pub(crate) mod explore;
pub(crate) mod logs;
pub(crate) mod outcome;
mod tree;
pub(crate) mod watch;

use crate::api::Query;
use crate::api::tasks::{ArtifactInfo, JobInfo, JobLogInfo, TASK_PAGES, TaskInfo, TaskTree};
use crate::commands::explore::{Opens, Place, explore};
use crate::commands::{Command, report};
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::content::{ContentKind, write_content};
use crate::output::format::{self, fuzzy_select, job_state, status, verdict};
use crate::output::table::{Detail, Table};
use crate::output::text::{age, bytes, elapsed, join, time, view};
use crate::types::{LimitArgs, Moment, Platform, TaskVisibility};
use clap::{Args, Parser, Subcommand, ValueEnum};
use reqwest::Method;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

/// List, follow and control analysis tasks.
#[derive(Parser)]
#[command(after_help = "Examples:\n  \
                  malbox task                        explore interactively\n  \
                  malbox task list --status running,pending\n  \
                  malbox task list --since 2h --tag phishing\n  \
                  malbox task watch 7\n  \
                  malbox task report 7\n  \
                  malbox task logs 7 42 --log 3")]
pub(crate) struct TaskCommand {
    #[command(subcommand)]
    command: Option<TaskCommands>,
}

#[derive(Subcommand)]
enum TaskCommands {
    /// List tasks, newest first
    List(ListArgs),
    /// Count tasks per status
    Count(FilterArgs),
    /// Show a task and its artifacts
    Show(TaskArg),
    /// Show what the plugins found
    Report(ReportArgs),
    /// List a task's indicators with their current verdicts
    Indicators(TaskArg),
    /// Show a task's artifact tree with its jobs
    Tree(TaskArg),
    /// Follow a task until it finishes
    #[command(after_help = "Examples:\n  \
                            malbox task watch 7\n  \
                            malbox task watch --all\n  \
                            malbox task watch 7 --json    one JSON event per line")]
    Watch(WatchArgs),
    /// List a task's job logs or print one
    #[command(after_help = "Examples:\n  \
                            malbox task logs 7            jobs that have logs\n  \
                            malbox task logs 7 42         logs of job 42\n  \
                            malbox task logs 7 42 --log 3")]
    Logs(LogsArgs),
    /// Cancel tasks, or one job of a task
    Cancel(CancelArgs),
    /// Set who may see a task besides its owner
    Visibility {
        /// Task ID
        id: i32,
        /// private or instance
        #[arg(value_enum, hide_possible_values = true)]
        visibility: TaskVisibility,
    },
}

#[derive(Args)]
struct TaskArg {
    /// Task ID (pick from a list if omitted)
    id: Option<i32>,
}

#[derive(Clone, Copy, ValueEnum)]
enum TaskStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Canceled,
}

#[derive(Args)]
struct FilterArgs {
    /// Only these statuses: pending, running, completed, failed, canceled
    #[arg(long, value_enum, value_delimiter = ',', hide_possible_values = true)]
    status: Vec<TaskStatus>,
    /// Only tasks for this guest platform
    #[arg(long, value_enum)]
    platform: Option<Platform>,
    /// Only tasks submitted by this user
    #[arg(long, value_name = "USERNAME")]
    owner: Option<String>,
    /// Only tasks with this tag
    #[arg(long)]
    tag: Option<String>,
    /// Only tasks submitted since then: an age (2h, 7d) or a date
    #[arg(long, value_name = "WHEN")]
    since: Option<Moment>,
    /// Only tasks submitted until then: an age (2h, 7d) or a date
    #[arg(long, value_name = "WHEN")]
    until: Option<Moment>,
}

impl FilterArgs {
    fn query(self) -> Query {
        let status: Vec<String> = self
            .status
            .iter()
            .filter_map(ValueEnum::to_possible_value)
            .map(|value| value.get_name().to_owned())
            .collect();
        Query::default()
            .with("status", (!status.is_empty()).then(|| status.join(",")))
            .with("platform", self.platform)
            .with("owner", self.owner)
            .with("tag", self.tag)
            .with("after", self.since)
            .with("before", self.until)
    }
}

#[derive(Args)]
struct ListArgs {
    #[command(flatten)]
    filter: FilterArgs,
    #[command(flatten)]
    limit: LimitArgs,
}

#[derive(Args)]
struct ReportArgs {
    #[command(flatten)]
    task: TaskArg,
    /// Only this plugin's report, with all its sections
    #[arg(long, value_name = "NAME")]
    plugin: Option<String>,
    /// Report on this artifact instead of the submitted sample
    #[arg(long, value_name = "ID")]
    artifact: Option<i64>,
    /// Include the sections of every plugin's report
    #[arg(long, conflicts_with = "plugin")]
    full: bool,
}

#[derive(Args)]
struct WatchArgs {
    #[command(flatten)]
    task: TaskArg,
    /// Follow every task you can see
    #[arg(long, conflicts_with = "id")]
    all: bool,
}

#[derive(Args)]
struct LogsArgs {
    /// Task ID
    id: i32,
    /// Job ID; lists the jobs that have logs if omitted
    job: Option<i64>,
    /// Print this log
    #[arg(long, value_name = "ID", requires = "job")]
    log: Option<i64>,
    /// Write the log to this file
    #[arg(short, long, value_name = "FILE", requires = "log")]
    output: Option<PathBuf>,
}

#[derive(Args)]
struct CancelArgs {
    /// Task IDs
    #[arg(required = true)]
    ids: Vec<i32>,
    /// Cancel only this job of the task
    #[arg(long, value_name = "ID")]
    job: Option<i64>,
}

impl Command for TaskCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let Some(command) = self.command else {
            let place = Place::Tasks {
                sample: None,
                enter: Opens::Report,
            };
            return explore(ctx, place).await;
        };
        match command {
            TaskCommands::List(args) => list(ctx, args).await,
            TaskCommands::Count(filter) => count(ctx, filter).await,
            TaskCommands::Show(task) => show(ctx, pick(ctx, task).await?).await,
            TaskCommands::Report(args) => show_report(ctx, args).await,
            TaskCommands::Indicators(task) => indicators(ctx, pick(ctx, task).await?).await,
            TaskCommands::Tree(task) => show_tree(ctx, pick(ctx, task).await?).await,
            TaskCommands::Watch(WatchArgs { all: true, .. }) => watch::all(ctx).await,
            TaskCommands::Watch(args) => {
                let id = pick(ctx, args.task).await?;
                let mode = if ctx.json() {
                    watch::Mode::Events
                } else {
                    watch::Mode::Tree
                };
                let task = watch::follow(ctx, id, mode).await?;
                if !ctx.json() {
                    watch::print_outcome(&task);
                }
                Ok(())
            }
            TaskCommands::Logs(args) => logs(ctx, args).await,
            TaskCommands::Cancel(args) => cancel(ctx, args).await,
            TaskCommands::Visibility { id, visibility } => {
                set_visibility(ctx, id, visibility).await
            }
        }
    }
}

/// The given task ID, or one picked from the newest tasks.
async fn pick(ctx: &Context, task: TaskArg) -> Result<i32> {
    if let Some(id) = task.id {
        return Ok(id);
    }
    let listing = ctx
        .api
        .list(&["tasks"], &Query::default(), TASK_PAGES, Some(200))
        .await?;
    let tasks: Vec<TaskInfo> = view(&listing.items)?;
    let items: Vec<String> = tasks
        .iter()
        .map(|t| {
            format!(
                "{}  {}  {}  {}",
                t.id,
                t.target,
                t.status,
                age(&t.created_on)
            )
        })
        .collect();
    fuzzy_select("Task", &items)?
        .map(|index| tasks[index].id)
        .ok_or_else(|| CliError::InvalidArgument("name a task ID".into()))
}

async fn list(ctx: &Context, args: ListArgs) -> Result<()> {
    let query = args.filter.query();
    let listing = ctx
        .api
        .list(&["tasks"], &query, TASK_PAGES, args.limit.max())
        .await?;
    // Counted only when the list does not show it.
    let total = if listing.more && !ctx.json() {
        let count = ctx.api.get_with(&["tasks", "count"], &query).await?;
        count["total"].as_u64()
    } else {
        None
    };
    ctx.render(&listing.items, |tasks: Vec<TaskInfo>| {
        if tasks.is_empty() {
            format::empty_with_hint("No tasks found.", "malbox submit <file>");
            return;
        }
        let mut table = Table::new(&[
            "ID", "STATUS", "VERDICT", "TARGET", "OWNER", "FILES", "ERRORS", "CREATED",
        ]);
        for column in [0, 1, 2] {
            table.pin(column);
        }
        for t in &tasks {
            let mut state = status(&t.status);
            if t.partial {
                state.push_str(" (incomplete)");
            }
            table.row([
                t.id.to_string(),
                state,
                task_verdict(t),
                t.target.clone(),
                t.owner.clone().unwrap_or_else(|| "-".into()),
                t.artifact_count.to_string(),
                t.error_count.to_string(),
                age(&t.created_on),
            ]);
        }
        table.print();
        if let Some(total) = total {
            format::note(format!(
                "{} of {total} tasks; use --limit or --all for more",
                tasks.len()
            ));
        }
    })
}

/// The task's verdict and score for display.
pub(crate) fn task_verdict(task: &TaskInfo) -> String {
    let v = task.verdict.as_ref();
    verdict(
        v.map(|v| v.classification.as_str()),
        v.and_then(|v| v.score),
    )
}

async fn count(ctx: &Context, filter: FilterArgs) -> Result<()> {
    #[derive(Deserialize)]
    struct Count {
        total: u64,
        by_status: BTreeMap<String, u64>,
    }
    let count = ctx
        .api
        .get_with(&["tasks", "count"], &filter.query())
        .await?;
    ctx.render(&count, |count: Count| {
        let mut detail = Detail::new();
        for (state, n) in &count.by_status {
            detail.field(&status(state), n);
        }
        detail.field("total", count.total).print();
    })
}

async fn show(ctx: &Context, id: i32) -> Result<()> {
    let raw = ctx.api.task(id).await?;
    if ctx.json() {
        return print_json(&raw);
    }
    let task: TaskInfo = view(&raw)?;
    let tree = ctx.api.task_tree(id).await?;

    let mut detail = Detail::new();
    detail
        .field("Task", task.id)
        .field("Status", status(&task.status))
        .field("Verdict", task_verdict(&task))
        .field("Target", &task.target);
    if let Some(sample) = &task.sample {
        detail
            .field("Type", &sample.file_type)
            .field("Size", bytes(sample.file_size))
            .field("SHA-256", &sample.sha256);
    }
    detail
        .field_opt("Platform", Some(&task.platform).filter(|p| !p.is_empty()))
        .field_opt("Machine", task.machine_id)
        .field_list("Tags", task.tags.as_deref().unwrap_or_default())
        .field_opt("Owner", task.owner.as_deref())
        .field("Visibility", &task.visibility)
        .field("Priority", task.priority)
        .field("Timeout", format!("{}s", task.timeout))
        .field("Errors", task.error_count)
        .field_opt("Detonated", detonations(&tree))
        .field("Submitted", time(&task.created_on))
        .field_opt("Finished", task.completed_on.as_deref().map(time))
        .field_opt("Took", took(&task));
    detail.print();

    let missing = outcome::missing(&task);
    if !missing.is_empty() {
        format::section_header("Incomplete");
        for reason in missing {
            println!("{}{reason}", format::INDENT);
        }
    }
    if !tree.artifacts.is_empty() {
        format::section_header(&format!("Artifacts ({})", tree.artifacts.len()));
        let mut table = Table::new(&["ID", "NAME", "TYPE", "STATE", "VERDICT", "SIZE"]);
        table.pin(0);
        for a in &tree.artifacts {
            let v = a.verdict.as_ref();
            table.row([
                a.id.to_string(),
                a.name.clone(),
                a.artifact_type.clone(),
                artifact_state(a),
                verdict(
                    v.map(|v| v.classification.as_str()),
                    v.and_then(|v| v.score),
                ),
                bytes(a.size_bytes),
            ]);
        }
        table.print();
    }
    if task.finished() {
        format::hint(format!("malbox task report {id}"));
    } else {
        format::hint(format!("malbox task watch {id}"));
    }
    Ok(())
}

/// How each detonation of the task ended, one line each.
fn detonations(tree: &TaskTree) -> Option<String> {
    let lines: Vec<String> = tree
        .jobs
        .iter()
        .filter_map(|j| {
            let end = outcome::detonation_end(j.detonation_end.as_ref()?);
            Some(format!("{}, #{}: {end}", j.analyzer, j.artifact_id))
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// How long the task ran, or has been running.
pub(crate) fn took(task: &TaskInfo) -> Option<String> {
    elapsed(task.started_on.as_deref()?, task.completed_on.as_deref())
}

/// An artifact's state with what canceled or dropped it.
fn artifact_state(a: &ArtifactInfo) -> String {
    let mut state = status(&a.state);
    if let Some(why) = outcome::artifact_reason(a) {
        let _ = write!(state, " ({why})");
    }
    state
}

async fn show_report(ctx: &Context, args: ReportArgs) -> Result<()> {
    let id = pick(ctx, args.task).await?;
    let task = id.to_string();
    let query = Query::default().with("artifact_id", args.artifact);
    if let Some(plugin) = &args.plugin {
        let path = ["tasks", &task, "report", "plugins", plugin];
        let value = ctx.api.get_with(&path, &query).await?;
        return ctx.render(&value, |r| report::plugin_page(&r).print());
    }
    let query = query.with("include", args.full.then_some("sections"));
    let value = ctx
        .api
        .get_with(&["tasks", &task, "report"], &query)
        .await?;
    ctx.render(&value, |report: report::TaskReport| {
        let subject = args.artifact.map_or_else(
            || "the submitted file".to_owned(),
            |id| format!("artifact {id}"),
        );
        report::task_page(&report, &subject).print();
    })
}

async fn indicators(ctx: &Context, id: i32) -> Result<()> {
    #[derive(Deserialize)]
    struct Indicators {
        indicators: Vec<Indicator>,
        total: usize,
    }
    #[derive(Deserialize)]
    struct Indicator {
        #[serde(rename = "indicator_id")]
        id: i64,
        kind: String,
        value: String,
        verdict: Option<String>,
        score: Option<i64>,
        changes: Vec<Change>,
    }
    #[derive(Deserialize)]
    struct Change {
        connector: String,
        analysis_verdict: Option<String>,
        live_verdict: Option<String>,
    }
    let value = ctx
        .api
        .get(&["tasks", &id.to_string(), "indicators"])
        .await?;
    ctx.render(&value, |list: Indicators| {
        if list.indicators.is_empty() {
            format::note("No indicators.");
            return;
        }
        let mut table = Table::new(&["ID", "KIND", "VALUE", "VERDICT", "CHANGED SINCE"]);
        table.pin(0);
        for i in &list.indicators {
            let changes: Vec<String> = i
                .changes
                .iter()
                .map(|c| {
                    let name = |v: &Option<String>| v.clone().unwrap_or_else(|| "none".into());
                    format!(
                        "{}: {} \u{2192} {}",
                        c.connector,
                        name(&c.analysis_verdict),
                        name(&c.live_verdict)
                    )
                })
                .collect();
            table.row([
                i.id.to_string(),
                i.kind.clone(),
                i.value.clone(),
                verdict(i.verdict.as_deref(), i.score),
                join(&changes),
            ]);
        }
        table.print();
        if list.total > list.indicators.len() {
            format::note(format!("{} of {}", list.indicators.len(), list.total));
        }
    })
}

async fn show_tree(ctx: &Context, id: i32) -> Result<()> {
    let value = ctx.api.get(&["tasks", &id.to_string(), "tree"]).await?;
    ctx.render(&value, |tree: TaskTree| {
        for line in tree::lines(&tree, &tree::Progress::default()) {
            println!("{}{line}", format::INDENT);
        }
    })
}

async fn logs(ctx: &Context, args: LogsArgs) -> Result<()> {
    let id = args.id.to_string();
    let Some(job) = args.job else {
        let jobs = ctx.api.get(&["tasks", &id, "jobs"]).await?;
        return ctx.render(&jobs, |jobs: Vec<JobInfo>| {
            let mut table = Table::new(&["JOB", "PLUGIN", "STATE", "LOGS"]);
            let with_logs = jobs.iter().filter(|j| j.log_count > 0);
            let mut any = false;
            for j in with_logs {
                any = true;
                table.row([
                    j.id.to_string(),
                    j.analyzer.clone(),
                    status(job_state(&j.state)),
                    j.log_count.to_string(),
                ]);
            }
            table.print();
            if any {
                format::hint(format!("malbox task logs {id} <JOB>"));
            } else {
                format::note("No job of this task stored a log.");
            }
        });
    };
    let job = job.to_string();
    let listing = ctx.api.get(&["tasks", &id, "jobs", &job, "logs"]).await?;
    let Some(log) = args.log else {
        return ctx.render(&listing, |logs: Vec<JobLogInfo>| {
            if logs.is_empty() {
                format::note("No logs.");
                return;
            }
            let mut table = Table::new(&["LOG", "PLUGIN", "NAME", "FORMAT", "SIZE", "ATTEMPT"]);
            table.pin(0);
            for l in &logs {
                let mut size = bytes(l.size_bytes);
                if l.truncated {
                    size.push_str(" (cut)");
                }
                table.row([
                    l.id.to_string(),
                    l.plugin.clone(),
                    l.name.clone(),
                    l.format.clone(),
                    size,
                    l.attempt.to_string(),
                ]);
            }
            table.print();
            format::hint(format!("malbox task logs {id} {job} --log <LOG>"));
        });
    };
    let entry = view::<Vec<JobLogInfo>>(&listing)?
        .into_iter()
        .find(|l| l.id == log)
        .ok_or_else(|| CliError::NotFound(format!("job {job} has no log {log}")))?;
    let path = [
        "tasks",
        &id,
        "jobs",
        &job,
        "logs",
        &log.to_string(),
        "content",
    ];
    let content = ctx.api.download(&path).await?;
    let kind = match entry.format.as_str() {
        "json" => ContentKind::Json,
        "bytes" => ContentKind::Binary,
        _ => ContentKind::Text,
    };
    write_content(&content, kind, args.output.as_deref())
}

async fn cancel(ctx: &Context, args: CancelArgs) -> Result<()> {
    if let Some(job) = args.job {
        let [id] = args.ids[..] else {
            return Err(CliError::InvalidArgument("--job takes one task ID".into()));
        };
        let path = ["tasks", &id.to_string(), "jobs", &job.to_string(), "cancel"];
        ctx.api.send(Method::POST, &path, None).await?;
        ctx.done(format!("Job {job} of task {id} canceled"));
        return Ok(());
    }
    for id in args.ids {
        ctx.api
            .send(Method::POST, &["tasks", &id.to_string(), "cancel"], None)
            .await?;
        ctx.done(format!("Task {id} canceled"));
    }
    Ok(())
}

async fn set_visibility(ctx: &Context, id: i32, visibility: TaskVisibility) -> Result<()> {
    let body = json!({ "visibility": visibility.to_string() });
    let task = ctx
        .api
        .send(Method::PATCH, &["tasks", &id.to_string()], Some(&body))
        .await?;
    ctx.render(&task, |_: serde_json::Value| {
        let who = match visibility {
            TaskVisibility::Private => "only its owner",
            TaskVisibility::Instance => "every user",
        };
        format::success(format!("Task {id} is now visible to {who}"));
    })
}
