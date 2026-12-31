//! Following tasks through the daemon's event stream.

use super::{outcome, task_verdict, took, tree};
use crate::api::tasks::{TaskInfo, TaskTree};
use crate::api::{EventStream, Query, ServerEvent};
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format::{self, Brand, Tone, job_state, status, timestamp_hms, verdict};
use crate::output::live::Live;
use crate::output::text::{clean, view};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;
use tokio::time::{Instant, MissedTickBehavior};

/// Time between two drawings.
const FRAME: Duration = Duration::from_millis(100);
/// Shortest time between two reads of the task, however many events arrive.
pub(super) const REFRESH: Duration = Duration::from_millis(500);
/// Longest time without reading the task, in case an event got lost.
pub(super) const REFRESH_IDLE: Duration = Duration::from_secs(30);
/// Pause before connecting again.
pub(super) const RECONNECT: Duration = Duration::from_secs(2);
/// Failed connections in a row before giving up.
const MAX_RECONNECTS: u32 = 15;
/// Animation of running jobs.
const SPINNER: [&str; 10] = [
    "\u{280b}", "\u{2819}", "\u{2839}", "\u{2838}", "\u{283c}", "\u{2834}", "\u{2826}", "\u{2827}",
    "\u{2807}", "\u{280f}",
];

/// What to show while a task runs, on stderr except for events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// The artifact tree, redrawn in place; one line per change without a terminal.
    Tree,
    /// Every event as one JSON line on stdout.
    Events,
    /// Nothing.
    Quiet,
}

/// Follows task `id` until it finishes and returns its final state.
///
/// Events are not replayed, so the stream is opened before the task is read,
/// and every event only triggers another read.
pub(crate) async fn follow(ctx: &Context, id: i32, mode: Mode) -> Result<TaskInfo> {
    let mut stream = Some(open(ctx, id).await?);
    let mut screen = Screen::new(mode, view(&ctx.api.task(id).await?)?);
    screen.update(None, ctx.api.task_tree(id).await?);

    let mut ticks = tokio::time::interval(FRAME);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut read_at = Instant::now();
    let mut changed = false;
    let mut failures = 0;
    let mut reconnect_at = Instant::now();
    while !screen.task.finished() {
        let tick = tokio::select! {
            event = next(&mut stream) => {
                if let Some(event) = event {
                    changed |= screen.event(&event);
                } else {
                    // Streams end after 15 minutes and on daemon restarts.
                    stream = None;
                    reconnect_at = Instant::now();
                }
                false
            }
            _ = ticks.tick() => true,
        };
        if !tick {
            continue;
        }
        if stream.is_none() && Instant::now() >= reconnect_at {
            match open(ctx, id).await {
                Ok(reopened) => {
                    stream = Some(reopened);
                    changed = true;
                    failures = 0;
                }
                Err(e) if is_outage(&e) && failures < MAX_RECONNECTS => {
                    failures += 1;
                    reconnect_at = Instant::now() + RECONNECT;
                }
                Err(e) => return Err(e),
            }
        }
        let due = if changed { REFRESH } else { REFRESH_IDLE };
        if stream.is_some() && read_at.elapsed() >= due {
            match read(ctx, id).await {
                Ok((task, tree)) => {
                    screen.update(Some(task), tree);
                    changed = false;
                }
                Err(e) if is_outage(&e) => {
                    stream = None;
                    reconnect_at = Instant::now() + RECONNECT;
                }
                Err(e) => return Err(e),
            }
            read_at = Instant::now();
        }
        screen.draw()?;
    }
    screen.finish()
}

async fn open(ctx: &Context, id: i32) -> Result<EventStream> {
    let query = Query::default().with("task_id", Some(id));
    ctx.api.events(&["events"], &query).await
}

async fn read(ctx: &Context, id: i32) -> Result<(TaskInfo, TaskTree)> {
    let task = view(&ctx.api.task(id).await?)?;
    Ok((task, ctx.api.task_tree(id).await?))
}

/// The next event; `None` once the stream ended or broke. Waits forever
/// without a stream, which `select!` then ignores.
pub(super) async fn next(stream: &mut Option<EventStream>) -> Option<ServerEvent> {
    match stream {
        Some(stream) => stream.next().await.ok().flatten(),
        None => std::future::pending().await,
    }
}

/// The job, its share done and its message, from a `progress` event.
pub(super) fn job_progress(event: &ServerEvent) -> Option<(i64, (f64, String))> {
    if event.name != "progress" {
        return None;
    }
    let data: Value = serde_json::from_str(&event.data).ok()?;
    let message = clean(data["message"].as_str().unwrap_or_default()).into_owned();
    Some((
        data["job_id"].as_i64()?,
        (data["progress"].as_f64()?, message),
    ))
}

/// Whether the daemon may be back in a moment.
pub(super) fn is_outage(e: &CliError) -> bool {
    matches!(
        e,
        CliError::Unreachable { .. } | CliError::Http(_) | CliError::Api { status: 500.., .. }
    )
}

/// The followed task and how it is shown.
struct Screen {
    mode: Mode,
    live: Option<Live>,
    task: TaskInfo,
    tree: Option<TaskTree>,
    progress: tree::Progress,
    /// Last printed state per job, to print changes without a terminal.
    printed: HashMap<i64, String>,
    /// Last task status printed as an event.
    announced: Option<String>,
    frame: usize,
}

impl Screen {
    fn new(mode: Mode, task: TaskInfo) -> Self {
        Self {
            mode,
            live: (mode == Mode::Tree).then(Live::new).flatten(),
            task,
            tree: None,
            progress: tree::Progress::default(),
            printed: HashMap::new(),
            announced: None,
            frame: 0,
        }
    }

    /// Notes an event; `true` if the task has to be read again.
    fn event(&mut self, event: &ServerEvent) -> bool {
        if self.mode == Mode::Events {
            println!("{}", event.data);
            if event.name == "task"
                && let Ok(data) = serde_json::from_str::<Value>(&event.data)
            {
                self.announced = data["status"].as_str().map(str::to_owned);
            }
        }
        if event.name != "progress" {
            return event.name != "indicator";
        }
        self.progress.jobs.extend(job_progress(event));
        false
    }

    fn update(&mut self, task: Option<TaskInfo>, tree: TaskTree) {
        let first = self.tree.is_none();
        let old = self.task.status.clone();
        if let Some(task) = task {
            self.task = task;
        }
        if self.mode == Mode::Tree && self.live.is_none() {
            for job in &tree.jobs {
                if self.printed.get(&job.id) != Some(&job.state) {
                    let state = Tone::of(job_state(&job.state)).label(tree::state_text(job));
                    let notes = tree::job_notes(job).join("  ");
                    eprintln!("[{}] {} {state} {notes}", timestamp_hms(), job.analyzer);
                    self.printed.insert(job.id, job.state.clone());
                }
            }
            if first || old != self.task.status {
                let state = status(&self.task.status);
                eprintln!("[{}] task {} {state}", timestamp_hms(), self.task.id);
            }
        }
        // The stream only carries changes: the state on connecting, and one
        // whose event got lost, are told in the same form.
        if self.mode == Mode::Events && self.announced.as_ref() != Some(&self.task.status) {
            let state = json!({
                "kind": "task",
                "task_id": self.task.id,
                "status": self.task.status,
            });
            println!("{state}");
            self.announced = Some(self.task.status.clone());
        }
        self.tree = Some(tree);
    }

    fn lines(&self) -> Vec<String> {
        let jobs = self.tree.as_ref().map_or(&[][..], |tree| &tree.jobs);
        let over = jobs.iter().filter(|j| j.finished()).count();
        let mut head = vec![
            status(&self.task.status),
            Brand::dim()
                .apply_to(format!("{over} of {} jobs done", jobs.len()))
                .to_string(),
        ];
        if let Some(took) = took(&self.task) {
            head.insert(1, took);
        }
        let mut lines = vec![format!("{}{}", format::INDENT, head.join("   "))];
        if let Some(tree) = &self.tree {
            lines.extend(
                tree::lines(tree, &self.progress)
                    .iter()
                    .map(|line| format!("{}{line}", format::INDENT)),
            );
        }
        lines
    }

    fn draw(&mut self) -> Result<()> {
        if self.live.is_none() {
            return Ok(());
        }
        self.frame += 1;
        self.progress.spinner = Some(SPINNER[self.frame % SPINNER.len()].to_owned());
        let lines = self.lines();
        if let Some(live) = &mut self.live {
            live.draw(&lines)?;
        }
        Ok(())
    }

    /// Leaves the finished tree in the scrollback.
    fn finish(mut self) -> Result<TaskInfo> {
        self.progress = tree::Progress::default();
        let lines = self.lines();
        if let Some(live) = self.live {
            live.finish(&lines)?;
        }
        Ok(self.task)
    }
}

/// Prints how a followed task ended.
pub(crate) fn print_outcome(task: &TaskInfo) {
    println!();
    println!(
        "{}{}  {}  {}",
        format::INDENT,
        task.target,
        status(&task.status),
        task_verdict(task)
    );
    let reasons = outcome::main_reasons(task);
    if !reasons.is_empty() {
        format::warn("The analysis is incomplete:");
        for reason in reasons {
            format::note(format!("  {reason}"));
        }
    }
    format::hint(format!("malbox task report {}", task.id));
}

/// Prints status changes of every visible task until interrupted.
pub(super) async fn all(ctx: &Context) -> Result<()> {
    let mut failures = 0;
    loop {
        match ctx.api.events(&["events"], &Query::default()).await {
            Ok(mut stream) => {
                if failures == 0 {
                    format::note("Following every task you can see; stop with Ctrl-C");
                }
                failures = 0;
                while let Ok(Some(event)) = stream.next().await {
                    print_event(ctx, &event)?;
                }
            }
            Err(e) if is_outage(&e) && failures > 0 && failures < MAX_RECONNECTS => {}
            Err(e) => return Err(e),
        }
        failures += 1;
        tokio::time::sleep(RECONNECT).await;
    }
}

fn print_event(ctx: &Context, event: &ServerEvent) -> Result<()> {
    if ctx.json() {
        println!("{}", event.data);
        return Ok(());
    }
    let data: Value = view(&serde_json::from_str(&event.data)?)?;
    let text = |key: &str| data[key].as_str().unwrap_or("?");
    let line = match event.name.as_str() {
        "task" => status(text("status")),
        "indicator" => format!(
            "{} {} {}",
            text("indicator_kind"),
            text("value"),
            verdict(data["to"].as_str(), None)
        ),
        _ => return Ok(()),
    };
    let at = Brand::dim().apply_to(timestamp_hms());
    println!("{}{at}  task {}  {line}", format::INDENT, data["task_id"]);
    Ok(())
}
