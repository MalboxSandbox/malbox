//! The interactive task list.

use super::watch::{self, RECONNECT, REFRESH, is_outage};
use super::{task_verdict, took};
use crate::api::tasks::{JobInfo, TASK_PAGES, TaskInfo};
use crate::api::{ApiClient, Query};
use crate::commands::explore::{Opens, Place};
use crate::commands::report;
use crate::error::{CliError, Result};
use crate::output::format::{Brand, Tone, status};
use crate::output::text::{age, bytes, join, plural, short_hash, view};
use crate::tui::{Feed, Row, Scope, Ui, View};
use console::Key;
use reqwest::Method;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use tokio::sync::watch as latest;

/// Tasks read at first, and added when the end of the list comes near.
const PAGE: usize = 100;
/// Most tasks whose jobs are counted; each takes a request.
const COUNTED: usize = 10;
/// Pause between two reads while tasks run: the stream of every task carries
/// no job changes.
const ACTIVE: Duration = Duration::from_secs(3);
/// Longest time without reading the tasks, in case an event got lost.
const IDLE: Duration = Duration::from_secs(30);
/// The tabs with the statuses they show.
const TABS: [(&str, &[&str]); 3] = [
    ("All", &[]),
    ("Running", &["pending", "running"]),
    ("Failed", &["failed"]),
];

/// What the feed reads.
#[derive(Debug, Clone)]
struct Want {
    sample: Option<String>,
    tab: usize,
    limit: usize,
    /// Raised to read again at once.
    nudges: usize,
}

/// The tasks at one moment.
#[derive(Debug)]
pub(crate) struct Snapshot {
    tab: usize,
    tasks: Vec<TaskInfo>,
    more: bool,
    /// Tasks per status; absent for the tasks of one sample.
    counts: Option<BTreeMap<String, u64>>,
    /// Jobs over and jobs in total of running tasks.
    jobs: HashMap<i32, (usize, usize)>,
}

impl Snapshot {
    async fn read(api: &ApiClient, want: &Want) -> Result<Self> {
        let mut snapshot = Self {
            tab: want.tab,
            tasks: Vec::new(),
            more: false,
            counts: None,
            jobs: HashMap::new(),
        };
        if let Some(sha256) = &want.sample {
            let overview = api.get(&["samples", sha256]).await?;
            // Tasks it was submitted in and those that found it in something.
            let ids = |list: &str, key: &str| -> Vec<i64> {
                let list = overview[list].as_array().into_iter().flatten();
                list.filter_map(|item| item[key].as_i64()).collect()
            };
            let mut ids = [ids("tasks", "id"), ids("appearances", "task_id")].concat();
            ids.sort_unstable_by(|a, b| b.cmp(a));
            ids.dedup();
            for id in ids.into_iter().take(PAGE) {
                let task = api.get(&["tasks", &id.to_string()]).await?;
                snapshot.tasks.push(view(&task)?);
            }
        } else {
            let statuses = TABS[want.tab].1;
            let query =
                Query::default().with("status", (!statuses.is_empty()).then(|| statuses.join(",")));
            let listing = api
                .list(&["tasks"], &query, TASK_PAGES, Some(want.limit))
                .await?;
            snapshot.tasks = view(&listing.items)?;
            snapshot.more = listing.more;
            let counts = api.get(&["tasks", "count"]).await?;
            snapshot.counts = Some(view(&counts["by_status"])?);
        }
        let running = snapshot.tasks.iter().filter(|t| t.status == "running");
        for task in running.take(COUNTED) {
            let jobs = api.get(&["tasks", &task.id.to_string(), "jobs"]).await?;
            let jobs: Vec<JobInfo> = view(&jobs)?;
            let over = jobs.iter().filter(|j| j.finished()).count();
            snapshot.jobs.insert(task.id, (over, jobs.len()));
        }
        Ok(snapshot)
    }
}

#[derive(Debug)]
pub(crate) enum Event {
    Read(Snapshot),
    /// The daemon did not answer; the feed tries again.
    Lost(CliError),
    Canceled(i32, Result<Value>),
}

/// Cancel this task.
#[derive(Debug)]
pub(crate) struct Cancel(i32);

/// Tasks, kept up to date while shown.
#[derive(Debug)]
pub(crate) struct Tasks {
    now: Snapshot,
    want: latest::Sender<Want>,
    enter: Opens,
}

impl Tasks {
    pub(crate) async fn load(
        api: &ApiClient,
        sample: Option<String>,
        enter: Opens,
    ) -> Result<Self> {
        let want = Want {
            sample,
            tab: 0,
            limit: PAGE,
            nudges: 0,
        };
        Ok(Self {
            now: Snapshot::read(api, &want).await?,
            want: latest::Sender::new(want),
            enter,
        })
    }

    fn task(&self, id: i32) -> Option<&TaskInfo> {
        self.now.tasks.iter().find(|t| t.id == id)
    }

    fn count(&self, tab: usize) -> u64 {
        let statuses = TABS[tab].1;
        self.now.counts.as_ref().map_or(0, |counts| {
            counts
                .iter()
                .filter(|(status, _)| statuses.is_empty() || statuses.contains(&status.as_str()))
                .map(|(_, n)| n)
                .sum()
        })
    }

    fn cells(&self, t: &TaskInfo, spinner: &str) -> Vec<String> {
        let running = t.status == "running";
        let tone = Tone::of(&t.status);
        let mark = if running { spinner } else { tone.symbol() };
        let mut state = t.status.clone();
        if t.partial {
            state.push_str(" (incomplete)");
        }
        let result = match self.now.jobs.get(&t.id) {
            Some((over, total)) if running => format!("{over} of {total} jobs"),
            _ => task_verdict(t),
        };
        let when = if running {
            took(t).unwrap_or_default()
        } else {
            age(&t.created_on)
        };
        vec![
            tone.style().apply_to(mark).to_string(),
            t.id.to_string(),
            t.target.clone(),
            tone.style().apply_to(state).to_string(),
            result,
            Brand::dim().apply_to(when).to_string(),
        ]
    }
}

/// Reads the tasks whenever one changed, `want` changed, or time passed.
async fn follow(api: ApiClient, mut want: latest::Receiver<Want>, feed: Feed<Event>) {
    let mut stream = None;
    loop {
        // Events are not replayed: the stream is opened before the read.
        if stream.is_none() {
            stream = api.events(&["events"], &Query::default()).await.ok();
        }
        let wanted = want.borrow_and_update().clone();
        let active = match Snapshot::read(&api, &wanted).await {
            Ok(snapshot) => {
                let active = snapshot.tasks.iter().any(|t| !t.finished());
                feed.send(Event::Read(snapshot));
                active
            }
            Err(e) => {
                let outage = is_outage(&e);
                feed.send(Event::Lost(e));
                if !outage {
                    // Asking again would only repeat it.
                    if want.changed().await.is_err() {
                        return;
                    }
                    continue;
                }
                stream = None;
                tokio::time::sleep(RECONNECT).await;
                continue;
            }
        };
        let timer = tokio::time::sleep(if active { ACTIVE } else { IDLE });
        tokio::pin!(timer);
        loop {
            tokio::select! {
                changed = want.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    break;
                }
                () = &mut timer => break,
                event = watch::next(&mut stream) => match event {
                    Some(event) if matches!(event.name.as_str(), "task" | "resync") => {
                        // Changes come in bursts.
                        tokio::time::sleep(REFRESH).await;
                        break;
                    }
                    Some(_) => {}
                    None => stream = None,
                },
            }
        }
    }
}

impl View for Tasks {
    type Key = i32;
    type Event = Event;
    type Action = Cancel;

    const PINNED: &'static [usize] = &[0, 1, 3, 4, 5];

    fn title(&self) -> String {
        match &self.want.borrow().sample {
            Some(sha256) => format!("Tasks of {}", short_hash(sha256)),
            None if self.enter == Opens::Artifacts => "Artifacts of which task?".into(),
            None => "Tasks".into(),
        }
    }

    fn tabs(&self) -> Vec<String> {
        if self.now.counts.is_none() {
            return Vec::new();
        }
        TABS.iter()
            .enumerate()
            .map(|(tab, (name, _))| format!("{name} {}", self.count(tab)))
            .collect()
    }

    fn facts(&self) -> String {
        if self.now.more {
            format!("newest {}", self.now.tasks.len())
        } else {
            String::new()
        }
    }

    fn rows(&self, tab: usize, spinner: &str, _scope: Scope) -> Vec<Row<i32>> {
        // Until a new tab is read, it shows what is known already.
        let statuses = TABS[tab].1;
        self.now
            .tasks
            .iter()
            .filter(|t| statuses.is_empty() || statuses.contains(&t.status.as_str()))
            .map(|t| Row {
                key: t.id,
                cells: self.cells(t, spinner),
                search: format!(
                    "{} {} {} {} {} {} {}",
                    t.id,
                    t.target,
                    t.status,
                    t.owner.as_deref().unwrap_or_default(),
                    join(t.tags.as_deref().unwrap_or_default()),
                    t.verdict.as_ref().map_or("", |v| &v.classification),
                    t.sample.as_ref().map_or("", |s| &s.sha256),
                ),
            })
            .collect()
    }

    fn details(&self, key: &i32) -> Vec<String> {
        let Some(t) = self.task(*key) else {
            return Vec::new();
        };
        let label = |label: &str| Brand::dim().apply_to(format!("{label:<10}")).to_string();
        let mut lines = Vec::new();
        match &t.sample {
            Some(s) => {
                lines.push(format!("{}, {}", s.file_type, bytes(s.file_size)));
                lines.push(format!("{}{}", label("SHA-256"), s.sha256));
            }
            None => lines.push(t.target.clone()),
        }
        let mut facts = vec![age(&t.created_on)];
        facts.extend(t.owner.as_ref().map(|owner| format!("by {owner}")));
        let verb = if t.finished() { "took" } else { "running for" };
        facts.extend(took(t).map(|took| format!("{verb} {took}")));
        lines.push(format!("{}{}", label("Submitted"), facts.join(", ")));
        let mut notes = Vec::new();
        if t.error_count > 0 {
            let count = usize::try_from(t.error_count).unwrap_or(0);
            notes.push(format!("{} failed", plural(count, "job")));
        }
        if let Some(tags) = t.tags.as_ref().filter(|tags| !tags.is_empty()) {
            notes.push(format!("tags {}", join(tags)));
        }
        // Counted when the task ends.
        if let Ok(count @ 1..) = usize::try_from(t.artifact_count) {
            notes.push(plural(count, "file"));
        }
        if !notes.is_empty() {
            lines.push(format!("{}{}", label("Notes"), notes.join(", ")));
        }
        lines
    }

    fn help(&self, key: Option<&i32>) -> Vec<(&'static str, &'static str)> {
        let mut help = Vec::new();
        if let Some(task) = key.and_then(|id| self.task(*id)) {
            help.extend(match self.enter {
                Opens::Report => [("enter", "report"), ("a", "artifacts")],
                Opens::Artifacts => [("enter", "artifacts"), ("r", "report")],
            });
            help.push(("l", "logs"));
            if !task.finished() {
                help.push(("c", "cancel"));
            }
        }
        if self.now.counts.is_some() {
            help.push(("tab", "next tab"));
        }
        help
    }

    fn empty(&self) -> String {
        "No tasks here.".into()
    }

    fn animated(&self) -> bool {
        self.now.tasks.iter().any(|t| t.status == "running")
    }

    fn start(&mut self, ui: &mut Ui<Self>) {
        let api = ui.api.clone();
        let want = self.want.subscribe();
        ui.feed(|feed| follow(api, want, feed));
    }

    fn key(&mut self, ui: &mut Ui<Self>, key: Key) {
        let Some(id) = ui.selected().copied() else {
            return;
        };
        match (key, self.enter) {
            (Key::Enter, Opens::Artifacts) | (Key::Char('a'), _) => {
                ui.open(Place::Artifacts { task: id });
            }
            (Key::Enter | Key::Char('r'), _) => {
                let api = ui.api.clone();
                ui.page(format!("Report on task {id}"), async move {
                    let report = api.get(&["tasks", &id.to_string(), "report"]).await?;
                    Ok(report::task_page(&view(&report)?, "the submitted file"))
                });
            }
            (Key::Char('l'), _) => ui.open(Place::Logs { task: id }),
            (Key::Char('c'), _) => {
                let Some(task) = self.task(id) else { return };
                if task.finished() {
                    let text = format!("task {id} is over: {}", status(&task.status));
                    ui.say(Tone::Muted, text);
                    return;
                }
                let lines = vec![
                    format!("Cancel task {id}, {}?", task.target),
                    "Results that exist are kept.".into(),
                ];
                ui.confirm(self, "cancel the task", lines, Cancel(id));
            }
            _ => {}
        }
    }

    fn act(&mut self, ui: &mut Ui<Self>, Cancel(id): Cancel) {
        let api = ui.api.clone();
        ui.change(format!("Canceling task {id}"), async move {
            let path = ["tasks", &id.to_string(), "cancel"];
            Event::Canceled(id, api.send(Method::POST, &path, None).await)
        });
    }

    fn event(&mut self, ui: &mut Ui<Self>, event: Event) {
        match event {
            // A read of the tab left meanwhile would show the wrong tasks.
            Event::Read(snapshot) if snapshot.tab == ui.tab() => {
                self.now = snapshot;
                ui.current();
            }
            Event::Read(_) => {}
            Event::Canceled(id, Ok(_)) => {
                ui.done(format!("task {id} canceled"));
                self.want.send_modify(|want| want.nudges += 1);
            }
            Event::Lost(e) => ui.outdated(&e),
            Event::Canceled(_, Err(e)) => ui.fail(&e),
        }
    }

    fn more(&mut self, ui: &mut Ui<Self>) {
        let tab = ui.tab();
        let more = self.now.more && self.now.tab == tab;
        let shown = self.now.tasks.len();
        self.want.send_if_modified(|want| {
            if want.tab != tab {
                want.tab = tab;
                want.limit = PAGE;
                return true;
            }
            // Asked for already when the limit is beyond what is shown.
            let grow = more && want.limit <= shown;
            if grow {
                want.limit += PAGE;
            }
            grow
        });
    }
}
