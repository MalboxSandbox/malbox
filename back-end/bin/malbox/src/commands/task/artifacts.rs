//! The interactive artifact tree of a task.

use super::artifact_state;
use super::logs::saved;
use super::tree::{self, Progress};
use super::watch::{self, RECONNECT, REFRESH, REFRESH_IDLE, is_outage};
use crate::api::tasks::{ArtifactInfo, JobInfo, TaskInfo, TaskTree};
use crate::api::{ApiClient, Query};
use crate::commands::explore::Place;
use crate::commands::report;
use crate::error::{CliError, Result};
use crate::output::content::save_new;
use crate::output::format::{Brand, Tone, status, verdict};
use crate::output::text::{bytes, file_name, plural, view};
use crate::tui::{Feed, Row, Scope, Ui, View};
use console::Key;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

/// Trees up to this size open unfolded.
const UNFOLDED: usize = 12;
/// Lines left for jobs below the two about the artifact.
const JOBS: usize = 2;

/// A task's artifacts, kept up to date while shown.
#[derive(Debug)]
pub(crate) struct Artifacts {
    task: TaskInfo,
    tree: TaskTree,
    shape: Shape,
    folded: HashSet<i64>,
    progress: Progress,
}

/// How the artifacts of a tree relate, worked out once per read because the
/// rows are drawn many times a second while something runs.
#[derive(Debug)]
struct Shape {
    children: BTreeMap<i64, Vec<i64>>,
    parents: HashMap<i64, i64>,
    /// Position in [`TaskTree::artifacts`].
    positions: HashMap<i64, usize>,
    /// Artifacts anywhere below each one.
    inside: HashMap<i64, usize>,
}

impl Shape {
    fn of(tree: &TaskTree) -> Self {
        let children = tree::children(tree);
        let parents: HashMap<i64, i64> = children
            .iter()
            .flat_map(|(parent, children)| children.iter().map(|child| (*child, *parent)))
            .collect();
        // Parents come before their children, so going backwards every count
        // is complete before it is added to the parent's.
        let mut order: Vec<i64> = tree.root_artifact_id.into_iter().collect();
        let mut next = 0;
        while let Some(id) = order.get(next) {
            order.extend(
                children
                    .get(id)
                    .into_iter()
                    .flatten()
                    .copied()
                    .collect::<Vec<_>>(),
            );
            next += 1;
        }
        let mut inside: HashMap<i64, usize> = HashMap::new();
        for id in order.iter().rev() {
            let below = inside.get(id).copied().unwrap_or(0);
            if let Some(parent) = parents.get(id) {
                *inside.entry(*parent).or_default() += below + 1;
            }
        }
        Self {
            parents,
            positions: tree
                .artifacts
                .iter()
                .enumerate()
                .map(|(position, a)| (a.id, position))
                .collect(),
            inside,
            children,
        }
    }
}

#[derive(Debug)]
pub(crate) enum Event {
    Read(Box<(TaskInfo, TaskTree)>),
    Progress(i64, f64, String),
    Lost(CliError),
    Saved(Result<PathBuf>),
    Rescanned(String, Result<Value>),
    Promoted(String, Result<Value>),
}

#[derive(Debug)]
pub(crate) enum Action {
    Save { id: i64, path: String },
    Rescan(i64),
    Promote(i64),
}

impl Artifacts {
    pub(crate) async fn load(api: &ApiClient, task: i32) -> Result<Self> {
        let (task, tree) = read(api, task).await?;
        let shape = Shape::of(&tree);
        let folded = if tree.artifacts.len() > UNFOLDED {
            let root = tree.root_artifact_id;
            shape
                .children
                .keys()
                .copied()
                .filter(|id| Some(*id) != root)
                .collect()
        } else {
            HashSet::new()
        };
        Ok(Self {
            task,
            tree,
            shape,
            folded,
            progress: Progress::default(),
        })
    }

    fn artifact(&self, id: i64) -> Option<&ArtifactInfo> {
        let position = self.shape.positions.get(&id)?;
        self.tree.artifacts.get(*position)
    }

    fn jobs(&self, id: i64) -> impl Iterator<Item = &JobInfo> {
        self.tree.jobs.iter().filter(move |j| j.artifact_id == id)
    }

    fn row(&self, a: &ArtifactInfo, depth: usize, spinner: &str) -> Row<i64> {
        let inside = self.shape.inside.get(&a.id).copied().unwrap_or(0);
        let folded = self.folded.contains(&a.id);
        let mark = match (inside, folded) {
            (0, _) => "\u{b7}",
            (_, true) => "\u{25b8}",
            (_, false) => "\u{25be}",
        };
        let state = match (&a.verdict, a.state.as_str()) {
            (_, "running") => Brand::accent().apply_to(spinner).to_string(),
            (Some(v), _) => verdict(Some(&v.classification), v.score),
            (None, "done") => String::new(),
            (None, _) => artifact_state(a),
        };
        Row {
            key: a.id,
            cells: vec![
                format!(
                    "{}{} {}",
                    "  ".repeat(depth),
                    Brand::dim().apply_to(mark),
                    a.name
                ),
                if a.relation == "root" {
                    String::new()
                } else {
                    Brand::dim().apply_to(&a.relation).to_string()
                },
                state,
                if folded {
                    Brand::dim()
                        .apply_to(format!("{inside} inside"))
                        .to_string()
                } else {
                    String::new()
                },
            ],
            search: format!("{} {} {} {}", a.id, a.name, a.artifact_type, a.relation),
        }
    }
}

async fn read(api: &ApiClient, task: i32) -> Result<(TaskInfo, TaskTree)> {
    let info = view(&api.task(task).await?)?;
    Ok((info, api.task_tree(task).await?))
}

/// Reads the task whenever it changed.
async fn follow(api: ApiClient, task: i32, feed: Feed<Event>) {
    loop {
        // Events are not replayed: the stream is opened before the read.
        let query = Query::default().with("task_id", Some(task));
        let mut stream = api.events(&["events"], &query).await.ok();
        while stream.is_some() {
            match read(&api, task).await {
                Ok(read) => feed.send(Event::Read(Box::new(read))),
                Err(e) => {
                    let outage = is_outage(&e);
                    feed.send(Event::Lost(e));
                    if !outage {
                        return;
                    }
                    break;
                }
            }
            let timer = tokio::time::sleep(REFRESH_IDLE);
            tokio::pin!(timer);
            loop {
                let event = tokio::select! {
                    () = &mut timer => break,
                    event = watch::next(&mut stream) => event,
                };
                let Some(event) = event else {
                    stream = None;
                    break;
                };
                if let Some((job, (share, message))) = watch::job_progress(&event) {
                    feed.send(Event::Progress(job, share, message));
                } else if event.name != "indicator" {
                    // Changes come in bursts.
                    tokio::time::sleep(REFRESH).await;
                    break;
                }
            }
        }
        tokio::time::sleep(RECONNECT).await;
    }
}

impl View for Artifacts {
    type Key = i64;
    type Event = Event;
    type Action = Action;

    const PINNED: &'static [usize] = &[2];

    fn title(&self) -> String {
        format!("Artifacts of task {}", self.task.id)
    }

    fn facts(&self) -> String {
        let files = plural(self.tree.artifacts.len(), "file");
        format!("{}, {files}", self.task.status)
    }

    fn rows(&self, _tab: usize, spinner: &str, scope: Scope) -> Vec<Row<i64>> {
        let mut rows = Vec::new();
        let mut stack: Vec<(i64, usize)> = self
            .tree
            .root_artifact_id
            .map(|root| (root, 0))
            .into_iter()
            .collect();
        while let Some((id, depth)) = stack.pop() {
            let Some(artifact) = self.artifact(id) else {
                continue;
            };
            rows.push(self.row(artifact, depth, spinner));
            if (scope == Scope::Everything || !self.folded.contains(&id))
                && let Some(children) = self.shape.children.get(&id)
            {
                stack.extend(children.iter().rev().map(|child| (*child, depth + 1)));
            }
        }
        rows
    }

    fn details(&self, key: &i64) -> Vec<String> {
        let Some(a) = self.artifact(*key) else {
            return Vec::new();
        };
        let mut lines = vec![
            console::style(&a.name).bold().to_string(),
            format!(
                "{}, {}, {}  {}",
                a.artifact_type,
                bytes(a.size_bytes),
                artifact_state(a),
                Brand::dim().apply_to(format!("#{}", a.id))
            ),
        ];
        // Running and failed jobs say more than finished ones.
        let mut jobs: Vec<&JobInfo> = self.jobs(a.id).collect();
        jobs.sort_by_key(|j| match j.state.as_str() {
            "running" => 0,
            "failed" => 1,
            "completed" => 3,
            _ => 2,
        });
        let shown = if jobs.len() > JOBS { JOBS - 1 } else { JOBS };
        for job in jobs.iter().take(shown) {
            lines.push(tree::job_line(job, &self.progress));
        }
        if jobs.len() > shown {
            let names: Vec<String> = jobs[shown..]
                .iter()
                .map(|j| {
                    let tone = Tone::of(&j.state);
                    format!("{} {}", tone.style().apply_to(tone.symbol()), j.analyzer)
                })
                .collect();
            lines.push(names.join("  "));
        }
        lines
    }

    fn help(&self, key: Option<&i64>) -> Vec<(&'static str, &'static str)> {
        let mut help = vec![("\u{2190}\u{2192}", "fold")];
        if key.is_some() {
            help.extend([
                ("enter", "report"),
                ("d", "download"),
                ("r", "rescan"),
                ("p", "new task"),
                ("l", "logs"),
            ]);
        }
        help.push(("esc", "back"));
        help
    }

    fn empty(&self) -> String {
        format!("No artifacts; the task is {}.", self.task.status)
    }

    fn animated(&self) -> bool {
        self.tree.artifacts.iter().any(|a| a.state == "running")
    }

    fn start(&mut self, ui: &mut Ui<Self>) {
        let api = ui.api.clone();
        let task = self.task.id;
        ui.feed(|feed| follow(api, task, feed));
    }

    fn key(&mut self, ui: &mut Ui<Self>, key: Key) {
        let Some(id) = ui.selected().copied() else {
            return;
        };
        let Some(artifact) = self.artifact(id) else {
            return;
        };
        let name = artifact.name.clone();
        let foldable = self.shape.children.contains_key(&id);
        match key {
            Key::ArrowRight => {
                self.folded.remove(&id);
            }
            Key::ArrowLeft if foldable && !self.folded.contains(&id) => {
                self.folded.insert(id);
            }
            Key::ArrowLeft => {
                if let Some(parent) = self.shape.parents.get(&id) {
                    ui.select(parent);
                }
            }
            Key::Enter => {
                let api = ui.api.clone();
                let task = self.task.id.to_string();
                ui.page(format!("Report on {name}"), async move {
                    let query = Query::default().with("artifact_id", Some(id));
                    let report = api.get_with(&["tasks", &task, "report"], &query).await?;
                    Ok(report::task_page(&view(&report)?, &name))
                });
            }
            Key::Char('l') => ui.open(Place::Logs { task: self.task.id }),
            Key::Char('d') => {
                let name = file_name(&name, &format!("artifact-{id}"));
                ui.prompt(
                    "Save to (may be live malware)",
                    format!("./{name}"),
                    move |path| Action::Save { id, path },
                );
            }
            Key::Char('r') => {
                let lines = vec![
                    format!("Run every plugin on {name} again?"),
                    "Cached results are not used.".into(),
                ];
                ui.confirm(self, "rescan", lines, Action::Rescan(id));
            }
            Key::Char('p') => {
                let lines = vec![format!("Analyse {name} as a new task?")];
                ui.confirm(self, "submit", lines, Action::Promote(id));
            }
            _ => {}
        }
    }

    fn act(&mut self, ui: &mut Ui<Self>, action: Action) {
        let api = ui.api.clone();
        let task = self.task.id.to_string();
        let name = |id: i64| {
            self.artifact(id)
                .map_or_else(|| format!("artifact {id}"), |a| a.name.clone())
        };
        match action {
            Action::Save { id, path } => ui.change(format!("Saving {path}"), async move {
                let saved = async {
                    let id = id.to_string();
                    let source = ["tasks", &task, "artifacts", &id, "content"];
                    save_new(path.into(), &api.download(&source).await?)
                };
                Event::Saved(saved.await)
            }),
            Action::Rescan(id) => {
                let name = name(id);
                ui.change(format!("Queueing the rescan of {name}"), async move {
                    let path = ["tasks", &task, "artifacts", &id.to_string(), "rescan"];
                    let body = json!({ "plugins": [], "ignore_cache": true });
                    Event::Rescanned(name, api.post(&path, &body).await)
                });
            }
            Action::Promote(id) => {
                let name = name(id);
                ui.change(format!("Submitting {name}"), async move {
                    let path = ["tasks", &task, "artifacts", &id.to_string(), "promote"];
                    Event::Promoted(name, api.post(&path, &json!({})).await)
                });
            }
        }
    }

    fn event(&mut self, ui: &mut Ui<Self>, event: Event) {
        match event {
            Event::Read(read) => {
                let before = self.task.finished();
                (self.task, self.tree) = *read;
                self.shape = Shape::of(&self.tree);
                ui.current();
                if self.task.finished() && !before {
                    ui.say(
                        Tone::of(&self.task.status),
                        format!("task {} {}", self.task.id, status(&self.task.status)),
                    );
                }
            }
            Event::Progress(job, share, message) => {
                self.progress.jobs.insert(job, (share, message));
            }
            Event::Saved(result) => saved(ui, result),
            Event::Rescanned(name, Ok(_)) => ui.done(format!("rescan of {name} queued")),
            Event::Promoted(name, Ok(answer)) => {
                ui.done(format!("{name} submitted as task {}", answer["task_id"]));
            }
            Event::Lost(e) => ui.outdated(&e),
            Event::Rescanned(_, Err(e)) | Event::Promoted(_, Err(e)) => ui.fail(&e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tasks::EdgeInfo;
    use crate::commands::task::tree::fixtures::artifact;

    #[test]
    fn counts_everything_below_each_artifact_despite_cycles() {
        let edge = |(parent_artifact_id, child_artifact_id)| EdgeInfo {
            parent_artifact_id,
            child_artifact_id,
        };
        let tree = TaskTree {
            root_artifact_id: Some(1),
            artifacts: (1..=5)
                .map(|id| artifact(id, "extracted", "a", "done"))
                .collect(),
            // 2 was found twice, and 5 contains the root again.
            edges: [(1, 2), (2, 3), (3, 4), (1, 5), (5, 2), (5, 1)]
                .map(edge)
                .to_vec(),
            jobs: Vec::new(),
        };
        let shape = Shape::of(&tree);
        let inside = |id| shape.inside.get(&id).copied().unwrap_or(0);
        assert_eq!([1, 2, 3, 4, 5].map(inside), [4, 2, 1, 0, 0]);
        assert_eq!(shape.parents.get(&2), Some(&1));
        assert_eq!(shape.parents.get(&1), None);
    }
}
