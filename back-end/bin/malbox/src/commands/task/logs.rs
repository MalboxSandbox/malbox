//! The interactive list of a task's logs.

use crate::api::ApiClient;
use crate::api::tasks::{JobInfo, JobLogInfo};
use crate::error::{CliError, Result};
use crate::output::content::save_new;
use crate::output::format::{Brand, Tone};
use crate::output::page::Page;
use crate::output::text::{bytes, clean, file_name, view};
use crate::tui::{Row, Scope, Ui, View};
use console::Key;
use std::path::PathBuf;

/// The logs of every job of a task.
#[derive(Debug)]
pub(crate) struct Logs {
    task: i32,
    logs: Vec<Log>,
}

#[derive(Debug)]
struct Log {
    job: i64,
    info: JobLogInfo,
}

/// Save the log `id` of `job` to a new file.
#[derive(Debug)]
pub(crate) struct Save {
    job: i64,
    id: i64,
    path: String,
}

/// Where a log was saved.
#[derive(Debug)]
pub(crate) struct Saved(Result<PathBuf>);

impl Logs {
    pub(crate) async fn load(api: &ApiClient, task: i32) -> Result<Self> {
        let id = task.to_string();
        let jobs: Vec<JobInfo> = view(&api.get(&["tasks", &id, "jobs"]).await?)?;
        let mut logs = Vec::new();
        for job in jobs.iter().filter(|j| j.log_count > 0) {
            let path = ["tasks", &id, "jobs", &job.id.to_string(), "logs"];
            let listed: Vec<JobLogInfo> = view(&api.get(&path).await?)?;
            logs.extend(listed.into_iter().map(|info| Log { job: job.id, info }));
        }
        Ok(Self { task, logs })
    }

    fn log(&self, id: i64) -> Option<&Log> {
        self.logs.iter().find(|l| l.info.id == id)
    }
}

async fn content(api: &ApiClient, task: i32, job: i64, log: i64) -> Result<Vec<u8>> {
    let (task, job, log) = (task.to_string(), job.to_string(), log.to_string());
    let path = ["tasks", &task, "jobs", &job, "logs", &log, "content"];
    api.download(&path).await
}

/// The log as text; indented when it is JSON.
fn page(content: &[u8], format: &str) -> Page {
    let mut page = Page::new();
    let text = match serde_json::from_slice::<serde_json::Value>(content) {
        Ok(value) if format == "json" => format!("{value:#}"),
        _ => String::from_utf8_lossy(content).into_owned(),
    };
    for line in clean(&text).lines() {
        page.line(format!("  {line}"));
    }
    if text.trim().is_empty() {
        page.note("The log is empty.");
    }
    page
}

impl View for Logs {
    /// Log ID.
    type Key = i64;
    type Event = Saved;
    type Action = Save;

    fn title(&self) -> String {
        format!("Logs of task {}", self.task)
    }

    fn rows(&self, _tab: usize, _spinner: &str, _scope: Scope) -> Vec<Row<i64>> {
        self.logs
            .iter()
            .map(|Log { job, info }| Row {
                key: info.id,
                cells: vec![
                    info.plugin.clone(),
                    info.name.clone(),
                    Brand::dim().apply_to(&info.format).to_string(),
                    bytes(info.size_bytes),
                    Brand::dim().apply_to(format!("job {job}")).to_string(),
                ],
                search: format!("{} {} {job}", info.plugin, info.name),
            })
            .collect()
    }

    fn details(&self, key: &i64) -> Vec<String> {
        let Some(Log { job, info }) = self.log(*key) else {
            return Vec::new();
        };
        let mut lines = vec![format!(
            "{} of {}, job {job}, attempt {}",
            info.name, info.plugin, info.attempt
        )];
        if info.truncated {
            lines.push(Tone::Waiting.label("cut to fit the job's log budget"));
        }
        lines
    }

    fn help(&self, key: Option<&i64>) -> Vec<(&'static str, &'static str)> {
        let mut help = vec![("esc", "back")];
        if key.is_some() {
            help = vec![("enter", "read"), ("d", "save"), ("esc", "back")];
        }
        help
    }

    fn empty(&self) -> String {
        "No job of this task stored a log.".into()
    }

    fn key(&mut self, ui: &mut Ui<Self>, key: Key) {
        let Some(Log { job, info }) = ui.selected().and_then(|id| self.log(*id)) else {
            return;
        };
        let (task, job, id) = (self.task, *job, info.id);
        match key {
            Key::Enter if info.format == "bytes" => {
                ui.say(Tone::Muted, "this log is binary; d saves it");
            }
            Key::Enter => {
                let api = ui.api.clone();
                let format = info.format.clone();
                ui.page(format!("{} of {}", info.name, info.plugin), async move {
                    Ok(page(&content(&api, task, job, id).await?, &format))
                });
            }
            Key::Char('d') => {
                let name = file_name(&info.name, &format!("log-{id}"));
                ui.prompt("Save to", format!("./{name}"), move |path| Save {
                    job,
                    id,
                    path,
                });
            }
            _ => {}
        }
    }

    fn act(&mut self, ui: &mut Ui<Self>, Save { job, id, path }: Save) {
        let api = ui.api.clone();
        let task = self.task;
        ui.change(format!("Saving {path}"), async move {
            let saved = async {
                let content = content(&api, task, job, id).await?;
                save_new(path.into(), &content)
            };
            Saved(saved.await)
        });
    }

    fn event(&mut self, ui: &mut Ui<Self>, Saved(result): Saved) {
        saved(ui, result);
    }
}

/// Reports a file saved from a view.
pub(super) fn saved<V: View>(ui: &mut Ui<V>, result: Result<PathBuf, CliError>) {
    match result {
        Ok(path) => ui.done(format!("saved {}", path.display())),
        Err(e) => ui.fail(&e),
    }
}
