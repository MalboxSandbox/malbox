//! The interactive sample search.

use crate::api::{ApiClient, Query};
use crate::commands::explore::{Opens, Place};
use crate::commands::report;
use crate::commands::search::{Hits, Index, SampleHit};
use crate::error::Result;
use crate::output::format::{Brand, verdict};
use crate::output::text::{age, bytes, join, plural, short_hash, view};
use crate::tui::{Row, Scope, Ui, View};
use console::Key;
use serde_json::json;

/// Samples matching a query.
#[derive(Debug)]
pub(crate) struct Samples {
    hits: Hits<SampleHit>,
    /// Whether the next page is on its way.
    reading: bool,
}

#[derive(Debug)]
pub(crate) enum Event {
    /// The first page of a query, or why there is none.
    Found(String, Result<Hits<SampleHit>>),
    More(Result<Hits<SampleHit>>),
    Submitted(String, Result<serde_json::Value>),
}

/// Analyse the sample with this SHA-256 again.
#[derive(Debug)]
pub(crate) struct Analyse(String);

impl Samples {
    pub(crate) async fn load(api: &ApiClient) -> Result<Self> {
        Ok(Self {
            hits: Hits::read(api, Index::Samples, String::new(), None).await?,
            reading: false,
        })
    }

    fn hit(&self, sha256: &str) -> Option<&SampleHit> {
        self.hits.items.iter().find(|h| h.sha256 == sha256)
    }
}

impl View for Samples {
    /// SHA-256.
    type Key = String;
    type Event = Event;
    type Action = Analyse;

    const PINNED: &'static [usize] = &[0, 3];

    fn title(&self) -> String {
        "Samples".into()
    }

    fn facts(&self) -> String {
        self.hits.facts()
    }

    fn query(&self) -> Option<&str> {
        Some(&self.hits.query)
    }

    fn rows(&self, _tab: usize, _spinner: &str, _scope: Scope) -> Vec<Row<String>> {
        self.hits
            .items
            .iter()
            .map(|h| Row {
                key: h.sha256.clone(),
                cells: vec![
                    short_hash(&h.sha256),
                    h.r#type.clone().unwrap_or_else(|| "-".into()),
                    bytes(h.size),
                    verdict(h.verdict.as_deref(), h.score),
                    // Never submitted itself, but found by an analysis.
                    if h.task_count == 0 {
                        Brand::dim().apply_to("extracted").to_string()
                    } else {
                        plural(usize::try_from(h.task_count).unwrap_or(usize::MAX), "task")
                    },
                    Brand::dim().apply_to(age(&h.created)).to_string(),
                ],
                search: String::new(),
            })
            .collect()
    }

    fn details(&self, key: &String) -> Vec<String> {
        let Some(h) = self.hit(key) else {
            return Vec::new();
        };
        let label = |label: &str| Brand::dim().apply_to(format!("{label:<10}")).to_string();
        let magic = h.magic.as_ref().or(h.r#type.as_ref());
        vec![
            magic.map_or_else(String::new, Clone::clone),
            format!("{}{}", label("SHA-256"), h.sha256),
            format!("{}{}", label("MD5"), h.md5.as_deref().unwrap_or("-")),
            if h.plugins.is_empty() {
                format!("{}no plugin reported on it", label("Reports"))
            } else {
                let count = usize::try_from(h.indicator_count).unwrap_or(usize::MAX);
                format!(
                    "{}{} by {}",
                    label("Reports"),
                    plural(count, "indicator"),
                    join(&h.plugins)
                )
            },
        ]
    }

    fn help(&self, key: Option<&String>) -> Vec<(&'static str, &'static str)> {
        if key.is_none() {
            return Vec::new();
        }
        vec![
            ("enter", "report"),
            ("s", "analyse again"),
            ("t", "its tasks"),
        ]
    }

    fn empty(&self) -> String {
        if self.hits.query.is_empty() {
            "No samples yet; malbox submit <file> adds one.".into()
        } else {
            "No matches.".into()
        }
    }

    fn key(&mut self, ui: &mut Ui<Self>, key: Key) {
        let Some(sha256) = ui.selected().cloned() else {
            return;
        };
        match key {
            Key::Enter => {
                let api = ui.api.clone();
                ui.page(format!("Report on {}", short_hash(&sha256)), async move {
                    let path = ["samples", &sha256, "report"];
                    let report = api.get_with(&path, &Query::default()).await?;
                    Ok(report::sample_page(&view(&report)?))
                });
            }
            Key::Char('t') => ui.open(Place::Tasks {
                sample: Some(sha256),
                enter: Opens::Report,
            }),
            Key::Char('s') => {
                let lines = vec![
                    format!("Analyse {} again?", short_hash(&sha256)),
                    "It becomes a new task; detonation profiles decide whether it runs in a machine."
                        .into(),
                ];
                ui.confirm(self, "analyse", lines, Analyse(sha256));
            }
            _ => {}
        }
    }

    fn act(&mut self, ui: &mut Ui<Self>, Analyse(sha256): Analyse) {
        let api = ui.api.clone();
        ui.change(format!("Submitting {}", short_hash(&sha256)), async move {
            let body = json!({ "source": { "hash": sha256 } });
            let answer = api.post(&["tasks"], &body).await;
            Event::Submitted(sha256, answer)
        });
    }

    fn event(&mut self, ui: &mut Ui<Self>, event: Event) {
        match event {
            Event::Found(_, Ok(hits)) => {
                self.hits = hits;
                self.reading = false;
            }
            Event::Found(query, Err(e)) => {
                ui.edit_query(query);
                ui.fail(&e);
            }
            Event::More(result) => {
                self.reading = false;
                match result {
                    // Dropped when another query was run meanwhile.
                    Ok(page) if page.query == self.hits.query => self.hits.extend(page),
                    Ok(_) => {}
                    Err(e) => ui.fail(&e),
                }
            }
            Event::Submitted(sha256, Ok(answer)) => ui.done(format!(
                "{} submitted as task {}",
                short_hash(&sha256),
                answer["task_id"]
            )),
            Event::Submitted(_, Err(e)) => ui.fail(&e),
        }
    }

    fn search(&mut self, ui: &mut Ui<Self>, query: String) {
        let api = ui.api.clone();
        ui.load("Searching", async move {
            let found = Hits::read(&api, Index::Samples, query.clone(), None).await;
            Event::Found(query, found)
        });
    }

    fn more(&mut self, ui: &mut Ui<Self>) {
        let Some(next) = self.hits.next.clone().filter(|_| !self.reading) else {
            return;
        };
        self.reading = true;
        let api = ui.api.clone();
        let query = self.hits.query.clone();
        ui.load("Loading more", async move {
            Event::More(Hits::read(&api, Index::Samples, query, Some(&next)).await)
        });
    }
}
