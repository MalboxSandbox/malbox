//! The interactive indicator search.

use super::{full_page, history_page, parse, read_sightings, sightings_page};
use crate::api::ApiClient;
use crate::commands::search::{Hits, Index, IndicatorHit};
use crate::error::Result;
use crate::output::format::{Brand, Tone, verdict};
use crate::output::text::{age_or_dash, clean, join, plural, view};
use crate::tui::{Row, Scope, Ui, View};
use console::Key;
use serde_json::{Value, json};

/// Sightings read for the scrolling list.
const SIGHTINGS: usize = 200;

/// Indicators matching a query.
#[derive(Debug)]
pub(crate) struct Indicators {
    hits: Hits<IndicatorHit>,
    /// Whether the next page is on its way.
    reading: bool,
}

#[derive(Debug)]
pub(crate) enum Event {
    /// The first page of a query, or why there is none.
    Found(String, Result<Hits<IndicatorHit>>),
    More(Result<Hits<IndicatorHit>>),
    /// An indicator was sent to its connectors.
    Asked(String, Result<Value>),
}

#[derive(Debug)]
pub(crate) enum Action {
    /// `KIND=VALUE` was typed.
    Typed(String),
    Lookup {
        kind: String,
        value: String,
    },
    Refresh {
        id: i64,
        value: String,
    },
}

impl Indicators {
    pub(crate) async fn load(api: &ApiClient) -> Result<Self> {
        Ok(Self {
            hits: Hits::read(api, Index::Indicators, String::new(), None).await?,
            reading: false,
        })
    }

    fn hit(&self, id: i64) -> Option<&IndicatorHit> {
        self.hits.items.iter().find(|h| h.id == id)
    }
}

fn warning(value: &str) -> Vec<String> {
    vec![
        format!("Ask the connectors about {value}?"),
        "This sends it to the third-party services your connectors use.".into(),
    ]
}

impl View for Indicators {
    type Key = i64;
    type Event = Event;
    type Action = Action;

    const PINNED: &'static [usize] = &[2];

    fn title(&self) -> String {
        "Indicators".into()
    }

    fn facts(&self) -> String {
        self.hits.facts()
    }

    fn query(&self) -> Option<&str> {
        Some(&self.hits.query)
    }

    fn rows(&self, _tab: usize, _spinner: &str, _scope: Scope) -> Vec<Row<i64>> {
        self.hits
            .items
            .iter()
            .map(|h| Row {
                key: h.id,
                cells: vec![
                    Brand::dim().apply_to(&h.kind).to_string(),
                    h.value.clone(),
                    verdict(h.verdict.as_deref(), h.score),
                    Brand::dim()
                        .apply_to(age_or_dash(h.last_seen.as_deref()))
                        .to_string(),
                ],
                search: String::new(),
            })
            .collect()
    }

    fn details(&self, key: &i64) -> Vec<String> {
        let Some(h) = self.hit(*key) else {
            return Vec::new();
        };
        let label = |label: &str| Brand::dim().apply_to(format!("{label:<10}")).to_string();
        vec![
            h.value.clone(),
            format!(
                "{}{}, first {}, last {}",
                label("Seen"),
                plural(usize::try_from(h.sightings).unwrap_or(usize::MAX), "time"),
                age_or_dash(h.first_seen.as_deref()),
                age_or_dash(h.last_seen.as_deref()),
            ),
            format!("{}{}", label("Answered"), join(&h.connectors)),
            format!("{}{}", label("Labels"), join(&h.labels)),
        ]
    }

    fn help(&self, key: Option<&i64>) -> Vec<(&'static str, &'static str)> {
        let mut help = Vec::new();
        if key.is_some() {
            help.extend([
                ("enter", "details"),
                ("s", "sightings"),
                ("h", "history"),
                ("r", "ask again"),
            ]);
        }
        help.push(("l", "look up"));
        help
    }

    fn empty(&self) -> String {
        if self.hits.query.is_empty() {
            "No indicators yet; l looks one up.".into()
        } else {
            "No matches.".into()
        }
    }

    fn key(&mut self, ui: &mut Ui<Self>, key: Key) {
        if key == Key::Char('l') {
            ui.prompt(
                "Look up KIND=VALUE",
                "network.domain=".into(),
                Action::Typed,
            );
            return;
        }
        let Some(hit) = ui.selected().and_then(|id| self.hit(*id)) else {
            return;
        };
        let (id, value) = (hit.id, hit.value.clone());
        let api = ui.api.clone();
        match key {
            Key::Enter => ui.page(value, async move {
                let full = api.get(&["indicators", &id.to_string()]).await?;
                Ok(full_page(&view(&full)?))
            }),
            Key::Char('s') => ui.page(format!("Sightings of {value}"), async move {
                let listing = read_sightings(&api, &id.to_string(), Some(SIGHTINGS)).await?;
                let sightings: Vec<_> = view(&listing.items)?;
                let mut page = sightings_page(&sightings);
                if listing.more {
                    page.note(format!("Only the newest {SIGHTINGS} are shown"));
                }
                Ok(page)
            }),
            Key::Char('h') => ui.page(format!("History of {value}"), async move {
                let entries = api.get(&["indicators", &id.to_string(), "history"]).await?;
                Ok(history_page(&view::<Vec<_>>(&entries)?))
            }),
            Key::Char('r') => {
                let lines = warning(&value);
                ui.confirm(self, "ask", lines, Action::Refresh { id, value });
            }
            _ => {}
        }
    }

    fn act(&mut self, ui: &mut Ui<Self>, action: Action) {
        let api = ui.api.clone();
        match action {
            Action::Typed(typed) => match parse(&typed) {
                Ok((kind, value)) => {
                    let lines = warning(&clean(value));
                    let action = Action::Lookup {
                        kind: kind.to_owned(),
                        value: value.to_owned(),
                    };
                    ui.confirm(self, "ask", lines, action);
                }
                Err(e) => {
                    ui.prompt("Look up KIND=VALUE", typed, Action::Typed);
                    ui.fail(&e);
                }
            },
            Action::Lookup { kind, value } => {
                ui.change(format!("Looking up {value}"), async move {
                    let body = json!({ "kind": kind, "value": value });
                    let answer = api.post(&["indicators", "lookup"], &body).await;
                    Event::Asked(value, answer)
                });
            }
            Action::Refresh { id, value } => {
                ui.change(format!("Asking about {value}"), async move {
                    let path = ["indicators", &id.to_string(), "refresh"];
                    let answer = api.post(&path, &json!({})).await;
                    Event::Asked(value, answer)
                });
            }
        }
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
            Event::Asked(value, Ok(answer)) => {
                let queued: Vec<String> = answer["queued"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(|name| clean(name).into_owned())
                    .collect();
                if queued.is_empty() {
                    ui.say(Tone::Good, "nothing to ask: every answer is fresh");
                } else {
                    let id = &answer["indicator_id"];
                    ui.record(format!(
                        "{}  \u{2192} malbox indicator show {id}",
                        Tone::Good.label(format!("asked {} about {value}", join(&queued)))
                    ));
                    ui.say(
                        Tone::Good,
                        format!("asked {}; the answers arrive in the details", join(&queued)),
                    );
                }
            }
            Event::Asked(_, Err(e)) => ui.fail(&e),
        }
    }

    fn search(&mut self, ui: &mut Ui<Self>, query: String) {
        let api = ui.api.clone();
        ui.load("Searching", async move {
            let found = Hits::read(&api, Index::Indicators, query.clone(), None).await;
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
            Event::More(Hits::read(&api, Index::Indicators, query, Some(&next)).await)
        });
    }
}
