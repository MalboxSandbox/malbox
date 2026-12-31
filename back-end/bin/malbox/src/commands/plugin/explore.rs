//! The interactive marketplace.

use super::market::{self, InstallState, LoadedPlugin};
use super::operation::{self, Operation};
use super::{details, market::latest};
use crate::api::ApiClient;
use crate::api::marketplace::{MarketplacePlugin, Registry, RegistryRefresh};
use crate::error::Result;
use crate::output::format::{Brand, Tone};
use crate::output::text::{age, plural, view};
use crate::tui::{Feed, Row, Scope, Ui, View};
use console::Key;
use serde_json::{Value, json};
use std::collections::HashMap;

/// Columns of a progress bar.
const BAR: usize = 16;
/// Branch installed when a plugin has no release.
const BRANCH: &str = "main";

/// A plugin of the marketplace, installed or both.
#[derive(Debug)]
struct Entry {
    market: Option<MarketplacePlugin>,
    /// The plugin as the daemon runs it.
    loaded: Option<LoadedPlugin>,
}

impl Entry {
    fn name(&self) -> &str {
        match (&self.market, &self.loaded) {
            (Some(m), _) => &m.name,
            (None, Some(l)) => &l.name,
            (None, None) => unreachable!("an entry is listed or loaded"),
        }
    }

    fn kind(&self) -> &str {
        self.market
            .as_ref()
            .map(|m| &m.plugin_type)
            .or(self.loaded.as_ref().map(|l| &l.plugin_type))
            .map_or("", String::as_str)
    }

    fn key(&self) -> PluginKey {
        PluginKey {
            registry: self.market.as_ref().map(|m| m.registry.clone()),
            name: self.name().to_owned(),
        }
    }

    fn state(&self) -> InstallState {
        match &self.market {
            Some(m) => InstallState::of(m),
            None => InstallState::Current,
        }
    }

    /// Whether the daemon knows where updates come from.
    fn updatable(&self) -> bool {
        self.market
            .as_ref()
            .and_then(|m| m.installed.as_ref())
            .is_some_and(|i| i.source != "local")
    }

    fn unreleased(&self) -> bool {
        self.market.as_ref().is_some_and(|m| m.latest.is_none())
    }

    /// What the plugin may do on the daemon's host.
    fn access(&self) -> String {
        if self.kind() == "guest" {
            return "runs inside the analysis machine".into();
        }
        let release = self.market.as_ref().and_then(|m| m.latest.as_ref());
        // The newest release counts: it is what an install or update brings.
        let (runtime, grants) = match (release, &self.loaded) {
            (Some(r), _) => (r.runtime.as_str(), r.capabilities.as_ref()),
            (None, Some(l)) => (
                l.runtime.as_deref().unwrap_or("native"),
                l.capabilities.as_ref(),
            ),
            (None, None) => return "not known before it is built".into(),
        };
        if runtime != "wasm" {
            return "runs with the daemon user's privileges".into();
        }
        grants.and_then(market::capabilities).map_or_else(
            || "sandboxed, asks for nothing".into(),
            |g| g.replace('\n', ", "),
        )
    }
}

/// Names an entry; registries may list plugins of the same name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PluginKey {
    registry: Option<String>,
    name: String,
}

/// An operation started here.
#[derive(Debug)]
struct Work {
    /// `None` until the daemon accepted it.
    id: Option<String>,
    kind: &'static str,
    step: String,
    share: Option<f64>,
}

#[derive(Debug)]
pub(crate) enum Action {
    Install(Vec<PluginKey>),
    Update(Vec<String>),
    Remove(Vec<String>),
}

#[derive(Debug)]
pub(crate) enum Event {
    Accepted(String, Result<Operation>),
    Progress(String, operation::Progress),
    Finished(String, Result<Operation>),
    Fetched(Result<Vec<RegistryRefresh>>),
    Loaded(Result<Plugins>),
}

/// Every plugin the daemon lists or runs.
#[derive(Debug)]
pub(crate) struct Plugins {
    entries: Vec<Entry>,
    registries: Vec<Registry>,
    /// By plugin name.
    work: HashMap<String, Work>,
}

impl Plugins {
    pub(crate) async fn load(api: &ApiClient) -> Result<Self> {
        let (listed, registries, loaded) = tokio::try_join!(
            api.get(&["marketplace", "plugins"]),
            api.get(&["marketplace", "registries"]),
            api.get(&["plugins"]),
        )?;
        let mut loaded: HashMap<String, LoadedPlugin> = view::<Vec<LoadedPlugin>>(&loaded)?
            .into_iter()
            .map(|p| (p.name.clone(), p))
            .collect();
        let mut entries: Vec<Entry> = view::<Vec<MarketplacePlugin>>(&listed)?
            .into_iter()
            .map(|m| Entry {
                loaded: m
                    .installed
                    .is_some()
                    .then(|| loaded.remove(&m.name))
                    .flatten(),
                market: Some(m),
            })
            .collect();
        // Installed from a directory or straight from GitHub.
        let mut others: Vec<LoadedPlugin> = loaded.into_values().collect();
        others.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        entries.extend(others.into_iter().map(|l| Entry {
            market: None,
            loaded: Some(l),
        }));
        Ok(Self {
            entries,
            registries: view(&registries)?,
            work: HashMap::new(),
        })
    }

    fn entry(&self, key: &PluginKey) -> Option<&Entry> {
        self.entries.iter().find(|e| {
            e.name() == key.name && e.market.as_ref().map(|m| &m.registry) == key.registry.as_ref()
        })
    }

    fn count(&self, tab: usize) -> usize {
        self.entries
            .iter()
            .filter(|e| shown_in(tab, e.state()))
            .count()
    }

    /// The targets `keep` admits; says why there is none.
    fn chosen(
        &self,
        ui: &mut Ui<Self>,
        keep: impl Fn(&Entry) -> bool,
        why_not: &str,
    ) -> Vec<&Entry> {
        let targets: Vec<&Entry> = ui.targets().iter().filter_map(|k| self.entry(k)).collect();
        let names: Vec<&str> = targets.iter().map(|e| e.name()).collect();
        let chosen: Vec<&Entry> = targets
            .iter()
            .copied()
            .filter(|e| keep(e) && !self.work.contains_key(e.name()))
            .collect();
        if chosen.is_empty() && !names.is_empty() {
            ui.say(Tone::Muted, format!("{} {why_not}", names.join(", ")));
        }
        chosen
    }

    fn install(&mut self, ui: &mut Ui<Self>) {
        let chosen = self.chosen(
            ui,
            |e| e.state() == InstallState::NotInstalled,
            "already installed; u updates",
        );
        if chosen.is_empty() {
            return;
        }
        let keys = chosen.iter().map(|e| e.key()).collect();
        let question = question("Install", &chosen, |e| {
            let release = e.market.as_ref().and_then(|m| m.latest.as_ref());
            let mut notes = Vec::new();
            match release {
                None => notes.push(format!("no release yet: builds branch {BRANCH}")),
                Some(r) if !r.compatible => notes.push("needs another malbox version".to_owned()),
                Some(r) if !r.installable => {
                    notes.push("no archive for this host: builds from source".to_owned());
                }
                Some(r) if r.provenance == "none" => notes.push("unverified build".to_owned()),
                Some(_) => {}
            }
            notes
        });
        ui.confirm(self, "install", question, Action::Install(keys));
    }

    fn update(&mut self, ui: &mut Ui<Self>) {
        let chosen = self.chosen(
            ui,
            Entry::updatable,
            "not installed from a registry or repository",
        );
        let (names, question) = update_of(&chosen);
        if !names.is_empty() {
            ui.confirm(self, "update", question, Action::Update(names));
        }
    }

    fn update_all(&mut self, ui: &mut Ui<Self>) {
        let outdated: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| e.state() == InstallState::Outdated && !self.work.contains_key(e.name()))
            .collect();
        let (names, question) = update_of(&outdated);
        if names.is_empty() {
            ui.say(Tone::Good, "every plugin is up to date");
        } else {
            ui.confirm(self, "update", question, Action::Update(names));
        }
    }

    fn remove(&mut self, ui: &mut Ui<Self>) {
        let chosen = self.chosen(
            ui,
            |e| e.state() != InstallState::NotInstalled,
            "not installed",
        );
        if chosen.is_empty() {
            return;
        }
        let names: Vec<String> = chosen.iter().map(|e| e.name().to_owned()).collect();
        let lines = vec![format!("Remove {}?", names.join(", "))];
        ui.confirm(self, "remove", lines, Action::Remove(names));
    }

    /// Sends an operation; the daemon runs them one after the other.
    fn begin(&mut self, ui: &mut Ui<Self>, name: String, kind: &'static str, body: Value) {
        self.work.insert(
            name.clone(),
            Work {
                id: None,
                kind,
                step: "waiting".into(),
                share: None,
            },
        );
        let api = ui.api.clone();
        ui.change(format!("Asking for the {kind} of {name}"), async move {
            let accepted = async { view(&api.post(&["marketplace", kind], &body).await?) }.await;
            Event::Accepted(name, accepted)
        });
    }

    fn finished(&mut self, ui: &mut Ui<Self>, name: &str, result: Result<Operation>) {
        self.work.remove(name);
        match result.map(|op| op.outcome()) {
            Ok(Ok(done)) => ui.done(done),
            Ok(Err(failure)) => {
                ui.record(Tone::Bad.label(&failure));
                ui.say(Tone::Bad, failure);
            }
            Err(e) => {
                ui.record(Tone::Bad.label(format!("{name}: {e}")));
                ui.fail(&e);
            }
        }
    }
}

/// Reports an operation's progress until it is over.
async fn follow(api: ApiClient, name: String, id: String, feed: Feed<Event>) {
    let path = ["marketplace", "operations", &id, "events"];
    if let Ok(mut stream) = api.events(&path, &crate::api::Query::default()).await {
        // A broken stream only costs progress: the outcome is read below.
        while let Ok(Some(event)) = stream.next().await {
            if let Some(progress) = operation::progress(&event) {
                feed.send(Event::Progress(name.clone(), progress));
            }
        }
    }
    let outcome = operation::outcome_of(&api, &id).await;
    let reloaded = Plugins::load(&api).await;
    feed.send(Event::Finished(name, outcome));
    feed.send(Event::Loaded(reloaded));
}

fn shown_in(tab: usize, state: InstallState) -> bool {
    match tab {
        0 => true,
        1 => state != InstallState::NotInstalled,
        _ => state == InstallState::Outdated,
    }
}

/// `verb` and what each plugin may do, before it is installed.
fn question(verb: &str, chosen: &[&Entry], notes: impl Fn(&Entry) -> Vec<String>) -> Vec<String> {
    let what = match chosen {
        [one] => one.name().to_owned(),
        several => plural(several.len(), "plugin"),
    };
    let width = chosen.iter().map(|e| e.name().len()).max().unwrap_or(0);
    let mut lines = vec![console::style(format!("{verb} {what}?")).bold().to_string()];
    for entry in chosen {
        lines.push(format!("  {:<width$}  {}", entry.name(), entry.access()));
        let notes = notes(entry);
        if !notes.is_empty() {
            let notes = Brand::dim().apply_to(notes.join(", "));
            lines.push(format!("  {:<width$}  {notes}", ""));
        }
    }
    lines
}

/// Names of the plugins to update and the question to ask first.
fn update_of(chosen: &[&Entry]) -> (Vec<String>, Vec<String>) {
    let names = chosen.iter().map(|e| e.name().to_owned()).collect();
    (names, question("Update", chosen, |e| vec![version(e)]))
}

/// Installed version, newest release, or the way between them.
fn version(e: &Entry) -> String {
    let Some(m) = &e.market else {
        return e
            .loaded
            .as_ref()
            .map_or_else(String::new, |l| l.version.clone());
    };
    let newest = latest(m.latest.as_ref());
    match &m.installed {
        None => newest,
        Some(i) if m.update_available => format!("{} \u{2192} {newest}", i.version),
        Some(i) => i.pin.clone(),
    }
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "the share is clamped to 0..=1 before it is scaled to a small number"
)]
fn bar(share: f64) -> String {
    let filled = (share.clamp(0.0, 1.0) * BAR as f64).round() as usize;
    format!(
        "{}{}",
        Brand::accent().apply_to("\u{2501}".repeat(filled)),
        Brand::dim().apply_to("\u{2500}".repeat(BAR - filled))
    )
}

impl View for Plugins {
    type Key = PluginKey;
    type Event = Event;
    type Action = Action;

    const MARKS: bool = true;
    const PINNED: &'static [usize] = &[0, 1];

    fn title(&self) -> String {
        "Plugins".into()
    }

    fn tabs(&self) -> Vec<String> {
        ["All", "Installed", "Updates"]
            .iter()
            .enumerate()
            .map(|(tab, name)| format!("{name} {}", self.count(tab)))
            .collect()
    }

    fn facts(&self) -> String {
        self.registries
            .iter()
            .filter_map(|r| r.fetched_at.as_deref())
            .max()
            .map_or_else(String::new, |at| format!("fetched {}", age(at)))
    }

    fn rows(&self, tab: usize, spinner: &str, _scope: Scope) -> Vec<Row<PluginKey>> {
        self.entries
            .iter()
            .filter(|e| shown_in(tab, e.state()))
            .map(|e| {
                let (symbol, note) = match self.work.get(e.name()) {
                    Some(work) => (
                        Brand::accent().apply_to(spinner).to_string(),
                        match work.share {
                            Some(share) => format!("{}  {}", bar(share), work.step),
                            None => work.step.clone(),
                        },
                    ),
                    None => (market::symbol(e.state()), version(e)),
                };
                let m = e.market.as_ref();
                Row {
                    key: e.key(),
                    cells: vec![
                        symbol,
                        e.name().to_owned(),
                        Brand::dim().apply_to(e.kind()).to_string(),
                        note,
                    ],
                    search: format!(
                        "{} {} {} {}",
                        e.name(),
                        e.kind(),
                        m.map_or("", |m| &m.description),
                        m.map_or_else(String::new, |m| [&m.categories[..], &m.keywords[..]]
                            .concat()
                            .join(" ")),
                    ),
                }
            })
            .collect()
    }

    fn details(&self, key: &PluginKey) -> Vec<String> {
        let Some(e) = self.entry(key) else {
            return Vec::new();
        };
        let mut facts = Vec::new();
        if let Some(m) = &e.market {
            if m.official {
                facts.push("official".to_owned());
            }
            if self.registries.len() > 1 {
                facts.push(format!("from {}", m.registry));
            }
            facts.extend(m.license.clone());
            facts.extend((!m.categories.is_empty()).then(|| m.categories.join(", ")));
        } else {
            facts.push("not from a registry".into());
        }
        let label = |label: &str| Brand::dim().apply_to(format!("{label:<13}")).to_string();
        let summary = e
            .market
            .as_ref()
            .map(|m| m.description.clone())
            .or_else(|| e.loaded.as_ref().and_then(|l| l.description.clone()));
        let mut lines = vec![
            format!(
                "{}  {}",
                console::style(e.name()).bold(),
                Brand::dim().apply_to(facts.join(", "))
            ),
            summary.unwrap_or_default(),
            format!("{}{}", label("Permissions"), e.access()),
        ];
        if e.unreleased() && e.state() == InstallState::NotInstalled {
            lines.push(format!(
                "{}none yet; i builds branch {BRANCH}",
                label("Release")
            ));
        } else if let Some(m) = &e.market {
            lines.push(format!("{}{}", label("Source"), m.repository));
        }
        lines
    }

    fn help(&self, key: Option<&PluginKey>) -> Vec<(&'static str, &'static str)> {
        let mut help = Vec::new();
        if let Some(e) = key.and_then(|key| self.entry(key)) {
            match e.state() {
                InstallState::NotInstalled => help.push(("i", "install")),
                InstallState::Outdated => help.extend([("u", "update"), ("x", "remove")]),
                InstallState::Current => help.push(("x", "remove")),
            }
            help.push(("enter", "details"));
        }
        if self.count(2) > 1 {
            help.push(("U", "update all"));
        }
        help.extend([("tab", "next tab"), ("f", "fetch")]);
        help
    }

    fn empty(&self) -> String {
        if self.entries.is_empty() {
            "The marketplace is empty; f fetches the registries.".into()
        } else {
            "Nothing here.".into()
        }
    }

    fn animated(&self) -> bool {
        !self.work.is_empty()
    }

    fn start(&mut self, ui: &mut Ui<Self>) {
        let problem = self.registries.iter().flat_map(|r| &r.problems).next();
        if let Some(problem) = problem {
            ui.say(Tone::Bad, problem);
        }
    }

    fn key(&mut self, ui: &mut Ui<Self>, key: Key) {
        match key {
            Key::Char('i') => self.install(ui),
            Key::Char('u') => self.update(ui),
            Key::Char('U') => self.update_all(ui),
            Key::Char('x') => self.remove(ui),
            Key::Char('f') => {
                let api = ui.api.clone();
                ui.change("Fetching the registries", async move {
                    let path = ["marketplace", "registries", "refresh"];
                    let body = json!({ "registry": null, "reset": false });
                    Event::Fetched(async { view(&api.post(&path, &body).await?) }.await)
                });
            }
            Key::Enter => {
                if let Some(key) = ui.selected().cloned() {
                    let api = ui.api.clone();
                    ui.page(key.name.clone(), async move {
                        let (installed, listed) =
                            details(&api, &key.name, key.registry.as_deref()).await?;
                        let installed = installed.map(|p| view(&p)).transpose()?;
                        let listed: Vec<_> = view(&listed)?;
                        Ok(market::plugin_page(&key.name, installed.as_ref(), &listed))
                    });
                }
            }
            _ => {}
        }
    }

    fn act(&mut self, ui: &mut Ui<Self>, action: Action) {
        match action {
            Action::Install(keys) => {
                for key in keys {
                    let unreleased = self.entry(&key).is_some_and(Entry::unreleased);
                    let body = json!({
                        "plugin": key.name,
                        "registry": key.registry,
                        "branch": unreleased.then_some(BRANCH),
                    });
                    self.begin(ui, key.name, "install", body);
                }
            }
            Action::Update(names) => {
                for name in names {
                    let body = json!({ "plugin": name });
                    self.begin(ui, name, "update", body);
                }
            }
            Action::Remove(names) => {
                for name in names {
                    let body = json!({ "plugin": name });
                    self.begin(ui, name, "remove", body);
                }
            }
        }
        ui.clear_marks();
    }

    fn event(&mut self, ui: &mut Ui<Self>, event: Event) {
        match event {
            Event::Accepted(name, Ok(op)) => {
                if let Some(work) = self.work.get_mut(&name) {
                    work.id = Some(op.id.clone());
                }
                let api = ui.api.clone();
                ui.feed(|feed| follow(api, name, op.id, feed));
            }
            Event::Accepted(name, Err(e)) => self.finished(ui, &name, Err(e)),
            Event::Progress(name, progress) => {
                if let Some(work) = self.work.get_mut(&name) {
                    work.step = progress.step;
                    work.share = progress.share;
                }
            }
            Event::Finished(name, result) => self.finished(ui, &name, result),
            Event::Loaded(Ok(new)) => {
                self.entries = new.entries;
                self.registries = new.registries;
            }
            Event::Fetched(Ok(reports)) => {
                let failed: Vec<String> = reports
                    .iter()
                    .filter_map(|r| Some(format!("{}: {}", r.name, r.error.as_ref()?)))
                    .collect();
                if failed.is_empty() {
                    ui.say(Tone::Good, "the marketplace is up to date");
                } else {
                    ui.say(Tone::Bad, failed.join("; "));
                }
                let api = ui.api.clone();
                ui.feed(|feed| async move { feed.send(Event::Loaded(Plugins::load(&api).await)) });
            }
            Event::Loaded(Err(e)) | Event::Fetched(Err(e)) => ui.fail(&e),
        }
    }

    fn leave(&mut self, ui: &mut Ui<Self>) {
        for (name, work) in &self.work {
            let Some(id) = &work.id else { continue };
            let doing = match work.kind {
                "install" => "installing",
                "update" => "updating",
                _ => "removing",
            };
            let text = format!("still {doing} {name} on the daemon");
            ui.record(format!(
                "{}  \u{2192} malbox plugin operations {id}",
                Tone::Active.label(text)
            ));
        }
    }
}
