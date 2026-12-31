//! Interactive lists drawn inline, below the prompt.
//!
//! A [`View`] supplies rows, details and actions; [`Screen`] owns the
//! selection, the filter, prompts, the scrolling pane and background work.
//! Views never block: requests run in the background and come back as events.

mod input;
mod keyboard;

use crate::api::ApiClient;
use crate::commands::explore::Place;
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format::{Brand, INDENT, Tone};
use crate::output::live::Live;
use crate::output::page::Page;
use crate::output::progress::Spinner;
use crate::output::table::Table;
use crate::output::text::clean;
use console::{Key, Term, measure_text_width};
use input::Input;
use keyboard::Keyboard;
use std::fmt::Write as _;
use std::future::Future;
use std::io::IsTerminal;
use std::time::Duration;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;

/// Rows of the list shown at once.
const ROWS: usize = 8;
/// Lines about the selected row.
const DETAILS: usize = 4;
/// Most lines of a report or log shown at once.
const PANE: usize = 20;
/// Longest separator line.
const RULE: usize = 100;
/// Time between two frames of an animation.
const FRAME: Duration = Duration::from_millis(100);
const SPINNER: [&str; 10] = [
    "\u{280b}", "\u{2819}", "\u{2839}", "\u{2838}", "\u{283c}", "\u{2834}", "\u{2826}", "\u{2827}",
    "\u{2807}", "\u{280f}",
];

/// Whether a person is at a terminal that can redraw lines.
pub(crate) fn interactive() -> bool {
    std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::io::stderr().is_terminal()
        && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
}

/// Who answers confirmations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Ask,
    /// `-y` was given.
    Yes,
}

/// How a view was left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Exit {
    /// To the view before it.
    Back,
    /// To the shell.
    Quit,
}

/// What follows once [`Screen::run`] returns.
#[derive(Debug)]
pub(crate) enum Next {
    Leave(Exit),
    /// Show another view, then run this one again.
    Open(Place),
}

/// One line of a list.
#[derive(Debug)]
pub(crate) struct Row<K> {
    /// Identity, by which the selection survives changes to the list.
    pub(crate) key: K,
    /// The same number of cells in every row of a view.
    pub(crate) cells: Vec<String>,
    /// Text the filter looks in.
    pub(crate) search: String,
}

/// Which rows a view supplies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Those the user has not folded away.
    Unfolded,
    /// All, for the filter to look through.
    Everything,
}

/// A list with actions.
pub(crate) trait View: Send + Sized {
    /// Identifies a row.
    type Key: Clone + PartialEq + Send;
    /// What background work reports.
    type Event: Send + 'static;
    /// What a confirmation or a prompt leads to.
    type Action: Send;

    /// Whether rows can be marked with space.
    const MARKS: bool = false;
    /// Columns never shortened.
    const PINNED: &'static [usize] = &[];

    /// Name shown in the first line.
    fn title(&self) -> String;

    /// Labels of the tabs, if any.
    fn tabs(&self) -> Vec<String> {
        Vec::new()
    }

    /// Right-aligned remark in the first line.
    fn facts(&self) -> String {
        String::new()
    }

    /// The query `/` edits, for views the daemon searches. Others are
    /// filtered here.
    fn query(&self) -> Option<&str> {
        None
    }

    /// Rows of `tab`, with `spinner` as the symbol of what is running.
    fn rows(&self, tab: usize, spinner: &str, scope: Scope) -> Vec<Row<Self::Key>>;

    /// Lines about a row, the most important first.
    fn details(&self, key: &Self::Key) -> Vec<String>;

    /// Keys and what they do, for the last line.
    fn help(&self, key: Option<&Self::Key>) -> Vec<(&'static str, &'static str)>;

    /// What an empty list says.
    fn empty(&self) -> String;

    /// Whether something moves.
    fn animated(&self) -> bool {
        false
    }

    /// Starts background work, once.
    fn start(&mut self, _ui: &mut Ui<Self>) {}

    /// Handles a key the screen has no use for.
    fn key(&mut self, ui: &mut Ui<Self>, key: Key);

    /// Carries out what a confirmation or a prompt asked for.
    fn act(&mut self, ui: &mut Ui<Self>, action: Self::Action);

    /// Takes in what background work reports.
    fn event(&mut self, ui: &mut Ui<Self>, event: Self::Event);

    /// Runs the edited query.
    fn search(&mut self, _ui: &mut Ui<Self>, _query: String) {}

    /// The selection came near the end of the list, or the tab changed.
    fn more(&mut self, _ui: &mut Ui<Self>) {}

    /// Called before the view closes, to leave a record.
    fn leave(&mut self, _ui: &mut Ui<Self>) {}
}

/// The terminal while views are open.
#[derive(Debug)]
pub(crate) struct Session {
    pub(crate) api: ApiClient,
    answer: Answer,
    live: Live,
    keyboard: Option<Keyboard>,
    /// Lines left in the scrollback.
    record: Vec<String>,
}

impl Session {
    pub(crate) fn new(ctx: &Context) -> Result<Self> {
        Ok(Self {
            api: ctx.api.clone(),
            answer: if ctx.yes { Answer::Yes } else { Answer::Ask },
            live: Live::new().ok_or_else(|| {
                CliError::InvalidArgument("this needs a terminal; see --help".into())
            })?,
            keyboard: None,
            record: Vec::new(),
        })
    }

    /// Waits for `work` under a spinner. Once the terminal is raw, Ctrl-C and
    /// Esc have to be watched for here.
    pub(crate) async fn wait<T>(
        &mut self,
        label: &str,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let _spinner = Spinner::start(label);
        let Some(keyboard) = &mut self.keyboard else {
            return work.await;
        };
        tokio::pin!(work);
        loop {
            tokio::select! {
                result = &mut work => return result,
                key = keyboard.next() => {
                    if matches!(key?, Key::Escape | Key::CtrlC) {
                        return Err(CliError::Declined);
                    }
                }
            }
        }
    }

    /// Gives the terminal back and leaves the record in the scrollback.
    pub(crate) fn finish(self) -> Result<()> {
        drop(self.keyboard);
        Ok(self.live.finish(&self.record)?)
    }
}

/// A message to the event loop.
enum Inbox<E> {
    Event(E),
    /// The labelled work `id` is over.
    Done(usize, E),
    /// The text of pane `id`.
    Page(usize, Result<Page>),
}

enum Mode<A> {
    List,
    /// Editing the filter or the query.
    Filter(Input),
    Prompt {
        label: String,
        input: Input,
        submit: Box<dyn FnOnce(String) -> A + Send>,
    },
    Confirm {
        lines: Vec<String>,
        /// What "yes" does, in a word.
        verb: &'static str,
        action: A,
    },
    Pane(Pane),
}

struct Pane {
    id: usize,
    title: String,
    /// `None` while loading.
    lines: Option<Vec<String>>,
    /// `lines` wrapped to a width.
    wrapped: Option<(usize, Vec<String>)>,
    top: usize,
}

/// What a view may do to the screen it is on.
pub(crate) struct Ui<V: View> {
    /// Client for background work.
    pub(crate) api: ApiClient,
    answer: Answer,
    tab: usize,
    rows: Vec<Row<V::Key>>,
    index: usize,
    top: usize,
    /// Most rows shown so far, so the block does not jump while filtering.
    tallest: usize,
    marks: Vec<V::Key>,
    filter: String,
    mode: Mode<V::Action>,
    message: Option<String>,
    /// Why the rows may be out of date, until they are read again.
    outage: Option<String>,
    /// Labels of work the user waits for.
    pending: Vec<(usize, String)>,
    frame: usize,
    ids: usize,
    sender: UnboundedSender<Inbox<V::Event>>,
    /// Work that ends with the view.
    feeds: JoinSet<()>,
    /// Work that changes something and is finished before the view closes.
    actions: JoinSet<()>,
    next: Option<Next>,
    record: Vec<String>,
}

impl<V: View> Ui<V> {
    /// The selected row.
    pub(crate) fn selected(&self) -> Option<&V::Key> {
        self.rows.get(self.index).map(|row| &row.key)
    }

    /// The marked rows, or the selected one.
    pub(crate) fn targets(&self) -> Vec<V::Key> {
        if self.marks.is_empty() {
            self.selected().cloned().into_iter().collect()
        } else {
            self.marks.clone()
        }
    }

    pub(crate) fn clear_marks(&mut self) {
        self.marks.clear();
    }

    /// Selects the row `key`, if it is shown.
    pub(crate) fn select(&mut self, key: &V::Key) {
        if let Some(index) = self.rows.iter().position(|row| row.key == *key) {
            self.index = index;
        }
    }

    /// The open tab.
    pub(crate) fn tab(&self) -> usize {
        self.tab
    }

    /// Shows a remark until the next key.
    pub(crate) fn say(&mut self, tone: Tone, text: impl std::fmt::Display) {
        self.message = Some(tone.label(one_line(&text.to_string())));
    }

    /// Shows an error until the next key.
    pub(crate) fn fail(&mut self, error: &CliError) {
        self.say(Tone::Bad, clean(&error.to_string()));
    }

    /// Shows why the rows cannot be kept up to date, until [`Self::current`].
    pub(crate) fn outdated(&mut self, error: &CliError) {
        let text = one_line(&clean(&error.to_string()));
        self.outage = Some(Tone::Bad.label(text));
    }

    /// The rows were read again.
    pub(crate) fn current(&mut self) {
        self.outage = None;
    }

    /// Leaves a line in the scrollback once the views are closed.
    pub(crate) fn record(&mut self, line: impl std::fmt::Display) {
        self.record
            .push(format!("{INDENT}{}", one_line(&line.to_string())));
    }

    /// Says and records that something was done.
    pub(crate) fn done(&mut self, text: impl std::fmt::Display) {
        self.record(Tone::Good.label(&text));
        self.say(Tone::Good, text);
    }

    /// Asks before `action`; `-y` answers.
    pub(crate) fn confirm(
        &mut self,
        view: &mut V,
        verb: &'static str,
        lines: Vec<String>,
        action: V::Action,
    ) {
        if self.answer == Answer::Yes {
            view.act(self, action);
        } else {
            self.mode = Mode::Confirm {
                lines,
                verb,
                action,
            };
        }
    }

    /// Asks for a line of text, starting from `initial`.
    pub(crate) fn prompt(
        &mut self,
        label: impl Into<String>,
        initial: String,
        submit: impl FnOnce(String) -> V::Action + Send + 'static,
    ) {
        self.mode = Mode::Prompt {
            label: label.into(),
            input: initial.into(),
            submit: Box::new(submit),
        };
    }

    /// Opens the query again, with `query` in it.
    pub(crate) fn edit_query(&mut self, query: String) {
        self.mode = Mode::Filter(query.into());
    }

    /// Shows a page that `work` loads.
    pub(crate) fn page(
        &mut self,
        title: impl Into<String>,
        work: impl Future<Output = Result<Page>> + Send + 'static,
    ) {
        self.ids += 1;
        let id = self.ids;
        self.mode = Mode::Pane(Pane {
            id,
            title: title.into(),
            lines: None,
            wrapped: None,
            top: 0,
        });
        let sender = self.sender.clone();
        self.feeds.spawn(async move {
            let _ = sender.send(Inbox::Page(id, work.await));
        });
    }

    /// Runs `work` that may report many events, until the view closes.
    pub(crate) fn feed<F>(&mut self, work: impl FnOnce(Feed<V::Event>) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.feeds.spawn(work(Feed(self.sender.clone())));
    }

    /// Runs a read, naming it while it lasts.
    pub(crate) fn load(
        &mut self,
        label: impl Into<String>,
        work: impl Future<Output = V::Event> + Send + 'static,
    ) {
        let work = self.labelled(label, work);
        self.feeds.spawn(work);
    }

    /// Runs a change, naming it while it lasts. The view waits for it before
    /// it closes.
    pub(crate) fn change(
        &mut self,
        label: impl Into<String>,
        work: impl Future<Output = V::Event> + Send + 'static,
    ) {
        let work = self.labelled(label, work);
        self.actions.spawn(work);
    }

    fn labelled(
        &mut self,
        label: impl Into<String>,
        work: impl Future<Output = V::Event> + Send + 'static,
    ) -> impl Future<Output = ()> + Send + 'static {
        self.ids += 1;
        let id = self.ids;
        self.pending.push((id, label.into()));
        let sender = self.sender.clone();
        async move {
            let _ = sender.send(Inbox::Done(id, work.await));
        }
    }

    /// Shows another view; this one stays as it is behind it.
    pub(crate) fn open(&mut self, place: Place) {
        self.next = Some(Next::Open(place));
    }

    fn spinner(&self) -> &'static str {
        SPINNER[self.frame % SPINNER.len()]
    }

    /// Reads the rows again, keeping the selection on its row.
    fn refresh(&mut self, view: &V) {
        let selected = self.selected().cloned();
        let filter = self.filter.to_lowercase();
        let words: Vec<&str> = filter.split_whitespace().collect();
        let scope = if words.is_empty() {
            Scope::Unfolded
        } else {
            Scope::Everything
        };
        self.rows = view.rows(self.tab, self.spinner(), scope);
        if !words.is_empty() {
            self.rows.retain(|row| {
                let text = row.search.to_lowercase();
                words.iter().all(|word| text.contains(word))
            });
        }
        self.index = selected
            .and_then(|key| self.rows.iter().position(|row| row.key == key))
            .unwrap_or(self.index)
            .min(self.rows.len().saturating_sub(1));
    }

    /// Moves the selection by `step` rows.
    fn go(&mut self, view: &mut V, step: isize) {
        let last = self.rows.len().saturating_sub(1);
        self.index = self.index.saturating_add_signed(step).min(last);
        if step > 0 && self.index + ROWS >= self.rows.len() {
            view.more(self);
        }
    }
}

/// Reports events of background work.
#[derive(Debug)]
pub(crate) struct Feed<E>(UnboundedSender<Inbox<E>>);

impl<E> std::fmt::Debug for Inbox<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inbox")
    }
}

impl<E> Feed<E> {
    /// Hands over an event; dropped once the view closed.
    pub(crate) fn send(&self, event: E) {
        let _ = self.0.send(Inbox::Event(event));
    }
}

/// A view and its state on the terminal.
pub(crate) struct Screen<V: View> {
    view: V,
    ui: Ui<V>,
    inbox: UnboundedReceiver<Inbox<V::Event>>,
}

impl<V: View> Screen<V> {
    /// A screen in `session` showing `view`.
    pub(crate) fn open(session: &Session, view: V) -> Self {
        Self::new(session.api.clone(), session.answer, view)
    }

    fn new(api: ApiClient, answer: Answer, view: V) -> Self {
        let (sender, inbox) = unbounded_channel();
        let mut screen = Self {
            view,
            ui: Ui {
                api,
                answer,
                tab: 0,
                rows: Vec::new(),
                index: 0,
                top: 0,
                tallest: 0,
                marks: Vec::new(),
                filter: String::new(),
                mode: Mode::List,
                message: None,
                outage: None,
                pending: Vec::new(),
                frame: 0,
                ids: 0,
                sender,
                feeds: JoinSet::new(),
                actions: JoinSet::new(),
                next: None,
                record: Vec::new(),
            },
            inbox,
        };
        screen.view.start(&mut screen.ui);
        screen.ui.refresh(&screen.view);
        screen
    }

    /// Shows an error that came from outside the view.
    pub(crate) fn fail(&mut self, error: &CliError) {
        self.ui.fail(error);
    }

    /// Shows the view until it is left or opens another one.
    pub(crate) async fn run(&mut self, session: &mut Session) -> Result<Next> {
        if session.keyboard.is_none() {
            session.keyboard = Some(Keyboard::open()?);
        }
        let mut ticks = tokio::time::interval(FRAME);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            self.draw(&mut session.live)?;
            let keyboard = session.keyboard.as_mut().expect("opened above");
            tokio::select! {
                key = keyboard.next() => self.key(key?),
                Some(message) = self.inbox.recv() => {
                    self.receive(message);
                    // A burst of events is drawn once.
                    while let Ok(message) = self.inbox.try_recv() {
                        self.receive(message);
                    }
                }
                _ = ticks.tick(), if self.animated() => self.ui.frame += 1,
            }
            match self.ui.next.take() {
                None => {}
                Some(Next::Leave(exit)) => {
                    self.close(session).await?;
                    return Ok(Next::Leave(exit));
                }
                Some(open) => return Ok(open),
            }
        }
    }

    fn animated(&self) -> bool {
        let loading = matches!(&self.ui.mode, Mode::Pane(pane) if pane.lines.is_none());
        loading || !self.ui.pending.is_empty() || self.view.animated()
    }

    /// Finishes changes under way and hands over the record.
    pub(crate) async fn close(&mut self, session: &mut Session) -> Result<()> {
        if !self.ui.actions.is_empty() {
            self.ui.message = None;
            self.draw(&mut session.live)?;
            let actions = &mut self.ui.actions;
            session
                .wait("Finishing", async {
                    while actions.join_next().await.is_some() {}
                    Ok(())
                })
                .await
                // Stopped waiting: the daemon has the request, or never will.
                .or_else(|e| match e {
                    CliError::Declined => Ok(()),
                    e => Err(e),
                })?;
            while let Ok(message) = self.inbox.try_recv() {
                self.receive(message);
            }
        }
        self.view.leave(&mut self.ui);
        session.record.append(&mut self.ui.record);
        Ok(())
    }

    fn receive(&mut self, message: Inbox<V::Event>) {
        let Self { view, ui, .. } = self;
        match message {
            Inbox::Event(event) => view.event(ui, event),
            Inbox::Done(id, event) => {
                ui.pending.retain(|(pending, _)| *pending != id);
                view.event(ui, event);
            }
            Inbox::Page(id, result) => {
                // The pane may have been closed, or another one opened.
                let Mode::Pane(pane) = &mut ui.mode else {
                    return;
                };
                if pane.id != id {
                    return;
                }
                match result {
                    Ok(text) => pane.lines = Some(text.into_lines()),
                    Err(e) => {
                        ui.mode = Mode::List;
                        ui.fail(&e);
                    }
                }
            }
        }
        ui.refresh(view);
    }

    fn key(&mut self, key: Key) {
        let Self { view, ui, .. } = self;
        if key == Key::CtrlC {
            ui.next = Some(Next::Leave(Exit::Quit));
            return;
        }
        ui.message = None;
        match std::mem::replace(&mut ui.mode, Mode::List) {
            Mode::List => list_key(view, ui, key),
            Mode::Filter(input) => filter_key(view, ui, input, &key),
            Mode::Prompt {
                label,
                mut input,
                submit,
            } => match key {
                Key::Escape => {}
                Key::Enter if input.text().trim().is_empty() => {}
                Key::Enter => {
                    let action = submit(input.into_text().trim().to_owned());
                    view.act(ui, action);
                }
                key => {
                    input.key(&key);
                    ui.mode = Mode::Prompt {
                        label,
                        input,
                        submit,
                    };
                }
            },
            Mode::Confirm {
                lines,
                verb,
                action,
            } => match key {
                Key::Char('y' | 'Y') => view.act(ui, action),
                Key::Char('n' | 'N' | 'q') | Key::Escape => {}
                // Enter is not an answer: it is pressed too easily.
                _ => {
                    ui.mode = Mode::Confirm {
                        lines,
                        verb,
                        action,
                    };
                }
            },
            Mode::Pane(mut pane) => {
                if pane.key(&key) {
                    ui.mode = Mode::Pane(pane);
                }
            }
        }
        ui.refresh(view);
    }

    fn draw(&mut self, live: &mut Live) -> Result<()> {
        let (rows, columns) = Term::stderr().size();
        // Live keeps two lines free.
        let lines = self.frame(
            usize::from(columns).saturating_sub(1),
            usize::from(rows).saturating_sub(2),
        );
        Ok(live.draw(&lines)?)
    }

    /// The lines to draw, `width` columns wide and at most `height`.
    fn frame(&mut self, width: usize, height: usize) -> Vec<String> {
        let Self { view, ui, .. } = self;
        if ui.animated_rows(view) {
            ui.refresh(view);
        }
        let shown = height.saturating_sub(4 + DETAILS).clamp(3, ROWS);
        let details = height.saturating_sub(4 + shown).min(DETAILS);
        let mut lines = vec![header(view, ui, width)];
        let spinner = ui.spinner();
        let mut below = 0;
        let help = match &mut ui.mode {
            Mode::Pane(pane) => {
                let room = height.saturating_sub(3).clamp(3, PANE);
                below = pane.show(&mut lines, width, room, spinner);
                vec![("\u{2191}\u{2193}", "scroll"), ("esc", "back")]
            }
            Mode::Confirm {
                lines: question,
                verb,
                ..
            } => {
                let room = shown + 1 + details;
                let fits = if question.len() > room {
                    room - 1
                } else {
                    question.len()
                };
                lines.extend(question[..fits].iter().map(|l| format!("{INDENT}{l}")));
                if fits < question.len() {
                    let more = format!("\u{2026} {} more", question.len() - fits);
                    lines.push(format!("{INDENT}{}", Brand::dim().apply_to(more)));
                }
                lines.resize(1 + room, String::new());
                vec![("y", *verb), ("n", "back")]
            }
            mode => {
                let editing = matches!(mode, Mode::Filter(_));
                let prompting = matches!(mode, Mode::Prompt { .. });
                add_list(view, ui, &mut lines, width, shown);
                let rest = ui.rows.len().saturating_sub(ui.top + shown);
                lines.push(rule(rest, width));
                let selected = ui.selected();
                let mut about = selected.map_or_else(Vec::new, |key| view.details(key));
                about.resize(details, String::new());
                lines.extend(
                    about
                        .iter()
                        .map(|line| format!("{INDENT}{}", line.replace('\n', " "))),
                );
                if prompting {
                    vec![("enter", "ok"), ("esc", "cancel")]
                } else if editing {
                    let done = if view.query().is_some() {
                        "search"
                    } else {
                        "done"
                    };
                    vec![("enter", done), ("esc", "cancel")]
                } else {
                    let mut help = view.help(selected);
                    if V::MARKS && selected.is_some() {
                        help.push(("space", "mark"));
                    }
                    let find = if view.query().is_some() {
                        "search"
                    } else {
                        "filter"
                    };
                    help.extend([("/", find), ("?", "keys"), ("q", "quit")]);
                    help
                }
            }
        };
        lines.push(
            match (
                ui.message.as_ref().or(ui.outage.as_ref()),
                ui.pending.last(),
            ) {
                (Some(message), _) => format!("{INDENT}{message}"),
                (None, Some((_, label))) => {
                    format!("{INDENT}{} {label}", Brand::accent().apply_to(spinner))
                }
                (None, None) => rule(below, width),
            },
        );
        lines.push(footer(help, width));
        lines
    }
}

impl<V: View> Ui<V> {
    /// Whether rows change without an event.
    fn animated_rows(&self, view: &V) -> bool {
        matches!(self.mode, Mode::List | Mode::Filter(_)) && view.animated()
    }
}

fn list_key<V: View>(view: &mut V, ui: &mut Ui<V>, key: Key) {
    let page = ROWS.cast_signed() - 1;
    match key {
        Key::ArrowUp | Key::Char('k') => ui.go(view, -1),
        Key::ArrowDown | Key::Char('j') => ui.go(view, 1),
        Key::PageUp => ui.go(view, -page),
        Key::PageDown => ui.go(view, page),
        Key::Home | Key::Char('g') => ui.go(view, isize::MIN),
        Key::End | Key::Char('G') => ui.go(view, isize::MAX),
        Key::Tab | Key::BackTab => {
            let tabs = view.tabs().len();
            if tabs > 0 {
                let step = if key == Key::Tab { 1 } else { tabs - 1 };
                ui.tab = (ui.tab + step) % tabs;
                ui.index = 0;
                view.more(ui);
            }
        }
        Key::Char(' ') if V::MARKS => {
            if let Some(key) = ui.selected().cloned() {
                match ui.marks.iter().position(|mark| *mark == key) {
                    Some(mark) => {
                        ui.marks.remove(mark);
                    }
                    None => ui.marks.push(key),
                }
                ui.go(view, 1);
            }
        }
        Key::Char('/') => {
            let text = view.query().unwrap_or(&ui.filter).to_owned();
            ui.mode = Mode::Filter(text.into());
        }
        Key::Char('?') => {
            let mut help = view.help(ui.selected());
            if V::MARKS {
                help.push(("space", "mark, to act on several at once"));
            }
            help.extend([
                ("/", "search or filter"),
                ("\u{2191}\u{2193} j k", "move"),
                ("pgup pgdn", "move a page"),
                ("g G", "first and last"),
                ("esc", "undo the filter or marks, then go back"),
                ("q ctrl-c", "quit"),
            ]);
            let lines = help
                .iter()
                .map(|(key, does)| {
                    let key = Brand::accent().apply_to(format!("{key:<11}"));
                    format!("{INDENT}{key}{does}")
                })
                .collect();
            ui.ids += 1;
            ui.mode = Mode::Pane(Pane {
                id: ui.ids,
                title: format!("Keys in {}", view.title()),
                lines: Some(lines),
                wrapped: None,
                top: 0,
            });
        }
        Key::Char('q') => ui.next = Some(Next::Leave(Exit::Quit)),
        Key::Escape if !ui.filter.is_empty() => ui.filter.clear(),
        Key::Escape if !ui.marks.is_empty() => ui.marks.clear(),
        Key::Escape => ui.next = Some(Next::Leave(Exit::Back)),
        key => view.key(ui, key),
    }
}

fn filter_key<V: View>(view: &mut V, ui: &mut Ui<V>, mut input: Input, key: &Key) {
    let remote = view.query().is_some();
    match key {
        Key::Enter if remote => view.search(ui, input.into_text().trim().to_owned()),
        Key::Enter => {}
        Key::Escape => {
            if !remote {
                ui.filter.clear();
            }
        }
        Key::ArrowUp => {
            ui.go(view, -1);
            ui.mode = Mode::Filter(input);
        }
        Key::ArrowDown => {
            ui.go(view, 1);
            ui.mode = Mode::Filter(input);
        }
        key => {
            if input.key(key) && !remote {
                input.text().clone_into(&mut ui.filter);
                ui.index = 0;
            }
            ui.mode = Mode::Filter(input);
        }
    }
}

/// `  Title   [All 10]  Installed 6   / filter          3 of 10`
fn header<V: View>(view: &V, ui: &Ui<V>, width: usize) -> String {
    let title = match &ui.mode {
        Mode::Pane(pane) => &pane.title,
        _ => &view.title(),
    };
    let mut line = format!("{INDENT}{}", Brand::accent().bold().apply_to(title));
    if matches!(ui.mode, Mode::Pane(_)) {
        return line;
    }
    for (index, tab) in view.tabs().iter().enumerate() {
        let gap = if index == 0 { "   " } else { "  " };
        let _ = if index == ui.tab {
            write!(line, "{gap}{}", console::style(format!("[{tab}]")).bold())
        } else {
            write!(line, "{gap}{}", Brand::dim().apply_to(tab))
        };
    }
    let used = measure_text_width(&line) + 5;
    let slash = Brand::accent().apply_to("/");
    let text = view.query().unwrap_or(&ui.filter);
    match &ui.mode {
        Mode::Filter(input) => {
            let _ = write!(
                line,
                "   {slash} {}",
                input.render(width.saturating_sub(used))
            );
            return line;
        }
        Mode::Prompt { label, input, .. } => {
            let used = INDENT.len() + label.len() + 2;
            let label = console::style(label).bold();
            return format!(
                "{INDENT}{label}  {}",
                input.render(width.saturating_sub(used))
            );
        }
        _ if !text.is_empty() => {
            let _ = write!(line, "   {slash} {text}");
        }
        _ => {}
    }
    let mut facts = view.facts();
    if !ui.marks.is_empty() {
        facts = format!("{} marked", ui.marks.len());
    }
    let left = width
        .saturating_sub(measure_text_width(&line))
        .saturating_sub(facts.len());
    if !facts.is_empty() && left >= 3 {
        line.extend(std::iter::repeat_n(' ', left));
        let _ = write!(line, "{}", Brand::dim().apply_to(facts));
    }
    line
}

/// Adds the visible rows, scrolled to the selection, and pads them.
fn add_list<V: View>(
    view: &V,
    ui: &mut Ui<V>,
    lines: &mut Vec<String>,
    width: usize,
    shown: usize,
) {
    ui.top = ui
        .top
        .min(ui.index)
        .max((ui.index + 1).saturating_sub(shown))
        .min(ui.rows.len().saturating_sub(shown));
    ui.tallest = ui.tallest.max(ui.rows.len()).min(shown).max(1);
    let end = lines.len() + ui.tallest;
    if ui.rows.is_empty() {
        let text = if ui.filter.is_empty() {
            view.empty()
        } else {
            "Nothing matches the filter.".into()
        };
        lines.push(format!("{INDENT}{}", Brand::dim().apply_to(text)));
    } else {
        // Laid out over every row, so columns stay put while scrolling.
        let headers = vec![""; ui.rows[0].cells.len()];
        let mut table = Table::new(&headers);
        for &column in V::PINNED {
            table.pin(column);
        }
        for row in &ui.rows {
            table.row(row.cells.iter().cloned());
        }
        let text = table.lines(Some(width.saturating_sub(3)));
        for (index, line) in text.iter().skip(1).enumerate().skip(ui.top).take(shown) {
            let line = line.strip_prefix(INDENT).unwrap_or(line);
            let mark = if ui.marks.contains(&ui.rows[index].key) {
                Brand::accent().apply_to("\u{25c6}").to_string()
            } else {
                " ".into()
            };
            lines.push(if index == ui.index {
                let cursor = Brand::accent().bold().apply_to("\u{276f}");
                format!("{INDENT}{cursor}{mark} {}", bold(line))
            } else {
                format!("{INDENT} {mark} {line}")
            });
        }
    }
    lines.resize(end.max(lines.len()), String::new());
}

fn one_line(text: &str) -> String {
    text.trim_end().replace('\n', " ")
}

/// `line` in bold, its own colors kept.
fn bold(line: &str) -> String {
    const RESET: &str = "\u{1b}[0m";
    if !console::colors_enabled() {
        return line.to_owned();
    }
    let line = line.replace(RESET, "\u{1b}[0m\u{1b}[1m");
    format!("\u{1b}[1m{line}{RESET}")
}

/// A separator, telling how many lines follow out of sight.
fn rule(more: usize, width: usize) -> String {
    let width = width.saturating_sub(INDENT.len()).min(RULE);
    let label = if more == 0 {
        String::new()
    } else {
        format!("\u{2500}\u{2500} {more} more \u{2193} ")
    };
    let line = "\u{2500}".repeat(width.saturating_sub(measure_text_width(&label)));
    let rule = format!("{label}{line}");
    format!("{INDENT}{}", Brand::dim().apply_to(rule))
}

/// The keys and what they do; the ones before the last three are left out
/// when they do not fit, as `?` lists all.
fn footer(mut help: Vec<(&str, &str)>, width: usize) -> String {
    let columns = |help: &[(&str, &str)]| {
        help.iter()
            .map(|(key, does)| measure_text_width(key) + does.len() + 3)
            .sum::<usize>()
    };
    while help.len() > 4 && columns(&help) > width {
        help.remove(help.len() - 4);
    }
    let keys: Vec<String> = help
        .iter()
        .map(|(key, does)| {
            format!(
                "{} {}",
                Brand::accent().apply_to(key),
                Brand::dim().apply_to(does)
            )
        })
        .collect();
    format!("{INDENT}{}", keys.join("  "))
}

impl Pane {
    /// Scrolls; `false` when the pane was closed.
    fn key(&mut self, key: &Key) -> bool {
        let last = self.wrapped.as_ref().map_or(0, |(_, lines)| lines.len());
        let page = PANE - 2;
        self.top = match key {
            Key::Escape | Key::Char('q') | Key::ArrowLeft => return false,
            Key::ArrowUp | Key::Char('k') => self.top.saturating_sub(1),
            Key::ArrowDown | Key::Char('j') => self.top + 1,
            Key::PageUp => self.top.saturating_sub(page),
            Key::PageDown | Key::Char(' ') => self.top + page,
            Key::Home | Key::Char('g') => 0,
            Key::End | Key::Char('G') => last,
            _ => self.top,
        };
        true
    }

    /// Adds the visible part and returns how many lines are below it.
    fn show(&mut self, out: &mut Vec<String>, width: usize, room: usize, spinner: &str) -> usize {
        let Some(lines) = &self.lines else {
            let spinner = Brand::accent().apply_to(spinner);
            out.push(format!("{INDENT}{spinner} Loading"));
            out.resize(1 + ROWS + 1 + DETAILS.min(room), String::new());
            return 0;
        };
        if self.wrapped.as_ref().is_none_or(|(at, _)| *at != width) {
            let wrapped = lines.iter().flat_map(|line| wrap(line, width)).collect();
            self.wrapped = Some((width, wrapped));
        }
        let lines = self.wrapped.as_ref().map_or(&[][..], |(_, lines)| lines);
        self.top = self.top.min(lines.len().saturating_sub(room));
        let end = (self.top + room).min(lines.len());
        out.extend_from_slice(&lines[self.top..end]);
        lines.len() - end
    }
}

/// Splits `line` into lines of at most `width` columns; continuations are
/// indented and keep the styling.
fn wrap(line: &str, width: usize) -> Vec<String> {
    if measure_text_width(line) <= width {
        return vec![line.replace('\t', "    ")];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut used = 0;
    let mut style = String::new();
    for (part, is_ansi) in console::AnsiCodeIterator::new(line) {
        if is_ansi {
            current.push_str(part);
            if part == "\u{1b}[0m" {
                style.clear();
            } else {
                style.push_str(part);
            }
            continue;
        }
        for c in part.replace('\t', "    ").chars() {
            let columns = measure_text_width(c.encode_utf8(&mut [0; 4]));
            if used + columns > width {
                if !style.is_empty() {
                    current.push_str("\u{1b}[0m");
                }
                lines.push(std::mem::take(&mut current));
                current = format!("{INDENT}{style}");
                used = INDENT.len();
            }
            current.push(c);
            used += columns;
        }
    }
    lines.push(current);
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lists numbers; `d` removes the selected one after asking.
    struct Numbers(Vec<u32>);

    impl View for Numbers {
        type Key = u32;
        type Event = Vec<u32>;
        type Action = u32;

        const MARKS: bool = true;

        fn title(&self) -> String {
            "Numbers".into()
        }

        fn rows(&self, _tab: usize, _spinner: &str, _scope: Scope) -> Vec<Row<u32>> {
            self.0
                .iter()
                .map(|n| Row {
                    key: *n,
                    cells: vec![format!("number {n}"), "x".repeat(200)],
                    search: format!("number {n}"),
                })
                .collect()
        }

        fn details(&self, key: &u32) -> Vec<String> {
            vec![format!("about {key}\nsecond line")]
        }

        fn help(&self, _key: Option<&u32>) -> Vec<(&'static str, &'static str)> {
            vec![("d", "delete")]
        }

        fn empty(&self) -> String {
            "nothing".into()
        }

        fn key(&mut self, ui: &mut Ui<Self>, key: Key) {
            if key == Key::Char('d')
                && let Some(number) = ui.selected().copied()
            {
                let lines = (0..40).map(|n| format!("reason {n}")).collect();
                ui.confirm(self, "delete", lines, number);
            }
        }

        fn act(&mut self, _ui: &mut Ui<Self>, action: u32) {
            self.0.retain(|n| *n != action);
        }

        fn event(&mut self, _ui: &mut Ui<Self>, event: Vec<u32>) {
            self.0 = event;
        }
    }

    fn screen(numbers: impl IntoIterator<Item = u32>) -> Screen<Numbers> {
        let api = ApiClient::new("http://127.0.0.1:9", Ok(None)).unwrap();
        Screen::new(api, Answer::Ask, Numbers(numbers.into_iter().collect()))
    }

    fn press(screen: &mut Screen<Numbers>, keys: &str) {
        for key in keys.chars() {
            screen.key(match key {
                '\n' => Key::Enter,
                '\u{1b}' => Key::Escape,
                '\t' => Key::Tab,
                c => Key::Char(c),
            });
        }
    }

    #[test]
    fn every_screen_fits_the_terminal() {
        for (width, height) in [(80, 24), (40, 12), (200, 60), (20, 9)] {
            let mut screen = screen(1..=30);
            for keys in ["", "jjjjjjjjjjjj", "/number 1", "\n", "d"] {
                press(&mut screen, keys);
                let lines = screen.frame(width, height);
                assert!(lines.len() <= height, "{height}: {lines:#?}");
                assert!(!lines.iter().any(|l| l.contains('\n')), "{lines:#?}");
            }
            // The answer keys stay visible below a long question.
            assert!(
                screen
                    .frame(width, height)
                    .last()
                    .unwrap()
                    .contains("y delete")
            );
        }
    }

    #[test]
    fn the_selection_stays_on_its_row_when_the_list_changes() {
        let mut screen = screen([1, 2, 3]);
        press(&mut screen, "j");
        screen.receive(Inbox::Event(vec![9, 8, 1, 2, 3]));
        assert_eq!(screen.ui.selected(), Some(&2));
        // Its row is gone: the one that took its place is selected.
        screen.receive(Inbox::Event(vec![9, 8]));
        assert_eq!(screen.ui.selected(), Some(&8));
        screen.receive(Inbox::Event(vec![]));
        assert_eq!(screen.ui.selected(), None);
        press(&mut screen, "jk d");
        assert!(screen.frame(80, 24).iter().any(|l| l.contains("nothing")));
    }

    #[test]
    fn only_yes_confirms() {
        for (answer, left) in [("y", 2), ("n", 3), ("\u{1b}", 3), ("\n", 3), ("d", 3)] {
            let mut screen = screen([1, 2, 3]);
            press(&mut screen, "d");
            press(&mut screen, answer);
            assert_eq!(screen.view.0.len(), left, "{answer:?}");
        }
    }

    #[test]
    fn escape_undoes_the_filter_and_marks_before_it_leaves() {
        let mut screen = screen(1..=12);
        press(&mut screen, "  /1\n");
        assert_eq!(screen.ui.rows.len(), 4);
        assert_eq!(screen.ui.targets(), [1, 2]);
        press(&mut screen, "\u{1b}");
        assert_eq!(screen.ui.rows.len(), 12);
        press(&mut screen, "\u{1b}");
        assert_eq!(screen.ui.targets().len(), 1);
        assert!(screen.ui.next.is_none());
        press(&mut screen, "\u{1b}");
        assert!(matches!(screen.ui.next, Some(Next::Leave(Exit::Back))));
    }

    #[test]
    fn long_report_lines_wrap_without_losing_text() {
        let line = format!("  \u{1b}[31m{}\u{1b}[0m end", "\u{6f22}".repeat(30));
        let wrapped = wrap(&line, 20);
        assert!(wrapped.iter().all(|l| measure_text_width(l) <= 20));
        let text: String = wrapped
            .iter()
            .map(|l| console::strip_ansi_codes(l).replace(' ', ""))
            .collect();
        assert_eq!(text, format!("{}end", "\u{6f22}".repeat(30)));
    }
}
