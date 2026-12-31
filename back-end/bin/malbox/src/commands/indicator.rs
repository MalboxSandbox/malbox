pub(crate) mod explore;

use crate::api::{ApiClient, Listing, Paging, Query};
use crate::commands::Command;
use crate::commands::explore::{Place, explore};
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format::{self, Tone, verdict};
use crate::output::page::Page;
use crate::output::table::{Detail, Table};
use crate::output::text::{age, age_or_dash, join, short_hash, time};
use crate::types::LimitArgs;
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Deserialize;
use serde_json::{Value, json};

/// Browse, look up and refresh indicators.
#[derive(Parser)]
#[command(
    long_about = "Browse, look up and refresh indicators.\n\n\
                  An indicator is named by its ID or as KIND=VALUE, such as\n\
                  network.domain=example.com.",
    after_help = "Examples:\n  \
                  malbox indicator                   search interactively\n  \
                  malbox indicator list --verdict malicious\n  \
                  malbox indicator show network.domain=example.com\n  \
                  malbox indicator lookup network.ipv4=203.0.113.7"
)]
pub(crate) struct IndicatorCommand {
    #[command(subcommand)]
    command: Option<IndicatorCommands>,
}

#[derive(Clone, Copy, ValueEnum)]
enum VerdictArg {
    Clean,
    Unknown,
    Suspicious,
    Malicious,
}

#[derive(Args)]
struct Connectors {
    /// Ask only these connectors (comma-separated or repeated)
    #[arg(long, value_delimiter = ',', value_name = "NAME")]
    connectors: Vec<String>,
}

#[derive(Subcommand)]
enum IndicatorCommands {
    /// List indicators, newest first
    List {
        /// Only this kind, such as network.domain
        #[arg(long)]
        kind: Option<String>,
        /// Only this verdict
        #[arg(long, value_enum)]
        verdict: Option<VerdictArg>,
        /// Only indicators you looked up
        #[arg(long)]
        mine: bool,
        #[command(flatten)]
        limit: LimitArgs,
    },
    /// Show an indicator with every connector's answer
    Show {
        /// ID or KIND=VALUE
        indicator: String,
    },
    /// List where an indicator was seen
    Sightings {
        /// ID or KIND=VALUE
        indicator: String,
        #[command(flatten)]
        limit: LimitArgs,
    },
    /// List how the connectors' answers changed
    History {
        /// ID or KIND=VALUE
        indicator: String,
        /// Only this connector's answers
        #[arg(long, value_name = "NAME")]
        connector: Option<String>,
    },
    /// Ask the indicator connectors about a value; sends it to third parties
    Lookup {
        /// KIND=VALUE
        indicator: String,
        #[command(flatten)]
        connectors: Connectors,
    },
    /// Ask the connectors again about a known indicator; sends it to third parties
    Refresh {
        /// ID or KIND=VALUE
        indicator: String,
        #[command(flatten)]
        connectors: Connectors,
    },
    /// Remove an indicator from the ones you looked up
    Forget {
        /// ID or KIND=VALUE
        indicator: String,
    },
}

const PAGES: Paging = Paging {
    cursor: "before",
    next: "next_cursor",
    max: 200,
};

#[derive(Deserialize)]
struct Summary {
    id: i64,
    kind: String,
    value: String,
    verdict: Option<String>,
    score: Option<i64>,
    sighting_count: u64,
    last_seen: Option<String>,
}

#[derive(Deserialize)]
struct Full {
    #[serde(flatten)]
    summary: Summary,
    task_count: u64,
    first_seen: Option<String>,
    enrichments: Vec<Enrichment>,
    related: Vec<Related>,
    pending: Vec<String>,
}

#[derive(Deserialize)]
struct Enrichment {
    connector: String,
    answer: String,
    verdict: Option<String>,
    score: Option<i64>,
    summary: Option<String>,
    error: Option<String>,
    fetched_on: String,
    stale: bool,
}

#[derive(Deserialize)]
struct Related {
    kind: String,
    value: String,
    context: Option<String>,
    connector: String,
}

#[derive(Deserialize)]
struct Sighting {
    task_id: i32,
    plugin_name: String,
    artifact_sha256: String,
    seen_on: String,
}

#[derive(Deserialize)]
struct HistoryEntry {
    connector: String,
    answer: String,
    verdict: Option<String>,
    score: Option<i64>,
    summary: Option<String>,
    fetched_on: String,
}

impl Command for IndicatorCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let Some(command) = self.command else {
            return explore(ctx, Place::Indicators).await;
        };
        match command {
            IndicatorCommands::List {
                kind,
                verdict,
                mine,
                limit,
            } => {
                let verdict = verdict
                    .and_then(|v| v.to_possible_value())
                    .map(|v| v.get_name().to_owned());
                let query = Query::default()
                    .with("kind", kind)
                    .with("verdict", verdict)
                    .with("mine", mine.then_some(true));
                list(ctx, &query, limit).await
            }
            IndicatorCommands::Show { indicator } => show(ctx, &indicator).await,
            IndicatorCommands::Sightings { indicator, limit } => {
                sightings(ctx, &indicator, limit).await
            }
            IndicatorCommands::History {
                indicator,
                connector,
            } => history(ctx, &indicator, connector).await,
            IndicatorCommands::Lookup {
                indicator,
                connectors,
            } => {
                let (kind, value) = parse(&indicator)?;
                let mut body = json!({ "kind": kind, "value": value });
                connectors.add_to(&mut body);
                let answer = ctx.api.post(&["indicators", "lookup"], &body).await?;
                print_queued(ctx, &answer)
            }
            IndicatorCommands::Refresh {
                indicator,
                connectors,
            } => {
                let id = resolve(ctx, &indicator).await?;
                let mut body = json!({});
                connectors.add_to(&mut body);
                let answer = ctx.api.post(&["indicators", &id, "refresh"], &body).await?;
                print_queued(ctx, &answer)
            }
            IndicatorCommands::Forget { indicator } => {
                let id = resolve(ctx, &indicator).await?;
                ctx.api.delete(&["indicators", &id, "lookup"]).await?;
                ctx.done(format!("Indicator {indicator} forgotten"));
                Ok(())
            }
        }
    }
}

impl Connectors {
    fn add_to(self, body: &mut Value) {
        if !self.connectors.is_empty() {
            body["connectors"] = json!(self.connectors);
        }
    }
}

fn parse(indicator: &str) -> Result<(&str, &str)> {
    indicator
        .split_once('=')
        .filter(|(kind, value)| !kind.is_empty() && !value.is_empty())
        .ok_or_else(|| {
            CliError::InvalidArgument(format!(
                "'{indicator}' is not KIND=VALUE, such as network.domain=example.com"
            ))
        })
}

/// The ID of an indicator named by ID or KIND=VALUE.
async fn resolve(ctx: &Context, indicator: &str) -> Result<String> {
    if indicator.bytes().all(|b| b.is_ascii_digit()) && !indicator.is_empty() {
        return Ok(indicator.to_owned());
    }
    let (kind, value) = parse(indicator)?;
    let query = Query::default()
        .with("kind", Some(kind))
        .with("value", Some(value));
    let page = ctx.api.get_with(&["indicators"], &query).await?;
    page["items"][0]["id"]
        .as_i64()
        .map(|id| id.to_string())
        .ok_or_else(|| CliError::NotFound(format!("no indicator {indicator} is known")))
}

async fn list(ctx: &Context, query: &Query, limit: LimitArgs) -> Result<()> {
    let listing = ctx
        .api
        .list(&["indicators"], query, PAGES, limit.max())
        .await?;
    ctx.render(&listing.items, |items: Vec<Summary>| {
        if items.is_empty() {
            format::note("No indicators found.");
            return;
        }
        let mut table = Table::new(&["ID", "KIND", "VALUE", "VERDICT", "SEEN", "LAST SEEN"]);
        table.pin(0);
        for i in &items {
            table.row([
                i.id.to_string(),
                i.kind.clone(),
                i.value.clone(),
                verdict(i.verdict.as_deref(), i.score),
                format!("{}x", i.sighting_count),
                age_or_dash(i.last_seen.as_deref()),
            ]);
        }
        table.print();
        if listing.more {
            format::note("More indicators exist; use --limit or --all");
        }
    })
}

/// A connector's answer: found, not found or failed.
fn answer(answer: &str) -> String {
    Tone::of(answer).label(answer.replace('_', " "))
}

async fn show(ctx: &Context, indicator: &str) -> Result<()> {
    let id = resolve(ctx, indicator).await?;
    let value = ctx.api.get(&["indicators", &id]).await?;
    ctx.render(&value, |i| full_page(&i).print())
}

/// An indicator with every connector's answer.
fn full_page(i: &Full) -> Page {
    let mut page = Page::new();
    let s = &i.summary;
    let mut detail = Detail::new();
    detail
        .field("Indicator", &s.value)
        .field("Kind", &s.kind)
        .field("ID", s.id)
        .field("Verdict", verdict(s.verdict.as_deref(), s.score))
        .field(
            "Seen",
            format!("{} times in {} tasks", s.sighting_count, i.task_count),
        )
        .field_opt("First seen", i.first_seen.as_deref().map(time))
        .field_opt("Last seen", s.last_seen.as_deref().map(time))
        .field_list("Waiting for", &i.pending);
    page.detail(&detail);
    if !i.enrichments.is_empty() {
        page.section("Connectors");
        let mut table = Table::new(&["CONNECTOR", "ANSWER", "VERDICT", "ASKED", "SUMMARY"]);
        for e in &i.enrichments {
            let mut asked = age(&e.fetched_on);
            if e.stale {
                asked.push_str(" (stale)");
            }
            table.row([
                e.connector.clone(),
                answer(&e.answer),
                verdict(e.verdict.as_deref(), e.score),
                asked,
                e.error
                    .clone()
                    .or_else(|| e.summary.clone())
                    .unwrap_or_default(),
            ]);
        }
        page.table(&table);
    }
    if !i.related.is_empty() {
        page.section("Related");
        let mut table = Table::new(&["KIND", "VALUE", "CONTEXT", "FROM"]);
        for r in &i.related {
            table.row([
                r.kind.clone(),
                r.value.clone(),
                r.context.clone().unwrap_or_default(),
                r.connector.clone(),
            ]);
        }
        page.table(&table);
    }
    page
}

async fn sightings(ctx: &Context, indicator: &str, limit: LimitArgs) -> Result<()> {
    let id = resolve(ctx, indicator).await?;
    let listing = read_sightings(&ctx.api, &id, limit.max()).await?;
    ctx.render(&listing.items, |items: Vec<Sighting>| {
        let mut page = sightings_page(&items);
        if listing.more {
            page.note("More sightings exist; use --limit or --all");
        }
        page.print();
    })
}

async fn read_sightings(api: &ApiClient, id: &str, limit: Option<usize>) -> Result<Listing> {
    api.list(
        &["indicators", id, "sightings"],
        &Query::default(),
        PAGES,
        limit,
    )
    .await
}

fn sightings_page(sightings: &[Sighting]) -> Page {
    let mut page = Page::new();
    if sightings.is_empty() {
        page.note("Not seen in any task you can see.");
        return page;
    }
    let mut table = Table::new(&["TASK", "PLUGIN", "ARTIFACT", "SEEN"]);
    for s in sightings {
        table.row([
            s.task_id.to_string(),
            s.plugin_name.clone(),
            short_hash(&s.artifact_sha256),
            age(&s.seen_on),
        ]);
    }
    page.table(&table);
    page
}

async fn history(ctx: &Context, indicator: &str, connector: Option<String>) -> Result<()> {
    let id = resolve(ctx, indicator).await?;
    let query = Query::default().with("connector", connector);
    let value = ctx
        .api
        .get_with(&["indicators", &id, "history"], &query)
        .await?;
    ctx.render(&value, |entries: Vec<HistoryEntry>| {
        history_page(&entries).print();
    })
}

fn history_page(entries: &[HistoryEntry]) -> Page {
    let mut page = Page::new();
    if entries.is_empty() {
        page.note("No connector has answered yet.");
        return page;
    }
    let mut table = Table::new(&["ASKED", "CONNECTOR", "ANSWER", "VERDICT", "SUMMARY"]);
    for e in entries {
        table.row([
            age(&e.fetched_on),
            e.connector.clone(),
            answer(&e.answer),
            verdict(e.verdict.as_deref(), e.score),
            e.summary.clone().unwrap_or_default(),
        ]);
    }
    page.table(&table);
    page
}

fn print_queued(ctx: &Context, answer: &Value) -> Result<()> {
    #[derive(Deserialize)]
    struct Queued {
        indicator_id: i64,
        queued: Vec<String>,
    }
    ctx.render(answer, |q: Queued| {
        if q.queued.is_empty() {
            format::note("Nothing to ask: every connector's answer is fresh.");
        } else {
            format::success(format!("Asked {}", join(&q.queued)));
        }
        format::hint(format!("malbox indicator show {}", q.indicator_id));
    })
}
