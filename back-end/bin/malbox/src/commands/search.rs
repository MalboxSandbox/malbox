use crate::api::{ApiClient, Paging, Query};
use crate::commands::Command;
use crate::context::Context;
use crate::error::Result;
use crate::output::format::{self, Brand, status, verdict};
use crate::output::table::Table;
use crate::output::text::{age, age_or_dash, bytes, join, short_hash, view};
use crate::types::LimitArgs;
use clap::{Parser, ValueEnum};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::BTreeMap;

/// Longest bar of a count, in columns.
const BAR: u64 = 32;

/// Search samples, tasks, results and indicators.
#[derive(Parser)]
#[command(after_help = "Examples:\n  \
                  malbox search 'verdict:malicious AND type:executable*'\n  \
                  malbox search 'network.domain:*.example.com' --in results\n  \
                  malbox search --facet verdict,plugin\n  \
                  malbox search 'verdict:malicious' --in tasks --histogram week\n\n\
                  'malbox index fields' lists the fields. Query language:\n\
                  https://docs.malbox.app/results/search")]
pub(crate) struct SearchCommand {
    /// Query; everything if omitted
    #[arg(default_value = "*", hide_default_value = true)]
    query: String,
    /// What to search
    #[arg(
        long = "in",
        value_enum,
        default_value = "samples",
        value_name = "INDEX"
    )]
    index: Index,
    /// Count the values of these fields instead of listing matches (at most 5)
    #[arg(long, value_delimiter = ',', value_name = "FIELD")]
    facet: Vec<String>,
    /// Count matches over time instead of listing them
    #[arg(long, value_enum, value_name = "WIDTH", conflicts_with = "facet")]
    histogram: Option<Interval>,
    #[command(flatten)]
    limit: LimitArgs,
}

/// A search index.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
pub(super) enum Index {
    Samples,
    Tasks,
    Results,
    Indicators,
}

impl Index {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Samples => "samples",
            Self::Tasks => "tasks",
            Self::Results => "results",
            Self::Indicators => "indicators",
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Interval {
    Day,
    Week,
    Month,
}

#[derive(Deserialize, Debug)]
pub(super) struct SampleHit {
    pub(super) sha256: String,
    pub(super) md5: Option<String>,
    pub(super) r#type: Option<String>,
    pub(super) magic: Option<String>,
    pub(super) size: i64,
    pub(super) verdict: Option<String>,
    pub(super) score: Option<i64>,
    pub(super) task_count: u64,
    #[serde(default)]
    pub(super) indicator_count: u64,
    #[serde(default)]
    pub(super) plugins: Vec<String>,
    pub(super) created: String,
}

#[derive(Deserialize)]
struct TaskHit {
    id: i32,
    status: String,
    target: String,
    owner: Option<String>,
    verdict: Option<String>,
    score: Option<i64>,
    created: String,
}

#[derive(Deserialize)]
struct ResultHit {
    task_id: i32,
    sha256: String,
    plugin: String,
    verdict: Option<String>,
    score: Option<i64>,
    summary: Option<String>,
    created: String,
}

#[derive(Deserialize, Debug)]
pub(super) struct IndicatorHit {
    pub(super) id: i64,
    pub(super) kind: String,
    pub(super) value: String,
    pub(super) verdict: Option<String>,
    pub(super) score: Option<i64>,
    pub(super) labels: Vec<String>,
    #[serde(default)]
    pub(super) connectors: Vec<String>,
    #[serde(default)]
    pub(super) sightings: u64,
    pub(super) first_seen: Option<String>,
    pub(super) last_seen: Option<String>,
}

/// Matches of a query, read a page at a time.
#[derive(Debug)]
pub(super) struct Hits<T> {
    pub(super) query: String,
    pub(super) items: Vec<T>,
    /// Where the next page starts; `None` after the last one.
    pub(super) next: Option<String>,
    total: String,
}

impl<T: DeserializeOwned> Hits<T> {
    /// Reads the page of `query` at `cursor`; an empty query matches everything.
    pub(super) async fn read(
        api: &ApiClient,
        index: Index,
        query: String,
        cursor: Option<&str>,
    ) -> Result<Self> {
        let q = if query.is_empty() { "*" } else { &query };
        let params = Query::default()
            .with("q", Some(q))
            .with("limit", Some(50))
            .with("cursor", cursor);
        let mut page = api.get_with(&["search", index.name()], &params).await?;
        let total = &page["total"];
        let at_least = if total["relation"] == "gte" {
            "over "
        } else {
            ""
        };
        Ok(Self {
            total: format!("{at_least}{}", total["value"]),
            next: page["next_cursor"].as_str().map(str::to_owned),
            items: view(&page["items"].take())?,
            query,
        })
    }

    /// Appends the page that follows.
    pub(super) fn extend(&mut self, page: Self) {
        self.items.extend(page.items);
        self.next = page.next;
    }

    /// How many matches there are.
    pub(super) fn facts(&self) -> String {
        if self.total == "1" {
            "1 match".into()
        } else {
            format!("{} matches", self.total)
        }
    }
}

impl Command for SearchCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let index = self.index.name();
        let query = Query::default().with("q", Some(&self.query));
        if !self.facet.is_empty() {
            let query = query
                .with("fields", Some(self.facet.join(",")))
                .with("size", Some(self.limit.max().unwrap_or(50).min(50)));
            let value = ctx
                .api
                .get_with(&["search", index, "facets"], &query)
                .await?;
            return ctx.render(&value, |facets| print_facets(&facets));
        }
        if let Some(interval) = self.histogram {
            let interval = match interval {
                Interval::Day => "day",
                Interval::Week => "week",
                Interval::Month => "month",
            };
            let query = query.with("interval", Some(interval));
            let value = ctx
                .api
                .get_with(&["search", index, "histogram"], &query)
                .await?;
            return ctx.render(&value, |histogram| print_histogram(&histogram));
        }

        let paging = Paging {
            cursor: "cursor",
            next: "next_cursor",
            max: 100,
        };
        let listing = ctx
            .api
            .list(&["search", index], &query, paging, self.limit.max())
            .await?;
        if ctx.json() {
            return crate::context::print_json(&listing.items);
        }
        let shown = listing.items.as_array().map_or(0, Vec::len);
        if shown == 0 {
            format::note("No matches.");
            return Ok(());
        }
        hits(self.index, &listing.items)?.print();
        if listing.more {
            let total = listing.total.unwrap_or_default();
            let at_least = if total["relation"] == "gte" {
                "at least "
            } else {
                ""
            };
            format::note(format!(
                "{shown} of {at_least}{} matches; use --limit or --all for more",
                total["value"]
            ));
        }
        Ok(())
    }
}

fn hits(index: Index, items: &Value) -> Result<Table> {
    let table = match index {
        Index::Samples => {
            let mut table = Table::new(&["SHA-256", "TYPE", "SIZE", "VERDICT", "TASKS", "ADDED"]);
            table.pin(0);
            for h in view::<Vec<SampleHit>>(items)? {
                table.row([
                    h.sha256,
                    h.r#type.unwrap_or_else(|| "-".into()),
                    bytes(h.size),
                    verdict(h.verdict.as_deref(), h.score),
                    h.task_count.to_string(),
                    age(&h.created),
                ]);
            }
            table
        }
        Index::Tasks => {
            let mut table = Table::new(&["ID", "STATUS", "VERDICT", "TARGET", "OWNER", "CREATED"]);
            table.pin(0);
            for h in view::<Vec<TaskHit>>(items)? {
                table.row([
                    h.id.to_string(),
                    status(&h.status),
                    verdict(h.verdict.as_deref(), h.score),
                    h.target,
                    h.owner.unwrap_or_else(|| "-".into()),
                    age(&h.created),
                ]);
            }
            table
        }
        Index::Results => {
            let mut table =
                Table::new(&["TASK", "PLUGIN", "VERDICT", "SAMPLE", "CREATED", "SUMMARY"]);
            table.pin(0);
            for h in view::<Vec<ResultHit>>(items)? {
                table.row([
                    h.task_id.to_string(),
                    h.plugin,
                    verdict(h.verdict.as_deref(), h.score),
                    short_hash(&h.sha256),
                    age(&h.created),
                    h.summary.unwrap_or_default(),
                ]);
            }
            table
        }
        Index::Indicators => {
            let mut table = Table::new(&["ID", "KIND", "VALUE", "VERDICT", "LABELS", "LAST SEEN"]);
            table.pin(0);
            for h in view::<Vec<IndicatorHit>>(items)? {
                table.row([
                    h.id.to_string(),
                    h.kind,
                    h.value,
                    verdict(h.verdict.as_deref(), h.score),
                    join(&h.labels),
                    age_or_dash(h.last_seen.as_deref()),
                ]);
            }
            table
        }
    };
    Ok(table)
}

#[derive(Deserialize)]
struct Facets {
    facets: BTreeMap<String, Vec<Facet>>,
    window_days: Option<u32>,
}

#[derive(Deserialize)]
struct Facet {
    value: String,
    count: u64,
}

#[derive(Deserialize)]
struct Histogram {
    buckets: Vec<Bucket>,
    window_days: Option<u32>,
}

#[derive(Deserialize)]
struct Bucket {
    start: String,
    count: u64,
}

fn print_facets(facets: &Facets) {
    for (field, values) in &facets.facets {
        format::section_header(field);
        let rows: Vec<(&str, u64)> = values.iter().map(|v| (v.value.as_str(), v.count)).collect();
        print_bars(&rows);
    }
    print_window(facets.window_days);
}

fn print_histogram(histogram: &Histogram) {
    let rows: Vec<(&str, u64)> = histogram
        .buckets
        .iter()
        .map(|b| (b.start.split('T').next().unwrap_or(&b.start), b.count))
        .collect();
    print_bars(&rows);
    print_window(histogram.window_days);
}

/// One `label  bar  count` line per row.
fn print_bars(rows: &[(&str, u64)]) {
    let Some(most) = rows.iter().map(|(_, count)| *count).max() else {
        format::note("No matches.");
        return;
    };
    let mut table = Table::new(&["VALUE", "", "COUNT"]);
    table.pin(1);
    for (label, count) in rows {
        // At least one column, so small counts do not look like none.
        let length = (count * BAR / most.max(1)).max(1);
        let bar = "\u{2501}".repeat(usize::try_from(length).unwrap_or(1));
        table.row([
            (*label).to_owned(),
            Brand::accent().apply_to(bar).to_string(),
            count.to_string(),
        ]);
    }
    table.print();
}

fn print_window(days: Option<u32>) {
    if let Some(days) = days {
        format::note(format!("Counted over the last {days} days"));
    }
}
