use crate::api::marketplace::MarketplacePlugin;
use crate::commands::Command;
use crate::commands::index::Capabilities;
use crate::commands::machine::Machine;
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::format::{self, Tone, status};
use crate::output::table::Detail;
use crate::output::text::{plural, view};
use clap::Parser;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Show the daemon's health at a glance.
#[derive(Parser)]
#[command(
    long_about = "Show the daemon's health at a glance: its tasks, machines, plugins and search \
                  index, and the account the CLI uses. Exits with 5 if no daemon answers."
)]
pub(crate) struct StatusCommand {}

#[derive(Deserialize)]
struct Identity {
    username: String,
    roles: Vec<String>,
}

#[derive(Deserialize)]
struct TaskCount {
    total: u64,
    by_status: BTreeMap<String, u64>,
}

#[derive(Deserialize)]
struct LoadedPlugin {
    plugin_type: String,
}

impl Command for StatusCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let api = &ctx.api;
        api.health().await?;
        let (me, tasks, machines, plugins, market, search) = tokio::join!(
            api.get(&["auth", "me"]),
            api.get(&["tasks", "count"]),
            api.get(&["machines"]),
            api.get(&["plugins"]),
            api.get(&["marketplace", "plugins"]),
            api.get(&["search", "capabilities"]),
        );
        // Without an identity every other request fails for the same reason.
        let me = me?;
        if ctx.json() {
            return print_json(&json!({
                "api_url": api.base_url(),
                "identity": me,
                "tasks": section(tasks),
                "machines": section(machines),
                "plugins": section(plugins),
                "plugin_updates": section(market.map(|plugins| updates(&plugins))),
                "search": section(search),
            }));
        }

        let me: Identity = view(&me)?;
        let mut detail = Detail::new();
        detail
            .field(
                "Daemon",
                format!("{}  {}", api.base_url(), Tone::Good.label("online")),
            )
            .field(
                "Account",
                format!("{} ({})", me.username, me.roles.join(", ")),
            )
            .field(
                "Tasks",
                text(tasks, |count: TaskCount| {
                    if count.total == 0 {
                        return "none yet".into();
                    }
                    counts(&count.by_status)
                }),
            )
            .field(
                "Machines",
                text(machines, |machines: Vec<Machine>| {
                    let mut by_status: BTreeMap<String, u64> = BTreeMap::new();
                    for m in machines {
                        *by_status.entry(m.status).or_default() += 1;
                    }
                    if by_status.is_empty() {
                        return "none configured".into();
                    }
                    counts(&by_status)
                }),
            )
            .field(
                "Plugins",
                text(plugins, |plugins: Vec<LoadedPlugin>| {
                    let guests = plugins.iter().filter(|p| p.plugin_type == "guest").count();
                    format!("{} host, {guests} guest", plugins.len() - guests)
                }),
            )
            .field(
                "Search",
                text(search, |c: Capabilities| {
                    format!("{}  {}", c.backend, status(&c.state))
                }),
            );
        detail.print();
        if let Ok(market) = market
            && let Some(updates @ 1..) = updates(&market).as_array().map(Vec::len)
        {
            format::hint(format!(
                "{} available: malbox plugin browse --updates",
                plural(updates, "plugin update")
            ));
        }
        Ok(())
    }
}

/// Names of the plugins with a newer release.
fn updates(plugins: &Value) -> Value {
    view::<Vec<MarketplacePlugin>>(plugins)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.update_available)
        .map(|p| Value::String(p.name))
        .collect()
}

/// A part of the JSON status; one that failed says why.
fn section(value: Result<Value>) -> Value {
    value.unwrap_or_else(|e| json!({ "error": e.to_string() }))
}

/// A line of the text status; one that failed says why.
fn text<T: DeserializeOwned>(value: Result<Value>, line: impl FnOnce(T) -> String) -> String {
    match value.and_then(|value| view(&value)) {
        Ok(value) => line(value),
        Err(CliError::Forbidden(_)) => "no permission to see".into(),
        Err(e) => Tone::Bad.label(e),
    }
}

/// `3 running, 12 completed`, the most urgent first.
fn counts(by_status: &BTreeMap<String, u64>) -> String {
    let mut entries: Vec<(&String, &u64)> = by_status.iter().collect();
    entries.sort_by_key(|(state, _)| match Tone::of(state) {
        Tone::Active => 0,
        Tone::Waiting => 1,
        Tone::Bad => 2,
        Tone::Good => 3,
        Tone::Muted => 4,
    });
    entries
        .iter()
        .map(|(state, n)| {
            Tone::of(state)
                .style()
                .apply_to(format!("{n} {state}"))
                .to_string()
        })
        .collect::<Vec<_>>()
        .join(", ")
}
