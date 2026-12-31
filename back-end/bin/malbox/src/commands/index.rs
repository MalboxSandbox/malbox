use crate::commands::Command;
use crate::commands::search::Index;
use crate::context::Context;
use crate::error::Result;
use crate::output::format::{self, status};
use crate::output::table::{Detail, Table};
use crate::output::text::join;
use clap::{Parser, Subcommand};
use reqwest::Method;
use serde::Deserialize;
use std::collections::BTreeMap;

/// Inspect and rebuild the search index.
#[derive(Parser)]
#[command(
    after_help = "Examples:\n  malbox index status\n  malbox index fields samples\n  malbox index rebuild"
)]
pub(crate) struct IndexCommand {
    #[command(subcommand)]
    command: IndexCommands,
}

#[derive(Subcommand)]
enum IndexCommands {
    /// Show the search backend and indexer state
    Status,
    /// List the fields searches can use
    Fields {
        /// Only this index
        #[arg(value_enum)]
        index: Option<Index>,
    },
    /// Queue a full rebuild; searches may miss results until it is done
    Rebuild,
}

/// `GET /v1/search/capabilities`.
#[derive(Deserialize)]
pub(super) struct Capabilities {
    pub(super) backend: String,
    pub(super) state: String,
    pending_updates: i64,
    last_error: Option<String>,
    facet_window_days: Option<u32>,
    trigram_index: Option<bool>,
}

#[derive(Deserialize)]
struct Field {
    name: String,
    r#type: String,
    facetable: bool,
    values: Option<Vec<String>>,
}

impl Command for IndexCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            IndexCommands::Status => {
                let value = ctx.api.get(&["search", "capabilities"]).await?;
                ctx.render(&value, |c: Capabilities| {
                    Detail::new()
                        .field("Backend", &c.backend)
                        .field("State", status(&c.state))
                        .field("Pending updates", c.pending_updates)
                        .field_opt("Facet window (days)", c.facet_window_days)
                        .field_opt("Trigram index", c.trigram_index)
                        .field_opt("Last error", c.last_error.as_deref())
                        .print();
                })
            }
            IndexCommands::Fields { index } => {
                let mut value = ctx.api.get(&["search", "capabilities"]).await?;
                let mut indices = value["indices"].take();
                if let (Some(index), Some(all)) = (index, indices.as_object_mut()) {
                    all.retain(|name, _| name == index.name());
                }
                ctx.render(&indices, |indices: BTreeMap<String, Vec<Field>>| {
                    for (index, fields) in &indices {
                        format::section_header(index);
                        let mut table = Table::new(&["FIELD", "TYPE", "FACET", "VALUES"]);
                        table.pin(0);
                        for f in fields {
                            table.row([
                                f.name.clone(),
                                f.r#type.clone(),
                                if f.facetable { "yes" } else { "no" }.into(),
                                join(f.values.as_deref().unwrap_or_default()),
                            ]);
                        }
                        table.print();
                    }
                })
            }
            IndexCommands::Rebuild => {
                let answer = ctx
                    .api
                    .send(Method::POST, &["search", "reindex"], None)
                    .await?;
                ctx.render(&answer, |_: serde_json::Value| {
                    format::success("Rebuild queued");
                    format::hint("malbox index status");
                })
            }
        }
    }
}
