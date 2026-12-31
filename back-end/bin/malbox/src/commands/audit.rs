use crate::api::{Paging, Query};
use crate::commands::Command;
use crate::context::Context;
use crate::error::Result;
use crate::output::format;
use crate::output::table::Table;
use crate::output::text::time;
use crate::types::LimitArgs;
use clap::Parser;
use serde::Deserialize;
use serde_json::Value;

/// Read the audit log, newest entries first.
#[derive(Parser)]
#[command(after_help = "Examples:\n  \
                  malbox audit --actor alice\n  \
                  malbox audit --action plugin.installed -n 10")]
pub(crate) struct AuditCommand {
    /// Only entries of this user
    #[arg(long, value_name = "USERNAME")]
    actor: Option<String>,
    /// Only actions starting with this, such as `plugin.` or `auth.login`
    #[arg(long)]
    action: Option<String>,
    #[command(flatten)]
    limit: LimitArgs,
}

#[derive(Deserialize)]
struct Entry {
    occurred_on: String,
    actor: Option<String>,
    credential: String,
    action: String,
    target: Option<String>,
    detail: Value,
}

impl Command for AuditCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let query = Query::default()
            .with("actor", self.actor)
            .with("action", self.action);
        let paging = Paging {
            cursor: "before",
            next: "next_before",
            max: 200,
        };
        let listing = ctx
            .api
            .list(&["audit"], &query, paging, self.limit.max())
            .await?;
        ctx.render(&listing.items, |entries: Vec<Entry>| {
            if entries.is_empty() {
                format::note("No audit entries.");
                return;
            }
            let mut table = Table::new(&["TIME", "ACTOR", "VIA", "ACTION", "TARGET", "DETAIL"]);
            table.pin(0);
            for e in &entries {
                let detail = match &e.detail {
                    Value::Object(fields) if fields.is_empty() => String::new(),
                    detail => detail.to_string(),
                };
                table.row([
                    time(&e.occurred_on),
                    e.actor.clone().unwrap_or_else(|| "-".into()),
                    e.credential.replace('_', " "),
                    e.action.clone(),
                    e.target.clone().unwrap_or_else(|| "-".into()),
                    detail,
                ]);
            }
            table.print();
            if listing.more {
                format::note("Older entries exist; use --limit or --all for more");
            }
        })
    }
}
