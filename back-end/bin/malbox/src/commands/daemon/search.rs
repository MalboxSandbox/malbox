use crate::commands::Command;
use clap::{Parser, Subcommand};
use malbox_cli_common::context::Context;
use malbox_cli_common::error::Result;
use malbox_cli_common::utils::format::{Brand, Detail};

#[derive(Parser)]
#[command(
    about = "Inspect and rebuild the search index",
    after_help = "Examples:\n  \
                  malbox daemon search status\n  \
                  malbox daemon search reindex"
)]
pub(crate) struct SearchCommand {
    #[command(subcommand)]
    command: SearchSubcommand,
}

#[derive(Subcommand)]
enum SearchSubcommand {
    /// Queue a full rebuild of the search index
    Reindex,
    /// Show the search backend and indexer state
    Status,
}

impl Command for SearchCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            SearchSubcommand::Reindex => {
                let info = ctx.api.search_reindex().await?;
                println!(
                    "  {} Reindex queued (target outbox id {})",
                    Brand::success().apply_to("\u{2713}"),
                    info.reindex_target_outbox_id
                );
            }
            SearchSubcommand::Status => {
                let caps = ctx.api.search_capabilities().await?;
                Detail::new()
                    .field("Backend", &caps.backend)
                    .field("State", &caps.state)
                    .field("Pending updates", caps.pending_updates)
                    .field_opt("Facet window (days)", caps.facet_window_days)
                    .field_opt("Trigram index", caps.trigram_index)
                    .field_opt("Last error", caps.last_error.as_deref())
                    .print();
            }
        }
        Ok(())
    }
}
