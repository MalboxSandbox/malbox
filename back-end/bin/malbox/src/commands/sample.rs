pub(crate) mod explore;

use crate::api::Query;
use crate::api::tasks::SampleInfo;
use crate::commands::explore::{Place, explore};
use crate::commands::{Command, report};
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format::{self, status, verdict};
use crate::output::table::{Detail, Table};
use crate::output::text::{age, bytes};
use clap::{Parser, Subcommand};
use serde::Deserialize;

/// Search samples and look them up by hash.
#[derive(Parser)]
#[command(after_help = "Examples:\n  \
                  malbox sample                      search interactively\n  \
                  malbox sample show 44d88612fea8a8f36de82e1278abb02f\n  \
                  malbox sample report <sha256>\n  \
                  malbox search 'type:executable* AND verdict:malicious'    to find samples")]
pub(crate) struct SampleCommand {
    #[command(subcommand)]
    command: Option<SampleCommands>,
}

#[derive(Subcommand)]
enum SampleCommands {
    /// Show a sample's hashes, verdict and tasks
    Show {
        /// MD5, SHA-1, SHA-256 or SHA-512
        hash: String,
    },
    /// Show the latest report of every plugin on a sample
    Report {
        /// MD5, SHA-1, SHA-256 or SHA-512
        hash: String,
        /// Only this plugin's report, with all its sections
        #[arg(long, value_name = "NAME")]
        plugin: Option<String>,
        /// Include the sections of every plugin's report
        #[arg(long, conflicts_with = "plugin")]
        full: bool,
    },
}

#[derive(Deserialize)]
struct Overview {
    sample: SampleInfo,
    tasks: Vec<TaskSummary>,
    aggregate: Rollup,
    appearances: Vec<Appearance>,
}

#[derive(Deserialize)]
struct TaskSummary {
    id: i32,
    status: String,
    platform: String,
    owner: Option<String>,
    created_on: String,
}

#[derive(Deserialize)]
struct Rollup {
    worst_verdict: Option<String>,
    worst_score: Option<i64>,
    indicator_count: u64,
    ttp_count: u64,
    plugin_names: Vec<String>,
}

#[derive(Deserialize)]
struct Appearance {
    task_id: i32,
    artifact_id: i64,
}

impl Command for SampleCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let Some(command) = self.command else {
            return explore(ctx, Place::Samples).await;
        };
        match command {
            SampleCommands::Show { hash } => show(ctx, &hash).await,
            SampleCommands::Report { hash, plugin, full } => {
                let sha256 = sha256_of(ctx, &hash).await?;
                if let Some(plugin) = plugin {
                    let path = ["samples", &sha256, "report", "plugins", &plugin];
                    let value = ctx.api.get(&path).await?;
                    return ctx.render(&value, |r| report::plugin_page(&r).print());
                }
                let query = Query::default().with("include", full.then_some("sections"));
                let value = ctx
                    .api
                    .get_with(&["samples", &sha256, "report"], &query)
                    .await?;
                ctx.render(&value, |r| report::sample_page(&r).print())
            }
        }
    }
}

/// The SHA-256 of the sample with digest `hash`, whatever its algorithm.
async fn sha256_of(ctx: &Context, hash: &str) -> Result<String> {
    if !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::InvalidArgument(format!("'{hash}' is not a hash")));
    }
    let hash = hash.to_ascii_lowercase();
    let algorithm = match hash.len() {
        32 => "md5",
        40 => "sha1",
        64 => return Ok(hash),
        128 => "sha512",
        n => {
            return Err(CliError::InvalidArgument(format!(
                "no supported hash has {n} digits"
            )));
        }
    };
    let found = ctx
        .api
        .get_with(&["samples"], &Query::default().with(algorithm, Some(&hash)))
        .await?;
    found["sample"]["sha256"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| CliError::NotFound(format!("no sample has {algorithm} {hash}")))
}

async fn show(ctx: &Context, hash: &str) -> Result<()> {
    let sha256 = sha256_of(ctx, hash).await?;
    let value = ctx.api.get(&["samples", &sha256]).await?;
    ctx.render(&value, |o: Overview| {
        Detail::new()
            .field(
                "Verdict",
                verdict(
                    o.aggregate.worst_verdict.as_deref(),
                    o.aggregate.worst_score,
                ),
            )
            .field("Type", &o.sample.file_type)
            .field("Size", bytes(o.sample.file_size))
            .field("MD5", &o.sample.md5)
            .field("SHA-1", &o.sample.sha1)
            .field("SHA-256", &o.sample.sha256)
            .field("ssdeep", &o.sample.ssdeep)
            .field("Indicators", o.aggregate.indicator_count)
            .field("Techniques", o.aggregate.ttp_count)
            .field_list("Plugins", &o.aggregate.plugin_names)
            .print();
        if !o.tasks.is_empty() {
            format::section_header("Submitted in");
            let mut table = Table::new(&["TASK", "STATUS", "PLATFORM", "OWNER", "CREATED"]);
            for t in &o.tasks {
                table.row([
                    t.id.to_string(),
                    status(&t.status),
                    t.platform.clone(),
                    t.owner.clone().unwrap_or_else(|| "-".into()),
                    age(&t.created_on),
                ]);
            }
            table.print();
        }
        if !o.appearances.is_empty() {
            format::section_header("Found inside");
            let mut table = Table::new(&["TASK", "ARTIFACT"]);
            for a in &o.appearances {
                table.row([a.task_id.to_string(), a.artifact_id.to_string()]);
            }
            table.print();
        }
        format::hint(format!("malbox sample report {sha256}"));
    })
}
