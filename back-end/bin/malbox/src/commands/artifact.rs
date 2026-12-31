use crate::commands::Command;
use crate::commands::explore::{Opens, Place, explore};
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::content::{ContentKind, write_content};
use crate::output::format;
use crate::types::TaskVisibility;
use clap::{Args, Parser, Subcommand};
use reqwest::Method;
use serde_json::{Map, json};
use std::path::PathBuf;

/// Download, rescan and control files a task produced.
#[derive(Parser)]
#[command(
    long_about = "Download, rescan and control files a task produced.\n\n\
                  'malbox task tree <TASK>' shows the artifact IDs. Without a subcommand, an\n\
                  interactive tree opens.",
    args_conflicts_with_subcommands = true,
    after_help = "Examples:\n  \
                  malbox artifact 7                  explore interactively\n  \
                  malbox artifact get 7 12 --output dump.bin\n  \
                  malbox artifact rescan 7 12 --plugins yara-scanner\n  \
                  malbox artifact promote 7 12"
)]
pub(crate) struct ArtifactCommand {
    /// Task whose artifacts to explore (pick from a list if omitted)
    task: Option<i32>,
    #[command(subcommand)]
    command: Option<ArtifactCommands>,
}

/// An artifact of a task.
#[derive(Args)]
struct ArtifactRef {
    /// Task ID
    task: i32,
    /// Artifact ID, as `malbox task tree` shows it
    artifact: i64,
}

#[derive(Subcommand)]
enum ArtifactCommands {
    /// Print or save an artifact's content
    Get {
        #[command(flatten)]
        artifact: ArtifactRef,
        /// Write the content to this file; artifacts may be live malware
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Run plugins on an artifact again, within its task
    Rescan {
        #[command(flatten)]
        artifact: ArtifactRef,
        /// Only these plugins (comma-separated or repeated; default: all)
        #[arg(long, value_delimiter = ',', value_name = "NAME")]
        plugins: Vec<String>,
        /// Accept cached results
        #[arg(long)]
        use_cache: bool,
    },
    /// Analyze an artifact as a new task
    Promote {
        #[command(flatten)]
        artifact: ArtifactRef,
        /// Task priority; higher runs first
        #[arg(long, value_name = "N")]
        priority: Option<i64>,
        /// Tags for the new task (comma-separated or repeated)
        #[arg(long, value_delimiter = ',', value_name = "TAG")]
        tags: Vec<String>,
        /// Who may see the new task (default: as this task)
        #[arg(long, value_enum)]
        visibility: Option<TaskVisibility>,
    },
    /// Change how soon an artifact's jobs run
    Priority {
        #[command(flatten)]
        artifact: ArtifactRef,
        /// New priority; higher runs first
        priority: i64,
        /// Also apply it to everything extracted from the artifact
        #[arg(long)]
        subtree: bool,
    },
    /// Stop analyzing an artifact and what was extracted from it
    Cancel {
        #[command(flatten)]
        artifact: ArtifactRef,
        /// Keep analyzing what was extracted from it
        #[arg(long)]
        keep_descendants: bool,
    },
}

impl Command for ArtifactCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let Some(command) = self.command else {
            let place = match self.task {
                Some(task) => Place::Artifacts { task },
                None => Place::Tasks {
                    sample: None,
                    enter: Opens::Artifacts,
                },
            };
            return explore(ctx, place).await;
        };
        match command {
            ArtifactCommands::Get { artifact, output } => get(ctx, &artifact, output).await,
            ArtifactCommands::Rescan {
                artifact,
                plugins,
                use_cache,
            } => {
                let body = json!({ "plugins": plugins, "ignore_cache": !use_cache });
                let answer = artifact.post(ctx, "rescan", &body).await?;
                ctx.render(&answer, |_: serde_json::Value| {
                    format::success(format!("Rescan of artifact {} queued", artifact.artifact));
                    format::hint(format!("malbox task watch {}", artifact.task));
                })
            }
            ArtifactCommands::Promote {
                artifact,
                priority,
                tags,
                visibility,
            } => {
                let mut options = Map::new();
                if let Some(priority) = priority {
                    options.insert("priority".into(), priority.into());
                }
                if !tags.is_empty() {
                    options.insert("tags".into(), json!(tags));
                }
                if let Some(visibility) = visibility {
                    options.insert("visibility".into(), visibility.to_string().into());
                }
                let answer = artifact.post(ctx, "promote", &options.into()).await?;
                ctx.render(&answer, |answer: serde_json::Value| {
                    let id = &answer["task_id"];
                    format::success(format!(
                        "Artifact {} submitted as task {id}",
                        artifact.artifact
                    ));
                    format::hint(format!("malbox task watch {id}"));
                })
            }
            ArtifactCommands::Priority {
                artifact,
                priority,
                subtree,
            } => {
                let body = json!({ "priority": priority, "subtree": subtree });
                let path = artifact.path();
                ctx.api
                    .send(
                        Method::PATCH,
                        &path.each_ref().map(String::as_str),
                        Some(&body),
                    )
                    .await?;
                ctx.done(format!(
                    "Artifact {} now has priority {priority}",
                    artifact.artifact
                ));
                Ok(())
            }
            ArtifactCommands::Cancel {
                artifact,
                keep_descendants,
            } => {
                let policy = if keep_descendants { "keep" } else { "cancel" };
                artifact
                    .post(ctx, "cancel", &json!({ "descendants": policy }))
                    .await?;
                ctx.done(format!("Artifact {} canceled", artifact.artifact));
                Ok(())
            }
        }
    }
}

impl ArtifactRef {
    fn path(&self) -> [String; 4] {
        [
            "tasks".into(),
            self.task.to_string(),
            "artifacts".into(),
            self.artifact.to_string(),
        ]
    }

    async fn post(
        &self,
        ctx: &Context,
        action: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let [tasks, task, artifacts, artifact] = &self.path();
        ctx.api
            .post(&[tasks, task, artifacts, artifact, action], body)
            .await
    }
}

async fn get(ctx: &Context, artifact: &ArtifactRef, output: Option<PathBuf>) -> Result<()> {
    let tree = ctx.api.task_tree(artifact.task).await?;
    let entry = tree
        .artifacts
        .iter()
        .find(|a| a.id == artifact.artifact)
        .ok_or_else(|| {
            CliError::NotFound(format!(
                "task {} has no artifact {}",
                artifact.task, artifact.artifact
            ))
        })?;
    let kind = match entry.mime.as_str() {
        "application/json" => ContentKind::Json,
        mime if mime.starts_with("text/") => ContentKind::Text,
        _ => ContentKind::Binary,
    };
    let [tasks, task, artifacts, id] = &artifact.path();
    let content = ctx
        .api
        .download(&[tasks, task, artifacts, id, "content"])
        .await?;
    write_content(&content, kind, output.as_deref())?;
    if let Some(path) = output {
        ctx.done(format!("{} saved to {}", entry.name, path.display()));
    }
    Ok(())
}
