use crate::commands::Command;
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format::{self, Tone};
use crate::output::table::{Detail, Table};
use crate::output::text::{age, time, view};
use crate::utils::input::read_input;
use clap::{Args, Parser, Subcommand, ValueEnum};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::path::PathBuf;

/// Manage transforms: the steps recipes are made of.
#[derive(Parser)]
#[command(
    long_about = "Manage transforms: the steps recipes are made of, named by transform ID.",
    after_help = "Examples:\n  \
                  malbox transform list\n  \
                  malbox transform create xor-key --name 'XOR with key' --category crypto --kind js --content xor.js\n  \
                  malbox transform update xor-key --content xor.js\n  \
                  malbox transform disable xor-key"
)]
pub(crate) struct TransformCommand {
    #[command(subcommand)]
    command: TransformCommands,
}

#[derive(Subcommand)]
enum TransformCommands {
    /// List custom transforms
    List,
    /// Show a transform and its source
    Show {
        /// Transform ID
        transform: String,
    },
    /// Create a transform
    Create {
        /// Transform ID, unique and permanent
        transform: String,
        /// Display name
        #[arg(long)]
        name: String,
        /// Category shown in the web UI
        #[arg(long)]
        category: String,
        /// Language of the content
        #[arg(long, value_enum)]
        kind: Kind,
        /// File with the source code; - reads stdin
        #[arg(long, value_name = "FILE")]
        content: PathBuf,
        /// Create it disabled
        #[arg(long)]
        disabled: bool,
    },
    /// Change a transform
    Update {
        /// Transform ID
        transform: String,
        #[command(flatten)]
        changes: Changes,
    },
    /// Let the web UI load a transform
    Enable {
        /// Transform ID
        transform: String,
    },
    /// Keep a transform but stop the web UI from loading it
    Disable {
        /// Transform ID
        transform: String,
    },
    /// Delete a transform
    Delete {
        /// Transform ID
        transform: String,
    },
}

#[derive(Args)]
#[group(required = true, multiple = true)]
struct Changes {
    /// New display name
    #[arg(long)]
    name: Option<String>,
    /// New category
    #[arg(long)]
    category: Option<String>,
    /// New language of the content
    #[arg(long, value_enum)]
    kind: Option<Kind>,
    /// File with the new source code; - reads stdin
    #[arg(long, value_name = "FILE")]
    content: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Kind {
    Yaml,
    Js,
    Wasm,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Js => "js",
            Self::Wasm => "wasm",
        }
    }
}

#[derive(Deserialize)]
struct Transform {
    /// The API's ID.
    id: String,
    /// The ID users give and see.
    #[serde(rename = "transform_id")]
    key: String,
    name: String,
    category: String,
    kind: String,
    content: String,
    enabled: bool,
    git_synced: bool,
    created_on: String,
    updated_at: Option<String>,
}

impl Transform {
    fn state(&self) -> String {
        if self.enabled {
            Tone::Good.label("enabled")
        } else {
            Tone::Muted.label("disabled")
        }
    }
}

impl Changes {
    fn into_body(self) -> Result<Map<String, Value>> {
        let content = self.content.map(|path| read_input(&path)).transpose()?;
        Ok([
            ("name", self.name),
            ("category", self.category),
            ("kind", self.kind.map(|k| k.name().to_owned())),
            ("content", content),
        ]
        .into_iter()
        .filter_map(|(key, value)| Some((key.to_owned(), value?.into())))
        .collect())
    }
}

impl Command for TransformCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            TransformCommands::List => list(ctx).await,
            TransformCommands::Show { transform } => {
                let id = resolve(ctx, &transform).await?;
                let value = ctx.api.get(&["transforms", &id]).await?;
                ctx.render(&value, |t: Transform| {
                    Detail::new()
                        .field("Transform", &t.key)
                        .field("Name", &t.name)
                        .field("State", t.state())
                        .field("Category", &t.category)
                        .field("Kind", &t.kind)
                        .field("From git", if t.git_synced { "yes" } else { "no" })
                        .field("Created", time(&t.created_on))
                        .field_opt("Updated", t.updated_at.as_deref().map(time))
                        .print();
                    println!("\n{}", t.content.trim_end());
                })
            }
            TransformCommands::Create {
                transform,
                name,
                category,
                kind,
                content,
                disabled,
            } => {
                let mut body = Changes {
                    name: Some(name),
                    category: Some(category),
                    kind: Some(kind),
                    content: Some(content),
                }
                .into_body()?;
                body.insert("transform_id".into(), transform.into());
                body.insert("enabled".into(), (!disabled).into());
                let value = ctx.api.post(&["transforms"], &body.into()).await?;
                ctx.render(&value, |t: Transform| {
                    format::success(format!("Transform '{}' created", t.key));
                })
            }
            TransformCommands::Update { transform, changes } => {
                update(ctx, &transform, changes.into_body()?, "updated").await
            }
            TransformCommands::Enable { transform } => {
                let body = Map::from_iter([("enabled".to_owned(), true.into())]);
                update(ctx, &transform, body, "enabled").await
            }
            TransformCommands::Disable { transform } => {
                let body = Map::from_iter([("enabled".to_owned(), false.into())]);
                update(ctx, &transform, body, "disabled").await
            }
            TransformCommands::Delete { transform } => {
                let id = resolve(ctx, &transform).await?;
                ctx.confirm(&format!("Delete transform '{transform}'?"))?;
                ctx.api.delete(&["transforms", &id]).await?;
                ctx.done(format!("Transform '{transform}' deleted"));
                Ok(())
            }
        }
    }
}

/// The API's ID of the transform with transform ID `name`.
async fn resolve(ctx: &Context, name: &str) -> Result<String> {
    view::<Vec<Transform>>(&ctx.api.get(&["transforms"]).await?)?
        .into_iter()
        .find(|t| t.key == name || t.id == name)
        .map(|t| t.id)
        .ok_or_else(|| CliError::NotFound(format!("no transform has the ID '{name}'")))
}

async fn update(
    ctx: &Context,
    transform: &str,
    body: Map<String, Value>,
    outcome: &str,
) -> Result<()> {
    let id = resolve(ctx, transform).await?;
    let value = ctx
        .api
        .send(Method::PUT, &["transforms", &id], Some(&body.into()))
        .await?;
    ctx.render(&value, |t: Transform| {
        format::success(format!("Transform '{}' {outcome}", t.key));
    })
}

async fn list(ctx: &Context) -> Result<()> {
    let value = ctx.api.get(&["transforms"]).await?;
    ctx.render(&value, |transforms: Vec<Transform>| {
        if transforms.is_empty() {
            format::empty_with_hint("No custom transforms.", "malbox transform create --help");
            return;
        }
        let mut table = Table::new(&["ID", "NAME", "CATEGORY", "KIND", "STATE", "CREATED"]);
        table.pin(0);
        for t in &transforms {
            table.row([
                t.key.clone(),
                t.name.clone(),
                t.category.clone(),
                t.kind.clone(),
                t.state(),
                age(&t.created_on),
            ]);
        }
        table.print();
    })
}
