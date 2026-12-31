use crate::api::Query;
use crate::commands::Command;
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format;
use crate::output::table::{Detail, Table};
use crate::output::text::{age, join, time, view};
use crate::utils::input::read_document;
use clap::{Args, Parser, Subcommand, ValueEnum};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::path::PathBuf;

/// Manage recipes: saved chains of transforms.
#[derive(Parser)]
#[command(
    long_about = "Manage recipes: saved chains of transforms, named by name or ID.",
    after_help = "Examples:\n  \
                  malbox recipe list\n  \
                  malbox recipe create --name 'Decode loader' --steps steps.json --scope shared\n  \
                  malbox recipe show 'Decode loader' --json"
)]
pub(crate) struct RecipeCommand {
    #[command(subcommand)]
    command: RecipeCommands,
}

#[derive(Subcommand)]
enum RecipeCommands {
    /// List the recipes you can see
    List {
        /// Only your personal, or only shared recipes
        #[arg(long, value_enum)]
        scope: Option<Scope>,
        /// Only recipes of this user
        #[arg(long, value_name = "USERNAME", conflicts_with_all = ["scope", "tag"])]
        author: Option<String>,
        /// Only recipes with this tag
        #[arg(long, conflicts_with = "scope")]
        tag: Option<String>,
    },
    /// Show a recipe and its steps
    Show {
        /// Recipe name or ID
        recipe: String,
    },
    /// Create a recipe
    Create {
        /// Display name
        #[arg(long)]
        name: String,
        /// JSON or YAML file with the array of steps; - reads stdin
        #[arg(long, value_name = "FILE")]
        steps: PathBuf,
        #[command(flatten)]
        fields: Fields,
    },
    /// Change a recipe
    Update {
        /// Recipe name or ID
        recipe: String,
        /// New display name
        #[arg(long)]
        name: Option<String>,
        /// JSON or YAML file with the new steps; - reads stdin
        #[arg(long, value_name = "FILE")]
        steps: Option<PathBuf>,
        #[command(flatten)]
        fields: Fields,
    },
    /// Delete a recipe
    Delete {
        /// Recipe name or ID
        recipe: String,
    },
}

#[derive(Args)]
struct Fields {
    /// Description
    #[arg(long, value_name = "TEXT")]
    description: Option<String>,
    /// Who can see it [default when creating: personal]
    #[arg(long, value_enum)]
    scope: Option<Scope>,
    /// Tags (comma-separated or repeated)
    #[arg(long, value_delimiter = ',', value_name = "TAG")]
    tags: Vec<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Scope {
    /// Only you
    Personal,
    /// Every user
    Shared,
}

impl Scope {
    fn name(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Shared => "shared",
        }
    }
}

#[derive(Deserialize)]
struct Recipe {
    id: String,
    name: String,
    description: Option<String>,
    author: String,
    scope: String,
    tags: Vec<String>,
    steps: Value,
    created_on: String,
    updated_at: Option<String>,
}

impl Fields {
    fn into_body(self, name: Option<String>, steps: Option<PathBuf>) -> Result<Map<String, Value>> {
        let mut body = Map::new();
        let mut set = |key: &str, value: Option<Value>| {
            if let Some(value) = value {
                body.insert(key.into(), value);
            }
        };
        set("name", name.map(Value::from));
        set("description", self.description.map(Value::from));
        set("scope", self.scope.map(|s| s.name().into()));
        set("tags", (!self.tags.is_empty()).then(|| json!(self.tags)));
        set("steps", steps.map(|path| read_document(&path)).transpose()?);
        Ok(body)
    }
}

impl Command for RecipeCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            RecipeCommands::List { scope, author, tag } => {
                let query = Query::default()
                    .with("scope", scope.map(Scope::name))
                    .with("author", author)
                    .with("tag", tag);
                list(ctx, &query).await
            }
            RecipeCommands::Show { recipe } => {
                let id = resolve(ctx, &recipe).await?;
                let value = ctx.api.get(&["recipes", &id]).await?;
                ctx.render(&value, |r: Recipe| {
                    Detail::new()
                        .field("Recipe", &r.name)
                        .field("ID", &r.id)
                        .field_opt("Description", r.description.as_deref())
                        .field("Author", &r.author)
                        .field("Scope", &r.scope)
                        .field_list("Tags", &r.tags)
                        .field("Created", time(&r.created_on))
                        .field_opt("Updated", r.updated_at.as_deref().map(time))
                        .field("Steps", format!("{:#}", r.steps))
                        .print();
                })
            }
            RecipeCommands::Create {
                name,
                steps,
                mut fields,
            } => {
                fields.scope = fields.scope.or(Some(Scope::Personal));
                let body = fields.into_body(Some(name), Some(steps))?;
                let value = ctx.api.post(&["recipes"], &body.into()).await?;
                ctx.render(&value, |r: Recipe| {
                    format::success(format!("Recipe '{}' created ({})", r.name, r.id));
                })
            }
            RecipeCommands::Update {
                recipe,
                name,
                steps,
                fields,
            } => {
                let body = fields.into_body(name, steps)?;
                if body.is_empty() {
                    return Err(CliError::InvalidArgument("name something to change".into()));
                }
                let id = resolve(ctx, &recipe).await?;
                let value = ctx
                    .api
                    .send(Method::PUT, &["recipes", &id], Some(&body.into()))
                    .await?;
                ctx.render(&value, |r: Recipe| {
                    format::success(format!("Recipe '{}' updated", r.name));
                })
            }
            RecipeCommands::Delete { recipe } => {
                let id = resolve(ctx, &recipe).await?;
                ctx.confirm(&format!("Delete recipe '{recipe}'?"))?;
                ctx.api.delete(&["recipes", &id]).await?;
                ctx.done(format!("Recipe '{recipe}' deleted"));
                Ok(())
            }
        }
    }
}

/// ID of the recipe named by name or ID.
async fn resolve(ctx: &Context, recipe: &str) -> Result<String> {
    if recipe.parse::<uuid::Uuid>().is_ok() {
        return Ok(recipe.to_owned());
    }
    let recipes: Vec<Recipe> = view(&ctx.api.get(&["recipes"]).await?)?;
    let matches: Vec<&Recipe> = recipes.iter().filter(|r| r.name == recipe).collect();
    match matches[..] {
        [] => Err(CliError::NotFound(format!("no recipe is named '{recipe}'"))),
        [recipe] => Ok(recipe.id.clone()),
        _ => Err(CliError::InvalidArgument(format!(
            "several recipes are named '{recipe}'; use the ID from malbox recipe list"
        ))),
    }
}

async fn list(ctx: &Context, query: &Query) -> Result<()> {
    let value = ctx.api.get_with(&["recipes"], query).await?;
    ctx.render(&value, |recipes: Vec<Recipe>| {
        if recipes.is_empty() {
            format::empty_with_hint("No recipes found.", "malbox recipe create --help");
            return;
        }
        let mut table = Table::new(&["NAME", "AUTHOR", "SCOPE", "STEPS", "TAGS", "CREATED", "ID"]);
        table.pin(6);
        for r in &recipes {
            table.row([
                r.name.clone(),
                r.author.clone(),
                r.scope.clone(),
                r.steps.as_array().map_or(0, Vec::len).to_string(),
                join(&r.tags),
                age(&r.created_on),
                r.id.clone(),
            ]);
        }
        table.print();
    })
}
