use crate::api::Query;
use crate::commands::Command;
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::content::{ContentKind, write_content};
use crate::output::format::{self, Tone};
use crate::output::table::{Detail, Table};
use crate::output::text::{bytes, view};
use crate::utils::input::{read_document, read_input};
use clap::{Args, Parser, Subcommand};
use reqwest::{Method, multipart};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Test and edit file type identification.
#[derive(Parser)]
#[command(after_help = "Examples:\n  \
                  malbox identify test sample.bin\n  \
                  malbox identify types executable\n  \
                  malbox identify validate rules/custom.yar\n  \
                  malbox identify put rules/custom.yar\n  \
                  malbox identify config > identify.json")]
pub(crate) struct IdentifyCommand {
    #[command(subcommand)]
    command: IdentifyCommands,
}

#[derive(Subcommand)]
enum IdentifyCommands {
    /// Show what is loaded and whether the last reload worked
    Status,
    /// Show which type a file or stored sample is identified as, and why
    Test(TestArgs),
    /// List the known artifact types
    Types {
        /// Only types containing this text
        filter: Option<String>,
    },
    /// List the rule and magic files
    Sources,
    /// Print a rule or magic file
    Show {
        /// File name, such as custom.yar or custom.magic
        file: String,
        /// Print the stock file of that name
        #[arg(long)]
        stock: bool,
    },
    /// Check rule and magic files without saving them
    Validate {
        /// .yar, .yara or .magic files
        #[arg(required = true, value_name = "FILE")]
        files: Vec<PathBuf>,
    },
    /// Save a rule or magic file on the daemon and load it
    Put {
        /// .yar, .yara or .magic file; saved under its file name
        file: PathBuf,
    },
    /// Delete a rule or magic file and reload
    Delete {
        /// File name, such as custom.yar or custom.magic
        file: String,
    },
    /// Print the identification settings as JSON, or replace them
    Config {
        /// Replace all settings with this JSON or YAML file; - reads stdin
        #[arg(long, value_name = "FILE")]
        set: Option<PathBuf>,
    },
    /// Print the built-in mappings, labels and types as JSON
    Stock,
}

#[derive(Args)]
struct TestArgs {
    /// File to identify; it is not stored
    #[arg(required_unless_present = "hash", conflicts_with = "hash")]
    file: Option<PathBuf>,
    /// Identify a stored sample by SHA-256
    #[arg(long, value_name = "SHA256")]
    hash: Option<String>,
    /// Also identify with these unsaved .yar, .yara or .magic files
    #[arg(long, value_delimiter = ',', value_name = "FILE")]
    with: Vec<PathBuf>,
}

/// Which directory of sources a file belongs to.
#[derive(Clone, Copy)]
enum SourceKind {
    Rules,
    Magic,
}

impl SourceKind {
    fn name(self) -> &'static str {
        match self {
            Self::Rules => "rules",
            Self::Magic => "magic",
        }
    }

    /// The kind and name of the source file at `path`, by its extension.
    fn of(path: &Path) -> Result<(Self, String)> {
        let name = path
            .file_name()
            .map_or_default(|name| name.to_string_lossy().into_owned());
        match path.extension().and_then(|e| e.to_str()) {
            Some("yar" | "yara") => Ok((Self::Rules, name)),
            Some("magic") => Ok((Self::Magic, name)),
            _ => Err(CliError::InvalidArgument(format!(
                "'{}' is neither a .yar, .yara nor .magic file",
                path.display()
            ))),
        }
    }
}

#[derive(Deserialize)]
struct Status {
    last_error: Option<String>,
    magika: Magika,
    counts: Counts,
}

#[derive(Deserialize)]
struct Magika {
    available: bool,
    model: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct Counts {
    user_mapping_rows: u64,
    stock_mapping_rows: u64,
    user_yara_rules: u64,
    stock_yara_rules: u64,
    disabled_stock_rules: u64,
    user_magic_files: u64,
}

#[derive(Deserialize)]
struct Tested {
    saved: Identification,
    draft: Option<Identification>,
}

#[derive(Deserialize)]
struct Identification {
    artifact_type: String,
    mime: String,
    description: String,
    trace: Trace,
}

#[derive(Deserialize)]
struct Trace {
    decided_by: String,
    detail: String,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    stage: String,
    outcome: String,
    artifact_type: Option<String>,
}

#[derive(Deserialize)]
struct Type {
    #[serde(rename = "artifact_type")]
    name: String,
    extension: Option<String>,
    origin: String,
}

#[derive(Deserialize)]
struct Sources {
    rules: Vec<SourceFile>,
    magic: Vec<SourceFile>,
}

#[derive(Deserialize)]
struct SourceFile {
    name: String,
    origin: String,
    size: i64,
    rules: Vec<Value>,
}

impl Command for IdentifyCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            IdentifyCommands::Status => {
                let value = ctx.api.get(&["identify"]).await?;
                ctx.render(&value, |status| print_status(&status))
            }
            IdentifyCommands::Test(args) => test(ctx, args).await,
            IdentifyCommands::Types { filter } => types(ctx, filter.as_deref()).await,
            IdentifyCommands::Sources => sources(ctx).await,
            IdentifyCommands::Show { file, stock } => {
                let (kind, name) = SourceKind::of(Path::new(&file))?;
                let query = Query::default().with("origin", stock.then_some("stock"));
                let value = ctx
                    .api
                    .get_with(&["identify", kind.name(), &name], &query)
                    .await?;
                if ctx.json() {
                    return print_json(&value);
                }
                let content = value["content"].as_str().unwrap_or_default();
                write_content(content.as_bytes(), ContentKind::Text, None)
            }
            IdentifyCommands::Validate { files } => {
                ctx.api
                    .post(&["identify", "validate"], &draft(&files)?)
                    .await?;
                ctx.done("The identification sources compile with these files");
                Ok(())
            }
            IdentifyCommands::Put { file } => put(ctx, &file).await,
            IdentifyCommands::Delete { file } => {
                let (kind, name) = SourceKind::of(Path::new(&file))?;
                let path = ["identify", kind.name(), &name];
                let etag = etag(ctx, &path)
                    .await?
                    .ok_or_else(|| CliError::NotFound(format!("the daemon has no {name}")))?;
                ctx.confirm(&format!("Delete {name}?"))?;
                ctx.api
                    .send_if_match(Method::DELETE, &path, None, Some(&etag))
                    .await?;
                ctx.done(format!("{name} deleted"));
                Ok(())
            }
            IdentifyCommands::Config { set } => config(ctx, set).await,
            IdentifyCommands::Stock => print_json(&ctx.api.get(&["identify", "stock"]).await?),
        }
    }
}

fn print_status(s: &Status) {
    let state = match &s.last_error {
        None => Tone::Good.label("loaded"),
        Some(error) => Tone::Bad.label(format!("last reload failed: {error}")),
    };
    let magika = match (&s.magika.model, &s.magika.error) {
        (Some(model), _) if s.magika.available => Tone::Good.label(model),
        (_, Some(error)) => Tone::Bad.label(error),
        _ => Tone::Muted.label("not available"),
    };
    let c = &s.counts;
    Detail::new()
        .field("Sources", state)
        .field(
            "YARA rules",
            format!(
                "{} yours, {} stock, {} disabled",
                c.user_yara_rules, c.stock_yara_rules, c.disabled_stock_rules
            ),
        )
        .field(
            "Mappings",
            format!(
                "{} yours, {} stock",
                c.user_mapping_rows, c.stock_mapping_rows
            ),
        )
        .field("Magic files", format!("{} yours", c.user_magic_files))
        .field("Magika", magika)
        .print();
}

/// A draft adding or replacing `files`.
fn draft(files: &[PathBuf]) -> Result<Value> {
    let mut draft = json!({ "rules": {}, "magic": {} });
    for path in files {
        let (kind, name) = SourceKind::of(path)?;
        draft[kind.name()][name] = read_input(path)?.into();
    }
    Ok(draft)
}

async fn test(ctx: &Context, args: TestArgs) -> Result<()> {
    let mut form = multipart::Form::new();
    if let Some(path) = &args.file {
        let content = std::fs::read(path).map_err(|source| CliError::File {
            path: path.display().to_string(),
            source,
        })?;
        let name = path
            .file_name()
            .map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned());
        form = form.part("file", multipart::Part::bytes(content).file_name(name));
    }
    if let Some(hash) = args.hash {
        form = form.text("sha256", hash);
    }
    if !args.with.is_empty() {
        form = form.text("draft", draft(&args.with)?.to_string());
    }
    let value = ctx.api.upload(&["identify", "test"], form).await?;
    ctx.render(&value, |tested: Tested| {
        print_identification(&tested.saved);
        if let Some(draft) = &tested.draft {
            format::section_header("With the unsaved files");
            print_identification(draft);
        }
    })
}

fn print_identification(i: &Identification) {
    let steps: Vec<String> = i
        .trace
        .steps
        .iter()
        .map(|s| match &s.artifact_type {
            Some(found) => format!("{}: {} ({found})", s.stage, s.outcome),
            None => format!("{}: {}", s.stage, s.outcome),
        })
        .collect();
    Detail::new()
        .field("Type", console::style(&i.artifact_type).bold())
        .field("MIME", &i.mime)
        .field("Description", &i.description)
        .field(
            "Decided by",
            format!(
                "{} {}",
                i.trace.decided_by.replace('_', " "),
                i.trace.detail
            ),
        )
        .field("Steps", steps.join("\n"))
        .print();
}

async fn types(ctx: &Context, filter: Option<&str>) -> Result<()> {
    let mut value = ctx.api.get(&["identify", "types"]).await?;
    if let (Some(filter), Some(items)) = (filter, value.as_array_mut()) {
        items.retain(|item| {
            item["artifact_type"]
                .as_str()
                .is_some_and(|name| name.contains(filter))
        });
    }
    ctx.render(&value, |types: Vec<Type>| {
        if types.is_empty() {
            format::note("No matching type.");
            return;
        }
        let mut table = Table::new(&["TYPE", "EXTENSION", "FROM"]);
        table.pin(0);
        for t in &types {
            table.row([
                t.name.clone(),
                t.extension.clone().unwrap_or_else(|| "-".into()),
                t.origin.clone(),
            ]);
        }
        table.print();
    })
}

async fn sources(ctx: &Context) -> Result<()> {
    let value = ctx.api.get(&["identify", "sources"]).await?;
    ctx.render(&value, |s: Sources| {
        let mut table = Table::new(&["FILE", "FROM", "RULES", "SIZE"]);
        table.pin(0);
        for f in s.rules.iter().chain(&s.magic) {
            table.row([
                f.name.clone(),
                f.origin.clone(),
                f.rules.len().to_string(),
                bytes(f.size),
            ]);
        }
        table.print();
    })
}

/// Version tag of your source file at `path`; `None` if there is none.
async fn etag(ctx: &Context, path: &[&str]) -> Result<Option<String>> {
    match ctx.api.get(path).await {
        Ok(source) => Ok(source["etag"].as_str().map(str::to_owned)),
        Err(CliError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

async fn put(ctx: &Context, file: &Path) -> Result<()> {
    let (kind, name) = SourceKind::of(file)?;
    let body = json!({ "content": read_input(file)? });
    let path = ["identify", kind.name(), &name];
    let etag = etag(ctx, &path).await?;
    if etag.is_some() {
        ctx.confirm(&format!("Replace {name} on the daemon?"))?;
    }
    let value = ctx
        .api
        .send_if_match(Method::PUT, &path, Some(&body), etag.as_deref())
        .await?;
    ctx.render(&value, |_: Value| {
        format::success(format!("{name} saved and loaded"));
    })
}

async fn config(ctx: &Context, set: Option<PathBuf>) -> Result<()> {
    let current = ctx.api.get(&["identify", "config"]).await?;
    let Some(path) = set else {
        return print_json(&current["config"]);
    };
    let body = json!({ "config": read_document(&path)? });
    let etag: Option<String> = view(&current["etag"])?;
    if etag.is_some() {
        ctx.confirm("Replace all identification settings on the daemon?")?;
    }
    let value = ctx
        .api
        .send_if_match(
            Method::PUT,
            &["identify", "config"],
            Some(&body),
            etag.as_deref(),
        )
        .await?;
    ctx.render(&value, |_: Value| {
        format::success("Identification settings saved and loaded");
    })
}
