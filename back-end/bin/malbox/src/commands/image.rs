use crate::commands::Command;
use crate::context::Context;
use crate::error::Result;
use crate::output::format::{self, Tone};
use crate::output::progress::Spinner;
use crate::output::table::{Detail, Table};
use crate::output::text::{age, time};
use crate::types::Platform;
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use serde_json::json;

/// Manage VM images.
#[derive(Parser)]
#[command(after_help = "Examples:\n  \
                  malbox image list\n  \
                  malbox image show win10-x64\n  \
                  malbox image register --name win10-x64 --platform windows --arch x64 --path /vms/win10.qcow2\n  \
                  malbox image delete win10-x64")]
pub(crate) struct ImageCommand {
    #[command(subcommand)]
    command: ImageCommands,
}

#[derive(Subcommand)]
enum ImageCommands {
    /// List all registered images
    List,
    /// Show an image
    Show {
        /// Image name
        name: String,
    },
    /// Register an image file that is on the daemon's host
    Register(RegisterArgs),
    /// Delete an image
    Delete {
        /// Image name
        name: String,
    },
}

#[derive(Args)]
struct RegisterArgs {
    /// Image name
    #[arg(long)]
    name: String,
    /// Guest platform
    #[arg(long, value_enum)]
    platform: Platform,
    /// Architecture
    #[arg(long, value_parser = ["x64", "x86"])]
    arch: String,
    /// Path of the image file on the daemon's host
    #[arg(long)]
    path: String,
    /// Image format (e.g. qcow2, vmdk)
    #[arg(long, value_name = "FORMAT")]
    image_format: Option<String>,
    /// Description
    #[arg(long, value_name = "TEXT")]
    description: Option<String>,
}

#[derive(Deserialize)]
struct Image {
    id: String,
    name: String,
    platform: String,
    arch: String,
    format: String,
    description: Option<String>,
    path: String,
    available: bool,
    created_at: String,
}

impl Image {
    fn state(&self) -> String {
        if self.available {
            Tone::Good.label("available")
        } else {
            Tone::Bad.label("file missing")
        }
    }
}

impl Command for ImageCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            ImageCommands::List => list(ctx).await,
            ImageCommands::Show { name } => {
                let value = ctx.api.get(&["images", &name]).await?;
                ctx.render(&value, |i: Image| {
                    Detail::new()
                        .field("Image", &i.name)
                        .field("ID", &i.id)
                        .field("State", i.state())
                        .field("Platform", format!("{} {}", i.platform, i.arch))
                        .field("Format", &i.format)
                        .field_opt("Description", i.description.as_deref())
                        .field("Path", &i.path)
                        .field("Registered", time(&i.created_at))
                        .print();
                })
            }
            ImageCommands::Register(args) => register(ctx, args).await,
            ImageCommands::Delete { name } => {
                ctx.confirm(&format!("Delete image '{name}'?"))?;
                ctx.api.delete(&["images", &name]).await?;
                ctx.done(format!("Image '{name}' deleted"));
                Ok(())
            }
        }
    }
}

async fn register(ctx: &Context, args: RegisterArgs) -> Result<()> {
    let spinner = Spinner::start(format!("Registering {}", args.name));
    let body = json!({
        "name": args.name,
        "platform": args.platform.to_string(),
        "arch": args.arch,
        "path": args.path,
        "format": args.image_format,
        "description": args.description,
    });
    let value = ctx.api.post(&["images"], &body).await?;
    drop(spinner);
    ctx.render(&value, |image: serde_json::Value| {
        format::success(format!("Image '{}' registered", args.name));
        if let Some(path) = image["path"].as_str() {
            Detail::new().field("Path", path).print();
        }
    })
}

async fn list(ctx: &Context) -> Result<()> {
    let value = ctx.api.get(&["images"]).await?;
    ctx.render(&value, |images: Vec<Image>| {
        if images.is_empty() {
            format::empty_with_hint("No images found.", "malbox image register --help");
            return;
        }
        let mut table = Table::new(&["NAME", "PLATFORM", "ARCH", "FORMAT", "STATE", "REGISTERED"]);
        table.pin(0);
        for i in &images {
            table.row([
                i.name.clone(),
                i.platform.clone(),
                i.arch.clone(),
                i.format.clone(),
                i.state(),
                age(&i.created_at),
            ]);
        }
        table.print();
    })
}
