use crate::api::Query;
use crate::commands::Command;
use crate::commands::machine::{self, MachineArg};
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::format::{self, Tone};
use crate::output::table::Table;
use crate::output::text::{age_or_dash, join, view};
use crate::types::Platform;
use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::Value;

/// List and delete machine snapshots.
#[derive(Parser)]
#[command(after_help = "Examples:\n  \
                  malbox snapshot list win10-dev\n  \
                  malbox snapshot list --platform windows\n  \
                  malbox snapshot delete win10-dev with-yara")]
pub(crate) struct SnapshotCommand {
    #[command(subcommand)]
    command: SnapshotCommands,
}

#[derive(Subcommand)]
enum SnapshotCommands {
    /// List the snapshots of a machine, or of every machine
    List {
        /// Machine name or ID (every machine if omitted)
        machine: Option<String>,
        /// Only machines of this platform
        #[arg(long, value_enum, conflicts_with = "machine")]
        platform: Option<Platform>,
    },
    /// Delete a snapshot and the provisioning runs that created it
    Delete {
        #[command(flatten)]
        machine: MachineArg,
        /// Snapshot name
        #[arg(requires = "machine")]
        name: Option<String>,
    },
}

#[derive(Deserialize)]
pub(super) struct Snapshot {
    id: String,
    machine_id: i32,
    /// Absent when a single machine's snapshots are listed.
    machine_name: Option<String>,
    pub(super) name: String,
    guest_plugins: Option<Vec<String>>,
    is_active: bool,
    created_at: Option<String>,
}

impl Command for SnapshotCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            SnapshotCommands::List {
                machine: Some(machine),
                ..
            } => {
                let (id, _) = machine::resolve(ctx, &machine).await?;
                print(ctx, &of_machine(ctx, id).await?)
            }
            SnapshotCommands::List { platform, .. } => {
                print(ctx, &everywhere(ctx, platform).await?)
            }
            SnapshotCommands::Delete { machine, name } => delete(ctx, machine, name).await,
        }
    }
}

async fn of_machine(ctx: &Context, machine: i32) -> Result<Value> {
    ctx.api
        .get(&["machines", &machine.to_string(), "snapshots"])
        .await
}

/// Snapshots of every machine; the API lists them one platform at a time.
async fn everywhere(ctx: &Context, platform: Option<Platform>) -> Result<Value> {
    let platforms = platform.map_or_else(
        || vec![Platform::Windows, Platform::Linux],
        |platform| vec![platform],
    );
    let mut all = Vec::new();
    for platform in platforms {
        let query = Query::default().with("platform", Some(platform));
        if let Value::Array(items) = ctx.api.get_with(&["snapshots"], &query).await? {
            all.extend(items);
        }
    }
    Ok(all.into())
}

/// The snapshots of every machine.
pub(super) async fn all(ctx: &Context) -> Result<Vec<Snapshot>> {
    view(&everywhere(ctx, None).await?)
}

/// UUID of the snapshot named `name`, on `machine` when given.
pub(super) async fn resolve(
    ctx: &Context,
    name: &str,
    machine: Option<i32>,
    platform: Option<Platform>,
) -> Result<String> {
    if let Ok(id) = name.parse::<uuid::Uuid>() {
        return Ok(id.to_string());
    }
    let snapshots: Vec<Snapshot> = view(&match machine {
        Some(machine) => of_machine(ctx, machine).await?,
        None => everywhere(ctx, platform).await?,
    })?;
    let matches: Vec<&Snapshot> = snapshots.iter().filter(|s| s.name == name).collect();
    match matches[..] {
        [] => Err(CliError::NotFound(format!("no snapshot is named '{name}'"))),
        [snapshot] => Ok(snapshot.id.clone()),
        _ => {
            let machines: Vec<String> = matches.iter().map(|s| s.machine()).collect();
            Err(CliError::InvalidArgument(format!(
                "several machines have a snapshot '{name}'; add --machine with one of: {}",
                machines.join(", ")
            )))
        }
    }
}

impl Snapshot {
    /// The machine's name, or its ID when that is all the daemon sent.
    pub(super) fn machine(&self) -> String {
        self.machine_name
            .clone()
            .unwrap_or_else(|| self.machine_id.to_string())
    }
}

fn print(ctx: &Context, value: &Value) -> Result<()> {
    if ctx.json() {
        return print_json(value);
    }
    let snapshots: Vec<Snapshot> = view(value)?;
    if snapshots.is_empty() {
        format::empty_with_hint(
            "No snapshots found.",
            "malbox machine provision <machine> --provisioner ansible --snapshot <name>",
        );
        return Ok(());
    }
    let mut table = Table::new(&[
        "MACHINE",
        "NAME",
        "ACTIVE",
        "GUEST PLUGINS",
        "CREATED",
        "ID",
    ]);
    table.pin(1);
    table.pin(5);
    for s in &snapshots {
        table.row([
            s.machine(),
            s.name.clone(),
            if s.is_active {
                Tone::Good.label("active")
            } else {
                String::new()
            },
            join(s.guest_plugins.as_deref().unwrap_or_default()),
            age_or_dash(s.created_at.as_deref()),
            s.id.clone(),
        ]);
    }
    table.print();
    Ok(())
}

async fn delete(ctx: &Context, machine: MachineArg, name: Option<String>) -> Result<()> {
    let (id, machine) = machine.resolve(ctx).await?;
    let name = if let Some(name) = name {
        name
    } else {
        let snapshots: Vec<Snapshot> = view(&of_machine(ctx, id).await?)?;
        let names: Vec<String> = snapshots.into_iter().map(|s| s.name).collect();
        format::fuzzy_select("Snapshot to delete", &names)?
            .map(|index| names[index].clone())
            .ok_or_else(|| CliError::InvalidArgument("name a snapshot".into()))?
    };
    ctx.confirm(&format!("Delete snapshot '{name}' of {machine}?"))?;
    ctx.api
        .delete(&["machines", &id.to_string(), "snapshots", &name])
        .await?;
    ctx.done(format!("Snapshot '{name}' of {machine} deleted"));
    Ok(())
}
