use crate::api::ApiClient;
use crate::commands::Command;
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format::{self, fuzzy_select, status};
use crate::output::progress::Spinner;
use crate::output::table::{Detail, Table};
use crate::output::text::{age_or_dash, time, view};
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use serde_json::{Map, Value, json};

/// List and provision analysis machines.
#[derive(Parser)]
#[command(
    long_about = "List and provision analysis machines, named by name or ID.",
    after_help = "Examples:\n  \
                  malbox machine list\n  \
                  malbox machine show win10-dev\n  \
                  malbox machine provision win10-dev --provisioner ansible --snapshot with-yara\n  \
                  malbox machine runs win10-dev"
)]
pub(crate) struct MachineCommand {
    #[command(subcommand)]
    command: MachineCommands,
}

#[derive(Subcommand)]
enum MachineCommands {
    /// List all machines
    List,
    /// Show a machine and its snapshots
    Show(MachineArg),
    /// Run a provisioning step on a machine
    Provision(Box<ProvisionArgs>),
    /// List a machine's provisioning runs
    Runs(MachineArg),
}

#[derive(Args)]
pub(super) struct MachineArg {
    /// Machine name or ID (pick from a list if omitted)
    machine: Option<String>,
}

#[derive(Args)]
#[command(after_help = "Examples:\n  \
                  malbox machine provision win10-dev --provisioner ansible --snapshot with-yara\n  \
                  malbox machine provision win10-dev --provisioner ansible --config '{\"playbook\": \"setup.yml\"}'\n  \
                  malbox machine provision win10-dev --provisioner ansible --plugins yara,capa")]
struct ProvisionArgs {
    #[command(flatten)]
    machine: MachineArg,
    /// Provisioner that runs the step, such as ansible
    #[arg(long, value_name = "NAME")]
    provisioner: String,
    /// Snapshot to create after provisioning
    #[arg(long, value_name = "NAME")]
    snapshot: Option<String>,
    /// Snapshot to revert to before provisioning [default: base]
    #[arg(long, value_name = "NAME")]
    revert_to: Option<String>,
    /// Provisioner config as JSON (e.g., '{"playbook": "setup.yml"}')
    #[arg(long, value_name = "JSON")]
    config: Option<String>,
    /// Guest plugins to deploy (comma-separated or repeated)
    #[arg(long, value_delimiter = ',', value_name = "NAME")]
    plugins: Vec<String>,
    /// Guest profile template for the snapshot's guest names (default: the
    /// base snapshot's guest profile, else the daemon's `[guest] default_profile`)
    #[arg(long, value_name = "NAME")]
    guest_profile: Option<String>,
}

/// An analysis machine.
#[derive(Deserialize)]
pub(super) struct Machine {
    id: Option<i32>,
    pub(super) name: String,
    pub(super) platform: String,
    arch: String,
    pub(super) status: String,
    ip: Option<String>,
    tags: Option<Vec<String>>,
    provider: Option<String>,
    provider_id: Option<String>,
    image_name: Option<String>,
    cpus: Option<i64>,
    memory_mb: Option<i64>,
    current_task_id: Option<i32>,
    error_message: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
}

#[derive(Deserialize)]
struct Run {
    status: String,
    provisioner: String,
    error_message: Option<String>,
    snapshot_id: Option<String>,
    created_at: Option<String>,
}

impl Command for MachineCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        match self.command {
            MachineCommands::List => list(ctx).await,
            MachineCommands::Show(args) => show(ctx, args).await,
            MachineCommands::Provision(args) => provision(ctx, *args).await,
            MachineCommands::Runs(args) => runs(ctx, args).await,
        }
    }
}

pub(super) async fn machines(api: &ApiClient) -> Result<Vec<Machine>> {
    view(&api.get(&["machines"]).await?)
}

/// ID and name of the machine named `name_or_id`; names win over IDs.
pub(super) async fn resolve(ctx: &Context, name_or_id: &str) -> Result<(i32, String)> {
    let machines = machines(&ctx.api).await?;
    let id = name_or_id.parse().ok();
    machines
        .iter()
        .find(|m| m.name.eq_ignore_ascii_case(name_or_id))
        .or_else(|| machines.iter().find(|m| id.is_some() && m.id == id))
        .and_then(|m| Some((m.id?, m.name.clone())))
        .ok_or_else(|| CliError::NotFound(format!("no machine is named '{name_or_id}'")))
}

impl MachineArg {
    /// ID and name of the given machine, or of one picked from a list.
    pub(super) async fn resolve(self, ctx: &Context) -> Result<(i32, String)> {
        if let Some(name) = self.machine {
            return resolve(ctx, &name).await;
        }
        let machines = machines(&ctx.api).await?;
        let items: Vec<String> = machines
            .iter()
            .map(|m| format!("{}  {}  {}", m.name, m.platform, m.status))
            .collect();
        fuzzy_select("Machine", &items)?
            .and_then(|index| Some((machines[index].id?, machines[index].name.clone())))
            .ok_or_else(|| CliError::InvalidArgument("name a machine".into()))
    }
}

async fn list(ctx: &Context) -> Result<()> {
    let value = ctx.api.get(&["machines"]).await?;
    ctx.render(&value, |machines: Vec<Machine>| {
        if machines.is_empty() {
            format::empty_with_hint(
                "No machines found.",
                "Machines are configured on the daemon's host: \
                 https://docs.malbox.app/machines/provisioning",
            );
            return;
        }
        let mut table = Table::new(&["ID", "NAME", "PLATFORM", "ARCH", "STATUS", "TASK", "IP"]);
        table.pin(0);
        table.pin(1);
        let dash = || "-".to_owned();
        for m in &machines {
            table.row([
                m.id.map_or_else(dash, |id| id.to_string()),
                m.name.clone(),
                m.platform.clone(),
                m.arch.clone(),
                status(&m.status),
                m.current_task_id.map_or_else(dash, |id| id.to_string()),
                m.ip.clone().unwrap_or_else(dash),
            ]);
        }
        table.print();
        for m in &machines {
            if let Some(error) = &m.error_message {
                format::warn(format!("{}: {error}", m.name));
            }
        }
    })
}

async fn show(ctx: &Context, args: MachineArg) -> Result<()> {
    let (id, name) = args.resolve(ctx).await?;
    let value = ctx.api.get(&["machines", &id.to_string()]).await?;
    ctx.render(&value, |m: Machine| {
        Detail::new()
            .field("Machine", &m.name)
            .field("ID", id)
            .field("Status", status(&m.status))
            .field_opt("Error", m.error_message.as_deref())
            .field("Platform", format!("{} {}", m.platform, m.arch))
            .field_opt("IP", m.ip.as_deref())
            .field_opt("Task", m.current_task_id)
            .field_opt("Provider", m.provider.as_deref())
            .field_opt("Provider ID", m.provider_id.as_deref())
            .field_opt("Image", m.image_name.as_deref())
            .field_opt("CPUs", m.cpus)
            .field_opt("Memory", m.memory_mb.map(|mb| format!("{mb} MB")))
            .field_list("Tags", m.tags.as_deref().unwrap_or_default())
            .field_opt("Created", m.created_at.as_deref().map(time))
            .field_opt("Updated", m.updated_at.as_deref().map(time))
            .print();
        format::hint(format!("malbox snapshot list {name}"));
    })
}

async fn provision(ctx: &Context, args: ProvisionArgs) -> Result<()> {
    let mut body = Map::from_iter([("provisioner".to_owned(), args.provisioner.into())]);
    if let Some(config) = args.config {
        let config: Value = serde_json::from_str(&config)
            .map_err(|e| CliError::InvalidArgument(format!("--config is not JSON: {e}")))?;
        body.insert("config".into(), config);
    }
    if !args.plugins.is_empty() {
        body.insert("plugins".into(), json!(args.plugins));
    }
    for (key, value) in [
        ("guest_profile", args.guest_profile),
        ("snapshot", args.snapshot),
        ("revert_to", args.revert_to),
    ] {
        if let Some(value) = value {
            body.insert(key.into(), value.into());
        }
    }
    let (id, name) = args.machine.resolve(ctx).await?;

    let spinner = Spinner::start(format!("Provisioning {name}, which can take minutes"));
    let value = ctx
        .api
        .post(&["machines", &id.to_string(), "provision"], &body.into())
        .await?;
    drop(spinner);
    let run: Run = view(&value)?;
    if ctx.json() {
        crate::context::print_json(&value)?;
    }
    if !run.status.eq_ignore_ascii_case("success") {
        // The daemon answers 200 for a step that ran and failed.
        return Err(CliError::CommandFailed(format!(
            "provisioning {name} ended as {}: {}",
            run.status.to_lowercase(),
            run.error_message.as_deref().unwrap_or("no reason given")
        )));
    }
    if !ctx.json() {
        format::success(format!("{name} provisioned"));
        if let Some(snapshot) = &run.snapshot_id {
            Detail::new().field("Snapshot", snapshot).print();
        }
    }
    Ok(())
}

async fn runs(ctx: &Context, args: MachineArg) -> Result<()> {
    let (id, name) = args.resolve(ctx).await?;
    let value = ctx
        .api
        .get(&["machines", &id.to_string(), "provisions"])
        .await?;
    ctx.render(&value, |runs: Vec<Run>| {
        if runs.is_empty() {
            format::note(format!("{name} was never provisioned."));
            return;
        }
        let mut table = Table::new(&["STATUS", "PROVISIONER", "STARTED", "SNAPSHOT", "ERROR"]);
        for r in &runs {
            table.row([
                status(&r.status.to_lowercase()),
                r.provisioner.clone(),
                age_or_dash(r.created_at.as_deref()),
                r.snapshot_id.clone().unwrap_or_else(|| "-".into()),
                r.error_message.clone().unwrap_or_default(),
            ]);
        }
        table.print();
    })
}
