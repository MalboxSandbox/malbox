pub(crate) mod explore;
pub(crate) mod local;
mod market;
mod operation;

use crate::api::marketplace::{MarketplacePlugin, PluginDetail, Registry, RegistryRefresh};
use crate::api::{ApiClient, Query};
use crate::commands::Command;
use crate::commands::explore::{Place, explore};
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::format;
use crate::output::table::Table;
use crate::output::text::{age_or_dash, join, view};
use crate::types::Platform;
use clap::{Args, Parser, Subcommand, ValueEnum};
use local::Fetch;
use local::install::InstallCommand;
use local::update::UpdateCommand;
use malbox_plugin_registry::maintain::MirrorScope;
use malbox_plugin_registry::registries::Rollback;
use malbox_plugin_registry::resolve::{SpecifierSource, parse_specifier};
use market::{Filter, InstallState, LoadedPlugin};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;

/// Browse the marketplace and manage plugins.
#[derive(Parser)]
#[command(
    long_about = "Browse the marketplace and manage plugins.\n\n\
                  Commands ask the daemon, wherever it runs. With --local they work on this\n\
                  host's plugins directory and registries instead, without a daemon.\n\n\
                  Without a subcommand, an interactive marketplace opens.",
    after_help = "Examples:\n  \
                  malbox plugin                      explore, install and update interactively\n  \
                  malbox plugin browse\n  \
                  malbox plugin browse yara --type guest\n  \
                  malbox plugin show yara-scanner\n  \
                  malbox plugin install yara-scanner\n  \
                  malbox plugin install ./my-plugin\n  \
                  malbox plugin update"
)]
pub(crate) struct PluginCommand {
    #[command(subcommand)]
    command: Option<PluginCommands>,
}

impl PluginCommand {
    /// Whether the interactive marketplace was asked for.
    pub(crate) fn is_interactive(&self) -> bool {
        self.command.is_none()
    }
}

/// `--local`, for commands that also work without a daemon.
#[derive(Args, Clone, Copy)]
pub(crate) struct LocalFlag {
    /// Work on this host's plugins directory, without a daemon
    #[arg(long)]
    pub(crate) local: bool,
}

/// `--local` for commands that read the registries.
#[derive(Args, Clone, Copy)]
pub(crate) struct LocalFlags {
    #[command(flatten)]
    pub(crate) local: LocalFlag,
    /// With --local: use the registries as last fetched
    #[arg(long, requires = "local")]
    pub(crate) offline: bool,
}

impl LocalFlags {
    /// When the registries are fetched before they are read.
    fn fetch(self) -> Fetch {
        if self.offline {
            Fetch::Never
        } else {
            Fetch::IfStale
        }
    }
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum PluginKind {
    /// Runs on the daemon's host
    Host,
    /// Runs inside the analysis machine
    Guest,
}

impl PluginKind {
    fn name(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Guest => "guest",
        }
    }
}

#[derive(Subcommand)]
enum PluginCommands {
    /// List every plugin of the marketplace
    #[command(after_help = "Examples:\n  \
                            malbox plugin browse\n  \
                            malbox plugin browse unpack --type host\n  \
                            malbox plugin browse --updates")]
    Browse(BrowseArgs),
    /// List installed plugins
    List {
        /// Only this type
        #[arg(long = "type", value_enum)]
        kind: Option<PluginKind>,
        /// What a task on this platform can use, with where guest plugins are deployed
        #[arg(long, value_enum, conflicts_with = "local")]
        platform: Option<Platform>,
        #[command(flatten)]
        local: LocalFlag,
    },
    /// Show a plugin: parameters, releases, dependencies and permissions
    Show {
        /// Plugin name
        name: String,
        /// Only what this registry lists
        #[arg(long, value_name = "NAME")]
        registry: Option<String>,
        #[command(flatten)]
        local: LocalFlags,
    },
    /// Install a plugin from the marketplace, GitHub or a directory
    Install(Box<InstallCommand>),
    /// Update plugins to their newest release or commit
    Update(UpdateCommand),
    /// Remove plugins
    Remove {
        /// Plugin names
        #[arg(required = true, value_name = "NAME")]
        names: Vec<String>,
        #[command(flatten)]
        local: LocalFlag,
    },
    /// List recent installs, updates and removals, or follow one
    Operations {
        /// Operation ID
        id: Option<String>,
    },
    /// List, refresh and mirror the registries plugins come from
    #[command(subcommand)]
    Registry(RegistryCommands),
}

#[derive(Args)]
struct BrowseArgs {
    /// Words to look for in name, description, categories and keywords
    query: Option<String>,
    /// Only this type
    #[arg(long = "type", value_enum)]
    kind: Option<PluginKind>,
    /// Only this registry
    #[arg(long, value_name = "NAME")]
    registry: Option<String>,
    /// Only plugins with a newer release than the installed one
    #[arg(long)]
    updates: bool,
    /// Only plugins that are not installed
    #[arg(long, conflicts_with = "updates")]
    not_installed: bool,
    #[command(flatten)]
    local: LocalFlags,
}

#[derive(Subcommand)]
enum RegistryCommands {
    /// List the configured registries as last fetched
    List(LocalFlag),
    /// Fetch the git registries now
    Refresh {
        /// Only this registry
        name: Option<String>,
        /// Accept a registry whose branch no longer contains the revision fetched before
        #[arg(long)]
        reset: bool,
        #[command(flatten)]
        local: LocalFlag,
    },
    /// Download the registries' release archives into a directory on this host
    Mirror {
        /// Mirror directory (use it as `[plugins] asset_mirror`)
        dir: PathBuf,
        /// Every release, not only the newest one of each plugin
        #[arg(long)]
        all_versions: bool,
    },
}

impl Command for PluginCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let Some(command) = self.command else {
            return explore(ctx, Place::Plugins).await;
        };
        match command {
            PluginCommands::Browse(args) => browse(ctx, args).await,
            PluginCommands::List {
                kind,
                platform,
                local,
            } => {
                if local.local {
                    local::list(ctx, kind.map(PluginKind::name)).await
                } else if let Some(platform) = platform {
                    available(ctx, platform, kind).await
                } else {
                    let query = Query::default().with("type", kind.map(PluginKind::name));
                    let value = ctx.api.get_with(&["plugins"], &query).await?;
                    ctx.render(&value, |plugins: Vec<LoadedPlugin>| {
                        market::print_loaded(&plugins);
                    })
                }
            }
            PluginCommands::Show {
                name,
                registry,
                local,
            } => show(ctx, &name, registry, local).await,
            PluginCommands::Install(args) => install(ctx, *args).await,
            PluginCommands::Update(args) if args.local.local.local => args.run_local(ctx).await,
            PluginCommands::Update(args) => update(ctx, args).await,
            PluginCommands::Remove { names, local } => remove(ctx, names, local).await,
            PluginCommands::Operations { id: Some(id) } => {
                let operation = ctx.api.get(&["marketplace", "operations", &id]).await?;
                let finished = operation::follow(ctx, operation).await?;
                operation::report(ctx, &finished)
            }
            PluginCommands::Operations { id: None } => operation::list(ctx).await,
            PluginCommands::Registry(command) => registry(ctx, command).await,
        }
    }
}

async fn browse(ctx: &Context, args: BrowseArgs) -> Result<()> {
    let filter = Filter {
        query: args.query,
        kind: args.kind.map(PluginKind::name),
        registry: args.registry,
        updates: args.updates,
        not_installed: args.not_installed,
    };
    if args.local.local.local {
        let (plugins, registries) = local::marketplace(args.local.fetch(), &filter).await?;
        if ctx.json() {
            return print_json(&plugins);
        }
        market::print(&plugins, &registries, &filter);
        return Ok(());
    }
    let query = Query::default()
        .with("q", filter.query.as_ref())
        .with("type", filter.kind)
        .with("registry", filter.registry.as_ref());
    let mut value = ctx
        .api
        .get_with(&["marketplace", "plugins"], &query)
        .await?;
    // The daemon has no filter for the install state.
    let plugins: Vec<MarketplacePlugin> = view(&value)?;
    let admitted: Vec<bool> = plugins
        .iter()
        .map(|p| filter.admits(InstallState::of(p)))
        .collect();
    if ctx.json() {
        if let Some(items) = value.as_array_mut() {
            let mut admitted = admitted.iter();
            items.retain(|_| admitted.next() == Some(&true));
        }
        return print_json(&value);
    }
    let plugins: Vec<MarketplacePlugin> = plugins
        .into_iter()
        .zip(admitted)
        .filter_map(|(p, admitted)| admitted.then_some(p))
        .collect();
    let registries: Vec<Registry> = view(&ctx.api.get(&["marketplace", "registries"]).await?)?;
    market::print(&plugins, &registries, &filter);
    Ok(())
}

async fn available(ctx: &Context, platform: Platform, kind: Option<PluginKind>) -> Result<()> {
    #[derive(Deserialize)]
    struct Available {
        #[serde(default)]
        host: Vec<HostPlugin>,
        #[serde(default)]
        guest: Vec<GuestPlugin>,
    }
    #[derive(Deserialize)]
    struct HostPlugin {
        name: String,
        version: String,
        description: Option<String>,
    }
    #[derive(Deserialize)]
    struct GuestPlugin {
        #[serde(flatten)]
        plugin: HostPlugin,
        snapshot_ids: Vec<String>,
    }
    let query = Query::default().with("platform", Some(platform));
    let mut value = ctx.api.get_with(&["plugins", "available"], &query).await?;
    if let (Some(kind), Some(lists)) = (kind, value.as_object_mut()) {
        lists.retain(|name, _| name == kind.name());
    }
    ctx.render(&value, |available: Available| {
        let mut table = Table::new(&["NAME", "VERSION", "TYPE", "SNAPSHOTS", "SUMMARY"]);
        table.pin(0);
        let guests = available
            .guest
            .iter()
            .map(|g| (&g.plugin, "guest", g.snapshot_ids.len().to_string()));
        let hosts = available.host.iter().map(|h| (h, "host", "-".into()));
        for (plugin, kind, snapshots) in hosts.chain(guests) {
            table.row([
                plugin.name.clone(),
                plugin.version.clone(),
                kind.into(),
                snapshots,
                plugin.description.clone().unwrap_or_default(),
            ]);
        }
        table.print();
        if available.guest.iter().any(|g| g.snapshot_ids.is_empty()) {
            format::note("A guest plugin with 0 snapshots is not deployed on this platform yet:");
            format::hint("malbox machine provision <machine> --plugins <name> --snapshot <new>");
        }
    })
}

async fn show(
    ctx: &Context,
    name: &str,
    registry: Option<String>,
    flags: LocalFlags,
) -> Result<()> {
    if flags.local.local {
        return local::show(ctx, name, registry.as_deref(), flags.fetch()).await;
    }
    let (installed, details) = details(&ctx.api, name, registry.as_deref()).await?;
    if ctx.json() {
        return print_json(&json!({ "installed": installed, "marketplace": details }));
    }
    let installed: Option<LoadedPlugin> = installed.map(|p| view(&p)).transpose()?;
    let details: Vec<PluginDetail> = view(&details)?;
    market::plugin_page(name, installed.as_ref(), &details).print();
    Ok(())
}

/// The plugin `name` as the daemon runs it, if it does, and as each registry
/// (or only `registry`) lists it.
async fn details(
    api: &ApiClient,
    name: &str,
    registry: Option<&str>,
) -> Result<(Option<Value>, Value)> {
    let installed = match api.get(&["plugins"]).await? {
        Value::Array(plugins) => plugins.into_iter().find(|p| p["name"] == name),
        _ => None,
    };
    let query = Query::default()
        .with("q", Some(name))
        .with("registry", registry);
    let listed = api.get_with(&["marketplace", "plugins"], &query).await?;
    let mut details = Vec::new();
    for plugin in listed.as_array().into_iter().flatten() {
        if plugin["name"] == name
            && let Some(registry) = plugin["registry"].as_str()
        {
            let path = ["marketplace", "plugins", registry, name];
            details.push(api.get(&path).await?);
        }
    }
    if installed.is_none() && details.is_empty() {
        return Err(CliError::NotFound(format!(
            "no installed or marketplace plugin is named '{name}'"
        )));
    }
    Ok((installed, Value::Array(details)))
}

async fn install(ctx: &Context, mut args: InstallCommand) -> Result<()> {
    let source = parse_specifier(&args.plugin)
        .map_err(|e| CliError::InvalidArgument(e.to_string()))?
        .source;
    let is_directory = matches!(source, SpecifierSource::Local { .. });
    if args.flags.local.local || is_directory {
        if is_directory && !args.flags.local.local {
            format::note("Installing a directory into this host's plugins directory");
        }
        return args.run_local(ctx).await;
    }
    if matches!(source, SpecifierSource::Registry) && !args.force {
        let name = args.plugin.split('@').next().unwrap_or(&args.plugin);
        let plugins = ctx.api.get(&["plugins"]).await?;
        let installed = plugins
            .as_array()
            .is_some_and(|plugins| plugins.iter().any(|p| p["name"] == name));
        if installed {
            ctx.confirm(&format!("{name} is already installed. Reinstall it?"))?;
            args.force = true;
        }
    }
    let operation = ctx
        .api
        .post(&["marketplace", "install"], &args.request())
        .await?;
    let finished = operation::follow(ctx, operation).await?;
    operation::report(ctx, &finished)
}

async fn update(ctx: &Context, args: UpdateCommand) -> Result<()> {
    let mut names = args.names.clone();
    if names.is_empty() {
        let listed: Vec<MarketplacePlugin> =
            view(&ctx.api.get(&["marketplace", "plugins"]).await?)?;
        names = listed
            .into_iter()
            .filter(|p| p.installed.as_ref().is_some_and(|i| i.source != "local"))
            .map(|p| p.name)
            .collect();
        let loaded: Vec<LoadedPlugin> = view(&ctx.api.get(&["plugins"]).await?)?;
        let skipped: Vec<String> = loaded
            .into_iter()
            .map(|p| p.name)
            .filter(|name| !names.contains(name))
            .collect();
        if !skipped.is_empty() {
            format::note(format!(
                "Not from a registry, so not updated: {}",
                join(&skipped)
            ));
        }
        if names.is_empty() {
            format::note("No plugin to update.");
            return if ctx.json() {
                print_json(&json!([]))
            } else {
                Ok(())
            };
        }
    }
    let requests = names.iter().map(|name| ("update", args.request(name)));
    operation::run_all(ctx, requests).await
}

async fn remove(ctx: &Context, names: Vec<String>, local: LocalFlag) -> Result<()> {
    ctx.confirm(&format!("Remove {}?", join(&names)))?;
    if local.local {
        return local::remove(ctx, &names).await;
    }
    let requests = names
        .iter()
        .map(|name| ("remove", json!({ "plugin": name })));
    operation::run_all(ctx, requests).await
}

async fn registry(ctx: &Context, command: RegistryCommands) -> Result<()> {
    match command {
        RegistryCommands::List(LocalFlag { local }) => {
            let value = if local {
                serde_json::to_value(local::registries().await?)?
            } else {
                ctx.api.get(&["marketplace", "registries"]).await?
            };
            ctx.render(&value, |registries: Vec<Registry>| {
                print_registries(&registries);
            })
        }
        RegistryCommands::Refresh { name, reset, local } => {
            let value = if local.local {
                let rollback = if reset {
                    Rollback::Accept
                } else {
                    Rollback::Reject
                };
                serde_json::to_value(local::refresh_registries(name.as_deref(), rollback).await?)?
            } else {
                let body = json!({ "registry": name, "reset": reset });
                ctx.api
                    .post(&["marketplace", "registries", "refresh"], &body)
                    .await?
            };
            let reports: Vec<RegistryRefresh> = view(&value)?;
            if ctx.json() {
                print_json(&value)?;
            } else {
                print_refresh(&reports);
            }
            match reports.iter().filter(|r| r.error.is_some()).count() {
                0 => Ok(()),
                failed => Err(CliError::CommandFailed(format!(
                    "{failed} of {} registries failed to refresh",
                    reports.len()
                ))),
            }
        }
        RegistryCommands::Mirror { dir, all_versions } => {
            let scope = if all_versions {
                MirrorScope::AllVersions
            } else {
                MirrorScope::Newest
            };
            local::mirror(ctx, &dir, scope).await
        }
    }
}

/// First characters of a commit.
fn short_rev(rev: Option<&str>) -> &str {
    rev.map_or("-", |rev| rev.get(..12).unwrap_or(rev))
}

fn print_registries(registries: &[Registry]) {
    if registries.is_empty() {
        format::note("No registry is configured.");
        return;
    }
    let mut table = Table::new(&["NAME", "PLUGINS", "SOURCE", "FOLLOWS", "COMMIT", "FETCHED"]);
    table.pin(0);
    for r in registries {
        table.row([
            r.name.clone(),
            r.plugins.to_string(),
            r.location.clone(),
            r.reference.clone().unwrap_or_else(|| "-".into()),
            short_rev(r.rev.as_deref()).to_owned(),
            age_or_dash(r.fetched_at.as_deref()),
        ]);
    }
    table.print();
    for problem in registries.iter().flat_map(|r| &r.problems) {
        format::warn(problem);
    }
}

fn print_refresh(reports: &[RegistryRefresh]) {
    let mut table = Table::new(&["REGISTRY", "RESULT"]);
    for r in reports {
        let result = match (&r.error, &r.previous, &r.rev) {
            (Some(error), _, _) => format::Tone::Bad.label(error),
            (None, _, None) => "local directory".into(),
            (None, previous, rev) if previous == rev => {
                format!("{} already up to date", short_rev(rev.as_deref()))
            }
            (None, previous, rev) => format::Tone::Good.label(format!(
                "{} \u{2192} {}",
                short_rev(previous.as_deref()),
                short_rev(rev.as_deref())
            )),
        };
        table.row([r.name.clone(), result]);
    }
    table.print();
}
