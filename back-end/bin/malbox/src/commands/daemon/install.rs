use crate::commands::Command;
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format::{self, Brand};
use crate::output::progress::Spinner;
use crate::utils::config_sections::{sync_search_section, sync_storage_section};
use crate::utils::install_renderer::InstallRenderer;
use crate::utils::wizard;
use clap::Parser;
use console::style;
use dialoguer::{Confirm, Input, Select};
use malbox_installer::config::{
    InstallConfig, ManagedRuntime, PostgresStrategy, RuntimeAvailability, SearchStrategy,
    StorageStrategy,
};
use malbox_installer::features::split_features;
use malbox_installer::github::{Channel, GitHubClient};
use malbox_installer::manifest::Manifest;
use malbox_installer::steps::container::detect_container_engine;
use malbox_installer::steps::opensearch::{NativeOpenSearch, OPENSEARCH_CONTAINER};
use malbox_installer::steps::postgres::{self, POSTGRES_CONTAINER, test_connection};
use malbox_installer::{GITHUB_OWNER, GITHUB_REPO};

#[derive(Parser)]
#[command(
    about = "Install and set up Malbox",
    long_about = "Install and set up Malbox.\n\n\
                  With -y, install with defaults: nightly channel, default features, prebuilt\n\
                  binaries when available, managed PostgreSQL (native when its server packages\n\
                  are installed, else in a container) and a systemd unit."
)]
pub(crate) struct InstallCommand {
    /// Whether the global `-y` was given.
    #[arg(skip)]
    yes: bool,
}

impl Command for InstallCommand {
    async fn execute(mut self, ctx: &Context) -> Result<()> {
        self.yes = ctx.yes;
        print_banner();

        let manifest_path = Manifest::default_path();
        if self.handle_existing_install(&manifest_path).await? {
            return Ok(());
        }

        if !self.yes {
            format::section_divider("Configuration");
        }

        let channel = if self.yes {
            Channel::Nightly
        } else {
            wizard::prompt_channel(Channel::Stable)?
        };

        let github = GitHubClient::new(GITHUB_OWNER, GITHUB_REPO)
            .map_err(|e| CliError::CommandFailed(e.to_string()))?;
        let release_spinner = Spinner::start("Fetching latest release info");
        let release = github
            .latest_release(channel)
            .await
            .map_err(|e| CliError::CommandFailed(e.to_string()))?;
        drop(release_spinner);

        let daemon_choice = if self.yes {
            wizard::default_daemon_choice(&release)
        } else {
            wizard::prompt_daemon_choice(&release, &malbox_installer::default_features())?
        };
        let (providers, provisioners) = split_features(&daemon_choice.features);

        let frontend_source = wizard::resolve_frontend_source(&release);

        let postgres = self.select_postgres().await?;

        let theme = format::malbox_theme();
        let systemd = self.yes
            || Confirm::with_theme(&theme)
                .with_prompt("Enable systemd user services?")
                .default(true)
                .interact()?;

        let (search, storage) = if self.yes {
            (SearchStrategy::Postgres, StorageStrategy::Local)
        } else {
            (
                wizard::select_search(None).await?,
                wizard::select_storage()?,
            )
        };

        let install_config = InstallConfig {
            providers,
            provisioners,
            features: daemon_choice.features,
            channel,
            daemon: daemon_choice.source,
            frontend: frontend_source,
            postgres,
            systemd,
            search,
            storage,
        };

        // Run installation
        format::section_divider("Installation");

        let renderer = install_renderer();

        let manifest = malbox_installer::install::run(
            &install_config,
            &github,
            &release,
            &manifest_path,
            &renderer,
        )
        .await
        .map_err(|e| CliError::CommandFailed(e.to_string()))?;

        renderer.finish_line(&format!("Malbox v{} installed", manifest.version));
        sync_config_sections(&manifest_path);
        print_summary(&manifest, &manifest_path);
        Ok(())
    }
}

impl InstallCommand {
    /// Deals with a manifest from a previous run: confirms reinstall or offers
    /// to resume. Returns `true` when the command is finished (cancelled or
    /// resumed) and a fresh install must not proceed.
    async fn handle_existing_install(&self, manifest_path: &std::path::Path) -> Result<bool> {
        if !manifest_path.exists() {
            return Ok(false);
        }
        let Ok(existing) = Manifest::load(manifest_path) else {
            return Ok(false);
        };
        let theme = format::malbox_theme();
        if let Some(last_completed) = existing.last_completed_step {
            println!(
                "  {} Incomplete installation of v{} (stopped after {} step)",
                Brand::warning().apply_to("!"),
                existing.version,
                last_completed
            );
            let resume = self.yes
                || Select::with_theme(&theme)
                    .with_prompt("Previous installation incomplete")
                    .items(["Resume", "Start over"])
                    .default(0)
                    .interact()?
                    == 0;
            if resume {
                resume_install(manifest_path).await?;
                return Ok(true);
            }
        } else if self.yes {
            println!("  Reinstalling over existing installation.");
        } else if !Confirm::with_theme(&theme)
            .with_prompt("Malbox is already installed. Reinstall?")
            .default(false)
            .interact()?
        {
            println!("  Installation cancelled.");
            return Ok(true);
        }
        Ok(false)
    }

    async fn select_postgres(&self) -> Result<PostgresStrategy> {
        let available = RuntimeAvailability::postgres();
        if self.yes {
            // Fail here, before the download steps, when no managed instance
            // can possibly be set up.
            return available
                .default_runtime()
                .map(|runtime| PostgresStrategy::Setup { runtime })
                .ok_or_else(|| {
                    CliError::CommandFailed(
                        "--yes needs a managed PostgreSQL: install PostgreSQL server packages \
                         (initdb) or podman/docker, or run interactively to use an existing server"
                            .to_string(),
                    )
                });
        }

        let mut choices = vec![(None, "Use existing server")];
        if available.native {
            choices.push((Some(ManagedRuntime::Native), "Install natively"));
        } else {
            wizard::note_unavailable("Native install", "PostgreSQL server packages not found");
        }
        if available.container_engine.is_some() {
            choices.push((Some(ManagedRuntime::Container), "Install in container"));
        } else {
            wizard::note_unavailable("Container install", "podman or docker not found");
        }
        let default_idx = available
            .default_runtime()
            .and_then(|r| choices.iter().position(|(c, _)| *c == Some(r)))
            .unwrap_or(0);

        let items: Vec<&str> = choices.iter().map(|(_, label)| *label).collect();
        let theme = format::malbox_theme();
        let choice = Select::with_theme(&theme)
            .with_prompt("PostgreSQL")
            .items(&items)
            .default(default_idx)
            .interact()?;

        Ok(match choices[choice].0 {
            Some(runtime) => PostgresStrategy::Setup { runtime },
            None => PostgresStrategy::Existing {
                url: prompt_postgres_url(Some("postgres://postgres@localhost:5432")).await?,
            },
        })
    }
}

fn print_banner() {
    let accent = Brand::accent();
    for line in [
        r"            _ _",
        r" _ __  __ _| | |__  _____ __",
        r"| '  \/ _` | | '_ \/ _ \ \ /",
        r"|_|_|_\__,_|_|_.__/\___/_\_\",
    ] {
        println!("  {}", accent.apply_to(line));
    }
    println!();
}

/// Builds the progress renderer with every install step pre-listed and its
/// recovery hints attached.
fn install_renderer() -> InstallRenderer {
    const RESUME_HINT: &str = "Re-run `malbox daemon install` to resume from this step";
    let renderer = InstallRenderer::new("Installing Malbox");
    renderer.add_pending_steps(&[
        "Installing malbox binaries",
        "Installing front-end assets",
        "Setting up PostgreSQL",
        "Setting up search backend",
        "Generating default configuration",
        "Configuring systemd user services",
    ]);
    renderer.add_recovery_hints("Installing malbox binaries", &[RESUME_HINT]);
    renderer.add_recovery_hints("Installing front-end assets", &[RESUME_HINT]);
    renderer.add_recovery_hints(
        "Setting up PostgreSQL",
        &[
            "Native: ensure PostgreSQL server packages are installed: initdb --version",
            "Container: inspect the server with `podman logs malbox-postgres` (or docker)",
            RESUME_HINT,
        ],
    );
    renderer.add_recovery_hints("Generating default configuration", &[RESUME_HINT]);
    renderer.add_recovery_hints(
        "Configuring systemd user services",
        &[
            "Verify systemd user session: systemctl --user status",
            RESUME_HINT,
        ],
    );
    renderer
}

/// Apply the manifest's search and storage choices to the daemon config,
/// which the Config step leaves untouched when it already existed.
fn sync_config_sections(manifest_path: &std::path::Path) {
    let manifest = match Manifest::load(manifest_path) {
        Ok(manifest) => manifest,
        Err(e) => {
            println!(
                "  {} could not reload the manifest: {e}",
                Brand::warning().apply_to("!")
            );
            return;
        }
    };
    for (section, result) in [
        ("search", sync_search_section(&manifest)),
        ("storage", sync_storage_section(&manifest)),
    ] {
        if let Err(e) = result {
            println!(
                "  {} could not update [{section}] in the daemon config: {e}",
                Brand::warning().apply_to("!")
            );
        }
    }
}

/// Complete an interrupted installation from where it stopped.
async fn resume_install(manifest_path: &std::path::Path) -> Result<()> {
    let github = GitHubClient::new(GITHUB_OWNER, GITHUB_REPO)
        .map_err(|e| CliError::CommandFailed(e.to_string()))?;

    let renderer = InstallRenderer::new("Resuming installation");
    renderer.add_pending_steps(&[
        "Installing malbox binaries",
        "Installing front-end assets",
        "Setting up PostgreSQL",
        "Setting up search backend",
        "Generating default configuration",
        "Configuring systemd user services",
    ]);
    renderer.add_recovery_hints(
        "Installing malbox binaries",
        &["Re-run `malbox daemon install` to retry from this step"],
    );
    renderer.add_recovery_hints(
        "Installing front-end assets",
        &["Re-run `malbox daemon install` to retry from this step"],
    );
    renderer.add_recovery_hints(
        "Setting up PostgreSQL",
        &[
            "Native: ensure PostgreSQL server packages are installed: initdb --version",
            "Container: inspect the server with `podman logs malbox-postgres` (or docker)",
            "Re-run `malbox daemon install` to retry from this step",
        ],
    );
    renderer.add_recovery_hints(
        "Generating default configuration",
        &["Re-run `malbox daemon install` to retry from this step"],
    );
    renderer.add_recovery_hints(
        "Configuring systemd user services",
        &[
            "Verify systemd user session: systemctl --user status",
            "Re-run `malbox daemon install` to retry from this step",
        ],
    );

    let manifest = malbox_installer::install::resume(&github, manifest_path, &renderer)
        .await
        .map_err(|e| CliError::CommandFailed(e.to_string()))?;

    renderer.finish_line(&format!("Malbox v{} installed", manifest.version));
    sync_config_sections(manifest_path);
    print_summary(&manifest, manifest_path);
    Ok(())
}

/// Prompt for a `PostgreSQL` URL and validate it immediately, so a typo
/// surfaces here instead of minutes later after the download steps.
async fn prompt_postgres_url(default: Option<&str>) -> Result<String> {
    loop {
        let url: String = {
            let theme = format::malbox_theme();
            let mut input = Input::with_theme(&theme).with_prompt("Connection URL");
            if let Some(default) = default {
                input = input.default(default.to_string());
            }
            input.interact_text()?
        };

        let spinner = Spinner::start("Testing connection");
        let outcome = test_connection(&url).await;
        drop(spinner);

        match outcome {
            Ok(()) => return Ok(url),
            Err(e) => {
                println!("  {} {e}", Brand::warning().apply_to("!"));
                let theme = format::malbox_theme();
                if Confirm::with_theme(&theme)
                    .with_prompt("Continue anyway?")
                    .default(false)
                    .interact()?
                {
                    return Ok(url);
                }
            }
        }
    }
}

fn print_summary(manifest: &Manifest, manifest_path: &std::path::Path) {
    let dim = Brand::dim();

    println!();
    let paths: &[(&str, String)] = &[
        ("malboxd", manifest.daemon.path.display().to_string()),
        ("malbox", manifest.cli.path.display().to_string()),
        ("front-end", manifest.frontend.path.display().to_string()),
        ("config", "~/.config/malbox/malbox.toml".to_string()),
        (
            "CLI token",
            "~/.config/malbox/secrets/cli-token (created on first daemon start)".to_string(),
        ),
        (
            "admin password",
            "~/.config/malbox/secrets/initial-admin-password (created on first daemon start)"
                .to_string(),
        ),
        ("manifest", manifest_path.display().to_string()),
    ];
    let max_label = paths.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
    for (label, path) in paths {
        println!(
            "  {}  {}",
            dim.apply_to(format!("{label:<max_label$}")),
            path,
        );
    }

    print_services(manifest);

    println!();
    let start_cmd = if manifest.systemd.enabled {
        "systemctl --user start malbox"
    } else {
        "malbox daemon start"
    };
    println!(
        "  {} {}",
        dim.apply_to("Start the daemon with:"),
        style(start_cmd).bold(),
    );

    println!(
        "  {}",
        dim.apply_to("Documentation: https://docs.malbox.app"),
    );

    if !manifest.systemd.enabled {
        print_session_restarts(manifest);
    }

    if manifest.systemd.enabled && linger_enabled() == Some(false) {
        println!(
            "  {} {}",
            Brand::warning().apply_to("!"),
            dim.apply_to(format!(
                "User services stop at logout - enable linger: {}",
                style("loginctl enable-linger").bold()
            )),
        );
    }
}

/// Without systemd, managed services were started for this session only:
/// print the command that restarts each one after a reboot.
fn print_session_restarts(manifest: &Manifest) {
    let data_dir = manifest
        .frontend
        .path
        .parent()
        .unwrap_or(std::path::Path::new("."));
    let mut commands = Vec::new();
    match manifest.postgres.managed_runtime() {
        Some(ManagedRuntime::Container) => {
            let engine = session_engine(manifest.postgres.engine.as_deref());
            commands.push(format!("{engine} start {POSTGRES_CONTAINER}"));
        }
        Some(_) => {
            commands.push(postgres::session_start_command(&data_dir.join("pgdata")));
        }
        None => {}
    }
    match manifest.search.managed_runtime() {
        Some(ManagedRuntime::Container) => {
            let engine = session_engine(manifest.search.engine.as_deref());
            commands.push(format!("{engine} start {OPENSEARCH_CONTAINER}"));
        }
        Some(_) => {
            commands.push(NativeOpenSearch::managed(data_dir).session_start_command());
        }
        None => {}
    }
    if commands.is_empty() {
        return;
    }
    println!(
        "  {} {}",
        Brand::warning().apply_to("!"),
        Brand::dim().apply_to("Services were started for this session only - after a reboot run:"),
    );
    for command in commands {
        println!("    {}", style(command).bold());
    }
}

/// The engine recorded at install time, else the one this host offers.
fn session_engine(recorded: Option<&str>) -> &str {
    match recorded {
        Some(engine) => engine,
        None => detect_container_engine().unwrap_or("podman"),
    }
}

/// Database, search, and storage choices, plus the mmap advice.
fn print_services(manifest: &Manifest) {
    let dim = Brand::dim();
    let engine = |e: Option<&str>| e.unwrap_or("unknown engine").to_string();
    let postgres = match manifest.postgres.managed_runtime() {
        Some(ManagedRuntime::Container) => {
            format!(
                "container ({})",
                engine(manifest.postgres.engine.as_deref())
            )
        }
        Some(_) => "native".to_string(),
        None => format!("existing ({})", manifest.postgres.url),
    };
    let search = match manifest.search.managed_runtime() {
        Some(ManagedRuntime::Container) => {
            format!(
                "OpenSearch, container ({})",
                engine(manifest.search.engine.as_deref())
            )
        }
        Some(_) => "OpenSearch, native".to_string(),
        None if manifest.search.strategy == "existing" => format!(
            "OpenSearch, existing ({})",
            manifest.search.url.as_deref().unwrap_or_default()
        ),
        None => "PostgreSQL (built-in)".to_string(),
    };
    let storage = match manifest.storage.backend.as_str() {
        "s3" => format!(
            "S3 ({})",
            manifest.storage.bucket.as_deref().unwrap_or_default()
        ),
        _ => "local disk".to_string(),
    };
    println!();
    for (label, value) in [
        ("PostgreSQL", postgres),
        ("Search", search),
        ("Storage", storage),
    ] {
        println!("  {}  {value}", dim.apply_to(format!("{label:<10}")));
    }
    if manifest.search.managed_runtime().is_some() && !manifest.search.allow_mmap {
        println!(
            "  {} {}",
            Brand::warning().apply_to("!"),
            dim.apply_to(format!(
                "OpenSearch runs without mmap: raise vm.max_map_count to 262144, then run {}",
                style("malbox daemon upgrade --reconfigure").bold()
            )),
        );
    }
}

/// Whether systemd lingering is enabled for the current user, i.e. whether
/// user services keep running without an active session.
fn linger_enabled() -> Option<bool> {
    let user = std::env::var("USER").ok()?;
    let output = std::process::Command::new("loginctl")
        .args(["show-user", &user, "--property=Linger"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim() == "Linger=yes")
}
