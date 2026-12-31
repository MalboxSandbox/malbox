//! `malbox` command-line client: talks to the malbox daemon API and manages local installs.
#![expect(
    clippy::print_stdout,
    reason = "CLI writes user-facing output to stdout"
)]
#![expect(clippy::print_stderr, reason = "CLI writes diagnostics to stderr")]

use crate::api::ApiClient;
use crate::context::Context;
use crate::error::{CliError, Result};
use clap::FromArgMatches;
use malbox_config::cli::ApiUrlSource;
use malbox_utils::telemetry::init_cli_tracing;
use std::process::ExitCode;
use tracing::level_filters::LevelFilter;

mod api;
mod command;
mod commands;
mod context;
mod error;
mod output;
mod tui;
mod types;
mod utils;
use commands::{Cli, Command};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::from_arg_matches(&commands::cli().get_matches()).unwrap_or_else(|e| e.exit());
    init_cli_tracing(if cli.verbose {
        LevelFilter::DEBUG
    } else {
        LevelFilter::WARN
    });

    let local_hint = cli.command.local_hint();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let mut hints = error.hints().to_vec();
            if matches!(error, CliError::Unreachable { .. }) {
                hints.extend(local_hint);
            }
            output::format::error(&error.to_string(), &hints);
            ExitCode::from(error.exit_code())
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    // The client CLI only needs the API endpoint; the daemon config is not
    // loaded so the CLI works on machines that only talk to a remote daemon.
    let cli_config = malbox_config::cli::load_cli_config()?;
    let (api_url, url_source) = match cli.api_url.as_deref() {
        Some(url) => (url, ApiUrlSource::Override),
        None => (cli_config.api.url.as_str(), ApiUrlSource::ConfigFile),
    };
    // Token errors are reported by the first API request, so commands that never
    // talk to the daemon still run with a broken token setup.
    let api_token = malbox_config::cli::load_api_token(&cli_config, url_source);

    let ctx = Context {
        api: ApiClient::new(api_url, api_token)?,
        format: cli.format(),
        yes: cli.yes,
    };
    cli.execute(&ctx).await
}
