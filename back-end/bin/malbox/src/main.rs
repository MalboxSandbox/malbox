//! `malbox` command-line client: talks to the malbox daemon API and manages local installs.
#![expect(
    clippy::print_stdout,
    reason = "CLI writes user-facing output to stdout"
)]
#![expect(clippy::print_stderr, reason = "CLI writes diagnostics to stderr")]

use crate::api::ApiClient;
use crate::context::Context;
use clap::Parser;
use color_eyre::Result;
use malbox_config::cli::ApiUrlSource;
use malbox_utils::telemetry::init_tracing;
use tracing::level_filters::LevelFilter;

mod api;
mod command;
mod commands;
mod context;
mod error;
mod output;
mod types;
mod utils;
use commands::{Cli, Command};

#[tokio::main]
async fn main() -> Result<()> {
    color_eyre::install()?;

    let cli = Cli::parse();

    let log_level = if cli.verbose {
        LevelFilter::DEBUG
    } else {
        LevelFilter::WARN
    };
    init_tracing(log_level);

    // The client CLI only needs the API endpoint; the daemon config is not
    // loaded so the CLI works on machines that only talk to a remote daemon.
    let cli_config =
        malbox_config::cli::load_cli_config().map_err(|e| color_eyre::eyre::eyre!("{}", e))?;
    let (api_url, url_source) = match cli.api_url.as_deref() {
        Some(url) => (url, ApiUrlSource::Override),
        None => (cli_config.api.url.as_str(), ApiUrlSource::ConfigFile),
    };
    // Token errors are reported by the first API request, so commands that never
    // talk to the daemon still run with a broken token setup.
    let api_token = malbox_config::cli::load_api_token(&cli_config, url_source);

    let ctx = Context {
        api: ApiClient::new(api_url, api_token).map_err(|e| color_eyre::eyre::eyre!("{}", e))?,
        format: cli.format.clone(),
        yes: cli.yes,
    };

    cli.execute(&ctx)
        .await
        .map_err(|e| color_eyre::eyre::eyre!("{}", e))
}
