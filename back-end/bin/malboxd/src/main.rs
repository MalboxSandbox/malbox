//! `malboxd`: the malbox analysis daemon entry point.

use std::process::ExitCode;

use clap::Parser;
use color_eyre::Result;
use malbox_utils::telemetry::{init_tracing, parse_log_level};
use tokio_util::sync::CancellationToken;
use tracing::level_filters::LevelFilter;

/// Malbox analysis daemon.
#[derive(Parser)]
#[command(name = "malboxd", about = "Malbox analysis daemon")]
struct Args {
    /// Log level (error | warn | info | debug | trace). Overridden by `RUST_LOG`.
    #[arg(long, default_value = "info", value_parser = parse_log_level)]
    log_level: LevelFilter,
}

fn main() -> Result<ExitCode> {
    // The daemon starts itself as its scan workers. Ahead of everything else:
    // a worker's stdout carries its replies, and must carry no logs.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == malbox_hunt::WORKER_ARG)
    {
        return Ok(malbox_hunt::worker_main());
    }

    color_eyre::install()?;

    let args = Args::parse();
    init_tracing(args.log_level);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        let config = malbox_config::load_config().await.map_err(|e| match e {
            malbox_config::ConfigError::NotFound => color_eyre::eyre::eyre!(
                "no configuration found - run `malbox daemon install` (or `malbox daemon config init`) first"
            ),
            e => color_eyre::eyre::eyre!("{}", e),
        })?;

        let shutdown_token = CancellationToken::new();

        malboxd::run(config, shutdown_token)
            .await
            .map_err(|e| color_eyre::eyre::eyre!("{}", e))
    })?;
    Ok(ExitCode::SUCCESS)
}
