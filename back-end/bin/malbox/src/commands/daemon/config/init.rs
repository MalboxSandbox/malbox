use crate::commands::Command;
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::output::format;
use clap::Parser;
use malbox_config::{Config, storage::PathConfig};
use std::path::{Path, PathBuf};

#[derive(Parser)]
pub(crate) struct InitArgs {
    /// Replace existing configuration files without asking
    #[arg(short, long)]
    force: bool,
    /// Path to write the configuration file (defaults to ~/.config/malbox/malbox.toml)
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
}

impl Command for InitArgs {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let paths = PathConfig::new()?;
        let output_path = self
            .output
            .unwrap_or_else(|| paths.config_dir.join("malbox.toml"));
        if !self.force
            && let Some(existing) = existing_config(&paths, &output_path)
        {
            ctx.confirm(&format!(
                "{} already exists. Write defaults to {}?",
                existing.display(),
                output_path.display()
            ))?;
        }

        let config = Config::with_defaults(paths);
        write(&output_path, &toml::to_string_pretty(&config)?).await?;
        ctx.done(format!(
            "Daemon configuration written to {}",
            output_path.display()
        ));

        let cli_config_path = config.paths.config_dir.join("cli.toml");
        if cli_config_path.exists() && !self.force {
            format::note(format!(
                "Kept the CLI configuration {} (--force replaces it)",
                cli_config_path.display()
            ));
        } else {
            let cli_config = malbox_config::CliConfig::default();
            write(&cli_config_path, &toml::to_string_pretty(&cli_config)?).await?;
            ctx.done(format!(
                "CLI configuration written to {}",
                cli_config_path.display()
            ));
        }
        Ok(())
    }
}

async fn write(path: &Path, content: &str) -> Result<()> {
    let written = async {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(path, content).await
    };
    written.await.map_err(|source| CliError::File {
        path: path.display().to_string(),
        source,
    })
}

/// The configuration a new one at `output` would replace or shadow.
fn existing_config(paths: &PathConfig, output: &Path) -> Option<PathBuf> {
    [
        output.to_path_buf(),
        paths.config_dir.join("malbox.toml"),
        PathBuf::from("/etc/malbox/malbox.toml"),
    ]
    .into_iter()
    .find(|path| path.exists())
}
