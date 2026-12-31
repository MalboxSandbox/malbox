use crate::commands::Command;
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::format::{self, Tone};
use crate::output::table::Table;
use clap::Parser;
use malbox_installer::manifest::Manifest;
use serde::Serialize;

#[derive(Parser)]
#[command(about = "List providers enabled in the daemon config")]
pub(crate) struct ListCommand {}

#[derive(Serialize)]
struct Provider {
    name: String,
    default: bool,
    /// Whether the installed daemon was built with it; `None` when unknown.
    compiled: Option<bool>,
}

impl Command for ListCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let config = malbox_config::load_config().await.map_err(|e| match e {
            malbox_config::ConfigError::NotFound => CliError::CommandFailed(
                "no configuration found - run `malbox daemon install` (or `malbox daemon config init`) first"
                    .to_string(),
            ),
            e => CliError::CommandFailed(e.to_string()),
        })?;
        let features = Manifest::load(&Manifest::default_path())
            .map_or_default(|manifest| manifest.daemon.features);
        let default = config.providers.get_default();
        let providers: Vec<Provider> = config
            .providers
            .enabled
            .iter()
            .map(|name| Provider {
                name: name.clone(),
                default: default == Some(name.as_str()),
                compiled: (!features.is_empty())
                    .then(|| features.contains(&format!("provider-{name}"))),
            })
            .collect();
        if ctx.json() {
            return print_json(&providers);
        }

        if providers.is_empty() {
            format::empty_with_hint(
                "No providers enabled.",
                "malbox daemon provider install <name>",
            );
            return Ok(());
        }
        let mut table = Table::new(&["PROVIDER", "DEFAULT", "IN THE DAEMON"]);
        for p in &providers {
            table.row([
                p.name.clone(),
                if p.default { "yes" } else { "" }.into(),
                match p.compiled {
                    Some(true) => Tone::Good.label("built in"),
                    Some(false) => Tone::Bad.label("missing"),
                    None => Tone::Muted.label("unknown"),
                },
            ]);
        }
        table.print();
        if providers.iter().any(|p| p.compiled == Some(false)) {
            format::hint("malbox daemon provider rebuild");
        }
        Ok(())
    }
}
