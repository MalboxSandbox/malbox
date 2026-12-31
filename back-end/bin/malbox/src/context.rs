//! Global state shared by all CLI commands during one invocation.

use crate::api::ApiClient;
use crate::error::{CliError, Result};
use crate::output::format;
use crate::output::text::view;
use crate::types::OutputFormat;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::io::IsTerminal;

/// Shared command context.
///
/// Deliberately does not carry the daemon configuration: commands that need
/// it load it lazily via `malbox_config::load_config()`, so first-run
/// commands (`install`, `config init`, completions) work before any
/// configuration exists.
#[derive(Debug)]
pub(crate) struct Context {
    /// Client for the malbox daemon HTTP API.
    pub api: ApiClient,
    /// Output format selected with the global `--format` flag.
    pub format: OutputFormat,
    /// Whether confirmation prompts should be answered "yes" automatically.
    pub yes: bool,
}

impl Context {
    /// Whether the command prints JSON.
    pub(crate) fn json(&self) -> bool {
        matches!(self.format, OutputFormat::Json)
    }

    /// Prints `value` as sent with `--format json`; otherwise hands its
    /// terminal-safe view to `text`.
    pub(crate) fn render<T: DeserializeOwned>(
        &self,
        value: &Value,
        text: impl FnOnce(T),
    ) -> Result<()> {
        if self.json() {
            return print_json(value);
        }
        text(view(value)?);
        Ok(())
    }

    /// Reports a finished action: on stdout, or on stderr with
    /// `--format json`, where stdout only carries data.
    pub(crate) fn done(&self, message: impl std::fmt::Display) {
        if self.json() {
            format::note(message);
        } else {
            format::success(message);
        }
    }

    /// Asks `question`; `-y` answers it.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Declined`] when the user says no and
    /// [`CliError::NeedsConfirmation`] when there is nobody to ask, so a
    /// script never deletes anything it did not confirm.
    pub(crate) fn confirm(&self, question: &str) -> Result<()> {
        if self.yes {
            return Ok(());
        }
        if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
            return Err(CliError::NeedsConfirmation(question.to_owned()));
        }
        let confirmed = dialoguer::Confirm::with_theme(&format::malbox_theme())
            .with_prompt(question)
            .default(false)
            .interact()?;
        if confirmed {
            Ok(())
        } else {
            Err(CliError::Declined)
        }
    }
}

/// Prints `value` as indented JSON.
pub(crate) fn print_json(value: &impl Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
