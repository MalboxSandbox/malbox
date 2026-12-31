use crate::api::status_error;
use crate::commands::Command;
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::utils::input::read_input;
use clap::{Parser, ValueEnum};
use reqwest::Method;
use reqwest::header::CONTENT_TYPE;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

/// Send a raw API request.
#[derive(Parser)]
#[command(
    long_about = "Send a raw API request with the CLI's credential and print the response body.\n\n\
                  The exit code tells errors apart as for every other command.",
    after_help = "Examples:\n  \
                  malbox api /v1/tasks/count\n  \
                  malbox api POST /v1/tasks/7/cancel\n  \
                  malbox api PATCH /v1/tasks/7 --data '{\"visibility\":\"instance\"}'\n  \
                  malbox api '/v1/events?task_id=7'\n\n\
                  API reference: https://docs.malbox.app/reference/api/overview"
)]
pub(crate) struct ApiCommand {
    /// GET, POST, PUT, PATCH or DELETE (default: GET, or POST with --data)
    #[arg(value_name = "METHOD")]
    first: String,
    /// Path with its query, such as /v1/tasks?limit=5
    #[arg(value_name = "PATH")]
    second: Option<String>,
    /// JSON body
    #[arg(short, long, value_name = "JSON", conflicts_with = "input")]
    data: Option<String>,
    /// File holding the JSON body; - reads stdin
    #[arg(long, value_name = "FILE")]
    input: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Verb {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl From<Verb> for Method {
    fn from(verb: Verb) -> Self {
        match verb {
            Verb::Get => Self::GET,
            Verb::Post => Self::POST,
            Verb::Put => Self::PUT,
            Verb::Patch => Self::PATCH,
            Verb::Delete => Self::DELETE,
        }
    }
}

impl Command for ApiCommand {
    async fn execute(self, ctx: &Context) -> Result<()> {
        let body = match (self.data, self.input) {
            (Some(data), _) => Some(data.into_bytes()),
            (None, Some(path)) => Some(read_input(&path)?.into_bytes()),
            (None, None) => None,
        };
        let (method, path) = match self.second {
            Some(path) => {
                let verb = Verb::from_str(&self.first, true).map_err(|_| {
                    CliError::InvalidArgument(format!("'{}' is not an HTTP method", self.first))
                })?;
                (verb.into(), path)
            }
            None if body.is_some() => (Method::POST, self.first),
            None => (Method::GET, self.first),
        };

        let mut response = ctx.api.raw(method, &path, body).await?;
        let status = response.status();
        let json = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/json"));
        if !status.is_success() {
            let body = response.text().await?;
            println!("{body}");
            return Err(status_error(status, &body));
        }
        let mut stdout = std::io::stdout();
        if json && stdout.is_terminal() {
            let value: serde_json::Value = response.json().await?;
            println!("{value:#}");
            return Ok(());
        }
        // Chunk by chunk, so event streams appear as they arrive.
        while let Some(chunk) = response.chunk().await? {
            stdout.write_all(&chunk)?;
            stdout.flush()?;
        }
        Ok(())
    }
}
