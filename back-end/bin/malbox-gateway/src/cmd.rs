//! Running `ip`, `nft` and the other tools the gateway drives.

use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// Time a command gets. The slowest are `curl`, which limits itself to less,
/// and `wg` resolving a name.
const TIMEOUT: Duration = Duration::from_secs(30);

/// A command that could not be run or reported failure.
#[derive(Debug, thiserror::Error)]
#[error("`{command}` failed: {detail}")]
pub struct CmdError {
    command: String,
    detail: String,
    timed_out: bool,
}

impl CmdError {
    /// What the command said, without the command itself.
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// Whether the command was killed because it took too long.
    pub fn timed_out(&self) -> bool {
        self.timed_out
    }
}

/// Run `program` with `args`, writing `stdin` to it, and return its output.
///
/// # Errors
///
/// Fails when the program cannot be started, exits with a failure or takes
/// longer than 30 seconds; the error holds the command and what it wrote to
/// standard error.
pub async fn run(program: &str, args: &[&str], stdin: Option<&str>) -> Result<String, CmdError> {
    let failed = |detail: String| CmdError {
        command: std::iter::once(program)
            .chain(args.iter().copied())
            .collect::<Vec<_>>()
            .join(" "),
        detail,
        timed_out: false,
    };
    let mut child = Command::new(program)
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| failed(e.to_string()))?;
    let finished = async {
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            // A program that fails early closes the pipe; its exit status says
            // why.
            let _ = pipe.write_all(text.as_bytes()).await;
        }
        child.wait_with_output().await
    };
    let output = tokio::time::timeout(TIMEOUT, finished)
        .await
        .map_err(|_| CmdError {
            timed_out: true,
            ..failed(format!("no result within {} s", TIMEOUT.as_secs()))
        })?
        .map_err(|e| failed(e.to_string()))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(failed(match stderr.trim() {
        "" => output.status.to_string(),
        text => text.to_string(),
    }))
}

/// Run a command given as one string of space-separated words.
///
/// # Errors
///
/// Fails like [`run`].
pub async fn words(command: &str) -> Result<String, CmdError> {
    let mut words = command.split_whitespace();
    let program = words.next().unwrap_or_default();
    let args: Vec<&str> = words.collect();
    run(program, &args, None).await
}
