//! Command-line protocol of a guest launch helper.
//!
//! | Invocation | stdout (one JSON line) |
//! |---|---|
//! | `launch --spec <file>` | `{"pid":N,"suspended":bool}` |
//! | `resume --pid N` | none |
//! | `wait --pid N --timeout-ms M` | `{"exited":bool,"exit_code":N\|null}` |
//! | `kill --pid N` | none |
//!
//! Exit code 0 on success, 1 with the error on stderr, 2 with the usage on
//! stderr for an unknown subcommand or a missing flag. The stock
//! `malbox-launch` binary and helpers shipped by plugins speak the same
//! protocol. A plugin helper passes its own creator to [`run`]: `run`
//! interprets the spec with [`platform::prepare`] itself, so the creator
//! only decides how the prepared process is created.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use crate::{LaunchError, LaunchOutcome, LaunchSpec, PreparedLaunch, platform};

#[cfg(not(feature = "quiet"))]
const USAGE: &str = "usage: malbox-launch launch --spec <file>
       malbox-launch resume --pid <pid>
       malbox-launch wait --pid <pid> --timeout-ms <millis>
       malbox-launch kill --pid <pid>";
/// Quiet builds carry no usage text.
#[cfg(feature = "quiet")]
const USAGE: &str = "";

/// Exit code for a failed operation.
const EXIT_FAILED: i32 = 1;
/// Exit code for a malformed command line.
const EXIT_USAGE: i32 = 2;

enum Command {
    Launch { spec: PathBuf },
    Resume { pid: u32 },
    Wait { pid: u32, timeout: Duration },
    Kill { pid: u32 },
}

/// The value following `flag` in `flags`.
fn value<'a>(flags: &'a [String], flag: &str) -> Option<&'a str> {
    let at = flags.iter().position(|a| a == flag)?;
    flags.get(at + 1).map(String::as_str)
}

fn parse(args: &[String]) -> Option<Command> {
    let (name, flags) = args.split_first()?;
    let pid = || value(flags, "--pid")?.parse::<u32>().ok();
    match name.as_str() {
        "launch" => Some(Command::Launch {
            spec: PathBuf::from(value(flags, "--spec")?),
        }),
        "resume" => Some(Command::Resume { pid: pid()? }),
        "wait" => Some(Command::Wait {
            pid: pid()?,
            timeout: Duration::from_millis(value(flags, "--timeout-ms")?.parse().ok()?),
        }),
        "kill" => Some(Command::Kill { pid: pid()? }),
        _ => None,
    }
}

fn json_line<T: serde::Serialize>(value: &T) -> Result<Option<String>, LaunchError> {
    serde_json::to_string(value)
        .map(Some)
        .map_err(|e| LaunchError::Invalid(format!("failed to encode the result: {e}")))
}

fn execute(
    command: Command,
    create: impl FnOnce(&PreparedLaunch) -> Result<LaunchOutcome, LaunchError>,
) -> Result<Option<String>, LaunchError> {
    match command {
        Command::Launch { spec } => {
            let spec: LaunchSpec = serde_json::from_slice(&std::fs::read(&spec)?)
                .map_err(|e| LaunchError::Invalid(format!("invalid launch spec: {e}")))?;
            json_line(&create(&platform::prepare(&spec)?)?)
        }
        Command::Resume { pid } => platform::resume(pid).map(|()| None),
        Command::Wait { pid, timeout } => json_line(&platform::wait(pid, timeout)?),
        Command::Kill { pid } => platform::kill(pid).map(|()| None),
    }
}

/// Run one helper invocation with `args` (without the program name) and
/// return the process exit code. For the `launch` subcommand the spec is
/// prepared with [`platform::prepare`] and handed to `create`
/// ([`platform::create`] in the stock helper); the other subcommands use
/// [`platform`].
pub fn run(
    args: impl Iterator<Item = String>,
    create: impl FnOnce(&PreparedLaunch) -> Result<LaunchOutcome, LaunchError>,
) -> i32 {
    let args: Vec<String> = args.collect();
    let Some(command) = parse(&args) else {
        // Nothing useful can be done when stderr is closed; quiet builds
        // write nothing at all.
        if !USAGE.is_empty() {
            let _ = writeln!(std::io::stderr(), "{USAGE}");
        }
        return EXIT_USAGE;
    };
    match execute(command, create) {
        Ok(line) => {
            if let Some(line) = line {
                let _ = writeln!(std::io::stdout(), "{line}");
            }
            0
        }
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "{e}");
            EXIT_FAILED
        }
    }
}
