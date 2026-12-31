//! Writing downloaded files without letting them reach the terminal.

use crate::error::{CliError, Result};
use crate::output::text::bytes;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

/// How downloaded content may be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentKind {
    /// Indented on a terminal.
    Json,
    /// Printed as is.
    Text,
    /// Never printed to a terminal.
    Binary,
}

/// Writes `content` to the file `path`, which must not exist yet, so a name
/// taken from a sample never replaces a file.
pub(crate) fn save_new(path: PathBuf, content: &[u8]) -> Result<PathBuf> {
    let saved = std::fs::File::create_new(&path).and_then(|mut file| file.write_all(content));
    match saved {
        Ok(()) => Ok(path),
        Err(source) => Err(CliError::File {
            path: path.display().to_string(),
            source,
        }),
    }
}

/// Writes `content` to `out`, or to stdout: raw when piped, readable on a
/// terminal, and refused there when binary.
pub(crate) fn write_content(content: &[u8], kind: ContentKind, out: Option<&Path>) -> Result<()> {
    if let Some(path) = out {
        return std::fs::write(path, content).map_err(|source| CliError::File {
            path: path.display().to_string(),
            source,
        });
    }
    let mut stdout = std::io::stdout().lock();
    if !stdout.is_terminal() {
        return Ok(stdout.write_all(content)?);
    }
    if kind == ContentKind::Json
        && let Ok(value) = serde_json::from_slice::<serde_json::Value>(content)
    {
        return Ok(writeln!(stdout, "{value:#}")?);
    }
    if kind == ContentKind::Binary {
        return Err(CliError::InvalidArgument(format!(
            "{} of binary data: save it with --output <FILE>, or pipe it",
            bytes(i64::try_from(content.len()).unwrap_or(i64::MAX))
        )));
    }
    let text = String::from_utf8_lossy(content);
    Ok(writeln!(stdout, "{}", crate::output::text::clean(&text))?)
}
