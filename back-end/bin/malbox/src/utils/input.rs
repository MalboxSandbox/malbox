//! Reading files named on the command line.

use crate::error::{CliError, Result};
use serde_json::Value;
use std::path::Path;

/// The text of `path`; `-` reads stdin.
pub(crate) fn read_input(path: &Path) -> Result<String> {
    if path.as_os_str() == "-" {
        return Ok(std::io::read_to_string(std::io::stdin())?);
    }
    std::fs::read_to_string(path).map_err(|source| CliError::File {
        path: path.display().to_string(),
        source,
    })
}

/// The JSON or YAML document in `path`; `-` reads stdin.
pub(crate) fn read_document(path: &Path) -> Result<Value> {
    // JSON is a subset of YAML.
    serde_yaml::from_str(&read_input(path)?).map_err(|e| {
        CliError::InvalidArgument(format!("{} is neither JSON nor YAML: {e}", path.display()))
    })
}
