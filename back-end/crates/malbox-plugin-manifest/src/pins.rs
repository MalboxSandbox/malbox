//! `malbox-pins.json`: the image digest and dataset hashes an install pinned.

use crate::error::ManifestError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// File name of the pins record inside the plugin directory.
pub const PINS_FILE: &str = "malbox-pins.json";

/// What an install pinned for a plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pins {
    /// Digest-pinned image reference, for plugins with `[package]`.
    #[serde(default)]
    pub image: Option<String>,
    /// SHA-256 of each installed dataset, keyed by dataset name.
    #[serde(default)]
    pub datasets: BTreeMap<String, String>,
}

/// Read the pins of the plugin in `plugin_dir`; no file means nothing pinned.
///
/// # Errors
///
/// Returns [`ManifestError::Pins`] if the file exists but cannot be read or
/// is not a valid pins record.
pub fn read_pins(plugin_dir: &Path) -> Result<Pins, ManifestError> {
    let path = plugin_dir.join(PINS_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Pins::default()),
        Err(e) => {
            return Err(ManifestError::Pins {
                path,
                reason: e.to_string(),
            });
        }
    };
    serde_json::from_str(&text).map_err(|e| ManifestError::Pins {
        path,
        reason: format!("malformed JSON: {e}"),
    })
}

/// Write `pins` into `plugin_dir` as pretty-printed JSON.
///
/// # Errors
///
/// Returns the I/O error if the file cannot be written.
pub fn write_pins(plugin_dir: &Path, pins: &Pins) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(pins).map_err(std::io::Error::other)?;
    std::fs::write(plugin_dir.join(PINS_FILE), json)
}

#[cfg(test)]
mod tests {
    use super::{PINS_FILE, Pins, read_pins, write_pins};
    use crate::error::ManifestError;

    #[test]
    fn missing_file_is_default_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_pins(dir.path()).unwrap(), Pins::default());
        let mut pins = Pins {
            image: Some("example.org/x@sha256:00".into()),
            ..Pins::default()
        };
        pins.datasets.insert("rules".into(), "ab".repeat(32));
        write_pins(dir.path(), &pins).unwrap();
        assert_eq!(read_pins(dir.path()).unwrap(), pins);
    }

    #[test]
    fn malformed_file_is_a_pins_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(PINS_FILE), "{").unwrap();
        let err = read_pins(dir.path()).unwrap_err();
        assert!(
            matches!(&err, ManifestError::Pins { path, reason }
                if path.ends_with(PINS_FILE) && reason.starts_with("malformed JSON: ")),
            "{err:?}"
        );
        assert!(err.to_string().contains("malbox-pins.json"), "{err}");
    }
}
