//! Secret files referenced from the daemon config (never stored inline).

use malbox_cli_common::error::{CliError, Result};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Write `value` to `<install config dir>/secrets/<name>` (mode 0600, directory
/// 0700), atomically replacing any existing file, and return its path.
pub(crate) fn write_secret(name: &str, value: &str) -> Result<PathBuf> {
    StagedSecret::stage(name, value)?.commit()
}

/// A secret written to `<name>.new` next to its live file, so it can be used
/// (e.g. in a connection test) before replacing the live secret.
///
/// [`StagedSecret::commit`] atomically renames it over the live file; dropping
/// it uncommitted removes the staged file.
pub(crate) struct StagedSecret {
    staged: PathBuf,
    live: PathBuf,
}

impl StagedSecret {
    /// Write `value` to `<install config dir>/secrets/<name>.new` (mode 0600,
    /// directory 0700).
    pub(crate) fn stage(name: &str, value: &str) -> Result<Self> {
        let dir = malbox_installer::install_config_dir()
            .map_err(|e| CliError::CommandFailed(e.to_string()))?
            .join("secrets");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        // `mode` applies only on creation; tighten pre-existing entries too.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        let secret = Self {
            staged: dir.join(format!("{name}.new")),
            live: dir.join(name),
        };
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&secret.staged)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(value.as_bytes())?;
        file.sync_all()?;
        Ok(secret)
    }

    /// Path of the staged (not yet live) file.
    pub(crate) fn path(&self) -> &Path {
        &self.staged
    }

    /// Atomically replace the live secret with the staged one and return the
    /// live path.
    pub(crate) fn commit(mut self) -> Result<PathBuf> {
        std::fs::rename(&self.staged, &self.live)?;
        // Nothing is left at the staged path, so `Drop` has nothing to remove.
        Ok(std::mem::take(&mut self.live))
    }
}

impl Drop for StagedSecret {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.staged);
    }
}
