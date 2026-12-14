use crate::error::Result;
use crate::lockfile::Lockfile;
use std::fs::{File, TryLockError};
use std::path::Path;

/// Exclusive hold on a plugins directory and its lockfile, released on drop.
///
/// Install, update and remove do not take it themselves: whoever runs one of
/// them (a CLI command, a daemon operation) holds it for the whole operation.
#[derive(Debug)]
pub struct InstallLock(File);

impl Drop for InstallLock {
    fn drop(&mut self) {
        // Closing the file releases the lock as well; nothing to report.
        let _ = self.0.unlock();
    }
}

/// Open the guard file next to the lockfile of `plugins_dir`.
fn guard_file(plugins_dir: &Path) -> Result<File> {
    let path = Lockfile::lockfile_path(plugins_dir).with_file_name("plugins.lock.guard");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    Ok(File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)?)
}

/// Take the install lock of `plugins_dir`, waiting for its current holder.
///
/// # Errors
///
/// Returns [`RegistryError::Io`](crate::RegistryError::Io) when the guard
/// file cannot be created or locked.
pub fn acquire(plugins_dir: &Path) -> Result<InstallLock> {
    let file = guard_file(plugins_dir)?;
    file.lock()?;
    Ok(InstallLock(file))
}

/// Take the install lock of `plugins_dir` if nobody holds it.
///
/// # Errors
///
/// Returns [`RegistryError::Io`](crate::RegistryError::Io) when the guard
/// file cannot be created or locked.
pub fn try_acquire(plugins_dir: &Path) -> Result<Option<InstallLock>> {
    let file = guard_file(plugins_dir)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(InstallLock(file))),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}
