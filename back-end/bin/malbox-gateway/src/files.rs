//! Files operators put in the gateway's directories.

use std::path::Path;

use tokio::io::AsyncWriteExt;

use crate::Fault;

/// Whether `name` is a plain file name that stays in its directory.
#[must_use]
pub fn is_plain(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

/// Write `text` to `path`, readable only by the gateway's user.
///
/// # Errors
///
/// Fails when the file cannot be created or written.
pub async fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .await?;
    file.write_all(text.as_bytes()).await?;
    file.flush().await
}

/// Read text file `name` in `dir`.
///
/// # Errors
///
/// [`Fault::Invalid`] naming the file when it is not a plain file name or
/// cannot be read.
pub async fn read(dir: &Path, name: &str) -> Result<String, Fault> {
    if !is_plain(name) {
        return Err(Fault::Invalid(format!("'{name}' is not a file name")));
    }
    let path = dir.join(name);
    tokio::fs::read_to_string(&path)
        .await
        .map_err(|e| Fault::Invalid(format!("cannot read {}: {e}", path.display())))
}
