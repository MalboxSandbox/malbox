//! Content-addressed datasets: `<data_dir>/data/<sha256>/`, shared by every
//! tool and plugin instance.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use malbox_plugin_core::data::{DatasetArchive, DatasetConfig};
use sha2::{Digest, Sha256};

/// Largest dataset download accepted, in bytes.
const MAX_DATASET_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// The directory of dataset `name`, downloading it with `fetch` unless a
/// previous run already installed it.
pub(crate) async fn ensure<F, Fut>(
    data_dir: &Path,
    name: &str,
    dataset: &DatasetConfig,
    fetch: F,
) -> Result<PathBuf, String>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
{
    let root = data_dir.join("data");
    let dest = root.join(&dataset.sha256);
    if dest.is_dir() {
        return Ok(dest);
    }
    std::fs::create_dir_all(&root).map_err(|e| format!("{}: {e}", root.display()))?;
    let bytes = fetch(dataset.url.clone()).await?;
    let (name, dataset) = (name.to_owned(), dataset.clone());
    tokio::task::spawn_blocking(move || install(&bytes, &name, &dataset, &root))
        .await
        .map_err(|e| format!("dataset install failed: {e}"))?
}

/// Download `url`, refusing more than [`MAX_DATASET_BYTES`].
pub(crate) async fn fetch(url: String) -> Result<Vec<u8>, String> {
    let failed = |e: reqwest::Error| format!("cannot download {url}: {e}");
    let mut response = reqwest::get(&url)
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(failed)?;
    let too_large = || format!("cannot download {url}: larger than {MAX_DATASET_BYTES} bytes");
    if response
        .content_length()
        .is_some_and(|len| len > MAX_DATASET_BYTES)
    {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(failed)? {
        bytes.extend_from_slice(&chunk);
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_DATASET_BYTES {
            return Err(too_large());
        }
    }
    Ok(bytes)
}

/// Verify `bytes` against `dataset` and unpack them to `<root>/<sha256>`,
/// atomically: another instance installing the same dataset concurrently
/// wins or loses the final rename, never mixes files.
pub(crate) fn install(
    bytes: &[u8],
    name: &str,
    dataset: &DatasetConfig,
    root: &Path,
) -> Result<PathBuf, String> {
    let actual = hex::encode(Sha256::digest(bytes));
    if actual != dataset.sha256 {
        return Err(format!(
            "dataset '{name}': checksum mismatch (expected {}, got {actual})",
            dataset.sha256
        ));
    }
    let dest = root.join(&dataset.sha256);
    let io = |e: std::io::Error| format!("dataset '{name}': {e}");
    let staging = tempfile::tempdir_in(root).map_err(io)?;
    let unpacked = match dataset.archive {
        DatasetArchive::TarGz => {
            tar::Archive::new(flate2::read::GzDecoder::new(bytes))
                .unpack(staging.path())
                .map_err(|e| format!("dataset '{name}': cannot unpack: {e}"))?;
            single_top_dir(staging.path())
                .map_err(io)?
                .unwrap_or_else(|| staging.path().to_path_buf())
        }
        DatasetArchive::None => {
            let file = url_file_name(&dataset.url).ok_or_else(|| {
                format!(
                    "dataset '{name}': cannot derive a file name from {}",
                    dataset.url
                )
            })?;
            std::fs::write(staging.path().join(file), bytes).map_err(io)?;
            staging.path().to_path_buf()
        }
    };
    std::fs::set_permissions(&unpacked, std::fs::Permissions::from_mode(0o755)).map_err(io)?;
    match std::fs::rename(&unpacked, &dest) {
        Ok(()) => Ok(dest),
        // Another instance installed it first.
        Err(_) if dest.is_dir() => Ok(dest),
        Err(e) => Err(io(e)),
    }
}

/// The only entry of `dir`, if it is a directory.
fn single_top_dir(dir: &Path) -> std::io::Result<Option<PathBuf>> {
    let mut entries = std::fs::read_dir(dir)?;
    let (Some(first), None) = (entries.next().transpose()?, entries.next()) else {
        return Ok(None);
    };
    Ok(first.file_type()?.is_dir().then(|| first.path()))
}

/// Last path segment of `url`, without query or fragment.
fn url_file_name(url: &str) -> Option<&str> {
    let path = url.split(['?', '#']).next()?;
    let name = path.rsplit('/').next()?;
    (!name.is_empty() && name != "." && name != "..").then_some(name)
}
