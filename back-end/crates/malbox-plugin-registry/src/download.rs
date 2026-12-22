use crate::catalog::AssetRecord;
use crate::error::{RegistryError, Result};
use crate::target::Target;
use malbox_installer::progress::ProgressObserver;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

/// Progress label of archive downloads.
const LABEL: &str = "plugin archive";

/// A release archive pinned by size and SHA-256.
#[derive(Debug, Clone)]
pub struct PinnedAsset {
    /// What the archive runs on.
    pub target: Target,
    /// Where the archive is downloaded from.
    pub url: String,
    /// Expected SHA-256, 64 lowercase hex digits.
    pub sha256: String,
    /// Expected size in bytes.
    pub size: u64,
}

impl From<&AssetRecord> for PinnedAsset {
    fn from(asset: &AssetRecord) -> Self {
        Self {
            target: asset.target,
            url: asset.url.clone(),
            sha256: asset.sha256.clone(),
            size: asset.size,
        }
    }
}

/// Whether an asset may be read from a `file://` URL. Only registries that
/// are themselves local directories may point at local files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileUrls {
    Allow,
    Refuse,
}

/// SHA-256 of `bytes` as lowercase hex.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent("malbox-plugin-registry")
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .build()?)
}

/// The error for `source` holding more than the asset's pinned size.
fn oversized(asset: &PinnedAsset, source: &str) -> RegistryError {
    RegistryError::ChecksumMismatch(format!(
        "{source}: larger than the pinned {} bytes of {}",
        asset.size, asset.url
    ))
}

/// GET `url`, refusing more than `limit` bytes with `too_large`; `None` on
/// 404. Progress is reported under `label`.
async fn http_get(
    client: &reqwest::Client,
    url: &str,
    limit: u64,
    label: &str,
    observer: &dyn ProgressObserver,
    too_large: impl Fn() -> RegistryError,
) -> Result<Option<Vec<u8>>> {
    let response = client.get(url).send().await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let mut response = response.error_for_status()?;
    let total = response.content_length();
    if total.is_some_and(|total| total > limit) {
        return Err(too_large());
    }
    // The announced length is the server's claim: never preallocate past it or the limit.
    let capacity = total.unwrap_or(0).min(limit);
    let mut bytes = Vec::with_capacity(usize::try_from(capacity).unwrap_or(0));
    let mut done = 0u64;
    while let Some(chunk) = response.chunk().await? {
        done = done.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if done > limit {
            return Err(too_large());
        }
        bytes.extend_from_slice(&chunk);
        observer.download_progress(done, total, label);
    }
    Ok(Some(bytes))
}

/// Download `url` (`https://`, or `file://` for local builds), refusing more
/// than `limit` bytes, and check it against `sha256`. Progress is reported
/// under `label`.
///
/// # Errors
///
/// [`RegistryError::ChecksumMismatch`] when the content is larger than
/// `limit` or its hash differs, [`RegistryError::AssetNotFound`] on 404,
/// [`RegistryError::InvalidMetadata`] for another URL scheme, and network or
/// I/O errors.
pub(crate) async fn fetch_hashed(
    url: &str,
    sha256: &str,
    limit: u64,
    label: &str,
    observer: &dyn ProgressObserver,
) -> Result<Vec<u8>> {
    let too_large = || RegistryError::ChecksumMismatch(format!("{url}: larger than {limit} bytes"));
    let bytes = if url.starts_with("https://") {
        http_get(&http_client()?, url, limit, label, observer, too_large)
            .await?
            .ok_or_else(|| RegistryError::AssetNotFound(url.to_string()))?
    } else if url.starts_with("file://") {
        let path = reqwest::Url::parse(url)
            .ok()
            .and_then(|parsed| parsed.to_file_path().ok())
            .ok_or_else(|| RegistryError::InvalidMetadata {
                what: format!("URL {url}"),
                reason: "not a valid file:// URL".to_string(),
            })?;
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .and_then(|file| file.take(limit.saturating_add(1)).read_to_end(&mut bytes))
            .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
            return Err(too_large());
        }
        bytes
    } else {
        return Err(RegistryError::InvalidMetadata {
            what: format!("URL {url}"),
            reason: "only https:// and file:// URLs are accepted".to_string(),
        });
    };
    let actual = sha256_hex(&bytes);
    if actual != sha256 {
        return Err(RegistryError::ChecksumMismatch(format!(
            "{url}: expected sha256 {sha256}, got {actual}"
        )));
    }
    Ok(bytes)
}

/// Read `path`, refusing more than `asset.size` bytes; `None` when it does
/// not exist.
fn read_bounded(path: &Path, asset: &PinnedAsset) -> Result<Option<Vec<u8>>> {
    let with_path =
        |e: std::io::Error| std::io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(with_path(e).into()),
    };
    // One byte past the pinned size is enough to tell the file is too large.
    let mut bytes = Vec::new();
    file.take(asset.size.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(with_path)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > asset.size {
        return Err(oversized(asset, &path.display().to_string()));
    }
    Ok(Some(bytes))
}

/// Check `bytes` against the asset's pinned size and SHA-256.
fn verify(asset: &PinnedAsset, bytes: &[u8]) -> Result<()> {
    let actual = sha256_hex(bytes);
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if size == asset.size && actual == asset.sha256 {
        return Ok(());
    }
    Err(RegistryError::ChecksumMismatch(format!(
        "{}: expected sha256 {} ({} bytes), got {actual} ({size} bytes)",
        asset.url, asset.sha256, asset.size
    )))
}

/// Download `asset` and check it against its pinned size and SHA-256.
///
/// `mirror` (a directory or an `http(s)` base URL holding archives named by
/// their SHA-256) is tried first; an archive it does not hold is fetched from
/// the asset's own URL, which must be `https://`, or `file://` when
/// `file_urls` allows it. No credentials are sent.
pub(crate) async fn fetch_pinned(
    asset: &PinnedAsset,
    mirror: Option<&str>,
    file_urls: FileUrls,
    observer: &dyn ProgressObserver,
) -> Result<Vec<u8>> {
    let invalid = |reason: String| RegistryError::InvalidMetadata {
        what: format!("asset URL {}", asset.url),
        reason,
    };
    let mirrored = match mirror {
        Some(mirror) if mirror.starts_with("http") => {
            let url = format!("{}/{}", mirror.trim_end_matches('/'), asset.sha256);
            http_get(&http_client()?, &url, asset.size, LABEL, observer, || {
                oversized(asset, &url)
            })
            .await?
        }
        Some(mirror) => read_bounded(&Path::new(mirror).join(&asset.sha256), asset)?,
        None => None,
    };
    let bytes = if let Some(bytes) = mirrored {
        bytes
    } else if asset.url.starts_with("https://") {
        http_get(
            &http_client()?,
            &asset.url,
            asset.size,
            LABEL,
            observer,
            || oversized(asset, &asset.url),
        )
        .await?
        .ok_or_else(|| RegistryError::AssetNotFound(asset.url.clone()))?
    } else if asset.url.starts_with("file://") {
        if file_urls == FileUrls::Refuse {
            return Err(invalid(
                "file:// assets are only accepted from registries that are local directories"
                    .to_string(),
            ));
        }
        let path = reqwest::Url::parse(&asset.url)
            .ok()
            .and_then(|url| url.to_file_path().ok())
            .ok_or_else(|| invalid("not a valid file:// URL".to_string()))?;
        read_bounded(&path, asset)?
            .ok_or_else(|| invalid(format!("{} does not exist", path.display())))?
    } else {
        return Err(invalid("only https:// URLs are accepted".to_string()));
    };
    verify(asset, &bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_installer::NullObserver;

    fn asset_for(path: &Path, bytes: &[u8]) -> PinnedAsset {
        PinnedAsset {
            target: Target::Any,
            url: format!("file://{}", path.display()),
            sha256: sha256_hex(bytes),
            size: u64::try_from(bytes.len()).expect("small"),
        }
    }

    #[tokio::test]
    async fn a_file_larger_than_its_pinned_size_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("a.tar.gz");
        std::fs::write(&path, b"archive").expect("write");
        let asset = asset_for(&path, b"archive");
        let fetched = fetch_pinned(&asset, None, FileUrls::Allow, &NullObserver).await;
        assert_eq!(fetched.expect("exact size is accepted"), b"archive");

        std::fs::write(&path, b"archive plus a much longer tail").expect("write");
        let err = fetch_pinned(&asset, None, FileUrls::Allow, &NullObserver)
            .await
            .expect_err("oversized file is refused");
        assert!(
            matches!(&err, RegistryError::ChecksumMismatch(m) if m.contains("larger than the pinned 7 bytes")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_oversized_mirror_copy_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("a.tar.gz");
        std::fs::write(&path, b"archive").expect("write");
        let asset = asset_for(&path, b"archive");
        let mirror = tmp.path().join("mirror");
        std::fs::create_dir(&mirror).expect("mkdir");
        std::fs::write(mirror.join(&asset.sha256), vec![0u8; 4096]).expect("write");
        let err = fetch_pinned(
            &asset,
            Some(&mirror.to_string_lossy()),
            FileUrls::Allow,
            &NullObserver,
        )
        .await
        .expect_err("oversized mirror copy is refused");
        assert!(matches!(err, RegistryError::ChecksumMismatch(_)), "{err}");
    }
}
