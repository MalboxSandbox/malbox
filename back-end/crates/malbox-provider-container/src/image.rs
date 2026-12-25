//! Loading `docker save` / OCI image archives into the engine.

use std::time::UNIX_EPOCH;

use bollard::query_parameters::TagImageOptions;
use sha2::{Digest, Sha256};
use tracing::info;

use crate::error::tolerate;
use crate::{BASE_REPO, ContainerError, ContainerProvider, NO_INSPECT_OPTIONS};

impl ContainerProvider {
    /// Ensure the archive at `path` is loaded and return its image reference.
    ///
    /// The reference tag is derived from the archive's canonical path, size
    /// and mtime, so an unchanged archive is loaded once and a replaced one
    /// is loaded again.
    pub(crate) async fn ensure_image(&self, path: &str) -> Result<String, ContainerError> {
        let _guard = self.image_lock.lock().await;
        let docker = self.docker().await?;

        let metadata = tokio::fs::metadata(path)
            .await
            .map_err(|_| ContainerError::Image(format!("image archive not found: {path}")))?;
        let canonical = tokio::fs::canonicalize(path).await?;
        let mtime = metadata
            .modified()?
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();

        let mut hasher = Sha256::new();
        hasher.update(canonical.as_os_str().as_encoded_bytes());
        hasher.update(metadata.len().to_le_bytes());
        hasher.update(mtime.as_secs().to_le_bytes());
        hasher.update(mtime.subsec_nanos().to_le_bytes());
        let tag = hex::encode(hasher.finalize())[..16].to_string();
        let reference = format!("{BASE_REPO}:{tag}");

        if tolerate(
            docker.inspect_image(&reference, NO_INSPECT_OPTIONS).await,
            &[404],
        )?
        .is_some()
        {
            return Ok(reference);
        }

        info!(archive = %path, %reference, "Loading image archive");
        let loaded =
            crate::engine::image::import_archive(docker, std::path::Path::new(path)).await?;
        docker
            .tag_image(
                &loaded,
                Some(TagImageOptions {
                    repo: Some(BASE_REPO.to_string()),
                    tag: Some(tag),
                }),
            )
            .await?;
        info!(%loaded, %reference, "Image archive loaded");
        Ok(reference)
    }
}
