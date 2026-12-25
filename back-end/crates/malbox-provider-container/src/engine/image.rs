//! Loading `docker save` / OCI image archives into the engine.

use std::path::Path;

use bollard::Docker;
use bollard::query_parameters::ImportImageOptions;
use futures::TryStreamExt;

use crate::NO_INSPECT_OPTIONS;
use crate::error::ContainerError;

/// Load the image archive at `path` and return the loaded image reference.
///
/// # Errors
///
/// Fails when the archive cannot be read, the engine rejects it, or it does
/// not contain exactly one image.
pub(crate) async fn import_archive(docker: &Docker, path: &Path) -> Result<String, ContainerError> {
    let file = tokio::fs::File::open(path).await?;
    let body = bollard::body_try_stream(tokio_util::io::ReaderStream::new(file));
    let mut events = docker.import_image(ImportImageOptions::default(), body, None);

    let mut lines = Vec::new();
    while let Some(event) = events.try_next().await? {
        if let Some(detail) = event.error_detail {
            return Err(ContainerError::Image(
                detail
                    .message
                    .unwrap_or_else(|| "image load failed".to_string()),
            ));
        }
        if let Some(line) = event.stream {
            lines.push(line);
        }
    }

    parse_loaded(&lines)
}

/// Volumes the image declares (`VOLUME`), unsanitised.
///
/// # Errors
///
/// Fails when the engine cannot inspect `image`.
pub(crate) async fn volumes(docker: &Docker, image: &str) -> Result<Vec<String>, ContainerError> {
    let inspect = docker.inspect_image(image, NO_INSPECT_OPTIONS).await?;
    Ok(inspect.config.and_then(|c| c.volumes).unwrap_or_default())
}

/// Extract the single loaded image from `docker load` output lines.
pub(crate) fn parse_loaded(lines: &[String]) -> Result<String, ContainerError> {
    let loaded: Vec<&str> = lines
        .iter()
        .map(|line| line.trim())
        .filter_map(|line| {
            line.strip_prefix("Loaded image: ")
                .or_else(|| line.strip_prefix("Loaded image ID: "))
        })
        .map(str::trim)
        .collect();

    match loaded.as_slice() {
        [image] => Ok((*image).to_string()),
        _ => Err(ContainerError::Image(
            "archive must contain exactly one image".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(items: &[&str]) -> Vec<String> {
        items.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn parses_tagged_image() {
        assert_eq!(
            parse_loaded(&lines(&["Loaded image: alpine:3.20\n"])).unwrap(),
            "alpine:3.20"
        );
    }

    #[test]
    fn parses_image_id() {
        assert_eq!(
            parse_loaded(&lines(&["progress", "Loaded image ID: sha256:ab\n"])).unwrap(),
            "sha256:ab"
        );
    }

    #[test]
    fn rejects_zero_or_multiple_images() {
        assert!(parse_loaded(&lines(&["nothing here"])).is_err());
        assert!(parse_loaded(&lines(&["Loaded image: a:1\n", "Loaded image: b:2\n"])).is_err());
    }
}
