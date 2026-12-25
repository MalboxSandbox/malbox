//! Engine connection and high-level operations.

use bollard::Docker;
use bollard::models::ImageInspect;
use bollard::query_parameters::CreateImageOptions;
use futures::TryStreamExt;
use tracing::info;

use crate::NO_INSPECT_OPTIONS;
use crate::error::ContainerError;
use crate::error::tolerate;

pub(crate) mod image;

/// Version-negotiated client for a Docker/Podman engine on a unix socket.
#[derive(Clone)]
pub(crate) struct Engine {
    docker: Docker,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").finish_non_exhaustive()
    }
}

/// Facts about the engine relevant to sandboxing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EngineInfo {
    /// Whether the engine runs rootless.
    pub(crate) rootless: bool,
    /// Names of the OCI runtimes the engine offers, sorted.
    pub(crate) runtimes: Vec<String>,
    /// Cgroup version (`"1"` or `"2"`), if reported.
    pub(crate) cgroup_version: Option<String>,
}

impl Engine {
    /// Wrap an already version-negotiated client.
    pub(crate) fn from_docker(docker: Docker) -> Self {
        Self { docker }
    }

    /// Query rootlessness, runtimes and cgroup version.
    ///
    /// # Errors
    ///
    /// Fails when the engine's `/info` request fails.
    pub(crate) async fn info(&self) -> Result<EngineInfo, ContainerError> {
        let info = self.docker.info().await?;
        let rootless = info
            .security_options
            .iter()
            .flatten()
            .any(|o| o.contains("name=rootless"));
        let mut runtimes: Vec<String> = info
            .runtimes
            .map_or_else(Vec::new, |r| r.into_keys().collect());
        runtimes.sort();
        let cgroup_version = info
            .cgroup_version
            .map(|v| v.to_string())
            .filter(|v| !v.is_empty());
        Ok(EngineInfo {
            rootless,
            runtimes,
            cgroup_version,
        })
    }

    /// Make sure `reference` is present (pulling it unless it is a
    /// `localhost/` image) and return a pinned reference: the matching
    /// repository digest, else the image id.
    ///
    /// # Errors
    ///
    /// Fails when a `localhost/` image is missing, the pull fails, or the
    /// engine reports neither a matching digest nor an id.
    pub(crate) async fn ensure_image(&self, reference: &str) -> Result<String, ContainerError> {
        if let Some(image) = tolerate(
            self.docker
                .inspect_image(reference, NO_INSPECT_OPTIONS)
                .await,
            &[404],
        )? {
            return pinned_reference(reference, &image);
        }
        if reference.starts_with("localhost/") {
            return Err(ContainerError::Image(format!(
                "local image {reference} not found"
            )));
        }

        info!(%reference, "Pulling image");
        // Without a tag the API pulls every tag of the repository.
        let tag = (repository(reference) == reference).then(|| "latest".to_string());
        let mut events = self.docker.create_image(
            Some(CreateImageOptions {
                from_image: Some(reference.to_string()),
                tag,
                ..Default::default()
            }),
            None,
            None,
        );
        while let Some(event) = events.try_next().await? {
            if let Some(detail) = event.error_detail {
                return Err(ContainerError::Image(
                    detail
                        .message
                        .unwrap_or_else(|| format!("pulling {reference} failed")),
                ));
            }
        }

        let image = self
            .docker
            .inspect_image(reference, NO_INSPECT_OPTIONS)
            .await?;
        pinned_reference(reference, &image)
    }
}

/// Pinned reference for `reference`: the first repository digest of the
/// same repository, else the image id.
fn pinned_reference(reference: &str, image: &ImageInspect) -> Result<String, ContainerError> {
    let repo = repository(reference);
    image
        .repo_digests
        .iter()
        .flatten()
        .find(|digest| repository(digest) == repo)
        .or(image.id.as_ref())
        .cloned()
        .ok_or_else(|| ContainerError::Image(format!("engine reported no id for {reference}")))
}

/// Repository part of an image reference: the text before `@`, else before
/// a `:` that follows the last `/`, else the whole reference.
fn repository(reference: &str) -> &str {
    if let Some((repo, _)) = reference.split_once('@') {
        return repo;
    }
    let name_start = reference.rfind('/').map_or(0, |i| i + 1);
    match reference[name_start..].rfind(':') {
        Some(i) => &reference[..name_start + i],
        None => reference,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_strips_tag_and_digest() {
        assert_eq!(
            repository("docker.io/library/debian:bookworm"),
            "docker.io/library/debian"
        );
        assert_eq!(
            repository("docker.io/library/debian@sha256:ab"),
            "docker.io/library/debian"
        );
        assert_eq!(repository("debian"), "debian");
        assert_eq!(repository("localhost:5000/tool"), "localhost:5000/tool");
        assert_eq!(repository("localhost:5000/tool:1"), "localhost:5000/tool");
        assert_eq!(repository("a:1@sha256:ab"), "a:1");
    }

    fn inspect(digests: &[&str], id: Option<&str>) -> ImageInspect {
        ImageInspect {
            repo_digests: Some(digests.iter().map(ToString::to_string).collect()),
            id: id.map(ToString::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn pins_to_matching_digest() {
        let image = inspect(
            &[
                "quay.io/other/debian@sha256:11",
                "docker.io/library/debian@sha256:22",
            ],
            Some("sha256:id"),
        );
        assert_eq!(
            pinned_reference("docker.io/library/debian:bookworm", &image).unwrap(),
            "docker.io/library/debian@sha256:22"
        );
    }

    #[test]
    fn falls_back_to_image_id() {
        let image = inspect(&["quay.io/other/debian@sha256:11"], Some("sha256:id"));
        assert_eq!(
            pinned_reference("localhost/malbox-plugin-base:1", &image).unwrap(),
            "sha256:id"
        );
        assert!(pinned_reference("x:1", &inspect(&[], None)).is_err());
    }
}
