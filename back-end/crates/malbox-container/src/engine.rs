//! Engine connection and high-level operations.

use std::collections::HashMap;
use std::time::Duration;

use bollard::models::{ContainerCreateBody, HostConfig, ImageInspect};
use bollard::query_parameters::{
    CreateImageOptions, KillContainerOptions, ListContainersOptions, LogsOptions,
    RemoveContainerOptions,
};
use bollard::{API_DEFAULT_VERSION, Docker};
use futures::{StreamExt, TryStreamExt};
use tracing::{info, warn};

use crate::EngineError;
use crate::error::tolerate;

/// Request timeout of the engine client, in seconds.
const CLIENT_TIMEOUT_SECS: u64 = 120;
/// Cap on the combined stdout+stderr kept by [`Engine::run_to_completion`].
const RUN_LOG_CAP: usize = 64 * 1024;

/// Version-negotiated client for a Docker/Podman engine on a unix socket.
#[derive(Clone)]
pub struct Engine {
    docker: Docker,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").finish_non_exhaustive()
    }
}

/// Facts about the engine relevant to sandboxing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineInfo {
    /// Whether the engine runs rootless.
    pub rootless: bool,
    /// Names of the OCI runtimes the engine offers, sorted.
    pub runtimes: Vec<String>,
    /// Cgroup version (`"1"` or `"2"`), if reported.
    pub cgroup_version: Option<String>,
}

/// A one-shot container run.
#[derive(Debug, Clone)]
pub struct RunSpec {
    /// Image reference.
    pub image: String,
    /// Command (replaces the image's `CMD`).
    pub cmd: Vec<String>,
    /// `host:container[:opts]` bind mounts.
    pub binds: Vec<String>,
    /// `KEY=value` environment entries.
    pub env: Vec<String>,
    /// Map the invoking user to itself (`userns_mode = "keep-id"`).
    pub userns_keep_id: bool,
    /// Give the container the engine's default network; otherwise none.
    pub network: bool,
}

/// Result of a one-shot container run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    /// Exit code of the container's main process.
    pub exit_code: i64,
    /// Combined stdout and stderr, capped at 64 KiB, UTF-8 lossy.
    pub output: String,
}

impl Engine {
    /// Connect to the engine at `uri` (`unix://…`) and negotiate the API
    /// version.
    ///
    /// # Errors
    ///
    /// Fails for a non-`unix://` URI, a missing socket, or when the engine
    /// does not answer the version request.
    pub async fn connect(uri: &str) -> Result<Self, EngineError> {
        if !uri.starts_with("unix://") {
            return Err(EngineError::Config(format!(
                "engine socket must be unix://…, got {uri}"
            )));
        }
        let docker = Docker::connect_with_unix(uri, CLIENT_TIMEOUT_SECS, API_DEFAULT_VERSION)?
            .negotiate_version()
            .await?;
        Ok(Self { docker })
    }

    /// Wrap an already version-negotiated client.
    pub fn from_docker(docker: Docker) -> Self {
        Self { docker }
    }

    /// The underlying bollard client.
    pub fn docker(&self) -> &Docker {
        &self.docker
    }

    /// Query rootlessness, runtimes and cgroup version.
    ///
    /// # Errors
    ///
    /// Fails when the engine's `/info` request fails.
    pub async fn info(&self) -> Result<EngineInfo, EngineError> {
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
    pub async fn ensure_image(&self, reference: &str) -> Result<String, EngineError> {
        if let Some(image) = tolerate(self.docker.inspect_image(reference).await, &[404])? {
            return pinned_reference(reference, &image);
        }
        if reference.starts_with("localhost/") {
            return Err(EngineError::Image(format!(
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
                return Err(EngineError::Image(
                    detail
                        .message
                        .unwrap_or_else(|| format!("pulling {reference} failed")),
                ));
            }
        }

        let image = self.docker.inspect_image(reference).await?;
        pinned_reference(reference, &image)
    }

    /// Force-remove every container (and its anonymous volumes) labelled
    /// `key=value`; returns how many were removed.
    ///
    /// # Errors
    ///
    /// Fails when listing fails or a removal fails with a status other than
    /// 404.
    pub async fn remove_by_label(&self, key: &str, value: &str) -> Result<usize, EngineError> {
        let containers = self
            .docker
            .list_containers(Some(ListContainersOptions {
                all: true,
                filters: Some(HashMap::from([(
                    "label".to_string(),
                    vec![format!("{key}={value}")],
                )])),
                ..Default::default()
            }))
            .await?;

        let mut removed = 0;
        for id in containers.into_iter().filter_map(|c| c.id) {
            if tolerate(
                self.docker
                    .remove_container(&id, Some(force_remove()))
                    .await,
                &[404],
            )?
            .is_some()
            {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Create and start a container from `spec`, wait for it to exit and
    /// collect its output. The container is always force-removed.
    ///
    /// # Errors
    ///
    /// Fails on engine errors, and with [`EngineError::Timeout`] (after
    /// killing the container) when it runs longer than `timeout`.
    pub async fn run_to_completion(
        &self,
        spec: &RunSpec,
        timeout: Duration,
    ) -> Result<RunOutput, EngineError> {
        let body = ContainerCreateBody {
            image: Some(spec.image.clone()),
            cmd: Some(spec.cmd.clone()),
            env: Some(spec.env.clone()),
            host_config: Some(HostConfig {
                binds: Some(spec.binds.clone()),
                network_mode: (!spec.network).then(|| "none".to_string()),
                userns_mode: spec.userns_keep_id.then(|| "keep-id".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let id = self.docker.create_container(None, body).await?.id;

        let outcome = self.run_created(&id, spec, timeout).await;
        let removed = tolerate(
            self.docker
                .remove_container(&id, Some(force_remove()))
                .await,
            &[404],
        );
        let output = outcome?;
        removed?;
        Ok(output)
    }

    /// Start, wait (bounded by `timeout`) and collect logs of a created
    /// container.
    async fn run_created(
        &self,
        id: &str,
        spec: &RunSpec,
        timeout: Duration,
    ) -> Result<RunOutput, EngineError> {
        let Ok(exit_code) = tokio::time::timeout(timeout, self.start_and_wait(id)).await else {
            if let Err(e) = tolerate(
                self.docker
                    .kill_container(id, None::<KillContainerOptions>)
                    .await,
                &[404, 409],
            ) {
                warn!(container = %id, error = %e, "Failed to kill timed-out container");
            }
            return Err(EngineError::Timeout {
                operation: format!("run {} {:?}", spec.image, spec.cmd),
                duration: timeout,
            });
        };
        let exit_code = exit_code?;
        let output = self.collect_logs(id).await?;
        Ok(RunOutput { exit_code, output })
    }

    async fn start_and_wait(&self, id: &str) -> Result<i64, EngineError> {
        self.docker.start_container(id, None).await?;
        let mut waits = self.docker.wait_container(id, None);
        match waits.next().await {
            Some(Ok(response)) => Ok(response.status_code),
            // bollard reports a non-zero exit as an error carrying the code.
            Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => Ok(code),
            Some(Err(e)) => Err(e.into()),
            None => Err(EngineError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "container wait ended without an exit status",
            ))),
        }
    }

    async fn collect_logs(&self, id: &str) -> Result<String, EngineError> {
        let mut logs = self.docker.logs(
            id,
            Some(LogsOptions {
                stdout: true,
                stderr: true,
                ..Default::default()
            }),
        );
        let mut buf = Vec::new();
        while let Some(chunk) = logs.try_next().await? {
            let bytes = chunk.as_ref();
            let room = RUN_LOG_CAP - buf.len();
            buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
            if buf.len() >= RUN_LOG_CAP {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

/// Force removal, including anonymous volumes.
fn force_remove() -> RemoveContainerOptions {
    RemoveContainerOptions {
        force: true,
        v: true,
        ..Default::default()
    }
}

/// Pinned reference for `reference`: the first repository digest of the
/// same repository, else the image id.
fn pinned_reference(reference: &str, image: &ImageInspect) -> Result<String, EngineError> {
    let repo = repository(reference);
    image
        .repo_digests
        .iter()
        .flatten()
        .find(|digest| repository(digest) == repo)
        .or(image.id.as_ref())
        .cloned()
        .ok_or_else(|| EngineError::Image(format!("engine reported no id for {reference}")))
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
