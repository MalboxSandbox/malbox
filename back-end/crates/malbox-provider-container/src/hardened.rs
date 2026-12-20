//! Locked-down container specs for untrusted workloads.

use std::collections::HashMap;
use std::path::PathBuf;

use bollard::models::{ContainerCreateBody, HostConfig};

/// Bytes per MiB.
const MIB: i64 = 1024 * 1024;
/// Nano-CPUs per CPU.
const NANO_CPUS: i64 = 1_000_000_000;
/// UID:GID of `nobody`, used with subordinate-UID mapping.
const NOBODY: &str = "65534:65534";

/// User the container process runs as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpecUser {
    /// Rootless user namespace with the invoking user mapped to itself
    /// (`userns_mode = "keep-id"`).
    KeepId,
    /// `nobody` (65534:65534) inside the default subordinate-UID mapping.
    Nobody,
}

/// A container with no network, a read-only root, no capabilities, a
/// restricted seccomp profile and hard resource limits.
///
/// The image must declare no `VOLUME`s: the engine backs each with a
/// writable anonymous volume outside the read-only root and the `/tmp`
/// size limit. Callers check the image before creating the container.
#[derive(Debug, Clone)]
pub struct HardenedSpec {
    /// Container name (passed at creation, not part of the body).
    pub name: String,
    /// Image reference.
    pub image: String,
    /// Entrypoint override; `None` keeps the image's.
    pub entrypoint: Option<Vec<String>>,
    /// `KEY=value` environment entries.
    pub env: Vec<String>,
    /// Container labels.
    pub labels: HashMap<String, String>,
    /// `host:container[:opts]` bind mounts.
    pub binds: Vec<String>,
    /// Memory limit (also the memory+swap limit) in MiB.
    pub memory_mb: u32,
    /// CPU limit.
    pub cpus: u32,
    /// Maximum number of processes.
    pub pids: u32,
    /// Size of the `/tmp` tmpfs in MiB.
    pub tmp_mb: u32,
    /// User mapping.
    pub user: SpecUser,
    /// Host path of the seccomp profile.
    pub seccomp_profile: PathBuf,
}

impl HardenedSpec {
    /// Build the engine create body for this spec.
    pub fn create_body(&self) -> ContainerCreateBody {
        let memory = i64::from(self.memory_mb) * MIB;
        let host_config = HostConfig {
            network_mode: Some("none".to_string()),
            readonly_rootfs: Some(true),
            cap_drop: Some(vec!["ALL".to_string()]),
            security_opt: Some(vec![
                "no-new-privileges".to_string(),
                format!("seccomp={}", self.seccomp_profile.display()),
            ]),
            memory: Some(memory),
            memory_swap: Some(memory),
            nano_cpus: Some(i64::from(self.cpus) * NANO_CPUS),
            pids_limit: Some(i64::from(self.pids)),
            tmpfs: Some(HashMap::from([(
                "/tmp".to_string(),
                format!("rw,nosuid,nodev,size={}m", self.tmp_mb),
            )])),
            binds: Some(self.binds.clone()),
            userns_mode: matches!(self.user, SpecUser::KeepId).then(|| "keep-id".to_string()),
            init: Some(true),
            ..Default::default()
        };
        ContainerCreateBody {
            image: Some(self.image.clone()),
            entrypoint: self.entrypoint.clone(),
            cmd: None,
            env: Some(self.env.clone()),
            labels: Some(self.labels.clone()),
            user: matches!(self.user, SpecUser::Nobody).then(|| NOBODY.to_string()),
            host_config: Some(host_config),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(user: SpecUser) -> HardenedSpec {
        HardenedSpec {
            name: "malbox-plugin-test".to_string(),
            image: "localhost/malbox-plugin-base:1".to_string(),
            entrypoint: Some(vec!["/bin/true".to_string()]),
            env: vec!["A=b".to_string()],
            labels: HashMap::from([("malbox.role".to_string(), "plugin".to_string())]),
            binds: vec!["/x:/plugin:ro".to_string()],
            memory_mb: 1024,
            cpus: 2,
            pids: 128,
            tmp_mb: 512,
            user,
            seccomp_profile: PathBuf::from("/state/malbox-plugin-seccomp.json"),
        }
    }

    #[test]
    fn keep_id_body_is_locked_down() {
        let body = spec(SpecUser::KeepId).create_body();
        let host = body.host_config.expect("host config set");
        assert_eq!(host.readonly_rootfs, Some(true));
        assert_eq!(host.cap_drop, Some(vec!["ALL".to_string()]));
        assert_eq!(host.network_mode.as_deref(), Some("none"));
        assert_eq!(host.userns_mode.as_deref(), Some("keep-id"));
        assert_eq!(host.memory, Some(1024 * MIB));
        assert_eq!(host.memory_swap, Some(1024 * MIB));
        assert_eq!(host.nano_cpus, Some(2 * NANO_CPUS));
        assert_eq!(host.pids_limit, Some(128));
        assert_eq!(host.init, Some(true));
        assert_eq!(
            host.security_opt,
            Some(vec![
                "no-new-privileges".to_string(),
                "seccomp=/state/malbox-plugin-seccomp.json".to_string(),
            ])
        );
        assert_eq!(
            host.tmpfs.and_then(|t| t.get("/tmp").cloned()).as_deref(),
            Some("rw,nosuid,nodev,size=512m")
        );
        assert_eq!(body.user, None);
        assert_eq!(body.cmd, None);
    }

    #[test]
    fn nobody_body_runs_as_nobody() {
        let body = spec(SpecUser::Nobody).create_body();
        assert_eq!(body.user.as_deref(), Some("65534:65534"));
        let host = body.host_config.expect("host config set");
        assert_eq!(host.userns_mode, None);
        assert_eq!(host.readonly_rootfs, Some(true));
        assert_eq!(host.network_mode.as_deref(), Some("none"));
    }
}
