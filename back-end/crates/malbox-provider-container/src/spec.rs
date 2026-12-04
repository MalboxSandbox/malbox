//! Container specification: the single source for (re)building a container.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;

use bollard::models::{
    ContainerCreateBody, EndpointIpamConfig, EndpointSettings, HostConfig, NetworkingConfig,
};
use malbox_container::{HardenedSpec, SpecUser};
use serde::{Deserialize, Serialize};

use crate::{
    ContainerError, ContainerProvider, DEFAULT_PIDS, DEFAULT_TMP_MB, LABEL_MACHINE, LABEL_MANAGED,
    LABEL_SPEC,
};

/// Default container command. Guest plugins start from executable scripts in
/// `/opt/malbox/autostart/`; the container then idles.
const DEFAULT_COMMAND: &str =
    r#"for f in /opt/malbox/autostart/*; do [ -x "$f" ] && "$f" & done; exec tail -f /dev/null"#;

/// Everything needed to build a machine's container, stored as JSON in the
/// `malbox.spec` label so restores recreate an identical container.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct ContainerSpec {
    pub(crate) name: String,
    /// Address on the provider network; `None` for hardened (network-less)
    /// containers.
    #[serde(default)]
    pub(crate) ip: Option<Ipv4Addr>,
    pub(crate) cpus: u32,
    pub(crate) memory_mb: u32,
    pub(crate) runtime: Option<String>,
    pub(crate) cap_add: Vec<String>,
    pub(crate) command: Option<Vec<String>>,
    /// `host:container[:opts]` bind mounts.
    #[serde(default)]
    pub(crate) binds: Vec<String>,
    /// Process limit (hardened only).
    #[serde(default)]
    pub(crate) pids: Option<u32>,
    /// `/tmp` size in MiB (hardened only).
    #[serde(default)]
    pub(crate) tmp_mb: Option<u32>,
}

/// The default command as a full argv.
fn default_argv() -> Vec<String> {
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        DEFAULT_COMMAND.to_string(),
    ]
}

/// Labels identifying the container and carrying its spec.
fn labels(spec: &ContainerSpec) -> Result<HashMap<String, String>, ContainerError> {
    Ok(HashMap::from([
        (LABEL_MANAGED.to_string(), "true".to_string()),
        (LABEL_MACHINE.to_string(), spec.name.clone()),
        (LABEL_SPEC.to_string(), serde_json::to_string(spec)?),
    ]))
}

/// Engine create body for `spec` running `image` on `network`.
pub(crate) fn create_body(
    spec: &ContainerSpec,
    image: &str,
    network: &str,
) -> Result<ContainerCreateBody, ContainerError> {
    let ip = spec.ip.ok_or_else(|| {
        ContainerError::Config("machine has no IP on the provider network".into())
    })?;
    let labels = labels(spec)?;
    let cmd = spec.command.clone().unwrap_or_else(default_argv);

    Ok(ContainerCreateBody {
        image: Some(image.to_string()),
        hostname: Some(spec.name.clone()),
        // Reset any image ENTRYPOINT so `cmd` is the full argv.
        entrypoint: Some(vec![String::new()]),
        cmd: Some(cmd),
        labels: Some(labels),
        host_config: Some(HostConfig {
            nano_cpus: Some(i64::from(spec.cpus) * 1_000_000_000),
            memory: Some(i64::from(spec.memory_mb) * 1024 * 1024),
            init: Some(true),
            network_mode: Some(network.to_string()),
            runtime: spec.runtime.clone(),
            cap_add: (!spec.cap_add.is_empty()).then(|| spec.cap_add.clone()),
            binds: (!spec.binds.is_empty()).then(|| spec.binds.clone()),
            ..Default::default()
        }),
        networking_config: Some(NetworkingConfig {
            endpoints_config: Some(HashMap::from([(
                network.to_string(),
                EndpointSettings {
                    ipam_config: Some(EndpointIpamConfig {
                        ipv4_address: Some(ip.to_string()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )])),
        }),
        ..Default::default()
    })
}

/// Engine create body of a hardened container: no network, read-only root,
/// no capabilities, `seccomp_profile` and hard limits.
pub(crate) fn hardened_body(
    spec: &ContainerSpec,
    image: &str,
    seccomp_profile: &Path,
) -> Result<ContainerCreateBody, ContainerError> {
    let hardened = HardenedSpec {
        name: spec.name.clone(),
        image: image.to_owned(),
        entrypoint: Some(spec.command.clone().unwrap_or_else(default_argv)),
        env: Vec::new(),
        labels: labels(spec)?,
        binds: spec.binds.clone(),
        memory_mb: spec.memory_mb,
        cpus: spec.cpus,
        pids: spec.pids.unwrap_or(DEFAULT_PIDS),
        tmp_mb: spec.tmp_mb.unwrap_or(DEFAULT_TMP_MB),
        user: SpecUser::KeepId,
        seccomp_profile: seccomp_profile.to_path_buf(),
    };
    let mut body = hardened.create_body();
    body.hostname = Some(spec.name.clone());
    if let Some(host_config) = body.host_config.as_mut() {
        host_config.runtime.clone_from(&spec.runtime);
    }
    Ok(body)
}

impl ContainerProvider {
    /// Engine create body for `spec` running `image`, hardened or on the
    /// provider network depending on the provider mode.
    pub(crate) async fn body(
        &self,
        spec: &ContainerSpec,
        image: &str,
    ) -> Result<ContainerCreateBody, ContainerError> {
        match &self.ready().await?.seccomp_profile {
            Some(profile) => hardened_body(spec, image, profile),
            None => create_body(spec, image, &self.config.network),
        }
    }
}

/// Read the spec from a container's labels.
pub(crate) fn read_spec(labels: &HashMap<String, String>) -> Result<ContainerSpec, ContainerError> {
    let raw = labels.get(LABEL_SPEC).ok_or_else(|| {
        ContainerError::NotFound("container has no malbox.spec label".to_string())
    })?;
    Ok(serde_json::from_str(raw)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ContainerSpec {
        ContainerSpec {
            name: "tools-x-t-0".to_string(),
            ip: None,
            cpus: 2,
            memory_mb: 1024,
            runtime: Some("runsc".to_string()),
            cap_add: Vec::new(),
            command: Some(vec!["sleep".to_string(), "2147483647".to_string()]),
            binds: vec!["/h/in:/in:ro".to_string(), "/h/out:/out".to_string()],
            pids: Some(64),
            tmp_mb: Some(256),
        }
    }

    #[test]
    fn hardened_body_is_locked_down() {
        let spec = spec();
        let body = hardened_body(&spec, "alpine", Path::new("/s/seccomp.json")).unwrap();
        let host = body.host_config.expect("host config");
        assert_eq!(host.network_mode.as_deref(), Some("none"));
        assert_eq!(host.readonly_rootfs, Some(true));
        assert_eq!(host.cap_drop, Some(vec!["ALL".to_string()]));
        let security = host.security_opt.expect("security options");
        assert!(security.contains(&"no-new-privileges".to_string()));
        assert!(security.contains(&"seccomp=/s/seccomp.json".to_string()));
        assert_eq!(host.binds, Some(spec.binds.clone()));
        assert_eq!(host.runtime.as_deref(), Some("runsc"));
        assert_eq!(host.pids_limit, Some(64));
        assert_eq!(body.entrypoint, spec.command);
        assert_eq!(body.cmd, None);
        assert_eq!(body.hostname.as_deref(), Some("tools-x-t-0"));
        let labels = body.labels.expect("labels");
        assert_eq!(read_spec(&labels).unwrap(), spec);
    }

    #[test]
    fn network_body_needs_an_ip() {
        let err = create_body(&spec(), "alpine", "malbox").unwrap_err();
        assert!(matches!(err, ContainerError::Config(_)), "{err}");
    }

    #[test]
    fn old_specs_with_an_ip_still_parse() {
        let raw = r#"{"name":"m","ip":"172.30.0.5","cpus":1,"memory_mb":512,"runtime":null,"cap_add":[],"command":null}"#;
        let labels = HashMap::from([(LABEL_SPEC.to_string(), raw.to_string())]);
        let spec = read_spec(&labels).unwrap();
        assert_eq!(spec.ip, Some(Ipv4Addr::new(172, 30, 0, 5)));
        assert_eq!(spec.binds, Vec::<String>::new());
    }
}
