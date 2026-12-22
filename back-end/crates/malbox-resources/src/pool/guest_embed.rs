//! Embedding a snapshot guest profile into guest plugin binaries before deployment.

use crate::error::{ResourceError, Result};
use malbox_guest::build::{HookStage, HookVars, Preset, VariantKind, VariantStore, run_hooks};
use malbox_guest::profile::{Bind, PluginSlots, ProfileInstance, fnv1a64};
use malbox_guest::rng::SplitMix64;
use malbox_machinery::provisioner::DeployedGuestPlugin;
use malbox_plugin_transport::embedded_config::{
    self, DEFAULT_MARKER, EmbeddedConfig, EmbeddedConfigError, MARKER_LEN,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

/// The binary a guest plugin is configured from and the marker of its
/// embedded configuration block.
#[derive(Debug)]
pub(crate) struct EmbedSource {
    /// Binary to configure.
    pub(crate) path: PathBuf,
    /// Its embedded configuration marker.
    pub(crate) marker: [u8; MARKER_LEN],
}

/// Variant-store platform key of `profile` (`windows-x64`, `linux-x64`).
pub(crate) fn platform_key(profile: &ProfileInstance) -> String {
    format!("{}-x64", profile.platform.as_str())
}

/// The installed binary of a guest plugin for `platform`: a plugin directory
/// holds `<name>` (linux-x64) and/or `<name>.exe` (windows-x64) next to each
/// other. `installed` itself when the platform's file does not exist, so a
/// directory with a single binary keeps working.
fn installed_for(installed: &Path, platform: &str) -> PathBuf {
    let stem = if installed.extension().is_some_and(|ext| ext == "exe") {
        installed.with_extension("")
    } else {
        installed.to_path_buf()
    };
    let candidate = match platform {
        "windows-x64" => {
            let mut name = stem.into_os_string();
            name.push(".exe");
            PathBuf::from(name)
        }
        "linux-x64" => stem,
        _ => return installed.to_path_buf(),
    };
    if candidate.is_file() {
        candidate
    } else {
        installed.to_path_buf()
    }
}

/// What plugin `name` is configured from: with a guest profile build preset,
/// one of its agent variants picked by the profile seed; otherwise the
/// installed binary for the profile's platform.
pub(crate) fn select_source(
    variants: &VariantStore,
    profile: &ProfileInstance,
    name: &str,
    installed: &Path,
) -> Result<EmbedSource> {
    let platform = platform_key(profile);
    let Some(preset) = &profile.build_preset else {
        return Ok(EmbedSource {
            path: installed_for(installed, &platform),
            marker: DEFAULT_MARKER,
        });
    };
    let list = variants.list(name, &platform, preset, VariantKind::Agent);
    let len = u64::try_from(list.len()).unwrap_or(u64::MAX);
    if len == 0 {
        return Err(ResourceError::GuestProfile(format!(
            "no variants of guest plugin '{name}' for {platform} built with build preset '{preset}'; run malbox daemon guest build"
        )));
    }
    let pick = SplitMix64::new(profile.seed ^ fnv1a64(name)).below(len);
    let variant = usize::try_from(pick)
        .ok()
        .and_then(|i| list.into_iter().nth(i))
        .ok_or_else(|| ResourceError::Internal("variant pick out of range".to_string()))?;
    let marker = variant
        .meta
        .marker
        .as_deref()
        .and_then(|m| hex::decode(m).ok())
        .and_then(|m| <[u8; MARKER_LEN]>::try_from(m).ok())
        .ok_or_else(|| {
            ResourceError::GuestProfile(format!(
                "variant {} of guest plugin '{name}' has no valid embedded configuration marker",
                variant.id()
            ))
        })?;
    Ok(EmbedSource {
        path: variant.path,
        marker,
    })
}

/// Run `preset`'s `post-configure` hooks on the configured binary of
/// `deployed`; the hooks' output is what gets deployed. `profile_json` is the
/// guest profile file handed to the hooks as `{profile}`.
pub(crate) async fn post_configure(
    preset: &Preset,
    presets_dir: &Path,
    profile: &ProfileInstance,
    profile_json: &Path,
    mut deployed: DeployedGuestPlugin,
) -> Result<DeployedGuestPlugin> {
    let vars = HookVars {
        seed: profile.seed,
        platform: platform_key(profile),
        plugin: deployed.name.clone(),
        presets_dir: presets_dir.to_path_buf(),
        profile: Some(profile_json.to_path_buf()),
    };
    deployed.binary = run_hooks(
        preset,
        HookStage::PostConfigure,
        &vars.platform,
        &vars,
        &deployed.binary,
    )
    .await
    .map_err(|e| ResourceError::GuestProfile(e.to_string()))?;
    Ok(deployed)
}

/// TLS material embedded into every guest plugin of one snapshot.
#[derive(Debug)]
pub(crate) struct GuestTls<'a> {
    /// The daemon's guest CA certificate.
    pub(crate) ca: &'a str,
    /// Server certificate issued for the guest profile's server name.
    pub(crate) cert: &'a str,
    /// Its private key.
    pub(crate) key: &'a str,
}

/// `N` random bytes from the system generator.
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|e| ResourceError::Internal(format!("no system randomness: {e}")))?;
    Ok(bytes)
}

/// Embed `profile`'s configuration for the plugin with `slots` into
/// `source`, write it to `out_dir` under its guest file name and describe the
/// deployment; `assets` is the plugin's host asset directory, if any.
pub(crate) async fn embed_plugin(
    profile: &ProfileInstance,
    slots: &PluginSlots,
    source: &EmbedSource,
    machine_ip: IpAddr,
    tls: &GuestTls<'_>,
    out_dir: &Path,
    assets: Option<&Path>,
) -> Result<DeployedGuestPlugin> {
    let name = &slots.name;
    let mut binary = tokio::fs::read(&source.path).await.map_err(|e| {
        ResourceError::GuestProfile(format!(
            "cannot read guest plugin '{name}' at {}: {e}",
            source.path.display()
        ))
    })?;
    let ip = match profile.bind {
        Bind::MachineIp => machine_ip,
        _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let payload = EmbeddedConfig {
        listen: SocketAddr::new(ip, slots.port),
        reject_local_peers: true,
        sample_dir: profile.dirs.sample.clone(),
        artifact_dir: profile.dirs.artifact.clone(),
        stash_dir: profile.dirs.stash.clone(),
        log_dir: profile.dirs.log.clone(),
        external_log_dir: profile.dirs.external_log.clone(),
        tls_ca_pem: tls.ca.to_owned(),
        tls_cert_pem: tls.cert.to_owned(),
        tls_key_pem: tls.key.to_owned(),
    };
    let sealed = embedded_config::seal(&payload, random_bytes()?)
        .map_err(|e| ResourceError::GuestProfile(format!("guest plugin '{name}': {e}")))?;
    embedded_config::embed(&mut binary, &source.marker, &sealed).map_err(|e| match e {
        EmbeddedConfigError::MarkerNotFound => ResourceError::GuestProfile(format!(
            "guest plugin '{name}' ({}) has no embedded configuration block; rebuild it against plugin API 3.0",
            source.path.display()
        )),
        other => ResourceError::GuestProfile(format!("guest plugin '{name}': {other}")),
    })?;

    let file_name = guest_file_name(&slots.file);
    // One directory per plugin: two plugins may share a guest file name.
    let dir = out_dir.join(name);
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| ResourceError::Internal(format!("cannot create {}: {e}", dir.display())))?;
    let configured = dir.join(file_name);
    tokio::fs::write(&configured, &binary).await.map_err(|e| {
        ResourceError::Internal(format!("cannot write {}: {e}", configured.display()))
    })?;

    Ok(DeployedGuestPlugin {
        name: name.clone(),
        binary: configured,
        dest: slots.file.clone(),
        assets: assets.map(Path::to_path_buf),
        port: slots.port,
        task_name: slots.task_name.clone(),
        task_folder: slots.task_folder.clone(),
        task_description: slots.task_description.clone(),
        firewall_rule: slots.firewall_rule.clone(),
        autostart: slots.autostart.clone(),
    })
}

/// Last component of a native guest path (either separator).
fn guest_file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_binary_follows_the_platform() {
        let dir = tempfile::tempdir().unwrap();
        let linux = dir.path().join("agent");
        let windows = dir.path().join("agent.exe");
        std::fs::write(&linux, b"elf").unwrap();
        std::fs::write(&windows, b"pe").unwrap();
        for installed in [&linux, &windows] {
            assert_eq!(installed_for(installed, "linux-x64"), linux);
            assert_eq!(installed_for(installed, "windows-x64"), windows);
        }

        // A directory with one binary serves whatever platform asks.
        std::fs::remove_file(&windows).unwrap();
        assert_eq!(installed_for(&linux, "windows-x64"), linux);
        std::fs::rename(&linux, &windows).unwrap();
        assert_eq!(installed_for(&windows, "linux-x64"), windows);
    }

    #[test]
    fn file_name_of_windows_and_linux_paths() {
        assert_eq!(guest_file_name("C:\\a\\b\\svc.exe"), "svc.exe");
        assert_eq!(guest_file_name("/opt/x/agent"), "agent");
    }
}
