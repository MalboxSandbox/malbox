//! Discovers plugins by reading each subdirectory's `plugin.toml` and
//! validating its binary, runtime configuration and plugin API, then
//! resolving it against the operator settings: launch, pool policy,
//! install pins and fingerprint. Only plugins that pass every check become
//! [`PluginEntry`] values.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use malbox_config::plugins::{PluginDefaults, PluginOverride};
use malbox_plugin_manifest::api::{ApiVersion, check_compatible};
use malbox_plugin_manifest::binary::{parse_plugin_manifest, resolve_plugin_api};
use malbox_plugin_manifest::{Pins, parse_egress, read_pins};
use malbox_plugin_transport::env::DATA_DIR_NAME;
use malbox_plugin_wasm::Grants;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use super::error::ScanError;
use super::manifest::{
    ExecutionContextConfig, PluginManifest, PluginStateConfig, PluginTypeConfig,
};
use super::settings::RegistrySettings;
use super::types::{Launch, PluginEntry, PluginId, PoolPolicy};

/// Reads plugin subdirectories of one root directory into [`PluginEntry`] values.
pub(crate) struct Scanner {
    plugin_dir: PathBuf,
    settings: Arc<RegistrySettings>,
}

impl Scanner {
    pub(crate) fn new(plugin_dir: PathBuf, settings: Arc<RegistrySettings>) -> Self {
        Self {
            plugin_dir,
            settings,
        }
    }

    /// Root directory whose subdirectories are scanned.
    pub(crate) fn plugin_dir(&self) -> &Path {
        &self.plugin_dir
    }

    /// Scan the entire plugin directory. Only usable plugins are returned;
    /// every other plugin directory is logged at warn with the reason.
    pub(crate) fn scan_all(&self) -> Result<Vec<PluginEntry>, ScanError> {
        if !self.plugin_dir.exists() {
            return Err(ScanError::DirectoryNotFound(self.plugin_dir.clone()));
        }

        let mut entries = Vec::new();
        let mut invalid = 0_usize;

        for dir_entry in std::fs::read_dir(&self.plugin_dir)? {
            let dir_entry = dir_entry?;
            let path = dir_entry.path();

            // Hidden directories are never plugins (plugin names cannot start
            // with '.'): install staging and kept backups live there. The
            // watcher ignores them for the same reason.
            let hidden = dir_entry.file_name().to_string_lossy().starts_with('.');
            if hidden || !path.is_dir() {
                continue;
            }

            match self.scan_one(&path) {
                Ok(entry) => entries.push(entry),
                Err(e) => {
                    invalid += 1;
                    warn!(dir = %path.display(), reason = %e, "Invalid plugin");
                }
            }
        }

        let registered = entries.len();
        if invalid == 0 {
            info!(registered, invalid, "Plugin scan complete");
        } else {
            warn!(registered, invalid, "Plugin scan complete");
        }
        Ok(entries)
    }

    /// Scan a single plugin subdirectory, returning it only if it can run.
    ///
    /// # Errors
    ///
    /// [`ScanError::Manifest`] for a manifest that fails to parse or names an
    /// unsupported plugin API, [`ScanError::Invalid`] for invalid runtime
    /// settings, a missing or non-executable entry point, an undeterminable
    /// plugin API or a missing dataset or Python environment, and
    /// [`ScanError::Incompatible`] for an unsupported plugin API.
    pub(crate) fn scan_one(&self, dir: &Path) -> Result<PluginEntry, ScanError> {
        // Diagnoses a newer-API compiled plugin whose manifest uses keys this
        // build does not know as unsupported rather than malformed.
        let manifest = parse_plugin_manifest(dir).map_err(|source| ScanError::Manifest {
            path: dir.join("plugin.toml"),
            source,
        })?;
        let name = &manifest.plugin.name;
        let invalid = |reason: String| ScanError::Invalid {
            plugin: name.clone(),
            reason,
        };

        let binary_path = manifest.entry_point(dir);
        let plugin_type = manifest.plugin.plugin_type;
        let runtime_config =
            malbox_plugin_manifest::ResolvedRuntimeConfig::from_raw(&manifest.runtime);
        runtime_config
            .validate(plugin_type)
            .map_err(|e| invalid(format!("invalid runtime config: {e}")))?;

        let pins = read_pins(dir).map_err(|e| invalid(e.to_string()))?;
        let plugins = &self.settings.plugins;
        let overrides = plugins.overrides.get(name);
        let (launch, api) = self.resolve_launch(dir, &manifest, &binary_path, overrides)?;
        check_datasets(dir, &manifest, &pins).map_err(invalid)?;
        let component_sha256 = match &launch {
            Launch::Wasm(grants) => Some(file_sha256(&grants.component).map_err(|e| {
                invalid(format!(
                    "cannot read component {}: {e}",
                    grants.component.display()
                ))
            })?),
            _ => None,
        };
        let fingerprint = fingerprint(&manifest.plugin.version, component_sha256.as_deref(), &pins);
        let pool = pool_policy(&manifest, &plugins.defaults, overrides);

        info!(
            plugin = %name,
            %api,
            runtime = launch.kind(),
            dir = %dir.display(),
            "Plugin registered"
        );
        Ok(PluginEntry {
            id: PluginId::new(name),
            binary_path,
            plugin_dir: dir.to_path_buf(),
            registered_at: SystemTime::now(),
            api,
            runtime_config,
            launch,
            pool,
            fingerprint,
            pins,
            manifest,
        })
    }

    /// How the plugin is started, and the plugin API it speaks.
    fn resolve_launch(
        &self,
        dir: &Path,
        manifest: &PluginManifest,
        binary_path: &Path,
        overrides: Option<&PluginOverride>,
    ) -> Result<(Launch, ApiVersion), ScanError> {
        if manifest.plugin.plugin_type == PluginTypeConfig::Guest {
            check_binary(binary_path, PluginTypeConfig::Guest, None).map_err(|reason| {
                ScanError::Invalid {
                    plugin: manifest.plugin.name.clone(),
                    reason,
                }
            })?;
            return Ok((Launch::Guest, binary_api(manifest, binary_path)?));
        }
        if manifest.is_wasm() {
            return self.wasm_launch(manifest, binary_path, overrides);
        }
        Self::process_launch(dir, manifest, binary_path)
    }

    /// Launch of a WASM plugin: its component and what its manifest's
    /// `[capabilities]` grant, narrowed by the operator's egress override
    /// and memory cap.
    fn wasm_launch(
        &self,
        manifest: &PluginManifest,
        component: &Path,
        overrides: Option<&PluginOverride>,
    ) -> Result<(Launch, ApiVersion), ScanError> {
        let plugin = &manifest.plugin.name;
        let invalid = |reason: String| ScanError::Invalid {
            plugin: plugin.clone(),
            reason,
        };
        check_component(component).map_err(invalid)?;
        let api = binary_api(manifest, component)?;

        let mut grants =
            Grants::from_manifest(manifest, component.to_path_buf()).map_err(invalid)?;
        if let Some(granted) = overrides.and_then(|o| o.egress.as_deref()) {
            let granted = granted
                .iter()
                .map(|e| {
                    parse_egress(e)
                        .map_err(|reason| format!("invalid egress entry '{e}': {reason}"))
                })
                .collect::<Result<BTreeSet<_>, _>>()
                .map_err(invalid)?;
            grants
                .egress
                .retain(|destination| granted.contains(destination));
        }
        let cap = self.settings.plugins.wasm.memory_mb;
        if grants.memory_mb > cap {
            // Silent capping turns into unexplained traps at task time.
            warn!(
                plugin = %plugin,
                requested = grants.memory_mb,
                cap,
                "[capabilities] memory_mb capped by [plugins.wasm] memory_mb; raise it to grant the request"
            );
            grants.memory_mb = cap;
        }
        Ok((Launch::Wasm(grants), api))
    }

    /// Launch of a native host plugin: its entry point or Python
    /// interpreter.
    fn process_launch(
        dir: &Path,
        manifest: &PluginManifest,
        binary_path: &Path,
    ) -> Result<(Launch, ApiVersion), ScanError> {
        let invalid = |reason: String| ScanError::Invalid {
            plugin: manifest.plugin.name.clone(),
            reason,
        };
        let interpreter = manifest.python_interpreter(dir);
        check_binary(binary_path, PluginTypeConfig::Host, interpreter.as_deref())
            .map_err(invalid)?;
        if let Some(interpreter) = &interpreter
            && !interpreter.is_file()
        {
            return Err(invalid(format!(
                "Python environment missing ({}); install the plugin with `malbox daemon plugin install` to create it",
                interpreter.display()
            )));
        }
        let api = binary_api(manifest, binary_path)?;
        let launch = Launch::Process {
            program: binary_path.to_path_buf(),
            interpreter,
        };
        Ok((launch, api))
    }
}

/// The plugin API of a plugin with an entry point: from its binary's info
/// record or its `[plugin] api`, which must be supported.
fn binary_api(manifest: &PluginManifest, binary_path: &Path) -> Result<ApiVersion, ScanError> {
    let plugin = &manifest.plugin.name;
    let api = resolve_plugin_api(manifest.plugin.api, binary_path)
        .map_err(|e| ScanError::Invalid {
            plugin: plugin.clone(),
            reason: e.to_string(),
        })?
        .api;
    check_compatible(api).map_err(|source| ScanError::Incompatible {
        plugin: plugin.clone(),
        source,
    })?;
    Ok(api)
}

/// Check that every declared dataset was installed with the manifest's hash
/// pinned and unpacked.
fn check_datasets(dir: &Path, manifest: &PluginManifest, pins: &Pins) -> Result<(), String> {
    let data_dir = dir.join(DATA_DIR_NAME);
    match manifest.data.iter().find(|(key, ds)| {
        pins.datasets.get(*key) != Some(&ds.sha256) || !data_dir.join(key).exists()
    }) {
        Some((key, _)) => Err(format!(
            "dataset '{key}' is not installed: reinstall the plugin"
        )),
        None => Ok(()),
    }
}

/// First bytes of a WebAssembly component: the magic number, then version
/// `0x0d` and layer `1`. A core module has version 1, layer 0 there.
const COMPONENT_HEADER: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

/// Check that `path` is a regular file starting with a component header.
fn check_component(path: &Path) -> Result<(), String> {
    let not_component = || format!("not a WebAssembly component: {}", path.display());
    let metadata =
        std::fs::metadata(path).map_err(|_| format!("component not found: {}", path.display()))?;
    if !metadata.is_file() {
        return Err(not_component());
    }
    let mut header = [0; COMPONENT_HEADER.len()];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .map_err(|_| not_component())?;
    if header == COMPONENT_HEADER {
        Ok(())
    } else {
        Err(not_component())
    }
}

/// Hex SHA-256 of the file at `path`.
fn file_sha256(path: &Path) -> std::io::Result<String> {
    Ok(hex::encode(Sha256::digest(std::fs::read(path)?)))
}

/// Hex SHA-256 identifying what the plugin computes with: its version, its
/// component's hash for a WASM plugin (`wasm:<sha256>`, empty otherwise, so
/// native plugins keep the cache keys they had when the slot held an image
/// pin) and its pinned datasets (sorted by name).
fn fingerprint(version: &str, component_sha256: Option<&str>, pins: &Pins) -> String {
    let datasets = pins
        .datasets
        .iter()
        .map(|(name, sha)| format!("{name}={sha}"))
        .collect::<Vec<_>>()
        .join(",");
    let code = component_sha256.map_or_else(String::new, |sha| format!("wasm:{sha}"));
    hex::encode(Sha256::digest(
        format!("v1|{version}|{code}|{datasets}").as_bytes(),
    ))
}

/// Pool policy from the lifecycle, the execution context and the operator's
/// effective instance settings.
fn pool_policy(
    manifest: &PluginManifest,
    defaults: &PluginDefaults,
    overrides: Option<&PluginOverride>,
) -> PoolPolicy {
    if manifest.plugin.plugin_type == PluginTypeConfig::Guest {
        return PoolPolicy {
            min: 0,
            max: 0,
            recycle_after: None,
        };
    }
    let count = |value: Option<u32>, default: u32| {
        usize::try_from(value.unwrap_or(default)).unwrap_or(usize::MAX)
    };
    let instances_min = count(
        overrides.and_then(|o| o.instances_min),
        defaults.instances_min,
    );
    let instances_max = count(
        overrides.and_then(|o| o.instances_max),
        defaults.instances_max,
    );
    let recycle_after_tasks = overrides
        .and_then(|o| o.recycle_after_tasks)
        .unwrap_or(defaults.recycle_after_tasks);

    let mut policy = match manifest.runtime.state {
        PluginStateConfig::Persistent => {
            let min = instances_min.max(1);
            PoolPolicy {
                min,
                max: instances_max.max(min),
                recycle_after: NonZeroU32::new(recycle_after_tasks),
            }
        }
        PluginStateConfig::Ephemeral => PoolPolicy {
            min: 0,
            max: instances_max,
            recycle_after: NonZeroU32::new(1),
        },
        PluginStateConfig::Scoped => PoolPolicy {
            min: 0,
            max: 1,
            recycle_after: None,
        },
    };
    if manifest.runtime.execution == ExecutionContextConfig::Sequential {
        policy.max = 1;
        policy.min = policy.min.min(1);
    }
    policy
}

/// Check that a binary exists and is executable.
///
/// Guest plugins are Windows executables deployed into the VM, and plugins
/// with an `interpreter` (a Python environment) are run through it, so only
/// existence is verified for them.
fn check_binary(
    path: &Path,
    plugin_type: PluginTypeConfig,
    interpreter: Option<&Path>,
) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("binary not found: {}", path.display()));
    }

    let metadata =
        std::fs::metadata(path).map_err(|e| format!("cannot read binary metadata: {e}"))?;

    if !metadata.is_file() {
        return Err(format!("binary path is not a file: {}", path.display()));
    }

    if plugin_type != PluginTypeConfig::Guest && interpreter.is_none() {
        let permissions = metadata.permissions();
        if permissions.mode() & 0o111 == 0 {
            return Err(format!("binary is not executable: {}", path.display()));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_config::plugins::PluginOverride;
    use malbox_plugin_manifest::{ConnectorConfig, DEFAULT_WASM_MEMORY_MB, write_pins};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    /// A scanner resolving plugins against `configure`d settings.
    fn scanner_with(configure: impl FnOnce(&mut RegistrySettings)) -> Scanner {
        let mut settings = RegistrySettings::default();
        configure(&mut settings);
        Scanner::new(PathBuf::new(), Arc::new(settings))
    }

    /// A scanner with default settings.
    pub(super) fn scanner() -> Scanner {
        scanner_with(|_| {})
    }

    /// `settings` with `[plugins.overrides.<name>]` set to `o`.
    fn set_override(settings: &mut RegistrySettings, name: &str, o: PluginOverride) {
        settings.plugins.overrides.insert(name.to_owned(), o);
    }

    fn create_plugin_dir(parent: &Path, name: &str, manifest_toml: &str) -> PathBuf {
        let dir = parent.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.toml"), manifest_toml).unwrap();

        let binary_path = dir.join(name);
        std::fs::write(&binary_path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&binary_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        dir
    }

    fn valid_manifest(name: &str) -> String {
        format!(
            r#"
[plugin]
name = "{name}"
version = "1.0.0"
type = "host"
api = "2.0"

[runtime]
state = "ephemeral"
execution = "parallel"
"#
        )
    }

    #[test]
    fn scan_all_discovers_plugins() {
        let tmp = TempDir::new().unwrap();
        create_plugin_dir(tmp.path(), "plugin-a", &valid_manifest("plugin-a"));
        create_plugin_dir(tmp.path(), "plugin-b", &valid_manifest("plugin-b"));

        let scanner = Scanner::new(tmp.path().to_path_buf(), Arc::default());
        let entries = scanner.scan_all().unwrap();

        assert_eq!(entries.len(), 2);
        let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert!(ids.contains(&"plugin-a"));
        assert!(ids.contains(&"plugin-b"));
    }

    #[test]
    fn scan_all_empty_directory() {
        let tmp = TempDir::new().unwrap();
        let scanner = Scanner::new(tmp.path().to_path_buf(), Arc::default());
        let entries = scanner.scan_all().unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn scan_all_skips_files() {
        let tmp = TempDir::new().unwrap();
        create_plugin_dir(tmp.path(), "real-plugin", &valid_manifest("real-plugin"));
        std::fs::write(tmp.path().join("not-a-plugin.txt"), "hello").unwrap();

        let scanner = Scanner::new(tmp.path().to_path_buf(), Arc::default());
        let entries = scanner.scan_all().unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn scan_all_skips_hidden_directories() {
        let tmp = TempDir::new().unwrap();
        create_plugin_dir(tmp.path(), "real-plugin", &valid_manifest("real-plugin"));
        // A kept backup of a failed reinstall: a full plugin under a hidden name.
        create_plugin_dir(
            tmp.path(),
            ".real-plugin.previous",
            &valid_manifest("real-plugin"),
        );

        let entries = Scanner::new(tmp.path().to_path_buf(), Arc::default())
            .scan_all()
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].plugin_dir.ends_with("real-plugin"));
    }

    #[test]
    fn scan_one_valid_plugin() {
        let tmp = TempDir::new().unwrap();
        let dir = create_plugin_dir(tmp.path(), "pe-parser", &valid_manifest("pe-parser"));

        let entry = scanner().scan_one(&dir).unwrap();

        assert_eq!(entry.id.as_str(), "pe-parser");
        assert_eq!(entry.api.to_string(), "2.0");
        assert!(entry.binary_path.exists());
    }

    #[test]
    fn scan_one_missing_manifest() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("no-manifest");
        std::fs::create_dir_all(&dir).unwrap();

        let result = scanner().scan_one(&dir);
        assert!(result.is_err());
    }

    #[test]
    fn scan_one_missing_binary_is_invalid() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("no-binary");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.toml"), valid_manifest("no-binary")).unwrap();

        assert!(matches!(
            scanner().scan_one(&dir),
            Err(ScanError::Invalid { reason, .. }) if reason.contains("binary not found")
        ));
    }

    #[test]
    fn scan_one_non_executable_binary_is_invalid() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("no-exec");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.toml"), valid_manifest("no-exec")).unwrap();

        let binary_path = dir.join("no-exec");
        std::fs::write(&binary_path, "not executable").unwrap();

        assert!(matches!(
            scanner().scan_one(&dir),
            Err(ScanError::Invalid { reason, .. }) if reason.contains("not executable")
        ));
    }

    #[test]
    fn scan_one_explicit_binary_name() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("custom-bin");
        std::fs::create_dir_all(&dir).unwrap();

        let manifest = r#"
[plugin]
name = "custom-bin"
version = "1.0.0"
type = "host"
binary = "my-custom-binary"
api = "2.0"

[runtime]
state = "ephemeral"
execution = "parallel"
"#;
        std::fs::write(dir.join("plugin.toml"), manifest).unwrap();

        let binary_path = dir.join("my-custom-binary");
        std::fs::write(&binary_path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&binary_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let entry = scanner().scan_one(&dir).unwrap();
        assert!(entry.binary_path.ends_with("my-custom-binary"));
    }

    fn guest_manifest(name: &str) -> String {
        format!(
            r#"
[plugin]
name = "{name}"
version = "1.0.0"
type = "guest"
api = "2.0"

[runtime]
state = "ephemeral"
execution = "exclusive"
"#
        )
    }

    #[test]
    fn scan_one_guest_plugin_with_exe_binary() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("guest-yara-scanner");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("plugin.toml"),
            guest_manifest("guest-yara-scanner"),
        )
        .unwrap();

        // Only an .exe binary exists (no bare name)
        let binary_path = dir.join("guest-yara-scanner.exe");
        // Too short to parse as PE, so `[plugin] api` supplies the API.
        std::fs::write(&binary_path, b"MZ\x00").unwrap();

        let entry = scanner().scan_one(&dir).unwrap();
        assert!(entry.binary_path.ends_with("guest-yara-scanner.exe"));
    }

    #[test]
    fn scan_one_guest_plugin_no_exec_permission_still_valid() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("guest-plugin");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.toml"), guest_manifest("guest-plugin")).unwrap();

        let binary_path = dir.join("guest-plugin.exe");
        std::fs::write(&binary_path, b"MZ\x00").unwrap();
        // Explicitly non-executable
        std::fs::set_permissions(&binary_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        assert!(scanner().scan_one(&dir).is_ok());
    }

    #[test]
    fn scan_all_nonexistent_directory() {
        let scanner = Scanner::new(PathBuf::from("/nonexistent/path"), Arc::default());
        let result = scanner.scan_all();
        assert!(result.is_err());
    }

    #[test]
    fn scan_all_invalid_manifest_still_skipped() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("bad-manifest");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.toml"), "this is not valid toml [[[").unwrap();

        let scanner = Scanner::new(tmp.path().to_path_buf(), Arc::default());
        let entries = scanner.scan_all().unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn scan_all_returns_only_usable_plugins() {
        let tmp = TempDir::new().unwrap();
        create_plugin_dir(tmp.path(), "good", &valid_manifest("good"));
        let no_api = valid_manifest("no-api").replace("api = \"2.0\"\n", "");
        create_plugin_dir(tmp.path(), "no-api", &no_api);

        let entries = Scanner::new(tmp.path().to_path_buf(), Arc::default())
            .scan_all()
            .unwrap();
        let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["good"]);
    }

    #[test]
    fn scan_one_script_without_api_is_invalid() {
        let tmp = TempDir::new().unwrap();
        let manifest = valid_manifest("no-api").replace("api = \"2.0\"\n", "");
        let dir = create_plugin_dir(tmp.path(), "no-api", &manifest);

        match scanner().scan_one(&dir) {
            Err(ScanError::Invalid { plugin, reason }) => {
                assert_eq!(plugin, "no-api");
                assert!(reason.contains("api = \"MAJOR.MINOR\""), "{reason}");
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn scan_one_binary_without_record_is_invalid() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("no-record");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.toml"), valid_manifest("no-record")).unwrap();
        // This test executable is a real object file that links no malbox SDK.
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), dir.join("no-record"))
            .unwrap();

        assert!(matches!(
            scanner().scan_one(&dir),
            Err(ScanError::Invalid { reason, .. }) if reason.contains("no plugin info record")
        ));
    }

    #[test]
    fn unsupported_declared_api_is_skipped() {
        let tmp = TempDir::new().unwrap();
        let manifest = valid_manifest("future").replace("api = \"2.0\"", "api = \"3.0\"");
        let dir = create_plugin_dir(tmp.path(), "future", &manifest);

        let err = scanner().scan_one(&dir).unwrap_err();
        assert!(err.is_unusable_plugin(), "{err}");
        let entries = Scanner::new(tmp.path().to_path_buf(), Arc::default())
            .scan_all()
            .unwrap();
        assert!(entries.is_empty());
    }

    /// A Python plugin with `[runtime.python]`; its `main.py` is not executable.
    fn python_plugin_dir(parent: &Path) -> PathBuf {
        let dir = parent.join("py-env");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("plugin.toml"),
            r#"
[plugin]
name = "py-env"
version = "1.0.0"
type = "host"
binary = "main.py"
api = "2.0"

[runtime]
state = "ephemeral"
execution = "parallel"

[runtime.python]
requirements = "requirements.txt"
"#,
        )
        .unwrap();
        std::fs::write(dir.join("main.py"), "import malbox_plugin_sdk\n").unwrap();
        dir
    }

    #[test]
    fn python_plugin_without_environment_is_invalid() {
        let tmp = TempDir::new().unwrap();
        let dir = python_plugin_dir(tmp.path());
        match scanner().scan_one(&dir) {
            Err(ScanError::Invalid { reason, .. }) => {
                assert!(reason.contains("Python environment missing"), "{reason}");
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn python_plugin_with_environment_registers() {
        let tmp = TempDir::new().unwrap();
        let dir = python_plugin_dir(tmp.path());
        let interpreter = dir.join(".venv/bin/python");
        std::fs::create_dir_all(interpreter.parent().unwrap()).unwrap();
        std::fs::write(&interpreter, "").unwrap();

        let entry = scanner().scan_one(&dir).unwrap();
        assert!(entry.binary_path.ends_with("main.py"));
        assert_eq!(
            entry.manifest.python_interpreter(&entry.plugin_dir),
            Some(interpreter)
        );
    }

    #[test]
    fn native_plugin_launches_its_binary() {
        let tmp = TempDir::new().unwrap();
        let dir = create_plugin_dir(tmp.path(), "native", &valid_manifest("native"));

        let entry = scanner().scan_one(&dir).unwrap();
        assert_eq!(
            entry.launch,
            Launch::Process {
                program: dir.join("native"),
                interpreter: None
            }
        );
    }

    #[test]
    fn dataset_hash_changes_the_fingerprint() {
        let tmp = TempDir::new().unwrap();
        let fingerprint_with = |sha: &str| {
            let manifest = format!(
                "{}\n[data.rules]\nurl = \"https://example.org/rules.tar.gz\"\nsha256 = \"{sha}\"\n",
                valid_manifest("ds"),
            );
            let dir = create_plugin_dir(tmp.path(), "ds", &manifest);
            std::fs::create_dir_all(dir.join(DATA_DIR_NAME).join("rules")).unwrap();
            let mut pins = Pins::default();
            pins.datasets.insert("rules".to_owned(), sha.to_owned());
            write_pins(&dir, &pins).unwrap();
            scanner().scan_one(&dir).unwrap().fingerprint
        };

        let first = fingerprint_with(&"a".repeat(64));
        let second = fingerprint_with(&"b".repeat(64));
        assert_ne!(first, second);
        assert_eq!(
            first,
            fingerprint_with(&"a".repeat(64)),
            "fingerprint is stable"
        );
    }

    #[test]
    fn missing_dataset_is_invalid() {
        let tmp = TempDir::new().unwrap();
        let manifest = format!(
            "{}\n[data.rules]\nurl = \"https://example.org/rules.tar.gz\"\nsha256 = \"{}\"\n",
            valid_manifest("ds"),
            "a".repeat(64)
        );
        let dir = create_plugin_dir(tmp.path(), "ds", &manifest);
        match scanner().scan_one(&dir) {
            Err(ScanError::Invalid { reason, .. }) => assert_eq!(
                reason,
                "dataset 'rules' is not installed: reinstall the plugin"
            ),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn dataset_pinned_with_another_hash_is_invalid() {
        let tmp = TempDir::new().unwrap();
        let manifest = format!(
            "{}\n[data.rules]\nurl = \"https://example.org/rules.tar.gz\"\nsha256 = \"{}\"\n",
            valid_manifest("ds"),
            "a".repeat(64)
        );
        let dir = create_plugin_dir(tmp.path(), "ds", &manifest);
        std::fs::create_dir_all(dir.join(DATA_DIR_NAME).join("rules")).unwrap();
        let mut pins = Pins::default();
        pins.datasets.insert("rules".to_owned(), "b".repeat(64));
        write_pins(&dir, &pins).unwrap();
        match scanner().scan_one(&dir) {
            Err(ScanError::Invalid { reason, .. }) => assert_eq!(
                reason,
                "dataset 'rules' is not installed: reinstall the plugin"
            ),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    const WASM_MANIFEST: &str = r#"
[plugin]
name = "wasm-malwarebazaar"
version = "0.1.0"
type = "host"
api = "2.2"
component = "wasm_malwarebazaar.wasm"

[runtime]
state = "persistent"
execution = "sequential"

[routing]
stage = "static"
accepts = ".*"

[capabilities]
egress = ["mb-api.abuse.ch:443"]
secrets = ["auth_key"]
rate = ["30/min"]
"#;

    /// A WASM plugin directory whose component file holds `component`.
    fn wasm_plugin_dir(parent: &Path, component: &[u8]) -> PathBuf {
        let dir = parent.join("wasm-malwarebazaar");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.toml"), WASM_MANIFEST).unwrap();
        std::fs::write(dir.join("wasm_malwarebazaar.wasm"), component).unwrap();
        dir
    }

    #[test]
    fn wasm_plugin_launches_with_its_manifest_grants() {
        let tmp = TempDir::new().unwrap();
        let dir = wasm_plugin_dir(tmp.path(), &COMPONENT_HEADER);
        let entry = scanner().scan_one(&dir).unwrap();
        let Launch::Wasm(grants) = entry.launch else {
            panic!("expected a wasm launch, got {:?}", entry.launch);
        };
        assert_eq!(grants.component, dir.join("wasm_malwarebazaar.wasm"));
        assert_eq!(
            grants.egress,
            BTreeSet::from([("mb-api.abuse.ch".to_owned(), 443)])
        );
        assert_eq!(grants.secrets, ["auth_key"]);
        assert_eq!(
            grants.rate,
            [malbox_plugin_manifest::RateLimit {
                count: 30,
                window_secs: 60
            }]
        );
        assert_eq!(grants.memory_mb, DEFAULT_WASM_MEMORY_MB);
        assert!(!grants.sample);
        assert_eq!(entry.api.to_string(), "2.2");
    }

    #[test]
    fn wasm_connector_launches_with_its_trigger() {
        let tmp = TempDir::new().unwrap();
        let dir = wasm_plugin_dir(tmp.path(), &COMPONENT_HEADER);
        std::fs::write(
            dir.join("plugin.toml"),
            format!("{WASM_MANIFEST}\n[connector]\ntrigger = \"fetch\"\npriority = 5\n"),
        )
        .unwrap();
        let Launch::Wasm(grants) = scanner().scan_one(&dir).unwrap().launch else {
            panic!("expected a wasm launch");
        };
        assert_eq!(
            grants.connector,
            Some(ConnectorConfig::Fetch { priority: 5 })
        );
    }

    #[test]
    fn egress_override_narrows_the_grant() {
        let tmp = TempDir::new().unwrap();
        let dir = wasm_plugin_dir(tmp.path(), &COMPONENT_HEADER);
        let scanner = scanner_with(|s| {
            set_override(
                s,
                "wasm-malwarebazaar",
                PluginOverride {
                    egress: Some(vec![]),
                    ..PluginOverride::default()
                },
            );
            s.plugins.wasm.memory_mb = 64;
        });
        let Launch::Wasm(grants) = scanner.scan_one(&dir).unwrap().launch else {
            panic!("expected a wasm launch");
        };
        assert!(grants.egress.is_empty());
        assert_eq!(grants.memory_mb, 64, "the request is capped");
    }

    #[test]
    fn core_module_is_not_a_component() {
        let tmp = TempDir::new().unwrap();
        let dir = wasm_plugin_dir(
            tmp.path(),
            &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00],
        );
        match scanner().scan_one(&dir) {
            Err(ScanError::Invalid { reason, .. }) => {
                assert!(
                    reason.starts_with("not a WebAssembly component: "),
                    "{reason}"
                );
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn component_contents_change_the_fingerprint() {
        let tmp = TempDir::new().unwrap();
        let first = scanner()
            .scan_one(&wasm_plugin_dir(tmp.path(), &COMPONENT_HEADER))
            .unwrap()
            .fingerprint;
        let mut edited = COMPONENT_HEADER.to_vec();
        edited.push(0);
        let second = scanner()
            .scan_one(&wasm_plugin_dir(tmp.path(), &edited))
            .unwrap()
            .fingerprint;
        assert_ne!(first, second);
    }

    #[test]
    fn native_fingerprint_is_unchanged() {
        let mut pins = Pins::default();
        pins.datasets.insert("rules".to_owned(), "ab".repeat(32));
        let datasets = format!("rules={}", "ab".repeat(32));
        assert_eq!(
            fingerprint("1.0.0", None, &pins),
            hex::encode(Sha256::digest(format!("v1|1.0.0||{datasets}").as_bytes()))
        );
    }

    #[test]
    fn sequential_plugin_gets_one_instance() {
        let tmp = TempDir::new().unwrap();
        let manifest = valid_manifest("seq")
            .replace("ephemeral", "persistent")
            .replace("parallel", "sequential");
        let dir = create_plugin_dir(tmp.path(), "seq", &manifest);
        let scanner = scanner_with(|s| {
            set_override(
                s,
                "seq",
                PluginOverride {
                    instances_max: Some(4),
                    ..PluginOverride::default()
                },
            );
        });
        let pool = scanner.scan_one(&dir).unwrap().pool;
        assert_eq!(pool.max, 1);
        assert_eq!(pool.min, 1);
    }
}

#[cfg(test)]
mod runtime_validation_tests {
    use super::tests::scanner;
    use super::*;
    use tempfile::TempDir;

    fn write_plugin_dir(name: &str, manifest: &str) -> TempDir {
        let dir = TempDir::new().unwrap();
        let plugin_dir = dir.path().join(name);
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(plugin_dir.join("plugin.toml"), manifest).unwrap();
        // Empty entry point: not an object file, so `[plugin] api` supplies the API.
        std::fs::write(plugin_dir.join(name), b"").unwrap();
        dir
    }

    #[test]
    fn scanner_skips_plugin_with_runtime_port_out_of_range() {
        let dir = write_plugin_dir(
            "bad-port-plugin",
            r#"
[plugin]
name = "bad-port-plugin"
version = "0.1.0"
type = "guest"
api = "2.0"

[runtime]
state = "ephemeral"
execution = "exclusive"
port = 80
"#,
        );
        let plugin_dir = dir.path().join("bad-port-plugin");
        assert!(matches!(
            scanner().scan_one(&plugin_dir),
            Err(ScanError::Invalid { reason, .. }) if reason.contains("port")
        ));
        assert!(
            Scanner::new(dir.path().to_path_buf(), Arc::default())
                .scan_all()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn scanner_exposes_resolved_runtime_config() {
        let dir = write_plugin_dir(
            "good-plugin",
            r#"
[plugin]
name = "good-plugin"
version = "0.1.0"
type = "guest"
api = "2.0"

[runtime]
state = "ephemeral"
execution = "exclusive"
port = 50100
"#,
        );
        let scanner = Scanner::new(dir.path().to_path_buf(), Arc::default());
        let entries = scanner.scan_all().unwrap();
        let runtime = &entries[0].runtime_config;
        assert_eq!(runtime.port, 50100);
        assert_eq!(
            runtime.sample_dir,
            std::path::PathBuf::from("/tmp/malbox/samples")
        );
        assert_eq!(runtime.log_filter, "info");
    }
}
