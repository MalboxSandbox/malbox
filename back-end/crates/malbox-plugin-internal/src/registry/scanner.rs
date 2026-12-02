//! Discovers plugins by reading each subdirectory's `plugin.toml` and
//! validating its binary, runtime configuration and plugin API. Only plugins
//! that pass every check become [`PluginEntry`] values.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tracing::{info, warn};

use malbox_plugin_manifest::api::check_compatible;
use malbox_plugin_manifest::binary::{parse_plugin_manifest, resolve_plugin_api};

use super::error::ScanError;
use super::manifest::PluginTypeConfig;
use super::types::{PluginEntry, PluginId};

/// Reads plugin subdirectories of one root directory into [`PluginEntry`] values.
pub(crate) struct Scanner {
    plugin_dir: PathBuf,
}

impl Scanner {
    pub(crate) fn new(plugin_dir: PathBuf) -> Self {
        Self { plugin_dir }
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

            match Self::scan_one(&path) {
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
    /// settings, a missing or non-executable entry point or an undeterminable
    /// plugin API, and [`ScanError::Incompatible`] for an unsupported plugin API.
    pub(crate) fn scan_one(dir: &Path) -> Result<PluginEntry, ScanError> {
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
        let interpreter = manifest.python_interpreter(dir);
        check_binary(&binary_path, plugin_type, interpreter.as_deref()).map_err(invalid)?;
        if let Some(interpreter) = &interpreter
            && !interpreter.is_file()
        {
            return Err(invalid(format!(
                "Python environment missing ({}); install the plugin with `malbox daemon plugin install` to create it",
                interpreter.display()
            )));
        }
        let api = resolve_plugin_api(manifest.plugin.api, &binary_path)
            .map_err(|e| invalid(e.to_string()))?
            .api;
        check_compatible(api).map_err(|source| ScanError::Incompatible {
            plugin: name.clone(),
            source,
        })?;

        info!(plugin = %name, %api, dir = %dir.display(), "Plugin registered");
        Ok(PluginEntry {
            id: PluginId::new(name),
            binary_path,
            plugin_dir: dir.to_path_buf(),
            registered_at: SystemTime::now(),
            api,
            runtime_config,
            manifest,
        })
    }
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
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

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
api = "1.1"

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

        let scanner = Scanner::new(tmp.path().to_path_buf());
        let entries = scanner.scan_all().unwrap();

        assert_eq!(entries.len(), 2);
        let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert!(ids.contains(&"plugin-a"));
        assert!(ids.contains(&"plugin-b"));
    }

    #[test]
    fn scan_all_empty_directory() {
        let tmp = TempDir::new().unwrap();
        let scanner = Scanner::new(tmp.path().to_path_buf());
        let entries = scanner.scan_all().unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn scan_all_skips_files() {
        let tmp = TempDir::new().unwrap();
        create_plugin_dir(tmp.path(), "real-plugin", &valid_manifest("real-plugin"));
        std::fs::write(tmp.path().join("not-a-plugin.txt"), "hello").unwrap();

        let scanner = Scanner::new(tmp.path().to_path_buf());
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

        let entries = Scanner::new(tmp.path().to_path_buf()).scan_all().unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].plugin_dir.ends_with("real-plugin"));
    }

    #[test]
    fn scan_one_valid_plugin() {
        let tmp = TempDir::new().unwrap();
        let dir = create_plugin_dir(tmp.path(), "pe-parser", &valid_manifest("pe-parser"));

        let entry = Scanner::scan_one(&dir).unwrap();

        assert_eq!(entry.id.as_str(), "pe-parser");
        assert_eq!(entry.api, malbox_plugin_manifest::api::PLUGIN_API);
        assert!(entry.binary_path.exists());
    }

    #[test]
    fn scan_one_missing_manifest() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("no-manifest");
        std::fs::create_dir_all(&dir).unwrap();

        let result = Scanner::scan_one(&dir);
        assert!(result.is_err());
    }

    #[test]
    fn scan_one_missing_binary_is_invalid() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("no-binary");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.toml"), valid_manifest("no-binary")).unwrap();

        assert!(matches!(
            Scanner::scan_one(&dir),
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
            Scanner::scan_one(&dir),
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
api = "1.0"

[runtime]
state = "ephemeral"
execution = "parallel"
"#;
        std::fs::write(dir.join("plugin.toml"), manifest).unwrap();

        let binary_path = dir.join("my-custom-binary");
        std::fs::write(&binary_path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&binary_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let entry = Scanner::scan_one(&dir).unwrap();
        assert!(entry.binary_path.ends_with("my-custom-binary"));
    }

    fn guest_manifest(name: &str) -> String {
        format!(
            r#"
[plugin]
name = "{name}"
version = "1.0.0"
type = "guest"
api = "1.0"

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

        let entry = Scanner::scan_one(&dir).unwrap();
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

        assert!(Scanner::scan_one(&dir).is_ok());
    }

    #[test]
    fn scan_all_nonexistent_directory() {
        let scanner = Scanner::new(PathBuf::from("/nonexistent/path"));
        let result = scanner.scan_all();
        assert!(result.is_err());
    }

    #[test]
    fn scan_all_invalid_manifest_still_skipped() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("bad-manifest");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.toml"), "this is not valid toml [[[").unwrap();

        let scanner = Scanner::new(tmp.path().to_path_buf());
        let entries = scanner.scan_all().unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn scan_all_returns_only_usable_plugins() {
        let tmp = TempDir::new().unwrap();
        create_plugin_dir(tmp.path(), "good", &valid_manifest("good"));
        let no_api = valid_manifest("no-api").replace("api = \"1.1\"\n", "");
        create_plugin_dir(tmp.path(), "no-api", &no_api);

        let entries = Scanner::new(tmp.path().to_path_buf()).scan_all().unwrap();
        let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["good"]);
    }

    #[test]
    fn scan_one_script_without_api_is_invalid() {
        let tmp = TempDir::new().unwrap();
        let manifest = valid_manifest("no-api").replace("api = \"1.1\"\n", "");
        let dir = create_plugin_dir(tmp.path(), "no-api", &manifest);

        match Scanner::scan_one(&dir) {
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
            Scanner::scan_one(&dir),
            Err(ScanError::Invalid { reason, .. }) if reason.contains("no plugin info record")
        ));
    }

    #[test]
    fn unsupported_declared_api_is_skipped() {
        let tmp = TempDir::new().unwrap();
        let manifest = valid_manifest("future").replace("api = \"1.1\"", "api = \"2.0\"");
        let dir = create_plugin_dir(tmp.path(), "future", &manifest);

        let err = Scanner::scan_one(&dir).unwrap_err();
        assert!(err.is_unusable_plugin(), "{err}");
        let entries = Scanner::new(tmp.path().to_path_buf()).scan_all().unwrap();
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
api = "1.1"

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
        match Scanner::scan_one(&dir) {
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

        let entry = Scanner::scan_one(&dir).unwrap();
        assert!(entry.binary_path.ends_with("main.py"));
        assert_eq!(
            entry.manifest.python_interpreter(&entry.plugin_dir),
            Some(interpreter)
        );
    }
}

#[cfg(test)]
mod runtime_validation_tests {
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
api = "1.0"

[runtime]
state = "ephemeral"
execution = "exclusive"
port = 80
"#,
        );
        let plugin_dir = dir.path().join("bad-port-plugin");
        assert!(matches!(
            Scanner::scan_one(&plugin_dir),
            Err(ScanError::Invalid { reason, .. }) if reason.contains("port")
        ));
        assert!(
            Scanner::new(dir.path().to_path_buf())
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
api = "1.0"

[runtime]
state = "ephemeral"
execution = "exclusive"
port = 50100
"#,
        );
        let scanner = Scanner::new(dir.path().to_path_buf());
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
