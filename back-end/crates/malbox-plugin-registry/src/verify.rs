use crate::error::Result;
use crate::install::{extract_tarball, find_extracted_subdir, same_version};
use crate::target::Target;
use malbox_plugin_core::api::{ApiVersion, check_compatible};
use malbox_plugin_core::manifest::binary::{
    PluginApiSource, parse_plugin_manifest, resolve_plugin_api,
};
use malbox_plugin_core::manifest::{ManifestError, PluginManifest};
use serde::{Serialize, Serializer};
use std::path::Path;

/// Outcome of [`verify_plugin`]; serializes to the JSON registry CI consumes.
#[derive(Debug, Clone, Default, Serialize)]
pub struct VerifyReport {
    /// `[plugin] name`, when the manifest could be read.
    pub name: Option<String>,
    /// `[plugin] version`, when the manifest could be read.
    pub version: Option<String>,
    /// Plugin type (`host` or `guest`), when the manifest could be read.
    #[serde(rename = "type")]
    pub plugin_type: Option<String>,
    /// Plugin API the plugin targets, when it could be determined.
    pub api: Option<ApiVersion>,
    /// Where `api` came from: `binary` (the SDK's embedded record) or
    /// `manifest` (`[plugin] api`).
    #[serde(serialize_with = "serialize_api_source")]
    pub api_source: Option<PluginApiSource>,
    /// Whether `api` is known and supported by this malbox.
    pub compatible: bool,
    /// Every problem found; empty when the plugin passed.
    pub problems: Vec<String>,
}

impl VerifyReport {
    /// Whether verification found no problems.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Verify a plugin directory or a release archive
/// (`<plugin>-<version>-<target>.tar.gz`) without installing it.
///
/// Validates the manifest, resolves the plugin API (from the binary's info
/// record or the manifest declaration), checks it against this malbox, and for
/// tarballs checks that the asset name matches the manifest name and version.
/// Every failure is recorded in [`VerifyReport::problems`].
#[must_use]
pub fn verify_plugin(path: &Path) -> VerifyReport {
    let mut report = VerifyReport::default();
    if path.is_dir() {
        if let Some(manifest) = read_manifest(path, &mut report) {
            check_api(&manifest, path, &mut report);
        }
        return report;
    }

    let asset = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| name.ends_with(".tar.gz"));
    match asset {
        Some(asset) => {
            if let Err(e) = verify_tarball(path, asset, &mut report) {
                report.problems.push(e.to_string());
            }
        }
        None => report.problems.push(format!(
            "{} is neither a plugin directory nor a .tar.gz release asset",
            path.display()
        )),
    }
    report
}

/// Extract `path` and verify its contents as they would be installed.
fn verify_tarball(path: &Path, asset: &str, report: &mut VerifyReport) -> Result<()> {
    let bytes = std::fs::read(path)?;
    let tmp = tempfile::tempdir()?;
    let extract_dir = tmp.path().join("extract");
    std::fs::create_dir(&extract_dir)?;
    extract_tarball(&bytes, &extract_dir)?;
    let extracted = find_extracted_subdir(&extract_dir)?;

    let Some(manifest) = read_manifest(&extracted, report) else {
        return Ok(());
    };
    check_api(&manifest, &extracted, report);
    if !asset_matches(asset, &manifest.plugin.name, &manifest.plugin.version) {
        report.problems.push(format!(
            "asset name '{asset}' does not match plugin.toml: expected {}-{}-<target>.tar.gz",
            manifest.plugin.name, manifest.plugin.version
        ));
    }
    Ok(())
}

/// Load the manifest in `dir` into `report`, recording why it failed if not.
fn read_manifest(dir: &Path, report: &mut VerifyReport) -> Option<PluginManifest> {
    let path = dir.join("plugin.toml");
    match malbox_plugin_core::manifest::parse_manifest_unchecked(&path) {
        Ok(manifest) => {
            report.name = Some(manifest.plugin.name.clone());
            report.version = Some(manifest.plugin.version.clone());
            report.plugin_type = Some(format!("{:?}", manifest.plugin.plugin_type).to_lowercase());
            if let Some(assets) = manifest.assets_dir(dir)
                && let Err(err) = crate::source::validate_assets(&assets)
            {
                report.problems.push(format!(
                    "invalid assets directory {}: {err}",
                    assets.display()
                ));
            }
            Some(manifest)
        }
        Err(e) => {
            // A plugin written for a newer plugin API may use manifest keys
            // this build does not know; name the API mismatch instead, from
            // the declaration or else the binary's embedded record.
            let diagnosis = match malbox_plugin_core::manifest::parse_manifest(&path) {
                Err(ManifestError::UnsupportedApi(incompatible)) => {
                    Some((incompatible, PluginApiSource::Manifest))
                }
                _ => match parse_plugin_manifest(dir) {
                    Err(ManifestError::UnsupportedApi(incompatible)) => {
                        Some((incompatible, PluginApiSource::BinaryRecord))
                    }
                    _ => None,
                },
            };
            match diagnosis {
                Some((incompatible, source)) => {
                    report.api = Some(incompatible.plugin);
                    report.api_source = Some(source);
                    report.problems.push(incompatible.to_string());
                }
                None => report.problems.push(e.to_string()),
            }
            None
        }
    }
}

/// Resolve the plugin API of the plugin in `dir` and check it against this
/// host, finding the entry point as an install under the plugin's name would.
fn check_api(manifest: &PluginManifest, dir: &Path, report: &mut VerifyReport) {
    match resolve_plugin_api(manifest.plugin.api, &manifest.installed_entry_point(dir)) {
        Ok(resolved) => {
            report.api = Some(resolved.api);
            report.api_source = Some(resolved.source);
            // Discovery also rejects a connector below its own API floor.
            match check_compatible(resolved.api)
                .map_err(|e| e.to_string())
                .and_then(|()| {
                    malbox_plugin_core::manifest::check_connector_api(manifest)
                        .map_err(|e| e.to_string())
                }) {
                Ok(()) => report.compatible = true,
                Err(e) => report.problems.push(e),
            }
        }
        Err(e) => report.problems.push(e.to_string()),
    }
}

/// Serialize where a plugin API was read from as `binary` or `manifest`.
#[expect(
    clippy::ref_option,
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's serialize_with passes the field by reference"
)]
fn serialize_api_source<S: Serializer>(
    source: &Option<PluginApiSource>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    source
        .map(|source| match source {
            PluginApiSource::BinaryRecord => "binary".to_string(),
            PluginApiSource::Manifest => "manifest".to_string(),
            other => format!("{other:?}").to_lowercase(),
        })
        .serialize(serializer)
}

/// Whether `asset` is `<name>-<version>-<target>.tar.gz` for a known target.
fn asset_matches(asset: &str, name: &str, version: &str) -> bool {
    let Some(rest) = asset
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('-'))
        .and_then(|rest| rest.strip_suffix(".tar.gz"))
    else {
        return false;
    };
    Target::ALL.iter().any(|target| {
        rest.strip_suffix(target.as_str())
            .and_then(|rest| rest.strip_suffix('-'))
            .is_some_and(|asset_version| same_version(asset_version, version))
    })
}

#[cfg(test)]
mod tests {
    use super::asset_matches;

    #[test]
    fn asset_names() {
        for target in ["any", "linux-x64", "windows-x64"] {
            assert!(asset_matches(
                &format!("yara-scanner-1.2.0-{target}.tar.gz"),
                "yara-scanner",
                "1.2.0"
            ));
        }
        assert!(asset_matches(
            "yara-scanner-1.2.0-rc.1-linux-x64.tar.gz",
            "yara-scanner",
            "1.2.0-rc.1"
        ));
        assert!(!asset_matches(
            "yara-scanner-1.2.0-rc.1-linux-x64.tar.gz",
            "yara-scanner",
            "1.2.0"
        ));
        assert!(!asset_matches(
            "yara-1.2.0-linux-x64.tar.gz",
            "yara-scanner",
            "1.2.0"
        ));
        assert!(!asset_matches(
            "yara-scanner-1.2.0.tar.gz",
            "yara-scanner",
            "1.2.0"
        ));
        assert!(!asset_matches(
            "yara-scanner-1.2.0-macos-arm64.tar.gz",
            "yara-scanner",
            "1.2.0"
        ));
        assert!(!asset_matches(
            "yara-scanner-v1.2.0-x86_64-linux.tar.gz",
            "yara-scanner",
            "1.2.0"
        ));
    }
}
