//! Maintaining a registry repository: checking it in CI, adding releases,
//! and mirroring release archives.

use crate::catalog::{
    AssetRecord, Catalog, PluginRecord, Provenance, ReleaseCapabilities, ReleaseRecord, Runtime,
};
use crate::download::{FileUrls, PinnedAsset, fetch_pinned, sha256_hex};
use crate::error::{RegistryError, Result};
use crate::install::{extract_tarball, find_extracted_subdir, same_version};
use crate::package::ReleaseDraft;
use crate::registries::RegistrySet;
use crate::target::Target;
use crate::verify::verify_plugin;
use malbox_installer::progress::ProgressObserver;
use malbox_plugin_core::manifest::{PluginTypeConfig, parse_manifest_unchecked};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// What [`check_registry`] checks besides the registry files themselves.
#[derive(Debug, Clone, Copy, Default)]
pub struct CheckOptions<'a> {
    /// Git revision the checked tree is compared with: published release
    /// files may not be removed or changed (except to set `yanked`) since.
    pub base: Option<&'a str>,
    /// Download the archives of the releases (those added since `base`, when
    /// given) and verify them.
    pub download: bool,
}

/// Outcome of [`check_registry`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct CheckReport {
    /// Plugins that loaded.
    pub plugins: usize,
    /// Releases that loaded.
    pub releases: usize,
    /// Every problem, as `<path relative to the registry>: <reason>`.
    pub problems: Vec<String>,
}

/// What [`add_release`] wrote.
#[derive(Debug, Clone, Serialize)]
pub struct AddedRelease {
    /// The new release file.
    pub path: PathBuf,
    /// Whether the release needs a human review: it is the plugin's first, or
    /// it asks for other capabilities than the release before it.
    pub sensitive_change: bool,
}

/// Run `git args` in `dir`; fails with [`RegistryError::Git`] on a non-zero exit.
async fn git_in(dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = tokio::process::Command::new(crate::source::check_tool("git")?)
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .await?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(RegistryError::Git {
            context: format!("git {} failed", args.join(" ")),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        })
    }
}

/// Relative path of a release file.
fn release_file(plugin: &str, version: &semver::Version) -> PathBuf {
    Path::new("plugins")
        .join(plugin)
        .join("releases")
        .join(format!("{version}.json"))
}

/// Whether `path` names a release file: `plugins/<name>/releases/<file>.json`.
fn is_release_file(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    matches!(parts.as_slice(), ["plugins", _, "releases", file]
        if Path::new(file).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("json")))
}

/// Which releases [`mirror_assets`] downloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MirrorScope {
    /// The newest release of each plugin that is not yanked, and the newest
    /// such stable release when that is an older one.
    Newest,
    /// Every release.
    AllVersions,
}

/// Depth-first search state of a plugin in [`check_dependencies`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Visit {
    Active,
    Done,
}

/// Check the registry in `dir` the way registry CI does.
///
/// Besides the files that do not load, this finds dependencies on plugins
/// the registry does not list and dependency cycles, asset targets and
/// runtimes that do not fit the plugin, archive URLs that are neither
/// `https://` nor `file://`, published releases changed or removed since
/// `opts.base`, and, with `opts.download`, archives that do not match their
/// release file or fail [`verify_plugin`].
///
/// # Errors
///
/// Returns [`RegistryError::Git`] when the comparison with `opts.base`
/// cannot be made, and I/O errors from listing the registry.
pub async fn check_registry(
    dir: &Path,
    opts: &CheckOptions<'_>,
    observer: &dyn ProgressObserver,
) -> Result<CheckReport> {
    let mut report = CheckReport::default();
    let catalog = match Catalog::load(dir) {
        Ok(catalog) => catalog,
        Err(e) => {
            report.problems.push(format!("registry.json: {e}"));
            return Ok(report);
        }
    };
    report.plugins = catalog.plugins.len();
    report.releases = catalog.plugins.values().map(|p| p.releases.len()).sum();
    report.problems.extend(
        catalog
            .problems
            .iter()
            .map(|p| format!("{}: {}", p.path.display(), p.reason)),
    );
    check_dependencies(&catalog, &mut report.problems);
    for record in catalog.plugins.values() {
        for release in &record.releases {
            check_release(record, release, &mut report.problems);
        }
    }

    let added = match opts.base {
        Some(base) => Some(check_history(dir, base, &mut report.problems).await?),
        None => None,
    };
    if opts.download {
        for record in catalog.plugins.values() {
            for release in &record.releases {
                let path = release_file(&record.name, &release.version);
                if added.as_ref().is_some_and(|added| !added.contains(&path)) {
                    continue;
                }
                let step = format!("Checking {} {}", record.name, release.version);
                observer.step_started(&step);
                let before = report.problems.len();
                check_archives(record, release, &path, observer, &mut report.problems).await?;
                let found = report.problems.len() - before;
                if found == 0 {
                    observer.step_completed(&step, "");
                } else {
                    observer.step_failed(&step, &format!("{found} problem(s)"));
                }
            }
        }
    }
    Ok(report)
}

/// Dependencies on plugins the registry does not list, and cycles.
fn check_dependencies(catalog: &Catalog, problems: &mut Vec<String>) {
    let file = |name: &str| format!("plugins/{name}/plugin.json");
    for record in catalog.plugins.values() {
        for dep in &record.requires {
            if !catalog.plugins.contains_key(&dep.name) {
                problems.push(format!(
                    "{}: requires '{}', which this registry does not list",
                    file(&record.name),
                    dep.name
                ));
            }
        }
    }

    let mut state = BTreeMap::new();
    let mut cycles = BTreeSet::new();
    for name in catalog.plugins.keys() {
        visit(name, catalog, &mut state, &mut Vec::new(), &mut cycles);
    }
    for cycle in cycles {
        let first = cycle.split(" -> ").next().unwrap_or_default();
        problems.push(format!("{}: dependency cycle {cycle}", file(first)));
    }
}

/// Depth-first search from `name` over `requires`, recording each cycle
/// found as `a -> b -> a`.
fn visit<'a>(
    name: &'a str,
    catalog: &'a Catalog,
    state: &mut BTreeMap<&'a str, Visit>,
    path: &mut Vec<&'a str>,
    cycles: &mut BTreeSet<String>,
) {
    match state.get(name) {
        Some(Visit::Done) => return,
        Some(Visit::Active) => {
            let start = path.iter().position(|p| *p == name).unwrap_or(0);
            let mut cycle: Vec<&str> = path[start..].to_vec();
            cycle.push(name);
            cycles.insert(cycle.join(" -> "));
            return;
        }
        None => {}
    }
    let Some(record) = catalog.plugins.get(name) else {
        return;
    };
    state.insert(name, Visit::Active);
    path.push(name);
    for dep in &record.requires {
        visit(&dep.name, catalog, state, path, cycles);
    }
    path.pop();
    state.insert(name, Visit::Done);
}

/// Targets, runtime, capabilities and URLs of one release.
fn check_release(record: &PluginRecord, release: &ReleaseRecord, problems: &mut Vec<String>) {
    let path = release_file(&record.name, &release.version);
    let mut problem = |reason: String| problems.push(format!("{}: {reason}", path.display()));
    let allowed: &[Target] = match record.plugin_type {
        PluginTypeConfig::Host => &[Target::Any, Target::LinuxX64],
        PluginTypeConfig::Guest => &[Target::LinuxX64, Target::WindowsX64],
    };
    for asset in &release.assets {
        if !allowed.contains(&asset.target) {
            problem(format!(
                "a {} plugin has no {} asset",
                match record.plugin_type {
                    PluginTypeConfig::Host => "host",
                    PluginTypeConfig::Guest => "guest",
                },
                asset.target
            ));
        }
        if !(asset.url.starts_with("https://") || asset.url.starts_with("file://")) {
            problem(format!(
                "the {} asset URL must be https://: {}",
                asset.target, asset.url
            ));
        }
    }
    match (release.runtime, &release.capabilities) {
        (Runtime::Wasm, None) => problem("a wasm release must list its capabilities".into()),
        (Runtime::Wasm, Some(_)) | (_, None) => {}
        (_, Some(_)) => problem("only wasm releases list capabilities".into()),
    }
    if release.runtime == Runtime::Wasm
        && !matches!(release.assets.as_slice(), [only] if only.target == Target::Any)
    {
        problem("a wasm release has exactly one asset, for target any".into());
    }
}

/// Release files changed or removed in the working tree since it forked from
/// `base`, committed or not. Returns the release files added since then,
/// untracked ones included.
async fn check_history(
    dir: &Path,
    base: &str,
    problems: &mut Vec<String>,
) -> Result<BTreeSet<PathBuf>> {
    let fork = git_in(dir, &["merge-base", base, "HEAD"]).await?;
    let fork = String::from_utf8_lossy(&fork).trim().to_string();
    let diff = git_in(
        dir,
        &[
            "diff",
            "--name-status",
            "--relative",
            &fork,
            "--",
            "plugins",
        ],
    )
    .await?;
    let untracked = git_in(
        dir,
        &[
            "ls-files",
            "--others",
            "--exclude-standard",
            "--",
            "plugins",
        ],
    )
    .await?;
    let mut added: BTreeSet<PathBuf> = String::from_utf8_lossy(&untracked)
        .lines()
        .filter(|path| is_release_file(path))
        .map(PathBuf::from)
        .collect();
    for line in String::from_utf8_lossy(&diff).lines() {
        let mut fields = line.split('\t');
        let (Some(status), Some(path)) = (fields.next(), fields.next()) else {
            continue;
        };
        let renamed_to = fields.next();
        if !is_release_file(path) {
            if let Some(to) = renamed_to.filter(|to| is_release_file(to)) {
                added.insert(PathBuf::from(to));
            }
            continue;
        }
        match status.chars().next() {
            Some('A' | 'C') => {
                added.insert(PathBuf::from(renamed_to.unwrap_or(path)));
            }
            Some('D' | 'R') => {
                problems.push(format!("{path}: published releases cannot be removed"));
            }
            Some('M' | 'T') => {
                let old = git_in(dir, &["show", &format!("{fork}:./{path}")]).await?;
                let file = dir.join(path);
                let new = std::fs::read(&file).map_err(|e| {
                    std::io::Error::new(e.kind(), format!("{}: {e}", file.display()))
                })?;
                if !only_yanked(&old, &new) {
                    problems.push(format!(
                        "{path}: published releases are immutable (only yanked may be set)"
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(added)
}

/// Whether the release file `new` differs from `old` at most by setting
/// `yanked`.
fn only_yanked(old: &[u8], new: &[u8]) -> bool {
    let parse = |bytes: &[u8]| serde_json::from_slice::<serde_json::Value>(bytes).ok();
    let (Some(mut old), Some(mut new)) = (parse(old), parse(new)) else {
        return false;
    };
    let take_yanked = |value: &mut serde_json::Value| {
        value
            .as_object_mut()
            .and_then(|object| object.remove("yanked"))
            .unwrap_or(serde_json::Value::Null)
    };
    let (old_yanked, new_yanked) = (take_yanked(&mut old), take_yanked(&mut new));
    old == new && (old_yanked == new_yanked || (old_yanked.is_null() && new_yanked.is_string()))
}

/// Download the archives of `release` and check them against the release
/// file and with [`verify_plugin`].
async fn check_archives(
    record: &PluginRecord,
    release: &ReleaseRecord,
    path: &Path,
    observer: &dyn ProgressObserver,
    problems: &mut Vec<String>,
) -> Result<()> {
    for asset in &release.assets {
        let file = format!(
            "{}-{}-{}.tar.gz",
            record.name, release.version, asset.target
        );
        let mut problem =
            |reason: String| problems.push(format!("{}: {file}: {reason}", path.display()));
        let bytes =
            match fetch_pinned(&PinnedAsset::from(asset), None, FileUrls::Allow, observer).await {
                Ok(bytes) => bytes,
                Err(e) => {
                    problem(e.to_string());
                    continue;
                }
            };
        let tmp = tempfile::tempdir()?;
        let extracted = match extract_tarball(&bytes, tmp.path())
            .and_then(|()| find_extracted_subdir(tmp.path()))
        {
            Ok(extracted) => extracted,
            Err(e) => {
                problem(e.to_string());
                continue;
            }
        };
        drop(bytes);
        // Name and version are checked against the release file below.
        let report = verify_plugin(&extracted);
        for reason in &report.problems {
            problem(reason.clone());
        }
        if report.api.is_some_and(|api| api != release.api) {
            problem(format!(
                "plugin API {} differs from the release file's {}",
                report.api.map_or_default(|api| api.to_string()),
                release.api
            ));
        }
        for reason in archive_manifest_problems(record, release, &extracted) {
            problem(reason);
        }
    }
    Ok(())
}

/// How the manifest of the plugin extracted to `extracted` disagrees with the
/// registry.
fn archive_manifest_problems(
    record: &PluginRecord,
    release: &ReleaseRecord,
    extracted: &Path,
) -> Vec<String> {
    let mut problems = Vec::new();
    let Ok(manifest) = parse_manifest_unchecked(&extracted.join("plugin.toml")) else {
        // verify_plugin already reported why.
        return problems;
    };
    if manifest.plugin.name != record.name {
        problems.push(format!(
            "holds plugin '{}', not '{}'",
            manifest.plugin.name, record.name
        ));
    }
    if !same_version(&manifest.plugin.version, &release.version.to_string()) {
        problems.push(format!(
            "holds version {}, not {}",
            manifest.plugin.version, release.version
        ));
    }
    if manifest.plugin.plugin_type != record.plugin_type {
        problems.push("plugin type differs from plugin.json".to_string());
    }
    if release.runtime == Runtime::Wasm
        && release.capabilities.as_ref() != Some(&ReleaseCapabilities::from(&manifest.capabilities))
    {
        problems.push("capabilities differ from the release file".to_string());
    }
    if record.official
        && release.runtime == Runtime::Python
        && let Some(requirements) = manifest
            .runtime
            .python
            .as_ref()
            .and_then(|python| python.requirements.as_ref())
    {
        match std::fs::read_to_string(extracted.join(requirements)) {
            Ok(text) if hash_locked(&text) => {}
            Ok(_) => {
                problems.push("official Python plugins need hash-locked requirements".to_string());
            }
            Err(e) => problems.push(format!("requirements file {}: {e}", requirements.display())),
        }
    }
    problems
}

/// Whether every requirement in a requirements file pins its hashes.
fn hash_locked(requirements: &str) -> bool {
    let joined = requirements.replace("\\\n", " ");
    joined
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .all(|line| line.contains("--hash="))
}

/// Add the release `draft` (from `malbox daemon plugin package`) to the
/// registry in `dir`, its archives hosted under `url_base`.
///
/// # Errors
///
/// Returns [`RegistryError::UnsupportedSchema`] for a draft of another schema
/// version, [`RegistryError::PluginNotFound`] when the registry does not list
/// the plugin, [`RegistryError::InvalidMetadata`] when the release exists
/// already, and I/O and JSON errors from reading the registry or writing the
/// release file.
pub fn add_release(
    dir: &Path,
    draft: &ReleaseDraft,
    url_base: &str,
    provenance: Provenance,
) -> Result<AddedRelease> {
    if draft.schema_version != ReleaseDraft::SCHEMA_VERSION {
        return Err(RegistryError::UnsupportedSchema {
            what: "release draft".to_string(),
            found: draft.schema_version,
            supported: ReleaseDraft::SCHEMA_VERSION,
        });
    }
    let plugin_dir = dir.join("plugins").join(&draft.name);
    if !plugin_dir.join("plugin.json").is_file() {
        return Err(RegistryError::PluginNotFound(draft.name.clone()));
    }
    let path = dir.join(release_file(&draft.name, &draft.version));
    let exists = || RegistryError::InvalidMetadata {
        what: path.display().to_string(),
        reason: "release already exists".to_string(),
    };
    if path.exists() {
        return Err(exists());
    }
    let catalog = Catalog::load(dir)?;
    let previous = catalog
        .plugins
        .get(&draft.name)
        .and_then(|record| record.releases.iter().find(|r| r.version < draft.version));
    let sensitive_change =
        previous.is_none_or(|previous| previous.capabilities != draft.capabilities);

    let url_base = url_base.trim_end_matches('/');
    let release = ReleaseRecord {
        schema_version: ReleaseRecord::SCHEMA_VERSION,
        version: draft.version.clone(),
        api: draft.api,
        commit: draft.commit.clone(),
        runtime: draft.runtime,
        provenance,
        yanked: None,
        capabilities: draft.capabilities.clone(),
        assets: draft
            .assets
            .iter()
            .map(|asset| AssetRecord {
                target: asset.target,
                url: format!("{url_base}/{}", asset.file),
                sha256: asset.sha256.clone(),
                size: asset.size,
            })
            .collect(),
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut json = serde_json::to_string_pretty(&release)?;
    json.push('\n');
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                exists()
            } else {
                RegistryError::Io(e)
            }
        })?;
    std::io::Write::write_all(&mut file, json.as_bytes())?;
    Ok(AddedRelease {
        path,
        sensitive_change,
    })
}

/// Download the archives of every plugin of `set` into `dest`, named by
/// their SHA-256, for use as `[plugins] asset_mirror`; `scope` picks the
/// releases. Archives already in `dest` are kept. Returns how many were
/// written.
///
/// # Errors
///
/// Returns the download and checksum errors of the first archive that
/// cannot be fetched, and I/O errors from writing `dest`.
pub async fn mirror_assets(
    set: &RegistrySet,
    dest: &Path,
    scope: MirrorScope,
    observer: &dyn ProgressObserver,
) -> Result<usize> {
    std::fs::create_dir_all(dest)?;
    let mut written = 0_usize;
    for registry in &set.registries {
        let file_urls = if registry.is_local() {
            FileUrls::Allow
        } else {
            FileUrls::Refuse
        };
        for record in registry.catalog.plugins.values() {
            let releases: Vec<&ReleaseRecord> = match scope {
                MirrorScope::AllVersions => record.releases.iter().collect(),
                MirrorScope::Newest => {
                    let mut live = record.releases.iter().filter(|r| r.yanked.is_none());
                    let newest = live.next();
                    let stable = newest
                        .filter(|r| !r.version.pre.is_empty())
                        .and_then(|_| live.find(|r| r.version.pre.is_empty()));
                    newest.into_iter().chain(stable).collect()
                }
            };
            for asset in releases.iter().flat_map(|r| &r.assets) {
                let target = dest.join(&asset.sha256);
                if std::fs::read(&target).is_ok_and(|bytes| sha256_hex(&bytes) == asset.sha256) {
                    continue;
                }
                let step = format!("Mirroring {} {}", record.name, asset.target);
                observer.step_started(&step);
                let bytes = fetch_pinned(&PinnedAsset::from(asset), None, file_urls, observer)
                    .await
                    .inspect_err(|e| observer.step_failed(&step, &e.to_string()))?;
                let mut file = tempfile::NamedTempFile::new_in(dest)?;
                std::io::Write::write_all(&mut file, &bytes)?;
                file.persist(&target)
                    .map_err(|e| RegistryError::Io(e.error))?;
                observer.step_completed(&step, &asset.sha256);
                written += 1;
            }
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements_must_all_be_hashed() {
        let locked = "# generated\nattrs==24.1.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n\nidna==3.7 --hash=sha256:cc\n";
        assert!(hash_locked(locked));
        assert!(!hash_locked("attrs==24.1.0\n"));
        assert!(!hash_locked(&format!("{locked}requests==2.0\n")));
    }

    #[test]
    fn only_setting_yanked_is_allowed() {
        let old = br#"{"version": "1.0.0", "commit": "a"}"#;
        assert!(only_yanked(old, br#"{"commit": "a", "version": "1.0.0"}"#));
        assert!(only_yanked(
            old,
            br#"{"version": "1.0.0", "commit": "a", "yanked": "broken"}"#
        ));
        assert!(!only_yanked(old, br#"{"version": "1.0.0", "commit": "b"}"#));
        assert!(!only_yanked(
            br#"{"version": "1.0.0", "yanked": "x"}"#,
            br#"{"version": "1.0.0"}"#
        ));
    }

    #[test]
    fn release_files_are_recognised() {
        assert!(is_release_file("plugins/p/releases/1.0.0.json"));
        assert!(!is_release_file("plugins/p/plugin.json"));
        assert!(!is_release_file("plugins/p/releases/notes.md"));
    }
}
