use crate::build::{
    BuildOptions, PackageKind, artifact_name, build_target, package_kind, package_targets,
    stage_assets, stage_file, stage_manifest, staged_artifact,
};
use crate::catalog::{ReleaseCapabilities, Runtime, is_lower_hex};
use crate::error::{RegistryError, Result};
use crate::install::{StageChecks, verify_staged_plugin};
use crate::resolve::ApiCheck;
use crate::source::set_executable;
use crate::target::Target;
use malbox_installer::progress::ProgressObserver;
use malbox_plugin_core::api::ApiVersion;
use malbox_plugin_core::manifest::{PluginManifest, parse_manifest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// What [`package_plugin`] builds and where it puts the archives.
#[derive(Debug, Clone, Default)]
pub struct PackageOptions {
    /// Directory the archives and the release draft are written to.
    pub out_dir: PathBuf,
    /// Source commit recorded in the draft; `HEAD` of the source directory's
    /// repository when `None`.
    pub commit: Option<String>,
    /// Release tag the manifest version must match: `v<version>` or
    /// `<name>-v<version>`.
    pub expect_tag: Option<String>,
    /// Targets to package; all of the plugin's targets when empty.
    pub targets: Vec<Target>,
    /// Already-built artefacts to package instead of building, per target.
    pub artifacts: BTreeMap<Target, PathBuf>,
    /// Installed malbox C++ SDK per target, for `CMake` plugins.
    pub cpp_sdk: BTreeMap<Target, PathBuf>,
}

/// One packaged archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackagedAsset {
    /// What the archive runs on.
    pub target: Target,
    /// Archive file name, `<name>-<version>-<target>.tar.gz`.
    pub file: String,
    /// SHA-256 of the archive as lowercase hex.
    pub sha256: String,
    /// Archive size in bytes.
    pub size: u64,
}

/// `<name>-<version>.release.json`: what a registry needs to list the
/// packaged release, short of where its archives will be hosted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseDraft {
    /// File format version.
    pub schema_version: u32,
    /// Plugin name.
    pub name: String,
    /// Release version.
    pub version: semver::Version,
    /// Plugin API the release targets.
    pub api: ApiVersion,
    /// Source commit the archives were built from.
    pub commit: String,
    /// What executes the release.
    pub runtime: Runtime,
    /// Capabilities a WASM release asks for.
    pub capabilities: Option<ReleaseCapabilities>,
    /// The packaged archives.
    pub assets: Vec<PackagedAsset>,
}

impl ReleaseDraft {
    /// The only draft schema version this build reads and writes.
    pub const SCHEMA_VERSION: u32 = 1;
}

/// What a plugin source directory packages into, and what was packaged.
#[derive(Debug, Clone, Serialize)]
pub struct PackageOutcome {
    /// Plugin name.
    pub name: String,
    /// Plugin version.
    pub version: String,
    /// What kind of artefact the plugin builds into.
    pub kind: PackageKind,
    /// Name of the built binary without `.exe`.
    pub artifact: String,
    /// Cargo package that is built (`[build] package`).
    pub package: Option<String>,
    /// Targets the plugin is built for.
    pub targets: Vec<Target>,
    /// Packaged archives; empty for [`describe`].
    pub assets: Vec<PackagedAsset>,
    /// The written release draft; `None` for [`describe`].
    pub draft: Option<PathBuf>,
}

fn failed(manifest: &PluginManifest, reason: String) -> RegistryError {
    RegistryError::BuildFailed {
        plugin: manifest.plugin.name.clone(),
        reason,
    }
}

/// Read the manifest of `source_dir` and work out what it packages into.
fn plan(source_dir: &Path) -> Result<(PluginManifest, PackageOutcome)> {
    let manifest = parse_manifest(&source_dir.join("plugin.toml"))?;
    let kind = package_kind(&manifest, source_dir);
    let outcome = PackageOutcome {
        name: manifest.plugin.name.clone(),
        version: manifest.plugin.version.clone(),
        kind,
        artifact: artifact_name(&manifest),
        package: manifest.build.as_ref().and_then(|b| b.package.clone()),
        targets: package_targets(&manifest, kind)?,
        assets: Vec::new(),
        draft: None,
    };
    Ok((manifest, outcome))
}

/// What the plugin in `source_dir` packages into, without building anything.
///
/// # Errors
///
/// Returns [`RegistryError::Manifest`] for a missing or invalid `plugin.toml`
/// and [`RegistryError::BuildFailed`] when the plugin cannot be built on this
/// host.
pub fn describe(source_dir: &Path) -> Result<PackageOutcome> {
    plan(source_dir).map(|(_, outcome)| outcome)
}

/// Build the plugin in `source_dir` and write one archive per target, named
/// `<name>-<version>-<target>.tar.gz`, plus `<name>-<version>.release.json`
/// into `opts.out_dir`. The archives are reproducible: the same staged files
/// give the same bytes.
///
/// # Errors
///
/// Returns [`RegistryError::Manifest`] for an invalid `plugin.toml`,
/// [`RegistryError::VersionMismatch`] when `opts.expect_tag` does not name the
/// manifest version, [`RegistryError::BuildFailed`] for an unknown target, an
/// artefact that cannot be used, a failed build, or an unknown source commit,
/// the failures of the staged plugin's checks (plugin API included), and
/// [`RegistryError::InvalidPlugin`] for a symlink among the packaged files.
pub async fn package_plugin(
    source_dir: &Path,
    opts: &PackageOptions,
    observer: &dyn ProgressObserver,
) -> Result<PackageOutcome> {
    let (manifest, mut outcome) = plan(source_dir)?;
    let name = &manifest.plugin.name;
    let version = &manifest.plugin.version;
    let fail = |reason: String| failed(&manifest, reason);

    if let Some(tag) = &opts.expect_tag
        && *tag != format!("v{version}")
        && *tag != format!("{name}-v{version}")
    {
        return Err(RegistryError::VersionMismatch {
            plugin: name.clone(),
            tag_version: tag.clone(),
            manifest_version: version.clone(),
        });
    }
    let built_targets = |targets: &[Target]| {
        targets
            .iter()
            .map(|t| t.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    for target in opts.targets.iter().chain(opts.artifacts.keys()) {
        if !outcome.targets.contains(target) {
            return Err(fail(format!(
                "target {target} is not one this plugin is built for ({})",
                built_targets(&outcome.targets)
            )));
        }
    }
    let targets: Vec<Target> = outcome
        .targets
        .iter()
        .copied()
        .filter(|t| opts.targets.is_empty() || opts.targets.contains(t))
        .collect();
    let commit = match &opts.commit {
        Some(commit) => commit.clone(),
        None => head_commit(source_dir)
            .await
            .ok_or_else(|| fail("cannot determine the source commit; pass --commit".to_string()))?,
    };
    if !is_lower_hex(&commit, 40) {
        return Err(fail(format!(
            "source commit '{commit}' is not a full commit: 40 lowercase hex digits"
        )));
    }

    std::fs::create_dir_all(&opts.out_dir)?;
    let mut api = None;
    for target in targets {
        let (asset, staged_api) =
            package_target(source_dir, &manifest, outcome.kind, target, opts, observer).await?;
        if *api.get_or_insert(staged_api) != staged_api {
            return Err(fail(
                "the plugin's targets were built against different plugin APIs".to_string(),
            ));
        }
        outcome.assets.push(asset);
    }

    let draft = ReleaseDraft {
        schema_version: ReleaseDraft::SCHEMA_VERSION,
        name: name.clone(),
        version: semver::Version::parse(version)
            .map_err(|e| fail(format!("version '{version}' is not semver: {e}")))?,
        api: api.ok_or_else(|| fail("no target was packaged".to_string()))?,
        commit,
        runtime: match outcome.kind {
            PackageKind::Wasm => Runtime::Wasm,
            PackageKind::Python => Runtime::Python,
            _ => Runtime::Native,
        },
        capabilities: (outcome.kind == PackageKind::Wasm)
            .then(|| ReleaseCapabilities::from(&manifest.capabilities)),
        assets: outcome.assets.clone(),
    };
    let draft_path = opts.out_dir.join(format!("{name}-{version}.release.json"));
    let mut json = serde_json::to_string_pretty(&draft)?;
    json.push('\n');
    std::fs::write(&draft_path, json)?;
    outcome.draft = Some(draft_path);
    Ok(outcome)
}

/// Build or stage `target` of the plugin, check it, and pack it into
/// `opts.out_dir`; returns the archive and the plugin API it targets.
async fn package_target(
    source_dir: &Path,
    manifest: &PluginManifest,
    kind: PackageKind,
    target: Target,
    opts: &PackageOptions,
    observer: &dyn ProgressObserver,
) -> Result<(PackagedAsset, ApiVersion)> {
    let (name, version) = (&manifest.plugin.name, &manifest.plugin.version);
    let tmp = tempfile::tempdir()?;
    let staged = tmp.path().join(name);
    if let Some(artifact) = opts.artifacts.get(&target) {
        stage_prebuilt(
            source_dir, manifest, kind, target, artifact, &staged, observer,
        )
        .await?;
    } else {
        let build_opts = BuildOptions {
            cpp_sdk: &opts.cpp_sdk,
        };
        build_target(
            source_dir,
            manifest,
            kind,
            target,
            &staged,
            &build_opts,
            observer,
        )
        .await?;
    }

    let checks = StageChecks {
        expected_version: Some(version.clone()),
        expected_name: Some(name.clone()),
        api_check: ApiCheck::Enforce,
        ..StageChecks::default()
    };
    let file = format!("{name}-{version}-{target}.tar.gz");
    let step = format!("Packaging {file}");
    observer.step_started(&step);
    let packed = check_staged(manifest, &staged, &checks).and_then(|staged_api| {
        let (sha256, size) = pack_dir(&staged, name, &opts.out_dir.join(&file))?;
        Ok((staged_api, sha256, size))
    });
    let (staged_api, sha256, size) =
        packed.inspect_err(|e| observer.step_failed(&step, &e.to_string()))?;
    observer.step_completed(&step, &format!("sha256:{}", &sha256[..12]));
    Ok((
        PackagedAsset {
            target,
            file,
            sha256,
            size,
        },
        staged_api,
    ))
}

/// Stage `plugin.toml` and the already-built `artifact` of `target`.
async fn stage_prebuilt(
    source_dir: &Path,
    manifest: &PluginManifest,
    kind: PackageKind,
    target: Target,
    artifact: &Path,
    staged: &Path,
    observer: &dyn ProgressObserver,
) -> Result<()> {
    let relative = match kind {
        PackageKind::Wasm | PackageKind::HostNative | PackageKind::GuestAgent => {
            staged_artifact(manifest, kind, target)?
        }
        _ => None,
    };
    let Some(relative) = relative else {
        return Err(failed(
            manifest,
            format!("--artifact is not accepted for {} plugins", kind.as_str()),
        ));
    };
    if !artifact.is_file() {
        return Err(failed(
            manifest,
            format!("artifact {} is not a file", artifact.display()),
        ));
    }
    stage_manifest(source_dir, manifest, staged)?;
    stage_file(artifact, staged, &relative)?;
    if kind != PackageKind::Wasm {
        set_executable(&staged.join(&relative))?;
    }
    if kind == PackageKind::GuestAgent {
        stage_assets(source_dir, manifest, staged, observer).await?;
    }
    Ok(())
}

/// Check the staged plugin as an install would; returns its plugin API.
fn check_staged(
    manifest: &PluginManifest,
    staged: &Path,
    checks: &StageChecks,
) -> Result<ApiVersion> {
    let verified = verify_staged_plugin(staged, checks)?;
    if let Some(requirements) = manifest
        .runtime
        .python
        .as_ref()
        .and_then(|python| python.requirements.as_ref())
        && !staged.join(requirements).is_file()
    {
        return Err(failed(
            manifest,
            format!("requirements file {} not found", requirements.display()),
        ));
    }
    verified.api().ok_or_else(|| {
        failed(
            manifest,
            "cannot determine the plugin API of the packaged plugin".to_string(),
        )
    })
}

/// `HEAD` of the repository holding `source_dir`.
async fn head_commit(source_dir: &Path) -> Option<String> {
    let output = tokio::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(source_dir)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Files and directories under `dir`, as paths relative to it, sorted.
fn walk(dir: &Path, relative: &Path, entries: &mut Vec<PathBuf>) -> Result<()> {
    let mut names: Vec<_> = std::fs::read_dir(dir.join(relative))?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<std::io::Result<_>>()?;
    names.sort();
    for name in names {
        let path = relative.join(name);
        let metadata = std::fs::symlink_metadata(dir.join(&path))?;
        if metadata.is_dir() {
            entries.push(path.clone());
            walk(dir, &path, entries)?;
        } else if metadata.is_file() {
            entries.push(path);
        } else {
            return Err(RegistryError::InvalidPlugin {
                path: dir.join(&path),
                reason: "only regular files and directories can be packaged".into(),
            });
        }
    }
    Ok(())
}

/// Pack the directory `staged` into the gzip-compressed tarball `out_file`,
/// under the single top-level directory `top_dir`. Returns the archive's
/// SHA-256 (lowercase hex) and size.
///
/// The archive depends only on the names, contents and executable bits of the
/// packed files: entries are sorted, carry no owner and no timestamps, and
/// modes are normalised to 0755 (directories, executables) or 0644.
///
/// # Errors
///
/// Returns [`RegistryError::InvalidPlugin`] for a symlink or another special
/// file, and I/O errors from reading `staged` or writing `out_file`.
pub fn pack_dir(staged: &Path, top_dir: &str, out_file: &Path) -> Result<(String, u64)> {
    let mut entries = Vec::new();
    walk(staged, Path::new(""), &mut entries)?;

    let out = HashingWriter {
        inner: std::io::BufWriter::new(std::fs::File::create(out_file)?),
        hasher: Sha256::new(),
        len: 0,
    };
    let encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(out, flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    let header = |kind: tar::EntryType, mode: u32, size: u64| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(mode);
        header.set_size(size);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header
    };
    builder.append_data(
        &mut header(tar::EntryType::Directory, 0o755, 0),
        format!("{top_dir}/"),
        std::io::empty(),
    )?;
    for relative in entries {
        let path = staged.join(&relative);
        let name = Path::new(top_dir).join(&relative);
        let metadata = std::fs::metadata(&path)?;
        if metadata.is_dir() {
            let mut name = name.into_os_string();
            name.push("/");
            builder.append_data(
                &mut header(tar::EntryType::Directory, 0o755, 0),
                name,
                std::io::empty(),
            )?;
        } else {
            let executable = metadata.permissions().mode() & 0o111 != 0;
            let mode = if executable { 0o755 } else { 0o644 };
            builder.append_data(
                &mut header(tar::EntryType::Regular, mode, metadata.len()),
                name,
                std::fs::File::open(&path)?,
            )?;
        }
    }
    let mut out = builder.into_inner()?.finish()?;
    out.inner.flush()?;
    Ok((hex::encode(out.hasher.finalize()), out.len))
}

/// Writes through to `inner` while hashing and counting what passes.
struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    len: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        self.len += u64::try_from(written).unwrap_or(u64::MAX);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
