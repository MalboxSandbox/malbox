use crate::build::{
    BuildOptions, PackageKind, build_target, package_kind, package_targets, staged_artifact,
};
use crate::catalog::is_plain_subdir;
use crate::error::{RegistryError, Result};
use crate::install::{
    InstalledPlugin, StageChecks, load_manifest, prepare_staged, replace_installed,
    verify_staged_plugin,
};
use crate::resolve::SourceRef;
use crate::target::Target;
use malbox_installer::progress::ProgressObserver;
use malbox_plugin_core::manifest::PluginManifest;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};

pub use malbox_installer::build_parse::{parse_cargo_artifact, parse_cmake_progress};

/// Build system detected in a plugin source tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BuildSystem {
    /// Rust crate built with `cargo` (`Cargo.toml`).
    Cargo,
    /// C/C++ project built with `cmake` (`CMakeLists.txt`).
    CMake,
    /// Python project (`setup.py` or `pyproject.toml`); needs no build tool.
    Python,
}

/// Detect the build system of `repo_dir` from its marker files.
///
/// # Errors
///
/// Returns [`RegistryError::BuildFailed`] if no supported marker file is present.
pub fn detect_build_system(repo_dir: &Path) -> Result<BuildSystem> {
    if repo_dir.join("Cargo.toml").exists() {
        Ok(BuildSystem::Cargo)
    } else if repo_dir.join("CMakeLists.txt").exists() {
        Ok(BuildSystem::CMake)
    } else if repo_dir.join("setup.py").exists() || repo_dir.join("pyproject.toml").exists() {
        Ok(BuildSystem::Python)
    } else {
        Err(RegistryError::BuildFailed {
            plugin: repo_dir.display().to_string(),
            reason: "no recognized build system found (expected Cargo.toml, CMakeLists.txt, setup.py, or pyproject.toml)".into(),
        })
    }
}

/// Locate the executable `name` on `PATH`.
///
/// # Errors
///
/// Returns [`RegistryError::ToolNotFound`] if it is not on `PATH`.
pub fn check_tool(name: &str) -> Result<PathBuf> {
    which::which(name).map_err(|_| RegistryError::ToolNotFound(name.to_string()))
}

/// Result of building and installing a plugin from a git source.
#[derive(Debug)]
pub struct SourceBuildOutcome {
    /// The installed plugin directory.
    pub installed: InstalledPlugin,
    /// Commit SHA that was built; empty if it could not be determined.
    pub commit: String,
}

/// Check `clone_url` out at `source_ref` into the empty directory `dest`,
/// without history.
///
/// # Errors
///
/// Returns [`RegistryError::ToolNotFound`] when git is missing and
/// [`RegistryError::BuildFailed`] when a git step fails.
pub async fn checkout(
    clone_url: &str,
    source_ref: &SourceRef,
    dest: &Path,
    plugin_name: &str,
    observer: &dyn ProgressObserver,
) -> Result<()> {
    const STEP: &str = "Cloning repository";
    observer.step_started(STEP);
    let cloned: Result<()> = async {
        check_tool("git")?;
        match source_ref {
            SourceRef::Named(git_ref) => {
                run_command_streaming(
                    "git",
                    &["clone", "--depth", "1", "--branch", git_ref, clone_url, "."],
                    dest,
                    plugin_name,
                    "git clone failed",
                    observer,
                )
                .await?;
            }
            SourceRef::Commit(sha) => {
                // GitHub allows fetching a reachable commit by its full SHA. Do a
                // shallow init + fetch + checkout so we never download full history.
                for (args, ctx) in [
                    (vec!["init", "-q"], "git init failed"),
                    (
                        vec!["remote", "add", "origin", clone_url],
                        "git remote add failed",
                    ),
                    (
                        vec!["fetch", "--depth", "1", "origin", sha.as_str()],
                        "git fetch failed (for --rev, pass the full 40-char commit SHA)",
                    ),
                    (vec!["checkout", "-q", "FETCH_HEAD"], "git checkout failed"),
                ] {
                    run_command_streaming("git", &args, dest, plugin_name, ctx, observer).await?;
                }
            }
        }
        Ok(())
    }
    .await;
    match &cloned {
        Ok(()) => observer.step_completed(STEP, ""),
        Err(e) => observer.step_failed(STEP, &e.to_string()),
    }
    cloned
}

/// Clone `clone_url` at `source_ref`, build the plugin in its `subdir` (the
/// repository root when `None`), check the result against `checks`, and
/// install it into `plugins_dir/<plugin_name>`.
///
/// # Errors
///
/// Returns [`RegistryError::InvalidSpecifier`] for a `subdir` that leaves the
/// repository, [`RegistryError::BuildFailed`] if a git step or the build
/// fails, [`RegistryError::ToolNotFound`] for a missing toolchain, check
/// failures (version mismatch, incompatible or unreadable plugin API), and
/// I/O or manifest errors while staging the result.
pub async fn build_from_source(
    clone_url: &str,
    source_ref: &SourceRef,
    subdir: Option<&str>,
    plugin_name: &str,
    plugins_dir: &Path,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<SourceBuildOutcome> {
    if let Some(subdir) = subdir
        && !is_plain_subdir(subdir)
    {
        return Err(RegistryError::InvalidSpecifier(format!(
            "plugin path '{subdir}' must be a relative path inside the repository"
        )));
    }
    let clone_dir = tempfile::tempdir()?;
    checkout(
        clone_url,
        source_ref,
        clone_dir.path(),
        plugin_name,
        observer,
    )
    .await?;
    let source_dir = match subdir {
        Some(subdir) => clone_dir.path().join(subdir),
        None => clone_dir.path().to_path_buf(),
    };

    let manifest = detect(&source_dir, checks, observer)?;
    let installed = build_and_stage(
        &source_dir,
        &manifest,
        plugin_name,
        plugins_dir,
        checks,
        observer,
    )
    .await?;

    let commit = capture_head_commit(clone_dir.path())
        .await
        .unwrap_or_default();

    Ok(SourceBuildOutcome { installed, commit })
}

/// Read the manifest of `source_dir` and report what it builds into.
fn detect(
    source_dir: &Path,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<PluginManifest> {
    const STEP: &str = "Detecting build system";
    observer.step_started(STEP);
    match load_manifest(source_dir, checks.api_check) {
        Ok(manifest) => {
            observer.step_completed(STEP, package_kind(&manifest, source_dir).as_str());
            Ok(manifest)
        }
        Err(e) => {
            observer.step_failed(STEP, &e.to_string());
            Err(e)
        }
    }
}

/// Build every target of the plugin in `source_dir` (in place, reusing the
/// caller's build cache) into one staged directory, check it against
/// `checks`, and install it into `plugins_dir/<plugin_name>`; a failed check
/// leaves any existing installation untouched.
async fn build_and_stage(
    source_dir: &Path,
    manifest: &PluginManifest,
    plugin_name: &str,
    plugins_dir: &Path,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<InstalledPlugin> {
    let kind = package_kind(manifest, source_dir);
    std::fs::create_dir_all(plugins_dir)?;
    let staging = tempfile::tempdir_in(plugins_dir)?;
    let staging_plugin = staging.path().join(plugin_name);

    let cpp_sdk = BTreeMap::new();
    let opts = BuildOptions { cpp_sdk: &cpp_sdk };
    for target in source_targets(source_dir, manifest, kind)? {
        build_target(
            source_dir,
            manifest,
            kind,
            target,
            &staging_plugin,
            &opts,
            observer,
        )
        .await?;
    }

    observer.step_started("Validating plugin manifest");
    let verified = verify_staged_plugin(&staging_plugin, checks)
        .inspect_err(|e| observer.step_failed("Validating plugin manifest", &e.to_string()))?;
    observer.step_completed("Validating plugin manifest", "");
    let pins = prepare_staged(&staging_plugin, &verified, observer).await?;

    observer.step_started("Installing to plugins directory");
    let dest = plugins_dir.join(plugin_name);
    replace_installed(&staging_plugin, &dest, staging.path())
        .inspect_err(|e| observer.step_failed("Installing to plugins directory", &e.to_string()))?;
    observer.step_completed("Installing to plugins directory", "");

    Ok(verified.into_installed(dest, pins))
}

/// The targets of the plugin in `source_dir` to stage: every one of `kind`,
/// except that a guest plugin directory with nothing to build (an unpacked
/// release, say) stages only the platforms it holds a binary for.
fn source_targets(
    source_dir: &Path,
    manifest: &PluginManifest,
    kind: PackageKind,
) -> Result<Vec<Target>> {
    let targets = package_targets(manifest, kind)?;
    let prebuilt = matches!(kind, PackageKind::GuestAgent | PackageKind::GuestHelper)
        && !matches!(
            detect_build_system(source_dir),
            Ok(BuildSystem::Cargo | BuildSystem::CMake)
        );
    if !prebuilt {
        return Ok(targets);
    }
    let present: Vec<Target> = targets
        .iter()
        .copied()
        .filter(|&target| {
            matches!(&staged_artifact(manifest, kind, target),
                Ok(Some(file)) if source_dir.join(file).is_file())
        })
        .collect();
    // With no binary at all, every target is attempted so the error names
    // what is missing.
    Ok(if present.is_empty() { targets } else { present })
}

async fn run_command_streaming(
    program: &str,
    args: &[&str],
    cwd: &Path,
    plugin_name: &str,
    context: &str,
    observer: &dyn ProgressObserver,
) -> Result<ExitStatus> {
    let mut command = tokio::process::Command::new(program);
    command.args(args).current_dir(cwd);
    run_streaming(command, plugin_name, context, observer, &mut |line| {
        observer.build_output(line);
    })
    .await
}

/// Run `command`, passing each stdout line to `on_stdout` and each stderr
/// line to `observer`; a failure carries `context` and the stderr.
pub(crate) async fn run_streaming(
    mut command: tokio::process::Command,
    plugin_name: &str,
    context: &str,
    observer: &dyn ProgressObserver,
    on_stdout: &mut (dyn FnMut(&str) + Send),
) -> Result<ExitStatus> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");

    let mut stdout_reader = BufReader::new(stdout).lines();
    let mut stderr_reader = BufReader::new(stderr).lines();

    let mut stderr_buf = String::new();
    let mut stdout_open = true;
    let mut stderr_open = true;
    while stdout_open || stderr_open {
        tokio::select! {
            line = stdout_reader.next_line(), if stdout_open => match line? {
                Some(line) => on_stdout(&line),
                None => stdout_open = false,
            },
            line = stderr_reader.next_line(), if stderr_open => match line? {
                Some(line) => {
                    stderr_buf.push_str(&line);
                    stderr_buf.push('\n');
                    observer.build_output(&line);
                }
                None => stderr_open = false,
            },
        }
    }

    let status = child.wait().await?;

    if !status.success() {
        return Err(RegistryError::BuildFailed {
            plugin: plugin_name.to_string(),
            reason: format!("{context}: {stderr_buf}"),
        });
    }
    Ok(status)
}

pub(crate) fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

/// Directories to omit when installing a script plugin's source tree.
const SKIPPED_DIRS: [&str; 9] = [
    ".git",
    "__pycache__",
    "target",
    ".venv",
    "malbox-data",
    "node_modules",
    "dist",
    ".ruff_cache",
    ".pytest_cache",
];

/// Copy a script plugin's sources, leaving out [`SKIPPED_DIRS`].
pub(crate) fn copy_dir_contents(src: &Path, dst: &Path) -> Result<()> {
    walk_tree(src, Some(dst), &SKIPPED_DIRS)
}

/// Check every component before `read_dir` can follow a directory symlink.
/// Walking components also removes trailing separators that would make
/// `symlink_metadata` follow a link at the root of the asset tree.
pub(crate) fn check_assets_root(dir: &Path) -> Result<()> {
    let mut path = PathBuf::new();
    for component in dir.components() {
        path.push(component);
        let meta = std::fs::symlink_metadata(&path)?;
        if !meta.is_dir() {
            return Err(RegistryError::InvalidPlugin {
                path,
                reason: if meta.is_symlink() {
                    "assets directory path contains a symlink".into()
                } else {
                    "expected an assets directory, not a file".into()
                },
            });
        }
    }
    Ok(())
}

/// Check a declared guest asset directory before provisioning.
///
/// # Errors
///
/// Returns [`RegistryError::InvalidPlugin`] for a symlink anywhere in the
/// path or tree, a non-directory root or a special file, and
/// [`RegistryError::Io`] if the directory is missing or cannot be read.
pub fn validate_assets(dir: &Path) -> Result<()> {
    check_assets_root(dir)?;
    walk_tree(dir, None, &[])
}

/// Check all entries and optionally copy them. Assets are deployed verbatim,
/// including directories named `dist`, `target`, etc.
pub(crate) fn walk_tree(src: &Path, dst: Option<&Path>, skipped_dirs: &[&str]) -> Result<()> {
    if let Some(dst) = dst {
        std::fs::create_dir_all(dst)?;
    }
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            let name = entry.file_name();
            if skipped_dirs.iter().any(|skipped| name == *skipped) {
                continue;
            }
            let target = dst.map(|dir| dir.join(name));
            walk_tree(&entry.path(), target.as_deref(), skipped_dirs)?;
        } else if file_type.is_file() {
            if let Some(dst) = dst {
                std::fs::copy(entry.path(), dst.join(entry.file_name()))?;
            }
        } else {
            return Err(RegistryError::InvalidPlugin {
                path: entry.path(),
                reason:
                    "only regular files and directories are supported; no symlinks or special files"
                        .into(),
            });
        }
    }
    Ok(())
}

async fn capture_head_commit(cwd: &Path) -> Result<String> {
    let output = tokio::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await?;
    if !output.status.success() {
        return Ok(String::new());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Current HEAD commit of a remote branch, read cheaply over the network
/// without cloning. Used by `update` to decide whether a branch pin moved.
///
/// # Errors
///
/// Returns [`RegistryError::Io`] if git cannot be spawned, or
/// [`RegistryError::BuildFailed`] if `git ls-remote` fails or the branch is absent.
pub async fn remote_branch_head(clone_url: &str, branch: &str) -> Result<String> {
    let output = tokio::process::Command::new("git")
        .args(["ls-remote", clone_url, &format!("refs/heads/{branch}")])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;
    if !output.status.success() {
        return Err(RegistryError::BuildFailed {
            plugin: branch.to_string(),
            reason: format!(
                "git ls-remote failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ),
        });
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let sha = stdout
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string();
    if sha.is_empty() {
        return Err(RegistryError::BuildFailed {
            plugin: branch.to_string(),
            reason: format!("branch '{branch}' not found on remote"),
        });
    }
    Ok(sha)
}

/// Install a plugin from a local directory: build it in place (reusing the
/// caller's build cache) when it has something to build, else copy it as an
/// already-built plugin. The staged copy is checked against `checks` before
/// it replaces any existing installation.
///
/// # Errors
///
/// Returns [`RegistryError::InvalidPlugin`] if `path` is not a directory or lacks
/// `plugin.toml`, manifest errors, toolchain and build failures, check failures
/// (incompatible or unreadable plugin API), and I/O errors while copying or
/// staging.
pub async fn install_from_local(
    path: &Path,
    plugin_name: &str,
    plugins_dir: &Path,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<InstalledPlugin> {
    if !path.is_dir() {
        return Err(RegistryError::InvalidPlugin {
            path: path.to_path_buf(),
            reason: "not a directory".into(),
        });
    }
    let manifest = detect(path, checks, observer)?;
    build_and_stage(path, &manifest, plugin_name, plugins_dir, checks, observer).await
}
