use crate::error::{RegistryError, Result};
use crate::install::{
    InstalledPlugin, StageChecks, load_manifest, prepare_staged, replace_installed,
    verify_staged_plugin,
};
use crate::resolve::SourceRef;
use malbox_installer::progress::ProgressObserver;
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

fn validate_toolchain(build_system: BuildSystem) -> Result<()> {
    check_tool("git")?;
    match build_system {
        BuildSystem::Cargo => {
            check_tool("cargo")?;
        }
        BuildSystem::CMake => {
            check_tool("cmake")?;
        }
        BuildSystem::Python => {}
    }
    Ok(())
}

/// Result of building and installing a plugin from a git source.
#[derive(Debug)]
pub struct SourceBuildOutcome {
    /// The installed plugin directory.
    pub installed: InstalledPlugin,
    /// Commit SHA that was built; empty if it could not be determined.
    pub commit: String,
}

/// Clone `clone_url` at `source_ref`, build it (a WASM plugin's committed
/// component is staged as is), check the result against `checks`, and install
/// it into `plugins_dir/<plugin_name>`.
///
/// # Errors
///
/// Returns [`RegistryError::BuildFailed`] if a git step or the build fails or no
/// build system is detected, [`RegistryError::ToolNotFound`] for a missing
/// toolchain, check failures (version mismatch, incompatible or unreadable
/// plugin API), and I/O or manifest errors while staging the result.
pub async fn build_from_source(
    clone_url: &str,
    source_ref: &SourceRef,
    plugin_name: &str,
    plugins_dir: &Path,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<SourceBuildOutcome> {
    let clone_dir = tempfile::tempdir()?;

    observer.step_started("Cloning repository");
    match source_ref {
        SourceRef::Named(git_ref) => {
            run_command_streaming(
                "git",
                &["clone", "--depth", "1", "--branch", git_ref, clone_url, "."],
                clone_dir.path(),
                plugin_name,
                "git clone failed",
                observer,
            )
            .await
            .inspect_err(|e| observer.step_failed("Cloning repository", &e.to_string()))?;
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
                run_command_streaming("git", &args, clone_dir.path(), plugin_name, ctx, observer)
                    .await
                    .inspect_err(|e| observer.step_failed("Cloning repository", &e.to_string()))?;
            }
        }
    }
    observer.step_completed("Cloning repository", "");

    observer.step_started("Detecting build system");
    let manifest = load_manifest(clone_dir.path(), checks.api_check)
        .inspect_err(|e| observer.step_failed("Detecting build system", &e.to_string()))?;
    let installed = if manifest.is_wasm() {
        // The committed component is the artifact; see `install_from_local`.
        observer.step_completed("Detecting build system", "prebuilt component");
        copy_prebuilt_local(clone_dir.path(), plugin_name, plugins_dir, checks, observer).await?
    } else {
        let build_system = detect_build_system(clone_dir.path())
            .inspect_err(|e| observer.step_failed("Detecting build system", &e.to_string()))?;
        validate_toolchain(build_system)
            .inspect_err(|e| observer.step_failed("Detecting build system", &e.to_string()))?;
        observer.step_completed("Detecting build system", &format!("{build_system:?}"));

        // git source builds use the plugin name as the binary name (unchanged).
        build_and_stage(
            clone_dir.path(),
            build_system,
            plugin_name,
            plugin_name,
            plugins_dir,
            checks,
            observer,
        )
        .await?
    };

    let commit = capture_head_commit(clone_dir.path())
        .await
        .unwrap_or_default();

    Ok(SourceBuildOutcome { installed, commit })
}

/// Build a prepared source directory, check the staged result against
/// `checks`, and install it into `plugins_dir/<name>`; a failed check leaves
/// any existing installation untouched. The caller has already detected and
/// validated the toolchain. `binary` is the expected artifact name (the plugin
/// name for git builds, or the manifest's `binary` override for local builds).
async fn build_and_stage(
    source_dir: &Path,
    build_system: BuildSystem,
    plugin_name: &str,
    binary: &str,
    plugins_dir: &Path,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<InstalledPlugin> {
    match build_system {
        BuildSystem::Cargo => {
            observer.step_started("Building release binary");
            run_cargo_build(source_dir, plugin_name, observer)
                .await
                .inspect_err(|e| observer.step_failed("Building release binary", &e.to_string()))?;
            observer.step_completed("Building release binary", "");
        }
        BuildSystem::CMake => {
            observer.step_started("Configuring build");
            run_command_streaming(
                "cmake",
                &["-B", "build", "-DCMAKE_BUILD_TYPE=Release"],
                source_dir,
                plugin_name,
                "cmake configure failed",
                observer,
            )
            .await
            .inspect_err(|e| observer.step_failed("Configuring build", &e.to_string()))?;
            observer.step_completed("Configuring build", "");
            observer.step_started("Building release binary");
            run_cmake_build(source_dir, plugin_name, observer)
                .await
                .inspect_err(|e| observer.step_failed("Building release binary", &e.to_string()))?;
            observer.step_completed("Building release binary", "");
        }
        BuildSystem::Python => {
            observer.step_started("Copying source files");
            observer.step_completed("Copying source files", "");
        }
    }

    std::fs::create_dir_all(plugins_dir)?;
    let staging = tempfile::tempdir_in(plugins_dir)?;
    let staging_plugin = staging.path().join(plugin_name);
    std::fs::create_dir_all(&staging_plugin)?;

    let manifest_src = source_dir.join("plugin.toml");
    if !manifest_src.exists() {
        return Err(RegistryError::BuildFailed {
            plugin: plugin_name.to_string(),
            reason: "plugin.toml not found in source root".into(),
        });
    }
    std::fs::copy(&manifest_src, staging_plugin.join("plugin.toml"))?;

    match build_system {
        BuildSystem::Cargo => {
            let built = find_cargo_binary(source_dir, binary).ok_or_else(|| {
                RegistryError::BuildFailed {
                    plugin: plugin_name.to_string(),
                    reason: format!(
                        "binary '{binary}' not found in target/release/ or target/<triple>/release/"
                    ),
                }
            })?;
            std::fs::copy(&built, staging_plugin.join(binary))?;
            set_executable(&staging_plugin.join(binary))?;
        }
        BuildSystem::CMake => {
            let built = source_dir.join("build").join(binary);
            if !built.exists() {
                return Err(RegistryError::BuildFailed {
                    plugin: plugin_name.to_string(),
                    reason: format!("binary '{binary}' not found in build/"),
                });
            }
            std::fs::copy(&built, staging_plugin.join(binary))?;
            set_executable(&staging_plugin.join(binary))?;
        }
        BuildSystem::Python => {
            copy_dir_contents(source_dir, &staging_plugin)?;
        }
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

// Task 2: Streaming command execution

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

// Task 3: Cargo and CMake build runners

async fn run_cargo_build(
    cwd: &Path,
    plugin_name: &str,
    observer: &dyn ProgressObserver,
) -> Result<ExitStatus> {
    let total = count_cargo_packages(cwd).await.unwrap_or(0);

    // `--locked` forbids a fresh resolve: a missing or stale plugin lockfile
    // fails the install instead of silently picking a newer (mismatched)
    // iceoryx2 than the daemon. Plugins built this way must commit Cargo.lock.
    let mut child = tokio::process::Command::new("cargo")
        .args(["build", "--release", "--locked", "--message-format=json"])
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");

    let mut stdout_reader = BufReader::new(stdout).lines();
    let mut stderr_reader = BufReader::new(stderr).lines();

    let mut compiled = 0usize;
    let mut stderr_buf = String::new();

    loop {
        tokio::select! {
            line = stdout_reader.next_line() => {
                match line? {
                    Some(line) => {
                        if let Some(_name) = parse_cargo_artifact(&line) {
                            compiled += 1;
                            let display = compiled.min(total);
                            let label = if total > 0 {
                                format!("{display}/{total} crates")
                            } else {
                                format!("{compiled} crates")
                            };
                            observer.build_progress(compiled, total, &label);
                        }
                    }
                    None => break,
                }
            }
            line = stderr_reader.next_line() => {
                match line? {
                    Some(line) => {
                        stderr_buf.push_str(&line);
                        stderr_buf.push('\n');
                        observer.build_output(&line);
                    }
                    None => break,
                }
            }
        }
    }

    while let Some(line) = stdout_reader.next_line().await? {
        if let Some(_name) = parse_cargo_artifact(&line) {
            compiled += 1;
            let label = if total > 0 {
                format!("{compiled}/{total} crates")
            } else {
                format!("{compiled} crates")
            };
            observer.build_progress(compiled, total, &label);
        }
    }
    while let Some(line) = stderr_reader.next_line().await? {
        stderr_buf.push_str(&line);
        stderr_buf.push('\n');
        observer.build_output(&line);
    }

    let status = child.wait().await?;

    if !status.success() {
        return Err(RegistryError::BuildFailed {
            plugin: plugin_name.to_string(),
            reason: format!("cargo build failed: {stderr_buf}"),
        });
    }
    Ok(status)
}

async fn count_cargo_packages(cwd: &Path) -> Result<usize> {
    let output = tokio::process::Command::new("cargo")
        .args(["metadata", "--format-version=1"])
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await?;

    if !output.status.success() {
        return Ok(0);
    }

    let val: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let count = val
        .get("packages")
        .and_then(|p| p.as_array())
        .map_or(0, Vec::len);
    Ok(count)
}

async fn run_cmake_build(
    cwd: &Path,
    plugin_name: &str,
    observer: &dyn ProgressObserver,
) -> Result<ExitStatus> {
    let mut child = tokio::process::Command::new("cmake")
        .args(["--build", "build"])
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");

    let mut stdout_reader = BufReader::new(stdout).lines();
    let mut stderr_reader = BufReader::new(stderr).lines();

    let mut stderr_buf = String::new();

    loop {
        tokio::select! {
            line = stdout_reader.next_line() => {
                match line? {
                    Some(line) => {
                        if let Some(pct) = parse_cmake_progress(&line) {
                            observer.build_progress(pct, 100, "");
                        }
                        observer.build_output(&line);
                    }
                    None => break,
                }
            }
            line = stderr_reader.next_line() => {
                match line? {
                    Some(line) => {
                        stderr_buf.push_str(&line);
                        stderr_buf.push('\n');
                        observer.build_output(&line);
                    }
                    None => break,
                }
            }
        }
    }

    while let Some(line) = stdout_reader.next_line().await? {
        if let Some(pct) = parse_cmake_progress(&line) {
            observer.build_progress(pct, 100, "");
        }
        observer.build_output(&line);
    }
    while let Some(line) = stderr_reader.next_line().await? {
        stderr_buf.push_str(&line);
        stderr_buf.push('\n');
        observer.build_output(&line);
    }

    let status = child.wait().await?;

    if !status.success() {
        return Err(RegistryError::BuildFailed {
            plugin: plugin_name.to_string(),
            reason: format!("cmake build failed: {stderr_buf}"),
        });
    }
    Ok(status)
}

/// Locate a release binary under `target/`. A `build.target` in the user's
/// cargo config (as in this workspace, which pins the host triple because guest
/// plugins cross-compile) moves artifacts from `target/release/` to
/// `target/<triple>/release/`; check the plain path first, then any triple
/// subdirectory, newest first.
fn find_cargo_binary(source_dir: &Path, binary: &str) -> Option<PathBuf> {
    let target = source_dir.join("target");
    let plain = target.join("release").join(binary);
    if plain.exists() {
        return Some(plain);
    }
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(&target)
        .ok()?
        .flatten()
        .map(|e| e.path().join("release").join(binary))
        .filter(|p| p.exists())
        .collect();
    candidates.sort_by_key(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
    candidates.pop()
}

fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

fn copy_dir_contents(src: &Path, dst: &Path) -> Result<()> {
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == ".git"
                || name_str == "__pycache__"
                || name_str == "target"
                || name_str == ".venv"
                || name_str == "malbox-data"
                || name_str == "node_modules"
            {
                continue;
            }
            std::fs::create_dir_all(&target)?;
            copy_dir_contents(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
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

/// Install a plugin from a local directory. If a build system is present, build
/// in place (reusing the caller's build cache) and stage the artifact; otherwise
/// treat the directory as an already-built plugin and copy it. The staged copy
/// is checked against `checks` before it replaces any existing installation.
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
    let manifest = load_manifest(path, checks.api_check)?;
    let binary = manifest
        .plugin
        .binary
        .clone()
        .unwrap_or_else(|| plugin_name.to_string());

    observer.step_started("Detecting build system");
    if manifest.is_wasm() {
        // The component is the artifact: a WASM plugin's directory may hold
        // its Cargo sources, which build a native binary, not the component.
        observer.step_completed("Detecting build system", "prebuilt component");
        return copy_prebuilt_local(path, plugin_name, plugins_dir, checks, observer).await;
    }
    if let Ok(build_system) = detect_build_system(path) {
        validate_toolchain(build_system)
            .inspect_err(|e| observer.step_failed("Detecting build system", &e.to_string()))?;
        observer.step_completed("Detecting build system", &format!("{build_system:?}"));
        build_and_stage(
            path,
            build_system,
            plugin_name,
            &binary,
            plugins_dir,
            checks,
            observer,
        )
        .await
    } else {
        observer.step_completed("Detecting build system", "prebuilt");
        copy_prebuilt_local(path, plugin_name, plugins_dir, checks, observer).await
    }
}

/// Install an already-built plugin directory by copying it wholesale. Used when a
/// local directory has no recognized build system (a shipped or air-gapped
/// plugin). Copies into a staging directory, checks it, then installs it.
async fn copy_prebuilt_local(
    path: &Path,
    plugin_name: &str,
    plugins_dir: &Path,
    checks: &StageChecks,
    observer: &dyn ProgressObserver,
) -> Result<InstalledPlugin> {
    std::fs::create_dir_all(plugins_dir)?;
    let staging = tempfile::tempdir_in(plugins_dir)?;
    let staging_plugin = staging.path().join(plugin_name);
    std::fs::create_dir_all(&staging_plugin)?;
    copy_dir_contents(path, &staging_plugin)?;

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
