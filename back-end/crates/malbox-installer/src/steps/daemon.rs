use crate::config::DaemonSource;
use crate::error::{InstallError, Step, StepCtx};
use crate::github::{GitHubClient, Release};
use crate::progress::ProgressObserver;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};

/// Paths of the installed binaries.
#[derive(Debug)]
pub struct InstallResult {
    /// Path of the installed `malboxd` daemon.
    pub daemon: PathBuf,
    /// Path of the installed `malbox` CLI.
    pub malbox: PathBuf,
}

/// Installs `malboxd` and `malbox` into `install_dir`,
/// downloading prebuilt archives or building the release source with `features`.
///
/// # Errors
///
/// Returns network/GitHub/checksum errors from downloads, [`InstallError::StepFailed`]
/// when tools are missing, the build fails, or archives are malformed, and
/// [`InstallError::Io`] for filesystem failures.
pub async fn execute(
    source: &DaemonSource,
    features: &[String],
    install_dir: &Path,
    github: &GitHubClient,
    release: &Release,
    observer: &dyn ProgressObserver,
) -> crate::Result<InstallResult> {
    observer.step_started("Installing malbox binaries");

    let daemon_path = install_dir.join("malboxd");
    let malbox_path = install_dir.join("malbox");

    match source {
        DaemonSource::Prebuilt { url } => {
            let bytes =
                crate::steps::download_with_progress(github, release, url, "malboxd", observer)
                    .await?;
            crate::archive::extract_binary(&bytes, "malboxd", &daemon_path, Step::Daemon)?;

            match release_arch().and_then(|arch| release.find_malbox_asset(arch)) {
                Some(cli_asset) => {
                    let cli_bytes = crate::steps::download_with_progress(
                        github,
                        release,
                        &cli_asset.browser_download_url,
                        "malbox CLI",
                        observer,
                    )
                    .await?;
                    crate::archive::extract_binary(
                        &cli_bytes,
                        "malbox",
                        &malbox_path,
                        Step::Daemon,
                    )?;
                }
                None => observer
                    .build_output("Release has no malbox CLI asset for this platform; skipping"),
            }

            download_python_sdk_wheel(github, release, install_dir, observer).await?;
        }
        DaemonSource::Compile => {
            crate::steps::ensure_tool("cargo", "install Rust via https://rustup.rs", Step::Daemon)
                .await?;
            let host = host_triple().await?;

            observer.build_output("Fetching source tarball");
            let source_url = release.source_archive_url(github.owner(), github.repo());
            let bytes = github
                .download_asset(&source_url, &mut |done, total| {
                    observer.download_progress(done, total, "source tarball");
                })
                .await?;

            let tmp_dir =
                tempfile::tempdir().step_ctx(Step::Daemon, "failed to create temp dir")?;

            observer.build_output("Extracting source");
            crate::archive::extract_tarball(&bytes, tmp_dir.path(), Step::Daemon)?;
            let source_dir = crate::archive::find_extracted_dir(tmp_dir.path(), Step::Daemon)?;
            let manifest_path = source_dir.join("back-end/Cargo.toml");
            let target_dir = tmp_dir.path().join("target");

            let feature_list = features.join(",");
            run_cargo_build(
                &manifest_path,
                &target_dir,
                &host,
                &[
                    "-p",
                    "malboxd",
                    "--no-default-features",
                    "--features",
                    &feature_list,
                ],
                observer,
            )
            .await?;

            run_cargo_build(
                &manifest_path,
                &target_dir,
                &host,
                &["-p", "malbox"],
                observer,
            )
            .await?;

            let built = target_dir.join(&host).join("release");
            install_built(&built.join("malboxd"), &daemon_path)?;
            install_built(&built.join("malbox"), &malbox_path)?;

            build_python_sdk_wheel(&source_dir, &python_sdk_dir(install_dir), observer).await?;
        }
    }

    observer.step_completed("Installing malbox binaries", "");
    Ok(InstallResult {
        daemon: daemon_path,
        malbox: malbox_path,
    })
}

/// Where the Python plugin SDK wheel goes for binaries installed into
/// `install_dir`: `<install_dir>/../share/malbox/python`, one of the places
/// `malbox daemon plugin install` looks for it.
#[must_use]
pub fn python_sdk_dir(install_dir: &Path) -> PathBuf {
    install_dir
        .parent()
        .unwrap_or(install_dir)
        .join("share")
        .join("malbox")
        .join("python")
}

/// Download the release's Python plugin SDK wheel for this platform, if it
/// has one, into the SDK directory next to `install_dir`.
async fn download_python_sdk_wheel(
    github: &GitHubClient,
    release: &Release,
    install_dir: &Path,
    observer: &dyn ProgressObserver,
) -> crate::Result<()> {
    let Some(wheel) = release_arch().and_then(|arch| release.find_python_sdk_asset(arch)) else {
        observer.build_output(
            "Release has no Python plugin SDK wheel for this platform; Python plugins with [runtime.python] cannot be installed until one is provided",
        );
        return Ok(());
    };
    let bytes = crate::steps::download_with_progress(
        github,
        release,
        &wheel.browser_download_url,
        "Python plugin SDK",
        observer,
    )
    .await?;
    install_python_sdk_wheel(&python_sdk_dir(install_dir), &wheel.name, &bytes)
}

/// Replace any SDK wheel in `dir` with `bytes` named `name`.
fn install_python_sdk_wheel(dir: &Path, name: &str, bytes: &[u8]) -> crate::Result<()> {
    if Path::new(name).file_name().and_then(|n| n.to_str()) != Some(name) {
        return Err(InstallError::StepFailed {
            step: Step::Daemon,
            message: format!("unexpected Python SDK asset name {name:?}"),
        });
    }
    remove_python_sdk_wheels(dir)?;
    std::fs::write(dir.join(name), bytes)
        .step_ctx(Step::Daemon, "failed to write the Python plugin SDK wheel")
}

/// Create `dir` and delete the SDK wheels of earlier versions from it.
fn remove_python_sdk_wheels(dir: &Path) -> crate::Result<()> {
    std::fs::create_dir_all(dir)
        .step_ctx(Step::Daemon, "failed to create the Python SDK directory")?;
    for entry in
        std::fs::read_dir(dir).step_ctx(Step::Daemon, "failed to read the Python SDK directory")?
    {
        let path = entry?.path();
        let is_wheel = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.starts_with(crate::github::PYTHON_SDK_WHEEL_PREFIX)
                && Path::new(n)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("whl"))
        });
        if is_wheel {
            std::fs::remove_file(&path)
                .step_ctx(Step::Daemon, "failed to remove an old Python SDK wheel")?;
        }
    }
    Ok(())
}

/// Build the abi3 Python plugin SDK wheel from the release source into `dir`
/// with maturin. Without maturin the step goes on: only Python plugins with
/// `[runtime.python]` need the wheel.
async fn build_python_sdk_wheel(
    source_dir: &Path,
    dir: &Path,
    observer: &dyn ProgressObserver,
) -> crate::Result<()> {
    let has_maturin = tokio::process::Command::new("maturin")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    if !has_maturin {
        observer.build_output(
            "maturin not found; skipping the Python plugin SDK wheel (needed by Python plugins with [runtime.python])",
        );
        return Ok(());
    }
    observer.build_output("Building the Python plugin SDK wheel");
    remove_python_sdk_wheels(dir)?;
    let output = tokio::process::Command::new("maturin")
        .args(["build", "--release", "--quiet", "--manifest-path"])
        .arg(source_dir.join("back-end/crates/malbox-plugin-sdk-python/Cargo.toml"))
        .arg("--out")
        .arg(dir)
        .env("SQLX_OFFLINE", "true")
        .env_remove("PYTHONPATH")
        .env_remove("PYTHONHOME")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await
        .step_ctx(Step::Daemon, "failed to run maturin")?;
    if output.status.success() {
        return Ok(());
    }
    Err(InstallError::StepFailed {
        step: Step::Daemon,
        message: format!(
            "building the Python plugin SDK wheel failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
    })
}

async fn run_cargo_build(
    manifest_path: &Path,
    target_dir: &Path,
    target: &str,
    args: &[&str],
    observer: &dyn ProgressObserver,
) -> crate::Result<()> {
    let total = count_cargo_packages(manifest_path).await.unwrap_or(0);

    let mut child = tokio::process::Command::new("cargo")
        .args([
            "build",
            "--release",
            "--message-format=json",
            "--manifest-path",
        ])
        .arg(manifest_path)
        .args(["--target", target, "--target-dir"])
        .arg(target_dir)
        .args(args)
        .env("SQLX_OFFLINE", "true")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .step_ctx(Step::Daemon, "failed to run cargo build")?;

    let stdout = child
        .stdout
        .take()
        .expect("stdout is piped, so the child has a stdout handle");
    let stderr = child
        .stderr
        .take()
        .expect("stderr is piped, so the child has a stderr handle");

    let mut stdout_reader = BufReader::new(stdout).lines();
    let mut stderr_reader = BufReader::new(stderr).lines();

    let mut compiled = 0usize;
    let mut stderr_buf = String::new();

    loop {
        tokio::select! {
            line = stdout_reader.next_line() => {
                match line.step_ctx(Step::Daemon, "reading cargo stdout")? {
                    Some(line) => {
                        if crate::build_parse::parse_cargo_artifact(&line).is_some() {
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
                match line.step_ctx(Step::Daemon, "reading cargo stderr")? {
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

    while let Some(line) = stdout_reader
        .next_line()
        .await
        .step_ctx(Step::Daemon, "reading cargo stdout")?
    {
        if crate::build_parse::parse_cargo_artifact(&line).is_some() {
            compiled += 1;
            let label = if total > 0 {
                format!("{compiled}/{total} crates")
            } else {
                format!("{compiled} crates")
            };
            observer.build_progress(compiled, total, &label);
        }
    }
    while let Some(line) = stderr_reader
        .next_line()
        .await
        .step_ctx(Step::Daemon, "reading cargo stderr")?
    {
        stderr_buf.push_str(&line);
        stderr_buf.push('\n');
        observer.build_output(&line);
    }

    let status = child
        .wait()
        .await
        .step_ctx(Step::Daemon, "waiting for cargo build")?;

    if !status.success() {
        return Err(InstallError::StepFailed {
            step: Step::Daemon,
            message: format!("cargo build {} failed", args.join(" ")),
        });
    }
    Ok(())
}

async fn count_cargo_packages(manifest_path: &Path) -> crate::Result<usize> {
    let output = tokio::process::Command::new("cargo")
        .args(["metadata", "--format-version=1", "--manifest-path"])
        .arg(manifest_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .step_ctx(Step::Daemon, "failed to run cargo metadata")?;

    if !output.status.success() {
        return Ok(0);
    }

    let val: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|e| InstallError::StepFailed {
            step: Step::Daemon,
            message: format!("failed to parse cargo metadata: {e}"),
        })?;
    let count = val
        .get("packages")
        .and_then(|p| p.as_array())
        .map_or(0, Vec::len);
    Ok(count)
}

fn install_built(src: &Path, dest: &Path) -> crate::Result<()> {
    let mut file = std::fs::File::open(src).step_ctx(
        Step::Daemon,
        &format!("failed to open built binary {}", src.display()),
    )?;
    crate::archive::write_executable(&mut file, dest, Step::Daemon)
}

async fn host_triple() -> crate::Result<String> {
    let output = tokio::process::Command::new("rustc")
        .arg("-vV")
        .output()
        .await
        .step_ctx(Step::Daemon, "failed to run rustc -vV")?;

    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: ").map(str::to_string))
        .ok_or_else(|| InstallError::StepFailed {
            step: Step::Daemon,
            message: "could not determine host target triple from rustc -vV".to_string(),
        })
}

/// Release asset architecture label for this host (e.g. `linux-x64`), or `None` when
/// no prebuilt binaries are published for it.
#[must_use]
pub fn release_arch() -> Option<&'static str> {
    match (std::env::consts::ARCH, std::env::consts::OS) {
        ("x86_64", "linux") => Some("linux-x64"),
        ("aarch64", "linux") => Some("linux-arm64"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_sdk_dir_is_share_next_to_bin() {
        assert_eq!(
            python_sdk_dir(Path::new("/home/u/.local/bin")),
            Path::new("/home/u/.local/share/malbox/python")
        );
    }

    #[test]
    fn installing_a_wheel_replaces_older_ones() {
        let dir = tempfile::tempdir().expect("tempdir");
        let python = dir.path().join("share/malbox/python");
        std::fs::create_dir_all(&python).expect("mkdir");
        std::fs::write(
            python.join("malbox_plugin_sdk-0.1.0-cp310-abi3-linux_x86_64.whl"),
            b"old",
        )
        .expect("old wheel");
        std::fs::write(python.join("notes.txt"), b"keep").expect("other file");

        let name = "malbox_plugin_sdk-0.2.0-cp310-abi3-manylinux_2_28_x86_64.whl";
        install_python_sdk_wheel(&python, name, b"new").expect("install");

        let mut names: Vec<String> = std::fs::read_dir(&python)
            .expect("read")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "malbox_plugin_sdk-0.2.0-cp310-abi3-manylinux_2_28_x86_64.whl",
                "notes.txt"
            ]
        );
        assert!(install_python_sdk_wheel(&python, "../evil.whl", b"x").is_err());
    }
}
