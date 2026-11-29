use crate::error::{InstallError, Step, StepCtx};
use crate::progress::ProgressObserver;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Detects a container engine on `PATH`: `podman` first, then `docker`.
///
/// A plain `PATH` lookup (no process spawn), so it is cheap enough to call
/// from async code without blocking a worker.
#[must_use]
pub fn detect_container_engine() -> Option<&'static str> {
    ["podman", "docker"]
        .into_iter()
        .find(|engine| find_executable(engine).is_some())
}

/// Resolves `name` to an executable file: absolute or relative paths
/// containing a separator are checked as-is, bare names are searched on `PATH`.
/// No shell is involved.
pub(crate) fn find_executable(name: &str) -> Option<PathBuf> {
    let candidate = Path::new(name);
    if candidate.components().count() > 1 || candidate.is_absolute() {
        return is_executable(candidate).then(|| candidate.to_path_buf());
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|path| is_executable(path))
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// Runs `engine args…`, failing the step with `"{engine} {what} failed: <stderr>"`.
/// Output is captured so it never garbles the progress renderer.
pub(crate) async fn run_engine(
    engine: &str,
    args: &[&str],
    step: Step,
    what: &str,
) -> crate::Result<()> {
    let output = tokio::process::Command::new(engine)
        .args(args)
        .output()
        .await
        .step_ctx(step, &format!("failed to run {engine}"))?;

    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr = stderr.trim();
    Err(InstallError::StepFailed {
        step,
        message: if stderr.is_empty() {
            format!("{engine} {what} failed")
        } else {
            format!("{engine} {what} failed: {stderr}")
        },
    })
}

/// Runs `engine args…` and reports only whether it succeeded.
pub(crate) async fn engine_succeeds(engine: &str, args: &[&str]) -> bool {
    tokio::process::Command::new(engine)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success())
}

/// Pulls `image` and creates the named `volume` (idempotent).
pub(crate) async fn pull_and_create_volume(
    engine: &str,
    image: &str,
    volume: &str,
    step: Step,
    observer: &dyn ProgressObserver,
) -> crate::Result<()> {
    observer.build_output(&format!("Pulling {image}"));
    run_engine(engine, &["pull", image], step, "pull").await?;

    observer.build_output(&format!("Creating volume {volume}"));
    let mut args = vec!["volume", "create"];
    if engine == "podman" {
        args.push("--ignore");
    }
    args.push(volume);
    run_engine(engine, &args, step, "volume create").await
}

/// True when the container `name` exists and is running.
pub(crate) async fn is_running(engine: &str, name: &str) -> bool {
    tokio::process::Command::new(engine)
        .args([
            "container",
            "inspect",
            "--format",
            "{{.State.Running}}",
            name,
        ])
        .output()
        .await
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
}

/// Removes the container `name` if it exists; failures are ignored.
pub(crate) async fn remove_container(engine: &str, name: &str) {
    let _ = engine_succeeds(engine, &["rm", "-f", name]).await;
}

/// True when something accepts TCP connections on `127.0.0.1:port`.
pub(crate) async fn port_in_use(port: u16) -> bool {
    let connect = tokio::net::TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    matches!(
        tokio::time::timeout(Duration::from_millis(500), connect).await,
        Ok(Ok(_))
    )
}
