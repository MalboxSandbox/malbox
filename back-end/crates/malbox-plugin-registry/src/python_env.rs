//! Virtual environments for Python plugins that declare `[runtime.python]`.
//!
//! At install time the staged plugin gets a relocatable `.venv` created with
//! [uv](https://docs.astral.sh/uv/) on a uv-managed Python, holding the malbox
//! Python SDK wheel and the plugin's requirements. The daemon then runs the
//! plugin with that environment's interpreter, so nothing depends on the
//! daemon's own Python or environment.

use crate::error::{RegistryError, Result};
use malbox_installer::progress::ProgressObserver;
use malbox_plugin_core::manifest::{PluginManifest, PythonConfig};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// Overrides where the malbox Python SDK wheel is found: a `.whl` file or a
/// directory holding it.
pub const SDK_WHEEL_ENV: &str = "MALBOX_PYTHON_SDK_WHEEL";

/// Overrides the `uv` executable.
pub const UV_ENV: &str = "MALBOX_UV";

/// Python variables of the caller's environment that must not leak into the
/// provisioning commands.
const SCRUBBED_ENV: [&str; 4] = ["PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "CONDA_PREFIX"];

/// uv's interpreter selection; malbox defaults it to uv-managed Pythons
/// (python-build-standalone), which load manylinux wheels from the package
/// index regardless of how the host's own Python was built. Set it to
/// override.
const UV_PYTHON_PREFERENCE: &str = "UV_PYTHON_PREFERENCE";

const STEP: &str = "Creating Python environment";

/// Distribution name prefix of the SDK wheel (`malbox_plugin_sdk-<version>-…`).
const SDK_WHEEL_PREFIX: &str = "malbox_plugin_sdk-";

/// Create the plugin's virtual environment inside `plugin_dir` when its
/// manifest declares `[runtime.python]`; does nothing otherwise.
///
/// # Errors
///
/// Returns [`RegistryError::ToolNotFound`] when uv is missing,
/// [`RegistryError::BuildFailed`] when the SDK wheel or the requirements file
/// is missing or a uv command fails, and I/O errors from spawning uv.
pub async fn provision(
    plugin_dir: &Path,
    manifest: &PluginManifest,
    observer: &dyn ProgressObserver,
) -> Result<()> {
    let Some(python) = &manifest.runtime.python else {
        return Ok(());
    };
    observer.step_started(STEP);
    let result = create(plugin_dir, &manifest.plugin.name, python).await;
    match &result {
        Ok(detail) => observer.step_completed(STEP, detail),
        Err(e) => observer.step_failed(STEP, &e.to_string()),
    }
    result.map(drop)
}

async fn create(plugin_dir: &Path, plugin: &str, python: &PythonConfig) -> Result<String> {
    let uv = uv_path()?;
    let wheel = find_sdk_wheel(plugin)?;
    let requirements = python
        .requirements
        .as_ref()
        .map(|r| plugin_dir.join(r))
        .map(|path| {
            if path.is_file() {
                Ok(path)
            } else {
                Err(failed(
                    plugin,
                    format!("requirements file {} not found", path.display()),
                ))
            }
        })
        .transpose()?;

    let venv = PythonConfig::venv_dir(plugin_dir);
    if venv.exists() {
        std::fs::remove_dir_all(&venv)?;
    }
    run_uv(
        &uv,
        plugin,
        [
            OsStr::new("venv"),
            OsStr::new("--quiet"),
            OsStr::new("--relocatable"),
            OsStr::new("--no-project"),
            OsStr::new("--python"),
            OsStr::new(python.requires_python()),
            venv.as_os_str(),
        ],
    )
    .await?;

    let interpreter = PythonConfig::interpreter(plugin_dir);
    let pip_install = [
        OsStr::new("pip"),
        OsStr::new("install"),
        OsStr::new("--quiet"),
        OsStr::new("--python"),
        interpreter.as_os_str(),
    ];
    // The SDK wheel is local and unhashed, so it is installed apart from a
    // hash-locked requirements file, which admits nothing unhashed.
    let mut args = pip_install.to_vec();
    args.push(wheel.as_os_str());
    run_uv(&uv, plugin, args).await?;
    if let Some(req) = &requirements {
        let mut args = pip_install.to_vec();
        let text = std::fs::read_to_string(req).map_err(|e| {
            failed(
                plugin,
                format!("cannot read requirements file {}: {e}", req.display()),
            )
        })?;
        if text.contains("--hash=") {
            args.push(OsStr::new("--require-hashes"));
        }
        args.extend([OsStr::new("-r"), req.as_os_str()]);
        run_uv(&uv, plugin, args).await?;
    }
    Ok(format!(
        "{} with {}",
        venv.file_name().and_then(OsStr::to_str).unwrap_or(".venv"),
        wheel.file_name().and_then(OsStr::to_str).unwrap_or("SDK")
    ))
}

fn failed(plugin: &str, reason: String) -> RegistryError {
    RegistryError::BuildFailed {
        plugin: plugin.to_owned(),
        reason,
    }
}

/// `$MALBOX_UV`, else `uv` from `PATH`.
fn uv_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os(UV_ENV).filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    which::which("uv").map_err(|_| RegistryError::ToolNotFound("uv".into()))
}

async fn run_uv<'a>(
    uv: &Path,
    plugin: &str,
    args: impl IntoIterator<Item = &'a OsStr>,
) -> Result<()> {
    let mut cmd = tokio::process::Command::new(uv);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for var in SCRUBBED_ENV {
        cmd.env_remove(var);
    }
    if std::env::var_os(UV_PYTHON_PREFERENCE).is_none() {
        cmd.env(UV_PYTHON_PREFERENCE, "only-managed");
    }
    let out = cmd.output().await?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    Err(failed(
        plugin,
        format!("uv failed ({}): {}", out.status, stderr.trim()),
    ))
}

/// The SDK wheel for this malbox version, searched in [`SDK_WHEEL_ENV`],
/// `<exe dir>/../share/malbox/python` and `<data dir>/python`.
pub(crate) fn find_sdk_wheel(plugin: &str) -> Result<PathBuf> {
    let version = env!("CARGO_PKG_VERSION");
    let mut dirs = Vec::new();
    if let Some(path) = std::env::var_os(SDK_WHEEL_ENV).map(PathBuf::from) {
        if path.is_file() {
            return Ok(path);
        }
        dirs.push(path);
    }
    if let Some(prefix) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent()?.parent().map(Path::to_path_buf))
    {
        dirs.push(prefix.join("share").join("malbox").join("python"));
    }
    if let Some(data) = sdk_wheel_dir() {
        dirs.push(data);
    }
    dirs.iter()
        .find_map(|dir| wheel_in(dir, version))
        .ok_or_else(|| {
            let searched = dirs
                .iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            failed(
                plugin,
                format!(
                    "malbox Python SDK wheel {SDK_WHEEL_PREFIX}{version}-*abi3*.whl not found (searched {searched}); \
                     build it with `maturin build --release -o <dir>` in crates/malbox-plugin-sdk-python, \
                     or point {SDK_WHEEL_ENV} at it"
                ),
            )
        })
}

/// `<data dir>/python`, where `malbox` looks for the SDK wheel by default.
pub fn sdk_wheel_dir() -> Option<PathBuf> {
    directories::ProjectDirs::from("org", "malbox", "malbox").map(|d| d.data_dir().join("python"))
}

/// The abi3 SDK wheel of `version` in `dir`; the lexically greatest name wins
/// when several platform tags match.
fn wheel_in(dir: &Path, version: &str) -> Option<PathBuf> {
    let prefix = format!("{SDK_WHEEL_PREFIX}{version}-");
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name().and_then(OsStr::to_str).is_some_and(|n| {
                n.starts_with(&prefix)
                    && n.contains("abi3")
                    && Path::new(n)
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("whl"))
            })
        })
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wheel_in_matches_version_and_abi3_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in [
            "malbox_plugin_sdk-0.1.0-cp314-cp314-linux_x86_64.whl",
            "malbox_plugin_sdk-0.2.0-cp310-abi3-linux_x86_64.whl",
            "malbox_plugin_sdk-0.1.0-cp310-abi3-manylinux_2_34_x86_64.whl",
            "other-0.1.0-cp310-abi3-linux_x86_64.whl",
        ] {
            std::fs::write(dir.path().join(name), b"").expect("write");
        }
        let found = wheel_in(dir.path(), "0.1.0").expect("wheel found");
        assert_eq!(
            found.file_name().and_then(OsStr::to_str),
            Some("malbox_plugin_sdk-0.1.0-cp310-abi3-manylinux_2_34_x86_64.whl")
        );
        assert_eq!(wheel_in(dir.path(), "9.9.9"), None);
    }
}
