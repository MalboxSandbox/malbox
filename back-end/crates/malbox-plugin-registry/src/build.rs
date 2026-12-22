//! Building a plugin source directory into the files of an installed plugin.
//!
//! One implementation serves `malbox daemon plugin package`, source installs
//! and local installs: [`build_target`] stages what one [`Target`] of the
//! plugin consists of.

use crate::assets_lock;
use crate::error::{RegistryError, Result};
use crate::source::{
    BuildSystem, check_assets_root, check_tool, copy_dir_contents, detect_build_system,
    parse_cargo_artifact, parse_cmake_progress, run_streaming, set_executable, walk_tree,
};
use crate::target::Target;
use crate::variants::executable;
use malbox_installer::progress::ProgressObserver;
use malbox_plugin_core::manifest::{PluginManifest, PluginTypeConfig};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// Rust target WASM components are built for.
const WASM_TRIPLE: &str = "wasm32-wasip2";

/// What kind of artefact a plugin source directory produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum PackageKind {
    /// A WebAssembly component (`[plugin] component`).
    Wasm,
    /// A host plugin shipped as its source files: Python and other scripts.
    Python,
    /// A host plugin compiled with cargo or `CMake`.
    HostNative,
    /// A guest plugin with a main binary.
    GuestAgent,
    /// A guest plugin made of launch helpers (`[detonation] helper`).
    GuestHelper,
}

impl PackageKind {
    /// The kind's name, as serialized.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wasm => "wasm",
            Self::Python => "python",
            Self::HostNative => "host-native",
            Self::GuestAgent => "guest-agent",
            Self::GuestHelper => "guest-helper",
        }
    }
}

/// What the plugin in `source_dir` is built into.
#[must_use]
pub fn package_kind(manifest: &PluginManifest, source_dir: &Path) -> PackageKind {
    if manifest.is_wasm() {
        PackageKind::Wasm
    } else if manifest.plugin.plugin_type == PluginTypeConfig::Guest {
        if manifest.detonation.helper.is_empty() {
            PackageKind::GuestAgent
        } else {
            PackageKind::GuestHelper
        }
    } else if matches!(
        detect_build_system(source_dir),
        Ok(BuildSystem::Cargo | BuildSystem::CMake)
    ) {
        PackageKind::HostNative
    } else {
        PackageKind::Python
    }
}

/// The targets a plugin of `kind` is built for.
///
/// # Errors
///
/// Returns [`RegistryError::BuildFailed`] for a compiled host plugin on a
/// host other than linux-x64, and [`RegistryError::InvalidMetadata`] for an
/// unknown guest platform.
pub fn package_targets(manifest: &PluginManifest, kind: PackageKind) -> Result<Vec<Target>> {
    match kind {
        PackageKind::Wasm | PackageKind::Python => Ok(vec![Target::Any]),
        PackageKind::HostNative => Target::host().map(|host| vec![host]).ok_or_else(|| {
            failed(
                manifest,
                "host plugins can only be built on linux-x64".to_string(),
            )
        }),
        PackageKind::GuestAgent | PackageKind::GuestHelper => manifest
            .build
            .clone()
            .unwrap_or_default()
            .guest_platforms()
            .iter()
            .map(|platform| platform.parse())
            .collect(),
    }
}

/// Name of the built binary without `.exe`: `[build] artifact`, else
/// `[plugin] binary`, else the plugin name.
#[must_use]
pub fn artifact_name(manifest: &PluginManifest) -> String {
    manifest
        .build
        .as_ref()
        .and_then(|build| build.artifact.clone())
        .or_else(|| manifest.plugin.binary.clone())
        .unwrap_or_else(|| manifest.plugin.name.clone())
}

/// Name the daemon launches a native plugin by, without `.exe`: `[plugin]
/// binary`, else the plugin name (the installed directory's name). Unlike
/// [`artifact_name`], `[build] artifact` does not rename it.
fn entry_name(manifest: &PluginManifest) -> &str {
    manifest.plugin.binary.as_deref().map_or_else(
        || manifest.plugin.name.as_str(),
        |binary| binary.strip_suffix(".exe").unwrap_or(binary),
    )
}

/// Path, inside a plugin directory, of what `target` of a plugin of `kind`
/// consists of besides `plugin.toml`. `None` for [`PackageKind::Python`],
/// which is the whole source tree. Native binaries are staged under the
/// name the daemon launches them by, whatever the build output is called.
///
/// # Errors
///
/// Returns [`RegistryError::BuildFailed`] when a helper plugin declares no
/// helper for `target`.
pub fn staged_artifact(
    manifest: &PluginManifest,
    kind: PackageKind,
    target: Target,
) -> Result<Option<PathBuf>> {
    Ok(match kind {
        PackageKind::Python => None,
        PackageKind::Wasm => manifest.plugin.component.as_ref().map(PathBuf::from),
        PackageKind::HostNative | PackageKind::GuestAgent => Some(PathBuf::from(format!(
            "{}{}",
            entry_name(manifest),
            target.exe_suffix()
        ))),
        PackageKind::GuestHelper => Some(
            manifest
                .detonation
                .helper
                .get(target.as_str())
                .map(PathBuf::from)
                .ok_or_else(|| {
                    failed(
                        manifest,
                        format!("[detonation] helper has no entry for {target}"),
                    )
                })?,
        ),
    })
}

/// Options of [`build_target`].
#[derive(Debug, Clone, Copy)]
pub struct BuildOptions<'a> {
    /// Installed malbox C++ SDK per target, for `CMake` plugins.
    pub cpp_sdk: &'a BTreeMap<Target, PathBuf>,
}

fn failed(manifest: &PluginManifest, reason: String) -> RegistryError {
    RegistryError::BuildFailed {
        plugin: manifest.plugin.name.clone(),
        reason,
    }
}

/// Copy `plugin.toml` of `source_dir` into `staged`, creating it.
pub(crate) fn stage_manifest(
    source_dir: &Path,
    manifest: &PluginManifest,
    staged: &Path,
) -> Result<()> {
    let manifest_src = source_dir.join("plugin.toml");
    if !manifest_src.is_file() {
        return Err(failed(
            manifest,
            "plugin.toml not found in source root".to_string(),
        ));
    }
    std::fs::create_dir_all(staged)?;
    std::fs::copy(&manifest_src, staged.join("plugin.toml"))?;
    Ok(())
}

/// Copy the built `file` to `relative` inside `staged`.
pub(crate) fn stage_file(file: &Path, staged: &Path, relative: &Path) -> Result<()> {
    let dest = staged.join(relative);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::copy(file, &dest)?;
    Ok(())
}

/// Stage a guest plugin's `[build] assets` directory into `staged`: fetched
/// from `assets.lock` when the plugin has one, else copied from `source_dir`.
/// Nothing for plugins without assets.
pub(crate) async fn stage_assets(
    source_dir: &Path,
    manifest: &PluginManifest,
    staged: &Path,
    observer: &dyn ProgressObserver,
) -> Result<()> {
    let Some(assets) = manifest.build.as_ref().and_then(|b| b.assets.as_deref()) else {
        return Ok(());
    };
    if source_dir.join(assets_lock::LOCK_FILE).is_file() {
        return assets_lock::fill(source_dir, &staged.join(assets), observer).await;
    }
    let src = source_dir.join(assets);
    match check_assets_root(&src) {
        Err(RegistryError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(failed(
                manifest,
                format!(
                    "assets directory {assets} not found and no {} to fetch it from",
                    assets_lock::LOCK_FILE
                ),
            ));
        }
        result => result?,
    }
    walk_tree(&src, Some(&staged.join(assets)), &[])
}

/// Build `target` of the plugin in `source_dir` and put the result into
/// `staged`: `plugin.toml` plus the built executable, the component, or the
/// source files of a script plugin. Several targets may share one `staged`.
///
/// A WASM plugin's component is taken as is when the source directory holds
/// it, and built for `wasm32-wasip2` otherwise.
///
/// # Errors
///
/// Returns [`RegistryError::BuildFailed`] when `plugin.toml` is missing, the
/// build fails or produces no artefact, or a C++ guest build has no SDK for
/// `target`; [`RegistryError::ToolNotFound`] for a missing toolchain; and I/O
/// errors from staging.
pub async fn build_target(
    source_dir: &Path,
    manifest: &PluginManifest,
    kind: PackageKind,
    target: Target,
    staged: &Path,
    opts: &BuildOptions<'_>,
    observer: &dyn ProgressObserver,
) -> Result<()> {
    let step = match kind {
        PackageKind::Python => "Copying source files".to_string(),
        PackageKind::Wasm => "Building WASM component".to_string(),
        PackageKind::HostNative => "Building release binary".to_string(),
        PackageKind::GuestAgent | PackageKind::GuestHelper => {
            format!("Building release binary for {target}")
        }
    };
    observer.step_started(&step);
    let job = Job {
        source_dir,
        manifest,
        kind,
        target,
        opts,
        observer,
    };
    match job.run(staged).await {
        Ok(detail) => {
            observer.step_completed(&step, detail);
            Ok(())
        }
        Err(e) => {
            observer.step_failed(&step, &e.to_string());
            Err(e)
        }
    }
}

/// One [`build_target`] call.
struct Job<'a> {
    source_dir: &'a Path,
    manifest: &'a PluginManifest,
    kind: PackageKind,
    target: Target,
    opts: &'a BuildOptions<'a>,
    observer: &'a dyn ProgressObserver,
}

impl Job<'_> {
    fn fail(&self, reason: String) -> RegistryError {
        failed(self.manifest, reason)
    }

    /// Stage the target; returns the detail of the finished step.
    async fn run(&self, staged: &Path) -> Result<&'static str> {
        stage_manifest(self.source_dir, self.manifest, staged)?;
        let Some(relative) = staged_artifact(self.manifest, self.kind, self.target)? else {
            copy_dir_contents(self.source_dir, staged)?;
            return Ok("");
        };
        // Without `[plugin] binary` the daemon launches the binary named
        // after the plugin directory, which a direct install names after
        // the repository or subdirectory rather than the manifest.
        let relative = match (self.kind, &self.manifest.plugin.binary, staged.file_name()) {
            (PackageKind::HostNative | PackageKind::GuestAgent, None, Some(dir)) => {
                let mut name = dir.to_os_string();
                name.push(self.target.exe_suffix());
                PathBuf::from(name)
            }
            _ => relative,
        };
        let (built, detail) = match self.kind {
            PackageKind::Wasm => {
                let committed = self.source_dir.join(&relative);
                if committed.is_file() {
                    (committed, "prebuilt component")
                } else {
                    (self.wasm(&relative).await?, "")
                }
            }
            _ => match detect_build_system(self.source_dir) {
                Ok(BuildSystem::Cargo) => {
                    let triple = match self.kind {
                        PackageKind::HostNative => None,
                        _ => self.target.guest_triple(),
                    };
                    (self.cargo(triple, &artifact_name(self.manifest)).await?, "")
                }
                Ok(BuildSystem::CMake) => (self.cmake().await?, ""),
                // An already-built guest plugin directory, e.g. an unpacked release.
                _ if self.source_dir.join(&relative).is_file() => {
                    (self.source_dir.join(&relative), "prebuilt")
                }
                _ => {
                    return Err(self.fail(format!(
                        "{} not found and no Cargo.toml or CMakeLists.txt to build it",
                        relative.display()
                    )));
                }
            },
        };
        stage_file(&built, staged, &relative)?;
        if self.kind != PackageKind::Wasm {
            set_executable(&staged.join(&relative))?;
        }
        if self.kind == PackageKind::GuestAgent {
            stage_assets(self.source_dir, self.manifest, staged, self.observer).await?;
        }
        Ok(detail)
    }

    /// `cargo build --release` for `triple` (the caller's default target
    /// when `None`), reporting each compiled crate; returns the stdout lines
    /// handler's findings through `on_line`.
    async fn cargo_build(
        &self,
        triple: Option<&str>,
        on_line: &mut (dyn FnMut(&str) + Send),
    ) -> Result<()> {
        check_tool("cargo")?;
        let mut command = tokio::process::Command::new("cargo");
        // `--locked` forbids a fresh resolve: a missing or stale lockfile
        // fails the build instead of silently picking a newer (mismatched)
        // iceoryx2 than the daemon. Plugins must commit Cargo.lock.
        command
            .args([
                "build",
                "--release",
                "--locked",
                "--message-format=json-render-diagnostics",
            ])
            .current_dir(self.source_dir);
        if let Some(triple) = triple {
            command.args(["--target", triple]);
        }
        if let Some(package) = self
            .manifest
            .build
            .as_ref()
            .and_then(|b| b.package.as_ref())
        {
            command.args(["-p", package]);
        }
        let observer = self.observer;
        let mut compiled = 0_usize;
        let mut on_stdout = |line: &str| {
            if parse_cargo_artifact(line).is_some() {
                compiled = compiled.saturating_add(1);
                observer.build_progress(compiled, 0, &format!("{compiled} crates"));
            }
            on_line(line);
        };
        run_streaming(
            command,
            &self.manifest.plugin.name,
            "cargo build failed",
            observer,
            &mut on_stdout,
        )
        .await?;
        Ok(())
    }

    /// Build the executable `artifact` with cargo; returns its path.
    async fn cargo(&self, triple: Option<&str>, artifact: &str) -> Result<PathBuf> {
        let mut built = None;
        self.cargo_build(triple, &mut |line| {
            if let Some(path) = executable(line, artifact) {
                built = Some(path);
            }
        })
        .await?;
        built.ok_or_else(|| {
            self.fail(format!(
                "cargo built no executable named '{artifact}'; set [build] artifact"
            ))
        })
    }

    /// Build the component with cargo; returns its path.
    async fn wasm(&self, component: &Path) -> Result<PathBuf> {
        if !self.source_dir.join("Cargo.toml").is_file() {
            return Err(self.fail(format!(
                "component '{}' not found and no Cargo.toml to build it",
                component.display()
            )));
        }
        let stem = self
            .manifest
            .build
            .as_ref()
            .and_then(|build| build.artifact.clone())
            .or_else(|| {
                component
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
            })
            .ok_or_else(|| self.fail("[plugin] component has no file name".to_string()))?;
        self.cargo_build(Some(WASM_TRIPLE), &mut |_| {}).await?;
        let built = self
            .target_directory()
            .await?
            .join(WASM_TRIPLE)
            .join("release")
            .join(format!("{stem}.wasm"));
        if built.is_file() {
            Ok(built)
        } else {
            Err(self.fail(format!(
                "cargo built no {}; set [build] artifact to the built component's name",
                built.display()
            )))
        }
    }

    /// Cargo's target directory of the source tree.
    async fn target_directory(&self) -> Result<PathBuf> {
        let output = tokio::process::Command::new("cargo")
            .args(["metadata", "--format-version", "1", "--no-deps"])
            .current_dir(self.source_dir)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .await?;
        if !output.status.success() {
            return Err(self.fail(format!(
                "cargo metadata failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        metadata
            .get("target_directory")
            .and_then(serde_json::Value::as_str)
            .map(PathBuf::from)
            .ok_or_else(|| self.fail("cargo metadata reports no target_directory".to_string()))
    }

    /// Configure and build with `CMake`; returns the built executable.
    async fn cmake(&self) -> Result<PathBuf> {
        check_tool("cmake")?;
        let guest = self.kind != PackageKind::HostNative;
        let target = self.target;
        let sdk = self.opts.cpp_sdk.get(&target);
        if guest && sdk.is_none() {
            return Err(self.fail(format!(
                "building a C++ guest plugin needs --cpp-sdk {target}=<dir>"
            )));
        }
        let build_dir = if guest {
            self.source_dir.join(format!("build-{target}"))
        } else {
            self.source_dir.join("build")
        };
        let mut configure = vec![
            "-S".to_string(),
            self.source_dir.to_string_lossy().into_owned(),
            "-B".to_string(),
            build_dir.to_string_lossy().into_owned(),
            "-DCMAKE_BUILD_TYPE=Release".to_string(),
        ];
        if let Some(sdk) = sdk {
            configure.push(format!("-DCMAKE_PREFIX_PATH={}", sdk.display()));
            if target == Target::WindowsX64 {
                let toolchain = sdk.join("cmake/mingw-w64-x86_64.cmake");
                configure.push(format!("-DCMAKE_TOOLCHAIN_FILE={}", toolchain.display()));
            }
        }
        let build_args = vec![
            "--build".to_string(),
            build_dir.to_string_lossy().into_owned(),
        ];
        let observer = self.observer;
        for (args, context) in [
            (configure, "cmake configure failed"),
            (build_args, "cmake build failed"),
        ] {
            let mut command = tokio::process::Command::new("cmake");
            command.args(&args).current_dir(self.source_dir);
            run_streaming(
                command,
                &self.manifest.plugin.name,
                context,
                observer,
                &mut |line| {
                    if let Some(percent) = parse_cmake_progress(line) {
                        observer.build_progress(percent, 100, "");
                    }
                    observer.build_output(line);
                },
            )
            .await?;
        }
        let built = build_dir.join(format!(
            "{}{}",
            artifact_name(self.manifest),
            target.exe_suffix()
        ));
        if built.is_file() {
            Ok(built)
        } else {
            Err(self.fail(format!("cmake built no {}", built.display())))
        }
    }
}
