//! Build preset builds of guest plugin variants (`malbox daemon guest build`).
//!
//! Each variant is compiled from the plugin source under a build preset,
//! post-processed by the build preset's `post-link` hooks, checked by binary validation
//! and added to the [`VariantStore`].

use crate::error::{RegistryError, Result};
use crate::source::{BuildSystem, check_tool, detect_build_system, run_streaming};
use malbox_build_preset::{
    HookStage, HookVars, Preset, Variant, VariantKind, VariantMeta, VariantStore, run_hooks,
    validate, variant_id,
};
use malbox_installer::progress::ProgressObserver;
use malbox_plugin_manifest::binary::resolve_plugin_api;
use malbox_plugin_manifest::{BuildConfig, PluginManifest, PluginTypeConfig, parse_manifest};
use malbox_plugin_transport::embedded_config::{
    self, BLOCK_LEN, DEFAULT_MARKER, EmbeddedConfigError, MARKER_LEN,
};
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// Rust target of a guest platform.
fn rust_target(platform: &str) -> Option<&'static str> {
    match platform {
        "windows-x64" => Some("x86_64-pc-windows-gnu"),
        "linux-x64" => Some("x86_64-unknown-linux-musl"),
        _ => None,
    }
}

/// What every variant of one build shares.
struct Job<'a> {
    source: PathBuf,
    manifest: PluginManifest,
    build: BuildConfig,
    system: BuildSystem,
    kind: VariantKind,
    /// Built binary name without `.exe`.
    artifact: String,
    preset: &'a Preset,
    presets_dir: &'a Path,
    store: &'a VariantStore,
    toolchain: String,
    source_commit: Option<String>,
    /// Path remapping (cargo, when the build preset remaps).
    remap: Option<Remap>,
    /// Binary validation deny list: the build preset's plus the automatic entries.
    deny: Vec<String>,
}

/// One variant being built.
struct Draw {
    platform: String,
    seed: u64,
    marker: [u8; MARKER_LEN],
}

/// Build `count` variants of the guest plugin in `source` per platform under
/// `preset` (whose hooks run in `presets_dir`) and add them to `store`. An
/// empty `platforms` builds the plugin's `[build] platforms`. Returns the
/// distinct variants: a build identical to an earlier one of this call (a
/// helper whose hooks do not use `{seed}`, a `CMake` agent) is reported
/// to `observer` as a duplicate and returned once.
///
/// # Errors
///
/// [`RegistryError::BuildFailed`] when the source is not a guest plugin, a
/// platform is not in its `[build] platforms`, a build fails, binary validation
/// finds leaks or the embedded configuration marker is missing; [`RegistryError::BuildPreset`] for
/// hook and store failures; [`RegistryError::ToolNotFound`] for a missing
/// toolchain.
pub async fn build_variants(
    source: &Path,
    preset: &Preset,
    presets_dir: &Path,
    platforms: &[String],
    count: u32,
    store: &VariantStore,
    observer: &dyn ProgressObserver,
) -> Result<Vec<Variant>> {
    let job = Job::prepare(source, preset, presets_dir, store).await?;
    let plugin = job.manifest.plugin.name.clone();
    let platforms = if platforms.is_empty() {
        job.build.platforms.as_slice()
    } else {
        platforms
    };
    for platform in platforms {
        if !job.build.platforms.contains(platform) || rust_target(platform).is_none() {
            return Err(job.fail(format!(
                "platform {platform} is not in [build] platforms ({})",
                job.build.platforms.join(", ")
            )));
        }
    }
    let mut variants: Vec<Variant> = Vec::new();
    for platform in platforms {
        for i in 1..=count {
            let step = format!("Building {plugin} for {platform} ({i}/{count})");
            observer.step_started(&step);
            let draw = Draw {
                platform: platform.clone(),
                seed: u64::from_le_bytes(random()?),
                marker: random()?,
            };
            let variant = job
                .variant(&draw, observer)
                .await
                .inspect_err(|e| observer.step_failed(&step, &e.to_string()))?;
            if is_duplicate(&variants, &variant) {
                observer.step_completed(&step, &job.duplicate_note(&variant));
            } else {
                observer.step_completed(&step, variant.id());
                variants.push(variant);
            }
        }
    }
    Ok(variants)
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes)
        .map_err(|e| RegistryError::StepFailed(format!("cannot draw random bytes: {e}")))?;
    Ok(bytes)
}

/// Whether `variant` is already among `variants` (the same artefact of the
/// same plugin, platform and build preset).
fn is_duplicate(variants: &[Variant], variant: &Variant) -> bool {
    variants.iter().any(|v| v.path == variant.path)
}

/// Why variant `id` of `plugin` cannot be configured: a missing marker means
/// a post-link hook destroyed the embedded configuration block.
fn block_error(id: &str, plugin: &str, e: &EmbeddedConfigError) -> String {
    match e {
        EmbeddedConfigError::MarkerNotFound => format!(
            "variant {id} of {plugin} has no embedded configuration block; a post-link hook must keep it intact"
        ),
        e => format!("variant {id} of {plugin}: {e}"),
    }
}

impl<'a> Job<'a> {
    async fn prepare(
        source: &Path,
        preset: &'a Preset,
        presets_dir: &'a Path,
        store: &'a VariantStore,
    ) -> Result<Self> {
        let source = std::fs::canonicalize(source).map_err(|e| RegistryError::BuildFailed {
            plugin: source.display().to_string(),
            reason: format!("cannot resolve the source {}: {e}", source.display()),
        })?;
        let manifest = parse_manifest(&source.join("plugin.toml"))?;
        let fail = |reason: String| RegistryError::BuildFailed {
            plugin: manifest.plugin.name.clone(),
            reason,
        };
        if manifest.plugin.plugin_type != PluginTypeConfig::Guest {
            return Err(fail(
                "only guest plugins have build preset builds".to_string(),
            ));
        }
        let system = detect_build_system(&source)?;
        let (toolchain, remap) = match system {
            BuildSystem::Cargo => {
                check_tool("cargo")?;
                let remap = if preset.cargo.remap_paths {
                    Some(Remap::of(&source).await?)
                } else {
                    None
                };
                (first_line(&source, "rustc", &["--version"]).await?, remap)
            }
            BuildSystem::CMake => {
                check_tool("cmake")?;
                (first_line(&source, "cmake", &["--version"]).await?, None)
            }
            _ => return Err(fail("build preset builds need cargo or CMake".to_string())),
        };
        let deny = deny_list(preset, Some(&source)).await;
        let build = manifest.build.clone().unwrap_or_default();
        let artifact = build
            .artifact
            .clone()
            .or_else(|| manifest.plugin.binary.clone())
            .unwrap_or_else(|| manifest.plugin.name.clone());
        let kind = if manifest.detonation.helper.is_empty() {
            VariantKind::Agent
        } else {
            VariantKind::Helper
        };
        let source_commit = first_line(&source, "git", &["rev-parse", "HEAD"])
            .await
            .ok();
        Ok(Self {
            source,
            manifest,
            build,
            system,
            kind,
            artifact,
            preset,
            presets_dir,
            store,
            toolchain,
            source_commit,
            remap,
            deny,
        })
    }

    fn fail(&self, reason: String) -> RegistryError {
        RegistryError::BuildFailed {
            plugin: self.manifest.plugin.name.clone(),
            reason,
        }
    }

    /// The progress note of a variant identical to an earlier one.
    fn duplicate_note(&self, variant: &Variant) -> String {
        let seeded = self.preset.hooks.iter().any(|h| {
            h.applies(HookStage::PostLink, &variant.meta.platform)
                && h.run.iter().any(|arg| arg.contains("{seed}"))
        });
        let why = if seeded {
            ""
        } else {
            " (no post-link hook uses {seed})"
        };
        format!(
            "{} again: identical to an earlier build{why}, skipped",
            variant.id()
        )
    }

    /// Build, post-process, validate and store one variant.
    async fn variant(&self, draw: &Draw, observer: &dyn ProgressObserver) -> Result<Variant> {
        let plugin = &self.manifest.plugin.name;
        let platform = draw.platform.as_str();
        let build_dir = self.store.dir().join(".build").join(plugin).join(platform);
        let (built, marker) = match self.system {
            BuildSystem::CMake => (
                self.cmake(&build_dir, platform, observer).await?,
                DEFAULT_MARKER,
            ),
            _ => (self.cargo(&build_dir, draw, observer).await?, draw.marker),
        };
        let file = built
            .file_name()
            .ok_or_else(|| self.fail(format!("artifact {} has no file name", built.display())))?
            .to_os_string();
        // Hooks write next to their input; keep them out of the build tree.
        let work = build_dir.join("variant");
        std::fs::create_dir_all(&work)
            .map_err(|e| self.fail(format!("cannot create {}: {e}", work.display())))?;
        let scratch = work.join(&file);
        std::fs::copy(&built, &scratch).map_err(|e| {
            self.fail(format!(
                "cannot copy {} to {}: {e}",
                built.display(),
                scratch.display()
            ))
        })?;
        let vars = HookVars {
            seed: draw.seed,
            platform: platform.to_string(),
            plugin: plugin.clone(),
            presets_dir: self.presets_dir.to_path_buf(),
            profile: None,
        };
        let output = run_hooks(self.preset, HookStage::PostLink, platform, &vars, &scratch).await?;
        let mut bytes = std::fs::read(&output)
            .map_err(|e| self.fail(format!("cannot read {}: {e}", output.display())))?;
        let id = variant_id(&bytes);

        let findings = validate(&bytes, &self.deny, self.preset.strips_symbols());
        if !findings.is_empty() {
            let list: Vec<String> = findings.iter().map(ToString::to_string).collect();
            return Err(self.fail(format!(
                "variant {id} fails binary validation:\n  {}",
                list.join("\n  ")
            )));
        }
        if self.kind == VariantKind::Agent
            // A scratch embed: `bytes` are not stored.
            && let Err(e) = embedded_config::embed(&mut bytes, &marker, &[0; BLOCK_LEN])
        {
            return Err(self.fail(block_error(&id, plugin, &e)));
        }
        let api = resolve_plugin_api(self.manifest.plugin.api, &output).map_err(|e| {
            RegistryError::PluginApi {
                plugin: plugin.clone(),
                source: e,
            }
        })?;
        let meta = VariantMeta {
            plugin: plugin.clone(),
            plugin_version: self.manifest.plugin.version.clone(),
            kind: self.kind,
            platform: platform.to_string(),
            build_preset: self.preset.name.clone(),
            build_preset_sha256: self.preset.sha256(),
            source: self.source.to_string_lossy().into_owned(),
            source_commit: self.source_commit.clone(),
            toolchain: self.toolchain.clone(),
            target: self.target(platform)?.to_string(),
            seed: format!("{:016x}", draw.seed),
            marker: (self.kind == VariantKind::Agent).then(|| hex::encode(marker)),
            hooks: self
                .preset
                .hooks
                .iter()
                .filter(|h| h.applies(HookStage::PostLink, platform))
                .map(|h| format!("post-link: {}", h.run.join(" ")))
                .collect(),
            sha256: String::new(),
            api: api.api.to_string(),
            built_at: chrono::Utc::now().to_rfc3339(),
            file: file.to_string_lossy().into_owned(),
        };
        Ok(self.store.add(meta, &output)?)
    }

    fn target(&self, platform: &str) -> Result<&'static str> {
        rust_target(platform).ok_or_else(|| self.fail(format!("unknown platform {platform}")))
    }

    /// `cargo build` one variant; returns the built executable.
    async fn cargo(
        &self,
        target_dir: &Path,
        draw: &Draw,
        observer: &dyn ProgressObserver,
    ) -> Result<PathBuf> {
        let target = self.target(&draw.platform)?;
        let mut command = tokio::process::Command::new("cargo");
        command
            .args([
                "build",
                "--release",
                "--locked",
                "--message-format=json-render-diagnostics",
            ])
            .args(["--target", target])
            .current_dir(&self.source)
            .env("CARGO_TARGET_DIR", target_dir)
            .envs(self.preset.cargo.profile.env());
        if let Some(package) = &self.build.package {
            command.args(["-p", package]);
        }
        if !self.preset.cargo.features.is_empty() {
            command.args(["--features", &self.preset.cargo.features.join(",")]);
        }
        if self.kind == VariantKind::Agent {
            command.env("MALBOX_EMBEDDED_CONFIG_MARKER", hex::encode(draw.marker));
        }
        if let Some(remap) = &self.remap {
            let flags = remap.flags(target_dir, target);
            command.env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f"));
        }
        let mut built = None;
        let mut on_stdout = |line: &str| {
            if let Some(path) = executable(line, &self.artifact) {
                built = Some(path);
            }
        };
        run_streaming(
            command,
            &self.manifest.plugin.name,
            "cargo build failed",
            observer,
            &mut on_stdout,
        )
        .await?;
        built.ok_or_else(|| {
            self.fail(format!(
                "cargo built no executable named '{}'; set [build] artifact",
                self.artifact
            ))
        })
    }

    /// Configure and build one `CMake` variant; returns the built executable.
    async fn cmake(
        &self,
        build_dir: &Path,
        platform: &str,
        observer: &dyn ProgressObserver,
    ) -> Result<PathBuf> {
        let cmake = &self.preset.cmake;
        let sdk = cmake.sdk_dir.get(platform).ok_or_else(|| {
            self.fail(format!(
                "build preset {}: [cmake] sdk_dir has no entry for {platform}",
                self.preset.name
            ))
        })?;
        let prefix_map = format!("-ffile-prefix-map={}=/src", self.source.display());
        let mut args = vec![
            "-S".to_string(),
            self.source.to_string_lossy().into_owned(),
            "-B".to_string(),
            build_dir.to_string_lossy().into_owned(),
            format!("-DCMAKE_BUILD_TYPE={}", cmake.build_type),
            format!("-DCMAKE_PREFIX_PATH={}", sdk.display()),
            format!("-DCMAKE_C_FLAGS={prefix_map}"),
            format!("-DCMAKE_CXX_FLAGS={prefix_map}"),
        ];
        if platform == "windows-x64" {
            let toolchain = sdk.join("cmake/mingw-w64-x86_64.cmake");
            args.push(format!("-DCMAKE_TOOLCHAIN_FILE={}", toolchain.display()));
        }
        if self.preset.strips_symbols() {
            args.push("-DCMAKE_EXE_LINKER_FLAGS=-s".to_string());
        }
        args.extend(cmake.defines.iter().map(|(k, v)| format!("-D{k}={v}")));
        let plugin = &self.manifest.plugin.name;
        for (args, context) in [
            (args, "cmake configure failed"),
            (
                vec![
                    "--build".to_string(),
                    build_dir.to_string_lossy().into_owned(),
                ],
                "cmake build failed",
            ),
        ] {
            let mut command = tokio::process::Command::new("cmake");
            command.args(&args).current_dir(&self.source);
            run_streaming(command, plugin, context, observer, &mut |line| {
                observer.build_output(line);
            })
            .await?;
        }
        let exe = if platform == "windows-x64" {
            ".exe"
        } else {
            ""
        };
        let built = build_dir.join(format!("{}{exe}", self.artifact));
        if built.is_file() {
            Ok(built)
        } else {
            Err(self.fail(format!("cmake built no {}", built.display())))
        }
    }
}

/// The executable of `artifact` in a cargo JSON message line.
fn executable(line: &str, artifact: &str) -> Option<PathBuf> {
    let msg: serde_json::Value = serde_json::from_str(line).ok()?;
    if msg.get("reason")?.as_str()? != "compiler-artifact"
        || msg.get("target")?.get("name")?.as_str()? != artifact
    {
        return None;
    }
    msg.get("executable")?.as_str().map(PathBuf::from)
}

/// `$CARGO_HOME`, else `$HOME/.cargo`.
fn cargo_home() -> Option<PathBuf> {
    std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| home().map(|h| h.join(".cargo")))
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The Rust sysroot of the toolchain that builds in `dir` (honouring its
/// `rust-toolchain.toml`).
async fn sysroot(dir: &Path) -> Option<PathBuf> {
    first_line(dir, "rustc", &["--print", "sysroot"])
        .await
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// The binary validation deny list of `preset`: its `[validate] deny` plus the
/// automatic entries: the source dir (when given), `$HOME`, the cargo home
/// and the Rust sysroot (of the source's toolchain when given, else of the
/// current directory's). Empty entries are dropped.
pub async fn deny_list(preset: &Preset, source: Option<&Path>) -> Vec<String> {
    let auto = [
        source.map(Path::to_path_buf),
        home(),
        cargo_home(),
        sysroot(source.unwrap_or(Path::new("."))).await,
    ];
    let auto = auto
        .into_iter()
        .flatten()
        .map(|p| p.to_string_lossy().into_owned());
    preset
        .validate
        .deny
        .iter()
        .cloned()
        .chain(auto)
        .filter(|p| !p.is_empty())
        .collect()
}

/// Path remapping of a cargo source tree.
#[derive(Debug, Default)]
struct Remap {
    /// Local packages, the cargo registry and git checkouts, the sysroot.
    pairs: Vec<(PathBuf, String)>,
    /// Names of the local packages; their build-script output dirs are
    /// named after them.
    packages: Vec<String>,
}

impl Remap {
    /// Remapping of the packages of `source`.
    async fn of(source: &Path) -> Result<Self> {
        let output = tokio::process::Command::new("cargo")
            .args(["metadata", "--format-version", "1", "--locked"])
            .current_dir(source)
            .stderr(Stdio::piped())
            .output()
            .await?;
        if !output.status.success() {
            return Err(RegistryError::BuildFailed {
                plugin: source.display().to_string(),
                reason: format!(
                    "cargo metadata failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                ),
            });
        }
        let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let local: Vec<(&str, &Path)> = metadata
            .get("packages")
            .and_then(|p| p.as_array())
            .into_iter()
            .flatten()
            .filter(|p| p.get("source").is_none_or(serde_json::Value::is_null))
            .filter_map(|p| {
                let name = p.get("name")?.as_str()?;
                let dir = Path::new(p.get("manifest_path")?.as_str()?).parent()?;
                Some((name, dir))
            })
            .collect();
        let mut pairs: Vec<(PathBuf, String)> = local
            .iter()
            .enumerate()
            .map(|(i, (_, dir))| (dir.to_path_buf(), format!("/src/{i}")))
            .collect();
        if let Some(home) = cargo_home() {
            pairs.push((home.join("registry/src"), "/r".to_string()));
            pairs.push((home.join("git/checkouts"), "/g".to_string()));
        }
        if let Some(sysroot) = sysroot(source).await {
            pairs.push((sysroot, "/t".to_string()));
        }
        Ok(Self {
            pairs,
            packages: local.iter().map(|(name, _)| (*name).to_string()).collect(),
        })
    }

    /// `--remap-path-prefix` flags for a build into `target_dir` for
    /// `triple`: the source pairs, the target dir and the local packages'
    /// build-script output dirs (`build/<package>/<hash>/out`). Ordered by
    /// ascending path length, since rustc applies the last matching flag.
    fn flags(&self, target_dir: &Path, triple: &str) -> Vec<String> {
        let build = target_dir.join(triple).join("release").join("build");
        let mut pairs = self.pairs.clone();
        pairs.push((target_dir.to_path_buf(), "/o".to_string()));
        pairs.extend(
            self.packages
                .iter()
                .enumerate()
                .map(|(i, name)| (build.join(name), format!("/o/b{i}"))),
        );
        pairs.sort_by_key(|(dir, _)| dir.as_os_str().len());
        pairs
            .into_iter()
            .map(|(dir, to)| format!("--remap-path-prefix={}={to}", dir.display()))
            .collect()
    }
}

/// First stdout line of `program args` run in `dir`.
async fn first_line(dir: &Path, program: &str, args: &[&str]) -> Result<String> {
    let command = || format!("{program} {}", args.join(" "));
    let output = tokio::process::Command::new(program)
        .args(args)
        .current_dir(dir)
        .stderr(Stdio::null())
        .output()
        .await
        .map_err(|e| RegistryError::StepFailed(format!("cannot run `{}`: {e}", command())))?;
    if !output.status.success() {
        return Err(RegistryError::StepFailed(format!(
            "`{}` failed with {}",
            command(),
            output.status
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_is_read_from_the_named_artifact() {
        let line = r#"{"reason":"compiler-artifact","target":{"name":"agent","kind":["bin"]},"executable":"/t/agent"}"#;
        assert_eq!(executable(line, "agent"), Some(PathBuf::from("/t/agent")));
        assert_eq!(executable(line, "other"), None);
        let lib = r#"{"reason":"compiler-artifact","target":{"name":"agent","kind":["lib"]},"executable":null}"#;
        assert_eq!(executable(lib, "agent"), None);
    }

    #[test]
    fn rebuilt_identical_artifacts_are_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let store = VariantStore::new(dir.path());
        let artifact = dir.path().join("built");
        let meta = |platform: &str| VariantMeta {
            plugin: "p".into(),
            plugin_version: "1.0.0".into(),
            kind: VariantKind::Helper,
            platform: platform.into(),
            build_preset: "default".into(),
            build_preset_sha256: "00".into(),
            source: "/src".into(),
            source_commit: None,
            toolchain: "rustc".into(),
            target: "t".into(),
            seed: "0000000000000001".into(),
            marker: None,
            hooks: Vec::new(),
            sha256: String::new(),
            api: "3.0".into(),
            built_at: "2026-01-01T00:00:00Z".into(),
            file: "p".into(),
        };
        let add = |platform: &str, bytes: &[u8]| {
            std::fs::write(&artifact, bytes).unwrap();
            store.add(meta(platform), &artifact).unwrap()
        };
        let first = add("linux-x64", b"one");
        let variants = vec![first];
        assert!(is_duplicate(&variants, &add("linux-x64", b"one")));
        assert!(!is_duplicate(&variants, &add("linux-x64", b"two")));
        assert!(!is_duplicate(&variants, &add("windows-x64", b"one")));
    }

    #[test]
    fn only_a_missing_marker_blames_the_hooks() {
        let missing = block_error("abc", "p", &EmbeddedConfigError::MarkerNotFound);
        assert_eq!(
            missing,
            "variant abc of p has no embedded configuration block; a post-link hook must keep it intact"
        );
        let twice = block_error(
            "abc",
            "p",
            &EmbeddedConfigError::MarkerAmbiguous { count: 2 },
        );
        assert_eq!(
            twice,
            format!(
                "variant abc of p: {}",
                EmbeddedConfigError::MarkerAmbiguous { count: 2 }
            )
        );
    }

    #[test]
    fn platforms_map_to_rust_targets() {
        assert_eq!(rust_target("windows-x64"), Some("x86_64-pc-windows-gnu"));
        assert_eq!(rust_target("linux-x64"), Some("x86_64-unknown-linux-musl"));
        assert_eq!(rust_target("macos-arm64"), None);
    }
}
