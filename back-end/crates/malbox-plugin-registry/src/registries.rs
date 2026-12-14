//! Configured plugin registries: fetching git registries into a local cache
//! and loading the catalogs of all of them.
//!
//! A git registry lives under `<cache_dir>/<name>/`:
//!
//! ```text
//! repo.git/          bare repository, fetched from the configured URL
//! snapshots/<sha>/   registry.json and plugins/ of the fetched revision
//! state.json         URL, followed reference, revision and time of the last fetch
//! .lock              held while the registry is refreshed
//! ```

use crate::catalog::{Catalog, PluginRecord};
use crate::error::{RegistryError, Result};
use crate::source::check_tool;
use chrono::{DateTime, Utc};
use malbox_config::RegistrySourceConfig;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::Duration;

/// Branch followed by a git registry that names neither a branch nor a revision.
const DEFAULT_BRANCH: &str = "main";

/// How long one git command may run.
const GIT_TIMEOUT: Duration = Duration::from_secs(120);

/// When [`RegistrySet::open`] fetches git registries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefreshMode {
    /// Never; use what was fetched before.
    Offline,
    /// When nothing was fetched yet or the last fetch is older than this.
    IfStale(Duration),
    /// Always.
    Force,
}

/// Whether a refresh accepts a branch that no longer contains the revision
/// fetched before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rollback {
    /// Refuse it with [`RegistryError::RegistryRollback`].
    Reject,
    /// Accept it (`registry update --reset`).
    Accept,
}

/// Where a loaded registry comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceKind {
    /// A git repository.
    Git {
        /// Repository URL.
        url: String,
        /// What is followed: `branch <name>` or `rev <sha>`.
        reference: String,
    },
    /// A local directory.
    Path {
        /// The registry directory.
        path: PathBuf,
    },
}

/// One configured registry and its catalog.
#[derive(Debug, Clone)]
pub struct LoadedRegistry {
    /// Configured name.
    pub name: String,
    /// Where it comes from.
    pub kind: SourceKind,
    /// Fetched commit; `None` for local directories.
    pub rev: Option<String>,
    /// When it was last fetched; `None` for local directories.
    pub fetched_at: Option<DateTime<Utc>>,
    /// What it holds.
    pub catalog: Catalog,
}

impl LoadedRegistry {
    /// Whether the registry is a local directory, whose releases may point
    /// at local files.
    #[must_use]
    pub fn is_local(&self) -> bool {
        matches!(self.kind, SourceKind::Path { .. })
    }
}

/// The registries that could be loaded, in configuration order.
#[derive(Debug, Clone, Default)]
pub struct RegistrySet {
    /// Loaded registries.
    pub registries: Vec<LoadedRegistry>,
    /// Why a registry is missing, stale or incomplete; each starts with
    /// `registry '<name>':`.
    pub warnings: Vec<String>,
}

/// What [`refresh`] did to one registry.
#[derive(Debug, Clone, Serialize)]
pub struct RefreshReport {
    /// Registry name.
    pub name: String,
    /// Revision fetched before, if any.
    pub previous: Option<String>,
    /// Revision now in use; `None` for local directories and failed first fetches.
    pub rev: Option<String>,
    /// Why the refresh failed; the previous copy stays in use.
    pub error: Option<String>,
}

/// `state.json` of a fetched git registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct State {
    url: String,
    /// [`Reference::label`] of what was followed.
    reference: String,
    rev: String,
    fetched_at: DateTime<Utc>,
}

impl State {
    /// Whether this state was fetched from `url` following `reference`.
    fn follows(&self, url: &str, reference: &str) -> bool {
        self.url == url && self.reference == reference
    }
}

/// Run blocking filesystem work off the async runtime.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| RegistryError::StepFailed(format!("registry task failed: {e}")))?
}

/// The cache directory of one git registry.
#[derive(Clone)]
struct CacheDir(PathBuf);

impl CacheDir {
    fn of(cache_dir: &Path, name: &str) -> Self {
        Self(cache_dir.join(name))
    }

    fn repo(&self) -> PathBuf {
        self.0.join("repo.git")
    }

    fn snapshots(&self) -> PathBuf {
        self.0.join("snapshots")
    }

    fn snapshot(&self, rev: &str) -> PathBuf {
        self.snapshots().join(rev)
    }

    fn state_file(&self) -> PathBuf {
        self.0.join("state.json")
    }

    /// The recorded state, when there is one and its snapshot exists.
    fn state(&self) -> Option<State> {
        let bytes = std::fs::read(self.state_file()).ok()?;
        let state: State = serde_json::from_slice(&bytes).ok()?;
        self.snapshot(&state.rev).is_dir().then_some(state)
    }

    /// The recorded state, when it was fetched from `url` following
    /// `reference` and its snapshot exists.
    fn followed(&self, url: &str, reference: &str) -> Option<State> {
        self.state().filter(|state| state.follows(url, reference))
    }

    /// Take the registry's refresh lock, waiting for another refresh.
    async fn lock(&self) -> Result<std::fs::File> {
        std::fs::create_dir_all(&self.0)?;
        let file = std::fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.0.join(".lock"))?;
        blocking(move || file.lock().map(|()| file).map_err(RegistryError::Io)).await
    }

    /// Delete everything but the lock file.
    fn clear(&self) -> Result<()> {
        for entry in std::fs::read_dir(&self.0)? {
            let entry = entry?;
            if entry.file_name() == ".lock" {
                continue;
            }
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(entry.path())?;
            } else {
                std::fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }
}

/// What a git source follows.
enum Reference<'a> {
    Branch(&'a str),
    Rev(&'a str),
}

impl<'a> Reference<'a> {
    fn of(source: &'a RegistrySourceConfig) -> Self {
        match (&source.rev, &source.branch) {
            (Some(rev), _) => Self::Rev(rev),
            (None, Some(branch)) => Self::Branch(branch),
            (None, None) => Self::Branch(DEFAULT_BRANCH),
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Branch(branch) => format!("branch {branch}"),
            Self::Rev(rev) => format!("rev {rev}"),
        }
    }
}

/// Run `git args`, on the bare repository `git_dir` when given, without
/// hooks, prompts or the `ext` transport. Returns whatever git exited with.
async fn git_output(git_dir: Option<&Path>, args: &[&str]) -> Result<Output> {
    let git = check_tool("git")?;
    let mut command = tokio::process::Command::new(git);
    if let Some(git_dir) = git_dir {
        command.arg("--git-dir").arg(git_dir);
    }
    command
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "fetch.recurseSubmodules=false",
            "-c",
            "gc.auto=0",
        ])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    match tokio::time::timeout(GIT_TIMEOUT, command.output()).await {
        Ok(output) => Ok(output?),
        Err(_) => Err(RegistryError::Git {
            context: format!("git {}", args.join(" ")),
            stderr: format!("timed out after {} s", GIT_TIMEOUT.as_secs()),
        }),
    }
}

/// Run `git args` on the bare repository `git_dir`.
///
/// Fails with [`RegistryError::Git`] on a non-zero exit or a timeout.
async fn git(git_dir: &Path, args: &[&str]) -> Result<Output> {
    let output = git_output(Some(git_dir), args).await?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(git_failed(args, &output))
    }
}

fn git_failed(args: &[&str], output: &Output) -> RegistryError {
    RegistryError::Git {
        context: format!("git {} failed", args.join(" ")),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    }
}

/// The commit `rev` names in `git_dir`.
async fn rev_parse(git_dir: &Path, rev: &str) -> Result<String> {
    let output = git(git_dir, &["rev-parse", "--verify", rev]).await?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Fetch one git source and switch its snapshot to the fetched revision.
/// Returns the revision in use before and the one in use now.
async fn refresh_git(
    source: &RegistrySourceConfig,
    url: &str,
    cache_dir: &Path,
    rollback: Rollback,
) -> Result<(Option<String>, String)> {
    let dir = CacheDir::of(cache_dir, &source.name);
    let _lock = dir.lock().await?;
    let reference = Reference::of(source);
    let label = reference.label();

    // A cache fetched from another URL or following another branch or
    // revision starts over: its snapshot is not what is configured, and a
    // different branch is no rollback.
    let foreign = match std::fs::read(dir.state_file()) {
        Ok(bytes) => serde_json::from_slice::<State>(&bytes)
            .map_or(true, |state| !state.follows(url, &label)),
        Err(_) => false,
    };
    if foreign {
        let dir = dir.clone();
        blocking(move || dir.clear()).await?;
    }
    let previous = dir.followed(url, &label).map(|state| state.rev);

    let repo = dir.repo();
    if repo.is_dir() {
        git(&repo, &["remote", "set-url", "origin", url]).await?;
    } else {
        let path = repo.to_string_lossy();
        let args = ["init", "--bare", "-q", &path];
        let output = git_output(None, &args).await?;
        if !output.status.success() {
            return Err(git_failed(&args, &output));
        }
        git(&repo, &["remote", "add", "origin", url]).await?;
    }

    let new = match reference {
        Reference::Branch(branch) => {
            let tracking = format!("refs/remotes/origin/{branch}");
            let refspec = format!("+refs/heads/{branch}:{tracking}");
            git(
                &repo,
                &["fetch", "--no-tags", "--force", "origin", &refspec],
            )
            .await?;
            let new = rev_parse(&repo, &tracking).await?;
            if let Some(old) = previous.as_deref()
                && old != new
                && rollback == Rollback::Reject
            {
                let args = ["merge-base", "--is-ancestor", old, &new];
                let output = git_output(Some(&repo), &args).await?;
                match output.status.code() {
                    Some(0) => {}
                    Some(1) => {
                        return Err(RegistryError::RegistryRollback {
                            registry: source.name.clone(),
                            from: old.to_string(),
                            to: new,
                        });
                    }
                    _ => return Err(git_failed(&args, &output)),
                }
            }
            new
        }
        // A pinned revision never changes: once exported, nothing is fetched.
        Reference::Rev(rev) if previous.as_deref() == Some(rev) => rev.to_string(),
        Reference::Rev(rev) => {
            git(&repo, &["fetch", "--no-tags", "origin", rev]).await?;
            let fetched = rev_parse(&repo, "FETCH_HEAD").await?;
            if fetched != rev {
                return Err(RegistryError::Git {
                    context: format!("git fetch origin {rev}"),
                    stderr: format!("fetched {fetched} instead"),
                });
            }
            fetched
        }
    };

    // `previous` is only set when its snapshot exists.
    let archive = if previous.as_deref() == Some(new.as_str()) {
        None
    } else {
        Some(git(&repo, &["archive", "--format=tar", &new]).await?.stdout)
    };
    let state = State {
        url: url.to_string(),
        reference: label,
        rev: new.clone(),
        fetched_at: Utc::now(),
    };
    let kept = previous.clone();
    blocking(move || switch_snapshot(&dir, archive.as_deref(), &state, kept.as_deref())).await?;
    Ok((previous, new))
}

/// Export `archive` (when given) as the snapshot of `state.rev`, record
/// `state`, and delete every snapshot but that one and `previous`. The
/// previous snapshot stays one more refresh, for readers that read the
/// state before it changed.
fn switch_snapshot(
    dir: &CacheDir,
    archive: Option<&[u8]>,
    state: &State,
    previous: Option<&str>,
) -> Result<()> {
    let snapshots = dir.snapshots();
    std::fs::create_dir_all(&snapshots)?;
    if let Some(archive) = archive {
        let target = dir.snapshot(&state.rev);
        let tmp = snapshots.join(format!(".tmp-{}-{}", state.rev, std::process::id()));
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp)?;
        }
        let exported = export(archive, &tmp).and_then(|()| {
            if target.exists() {
                std::fs::remove_dir_all(&tmp)?;
            } else {
                std::fs::rename(&tmp, &target)?;
            }
            Ok(())
        });
        if let Err(e) = exported {
            // Best effort: the temporary directory is never read.
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
    }

    let mut file = tempfile::NamedTempFile::new_in(&dir.0)?;
    serde_json::to_writer_pretty(&mut file, state)?;
    file.persist(dir.state_file())
        .map_err(|e| RegistryError::Io(e.error))?;

    for entry in std::fs::read_dir(&snapshots)? {
        let entry = entry?;
        let name = entry.file_name();
        let keep = name == state.rev.as_str() || previous.is_some_and(|p| name == p);
        if !keep && entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}

/// Unpack `registry.json` and `plugins/` of a `git archive` tar stream into
/// `dest`. Everything else in the repository is left out; anything but a
/// regular file or a directory among the registry files is refused.
fn export(tar_bytes: &[u8], dest: &Path) -> Result<()> {
    let invalid = |reason: String| RegistryError::InvalidMetadata {
        what: "registry repository".to_string(),
        reason,
    };
    std::fs::create_dir_all(dest)?;
    let mut archive = tar::Archive::new(tar_bytes);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let mut components = path.components();
        let wanted = match components.next() {
            Some(Component::Normal(first)) if first == "registry.json" => {
                components.next().is_none()
            }
            Some(Component::Normal(first)) => first == "plugins",
            _ => false,
        };
        if !wanted {
            continue;
        }
        if !path.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(invalid(format!("unsafe path {}", path.display())));
        }
        let out = dest.join(&path);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            std::fs::create_dir_all(&out)?;
        } else if kind.is_file() {
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            std::fs::write(&out, bytes)?;
        } else {
            return Err(invalid(format!(
                "{} is neither a regular file nor a directory",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Load the catalog in `dir` off the async runtime.
async fn load_catalog(dir: PathBuf) -> Result<Catalog> {
    blocking(move || Catalog::load(&dir)).await
}

/// Load one path registry.
async fn load_path(name: &str, path: &Path) -> Result<LoadedRegistry> {
    Ok(LoadedRegistry {
        name: name.to_string(),
        kind: SourceKind::Path {
            path: path.to_path_buf(),
        },
        rev: None,
        fetched_at: None,
        catalog: load_catalog(path.to_path_buf()).await?,
    })
}

/// Refresh one git registry as `mode` asks and load its snapshot. A warning
/// is pushed when the refresh fails but an earlier copy is used; the error
/// is the warning explaining why the registry is unavailable.
async fn load_git(
    source: &RegistrySourceConfig,
    url: &str,
    cache_dir: &Path,
    mode: RefreshMode,
    warnings: &mut Vec<String>,
) -> std::result::Result<LoadedRegistry, String> {
    let name = &source.name;
    let dir = CacheDir::of(cache_dir, name);
    let reference = Reference::of(source).label();
    let before = dir.followed(url, &reference);
    let wanted = match mode {
        RefreshMode::Offline => false,
        RefreshMode::Force => true,
        RefreshMode::IfStale(max_age) => before.as_ref().is_none_or(|state| {
            (Utc::now() - state.fetched_at)
                .to_std()
                .is_ok_and(|age| age > max_age)
        }),
    };
    if wanted && let Err(e) = refresh_git(source, url, cache_dir, Rollback::Reject).await {
        match &before {
            Some(state) => warnings.push(format!(
                "registry '{name}': refresh failed, using the copy from {}: {e}",
                state
                    .fetched_at
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            )),
            None => return Err(format!("registry '{name}': {e}")),
        }
    }
    let Some(state) = dir.followed(url, &reference) else {
        return Err(format!(
            "registry '{name}' has not been fetched; run malbox daemon plugin registry update"
        ));
    };
    let catalog = load_catalog(dir.snapshot(&state.rev))
        .await
        .map_err(|e| format!("registry '{name}': {e}"))?;
    Ok(LoadedRegistry {
        name: name.clone(),
        kind: SourceKind::Git {
            url: url.to_string(),
            reference,
        },
        rev: Some(state.rev),
        fetched_at: Some(state.fetched_at),
        catalog,
    })
}

impl RegistrySet {
    /// Load every registry in `sources`, fetching git registries into
    /// `cache_dir` as `mode` asks.
    ///
    /// A registry that cannot be fetched or loaded is left out and explained
    /// in [`RegistrySet::warnings`]; one whose refresh fails keeps its
    /// earlier copy, with a warning. Skipped registry files are warnings too.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Io`] when `cache_dir` cannot be created.
    pub async fn open(
        sources: &[RegistrySourceConfig],
        cache_dir: &Path,
        mode: RefreshMode,
    ) -> Result<Self> {
        if sources.iter().any(|s| s.git.is_some()) {
            std::fs::create_dir_all(cache_dir)?;
        }
        let mut set = Self::default();
        for source in sources {
            let name = &source.name;
            let loaded = match (&source.git, &source.path) {
                (Some(url), _) => load_git(source, url, cache_dir, mode, &mut set.warnings).await,
                (None, Some(path)) => load_path(name, path)
                    .await
                    .map_err(|e| format!("registry '{name}': {e}")),
                (None, None) => Err(format!("registry '{name}': neither git nor path is set")),
            };
            match loaded {
                Ok(registry) => {
                    set.warnings
                        .extend(registry.catalog.problems.iter().map(|problem| {
                            format!(
                                "registry '{name}': {}: {}",
                                problem.path.display(),
                                problem.reason
                            )
                        }));
                    set.registries.push(registry);
                }
                Err(warning) => set.warnings.push(warning),
            }
        }
        Ok(set)
    }

    /// The loaded registry named `registry`.
    #[must_use]
    pub fn get(&self, registry: &str) -> Option<&LoadedRegistry> {
        self.registries.iter().find(|r| r.name == registry)
    }

    /// Find `plugin` in `registry`, or in whichever single registry lists it.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::UnknownRegistry`] when the named registry is
    /// not loaded, [`RegistryError::PluginNotFound`] when no registry lists
    /// the plugin, and [`RegistryError::AmbiguousPlugin`] when several do and
    /// none was named.
    pub fn find<'a>(
        &'a self,
        plugin: &str,
        registry: Option<&str>,
    ) -> Result<(&'a LoadedRegistry, &'a PluginRecord)> {
        let not_found = || RegistryError::PluginNotFound(plugin.to_string());
        if let Some(name) = registry {
            let registry = self
                .get(name)
                .ok_or_else(|| RegistryError::UnknownRegistry(name.to_string()))?;
            let record = registry.catalog.plugins.get(plugin).ok_or_else(not_found)?;
            return Ok((registry, record));
        }
        let mut found = self
            .registries
            .iter()
            .filter_map(|r| r.catalog.plugins.get(plugin).map(|record| (r, record)));
        let first = found.next().ok_or_else(not_found)?;
        let others: Vec<String> = found.map(|(r, _)| r.name.clone()).collect();
        if others.is_empty() {
            return Ok(first);
        }
        let mut registries = vec![first.0.name.clone()];
        registries.extend(others);
        Err(RegistryError::AmbiguousPlugin {
            plugin: plugin.to_string(),
            registries,
        })
    }
}

/// Fetch the git registries in `sources` (only the one named `only`, when
/// given) and report what happened to each. Local directories need no fetch
/// and report no revision. A failed refresh keeps the earlier copy.
pub async fn refresh(
    sources: &[RegistrySourceConfig],
    cache_dir: &Path,
    only: Option<&str>,
    rollback: Rollback,
) -> Vec<RefreshReport> {
    if let Some(only) = only
        && !sources.iter().any(|s| s.name == only)
    {
        return vec![RefreshReport {
            name: only.to_string(),
            previous: None,
            rev: None,
            error: Some(RegistryError::UnknownRegistry(only.to_string()).to_string()),
        }];
    }
    let mut reports = Vec::new();
    for source in sources
        .iter()
        .filter(|s| only.is_none_or(|only| s.name == only))
    {
        let mut report = RefreshReport {
            name: source.name.clone(),
            previous: None,
            rev: None,
            error: None,
        };
        if let Some(url) = &source.git {
            let prepared = std::fs::create_dir_all(cache_dir).map_err(RegistryError::Io);
            let refreshed = match prepared {
                Ok(()) => refresh_git(source, url, cache_dir, rollback).await,
                Err(e) => Err(e),
            };
            match refreshed {
                Ok((previous, rev)) => {
                    report.previous = previous;
                    report.rev = Some(rev);
                }
                Err(e) => {
                    let kept = CacheDir::of(cache_dir, &source.name)
                        .followed(url, &Reference::of(source).label())
                        .map(|state| state.rev);
                    report.previous.clone_from(&kept);
                    report.rev = kept;
                    report.error = Some(e.to_string());
                }
            }
        }
        reports.push(report);
    }
    reports
}
