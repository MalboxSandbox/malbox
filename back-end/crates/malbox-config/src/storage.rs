use crate::error::ConfigError;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// XDG-derived directories malbox reads configuration from and stores data in.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathConfig {
    /// Directory holding configuration files.
    #[serde(default = "default_config_dir")]
    pub config_dir: PathBuf,
    /// Directory for regenerable cached data.
    #[serde(default = "default_cache_dir")]
    pub cache_dir: PathBuf,
    /// Directory for persistent application data.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Directory for runtime state that should survive restarts.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            config_dir: default_config_dir(),
            cache_dir: default_cache_dir(),
            data_dir: default_data_dir(),
            state_dir: default_state_dir(),
        }
    }
}

// NOTE: Should probably be handled somewhere else, not malbox-config
impl PathConfig {
    /// Resolves the per-user XDG directories for malbox.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::PathError`] when the home directory or the XDG state
    /// directory cannot be determined.
    pub fn new() -> Result<Self, ConfigError> {
        let proj_dirs =
            directories::ProjectDirs::from("org", "malbox", "malbox").ok_or_else(|| {
                ConfigError::PathError {
                    message: "Failed to determine XDG directories".into(),
                    path: PathBuf::new(),
                }
            })?;
        let state_dir = proj_dirs
            .state_dir()
            .ok_or_else(|| ConfigError::PathError {
                message: "Failed to determine XDG state directory".into(),
                path: PathBuf::new(),
            })?
            .to_path_buf();
        Ok(Self {
            config_dir: proj_dirs.config_dir().to_path_buf(),
            cache_dir: proj_dirs.cache_dir().to_path_buf(),
            data_dir: proj_dirs.data_dir().to_path_buf(),
            state_dir,
        })
    }

    /// Creates every configured directory, including missing parents.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::PathError`] naming the first directory that could not be created.
    pub async fn ensure_dirs_exist(&self) -> Result<(), ConfigError> {
        for dir in [
            &self.config_dir,
            &self.cache_dir,
            &self.data_dir,
            &self.state_dir,
        ] {
            tokio::fs::create_dir_all(dir)
                .await
                .map_err(|e| ConfigError::PathError {
                    message: e.to_string(),
                    path: dir.clone(),
                })?;
        }
        Ok(())
    }
}

fn default_config_dir() -> PathBuf {
    if let Some(proj_dirs) = directories::ProjectDirs::from("org", "malbox", "malbox") {
        proj_dirs.config_dir().to_path_buf()
    } else {
        PathBuf::from("/etc/malbox")
    }
}

fn default_cache_dir() -> PathBuf {
    if let Some(proj_dirs) = directories::ProjectDirs::from("org", "malbox", "malbox") {
        proj_dirs.cache_dir().to_path_buf()
    } else {
        PathBuf::from("/var/cache/malbox")
    }
}

fn default_data_dir() -> PathBuf {
    if let Some(proj_dirs) = directories::ProjectDirs::from("org", "malbox", "malbox") {
        proj_dirs.data_dir().to_path_buf()
    } else {
        PathBuf::from("/var/lib/malbox")
    }
}

fn default_state_dir() -> PathBuf {
    directories::ProjectDirs::from("org", "malbox", "malbox")
        .and_then(|proj_dirs| proj_dirs.state_dir().map(std::path::Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("/var/lib/malbox/state"))
}

/// Per-user runtime directory: `$XDG_RUNTIME_DIR` if set and non-empty, else
/// `/run/user/<uid>` if it exists, else `<temp>/malbox-<uid>`, created with
/// mode 0700 and checked to be a real directory private to this user.
///
/// # Errors
///
/// Fails when the temp fallback is needed and the uid cannot be determined,
/// the directory cannot be created, or it is a symlink or not a directory,
/// is owned by another user, or is accessible to other users.
pub fn runtime_dir() -> std::io::Result<PathBuf> {
    resolve_runtime_dir(
        std::env::var_os("XDG_RUNTIME_DIR"),
        current_uid(),
        Path::is_dir,
        &std::env::temp_dir(),
    )
}

#[cfg(unix)]
fn current_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

#[cfg(not(unix))]
fn current_uid() -> Option<u32> {
    None
}

fn resolve_runtime_dir(
    xdg: Option<OsString>,
    uid: Option<u32>,
    exists: impl Fn(&Path) -> bool,
    temp: &Path,
) -> std::io::Result<PathBuf> {
    if let Some(dir) = xdg.filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    let uid = uid.ok_or_else(|| {
        std::io::Error::other("cannot determine the user id for a private runtime directory")
    })?;
    let run = PathBuf::from(format!("/run/user/{uid}"));
    if exists(&run) {
        return Ok(run);
    }
    let dir = temp.join(format!("malbox-{uid}"));
    private_temp_dir(&dir, uid)?;
    Ok(dir)
}

/// Create `dir` with mode 0700 unless it exists, then require a real
/// directory (not a symlink) owned by `uid` with no group or other access:
/// anyone can create the name first in a shared temp directory.
#[cfg(unix)]
fn private_temp_dir(dir: &Path, uid: u32) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    let context = |e: Error| {
        Error::new(
            e.kind(),
            format!("runtime directory {}: {e}", dir.display()),
        )
    };
    let refuse = |why: String| {
        Error::new(
            ErrorKind::PermissionDenied,
            format!("runtime directory {}: {why}", dir.display()),
        )
    };
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(context(e)),
        _ => {}
    }
    let meta = std::fs::symlink_metadata(dir).map_err(context)?;
    if !meta.file_type().is_dir() {
        return Err(refuse("not a directory (symlinks are refused)".into()));
    }
    if meta.uid() != uid {
        return Err(refuse(format!("owned by uid {}, not {uid}", meta.uid())));
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(refuse(format!("mode {mode:o} gives other users access")));
    }
    Ok(())
}

#[cfg(not(unix))]
fn private_temp_dir(_dir: &Path, _uid: u32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "no private runtime directory fallback on this platform",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::{current_uid, resolve_runtime_dir};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    /// A fresh directory standing in for the temp directory.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("malbox-config-test-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).expect("create scratch dir");
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn uid() -> u32 {
        current_uid().expect("uid on unix")
    }

    #[test]
    fn runtime_dir_prefers_xdg_then_run_user() {
        let temp = Path::new("/nonexistent");
        assert_eq!(
            resolve_runtime_dir(Some("/xdg".into()), Some(7), |_| true, temp).unwrap(),
            PathBuf::from("/xdg")
        );
        assert_eq!(
            resolve_runtime_dir(
                Some("".into()),
                Some(7),
                |p| p == Path::new("/run/user/7"),
                temp
            )
            .unwrap(),
            PathBuf::from("/run/user/7")
        );
        assert!(resolve_runtime_dir(None, None, |_| true, temp).is_err());
    }

    #[test]
    fn temp_fallback_is_created_private() {
        let scratch = Scratch::new("fallback");
        let uid = uid();
        let dir = resolve_runtime_dir(None, Some(uid), |_| false, &scratch.0).unwrap();
        assert_eq!(dir, scratch.0.join(format!("malbox-{uid}")));
        let mode = std::fs::symlink_metadata(&dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        assert_eq!(
            resolve_runtime_dir(None, Some(uid), |_| false, &scratch.0).unwrap(),
            dir,
            "an existing private directory is reused"
        );
    }

    #[test]
    fn temp_fallback_refuses_symlink() {
        let scratch = Scratch::new("symlink");
        let uid = uid();
        let target = scratch.0.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&target, scratch.0.join(format!("malbox-{uid}"))).unwrap();
        let err = resolve_runtime_dir(None, Some(uid), |_| false, &scratch.0).unwrap_err();
        assert!(err.to_string().contains("symlinks are refused"), "{err}");
    }

    #[test]
    fn temp_fallback_refuses_open_mode_and_foreign_owner() {
        let scratch = Scratch::new("open");
        let uid = uid();
        let dir = scratch.0.join(format!("malbox-{uid}"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = resolve_runtime_dir(None, Some(uid), |_| false, &scratch.0).unwrap_err();
        assert!(err.to_string().contains("other users"), "{err}");

        // A directory this test creates is owned by `uid`, never `uid + 1`.
        let err = resolve_runtime_dir(None, Some(uid + 1), |_| false, &scratch.0).unwrap_err();
        assert!(err.to_string().contains("owned by uid"), "{err}");
    }
}
