//! File push/pull/remove and path resolution helpers for the guest runtime.
//!
//! Relative paths supplied by the daemon are resolved against the runtime's
//! work directory and may not escape it. Absolute paths (push and remove
//! only) are used as given, without `..` components.

use std::path::{Component, Path, PathBuf};

/// Push file contents to `dest` (relative to `work_dir`, or absolute);
/// `executable` sets Unix mode 0755.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "mirrors the FileChunk executable flag"
)]
pub(crate) async fn push_file(
    work_dir: &Path,
    dest: &str,
    data: Vec<u8>,
    executable: bool,
) -> std::result::Result<(), String> {
    let path = resolve_path(work_dir, dest)?;
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("failed to create parent dirs: {e}"))?;
    }
    tokio::fs::write(&path, &data)
        .await
        .map_err(|e| format!("failed to write file: {e}"))?;
    if executable {
        set_executable(&path).await?;
    }
    Ok(())
}

#[cfg(unix)]
async fn set_executable(path: &Path) -> std::result::Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .await
        .map_err(|e| format!("failed to make file executable: {e}"))
}

#[cfg(not(unix))]
#[expect(
    clippy::unused_async,
    clippy::unnecessary_wraps,
    reason = "mirrors the Unix version; Windows has no execute bit"
)]
async fn set_executable(_path: &Path) -> std::result::Result<(), String> {
    Ok(())
}

/// Remove the file at `path` (same rules as [`push_file`]); a missing file
/// is not an error. `prune_parent` then removes its parent directory when
/// it is empty and is not one of `keep`. Never removes recursively.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "mirrors the RemoveFile request fields"
)]
pub(crate) async fn remove_file(
    work_dir: &Path,
    path: &str,
    prune_parent: bool,
    keep: &[PathBuf],
) -> std::result::Result<(), String> {
    let path = resolve_path(work_dir, path)?;
    match tokio::fs::remove_file(&path).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("failed to remove {}: {e}", path.display())),
    }
    if prune_parent
        && let Some(parent) = path.parent()
        && !keep.iter().any(|k| normalize_path(k) == parent)
    {
        match tokio::fs::remove_dir(parent).await {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
                ) => {}
            Err(e) => return Err(format!("failed to remove {}: {e}", parent.display())),
        }
    }
    Ok(())
}

/// Read a file from the work directory; `source` must be relative.
pub(crate) async fn pull_file(
    work_dir: &Path,
    source: &str,
) -> std::result::Result<Vec<u8>, String> {
    let path = resolve_relative(work_dir, source)?;
    tokio::fs::read(&path)
        .await
        .map_err(|e| format!("failed to read file: {e}"))
}

/// Resolve `path`: an absolute one is used as given (normalised) unless it
/// has `..` components; a relative one per [`resolve_relative`].
pub(crate) fn resolve_path(work_dir: &Path, path: &str) -> std::result::Result<PathBuf, String> {
    let given = Path::new(path);
    if !given.is_absolute() {
        return resolve_relative(work_dir, path);
    }
    if given.components().any(|c| c == Component::ParentDir) {
        return Err(format!("parent components not allowed: {path}"));
    }
    Ok(normalize_path(given))
}

/// Resolve a relative path against `work_dir`, rejecting traversal attempts.
///
/// - Absolute paths are rejected.
/// - `..` components that would escape `work_dir` are rejected.
pub(crate) fn resolve_relative(
    work_dir: &Path,
    relative: &str,
) -> std::result::Result<PathBuf, String> {
    if Path::new(relative).is_absolute() {
        return Err(format!("absolute paths not allowed: {relative}"));
    }

    let joined = work_dir.join(relative);
    let normalized = normalize_path(&joined);
    let normalized_work_dir = normalize_path(work_dir);

    if !normalized.starts_with(&normalized_work_dir) {
        return Err(format!("path escapes work directory: {relative}"));
    }

    Ok(normalized)
}

/// Normalize a path by resolving `.` and `..` components without filesystem access.
fn normalize_path(path: &Path) -> PathBuf {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                if matches!(components.last(), Some(Component::Normal(_))) {
                    components.pop();
                }
            }
            Component::CurDir => {}
            other => components.push(other),
        }
    }
    components.iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- normalize_path tests --

    #[test]
    fn normalize_path_resolves_dot_components() {
        let result = normalize_path(&PathBuf::from("/a/b/./c"));
        assert_eq!(result, PathBuf::from("/a/b/c"));
    }

    #[test]
    fn normalize_path_resolves_dotdot_components() {
        let result = normalize_path(&PathBuf::from("/a/b/../c"));
        assert_eq!(result, PathBuf::from("/a/c"));
    }

    #[test]
    fn normalize_path_handles_trailing_dotdot() {
        let result = normalize_path(&PathBuf::from("/a/b/.."));
        assert_eq!(result, PathBuf::from("/a"));
    }

    // -- resolve_path tests --

    #[test]
    fn resolve_path_accepts_simple_relative() {
        let dir = tempfile::tempdir().unwrap();
        let result = resolve_path(dir.path(), "samples/test.exe");
        assert!(result.is_ok());
        assert!(result.unwrap().starts_with(dir.path()));
    }

    #[test]
    fn resolve_path_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let result = resolve_path(dir.path(), "../etc/passwd");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("escapes work directory"));
    }

    #[test]
    fn absolute_paths_are_used_as_given() {
        let work = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let target = other.path().join("./stage/h.exe");
        let result = resolve_path(work.path(), target.to_str().unwrap()).unwrap();
        assert_eq!(result, other.path().join("stage/h.exe"));
    }

    #[test]
    fn absolute_paths_with_parent_components_are_rejected() {
        let work = tempfile::tempdir().unwrap();
        let target = work.path().join("a/../b");
        let err = resolve_path(work.path(), target.to_str().unwrap()).unwrap_err();
        assert!(err.starts_with("parent components not allowed"), "{err}");
    }

    #[tokio::test]
    async fn pull_file_rejects_absolute() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("x");
        std::fs::write(&file, b"x").unwrap();
        assert!(pull_file(dir.path(), file.to_str().unwrap()).await.is_err());
    }

    // -- push_file / pull_file tests --

    #[tokio::test]
    async fn push_file_writes_to_work_dir() {
        let dir = tempfile::tempdir().unwrap();
        let result = push_file(
            dir.path(),
            "samples/test.exe",
            b"MZ\x90\x00".to_vec(),
            false,
        )
        .await;
        assert!(result.is_ok());

        let written = std::fs::read(dir.path().join("samples/test.exe")).unwrap();
        assert_eq!(written, b"MZ\x90\x00");
    }

    #[tokio::test]
    async fn push_file_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let result = push_file(dir.path(), "../escape.txt", b"bad".to_vec(), false).await;
        assert!(result.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn push_file_sets_executable_bit() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        push_file(dir.path(), "plain", b"x".to_vec(), false)
            .await
            .unwrap();
        push_file(dir.path(), "tool", b"x".to_vec(), true)
            .await
            .unwrap();
        let mode = |name: &str| {
            std::fs::metadata(dir.path().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode("tool"), 0o755);
        assert_eq!(mode("plain") & 0o111, 0);
    }

    #[tokio::test]
    async fn remove_file_prunes_empty_parent() {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        std::fs::create_dir(&stage).unwrap();
        std::fs::write(stage.join("spec"), b"{}").unwrap();
        std::fs::write(stage.join("helper"), b"x").unwrap();
        let abs = |name: &str| stage.join(name).to_str().unwrap().to_string();

        remove_file(dir.path(), &abs("spec"), true, &[])
            .await
            .unwrap();
        assert!(stage.is_dir(), "a non-empty parent stays");
        remove_file(dir.path(), &abs("helper"), true, &[])
            .await
            .unwrap();
        assert!(!stage.exists(), "the emptied parent is pruned");
        remove_file(dir.path(), &abs("helper"), true, &[])
            .await
            .unwrap();
        remove_file(dir.path(), "missing", false, &[])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn remove_file_keeps_protected_parent() {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        std::fs::create_dir(&stage).unwrap();
        std::fs::write(stage.join("spec"), b"{}").unwrap();
        // A non-normalised spelling of the protected folder still matches.
        let keep = [dir.path().join("stage/../stage/.")];

        remove_file(dir.path(), "stage/spec", true, &keep)
            .await
            .unwrap();
        assert!(!stage.join("spec").exists());
        assert!(stage.is_dir(), "a protected parent is never pruned");
    }

    #[tokio::test]
    async fn pull_file_reads_from_work_dir() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("results/output.json");
        std::fs::create_dir_all(file_path.parent().unwrap()).unwrap();
        std::fs::write(&file_path, b"{\"key\": \"value\"}").unwrap();

        let result = pull_file(dir.path(), "results/output.json").await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), b"{\"key\": \"value\"}");
    }

    #[tokio::test]
    async fn pull_file_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let result = pull_file(dir.path(), "../../etc/passwd").await;
        assert!(result.is_err());
    }
}
