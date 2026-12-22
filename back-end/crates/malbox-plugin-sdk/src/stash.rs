//! Disk-backed result stash for large gRPC-plugin results.
//!
//! Large results (above a configurable threshold) are written to a temp
//! file under `<work_dir>/_stash/`, keyed by an opaque handle. The daemon
//! pulls them via the `PullResult` gRPC RPC. SDK-written temp files are
//! deleted after a successful pull. File results (`PluginResult::File`) are
//! left in place.
//!
//! Every entry holds the file open from the moment it is stashed, and the
//! pull reads that handle, never the path: replacing or renaming the path
//! afterwards does not change what the daemon receives. On Windows the
//! handle also denies write and delete sharing, so the content cannot change
//! until the pull ends; on Unix a writer holding the file can still modify it
//! in place, and the pull never reads past the size recorded at stash time.

use crate::error::{Result, SdkError};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Opaque identifier for a stashed result. A UUID v4 string.
pub(crate) type Handle = String;

/// On-wire format hint, kept in sync with `proto::ResultFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum StashFormat {
    Json,
    Bytes,
}

/// A single stashed result: its open file, ownership and size.
#[derive(Debug)]
pub(crate) struct StashEntry {
    /// Opened when the result was stashed; the pull reads this handle.
    pub file: File,
    /// The SDK-written temp file to delete once the entry is done; `None`
    /// for `PluginResult::File` results, which the plugin owns.
    pub owned_path: Option<PathBuf>,
    #[expect(
        dead_code,
        reason = "recorded for Debug output when inspecting stash entries"
    )]
    pub result_name: String,
    #[expect(
        dead_code,
        reason = "recorded for Debug output when inspecting stash entries"
    )]
    pub format: StashFormat,
    pub size_bytes: u64,
    pub task_id: i32,
    pub created_at: Instant,
}

impl StashEntry {
    /// Close the file, then delete it if the SDK wrote it.
    pub(crate) fn discard(self) {
        let Self {
            file, owned_path, ..
        } = self;
        // Windows refuses to delete a file while this handle denies delete sharing.
        drop(file);
        if let Some(path) = owned_path {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Open options that keep a stashed file stable while it is held: on
/// Windows, other handles may read it but not write, rename or delete it.
fn pinning_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_SHARE_READ` from the Win32 API.
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        options.share_mode(FILE_SHARE_READ);
    }
    options
}

/// Controls when results are stashed to disk and how long they live.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StashConfig {
    /// Results above this many bytes go to disk + ref. Below stays inline.
    pub threshold_bytes: usize,
    /// Maximum age of an un-pulled entry before the TTL sweep reclaims it.
    pub ttl: Duration,
}

impl Default for StashConfig {
    fn default() -> Self {
        Self {
            threshold_bytes: 1024 * 1024, // 1 MB
            ttl: Duration::from_mins(2),
        }
    }
}

/// Disk-backed result stash.
pub(crate) struct ResultStash {
    stash_dir: PathBuf,
    config: StashConfig,
    entries: Mutex<HashMap<Handle, StashEntry>>,
}

impl ResultStash {
    /// Create a new stash rooted at `stash_dir`. Creates the directory if
    /// missing.
    pub(crate) fn new(stash_dir: PathBuf, config: StashConfig) -> Result<Self> {
        std::fs::create_dir_all(&stash_dir).map_err(SdkError::Io)?;
        Ok(Self {
            stash_dir,
            config,
            entries: Mutex::new(HashMap::new()),
        })
    }

    /// Return the stash configuration.
    pub(crate) fn config(&self) -> &StashConfig {
        &self.config
    }

    /// Insert an in-memory payload. Writes it to a new temp file in the
    /// stash directory and returns the handle.
    pub(crate) fn insert_bytes(
        &self,
        task_id: i32,
        result_name: String,
        format: StashFormat,
        data: &[u8],
    ) -> Result<Handle> {
        let handle = uuid::Uuid::new_v4().to_string();
        let path = self.stash_dir.join(format!("{handle}.bin"));
        let mut file = pinning_options()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(SdkError::Io)?;
        let written = file.write_all(data).and_then(|()| file.rewind());
        if let Err(e) = written {
            drop(file);
            let _ = std::fs::remove_file(&path);
            return Err(SdkError::Io(e));
        }
        let size_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);

        let entry = StashEntry {
            file,
            owned_path: Some(path),
            result_name,
            format,
            size_bytes,
            task_id,
            created_at: Instant::now(),
        };
        self.entries
            .lock()
            .map_err(|_| SdkError::Channel("stash mutex poisoned".into()))?
            .insert(handle.clone(), entry);
        Ok(handle)
    }

    /// Insert a file result. The file is opened now and held until the pull;
    /// it is never copied or deleted.
    ///
    /// # Errors
    ///
    /// [`SdkError::Io`] when the file cannot be opened or is not a regular file.
    pub(crate) fn insert_file(
        &self,
        task_id: i32,
        result_name: String,
        format: StashFormat,
        path: &Path,
    ) -> Result<Handle> {
        let file = pinning_options().open(path).map_err(SdkError::Io)?;
        let metadata = file.metadata().map_err(SdkError::Io)?;
        if !metadata.is_file() {
            return Err(SdkError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            )));
        }
        let handle = uuid::Uuid::new_v4().to_string();
        let entry = StashEntry {
            file,
            owned_path: None,
            result_name,
            format,
            size_bytes: metadata.len(),
            task_id,
            created_at: Instant::now(),
        };
        self.entries
            .lock()
            .map_err(|_| SdkError::Channel("stash mutex poisoned".into()))?
            .insert(handle.clone(), entry);
        Ok(handle)
    }

    /// Take the entry for `handle`, removing it from the map. The caller
    /// reads its file, then calls [`StashEntry::discard`].
    pub(crate) fn take(&self, handle: &str) -> Option<StashEntry> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(handle)
    }

    /// Return `size_bytes` for `handle` without removing the entry.
    pub(crate) fn peek_size(&self, handle: &str) -> Option<u64> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(handle)
            .map(|e| e.size_bytes)
    }

    /// Remove all entries for a finished task. SDK-owned files are deleted;
    /// plugin-owned files are left alone. Returns the number of entries
    /// reclaimed.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "per-task sweep is only exercised by tests")
    )]
    pub(crate) fn sweep_task(&self, task_id: i32) -> usize {
        self.sweep_where(|e| e.task_id == task_id)
    }

    /// Remove entries older than `self.config.ttl`. SDK-owned files deleted;
    /// plugin-owned files left alone. Returns the number of entries
    /// reclaimed.
    pub(crate) fn sweep_expired(&self) -> usize {
        let ttl = self.config.ttl;
        let now = Instant::now();
        self.sweep_where(|e| now.saturating_duration_since(e.created_at) > ttl)
    }

    fn sweep_where(&self, predicate: impl Fn(&StashEntry) -> bool) -> usize {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let handles: Vec<Handle> = entries
            .iter()
            .filter_map(|(h, e)| if predicate(e) { Some(h.clone()) } else { None })
            .collect();
        let n = handles.len();
        for h in handles {
            if let Some(entry) = entries.remove(&h) {
                entry.discard();
            }
        }
        n
    }

    /// Sweep any files in `stash_dir` that are not tracked in `entries`.
    /// Called once on startup to clean up orphans from a previous crashed
    /// run. Does not touch files referenced by live entries (which is
    /// always empty on startup).
    pub(crate) fn sweep_orphans_on_startup(stash_dir: &Path) -> std::io::Result<usize> {
        if !stash_dir.exists() {
            return Ok(0);
        }
        let mut n = 0;
        for entry in std::fs::read_dir(stash_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                let _ = std::fs::remove_file(&path);
                n += 1;
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_stash() -> (tempfile::TempDir, ResultStash) {
        let dir = tempfile::tempdir().unwrap();
        let stash_path = dir.path().join("_stash");
        let stash = ResultStash::new(stash_path, StashConfig::default()).unwrap();
        (dir, stash)
    }

    #[test]
    fn insert_bytes_writes_file_and_returns_handle() {
        let (_dir, stash) = temp_stash();
        let handle = stash
            .insert_bytes(1, "r".into(), StashFormat::Bytes, &[1, 2, 3])
            .unwrap();
        assert_ne!(handle, "");
        let mut entry = stash.take(&handle).expect("entry should exist");
        assert_eq!(entry.size_bytes, 3);
        let mut contents = Vec::new();
        std::io::Read::read_to_end(&mut entry.file, &mut contents).unwrap();
        assert_eq!(contents, vec![1, 2, 3]);
    }

    #[test]
    fn file_result_is_read_from_the_handle_taken_when_stashed() {
        let dir = tempfile::tempdir().unwrap();
        let plugin_file = dir.path().join("artifact.bin");
        std::fs::write(&plugin_file, b"hello world").unwrap();

        let stash = ResultStash::new(dir.path().join("_stash"), StashConfig::default()).unwrap();
        let handle = stash
            .insert_file(7, "cap".into(), StashFormat::Bytes, &plugin_file)
            .unwrap();
        // Replace the path after the push. Windows refuses the rename while
        // the stash holds the file; elsewhere the handle still reads the
        // original content.
        let decoy = dir.path().join("decoy.bin");
        std::fs::write(&decoy, b"swapped").unwrap();
        let replaced = std::fs::rename(&decoy, &plugin_file);
        assert_eq!(replaced.is_err(), cfg!(windows));

        let mut entry = stash.take(&handle).unwrap();
        assert_eq!(entry.owned_path, None);
        assert_eq!(entry.size_bytes, 11);
        let mut contents = Vec::new();
        std::io::Read::read_to_end(&mut entry.file, &mut contents).unwrap();
        assert_eq!(contents, b"hello world");
    }

    #[test]
    fn directories_are_not_stashed() {
        let (dir, stash) = temp_stash();
        let err = stash
            .insert_file(1, "d".into(), StashFormat::Bytes, dir.path())
            .unwrap_err();
        assert!(matches!(err, SdkError::Io(_)), "{err}");
    }

    #[test]
    fn discard_deletes_only_sdk_owned_files() {
        let (_dir, stash) = temp_stash();
        let h1 = stash
            .insert_bytes(1, "r1".into(), StashFormat::Json, &[9])
            .unwrap();
        let e1 = stash.take(&h1).unwrap();
        let owned = e1.owned_path.clone().expect("SDK-written file");
        assert!(owned.exists());
        e1.discard();
        assert!(!owned.exists());

        // Plugin-owned file: untouched.
        let outer = tempfile::tempdir().unwrap();
        let plugin_file = outer.path().join("keep.bin");
        std::fs::write(&plugin_file, b"x").unwrap();
        let h2 = stash
            .insert_file(2, "r2".into(), StashFormat::Bytes, &plugin_file)
            .unwrap();
        stash.take(&h2).unwrap().discard();
        assert!(
            plugin_file.exists(),
            "plugin-owned file must not be deleted"
        );
    }

    #[test]
    fn sweep_task_removes_all_entries_for_task() {
        let (_dir, stash) = temp_stash();
        let h1 = stash
            .insert_bytes(5, "a".into(), StashFormat::Bytes, &[1])
            .unwrap();
        let _ = stash
            .insert_bytes(5, "b".into(), StashFormat::Bytes, &[2])
            .unwrap();
        let _ = stash
            .insert_bytes(6, "c".into(), StashFormat::Bytes, &[3])
            .unwrap();

        let reclaimed = stash.sweep_task(5);
        assert_eq!(reclaimed, 2);

        // Handle h1 should be gone.
        assert!(stash.take(&h1).is_none());
    }

    #[test]
    fn sweep_expired_reclaims_old_entries() {
        let dir = tempfile::tempdir().unwrap();
        let stash = ResultStash::new(
            dir.path().join("_stash"),
            StashConfig {
                threshold_bytes: 1024,
                ttl: Duration::from_millis(1),
            },
        )
        .unwrap();

        let _ = stash
            .insert_bytes(1, "r".into(), StashFormat::Bytes, &[0])
            .unwrap();
        std::thread::sleep(Duration::from_millis(10));

        let reclaimed = stash.sweep_expired();
        assert_eq!(reclaimed, 1);
    }

    #[test]
    fn sweep_orphans_deletes_loose_files() {
        let dir = tempfile::tempdir().unwrap();
        let stash_dir = dir.path().join("_stash");
        std::fs::create_dir_all(&stash_dir).unwrap();
        std::fs::write(stash_dir.join("orphan1.bin"), b"x").unwrap();
        std::fs::write(stash_dir.join("orphan2.bin"), b"y").unwrap();

        let n = ResultStash::sweep_orphans_on_startup(&stash_dir).unwrap();
        assert_eq!(n, 2);
        assert!(stash_dir.read_dir().unwrap().next().is_none());
    }
}
