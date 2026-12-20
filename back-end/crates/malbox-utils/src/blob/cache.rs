//! Local disk cache that materializes remote blobs for consumers that need a
//! filesystem path (plugins, guest sample pushes).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use ::tracing::{debug, warn};
use futures::TryStreamExt;
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStore, ObjectStoreExt};
use tempfile::NamedTempFile;
use tokio::io::AsyncWriteExt;

use super::error::{Result, StorageError};
use super::map_not_found;

/// Prefix of in-progress downloads; eviction skips them.
const TEMP_PREFIX: &str = ".tmp";

/// Size-bounded, least-recently-used cache of blobs on local disk.
#[derive(Debug)]
pub(crate) struct BlobCache {
    root: PathBuf,
    max_bytes: u64,
    /// Serializes hit checks, renames into place and eviction, so eviction
    /// never works from a snapshot older than a path just handed out.
    lock: Arc<Mutex<()>>,
}

impl BlobCache {
    /// A cache rooted at `root` that evicts down to `max_bytes`.
    pub(crate) fn new(root: PathBuf, max_bytes: u64) -> Self {
        Self {
            root,
            max_bytes,
            lock: Arc::new(Mutex::new(())),
        }
    }

    /// Local path holding the blob under `key`, downloading it on a miss.
    pub(crate) async fn materialize(&self, store: &dyn ObjectStore, key: &str) -> Result<PathBuf> {
        let dest = self.root.join(key);
        if self.locked(dest.clone(), touch).await? {
            return Ok(dest);
        }
        let tmp = download(store, key, &dest).await?;
        self.locked(dest.clone(), move |dest| {
            tmp.persist(dest).map_err(|e| e.error)?;
            Ok(true)
        })
        .await?;
        debug!(key, "blob cached");
        Ok(dest)
    }

    /// Run `op` on `dest` under the cache lock and, when it reports the blob
    /// is in place, evict within the same critical section.
    async fn locked<F>(&self, dest: PathBuf, op: F) -> Result<bool>
    where
        F: FnOnce(&Path) -> std::io::Result<bool> + Send + 'static,
    {
        let lock = Arc::clone(&self.lock);
        let root = self.root.clone();
        let max_bytes = self.max_bytes;
        blocking(move || {
            let _guard = acquire(&lock)?;
            let present = op(&dest)?;
            if present && let Err(e) = evict(&root, max_bytes, &dest) {
                warn!(error = %e, root = %root.display(), "blob cache eviction failed");
            }
            Ok(present)
        })
        .await
    }
}

/// Take the cache lock; a panic while it was held surfaces as an I/O error.
fn acquire(lock: &Mutex<()>) -> std::io::Result<MutexGuard<'_, ()>> {
    lock.lock()
        .map_err(|_| std::io::Error::other("blob cache lock poisoned by a panic"))
}

/// Stream the blob under `key` into a synced temp file beside `dest`. The
/// temp file is removed if anything fails before it is persisted.
async fn download(store: &dyn ObjectStore, key: &str, dest: &Path) -> Result<NamedTempFile> {
    let mut stream = store
        .get(&ObjectPath::from(key))
        .await
        .map_err(|e| map_not_found(e, key))?
        .into_stream();
    let parent = dest
        .parent()
        .ok_or_else(|| std::io::Error::other("cache path has no parent"))?
        .to_path_buf();
    let tmp = blocking(move || {
        std::fs::create_dir_all(&parent)?;
        tempfile::Builder::new()
            .prefix(TEMP_PREFIX)
            .tempfile_in(&parent)
    })
    .await?;
    let mut file = tokio::fs::File::from_std(tmp.as_file().try_clone()?);
    while let Some(chunk) = stream.try_next().await? {
        file.write_all(&chunk).await?;
    }
    file.sync_all().await?;
    Ok(tmp)
}

async fn blocking<T, F>(f: F) -> Result<T>
where
    F: FnOnce() -> std::io::Result<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| StorageError::Io(std::io::Error::other(e)))?
        .map_err(StorageError::Io)
}

/// Bump the mtime of a cached file; `false` when it is not cached.
fn touch(path: &Path) -> std::io::Result<bool> {
    match std::fs::File::options().write(true).open(path) {
        Ok(f) => {
            f.set_modified(SystemTime::now())?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

struct Entry {
    path: PathBuf,
    size: u64,
    modified: SystemTime,
}

/// Cached blobs under `dir`. In-progress downloads are skipped by name
/// before any stat, and entries that vanish mid-walk are ignored.
fn collect(dir: &Path, out: &mut Vec<Entry>) -> std::io::Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(TEMP_PREFIX.as_bytes())
        {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if meta.is_dir() {
            collect(&entry.path(), out)?;
        } else if meta.is_file() {
            out.push(Entry {
                path: entry.path(),
                size: meta.len(),
                modified: meta.modified()?,
            });
        }
    }
    Ok(())
}

/// Files used this recently are never evicted: a path handed out by
/// `materialize` may be opened only after a VM revert and boot.
const IN_USE_GRACE: std::time::Duration = std::time::Duration::from_mins(30);

/// Delete the oldest cached files (never `keep`, never ones used within
/// [`IN_USE_GRACE`]) until the cache fits. The limit is soft: recently used
/// files may keep the cache above it for a while.
fn evict(root: &Path, max_bytes: u64, keep: &Path) -> std::io::Result<()> {
    let mut entries = Vec::new();
    collect(root, &mut entries)?;
    let mut total: u64 = entries.iter().map(|e| e.size).sum();
    if total <= max_bytes {
        return Ok(());
    }
    let cutoff = SystemTime::now()
        .checked_sub(IN_USE_GRACE)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    entries.sort_by_key(|e| e.modified);
    for entry in entries {
        if total <= max_bytes || entry.modified > cutoff {
            break;
        }
        if entry.path == keep {
            continue;
        }
        match std::fs::remove_file(&entry.path) {
            Ok(()) => debug!(path = %entry.path.display(), "evicted cached blob"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        total = total.saturating_sub(entry.size);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use object_store::PutPayload;
    use object_store::memory::InMemory;

    use super::*;

    const KEY: &str = "samples/ab/cd/blob";

    fn write_file(path: &Path, data: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }

    #[test]
    fn evict_drops_old_but_keeps_current_and_recent() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("a/old");
        let keep = dir.path().join("b/keep");
        let recent = dir.path().join("c/recent");
        write_file(&old, &[0; 10]);
        write_file(&keep, &[0; 10]);
        write_file(&recent, &[0; 10]);
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        evict(dir.path(), 15, &keep).unwrap();
        assert!(!old.exists());
        assert!(keep.exists());
        assert!(
            recent.exists(),
            "recently used blobs stay until the grace window passes"
        );
    }

    #[tokio::test]
    async fn miss_then_hit_returns_same_content() {
        let dir = tempfile::tempdir().unwrap();
        let cache = BlobCache::new(dir.path().join("blobs"), 1 << 20);
        let store = InMemory::new();
        let location = ObjectPath::from(KEY);
        store
            .put(&location, PutPayload::from_static(b"payload"))
            .await
            .unwrap();

        let first = cache.materialize(&store, KEY).await.unwrap();
        assert_eq!(std::fs::read(&first).unwrap(), b"payload");

        // A hit must not go back to the store.
        store.delete(&location).await.unwrap();
        let second = cache.materialize(&store, KEY).await.unwrap();
        assert_eq!(first, second);
        assert_eq!(std::fs::read(&second).unwrap(), b"payload");

        let mut leftovers = Vec::new();
        for entry in std::fs::read_dir(first.parent().unwrap()).unwrap() {
            leftovers.push(entry.unwrap().file_name());
        }
        assert_eq!(leftovers, ["blob"], "no temp files left behind");
    }

    #[tokio::test]
    async fn missing_key_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let cache = BlobCache::new(dir.path().join("blobs"), 1 << 20);
        let store = InMemory::new();
        assert!(matches!(
            cache.materialize(&store, KEY).await,
            Err(StorageError::NotFound(k)) if k == KEY
        ));
    }

    #[test]
    fn collect_ignores_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let blob = dir.path().join("ab/blob");
        write_file(&blob, b"kept");
        write_file(&dir.path().join(format!("ab/{TEMP_PREFIX}partial")), b"tmp");
        let mut entries = Vec::new();
        collect(dir.path(), &mut entries).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, blob);
        assert_eq!(entries[0].size, 4);
    }
}
