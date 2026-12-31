//! Pluggable blob storage for samples, artifacts and plugin reports.
//!
//! Keys are the relative paths malbox has always used under the data
//! directory, so local installs need no migration:
//! - samples and artifacts: `samples/{sha[0..2]}/{sha[2..4]}/{sha}`;
//! - reports: `results/{task_id}/{artifact_id}/{plugin_name}/{uuid}.json`, or
//!   `report.json` in the same place for reports of earlier releases. Read
//!   them by the key kept in `plugin_reports.report_path` only.
//!
//! The live S3 test is ignored by default; run it with the
//! `MALBOX_TEST_S3_{BUCKET,ENDPOINT,ACCESS_KEY_ID,SECRET_ACCESS_KEY}` variables
//! set via `cargo test -p malbox-utils s3_round_trip -- --ignored`.

mod cache;
/// Storage error type and result alias.
pub mod error;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ::tracing::{debug, info};
use bytes::Bytes;
use futures::stream::{BoxStream, StreamExt, TryStreamExt};
use malbox_config::{PathConfig, S3StorageConfig, StorageBackendKind, StorageConfig};
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjectPath;
use object_store::prefix::PrefixStore;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};

use cache::BlobCache;
pub use error::{Result, StorageError};

/// Top-level key prefix of samples and artifacts.
const SAMPLES_DIR: &str = "samples";

/// Top-level key prefix of plugin reports.
const RESULTS_DIR: &str = "results";

/// Top-level key prefix of job logs. Not `logs`: `data_dir/logs` held the
/// old per-plugin guest log files.
const JOB_LOGS_DIR: &str = "job-logs";

/// Key probed at startup to check the backend is reachable.
const PROBE_KEY: &str = "malbox-probe";

/// Create `dir` and its parents, then restrict `dir` to the owner: blobs are
/// live malware samples and their reports.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Maps an object store "not found" to [`StorageError::NotFound`] for `key`.
pub(crate) fn map_not_found(e: object_store::Error, key: &str) -> StorageError {
    match e {
        object_store::Error::NotFound { .. } => StorageError::NotFound(key.to_owned()),
        other => StorageError::ObjectStore(other),
    }
}

/// Blob store backed by local disk or an S3-compatible bucket.
#[derive(Debug)]
pub struct BlobStore {
    store: Arc<dyn ObjectStore>,
    /// Data directory for the local backend, where keys are real paths.
    local_root: Option<PathBuf>,
    /// Local cache that materializes remote blobs as files.
    cache: Option<BlobCache>,
}

impl BlobStore {
    /// A store keeping blobs beneath `data_dir`.
    ///
    /// # Errors
    ///
    /// Fails when `data_dir` or its blob directories cannot be created,
    /// restricted to the owner, or opened.
    pub fn local(data_dir: &Path) -> Result<Self> {
        for dir in [SAMPLES_DIR, RESULTS_DIR, JOB_LOGS_DIR] {
            create_private_dir(&data_dir.join(dir))?;
        }
        let store = LocalFileSystem::new_with_prefix(data_dir)?;
        Ok(Self {
            store: Arc::new(store),
            local_root: Some(data_dir.to_path_buf()),
            cache: None,
        })
    }

    /// A store keeping blobs in an S3-compatible bucket, with a local cache
    /// under `cache_dir/blobs`.
    ///
    /// # Errors
    ///
    /// Fails when the secret key file cannot be read, the client cannot be
    /// built from the configuration, or the cache directory cannot be created.
    pub fn s3(cfg: &S3StorageConfig, cache_dir: &Path) -> Result<Self> {
        let mut builder = AmazonS3Builder::from_env()
            .with_bucket_name(&cfg.bucket)
            .with_region(&cfg.region)
            .with_allow_http(cfg.allow_http)
            .with_virtual_hosted_style_request(cfg.virtual_hosted_style);
        if let Some(endpoint) = &cfg.endpoint {
            builder = builder.with_endpoint(endpoint);
        }
        if let Some(id) = &cfg.access_key_id {
            let secret_file = cfg.secret_access_key_file.as_ref().ok_or_else(|| {
                StorageError::Config("access_key_id requires secret_access_key_file".into())
            })?;
            let secret = std::fs::read_to_string(secret_file).map_err(|source| {
                StorageError::SecretFile {
                    path: secret_file.clone(),
                    source,
                }
            })?;
            builder = builder
                .with_access_key_id(id)
                .with_secret_access_key(secret.trim());
        }
        let s3 = builder.build().map_err(StorageError::Client)?;
        let store: Arc<dyn ObjectStore> = if cfg.prefix.is_empty() {
            Arc::new(s3)
        } else {
            Arc::new(PrefixStore::new(s3, cfg.prefix.as_str()))
        };
        let cache_root = cache_dir.join("blobs");
        create_private_dir(&cache_root)?;
        Ok(Self {
            store,
            local_root: None,
            cache: Some(BlobCache::new(cache_root, cfg.cache_max_bytes)),
        })
    }

    /// The store selected by `[storage]`: local disk under `paths.data_dir`,
    /// or S3 with its cache under `paths.cache_dir`.
    ///
    /// # Errors
    ///
    /// Fails when the selected backend cannot be built.
    pub fn from_config(storage: &StorageConfig, paths: &PathConfig) -> Result<Self> {
        match storage.backend {
            StorageBackendKind::Local => Self::local(&paths.data_dir),
            StorageBackendKind::S3 => {
                let s3 = storage.s3.as_ref().ok_or_else(|| {
                    StorageError::Config("backend = \"s3\" requires [storage.s3]".into())
                })?;
                Self::s3(s3, &paths.cache_dir)
            }
            ref other => Err(StorageError::Config(format!(
                "unsupported storage backend {other:?}"
            ))),
        }
    }

    /// Key of the sample with this SHA256: `samples/ab/cd/<sha>`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidHash`] unless `sha256` is 64 hex characters.
    pub fn sample_key(sha256: &str) -> Result<String> {
        check_sha256(sha256)?;
        Ok(format!(
            "{SAMPLES_DIR}/{}/{}/{sha256}",
            &sha256[0..2],
            &sha256[2..4]
        ))
    }

    /// Key of a job log: content-addressed under its job, so re-ingesting
    /// identical bytes reuses the blob.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidHash`] unless `sha256` is 64 hex characters.
    pub fn job_log_key(task_id: i32, job_id: i64, sha256: &str) -> Result<String> {
        check_sha256(sha256)?;
        Ok(format!("{JOB_LOGS_DIR}/{task_id}/{job_id}/{sha256}"))
    }

    /// A new key for a plugin report, different on every call: a stored
    /// report never changes, as cache replays point to it from other tasks.
    pub fn report_key(task_id: i32, artifact_id: i64, plugin_name: &str) -> String {
        let id = uuid::Uuid::new_v4().simple();
        format!("{RESULTS_DIR}/{task_id}/{artifact_id}/{plugin_name}/{id}.json")
    }

    /// Store sample bytes and return the key. Idempotent: an existing blob is
    /// left untouched.
    ///
    /// # Errors
    ///
    /// Fails on an invalid hash or a backend error.
    pub async fn put_sample(&self, sha256: &str, data: Bytes) -> Result<String> {
        let key = Self::sample_key(sha256)?;
        if self.put_if_absent(&key, data).await? {
            info!(sha256, key, "sample stored");
        } else {
            debug!(sha256, "sample already stored, skipping write");
        }
        Ok(key)
    }

    /// Store a job log's bytes and return the key. Idempotent: an existing
    /// blob is left untouched.
    ///
    /// # Errors
    ///
    /// Fails on an invalid hash or a backend error.
    pub async fn put_job_log(
        &self,
        task_id: i32,
        job_id: i64,
        sha256: &str,
        data: Bytes,
    ) -> Result<String> {
        let key = Self::job_log_key(task_id, job_id, sha256)?;
        if self.put_if_absent(&key, data).await? {
            debug!(task_id, job_id, key, "job log stored");
        }
        Ok(key)
    }

    /// The job log stored under `key` as a stream.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] when it is not stored, or a backend error.
    pub async fn job_log_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
        let result = self
            .store
            .get(&ObjectPath::from(key))
            .await
            .map_err(|e| map_not_found(e, key))?;
        Ok(result.into_stream().map_err(StorageError::from).boxed())
    }

    /// Write `data` under `key` unless a blob is already there; whether it wrote.
    async fn put_if_absent(&self, key: &str, data: Bytes) -> Result<bool> {
        let location = ObjectPath::from(key);
        match self.store.head(&location).await {
            Ok(_) => return Ok(false),
            Err(object_store::Error::NotFound { .. }) => {}
            Err(e) => return Err(e.into()),
        }
        self.store.put(&location, PutPayload::from(data)).await?;
        Ok(true)
    }

    /// Whether the sample is stored.
    ///
    /// # Errors
    ///
    /// Fails on an invalid hash or a backend error other than "not found".
    pub async fn sample_exists(&self, sha256: &str) -> Result<bool> {
        let key = Self::sample_key(sha256)?;
        self.exists(&key).await
    }

    /// The sample's bytes.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] when it is not stored, or a backend error.
    pub async fn get_sample(&self, sha256: &str) -> Result<Bytes> {
        let key = Self::sample_key(sha256)?;
        let result = self
            .store
            .get(&ObjectPath::from(key.as_str()))
            .await
            .map_err(|e| map_not_found(e, &key))?;
        Ok(result.bytes().await?)
    }

    /// The sample's bytes as a stream.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] when it is not stored, or a backend error.
    pub async fn sample_stream(&self, sha256: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
        let key = Self::sample_key(sha256)?;
        let result = self
            .store
            .get(&ObjectPath::from(key.as_str()))
            .await
            .map_err(|e| map_not_found(e, &key))?;
        Ok(result.into_stream().map_err(StorageError::from).boxed())
    }

    /// A local file holding the sample: the blob itself on the local
    /// backend, a cached copy otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] when it is not stored, or an I/O or
    /// backend error.
    pub async fn local_sample_path(&self, sha256: &str) -> Result<PathBuf> {
        let key = Self::sample_key(sha256)?;
        if let Some(root) = &self.local_root {
            let path = root.join(&key);
            return if tokio::fs::try_exists(&path).await? {
                Ok(path)
            } else {
                Err(StorageError::NotFound(key))
            };
        }
        let cache = self
            .cache
            .as_ref()
            .ok_or_else(|| StorageError::Config("remote blob store without a cache".into()))?;
        cache.materialize(&*self.store, &key).await
    }

    /// Store a plugin report next to any previous one and return its key,
    /// the value to keep in `plugin_reports.report_path`.
    ///
    /// # Errors
    ///
    /// Fails on a backend error.
    pub async fn put_report(
        &self,
        task_id: i32,
        artifact_id: i64,
        plugin_name: &str,
        data: Bytes,
    ) -> Result<String> {
        let key = Self::report_key(task_id, artifact_id, plugin_name);
        let size = data.len();
        self.store
            .put(&ObjectPath::from(key.as_str()), PutPayload::from(data))
            .await?;
        info!(
            task_id,
            artifact_id, plugin_name, key, size, "report stored"
        );
        Ok(key)
    }

    /// The report stored under `key`, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// Fails on a backend error other than "not found".
    pub async fn get_report(&self, key: &str) -> Result<Option<Bytes>> {
        match self.store.get(&ObjectPath::from(key)).await {
            Ok(result) => Ok(Some(result.bytes().await?)),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Delete the report stored under `key`, if there is one.
    ///
    /// # Errors
    ///
    /// Fails on a backend error other than "not found".
    pub async fn delete_report(&self, key: &str) -> Result<()> {
        match self.store.delete(&ObjectPath::from(key)).await {
            Ok(()) => {
                info!(key, "report deleted");
                Ok(())
            }
            Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether a report is stored under `key`.
    ///
    /// # Errors
    ///
    /// Fails on a backend error other than "not found".
    pub async fn report_exists(&self, key: &str) -> Result<bool> {
        self.exists(key).await
    }

    /// Check that the backend answers; a missing probe object is success.
    ///
    /// # Errors
    ///
    /// Fails when the backend is unreachable or rejects the request.
    pub async fn probe(&self) -> Result<()> {
        match self.store.head(&ObjectPath::from(PROBE_KEY)).await {
            Ok(_) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        match self.store.head(&ObjectPath::from(key)).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// Reject anything but 64 hex characters, so a hash is safe in a key.
fn check_sha256(sha256: &str) -> Result<()> {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StorageError::InvalidHash(sha256.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "abcd000000000000000000000000000000000000000000000000000000000000";

    #[tokio::test]
    async fn sample_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::local(dir.path()).unwrap();
        let key = store
            .put_sample(SHA, Bytes::from_static(b"hello"))
            .await
            .unwrap();
        assert_eq!(key, format!("samples/ab/cd/{SHA}"));
        assert_eq!(store.get_sample(SHA).await.unwrap(), &b"hello"[..]);
        assert!(store.sample_exists(SHA).await.unwrap());
    }

    #[tokio::test]
    async fn second_put_sample_is_a_no_op() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::local(dir.path()).unwrap();
        store
            .put_sample(SHA, Bytes::from_static(b"first"))
            .await
            .unwrap();
        store
            .put_sample(SHA, Bytes::from_static(b"second"))
            .await
            .unwrap();
        assert_eq!(store.get_sample(SHA).await.unwrap(), &b"first"[..]);
    }

    #[tokio::test]
    async fn local_sample_path_points_into_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::local(dir.path()).unwrap();
        assert!(matches!(
            store.local_sample_path(SHA).await,
            Err(StorageError::NotFound(_))
        ));
        store
            .put_sample(SHA, Bytes::from_static(b"bytes"))
            .await
            .unwrap();
        let path = store.local_sample_path(SHA).await.unwrap();
        assert_eq!(path, dir.path().join("samples/ab/cd").join(SHA));
        assert_eq!(std::fs::read(path).unwrap(), b"bytes");
    }

    #[tokio::test]
    async fn job_log_round_trip_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::local(dir.path()).unwrap();
        let key = store
            .put_job_log(1, 7, SHA, Bytes::from_static(b"first"))
            .await
            .unwrap();
        assert_eq!(key, format!("job-logs/1/7/{SHA}"));
        let again = store
            .put_job_log(1, 7, SHA, Bytes::from_static(b"second"))
            .await
            .unwrap();
        assert_eq!(again, key);
        let chunks: Vec<Bytes> = store
            .job_log_stream(&key)
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        assert_eq!(chunks.concat(), b"first");
        assert!(matches!(
            store
                .put_job_log(1, 7, "../x", Bytes::from_static(b"x"))
                .await,
            Err(StorageError::InvalidHash(_))
        ));
        assert!(matches!(
            store.job_log_stream("job-logs/1/7/missing").await,
            Err(StorageError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn a_stored_report_stays_until_it_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::local(dir.path()).unwrap();
        let first = store
            .put_report(1, 3, "test-plugin", Bytes::from_static(b"{\"ok\":true}"))
            .await
            .unwrap();
        assert!(first.starts_with("results/1/3/test-plugin/"), "{first}");
        let second = store
            .put_report(1, 3, "test-plugin", Bytes::from_static(b"{}"))
            .await
            .unwrap();
        assert_eq!(
            store.get_report(&first).await.unwrap().unwrap(),
            &b"{\"ok\":true}"[..]
        );
        assert_eq!(std::fs::read(dir.path().join(&second)).unwrap(), b"{}");

        store.delete_report(&first).await.unwrap();
        assert!(!store.report_exists(&first).await.unwrap());
        assert!(store.report_exists(&second).await.unwrap());
        store.delete_report(&first).await.unwrap();
    }

    #[tokio::test]
    async fn reports_of_earlier_releases_are_read_by_their_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::local(dir.path()).unwrap();
        let key = "results/1/3/test-plugin/report.json";
        let path = dir.path().join(key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{\"old\":1}").unwrap();
        store
            .put_report(1, 3, "test-plugin", Bytes::from_static(b"{}"))
            .await
            .unwrap();
        assert_eq!(
            store.get_report(key).await.unwrap().unwrap(),
            &b"{\"old\":1}"[..]
        );
    }

    #[tokio::test]
    async fn missing_report_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::local(dir.path()).unwrap();
        assert!(
            store
                .get_report("results/9/9/x/report.json")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !store
                .report_exists("results/9/9/x/report.json")
                .await
                .unwrap()
        );
        store.probe().await.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn local_blob_dirs_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let samples = dir.path().join("samples");
        std::fs::create_dir(&samples).unwrap();
        std::fs::set_permissions(&samples, std::fs::Permissions::from_mode(0o755)).unwrap();
        BlobStore::local(dir.path()).unwrap();
        for sub in ["samples", "results"] {
            let mode = std::fs::metadata(dir.path().join(sub))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "{sub}");
        }
    }

    #[test]
    fn sample_key_rejects_invalid_hash() {
        assert!(matches!(
            BlobStore::sample_key("abc"),
            Err(StorageError::InvalidHash(h)) if h == "abc"
        ));
        assert!(matches!(
            BlobStore::sample_key(&"g".repeat(64)),
            Err(StorageError::InvalidHash(_))
        ));
    }

    #[tokio::test]
    #[ignore = "needs MALBOX_TEST_S3_{BUCKET,ENDPOINT,ACCESS_KEY_ID,SECRET_ACCESS_KEY}; run with --ignored"]
    async fn s3_round_trip() {
        let vars = [
            "MALBOX_TEST_S3_BUCKET",
            "MALBOX_TEST_S3_ENDPOINT",
            "MALBOX_TEST_S3_ACCESS_KEY_ID",
            "MALBOX_TEST_S3_SECRET_ACCESS_KEY",
        ]
        .map(|var| std::env::var(var).unwrap_or_else(|_| panic!("{var} must be set")));
        let [bucket, endpoint, key_id, secret] = vars;
        let dir = tempfile::tempdir().unwrap();
        let secret_file = dir.path().join("secret");
        std::fs::write(&secret_file, secret).unwrap();
        let cfg = S3StorageConfig {
            bucket,
            allow_http: endpoint.starts_with("http://"),
            endpoint: Some(endpoint),
            region: "us-east-1".into(),
            access_key_id: Some(key_id),
            secret_access_key_file: Some(secret_file),
            prefix: format!("test-{}", uuid::Uuid::new_v4().simple()),
            virtual_hosted_style: false,
            cache_max_bytes: 1 << 30,
        };
        let store = BlobStore::s3(&cfg, &dir.path().join("cache")).unwrap();
        store.probe().await.unwrap();
        store
            .put_sample(SHA, Bytes::from_static(b"remote"))
            .await
            .unwrap();
        assert_eq!(store.get_sample(SHA).await.unwrap(), &b"remote"[..]);
        let first = store.local_sample_path(SHA).await.unwrap();
        assert_eq!(std::fs::read(&first).unwrap(), b"remote");
        let second = store.local_sample_path(SHA).await.unwrap();
        assert_eq!(first, second);
        let key = store
            .put_report(1, 2, "p", Bytes::from_static(b"{}"))
            .await
            .unwrap();
        assert!(store.report_exists(&key).await.unwrap());
        assert!(
            !store
                .report_exists("results/0/0/none/report.json")
                .await
                .unwrap()
        );
    }
}
