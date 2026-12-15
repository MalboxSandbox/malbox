use crate::config::{ManagedRuntime, SearchStrategy};
use crate::error::{InstallError, Step, StepCtx};
use crate::manifest::SearchManifest;
use crate::progress::ProgressObserver;
use crate::steps::container;
use crate::steps::systemd::{OpenSearchUnit, UnitInstall};
use sha2::{Digest, Sha512};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

/// Single source of the managed `OpenSearch` version (image tag and tarball);
/// `deploy/compose/compose.opensearch.yaml` pins the same image.
macro_rules! opensearch_version {
    () => {
        "3.10.1"
    };
}

/// Version of the managed `OpenSearch` instance, native or container.
pub const OPENSEARCH_VERSION: &str = opensearch_version!();
/// Container image of the managed `OpenSearch` instance.
pub const OPENSEARCH_IMAGE: &str = concat!(
    "docker.io/opensearchproject/opensearch:",
    opensearch_version!()
);
/// Container name of the managed `OpenSearch` instance.
pub const OPENSEARCH_CONTAINER: &str = "malbox-opensearch";
/// Named volume holding the managed instance's data.
pub const OPENSEARCH_VOLUME: &str = "malbox-opensearch-data";
/// URL the managed instance is published on.
pub const OPENSEARCH_LOCAL_URL: &str = "http://127.0.0.1:9200";
/// Host port of the managed instance.
const OPENSEARCH_PORT: u16 = 9200;
/// Heap settings passed to every managed instance.
pub const OPENSEARCH_JAVA_OPTS: &str = "-Xms1g -Xmx1g";
/// How long a starting instance may take to answer cluster health.
pub(crate) const START_TIMEOUT: Duration = Duration::from_mins(3);
/// How long a stopping native instance may take to exit.
const STOP_TIMEOUT: Duration = Duration::from_mins(1);

const STEP_LABEL: &str = "Setting up search backend";

/// Outcome of the search backend step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSearchResult {
    /// Container engine that runs a containerized managed instance.
    pub engine: Option<String>,
    /// Whether the host allows `OpenSearch` to use mmap.
    pub allow_mmap: bool,
}

/// Whether `OpenSearch` may memory-map its index files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mmap {
    /// `vm.max_map_count` is high enough; use the default store.
    Allowed,
    /// Run with `node.store.allow_mmap: false`.
    Disabled,
}

impl From<bool> for Mmap {
    fn from(allowed: bool) -> Self {
        if allowed {
            Self::Allowed
        } else {
            Self::Disabled
        }
    }
}

impl Mmap {
    /// True for [`Mmap::Allowed`].
    #[must_use]
    pub fn allowed(self) -> bool {
        self == Self::Allowed
    }
}

/// True when `vm.max_map_count` is high enough for `OpenSearch` mmap.
pub(crate) fn mmap_ok() -> bool {
    std::fs::read_to_string("/proc/sys/vm/max_map_count")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .is_some_and(|n| n >= 262_144)
}

/// Tarball architecture label for a Rust `std::env::consts::ARCH` value.
#[must_use]
pub fn tarball_arch(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" => Some("x64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

/// Whether the official tarball exists for this machine's architecture.
#[must_use]
pub fn native_supported() -> bool {
    tarball_arch(std::env::consts::ARCH).is_some()
}

const UNSUPPORTED_ARCH: &str =
    "native OpenSearch supports x86_64 and aarch64 only - use the container option";

/// Download URL of the official `OpenSearch` tarball for `arch`
/// (a `std::env::consts::ARCH` value).
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] for architectures without a tarball.
pub fn tarball_url(arch: &str) -> crate::Result<String> {
    let label = tarball_arch(arch).ok_or_else(|| InstallError::StepFailed {
        step: Step::OpenSearch,
        message: UNSUPPORTED_ARCH.to_string(),
    })?;
    Ok(format!(
        "https://artifacts.opensearch.org/releases/bundle/opensearch/{OPENSEARCH_VERSION}/opensearch-{OPENSEARCH_VERSION}-linux-{label}.tar.gz"
    ))
}

/// Checks that an `OpenSearch` cluster answers `GET /_cluster/health`.
///
/// # Errors
///
/// Returns a human-readable message on any connection, TLS, auth, or status failure.
pub async fn test_connection(
    url: &str,
    username: Option<&str>,
    password_file: Option<&Path>,
    ca_cert: Option<&Path>,
) -> Result<(), String> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(10));
    if let Some(ca) = ca_cert {
        let pem = std::fs::read(ca).map_err(|e| format!("failed to read {}: {e}", ca.display()))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|e| format!("invalid CA certificate {}: {e}", ca.display()))?;
        builder = builder.add_root_certificate(cert);
    }
    let client = builder.build().map_err(|e| e.to_string())?;

    let mut request = client.get(format!("{}/_cluster/health", url.trim_end_matches('/')));
    if let Some(user) = username {
        let password = match password_file {
            Some(path) => Some(
                std::fs::read_to_string(path)
                    .map_err(|e| format!("failed to read {}: {e}", path.display()))?
                    .trim()
                    .to_string(),
            ),
            None => None,
        };
        request = request.basic_auth(user, password);
    }

    let response = request.send().await.map_err(|e| e.to_string())?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!("cluster health returned {}", response.status()))
    }
}

pub(crate) async fn wait_healthy(url: &str, timeout: Duration, what: &str) -> crate::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let outcome = test_connection(url, None, None, None).await;
        match outcome {
            Ok(()) => return Ok(()),
            Err(e) if Instant::now() >= deadline => {
                return Err(InstallError::StepFailed {
                    step: Step::OpenSearch,
                    message: format!(
                        "{what} did not answer at {url} within {}s: {e}",
                        timeout.as_secs()
                    ),
                });
            }
            Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    }
}

fn local_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

/// A containerized managed `OpenSearch` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSearchContainer {
    /// Container engine binary name (`podman` or `docker`).
    pub engine: String,
    /// Container name.
    pub name: String,
    /// Named data volume.
    pub volume: String,
    /// Host port published on `127.0.0.1`.
    pub host_port: u16,
    /// Whether `OpenSearch` may use mmap.
    pub allow_mmap: bool,
}

impl OpenSearchContainer {
    /// The installer's managed container run by `engine`.
    #[must_use]
    pub fn managed(engine: &str, mmap: Mmap) -> Self {
        Self {
            engine: engine.to_string(),
            name: OPENSEARCH_CONTAINER.to_string(),
            volume: OPENSEARCH_VOLUME.to_string(),
            host_port: OPENSEARCH_PORT,
            allow_mmap: mmap.allowed(),
        }
    }

    /// Base URL the instance is published on.
    #[must_use]
    pub fn url(&self) -> String {
        local_url(self.host_port)
    }

    /// `run` arguments after `--name <name>`, shared by the systemd unit and
    /// the session container.
    #[must_use]
    pub fn run_args(&self) -> Vec<String> {
        let mut args = vec![
            "-p".to_string(),
            format!("127.0.0.1:{}:9200", self.host_port),
            "-e".to_string(),
            "discovery.type=single-node".to_string(),
            "-e".to_string(),
            "DISABLE_SECURITY_PLUGIN=true".to_string(),
            "-e".to_string(),
            "DISABLE_INSTALL_DEMO_CONFIG=true".to_string(),
            "-e".to_string(),
            format!("OPENSEARCH_JAVA_OPTS={OPENSEARCH_JAVA_OPTS}"),
        ];
        if !self.allow_mmap {
            args.push("-e".to_string());
            args.push("node.store.allow_mmap=false".to_string());
        }
        args.extend([
            "-v".to_string(),
            format!("{}:/usr/share/opensearch/data", self.volume),
            OPENSEARCH_IMAGE.to_string(),
        ]);
        args
    }

    /// Pulls the image and creates the data volume.
    ///
    /// # Errors
    ///
    /// Returns [`InstallError::StepFailed`] when the engine command fails.
    pub async fn prepare(&self, observer: &dyn ProgressObserver) -> crate::Result<()> {
        container::pull_and_create_volume(
            &self.engine,
            OPENSEARCH_IMAGE,
            &self.volume,
            Step::OpenSearch,
            observer,
        )
        .await
    }

    /// (Re)starts the container for this session (`run -d`, no `--rm`, so
    /// `<engine> start <name>` revives it after a reboot) and waits for health.
    ///
    /// # Errors
    ///
    /// Returns [`InstallError::StepFailed`] when the port is taken, `run` fails,
    /// or the instance does not become healthy in time.
    pub async fn start_session(&self) -> crate::Result<()> {
        container::remove_container(&self.engine, &self.name).await;
        if container::port_in_use(self.host_port).await {
            return Err(port_conflict(self.host_port));
        }
        let mut args = vec![
            "run".to_string(),
            "-d".to_string(),
            "--name".to_string(),
            self.name.clone(),
        ];
        args.extend(self.run_args());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        container::run_engine(&self.engine, &args, Step::OpenSearch, "run").await?;
        wait_healthy(&self.url(), START_TIMEOUT, "OpenSearch container").await
    }

    /// Removes the container; the data volume is kept.
    pub async fn remove(&self) {
        container::remove_container(&self.engine, &self.name).await;
    }
}

pub(crate) fn port_conflict(port: u16) -> InstallError {
    InstallError::StepFailed {
        step: Step::OpenSearch,
        message: format!("another service is already listening on 127.0.0.1:{port}"),
    }
}

/// A natively installed managed `OpenSearch` (official tarball, bundled JDK).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeOpenSearch {
    /// Directory holding the installation, data, logs, and pid file.
    pub root: PathBuf,
    /// HTTP port bound on `127.0.0.1`.
    pub http_port: u16,
}

impl NativeOpenSearch {
    /// The installer's managed layout under the install data dir.
    #[must_use]
    pub fn managed(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("opensearch"),
            http_port: OPENSEARCH_PORT,
        }
    }

    /// Installation home (`opensearch-{V}`).
    #[must_use]
    pub fn home(&self) -> PathBuf {
        self.root.join(format!("opensearch-{OPENSEARCH_VERSION}"))
    }

    /// `path.data`.
    #[must_use]
    pub fn data_dir(&self) -> PathBuf {
        self.root.join("data")
    }

    /// `path.logs`.
    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// Pid file written by a session start.
    #[must_use]
    pub fn pidfile(&self) -> PathBuf {
        self.root.join("opensearch.pid")
    }

    /// The `opensearch` launcher.
    #[must_use]
    pub fn bin(&self) -> PathBuf {
        self.home().join("bin").join("opensearch")
    }

    /// Base URL the instance listens on.
    #[must_use]
    pub fn url(&self) -> String {
        local_url(self.http_port)
    }

    /// Renders `config/opensearch.yml`.
    #[must_use]
    pub fn render_config(&self, mmap: Mmap) -> String {
        let mut yml = format!(
            "# Managed by malbox; rewritten by `malbox daemon install` and `malbox daemon upgrade --reconfigure`.\n\
             cluster.name: malbox\n\
             node.name: malbox-node\n\
             path.data: {data}\n\
             path.logs: {logs}\n\
             network.host: 127.0.0.1\n\
             http.port: {port}\n\
             discovery.type: single-node\n\
             plugins.security.disabled: true\n",
            data = self.data_dir().display(),
            logs = self.logs_dir().display(),
            port = self.http_port,
        );
        if !mmap.allowed() {
            yml.push_str("node.store.allow_mmap: false\n");
        }
        yml
    }

    /// (Re)writes `config/opensearch.yml` and creates the data and log dirs.
    ///
    /// # Errors
    ///
    /// Returns [`InstallError::Io`] when a directory or the file cannot be written.
    pub async fn write_config(&self, mmap: Mmap) -> crate::Result<()> {
        tokio::fs::create_dir_all(self.data_dir()).await?;
        tokio::fs::create_dir_all(self.logs_dir()).await?;
        tokio::fs::write(
            self.home().join("config").join("opensearch.yml"),
            self.render_config(mmap),
        )
        .await?;
        Ok(())
    }

    /// Where the verified tarball is kept until it is extracted.
    #[must_use]
    pub fn tarball_path(&self) -> PathBuf {
        self.root
            .join(format!("opensearch-{OPENSEARCH_VERSION}.tar.gz"))
    }

    /// Downloads and verifies the tarball to [`Self::tarball_path`], reusing a
    /// file already there when it matches the published SHA-512.
    ///
    /// # Errors
    ///
    /// Returns [`InstallError::StepFailed`] for unsupported architectures or
    /// HTTP failures, [`InstallError::ChecksumMismatch`] when the download does
    /// not match its sidecar, and [`InstallError::Io`] on filesystem failures.
    pub async fn fetch_tarball(&self, observer: &dyn ProgressObserver) -> crate::Result<PathBuf> {
        let url = tarball_url(std::env::consts::ARCH)?;
        let asset = url.rsplit('/').next().unwrap_or(&url).to_string();
        tokio::fs::create_dir_all(&self.root).await?;

        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(30))
            .build()
            .step_ctx(Step::OpenSearch, "failed to build HTTP client")?;
        let sidecar = get_ok(&client, &format!("{url}.sha512"))
            .await?
            .text()
            .await
            .step_ctx(Step::OpenSearch, "failed to read checksum")?;
        let expected = parse_sha512_sidecar(&sidecar).ok_or_else(|| InstallError::StepFailed {
            step: Step::OpenSearch,
            message: format!("malformed checksum file {asset}.sha512"),
        })?;

        let dest = self.tarball_path();
        if dest.exists() {
            observer.build_output("Verifying previously downloaded OpenSearch tarball");
            let path = dest.clone();
            let actual = tokio::task::spawn_blocking(move || sha512_file(&path))
                .await
                .step_ctx(Step::OpenSearch, "checksum task failed")??;
            if actual.eq_ignore_ascii_case(&expected) {
                return Ok(dest);
            }
            tokio::fs::remove_file(&dest).await?;
        }

        observer.build_output(&format!("Downloading {asset}"));
        let mut response = get_ok(&client, &url).await?;
        let total = response.content_length();
        let tmp = tempfile::NamedTempFile::new_in(&self.root)?;
        let mut sink = Sha512File::new(tokio::fs::File::from_std(tmp.reopen()?));
        while let Some(chunk) = response
            .chunk()
            .await
            .step_ctx(Step::OpenSearch, "download interrupted")?
        {
            sink.write(&chunk).await?;
            observer.download_progress(sink.written(), total, &asset);
        }
        sink.finish(&expected, &asset).await?;
        tmp.persist(&dest)
            .step_ctx(Step::OpenSearch, "failed to store tarball")?;
        Ok(dest)
    }

    /// Installs the tarball when `bin/opensearch` is missing (download,
    /// verify, extract, delete the tarball). Idempotent.
    ///
    /// # Errors
    ///
    /// As [`Self::fetch_tarball`], plus [`InstallError::StepFailed`] when
    /// extraction fails.
    pub async fn prepare(&self, observer: &dyn ProgressObserver) -> crate::Result<()> {
        if self.bin().exists() {
            observer.build_output("OpenSearch already installed");
            return Ok(());
        }
        let tarball = self.fetch_tarball(observer).await?;

        observer.build_output("Extracting OpenSearch");
        let root = self.root.clone();
        let home = self.home();
        let archive = tarball.clone();
        tokio::task::spawn_blocking(move || extract_home(&archive, &root, &home))
            .await
            .step_ctx(Step::OpenSearch, "extraction task failed")??;
        tokio::fs::remove_file(&tarball).await?;
        Ok(())
    }

    /// Pid of the session instance, when its pid file names a live process
    /// launched from this installation. A pid file naming anything else
    /// (the instance died and the pid was reused) is stale and removed.
    #[must_use]
    pub fn running_pid(&self) -> Option<u32> {
        let pidfile = self.pidfile();
        let pid: u32 = std::fs::read_to_string(&pidfile)
            .ok()?
            .trim()
            .parse()
            .ok()?;
        let cmdline = std::fs::read(Path::new("/proc").join(pid.to_string()).join("cmdline"));
        match cmdline {
            Ok(cmdline) if cmdline_mentions(&cmdline, &self.home()) => Some(pid),
            _ => {
                let _ = std::fs::remove_file(&pidfile);
                None
            }
        }
    }

    /// Shell command that starts the instance like [`Self::start_session`].
    #[must_use]
    pub fn session_start_command(&self) -> String {
        format!(
            "OPENSEARCH_JAVA_OPTS='{OPENSEARCH_JAVA_OPTS}' {} -d -p {}",
            self.bin().display(),
            self.pidfile().display()
        )
    }

    /// Starts the instance for this session (`bin/opensearch -d -p <pidfile>`)
    /// unless the URL already answers, then waits for health.
    ///
    /// # Errors
    ///
    /// Returns [`InstallError::StepFailed`] when the launcher fails or the
    /// instance does not become healthy in time.
    pub async fn start_session(&self) -> crate::Result<()> {
        if test_connection(&self.url(), None, None, None).await.is_ok() {
            return Ok(());
        }
        tokio::fs::create_dir_all(self.logs_dir()).await?;
        // The daemonized JVM inherits stdout/stderr: point them at a file so
        // waiting for the launcher never waits on the server's lifetime.
        let launch_log = self.logs_dir().join("launch.log");
        let log = std::fs::File::create(&launch_log)?;
        let status = tokio::process::Command::new(self.bin())
            .arg("-d")
            .arg("-p")
            .arg(self.pidfile())
            .env("OPENSEARCH_JAVA_OPTS", session_java_opts())
            .stdin(std::process::Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .status()
            .await
            .step_ctx(Step::OpenSearch, "failed to run opensearch")?;
        if !status.success() {
            return Err(InstallError::StepFailed {
                step: Step::OpenSearch,
                message: format!(
                    "opensearch failed to start - see {} and {}",
                    launch_log.display(),
                    self.logs_dir().join("malbox.log").display()
                ),
            });
        }
        wait_healthy(&self.url(), START_TIMEOUT, "OpenSearch").await
    }

    /// Stops the session instance via its pid file (`kill -TERM`, then waits
    /// for exit). A no-op when it is not running.
    ///
    /// # Errors
    ///
    /// Returns [`InstallError::StepFailed`] when `kill` fails or the process
    /// outlives the timeout.
    pub async fn stop_session(&self) -> crate::Result<()> {
        let Some(pid) = self.running_pid() else {
            return Ok(());
        };
        let pid = pid.to_string();
        let status = tokio::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .await
            .step_ctx(Step::OpenSearch, "failed to run kill")?;
        if !status.success() {
            return Err(InstallError::StepFailed {
                step: Step::OpenSearch,
                message: format!("kill -TERM {pid} failed"),
            });
        }
        let deadline = Instant::now() + STOP_TIMEOUT;
        while Path::new("/proc").join(&pid).exists() {
            if Instant::now() >= deadline {
                return Err(InstallError::StepFailed {
                    step: Step::OpenSearch,
                    message: format!("OpenSearch (pid {pid}) did not exit within 60s"),
                });
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        Ok(())
    }
}

/// Whether a NUL-separated `/proc/<pid>/cmdline` has an argument containing
/// `home`; the launcher passes it to the JVM (`-Dopensearch.path.home=...`).
fn cmdline_mentions(cmdline: &[u8], home: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let home = home.as_os_str().as_bytes();
    !home.is_empty()
        && cmdline
            .split(|b| *b == 0)
            .any(|arg| arg.windows(home.len()).any(|w| w == home))
}

/// cgroup v2 hierarchies `OpenSearch`'s security policy lets the JVM read.
const POLICY_CGROUPS: [&str; 4] = [
    "/user.slice",
    "/system.slice",
    "/init.scope",
    "/kubepods.slice",
];

/// The cgroup v2 hierarchy to name via `opensearch.cgroups.hierarchy.override`,
/// given `/proc/self/cgroup` contents.
///
/// `OpenSearch`'s security policy only grants reads below the cgroup root and
/// a few systemd/Kubernetes hierarchies. Started anywhere else (WSL's
/// `/non-systemd`, non-systemd inits), the JVM is denied `memory.max` and the
/// node aborts computing `indices.memory.native_index_buffer_size`; the
/// override adds the actual hierarchy to the policy.
fn cgroup_override(proc_self_cgroup: &str) -> Option<&str> {
    let path = proc_self_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?
        .trim();
    let covered = path == "/"
        || POLICY_CGROUPS
            .iter()
            .any(|root| path == *root || path.starts_with(&format!("{root}/")));
    (!covered && !path.is_empty()).then_some(path)
}

/// `OPENSEARCH_JAVA_OPTS` for a session start from this process's cgroup.
fn session_java_opts() -> String {
    let cgroups = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    match cgroup_override(&cgroups) {
        Some(path) => {
            format!("{OPENSEARCH_JAVA_OPTS} -Dopensearch.cgroups.hierarchy.override={path}")
        }
        None => OPENSEARCH_JAVA_OPTS.to_string(),
    }
}

async fn get_ok(client: &reqwest::Client, url: &str) -> crate::Result<reqwest::Response> {
    let response = client
        .get(url)
        .send()
        .await
        .step_ctx(Step::OpenSearch, &format!("failed to fetch {url}"))?;
    if !response.status().is_success() {
        return Err(InstallError::StepFailed {
            step: Step::OpenSearch,
            message: format!("fetching {url} returned HTTP {}", response.status()),
        });
    }
    Ok(response)
}

/// First token of a `<hex>  <filename>` sidecar, when it is a SHA-512 digest.
fn parse_sha512_sidecar(text: &str) -> Option<String> {
    let digest = text.split_whitespace().next()?;
    (digest.len() == 128 && digest.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| digest.to_ascii_lowercase())
}

/// Streams bytes to a file while hashing them with SHA-512.
struct Sha512File {
    file: tokio::fs::File,
    hasher: Sha512,
    written: u64,
}

impl Sha512File {
    fn new(file: tokio::fs::File) -> Self {
        Self {
            file,
            hasher: Sha512::new(),
            written: 0,
        }
    }

    async fn write(&mut self, chunk: &[u8]) -> crate::Result<()> {
        self.file.write_all(chunk).await?;
        self.hasher.update(chunk);
        self.written = self
            .written
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn written(&self) -> u64 {
        self.written
    }

    /// Flushes the file and compares the digest with `expected` (hex).
    async fn finish(mut self, expected: &str, asset: &str) -> crate::Result<()> {
        self.file.flush().await?;
        self.file.sync_all().await?;
        if hex::encode(self.hasher.finalize()).eq_ignore_ascii_case(expected) {
            Ok(())
        } else {
            Err(InstallError::ChecksumMismatch {
                asset: asset.to_string(),
            })
        }
    }
}

fn sha512_file(path: &Path) -> crate::Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha512::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Extracts `archive` into a temp dir under `root` and moves its single
/// top-level directory to `home`.
fn extract_home(archive: &Path, root: &Path, home: &Path) -> crate::Result<()> {
    let file = std::fs::File::open(archive)?;
    let tmp = tempfile::TempDir::new_in(root)?;
    tar::Archive::new(flate2::read::GzDecoder::new(std::io::BufReader::new(file)))
        .unpack(tmp.path())
        .step_ctx(Step::OpenSearch, "failed to extract OpenSearch tarball")?;
    let extracted = crate::archive::find_extracted_dir(tmp.path(), Step::OpenSearch)?;
    if home.exists() {
        std::fs::remove_dir_all(home)?;
    }
    std::fs::rename(&extracted, home)
        .step_ctx(Step::OpenSearch, "failed to move OpenSearch into place")
}

/// Checks or prepares the chosen search backend.
///
/// A managed instance is started here only when `services` is
/// [`UnitInstall::Skip`]; otherwise the systemd step starts its unit.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when a managed instance cannot be prepared
/// or started.
pub async fn execute(
    strategy: &SearchStrategy,
    data_dir: &Path,
    services: UnitInstall,
    observer: &dyn ProgressObserver,
) -> crate::Result<OpenSearchResult> {
    observer.step_started(STEP_LABEL);

    let result = match strategy {
        SearchStrategy::Postgres => {
            observer.step_completed(STEP_LABEL, "PostgreSQL search (no extra service)");
            OpenSearchResult {
                engine: None,
                allow_mmap: false,
            }
        }
        SearchStrategy::Existing {
            url,
            username,
            password_file,
            ca_cert,
        } => {
            observer.build_output("Testing connection to OpenSearch");
            if let Err(e) = test_connection(
                url,
                username.as_deref(),
                password_file.as_deref(),
                ca_cert.as_deref(),
            )
            .await
            {
                observer.build_output(&format!(
                    "OpenSearch not reachable yet ({e}); the daemon retries in the background"
                ));
            }
            observer.step_completed(STEP_LABEL, url);
            OpenSearchResult {
                engine: None,
                allow_mmap: false,
            }
        }
        SearchStrategy::Setup { runtime } => {
            let result = provision(*runtime, data_dir, services, observer).await?;
            let detail = match &result.engine {
                Some(engine) => format!("managed OpenSearch ({engine})"),
                None => "managed OpenSearch (native)".to_string(),
            };
            observer.step_completed(STEP_LABEL, &detail);
            result
        }
    };
    Ok(result)
}

/// Prepares a managed instance for `runtime` and, when `services` is
/// [`UnitInstall::Skip`], starts it for this session. Reports only sub-step
/// output, so callers own the step label.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when the runtime is unavailable or
/// preparing/starting the instance fails.
pub async fn provision(
    runtime: ManagedRuntime,
    data_dir: &Path,
    services: UnitInstall,
    observer: &dyn ProgressObserver,
) -> crate::Result<OpenSearchResult> {
    let allow_mmap = mmap_ok();
    match runtime {
        ManagedRuntime::Container => {
            let engine =
                container::detect_container_engine().ok_or_else(|| InstallError::StepFailed {
                    step: Step::OpenSearch,
                    message:
                        "neither podman nor docker found - install one to run OpenSearch in a container"
                            .to_string(),
                })?;
            let os = OpenSearchContainer::managed(engine, allow_mmap.into());
            os.prepare(observer).await?;
            if services == UnitInstall::Skip {
                observer.build_output(&format!("Starting container {}", os.name));
                os.start_session().await?;
            }
            Ok(OpenSearchResult {
                engine: Some(engine.to_string()),
                allow_mmap,
            })
        }
        ManagedRuntime::Native => {
            let os = NativeOpenSearch::managed(data_dir);
            os.prepare(observer).await?;
            os.write_config(allow_mmap.into()).await?;
            if services == UnitInstall::Skip {
                observer.build_output("Starting OpenSearch");
                os.start_session().await?;
            }
            Ok(OpenSearchResult {
                engine: None,
                allow_mmap,
            })
        }
    }
}

/// The managed `OpenSearch` unit for the instance recorded in `m`, if managed.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when a containerized instance has no engine.
pub fn managed_unit(m: &SearchManifest, data_dir: &Path) -> crate::Result<Option<OpenSearchUnit>> {
    Ok(match m.managed_runtime() {
        None => None,
        Some(ManagedRuntime::Container) => Some(OpenSearchUnit::Container(
            OpenSearchContainer::managed(&recorded_engine(m)?, m.allow_mmap.into()),
        )),
        Some(ManagedRuntime::Native) => {
            Some(OpenSearchUnit::Native(NativeOpenSearch::managed(data_dir)))
        }
    })
}

fn recorded_engine(m: &SearchManifest) -> crate::Result<String> {
    m.engine
        .clone()
        .or_else(|| container::detect_container_engine().map(String::from))
        .ok_or_else(|| InstallError::StepFailed {
            step: Step::OpenSearch,
            message: "no container engine recorded or found for the managed OpenSearch".to_string(),
        })
}

/// Tears down the managed instance recorded in `m`: removes its unit (when
/// `services` is [`UnitInstall::Install`]) and the session container or
/// process. Data (volume / data dir) is kept.
///
/// # Errors
///
/// Returns unit removal failures and [`InstallError::StepFailed`] when a
/// native session process does not stop.
pub async fn teardown(
    m: &SearchManifest,
    data_dir: &Path,
    services: UnitInstall,
) -> crate::Result<()> {
    let Some(runtime) = m.managed_runtime() else {
        return Ok(());
    };
    if services == UnitInstall::Install {
        crate::steps::systemd::remove_opensearch_unit().await?;
    }
    match runtime {
        ManagedRuntime::Container => {
            if let Ok(engine) = recorded_engine(m) {
                container::remove_container(&engine, OPENSEARCH_CONTAINER).await;
            }
            Ok(())
        }
        ManagedRuntime::Native => NativeOpenSearch::managed(data_dir).stop_session().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdline_mentions_requires_this_home() {
        let home = Path::new("/data/opensearch/opensearch-3.0.0");
        let ours = b"/data/opensearch/opensearch-3.0.0/jdk/bin/java\0-Xms1g\0-Dopensearch.path.home=/data/opensearch/opensearch-3.0.0\0";
        assert!(cmdline_mentions(ours, home));
        assert!(!cmdline_mentions(b"/usr/bin/sleep\x00100\x00", home));
        assert!(!cmdline_mentions(b"", home));
    }

    #[test]
    fn image_and_tarball_share_the_version() {
        assert!(OPENSEARCH_IMAGE.ends_with(&format!(":{OPENSEARCH_VERSION}")));
        assert_eq!(
            tarball_url("x86_64").unwrap(),
            format!(
                "https://artifacts.opensearch.org/releases/bundle/opensearch/{OPENSEARCH_VERSION}/opensearch-{OPENSEARCH_VERSION}-linux-x64.tar.gz"
            )
        );
        assert!(
            tarball_url("aarch64")
                .unwrap()
                .ends_with("-linux-arm64.tar.gz")
        );
    }

    #[test]
    fn tarball_rejects_unsupported_arch() {
        let err = tarball_url("riscv64").unwrap_err().to_string();
        assert!(err.contains("x86_64 and aarch64 only"), "{err}");
        assert_eq!(tarball_arch("powerpc64"), None);
    }

    #[test]
    fn config_with_and_without_mmap() {
        let os = NativeOpenSearch::managed(Path::new("/data/malbox"));
        let yml = os.render_config(Mmap::Allowed);
        assert!(yml.starts_with("# Managed by malbox;"));
        assert!(yml.contains("path.data: /data/malbox/opensearch/data\n"));
        assert!(yml.contains("path.logs: /data/malbox/opensearch/logs\n"));
        assert!(yml.contains("network.host: 127.0.0.1\nhttp.port: 9200\n"));
        assert!(yml.contains("plugins.security.disabled: true\n"));
        assert!(!yml.contains("allow_mmap"));
        assert!(
            os.render_config(Mmap::Disabled)
                .ends_with("plugins.security.disabled: true\nnode.store.allow_mmap: false\n")
        );
    }

    #[test]
    fn sidecar_parsing() {
        let digest = "A".repeat(128);
        assert_eq!(
            parse_sha512_sidecar(&format!("{digest}  opensearch.tar.gz\n")),
            Some("a".repeat(128))
        );
        assert_eq!(parse_sha512_sidecar("abc  file"), None);
        assert_eq!(parse_sha512_sidecar(""), None);
    }

    #[tokio::test]
    async fn streaming_sha512_match_and_mismatch() {
        let fixture: &[&[u8]] = &[b"malbox ", b"open", b"search"];
        let expected = hex::encode(Sha512::digest(b"malbox opensearch"));
        let dir = tempfile::tempdir().unwrap();

        let mut sink = Sha512File::new(
            tokio::fs::File::create(dir.path().join("ok"))
                .await
                .unwrap(),
        );
        for chunk in fixture {
            sink.write(chunk).await.unwrap();
        }
        assert_eq!(sink.written(), 17);
        sink.finish(&expected.to_uppercase(), "ok").await.unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("ok")).unwrap(),
            b"malbox opensearch"
        );
        assert_eq!(sha512_file(&dir.path().join("ok")).unwrap(), expected);

        let mut sink = Sha512File::new(
            tokio::fs::File::create(dir.path().join("bad"))
                .await
                .unwrap(),
        );
        sink.write(b"tampered").await.unwrap();
        let err = sink.finish(&expected, "bad.tar.gz").await.unwrap_err();
        assert!(
            matches!(err, InstallError::ChecksumMismatch { ref asset } if asset == "bad.tar.gz"),
            "{err}"
        );
    }

    #[test]
    fn cgroup_override_only_outside_policy_hierarchies() {
        assert_eq!(cgroup_override("0::/non-systemd\n"), Some("/non-systemd"));
        assert_eq!(cgroup_override("0::/\n"), None);
        assert_eq!(
            cgroup_override("0::/user.slice/user-1000.slice/session-2.scope\n"),
            None
        );
        assert_eq!(cgroup_override("0::/system.slice/x.service"), None);
        assert_eq!(cgroup_override("0::/user.slicex"), Some("/user.slicex"));
        assert_eq!(cgroup_override("12:memory:/foo\n"), None);
    }

    #[test]
    fn container_run_args() {
        let os = OpenSearchContainer::managed("podman", Mmap::Disabled);
        let args = os.run_args();
        assert_eq!(args[..2], ["-p", "127.0.0.1:9200:9200"]);
        assert!(args.contains(&"OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g".to_string()));
        assert!(args.contains(&"node.store.allow_mmap=false".to_string()));
        assert_eq!(args.last().map(String::as_str), Some(OPENSEARCH_IMAGE));
    }
}
