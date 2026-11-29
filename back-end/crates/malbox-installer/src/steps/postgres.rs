use crate::config::{ManagedRuntime, PostgresStrategy};
use crate::error::{InstallError, Step, StepCtx};
use crate::manifest::PostgresManifest;
use crate::progress::ProgressObserver;
use crate::steps::container;
use crate::steps::systemd::{PostgresUnit, UnitInstall};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The managed instance keeps its socket in /tmp: distro packages often
/// default to /run/postgresql, which is not writable by an unprivileged
/// user-started server. The daemon itself connects over TCP on localhost.
pub(crate) const SOCKET_DIR: &str = "/tmp";

/// Container image of the containerized managed server.
pub const POSTGRES_IMAGE: &str = "docker.io/library/postgres:16";
/// Container name of the containerized managed server.
pub const POSTGRES_CONTAINER: &str = "malbox-postgres";
/// Named volume holding the containerized server's data.
pub const POSTGRES_VOLUME: &str = "malbox-postgres-data";
/// Host port the managed server listens on.
const POSTGRES_PORT: u16 = 5432;
/// How long a starting container may take to accept connections.
const CONTAINER_READY_TIMEOUT: Duration = Duration::from_mins(1);

const STEP_LABEL: &str = "Setting up PostgreSQL";

/// Connection URL for a managed instance.
///
/// Identifies the server only - the daemon names and creates its database
/// itself. Native: `initdb` runs as the invoking OS user, which becomes the
/// cluster superuser, so embed that identity explicitly: psql resolves it
/// implicitly, but the daemon must be told. Container: the image creates the
/// same user (falling back to `postgres`), so the URL has the same shape.
pub(crate) fn setup_url(runtime: ManagedRuntime) -> String {
    match runtime {
        ManagedRuntime::Container => container_url(&container_user(), POSTGRES_PORT),
        ManagedRuntime::Native => match os_user() {
            Some(user) => format!("postgres://{user}@localhost:{POSTGRES_PORT}"),
            None => format!("postgres://localhost:{POSTGRES_PORT}"),
        },
    }
}

fn container_url(user: &str, port: u16) -> String {
    format!("postgres://{user}@localhost:{port}")
}

/// The invoking OS user, mirroring libpq's default-username lookup.
fn os_user() -> Option<String> {
    ["USER", "LOGNAME"]
        .iter()
        .find_map(|var| std::env::var(var).ok().filter(|user| !user.is_empty()))
}

/// Superuser created inside the container: the invoking OS user, else `postgres`.
fn container_user() -> String {
    os_user().unwrap_or_else(|| "postgres".to_string())
}

/// A containerized managed `PostgreSQL` server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresContainer {
    /// Container engine binary name (`podman` or `docker`).
    pub engine: String,
    /// Container name.
    pub name: String,
    /// Named data volume.
    pub volume: String,
    /// Host port published on `127.0.0.1`.
    pub host_port: u16,
    /// Superuser created by the image (trust auth on localhost).
    pub user: String,
}

impl PostgresContainer {
    /// The installer's managed container run by `engine`.
    #[must_use]
    pub fn managed(engine: &str) -> Self {
        Self {
            engine: engine.to_string(),
            name: POSTGRES_CONTAINER.to_string(),
            volume: POSTGRES_VOLUME.to_string(),
            host_port: POSTGRES_PORT,
            user: container_user(),
        }
    }

    /// The managed container recorded in `m`, taking user and port from its URL.
    ///
    /// # Errors
    ///
    /// Returns [`InstallError::StepFailed`] when no engine is recorded or detected.
    pub fn from_manifest(m: &PostgresManifest) -> crate::Result<Self> {
        let engine = m
            .engine
            .clone()
            .or_else(|| container::detect_container_engine().map(String::from))
            .ok_or_else(|| no_engine(Step::Postgres))?;
        let mut container = Self::managed(&engine);
        if let Ok(url) = url::Url::parse(&m.url) {
            if !url.username().is_empty() {
                container.user = url.username().to_string();
            }
            if let Some(port) = url.port() {
                container.host_port = port;
            }
        }
        Ok(container)
    }

    /// Connection URL of this container's server.
    #[must_use]
    pub fn url(&self) -> String {
        container_url(&self.user, self.host_port)
    }

    /// `run` arguments after `--name <name>`, shared by the systemd unit and
    /// the session container.
    #[must_use]
    pub fn run_args(&self) -> Vec<String> {
        vec![
            "-p".to_string(),
            format!("127.0.0.1:{}:5432", self.host_port),
            "-e".to_string(),
            "POSTGRES_HOST_AUTH_METHOD=trust".to_string(),
            "-e".to_string(),
            format!("POSTGRES_USER={}", self.user),
            "-e".to_string(),
            format!("POSTGRES_DB={}", malbox_config::core::DATABASE_NAME),
            "-v".to_string(),
            format!("{}:/var/lib/postgresql/data", self.volume),
            POSTGRES_IMAGE.to_string(),
        ]
    }

    /// Pulls the image and creates the data volume.
    ///
    /// # Errors
    ///
    /// Returns [`InstallError::StepFailed`] when the engine command fails.
    pub async fn prepare(&self, observer: &dyn ProgressObserver) -> crate::Result<()> {
        container::pull_and_create_volume(
            &self.engine,
            POSTGRES_IMAGE,
            &self.volume,
            Step::Postgres,
            observer,
        )
        .await
    }

    /// Fails when another server holds the host port while this container is
    /// not the one running.
    ///
    /// # Errors
    ///
    /// Returns [`InstallError::StepFailed`] naming the port conflict.
    pub async fn ensure_port_available(&self, step: Step) -> crate::Result<()> {
        if container::port_in_use(self.host_port).await
            && !container::is_running(&self.engine, &self.name).await
        {
            return Err(self.port_conflict(step));
        }
        Ok(())
    }

    fn port_conflict(&self, step: Step) -> InstallError {
        InstallError::StepFailed {
            step,
            message: format!(
                "another PostgreSQL is already listening on 127.0.0.1:{} - stop it or choose \
                 \"Use existing server\"",
                self.host_port
            ),
        }
    }

    /// Starts the container for this session (`run -d`, no `--rm`, so
    /// `<engine> start <name>` revives it after a reboot) and waits until it
    /// accepts connections.
    ///
    /// # Errors
    ///
    /// Returns [`InstallError::StepFailed`] on a port conflict, a failed `run`,
    /// or when the server is not ready in time.
    pub async fn start_session(&self, step: Step) -> crate::Result<()> {
        container::remove_container(&self.engine, &self.name).await;
        if container::port_in_use(self.host_port).await {
            return Err(self.port_conflict(step));
        }
        let mut args = vec![
            "run".to_string(),
            "-d".to_string(),
            "--name".to_string(),
            self.name.clone(),
        ];
        args.extend(self.run_args());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        if let Err(e) = container::run_engine(&self.engine, &args, step, "run").await {
            return Err(if e.to_string().contains("address already in use") {
                self.port_conflict(step)
            } else {
                e
            });
        }
        self.wait_ready(CONTAINER_READY_TIMEOUT, step).await
    }

    /// True when the server inside the container accepts TCP connections.
    /// TCP rather than the socket: the image's init phase runs a socket-only
    /// temporary server that restarts once initialization finishes.
    pub async fn is_ready(&self) -> bool {
        container::engine_succeeds(
            &self.engine,
            &[
                "exec",
                &self.name,
                "pg_isready",
                "-h",
                "127.0.0.1",
                "-U",
                &self.user,
                "-d",
                malbox_config::core::DATABASE_NAME,
            ],
        )
        .await
    }

    /// Polls [`Self::is_ready`] every second until `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`InstallError::StepFailed`] when the server is not ready in time.
    pub async fn wait_ready(&self, timeout: Duration, step: Step) -> crate::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.is_ready().await {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(InstallError::StepFailed {
                    step,
                    message: format!(
                        "PostgreSQL container {name} did not become ready within {}s - check \
                         `{engine} logs {name}`, or start it with `{engine} start {name}`",
                        timeout.as_secs(),
                        name = self.name,
                        engine = self.engine,
                    ),
                });
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Removes the container; the data volume is kept.
    pub async fn remove(&self) {
        container::remove_container(&self.engine, &self.name).await;
    }
}

fn no_engine(step: Step) -> InstallError {
    InstallError::StepFailed {
        step,
        message: "neither podman nor docker found - install one to run PostgreSQL in a container"
            .to_string(),
    }
}

/// The managed `PostgreSQL` unit for the server recorded in `m`, if managed.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when a containerized server has no engine.
pub fn managed_unit(m: &PostgresManifest, data_dir: &Path) -> crate::Result<Option<PostgresUnit>> {
    Ok(match m.managed_runtime() {
        None => None,
        Some(ManagedRuntime::Container) => Some(PostgresUnit::Container(
            PostgresContainer::from_manifest(m)?,
        )),
        Some(ManagedRuntime::Native) => Some(PostgresUnit::Native {
            pgdata: data_dir.join("pgdata"),
        }),
    })
}

/// Outcome of the database step.
#[derive(Debug)]
pub struct PostgresResult {
    /// Connection URL of the server the daemon will use.
    pub url: String,
    /// Container engine running a containerized managed server.
    pub engine: Option<String>,
}

/// Best-effort check that `PostgreSQL` *client tools* are installed. Says
/// nothing about a server actually running - prompts should be worded
/// accordingly.
pub fn detect_postgres_tools() -> bool {
    std::process::Command::new("psql")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Check that the tools a native managed server shells out to (initdb for
/// the cluster, psql for the connectivity check) are present. Lets the
/// wizard fail at prompt time instead of after the download steps.
pub fn detect_setup_tools() -> bool {
    detect_postgres_tools()
        && std::process::Command::new("initdb")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
}

/// Connects to an existing server or provisions a managed one, and ensures
/// the daemon database exists.
///
/// A containerized server is started here only when `services` is
/// [`UnitInstall::Skip`]; otherwise the systemd step starts its unit.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when required tools are missing, cluster setup
/// fails, the server rejects connections, or the database cannot be created.
pub async fn execute(
    strategy: &PostgresStrategy,
    data_dir: &Path,
    services: UnitInstall,
    observer: &dyn ProgressObserver,
) -> crate::Result<PostgresResult> {
    observer.step_started(STEP_LABEL);

    let result = match strategy {
        PostgresStrategy::Existing { url } => {
            observer.build_output("Testing connection to existing PostgreSQL");
            test_connection(url).await?;
            observer.build_output("Ensuring database exists");
            ensure_database(url).await?;
            PostgresResult {
                url: url.clone(),
                engine: None,
            }
        }
        PostgresStrategy::Setup {
            runtime: ManagedRuntime::Container,
        } => {
            let engine =
                container::detect_container_engine().ok_or_else(|| no_engine(Step::Postgres))?;
            let pg = PostgresContainer::managed(engine);
            pg.ensure_port_available(Step::Postgres).await?;
            pg.prepare(observer).await?;
            if services == UnitInstall::Skip {
                observer.build_output(&format!("Starting container {}", pg.name));
                pg.start_session(Step::Postgres).await?;
            }
            PostgresResult {
                url: pg.url(),
                engine: Some(engine.to_string()),
            }
        }
        PostgresStrategy::Setup {
            runtime: ManagedRuntime::Native,
        } => {
            observer.build_output("Initializing PostgreSQL cluster");
            let pgdata = data_dir.join("pgdata");
            setup_postgres(&pgdata).await?;
            observer.build_output("Testing connection");
            let url = setup_url(ManagedRuntime::Native);
            test_connection(&url).await?;
            observer.build_output("Ensuring database exists");
            ensure_database(&url).await?;
            PostgresResult { url, engine: None }
        }
    };

    observer.step_completed(STEP_LABEL, "");
    Ok(result)
}

/// Upgrade-time connectivity check of the recorded server: a containerized
/// managed server is probed with `pg_isready` inside the container (no host
/// `psql` needed); any other server through `psql`, ensuring the database.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when the server is unreachable.
pub async fn verify(m: &PostgresManifest, observer: &dyn ProgressObserver) -> crate::Result<()> {
    observer.step_started(STEP_LABEL);
    if m.managed_runtime() == Some(ManagedRuntime::Container) {
        observer.build_output("Checking PostgreSQL container");
        PostgresContainer::from_manifest(m)?
            .wait_ready(Duration::from_secs(30), Step::Postgres)
            .await?;
    } else {
        observer.build_output("Testing connection to PostgreSQL");
        test_connection(&m.url).await?;
        observer.build_output("Ensuring database exists");
        ensure_database(&m.url).await?;
    }
    observer.step_completed(STEP_LABEL, "");
    Ok(())
}

/// Verify a `PostgreSQL` server accepts connections. The check targets the
/// `postgres` maintenance database (present in every cluster) so it works
/// before the daemon's database has been provisioned. Public so the install
/// wizard can validate user-entered URLs at prompt time instead of failing
/// minutes later.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when the URL is invalid, `psql` cannot run, or
/// the connection fails.
pub async fn test_connection(url: &str) -> crate::Result<()> {
    let output = tokio::process::Command::new("psql")
        .arg(maintenance_url(url)?)
        .arg("-c")
        .arg("SELECT 1")
        .output()
        .await
        .step_ctx(Step::Postgres, "failed to run psql")?;

    if !output.status.success() {
        return Err(InstallError::StepFailed {
            step: Step::Postgres,
            message: format!("PostgreSQL connection failed at {url} - is the service running?"),
        });
    }
    Ok(())
}

/// Create the daemon's database if it is missing. Database creation is
/// provisioning, so it lives here rather than in the daemon, which fails
/// with instructions when the database does not exist.
pub(crate) async fn ensure_database(url: &str) -> crate::Result<()> {
    let dbname = malbox_config::core::DATABASE_NAME;
    let maintenance = maintenance_url(url)?;

    // Probe instead of parsing CREATE DATABASE failures out of stderr:
    // psql's -tA output is stable, error text is not.
    let probe = tokio::process::Command::new("psql")
        .arg(&maintenance)
        .args(["-tA", "-c"])
        .arg(format!(
            "SELECT 1 FROM pg_database WHERE datname = '{dbname}'"
        ))
        .output()
        .await
        .step_ctx(Step::Postgres, "failed to run psql")?;

    if probe.status.success() && String::from_utf8_lossy(&probe.stdout).trim() == "1" {
        return Ok(());
    }

    let create = tokio::process::Command::new("psql")
        .arg(&maintenance)
        .arg("-c")
        .arg(format!("CREATE DATABASE \"{dbname}\""))
        .output()
        .await
        .step_ctx(Step::Postgres, "failed to run psql")?;

    if !create.status.success() {
        let stderr = String::from_utf8_lossy(&create.stderr);
        return Err(InstallError::StepFailed {
            step: Step::Postgres,
            message: format!(
                "creating database \"{dbname}\" failed: {} - create it manually \
                 with a privileged role: CREATE DATABASE \"{dbname}\"",
                stderr.trim()
            ),
        });
    }
    Ok(())
}

/// Rewrite a server URL to target the `postgres` maintenance database,
/// normalizing away any database path the user may have included.
fn maintenance_url(url: &str) -> crate::Result<String> {
    let mut parsed = url::Url::parse(url).map_err(|e| InstallError::StepFailed {
        step: Step::Postgres,
        message: format!("invalid PostgreSQL URL '{url}': {e}"),
    })?;
    parsed.set_path("/postgres");
    Ok(parsed.into())
}

fn log_path(pgdata: &Path) -> PathBuf {
    pgdata
        .parent()
        .unwrap_or(Path::new("."))
        .join("postgres.log")
}

/// `pg_ctl` arguments that start the managed instance at `pgdata`.
fn pg_ctl_start_args(pgdata: &Path) -> [std::ffi::OsString; 7] {
    [
        "-D".into(),
        pgdata.into(),
        "-l".into(),
        log_path(pgdata).into(),
        "-o".into(),
        format!("-k {SOCKET_DIR}").into(),
        "start".into(),
    ]
}

/// Shell command that starts the managed native instance at `pgdata`, as the
/// installer does for a session start.
#[must_use]
pub fn session_start_command(pgdata: &Path) -> String {
    format!(
        "pg_ctl -D {} -l {} -o '-k {SOCKET_DIR}' start",
        pgdata.display(),
        log_path(pgdata).display()
    )
}

/// True when the managed instance at `pgdata` is currently running.
pub(crate) async fn is_running(pgdata: &Path) -> bool {
    tokio::process::Command::new("pg_ctl")
        .arg("-D")
        .arg(pgdata)
        .arg("status")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success())
}

/// Stop the managed instance at `pgdata` (used when handing it over to a
/// systemd unit).
pub(crate) async fn stop_instance(pgdata: &Path) -> crate::Result<()> {
    let status = tokio::process::Command::new("pg_ctl")
        .arg("-D")
        .arg(pgdata)
        .args(["-m", "fast", "stop"])
        .status()
        .await
        .step_ctx(Step::Systemd, "failed to run pg_ctl stop")?;

    if !status.success() {
        return Err(InstallError::StepFailed {
            step: Step::Systemd,
            message: "pg_ctl stop failed".to_string(),
        });
    }
    Ok(())
}

/// Initialize (idempotently) and start a user-owned `PostgreSQL` instance.
async fn setup_postgres(pgdata: &Path) -> crate::Result<()> {
    crate::steps::ensure_tool(
        "initdb",
        "install PostgreSQL via your system package manager first",
        Step::Postgres,
    )
    .await?;

    tokio::fs::create_dir_all(pgdata).await?;

    // A populated data directory means a previous run (or install) already
    // initialized the cluster; initdb would refuse to run again.
    if !pgdata.join("PG_VERSION").exists() {
        let status = tokio::process::Command::new("initdb")
            .arg("-D")
            .arg(pgdata)
            .status()
            .await
            .step_ctx(Step::Postgres, "initdb failed")?;

        if !status.success() {
            return Err(InstallError::StepFailed {
                step: Step::Postgres,
                message: "initdb failed".to_string(),
            });
        }
    }

    if !is_running(pgdata).await {
        let log_path = log_path(pgdata);
        let status = tokio::process::Command::new("pg_ctl")
            .args(pg_ctl_start_args(pgdata))
            .status()
            .await
            .step_ctx(Step::Postgres, "pg_ctl start failed")?;

        if !status.success() {
            return Err(InstallError::StepFailed {
                step: Step::Postgres,
                message: format!(
                    "pg_ctl start failed (see {}) - is another PostgreSQL instance already using the default port?",
                    log_path.display()
                ),
            });
        }
    }

    Ok(())
}
