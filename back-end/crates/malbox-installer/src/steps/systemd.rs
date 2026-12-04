use crate::error::{InstallError, Step, StepCtx};
use crate::progress::ProgressObserver;
#[cfg(test)]
use crate::steps::opensearch::Mmap;
use crate::steps::opensearch::{self, NativeOpenSearch, OpenSearchContainer};
use crate::steps::postgres::PostgresContainer;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DAEMON_UNIT: &str = "malbox.service";
const POSTGRES_UNIT: &str = "malbox-postgres.service";
/// systemd user unit running the managed `OpenSearch` instance.
pub const OPENSEARCH_UNIT: &str = "malbox-opensearch.service";

/// Managed `OpenSearch` unit, one variant per runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenSearchUnit {
    /// Runs the managed container.
    Container(OpenSearchContainer),
    /// Runs the natively installed tarball.
    Native(NativeOpenSearch),
}

/// Managed `PostgreSQL` unit, one variant per runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PostgresUnit {
    /// Runs the distro `postgres` binary on the installer's cluster.
    Native {
        /// Cluster data directory.
        pgdata: PathBuf,
    },
    /// Runs the managed container.
    Container(PostgresContainer),
}

/// Quotes a unit command-line word when it contains whitespace.
fn unit_word(arg: &str) -> String {
    if arg.contains(char::is_whitespace) {
        format!("\"{arg}\"")
    } else {
        arg.to_string()
    }
}

fn unit_args(args: &[String]) -> String {
    args.iter()
        .map(|a| unit_word(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn opensearch_container_unit(engine_bin: &Path, os: &OpenSearchContainer) -> String {
    format!(
        r#"[Unit]
Description=Malbox Managed OpenSearch
After=network.target

[Service]
Type=simple
ExecStartPre=-"{engine}" rm -f {name}
ExecStart="{engine}" run --rm --name {name} {args}
ExecStop="{engine}" stop {name}
Restart=on-failure
RestartSec=10
TimeoutStartSec=300

[Install]
WantedBy=default.target
"#,
        engine = engine_bin.display(),
        name = os.name,
        args = unit_args(&os.run_args()),
    )
}

fn opensearch_native_unit(os: &NativeOpenSearch) -> String {
    format!(
        r#"[Unit]
Description=Malbox Managed OpenSearch
After=network.target

[Service]
Type=simple
Environment="OPENSEARCH_JAVA_OPTS={java_opts}"
ExecStart="{bin}"
Restart=on-failure
RestartSec=10
TimeoutStartSec=300
LimitNOFILE=65535

[Install]
WantedBy=default.target
"#,
        java_opts = super::opensearch::OPENSEARCH_JAVA_OPTS,
        bin = os.bin().display(),
    )
}

fn unit_dir() -> crate::Result<PathBuf> {
    Ok(crate::xdg_dir(dirs::config_dir(), ".config")?
        .join("systemd")
        .join("user"))
}

/// Writes, enables, and (re)starts the managed `OpenSearch` user unit,
/// first stopping a session instance of the same runtime (handover).
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when the engine is not on `PATH`, a
/// session instance cannot be stopped, `systemctl` fails, another server
/// holds the port, or the instance does not become healthy in time, and
/// [`InstallError::Io`] when the unit file cannot be written.
pub async fn install_opensearch_unit(unit: &OpenSearchUnit) -> crate::Result<()> {
    let content = match unit {
        OpenSearchUnit::Container(os) => opensearch_container_unit(&resolve_bin(&os.engine)?, os),
        OpenSearchUnit::Native(os) => opensearch_native_unit(os),
    };
    let dir = unit_dir()?;
    tokio::fs::create_dir_all(&dir).await?;
    tokio::fs::write(dir.join(OPENSEARCH_UNIT), content).await?;
    run_systemctl(&["--user", "daemon-reload"]).await?;
    run_systemctl(&["--user", "enable", OPENSEARCH_UNIT]).await?;
    restart_opensearch_unit(unit).await
}

/// Restarts the managed `OpenSearch` unit (picks up a rewritten unit or
/// config), stopping a session instance of the same runtime, and waits for
/// health. The unit is `Type=simple`, so a successful `systemctl` alone does
/// not mean the instance came up.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when a session instance cannot be
/// stopped, `systemctl` fails, another server holds the port, or the
/// instance does not become healthy in time.
pub async fn restart_opensearch_unit(unit: &OpenSearchUnit) -> crate::Result<()> {
    // Stop, not restart: with our own instances down, a listener on the port
    // is a foreign server that would make the unit crash-loop.
    run_systemctl(&["--user", "stop", OPENSEARCH_UNIT]).await?;
    let (port, url) = match unit {
        OpenSearchUnit::Container(os) => {
            os.remove().await;
            (os.host_port, os.url())
        }
        OpenSearchUnit::Native(os) => {
            os.stop_session().await?;
            (os.http_port, os.url())
        }
    };
    if super::container::port_in_use(port).await {
        return Err(opensearch::port_conflict(port));
    }
    run_systemctl(&["--user", "start", OPENSEARCH_UNIT]).await?;
    opensearch::wait_healthy(&url, opensearch::START_TIMEOUT, "OpenSearch").await
}

/// Stops, disables, and deletes the managed `OpenSearch` unit. Data is kept.
///
/// # Errors
///
/// Returns [`InstallError::Io`] when the unit file cannot be removed and
/// [`InstallError::StepFailed`] when `systemctl daemon-reload` fails.
pub async fn remove_opensearch_unit() -> crate::Result<()> {
    let _ = stop_service(OPENSEARCH_UNIT).await;
    let _ = run_systemctl(&["--user", "disable", OPENSEARCH_UNIT]).await;
    match tokio::fs::remove_file(unit_dir()?.join(OPENSEARCH_UNIT)).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    run_systemctl(&["--user", "daemon-reload"]).await
}

/// Whether the systemd step should install units or only report itself as skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnitInstall {
    /// Write, reload, and enable the user units.
    Install,
    /// Leave systemd untouched.
    Skip,
}

impl From<bool> for UnitInstall {
    fn from(enabled: bool) -> Self {
        if enabled { Self::Install } else { Self::Skip }
    }
}

/// Renders the daemon unit; `postgres` is set when the installer manages `PostgreSQL`.
fn daemon_unit(daemon_path: &Path, config_path: &Path, postgres: Option<&PostgresUnit>) -> String {
    // NOTE: a user unit cannot order against system units, so there is no
    // point referencing the distro's postgresql.service here. When the
    // installer manages its own instance we depend on that unit instead.
    let (after, wants) = if postgres.is_some() {
        (
            format!("network.target {POSTGRES_UNIT}"),
            format!("Wants={POSTGRES_UNIT}\n"),
        )
    } else {
        ("network.target".to_string(), String::new())
    };

    format!(
        r#"[Unit]
Description=Malbox Analysis Daemon
After={after}
{wants}
[Service]
Type=simple
ExecStart="{daemon}"
Restart=on-failure
RestartSec=5
Environment="MALBOX_CONFIG={config}"

[Install]
WantedBy=default.target
"#,
        daemon = daemon_path.display(),
        config = config_path.display(),
    )
}

fn postgres_native_unit(postgres_bin: &Path, pgdata: &Path) -> String {
    format!(
        r#"[Unit]
Description=Malbox Managed PostgreSQL
After=network.target

[Service]
Type=simple
ExecStart="{postgres}" -D "{pgdata}" -k {socket_dir}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
"#,
        postgres = postgres_bin.display(),
        pgdata = pgdata.display(),
        socket_dir = super::postgres::SOCKET_DIR,
    )
}

fn postgres_container_unit(engine_bin: &Path, pg: &PostgresContainer) -> String {
    format!(
        r#"[Unit]
Description=Malbox Managed PostgreSQL
After=network.target

[Service]
Type=simple
ExecStartPre=-"{engine}" rm -f {name}
ExecStart="{engine}" run --rm --name {name} {args}
ExecStop="{engine}" stop {name}
Restart=on-failure
RestartSec=5
TimeoutStartSec=120

[Install]
WantedBy=default.target
"#,
        engine = engine_bin.display(),
        name = pg.name,
        args = unit_args(&pg.run_args()),
    )
}

/// Writes, enables, and starts the managed `PostgreSQL` unit, handing a
/// running session instance over to it, and waits until it accepts
/// connections.
async fn install_postgres_unit(unit_dir: &Path, unit: &PostgresUnit) -> crate::Result<()> {
    match unit {
        PostgresUnit::Native { pgdata } => {
            let postgres_bin = resolve_bin("postgres")?;
            tokio::fs::write(
                unit_dir.join(POSTGRES_UNIT),
                postgres_native_unit(&postgres_bin, pgdata),
            )
            .await?;
            run_systemctl(&["--user", "daemon-reload"]).await?;
            run_systemctl(&["--user", "enable", POSTGRES_UNIT]).await?;

            if super::postgres::is_running(pgdata).await {
                super::postgres::stop_instance(pgdata).await?;
            }
            run_systemctl(&["--user", "start", POSTGRES_UNIT]).await
        }
        PostgresUnit::Container(pg) => {
            let engine_bin = resolve_bin(&pg.engine)?;
            tokio::fs::write(
                unit_dir.join(POSTGRES_UNIT),
                postgres_container_unit(&engine_bin, pg),
            )
            .await?;
            run_systemctl(&["--user", "daemon-reload"]).await?;
            run_systemctl(&["--user", "enable", POSTGRES_UNIT]).await?;
            pg.ensure_port_available(Step::Systemd).await?;
            run_systemctl(&["--user", "restart", POSTGRES_UNIT]).await?;
            pg.wait_ready(Duration::from_mins(1), Step::Systemd).await
        }
    }
}

/// Installs and enables the malbox user unit plus the units of the managed
/// `PostgreSQL` and `OpenSearch` instances that are given.
///
/// Returns the daemon unit name, or `None` when `mode` is [`UnitInstall::Skip`].
///
/// # Errors
///
/// Returns [`InstallError::Environment`] when the home directory is unknown,
/// [`InstallError::Io`] when unit files cannot be written, and
/// [`InstallError::StepFailed`] when a required binary or `systemctl` fails.
pub async fn execute(
    mode: UnitInstall,
    daemon_path: &Path,
    config_path: &Path,
    postgres: Option<&PostgresUnit>,
    opensearch: Option<&OpenSearchUnit>,
    observer: &dyn ProgressObserver,
) -> crate::Result<Option<String>> {
    observer.step_started("Configuring systemd user services");

    if mode == UnitInstall::Skip {
        observer.step_completed("Configuring systemd user services", "skipped");
        return Ok(None);
    }

    let unit_dir = unit_dir()?;
    tokio::fs::create_dir_all(&unit_dir).await?;

    if let Some(postgres) = postgres {
        observer.build_output("Setting up managed PostgreSQL service");
        install_postgres_unit(&unit_dir, postgres).await?;
    }

    if let Some(opensearch) = opensearch {
        observer.build_output("Setting up managed OpenSearch service");
        install_opensearch_unit(opensearch).await?;
    }

    observer.build_output("Installing malbox.service");
    let unit_content = daemon_unit(daemon_path, config_path, postgres);
    tokio::fs::write(unit_dir.join(DAEMON_UNIT), unit_content).await?;

    observer.build_output("Reloading systemd daemon");
    run_systemctl(&["--user", "daemon-reload"]).await?;

    observer.build_output("Enabling malbox service");
    run_systemctl(&["--user", "enable", DAEMON_UNIT]).await?;

    observer.step_completed("Configuring systemd user services", "");
    Ok(Some(DAEMON_UNIT.to_string()))
}

/// Stops the given systemd user unit.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when `systemctl` cannot run or reports failure.
pub async fn stop_service(unit: &str) -> crate::Result<()> {
    run_systemctl(&["--user", "stop", unit]).await
}

/// Starts the given systemd user unit.
///
/// # Errors
///
/// Returns [`InstallError::StepFailed`] when `systemctl` cannot run or reports failure.
pub async fn start_service(unit: &str) -> crate::Result<()> {
    run_systemctl(&["--user", "start", unit]).await
}

/// Resolve a tool to an absolute path - systemd requires absolute
/// `ExecStart=` paths.
fn resolve_bin(name: &str) -> crate::Result<PathBuf> {
    super::container::find_executable(name).ok_or_else(|| InstallError::StepFailed {
        step: Step::Systemd,
        message: format!("could not find `{name}` on PATH"),
    })
}

async fn run_systemctl(args: &[&str]) -> crate::Result<()> {
    run_systemctl_for(Step::Systemd, args).await
}

/// Runs `systemctl args…`, attributing failures to `step`.
pub(crate) async fn run_systemctl_for(step: Step, args: &[&str]) -> crate::Result<()> {
    let status = tokio::process::Command::new("systemctl")
        .args(args)
        .status()
        .await
        .step_ctx(step, &format!("systemctl {} failed", args.join(" ")))?;

    if !status.success() {
        return Err(InstallError::StepFailed {
            step,
            message: format!("systemctl {} exited with non-zero status", args.join(" ")),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opensearch_container_unit_with_mmap() {
        let unit = opensearch_container_unit(
            Path::new("/usr/bin/podman"),
            &OpenSearchContainer::managed("podman", Mmap::Allowed),
        );
        assert!(unit.contains(
            "ExecStart=\"/usr/bin/podman\" run --rm --name malbox-opensearch -p 127.0.0.1:9200:9200 -e discovery.type=single-node -e DISABLE_SECURITY_PLUGIN=true -e DISABLE_INSTALL_DEMO_CONFIG=true -e \"OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g\" -v"
        ));
        assert!(unit.contains(
            "-Xmx1g\" -v malbox-opensearch-data:/usr/share/opensearch/data docker.io/opensearchproject/opensearch:3.10.1\n"
        ));
        assert!(unit.contains("ExecStartPre=-\"/usr/bin/podman\" rm -f malbox-opensearch\n"));
        assert!(!unit.contains("allow_mmap"));
    }

    #[test]
    fn opensearch_container_unit_without_mmap() {
        let unit = opensearch_container_unit(
            Path::new("/usr/bin/docker"),
            &OpenSearchContainer::managed("docker", Mmap::Disabled),
        );
        assert!(unit.contains("-Xmx1g\" -e node.store.allow_mmap=false -v malbox-opensearch-data"));
        assert!(unit.contains("ExecStop=\"/usr/bin/docker\" stop malbox-opensearch"));
    }

    #[test]
    fn opensearch_native_unit_runs_tarball() {
        let unit = opensearch_native_unit(&NativeOpenSearch::managed(Path::new(
            "/home/u/.local/share/malbox",
        )));
        assert!(unit.contains("Environment=\"OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g\"\n"));
        assert!(unit.contains(
            "ExecStart=\"/home/u/.local/share/malbox/opensearch/opensearch-3.10.1/bin/opensearch\"\n"
        ));
        assert!(unit.contains(
            "Restart=on-failure\nRestartSec=10\nTimeoutStartSec=300\nLimitNOFILE=65535\n"
        ));
    }

    fn container_pg() -> PostgresContainer {
        PostgresContainer {
            engine: "podman".to_string(),
            name: "malbox-postgres".to_string(),
            volume: "malbox-postgres-data".to_string(),
            host_port: 5432,
            user: "alice".to_string(),
        }
    }

    #[test]
    fn postgres_container_unit_runs_image() {
        let unit = postgres_container_unit(Path::new("/usr/bin/podman"), &container_pg());
        assert!(unit.contains("ExecStartPre=-\"/usr/bin/podman\" rm -f malbox-postgres\n"));
        assert!(unit.contains(
            "ExecStart=\"/usr/bin/podman\" run --rm --name malbox-postgres -p 127.0.0.1:5432:5432 -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_USER=alice -e POSTGRES_DB=malbox -v malbox-postgres-data:/var/lib/postgresql/data docker.io/library/postgres:16\n"
        ));
        assert!(unit.contains("ExecStop=\"/usr/bin/podman\" stop malbox-postgres\n"));
        assert!(unit.contains("Restart=on-failure\nRestartSec=5\nTimeoutStartSec=120\n"));
    }

    #[test]
    fn daemon_unit_wants_managed_postgres_for_either_runtime() {
        let container = PostgresUnit::Container(container_pg());
        let unit = daemon_unit(
            Path::new("/bin/malboxd"),
            Path::new("/c/malbox.toml"),
            Some(&container),
        );
        assert!(unit.contains(
            "After=network.target malbox-postgres.service\nWants=malbox-postgres.service\n"
        ));

        let native = PostgresUnit::Native {
            pgdata: PathBuf::from("/d/pgdata"),
        };
        let unit = daemon_unit(
            Path::new("/bin/malboxd"),
            Path::new("/c/malbox.toml"),
            Some(&native),
        );
        assert!(unit.contains("Wants=malbox-postgres.service\n"));

        let unit = daemon_unit(Path::new("/bin/malboxd"), Path::new("/c/malbox.toml"), None);
        assert!(!unit.contains("malbox-postgres"));
    }
}
