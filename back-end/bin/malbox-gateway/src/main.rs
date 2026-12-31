//! `malbox-gateway`: the privileged network side of Malbox detonations.

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use malbox_gateway::session::{Gateway, Settings};
use malbox_gateway::{cmd, dns_relay, service::Service};
use malbox_gateway_api::proto::gateway_server::GatewayServer;
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio_stream::wrappers::UnixListenerStream;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// How often lost host rules are restored and forgotten sessions closed.
const MAINTENANCE: Duration = Duration::from_secs(5);

/// Connects detonated machines to network simulators and live exits.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the malbox daemon on a Unix socket
    Serve(Serve),
    /// Forward DNS queries from UDP to a server over TCP
    DnsRelay {
        /// Address to receive queries on
        #[arg(long)]
        listen: SocketAddr,
        /// DNS server to ask over TCP
        #[arg(long)]
        upstream: SocketAddr,
    },
}

#[derive(clap::Args)]
struct Serve {
    /// Unix socket to listen on
    #[arg(long, default_value = "/run/malbox-gateway/gateway.sock")]
    socket: PathBuf,
    /// Group that may use the socket (default: only root)
    #[arg(long, env = "MALBOX_GATEWAY_SOCKET_GID")]
    socket_gid: Option<u32>,
    /// Tunnels, credentials, simulator settings and own simulator definitions
    #[arg(long, default_value = "/etc/malbox/gateway")]
    config_dir: PathBuf,
    /// Session files and the interfaces to block after a restart
    #[arg(long, default_value = "/var/lib/malbox-gateway")]
    state_dir: PathBuf,
    /// Stock simulator definitions
    #[arg(long, default_value = "/usr/share/malbox-gateway/backends")]
    backends_dir: PathBuf,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    match Cli::parse().command {
        Command::Serve(args) => serve(args).await,
        Command::DnsRelay { listen, upstream } => Ok(dns_relay::run(listen, upstream).await?),
    }
}

/// Effective capabilities as in `/proc/self/status`.
fn effective_capabilities() -> std::io::Result<u64> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
        .ok_or_else(|| std::io::Error::other("no CapEff in /proc/self/status"))
}

fn check_privileges() -> Result<(), Error> {
    const NET_ADMIN: u32 = 12;
    const SYS_ADMIN: u32 = 21;
    let capabilities = effective_capabilities()?;
    let has = |bit: u32| capabilities & (1 << bit) != 0;
    if nix::unistd::geteuid().is_root() && has(NET_ADMIN) && has(SYS_ADMIN) {
        Ok(())
    } else {
        Err("malbox-gateway must run as root with CAP_NET_ADMIN and CAP_SYS_ADMIN".into())
    }
}

/// Container engines mount `/proc/sys` read-only.
async fn make_sysctls_writable() -> Result<(), Error> {
    let mounts = tokio::fs::read_to_string("/proc/self/mounts").await?;
    let read_only = mounts.lines().any(|line| {
        let mut fields = line.split_whitespace().skip(1);
        fields.next() == Some("/proc/sys")
            && fields
                .nth(1)
                .is_some_and(|options| options.split(',').any(|o| o == "ro"))
    });
    if read_only {
        cmd::words("mount -o remount,bind,rw /proc/sys").await?;
    }
    Ok(())
}

/// Listen on `path`, replacing the socket of a previous run.
fn listen(path: &Path, gid: Option<u32>) -> std::io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = UnixListener::bind(path)?;
    // No one else can connect between the two calls: changing the group
    // first would open the socket with the umask's mode.
    let mode = if gid.is_some() { 0o660 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    if let Some(gid) = gid {
        std::os::unix::fs::chown(path, None, Some(gid))?;
    }
    Ok(listener)
}

async fn serve(args: Serve) -> Result<(), Error> {
    check_privileges()?;
    make_sysctls_writable().await?;
    let gateway = Arc::new(
        Gateway::start(Settings {
            config_dir: args.config_dir,
            state_dir: args.state_dir,
            backends_dir: args.backends_dir,
        })
        .await?,
    );
    let listener = listen(&args.socket, args.socket_gid)?;
    info!(socket = %args.socket.display(), "gateway ready");

    let maintenance = {
        let gateway = Arc::clone(&gateway);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(MAINTENANCE);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                gateway.maintain().await;
            }
        })
    };
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let server = tonic::transport::Server::builder()
        .add_service(GatewayServer::new(Service::new(Arc::clone(&gateway))))
        .serve_with_incoming(UnixListenerStream::new(listener));
    // Calls in progress are cut off: their guests are blocked from here on.
    let result = tokio::select! {
        result = server => result.map_err(Error::from),
        _ = terminate.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
    };
    maintenance.abort();
    info!("stopping; guests stay blocked");
    gateway.shutdown().await;
    if let Err(e) = std::fs::remove_file(&args.socket) {
        warn!(error = %e, "cannot remove the socket");
    }
    result
}
