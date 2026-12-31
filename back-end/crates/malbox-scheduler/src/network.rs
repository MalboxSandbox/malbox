//! Network side of a detonation: its route, the machine's link, its session at
//! the gateway, and what the report says about them.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::Arc;

use async_trait::async_trait;
use malbox_config::{GatewayConfig, NetworkConfig, Route, RouteConfig};
use malbox_database::outcome::ErrorCode;
use malbox_database::repositories::machinery::Machine as DbMachine;
use malbox_database::repositories::snapshots::MachineSnapshot;
use malbox_gateway_api::proto::{self, OpenRequest, open_request::Target};
use malbox_gateway_api::{ClosedSession, GatewayClient, GatewayError, SessionFile};
use malbox_guest::pki::NetworkCa;
use malbox_machinery::{ControlChannel, Exposure, LinkInfo, LinkMode};
use malbox_plugin_core::artifact::{ArtifactMeta, ArtifactRelation};
use malbox_plugin_core::report::{Gap, GapCode};
use malbox_plugin_manager::manager::handle::{OutputFormat, PluginOutput};
use malbox_resources::{AddressObserver, MachinePool, ResourceError};
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use crate::runner::{JobRunError, PCAP_HEADER_BYTES, pcap_output};
use crate::session::timeline::{LifecycleSummary, Timeline};

/// How long after its detonation's time limit the gateway keeps a session the
/// daemon did not close, in seconds.
const SESSION_SLACK_SECS: u64 = 3600;

/// How a route connects the machine.
fn link_of(route: Route<'_>) -> LinkMode {
    match route {
        Route::Drop => LinkMode::Closed,
        Route::Open => LinkMode::Open,
        Route::Gateway(_) => LinkMode::Gateway,
    }
}

/// The configured routes and the gateway behind them.
#[derive(Debug, Clone)]
pub(crate) struct Network {
    config: Arc<NetworkConfig>,
    gateway: Option<(GatewayConfig, GatewayClient)>,
    ca: Option<Arc<NetworkCa>>,
}

/// A detonation about to boot.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Boot<'a> {
    pub(crate) route: &'a str,
    pub(crate) machine: &'a DbMachine,
    /// The snapshot the machine is restored to.
    pub(crate) snapshot: &'a MachineSnapshot,
    /// Whether the guest agent only listens on the provisioning address.
    pub(crate) bind: malbox_guest::profile::Bind,
    /// Port that answers once the guest is up.
    pub(crate) port: u16,
    pub(crate) timeout_secs: u64,
}

/// Why a machine did not boot.
#[derive(Debug)]
pub(crate) enum BootError {
    /// The machine is fine and can go back to the pool.
    Failed(JobRunError),
    /// The machine cannot be used any more, and why.
    MachineLost(String),
}

fn failed(code: ErrorCode, message: impl Into<String>) -> BootError {
    BootError::Failed(JobRunError::failed(code, message))
}

/// A gateway failure: a wrong configuration, or something a retry may cure.
fn gateway_failure(error: &GatewayError) -> JobRunError {
    let code = if error.is_misconfiguration() {
        ErrorCode::Configuration
    } else {
        ErrorCode::Unavailable
    };
    JobRunError::failed(code, error.to_string())
}

impl Network {
    pub(crate) fn new(config: &Arc<NetworkConfig>, ca: Option<Arc<NetworkCa>>) -> Self {
        Self {
            config: Arc::clone(config),
            gateway: config
                .gateway
                .clone()
                .map(|gateway| (GatewayClient::new(&gateway.socket), gateway))
                .map(|(client, gateway)| (gateway, client)),
            ca,
        }
    }

    /// Drop the gateway sessions a previous daemon run left.
    pub(crate) async fn reset(&self) {
        if let Some((_, client)) = &self.gateway
            && let Err(e) = client.reset().await
        {
            warn!(error = %e, "the network gateway is not available yet; its routes fail until it is");
        }
    }

    /// Boot a machine connected as its route wants, on the open link, or
    /// blocked before its first instruction. At most `slots` machines boot at
    /// once.
    pub(crate) async fn boot(
        &self,
        pool: &MachinePool,
        slots: &Semaphore,
        boot: Boot<'_>,
    ) -> Result<(DbMachine, Connection), BootError> {
        let Boot {
            route: name,
            machine,
            snapshot,
            ..
        } = boot;
        // The configuration may have lost the route since it was planned.
        let route = self.config.route(name).ok_or_else(|| {
            failed(
                ErrorCode::Configuration,
                format!("network route '{name}' is no longer configured"),
            )
        })?;
        let mode = link_of(route);
        if mode != LinkMode::Open && boot.bind == malbox_guest::profile::Bind::MachineIp {
            return Err(failed(
                ErrorCode::SnapshotInvalid,
                format!(
                    "snapshot {} binds its guest plugins to the provisioning address; provision \
                     it with a guest profile whose agent bind is \"any\"",
                    snapshot.name
                ),
            ));
        }
        let mut link = pool
            .prepare_link(machine, snapshot, mode)
            .await
            .map_err(|e| link_failure(name, "machine network setup failed", &e))?;
        let mut report = NetworkReport::new(name, route);
        let session = match route {
            Route::Open => None,
            Route::Drop => {
                self.guard_closed(&mut link).await;
                None
            }
            Route::Gateway(route) => {
                let ttl = boot.timeout_secs.saturating_add(SESSION_SLACK_SECS);
                let request = OpenRequest {
                    route: name.to_string(),
                    capture: pool.packet_capture().is_none(),
                    ttl_secs: u32::try_from(ttl).unwrap_or(u32::MAX),
                    target: Some(self.target(route)),
                    ..OpenRequest::default()
                };
                let (session, opened) = self
                    .open_session(request, &link)
                    .await
                    .map_err(BootError::Failed)?;
                report.exit_ip = Some(opened.exit_ip).filter(|ip| !ip.is_empty());
                report.notes = opened.notes;
                Some(session)
            }
        };
        report.exposures.clone_from(&link.exposures);

        let _slot = slots
            .acquire()
            .await
            .map_err(|e| failed(ErrorCode::Internal, format!("machine boot limit: {e}")))?;
        let observer = session.as_ref().map(|s| -> &dyn AddressObserver { s });
        // The boot may have given the machine another address.
        match pool
            .start_and_wait(machine, boot.port, &link, observer)
            .await
        {
            Ok(machine) => Ok((machine, Connection { report, session })),
            Err(e) => Err(link_failure(name, "machine failed to start", &e)),
        }
    }

    /// Have the gateway block what the provider's closed link leaves open to
    /// the host. The link is closed without it, so failing is no error.
    async fn guard_closed(&self, link: &mut LinkInfo) {
        let (Some((_, client)), Some(interface)) = (&self.gateway, &link.interface) else {
            return;
        };
        match client.guard(vec![interface.clone()]).await {
            Ok(()) => link.exposures.retain(|e| *e != Exposure::Host),
            Err(e) => debug!(error = %e, "the network gateway does not guard the closed link"),
        }
    }

    /// Block the link's interface, then open the session of `request` with
    /// the configured limits.
    async fn open_session(
        &self,
        request: OpenRequest,
        link: &LinkInfo,
    ) -> Result<(GatewaySession, proto::OpenResponse), JobRunError> {
        let configuration = |message: &str| JobRunError::failed(ErrorCode::Configuration, message);
        let (config, client) = self
            .gateway
            .as_ref()
            .ok_or_else(|| configuration("no [network.gateway] is configured"))?;
        let interface = link.interface.clone().ok_or_else(|| {
            configuration("the provider names no host interface for gateway traffic")
        })?;
        client
            .guard(vec![interface.clone()])
            .await
            .map_err(|e| gateway_failure(&e))?;
        let opened = client
            .open(OpenRequest {
                limits: Some(proto::Limits {
                    blocked_ports: config
                        .blocked_ports
                        .iter()
                        .copied()
                        .map(u32::from)
                        .collect(),
                    max_upload_mb: config.max_upload_mb,
                    max_connections_per_sec: config.max_connections_per_sec,
                }),
                exit_ip_url: config.exit_ip_url.clone(),
                ..request
            })
            .await
            .map_err(|e| gateway_failure(&e))?;
        let session = GatewaySession {
            client: client.clone(),
            id: Some(opened.session.clone()),
            interface,
        };
        Ok((session, opened))
    }

    /// What the gateway opens for `route`.
    fn target(&self, route: &RouteConfig) -> Target {
        let pem = |part: fn(&NetworkCa) -> &str| {
            self.ca.as_deref().map(part).unwrap_or_default().to_string()
        };
        match route.clone() {
            RouteConfig::Simulator {
                backend,
                config,
                dns_response,
            } => Target::Simulator(proto::Simulator {
                backend,
                config: config.unwrap_or_default(),
                dns_response,
                ca_cert_pem: pem(NetworkCa::cert_pem),
                ca_key_pem: pem(NetworkCa::key_pem),
            }),
            RouteConfig::External { address } => Target::External(proto::External { address }),
            RouteConfig::WireGuard { config, .. } => Target::Wireguard(proto::WireGuard { config }),
            RouteConfig::Socks5 {
                address,
                credentials,
                dns,
                ..
            } => Target::Socks5(proto::Socks5 {
                address,
                credentials: credentials.unwrap_or_default(),
                dns,
            }),
            RouteConfig::Tor {} => Target::Tor(proto::Tor {}),
        }
    }
}

/// A link the provider cannot give and a gateway that cannot attach the guest
/// say nothing about the machine; any other failure does.
fn link_failure(route: &str, what: &str, error: &ResourceError) -> BootError {
    match error {
        ResourceError::LinkUnsupported { .. } => failed(
            ErrorCode::Configuration,
            format!("network route '{route}' cannot be used: {error}"),
        ),
        ResourceError::Link(source) if let Some(e) = source.downcast_ref::<GatewayError>() => {
            BootError::Failed(gateway_failure(e))
        }
        error => BootError::MachineLost(format!("{what}: {error}")),
    }
}

/// A session at the gateway, closed at the latest when this is dropped.
#[derive(Debug)]
struct GatewaySession {
    client: GatewayClient,
    /// `None` once closed.
    id: Option<String>,
    interface: String,
}

impl GatewaySession {
    async fn close(mut self) -> Result<ClosedSession, GatewayError> {
        // Taken only when the call is over: a cancelled one is repeated.
        let id = self.id.clone().unwrap_or_default();
        let result = self.client.close(id).await;
        self.id = None;
        result
    }
}

impl Drop for GatewaySession {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        let client = self.client.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if let Err(e) = client.close(id).await {
                    warn!(error = %e, "cannot close a gateway session; it expires by itself");
                }
            });
        }
    }
}

#[async_trait]
impl AddressObserver for GatewaySession {
    async fn address(&self, ip: IpAddr) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let session = self.id.clone().unwrap_or_default();
        self.client
            .attach(session, ip.to_string(), self.interface.clone())
            .await?;
        Ok(())
    }
}

/// The network connection of a booted machine.
#[derive(Debug)]
pub(crate) struct Connection {
    report: NetworkReport,
    session: Option<GatewaySession>,
}

impl Connection {
    /// End the gateway session, if there is one, and collect what it
    /// recorded.
    pub(crate) async fn finish(self) -> NetworkReport {
        let mut report = self.report;
        if let Some(session) = self.session {
            match session.close().await {
                Ok(closed) => report.collect(closed),
                Err(e) => report.gaps.push(route_failed(&e.to_string())),
            }
        }
        report
    }
}

fn route_failed(why: &str) -> Gap {
    Gap::new(
        GapCode::ToolFailed,
        format!("The network route failed: {why}"),
    )
}

/// How a detonation was connected and what the gateway recorded of it.
#[derive(Debug)]
pub(crate) struct NetworkReport {
    at: OffsetDateTime,
    route: String,
    link: LinkMode,
    country: Option<String>,
    exit_ip: Option<String>,
    exposures: Vec<Exposure>,
    notes: Vec<String>,
    /// The simulator's files and the gateway's capture.
    pub(crate) outputs: Vec<PluginOutput>,
    /// What is missing from them.
    pub(crate) gaps: Vec<Gap>,
}

impl NetworkReport {
    pub(crate) fn new(name: &str, route: Route<'_>) -> Self {
        Self {
            at: OffsetDateTime::now_utc(),
            route: name.to_string(),
            link: link_of(route),
            country: match route {
                Route::Gateway(route) => route.country().map(str::to_string),
                Route::Drop | Route::Open => None,
            },
            exit_ip: None,
            exposures: Vec::new(),
            notes: Vec::new(),
            outputs: Vec::new(),
            gaps: Vec::new(),
        }
    }

    fn collect(&mut self, closed: ClosedSession) {
        self.notes.extend(closed.notes);
        self.gaps
            .extend(closed.backend_error.as_deref().map(route_failed));
        for file in closed.files {
            let SessionFile {
                name,
                data,
                truncated,
                pcap,
                ..
            } = file;
            if truncated {
                self.gaps.push(Gap::new(
                    GapCode::SizeLimit,
                    format!("{name} of the network gateway was cut at its size limit"),
                ));
            }
            if !pcap {
                self.outputs.push(file_output(&name, data));
            } else if u64::try_from(data.len()).is_ok_and(|len| len > PCAP_HEADER_BYTES) {
                self.outputs.push(pcap_output(data));
            }
        }
    }

    /// The route as the lifecycle report names it.
    fn summary(&self) -> String {
        let Self { route, .. } = self;
        match (&self.country, &self.exit_ip) {
            (None, None) => route.clone(),
            (Some(country), None) => format!("{route} ({country})"),
            (None, Some(ip)) => format!("{route}, exit {ip}"),
            (Some(country), Some(ip)) => format!("{route} ({country}), exit {ip}"),
        }
    }

    /// Add the route to the lifecycle facts and timeline.
    pub(crate) fn describe(&self, summary: &mut LifecycleSummary, timeline: &mut Timeline) {
        summary.network = Some(self.summary());
        let mut entries = vec![format!("route {}, link {}", self.route, self.link)];
        entries.extend(self.exposures.iter().map(|exposure| match exposure {
            Exposure::Host => "the guest can reach services on the host".to_string(),
            Exposure::Peers => "the guest can reach other running machines".to_string(),
            other => format!("the guest is exposed to {other:?}"),
        }));
        entries.extend(self.notes.iter().cloned());
        for entry in entries {
            timeline.push_at(self.at, "network", entry);
        }
    }
}

/// A file the simulator wrote, kept but not analysed.
fn file_output(name: &str, data: Vec<u8>) -> PluginOutput {
    PluginOutput {
        result_name: format!("gateway/{name}"),
        data,
        format: OutputFormat::Bytes,
        artifact: Some(ArtifactMeta {
            relation: ArtifactRelation::Output,
            analyze: false,
            allow_dynamic_recursion: false,
        }),
        log: false,
    }
}

/// Log the default route, and every route in use the provider cannot connect
/// machines for: their detonations will fail.
pub(crate) async fn check_routes<'a>(
    network: &'a NetworkConfig,
    profile_routes: impl IntoIterator<Item = &'a str>,
    pool: &MachinePool,
) {
    info!(route = %network.default_route, "default network route of detonations");
    let supported = match pool.network_control() {
        None => vec![LinkMode::Open],
        Some(control) => match control.supported_links().await {
            Ok(links) => links,
            Err(e) => {
                warn!(error = %e, "cannot tell which network routes the provider supports");
                return;
            }
        },
    };
    let mut used: BTreeSet<&str> = network.routes.keys().map(String::as_str).collect();
    used.insert(&network.default_route);
    used.extend(profile_routes);
    for name in used {
        let Some(link) = network.route(name).map(link_of) else {
            continue;
        };
        if !supported.contains(&link) {
            warn!(route = name, %link, "the machine provider does not support this network route's link; detonations on it will fail");
        }
    }
}

/// The daemon's own connections to the guest at `guest` on `ports`.
pub(crate) fn control_channel(guest: IpAddr, ports: Vec<u16>) -> ControlChannel {
    match local_address(guest) {
        Ok(host) => ControlChannel { host, ports },
        Err(e) => {
            // Without a route the capture has nothing of ours to leave out.
            debug!(%guest, error = %e, "cannot tell the address the daemon reaches the guest from");
            ControlChannel {
                host: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                ports: Vec::new(),
            }
        }
    }
}

/// The local address packets to `remote` leave from. Connecting a UDP socket
/// only looks up the route; nothing is sent.
fn local_address(remote: IpAddr) -> std::io::Result<IpAddr> {
    /// Any port will do ("discard").
    const PORT: u16 = 9;
    let any: IpAddr = match remote {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0))?;
    socket.connect((remote, PORT))?;
    Ok(socket.local_addr()?.ip())
}
#[cfg(test)]
mod tests {
    use super::*;
    use malbox_database::PgPool;
    use malbox_database::repositories::machinery::{MachineArch, MachinePlatform, MachineStatusDb};
    use malbox_gateway_api::proto::close_event::Event;
    use malbox_gateway_api::proto::gateway_server::{Gateway, GatewayServer};
    use malbox_guest::pki::GuestPki;
    use malbox_guest::profile::Bind;
    use malbox_machinery::provider::ProviderCapabilities;
    use malbox_machinery::{
        Allocate, CreateMachineParams, Machine, MachineEndpoint, NetworkControl, NetworkError,
        Platform, ProviderHandle, StopMode,
    };
    use std::error::Error;
    use std::path::Path;
    use std::sync::Mutex;
    use tonic::{Request, Response, Status};

    type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;
    type Log = Arc<Mutex<Vec<String>>>;

    fn record(log: &Log, event: impl Into<String>) {
        log.lock().expect("log").push(event.into());
    }

    fn events(log: &Log) -> Vec<String> {
        log.lock().expect("log").clone()
    }

    /// Records the calls it gets; `down` refuses to open sessions.
    struct FakeGateway {
        log: Log,
        down: Option<Status>,
        attach: Result<(), Status>,
    }

    #[tonic::async_trait]
    impl Gateway for FakeGateway {
        async fn reset(
            &self,
            _: Request<proto::ResetRequest>,
        ) -> Result<Response<proto::ResetResponse>, Status> {
            record(&self.log, "reset");
            Ok(Response::new(proto::ResetResponse {}))
        }

        async fn guard(
            &self,
            request: Request<proto::GuardRequest>,
        ) -> Result<Response<proto::GuardResponse>, Status> {
            let interfaces = request.into_inner().interfaces.join(",");
            record(&self.log, format!("guard {interfaces}"));
            Ok(Response::new(proto::GuardResponse {}))
        }

        async fn open(
            &self,
            request: Request<OpenRequest>,
        ) -> Result<Response<proto::OpenResponse>, Status> {
            let request = request.into_inner();
            record(
                &self.log,
                format!("open {} ttl {}", request.route, request.ttl_secs),
            );
            match &self.down {
                Some(status) => Err(status.clone()),
                None => Ok(Response::new(proto::OpenResponse {
                    session: "s1".into(),
                    exit_ip: "203.0.113.9".into(),
                    notes: vec!["UDP depends on the proxy".into()],
                })),
            }
        }

        async fn attach(
            &self,
            request: Request<proto::AttachRequest>,
        ) -> Result<Response<proto::AttachResponse>, Status> {
            let r = request.into_inner();
            record(
                &self.log,
                format!("attach {} {} {}", r.session, r.address, r.interface),
            );
            self.attach.clone()?;
            Ok(Response::new(proto::AttachResponse {}))
        }

        type CloseStream =
            tokio_stream::Iter<std::vec::IntoIter<Result<proto::CloseEvent, Status>>>;

        async fn close(
            &self,
            request: Request<proto::CloseRequest>,
        ) -> Result<Response<Self::CloseStream>, Status> {
            record(&self.log, format!("close {}", request.into_inner().session));
            let chunk = |name: &str, data: &[u8]| proto::FileChunk {
                name: name.into(),
                data: data.to_vec(),
                last: true,
                ..proto::FileChunk::default()
            };
            let sent = vec![
                Event::Summary(proto::Summary {
                    backend_error: "exit status: 1".into(),
                    notes: vec![],
                }),
                Event::Chunk(proto::FileChunk {
                    last: false,
                    ..chunk("fakenet.log", b"first ")
                }),
                Event::Chunk(proto::FileChunk {
                    truncated: true,
                    ..chunk("fakenet.log", b"second")
                }),
                Event::Chunk(proto::FileChunk {
                    pcap: true,
                    ..chunk("network.pcap", &[0; 100])
                }),
            ];
            let events: Vec<_> = sent
                .into_iter()
                .map(|event| Ok(proto::CloseEvent { event: Some(event) }))
                .collect();
            Ok(Response::new(tokio_stream::iter(events)))
        }
    }

    fn serve(socket: &Path, gateway: FakeGateway) {
        let listener = tokio::net::UnixListener::bind(socket).expect("bind");
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(GatewayServer::new(gateway))
                .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener)),
        );
    }

    /// A machine provider whose machines all answer on the loopback address.
    struct FakeProvider {
        log: Log,
        interface: Option<String>,
        start_error: Option<fn() -> Box<dyn Error + Send + Sync>>,
    }

    #[async_trait]
    impl Allocate for FakeProvider {
        async fn create(&self, _: &CreateMachineParams) -> Res<Machine> {
            unimplemented!()
        }
        async fn destroy(&self, _: &Machine) -> Res<()> {
            unimplemented!()
        }
        async fn start(&self, _: &Machine) -> Res<()> {
            record(&self.log, "start");
            self.start_error.map_or(Ok(()), |error| Err(error()))
        }
        async fn stop(&self, _: &Machine, _: StopMode) -> Res<()> {
            unimplemented!()
        }
        async fn list(&self) -> Res<Vec<Machine>> {
            unimplemented!()
        }
        async fn resolve_endpoint(&self, machine: &Machine) -> Res<Option<MachineEndpoint>> {
            Ok(Some(MachineEndpoint {
                address: Ipv4Addr::LOCALHOST.into(),
                id: machine.id().to_string(),
                platform: Platform::Linux,
            }))
        }
    }

    #[async_trait]
    impl NetworkControl for FakeProvider {
        async fn supported_links(&self) -> Result<Vec<LinkMode>, NetworkError> {
            Ok(vec![LinkMode::Closed, LinkMode::Gateway, LinkMode::Open])
        }
        async fn set_link(&self, _: &Machine, link: LinkMode) -> Result<LinkInfo, NetworkError> {
            record(&self.log, format!("link {link}"));
            Ok(LinkInfo {
                interface: self.interface.clone(),
                exposures: vec![Exposure::Host],
            })
        }
    }

    fn pool(dir: &Path, provider: FakeProvider) -> MachinePool {
        let provider = Arc::new(provider);
        let allocate: Arc<dyn Allocate> = Arc::<FakeProvider>::clone(&provider);
        let control: Arc<dyn NetworkControl> = provider;
        let handle = ProviderHandle::__from_registration(
            "fake",
            allocate,
            ProviderCapabilities {
                network_control: Some(control),
                ..ProviderCapabilities::default()
            },
        );
        MachinePool::new(
            Arc::new(handle),
            // Never connected to: the machine keeps its recorded address.
            PgPool::connect_lazy("postgres://localhost/unused").expect("lazy pool"),
            Arc::new(GuestPki::load_or_create(&dir.join("pki")).expect("pki")),
            malbox_resources::GuestArtifacts {
                profiles: malbox_guest::profile::ProfileStore::new(dir),
                default_profile: "default".into(),
                build_presets: malbox_guest::build::PresetStore::new(dir),
                variants: malbox_guest::build::VariantStore::new(dir),
                network_ca_pem: None,
            },
        )
    }

    fn machine() -> DbMachine {
        DbMachine {
            id: Some(1),
            name: "vm".into(),
            label: None,
            arch: MachineArch::X64,
            platform: MachinePlatform::Linux,
            ip: Some("127.0.0.1".into()),
            tags: None,
            status: MachineStatusDb::Assigned,
            image_id: None,
            provider: Some("fake".into()),
            provider_id: Some("vm".into()),
            last_seen: None,
            current_task_id: None,
            error_message: None,
            created_at: None,
            updated_at: None,
            cpus: None,
            memory_mb: None,
            disk_size_mb: None,
            image_name: None,
            provider_config_hash: None,
        }
    }

    fn snapshot() -> MachineSnapshot {
        MachineSnapshot {
            id: uuid::Uuid::nil(),
            machine_id: 1,
            name: "clean".into(),
            provider_snapshot_id: "clean".into(),
            description: None,
            tags: None,
            guest_plugins: None,
            guest_profile: None,
            is_active: true,
            created_at: None,
            updated_at: None,
        }
    }

    /// A network with every kind of route behind `socket`.
    fn network(socket: &Path) -> Network {
        let config: NetworkConfig = toml::from_str(&format!(
            "[gateway]\nsocket = {socket:?}\n\
             [routes.vpn]\nkind = \"wireguard\"\nconfig = \"de.conf\"\ncountry = \"DE\"\n"
        ))
        .expect("parses");
        Network::new(&Arc::new(config), None)
    }

    struct World {
        dir: tempfile::TempDir,
        log: Log,
        guest: tokio::net::TcpListener,
        interface: Option<String>,
        start_error: Option<fn() -> Box<dyn Error + Send + Sync>>,
    }

    impl World {
        async fn new() -> Self {
            Self {
                dir: tempfile::tempdir().expect("tempdir"),
                log: Log::default(),
                guest: tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind"),
                interface: Some("br-test".into()),
                start_error: None,
            }
        }

        fn socket(&self) -> std::path::PathBuf {
            self.dir.path().join("gateway.sock")
        }

        fn gateway(&self, down: Option<Status>, attach: Result<(), Status>) {
            let log = Arc::clone(&self.log);
            serve(&self.socket(), FakeGateway { log, down, attach });
        }

        async fn boot(&self, route: &str, bind: Bind) -> Result<Connection, BootError> {
            let pool = pool(
                self.dir.path(),
                FakeProvider {
                    log: Arc::clone(&self.log),
                    interface: self.interface.clone(),
                    start_error: self.start_error,
                },
            );
            network(&self.socket())
                .boot(
                    &pool,
                    &Semaphore::new(1),
                    Boot {
                        route,
                        machine: &machine(),
                        snapshot: &snapshot(),
                        bind,
                        port: self.guest.local_addr().expect("address").port(),
                        timeout_secs: 60,
                    },
                )
                .await
                .map(|(_, connection)| connection)
        }

        /// The code of a failure that leaves the machine usable.
        async fn failure(&self, route: &str, bind: Bind) -> (ErrorCode, String) {
            match self.boot(route, bind).await {
                Err(BootError::Failed(JobRunError::Failed { code, message })) => (code, message),
                other => panic!("expected a failed boot, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn guests_are_blocked_before_they_start_and_attached_before_use() {
        let world = World::new().await;
        world.gateway(None, Ok(()));
        let connection = world.boot("vpn", Bind::Any).await.expect("booted");
        assert_eq!(
            events(&world.log),
            [
                "link gateway",
                "guard br-test",
                "open vpn ttl 3660",
                "start",
                "attach s1 127.0.0.1 br-test"
            ]
        );
        let report = connection.finish().await;
        assert_eq!(events(&world.log).last().expect("events"), "close s1");

        assert_eq!(report.summary(), "vpn (DE), exit 203.0.113.9");
        let outputs: Vec<(&str, usize)> = report
            .outputs
            .iter()
            .map(|o| (o.result_name.as_str(), o.data.len()))
            .collect();
        assert_eq!(
            outputs,
            [("gateway/fakenet.log", 12), ("network.pcap", 100)]
        );
        let gaps: Vec<GapCode> = report.gaps.iter().map(|gap| gap.code).collect();
        assert_eq!(gaps, [GapCode::ToolFailed, GapCode::SizeLimit]);
    }

    #[tokio::test]
    async fn a_target_that_is_down_never_starts_the_machine() {
        for (status, code) in [
            (
                Status::unavailable("exit 'vpn' is down: no handshake"),
                ErrorCode::Unavailable,
            ),
            (
                Status::invalid_argument("cannot read de.conf"),
                ErrorCode::Configuration,
            ),
        ] {
            let world = World::new().await;
            let message = status.message().to_string();
            world.gateway(Some(status), Ok(()));
            assert_eq!(world.failure("vpn", Bind::Any).await, (code, message));
            assert!(!events(&world.log).contains(&"start".to_string()));
        }
        assert!(ErrorCode::Unavailable.is_retryable());
    }

    #[tokio::test]
    async fn a_guest_that_cannot_be_attached_is_not_the_machines_fault() {
        let world = World::new().await;
        world.gateway(None, Err(Status::internal("nft failed")));
        let (code, message) = world.failure("vpn", Bind::Any).await;
        assert_eq!(
            (code, message.as_str()),
            (ErrorCode::Unavailable, "nft failed")
        );
        // The session is closed in the background.
        for _ in 0..50 {
            if events(&world.log).contains(&"close s1".to_string()) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("session left open: {:?}", events(&world.log));
    }

    #[tokio::test]
    async fn without_a_gateway_only_its_routes_fail() {
        let world = World::new().await;
        let (code, message) = world.failure("vpn", Bind::Any).await;
        assert_eq!(code, ErrorCode::Unavailable);
        assert!(
            message.contains("cannot reach the network gateway"),
            "{message}"
        );
        assert!(!events(&world.log).contains(&"start".to_string()));

        let connection = world.boot("drop", Bind::Any).await.expect("booted");
        assert_eq!(connection.report.exposures, [Exposure::Host]);

        // The gateway also closes what the closed link leaves open.
        let world = World::new().await;
        world.gateway(None, Ok(()));
        let connection = world.boot("drop", Bind::Any).await.expect("booted");
        assert_eq!(connection.report.exposures, []);
        assert_eq!(
            events(&world.log),
            ["link closed", "guard br-test", "start"]
        );
    }

    #[tokio::test]
    async fn routes_that_cannot_work_fail_before_the_boot() {
        let mut world = World::new().await;
        world.interface = None;
        world.gateway(None, Ok(()));
        let (code, message) = world.failure("vpn", Bind::Any).await;
        assert_eq!(code, ErrorCode::Configuration);
        assert!(message.contains("names no host interface"), "{message}");

        let (code, message) = world.failure("gone", Bind::Any).await;
        assert_eq!(code, ErrorCode::Configuration);
        assert_eq!(message, "network route 'gone' is no longer configured");

        // The agent could not bind its address on another network.
        let (code, _) = world.failure("drop", Bind::MachineIp).await;
        assert_eq!(code, ErrorCode::SnapshotInvalid);
        assert!(world.boot("open", Bind::MachineIp).await.is_ok());
    }

    #[tokio::test]
    async fn a_link_the_host_cannot_enforce_does_not_condemn_the_machine() {
        let mut world = World::new().await;
        world.start_error = Some(|| {
            NetworkError::Unsupported {
                link: LinkMode::Closed,
                reason: "no ebtables".into(),
            }
            .into()
        });
        let (code, message) = world.failure("drop", Bind::Any).await;
        assert_eq!(code, ErrorCode::Configuration);
        assert!(message.contains("no ebtables"), "{message}");

        world.start_error = Some(|| "disk is gone".into());
        let result = world.boot("drop", Bind::Any).await;
        assert!(
            matches!(&result, Err(BootError::MachineLost(m)) if m.contains("disk is gone")),
            "{result:?}"
        );
    }

    #[test]
    fn the_report_names_the_route_and_what_stays_reachable() {
        let network = network(Path::new("/unused"));
        let route = network.config.route("vpn").expect("configured");
        let mut summary = LifecycleSummary::default();
        let mut timeline = Timeline::default();
        timeline.push("launch", "pid 7".into());
        let mut report = NetworkReport::new("vpn", route);
        report.at = OffsetDateTime::UNIX_EPOCH;
        report.exposures = vec![Exposure::Host, Exposure::Peers];
        report.notes = vec!["UDP depends on the proxy".into()];
        report.describe(&mut summary, &mut timeline);

        assert_eq!(summary.network.as_deref(), Some("vpn (DE)"));
        assert_eq!(
            timeline.entries(),
            [
                ("network", "route vpn, link gateway"),
                ("network", "the guest can reach services on the host"),
                ("network", "the guest can reach other running machines"),
                ("network", "UDP depends on the proxy"),
                ("launch", "pid 7"),
            ]
        );
    }
}
