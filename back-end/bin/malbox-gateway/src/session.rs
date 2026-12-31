//! Sessions: one per detonation, from the guard of its interface to the files
//! its simulator recorded.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use malbox_gateway_api::proto::open_request::Target;
use malbox_gateway_api::proto::{self, OpenRequest, OpenResponse, Summary};
use tokio::sync::{Mutex, MutexGuard};
use tokio::time::Instant;
use tracing::{info, warn};
use uuid::Uuid;

use crate::backend::{Definition, Simulator, Values};
use crate::cmd::CmdError;
use crate::exit::{self, Exit, Lease, Limits, external};
use crate::host::{self, Attachment};
use crate::netns::{self, Namespace};
use crate::process::{Launch, Process};
use crate::{Fault, files};

/// Largest capture; `tcpdump` is killed when it writes more.
pub const MAX_CAPTURE_BYTES: u64 = 32 << 20;
const CAPTURE: &str = "network.pcap";
/// Time `tcpdump` gets to start, and to flush its file.
const CAPTURE_GRACE: Duration = Duration::from_secs(5);

/// Directories the gateway works with.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The operator's files: tunnels, credentials, simulator settings.
    pub config_dir: PathBuf,
    /// Sessions and what must survive a restart.
    pub state_dir: PathBuf,
    /// Stock simulator definitions.
    pub backends_dir: PathBuf,
}

/// What a session's guest talks to, and the namespace that is in.
#[derive(Debug)]
enum Kind {
    Simulator(Box<Simulator>, Namespace),
    External(Namespace),
    /// The live exit of the session's route.
    Exit(Arc<Lease>),
}

impl Kind {
    fn namespace(&self) -> Result<&Namespace, Fault> {
        match self {
            Self::Simulator(_, namespace) | Self::External(namespace) => Ok(namespace),
            Self::Exit(lease) => lease
                .namespace()
                .map_err(|why| Fault::Unavailable(format!("the session's exit stopped: {why}"))),
        }
    }
}

#[derive(Debug)]
struct Session {
    route: String,
    slot: u8,
    kind: Kind,
    /// Why the exit was replaced while the guest used it.
    interrupted: Option<String>,
    dir: PathBuf,
    max_upload_mb: u64,
    capture: bool,
    tcpdump: Option<Process>,
    attached: Option<Attachment>,
    expires: Instant,
}

#[derive(Debug, Default)]
struct State {
    host: host::State,
    /// Session slots in use, including those of sessions being opened.
    slots: BTreeSet<u8>,
    /// Namespace slots in use, including those being created.
    namespaces: BTreeSet<u8>,
    sessions: BTreeMap<String, Session>,
}

/// The exit of a live route; its lock serialises starting and stopping it.
type SharedExit = Arc<Mutex<Option<Exit>>>;

/// A file a session recorded.
#[derive(Debug)]
pub struct RecordedFile {
    /// Where it is.
    pub path: PathBuf,
    /// Whether it is a packet capture.
    pub pcap: bool,
}

/// What a closed session leaves to send. Dropping it deletes the files.
#[derive(Debug)]
pub struct Recorded {
    /// The session's outcome.
    pub summary: Summary,
    /// Files to send.
    pub files: Vec<RecordedFile>,
    /// The session's directory, which holds them.
    dir: PathBuf,
}

impl Drop for Recorded {
    fn drop(&mut self) {
        // A few unlinks, so quick enough for an async thread.
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            warn!(path = %self.dir.display(), error = %e, "cannot remove a session's files");
        }
    }
}

/// The gateway's sessions and the host rules they need.
#[derive(Debug)]
pub struct Gateway {
    settings: Settings,
    state: Mutex<State>,
    exits: Mutex<BTreeMap<String, SharedExit>>,
}

/// Take the lowest free slot.
fn reserve(slots: &mut BTreeSet<u8>) -> Result<u8, Fault> {
    let slot = (1..=host::MAX_SLOT)
        .find(|slot| !slots.contains(slot))
        .ok_or_else(|| {
            Fault::Exhausted(format!(
                "all {} network sessions are in use",
                host::MAX_SLOT
            ))
        })?;
    slots.insert(slot);
    Ok(slot)
}

fn limits_of(request: &OpenRequest) -> Result<(Limits, u64), Fault> {
    let limits = request.limits.clone().unwrap_or_default();
    let blocked_ports = limits
        .blocked_ports
        .iter()
        .map(|port| {
            u16::try_from(*port).map_err(|_| Fault::Invalid(format!("{port} is not a port")))
        })
        .collect::<Result<_, _>>()?;
    if limits.max_upload_mb == 0 || limits.max_connections_per_sec == 0 {
        return Err(Fault::Invalid("limits must be at least 1".to_string()));
    }
    Ok((
        Limits {
            blocked_ports,
            max_connections_per_sec: limits.max_connections_per_sec,
        },
        limits.max_upload_mb,
    ))
}

fn is_route_name(name: &str) -> bool {
    files::is_plain(name)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn create_private_dir(path: &Path) -> std::io::Result<()> {
    tokio::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .await
}

impl Gateway {
    /// Take over the host: block the interfaces guarded before a restart,
    /// remove what a previous gateway left, and enable forwarding.
    ///
    /// # Errors
    ///
    /// Fails when the state directory is unusable or the rules cannot be
    /// installed.
    pub async fn start(settings: Settings) -> Result<Self, Fault> {
        // Tools running as other users pass through to their directories.
        tokio::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o711)
            .create(settings.state_dir.join("exits"))
            .await?;
        create_private_dir(&settings.state_dir.join("sessions")).await?;
        let gateway = Self {
            state: Mutex::new(State {
                host: host::State {
                    guarded: load_guarded(&settings.state_dir).await?,
                    ..host::State::default()
                },
                ..State::default()
            }),
            exits: Mutex::default(),
            settings,
        };
        // Rules first: guests of a previous gateway may still be running.
        host::apply(&gateway.state.lock().await.host).await?;
        netns::clean().await;
        host::clean().await;
        for name in ["sessions", "exits"] {
            let dir = gateway.settings.state_dir.join(name);
            let mut entries = tokio::fs::read_dir(&dir).await?;
            while let Some(entry) = entries.next_entry().await? {
                if let Err(e) = tokio::fs::remove_dir_all(entry.path()).await {
                    warn!(path = %entry.path().display(), error = %e, "cannot remove leftovers");
                }
            }
        }
        host::enable_forwarding().await?;
        Ok(gateway)
    }

    /// Block guests on `interfaces` unless they are attached to a session.
    ///
    /// # Errors
    ///
    /// Fails when a name cannot be an interface or the rules cannot be
    /// installed.
    pub async fn guard(&self, interfaces: Vec<String>) -> Result<(), Fault> {
        if let Some(bad) = interfaces.iter().find(|i| !host::is_interface_name(i)) {
            return Err(Fault::Invalid(format!("'{bad}' is not an interface name")));
        }
        let mut state = self.state.lock().await;
        let mut next = state.host.clone();
        next.guarded.extend(interfaces);
        if next == state.host && host::is_loaded().await {
            return Ok(());
        }
        // Saved first: a restart must guard at least what the kernel does.
        save_guarded(&self.settings.state_dir, &next.guarded).await?;
        host::apply(&next).await?;
        state.host = next;
        Ok(())
    }

    /// Open a session for `request`; its target is ready when this returns.
    ///
    /// # Errors
    ///
    /// See [`Fault`]. Everything created for the session is removed again.
    pub async fn open(&self, request: OpenRequest) -> Result<OpenResponse, Fault> {
        if !is_route_name(&request.route) {
            return Err(Fault::Invalid(format!(
                "'{}' is not a route name",
                request.route
            )));
        }
        let (limits, max_upload_mb) = limits_of(&request)?;
        let target = request
            .target
            .as_ref()
            .ok_or_else(|| Fault::Invalid("the route has no target".to_string()))?;
        let slot = reserve(&mut self.state.lock().await.slots)?;
        let id = Uuid::new_v4().to_string();
        let dir = self.settings.state_dir.join("sessions").join(&id);
        let opened = async {
            create_private_dir(&dir).await?;
            self.open_target(&request, target, limits, &dir).await
        }
        .await;
        let mut state = self.state.lock().await;
        match opened {
            Ok(Opened {
                kind,
                exit_ip,
                notes,
            }) => {
                let ttl = Duration::from_secs(u64::from(request.ttl_secs.max(1)));
                state.sessions.insert(
                    id.clone(),
                    Session {
                        route: request.route.clone(),
                        slot,
                        kind,
                        interrupted: None,
                        dir,
                        max_upload_mb,
                        capture: request.capture,
                        tcpdump: None,
                        attached: None,
                        expires: Instant::now() + ttl,
                    },
                );
                info!(session = %id, route = %request.route, "session opened");
                Ok(OpenResponse {
                    session: id,
                    exit_ip: exit_ip.unwrap_or_default(),
                    notes,
                })
            }
            Err(e) => {
                state.slots.remove(&slot);
                drop(state);
                let _ = tokio::fs::remove_dir_all(&dir).await;
                Err(e)
            }
        }
    }

    async fn open_target(
        &self,
        request: &OpenRequest,
        target: &Target,
        limits: Limits,
        dir: &Path,
    ) -> Result<Opened, Fault> {
        match target {
            Target::Simulator(simulator) => self.open_simulator(simulator, dir).await,
            Target::External(tool) => self.open_external(tool).await,
            Target::Wireguard(_) | Target::Socks5(_) | Target::Tor(_) => {
                self.open_exit(request, target, limits).await
            }
        }
    }

    async fn open_simulator(
        &self,
        request: &proto::Simulator,
        dir: &Path,
    ) -> Result<Opened, Fault> {
        let Settings {
            config_dir,
            backends_dir,
            ..
        } = &self.settings;
        let (definition, definition_dir) =
            Definition::load(&request.backend, config_dir, backends_dir).await?;
        request.dns_response.parse::<Ipv4Addr>().map_err(|_| {
            Fault::Invalid(format!(
                "dns_response '{}' is not an IPv4 address",
                request.dns_response
            ))
        })?;
        let values = Values {
            dir: dir.to_path_buf(),
            dns_response: request.dns_response.clone(),
            config: Some(request.config.clone()).filter(|name| !name.is_empty()),
            ca_cert_pem: request.ca_cert_pem.clone(),
            ca_key_pem: request.ca_key_pem.clone(),
        };
        self.in_namespace(None, async |namespace| {
            let simulator = definition
                .start(namespace, &definition_dir, config_dir, &values)
                .await?;
            Ok(Opened::new(Kind::Simulator(
                Box::new(simulator),
                namespace.clone(),
            )))
        })
        .await
    }

    async fn open_external(&self, request: &proto::External) -> Result<Opened, Fault> {
        let tool: Ipv4Addr = request
            .address
            .parse()
            .map_err(|_| Fault::Invalid(format!("'{}' is not an IPv4 address", request.address)))?;
        self.in_namespace(Some(tool.to_string()), async |namespace| {
            external::start(namespace, tool).await?;
            Ok(Opened {
                notes: vec![
                    "the external tool sees one source address for every detonation".to_string(),
                ],
                ..Opened::new(Kind::External(namespace.clone()))
            })
        })
        .await
    }

    /// Create a session namespace that reaches `uplink`, and `start`
    /// something in it. Removes the namespace when that fails.
    async fn in_namespace(
        &self,
        uplink: Option<String>,
        start: impl AsyncFnOnce(&Namespace) -> Result<Opened, Fault>,
    ) -> Result<Opened, Fault> {
        let slot = reserve(&mut self.state.lock().await.namespaces)?;
        let namespace = Namespace::for_session(slot);
        let result = async {
            namespace.create().await?;
            self.set_uplink(slot, uplink).await?;
            start(&namespace).await
        }
        .await;
        if result.is_err() {
            namespace.delete().await;
            self.release_namespace(slot).await;
        }
        result
    }

    async fn set_uplink(&self, slot: u8, uplink: Option<String>) -> Result<(), CmdError> {
        let mut state = self.state.lock().await;
        let mut next = state.host.clone();
        match uplink {
            Some(to) => next.uplinks.insert(slot, to),
            None => next.uplinks.remove(&slot),
        };
        if next != state.host {
            host::apply(&next).await?;
            state.host = next;
        }
        Ok(())
    }

    /// Give the slot of a deleted namespace back.
    async fn release_namespace(&self, slot: u8) {
        if let Err(e) = self.set_uplink(slot, None).await {
            // The interface is gone, so the entry permits nothing; the next
            // change of the rules removes it.
            warn!(error = %e, "cannot remove a namespace's uplink");
            self.state.lock().await.host.uplinks.remove(&slot);
        }
        self.state.lock().await.namespaces.remove(&slot);
    }

    async fn open_exit(
        &self,
        request: &OpenRequest,
        target: &Target,
        limits: Limits,
    ) -> Result<Opened, Fault> {
        let route = request.route.as_str();
        let definition = exit::Definition::load(target, limits, &self.settings.config_dir)
            .await?
            .ok_or_else(|| Fault::Invalid("not a live route".to_string()))?;
        let shared = Arc::clone(
            self.exits
                .lock()
                .await
                .entry(route.to_string())
                .or_default(),
        );
        let mut exit = shared.lock().await;
        if let Some(outdated) = exit.take_if(|e| !e.in_use() && !definition.started(e)) {
            info!(route, "the route changed; restarting its exit");
            self.stop_exit(outdated, "the route changed").await;
        }
        let down = |why: String| Fault::Unavailable(format!("exit '{route}' is down: {why}"));
        let mut rebuilt = false;
        loop {
            let running = match &mut *exit {
                Some(running) => running,
                none => {
                    let started =
                        self.start_exit(route, &definition)
                            .await
                            .map_err(|e| match e {
                                Fault::Invalid(_) | Fault::Exhausted(_) => e,
                                e => down(e.to_string()),
                            })?;
                    self.reattach(route, &started).await;
                    none.insert(started)
                }
            };
            let why = match running.check(&request.exit_ip_url).await {
                Ok(exit_ip) => {
                    return Ok(Opened {
                        exit_ip,
                        notes: running.notes.clone(),
                        ..Opened::new(Kind::Exit(running.lease()))
                    });
                }
                Err(why) => why,
            };
            warn!(route, error = %why, "live exit does not work");
            // Rebuilding would cut off the guests using it, and perhaps only
            // the address service does not answer.
            if running.in_use() && running.is_up().await.is_ok() {
                return Err(down(why));
            }
            if let Some(broken) = exit.take() {
                self.stop_exit(broken, &why).await;
            }
            if rebuilt {
                return Err(down(why));
            }
            rebuilt = true;
        }
    }

    async fn start_exit(&self, route: &str, definition: &exit::Definition) -> Result<Exit, Fault> {
        let slot = reserve(&mut self.state.lock().await.namespaces)?;
        let namespace = Namespace::for_exit(slot);
        let dir = self.settings.state_dir.join("exits").join(route);
        let result = async {
            tokio::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o711)
                .create(&dir)
                .await?;
            namespace.create().await?;
            self.set_uplink(slot, definition.uplink()).await?;
            definition.start(namespace.clone(), &dir).await
        }
        .await;
        if result.is_err() {
            exit::remove(&namespace).await;
            self.release_namespace(slot).await;
        }
        result
    }

    /// Stop `exit` because of `why`. Its sessions keep their ended lease until
    /// the route has an exit again.
    async fn stop_exit(&self, exit: Exit, why: &str) {
        let slot = exit.namespace().slot();
        exit.stop(why).await;
        self.release_namespace(slot).await;
    }

    /// Move the sessions left by an earlier exit of `route` to `exit`.
    async fn reattach(&self, route: &str, exit: &Exit) {
        let mut state = self.state.lock().await;
        for session in state.sessions.values_mut().filter(|s| s.route == route) {
            let Kind::Exit(lease) = &mut session.kind else {
                continue;
            };
            let old = std::mem::replace(lease, exit.lease());
            let Some(attached) = &session.attached else {
                continue;
            };
            if let Err(why) = old.namespace() {
                session
                    .interrupted
                    .get_or_insert_with(|| format!("the exit was restarted: {why}"));
            }
            if let Err(e) = connect(session.slot, exit.namespace(), attached).await {
                warn!(route, error = %e, "cannot move a session to the restarted exit");
            }
        }
    }

    /// Why the exit behind `lease` does not work any more, if so.
    async fn exit_error(&self, route: &str, lease: &Lease) -> Option<String> {
        if let Err(why) = lease.namespace() {
            return Some(format!("the exit stopped: {why}"));
        }
        let shared = self.exits.lock().await.get(route).cloned()?;
        // Locked while another session is opened, which can take minutes and
        // starts with the same check.
        let mut exit = shared.try_lock().ok()?;
        exit.as_mut()?.is_up().await.err()
    }

    /// Route the guest at `address` on `interface` into session `id`.
    ///
    /// # Errors
    ///
    /// [`Fault::Invalid`] for an unguarded interface or an address that is
    /// not IPv4; the guest stays blocked when anything fails.
    pub async fn attach(&self, id: &str, address: &str, interface: &str) -> Result<(), Fault> {
        let guest: Ipv4Addr = address
            .parse()
            .map_err(|_| Fault::Invalid(format!("'{address}' is not an IPv4 address")))?;
        let to = Attachment {
            guest,
            interface: interface.to_string(),
        };
        let vacated = self.vacate(id, &to).await?;
        for capture in vacated.captures {
            stop_capture(capture).await;
        }
        // Without the state's lock: tcpdump takes a while to start.
        let capture = match &vacated.capture_dir {
            Some(dir) => Some(start_capture(dir, &vacated.namespace, guest).await?),
            None => None,
        };
        self.occupy(id, &to, vacated.lease.as_deref(), capture)
            .await?;
        info!(session = id, %guest, interface, "guest attached");
        Ok(())
    }

    /// Detach whatever stands in the way of attaching session `id` as `to`:
    /// neither the session's earlier guest address nor another session that
    /// had this address may keep it.
    async fn vacate(&self, id: &str, to: &Attachment) -> Result<Vacated, Fault> {
        let mut guard = self.state.lock().await;
        let state = &mut *guard;
        if !state.host.guarded.contains(&to.interface) {
            return Err(Fault::Invalid(format!("'{}' is not guarded", to.interface)));
        }
        let session = state
            .sessions
            .get(id)
            .ok_or_else(|| Fault::UnknownSession(id.to_string()))?;
        let mut vacated = Vacated {
            namespace: session.kind.namespace()?.clone(),
            lease: match &session.kind {
                Kind::Exit(lease) => Some(Arc::clone(lease)),
                Kind::Simulator(..) | Kind::External(_) => None,
            },
            capture_dir: session.capture.then(|| session.dir.clone()),
            captures: Vec::new(),
        };
        for (other, session) in &mut state.sessions {
            if other == id
                || session
                    .attached
                    .as_ref()
                    .is_some_and(|a| a.guest == to.guest)
            {
                let capture = disconnect(&mut state.host, session).await;
                vacated.captures.extend(capture);
            }
        }
        host::apply(&state.host).await?;
        Ok(vacated)
    }

    /// Attach session `id`, for which [`Self::vacate`] made room while it held
    /// `lease`, as `to`. Undoes everything when a step fails.
    async fn occupy(
        &self,
        id: &str,
        to: &Attachment,
        lease: Option<&Lease>,
        capture: Option<Process>,
    ) -> Result<(), Fault> {
        let mut guard = self.state.lock().await;
        let State { host, sessions, .. } = &mut *guard;
        let session = sessions
            .get_mut(id)
            .ok_or_else(|| Fault::UnknownSession(id.to_string()))?;
        if session.attached.is_some() || host.sessions.contains_key(&to.guest) {
            return Err(Fault::Unavailable(format!(
                "session {id} or {} was attached by another call",
                to.guest
            )));
        }
        // The capture runs in the namespace of the exit there was then.
        if let Some(Err(why)) = lease.map(Lease::namespace) {
            return Err(Fault::Unavailable(format!(
                "the session's exit stopped: {why}"
            )));
        }
        session.attached = Some(to.clone());
        session.tcpdump = capture;
        let installed = install(host, session, to).await;
        if installed.is_err() {
            drop(disconnect(host, session).await);
        }
        installed
    }

    /// End session `id` and collect what it recorded.
    ///
    /// # Errors
    ///
    /// [`Fault::UnknownSession`] when it does not exist or is already closed.
    pub async fn close(&self, id: &str) -> Result<Recorded, Fault> {
        let (session, capture) = {
            let mut guard = self.state.lock().await;
            let state = &mut *guard;
            let mut session = state
                .sessions
                .remove(id)
                .ok_or_else(|| Fault::UnknownSession(id.to_string()))?;
            let capture = disconnect(&mut state.host, &mut session).await;
            if let Err(e) = host::apply(&state.host).await {
                warn!(error = %e, "cannot reload the host rules");
            }
            (session, capture)
        };
        if let Some(capture) = capture {
            stop_capture(capture).await;
        }
        let mut files = Vec::new();
        let error = match session.kind {
            Kind::Simulator(simulator, namespace) => {
                let (error, outputs) = simulator.stop().await;
                files.extend(
                    outputs
                        .into_iter()
                        .map(|path| RecordedFile { path, pcap: false }),
                );
                namespace.delete().await;
                self.release_namespace(namespace.slot()).await;
                error
            }
            Kind::External(namespace) => {
                namespace.delete().await;
                self.release_namespace(namespace.slot()).await;
                None
            }
            Kind::Exit(lease) => match session.interrupted {
                Some(why) => Some(why),
                None => self.exit_error(&session.route, &lease).await,
            },
        };
        let path = session.dir.join(CAPTURE);
        if session.capture && path.is_file() {
            files.push(RecordedFile { path, pcap: true });
        }
        self.state.lock().await.slots.remove(&session.slot);
        info!(session = id, route = %session.route, files = files.len(), "session closed");
        Ok(Recorded {
            summary: Summary {
                backend_error: error.unwrap_or_default(),
                ..Summary::default()
            },
            files,
            dir: session.dir,
        })
    }

    /// Close every session, discarding what they recorded. Live exits stay.
    pub async fn reset(&self) {
        let ids: Vec<String> = self.state.lock().await.sessions.keys().cloned().collect();
        self.discard(ids).await;
    }

    async fn discard(&self, ids: Vec<String>) {
        for id in ids {
            // Someone else may have closed it since.
            drop(self.close(&id).await);
        }
    }

    /// Restore the host rules if something removed them, and close sessions
    /// their daemon forgot.
    pub async fn maintain(&self) {
        let expired: Vec<String> = {
            let state = self.state.lock().await;
            restore_rules(&state).await;
            let now = Instant::now();
            state
                .sessions
                .iter()
                .filter(|(_, session)| session.expires <= now)
                .map(|(id, _)| id.clone())
                .collect()
        };
        if !expired.is_empty() {
            warn!(sessions = expired.len(), "closing forgotten sessions");
            self.discard(expired).await;
        }
    }

    /// Stop every tool. The host rules stay, so guests stay blocked.
    pub async fn shutdown(&self) {
        self.reset().await;
        let exits = std::mem::take(&mut *self.exits.lock().await);
        for shared in exits.into_values() {
            if let Some(exit) = shared.lock().await.take() {
                self.stop_exit(exit, "the gateway stops").await;
            }
        }
    }
}

async fn restore_rules(state: &MutexGuard<'_, State>) {
    if host::is_loaded().await {
        return;
    }
    warn!("the host rules are gone; loading them again");
    if let Err(e) = host::apply(&state.host).await {
        warn!(error = %e, "cannot load the host rules");
    }
}

/// A detached session, for starting its capture.
struct Vacated {
    namespace: Namespace,
    /// The exit `namespace` belongs to, if one.
    lease: Option<Arc<Lease>>,
    /// Where to capture, when the session does.
    capture_dir: Option<PathBuf>,
    /// Captures of the detached guests, to be stopped.
    captures: Vec<Process>,
}

/// A started target, before its session exists.
struct Opened {
    kind: Kind,
    exit_ip: Option<String>,
    notes: Vec<String>,
}

impl Opened {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            exit_ip: None,
            notes: Vec::new(),
        }
    }
}

/// Install the routes between a guest and `namespace`, in both directions.
async fn connect(slot: u8, namespace: &Namespace, to: &Attachment) -> Result<(), CmdError> {
    host::attach(slot, namespace.slot(), to).await?;
    namespace.add_guest(to.guest).await
}

/// Let the guest at `to` into `session`, last of all in the rules of `state`.
async fn install(state: &mut host::State, session: &Session, to: &Attachment) -> Result<(), Fault> {
    connect(session.slot, session.kind.namespace()?, to).await?;
    host::limit_upload(session.slot, to, session.max_upload_mb).await?;
    let mut next = state.clone();
    next.sessions.insert(to.guest, session.slot);
    host::apply(&next).await?;
    *state = next;
    Ok(())
}

/// Undo a session's attachment and return its capture, which is to be
/// stopped. `state` must be applied afterwards.
async fn disconnect(state: &mut host::State, session: &mut Session) -> Option<Process> {
    let attached = session.attached.take()?;
    state.sessions.remove(&attached.guest);
    host::detach(session.slot).await;
    host::unlimit_upload(session.slot).await;
    if let Ok(namespace) = session.kind.namespace() {
        namespace.remove_guest(attached.guest).await;
    }
    session.tcpdump.take()
}

async fn stop_capture(tcpdump: Process) {
    tcpdump.interrupt();
    tcpdump.finish(CAPTURE_GRACE).await;
}

/// Capture the guest's packets where they enter `namespace`, into the
/// session's directory `session`.
async fn start_capture(
    session: &Path,
    namespace: &Namespace,
    guest: Ipv4Addr,
) -> Result<Process, Fault> {
    let dir = session.join("capture");
    create_private_dir(&dir).await?;
    let file = session.join(CAPTURE).display().to_string();
    let guest = guest.to_string();
    let limit = format!("--fsize={MAX_CAPTURE_BYTES}");
    // Debian's tcpdump would switch to a user that cannot write there. Without
    // immediate mode the last second of packets is lost when it is stopped.
    let argv = [
        "prlimit",
        &limit,
        "tcpdump",
        "-i",
        "eth0",
        "--immediate-mode",
        "-n",
        "-U",
        "-s",
        "0",
        "-Z",
        "root",
        "-w",
        &file,
        "host",
        &guest,
    ]
    .map(str::to_string);
    let mut tcpdump = Process::spawn(
        namespace,
        &Launch {
            argv: &argv,
            // It switches users even when it stays root.
            capabilities: &["net_raw", "net_admin", "setuid", "setgid"].map(str::to_string),
            user: None,
            dir: &dir,
        },
    )?;
    let deadline = Instant::now() + CAPTURE_GRACE;
    while !tcpdump.output().await.contains("listening on") {
        if let Some(why) = tcpdump.exited().await {
            return Err(Fault::Unavailable(format!("tcpdump: {why}")));
        }
        if Instant::now() >= deadline {
            return Err(Fault::Unavailable("tcpdump did not start".to_string()));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(tcpdump)
}

fn guarded_file(state_dir: &Path) -> PathBuf {
    state_dir.join("guarded.json")
}

async fn load_guarded(state_dir: &Path) -> Result<BTreeSet<String>, Fault> {
    match tokio::fs::read(guarded_file(state_dir)).await {
        Ok(bytes) => {
            let names: BTreeSet<String> = serde_json::from_slice(&bytes)
                .map_err(|e| std::io::Error::other(format!("guarded.json: {e}")))?;
            Ok(names
                .into_iter()
                .filter(|name| host::is_interface_name(name))
                .collect())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(e.into()),
    }
}

async fn save_guarded(state_dir: &Path, names: &BTreeSet<String>) -> std::io::Result<()> {
    let file = guarded_file(state_dir);
    let new = file.with_extension("new");
    tokio::fs::write(&new, serde_json::to_vec(names)?).await?;
    tokio::fs::rename(new, file).await
}
