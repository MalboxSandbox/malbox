//! Request/response session service for plugin -> daemon calls.
//!
//! Service name: `malbox/plugin/{plugin_id}/session`
//! Pattern: `request_response::<[u8], [u8]>()` without user headers.
//!
//! The reverse of the task service: the plugin is the client, the daemon is
//! the server. Each request gets exactly one response. Payloads are the
//! JSON-encoded [`SessionRequest`](crate::session::SessionRequest) and
//! [`SessionResponse`](crate::session::SessionResponse).

use std::time::{Duration, Instant};

use crate::error::{Result, TransportError};

use iceoryx2::port::client::Client;
use iceoryx2::port::server::Server;
use iceoryx2::prelude::*;
use iceoryx2::service::port_factory::request_response::PortFactory;

type IpcServiceType = iceoryx2::service::ipc::Service;

const INITIAL_MAX_SLICE_LEN: usize = 64 * 1024; // 64 KB
const MAX_RESPONSE_BUFFER_SIZE: usize = 1;
/// Polls of a pending response spaced [`FAST_POLL`] apart before backing off
/// to [`SLOW_POLL`].
const FAST_POLLS: u32 = 50;
const FAST_POLL: Duration = Duration::from_millis(1);
const SLOW_POLL: Duration = Duration::from_millis(5);

fn session_service_name(plugin_id: &str) -> String {
    format!("malbox/plugin/{plugin_id}/session")
}

/// Daemon-side server answering a plugin's session requests.
#[derive(Debug)]
pub struct SessionServer {
    server: Server<IpcServiceType, [u8], (), [u8], ()>,
}

impl SessionServer {
    /// Open (or create) the plugin's session service and attach the server.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Ipc`] if the service or server cannot be created.
    pub fn new(node: &Node<IpcServiceType>, plugin_id: &str) -> Result<Self> {
        let server = open_or_create_session_service(node, plugin_id)?
            .server_builder()
            .initial_max_slice_len(INITIAL_MAX_SLICE_LEN)
            .allocation_strategy(AllocationStrategy::PowerOfTwo)
            .create()
            .map_err(|e| TransportError::Ipc(Box::new(e)))?;
        Ok(Self { server })
    }

    /// Non-blocking receive of a pending session request.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Ipc`] if receiving from the server fails.
    pub fn receive(&self) -> Result<Option<ActiveSessionRequest>> {
        Ok(self
            .server
            .receive()
            .map_err(|e| TransportError::Ipc(Box::new(e)))?
            .map(|active_request| ActiveSessionRequest { active_request }))
    }
}

/// A session request the daemon has not answered yet. Dropping it without
/// responding disconnects the waiting client call.
#[derive(Debug)]
pub struct ActiveSessionRequest {
    active_request: iceoryx2::active_request::ActiveRequest<IpcServiceType, [u8], (), [u8], ()>,
}

impl ActiveSessionRequest {
    /// Access the request payload bytes.
    pub fn payload(&self) -> &[u8] {
        self.active_request.payload()
    }

    /// Whether the client that sent the request is still waiting for the
    /// response. A request whose caller gave up (timed out or exited) can
    /// be dropped without being handled.
    pub fn is_connected(&self) -> bool {
        self.active_request.is_connected()
    }

    /// Send the response and finish the request.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Ipc`] if the response cannot be loaned or sent.
    pub fn respond(self, payload: &[u8]) -> Result<()> {
        self.active_request
            .loan_slice_uninit(payload.len())
            .map_err(|e| TransportError::Ipc(Box::new(e)))?
            .write_from_slice(payload)
            .send()
            .map_err(|e| TransportError::Ipc(Box::new(e)))
    }
}

/// Plugin-side client calling into the daemon's detonation session.
#[derive(Debug)]
pub struct SessionClient {
    client: Client<IpcServiceType, [u8], (), [u8], ()>,
}

impl SessionClient {
    /// Open (or create) the plugin's session service and attach the client.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Ipc`] if the service or client cannot be created.
    pub fn new(node: &Node<IpcServiceType>, plugin_id: &str) -> Result<Self> {
        let client = open_or_create_session_service(node, plugin_id)?
            .client_builder()
            .initial_max_slice_len(INITIAL_MAX_SLICE_LEN)
            .allocation_strategy(AllocationStrategy::PowerOfTwo)
            .create()
            .map_err(|e| TransportError::Ipc(Box::new(e)))?;
        Ok(Self { client })
    }

    /// Send `request` and block until the daemon responds.
    ///
    /// `notify` runs once after the request is sent; it must wake the daemon
    /// ([`TaskServer::notify_daemon`](super::TaskServer::notify_daemon) with
    /// [`DaemonNotifyKind::SessionRequest`](super::DaemonNotifyKind::SessionRequest)),
    /// which has no polling fallback for session requests beyond its tick.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Ipc`] if the request cannot be sent or the
    /// response cannot be received, [`TransportError::NotConnected`] if the
    /// daemon is not serving the session or drops the request unanswered, and
    /// [`TransportError::Timeout`] if no response arrives within `timeout`.
    pub fn call(&self, request: &[u8], notify: &dyn Fn(), timeout: Duration) -> Result<Vec<u8>> {
        let pending = self.send(request, timeout)?;
        notify();

        let mut polls = 0_u32;
        loop {
            if let Some(response) = pending.try_receive()? {
                return Ok(response);
            }
            std::thread::sleep(if polls < FAST_POLLS {
                FAST_POLL
            } else {
                SLOW_POLL
            });
            polls = polls.saturating_add(1);
        }
    }

    /// Send `request` without waiting for the response; poll the returned
    /// call with [`PendingSessionCall::try_receive`].
    ///
    /// The caller must wake the daemon afterwards, as [`call`](Self::call)'s
    /// `notify` does.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Ipc`] if the request cannot be sent.
    pub fn send(&self, request: &[u8], timeout: Duration) -> Result<PendingSessionCall> {
        let pending = self
            .client
            .loan_slice_uninit(request.len())
            .map_err(|e| TransportError::Ipc(Box::new(e)))?
            .write_from_slice(request)
            .send()
            .map_err(|e| TransportError::Ipc(Box::new(e)))?;
        Ok(PendingSessionCall {
            pending,
            // A timeout too large to represent as an instant means no deadline.
            deadline: Instant::now().checked_add(timeout),
            timeout,
        })
    }
}

/// A session request sent with [`SessionClient::send`] whose response has
/// not been received yet.
#[derive(Debug)]
pub struct PendingSessionCall {
    pending: iceoryx2::pending_response::PendingResponse<IpcServiceType, [u8], (), [u8], ()>,
    deadline: Option<Instant>,
    timeout: Duration,
}

impl PendingSessionCall {
    /// The response, or `Ok(None)` while none has arrived yet.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Ipc`] if the response cannot be received,
    /// [`TransportError::NotConnected`] if the daemon dropped the request
    /// unanswered, and [`TransportError::Timeout`] once the call's timeout
    /// has passed.
    pub fn try_receive(&self) -> Result<Option<Vec<u8>>> {
        // Read the connection state before polling: a response sent just
        // before the server dropped the request must still be seen.
        let connected = self.pending.is_connected();
        if let Some(response) = self
            .pending
            .receive()
            .map_err(|e| TransportError::Ipc(Box::new(e)))?
        {
            return Ok(Some(response.payload().to_vec()));
        }
        if !connected {
            return Err(TransportError::NotConnected(
                "the daemon dropped the session request".into(),
            ));
        }
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(TransportError::Timeout(format!(
                "no session response within {:?}",
                self.timeout
            )));
        }
        Ok(None)
    }
}

type SessionPortFactory = PortFactory<IpcServiceType, [u8], (), [u8], ()>;

fn open_or_create_session_service(
    node: &Node<IpcServiceType>,
    plugin_id: &str,
) -> Result<SessionPortFactory> {
    let name = session_service_name(plugin_id);
    node.service_builder(
        &name
            .as_str()
            .try_into()
            .map_err(|e| TransportError::Ipc(Box::new(e)))?,
    )
    .request_response::<[u8], [u8]>()
    .max_servers(1)
    .max_clients(1)
    .max_response_buffer_size(MAX_RESPONSE_BUFFER_SIZE)
    .enable_safe_overflow_for_responses(false)
    .open_or_create()
    .map_err(|e| TransportError::Ipc(Box::new(e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{DaemonNotifyKind, TaskServer};

    #[test]
    fn session_request_response_roundtrip() {
        let _shared_service = crate::ipc::shared_notify_service_lock();
        let node = NodeBuilder::new().create::<IpcServiceType>().expect("node");

        let server = SessionServer::new(&node, "test-session-rt").expect("server");
        let client = SessionClient::new(&node, "test-session-rt").expect("client");
        // The plugin side wakes the daemon through its task server's notifier.
        let task_server = TaskServer::new(&node, "test-session-rt").expect("task server");

        let answered = std::cell::Cell::new(false);
        let response = client
            .call(
                b"hello-daemon",
                &|| {
                    task_server.notify_daemon(DaemonNotifyKind::SessionRequest);
                    let active = server
                        .receive()
                        .expect("receive")
                        .expect("should have request");
                    assert_eq!(active.payload(), b"hello-daemon");
                    active.respond(b"hello-plugin").expect("respond");
                    answered.set(true);
                },
                Duration::from_secs(5),
            )
            .expect("call");

        assert!(answered.get());
        assert_eq!(response, b"hello-plugin");
        assert!(server.receive().expect("receive").is_none());
    }

    #[test]
    fn unrepresentable_timeout_means_no_deadline() {
        let _shared_service = crate::ipc::shared_notify_service_lock();
        let node = NodeBuilder::new().create::<IpcServiceType>().expect("node");

        let server = SessionServer::new(&node, "test-session-max").expect("server");
        let client = SessionClient::new(&node, "test-session-max").expect("client");

        let response = client
            .call(
                b"wait-forever",
                &|| {
                    let active = server
                        .receive()
                        .expect("receive")
                        .expect("should have request");
                    assert!(active.is_connected());
                    active.respond(b"done").expect("respond");
                },
                Duration::MAX,
            )
            .expect("call");
        assert_eq!(response, b"done");
    }

    #[test]
    fn dropped_request_disconnects_the_call() {
        let _shared_service = crate::ipc::shared_notify_service_lock();
        let node = NodeBuilder::new().create::<IpcServiceType>().expect("node");

        let server = SessionServer::new(&node, "test-session-drop").expect("server");
        let client = SessionClient::new(&node, "test-session-drop").expect("client");

        let result = client.call(
            b"ignored",
            &|| drop(server.receive().expect("receive")),
            Duration::from_secs(5),
        );
        assert!(matches!(result, Err(TransportError::NotConnected(_))));
    }
}
