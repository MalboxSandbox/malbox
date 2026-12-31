//! The guest file and command channel a detonation session drives: the
//! provider's native guest session, or the guest agent over gRPC.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use malbox_guest::launch::{LaunchOutcome, LaunchSpec, ProcessEntry, WaitOutcome};
use malbox_machinery::{ExecOptions, GuestSession};
use malbox_plugin_transport::daemon::{ExecMode, GrpcClient, GuestClientTls, GuestEndpoint};

use super::reboot;
use tracing::warn;

/// Why a file could not be pushed.
#[derive(Debug)]
pub(crate) enum PushError {
    /// The file could not be read or prepared on the host.
    Host(String),
    /// The guest did not take the file.
    Guest(String),
}

impl std::fmt::Display for PushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Host(e) | Self::Guest(e) => f.write_str(e),
        }
    }
}

/// How long a guest command is waited for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Run {
    /// Wait for the command, killing it after the given time.
    Wait(Duration),
    /// Start the command detached and return at once.
    Background,
}

/// Result of a guest command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ExecOut {
    /// Exit code; `None` for a background or killed command.
    pub(crate) exit_code: Option<i32>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    /// Process id, where the channel reports one.
    pub(crate) pid: Option<u32>,
}

/// How a pushed file is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileMode {
    /// A plain data file.
    Regular,
    /// An executable (Unix mode 0755).
    Executable,
}

/// Files and commands in the guest. Guest paths are `/`-separated and
/// relative to the guest sample dir (also the default `cwd`), or absolute in
/// the guest's native form.
#[async_trait]
pub(crate) trait GuestChannel: Send + Sync {
    /// Copy the host file `host` to `guest`.
    async fn push(&self, host: &Path, guest: &str, mode: FileMode) -> Result<(), PushError>;
    /// Write `data` to `guest`.
    async fn push_bytes(&self, data: Vec<u8>, guest: &str, mode: FileMode)
    -> Result<(), PushError>;
    /// Run `argv` with `env` added to the guest environment.
    async fn exec(
        &self,
        argv: &[String],
        cwd: Option<&str>,
        env: &BTreeMap<String, String>,
        run: Run,
    ) -> Result<ExecOut, String>;

    /// Why the guest cannot be rebooted through this channel, if it cannot.
    fn reboot_refusal(&self) -> Option<&'static str> {
        Some("reboot is not supported on container machines")
    }

    /// After a reboot was started: wait for the guest to go down and come
    /// back, then reconnect.
    async fn rejoin(&self) -> Result<(), String> {
        Err("reboot is not supported on container machines".to_string())
    }
}

/// The guest agent's process and file operations.
#[async_trait]
pub(crate) trait GuestAgent: Send + Sync {
    /// Create the process `spec` describes.
    async fn create_process(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, String>;
    /// Resume process `pid`, created suspended.
    async fn resume_process(&self, pid: u32) -> Result<(), String>;
    /// Wait up to `timeout` for process `pid` to exit.
    async fn wait_process(&self, pid: u32, timeout: Duration) -> Result<WaitOutcome, String>;
    /// Kill process `pid` and the processes it started.
    async fn kill_process(&self, pid: u32) -> Result<(), String>;
    /// The guest's running processes; `None` when the agent cannot report
    /// them.
    async fn processes(&self) -> Result<Option<Vec<ProcessEntry>>, String>;
    /// Remove one guest file; `prune_parent` then removes its parent when empty.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the RemoveFile request fields"
    )]
    async fn remove(&self, guest: &str, prune_parent: bool) -> Result<(), String>;
    /// The agent's well-known folders, by folder token.
    async fn folders(&self) -> Result<BTreeMap<String, String>, String>;
}

fn split(argv: &[String]) -> Result<(&String, &[String]), String> {
    argv.split_first()
        .ok_or_else(|| "command is empty".to_string())
}

/// The provider's own guest session (e.g. a container exec API).
pub(crate) struct NativeChannel {
    pub(crate) session: Box<dyn GuestSession>,
    /// Guest sample dir, the default working directory.
    pub(crate) sample_dir: Option<String>,
}

impl NativeChannel {
    /// Close the session, logging (not failing) on error.
    pub(crate) async fn close(self) {
        if let Err(e) = self.session.close().await {
            warn!(error = %e, "failed to close guest session");
        }
    }
}

#[async_trait]
impl GuestChannel for NativeChannel {
    async fn push(&self, host: &Path, guest: &str, _mode: FileMode) -> Result<(), PushError> {
        // The provider writes every pushed file with mode 0755.
        self.session
            .push_file(host, guest)
            .await
            .map_err(|e| PushError::Guest(e.to_string()))
    }

    async fn push_bytes(
        &self,
        data: Vec<u8>,
        guest: &str,
        mode: FileMode,
    ) -> Result<(), PushError> {
        let file = tokio::task::spawn_blocking(move || {
            let mut file = tempfile::NamedTempFile::new()?;
            file.write_all(&data)?;
            file.flush()?;
            Ok::<_, std::io::Error>(file)
        })
        .await
        .map_err(|e| PushError::Host(format!("temp file task failed: {e}")))?
        .map_err(|e| PushError::Host(format!("failed to write temp file: {e}")))?;
        self.push(file.path(), guest, mode).await
    }

    async fn exec(
        &self,
        argv: &[String],
        cwd: Option<&str>,
        env: &BTreeMap<String, String>,
        run: Run,
    ) -> Result<ExecOut, String> {
        let (program, rest) = split(argv)?;
        let (timeout, background) = match run {
            Run::Wait(timeout) => (Some(timeout), false),
            Run::Background => (None, true),
        };
        let result = self
            .session
            .execute(
                program,
                rest,
                ExecOptions {
                    cwd: cwd.map(str::to_string).or_else(|| self.sample_dir.clone()),
                    env: env.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                    timeout,
                    background,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(ExecOut {
            exit_code: result.exit_code,
            stdout: result.stdout,
            stderr: result.stderr,
            pid: None,
        })
    }
}

/// Tries, a second apart, to reconnect once the guest's port answers again.
const RECONNECT_ATTEMPTS: u32 = 5;

/// The guest agent served by the first guest plugin of the snapshot.
pub(crate) struct GrpcChannel {
    /// Replaced when the guest comes back from a reboot.
    client: Mutex<GrpcClient>,
    endpoint: GuestEndpoint,
    tls: GuestClientTls,
}

impl GrpcChannel {
    /// Connect to the guest agent at `endpoint`.
    pub(crate) async fn connect(
        endpoint: GuestEndpoint,
        tls: GuestClientTls,
    ) -> Result<Self, String> {
        let client = GrpcClient::connect(&endpoint, &tls)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Self {
            client: Mutex::new(client),
            endpoint,
            tls,
        })
    }

    /// The client's methods take `&mut self`; a clone shares the connection.
    fn client(&self) -> GrpcClient {
        self.client.lock().expect("client lock poisoned").clone()
    }
}

#[async_trait]
impl GuestChannel for GrpcChannel {
    async fn push(&self, host: &Path, guest: &str, mode: FileMode) -> Result<(), PushError> {
        let data = tokio::fs::read(host)
            .await
            .map_err(|e| PushError::Host(format!("failed to read {}: {e}", host.display())))?;
        self.push_bytes(data, guest, mode).await
    }

    async fn push_bytes(
        &self,
        data: Vec<u8>,
        guest: &str,
        mode: FileMode,
    ) -> Result<(), PushError> {
        let response = self
            .client()
            .push_file(guest, data, mode == FileMode::Executable)
            .await
            .map_err(|e| PushError::Guest(e.to_string()))?;
        if response.success {
            Ok(())
        } else {
            Err(PushError::Guest(format!(
                "guest refused {guest}: {}",
                response.error_message
            )))
        }
    }

    async fn exec(
        &self,
        argv: &[String],
        cwd: Option<&str>,
        env: &BTreeMap<String, String>,
        run: Run,
    ) -> Result<ExecOut, String> {
        let (program, rest) = split(argv)?;
        let env: Vec<(String, String)> = env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let (timeout_ms, mode) = match run {
            Run::Wait(timeout) => (
                Some(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)),
                ExecMode::Wait,
            ),
            Run::Background => (None, ExecMode::Background),
        };
        let response = self
            .client()
            .execute_command(program, rest, cwd, &env, timeout_ms, mode)
            .await
            .map_err(|e| e.to_string())?;
        Ok(ExecOut {
            exit_code: response.exit_code,
            stdout: response.stdout,
            stderr: response.stderr,
            pid: response.pid,
        })
    }

    fn reboot_refusal(&self) -> Option<&'static str> {
        None
    }

    async fn rejoin(&self) -> Result<(), String> {
        reboot::wait_down(self.endpoint.addr, reboot::DOWN_TIMEOUT).await?;
        reboot::wait_up(self.endpoint.addr, reboot::UP_TIMEOUT).await?;
        // The port answers before the plugin's TLS server necessarily does.
        let mut attempt = 1;
        let client = loop {
            match GrpcClient::connect(&self.endpoint, &self.tls).await {
                Ok(client) => break client,
                Err(e) if attempt == RECONNECT_ATTEMPTS => {
                    return Err(format!("failed to reconnect to the guest: {e}"));
                }
                Err(_) => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        };
        *self.client.lock().expect("client lock poisoned") = client;
        Ok(())
    }
}

#[async_trait]
impl GuestAgent for GrpcChannel {
    async fn create_process(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, String> {
        self.client()
            .create_process(spec)
            .await
            .map_err(|e| e.to_string())
    }

    async fn resume_process(&self, pid: u32) -> Result<(), String> {
        self.client()
            .resume_process(pid)
            .await
            .map_err(|e| e.to_string())
    }

    async fn wait_process(&self, pid: u32, timeout: Duration) -> Result<WaitOutcome, String> {
        self.client()
            .wait_process(pid, timeout)
            .await
            .map_err(|e| e.to_string())
    }

    async fn kill_process(&self, pid: u32) -> Result<(), String> {
        self.client()
            .kill_process(pid)
            .await
            .map_err(|e| e.to_string())
    }

    async fn processes(&self) -> Result<Option<Vec<ProcessEntry>>, String> {
        self.client()
            .list_processes()
            .await
            .map_err(|e| e.to_string())
    }

    async fn remove(&self, guest: &str, prune_parent: bool) -> Result<(), String> {
        let response = self
            .client()
            .remove_file(guest, prune_parent)
            .await
            .map_err(|e| e.to_string())?;
        if response.success {
            Ok(())
        } else {
            Err(response.error_message)
        }
    }

    async fn folders(&self) -> Result<BTreeMap<String, String>, String> {
        self.client().get_folders().await.map_err(|e| e.to_string())
    }
}
