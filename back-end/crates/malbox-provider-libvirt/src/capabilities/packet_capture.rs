//! Per-detonation packet capture: `tcpdump` on the domain's host tap device.

mod pcap;

use crate::{LibvirtProvider, domain_xml::Domain as XmlDomain};
use async_trait::async_trait;
use malbox_machinery::{
    CaptureError, CaptureSession, CaptureStats, ControlChannel, Machine, PacketCapture,
};
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, ChildStderr, Command};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use virt::domain::Domain;

/// Time allowed to start listening, or to shut down gracefully after SIGTERM.
const GRACE: Duration = Duration::from_secs(5);

fn provider_error(error: impl std::error::Error + Send + Sync + 'static) -> CaptureError {
    CaptureError::Provider(Box::new(error))
}

#[derive(Debug, thiserror::Error)]
enum TcpdumpError {
    #[error("cannot run {binary}")]
    Spawn {
        binary: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("tcpdump {reason} ({status}){detail}")]
    Exit {
        reason: &'static str,
        status: ExitStatus,
        detail: String,
    },
    #[error("tcpdump timed out {action}; killed{detail}")]
    Timeout {
        action: &'static str,
        detail: String,
        #[source]
        source: tokio::time::error::Elapsed,
    },
}

#[async_trait]
impl PacketCapture for LibvirtProvider {
    async fn start_capture(
        &self,
        machine: &Machine,
        output: &Path,
        control: &ControlChannel,
    ) -> Result<Box<dyn CaptureSession>, CaptureError> {
        let capture = &self.config.capture;
        if !capture.enabled {
            return Err(CaptureError::Disabled);
        }
        let conn = Arc::clone(self.connection());
        let id = machine.id().clone();
        let interface = tokio::task::spawn_blocking(move || {
            let domain =
                Domain::lookup_by_name(&conn, &format!("malbox-{id}")).map_err(provider_error)?;
            let xml = domain.get_xml_desc(0).map_err(provider_error)?;
            XmlDomain::from_xml(&xml)
                .map_err(provider_error)?
                .devices
                .interface
                .target
                .map(|t| t.dev)
                .ok_or(CaptureError::NoInterface(id))
        })
        .await
        .map_err(provider_error)??;
        let session = Tcpdump::start(
            &capture.tcpdump,
            interface,
            output,
            capture.max_bytes,
            exclusion(control),
        )
        .await?;
        Ok(Box::new(session))
    }
}

/// Filter expression leaving out the daemon's own connections to the guest,
/// which would otherwise fill the capture; `None` when it makes none.
fn exclusion(control: &ControlChannel) -> Option<String> {
    let ports: Vec<String> = control.ports.iter().map(|p| format!("port {p}")).collect();
    (!ports.is_empty()).then(|| {
        format!(
            "not (tcp and host {} and ({}))",
            control.host,
            ports.join(" or ")
        )
    })
}

/// Dropping the sender asks the supervisor to kill and reap its child. Neither
/// the session nor any independent size watcher ever has a copy of the pid.
struct Tcpdump {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<CaptureStats, CaptureError>>,
}

impl Tcpdump {
    async fn start(
        tcpdump: &Path,
        interface: String,
        output: &Path,
        max_bytes: u64,
        filter: Option<String>,
    ) -> Result<Self, CaptureError> {
        if max_bytes < pcap::HEADER_BYTES {
            return Err(provider_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                "capture.max_bytes cannot fit the 24-byte pcap header",
            )));
        }
        let file = tokio::fs::File::create(output)
            .await
            .map_err(provider_error)?;
        let mut child = Command::new(tcpdump)
            .args(["-i", &interface, "-w", "-", "-U", "-n", "-s", "0"])
            .args(filter)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|source| {
                provider_error(TcpdumpError::Spawn {
                    binary: tcpdump.to_owned(),
                    source,
                })
            })?;
        let mut diagnostics = Diagnostics {
            stderr: child.stderr.take().expect("stderr is piped"),
            tail: Vec::new(),
        };
        let startup = async {
            while diagnostics.read().await? {
                if diagnostics
                    .tail
                    .windows(b"listening on".len())
                    .any(|s| s == b"listening on")
                {
                    return Ok(None);
                }
            }
            child.wait().await.map(Some)
        };
        match timeout(GRACE, startup).await {
            Ok(Ok(None)) => {}
            Ok(Ok(Some(status))) => {
                return Err(provider_error(TcpdumpError::Exit {
                    reason: "exited before listening",
                    status,
                    detail: diagnostics.detail(),
                }));
            }
            Ok(Err(e)) => return Err(provider_error(e)),
            Err(source) => {
                child.kill().await.map_err(provider_error)?;
                return Err(provider_error(TcpdumpError::Timeout {
                    action: "waiting to listen",
                    detail: diagnostics.detail(),
                    source,
                }));
            }
        }
        let (stop, request) = oneshot::channel();
        let task = tokio::spawn(async move {
            let (bytes, truncated) =
                supervise(child, diagnostics, file, max_bytes, request, GRACE).await?;
            Ok(CaptureStats {
                interface,
                bytes,
                truncated,
            })
        });
        Ok(Self { stop, task })
    }
}

/// Keep a bounded tail, even for unterminated or non-UTF-8 diagnostics.
struct Diagnostics {
    stderr: ChildStderr,
    tail: Vec<u8>,
}

impl Diagnostics {
    async fn read(&mut self) -> io::Result<bool> {
        let mut chunk = [0; 4096];
        let n = self.stderr.read(&mut chunk).await?;
        if n == 0 {
            return Ok(false);
        }
        self.tail
            .drain(..self.tail.len().saturating_sub(chunk.len()));
        self.tail.extend_from_slice(&chunk[..n]);
        Ok(true)
    }

    fn detail(&self) -> String {
        let text = String::from_utf8_lossy(&self.tail);
        if text.trim().is_empty() {
            String::new()
        } else {
            format!(": {}", text.trim().replace('\n', "; "))
        }
    }
}

/// Drain both pipes while the child is stopping. In particular, SIGTERM can
/// interrupt a packet write; closing stdout then would turn a clean size stop
/// into SIGPIPE. Bytes after the limit are discarded in constant space.
async fn supervise(
    mut child: Child,
    mut diagnostics: Diagnostics,
    file: tokio::fs::File,
    max_bytes: u64,
    stop: oneshot::Receiver<()>,
    grace: Duration,
) -> Result<(u64, bool), CaptureError> {
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let (limit, reached) = oneshot::channel();
    let (exit, (capture, stderr)) = {
        let output = async {
            let result = pcap::save(&mut stdout, file, max_bytes).await;
            if !matches!(result, Ok((_, false))) {
                let _ = limit.send(());
                tokio::io::copy(&mut stdout, &mut tokio::io::sink()).await?;
            }
            result
        };
        let drain = async {
            while diagnostics.read().await? {}
            io::Result::Ok(())
        };
        let pipes = async { tokio::join!(output, drain) };
        let process = wait_for_exit(&mut child, stop, reached, grace);
        tokio::pin!(pipes, process);
        tokio::select! {
            exit = &mut process => (exit.map_err(provider_error)?, timeout(grace, pipes).await.map_err(provider_error)?),
            streams = &mut pipes => (process.await.map_err(provider_error)?, streams),
        }
    };
    match exit {
        Exit::Stopped => {}
        Exit::Failed(reason, status) => {
            return Err(provider_error(TcpdumpError::Exit {
                reason,
                status,
                detail: diagnostics.detail(),
            }));
        }
        Exit::Killed(source) => {
            return Err(provider_error(TcpdumpError::Timeout {
                action: "stopping",
                detail: diagnostics.detail(),
                source,
            }));
        }
    }
    stderr.map_err(provider_error)?;
    capture.map_err(provider_error)
}

enum Exit {
    Stopped,
    Failed(&'static str, ExitStatus),
    Killed(tokio::time::error::Elapsed),
}

async fn wait_for_exit(
    child: &mut Child,
    stop: oneshot::Receiver<()>,
    reached: oneshot::Receiver<()>,
    grace: Duration,
) -> io::Result<Exit> {
    tokio::select! {
        biased;
        status = child.wait() => return Ok(Exit::Failed("exited early", status?)),
        request = stop => if request.is_err() {
            child.kill().await?;
            return Ok(Exit::Stopped);
        },
        Ok(()) = reached => {}
    }
    if let Some(status) = child.try_wait()? {
        return Ok(Exit::Failed("exited early", status));
    }
    let pid =
        libc::pid_t::try_from(child.id().expect("unreaped child")).map_err(io::Error::other)?;
    // SAFETY: kill takes no pointers. This future exclusively borrows the
    // unreaped child and cannot be dropped between this pid lookup and kill.
    if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
        return Ok(Exit::Failed("exited early", child.wait().await?));
    }
    match timeout(grace, child.wait()).await {
        Ok(status) => {
            let status = status?;
            if status.success() || status.signal() == Some(libc::SIGTERM) {
                Ok(Exit::Stopped)
            } else {
                Ok(Exit::Failed("failed at shutdown", status))
            }
        }
        Err(source) => {
            child.kill().await?;
            Ok(Exit::Killed(source))
        }
    }
}

#[async_trait]
impl CaptureSession for Tcpdump {
    async fn stop(self: Box<Self>) -> Result<CaptureStats, CaptureError> {
        let _ = self.stop.send(());
        self.task.await.map_err(provider_error)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    use std::os::unix::fs::PermissionsExt;

    /// A stand-in for tcpdump which can stream a small classic pcap on stdout.
    fn fake_tcpdump(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("tcpdump");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn packets(dir: &Path) -> Vec<u8> {
        let mut bytes = vec![0; 24];
        bytes[..4].copy_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        for packet in [b"abcd", b"efgh"] {
            let mut record = [0; 16];
            record[8] = 4;
            record[12] = 4;
            bytes.extend(record);
            bytes.extend(packet);
        }
        std::fs::write(dir.join("tcpdump.pcap"), &bytes).unwrap();
        bytes
    }

    #[tokio::test]
    async fn the_control_channel_is_excluded_by_one_filter_argument() {
        let dir = tempfile::tempdir().unwrap();
        // Fails with the last argument, so the filter must be one argument.
        let bin = fake_tcpdump(
            dir.path(),
            "for last; do :; done; echo \"[$last]\" >&2; exit 1",
        );
        let control = ControlChannel {
            host: "192.168.161.1".parse().unwrap(),
            ports: vec![50051, 50052],
        };
        let error = Tcpdump::start(
            &bin,
            "vnet7".into(),
            &dir.path().join("c.pcap"),
            100,
            exclusion(&control),
        )
        .await
        .err()
        .expect("start fails");
        let cause = error.source().unwrap().to_string();
        assert!(
            cause.contains("[not (tcp and host 192.168.161.1 and (port 50051 or port 50052))]"),
            "{cause}"
        );

        let silent = ControlChannel {
            ports: Vec::new(),
            ..control
        };
        assert_eq!(exclusion(&silent), None);
    }

    #[tokio::test]
    async fn stop_terminates_tcpdump_and_reports_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let data = packets(dir.path());
        let bin = fake_tcpdump(
            dir.path(),
            "cat \"$0.pcap\"; echo \"listening on $2\" >&2; exec sleep 60",
        );
        let out = dir.path().join("capture.pcap");
        let session = Tcpdump::start(&bin, "vnet7".into(), &out, 1 << 20, None)
            .await
            .expect("listening");
        let stats = Box::new(session).stop().await.expect("stopped");
        assert_eq!(
            stats,
            CaptureStats {
                interface: "vnet7".into(),
                bytes: 64,
                truncated: false
            }
        );
        assert_eq!(std::fs::read(out).unwrap(), data);
    }

    #[tokio::test]
    async fn startup_failure_carries_tcpdump_stderr_and_status() {
        let dir = tempfile::tempdir().unwrap();
        let bin = fake_tcpdump(
            dir.path(),
            "echo \"tcpdump: $2: You don't have permission to perform this capture\" >&2; exit 7",
        );
        let error = Tcpdump::start(&bin, "vnet7".into(), &dir.path().join("c.pcap"), 100, None)
            .await
            .err()
            .expect("start fails");
        let cause = error.source().unwrap().to_string();
        assert!(
            cause.contains("vnet7: You don't have permission"),
            "{cause}"
        );
        assert!(cause.contains("exit status: 7"), "{cause}");
    }

    #[tokio::test]
    async fn spawn_failure_keeps_the_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let error = Tcpdump::start(
            &dir.path().join("missing"),
            "vnet7".into(),
            &dir.path().join("c.pcap"),
            100,
            None,
        )
        .await
        .err()
        .expect("start fails");
        let cause = error
            .source()
            .unwrap()
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap();
        assert_eq!(cause.kind(), io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn runtime_failure_is_not_reported_as_a_capture() {
        let dir = tempfile::tempdir().unwrap();
        packets(dir.path());
        let bin = fake_tcpdump(
            dir.path(),
            "trap '' TERM; cat \"$0.pcap\"; echo \"listening on $2\" >&2; echo 'interface disappeared' >&2; exit 42",
        );
        let out = dir.path().join("capture.pcap");
        let session = Tcpdump::start(&bin, "vnet7".into(), &out, 100, None)
            .await
            .expect("listening");
        let error = Box::new(session).stop().await.unwrap_err();
        let cause = error.source().unwrap().to_string();
        assert!(cause.contains("exit status: 42"), "{cause}");
        assert!(cause.contains("interface disappeared"), "{cause}");
    }

    #[tokio::test]
    async fn size_stop_reaps_tcpdump_and_keeps_only_the_first_packet() {
        let dir = tempfile::tempdir().unwrap();
        let data = packets(dir.path());
        let bin = fake_tcpdump(
            dir.path(),
            "cat \"$0.pcap\"; echo \"listening on $2\" >&2; exec sleep 60",
        );
        let out = dir.path().join("capture.pcap");
        let session = Tcpdump::start(&bin, "vnet7".into(), &out, 63, None)
            .await
            .expect("listening");
        let stats = timeout(Duration::from_secs(2), session.task)
            .await
            .expect("size limit stops tcpdump")
            .unwrap()
            .unwrap();
        assert!(stats.truncated);
        assert_eq!(stats.bytes, 44);
        assert_eq!(std::fs::read(out).unwrap(), &data[..44]);
    }

    #[tokio::test]
    async fn cancellation_kills_and_reaps_the_owned_child() {
        let mut child = Command::new("sleep")
            .arg("60")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (stop, request) = oneshot::channel();
        let (_limit, reached) = oneshot::channel();
        drop(stop);
        timeout(
            Duration::from_secs(2),
            wait_for_exit(&mut child, request, reached, GRACE),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            child.try_wait().unwrap().unwrap().signal(),
            Some(libc::SIGKILL)
        );
    }

    #[tokio::test]
    async fn forced_kill_after_ignored_term_is_a_failure() {
        let mut child = Command::new("sh")
            .args(["-c", "trap '' TERM; echo ready; exec sleep 60"])
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        child
            .stdout
            .take()
            .unwrap()
            .read_exact(&mut [0; 6])
            .await
            .unwrap();
        let (stop, request) = oneshot::channel();
        let (_limit, reached) = oneshot::channel();
        stop.send(()).unwrap();
        let exit = wait_for_exit(&mut child, request, reached, Duration::from_millis(20))
            .await
            .unwrap();
        assert!(matches!(exit, Exit::Killed(_)));
        assert_eq!(
            child.try_wait().unwrap().unwrap().signal(),
            Some(libc::SIGKILL)
        );
    }
}
