//! Daemon-side log router for guest plugin log streams.
//!
//! When the daemon opens a `StreamLogs` RPC to a guest plugin, the returned
//! `tonic::Streaming<LogEntry>` is handed to [`spawn_log_consumer`] which
//! spawns a background task that:
//!
//! 1. Forwards each log entry to the daemon's own tracing system so operators
//!    see plugin output in the daemon log.
//! 2. Captures each entry as a formatted line in memory, so the scheduler
//!    can store it with the job the plugin ran for.

use std::time::Duration;

use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::{Stream, StreamExt as _};
use tracing::{debug, error, info, trace, warn};

use crate::discovery::types::PluginId;
use malbox_plugin_transport::grpc::proto;

/// Bytes of formatted lines kept per capture; later lines are not kept.
const GUEST_LOG_CAPTURE_BYTES: usize = 8 << 20;

/// How long after a stop entries still arriving are kept, at most.
const STOP_DRAIN: Duration = Duration::from_millis(250);

/// Formatted log lines a guest plugin streamed during one registration.
#[derive(Debug, Default)]
pub struct CapturedGuestLog {
    /// Lines of `[timestamp_ns] [LEVEL] [target] message {fields}`, each
    /// ending in `\n`.
    pub text: Vec<u8>,
    /// Whether lines were left out because the capture was full.
    pub truncated: bool,
}

impl CapturedGuestLog {
    fn push_line(&mut self, line: &str) {
        if self.truncated {
            return;
        }
        if self.text.len() + line.len() + 1 > GUEST_LOG_CAPTURE_BYTES {
            self.truncated = true;
            return;
        }
        self.text.extend_from_slice(line.as_bytes());
        self.text.push(b'\n');
    }
}

/// A running guest log capture.
#[derive(Debug)]
pub struct GuestLog {
    stop: oneshot::Sender<()>,
    task: JoinHandle<CapturedGuestLog>,
}

impl GuestLog {
    /// Stop capturing and return what was captured. Entries still arriving
    /// within 250 ms of the stop are kept.
    pub async fn finish(self) -> CapturedGuestLog {
        let _ = self.stop.send(());
        self.task.await.unwrap_or_default()
    }
}

/// Spawn a background task that consumes a guest plugin's log stream,
/// forwarding each entry to the daemon's tracing and capturing it until
/// [`GuestLog::finish`], the end of the stream or a stream error.
pub(crate) fn spawn_log_consumer<S>(plugin_id: PluginId, mut stream: S) -> GuestLog
where
    S: Stream<Item = Result<proto::LogEntry, tonic::Status>> + Unpin + Send + 'static,
{
    let (stop, mut stop_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut captured = CapturedGuestLog::default();
        let mut keep = |entry: &proto::LogEntry| {
            forward_to_tracing(&plugin_id, entry);
            if !captured.truncated {
                captured.push_line(&format_entry(entry));
            }
        };
        let stopped = loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break true,
                msg = stream.next() => match msg {
                    Some(Ok(entry)) => keep(&entry),
                    Some(Err(e)) => {
                        warn!(plugin = %plugin_id, error = %e, "log stream error, stopping consumer");
                        break false;
                    }
                    None => {
                        debug!(plugin = %plugin_id, "log stream ended (EOF)");
                        break false;
                    }
                },
            }
        };
        if stopped {
            // One deadline for the whole drain: a guest that keeps logging
            // must not hold up the job.
            let deadline = tokio::time::Instant::now() + STOP_DRAIN;
            while let Ok(Some(Ok(entry))) = tokio::time::timeout_at(deadline, stream.next()).await {
                keep(&entry);
            }
        }
        captured
    });
    GuestLog { stop, task }
}

/// Forward a single log entry to the daemon's tracing system.
///
/// Maps the proto `LogLevel` back to the corresponding tracing macro and emits
/// the message with `plugin` and `target` span fields so operators can filter
/// guest plugin output in the daemon log.
fn forward_to_tracing(plugin_id: &PluginId, entry: &proto::LogEntry) {
    let level = proto::LogLevel::try_from(entry.level).unwrap_or(proto::LogLevel::Info);
    let target = &entry.target;

    let message = if entry.fields.is_empty() {
        entry.message.clone()
    } else {
        let fields: Vec<String> = entry
            .fields
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        format!("{} {{{}}}", entry.message, fields.join(", "))
    };

    match level {
        proto::LogLevel::Trace => {
            trace!(
                target: "guest",
                plugin = %plugin_id,
                guest_target = %target,
                "{}", message
            );
        }
        proto::LogLevel::Debug => {
            debug!(
                target: "guest",
                plugin = %plugin_id,
                guest_target = %target,
                "{}", message
            );
        }
        proto::LogLevel::Info => {
            info!(
                target: "guest",
                plugin = %plugin_id,
                guest_target = %target,
                "{}", message
            );
        }
        proto::LogLevel::Warn => {
            warn!(
                target: "guest",
                plugin = %plugin_id,
                guest_target = %target,
                "{}", message
            );
        }
        proto::LogLevel::Error => {
            error!(
                target: "guest",
                plugin = %plugin_id,
                guest_target = %target,
                "{}", message
            );
        }
    }
}

/// One log entry as a line without its newline:
/// `[timestamp_ns] [LEVEL] [target] message {fields}`.
fn format_entry(entry: &proto::LogEntry) -> String {
    let level = proto::LogLevel::try_from(entry.level).unwrap_or(proto::LogLevel::Info);
    let level_str = match level {
        proto::LogLevel::Trace => "TRACE",
        proto::LogLevel::Debug => "DEBUG",
        proto::LogLevel::Info => "INFO",
        proto::LogLevel::Warn => "WARN",
        proto::LogLevel::Error => "ERROR",
    };

    let fields_str = if entry.fields.is_empty() {
        String::new()
    } else {
        let pairs: Vec<String> = entry
            .fields
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        format!(" {{{}}}", pairs.join(", "))
    };

    // Every text part is plugin-controlled: strip escape sequences and
    // control characters so the log cannot forge lines or drive a terminal.
    let line = strip_terminal_controls(
        format!("[{}] {}{}", entry.target, entry.message, fields_str).as_bytes(),
    );
    format!("[{}] [{}] {}", entry.timestamp_ns, level_str, line)
}

/// Plugin-controlled text made safe for a log file or terminal: CSI escape
/// sequences (`ESC [ params intermediates final`) and every control
/// character except tab removed, invalid UTF-8 replaced.
fn strip_terminal_controls(raw: &[u8]) -> String {
    let mut kept = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == 0x1b && raw.get(i + 1) == Some(&b'[') {
            let mut j = i + 2;
            while raw.get(j).is_some_and(|b| (0x30..=0x3f).contains(b)) {
                j += 1;
            }
            while raw.get(j).is_some_and(|b| (0x20..=0x2f).contains(b)) {
                j += 1;
            }
            if raw.get(j).is_some_and(|b| (0x40..=0x7e).contains(b)) {
                i = j + 1;
                continue;
            }
        }
        kept.push(raw[i]);
        i += 1;
    }
    let mut line = String::from_utf8_lossy(&kept).into_owned();
    line.retain(|c| c == '\t' || !c.is_control());
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_escapes_and_controls() {
        assert_eq!(
            strip_terminal_controls(b"\x1b[1;31mred\x1b[0m\tok\r\x07\x1b]x"),
            "red\tok]x"
        );
        assert_eq!(strip_terminal_controls(b"\x1b[?25l\x1b[2Jdone"), "done");
        assert_eq!(
            strip_terminal_controls("caf\u{e9} \u{9b}x".as_bytes()),
            "caf\u{e9} x"
        );
    }

    #[test]
    fn plugin_log_lines_never_contain_escapes_or_forged_lines() {
        let entry = proto::LogEntry {
            timestamp_ns: 1,
            level: i32::from(proto::LogLevel::Warn),
            target: "tool\x1b[2J".into(),
            message: "\x1b[31mred\x1b[0m\n[2] [ERROR] [forged] line".into(),
            fields: std::collections::HashMap::from([("k".into(), "v\r\x07".into())]),
        };
        assert_eq!(
            format_entry(&entry),
            "[1] [WARN] [tool] red[2] [ERROR] [forged] line {k=v}",
            "escapes and control characters must be stripped"
        );
    }

    fn entry(timestamp_ns: u64, message: String) -> proto::LogEntry {
        proto::LogEntry {
            timestamp_ns,
            level: i32::from(proto::LogLevel::Info),
            target: "mon".into(),
            message,
            fields: std::collections::HashMap::new(),
        }
    }

    #[tokio::test]
    async fn capture_stops_at_its_cap() {
        let entries = (0..3000).map(|i| Ok(entry(i, "x".repeat(4096))));
        let log = spawn_log_consumer(PluginId::new("mon"), tokio_stream::iter(entries));
        let captured = log.finish().await;
        assert!(captured.truncated);
        assert!(captured.text.len() <= GUEST_LOG_CAPTURE_BYTES);
    }

    #[tokio::test]
    async fn finish_returns_while_the_guest_keeps_logging() {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while tx.send(Ok(entry(1, "tick".into()))).is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let log = spawn_log_consumer(
            PluginId::new("mon"),
            tokio_stream::wrappers::UnboundedReceiverStream::new(rx),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        let captured = tokio::time::timeout(Duration::from_secs(2), log.finish())
            .await
            .expect("the drain ends at its deadline");
        assert!(captured.text.starts_with(b"[1] [INFO] [mon] tick\n"));
    }

    #[tokio::test]
    async fn finish_keeps_every_streamed_line() {
        let entries = vec![entry(1, "up".into()), entry(2, "down".into())];
        let expected = format!(
            "{}\n{}\n",
            format_entry(&entries[0]),
            format_entry(&entries[1])
        );
        let log = spawn_log_consumer(
            PluginId::new("mon"),
            tokio_stream::iter(entries.into_iter().map(Ok)),
        );
        let captured = log.finish().await;
        assert!(!captured.truncated);
        assert_eq!(String::from_utf8(captured.text).unwrap(), expected);
    }
}
