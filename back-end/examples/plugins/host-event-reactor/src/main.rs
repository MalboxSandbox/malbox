extern crate malbox_plugin_sdk as malbox;

use malbox::prelude::*;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

/// A host plugin that does no job: it only reacts to events.
///
/// System events (task lifecycle, configuration reloads) reach it whether
/// or not it takes part in a detonation; list it in a detonation's
/// `plugins` to also receive that detonation's events. It annotates the
/// detonation timeline with `ctx.note` and pushes a summary of what it saw
/// when the detonation stops.
#[derive(Default)]
struct EventReactor {
    tasks_completed: AtomicU32,
    tasks_failed: AtomicU32,
    /// What each running detonation has shown so far, by task id. One plugin
    /// process can take part in several detonations at once.
    detonations: Mutex<HashMap<i32, DetonationLog>>,
}

/// Everything one detonation's events told us, pushed as `event_summary`
/// when it stops.
#[derive(Debug, Default, Serialize)]
struct DetonationLog {
    sample_pid: Option<u32>,
    sample_image: Option<String>,
    /// Exit code of the sample's root process, once it exited.
    sample_exit_code: Option<Option<i32>>,
    processes_exited: u32,
    reboots: u32,
    /// Processes the guest example reported under the sample, when it did.
    process_tree_size: Option<usize>,
    stop_reason: Option<String>,
}

impl EventReactor {
    /// Run `update` on the log of the detonation `ctx` belongs to.
    fn with_log<T>(&self, ctx: &Context, update: impl FnOnce(&mut DetonationLog) -> T) -> T {
        let mut detonations = self
            .detonations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        update(detonations.entry(ctx.task().id()).or_default())
    }
}

#[malbox::handlers]
impl EventReactor {
    #[malbox::on_start]
    fn init(&self) -> Result<()> {
        info!("EventReactor started - listening for system and detonation events");
        Ok(())
    }

    // ── System events: delivered to every host plugin ──────────────────

    #[malbox::on_event(ConfigReloaded)]
    fn on_config_reload(&self) {
        info!("Configuration reloaded");
    }

    #[malbox::on_event(TaskCompleted)]
    fn on_task_done(&self, _ctx: &Context, task_id: i32) {
        let total = self.tasks_completed.fetch_add(1, Ordering::Relaxed) + 1;
        info!(task_id, total, "Task completed");
    }

    #[malbox::on_event(TaskFailed)]
    fn on_task_failed(&self, _ctx: &Context, task_id: i32) {
        let total = self.tasks_failed.fetch_add(1, Ordering::Relaxed) + 1;
        warn!(task_id, total, "Task failed - could trigger alerting logic");
    }

    // ── Detonation events: only while listed in a detonation's plugins ──

    /// The plugin counts as ready once this returns; the sample is not
    /// launched before that.
    #[malbox::on_event(DetonationStarted)]
    fn on_detonation_started(&self, ctx: &Context) -> Result<()> {
        self.with_log(ctx, |log| *log = DetonationLog::default());
        ctx.note("watching this detonation")
    }

    /// A suspended sample stays suspended until this returns: this is where
    /// a monitor would attach to `sample.pid`.
    #[malbox::on_event(SampleCreated)]
    fn on_sample_created(&self, ctx: &Context, sample: &SampleProcess) -> Result<()> {
        self.with_log(ctx, |log| {
            log.sample_pid = Some(sample.pid);
            log.sample_image = Some(sample.image.clone());
        });
        let state = if sample.suspended {
            "suspended"
        } else {
            "running"
        };
        ctx.note(&format!(
            "sample {} started as pid {} ({state})",
            sample.image, sample.pid
        ))
    }

    /// Needs a process creator with the `exit` capability, such as the
    /// default `malbox.agent`.
    #[malbox::on_event(ProcessExited)]
    fn on_process_exited(&self, ctx: &Context, exit: &ProcessExit) -> Result<()> {
        let is_sample = self.with_log(ctx, |log| {
            log.processes_exited += 1;
            let is_sample = log.sample_pid == Some(exit.pid);
            if is_sample {
                log.sample_exit_code = Some(exit.exit_code);
            }
            is_sample
        });
        if !is_sample {
            return Ok(());
        }
        let code = exit
            .exit_code
            .map_or_else(|| "no exit code".to_owned(), |c| format!("exit code {c}"));
        ctx.note(&format!("sample root process exited ({code})"))
    }

    #[malbox::on_event(Reboot)]
    fn on_reboot(&self, ctx: &Context, phase: RebootPhase) -> Result<()> {
        if phase == RebootPhase::Done {
            self.with_log(ctx, |log| log.reboots += 1);
        }
        ctx.note(&format!("guest reboot: {}", phase.as_str()))
    }

    /// `sample.process_tree` is published with `ctx.emit` by the Rust guest
    /// example once it has walked the sample's process tree; its data is
    /// `{"root_pid": <u32>, "processes": [...]}`. Only events of this kind
    /// reach the handler: the generated dispatcher filters on `kind`.
    #[malbox::on_event(Custom, kind = "sample.process_tree")]
    fn on_process_tree(&self, ctx: &Context, event: &CustomEvent) -> Result<()> {
        let (root_pid, count) = process_tree_summary(&event.data);
        self.with_log(ctx, |log| log.process_tree_size = Some(count));
        let root = root_pid.map_or_else(|| "unknown".to_owned(), |pid| pid.to_string());
        ctx.note(&format!(
            "{} reported {count} process(es) under root pid {root}",
            event.source
        ))
    }

    /// The detonation is over; later session requests fail with `stopped`,
    /// but results can still be pushed.
    #[malbox::on_event(DetonationStopped)]
    fn on_detonation_stopped(&self, ctx: &Context, stop: &DetonationStop) -> Result<()> {
        let mut log = {
            let mut detonations = self
                .detonations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            detonations.remove(&ctx.task().id()).unwrap_or_default()
        };
        log.stop_reason = Some(stop.reason.clone());
        info!(task_id = ctx.task().id(), reason = %stop.reason, "Detonation stopped");
        ctx.results()
            .push(PluginResult::json("event_summary", &log)?)
    }

    #[malbox::on_stop]
    fn shutdown(&self) -> Result<()> {
        info!(
            completed = self.tasks_completed.load(Ordering::Relaxed),
            failed = self.tasks_failed.load(Ordering::Relaxed),
            "EventReactor shutting down"
        );
        Ok(())
    }
}

/// Root pid and process count of a `sample.process_tree` payload. The event
/// comes from another plugin, so a malformed payload is tolerated rather
/// than trusted.
fn process_tree_summary(data: &serde_json::Value) -> (Option<u32>, usize) {
    let root_pid = data
        .get("root_pid")
        .and_then(serde_json::Value::as_u64)
        .and_then(|pid| u32::try_from(pid).ok());
    let count = data
        .get("processes")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    (root_pid, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn process_tree_payload_is_summarized() {
        let data = json!({
            "root_pid": 412,
            "processes": [{"pid": 412}, {"pid": 413, "ppid": 412}],
        });
        assert_eq!(process_tree_summary(&data), (Some(412), 2));
    }

    #[test]
    fn malformed_process_tree_payload_is_tolerated() {
        assert_eq!(process_tree_summary(&json!({"root_pid": -1})), (None, 0));
        assert_eq!(process_tree_summary(&json!("garbage")), (None, 0));
        assert_eq!(
            process_tree_summary(&json!({"root_pid": 5_000_000_000_u64, "processes": {}})),
            (None, 0)
        );
    }
}
