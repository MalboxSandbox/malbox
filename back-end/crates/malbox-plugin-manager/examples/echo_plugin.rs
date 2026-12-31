//! Host test plugin driven by the plugin manager's integration tests.
//!
//! Every task reads the config key `echo.mode`:
//! - `ok`: pushes JSON `echo` with this process's pid, the plugin directory
//!   and the sample's size;
//! - `error`: fails with code `unavailable` and message `boom`;
//! - `sleep`: writes `<plugin_dir>/sleep-<pid>.pid`, then sleeps 600 s;
//! - `abort`: aborts the process;
//! - `spawn`: starts `sleep 600`, writes its pid to
//!   `<plugin_dir>/grandchild.pid`, then sleeps 600 s;
//! - `spawn-pgrp`: like `spawn`, but `sleep` leads a process group of its
//!   own;
//! - `detach`: starts `sleep 600`, writes its pid to
//!   `<plugin_dir>/grandchild.pid` and finishes, leaving it running;
//! - `big`: pushes bytes `big` of `echo.size` bytes;
//! - `reports`: reads the report index and every report in it, then pushes
//!   JSON `reports` = `{"entries": [...], "reports": [...]}`.
//!
//! In a detonation the plugin adds the note `echo joined the detonation`
//! when it starts and otherwise only receives events.

use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use malbox_plugin_sdk::{
    AnalyzeArtifact, Context, Event, FailureCode, HostJobs, HostPlugin, PluginMeta, PluginResult,
    SdkError,
};

/// How long the `sleep` and `spawn` modes block.
const SLEEP: Duration = Duration::from_secs(600);

struct EchoPlugin;

impl HostPlugin for EchoPlugin {
    fn on_event(&self, ctx: &Context, event: &Event) -> malbox_plugin_sdk::Result<()> {
        if matches!(event, Event::DetonationStarted) {
            ctx.note("echo joined the detonation")?;
        }
        Ok(())
    }

    fn jobs(&self) -> HostJobs<Self> {
        HostJobs::new().analyze_artifact()
    }
}

impl AnalyzeArtifact for EchoPlugin {
    fn analyze_artifact(&self, ctx: &Context) -> malbox_plugin_sdk::Result<()> {
        let task = ctx.task();
        match task.config_value("echo.mode").unwrap_or("ok") {
            "ok" => {
                let sample_len = std::fs::metadata(task.sample_path())?.len();
                let report = serde_json::json!({
                    "pid": std::process::id(),
                    "plugin_dir": malbox_plugin_sdk::plugin_dir(),
                    "sample_len": sample_len,
                });
                ctx.results().push(PluginResult::json("echo", &report)?)
            }
            "error" => Err(SdkError::failed(FailureCode::Unavailable, "boom")),
            "sleep" => {
                let marker = dir()?.join(format!("sleep-{}.pid", std::process::id()));
                std::fs::write(marker, std::process::id().to_string())?;
                std::thread::sleep(SLEEP);
                Ok(())
            }
            "abort" => std::process::abort(),
            "spawn" => spawn_and_block(Command::new("sleep").arg("600")),
            "spawn-pgrp" => spawn_and_block(Command::new("sleep").arg("600").process_group(0)),
            "detach" => {
                let child = Command::new("sleep").arg("600").spawn()?;
                std::fs::write(dir()?.join("grandchild.pid"), child.id().to_string())?;
                Ok(())
            }
            "reports" => {
                let entries = task.report_index()?;
                let reports = entries
                    .iter()
                    .map(|e| task.report(e.id))
                    .collect::<malbox_plugin_sdk::Result<Vec<_>>>()?;
                let body = serde_json::json!({ "entries": entries, "reports": reports });
                ctx.results().push(PluginResult::json("reports", &body)?)
            }
            "big" => {
                let size = task
                    .config_value("echo.size")
                    .and_then(|v| v.parse::<usize>().ok())
                    .ok_or_else(|| SdkError::Plugin("echo.size must be a byte count".into()))?;
                ctx.results()
                    .push(PluginResult::bytes("big", vec![0x42; size]))
            }
            other => Err(SdkError::Plugin(
                format!("unknown echo.mode {other:?}").into(),
            )),
        }
    }
}

/// The plugin directory the daemon passed.
fn dir() -> malbox_plugin_sdk::Result<PathBuf> {
    malbox_plugin_sdk::plugin_dir()
        .ok_or_else(|| SdkError::Init("MALBOX_PLUGIN_DIR is not set".into()))
}

/// Start `command`, write its pid to `<plugin_dir>/grandchild.pid`, then
/// block for [`SLEEP`].
fn spawn_and_block(command: &mut Command) -> malbox_plugin_sdk::Result<()> {
    let child = command.spawn()?;
    std::fs::write(dir()?.join("grandchild.pid"), child.id().to_string())?;
    std::thread::sleep(SLEEP);
    Ok(())
}

fn main() {
    malbox_plugin_sdk::run_host(EchoPlugin, PluginMeta::new("echo", "1.0.0"))
        .expect("echo plugin runtime error");
}
