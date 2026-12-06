//! Host plugin driving the restricted-runtime integration tests.
//!
//! Reads `script.json` from its plugin directory: each task runs `command`
//! (with every `{sample}` argument replaced by the sample path) and pushes
//! its stdout, a JSON report, as the task's report. An optional `server` is
//! started before the plugin connects and must accept connections on
//! `ready_unix` first.

use malbox_plugin_manifest::parse_manifest_unchecked;
use malbox_plugin_sdk::report::{IntoPluginResult, SCHEMA_VERSION};
use malbox_plugin_sdk::{Context, HealthStatus, HostPlugin, Plugin, PluginMeta, Report, SdkError};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Placeholder argument replaced by the sample path.
const SAMPLE: &str = "{sample}";
/// stderr lines quoted in the error of a failed command.
const TAIL_LINES: usize = 20;
const READY_POLL: Duration = Duration::from_millis(100);

/// `script.json`: what the plugin runs.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Script {
    /// Command run per task.
    command: Vec<String>,
    /// Long-running server started before the plugin connects.
    #[serde(default)]
    server: Option<Vec<String>>,
    /// Unix socket the server listens on once ready.
    #[serde(default)]
    ready_unix: Option<String>,
    /// How long the server may take to become ready.
    #[serde(default = "sixty")]
    ready_timeout_secs: u64,
}

fn sixty() -> u64 {
    60
}

struct TestPlugin {
    name: String,
    version: String,
    command: Vec<String>,
    server: Mutex<Option<Child>>,
}

fn main() -> ExitCode {
    let plugin = match TestPlugin::load() {
        Ok(plugin) => plugin,
        Err(e) => return fail(&e),
    };
    let meta = PluginMeta::new(plugin.name.clone(), plugin.version.clone());
    match malbox_plugin_sdk::run_host(plugin, meta) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e.to_string()),
    }
}

#[expect(
    clippy::print_stderr,
    reason = "the daemon logs the plugin's stderr; tracing is not set up"
)]
fn fail(message: &str) -> ExitCode {
    eprintln!("malbox-restricted-test-plugin: {message}");
    ExitCode::FAILURE
}

impl TestPlugin {
    fn load() -> Result<Self, String> {
        let dir = malbox_plugin_sdk::plugin_dir().ok_or("MALBOX_PLUGIN_DIR is not set")?;
        let manifest_path = dir.join("plugin.toml");
        let manifest = parse_manifest_unchecked(&manifest_path)
            .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
        let script_path = dir.join("script.json");
        let script: Script = std::fs::read(&script_path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| e.to_string()))
            .map_err(|e| format!("{}: {e}", script_path.display()))?;
        let server = match &script.server {
            Some(argv) => Some(start_server(argv, &script)?),
            None => None,
        };
        Ok(Self {
            name: manifest.plugin.name,
            version: manifest.plugin.version,
            command: script.command,
            server: Mutex::new(server),
        })
    }

    fn server(&self) -> MutexGuard<'_, Option<Child>> {
        self.server.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Start `argv` and wait until it accepts connections on `ready_unix`.
fn start_server(argv: &[String], script: &Script) -> Result<Child, String> {
    let (program, program_args) = argv.split_first().ok_or("server must not be empty")?;
    let ready = script
        .ready_unix
        .as_deref()
        .ok_or("server needs ready_unix")?;
    let mut child = Command::new(program)
        .args(program_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot start server {program}: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(script.ready_timeout_secs);
    loop {
        if UnixStream::connect(ready).is_ok() {
            return Ok(child);
        }
        let exited = !matches!(child.try_wait(), Ok(None));
        if exited || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("server not ready".into());
        }
        std::thread::sleep(READY_POLL);
    }
}

fn plugin_error(message: String) -> SdkError {
    SdkError::Plugin(message.into())
}

/// Copy `src` line by line to this process's stderr, verbatim, and return
/// its last [`TAIL_LINES`] lines.
fn forward_stderr(src: impl Read) -> VecDeque<String> {
    let mut reader = BufReader::new(src);
    let mut tail = VecDeque::with_capacity(TAIL_LINES);
    let mut line = Vec::new();
    let mut stderr = std::io::stderr();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return tail,
            Ok(_) => {}
        }
        let _ = stderr.write_all(&line);
        if tail.len() == TAIL_LINES {
            tail.pop_front();
        }
        let text = String::from_utf8_lossy(&line);
        tail.push_back(text.trim_end_matches(['\n', '\r']).to_owned());
    }
}

impl TestPlugin {
    fn run(&self, sample: &Path) -> Result<Report, SdkError> {
        let argv: Vec<&std::ffi::OsStr> = self
            .command
            .iter()
            .map(|arg| {
                if arg == SAMPLE {
                    sample.as_os_str()
                } else {
                    arg.as_ref()
                }
            })
            .collect();
        let (program, program_args) = argv
            .split_first()
            .ok_or_else(|| plugin_error("command must not be empty".into()))?;
        let mut child = Command::new(program)
            .args(program_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| plugin_error(format!("cannot start {}: {e}", program.display())))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| plugin_error("stderr is not piped".into()))?;
        let forwarder = std::thread::spawn(move || forward_stderr(stderr));
        let mut stdout = Vec::new();
        if let Some(mut pipe) = child.stdout.take() {
            pipe.read_to_end(&mut stdout)?;
        }
        let status = child.wait()?;
        let tail = forwarder
            .join()
            .map_err(|_| plugin_error("stderr forwarder panicked".into()))?;
        if !status.success() {
            let tail = Vec::from(tail).join("\n");
            return Err(plugin_error(format!(
                "command exited with {status}: {tail}"
            )));
        }

        let mut value: serde_json::Value = serde_json::from_slice(&stdout)
            .map_err(|e| plugin_error(format!("output is not JSON: {e}")))?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| plugin_error("output is not a JSON object".into()))?;
        object.insert(
            "plugin".into(),
            json!({ "id": self.name, "version": self.version }),
        );
        object
            .entry("schema_version")
            .or_insert_with(|| json!(SCHEMA_VERSION));
        serde_json::from_value(value)
            .map_err(|e| plugin_error(format!("output is not a valid report: {e}")))
    }
}

impl Plugin for TestPlugin {
    fn health_check(&self) -> HealthStatus {
        match self.server().as_mut().map(Child::try_wait) {
            Some(Ok(None)) | None => HealthStatus::ready(),
            Some(_) => HealthStatus::not_ready("server exited"),
        }
    }
}

impl HostPlugin for TestPlugin {
    fn on_start(&self, _config: HashMap<String, String>) -> malbox_plugin_sdk::Result<()> {
        Ok(())
    }

    fn on_stop(&self) -> malbox_plugin_sdk::Result<()> {
        if let Some(mut child) = self.server().take() {
            let _ = child.kill();
            child.wait()?;
        }
        Ok(())
    }

    fn on_task(&self, ctx: &Context) -> malbox_plugin_sdk::Result<()> {
        let report = self.run(ctx.task().sample_path())?;
        ctx.results().push(report.into_plugin_result()?)
    }
}
