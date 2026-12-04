//! End-to-end tests against a private rootless `podman system service`.
//!
//! Skipped unless `MALBOX_TEST_PODMAN=1`; need network access to pull
//! `alpine:3.20`. `capa_end_to_end` also needs `MALBOX_TEST_CAPA=1` and the
//! image built by `images/capa/build-image.sh`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use malbox::Context;
use malbox::context::message::TaskResultMessage;
use malbox_machinery::provider::TomlValue;
use malbox_machinery::{Arch, CreateMachineParams, Platform};
use serde_json::Value;
use tempfile::TempDir;
use tokio::sync::mpsc;

use crate::{Paths, Tools};

const ALPINE: &str = "docker.io/library/alpine:3.20";

/// One state directory for every test: tool containers are global to the
/// engine, so concurrent instances must see each other's locks.
static STATE: LazyLock<TempDir> = LazyLock::new(|| TempDir::new().expect("state dir"));

fn enabled() -> bool {
    if std::env::var("MALBOX_TEST_PODMAN").as_deref() == Ok("1") {
        true
    } else {
        eprintln!("skipping: set MALBOX_TEST_PODMAN=1");
        false
    }
}

/// A private `podman system service`, killed on drop.
struct PodmanService {
    child: Child,
    socket: PathBuf,
    _dir: TempDir,
}

impl PodmanService {
    fn start() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let socket = dir.path().join("podman.sock");
        let child = Command::new("podman")
            .args(["system", "service", "--time=0"])
            .arg(format!("unix://{}", socket.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("start podman system service");
        let deadline = Instant::now() + Duration::from_secs(20);
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(
                Instant::now() < deadline,
                "podman system service did not listen"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        Self {
            child,
            socket,
            _dir: dir,
        }
    }

    fn uri(&self) -> String {
        format!("unix://{}", self.socket.display())
    }
}

impl Drop for PodmanService {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A tools directory with `tools.toml` and one tool `t`, plus a sample.
struct Env {
    podman: PodmanService,
    root: TempDir,
}

impl Env {
    fn new(settings: &str, tools: &[(&str, &str)]) -> Self {
        let podman = PodmanService::start();
        let root = TempDir::new().expect("tempdir");
        let config = root.path().join("config");
        std::fs::create_dir(&config).expect("config dir");
        std::fs::write(
            config.join("tools.toml"),
            format!("socket = \"{}\"\n{settings}", podman.uri()),
        )
        .expect("write tools.toml");
        for (name, body) in tools {
            std::fs::write(config.join(format!("{name}.toml")), body).expect("write tool file");
        }
        Self { podman, root }
    }

    fn config_dir(&self) -> PathBuf {
        self.root.path().join("config")
    }

    fn paths(&self) -> Paths {
        Paths {
            config_dir: self.config_dir(),
            data_dir: self.root.path().join("data"),
            state_dir: STATE.path().to_path_buf(),
        }
    }

    fn start(&self) -> Started {
        Started(Tools::start(self.paths()).expect("tools start"))
    }

    fn sample(&self, name: &str, data: &[u8]) -> PathBuf {
        let path = self.root.path().join(name);
        std::fs::write(&path, data).expect("write sample");
        path
    }
}

/// Stops the tools on drop, so a failing test leaves no container behind.
struct Started(Tools);

impl Drop for Started {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// A tool file with a minimal head.
fn tool_file(body: &str) -> String {
    format!("image = \"{ALPINE}\"\naccepts = \".*\"\n{body}")
}

/// Names of this instance's machines.
fn machines(tools: &Tools) -> Vec<String> {
    let prefix = tools.containers.prefix();
    let mut names: Vec<String> = tools
        .rt
        .block_on(tools.containers.allocate.list())
        .expect("list machines")
        .into_iter()
        .map(|m| m.id.0)
        .filter(|id| id.starts_with(prefix))
        .collect();
    names.sort();
    names
}

struct Output {
    messages: Vec<TaskResultMessage>,
}

impl Output {
    fn report(&self) -> Value {
        let message = self
            .messages
            .iter()
            .find(|m| m.result_name == malbox::REPORT_RESULT_NAME)
            .expect("a report");
        serde_json::from_slice(&message.data).expect("report json")
    }

    fn artifacts(&self) -> Vec<&str> {
        self.messages
            .iter()
            .filter(|m| m.artifact.is_some())
            .map(|m| m.result_name.as_str())
            .collect()
    }
}

/// Run one task on `sample` with artifact type `kind`.
fn run(tools: &Tools, sample: &Path, kind: &str) -> malbox::Result<Output> {
    let config: HashMap<String, String> = [
        ("malbox.artifact_id", "1"),
        ("malbox.artifact_type", kind),
        ("malbox.artifact_name", "sample.bin"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    let (tx, mut rx) = mpsc::unbounded_channel::<TaskResultMessage>();
    let ctx = Context::test_new_full(1, sample.to_path_buf(), config, Arc::new(()), Some(tx));
    let result = tools.process(&ctx);
    drop(ctx);
    let mut messages = Vec::new();
    while let Ok(m) = rx.try_recv() {
        messages.push(m);
    }
    result.map(|()| Output { messages })
}

fn error_of(result: malbox::Result<Output>) -> String {
    match result {
        Ok(_) => panic!("the task succeeded"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn task_tool_reports_sample_size() {
    if !enabled() {
        return;
    }
    // Octal escapes: literal braces would read as placeholders.
    let body = r#"command = ["sh", "-c", '''printf '\173"summary":"%s"\175' "$(wc -c < "$1" | tr -d ' ')"''', "sh", "{sample}"]
output = { format = "report" }
"#;
    let env = Env::new("", &[("size", &tool_file(body))]);
    let tools = env.start();
    let sample = env.sample("s.bin", &[0x41; 1234]);
    let output = run(&tools.0, &sample, "executable/linux/elf").expect("task succeeds");
    assert_eq!(output.report()["summary"], "size: 1234");
    assert!(machines(&tools.0).is_empty(), "the task container is gone");
}

#[test]
fn persistent_tool_reuses_its_container() {
    if !enabled() {
        return;
    }
    let env = Env::new(
        "lifetime = \"persistent\"\n",
        &[(
            "t",
            &tool_file("command = [\"cat\", \"{sample}\"]\noutput = { format = \"text\" }\n"),
        )],
    );
    let tools = env.start();
    let sample = env.sample("s.bin", b"hello");
    let before = machines(&tools.0);
    assert_eq!(before.len(), 1, "preflight started the container");
    run(&tools.0, &sample, "x").expect("task 1");
    assert_eq!(machines(&tools.0), before, "same container");
    run(&tools.0, &sample, "x").expect("task 2");
    assert_eq!(machines(&tools.0), before, "same container");
    tools.0.stop();
    assert!(machines(&tools.0).is_empty(), "stop removes it");
}

#[test]
fn timeout_destroys_the_container() {
    if !enabled() {
        return;
    }
    let body = "command = [\"sleep\", \"600\"]\noutput = { format = \"text\" }\ntimeout_secs = 2\n";
    let env = Env::new("", &[("t", &tool_file(body))]);
    let tools = env.start();
    let sample = env.sample("s.bin", b"x");
    let err = error_of(run(&tools.0, &sample, "x"));
    assert!(
        err.contains("all tools failed: t: timed out after 2s"),
        "{err}"
    );
    assert!(machines(&tools.0).is_empty(), "no container remains");
    drop(tools);

    // Slow on samples containing "slow", so only the first task times out.
    let body = r#"command = ["sh", "-c", 'grep -q slow "$1" && sleep 600; echo ok', "sh", "{sample}"]
output = { format = "text" }
timeout_secs = 2
lifetime = "persistent"
"#;
    let env = Env::new("", &[("t", &tool_file(body))]);
    let tools = env.start();
    let slow = env.sample("slow.bin", b"slow");
    let fast = env.sample("fast.bin", b"fast");
    let first = machines(&tools.0);
    assert_eq!(first.len(), 1, "preflight started the container");
    let err = error_of(run(&tools.0, &slow, "x"));
    assert!(err.contains("timed out after 2s"), "{err}");
    assert!(
        machines(&tools.0).is_empty(),
        "the timed-out container is destroyed"
    );
    run(&tools.0, &fast, "x").expect("the next task runs");
    let second = machines(&tools.0);
    assert_eq!(second.len(), 1, "a new container serves the next task");
    assert_ne!(first, second, "under a new name");
}

#[test]
fn artifact_symlinks_are_not_followed() {
    if !enabled() {
        return;
    }
    let env = Env::new(
        "",
        &[(
            "t",
            &tool_file(
                "command = [\"sh\", \"-c\", \"mkdir -p \\\"$1/a\\\" && echo hi > \\\"$1/a/ok.txt\\\" && ln -s /etc/passwd \\\"$1/a/leak\\\"\", \"sh\", \"{out}\"]\noutput = { format = \"text\" }\nartifacts = \"{out}/a\"\n",
            ),
        )],
    );
    let tools = env.start();
    let sample = env.sample("s.bin", b"x");
    let output = run(&tools.0, &sample, "x").expect("task succeeds");
    assert_eq!(output.artifacts(), ["t/ok.txt"]);
}

#[test]
fn container_is_locked_down() {
    if !enabled() {
        return;
    }
    let env = Env::new(
        "",
        &[(
            "t",
            &tool_file(
                "command = [\"sh\", \"-c\", \"touch /etc/x 2>/dev/null && echo writable; wget -q -T 3 http://1.1.1.1 -O /dev/null 2>/dev/null && echo net; echo done\"]\noutput = { format = \"text\" }\n",
            ),
        )],
    );
    let tools = env.start();
    let sample = env.sample("s.bin", b"x");
    let report = run(&tools.0, &sample, "x").expect("task succeeds").report();
    assert_eq!(
        report["sections"][0]["blocks"][0]["text"], "done\n",
        "{report}"
    );
}

#[test]
fn out_disk_cap_destroys_the_container() {
    if !enabled() {
        return;
    }
    let env = Env::new(
        "max_out_mb = 1\n",
        &[(
            "t",
            &tool_file(
                "command = [\"sh\", \"-c\", \"dd if=/dev/zero of=\\\"$1/big\\\" bs=1M count=50; sleep 30\", \"sh\", \"{out}\"]\noutput = { format = \"text\" }\n",
            ),
        )],
    );
    let tools = env.start();
    let sample = env.sample("s.bin", b"x");
    let err = error_of(run(&tools.0, &sample, "x"));
    assert!(err.contains("output exceeded 1 MiB"), "{err}");
    assert!(machines(&tools.0).is_empty(), "no container remains");
}

#[test]
fn dead_server_is_restarted() {
    if !enabled() {
        return;
    }
    // `10000[0]` matches the server's command line but not the killing
    // shell's own.
    let env = Env::new(
        "",
        &[(
            "t",
            &tool_file(
                "lifetime = \"persistent\"\nserver = [\"sh\", \"-c\", \"exec sleep 100000\"]\nready = { command = [\"pgrep\", \"-f\", \"sleep 100000\"] }\ncommand = [\"sh\", \"-c\", \"pkill -f 'sleep 10000[0]'; echo ok\"]\noutput = { format = \"text\" }\n",
            ),
        )],
    );
    let tools = env.start();
    let sample = env.sample("s.bin", b"x");
    let first = machines(&tools.0);
    run(&tools.0, &sample, "x").expect("task 1 kills the server");
    run(&tools.0, &sample, "x").expect("task 2 runs on a restarted container");
    let second = machines(&tools.0);
    assert_eq!(second.len(), 1);
    assert_ne!(first, second, "the container was replaced");
}

#[test]
fn startup_sweeps_dead_instances() {
    if !enabled() {
        return;
    }
    let env = Env::new("", &[]);
    let seccomp = env.root.path().join("seccomp");
    let mut hardened = toml::Table::new();
    hardened.insert(
        "seccomp_dir".into(),
        TomlValue::String(seccomp.display().to_string()),
    );
    let mut config = toml::Table::new();
    config.insert("socket".into(), TomlValue::String(env.podman.uri()));
    config.insert("hardened".into(), TomlValue::Table(hardened));
    let provider = malbox_machinery::create_provider("container", &TomlValue::Table(config))
        .expect("provider");
    let allocate = provider.allocate();
    let mut machine_config = toml::Table::new();
    machine_config.insert("image".into(), TomlValue::String(ALPINE.into()));
    machine_config.insert(
        "command".into(),
        TomlValue::Array(vec![
            TomlValue::String("sleep".into()),
            TomlValue::String("600".into()),
        ]),
    );
    let name = format!(
        "{}deadbeef0000-x-0",
        crate::containers::machine_prefix(STATE.path())
    );
    let params = CreateMachineParams {
        name: name.clone(),
        platform: Platform::Linux,
        arch: Arch::X64,
        cpus: 1,
        memory_mb: 128,
        disk_size_mb: 0,
        base_image: None,
        provider_config: Some(TomlValue::Table(machine_config)),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let listed = |rt: &tokio::runtime::Runtime| {
        rt.block_on(allocate.list())
            .expect("list")
            .into_iter()
            .any(|m| m.id.0 == name)
    };
    rt.block_on(allocate.create(&params))
        .expect("create the dead instance's machine");
    assert!(listed(&rt));
    let instances = STATE.path().join("instances");
    std::fs::create_dir_all(&instances).unwrap();
    std::fs::write(instances.join("deadbeef0000.lock"), b"").unwrap();

    let _tools = env.start();
    assert!(!listed(&rt), "the dead instance's machine is swept");
    assert!(
        !instances.join("deadbeef0000.lock").exists(),
        "its lock file is removed"
    );
}

#[test]
fn capa_end_to_end() {
    if !enabled() {
        return;
    }
    if std::env::var("MALBOX_TEST_CAPA").as_deref() != Ok("1") {
        eprintln!("skipping: set MALBOX_TEST_CAPA=1");
        return;
    }
    let env = Env::new("", &[]);
    let configs = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tool-configs"));
    for file in ["capa.toml", "capa.jq"] {
        std::fs::copy(configs.join(file), env.config_dir().join(file)).expect("copy capa config");
    }
    let tools = env.start();
    assert_eq!(
        tools.0.enabled.len(),
        1,
        "capa is enabled (build its image with images/capa/build-image.sh)"
    );
    let sample = env.sample(
        "true.elf",
        &std::fs::read("/bin/true").expect("read /bin/true"),
    );
    let report = run(&tools.0, &sample, "executable/linux/elf")
        .expect("capa analyses the sample")
        .report();
    let section = report["sections"]
        .as_array()
        .and_then(|sections| sections.iter().find(|s| s["title"] == "capa: Capabilities"))
        .expect("a capa: Capabilities section");
    let rows = section["blocks"][0]["rows"]
        .as_array()
        .expect("capabilities table rows");
    assert!(!rows.is_empty(), "capa found capabilities: {report}");
    assert!(
        env.root
            .path()
            .join("data/data/ceb2c468bb30f88e339b51af097ecfb479b1479133bcff2fa3267a4b6bd501ed")
            .is_dir(),
        "the rules dataset is installed"
    );
}
