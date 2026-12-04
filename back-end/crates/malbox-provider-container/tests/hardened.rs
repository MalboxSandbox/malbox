//! Hardened (rootless, network-less) containers against a private
//! `podman system service`.
//!
//! Needs rootless Podman and network access to pull `alpine:3.20`; skipped
//! unless `MALBOX_TEST_PODMAN=1`.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use malbox_machinery::provider::TomlValue;
use malbox_machinery::{
    Allocate, Arch, CreateMachineParams, ExecOptions, GuestAccess, Platform, StopMode,
};
use malbox_provider_container::{ContainerError, ContainerProvider};
use tempfile::TempDir;

/// Whether the Podman tests are enabled; says why not otherwise.
#[expect(clippy::print_stderr, reason = "the skip notice of every Podman test")]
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

/// Force-removes the container on drop, so a failing test leaves nothing running.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = Command::new("podman")
            .args(["rm", "-f", &format!("malbox-{}", self.0)])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn table(entries: Vec<(&str, TomlValue)>) -> TomlValue {
    TomlValue::Table(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

fn strings(items: &[&str]) -> TomlValue {
    TomlValue::Array(
        items
            .iter()
            .map(|s| TomlValue::String((*s).to_string()))
            .collect(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn hardened_container_lifecycle() {
    if !enabled() {
        return;
    }
    let podman = PodmanService::start();
    let tmp = TempDir::new().expect("tempdir");
    let input = tmp.path().join("in");
    std::fs::create_dir(&input).expect("input dir");
    std::fs::write(input.join("x"), b"hello from the host\n").expect("write input");

    let config = table(vec![
        ("socket", TomlValue::String(podman.uri())),
        (
            "hardened",
            table(vec![(
                "seccomp_dir",
                TomlValue::String(tmp.path().join("seccomp").display().to_string()),
            )]),
        ),
    ]);
    let provider = ContainerProvider::new(&config).expect("provider");

    let name = format!("hardened-{}", std::process::id());
    let _cleanup = Cleanup(name.clone());
    let params = CreateMachineParams {
        name: name.clone(),
        platform: Platform::Linux,
        arch: Arch::X64,
        cpus: 1,
        memory_mb: 256,
        disk_size_mb: 0,
        base_image: None,
        provider_config: Some(table(vec![
            (
                "image",
                TomlValue::String("docker.io/library/alpine:3.20".into()),
            ),
            ("binds", strings(&[&format!("{}:/in:ro", input.display())])),
            ("command", strings(&["sleep", "2147483647"])),
        ])),
    };
    let machine = provider.create(&params).await.expect("create");
    assert!(machine.endpoint().is_none(), "no network, no endpoint");
    provider.start(&machine).await.expect("start");

    let session = provider
        .open_session("docker-exec", &machine, &table(Vec::new()))
        .await
        .expect("session");
    let cat = session
        .execute("cat", &["/in/x".to_string()], ExecOptions::default())
        .await
        .expect("cat");
    assert_eq!(cat.exit_code, Some(0), "{cat:?}");
    assert_eq!(cat.stdout, b"hello from the host\n");

    let touch = session
        .execute(
            "sh",
            &["-c".to_string(), "touch /etc/y".to_string()],
            ExecOptions::default(),
        )
        .await
        .expect("touch");
    assert_ne!(touch.exit_code, Some(0), "the root is read-only: {touch:?}");

    let capped = provider
        .open_session(
            "docker-exec",
            &machine,
            &table(vec![("max_output_bytes", TomlValue::Integer(1024))]),
        )
        .await
        .expect("capped session");
    let err = capped
        .execute(
            "yes",
            &[],
            ExecOptions {
                timeout: Some(Duration::from_secs(30)),
                ..ExecOptions::default()
            },
        )
        .await
        .expect_err("yes outgrows the cap");
    assert!(
        matches!(
            err.downcast_ref::<ContainerError>(),
            Some(ContainerError::OutputLimit { limit: 1024 })
        ),
        "{err}"
    );

    provider
        .stop(&machine, StopMode::Force)
        .await
        .expect("stop");
    provider.destroy(&machine).await.expect("destroy");
    let machines = provider.list().await.expect("list");
    assert!(
        machines.iter().all(|m| m.id.0 != name),
        "destroyed machine still listed"
    );
}
