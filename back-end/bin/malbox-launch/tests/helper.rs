//! Drives the `malbox-launch` binary the way the daemon does.
#![cfg(unix)]

use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use malbox_guest::launch::{LaunchOutcome, LaunchSpec, WaitOutcome};

fn helper(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_malbox-launch"))
        .args(args)
        .output()
        .expect("helper runs")
}

fn launch(dir: &Path, spec: &LaunchSpec) -> Output {
    let file = dir.join("spec.json");
    std::fs::write(&file, serde_json::to_vec(spec).expect("spec encodes")).expect("spec written");
    helper(&["launch", "--spec", file.to_str().expect("utf-8 path")])
}

fn launched(output: &Output) -> LaunchOutcome {
    assert!(
        output.status.success(),
        "launch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("launch prints a LaunchOutcome")
}

fn sleep_spec() -> LaunchSpec {
    LaunchSpec::new(vec!["sleep".into(), "30".into()])
}

/// Process state letter from `/proc/<pid>/stat`.
fn state(pid: u32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    rest.trim_start().chars().next()
}

fn pid_arg(pid: u32) -> String {
    pid.to_string()
}

#[test]
fn launch_kill_wait_roundtrip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outcome = launched(&launch(dir.path(), &sleep_spec()));
    assert!(!outcome.suspended, "not launched suspended");
    assert!(state(outcome.pid).is_some(), "launched process exists");

    let pid = pid_arg(outcome.pid);
    let waited = helper(&["wait", "--pid", &pid, "--timeout-ms", "100"]);
    let still: WaitOutcome = serde_json::from_slice(&waited.stdout).expect("wait prints JSON");
    assert!(!still.exited, "sleep 30 is still running");

    assert!(helper(&["kill", "--pid", &pid]).status.success(), "kill");
    let waited = helper(&["wait", "--pid", &pid, "--timeout-ms", "5000"]);
    let gone: WaitOutcome = serde_json::from_slice(&waited.stdout).expect("wait prints JSON");
    assert!(gone.exited, "killed process is reported as exited");
}

#[test]
fn suspended_launch_stays_stopped_until_resumed() {
    let dir = tempfile::tempdir().expect("tempdir");
    // The helper has exited by the time `launch` returns.
    let mut spec = sleep_spec();
    spec.suspended = true;
    let outcome = launched(&launch(dir.path(), &spec));
    assert!(outcome.suspended, "launched suspended");
    assert_eq!(
        state(outcome.pid),
        Some('T'),
        "stopped after the helper exited"
    );

    let pid = pid_arg(outcome.pid);
    assert!(
        helper(&["resume", "--pid", &pid]).status.success(),
        "resume"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while state(outcome.pid) == Some('T') && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_ne!(state(outcome.pid), Some('T'), "running after resume");
    assert!(helper(&["kill", "--pid", &pid]).status.success(), "kill");
}

#[test]
fn sample_in_cwd_is_made_executable_and_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("s.sh"), "#!/bin/sh\necho ran > ran.txt\n").expect("script");
    for suspended in [false, true] {
        let marker = dir.path().join("ran.txt");
        let _ = std::fs::remove_file(&marker);
        let mut spec = LaunchSpec::new(vec!["s.sh".into()]);
        spec.cwd = Some(dir.path().to_str().expect("utf-8 path").into());
        spec.sample = Some("s.sh".into());
        spec.suspended = suspended;
        let outcome = launched(&launch(dir.path(), &spec));
        if suspended {
            let pid = pid_arg(outcome.pid);
            assert!(
                helper(&["resume", "--pid", &pid]).status.success(),
                "resume"
            );
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(marker.exists(), "script ran (suspended = {suspended})");
    }
}

#[test]
fn suspended_launch_of_a_missing_program_fails_up_front() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut spec = LaunchSpec::new(vec!["malbox-no-such-program".into()]);
    spec.suspended = true;
    let output = launch(dir.path(), &spec);
    assert_eq!(output.status.code(), Some(1), "missing program is an error");
}

#[test]
fn empty_argv_exits_1_and_bad_usage_exits_2() {
    let dir = tempfile::tempdir().expect("tempdir");
    let output = launch(dir.path(), &LaunchSpec::new(Vec::new()));
    assert_eq!(output.status.code(), Some(1), "empty argv");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("argv is empty"),
        "error on stderr"
    );
    assert_eq!(
        helper(&["frobnicate"]).status.code(),
        Some(2),
        "unknown subcommand"
    );
    assert_eq!(helper(&["resume"]).status.code(), Some(2), "missing flag");
}

#[test]
fn suspended_launch_resets_ignored_signals() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = dir.path().join("status.txt");
    let script = format!("grep SigIgn /proc/self/status > '{}'", out.display());
    let mut spec = LaunchSpec::new(vec!["sh".into(), "-c".into(), script]);
    spec.suspended = true;
    let pid = pid_arg(launched(&launch(dir.path(), &spec)).pid);
    assert!(
        helper(&["resume", "--pid", &pid]).status.success(),
        "resume"
    );
    let waited = helper(&["wait", "--pid", &pid, "--timeout-ms", "5000"]);
    let gone: WaitOutcome = serde_json::from_slice(&waited.stdout).expect("wait prints JSON");
    assert!(gone.exited, "script finished");
    let status = std::fs::read_to_string(&out).expect("status written");
    assert_eq!(status.trim(), "SigIgn:\t0000000000000000");
}

#[test]
fn kill_falls_back_for_a_process_that_leads_no_group() {
    let mut child = Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("sleep spawns");
    let pid = pid_arg(child.id());
    let output = helper(&["kill", "--pid", &pid]);
    assert!(
        output.status.success(),
        "kill failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let status = child.wait().expect("child reaped");
    assert!(!status.success(), "sleep was killed");
}

#[test]
fn suspended_launch_reports_a_missing_working_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing");
    let mut spec = sleep_spec();
    spec.cwd = Some(missing.to_str().expect("utf-8 path").into());
    spec.suspended = true;
    let output = launch(dir.path(), &spec);
    assert_eq!(output.status.code(), Some(1), "missing cwd is an error");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot enter working directory") && stderr.contains("missing"),
        "stderr names the directory: {stderr}"
    );
}
