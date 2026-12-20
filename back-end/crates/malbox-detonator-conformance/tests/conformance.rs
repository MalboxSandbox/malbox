//! The harness passes the stock helper and catches a detonator that strays.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use malbox_detonator_conformance::{
    Case, CaseReport, ConformanceError, Detonator, DetonatorCall, Helper, cases, host_platform, run,
};
use malbox_guest::launch::{LaunchOutcome, LaunchSpec, WaitOutcome, platform};
use malbox_scheduler::package::PackageSet;

fn probe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_malbox-detonator-probe"))
}

fn stock_cases() -> Vec<Case> {
    cases(&host_platform(), &PackageSet::stock()).expect("stock packages resolve")
}

fn report<'a>(reports: &'a [CaseReport], name: &str) -> &'a CaseReport {
    reports
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("no case {name}: {reports:?}"))
}

#[test]
fn the_stock_helper_matches_the_stock_detonator_on_every_case() {
    let helper = Helper::new(
        PathBuf::from(env!("CARGO_BIN_EXE_malbox-detonator-conformance")),
        vec!["as-helper".into()],
    )
    .expect("scratch dir");
    let cases = stock_cases();
    for package in ["elf", "shell", "python", "open"] {
        let name = format!("package linux/{package}");
        assert!(cases.iter().any(|c| c.name == name), "{name} is a case");
    }
    let reports = run(probe(), &cases, &helper).expect("harness runs");
    assert_eq!(
        reports.len(),
        cases.len() + 1,
        "every case and the kill check"
    );
    let differing: Vec<&CaseReport> = reports
        .iter()
        .filter(|r| !r.differences.is_empty())
        .collect();
    assert!(differing.is_empty(), "{differing:#?}");
}

/// Prepares like the stock detonator, then spawns with `std::process`,
/// which names the program by its path and does not suspend, while
/// claiming a suspended process.
struct Careless;

fn failed(call: DetonatorCall, error: &impl ToString) -> ConformanceError {
    ConformanceError::Detonator {
        call,
        message: error.to_string(),
    }
}

impl Detonator for Careless {
    fn launch(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, ConformanceError> {
        let launch = platform::prepare(spec).map_err(|e| failed(DetonatorCall::Launch, &e))?;
        let child = Command::new(launch.program())
            .args(&launch.argv()[1..])
            .env_clear()
            .envs(launch.env().iter().map(|(k, v)| (k, v)))
            .current_dir(launch.cwd())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| failed(DetonatorCall::Launch, &e))?;
        Ok(LaunchOutcome::new(child.id(), true))
    }

    fn resume(&self, _pid: u32) -> Result<(), ConformanceError> {
        Ok(())
    }

    fn wait(&self, pid: u32, timeout: Duration) -> Result<WaitOutcome, ConformanceError> {
        platform::wait(pid, timeout).map_err(|e| failed(DetonatorCall::Wait, &e))
    }

    fn kill(&self, pid: u32) -> Result<(), ConformanceError> {
        platform::kill(pid).map_err(|e| failed(DetonatorCall::Kill, &e))
    }
}

#[test]
fn a_detonator_that_renames_the_program_and_skips_suspension_is_caught() {
    let reports = run(probe(), &stock_cases(), &Careless).expect("harness runs");

    let shell = report(&reports, "package linux/shell");
    assert!(
        shell
            .differences
            .iter()
            .any(|d| d.starts_with("arguments [")
                && d.ends_with("instead of [\"sh\", \"sample.bin\"]")),
        "argv[0] is the path, not the name the package used: {shell:?}"
    );
    assert!(
        shell
            .differences
            .iter()
            .any(|d| d == "reported the process as suspended, but it ran before the resume"),
        "{shell:?}"
    );
    let missing = report(&reports, "missing program");
    assert!(
        missing.differences.is_empty(),
        "both refuse it: {missing:?}"
    );
}
