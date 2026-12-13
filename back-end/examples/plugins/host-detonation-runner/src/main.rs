extern crate malbox_plugin_sdk as malbox;

use malbox::prelude::*;
use std::time::Duration;

/// Longest a single evidence command may run in the guest.
const EVIDENCE_TIMEOUT: Duration = Duration::from_secs(30);

/// A host plugin that runs the whole detonation (`RunDetonation`): it
/// launches the detonation package, gives the sample a bounded window,
/// collects process and network listings from the guest, and ends the
/// detonation. List it in a detonation's `plugins` to use it.
#[derive(Default)]
struct DetonationRunner;

#[malbox::handlers]
impl DetonationRunner {
    #[malbox::run_detonation]
    fn run(&self, ctx: &Context, detonation: &Detonation<'_>) -> Result<()> {
        // Detonation tasks carry the plugin's resolved `[parameters]`.
        let config = RunnerConfig::from_params(ctx.task().params())?;
        let summary = drive(detonation, &config, &|text| ctx.note(text))?;
        ctx.results()
            .push(build_report(&summary).into_plugin_result()?)?;
        ctx.results()
            .push(PluginResult::json("detonation_summary", &summary)?)?;
        // Returning would also end the detonation; `drive` already stopped it
        // so the evidence above was taken inside the observation window.
        Ok(())
    }
}

/// The plugin's `[parameters]` (see `plugin.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct RunnerConfig {
    /// Upper bound on how long the sample is watched, below the detonation's
    /// own observation window.
    max_runtime_secs: u64,
    /// `KEY=VALUE` variables added to the package's environment.
    extra_env: Vec<String>,
    /// Which evidence commands to run: `auto`, `linux`, `windows` or `none`.
    evidence: EvidenceMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum EvidenceMode {
    /// Guess the guest platform from the package's command line.
    Auto,
    Linux,
    Windows,
    None,
}

impl RunnerConfig {
    fn from_params(params: serde_json::Map<String, serde_json::Value>) -> Result<Self> {
        Ok(serde_json::from_value(serde_json::Value::Object(params))?)
    }

    /// `extra_env` as name/value pairs; an entry without `=` is a
    /// configuration error, reported before anything is launched.
    fn env_pairs(&self) -> Result<Vec<(String, String)>> {
        self.extra_env
            .iter()
            .map(|entry| match entry.split_once('=') {
                Some((name, value)) if !name.is_empty() => Ok((name.into(), value.into())),
                _ => Err(SdkError::Init(format!(
                    "extra_env entry {entry:?} is not KEY=VALUE"
                ))),
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum GuestOs {
    Linux,
    Windows,
}

impl GuestOs {
    /// Guess the guest platform from what the package launches: a Windows
    /// image, interpreter or path, or else a Linux guest.
    fn guess(spec: &LaunchSpec) -> Self {
        const WINDOWS_EXTENSIONS: [&str; 7] =
            [".exe", ".dll", ".com", ".bat", ".cmd", ".ps1", ".msi"];
        const WINDOWS_PROGRAMS: [&str; 8] = [
            "rundll32",
            "regsvr32",
            "msiexec",
            "powershell",
            "cmd",
            "wscript",
            "cscript",
            "mshta",
        ];
        let windows_path = |path: &str| {
            let bytes = path.as_bytes();
            path.contains('\\')
                || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        };
        let Some(program) = spec.argv.first() else {
            return Self::Linux;
        };
        let program = program.to_ascii_lowercase();
        let name = program.rsplit(['/', '\\']).next().unwrap_or(&program);
        let stem = name.strip_suffix(".exe").unwrap_or(name);
        let windows = WINDOWS_EXTENSIONS.iter().any(|ext| name.ends_with(ext))
            || WINDOWS_PROGRAMS.contains(&stem)
            || windows_path(&program)
            || spec.cwd.as_deref().is_some_and(windows_path);
        if windows { Self::Windows } else { Self::Linux }
    }

    /// The commands whose output is kept as evidence, by name.
    fn evidence_commands(self) -> Vec<(&'static str, Vec<String>)> {
        let argv = |args: &[&str]| args.iter().map(|a| (*a).to_owned()).collect();
        match self {
            Self::Linux => vec![
                (
                    "processes",
                    argv(&["ps", "-eo", "pid,ppid,user,etime,args"]),
                ),
                // Busybox and minimal images may only have one of the two.
                (
                    "network",
                    argv(&["sh", "-c", "ss -tunap 2>/dev/null || netstat -tunap"]),
                ),
            ],
            Self::Windows => vec![
                ("processes", argv(&["tasklist", "/v"])),
                ("network", argv(&["netstat", "-ano"])),
            ],
        }
    }
}

/// How the sample's root process fared during its window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum SampleOutcome {
    /// It exited; the code is missing when the guest did not report one.
    Exited { exit_code: Option<i32> },
    /// It was still running when the window ran out.
    StillRunning,
    /// The detonation ended first (timeout, cancel, failure...).
    DetonationStopped { reason: String },
}

impl SampleOutcome {
    /// The outcome a [`Detonation::wait`] for the sample's exit returned.
    fn from_wait(event: Option<Event>) -> Self {
        match event {
            Some(Event::ProcessExited(exit)) => Self::Exited {
                exit_code: exit.exit_code,
            },
            Some(Event::DetonationStopped(stop)) => Self::DetonationStopped {
                reason: stop.reason,
            },
            // The filter only lets exits through; a timeout leaves it running.
            _ => Self::StillRunning,
        }
    }
}

/// Output of one evidence command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Evidence {
    name: &'static str,
    argv: Vec<String>,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    truncated: bool,
}

/// What the runner did and saw, pushed as `detonation_summary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Summary {
    package: String,
    argv: Vec<String>,
    /// Names (not values) of the variables added from `extra_env`.
    extra_env: Vec<String>,
    /// Whether the package's prepare steps ran (they do not with an explicit
    /// launch spec).
    prepare_steps_ran: bool,
    sample_pid: u32,
    sample_image: String,
    outcome: SampleOutcome,
    guest_os: Option<GuestOs>,
    evidence: Vec<Evidence>,
    /// Evidence commands that failed, with the reason.
    evidence_errors: Vec<String>,
}

/// Whether `error` says the detonation has already ended.
fn is_stopped(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Session {
            code: SessionErrorCode::Stopped,
            ..
        }
    )
}

/// Run the detonation: launch, watch, collect, stop. `note` adds a line to
/// the detonation timeline.
fn drive(
    detonation: &Detonation<'_>,
    config: &RunnerConfig,
    note: &dyn Fn(&str) -> Result<()>,
) -> Result<Summary> {
    let env = config.env_pairs()?;
    let (package, mut spec) = detonation.plan()?;
    let guest_os = match config.evidence {
        EvidenceMode::Auto => Some(GuestOs::guess(&spec)),
        EvidenceMode::Linux => Some(GuestOs::Linux),
        EvidenceMode::Windows => Some(GuestOs::Windows),
        EvidenceMode::None => None,
    };

    // `launch(None)` runs the package's prepare steps, then its command
    // line. Changing the spec means passing it explicitly, which skips the
    // prepare steps: only do that when there is something to add.
    let prepare_steps_ran = env.is_empty();
    let sample = if prepare_steps_ran {
        note(&format!("launching package {package}"))?;
        detonation.launch(None)?
    } else {
        note(&format!(
            "launching package {package} with {} extra variable(s); its prepare steps are skipped",
            env.len()
        ))?;
        spec.env.extend(env.iter().cloned());
        detonation.launch(Some(&spec))?
    };
    note(&format!(
        "sample {} running as pid {}",
        sample.image, sample.pid
    ))?;

    // Watch the root process until it exits or the window runs out. A pid
    // of 0 means the process creator reports none, so no exit can be
    // matched and the whole window is used.
    let window = detonation
        .remaining()?
        .min(Duration::from_secs(config.max_runtime_secs));
    let root = sample.pid;
    let exited = |e: &Event| matches!(e, Event::ProcessExited(x) if root != 0 && x.pid == root);
    let outcome = SampleOutcome::from_wait(detonation.wait(window, exited)?);
    note(&match &outcome {
        SampleOutcome::Exited { exit_code } => format!("sample exited with {exit_code:?}"),
        SampleOutcome::StillRunning => format!("sample still running after {}s", window.as_secs()),
        SampleOutcome::DetonationStopped { reason } => {
            format!("detonation stopped early: {reason}")
        }
    })?;

    let mut summary = Summary {
        package,
        argv: spec.argv,
        extra_env: env.into_iter().map(|(name, _)| name).collect(),
        prepare_steps_ran,
        sample_pid: sample.pid,
        sample_image: sample.image,
        outcome,
        guest_os,
        evidence: Vec::new(),
        evidence_errors: Vec::new(),
    };
    if matches!(summary.outcome, SampleOutcome::DetonationStopped { .. }) {
        // Every further request would fail with `stopped`.
        return Ok(summary);
    }

    for (name, argv) in guest_os.map(GuestOs::evidence_commands).unwrap_or_default() {
        match detonation.exec(&argv, EVIDENCE_TIMEOUT) {
            Ok(out) => summary.evidence.push(Evidence {
                name,
                argv,
                exit_code: out.exit_code,
                stdout: out.stdout,
                stderr: out.stderr,
                truncated: out.truncated,
            }),
            Err(e) if is_stopped(&e) => {
                summary.evidence_errors.push(format!("{name}: {e}"));
                return Ok(summary);
            }
            // One missing tool should not cost the other listings.
            Err(e) => summary.evidence_errors.push(format!("{name}: {e}")),
        }
    }
    note(&format!(
        "collected {} evidence listing(s)",
        summary.evidence.len()
    ))?;

    match detonation.stop() {
        // The window may have run out while the evidence was collected.
        Err(e) if is_stopped(&e) => {}
        result => result?,
    }
    Ok(summary)
}

/// Report envelope for the UI. Running a sample says nothing about whether
/// it is malicious, so the verdict stays `Unknown`.
fn build_report(summary: &Summary) -> Report {
    let outcome = match &summary.outcome {
        SampleOutcome::Exited {
            exit_code: Some(code),
        } => format!("exited with code {code}"),
        SampleOutcome::Exited { exit_code: None } => "exited".to_owned(),
        SampleOutcome::StillRunning => "was still running when the window ended".to_owned(),
        SampleOutcome::DetonationStopped { reason } => {
            format!("did not finish: the detonation stopped ({reason})")
        }
    };
    let summary_text = format!(
        "Package `{}` launched `{}` (pid {}), which {outcome}.",
        summary.package, summary.sample_image, summary.sample_pid
    );
    let kv = |key: &str, value: String, mono: bool| KvPair {
        key: key.into(),
        value,
        mono,
    };
    let label = match summary.outcome {
        SampleOutcome::Exited { .. } => "sample-exited",
        SampleOutcome::StillRunning => "sample-running",
        SampleOutcome::DetonationStopped { .. } => "detonation-stopped",
    };

    ReportBuilder::new("host-detonation-runner", env!("CARGO_PKG_VERSION"))
        .display_name("Detonation Runner")
        .summary(summary_text.clone())
        .verdict(Classification::Unknown, None, None)
        .labels([label])
        .artifact(
            ArtifactRef::new("detonation_summary", "detonation-summary")
                .description("Launch, outcome and evidence as JSON"),
        )
        .section("overview", "Overview", |s| {
            let s = s.kv([
                kv("Package", summary.package.clone(), true),
                kv("Command line", summary.argv.join(" "), true),
                kv("Sample pid", summary.sample_pid.to_string(), false),
                kv(
                    "Prepare steps",
                    if summary.prepare_steps_ran {
                        "ran"
                    } else {
                        "skipped"
                    }
                    .into(),
                    false,
                ),
                kv("Extra environment", summary.extra_env.join(", "), true),
            ]);
            let s = s.callout(CalloutLevel::Info, summary_text);
            summary
                .evidence_errors
                .iter()
                .fold(s, |s, e| s.callout(CalloutLevel::Warn, e.clone()))
        })
        .section("evidence", "Evidence", |s| {
            summary.evidence.iter().fold(s, |s, e| {
                s.heading(3, format!("{} (`{}`)", e.name, e.argv.join(" ")))
                    .code("text", e.stdout.clone())
            })
        })
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox::detonation::{SessionRequest, SessionResponse};
    use std::cell::RefCell;

    fn config(extra_env: &[&str], evidence: EvidenceMode) -> RunnerConfig {
        RunnerConfig {
            // Tests receive no events, so `wait` sleeps the whole window.
            max_runtime_secs: 0,
            extra_env: extra_env.iter().map(|e| (*e).to_owned()).collect(),
            evidence,
        }
    }

    fn spec(argv: &[&str]) -> LaunchSpec {
        LaunchSpec::new(argv.iter().map(|a| (*a).to_owned()).collect())
    }

    /// A scripted daemon: answers each request from `plan` and `exec`, and
    /// records every request it saw.
    struct Daemon {
        plan: LaunchSpec,
        exec: fn(&[String]) -> SessionResponse,
        seen: RefCell<Vec<SessionRequest>>,
    }

    impl Daemon {
        fn new(plan: LaunchSpec, exec: fn(&[String]) -> SessionResponse) -> Self {
            Self {
                plan,
                exec,
                seen: RefCell::new(Vec::new()),
            }
        }

        fn answer(&self, request: &[u8]) -> Result<Vec<u8>> {
            let request: SessionRequest = serde_json::from_slice(request)?;
            let response = match &request {
                SessionRequest::Plan => SessionResponse::Plan {
                    package: "pkg".into(),
                    spec: self.plan.clone(),
                },
                SessionRequest::Launch { .. } => SessionResponse::Process {
                    pid: 42,
                    image: self.plan.argv[0].clone(),
                    suspended: false,
                },
                SessionRequest::Remaining => SessionResponse::Remaining { millis: 60_000 },
                SessionRequest::Exec { argv, .. } => (self.exec)(argv),
                SessionRequest::Stop => SessionResponse::Ok,
                other => panic!("unscripted request {other:?}"),
            };
            self.seen.borrow_mut().push(request);
            Ok(serde_json::to_vec(&response)?)
        }

        fn run(&self, config: &RunnerConfig) -> (Result<Summary>, Vec<String>) {
            let call = |request: &[u8], _: Duration| self.answer(request);
            let detonation = Detonation::from_fn(&call);
            let notes = RefCell::new(Vec::new());
            let result = drive(&detonation, config, &|text| {
                notes.borrow_mut().push(text.to_owned());
                Ok(())
            });
            (result, notes.into_inner())
        }

        fn exec_argvs(&self) -> Vec<Vec<String>> {
            self.seen
                .borrow()
                .iter()
                .filter_map(|r| match r {
                    SessionRequest::Exec { argv, .. } => Some(argv.clone()),
                    _ => None,
                })
                .collect()
        }
    }

    fn ok_exec(argv: &[String]) -> SessionResponse {
        SessionResponse::Exec {
            exit_code: Some(0),
            stdout: format!("output of {}", argv[0]),
            stderr: String::new(),
            truncated: false,
        }
    }

    #[test]
    fn linux_package_launches_as_planned_and_collects_linux_evidence() {
        let daemon = Daemon::new(spec(&["/tmp/sample/run.sh"]), ok_exec);
        let (summary, notes) = daemon.run(&config(&[], EvidenceMode::Auto));
        let summary = summary.expect("drive");

        assert_eq!(summary.outcome, SampleOutcome::StillRunning);
        assert_eq!(summary.guest_os, Some(GuestOs::Linux));
        assert!(summary.prepare_steps_ran);
        assert_eq!(summary.evidence.len(), 2);
        assert_eq!(daemon.exec_argvs()[0][0], "ps");
        let seen = daemon.seen.borrow();
        assert_eq!(seen[1], SessionRequest::Launch { spec: None });
        assert_eq!(seen.last(), Some(&SessionRequest::Stop));
        assert_eq!(notes[0], "launching package pkg");
    }

    #[test]
    fn extra_env_launches_an_explicit_spec_and_windows_evidence() {
        let daemon = Daemon::new(spec(&["C:\\Users\\sandbox\\sample.exe", "/q"]), ok_exec);
        let (summary, _) = daemon.run(&config(&["PROXY=10.0.0.1:3128"], EvidenceMode::Auto));
        let summary = summary.expect("drive");

        let mut expected = spec(&["C:\\Users\\sandbox\\sample.exe", "/q"]);
        expected.env.insert("PROXY".into(), "10.0.0.1:3128".into());
        assert_eq!(
            daemon.seen.borrow()[1],
            SessionRequest::Launch {
                spec: Some(expected)
            }
        );
        assert!(!summary.prepare_steps_ran);
        assert_eq!(summary.extra_env, ["PROXY"]);
        assert_eq!(
            daemon.exec_argvs(),
            [vec!["tasklist", "/v"], vec!["netstat", "-ano"]]
        );
    }

    #[test]
    fn a_failing_listing_is_recorded_and_a_stopped_detonation_ends_the_run() {
        fn exec(argv: &[String]) -> SessionResponse {
            let code = if argv[0] == "ps" { "failed" } else { "stopped" };
            SessionResponse::Err {
                code: code.into(),
                message: "nope".into(),
            }
        }
        let daemon = Daemon::new(spec(&["./sample"]), exec);
        let (summary, _) = daemon.run(&config(&[], EvidenceMode::Linux));
        let summary = summary.expect("drive");

        assert!(summary.evidence.is_empty());
        assert_eq!(summary.evidence_errors.len(), 2);
        assert!(summary.evidence_errors[0].starts_with("processes: session failed"));
        assert!(
            !daemon.seen.borrow().contains(&SessionRequest::Stop),
            "an ended detonation is not stopped again"
        );
    }

    #[test]
    fn no_evidence_mode_runs_no_commands() {
        let daemon = Daemon::new(spec(&["sample.exe"]), ok_exec);
        let (summary, _) = daemon.run(&config(&[], EvidenceMode::None));
        assert_eq!(summary.expect("drive").guest_os, None);
        assert!(daemon.exec_argvs().is_empty());
    }

    #[test]
    fn malformed_extra_env_fails_before_anything_is_launched() {
        let daemon = Daemon::new(spec(&["sample"]), ok_exec);
        let (summary, _) = daemon.run(&config(&["NOVALUE"], EvidenceMode::Auto));
        assert!(matches!(summary, Err(SdkError::Init(_))));
        assert!(daemon.seen.borrow().is_empty());
    }

    #[test]
    fn wait_result_maps_to_the_sample_outcome() {
        assert_eq!(
            SampleOutcome::from_wait(Some(Event::ProcessExited(ProcessExit::new(42, Some(3))))),
            SampleOutcome::Exited { exit_code: Some(3) }
        );
        assert_eq!(
            SampleOutcome::from_wait(Some(Event::DetonationStopped(DetonationStop::new(
                "canceled"
            )))),
            SampleOutcome::DetonationStopped {
                reason: "canceled".into()
            }
        );
        assert_eq!(SampleOutcome::from_wait(None), SampleOutcome::StillRunning);
    }

    #[test]
    fn guest_platform_is_guessed_from_the_command_line() {
        assert_eq!(GuestOs::guess(&spec(&["sample.EXE"])), GuestOs::Windows);
        assert_eq!(
            GuestOs::guess(&spec(&["rundll32", "a.dll,Run"])),
            GuestOs::Windows
        );
        assert_eq!(
            GuestOs::guess(&spec(&["powershell.exe", "-f", "a.ps1"])),
            GuestOs::Windows
        );
        assert_eq!(
            GuestOs::guess(&spec(&["/usr/bin/python3", "a.py"])),
            GuestOs::Linux
        );
        assert_eq!(GuestOs::guess(&spec(&["./sample"])), GuestOs::Linux);
        let mut in_windows_dir = spec(&["sample"]);
        in_windows_dir.cwd = Some("C:\\malbox".into());
        assert_eq!(GuestOs::guess(&in_windows_dir), GuestOs::Windows);
    }

    #[test]
    fn parameters_deserialize_from_the_resolved_params() {
        let params = serde_json::json!({
            "max_runtime_secs": 90,
            "extra_env": ["A=1"],
            "evidence": "windows",
        });
        let serde_json::Value::Object(params) = params else {
            unreachable!()
        };
        let config = RunnerConfig::from_params(params).expect("config");
        assert_eq!(config.max_runtime_secs, 90);
        assert_eq!(config.evidence, EvidenceMode::Windows);
        assert_eq!(
            config.env_pairs().expect("pairs"),
            [("A".to_owned(), "1".to_owned())]
        );
    }
}
