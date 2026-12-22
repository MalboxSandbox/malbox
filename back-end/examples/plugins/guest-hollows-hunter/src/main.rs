//! Guest plugin that dumps the sample's unpacked and injected payloads with
//! HollowsHunter.
//!
//! `SampleCreated` records the sample's root processes and starts a scanner
//! thread that runs the pinned `hollows_hunter64.exe` (deployed in the
//! plugin's `assets/` directory) over the sample's process tree every
//! `scan_interval_secs`. At `DetonationStopped` one last scan runs, and every
//! distinct dumped module or shellcode region is pushed as an `unpacked`
//! artifact for the host plugins (YARA, config extraction) to analyse.

extern crate malbox_plugin_sdk as malbox;

mod dumps;
mod tree;

use std::collections::BTreeMap;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use collector_support::{OutputBudget, child::Child};
use malbox::prelude::*;
use serde_json::json;

/// HollowsHunter release deployed by `assets.lock`.
const HOLLOWS_HUNTER_VERSION: &str = "0.4.1.1";
const EXE_NAME: &str = "hollows_hunter64.exe";
/// Shortest interval between periodic scans.
const MIN_SCAN_INTERVAL_SECS: u64 = 5;
/// Leave time for delivery within the daemon's post-analysis window.
const SCAN_TIMEOUT: Duration = Duration::from_secs(45);
/// Report and scans each get half the transport's 16 MiB reservation.
const SUMMARY_LIMIT: usize = 8 << 20;
/// HollowsHunter exit codes (pe-sieve's `t_pesieve_res`).
const EXIT_DETECTED: i32 = 2;
const EXIT_NOT_DETECTED: i32 = 1;

/// Task and operator settings, from the plugin's parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default)]
struct Settings {
    scan_interval_secs: u64,
    final_full_scan: bool,
    max_dumps: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            scan_interval_secs: 15,
            final_full_scan: false,
            max_dumps: 50,
        }
    }
}

/// A suspicious process found by one scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Suspicious {
    pid: u32,
    name: String,
    /// Payload files dumped from it by this scan.
    dumped: Vec<String>,
}

/// One HollowsHunter run, as pushed in the `scans` result.
#[derive(Debug, Clone, Serialize)]
struct ScanRecord {
    ts: String,
    /// Scanned pids; empty for a scan of every process.
    pids: Vec<u32>,
    full: bool,
    exit_code: Option<i32>,
    suspicious: Vec<Suspicious>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// What the plugin and its scanner thread share.
#[derive(Default)]
struct Shared {
    roots: Mutex<Vec<u32>>,
    stopping: Mutex<bool>,
    wake: Condvar,
    scans: Mutex<Vec<ScanRecord>>,
}

impl Shared {
    fn roots(&self) -> Vec<u32> {
        self.roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn record(&self, scan: ScanRecord) {
        self.scans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(scan);
    }
}

/// The current detonation's scanner.
struct Hunt {
    exe: PathBuf,
    work: PathBuf,
    settings: Settings,
    shared: Arc<Shared>,
    scanner: Option<JoinHandle<()>>,
}

impl Hunt {
    fn start(ctx: &Context) -> Result<Self> {
        let settings = ctx.task().parse_params()?;
        let exe = malbox::guest_assets_dir()
            .map(|dir| dir.join(EXE_NAME))
            .filter(|exe| exe.is_file())
            .ok_or_else(|| {
                plugin_error(format!("{EXE_NAME} not deployed; reprovision with assets"))
            })?;
        let work = std::env::temp_dir().join(format!("mbx-hh-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&work)?;
        info!(work = %work.display(), "HollowsHunter ready");
        Ok(Self {
            exe,
            work,
            settings,
            shared: Arc::default(),
            scanner: None,
        })
    }

    /// Output root of every scan.
    fn output_root(&self) -> PathBuf {
        self.work.join("hh")
    }

    /// Ask the scanner thread to stop and wait for its current scan.
    fn stop_scanner(&mut self) {
        *self
            .shared
            .stopping
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
        self.shared.wake.notify_all();
        if let Some(scanner) = self.scanner.take()
            && scanner.join().is_err()
        {
            warn!("the scanner thread panicked");
        }
    }
}

impl Drop for Hunt {
    fn drop(&mut self) {
        self.stop_scanner();
    }
}

#[derive(Default)]
struct HollowsHunter {
    hunt: Mutex<Option<std::result::Result<Hunt, String>>>,
    shutdown: AtomicBool,
}

#[malbox::handlers]
impl HollowsHunter {
    #[malbox::on_event(DetonationStarted)]
    fn start(&self, ctx: &Context) -> Result<()> {
        let stale = self
            .hunt
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(stale);
        let hunt = Hunt::start(ctx);
        let mut slot = self.hunt.lock().unwrap_or_else(PoisonError::into_inner);
        if self.shutdown.load(Ordering::Acquire) {
            return Err(plugin_error("HollowsHunter is shutting down"));
        }
        match hunt {
            Ok(hunt) => {
                *slot = Some(Ok(hunt));
                Ok(())
            }
            Err(error) => {
                *slot = Some(Err(error.to_string()));
                Err(error)
            }
        }
    }

    #[malbox::on_stop]
    fn shutdown(&self) -> Result<()> {
        self.shutdown.store(true, Ordering::Release);
        let hunt = self
            .hunt
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(hunt);
        Ok(())
    }

    /// Runs while the sample may still be suspended: remember the root and
    /// make sure the periodic scanner runs, without waiting for a scan.
    #[malbox::on_event(SampleCreated)]
    fn sample_created(&self, _ctx: &Context, sample: &SampleProcess) -> Result<()> {
        let mut slot = self.hunt.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(Ok(hunt)) = slot.as_mut() else {
            warn!(
                pid = sample.pid,
                "sample created before the detonation started; not scanning"
            );
            return Ok(());
        };
        hunt.shared
            .roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(sample.pid);
        if hunt.scanner.is_none() {
            let exe = hunt.exe.clone();
            let root = hunt.output_root();
            let shared = Arc::clone(&hunt.shared);
            let interval = Duration::from_secs(
                hunt.settings
                    .scan_interval_secs
                    .clamp(MIN_SCAN_INTERVAL_SECS, 3600),
            );
            hunt.scanner = Some(std::thread::Builder::new().spawn(move || {
                scan_periodically(&exe, &root, &shared, interval);
            })?);
        }
        Ok(())
    }

    #[malbox::on_event(DetonationStopped)]
    fn stop(&self, ctx: &Context, _stop: &DetonationStop) -> Result<()> {
        let hunt = self
            .hunt
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let mut hunt = match hunt {
            Some(Ok(hunt)) => hunt,
            failure => {
                let reason = failure
                    .and_then(std::result::Result::err)
                    .unwrap_or_else(|| {
                        "HollowsHunter was not started for this detonation".to_owned()
                    });
                let report = startup_failure(reason);
                ctx.results().push(report.into_plugin_result()?)?;
                return ctx.results().push_json("scans", b"[]");
            }
        };
        hunt.stop_scanner();

        ctx.progress(0.3, "final scan")?;
        let roots = hunt.shared.roots();
        let output_root = hunt.output_root();
        let index = hunt
            .shared
            .scans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        let cancelled = || self.shutdown.load(Ordering::Acquire);
        if hunt.settings.final_full_scan {
            hunt.shared
                .record(run_scan(&hunt.exe, &output_root, index, None, cancelled));
        } else {
            let pids = tree::closure(&roots, &tree::process_table());
            if !pids.is_empty() {
                hunt.shared.record(run_scan(
                    &hunt.exe,
                    &output_root,
                    index,
                    Some(&pids),
                    cancelled,
                ));
            }
        }

        ctx.progress(0.6, "pushing dumps")?;
        let walk = dumps::walk(
            &output_root,
            hunt.settings.max_dumps,
            OutputBudget::new(ctx.task().remaining_bytes()),
        );
        let pushed = push_dumps(ctx, &walk);
        let scans = std::mem::take(
            &mut *hunt
                .shared
                .scans
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        info!(
            scans = scans.len(),
            dumps = walk.dumps.len(),
            pushed = pushed.pushed.len(),
            "HollowsHunter finished"
        );

        // Delete nothing: pushed files must stay until the task ends.
        let (data, omitted) = encode_scans(&scans, SUMMARY_LIMIT)?;
        let mut report = build_report(&roots, &scans, &walk, &pushed);
        if omitted != 0 {
            report.summary.get_or_insert_default().push_str(&format!(
                " {omitted} scan(s) omitted from the scans result due to the size limit."
            ));
        }
        ctx.results().push(encode_report(report)?)?;
        ctx.results().push(PluginResult::Json {
            name: "scans".into(),
            data,
        })?;
        Ok(())
    }
}

fn plugin_error(message: impl Into<String>) -> SdkError {
    SdkError::Plugin(message.into().into())
}

/// Scan the sample's tree every `interval` until the plugin asks to stop.
fn scan_periodically(exe: &Path, output_root: &Path, shared: &Shared, interval: Duration) {
    let mut index = 0;
    loop {
        let stopping = shared
            .stopping
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (stopping, _) = shared
            .wake
            .wait_timeout_while(stopping, interval, |stopping| !*stopping)
            .unwrap_or_else(PoisonError::into_inner);
        if *stopping {
            return;
        }
        drop(stopping);
        let pids = tree::closure(&shared.roots(), &tree::process_table());
        if pids.is_empty() {
            debug!("no process of the sample is running; skipping the scan");
            continue;
        }
        shared.record(run_scan(exe, output_root, index, Some(&pids), || {
            *shared
                .stopping
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        }));
        index += 1;
    }
}

/// Run HollowsHunter over `pids` (every process when `None`), writing into
/// its own directory below `output_root`.
fn run_scan(
    exe: &Path,
    output_root: &Path,
    index: usize,
    pids: Option<&[u32]>,
    cancelled: impl Fn() -> bool,
) -> ScanRecord {
    let dir = output_root.join(index.to_string());
    let mut record = ScanRecord {
        ts: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        pids: pids.unwrap_or_default().to_vec(),
        full: pids.is_none(),
        exit_code: None,
        suspicious: Vec::new(),
        error: None,
    };
    let mut command = Command::new(exe);
    if let Some(pids) = pids {
        let list: Vec<String> = pids.iter().map(u32::to_string).collect();
        command.arg("/pid").arg(list.join(";"));
    }
    command
        .arg("/dir")
        .arg(&dir)
        .args([
            "/uniqd", "/json", "/quiet", "/dmode", "0", "/imp", "1", "/shellc", "3",
        ])
        .stdin(Stdio::null());
    let output = match scan_output(&mut command, SCAN_TIMEOUT, cancelled) {
        Ok(output) => output,
        Err(e) => {
            warn!(error = %e, "cannot run {EXE_NAME}");
            record.error = Some(format!("cannot run {EXE_NAME}: {e}"));
            return record;
        }
    };
    record.exit_code = output.status.code();
    match record.exit_code {
        Some(EXIT_DETECTED | EXIT_NOT_DETECTED) => {}
        code => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            warn!(?code, stderr = %stderr.trim(), "HollowsHunter scan failed");
            record.error = Some(format!(
                "scan failed with exit code {code:?}: {}",
                stderr.trim()
            ));
        }
    }
    let mut dumped = dumps::dumped_files(&dir);
    record.suspicious = suspicious_processes(&String::from_utf8_lossy(&output.stdout))
        .into_iter()
        .map(|(pid, name)| Suspicious {
            pid,
            name,
            dumped: dumped.remove(&pid).unwrap_or_default(),
        })
        .collect();
    // Dumps of processes the summary did not list (it failed to parse).
    record
        .suspicious
        .extend(dumped.into_iter().map(|(pid, dumped)| Suspicious {
            pid,
            name: String::new(),
            dumped,
        }));
    record
}

/// Redirect both streams to anonymous files: no pipe can fill up, and a
/// descendant holding a writer open cannot delay the handler at EOF.
fn scan_output(
    command: &mut Command,
    timeout: Duration,
    cancelled: impl Fn() -> bool,
) -> io::Result<Output> {
    let started = Instant::now();
    if cancelled() {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "scan cancelled"));
    }
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    command
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?);
    let mut child = Child::spawn(command, 0)?;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        let cancelled = cancelled();
        if cancelled || remaining.is_zero() {
            child.kill_and_wait()?;
            return Err(if cancelled {
                io::Error::new(io::ErrorKind::Interrupted, "scan cancelled")
            } else {
                io::Error::new(io::ErrorKind::TimedOut, "scan timed out")
            });
        }
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    };
    drop(child);
    stdout.rewind()?;
    stderr.rewind()?;
    let mut output = Output {
        status,
        stdout: Vec::new(),
        stderr: Vec::new(),
    };
    stdout.take(4 << 20).read_to_end(&mut output.stdout)?;
    stderr.take(16 << 10).read_to_end(&mut output.stderr)?;
    Ok(output)
}

/// `(pid, name)` of the suspicious processes in HollowsHunter's `/json`
/// summary, which follows a version banner on stdout.
fn suspicious_processes(stdout: &str) -> Vec<(u32, String)> {
    let Some(start) = stdout.find('{') else {
        return Vec::new();
    };
    let Some(Ok(summary)) = serde_json::Deserializer::from_str(&stdout[start..])
        .into_iter::<serde_json::Value>()
        .next()
    else {
        return Vec::new();
    };
    summary["suspicious"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let pid = u32::try_from(p["pid"].as_u64()?).ok()?;
            Some((pid, p["name"].as_str().unwrap_or_default().to_owned()))
        })
        .collect()
}

/// Dumps pushed as artifacts, and why the others were not.
#[derive(Debug, Default)]
struct Pushed {
    /// Artifact name of each pushed dump, by index into `walk.dumps`.
    pushed: BTreeMap<usize, String>,
    errors: Vec<String>,
}

/// Push every kept dump as an analysed `unpacked` artifact.
fn push_dumps(ctx: &Context, walk: &dumps::Walk) -> Pushed {
    let mut result = Pushed::default();
    let mut names = std::collections::BTreeSet::new();
    for (i, dump) in walk.dumps.iter().enumerate() {
        // The SDK announces a path's current size, not the size we hashed.
        // On Windows, hold a read-only sharing lock through that announcement.
        let mut options = std::fs::File::options();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 1;
            options.share_mode(FILE_SHARE_READ);
        }
        let _file = match options
            .open(&dump.path)
            .and_then(|file| Ok((file.metadata()?.len(), file)))
        {
            Ok((size, file)) if size == dump.size => file,
            Ok(_) => {
                result
                    .errors
                    .push(format!("{} changed size before delivery", dump.file_name));
                continue;
            }
            Err(error) => {
                result.errors.push(format!("{}: {error}", dump.file_name));
                continue;
            }
        };
        let mut name = format!("hollows/{}/{}", dump.pid, dump.file_name);
        if !names.insert(name.clone()) {
            name = format!(
                "hollows/{}/{}-{}",
                dump.pid,
                &dump.sha256[..8],
                dump.file_name
            );
            names.insert(name.clone());
        }
        match ctx.results().push_artifact(
            &name,
            ArtifactSource::File(dump.path.clone()),
            ArtifactOpts::new(ArtifactRelation::Unpacked).analyze(true),
        ) {
            Ok(()) => {
                result.pushed.insert(i, name);
            }
            Err(SdkError::ArtifactLimit { limit }) => {
                result.errors.push(format!(
                    "artifact budget of {limit} reached; later dumps not pushed"
                ));
                break;
            }
            Err(e) => result.errors.push(format!("{name}: {e}")),
        }
    }
    result
}

fn startup_failure(reason: String) -> Report {
    ReportBuilder::new("guest-hollows-hunter", env!("CARGO_PKG_VERSION"))
        .display_name("HollowsHunter")
        .summary("HollowsHunter did not start.")
        .section("overview", "Overview", |s| {
            s.callout(CalloutLevel::Error, reason)
        })
        .build()
}

/// Never hand an oversized JSON result to the SDK. Keep whole scan records
/// only; the report still aggregates findings from the complete history.
struct BoundedJson {
    data: Vec<u8>,
    limit: usize,
}

impl Write for BoundedJson {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit.saturating_sub(self.data.len()) {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.data.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode_scans(scans: &[ScanRecord], limit: usize) -> Result<(Vec<u8>, usize)> {
    let mut json = BoundedJson {
        data: vec![b'['],
        limit: limit - 1,
    };
    let mut omitted = 0;
    for scan in scans {
        let start = json.data.len();
        if start > 1 {
            json.data.push(b',');
        }
        if let Err(error) = serde_json::to_writer(&mut json, scan) {
            if error.io_error_kind() != Some(io::ErrorKind::FileTooLarge) {
                return Err(error.into());
            }
            json.data.truncate(start);
            omitted += 1;
        }
    }
    json.data.push(b']');
    Ok((json.data, omitted))
}

fn encode_report(mut report: Report) -> Result<PluginResult> {
    let mut json = BoundedJson {
        data: Vec::new(),
        limit: SUMMARY_LIMIT,
    };
    if let Err(error) = serde_json::to_writer(&mut json, &report) {
        if error.io_error_kind() != Some(io::ErrorKind::FileTooLarge) {
            return Err(error.into());
        }
        report.sections.truncate(1);
        report
            .summary
            .get_or_insert_default()
            .push_str(" Detailed tables omitted due to the report size limit.");
        json.data.clear();
        serde_json::to_writer(&mut json, &report)?;
    }
    Ok(PluginResult::Json {
        name: "report".into(),
        data: json.data,
    })
}

fn column(key: &str, label: &str, kind: &str) -> Column {
    Column {
        key: key.into(),
        label: label.into(),
        r#type: kind.into(),
    }
}

/// Report envelope: the suspicious processes and the dumps pushed. A pushed
/// implanted PE or shellcode dump makes the verdict `Suspicious`.
fn build_report(
    roots: &[u32],
    scans: &[ScanRecord],
    walk: &dumps::Walk,
    pushed: &Pushed,
) -> Report {
    // Suspicious processes over every scan, with the names HollowsHunter gave.
    let mut suspicious: BTreeMap<u32, (String, usize)> = BTreeMap::new();
    for found in scans.iter().flat_map(|s| &s.suspicious) {
        let entry = suspicious.entry(found.pid).or_default();
        if entry.0.is_empty() {
            entry.0.clone_from(&found.name);
        }
        entry.1 += 1;
    }
    let process_rows: Vec<_> = suspicious
        .iter()
        .map(|(pid, (name, times))| {
            let findings = walk.processes.get(pid).cloned().unwrap_or_default();
            json!({
                "pid": pid,
                "name": name,
                "image": findings.image.unwrap_or_default(),
                "implanted_pe": findings.implanted_pe,
                "implanted_shc": findings.implanted_shc,
                "replaced": findings.replaced,
                "scans": times,
            })
        })
        .collect();
    let dump_rows: Vec<_> = walk
        .dumps
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            Some(json!({
                "name": pushed.pushed.get(&i)?,
                "sha256": d.sha256,
                "size": d.size,
                "shellcode": d.shellcode,
            }))
        })
        .collect();
    let implant_pushed = walk.has_implant_dump(|i| pushed.pushed.contains_key(&i));
    let failed_scans = scans.iter().filter(|s| s.error.is_some()).count();

    let kv = |key: &str, value: String| KvPair {
        key: key.into(),
        value,
        mono: false,
    };
    let overview = vec![
        kv("HollowsHunter version", HOLLOWS_HUNTER_VERSION.into()),
        kv(
            "Sample root pids",
            roots
                .iter()
                .take(4096)
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        ),
        kv("Scans", scans.len().to_string()),
        kv("Failed scans", failed_scans.to_string()),
        kv("Suspicious processes", suspicious.len().to_string()),
        kv("Dumps pushed", dump_rows.len().to_string()),
        kv("Duplicate dumps skipped", walk.duplicates.to_string()),
        kv("Dumps over the limit", walk.over_cap.to_string()),
        kv(
            "Dumps over the transport budget",
            walk.over_budget.to_string(),
        ),
        kv("Unreadable entries", walk.unreadable.to_string()),
        kv("Delivery errors", pushed.errors.len().to_string()),
    ];
    let summary = if scans.is_empty() || failed_scans == scans.len() {
        "No scan completed successfully.".to_owned()
    } else if suspicious.is_empty() {
        format!("No suspicious process found in {} scans.", scans.len())
    } else {
        format!(
            "{} suspicious process(es); {} payload dump(s) pushed.",
            suspicious.len(),
            dump_rows.len()
        )
    };

    let mut report = ReportBuilder::new("guest-hollows-hunter", env!("CARGO_PKG_VERSION"))
        .display_name("HollowsHunter")
        .summary(summary)
        .artifact(ArtifactRef::new("scans", "scans").description("Every scan as JSON"));
    if implant_pushed {
        report = report.verdict(Classification::Suspicious, Some(60), None);
    }
    report = report.section("overview", "Overview", |mut s| {
        s = s.kv(overview);
        if roots.is_empty() {
            s = s.callout(
                CalloutLevel::Warn,
                "No sample process was announced; the process tree was not scanned.",
            );
        }
        if failed_scans > 0 {
            s = s.callout(
                CalloutLevel::Warn,
                format!("{failed_scans} scan(s) failed; see the scans result."),
            );
        }
        if walk.over_cap > 0 {
            s = s.callout(
                CalloutLevel::Note,
                format!(
                    "{} further dumps exceeded max_dumps and were not pushed.",
                    walk.over_cap
                ),
            );
        }
        if walk.over_budget > 0 {
            s = s.callout(
                CalloutLevel::Warn,
                format!(
                    "{} dump(s) exceeded the transport or task budget and were not pushed.",
                    walk.over_budget
                ),
            );
        }
        if walk.unreadable > 0 {
            s = s.callout(
                CalloutLevel::Warn,
                format!(
                    "{} missing or unreadable dump file(s) or directories were skipped.",
                    walk.unreadable
                ),
            );
        }
        for error in pushed.errors.iter().take(20) {
            s = s.callout(
                CalloutLevel::Error,
                &error[..error.floor_char_boundary(4096)],
            );
        }
        s
    });
    if !process_rows.is_empty() {
        report = report.section("suspicious", "Suspicious processes", |s| {
            s.table(
                [
                    column("pid", "PID", "number"),
                    column("name", "Name", "string"),
                    column("image", "Image", "mono"),
                    column("implanted_pe", "Implanted PE", "number"),
                    column("implanted_shc", "Implanted shellcode", "number"),
                    column("replaced", "Replaced", "number"),
                    column("scans", "Scans", "number"),
                ],
                process_rows,
            )
        });
    }
    if !dump_rows.is_empty() {
        report = report.section("dumps", "Dumps", |s| {
            s.table(
                [
                    column("name", "Name", "mono"),
                    column("sha256", "SHA-256", "mono"),
                    column("size", "Size", "number"),
                    column("shellcode", "Shellcode", "bool"),
                ],
                dump_rows,
            )
        });
    }
    report.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn scan_timeout_and_cancellation_stop_a_running_child() {
        let err =
            scan_output(Command::new("sleep").arg("30"), Duration::ZERO, || false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let first = AtomicBool::new(true);
        let err = scan_output(Command::new("sleep").arg("30"), SCAN_TIMEOUT, || {
            !first.swap(false, Ordering::Relaxed)
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    #[cfg(unix)]
    #[test]
    fn scan_output_drains_both_streams_without_pipe_backpressure() {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "head -c 131072 /dev/zero; head -c 131072 /dev/zero >&2; exit 2",
        ]);
        let output = scan_output(&mut command, Duration::from_secs(3), || false).unwrap();
        assert_eq!(output.status.code(), Some(EXIT_DETECTED));
        assert_eq!(output.stdout.len(), 131072);
        assert_eq!(output.stderr.len(), 16 << 10);
    }

    #[test]
    fn oversized_scan_never_corrupts_or_displaces_later_json() {
        let mut scan = ScanRecord {
            ts: "1".into(),
            pids: vec![42],
            full: false,
            exit_code: None,
            suspicious: vec![],
            error: None,
        };
        let good = scan.clone();
        scan.error = Some("large".repeat(512));
        let (encoded, omitted) = encode_scans(&[scan, good], 200).unwrap();
        let data: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(omitted, 1);
        assert_eq!(data[0]["pids"][0], 42);
    }

    #[test]
    fn failure_report_preserves_the_startup_error() {
        let reason = "cannot create scanner directory: access denied";
        let report = serde_json::to_string(&startup_failure(reason.into())).unwrap();
        assert!(report.contains(reason));
        assert!(!report.contains("No suspicious process"));
    }

    #[test]
    fn suspicious_processes_are_read_after_the_banner() {
        let stdout = "HollowsHunter v.0.4.1.1\n\n{\n  \"scan_date_time\" : \"x\",\n  \"suspicious_count\" : 1,\n  \"suspicious\" : [\n    {\n      \"pid\" : 200,\n      \"name\" : \"a.exe\",\n      \"implanted_pe\" : 1\n    }\n  ]\n}\n";
        assert_eq!(suspicious_processes(stdout), [(200, "a.exe".to_owned())]);
    }

    #[test]
    fn unparseable_summaries_list_no_processes() {
        assert!(suspicious_processes("no json here").is_empty());
        assert!(suspicious_processes("{ broken").is_empty());
    }

    #[test]
    fn pushed_implant_dump_makes_the_report_suspicious() {
        let walk = dumps::Walk {
            dumps: vec![dumps::Dump {
                pid: 200,
                path: PathBuf::from("x.shc"),
                file_name: "x.shc".into(),
                sha256: "0".repeat(64),
                size: 9,
                shellcode: true,
            }],
            ..dumps::Walk::default()
        };
        let mut pushed = Pushed::default();
        let report = serde_json::to_value(build_report(&[100], &[], &walk, &pushed)).unwrap();
        assert!(report["verdict"]["classification"].is_null() || report["verdict"].is_null());

        pushed.pushed.insert(0, "hollows/200/x.shc".into());
        let report = serde_json::to_value(build_report(&[100], &[], &walk, &pushed)).unwrap();
        assert_eq!(report["verdict"]["classification"], "suspicious");
        assert_eq!(report["verdict"]["score"], 60);
    }
}
