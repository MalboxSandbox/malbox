extern crate malbox_plugin_sdk as malbox;

mod cabx;
mod msi;
mod pe;
mod rar;
mod sevenz;
mod sevenzip_cli;
mod stream;
mod tarx;
#[cfg(test)]
mod tests;
mod zipx;

use malbox::prelude::*;
use malbox_plugin_extraction::heuristics::catalog;
use malbox_plugin_extraction::passwords;
use malbox_plugin_extraction::sink::EntrySink;
use sevenzip_cli::Outcome;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Longest archive comment shown in the report.
const MAX_COMMENT: usize = 4096;
/// Job timeout when the daemon sent none.
const DEFAULT_TIMEOUT: u64 = 600;
/// Time left for reporting after an external tool is killed.
const TIMEOUT_MARGIN: u64 = 30;

/// Extracts archives, compressed streams, disk images, MSI packages and
/// self-extracting or NSIS executables as child artifacts.
#[derive(Default)]
struct ArchiveExtractor;

#[malbox::handlers]
impl ArchiveExtractor {
    #[malbox::analyze_artifact]
    fn process(&self, ctx: &Context) -> Result<()> {
        run(ctx)
    }
}

/// Container facts shown in the "Archive" section.
#[derive(Debug, Default)]
pub(crate) struct Facts {
    pub format: Option<String>,
    pub comment: Option<String>,
    pub passwords: Vec<String>,
    pub method: Option<&'static str>,
    pub warnings: Vec<String>,
}

/// State shared by every format module during one job.
pub(crate) struct Job<'a> {
    pub sink: EntrySink<'a>,
    pub passwords: Vec<String>,
    pub facts: Facts,
    pub sevenzip: Option<PathBuf>,
    pub timeout: Duration,
}

impl Job<'_> {
    /// Record that `pw` opened protected content.
    pub fn password_worked(&mut self, pw: &str) {
        if pw.is_empty() || self.facts.passwords.iter().any(|p| p == pw) {
            return;
        }
        self.facts.passwords.push(pw.to_owned());
        self.sink
            .hit(catalog::PASSWORD_PROTECTED, format!("password: {pw}"));
    }

    /// Candidates for formats with slow key derivation, empty password first.
    pub fn slow_passwords(&self) -> Vec<String> {
        std::iter::once(String::new())
            .chain(
                self.passwords
                    .iter()
                    .take(passwords::MAX_SLOW_ATTEMPTS)
                    .cloned(),
            )
            .collect()
    }
}

/// The native reader of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Zip,
    SevenZ,
    Rar,
    Tar,
    Stream,
    Cab,
    Msi,
    Executable,
}

/// The native reader for `artifact_type`; `None` leaves the input to 7-Zip.
fn kind_of(artifact_type: &str) -> Option<Kind> {
    Some(match artifact_type {
        "archive/zip" => Kind::Zip,
        "archive/7-zip" => Kind::SevenZ,
        "archive/rar" => Kind::Rar,
        "archive/tar" => Kind::Tar,
        "archive/gzip" | "archive/bzip2" | "archive/xz" | "archive/lzma" | "archive/lzip"
        | "archive/zstd" | "archive/zlib" => Kind::Stream,
        "archive/cab" => Kind::Cab,
        "installer/windows/msi" => Kind::Msi,
        t if t.starts_with("executable/windows/") => Kind::Executable,
        _ => return None,
    })
}

/// Extract `path` with the native reader `kind`.
fn extract_native(
    job: &mut Job<'_>,
    kind: Kind,
    path: &Path,
    artifact_type: &str,
    name: &str,
) -> Result<()> {
    match kind {
        Kind::Zip => zipx::extract(job, path),
        Kind::SevenZ => sevenz::extract(job, path),
        Kind::Rar => rar::extract(job, path),
        Kind::Tar => tarx::extract(job, path),
        Kind::Stream => stream::extract(job, path, artifact_type, name),
        Kind::Cab => cabx::extract(job, path),
        Kind::Msi => msi::extract(job, path),
        Kind::Executable => pe::extract(job, path, name),
    }
}

pub(crate) fn run(ctx: &Context) -> Result<()> {
    let task = ctx.task();
    let (artifact_type, name) = task
        .artifact()
        .map(|a| (a.artifact_type, a.name))
        .unwrap_or_default();
    let params = task.params();
    let path = task.sample_path().to_path_buf();
    let file_name = (!name.is_empty()).then_some(name.as_str());
    let timeout = task
        .config_value("analysis_timeout")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_TIMEOUT)
        .saturating_sub(TIMEOUT_MARGIN)
        .max(TIMEOUT_MARGIN);
    let is_archive = artifact_type.starts_with("archive/");

    let mut sink = EntrySink::new(ctx, ArtifactRelation::Extracted)?;
    sink.set_container_archive(is_archive);
    let mut job = Job {
        sink,
        passwords: passwords::candidates(&params, &task.shared(), file_name),
        facts: Facts::default(),
        sevenzip: sevenzip_cli::find_7zz(
            params
                .get("sevenzip_path")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(""),
        ),
        timeout: Duration::from_secs(timeout),
    };
    if matches!(artifact_type.as_str(), "archive/arj" | "archive/lzh") {
        job.sink
            .hit(catalog::UNCOMMON_FORMAT, artifact_type.clone());
    }

    let kind = kind_of(&artifact_type);
    let outcome = match kind {
        None => {
            job.facts.format = Some(artifact_type.trim_start_matches("archive/").to_owned());
            sevenzip_cli::extract(&mut job, &path, None)?
        }
        Some(kind) => match extract_native(&mut job, kind, &path, &artifact_type, &name) {
            Ok(()) => Outcome::Handled,
            Err(e) if job.sink.total() == 0 && job.sevenzip.is_some() => {
                warn!(error = %e, "native extraction failed; falling back to 7-Zip");
                let outcome = sevenzip_cli::extract(&mut job, &path, None)?;
                if outcome == Outcome::Handled {
                    job.facts
                        .warnings
                        .push(format!("native extraction failed ({e}); used 7-Zip"));
                }
                outcome
            }
            Err(e) => return Err(e),
        },
    };
    if job.facts.method.is_none() && job.sink.total() > 0 {
        job.facts.method = Some("native");
    }
    // Identification can name a format the file is not in; that is a
    // finding about the file, not a failure of the job.
    if let Outcome::NotArchive(why) = outcome {
        let format = job
            .facts
            .format
            .as_deref()
            .unwrap_or_else(|| artifact_type.trim_start_matches("archive/"));
        let warning = format!("Not a readable {format} archive: {why}; nothing was extracted");
        job.facts.warnings.push(warning);
    }

    if kind == Some(Kind::Executable)
        && job.sink.total() == 0
        && !job.sink.has_hits()
        && job.facts.warnings.is_empty()
    {
        return Ok(());
    }

    let keep_going = params.get("continue_after_extract") == Some(&serde_json::Value::Bool(true));
    if is_archive && job.sink.extracted() > 0 && !keep_going {
        ctx.drop_artifact()?;
    }

    let mut report = ReportBuilder::new("host-archive-extractor", env!("CARGO_PKG_VERSION"))
        .display_name("Archive Extractor");
    let facts = &job.facts;
    let mut pairs = Vec::new();
    let mut kv = |key: &str, value: String| {
        pairs.push(KvPair {
            key: key.into(),
            value,
            mono: false,
        });
    };
    if let Some(format) = &facts.format {
        kv("format", format.clone());
    }
    if let Some(comment) = &facts.comment {
        kv("comment", comment.clone());
    }
    if !facts.passwords.is_empty() {
        kv("password used", facts.passwords.join(", "));
    }
    if let Some(method) = facts.method {
        kv("extraction method", method.to_owned());
    }
    if !pairs.is_empty() || !facts.warnings.is_empty() {
        let warnings = facts.warnings.clone();
        report = report.section("archive", "Archive", |s| {
            let mut s = if pairs.is_empty() { s } else { s.kv(pairs) };
            for w in warnings {
                s = s.callout(CalloutLevel::Warn, w);
            }
            s
        });
    }
    let password_kind = IndicatorKind::custom("archive.password").map_err(io_err)?;
    for pw in &facts.passwords {
        report = report.indicator(
            Indicator::new(password_kind.clone(), pw.clone()).context("archive password"),
        );
    }
    let report = job.sink.finish(report).build();
    ctx.results().push(report.into_plugin_result()?)?;
    Ok(())
}

/// Truncate `text` to [`MAX_COMMENT`] bytes on a char boundary.
pub(crate) fn clip_comment(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let mut end = text.len().min(MAX_COMMENT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Some(text[..end].to_owned())
}

pub(crate) fn io_err(e: impl std::fmt::Display) -> SdkError {
    SdkError::Io(std::io::Error::other(e.to_string()))
}

/// `YYYY-MM-DD HH:MM:SS` from an MS-DOS date/time pair (date in the high half).
pub(crate) fn dos_datetime(v: u32) -> String {
    let (d, t) = (v >> 16, v & 0xFFFF);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        (d >> 9) + 1980,
        (d >> 5) & 0xF,
        d & 0x1F,
        t >> 11,
        (t >> 5) & 0x3F,
        (t & 0x1F) * 2
    )
}

/// `YYYY-MM-DD HH:MM:SS` (UTC) from Unix seconds.
pub(crate) fn unix_datetime(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

/// Offsets of every occurrence of `pat` in `start..end` of `file`, at most `limit`.
pub(crate) fn find_all(
    file: &mut File,
    start: u64,
    end: u64,
    pat: &[u8],
    limit: usize,
) -> std::io::Result<Vec<u64>> {
    const CHUNK: usize = 1 << 20;
    let mut found = Vec::new();
    let mut buf = vec![0u8; CHUNK + pat.len()];
    let mut pos = start;
    file.seek(SeekFrom::Start(pos))?;
    let mut carry = 0usize;
    while pos < end && found.len() < limit {
        let want = usize::try_from((end - pos).min(u64::try_from(CHUNK).unwrap_or(u64::MAX)))
            .unwrap_or(CHUNK);
        let n = read_full(file, &mut buf[carry..carry + want])?;
        if n == 0 {
            break;
        }
        let avail = carry + n;
        let base = pos - u64::try_from(carry).unwrap_or(0);
        for (i, w) in buf[..avail].windows(pat.len()).enumerate() {
            if w == pat {
                found.push(base + u64::try_from(i).unwrap_or(0));
                if found.len() >= limit {
                    break;
                }
            }
        }
        pos += u64::try_from(n).unwrap_or(0);
        let keep = (pat.len() - 1).min(avail);
        buf.copy_within(avail - keep..avail, 0);
        carry = keep;
    }
    found.dedup();
    Ok(found)
}

/// First occurrence of `pat` in `start..end` of `file`.
pub(crate) fn find_first(
    file: &mut File,
    start: u64,
    end: u64,
    pat: &[u8],
) -> std::io::Result<Option<u64>> {
    Ok(find_all(file, start, end, pat, 1)?.first().copied())
}

fn read_full(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// Copy `start..` of `src` into a new file at `dest`.
pub(crate) fn copy_tail(src: &Path, start: u64, dest: &Path) -> std::io::Result<()> {
    let mut f = File::open(src)?;
    f.seek(SeekFrom::Start(start))?;
    std::io::copy(&mut f, &mut File::create(dest)?)?;
    Ok(())
}
