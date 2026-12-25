//! Fallback extraction through the 7-Zip command line (`7zz`, else `7z`).
//!
//! 7-Zip runs unjailed; it is bounded by an output-size watchdog and the job
//! timeout.

use crate::{Job, io_err};
use malbox::prelude::*;
use malbox_plugin_extraction::debloat;
use malbox_plugin_extraction::heuristics::catalog;
use malbox_plugin_extraction::names::base_name;
use malbox_plugin_extraction::sink::EntryMeta;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(500);

/// The configured binary when executable, else `7zz` or `7z` from `PATH`.
pub(crate) fn find_7zz(param: &str) -> Option<PathBuf> {
    if !param.is_empty() && is_executable(Path::new(param)) {
        return Some(PathBuf::from(param));
    }
    let path = std::env::var_os("PATH")?;
    ["7zz", "7z"].into_iter().find_map(|name| {
        std::env::split_paths(&path)
            .map(|dir| dir.join(name))
            .find(|c| is_executable(c))
    })
}

fn is_executable(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// One entry of `7zz l -slt`.
#[derive(Debug, Default)]
struct Listed {
    meta: EntryMeta,
    dir: bool,
}

fn parse_listing(out: &str) -> Vec<Listed> {
    let mut entries = Vec::new();
    let mut cur: Option<Listed> = None;
    for line in out.lines() {
        let Some((key, value)) = line.split_once(" = ") else {
            if line.trim().is_empty()
                && let Some(e) = cur.take()
            {
                entries.push(e);
            }
            continue;
        };
        if key == "Path" {
            if let Some(e) = cur.take() {
                entries.push(e);
            }
            cur = Some(Listed {
                meta: EntryMeta::named(value),
                dir: false,
            });
            continue;
        }
        let Some(e) = cur.as_mut() else { continue };
        match key {
            "Size" => e.meta.declared_size = value.parse().ok(),
            "Packed Size" => e.meta.compressed_size = value.parse().ok(),
            "Modified" if !value.is_empty() => {
                e.meta.modified = Some(value.split('.').next().unwrap_or(value).to_owned());
            }
            "Attributes" => {
                let win = value.split_whitespace().next().unwrap_or("");
                e.meta.hidden = win.contains('H') && !win.starts_with('-');
                if win.starts_with('D') {
                    e.dir = true;
                }
            }
            "Folder" => e.dir |= value == "+",
            "Encrypted" => e.meta.encrypted = value == "+",
            "Method" if !value.is_empty() => e.meta.method = Some(value.to_owned()),
            _ => {}
        }
    }
    entries.extend(cur);
    entries
}

fn base_command(bin: &Path, verb: &str, pw: &str, type_flag: Option<&str>) -> Command {
    let mut cmd = Command::new(bin);
    cmd.arg(verb)
        .arg("-sccUTF-8")
        .arg(format!("-p{pw}"))
        .stdin(Stdio::null());
    if let Some(t) = type_flag {
        cmd.arg(format!("-t{t}"));
    }
    cmd
}

fn wrong_password(stderr: &str) -> bool {
    stderr.contains("Wrong password") || stderr.contains("Can not open encrypted archive")
}

/// 7-Zip found no archive it can read: `Cannot open the file as archive`,
/// `Cannot open the file as [Nsis] archive` with `-t`, and older releases'
/// `Can not open ...`.
fn not_an_archive(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        (line.contains("Cannot open the file as") || line.contains("Can not open the file as"))
            && line.contains("archive")
    })
}

/// 7-Zip exit codes 0 (ok) and 1 (non-fatal warnings) both mean the
/// operation completed.
fn completed(status: Option<ExitStatus>) -> bool {
    matches!(status.and_then(|s| s.code()), Some(0 | 1))
}

/// Most listing output read back.
const MAX_LISTING: u64 = 64 << 20;

/// Outcome of [`run_bounded`].
struct Bounded {
    /// `None` when the process was killed.
    status: Option<ExitStatus>,
    stdout: String,
    stderr: String,
    killed: Option<&'static str>,
}

/// Run `cmd` with output captured to files in `scratch`, killing it at
/// `deadline` or once `watch` (a directory and its size limit) grows past
/// the limit.
fn run_bounded(
    mut cmd: Command,
    scratch: &Path,
    deadline: Instant,
    watch: Option<(&Path, u64)>,
) -> std::io::Result<Bounded> {
    let out_path = scratch.join("7z-stdout");
    let err_path = scratch.join("7z-stderr");
    cmd.stdout(File::create(&out_path)?)
        .stderr(File::create(&err_path)?);
    let mut child = cmd.spawn()?;
    let mut killed = None;
    let mut wait = Duration::from_millis(10);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if watch.is_some_and(|(dir, limit)| dir_size(dir) > limit) {
            killed = Some("7-Zip output limit");
        } else if Instant::now() >= deadline {
            killed = Some("7-Zip timeout");
        }
        if killed.is_some() {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(wait);
        wait = (wait * 2).min(POLL);
    };
    let read = |p: &Path| -> std::io::Result<String> {
        let mut buf = Vec::new();
        File::open(p)?.take(MAX_LISTING).read_to_end(&mut buf)?;
        let _ = std::fs::remove_file(p);
        Ok(String::from_utf8_lossy(&buf).into_owned())
    };
    Ok(Bounded {
        status,
        stdout: read(&out_path)?,
        stderr: read(&err_path)?,
        killed,
    })
}

/// What [`extract`] made of the input.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(crate) enum Outcome {
    /// 7-Zip took the input as an archive, or what kept it from extracting
    /// (no 7-Zip, the deadline, a password) is recorded.
    Handled,
    /// 7-Zip cannot open the input as an archive, for the reason given.
    NotArchive(String),
}

pub(crate) fn extract(job: &mut Job<'_>, path: &Path, type_flag: Option<&str>) -> Result<Outcome> {
    let Some(bin) = job.sevenzip.clone() else {
        let msg = "unsupported: 7-Zip not installed";
        let name = job
            .sink
            .ctx()
            .task()
            .artifact()
            .map(|a| a.name)
            .unwrap_or_default();
        job.sink.list(&EntryMeta::named(name), msg);
        job.facts
            .warnings
            .push("7-Zip is not installed; this format cannot be extracted".to_owned());
        job.sink.ctx().warn("7-Zip not installed")?;
        return Ok(Outcome::Handled);
    };
    job.facts.method = Some("7-Zip");
    let deadline = Instant::now() + job.timeout;
    let work = job.sink.scratch_path("7z-work");
    std::fs::create_dir_all(&work)?;

    let mut listing = None;
    let mut list_pw = String::new();
    for pw in job.slow_passwords() {
        let mut cmd = base_command(&bin, "l", &pw, type_flag);
        cmd.args(["-slt", "-ba", "--"]).arg(path);
        let out = run_bounded(cmd, &work, deadline, None)?;
        if let Some(why) = out.killed {
            job.sink.hit(catalog::TRUNCATED, why);
            return Ok(Outcome::Handled);
        }
        if completed(out.status) && !out.stdout.trim().is_empty() {
            listing = Some(parse_listing(&out.stdout));
            list_pw = pw;
            break;
        }
        if not_an_archive(&out.stderr) {
            return Ok(Outcome::NotArchive(match type_flag {
                Some(t) => format!("7-Zip cannot open the file as a {t} archive"),
                None => "7-Zip cannot open the file as an archive".to_owned(),
            }));
        }
        if !wrong_password(&out.stderr) {
            let first = out
                .stderr
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("");
            return Err(io_err(format!("7-Zip cannot list the archive: {first}")));
        }
    }
    let Some(listing) = listing else {
        job.sink.hit(catalog::ENCRYPTED_LISTING, "7-Zip listing");
        job.sink.hit(catalog::PASSWORD_FAILED, "7-Zip listing");
        return Ok(Outcome::Handled);
    };
    if !list_pw.is_empty() {
        job.password_worked(&list_pw);
    }

    let files: Vec<&Listed> = listing.iter().filter(|e| !e.dir).collect();
    let mut pw = list_pw.clone();
    let mut password_failed = false;
    if pw.is_empty() && files.iter().any(|e| e.meta.encrypted) {
        password_failed = true;
        for candidate in job.slow_passwords().into_iter().skip(1) {
            let mut cmd = base_command(&bin, "t", &candidate, type_flag);
            cmd.args(["-bd", "--"]).arg(path);
            let out = run_bounded(cmd, &work, deadline, None)?;
            if let Some(why) = out.killed {
                job.sink.hit(catalog::TRUNCATED, why);
                break;
            }
            if completed(out.status) {
                job.password_worked(&candidate);
                pw = candidate;
                password_failed = false;
                break;
            }
        }
    }

    let limit = job
        .sink
        .remaining_budget()
        .saturating_add(debloat::MAX_INPUT);
    let declared: u64 = files.iter().filter_map(|e| e.meta.declared_size).sum();
    let scratch = job.sink.scratch_path("7z-out");
    std::fs::create_dir_all(&scratch)?;
    let mut cmd = base_command(&bin, "x", &pw, type_flag);
    cmd.args(["-y", "-bd", "-bb0"])
        .arg(format!("-o{}", scratch.display()));
    if declared > limit {
        let mut total = 0u64;
        let mut names = String::new();
        for e in &files {
            let size = e.meta.declared_size.unwrap_or(0);
            if total.saturating_add(size) > limit {
                continue;
            }
            total += size;
            names.push_str(&e.meta.name);
            names.push('\n');
        }
        let list_file = job.sink.scratch_path("7z-list.txt");
        std::fs::write(&list_file, names)?;
        cmd.arg("-scsUTF-8")
            .arg(format!("-i@{}", list_file.display()));
    }
    cmd.arg("--").arg(path);
    let killed = run_bounded(cmd, &work, deadline, Some((&scratch, limit)))?.killed;

    let by_name: HashMap<&str, &EntryMeta> = files
        .iter()
        .map(|e| (e.meta.name.as_str(), &e.meta))
        .collect();
    let mut produced = Vec::new();
    walk(&scratch, &scratch, &mut produced);
    produced.sort();
    let mut seen = std::collections::HashSet::new();
    for (rel, abs, link) in produced {
        let mut meta = by_name
            .get(rel.as_str())
            .map_or_else(|| EntryMeta::named(rel.clone()), |m| (*m).clone());
        meta.name.clone_from(&rel);
        seen.insert(rel);
        if let Some(target) = link {
            job.sink.list(&meta, format!("symlink → {target}"));
            job.sink.hit(catalog::SYMLINKS, meta.name.clone());
            continue;
        }
        if let Err(e) = job.sink.push_file(&meta, &abs) {
            job.sink.list(&meta, format!("error: {e}"));
        }
        let _ = std::fs::remove_file(&abs);
    }
    for e in &files {
        let rel = e.meta.name.replace('\\', "/");
        if seen.contains(&rel) {
            continue;
        }
        let status = if e.meta.encrypted && password_failed {
            "encrypted"
        } else {
            "not extracted"
        };
        job.sink.list(&e.meta, status);
    }
    if password_failed {
        job.sink.hit(
            catalog::PASSWORD_FAILED,
            format!("7-Zip: {}", base_name(&path.to_string_lossy())),
        );
    }
    if let Some(why) = killed {
        job.sink.hit(catalog::TRUNCATED, why);
    }
    let _ = std::fs::remove_dir_all(&scratch);
    Ok(Outcome::Handled)
}

fn dir_size(dir: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => dir_size(&e.path()),
            Ok(t) if t.is_file() => e.metadata().map_or(0, |m| m.len()),
            _ => 0,
        })
        .sum()
}

/// Every regular file and symlink under `dir`: (relative path, path, link target).
fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf, Option<String>)>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(t) = e.file_type() else { continue };
        let rel = p
            .strip_prefix(root)
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_default();
        if t.is_symlink() {
            let target = std::fs::read_link(&p)
                .map(|t| t.to_string_lossy().into_owned())
                .unwrap_or_default();
            out.push((rel, p, Some(target)));
        } else if t.is_dir() {
            walk(root, &p, out);
        } else if t.is_file() {
            out.push((rel, p, None));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_bounded_kills_at_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        let started = Instant::now();
        let out =
            run_bounded(cmd, dir.path(), started + Duration::from_millis(200), None).expect("run");
        assert_eq!(out.killed, Some("7-Zip timeout"));
        assert!(out.status.is_none(), "killed process has no status");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "killed promptly"
        );
    }

    #[test]
    fn warning_exit_code_counts_as_completed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo listed; exit 1"]);
        let out = run_bounded(
            cmd,
            dir.path(),
            Instant::now() + Duration::from_secs(10),
            None,
        )
        .expect("run");
        assert!(completed(out.status), "exit 1 is a 7-Zip warning");
        assert_eq!(out.stdout.trim(), "listed");
    }
}
