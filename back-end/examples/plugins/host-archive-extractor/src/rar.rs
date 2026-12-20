//! RAR via `unrar`, retrying password candidates and skipping entries
//! already extracted.

use crate::{Job, dos_datetime, io_err};
use malbox::prelude::*;
use malbox_plugin_extraction::debloat;
use malbox_plugin_extraction::heuristics::catalog;
use malbox_plugin_extraction::sink::{EntryMeta, Outcome};
use std::collections::HashSet;
use std::path::Path;
use unrar::Archive;
use unrar::error::{Code, UnrarError};

fn password_error(e: &UnrarError) -> bool {
    matches!(e.code, Code::MissingPassword | Code::BadPassword)
}

pub(crate) fn extract(job: &mut Job<'_>, path: &Path) -> Result<()> {
    job.facts.format.get_or_insert_with(|| "rar".to_owned());
    let mut done: HashSet<usize> = HashSet::new();
    let mut opened = false;
    let mut locked: Vec<EntryMeta> = Vec::new();

    for pw in job.slow_passwords() {
        let archive = if pw.is_empty() {
            Archive::new(path)
        } else {
            Archive::with_password(path, pw.as_bytes())
        };
        let mut open = match archive.open_for_processing() {
            Ok(o) => o,
            Err(e) if password_error(&e) => continue,
            Err(e) if opened || !pw.is_empty() => {
                debug!(error = %e, "rar did not open with candidate");
                continue;
            }
            Err(e) => return Err(io_err(e)),
        };
        opened = true;
        locked.clear();
        let mut retry = false;
        let mut index = 0usize;
        loop {
            let header = match open.read_header() {
                Ok(Some(h)) => h,
                Ok(None) => break,
                Err(e) => {
                    retry = password_error(&e);
                    break;
                }
            };
            let i = index;
            index += 1;
            let entry = header.entry();
            let meta = EntryMeta {
                name: entry.filename.to_string_lossy().into_owned(),
                declared_size: Some(entry.unpacked_size),
                modified: Some(dos_datetime(entry.file_time)),
                hidden: entry.file_attr & 0x2 != 0,
                encrypted: entry.is_encrypted(),
                ..EntryMeta::default()
            };
            if entry.is_directory() || done.contains(&i) || job.sink.stopped() {
                if job.sink.stopped() && !entry.is_directory() && !done.contains(&i) {
                    done.insert(i);
                    job.sink.list(&meta, "limit reached");
                }
                open = header.skip().map_err(io_err)?;
                continue;
            }
            if entry.unpacked_size > debloat::MAX_INPUT {
                done.insert(i);
                job.sink.list(&meta, "skipped (too large)");
                open = header.skip().map_err(io_err)?;
                continue;
            }
            let dest = job.sink.scratch_path(&format!("rar-{i}"));
            let encrypted = meta.encrypted;
            match header.extract_to(&dest) {
                Ok(next) => {
                    let outcome = job.sink.push_file(&meta, &dest);
                    let _ = std::fs::remove_file(&dest);
                    done.insert(i);
                    match outcome {
                        Ok(o) => {
                            if encrypted {
                                job.password_worked(&pw);
                            }
                            if o == Outcome::Stop {
                                debug!("rar extraction stopped at a limit");
                            }
                        }
                        Err(e) => job.sink.list(&meta, format!("error: {e}")),
                    }
                    open = next;
                }
                Err(e) if password_error(&e) || (encrypted && e.code == Code::BadData) => {
                    let _ = std::fs::remove_file(&dest);
                    locked.push(meta);
                    retry = true;
                    break;
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&dest);
                    done.insert(i);
                    job.sink.list(&meta, format!("error: {e}"));
                    break;
                }
            }
        }
        if !retry {
            locked.clear();
            break;
        }
    }

    if !opened {
        job.sink.hit(catalog::ENCRYPTED_LISTING, "rar header");
        job.sink.hit(catalog::PASSWORD_FAILED, "rar header");
        return Ok(());
    }
    for meta in &locked {
        job.sink.list(meta, "encrypted");
        job.sink.hit(catalog::PASSWORD_FAILED, meta.name.clone());
    }
    Ok(())
}
