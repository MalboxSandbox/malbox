//! 7z via `sevenz-rust2`, retrying password candidates and skipping entries
//! already extracted.

use crate::{Job, io_err, unix_datetime};
use malbox::prelude::*;
use malbox_plugin_extraction::heuristics::catalog;
use malbox_plugin_extraction::sink::{EntryMeta, Outcome};
use sevenz_rust2::{ArchiveReader, Error as SzError, Password};
use std::collections::HashSet;
use std::path::Path;

/// Seconds between 1601-01-01 and 1970-01-01.
const NT_EPOCH_OFFSET: u64 = 11_644_473_600;

pub(crate) fn extract(job: &mut Job<'_>, path: &Path) -> Result<()> {
    job.facts.format.get_or_insert_with(|| "7z".to_owned());
    let mut done: HashSet<usize> = HashSet::new();
    let mut listing: Option<Vec<(usize, EntryMeta)>> = None;
    let mut header_locked = false;
    let mut needs_password = false;

    for pw in job.slow_passwords() {
        let password = if pw.is_empty() {
            Password::empty()
        } else {
            Password::from(pw.as_str())
        };
        let mut reader = match ArchiveReader::open(path, password) {
            Ok(r) => r,
            Err(SzError::PasswordRequired | SzError::MaybeBadPassword(_)) => {
                header_locked = true;
                continue;
            }
            Err(e) if header_locked => {
                // A wrong password garbles the encrypted header.
                debug!(error = %e, "7z header did not decrypt");
                continue;
            }
            Err(e) => return Err(io_err(e)),
        };
        if listing.is_none() {
            listing = Some(
                reader
                    .archive()
                    .files
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| !e.is_directory() && e.has_stream())
                    .map(|(i, e)| (i, entry_meta(e)))
                    .collect(),
            );
        }
        let mut index = 0usize;
        let mut failure: Option<SdkError> = None;
        let mut retry = false;
        let mut pushed_here = 0usize;
        let sink = &mut job.sink;
        // sevenz-rust2 refuses AES blocks with an empty password before
        // handing out a reader, so a read error in that round is corruption.
        let corrupt_round = pw.is_empty();
        let result = reader.for_each_entries(|entry, r| {
            let i = index;
            index += 1;
            if entry.is_directory() || !entry.has_stream() || done.contains(&i) {
                return Ok(true);
            }
            let meta = entry_meta(entry);
            match sink.push_reader(&meta, r) {
                Ok(outcome) => {
                    done.insert(i);
                    pushed_here += 1;
                    Ok(outcome != Outcome::Stop)
                }
                Err(SdkError::Io(e)) if corrupt_round => {
                    done.insert(i);
                    sink.list(&meta, format!("error: {e}"));
                    // The rest of this block cannot be decoded past the error.
                    Ok(false)
                }
                Err(SdkError::Io(e)) => {
                    retry = true;
                    Err(SzError::MaybeBadPassword(e))
                }
                Err(e) => {
                    failure = Some(e);
                    Err(SzError::Other("aborted".into()))
                }
            }
        });
        if let Some(e) = failure {
            return Err(e);
        }
        if pushed_here > 0 {
            job.password_worked(&pw);
        }
        match result {
            Ok(()) if !retry => {
                needs_password = false;
                break;
            }
            Ok(()) => needs_password = true,
            Err(SzError::PasswordRequired | SzError::MaybeBadPassword(_)) => needs_password = true,
            Err(e) if pw.is_empty() && done.is_empty() => return Err(io_err(e)),
            Err(e) if pw.is_empty() => {
                job.facts.warnings.push(format!("7z: {e}"));
                break;
            }
            Err(_) => needs_password = true,
        }
        if job.sink.stopped() {
            break;
        }
    }

    let Some(listing) = listing else {
        job.sink.hit(catalog::ENCRYPTED_LISTING, "7z header");
        job.sink.hit(catalog::PASSWORD_FAILED, "7z header");
        return Ok(());
    };
    let remaining: Vec<EntryMeta> = listing
        .into_iter()
        .filter(|(i, _)| !done.contains(i))
        .map(|(_, meta)| meta)
        .collect();
    if needs_password {
        let missing = remaining.len();
        for meta in remaining {
            job.sink.list(
                &EntryMeta {
                    encrypted: true,
                    ..meta
                },
                "encrypted",
            );
        }
        if missing > 0 {
            job.sink
                .hit(catalog::PASSWORD_FAILED, format!("{missing} 7z entries"));
        }
    } else {
        // Entries after a corrupt one in the same solid block.
        for meta in remaining {
            job.sink.list(&meta, "not extracted");
        }
    }
    Ok(())
}

fn entry_meta(e: &sevenz_rust2::ArchiveEntry) -> EntryMeta {
    EntryMeta {
        name: e.name().to_owned(),
        declared_size: Some(e.size()),
        compressed_size: (e.compressed_size > 0).then_some(e.compressed_size),
        modified: e.has_last_modified_date.then(|| {
            let secs = u64::from(e.last_modified_date) / 10_000_000;
            unix_datetime(secs.saturating_sub(NT_EPOCH_OFFSET))
        }),
        hidden: e.has_windows_attributes && e.windows_attributes() & 0x2 != 0,
        encrypted: false,
        method: None,
    }
}
