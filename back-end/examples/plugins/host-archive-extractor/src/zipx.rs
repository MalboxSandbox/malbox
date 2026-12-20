//! ZIP: central-directory extraction with password candidates, symlink and
//! smuggling detection, and local-header repair for broken archives.

use crate::{Job, clip_comment, find_all, find_first, io_err};
use flate2::read::DeflateDecoder;
use malbox::prelude::*;
use malbox_plugin_extraction::heuristics::catalog;
use malbox_plugin_extraction::sink::EntryMeta;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use zip::ZipArchive;
use zip::read::read_zipfile_from_stream_with_compressed_size;
use zip::result::ZipError;

const LOCAL: &[u8] = b"PK\x03\x04";
const CENTRAL: &[u8] = b"PK\x01\x02";
const DESCRIPTOR: &[u8] = b"PK\x07\x08";
const EOCD: &[u8] = b"PK\x05\x06";
/// Smallest prefix or trailer pushed as hidden data.
const MIN_HIDDEN: u64 = 64;
/// Most hidden local headers examined.
const MAX_SMUGGLED: usize = 1000;
/// Longest symlink target read.
const MAX_LINK: u64 = 1024;

pub(crate) fn extract(job: &mut Job<'_>, path: &Path) -> Result<()> {
    job.facts.format.get_or_insert_with(|| "zip".to_owned());
    let mut archive = match ZipArchive::new(File::open(path)?) {
        Ok(a) => a,
        Err(e) => return repair(job, path, &e),
    };
    job.facts.comment = clip_comment(&String::from_utf8_lossy(archive.comment()));

    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut passwords = PasswordState::default();
    for index in 0..archive.len() {
        let (meta, is_dir, is_symlink) = match archive.by_index_raw(index) {
            Ok(e) => {
                let start = e.header_start();
                let data = e.data_start().unwrap_or(start + 30);
                ranges.push((start, data + e.compressed_size()));
                let hidden = e.unix_mode().is_none() && e.external_attributes() & 0x2 != 0;
                let meta = EntryMeta {
                    name: e
                        .name()
                        .map(std::borrow::Cow::into_owned)
                        .unwrap_or_else(|_| String::from_utf8_lossy(e.name_raw()).into_owned()),
                    declared_size: Some(e.size()),
                    compressed_size: Some(e.compressed_size()),
                    modified: e.last_modified().map(|d| {
                        format!(
                            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                            d.year(),
                            d.month(),
                            d.day(),
                            d.hour(),
                            d.minute(),
                            d.second()
                        )
                    }),
                    hidden,
                    encrypted: e.encrypted(),
                    method: Some(e.compression().to_string()),
                };
                (meta, e.is_dir(), e.is_symlink())
            }
            Err(e) => {
                job.sink.list(
                    &EntryMeta::named(format!("#{index}")),
                    format!("error: {e}"),
                );
                continue;
            }
        };
        if is_dir {
            continue;
        }
        if is_symlink {
            let mut target = String::new();
            if let Ok(f) = archive.by_index(index) {
                let _ = f.take(MAX_LINK).read_to_string(&mut target);
            }
            job.sink.list(&meta, format!("symlink → {target}"));
            job.sink.hit(catalog::SYMLINKS, meta.name.clone());
            continue;
        }
        if meta.encrypted {
            extract_encrypted(job, &mut archive, index, &meta, &mut passwords);
            continue;
        }
        let pushed = match archive.by_index(index) {
            Ok(mut f) => job.sink.push_reader(&meta, &mut f),
            Err(e) => Err(io_err(e)),
        };
        if let Err(e) = pushed {
            job.sink.list(&meta, format!("error: {e}"));
        }
    }
    let offset = archive.offset();
    drop(archive);
    smuggling(job, path, offset, &ranges)
}

/// Which password opened earlier entries, and how many entries in a row no
/// candidate opened.
#[derive(Default)]
struct PasswordState {
    known: Option<String>,
    failed_streak: usize,
}

/// After this many consecutive entries no candidate opened, later entries
/// only try a password that already worked.
const MAX_FAILED_STREAK: usize = 3;

/// Try the password that worked before, then every candidate; ZipCrypto's
/// ~1/256 false header matches are caught by the CRC check while reading.
fn extract_encrypted(
    job: &mut Job<'_>,
    archive: &mut ZipArchive<File>,
    index: usize,
    meta: &EntryMeta,
    state: &mut PasswordState,
) {
    let known = state.known.clone();
    let order: Vec<String> = if state.failed_streak >= MAX_FAILED_STREAK {
        known.into_iter().collect()
    } else {
        known
            .iter()
            .cloned()
            .chain(
                job.passwords
                    .iter()
                    .filter(|p| Some(*p) != known.as_ref())
                    .cloned(),
            )
            .collect()
    };
    let mut read_error = None;
    for pw in order {
        let mut f = match archive.by_index_decrypt(index, pw.as_bytes()) {
            Ok(f) => f,
            Err(ZipError::InvalidPassword) => continue,
            Err(e) => {
                job.sink.list(meta, format!("error: {e}"));
                return;
            }
        };
        match job.sink.push_reader(meta, &mut f) {
            Ok(_) => {
                job.password_worked(&pw);
                state.known = Some(pw);
                state.failed_streak = 0;
                return;
            }
            Err(e) => read_error = Some(e),
        }
    }
    state.failed_streak += 1;
    // A candidate that passes the header check but does not decode is either
    // a ZipCrypto false match or a corrupt entry; say so instead of guessing.
    let status = match read_error {
        Some(e) => {
            format!("encrypted (a candidate passed the header check but did not decode: {e})")
        }
        None => "encrypted".to_owned(),
    };
    job.sink.list(meta, status);
    job.sink.hit(catalog::PASSWORD_FAILED, meta.name.clone());
}

/// Push local entries outside the central directory, and data before the
/// first local header or after the end-of-central-directory record.
fn smuggling(job: &mut Job<'_>, path: &Path, offset: u64, ranges: &[(u64, u64)]) -> Result<()> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let hidden: Vec<u64> = find_all(&mut file, 0, len, LOCAL, ranges.len() + MAX_SMUGGLED)?
        .into_iter()
        .filter(|o| !ranges.iter().any(|(s, e)| (*s..*e).contains(o)))
        .take(MAX_SMUGGLED)
        .collect();
    let mut entries = 0usize;
    for at in &hidden {
        if job.sink.stopped() {
            break;
        }
        let before = job.sink.total();
        let _ = local_entry(job, &mut file, *at, "smuggled/");
        entries += job.sink.total() - before;
    }

    let prefix = if offset >= MIN_HIDDEN { offset } else { 0 };
    if prefix > 0 {
        push_range(job, &mut file, 0, prefix, "zip_prefix.bin")?;
    }
    let mut trailer = 0;
    if let Some(start) = eocd_end(&mut file, len)?
        && len.saturating_sub(start) >= MIN_HIDDEN
    {
        trailer = len - start;
        push_range(job, &mut file, start, len, "zip_trailer.bin")?;
    }
    if entries > 0 || prefix > 0 || trailer > 0 {
        job.sink.hit(
            catalog::ZIP_SMUGGLING,
            format!("{entries} hidden entries, prefix {prefix} B, trailer {trailer} B"),
        );
    }
    Ok(())
}

fn push_range(job: &mut Job<'_>, file: &mut File, start: u64, end: u64, name: &str) -> Result<()> {
    file.seek(SeekFrom::Start(start))?;
    let meta = EntryMeta {
        declared_size: Some(end - start),
        ..EntryMeta::named(name)
    };
    let mut reader = (&mut *file).take(end - start);
    job.sink.push_reader(&meta, &mut reader)?;
    Ok(())
}

/// End of the end-of-central-directory record including its comment.
fn eocd_end(file: &mut File, len: u64) -> std::io::Result<Option<u64>> {
    let start = len.saturating_sub(65_557);
    let found = find_all(file, start, len, EOCD, usize::MAX)?;
    let Some(at) = found.last().copied() else {
        return Ok(None);
    };
    let mut rec = [0u8; 22];
    file.seek(SeekFrom::Start(at))?;
    if file.read_exact(&mut rec).is_err() {
        return Ok(None);
    }
    let comment = u64::from(u16::from_le_bytes([rec[20], rec[21]]));
    Ok(Some((at + 22 + comment).min(len)))
}

/// Walk local headers when the central directory cannot be read.
fn repair(job: &mut Job<'_>, path: &Path, cause: &ZipError) -> Result<()> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut next = find_first(&mut file, 0, len, LOCAL)?;
    while let Some(at) = next {
        if job.sink.stopped() {
            break;
        }
        let end = match local_entry(job, &mut file, at, "") {
            Ok(Some(end)) => end,
            Ok(None) | Err(_) => at + 4,
        };
        next = find_first(&mut file, end.max(at + 4), len, LOCAL)?;
    }
    if job.sink.total() == 0 {
        return Err(io_err(cause));
    }
    job.sink
        .hit(catalog::REPAIRED, "recovered from local headers");
    Ok(())
}

/// Parsed local file header.
struct Local {
    flags: u16,
    method: u16,
    compressed: u64,
    size: u64,
    name: String,
    data: u64,
}

fn read_local(file: &mut File, at: u64) -> std::io::Result<Option<Local>> {
    let mut h = [0u8; 30];
    file.seek(SeekFrom::Start(at))?;
    file.read_exact(&mut h)?;
    if &h[..4] != LOCAL {
        return Ok(None);
    }
    let u16_at = |i: usize| u16::from_le_bytes([h[i], h[i + 1]]);
    let u32_at = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    let name_len = usize::from(u16_at(26));
    let extra_len = usize::from(u16_at(28));
    let mut name = vec![0u8; name_len];
    file.read_exact(&mut name)?;
    let mut extra = vec![0u8; extra_len];
    file.read_exact(&mut extra)?;
    let mut compressed = u64::from(u32_at(18));
    let mut size = u64::from(u32_at(22));
    if compressed == u64::from(u32::MAX) || size == u64::from(u32::MAX) {
        // Zip64 extended information: uncompressed then compressed size.
        let mut i = 0;
        while i + 4 <= extra.len() {
            let id = u16::from_le_bytes([extra[i], extra[i + 1]]);
            let n = usize::from(u16::from_le_bytes([extra[i + 2], extra[i + 3]]));
            if id == 1 && n >= 16 && i + 4 + 16 <= extra.len() {
                let b = &extra[i + 4..i + 20];
                size = u64::from_le_bytes(b[..8].try_into().unwrap_or_default());
                compressed = u64::from_le_bytes(b[8..].try_into().unwrap_or_default());
            }
            i += 4 + n;
        }
    }
    Ok(Some(Local {
        flags: u16_at(6),
        method: u16_at(8),
        compressed,
        size,
        name: String::from_utf8_lossy(&name).into_owned(),
        data: at + 30 + u64::try_from(name_len + extra_len).unwrap_or(0),
    }))
}

/// Extract the entry whose local header is at `at`; returns the offset after it.
fn local_entry(job: &mut Job<'_>, file: &mut File, at: u64, prefix: &str) -> Result<Option<u64>> {
    let len = file.metadata()?.len();
    let Some(local) = read_local(file, at)? else {
        return Ok(None);
    };
    let descriptor = local.flags & 0x8 != 0;
    let (compressed, end) = if descriptor && local.compressed == 0 {
        let sig = [DESCRIPTOR, LOCAL, CENTRAL, EOCD]
            .iter()
            .filter_map(|p| find_first(file, local.data, len, p).ok().flatten())
            .min()
            .unwrap_or(len);
        let mut s = [0u8; 4];
        file.seek(SeekFrom::Start(sig))?;
        let is_descriptor = file.read_exact(&mut s).is_ok() && s == DESCRIPTOR;
        (sig - local.data, if is_descriptor { sig + 16 } else { sig })
    } else {
        (local.compressed, local.data + local.compressed)
    };
    let meta = EntryMeta {
        name: format!("{prefix}{}", local.name),
        declared_size: (local.size > 0).then_some(local.size),
        compressed_size: Some(compressed),
        encrypted: local.flags & 0x1 != 0,
        method: Some(local.method.to_string()),
        ..EntryMeta::default()
    };
    if local.name.ends_with('/') {
        return Ok(Some(end));
    }
    if meta.encrypted {
        job.sink.list(&meta, "encrypted (repair mode)");
        return Ok(Some(end));
    }
    let pushed = if descriptor {
        file.seek(SeekFrom::Start(local.data))?;
        let mut raw = (&mut *file).take(compressed);
        match local.method {
            0 => job.sink.push_reader(&meta, &mut raw),
            8 => job.sink.push_reader(&meta, &mut DeflateDecoder::new(raw)),
            m => {
                job.sink.list(&meta, format!("unsupported method {m}"));
                return Ok(Some(end));
            }
        }
    } else {
        file.seek(SeekFrom::Start(at))?;
        let mut reader = BufReader::new(&mut *file);
        match read_zipfile_from_stream_with_compressed_size(&mut reader, compressed) {
            Ok(Some(mut zf)) => job.sink.push_reader(&meta, &mut zf),
            Ok(None) => return Ok(None),
            Err(e) => Err(io_err(e)),
        }
    };
    if let Err(e) = pushed {
        job.sink.list(&meta, format!("error: {e}"));
    }
    Ok(Some(end))
}
