//! Trimming artificially inflated files: compressible PE overlays and long
//! trailing runs of one byte.

use crate::names::{pe_offset, read_u16, read_u32};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Smallest junk region worth trimming.
pub const MIN_JUNK_BYTES: u64 = 1 << 20;
/// Overlays compressing below this ratio (compressed / original) are junk.
pub const MAX_JUNK_RATIO: f64 = 0.1;
/// Submitted executables from this size are checked for bloat.
pub const ROOT_MIN_SIZE: u64 = 10 << 20;
/// Largest input extractors read before deciding whether it can be debloated.
pub const MAX_INPUT: u64 = 1 << 30;

/// Header bytes [`pe_image_end`] expects.
pub const HEAD_LEN: usize = 64 << 10;
/// Largest Authenticode blob kept next to the image.
const MAX_SIGNATURE: u64 = 1 << 20;
/// Ranges above this are sampled when measuring compressibility.
const SAMPLE_ABOVE: u64 = 64 << 20;
const SAMPLE_CHUNKS: u64 = 16;
const SAMPLE_CHUNK: u64 = 4 << 20;
const BLOCK: u64 = 1 << 20;

/// What [`debloat_file`] trimmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Debloated {
    /// Length before trimming.
    pub old_len: u64,
    /// Length after trimming.
    pub new_len: u64,
    /// `"pe-overlay"` or `"trailing-padding"`.
    pub method: &'static str,
}

/// End of a PE image on disk: the furthest section raw data, extended over an
/// adjacent Authenticode signature. `head` is the file's first
/// [`HEAD_LEN`] bytes. `None` for non-PE input.
pub fn pe_image_end(head: &[u8], file_len: u64) -> Option<u64> {
    let e = pe_offset(head)?;
    let sections = usize::from(read_u16(head, e + 6)?);
    let opt_size = usize::from(read_u16(head, e + 20)?);
    let opt = e + 24;
    if sections == 0 {
        return None;
    }
    let table = opt + opt_size;
    let mut end = 0u64;
    for i in 0..sections {
        let entry = table + i * 40;
        let size = u64::from(read_u32(head, entry + 16)?);
        let ptr = u64::from(read_u32(head, entry + 20)?);
        if size > 0 {
            end = end.max(ptr.saturating_add(size));
        }
    }
    let dirs = match read_u16(head, opt)? {
        0x10b => Some(96),
        0x20b => Some(112),
        _ => None,
    };
    if let Some(dirs) = dirs
        && dirs + 40 <= opt_size
        && let (Some(at), Some(size)) = (
            read_u32(head, opt + dirs + 32),
            read_u32(head, opt + dirs + 36),
        )
    {
        let (at, size) = (u64::from(at), u64::from(size));
        if size > 0 && size <= MAX_SIGNATURE && at.abs_diff(end) <= 8 {
            end = end.max(at + size);
        }
    }
    Some(end.min(file_len))
}

/// Trim `path` in place when it is bloated: a PE whose overlay of at least
/// [`MIN_JUNK_BYTES`] compresses below [`MAX_JUNK_RATIO`] loses the overlay;
/// otherwise a trailing run of one byte of at least [`MIN_JUNK_BYTES`] and
/// half the file is cut. `None` when nothing was trimmed.
///
/// # Errors
///
/// Fails when the file cannot be read, written or truncated.
pub fn debloat_file(path: &Path) -> io::Result<Option<Debloated>> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let old_len = file.metadata()?.len();
    let mut head = Vec::with_capacity(HEAD_LEN);
    (&mut file).take(64 << 10).read_to_end(&mut head)?;

    if let Some(end) = pe_image_end(&head, old_len)
        && old_len - end >= MIN_JUNK_BYTES
        && compress_ratio(&mut file, end, old_len)? < MAX_JUNK_RATIO
    {
        file.set_len(end)?;
        return Ok(Some(Debloated {
            old_len,
            new_len: end,
            method: "pe-overlay",
        }));
    }

    let run = trailing_run(&mut file, old_len)?;
    if run >= MIN_JUNK_BYTES && run.saturating_mul(2) >= old_len {
        let new_len = old_len - run;
        file.set_len(new_len)?;
        return Ok(Some(Debloated {
            old_len,
            new_len,
            method: "trailing-padding",
        }));
    }
    Ok(None)
}

/// Length of the run of identical bytes at the end of the file.
fn trailing_run(file: &mut File, len: u64) -> io::Result<u64> {
    if len == 0 {
        return Ok(0);
    }
    let mut last = [0u8; 1];
    file.seek(SeekFrom::Start(len - 1))?;
    file.read_exact(&mut last)?;
    let mut run = 0u64;
    let mut pos = len;
    let mut buf = vec![0u8; usize::try_from(BLOCK).unwrap_or(usize::MAX)];
    while pos > 0 {
        let start = pos.saturating_sub(BLOCK);
        let n = usize::try_from(pos - start).unwrap_or(buf.len());
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut buf[..n])?;
        let same = buf[..n].iter().rev().take_while(|b| **b == last[0]).count();
        run += u64::try_from(same).unwrap_or(0);
        if same < n {
            break;
        }
        pos = start;
    }
    Ok(run)
}

/// Deflate ratio (compressed / original) of `start..end`; ranges over
/// 64 MiB are sampled as 16 evenly spaced 4 MiB chunks.
fn compress_ratio(file: &mut File, start: u64, end: u64) -> io::Result<f64> {
    let len = end - start;
    if len == 0 {
        return Ok(1.0);
    }
    let mut enc = DeflateEncoder::new(CountingSink(0), Compression::fast());
    let mut fed = 0u64;
    let chunks: Vec<(u64, u64)> = if len <= SAMPLE_ABOVE {
        vec![(start, len)]
    } else {
        let step = (len - SAMPLE_CHUNK) / (SAMPLE_CHUNKS - 1);
        (0..SAMPLE_CHUNKS)
            .map(|i| (start + i * step, SAMPLE_CHUNK))
            .collect()
    };
    for (at, n) in chunks {
        file.seek(SeekFrom::Start(at))?;
        fed += io::copy(&mut (&mut *file).take(n), &mut enc)?;
    }
    let compressed = enc.finish()?.0;
    Ok(ratio(compressed, fed))
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "a compression ratio needs no integer precision"
)]
fn ratio(compressed: u64, original: u64) -> f64 {
    if original == 0 {
        1.0
    } else {
        compressed as f64 / original as f64
    }
}

struct CountingSink(u64);

impl Write for CountingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += u64::try_from(buf.len()).unwrap_or(0);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Minimal PE32 test image: one section at `0x200` of `0x200` bytes.
#[cfg(test)]
pub(crate) fn test_pe() -> Vec<u8> {
    let mut pe = vec![0u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C] = 0x40;
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..0x46].copy_from_slice(&0x14cu16.to_le_bytes());
    pe[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
    pe[0x54..0x56].copy_from_slice(&0xE0u16.to_le_bytes());
    pe[0x56..0x58].copy_from_slice(&0x0102u16.to_le_bytes());
    pe[0x58..0x5A].copy_from_slice(&0x10bu16.to_le_bytes());
    let section = 0x58 + 0xE0;
    pe[section..section + 5].copy_from_slice(b".text");
    pe[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    pe
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(n: usize) -> Vec<u8> {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[0]
            })
            .collect()
    }

    fn file_with(data: &[u8]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().expect("temp file");
        f.write_all(data).expect("write");
        f
    }

    #[test]
    fn zero_overlay_is_cut() {
        let mut data = test_pe();
        data.resize(data.len() + (20 << 20), 0);
        let f = file_with(&data);
        let d = debloat_file(f.path()).expect("debloat").expect("trimmed");
        assert_eq!((d.new_len, d.method), (0x400, "pe-overlay"));
        assert_eq!(std::fs::metadata(f.path()).expect("meta").len(), 0x400);
    }

    #[test]
    fn random_overlay_is_kept() {
        let mut data = test_pe();
        data.extend(pseudo_random(2 << 20));
        let f = file_with(&data);
        assert_eq!(debloat_file(f.path()).expect("debloat"), None);
    }

    #[test]
    fn trailing_padding_is_cut() {
        let mut data: Vec<u8> = (0..1024u32)
            .map(|i| b"abcdefghij"[usize::try_from(i % 10).expect("small")])
            .collect();
        data.resize(1024 + (4 << 20), 0x41);
        let f = file_with(&data);
        let d = debloat_file(f.path()).expect("debloat").expect("trimmed");
        assert_eq!((d.new_len, d.method), (1024, "trailing-padding"));
    }
}
