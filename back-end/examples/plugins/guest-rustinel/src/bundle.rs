//! The recording bundle: `MBXRSTL\x01` followed by a gzip-compressed tar.
//!
//! The magic lets the daemon identify the artifact as
//! `metadata/sandbox/rustinel-recording`, which routes it to `host-behaviour`.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use flate2::Compression;
use flate2::write::GzEncoder;

/// First bytes of every bundle this plugin writes.
pub const MAGIC: &[u8; 8] = b"MBXRSTL\x01";

/// Content of one bundle member.
pub enum Member<'a> {
    /// Copied from a file on disk, streamed.
    File(&'a Path),
    /// In-memory bytes.
    Bytes(&'a [u8]),
}

/// Fails with `FileTooLarge` as soon as more than `limit` bytes are written,
/// so an oversized recording is never fully compressed onto the disk.
struct Limited<W> {
    inner: W,
    written: u64,
    limit: u64,
}

impl<W: Write> Write for Limited<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let len = u64::try_from(data.len()).map_err(io::Error::other)?;
        if len > self.limit.saturating_sub(self.written) {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let n = self.inner.write(data)?;
        self.written += u64::try_from(n).map_err(io::Error::other)?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Write the bundle with `members` (tar name, content) to `out`, at most
/// `limit` bytes; returns its size in bytes. A failed bundle is removed.
pub fn write(out: &Path, members: &[(&str, Member<'_>)], limit: u64) -> io::Result<u64> {
    let written = write_limited(out, members, limit);
    if written.is_err() {
        let _ = std::fs::remove_file(out);
    }
    written
}

fn write_limited(out: &Path, members: &[(&str, Member<'_>)], limit: u64) -> io::Result<u64> {
    let mut file = Limited {
        inner: BufWriter::new(File::create(out)?),
        written: 0,
        limit,
    };
    file.write_all(MAGIC)?;
    let mut tar = tar::Builder::new(GzEncoder::new(file, Compression::default()));
    tar.mode(tar::HeaderMode::Deterministic);
    for (name, member) in members {
        match member {
            Member::File(path) => tar.append_path_with_name(path, name)?,
            Member::Bytes(data) => {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append_data(&mut header, name, *data)?;
            }
        }
    }
    let mut file = tar.into_inner()?.finish()?;
    file.flush()?;
    let written = file.written;
    file.inner
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .sync_all()?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use flate2::read::GzDecoder;

    use super::*;

    /// Names and contents of the bundle's tar members, after checking the magic.
    fn read_bundle(path: &Path) -> Vec<(String, Vec<u8>)> {
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(&bytes[..8], MAGIC);
        let mut archive = tar::Archive::new(GzDecoder::new(&bytes[8..]));
        archive
            .entries()
            .unwrap()
            .map(|entry| {
                let mut entry = entry.unwrap();
                let name = entry.path().unwrap().to_string_lossy().into_owned();
                let mut data = Vec::new();
                entry.read_to_end(&mut data).unwrap();
                (name, data)
            })
            .collect()
    }

    #[test]
    fn bundle_starts_with_the_magic_and_holds_the_three_members() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dir.path().join("rec.ndjson");
        let manifest = dir.path().join("rec.manifest.json");
        std::fs::write(&rec, b"{\"category\":\"Process\"}\n").unwrap();
        std::fs::write(&manifest, b"{\"status\":\"complete\"}").unwrap();
        let out = dir.path().join("bundle.mbxrstl");

        let size = write(
            &out,
            &[
                ("rec.ndjson", Member::File(&rec)),
                ("rec.manifest.json", Member::File(&manifest)),
                ("malbox.json", Member::Bytes(b"{\"schema\":1}")),
            ],
            u64::MAX,
        )
        .unwrap();

        assert_eq!(size, std::fs::metadata(&out).unwrap().len());
        let members = read_bundle(&out);
        let names: Vec<&str> = members.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["rec.ndjson", "rec.manifest.json", "malbox.json"]);
        assert_eq!(members[0].1, b"{\"category\":\"Process\"}\n");
        assert_eq!(members[2].1, b"{\"schema\":1}");
    }

    #[test]
    fn oversized_bundle_fails_and_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("bundle.mbxrstl");
        // Incompressible bytes, so gzip cannot shrink them under the limit.
        let mut state = 0x9e37_79b9_u32;
        let data: Vec<u8> = (0..64 << 10)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state.to_le_bytes()[0]
            })
            .collect();
        let err = write(&out, &[("rec.ndjson", Member::Bytes(&data))], 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge);
        assert!(!out.exists());
    }
}
