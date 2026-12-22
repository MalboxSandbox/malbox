//! Collector bundles: an 8-byte magic, then a gzip-compressed tar holding
//! `malbox.json` and the collector's files.

use flate2::read::MultiGzDecoder;
use std::collections::BTreeMap;
use std::io::{self, Read};

/// Bundle of `guest-rustinel`.
pub const RUSTINEL_MAGIC: &[u8; 8] = b"MBXRSTL\x01";
/// Bundle of `guest-cape-monitor`.
pub const CAPE_MAGIC: &[u8; 8] = b"MBXCAPE\x01";
/// Largest uncompressed bundle content read.
pub const MAX_UNPACKED_BYTES: u64 = 2 << 30;
// Only recording and log members need to remain resident during normalisation.
const MAX_RETAINED_BYTES: u64 = 512 << 20;
/// CAPE's `malbox.json` lists up to 4093 escaped upload paths and hashes.
const MAX_META_BYTES: u64 = 8 << 20;
const MAX_MANIFEST_BYTES: u64 = 1 << 20;
const MAX_FILES: usize = 16_384;
const MAX_PATH_BYTES: usize = 4096;

/// `Take` alone looks like a clean EOF at an archive block boundary.
struct Unpacked<R>(io::Take<R>);

impl<R: Read> Read for Unpacked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0.limit() != 0 || buf.is_empty() {
            return self.0.read(buf);
        }
        match self.0.get_mut().read(&mut buf[..1])? {
            0 => Ok(0),
            _ => Err(io::Error::other("bundle exceeds the unpack limit")),
        }
    }
}

/// Which collector produced a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collector {
    Rustinel,
    Capemon,
}

/// Bundle members by path (`logs/1234.bson`), with no leading `./`.
pub type Files = BTreeMap<String, Vec<u8>>;

/// The collector named by `magic`.
pub fn collector(magic: &[u8]) -> Option<Collector> {
    match magic {
        m if m == RUSTINEL_MAGIC => Some(Collector::Rustinel),
        m if m == CAPE_MAGIC => Some(Collector::Capemon),
        _ => None,
    }
}

/// Read the magic, then unpack the members `keep` selects, refusing
/// bundles whose entire decompressed tar exceeds `limit` bytes.
pub fn read(
    mut reader: impl Read,
    limit: u64,
    keep: impl Fn(Collector, &str) -> bool,
) -> Result<(Collector, Files), String> {
    let mut magic = [0u8; 8];
    reader
        .read_exact(&mut magic)
        .map_err(|e| format!("cannot read the bundle header: {e}"))?;
    let collector = collector(&magic).ok_or("not a Malbox collector bundle (unknown magic)")?;
    let mut archive = tar::Archive::new(Unpacked(MultiGzDecoder::new(reader).take(limit)));
    let mut files = Files::new();
    let mut total = 0u64;
    let entries = archive
        .entries()
        .map_err(|e| format!("cannot read the bundle: {e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("cannot read the bundle: {e}"))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        if entry.path_bytes().len() > MAX_PATH_BYTES {
            return Err("bundle member name exceeds the path limit".into());
        }
        let path = entry
            .path()
            .map_err(|e| format!("bad member name in the bundle: {e}"))?;
        let path = path.to_string_lossy();
        let path = path.trim_start_matches("./");
        if !keep(collector, path) {
            continue;
        }
        total = total.saturating_add(entry.size());
        if total > MAX_RETAINED_BYTES.min(limit) || files.len() == MAX_FILES {
            return Err("bundle exceeds the retained data limit".into());
        }
        let metadata_limit = match path {
            "malbox.json" => MAX_META_BYTES,
            "rec.manifest.json" => MAX_MANIFEST_BYTES,
            _ => u64::MAX,
        };
        if entry.size() > metadata_limit {
            return Err(format!("{path} exceeds the metadata size limit"));
        }
        let path = path.to_owned();
        // The retained-data check above bounds this allocation.
        let mut data = Vec::with_capacity(usize::try_from(entry.size()).unwrap_or(0));
        entry
            .read_to_end(&mut data)
            .map_err(|e| format!("cannot read {path} from the bundle: {e}"))?;
        if data.len() as u64 != entry.size() {
            return Err(format!("truncated bundle member: {path}"));
        }
        files.insert(path, data);
    }
    // tar stops at its first zero block. Charge padding and trailing data,
    // including subsequent gzip members, and check the gzip trailer.
    io::copy(&mut archive.into_inner(), &mut io::sink())
        .map_err(|e| format!("cannot finish reading the bundle: {e}"))?;
    Ok((collector, files))
}

/// Members the normalisers read; everything else is skipped unread.
pub fn wanted(collector: Collector, path: &str) -> bool {
    match collector {
        Collector::Rustinel => {
            matches!(path, "malbox.json" | "rec.ndjson" | "rec.manifest.json")
        }
        Collector::Capemon => {
            matches!(path, "malbox.json" | "files.json")
                || (path.starts_with("logs/") && path.ends_with(".bson"))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    /// A bundle with `magic` holding `members`.
    pub(crate) fn bundle(magic: &[u8; 8], members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = tar::Builder::new(GzEncoder::new(magic.to_vec(), Compression::fast()));
        for (name, data) in members {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, name, *data).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn reads_wanted_members_and_skips_the_rest() {
        let data = bundle(
            CAPE_MAGIC,
            &[
                ("malbox.json", b"{}"),
                ("logs/42.bson", b"x"),
                ("shots/0001.jpg", b"jpg"),
            ],
        );
        let (collector, files) = read(data.as_slice(), MAX_UNPACKED_BYTES, wanted).unwrap();
        assert_eq!(collector, Collector::Capemon);
        assert_eq!(
            files.keys().collect::<Vec<_>>(),
            ["logs/42.bson", "malbox.json"]
        );
    }

    #[test]
    fn charges_extensions_skipped_entries_and_trailing_padding() {
        for kind in [
            tar::EntryType::GNULongName,
            tar::EntryType::XHeader,
            tar::EntryType::Directory,
        ] {
            let mut tar =
                tar::Builder::new(GzEncoder::new(CAPE_MAGIC.to_vec(), Compression::fast()));
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(1024);
            tar.append_data(&mut header, "extra", &[0u8; 1024][..])
                .unwrap();
            let data = tar.into_inner().unwrap().finish().unwrap();
            let err = read(data.as_slice(), 1024, wanted).unwrap_err();
            assert!(err.contains("exceeds"), "{kind:?}: {err}");
        }
        let data = bundle(CAPE_MAGIC, &[("unused", &[0; 512])]);
        for limit in [512, 1024, 1536, 2047] {
            let err = read(data.as_slice(), limit, wanted).unwrap_err();
            assert!(err.contains("exceeds"), "{limit}: {err}");
        }
        assert!(read(data.as_slice(), 2048, wanted).unwrap().1.is_empty());
    }

    #[test]
    fn refuses_unknown_magic_and_oversized_content() {
        let data = bundle(b"MBXXXXX\x01", &[("malbox.json", b"{}")]);
        assert!(read(data.as_slice(), MAX_UNPACKED_BYTES, wanted).is_err());
        let data = bundle(RUSTINEL_MAGIC, &[("rec.ndjson", &[b'a'; 100])]);
        let err = read(data.as_slice(), 50, wanted).unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
    }
}
