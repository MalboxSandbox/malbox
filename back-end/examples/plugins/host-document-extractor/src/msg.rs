//! Outlook MSG (compound file): attachments and password harvesting.

use crate::{Job, Parse};
use cfb::CompoundFile;
use malbox::prelude::*;
use malbox_plugin_extraction::sink::{EntryMeta, Outcome};
use std::io::{Cursor, Read, Seek};
use std::path::{Path, PathBuf};

/// Read a whole stream, `None` when it is missing.
pub(crate) fn read_stream<F: Read + Seek>(
    cf: &mut CompoundFile<F>,
    path: &Path,
) -> Option<Vec<u8>> {
    let mut stream = cf.open_stream(path).ok()?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Decode UTF-16LE, dropping a trailing NUL.
pub(crate) fn utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_owned()
}

fn string_prop<F: Read + Seek>(cf: &mut CompoundFile<F>, dir: &Path, id: &str) -> Option<String> {
    if let Some(b) = read_stream(cf, &dir.join(format!("__substg1.0_{id}001F"))) {
        return Some(utf16le(&b));
    }
    read_stream(cf, &dir.join(format!("__substg1.0_{id}001E"))).map(|b| {
        String::from_utf8_lossy(&b)
            .trim_end_matches('\0')
            .to_owned()
    })
}

pub(crate) fn extract(job: &mut Job) -> Result<Parse<()>> {
    let data = std::mem::take(&mut job.data);
    let mut cf = match CompoundFile::open(Cursor::new(data.as_slice())) {
        Ok(cf) => cf,
        Err(e) => return Ok(Err(e.to_string())),
    };
    let root = Path::new("/");
    for (key, id) in [("Subject", "0037"), ("Sender", "0C1F")] {
        if let Some(v) = string_prop(&mut cf, root, id).filter(|v| !v.is_empty()) {
            job.kv.push((key.to_owned(), v));
        }
    }
    let mut attachments: Vec<PathBuf> = cf
        .read_root_storage()
        .filter(|e| e.is_storage() && e.name().starts_with("__attach_version1.0_#"))
        .map(|e| e.path().to_path_buf())
        .collect();
    attachments.sort();
    for (n, dir) in attachments.iter().enumerate() {
        let name = string_prop(&mut cf, dir, "3707")
            .or_else(|| string_prop(&mut cf, dir, "3704"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("attachment_{n}.bin"));
        if cf.is_storage(dir.join("__substg1.0_3701000D")) {
            job.sink
                .list(&EntryMeta::named(name), "embedded message (not extracted)");
            continue;
        }
        let Some(bytes) = read_stream(&mut cf, &dir.join("__substg1.0_37010102")) else {
            continue;
        };
        if job.push_embedded(&name, bytes)? == Outcome::Stop {
            break;
        }
    }
    let body = string_prop(&mut cf, root, "1000").unwrap_or_default();
    job.share_passwords(&body)?;
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use crate::testutil::run_on;
    use std::io::{Cursor, Write};

    #[test]
    fn attachment_is_extracted() {
        let mut cf = cfb::CompoundFile::create(Cursor::new(Vec::new())).expect("create");
        cf.create_storage("/__attach_version1.0_#00000000")
            .expect("storage");
        cf.create_stream("/__attach_version1.0_#00000000/__substg1.0_37010102")
            .expect("stream")
            .write_all(b"MZxx")
            .expect("write");
        let name: Vec<u8> = "a.exe".encode_utf16().flat_map(u16::to_le_bytes).collect();
        cf.create_stream("/__attach_version1.0_#00000000/__substg1.0_3707001F")
            .expect("stream")
            .write_all(&name)
            .expect("write");
        cf.flush().expect("flush");
        let bytes = cf.into_inner().into_inner();
        let out = run_on("document/office/email", "m.msg", &bytes);
        assert_eq!(out.artifact("a.exe"), Some(&b"MZxx"[..]));
    }
}
