//! OLE2 Office documents: `Ole10Native` packages, `Package`/`CONTENTS`
//! streams and embedded Office documents.

use crate::msg::read_stream;
use crate::{Job, Parse, le_u32};
use cfb::CompoundFile;
use malbox::prelude::*;
use malbox_plugin_extraction::names::base_name;
use malbox_plugin_extraction::sink::{EntryMeta, Outcome};
use std::io::{Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};

/// A parsed `\x01Ole10Native` stream.
struct Native<'a> {
    label: String,
    path: String,
    data: &'a [u8],
}

fn cstr(data: &[u8], pos: &mut usize) -> Option<String> {
    let rest = data.get(*pos..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    *pos += end + 1;
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// size u32, flags u16, label\0, path\0, u32, u32, temp path\0, size u32, data.
fn parse_native(data: &[u8]) -> Option<Native<'_>> {
    let mut pos = 6;
    let label = cstr(data, &mut pos)?;
    let path = cstr(data, &mut pos)?;
    pos += 8;
    cstr(data, &mut pos)?;
    let size = usize::try_from(le_u32(data, pos)?).ok()?;
    pos += 4;
    let data = data.get(pos..pos.checked_add(size)?)?;
    Some(Native { label, path, data })
}

const DOC_STREAMS: [(&str, &str); 3] = [
    ("WordDocument", "doc"),
    ("Workbook", "xls"),
    ("PowerPoint Document", "ppt"),
];

/// Copy storage `src` of `cf` into a new compound file.
fn copy_storage<F: Read + Seek>(cf: &mut CompoundFile<F>, src: &Path) -> std::io::Result<Vec<u8>> {
    let mut out = CompoundFile::create(Cursor::new(Vec::new()))?;
    let entries: Vec<(PathBuf, bool)> = cf
        .walk_storage(src)?
        .map(|e| (e.path().to_path_buf(), e.is_storage()))
        .collect();
    for (path, storage) in entries {
        let Ok(rel) = path.strip_prefix(src) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let dest = Path::new("/").join(rel);
        if storage {
            out.create_storage(&dest)?;
        } else {
            let mut buf = Vec::new();
            cf.open_stream(&path)?.read_to_end(&mut buf)?;
            out.create_stream(&dest)?.write_all(&buf)?;
        }
    }
    out.flush()?;
    Ok(out.into_inner().into_inner())
}

pub(crate) fn extract(job: &mut Job) -> Result<Parse<()>> {
    let data = std::mem::take(&mut job.data);
    let mut cf = match CompoundFile::open(Cursor::new(data.as_slice())) {
        Ok(cf) => cf,
        Err(e) => return Ok(Err(e.to_string())),
    };
    let entries: Vec<(PathBuf, String, bool)> = cf
        .walk()
        .map(|e| (e.path().to_path_buf(), e.name().to_owned(), e.is_storage()))
        .collect();
    let (mut packages, mut contents, mut embedded) = (0usize, 0usize, 0usize);
    for (path, name, storage) in entries {
        let pushed = if storage {
            let pooled = path
                .parent()
                .is_some_and(|p| p.file_name().is_some_and(|f| f == "ObjectPool"));
            if !(pooled || name.starts_with("MBD")) {
                continue;
            }
            let Some(ext) = DOC_STREAMS
                .iter()
                .find(|(s, _)| cf.is_stream(path.join(s)))
                .map(|(_, e)| *e)
            else {
                continue;
            };
            let out_name = format!("embedded_{embedded}.{ext}");
            embedded += 1;
            match copy_storage(&mut cf, &path) {
                Ok(bytes) => job.push_embedded(&out_name, bytes)?,
                Err(e) => {
                    let meta = EntryMeta::named(out_name);
                    job.sink.list(&meta, format!("unreadable storage: {e}"));
                    continue;
                }
            }
        } else if name == "\u{1}Ole10Native" {
            let Some(stream) = read_stream(&mut cf, &path) else {
                continue;
            };
            let Some(native) = parse_native(&stream) else {
                continue;
            };
            let base = base_name(&native.path.replace('\\', "/")).to_owned();
            let out_name = if base.is_empty() { native.label } else { base };
            job.push_embedded(&out_name, native.data.to_vec())?
        } else if name == "Package" || name == "CONTENTS" {
            let Some(stream) = read_stream(&mut cf, &path) else {
                continue;
            };
            let out_name = if name == "Package" {
                packages += 1;
                format!("package_{}.zip", packages - 1)
            } else {
                contents += 1;
                format!("contents_{}.bin", contents - 1)
            };
            job.push_embedded(&out_name, stream)?
        } else {
            continue;
        };
        if pushed == Outcome::Stop {
            break;
        }
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use crate::testutil::run_on;
    use std::io::{Cursor, Write};

    #[test]
    fn ole10native_payload_is_extracted() {
        let payload = b"MZ\x90\0payload";
        let mut body = vec![0u8, 0];
        body.extend_from_slice(b"p.exe\0C:\\t\\p.exe\0");
        body.extend_from_slice(&[0, 0, 3, 0]);
        body.extend_from_slice(&11u32.to_le_bytes());
        body.extend_from_slice(b"C:\\t\\p.exe\0");
        body.extend_from_slice(&u32::try_from(payload.len()).expect("len").to_le_bytes());
        body.extend_from_slice(payload);
        let mut stream = u32::try_from(body.len())
            .expect("len")
            .to_le_bytes()
            .to_vec();
        stream.extend_from_slice(&body);

        let mut cf = cfb::CompoundFile::create(Cursor::new(Vec::new())).expect("create");
        cf.create_stream("/WordDocument")
            .expect("stream")
            .write_all(b"x")
            .expect("write");
        cf.create_storage("/ObjectPool").expect("storage");
        cf.create_storage("/ObjectPool/_1").expect("storage");
        cf.create_stream("/ObjectPool/_1/\u{1}Ole10Native")
            .expect("stream")
            .write_all(&stream)
            .expect("write");
        cf.flush().expect("flush");
        let out = run_on(
            "document/office/word",
            "d.doc",
            &cf.into_inner().into_inner(),
        );
        assert_eq!(out.artifact("p.exe"), Some(&payload[..]));
        assert!(out.labels().iter().any(|l| l == "executable-in-document"));
    }
}
