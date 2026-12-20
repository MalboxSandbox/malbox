//! OOXML Office documents: embeddings, `ActiveX` parts and VBA projects.

use crate::{Job, Parse};
use malbox::prelude::*;
use malbox_plugin_extraction::heuristics::catalog;
use malbox_plugin_extraction::names::{ExecKind, exec_kind};
use malbox_plugin_extraction::sink::{EntryMeta, Outcome};
use regex::Regex;
use std::io::{Cursor, Read};
use zip::ZipArchive;

pub(crate) fn extract(job: &mut Job) -> Result<Parse<()>> {
    let data = std::mem::take(&mut job.data);
    let mut archive = match ZipArchive::new(Cursor::new(data.as_slice())) {
        Ok(a) => a,
        Err(e) => return Ok(Err(e.to_string())),
    };
    let wanted = Regex::new(r"(?i)^(word|xl|ppt)/(embeddings|activex)/").expect("static regex");
    for i in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        let Ok(name) = entry.name().map(std::borrow::Cow::into_owned) else {
            continue;
        };
        let base_is_vba = name
            .rsplit('/')
            .next()
            .is_some_and(|b| b.eq_ignore_ascii_case("vbaProject.bin"));
        if entry.is_dir() || !(wanted.is_match(&name) || base_is_vba) {
            continue;
        }
        let meta = EntryMeta {
            declared_size: Some(entry.size()),
            compressed_size: Some(entry.compressed_size()),
            ..EntryMeta::named(name.clone())
        };
        let mut head = [0u8; 4096];
        let mut filled = 0;
        let mut failed = None;
        while filled < head.len() {
            match entry.read(&mut head[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        if let Some(e) = failed {
            job.sink.list(&meta, format!("read error: {e}"));
            continue;
        }
        let executable = !matches!(exec_kind(&name, &head[..filled]), ExecKind::Other);
        let mut reader = (&head[..filled]).chain(entry);
        let outcome = job.push_reader(&meta, &mut reader)?;
        if outcome == Outcome::Extracted && executable {
            job.sink.hit(catalog::EXECUTABLE_IN_DOCUMENT, name);
        }
        if outcome == Outcome::Stop {
            break;
        }
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use crate::testutil::run_on;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;

    #[test]
    fn embedding_is_extracted() {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default();
        w.start_file("[Content_Types].xml", opts).expect("start");
        w.write_all(b"<Types/>").expect("write");
        w.start_file("word/embeddings/oleObject1.bin", opts)
            .expect("start");
        w.write_all(b"embedded object").expect("write");
        let bytes = w.finish().expect("finish").into_inner();
        let out = run_on("document/office/word", "d.docx", &bytes);
        assert_eq!(
            out.artifact("word/embeddings/oleObject1.bin"),
            Some(&b"embedded object"[..])
        );
        assert_eq!(out.artifacts.len(), 1);
    }

    #[test]
    fn part_names_match_case_insensitively() {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        w.start_file("Word/Embeddings/x.bin", SimpleFileOptions::default())
            .expect("start");
        w.write_all(b"object").expect("write");
        let bytes = w.finish().expect("finish").into_inner();
        let out = run_on("document/office/word", "d.docx", &bytes);
        assert_eq!(out.artifact("Word/Embeddings/x.bin"), Some(&b"object"[..]));
    }

    #[test]
    fn corrupt_embedding_does_not_abort_the_rest() {
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        w.start_file("word/embeddings/bad.bin", opts)
            .expect("start");
        w.write_all(b"CORRUPTME-CORRUPTME").expect("write");
        w.start_file("word/embeddings/good.bin", opts)
            .expect("start");
        w.write_all(b"intact payload").expect("write");
        let mut bytes = w.finish().expect("finish").into_inner();
        let at = bytes
            .windows(9)
            .position(|win| win == b"CORRUPTME")
            .expect("payload");
        bytes[at] ^= 0xFF;
        let out = run_on("document/office/word", "d.docx", &bytes);
        assert_eq!(
            out.artifact("word/embeddings/good.bin"),
            Some(&b"intact payload"[..])
        );
        assert!(out.artifact("word/embeddings/bad.bin").is_none());
        let report = out.report().expect("report");
        assert!(report.to_string().contains("read error"), "{report}");
    }
}
