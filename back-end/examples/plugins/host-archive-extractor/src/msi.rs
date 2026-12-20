//! MSI packages: embedded cabinets, `Binary.*` streams and executables.

use crate::{Job, cabx};
use malbox::prelude::*;
use malbox_plugin_extraction::debloat;
use malbox_plugin_extraction::heuristics::catalog;
use malbox_plugin_extraction::sink::EntryMeta;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const TABLE: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";

/// Decode an MSI stream name as msitools' `decode_streamname` does.
pub(crate) fn decode_stream_name(name: &str) -> String {
    let mut out = String::new();
    let mut units = name.encode_utf16().peekable();
    if units.peek() == Some(&0x4840) {
        units.next();
    }
    for c in units {
        match c {
            0x3800..0x4800 => {
                let v = usize::from(c - 0x3800);
                out.push(char::from(TABLE[v & 0x3f]));
                out.push(char::from(TABLE[(v >> 6) & 0x3f]));
            }
            0x4800..0x4840 => out.push(char::from(TABLE[usize::from(c - 0x4800)])),
            _ => out.push(char::from_u32(u32::from(c)).unwrap_or('_')),
        }
    }
    out
}

pub(crate) fn extract(job: &mut Job<'_>, path: &Path) -> Result<()> {
    job.facts.format.get_or_insert_with(|| "msi".to_owned());
    let mut comp = cfb::open(path)?;
    let streams: Vec<(PathBuf, String, u64)> = comp
        .walk()
        .filter(cfb::Entry::is_stream)
        .map(|e| {
            (
                e.path().to_path_buf(),
                decode_stream_name(e.name()),
                e.len(),
            )
        })
        .collect();
    let before = job.sink.extracted();
    for (index, (stream_path, name, len)) in streams.into_iter().enumerate() {
        if job.sink.stopped() {
            break;
        }
        let mut stream = comp.open_stream(&stream_path)?;
        let mut head = [0u8; 4];
        let n = stream.read(&mut head)?;
        let head = &head[..n];
        let meta = EntryMeta {
            declared_size: Some(len),
            ..EntryMeta::named(name.clone())
        };
        if head == b"MSCF" {
            let tmp = job.sink.scratch_path(&format!("msi-cab-{index}"));
            {
                let mut out = std::fs::File::create(&tmp)?;
                out.write_all(head)?;
                std::io::copy(&mut (&mut stream).take(debloat::MAX_INPUT), &mut out)?;
            }
            if let Err(e) = cabx::extract(job, &tmp) {
                job.sink.list(&meta, format!("error: {e}"));
            }
            let _ = std::fs::remove_file(&tmp);
        } else if name.starts_with("Binary.") || head.starts_with(b"MZ") {
            let mut reader = std::io::Cursor::new(head.to_vec()).chain(&mut stream);
            if let Err(e) = job.sink.push_reader(&meta, &mut reader) {
                job.sink.list(&meta, format!("error: {e}"));
            }
        }
    }
    if job.sink.extracted() > before {
        job.sink.hit(catalog::INSTALLER, "msi");
    }
    Ok(())
}
