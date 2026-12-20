//! tar archives.

use crate::{Job, io_err, unix_datetime};
use malbox::prelude::*;
use malbox_plugin_extraction::heuristics::catalog;
use malbox_plugin_extraction::sink::EntryMeta;
use std::fs::File;
use std::path::Path;
use tar::EntryType;

pub(crate) fn extract(job: &mut Job<'_>, path: &Path) -> Result<()> {
    job.facts.format.get_or_insert_with(|| "tar".to_owned());
    let mut archive = tar::Archive::new(File::open(path)?);
    let entries = archive.entries().map_err(io_err)?;
    for entry in entries {
        let mut entry = match entry {
            Ok(e) => e,
            Err(e) if job.sink.total() == 0 => return Err(io_err(e)),
            Err(e) => {
                job.sink
                    .list(&EntryMeta::named("(truncated)"), format!("error: {e}"));
                break;
            }
        };
        let header = entry.header();
        let meta = EntryMeta {
            name: entry
                .path()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            declared_size: header.size().ok(),
            modified: header.mtime().ok().map(unix_datetime),
            ..EntryMeta::default()
        };
        match header.entry_type() {
            EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse => {
                if let Err(e) = job.sink.push_reader(&meta, &mut entry) {
                    job.sink.list(&meta, format!("error: {e}"));
                }
            }
            EntryType::Symlink | EntryType::Link => {
                let target = entry
                    .link_name()
                    .ok()
                    .flatten()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                job.sink.list(&meta, format!("symlink → {target}"));
                job.sink.hit(catalog::SYMLINKS, meta.name.clone());
            }
            _ => {}
        }
    }
    Ok(())
}
