//! Microsoft cabinets.

use crate::{Job, io_err};
use malbox::prelude::*;
use malbox_plugin_extraction::sink::EntryMeta;
use std::fs::File;
use std::path::Path;

pub(crate) fn extract(job: &mut Job<'_>, path: &Path) -> Result<()> {
    job.facts.format.get_or_insert_with(|| "cab".to_owned());
    let mut cab = cab::Cabinet::new(File::open(path)?).map_err(io_err)?;
    let entries: Vec<EntryMeta> = cab
        .folder_entries()
        .flat_map(cab::FolderEntry::file_entries)
        .map(|f| EntryMeta {
            name: f.name().to_owned(),
            declared_size: Some(u64::from(f.uncompressed_size())),
            modified: f.datetime().map(|d| {
                format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                    d.year(),
                    u8::from(d.month()),
                    d.day(),
                    d.hour(),
                    d.minute(),
                    d.second()
                )
            }),
            hidden: f.is_hidden(),
            ..EntryMeta::default()
        })
        .collect();
    for meta in entries {
        let pushed = match cab.read_file(&meta.name) {
            Ok(mut r) => job.sink.push_reader(&meta, &mut r),
            Err(e) => Err(io_err(e)),
        };
        if let Err(e) = pushed {
            job.sink.list(&meta, format!("error: {e}"));
        }
    }
    Ok(())
}
