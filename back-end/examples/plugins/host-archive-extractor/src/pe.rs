//! Windows executables: self-extracting overlays, NSIS installers and
//! debloating of inflated samples.

use crate::sevenzip_cli::Outcome;
use crate::{Job, cabx, copy_tail, find_first, rar, sevenz, sevenzip_cli, zipx};
use malbox::prelude::*;
use malbox_plugin_extraction::debloat::{self, debloat_file, pe_image_end};
use malbox_plugin_extraction::heuristics::catalog;
use malbox_plugin_extraction::sink::HOST_TRANSFER_MAX;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const NSIS_MAGIC: &[u8] = b"\xEF\xBE\xAD\xDENullsoftInst";
/// SFX signatures, in the order they are looked for.
const SFX: [(&[u8], &str); 4] = [
    (b"7z\xBC\xAF\x27\x1C", "7z"),
    (b"Rar!\x1A\x07", "rar"),
    (b"MSCF", "cab"),
    (b"PK\x03\x04", "zip"),
];

pub(crate) fn extract(job: &mut Job<'_>, path: &Path, name: &str) -> Result<()> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut head = Vec::with_capacity(debloat::HEAD_LEN);
    (&mut file).take(64 << 10).read_to_end(&mut head)?;
    let Some(end) = pe_image_end(&head, len) else {
        return Ok(());
    };

    if len > end {
        let mut magic = [0u8; 20];
        file.seek(SeekFrom::Start(end))?;
        let n = file.read(&mut magic)?;
        if n >= 4 + NSIS_MAGIC.len() && &magic[4..4 + NSIS_MAGIC.len()] == NSIS_MAGIC {
            job.facts.format = Some("NSIS installer".to_owned());
            if job.sevenzip.is_some() {
                if let Outcome::NotArchive(why) = sevenzip_cli::extract(job, path, Some("Nsis"))? {
                    job.facts.warnings.push(format!("NSIS installer: {why}"));
                }
                job.sink.hit(catalog::INSTALLER, "nsis");
            } else {
                job.facts
                    .warnings
                    .push("NSIS installer: 7-Zip not installed".to_owned());
            }
        } else {
            sfx(job, path, &mut file, end, len)?;
        }
    }

    if len >= debloat::ROOT_MIN_SIZE {
        let copy = job.sink.scratch_path("debloated.bin");
        std::fs::copy(path, &copy)?;
        match debloat_file(&copy)? {
            Some(d) if d.new_len > HOST_TRANSFER_MAX => job.sink.hit(
                catalog::BLOATED_FILE,
                format!(
                    "{} → {} bytes ({}), too large to push",
                    d.old_len, d.new_len, d.method
                ),
            ),
            Some(d) => {
                let pushed = job.sink.ctx().results().push_artifact(
                    if name.is_empty() {
                        "debloated.bin"
                    } else {
                        name
                    },
                    ArtifactSource::File(copy.clone()),
                    ArtifactOpts::new(ArtifactRelation::Unpacked),
                );
                match pushed {
                    Ok(()) => job.sink.hit(
                        catalog::BLOATED_FILE,
                        format!("{} → {} bytes ({})", d.old_len, d.new_len, d.method),
                    ),
                    Err(SdkError::ArtifactLimit { .. }) => {
                        job.sink.hit(catalog::TRUNCATED, "artifact limit");
                    }
                    Err(e) => return Err(e),
                }
            }
            None => {}
        }
        let _ = std::fs::remove_file(&copy);
    }
    Ok(())
}

/// Extract an archive appended to the image.
fn sfx(job: &mut Job<'_>, path: &Path, file: &mut File, end: u64, len: u64) -> Result<()> {
    for (sig, kind) in SFX {
        let Some(at) = find_first(file, end, len, sig)? else {
            continue;
        };
        let tmp = job.sink.scratch_path(&format!("sfx.{kind}"));
        copy_tail(path, at, &tmp)?;
        let before = job.sink.total();
        let result = match kind {
            "7z" => sevenz::extract(job, &tmp),
            "rar" => rar::extract(job, &tmp),
            "cab" => cabx::extract(job, &tmp),
            _ => zipx::extract(job, &tmp),
        };
        let _ = std::fs::remove_file(&tmp);
        match result {
            Ok(()) if job.sink.total() > before => {
                job.facts.format = Some(format!("{kind} SFX"));
                job.sink.hit(catalog::INSTALLER, format!("{kind} SFX"));
                return Ok(());
            }
            Ok(()) => {}
            Err(e) => debug!(error = %e, kind, "overlay signature is not an archive"),
        }
        job.facts.format = None;
    }
    Ok(())
}
