//! Single compressed streams (gzip, bzip2, xz, lzma, lzip, zstd, zlib).

use crate::{Job, io_err};
use malbox::prelude::*;
use malbox_plugin_extraction::names::base_name;
use malbox_plugin_extraction::sink::EntryMeta;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

pub(crate) fn extract(
    job: &mut Job<'_>,
    path: &Path,
    artifact_type: &str,
    name: &str,
) -> Result<()> {
    let format = artifact_type.trim_start_matches("archive/");
    job.facts.format.get_or_insert_with(|| format.to_owned());
    let file = BufReader::new(File::open(path)?);
    let gzip_name = if format == "gzip" {
        gzip_file_name(path)?
    } else {
        None
    };
    let mut reader: Box<dyn Read> = match format {
        "gzip" => Box::new(flate2::read::MultiGzDecoder::new(file)),
        "bzip2" => Box::new(bzip2::read::MultiBzDecoder::new(file)),
        "xz" => Box::new(liblzma::read::XzDecoder::new_multi_decoder(file)),
        "lzma" => Box::new(liblzma::read::XzDecoder::new_stream(
            file,
            liblzma::stream::Stream::new_lzma_decoder(u64::MAX).map_err(io_err)?,
        )),
        "lzip" => Box::new(liblzma::read::XzDecoder::new_stream(
            file,
            liblzma::stream::Stream::new_lzip_decoder(u64::MAX, 0).map_err(io_err)?,
        )),
        "zstd" => Box::new(zstd::stream::read::Decoder::new(file)?),
        "zlib" => Box::new(flate2::read::ZlibDecoder::new(file)),
        other => return Err(io_err(format!("unsupported stream format {other}"))),
    };
    let meta = EntryMeta::named(gzip_name.unwrap_or_else(|| output_name(name)));
    job.sink.push_reader(&meta, &mut reader)?;
    Ok(())
}

/// The artifact name without its compression extension.
pub(crate) fn output_name(name: &str) -> String {
    let base = base_name(name);
    let lower = base.to_ascii_lowercase();
    for (ext, replacement) in [(".tgz", ".tar"), (".tbz", ".tar"), (".txz", ".tar")] {
        if lower.ends_with(ext) {
            return format!("{}{replacement}", &base[..base.len() - ext.len()]);
        }
    }
    let stem = [".gzip", ".gz", ".bz2", ".xz", ".lzma", ".lz", ".zst", ".zz"]
        .iter()
        .find(|ext| lower.ends_with(*ext))
        .map_or(base, |ext| &base[..base.len() - ext.len()]);
    if stem.is_empty() {
        "decompressed.bin".to_owned()
    } else {
        stem.to_owned()
    }
}

/// The FNAME field of a gzip header.
fn gzip_file_name(path: &Path) -> Result<Option<String>> {
    let mut head = Vec::new();
    File::open(path)?.take(64 << 10).read_to_end(&mut head)?;
    if head.len() < 10 || head[..2] != [0x1f, 0x8b] {
        return Ok(None);
    }
    let flags = head[3];
    let mut at = 10usize;
    if flags & 0x4 != 0 {
        let Some(n) = head.get(at..at + 2) else {
            return Ok(None);
        };
        at += 2 + usize::from(u16::from_le_bytes([n[0], n[1]]));
    }
    if flags & 0x8 == 0 {
        return Ok(None);
    }
    let Some(rest) = head.get(at..) else {
        return Ok(None);
    };
    let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
    let name = String::from_utf8_lossy(&rest[..end]);
    let name = base_name(&name).trim();
    Ok((!name.is_empty()).then(|| name.to_owned()))
}
