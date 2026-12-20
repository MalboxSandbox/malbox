//! Compressed SWF (`CWS` zlib, `ZWS` LZMA) to uncompressed `FWS`.

use crate::{Job, Parse, le_u32};
use flate2::read::ZlibDecoder;
use liblzma::read::XzDecoder;
use liblzma::stream::Stream;
use malbox::prelude::*;
use malbox_plugin_extraction::debloat::MAX_INPUT;
use malbox_plugin_extraction::sink::EntryMeta;
use std::io::{self, Cursor, Read};

/// Turns a decoder error into end of stream once some output was produced,
/// so a truncated or corrupt tail keeps the decoded prefix.
struct Lenient<R> {
    inner: R,
    produced: u64,
    error: Option<io::Error>,
}

impl<R: Read> Read for Lenient<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.error.is_some() {
            return Ok(0);
        }
        match self.inner.read(buf) {
            Ok(n) => {
                self.produced += n as u64;
                Ok(n)
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
            Err(e) if self.produced > 0 => {
                self.error = Some(e);
                Ok(0)
            }
            Err(e) => Err(e),
        }
    }
}

/// Legacy `.lzma` header for a ZWS body: its 5 property bytes followed by
/// the "unknown size" marker, so a wrong declared length cannot fail decoding.
fn lzma_alone_header(props: &[u8]) -> [u8; 13] {
    let mut header = [0xFF; 13];
    header[..5].copy_from_slice(props);
    header
}

pub(crate) fn extract(job: &mut Job) -> Result<Parse<()>> {
    let data = std::mem::take(&mut job.data);
    let Some(declared) = le_u32(&data, 4) else {
        return Ok(Err("truncated SWF header".into()));
    };
    let body_len = u64::from(declared).saturating_sub(8).min(MAX_INPUT);
    let decoder: Box<dyn Read + '_> = match &data[..3] {
        b"CWS" => Box::new(ZlibDecoder::new(&data[8..])),
        b"ZWS" => {
            let (Some(props), Some(payload)) = (data.get(12..17), data.get(17..)) else {
                return Ok(Err("truncated ZWS header".into()));
            };
            let stream = match Stream::new_lzma_decoder(u64::MAX) {
                Ok(s) => s,
                Err(e) => return Ok(Err(e.to_string())),
            };
            let framed = Cursor::new(lzma_alone_header(props)).chain(payload);
            Box::new(XzDecoder::new_stream(framed, stream))
        }
        _ => return Ok(Ok(())),
    };
    let mut fws = [0u8; 8];
    fws[..3].copy_from_slice(b"FWS");
    fws[3..].copy_from_slice(&data[3..8]);
    let mut body = Lenient {
        inner: decoder,
        produced: 0,
        error: None,
    };
    let meta = EntryMeta::named(format!("{}.decompressed.swf", job.stem()));
    let mut reader = Cursor::new(fws).chain(Read::take(&mut body, body_len));
    job.push_reader(&meta, &mut reader)?;
    if let Some(e) = body.error {
        job.kv.push((
            "decompression".into(),
            format!("stream ended early after {} bytes: {e}", body.produced),
        ));
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use crate::testutil::run_on;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    /// (FWS bytes, CWS bytes) for `body`.
    fn fixture(body: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let total = u32::try_from(body.len() + 8).expect("len");
        let mut fws = b"FWS\x0a".to_vec();
        fws.extend_from_slice(&total.to_le_bytes());
        fws.extend_from_slice(body);
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(body).expect("compress");
        let mut cws = b"CWS\x0a".to_vec();
        cws.extend_from_slice(&total.to_le_bytes());
        cws.extend(enc.finish().expect("finish"));
        (fws, cws)
    }

    #[test]
    fn cws_is_inflated() {
        let (fws, cws) = fixture(b"\x78\x00\x05\x5f\x00\x00\x0f\xa0\x00\x00\x18\x01\x00tags");
        let out = run_on("archive/audiovisual/flash", "x.swf", &cws);
        assert_eq!(out.artifact("x.decompressed.swf"), Some(fws.as_slice()));
    }

    #[test]
    fn truncated_cws_keeps_decoded_prefix() {
        let body: Vec<u8> = (0..20_000u32).flat_map(u32::to_le_bytes).collect();
        let (fws, cws) = fixture(&body);
        let cut = &cws[..cws.len() / 2];
        let out = run_on("archive/audiovisual/flash", "x.swf", cut);
        let swf = out.artifact("x.decompressed.swf").expect("artifact");
        assert!(swf.starts_with(b"FWS"));
        assert!(swf.len() > 8 && swf.len() < fws.len(), "{}", swf.len());
        assert_eq!(swf, &fws[..swf.len()]);
    }

    #[test]
    fn zws_with_wrong_declared_length_is_decoded() {
        let body = b"\x78\x00\x05\x5f\x00\x00\x0f\xa0\x00\x00\x18\x01\x00tags";
        let opts = liblzma::stream::LzmaOptions::new_preset(6).expect("preset");
        let stream = liblzma::stream::Stream::new_lzma_encoder(&opts).expect("encoder");
        let mut enc = liblzma::write::XzEncoder::new_stream(Vec::new(), stream);
        enc.write_all(body).expect("compress");
        let alone = enc.finish().expect("finish");
        // `.lzma` = props(5) + size(8) + data; ZWS = header(8) + len(4) + props + data.
        let mut zws = b"ZWS\x0a".to_vec();
        zws.extend_from_slice(&u32::MAX.to_le_bytes());
        zws.extend_from_slice(&u32::try_from(alone.len() - 13).expect("len").to_le_bytes());
        zws.extend_from_slice(&alone[..5]);
        zws.extend_from_slice(&alone[13..]);
        let out = run_on("archive/audiovisual/flash", "x.swf", &zws);
        let swf = out.artifact("x.decompressed.swf").expect("artifact");
        assert_eq!(&swf[..8], b"FWS\x0a\xff\xff\xff\xff");
        assert_eq!(&swf[8..], body);
    }
}
