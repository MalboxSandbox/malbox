//! `OneNote` embedded files (`FileDataStoreObject`).

use crate::Job;
use malbox::prelude::*;
use malbox_plugin_extraction::sink::Outcome;

/// `FileDataStoreObject` header GUID as stored on disk.
const GUID: [u8; 16] = [
    0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC,
];

/// Payloads found after each GUID, bounds-checked.
fn payloads(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(found) = find(&data[pos..], &GUID) {
        let at = pos + found;
        pos = at + GUID.len();
        let Some(len) = data
            .get(at + 16..at + 24)
            .map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
            .and_then(|l| usize::try_from(l).ok())
        else {
            continue;
        };
        let start = at + 24 + 4 + 8;
        if let Some(payload) = start.checked_add(len).and_then(|end| data.get(start..end)) {
            out.push(payload);
            pos = start + len;
        }
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

pub(crate) fn extract(job: &mut Job) -> Result<()> {
    let data = std::mem::take(&mut job.data);
    for (n, payload) in payloads(&data).into_iter().enumerate() {
        if job.push_embedded(&format!("onenote_embedded_{n}.bin"), payload.to_vec())?
            == Outcome::Stop
        {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::GUID;
    use crate::testutil::run_on;

    #[test]
    fn embedded_executable_is_extracted() {
        let mut data = b"junkjunk".to_vec();
        data.extend_from_slice(&GUID);
        data.extend_from_slice(&4u64.to_le_bytes());
        data.extend_from_slice(&[0; 12]);
        data.extend_from_slice(b"MZ\x90\0");
        let out = run_on("document/office/onenote", "n.one", &data);
        assert_eq!(
            out.artifact("onenote_embedded_0.bin"),
            Some(&b"MZ\x90\0"[..])
        );
        assert!(
            out.labels().iter().any(|l| l == "executable-in-document"),
            "{:?}",
            out.labels()
        );
    }
}
