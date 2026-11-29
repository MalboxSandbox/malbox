use crc32fast::Hasher;
use md5::compute;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

// Hashes read their input; they do not mutate it. Taking `&[u8]` lets callers
// hash a borrowed slice (e.g. `Bytes`/`Vec<u8>`) without copying it first.
//
// All digests are rendered as fixed-width, zero-padded lowercase hex via
// `hex::encode` (digest 0.11 dropped the `LowerHex` impl on its output
// array). CRC-32 is a plain `u32`, so it keeps the `{:08x}` form.

/// Compute the MD5 of `buf` as lowercase, zero-padded hex.
pub fn get_md5(buf: &[u8]) -> String {
    // md5's `Digest` renders as full 32-char padded hex via its `LowerHex` impl.
    format!("{:x}", compute(buf))
}

/// Compute the SHA-1 of `buf` as lowercase, zero-padded hex.
pub fn get_sha1(buf: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(buf);
    hex::encode(hasher.finalize())
}

/// Compute the SHA-256 of `buf` as lowercase, zero-padded hex.
pub fn get_sha256(buf: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(buf);
    hex::encode(hasher.finalize())
}

/// Compute the SHA-512 of `buf` as lowercase, zero-padded hex.
pub fn get_sha512(buf: &[u8]) -> String {
    let mut hasher = Sha512::new();
    hasher.update(buf);
    hex::encode(hasher.finalize())
}

/// Compute the CRC-32 of `buf` as lowercase, zero-padded hex.
pub fn get_crc32(buf: &[u8]) -> String {
    let mut hasher = Hasher::new();
    hasher.update(buf);
    // CRC-32 is a 32-bit value: render as 8 zero-padded hex chars.
    format!("{:08x}", hasher.finalize())
}

/// Compute the ssdeep fuzzy hash (CTPH) of `buf` as a standard
/// `blocksize:hash1:hash2` digest, byte-for-byte compatible with the
/// `ssdeep` tool.
///
/// # Panics
///
/// Panics if `buf` exceeds ssdeep's 192 GiB input limit, which no in-memory
/// sample can reach.
pub fn get_ssdeep(buf: &[u8]) -> String {
    ssdeep::hash_buf(buf)
        .expect("in-memory buffer is within ssdeep's 192 GiB input limit")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::get_ssdeep;

    // Expected digests were produced by the reference `ssdeep` 2.14.1 CLI
    // (`ssdeep -s -b <file>`) on the same bytes.

    #[test]
    fn ssdeep_matches_reference_for_short_input() {
        assert_eq!(get_ssdeep(b"Hello, World!\n"), "3:aaX8v:aV");
    }

    #[test]
    fn ssdeep_matches_reference_for_larger_block_size() {
        let data: Vec<u8> = (0..65_536u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13).to_le_bytes()[0])
            .collect();
        assert_eq!(
            get_ssdeep(&data),
            "96:O9R/J/ZLkrihjP1rPFpzUF1KPDzbVP7nPkj/kRXt3N5A3N:miihdfrzbpnCQ3c9"
        );
    }
}
