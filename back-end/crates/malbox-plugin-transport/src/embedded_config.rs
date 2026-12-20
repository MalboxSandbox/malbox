//! Late-bound guest agent identity: the embedded configuration block.
//!
//! A guest binary carries a fixed-size block ([`BLOCK_LEN`] bytes) that starts
//! with a 32-byte marker. At provisioning time the daemon finds that marker in
//! the binary and overwrites the whole block with a [sealed](seal) [`EmbeddedConfig`]:
//! listen address, directories and TLS credentials. Nothing identifying is
//! compiled into the binary or written next to it.
//!
//! Sealing XORs the payload with a keystream derived from a random per-embedding
//! key. That is obfuscation against fixed-string search of the configured binary,
//! **not encryption**: the key sits in the block itself.

use malbox_guest::rng::SplitMix64;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Size in bytes of the embedded configuration block in guest binaries.
pub const BLOCK_LEN: usize = 16_384;

/// Size in bytes of the marker (unconfigured) or key (configured) at the start of a block.
pub const MARKER_LEN: usize = 32;

/// Marker + sealed payload length.
const HEADER_LEN: usize = MARKER_LEN + 4;

/// Marker of binaries built without `MALBOX_EMBEDDED_CONFIG_MARKER`: the SHA-256 of
/// the ASCII bytes `embedded-config-default-marker-v1`.
pub const DEFAULT_MARKER: [u8; MARKER_LEN] = [
    0x9e, 0x74, 0x6b, 0x77, 0xfb, 0x22, 0x0b, 0xea, 0x63, 0x23, 0xe0, 0x81, 0x41, 0x40, 0x18, 0xd4,
    0xed, 0x5f, 0x1f, 0x30, 0x2e, 0x5d, 0x1d, 0xec, 0x7f, 0xd3, 0x52, 0x0b, 0x0e, 0xac, 0x09, 0x3e,
];

/// Identity and configuration embedded into a guest binary at provisioning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedConfig {
    /// Address the guest agent listens on.
    pub listen: SocketAddr,
    /// Drop connections from loopback and from the guest's own address.
    pub reject_local_peers: bool,
    /// Directory samples are staged in.
    pub sample_dir: String,
    /// Directory artifacts are collected from.
    pub artifact_dir: String,
    /// Directory for large results awaiting pull.
    pub stash_dir: String,
    /// Directory of the agent's own logs.
    pub log_dir: String,
    /// Directory of external tool logs collected after analysis.
    pub external_log_dir: String,
    /// PEM of the CA that signs daemon client certificates.
    pub tls_ca_pem: String,
    /// PEM of the agent's server certificate.
    pub tls_cert_pem: String,
    /// PEM of the agent's server key.
    pub tls_key_pem: String,
}

/// Failure to seal, open or embed an embedded configuration block.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EmbeddedConfigError {
    /// The serialized embedded configuration does not fit the block.
    #[error("embedded configuration of {len} bytes does not fit the {BLOCK_LEN}-byte block")]
    TooLarge {
        /// Serialized payload length.
        len: usize,
    },
    /// The block holds no valid sealed embedded configuration.
    #[error("embedded configuration block is corrupt: {reason}")]
    Corrupt {
        /// What was wrong.
        reason: String,
    },
    /// The binary does not contain the marker.
    #[error("embedded configuration marker not found in the binary")]
    MarkerNotFound,
    /// The binary contains the marker more than once.
    #[error("embedded configuration marker occurs {count} times in the binary")]
    MarkerAmbiguous {
        /// Number of occurrences.
        count: usize,
    },
    /// The marker is too close to the end of the binary to hold a block.
    #[error("embedded configuration marker at offset {offset} leaves no room for the block")]
    Truncated {
        /// Offset of the marker.
        offset: usize,
    },
    /// The sealed block handed to [`embed`] is not [`BLOCK_LEN`] bytes.
    #[error("sealed block is {len} bytes, expected {BLOCK_LEN}")]
    SealedLength {
        /// Length of the sealed buffer.
        len: usize,
    },
}

/// XOR `data` with the keystream of `key`.
fn apply_keystream(key: &[u8; MARKER_LEN], data: &mut [u8]) {
    let seed = key
        .as_chunks::<8>()
        .0
        .iter()
        .map(|word| u64::from_le_bytes(*word))
        .fold(0, |acc, word| acc ^ word);
    let mut rng = SplitMix64::new(seed);
    for chunk in data.chunks_mut(8) {
        let stream = rng.next_u64().to_le_bytes();
        for (byte, k) in chunk.iter_mut().zip(stream) {
            *byte ^= k;
        }
    }
}

/// Seal `config` into a [`BLOCK_LEN`]-byte block under `key`.
///
/// # Errors
///
/// [`EmbeddedConfigError::TooLarge`] when the serialized payload exceeds
/// `BLOCK_LEN - 36` bytes.
pub fn seal(
    config: &EmbeddedConfig,
    key: [u8; MARKER_LEN],
) -> Result<Vec<u8>, EmbeddedConfigError> {
    let json = serde_json::to_vec(config).map_err(|e| EmbeddedConfigError::Corrupt {
        reason: e.to_string(),
    })?;
    let len = json.len();
    let encoded_len = u32::try_from(len)
        .ok()
        .filter(|_| len <= BLOCK_LEN - HEADER_LEN)
        .ok_or(EmbeddedConfigError::TooLarge { len })?;
    let mut block = vec![0u8; BLOCK_LEN];
    block[..MARKER_LEN].copy_from_slice(&key);
    block[MARKER_LEN..HEADER_LEN].copy_from_slice(&encoded_len.to_le_bytes());
    block[HEADER_LEN..HEADER_LEN + len].copy_from_slice(&json);
    apply_keystream(&key, &mut block[MARKER_LEN..]);
    Ok(block)
}

/// Open a block: `Ok(None)` while it still holds `marker` (unembedded).
///
/// # Errors
///
/// [`EmbeddedConfigError::Corrupt`] when the block is short, its length field is out
/// of range, or the payload is not a valid [`EmbeddedConfig`].
pub fn open(
    block: &[u8],
    marker: &[u8; MARKER_LEN],
) -> Result<Option<EmbeddedConfig>, EmbeddedConfigError> {
    let Some((key, rest)) = block
        .get(..BLOCK_LEN)
        .and_then(|block| block.split_first_chunk::<MARKER_LEN>())
    else {
        return Err(EmbeddedConfigError::Corrupt {
            reason: format!("block is {} bytes, expected {BLOCK_LEN}", block.len()),
        });
    };
    if key == marker {
        return Ok(None);
    }
    let mut body = rest.to_vec();
    apply_keystream(key, &mut body);
    let (len, body) =
        body.split_first_chunk::<4>()
            .ok_or_else(|| EmbeddedConfigError::Corrupt {
                reason: "block has no length field".to_string(),
            })?;
    let len = u32::from_le_bytes(*len);
    let len = usize::try_from(len)
        .ok()
        .filter(|len| *len <= BLOCK_LEN - HEADER_LEN)
        .ok_or_else(|| EmbeddedConfigError::Corrupt {
            reason: format!("payload length {len} out of range"),
        })?;
    serde_json::from_slice(&body[..len])
        .map(Some)
        .map_err(|e| EmbeddedConfigError::Corrupt {
            reason: e.to_string(),
        })
}

/// Overwrite the block that starts at `marker` in `binary` with `sealed`.
///
/// # Errors
///
/// [`EmbeddedConfigError::MarkerNotFound`] / [`EmbeddedConfigError::MarkerAmbiguous`]
/// unless the marker occurs exactly once; [`EmbeddedConfigError::Truncated`] when
/// the block would run past the end of `binary`;
/// [`EmbeddedConfigError::SealedLength`] when `sealed` is not [`BLOCK_LEN`] bytes.
pub fn embed(
    binary: &mut [u8],
    marker: &[u8; MARKER_LEN],
    sealed: &[u8],
) -> Result<(), EmbeddedConfigError> {
    if sealed.len() != BLOCK_LEN {
        return Err(EmbeddedConfigError::SealedLength { len: sealed.len() });
    }
    let mut found = binary
        .windows(MARKER_LEN)
        .enumerate()
        .filter(|(_, window)| *window == marker)
        .map(|(offset, _)| offset);
    let Some(offset) = found.next() else {
        return Err(EmbeddedConfigError::MarkerNotFound);
    };
    let extra = found.count();
    if extra > 0 {
        return Err(EmbeddedConfigError::MarkerAmbiguous { count: extra + 1 });
    }
    let block = binary
        .get_mut(offset..offset + BLOCK_LEN)
        .ok_or(EmbeddedConfigError::Truncated { offset })?;
    block.copy_from_slice(sealed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    fn sample() -> EmbeddedConfig {
        EmbeddedConfig {
            listen: "0.0.0.0:50051".parse().unwrap(),
            reject_local_peers: true,
            sample_dir: "C:\\s".into(),
            artifact_dir: "C:\\a".into(),
            stash_dir: "C:\\st".into(),
            log_dir: "C:\\l".into(),
            external_log_dir: "C:\\e".into(),
            tls_ca_pem: "ca".into(),
            tls_cert_pem: "cert".into(),
            tls_key_pem: "key".into(),
        }
    }

    fn unconfigured_binary(marker: &[u8; MARKER_LEN]) -> Vec<u8> {
        let mut binary = vec![0x90u8; 100];
        binary.extend_from_slice(marker);
        binary.resize(binary.len() + BLOCK_LEN - MARKER_LEN + 50, 0);
        binary
    }

    #[test]
    fn seal_open_round_trip() {
        let sealed = seal(&sample(), [7; 32]).unwrap();
        assert_eq!(sealed.len(), BLOCK_LEN);
        assert!(!sealed.windows(9).any(|w| w == b"0.0.0.0:5"));
        let mut binary = unconfigured_binary(&DEFAULT_MARKER);
        embed(&mut binary, &DEFAULT_MARKER, &sealed).unwrap();
        let opened = open(&binary[100..100 + BLOCK_LEN], &DEFAULT_MARKER).unwrap();
        assert_eq!(opened, Some(sample()));
    }

    #[test]
    fn unconfigured_block_opens_as_none() {
        let binary = unconfigured_binary(&DEFAULT_MARKER);
        assert_eq!(open(&binary[100..], &DEFAULT_MARKER).unwrap(), None);
        let mut garbage = binary[100..].to_vec();
        garbage[0] ^= 1;
        assert!(matches!(
            open(&garbage, &DEFAULT_MARKER),
            Err(EmbeddedConfigError::Corrupt { .. })
        ));
    }

    #[test]
    fn embed_rejects_missing_and_duplicate_marker() {
        let sealed = seal(&sample(), [1; 32]).unwrap();
        let mut none = vec![0u8; BLOCK_LEN * 2];
        assert_eq!(
            embed(&mut none, &DEFAULT_MARKER, &sealed),
            Err(EmbeddedConfigError::MarkerNotFound)
        );
        let mut twice = unconfigured_binary(&DEFAULT_MARKER);
        twice.extend_from_slice(&DEFAULT_MARKER);
        assert_eq!(
            embed(&mut twice, &DEFAULT_MARKER, &sealed),
            Err(EmbeddedConfigError::MarkerAmbiguous { count: 2 })
        );
    }

    #[test]
    fn default_marker_is_sha256_of_label() {
        let digest = sha2::Sha256::digest(b"embedded-config-default-marker-v1");
        assert_eq!(digest[..], DEFAULT_MARKER[..]);
    }

    #[test]
    fn too_large_payload_is_rejected() {
        let mut big = sample();
        big.tls_key_pem = "k".repeat(BLOCK_LEN);
        assert!(matches!(
            seal(&big, [0; 32]),
            Err(EmbeddedConfigError::TooLarge { len }) if len > BLOCK_LEN
        ));
    }
}
