//! The sample bytes; needs `[capabilities] sample = true`.

use crate::bindings::malbox::plugin::host;
use crate::{Failure, FailureCode};

/// Bytes requested per host call.
const CHUNK: u32 = 4 << 20;

/// Up to `len` bytes of the sample at `offset`; empty at end of file.
///
/// # Errors
///
/// [`Failure::Failed`] when sample access is not granted or the read fails.
pub fn read(offset: u64, len: u32) -> Result<Vec<u8>, Failure> {
    host::sample_read(offset, len).map_err(Failure::Failed)
}

/// The whole sample, read in 4 MiB chunks.
///
/// # Errors
///
/// [`Failure::Failed`] when sample access is not granted, a read fails, or
/// the sample does not fit in the plugin's memory (`[capabilities]
/// memory_mb`); read large samples in pieces with [`read`] instead.
pub fn read_all() -> Result<Vec<u8>, Failure> {
    let mut data = Vec::new();
    loop {
        let offset = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let chunk = read(offset, CHUNK)?;
        if chunk.is_empty() {
            return Ok(data);
        }
        data.try_reserve(chunk.len()).map_err(|_| {
            Failure::failed(
                FailureCode::ResourceLimit,
                format!(
                    "sample larger than {} bytes does not fit in plugin memory",
                    data.len()
                ),
            )
        })?;
        data.extend_from_slice(&chunk);
    }
}
