//! Shared tracing, hashing and pluggable blob storage.

#[cfg(feature = "blob")]
pub mod blob;
/// Hex-encoded digests (MD5, SHA-1/256/512, CRC-32) over byte buffers.
#[cfg(feature = "hashing")]
pub mod hashing;
#[cfg(feature = "telemetry")]
pub mod telemetry;

#[cfg(feature = "blob")]
pub use blob::BlobStore;
