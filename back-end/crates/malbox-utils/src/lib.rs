//! Shared utilities for Malbox: hashing, file identification, image store
//! watching and pluggable blob storage.

pub mod blob;
/// Hex-encoded digests (MD5, SHA-1/256/512, CRC-32) over byte buffers.
pub mod hashing;
pub mod identify;
pub mod image_store;

pub use blob::BlobStore;
