//! The embedded configuration block in every guest binary.
//!
//! The block starts out as the build's marker followed by zeroes. The daemon
//! configures a guest binary at provisioning by overwriting the block on disk
//! with a sealed [`EmbeddedConfig`]; see
//! [`malbox_plugin_transport::embedded_config`].

use std::cell::UnsafeCell;

use malbox_plugin_transport::embedded_config::{
    self, BLOCK_LEN, EmbeddedConfig, EmbeddedConfigError, MARKER_LEN,
};

include!(concat!(env!("OUT_DIR"), "/embedded_config_marker.rs"));

/// Mask the build script applied to [`MARKER_MASKED`].
const MASK: u8 = 0xA5;

/// Block storage; interior-mutable so the compiler neither folds its reads
/// nor places it in read-only data shared with other constants.
struct Block(UnsafeCell<[u8; BLOCK_LEN]>);

// SAFETY: the block is never written at run time (the daemon patches it on
// disk before the program starts), so shared reads from any thread are sound.
unsafe impl Sync for Block {}

/// The unconfigured block: the unmasked marker, then zeroes.
const fn init() -> [u8; BLOCK_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    let mut i = 0;
    while i < MARKER_LEN {
        block[i] = MARKER_MASKED[i] ^ MASK;
        i += 1;
    }
    block
}

#[used]
static BLOCK: Block = Block(UnsafeCell::new(init()));

/// The configuration embedded into this binary; `Ok(None)` while it is
/// unconfigured.
///
/// # Errors
///
/// [`EmbeddedConfigError::Corrupt`] when the block holds neither the marker
/// nor a valid sealed configuration.
pub fn embedded_config() -> Result<Option<EmbeddedConfig>, EmbeddedConfigError> {
    // SAFETY: `BLOCK` is a valid, aligned, initialised static that nothing
    // writes at run time; the volatile read keeps the bytes the daemon wrote
    // from being replaced by the compile-time initialiser.
    let block = unsafe { std::ptr::read_volatile(BLOCK.0.get()) };
    // Unmasked at run time so the plain marker exists only inside the block.
    let mut marker = std::hint::black_box(MARKER_MASKED);
    for byte in &mut marker {
        *byte ^= MASK;
    }
    embedded_config::open(&block, &marker)
}
