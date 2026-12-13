//! Plugin info record embedded in every plugin binary built with this SDK.
//!
//! The record lets the daemon, the CLI and registry CI read which plugin API
//! a binary targets without running it; see
//! [`info_record`].

#[cfg(not(feature = "quiet"))]
use malbox_plugin_transport::api::info_record;
use malbox_plugin_transport::api::{ApiVersion, PLUGIN_API};

// SAFETY (`link_section`): a dedicated, data-only section holding this one
// immutable `[u8; 16]`; nothing else is placed there and no code runs from it.
#[cfg(not(feature = "quiet"))]
#[used]
#[cfg_attr(not(target_vendor = "apple"), unsafe(link_section = ".malbox"))]
#[cfg_attr(target_vendor = "apple", unsafe(link_section = "__DATA,__malbox"))]
static PLUGIN_INFO_RECORD: [u8; info_record::RECORD_LEN] = info_record::encode(PLUGIN_API);

/// The plugin API this binary was built against, decoded from its embedded record.
///
/// Runtimes announce this value in their startup handshake. Reading the record
/// at run time (through [`std::hint::black_box`]) also guarantees the linker
/// keeps its section, even for binaries linked from the C++ static library.
///
/// # Panics
///
/// Never in practice: the record is encoded from [`PLUGIN_API`] at compile
/// time by this crate, so decoding it cannot fail.
#[cfg(not(feature = "quiet"))]
pub fn embedded_api() -> ApiVersion {
    info_record::decode(std::hint::black_box(&PLUGIN_INFO_RECORD))
        .expect("the record is encoded by this crate from PLUGIN_API")
}

/// The plugin API this binary was built against. Quiet builds embed no
/// info record (the daemon reads the API from `plugin.toml` instead).
#[cfg(feature = "quiet")]
pub fn embedded_api() -> ApiVersion {
    PLUGIN_API
}
