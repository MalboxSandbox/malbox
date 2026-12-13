//! Build script: embeds the embedded configuration block's marker.
//!
//! `MALBOX_EMBEDDED_CONFIG_MARKER` (64 hex chars) selects the marker a guest
//! build carries; build presets set a fresh one per variant. Unset, the
//! default marker (SHA-256 of `embedded-config-default-marker-v1`) is used.
//! The marker is written masked so its plain form appears in the binary only
//! once, inside the block itself.

use sha2::Digest;

/// Mask applied (by XOR) to every marker byte stored outside the block.
const MASK: u8 = 0xA5;

fn main() {
    println!("cargo:rerun-if-env-changed=MALBOX_EMBEDDED_CONFIG_MARKER");
    let marker: [u8; 32] = match std::env::var("MALBOX_EMBEDDED_CONFIG_MARKER") {
        Ok(text) => hex::decode(text.trim())
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .expect("MALBOX_EMBEDDED_CONFIG_MARKER must be 64 hex chars"),
        Err(_) => sha2::Sha256::digest(b"embedded-config-default-marker-v1").into(),
    };
    let masked: Vec<String> = marker
        .iter()
        .map(|b| format!("{:#04x}", b ^ MASK))
        .collect();
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"))
        .join("embedded_config_marker.rs");
    std::fs::write(
        out,
        format!(
            "/// The embedded configuration marker, each byte XOR {MASK:#04x}.\npub(crate) const MARKER_MASKED: [u8; 32] = [{}];\n",
            masked.join(", ")
        ),
    )
    .expect("write embedded_config_marker.rs");
}
