//! The unconfigured embedded configuration block carries the build's marker
//! exactly once.
#![cfg(feature = "guest")]

use sha2::Digest;

#[test]
fn test_binary_holds_the_marker_once() {
    // Referencing the block keeps it in the binary; unconfigured, it opens as None.
    assert_eq!(
        malbox_plugin_sdk::runtime::guest::embedded_config().unwrap(),
        None
    );
    // Computed at run time so the marker is not compiled into this test too.
    let marker = sha2::Sha256::digest(b"embedded-config-default-marker-v1");
    let binary = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let count = binary
        .windows(marker.len())
        .filter(|w| *w == marker.as_slice())
        .count();
    assert_eq!(count, 1);
}
