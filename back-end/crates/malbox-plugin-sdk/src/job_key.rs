//! Lookups of daemon-owned job config keys.
//!
//! Quiet builds keep only a hash of each key name, computed at compile time,
//! so the names (`malbox.max_artifacts`, ...) never reach the guest binary.

use std::collections::HashMap;

/// A daemon-owned job config key; build it with [`job_key!`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct JobKey {
    #[cfg(not(feature = "quiet"))]
    name: &'static str,
    #[cfg(feature = "quiet")]
    hash: u64,
}

impl JobKey {
    /// Key for `name`; use it in a `const` so quiet builds drop the name.
    pub(crate) const fn new(name: &'static str) -> Self {
        #[cfg(not(feature = "quiet"))]
        {
            Self { name }
        }
        #[cfg(feature = "quiet")]
        {
            Self { hash: hash(name) }
        }
    }

    /// The value of this key in `config`.
    pub(crate) fn get(self, config: &HashMap<String, String>) -> Option<&str> {
        #[cfg(not(feature = "quiet"))]
        {
            config.get(self.name).map(String::as_str)
        }
        #[cfg(feature = "quiet")]
        {
            config
                .iter()
                .find(|(k, _)| hash(k) == self.hash)
                .map(|(_, v)| v.as_str())
        }
    }
}

/// 64-bit FNV-1a of `s`.
#[cfg(feature = "quiet")]
#[expect(
    clippy::as_conversions,
    reason = "u8 to u64 is lossless; From is not const"
)]
const fn hash(s: &str) -> u64 {
    let bytes = s.as_bytes();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < bytes.len() {
        h = (h ^ bytes[i] as u64).wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h
}

/// [`JobKey`] for a key name, evaluated at compile time.
macro_rules! job_key {
    ($name:expr) => {{
        const KEY: $crate::job_key::JobKey = $crate::job_key::JobKey::new($name);
        KEY
    }};
}
pub(crate) use job_key;
