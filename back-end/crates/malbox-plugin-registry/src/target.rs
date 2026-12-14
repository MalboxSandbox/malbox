//! Targets a release archive is built for.

use crate::error::{RegistryError, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// What a release archive runs on. Names the archive
/// (`<name>-<version>-<target>.tar.gz`) and, for guest plugins, the guest
/// platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Target {
    /// Platform-independent: WASM components and Python plugins.
    #[serde(rename = "any")]
    Any,
    /// x86-64 Linux: host plugins and Linux guest plugins.
    #[serde(rename = "linux-x64")]
    LinuxX64,
    /// x86-64 Windows guest plugins.
    #[serde(rename = "windows-x64")]
    WindowsX64,
}

impl Target {
    /// Every target, in asset-name order.
    pub const ALL: [Target; 3] = [Target::Any, Target::LinuxX64, Target::WindowsX64];

    /// The target's name in archive names and registry files.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Target::Any => "any",
            Target::LinuxX64 => "linux-x64",
            Target::WindowsX64 => "windows-x64",
        }
    }

    /// The target host plugins run on in this build, if it is a supported one.
    #[must_use]
    pub fn host() -> Option<Self> {
        cfg!(all(target_os = "linux", target_arch = "x86_64")).then_some(Target::LinuxX64)
    }

    /// Rust target triple guest plugins are built for; `None` for
    /// [`Target::Any`].
    #[must_use]
    pub const fn guest_triple(self) -> Option<&'static str> {
        match self {
            Target::WindowsX64 => Some("x86_64-pc-windows-gnu"),
            Target::LinuxX64 => Some("x86_64-unknown-linux-musl"),
            Target::Any => None,
        }
    }

    /// File name suffix of executables for the target.
    #[must_use]
    pub const fn exe_suffix(self) -> &'static str {
        match self {
            Target::WindowsX64 => ".exe",
            Target::Any | Target::LinuxX64 => "",
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Target {
    type Err = RegistryError;

    fn from_str(s: &str) -> Result<Self> {
        Target::ALL
            .into_iter()
            .find(|t| t.as_str() == s)
            .ok_or_else(|| RegistryError::InvalidMetadata {
                what: "target".to_string(),
                reason: format!("unknown target '{s}'"),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for target in Target::ALL {
            assert_eq!(target.as_str().parse::<Target>().unwrap(), target);
            assert_eq!(
                serde_json::to_string(&target).unwrap(),
                format!("\"{target}\"")
            );
        }
        assert!("macos-arm64".parse::<Target>().is_err());
        assert_eq!(
            Target::WindowsX64.guest_triple(),
            Some("x86_64-pc-windows-gnu")
        );
        assert_eq!(
            Target::LinuxX64.guest_triple(),
            Some("x86_64-unknown-linux-musl")
        );
        assert_eq!(Target::Any.guest_triple(), None);
    }
}
