//! Plugin API version: the compatibility contract between malbox and its plugins.
//!
//! One `MAJOR.MINOR` number covers every surface a plugin binary depends on:
//! the IPC headers and payloads, the guest gRPC protocol, the manifest schema,
//! the report schema and the C++ ABI. Additive changes bump the minor;
//! breaking changes bump the major and reset the minor.
//!
//! A host built with [`PLUGIN_API`] accepts a plugin built against API `p`
//! when `p.major == PLUGIN_API.major` and
//! `PLUGIN_API_MIN_SUPPORTED <= p <= PLUGIN_API`.
//!
//! The SDK records the API it was built against in an [`info_record`] placed
//! in a dedicated binary section, so tools can read it without running the
//! plugin (guest plugins are Windows executables a Linux host cannot run).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A plugin API version, ordered by `(major, minor)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApiVersion {
    /// Incremented on breaking changes.
    pub major: u16,
    /// Incremented on additive changes; reset when `major` changes.
    pub minor: u16,
}

impl ApiVersion {
    /// Construct a version from its parts.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Failure parsing an [`ApiVersion`] from `MAJOR.MINOR` text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid plugin API version '{0}': expected MAJOR.MINOR, e.g. \"1.0\"")]
pub struct ParseApiVersionError(String);

impl FromStr for ApiVersion {
    type Err = ParseApiVersionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || ParseApiVersionError(s.to_owned());
        let (major, minor) = s.split_once('.').ok_or_else(err)?;
        let parse = |part: &str| {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err());
            }
            part.parse::<u16>().map_err(|_| err())
        };
        Ok(Self::new(parse(major)?, parse(minor)?))
    }
}

impl Serialize for ApiVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ApiVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// The plugin API this build of malbox (daemon, CLI and SDK alike) implements.
pub const PLUGIN_API: ApiVersion = ApiVersion::new(3, 6);

/// Oldest plugin API, within [`PLUGIN_API`]'s major, this host still accepts.
pub const PLUGIN_API_MIN_SUPPORTED: ApiVersion = ApiVersion::new(3, 0);

/// Oldest plugin API a connector may target: the connector world changed in 3.6.
pub const CONNECTOR_API_MIN_SUPPORTED: ApiVersion = ApiVersion::new(3, 6);

const _: () = assert!(
    PLUGIN_API_MIN_SUPPORTED.major == PLUGIN_API.major
        && PLUGIN_API
            .minor
            .checked_sub(PLUGIN_API_MIN_SUPPORTED.minor)
            .is_some(),
    "PLUGIN_API_MIN_SUPPORTED must share PLUGIN_API's major and not be newer"
);

/// A plugin's API is outside the range this host supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncompatibleApi {
    /// The API the plugin was built against.
    pub plugin: ApiVersion,
}

impl fmt::Display for IncompatibleApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hint = if self.plugin > PLUGIN_API {
            "upgrade malbox"
        } else {
            "rebuild the plugin against a newer SDK"
        };
        write!(
            f,
            "plugin targets plugin API {}, but this malbox supports {PLUGIN_API_MIN_SUPPORTED}..={PLUGIN_API} ({hint})",
            self.plugin
        )
    }
}

impl std::error::Error for IncompatibleApi {}

/// Check whether a plugin built against `plugin` can run on this host.
///
/// # Errors
///
/// Returns [`IncompatibleApi`] when the majors differ or `plugin` lies outside
/// `PLUGIN_API_MIN_SUPPORTED..=PLUGIN_API`.
pub fn check_compatible(plugin: ApiVersion) -> Result<(), IncompatibleApi> {
    if plugin.major == PLUGIN_API.major && (PLUGIN_API_MIN_SUPPORTED..=PLUGIN_API).contains(&plugin)
    {
        Ok(())
    } else {
        Err(IncompatibleApi { plugin })
    }
}

/// Fixed-size record the SDK embeds in every compiled plugin binary.
///
/// Layout (16 bytes, little-endian):
///
/// | offset | size | field |
/// |---|---|---|
/// | 0 | 4 | [`MAGIC`](info_record::MAGIC) |
/// | 4 | 2 | [`RECORD_FORMAT`](info_record::RECORD_FORMAT) |
/// | 6 | 2 | API major |
/// | 8 | 2 | API minor |
/// | 10 | 6 | reserved, zero |
///
/// Readers must accept any record whose format they know and ignore the
/// reserved bytes, so later formats can append fields there.
pub mod info_record {
    use super::ApiVersion;

    /// Section name on ELF and PE targets (PE limits names to 8 bytes).
    pub const SECTION_NAME: &str = ".malbox";
    /// Section name on Mach-O targets (`__DATA,__malbox`).
    pub const MACHO_SECTION_NAME: &str = "__malbox";
    /// Leading bytes identifying a plugin info record.
    pub const MAGIC: [u8; 4] = *b"MBXP";
    /// Current record layout version.
    pub const RECORD_FORMAT: u16 = 1;
    /// Encoded record length in bytes.
    pub const RECORD_LEN: usize = 16;

    /// Failure decoding a plugin info record.
    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    #[non_exhaustive]
    pub enum DecodeError {
        /// Fewer than [`RECORD_LEN`] bytes, or the magic does not match.
        #[error("not a malbox plugin info record")]
        NotARecord,
        /// The record uses a layout this build does not understand.
        #[error("unsupported plugin info record format {0} (upgrade malbox)")]
        UnsupportedFormat(u16),
    }

    /// Encode `api` into a record; `const` so it can initialize a static.
    #[must_use]
    pub const fn encode(api: ApiVersion) -> [u8; RECORD_LEN] {
        let format = RECORD_FORMAT.to_le_bytes();
        let major = api.major.to_le_bytes();
        let minor = api.minor.to_le_bytes();
        [
            MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], format[0], format[1], major[0], major[1],
            minor[0], minor[1], 0, 0, 0, 0, 0, 0,
        ]
    }

    /// Decode the record at the start of `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::NotARecord`] when `bytes` is too short or lacks
    /// [`MAGIC`], and [`DecodeError::UnsupportedFormat`] for an unknown layout.
    pub fn decode(bytes: &[u8]) -> Result<ApiVersion, DecodeError> {
        let record = bytes.get(..RECORD_LEN).ok_or(DecodeError::NotARecord)?;
        if record[..4] != MAGIC {
            return Err(DecodeError::NotARecord);
        }
        let u16_at = |at: usize| u16::from_le_bytes([record[at], record[at + 1]]);
        match u16_at(4) {
            RECORD_FORMAT => Ok(ApiVersion::new(u16_at(6), u16_at(8))),
            other => Err(DecodeError::UnsupportedFormat(other)),
        }
    }

    /// Find and decode the first record inside a section's contents, which
    /// may carry alignment padding before it.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::NotARecord`] when no [`MAGIC`] occurs in
    /// `section`, otherwise any error from [`decode`].
    pub fn find(section: &[u8]) -> Result<ApiVersion, DecodeError> {
        let start = section
            .windows(MAGIC.len())
            .position(|w| w == MAGIC)
            .ok_or(DecodeError::NotARecord)?;
        decode(&section[start..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_display_round_trip() {
        let v: ApiVersion = "12.034".parse().unwrap();
        assert_eq!(v, ApiVersion::new(12, 34));
        assert_eq!(v.to_string(), "12.34");
        for bad in [
            "", "1", "1.", ".1", "1.2.3", "a.b", "+1.0", "1.-0", "70000.0",
        ] {
            assert!(bad.parse::<ApiVersion>().is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn compatibility_window() {
        assert!(check_compatible(PLUGIN_API).is_ok());
        assert!(check_compatible(PLUGIN_API_MIN_SUPPORTED).is_ok());
        let newer_minor = ApiVersion::new(PLUGIN_API.major, PLUGIN_API.minor + 1);
        assert!(check_compatible(newer_minor).is_err());
        let other_major = ApiVersion::new(PLUGIN_API.major + 1, 0);
        let err = check_compatible(other_major).unwrap_err();
        assert!(err.to_string().contains("upgrade malbox"), "{err}");
        assert!(check_compatible(ApiVersion::new(0, 0)).is_err());
    }

    #[test]
    fn record_round_trip_with_padding() {
        let api = ApiVersion::new(3, 7);
        let mut section = vec![0u8; 5];
        section.extend_from_slice(&info_record::encode(api));
        assert_eq!(info_record::find(&section), Ok(api));
        assert_eq!(info_record::decode(&section[5..]), Ok(api));
    }

    #[test]
    fn record_rejects_unknown_format_and_garbage() {
        let mut record = info_record::encode(PLUGIN_API);
        record[4] = 9;
        assert_eq!(
            info_record::decode(&record),
            Err(info_record::DecodeError::UnsupportedFormat(9))
        );
        assert_eq!(
            info_record::find(b"no record here"),
            Err(info_record::DecodeError::NotARecord)
        );
        assert_eq!(
            info_record::decode(&info_record::MAGIC),
            Err(info_record::DecodeError::NotARecord)
        );
    }
}
