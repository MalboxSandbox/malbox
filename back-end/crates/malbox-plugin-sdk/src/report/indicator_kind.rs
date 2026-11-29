//! Typed indicator-kind ontology.

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Maximum length in bytes of a custom indicator name.
const MAX_CUSTOM_LEN: usize = 64;

/// Wire prefix of custom indicator kinds.
const CUSTOM_PREFIX: &str = "custom.";

/// The kind of an [`Indicator`](super::Indicator). Serialized as its dotted
/// wire name (e.g. `"hash.sha256"`); plugin-specific kinds use
/// [`IndicatorKind::Custom`] (`"custom.<name>"`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IndicatorKind {
    /// `hash.md5`
    HashMd5,
    /// `hash.sha1`
    HashSha1,
    /// `hash.sha256`
    HashSha256,
    /// `hash.sha512`
    HashSha512,
    /// `hash.ssdeep`
    HashSsdeep,
    /// `hash.tlsh`
    HashTlsh,
    /// `network.ipv4`
    NetworkIpv4,
    /// `network.ipv6`
    NetworkIpv6,
    /// `network.domain`
    NetworkDomain,
    /// `network.url`
    NetworkUrl,
    /// `network.email`
    NetworkEmail,
    /// `network.port`
    NetworkPort,
    /// `network.user_agent`
    NetworkUserAgent,
    /// `network.ja3`
    NetworkJa3,
    /// `host.mutex`
    HostMutex,
    /// `host.registry_key`
    HostRegistryKey,
    /// `host.file_path`
    HostFilePath,
    /// `host.process_name`
    HostProcessName,
    /// `host.command_line`
    HostCommandLine,
    /// `host.service_name`
    HostServiceName,
    /// `host.pipe_name`
    HostPipeName,
    /// `file.name`
    FileName,
    /// `file.pe.imphash`
    FilePeImphash,
    /// `file.pe.pdb_path`
    FilePePdbPath,
    /// `file.pe.export`
    FilePeExport,
    /// `file.pe.import`
    FilePeImport,
    /// `file.cert.thumbprint`
    FileCertThumbprint,
    /// `file.cert.subject`
    FileCertSubject,
    /// `file.string`
    FileString,
    /// `detection.yara_rule`
    DetectionYaraRule,
    /// `detection.av_label`
    DetectionAvLabel,
    /// `detection.signature`
    DetectionSignature,
    /// `attribution.family`
    AttributionFamily,
    /// `attribution.actor`
    AttributionActor,
    /// `attribution.campaign`
    AttributionCampaign,
    /// `crypto.wallet`
    CryptoWallet,
    /// `custom.<name>`; build with [`IndicatorKind::custom`].
    Custom(CustomKind),
}

impl IndicatorKind {
    /// Every non-custom kind, in ontology order.
    pub const ALL: &'static [IndicatorKind] = &[
        Self::HashMd5,
        Self::HashSha1,
        Self::HashSha256,
        Self::HashSha512,
        Self::HashSsdeep,
        Self::HashTlsh,
        Self::NetworkIpv4,
        Self::NetworkIpv6,
        Self::NetworkDomain,
        Self::NetworkUrl,
        Self::NetworkEmail,
        Self::NetworkPort,
        Self::NetworkUserAgent,
        Self::NetworkJa3,
        Self::HostMutex,
        Self::HostRegistryKey,
        Self::HostFilePath,
        Self::HostProcessName,
        Self::HostCommandLine,
        Self::HostServiceName,
        Self::HostPipeName,
        Self::FileName,
        Self::FilePeImphash,
        Self::FilePePdbPath,
        Self::FilePeExport,
        Self::FilePeImport,
        Self::FileCertThumbprint,
        Self::FileCertSubject,
        Self::FileString,
        Self::DetectionYaraRule,
        Self::DetectionAvLabel,
        Self::DetectionSignature,
        Self::AttributionFamily,
        Self::AttributionActor,
        Self::AttributionCampaign,
        Self::CryptoWallet,
    ];

    /// The dotted wire name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::HashMd5 => "hash.md5",
            Self::HashSha1 => "hash.sha1",
            Self::HashSha256 => "hash.sha256",
            Self::HashSha512 => "hash.sha512",
            Self::HashSsdeep => "hash.ssdeep",
            Self::HashTlsh => "hash.tlsh",
            Self::NetworkIpv4 => "network.ipv4",
            Self::NetworkIpv6 => "network.ipv6",
            Self::NetworkDomain => "network.domain",
            Self::NetworkUrl => "network.url",
            Self::NetworkEmail => "network.email",
            Self::NetworkPort => "network.port",
            Self::NetworkUserAgent => "network.user_agent",
            Self::NetworkJa3 => "network.ja3",
            Self::HostMutex => "host.mutex",
            Self::HostRegistryKey => "host.registry_key",
            Self::HostFilePath => "host.file_path",
            Self::HostProcessName => "host.process_name",
            Self::HostCommandLine => "host.command_line",
            Self::HostServiceName => "host.service_name",
            Self::HostPipeName => "host.pipe_name",
            Self::FileName => "file.name",
            Self::FilePeImphash => "file.pe.imphash",
            Self::FilePePdbPath => "file.pe.pdb_path",
            Self::FilePeExport => "file.pe.export",
            Self::FilePeImport => "file.pe.import",
            Self::FileCertThumbprint => "file.cert.thumbprint",
            Self::FileCertSubject => "file.cert.subject",
            Self::FileString => "file.string",
            Self::DetectionYaraRule => "detection.yara_rule",
            Self::DetectionAvLabel => "detection.av_label",
            Self::DetectionSignature => "detection.signature",
            Self::AttributionFamily => "attribution.family",
            Self::AttributionActor => "attribution.actor",
            Self::AttributionCampaign => "attribution.campaign",
            Self::CryptoWallet => "crypto.wallet",
            Self::Custom(c) => c.as_str(),
        }
    }

    /// Build a custom kind, validating `name`
    /// (`^[a-z0-9_]+(\.[a-z0-9_]+)*$`, at most 64 bytes).
    ///
    /// # Errors
    /// Returns [`IndicatorKindError::InvalidCustomName`] if `name` is invalid.
    pub fn custom(name: impl AsRef<str>) -> Result<Self, IndicatorKindError> {
        let name = name.as_ref();
        if valid_custom_name(name) {
            Ok(Self::Custom(CustomKind(format!("{CUSTOM_PREFIX}{name}"))))
        } else {
            Err(IndicatorKindError::InvalidCustomName(name.to_owned()))
        }
    }
}

/// A validated plugin-specific indicator kind, `custom.<name>`.
///
/// Only constructible through [`IndicatorKind::custom`] or by parsing /
/// deserializing an [`IndicatorKind`], so it always holds a valid name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CustomKind(String);

impl CustomKind {
    /// The `<name>` part, without the `custom.` prefix.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0[CUSTOM_PREFIX.len()..]
    }

    /// The full wire name, `custom.<name>`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CustomKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn valid_custom_name(name: &str) -> bool {
    name.len() <= MAX_CUSTOM_LEN
        && name.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

/// Error parsing or constructing an [`IndicatorKind`].
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum IndicatorKindError {
    /// The string is not a known kind.
    #[error("unknown indicator kind `{0}`; use a typed kind or `custom.<name>`")]
    Unknown(String),
    /// The custom name violates the naming rule.
    #[error(
        "invalid custom indicator name `{0}`: use lowercase letters, digits, `_` and `.`, at most 64 bytes"
    )]
    InvalidCustomName(String),
}

impl FromStr for IndicatorKind {
    type Err = IndicatorKindError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "hash.md5" => Self::HashMd5,
            "hash.sha1" => Self::HashSha1,
            "hash.sha256" => Self::HashSha256,
            "hash.sha512" => Self::HashSha512,
            "hash.ssdeep" => Self::HashSsdeep,
            "hash.tlsh" => Self::HashTlsh,
            "network.ipv4" => Self::NetworkIpv4,
            "network.ipv6" => Self::NetworkIpv6,
            "network.domain" => Self::NetworkDomain,
            "network.url" => Self::NetworkUrl,
            "network.email" => Self::NetworkEmail,
            "network.port" => Self::NetworkPort,
            "network.user_agent" => Self::NetworkUserAgent,
            "network.ja3" => Self::NetworkJa3,
            "host.mutex" => Self::HostMutex,
            "host.registry_key" => Self::HostRegistryKey,
            "host.file_path" => Self::HostFilePath,
            "host.process_name" => Self::HostProcessName,
            "host.command_line" => Self::HostCommandLine,
            "host.service_name" => Self::HostServiceName,
            "host.pipe_name" => Self::HostPipeName,
            "file.name" => Self::FileName,
            "file.pe.imphash" => Self::FilePeImphash,
            "file.pe.pdb_path" => Self::FilePePdbPath,
            "file.pe.export" => Self::FilePeExport,
            "file.pe.import" => Self::FilePeImport,
            "file.cert.thumbprint" => Self::FileCertThumbprint,
            "file.cert.subject" => Self::FileCertSubject,
            "file.string" => Self::FileString,
            "detection.yara_rule" => Self::DetectionYaraRule,
            "detection.av_label" => Self::DetectionAvLabel,
            "detection.signature" => Self::DetectionSignature,
            "attribution.family" => Self::AttributionFamily,
            "attribution.actor" => Self::AttributionActor,
            "attribution.campaign" => Self::AttributionCampaign,
            "crypto.wallet" => Self::CryptoWallet,
            other => match other.strip_prefix(CUSTOM_PREFIX) {
                Some(name) if valid_custom_name(name) => Self::Custom(CustomKind(other.to_owned())),
                Some(name) => return Err(IndicatorKindError::InvalidCustomName(name.to_owned())),
                None => return Err(IndicatorKindError::Unknown(other.to_owned())),
            },
        })
    }
}

impl fmt::Display for IndicatorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for IndicatorKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for IndicatorKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KindVisitor;

        impl Visitor<'_> for KindVisitor {
            type Value = IndicatorKind;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an indicator kind string")
            }

            fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
                s.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_str(KindVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_round_trip() {
        for k in IndicatorKind::ALL {
            let json = serde_json::to_string(k).unwrap();
            assert_eq!(json, format!("\"{}\"", k.as_str()));
            assert_eq!(&serde_json::from_str::<IndicatorKind>(&json).unwrap(), k);
            assert_eq!(&k.as_str().parse::<IndicatorKind>().unwrap(), k);
        }
    }

    #[test]
    fn custom_round_trip() {
        let k: IndicatorKind = "custom.my_tag".parse().unwrap();
        assert_eq!(k, IndicatorKind::custom("my_tag").unwrap());
        let IndicatorKind::Custom(c) = &k else {
            panic!("expected custom kind");
        };
        assert_eq!(c.name(), "my_tag");
        assert_eq!(k.as_str(), "custom.my_tag");
        let json = serde_json::to_string(&k).unwrap();
        assert_eq!(json, "\"custom.my_tag\"");
        assert_eq!(serde_json::from_str::<IndicatorKind>(&json).unwrap(), k);
    }

    #[test]
    fn rejects_invalid() {
        assert!(matches!(
            "ipv4".parse::<IndicatorKind>(),
            Err(IndicatorKindError::Unknown(_))
        ));
        assert!(matches!(
            "custom.".parse::<IndicatorKind>(),
            Err(IndicatorKindError::InvalidCustomName(_))
        ));
        assert!(matches!(
            "custom.Bad".parse::<IndicatorKind>(),
            Err(IndicatorKindError::InvalidCustomName(_))
        ));
        let long = format!("custom.{}", "a".repeat(65));
        assert!(matches!(
            long.parse::<IndicatorKind>(),
            Err(IndicatorKindError::InvalidCustomName(_))
        ));
        assert!(matches!(
            IndicatorKind::custom("My Tag"),
            Err(IndicatorKindError::InvalidCustomName(_))
        ));
        let err = serde_json::from_str::<IndicatorKind>("\"ipv4\"").unwrap_err();
        assert!(err.to_string().contains("unknown indicator kind `ipv4`"));
        let err = serde_json::from_str::<IndicatorKind>("\"custom.Bad\"").unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid custom indicator name `Bad`")
        );
    }
}
