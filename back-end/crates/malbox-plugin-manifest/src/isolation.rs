//! `[isolation]`, `[package]` and `[data]` manifest sections of host plugins.

use serde::Deserialize;
use std::net::Ipv4Addr;
use std::path::PathBuf;

/// `[isolation]`: what a host plugin asks of its sandbox. The operator's
/// configuration decides the effective isolation and caps the resources.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationRequest {
    /// Minimum isolation the plugin accepts; `None` lets the operator choose.
    #[serde(default)]
    pub require: Option<RequiredIsolation>,
    /// Outbound `host:port` destinations the plugin needs when restricted.
    #[serde(default)]
    pub egress: Vec<String>,
    /// Requested memory limit in MiB, capped by the operator.
    #[serde(default)]
    pub memory_mb: Option<u32>,
    /// Requested CPU count, capped by the operator.
    #[serde(default)]
    pub cpus: Option<u32>,
    /// Requested process limit, capped by the operator.
    #[serde(default)]
    pub pids: Option<u32>,
}

/// Isolation level a plugin can demand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum RequiredIsolation {
    /// The plugin only runs in a restricted container.
    Restricted,
}

/// `[package]`: the plugin ships as an OCI image.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageConfig {
    /// Image reference, pinned to a digest at install time.
    pub image: String,
    /// Signature the image must carry; verified with cosign at install time.
    #[serde(default)]
    pub signature: Option<SignatureConfig>,
}

/// Cosign verification settings: either `key`, or `identity` + `issuer`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureConfig {
    /// Public key file, relative to the plugin directory.
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Keyless certificate identity.
    #[serde(default)]
    pub identity: Option<String>,
    /// Keyless certificate OIDC issuer.
    #[serde(default)]
    pub issuer: Option<String>,
}

/// One `[data.<name>]` dataset downloaded and pinned at install time.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetConfig {
    /// `https://` download URL.
    pub url: String,
    /// Expected SHA-256 of the download, 64 lowercase hex characters.
    pub sha256: String,
    /// How the download is unpacked.
    #[serde(default)]
    pub archive: DatasetArchive,
}

/// Packaging of a dataset download.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[expect(
    clippy::exhaustive_enums,
    reason = "matched exhaustively by the installer's dataset unpacking"
)]
pub enum DatasetArchive {
    /// A gzip-compressed tarball, unpacked into the dataset directory.
    #[default]
    #[serde(rename = "tar.gz")]
    TarGz,
    /// A single file stored as is.
    #[serde(rename = "none")]
    None,
}

/// Parse an egress entry `host:port` into `(lowercase host, port)`.
///
/// The host is a DNS name or an IPv4 address; the port is 1–65535.
///
/// # Errors
///
/// Returns a human-readable reason when the entry is malformed.
pub fn parse_egress(entry: &str) -> Result<(String, u16), String> {
    let (host, port) = entry
        .rsplit_once(':')
        .ok_or_else(|| "expected host:port".to_string())?;
    let port = Some(port)
        .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or_else(|| format!("port '{port}' must be a number from 1 to 65535"))?;
    let host = host.to_ascii_lowercase();
    if !is_dns_name(&host) && host.parse::<Ipv4Addr>().is_err() {
        return Err(format!(
            "host '{host}' must be a DNS name or an IPv4 address"
        ));
    }
    Ok((host, port))
}

/// A lowercase DNS name whose last label is not all digits (that would be a
/// malformed IPv4 address).
fn is_dns_name(host: &str) -> bool {
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(label_ok)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::parse_egress;

    #[test]
    fn parses_egress_entries() {
        assert_eq!(
            parse_egress("Example.COM:443").unwrap(),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            parse_egress("10.0.0.1:8080").unwrap(),
            ("10.0.0.1".to_string(), 8080)
        );
        for bad in [
            "example.com",
            "example.com:0",
            "example.com:65536",
            ":443",
            "example.com:+443",
            "exa_mple.com:443",
            "-a.com:443",
            "999.1.1.1:443",
            "[::1]:443",
        ] {
            assert!(parse_egress(bad).is_err(), "{bad} accepted");
        }
    }
}
