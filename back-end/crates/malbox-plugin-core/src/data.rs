//! `[data]` manifest section of host plugins and egress entry parsing.

use serde::Deserialize;
use std::net::Ipv4Addr;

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
/// The host is a DNS name or an IPv4 address; the port is 1–65535. Host-local
/// destinations (loopback, unspecified and link-local IPv4 addresses,
/// `localhost` and `*.localhost`) are refused; private ranges are allowed.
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
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() {
            return Err(format!(
                "host '{host}' is a loopback, unspecified or link-local address; host-local destinations are refused"
            ));
        }
    } else if !is_dns_name(&host) {
        return Err(format!(
            "host '{host}' must be a DNS name or an IPv4 address"
        ));
    } else if host == "localhost" || host.ends_with(".localhost") {
        return Err(format!(
            "host '{host}' names the local host; host-local destinations are refused"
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
            "127.0.0.1:80",
            "127.8.9.1:80",
            "0.0.0.0:80",
            "169.254.169.254:80",
            "localhost:80",
            "LocalHost:80",
            "api.localhost:80",
        ] {
            assert!(parse_egress(bad).is_err(), "{bad} accepted");
        }
    }
}
