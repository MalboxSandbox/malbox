//! `[capabilities]`: what a WASM plugin is granted when it is installed.

use std::fmt::Write as _;

use serde::Deserialize;

/// Linear-memory request of a WASM plugin that sets no `memory_mb`, in MiB.
pub const DEFAULT_WASM_MEMORY_MB: u32 = 256;

/// `[capabilities]` of a WASM plugin. Everything is denied unless listed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Capabilities {
    /// Whether the plugin may read the sample bytes.
    pub sample: bool,
    /// `host:port` destinations the plugin may reach, HTTPS only.
    pub egress: Vec<String>,
    /// Names of the secrets the plugin may use, `[A-Za-z0-9_]+`.
    pub secrets: Vec<String>,
    /// Request rate limits as `N/unit`, unit one of `s`, `min`, `h`, `day`,
    /// `week`.
    pub rate: Vec<String>,
    /// Linear-memory request in MiB; [`DEFAULT_WASM_MEMORY_MB`] when unset.
    pub memory_mb: Option<u32>,
}

/// A parsed `rate` entry: at most `count` requests per `window_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    /// Requests allowed per window; at least 1.
    pub count: u32,
    /// Window length in seconds.
    pub window_secs: u32,
}

/// Parse a `rate` entry `N/unit` (unit one of `s`, `min`, `h`, `day`, `week`).
///
/// # Errors
///
/// Returns a human-readable reason when the entry is malformed or `N` is 0 or above
/// `i32::MAX`.
pub fn parse_rate(entry: &str) -> Result<RateLimit, String> {
    let (count, unit) = entry
        .split_once('/')
        .ok_or_else(|| "expected N/unit".to_owned())?;
    let count = Some(count)
        .filter(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|c| c.parse::<u32>().ok())
        .filter(|c| (1..=i32::MAX.unsigned_abs()).contains(c))
        .ok_or_else(|| {
            format!(
                "count '{count}' must be a whole number from 1 to {}",
                i32::MAX
            )
        })?;
    let window_secs = match unit {
        "s" => 1,
        "min" => 60,
        "h" => 3600,
        "day" => 86_400,
        "week" => 604_800,
        other => {
            return Err(format!(
                "unit '{other}' must be one of s, min, h, day, week"
            ));
        }
    };
    Ok(RateLimit { count, window_secs })
}

impl Capabilities {
    /// One-line description of the grants, e.g.
    /// `egress: a:443, b:443; secrets: k; sample: no; rate: 4/min`.
    pub fn summary(&self) -> String {
        let list = |items: &[String]| {
            if items.is_empty() {
                "none".to_owned()
            } else {
                items.join(", ")
            }
        };
        let mut summary = format!(
            "egress: {}; secrets: {}; sample: {}; rate: {}",
            list(&self.egress),
            list(&self.secrets),
            if self.sample { "yes" } else { "no" },
            list(&self.rate),
        );
        if let Some(memory) = self.memory_mb {
            let _ = write!(summary, "; memory: {memory} MiB");
        }
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rates() {
        assert_eq!(
            parse_rate("30/min").unwrap(),
            RateLimit {
                count: 30,
                window_secs: 60
            }
        );
        assert_eq!(parse_rate("1/week").unwrap().window_secs, 604_800);
        for bad in [
            "0/min",
            "x/min",
            "3/month",
            "3",
            "/s",
            "-1/s",
            "+1/s",
            "2147483648/s",
            "4294967296/s",
        ] {
            assert!(parse_rate(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn summary_lists_every_grant() {
        let caps = Capabilities {
            egress: vec!["a:443".into(), "b:443".into()],
            secrets: vec!["k".into()],
            rate: vec!["4/min".into()],
            ..Capabilities::default()
        };
        assert_eq!(
            caps.summary(),
            "egress: a:443, b:443; secrets: k; sample: no; rate: 4/min"
        );
    }
}
