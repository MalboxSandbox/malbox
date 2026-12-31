use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Least memory a scan worker needs for the YARA runtime and a rule set.
const MIN_WORKER_MEMORY_BYTES: u64 = 256 << 20;

/// The `[hunts]` section: limits of retrohunt runs and livehunts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct HuntsConfig {
    /// Runs scanned at the same time, each in its own worker process.
    pub max_concurrent_runs: usize,
    /// Queued and running runs one user may have.
    pub max_active_runs_per_user: u32,
    /// Hunts one user may keep scanning new files.
    pub max_live_hunts_per_user: u32,
    /// Longest scan of one file with one hunt's rules, in seconds.
    pub scan_timeout_secs: u64,
    /// Files larger than this are recorded as skipped.
    pub max_file_bytes: u64,
    /// A run stops, marked as truncated, at this many matches.
    pub max_matches_per_run: u32,
    /// Alerts one hunt may raise in 24 hours before it is muted.
    pub alert_limit_per_day: u32,
    /// A worker using more memory than this is killed. Linux only.
    pub worker_memory_bytes: u64,
}

impl Default for HuntsConfig {
    fn default() -> Self {
        Self {
            max_concurrent_runs: 2,
            max_active_runs_per_user: 2,
            max_live_hunts_per_user: 20,
            scan_timeout_secs: 30,
            max_file_bytes: 256 << 20,
            max_matches_per_run: 10_000,
            alert_limit_per_day: 500,
            worker_memory_bytes: 2 << 30,
        }
    }
}

fn invalid(field: &str, message: String) -> ConfigError {
    ConfigError::InvalidValue {
        field: format!("hunts.{field}"),
        message,
    }
}

fn in_range<T: PartialOrd + std::fmt::Display>(
    field: &str,
    value: &T,
    range: &RangeInclusive<T>,
) -> Result<(), ConfigError> {
    if range.contains(value) {
        return Ok(());
    }
    Err(invalid(
        field,
        format!("must be between {} and {}", range.start(), range.end()),
    ))
}

/// Checks the `[hunts]` section for consistency.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidValue`] when a limit is outside its range,
/// or `worker_memory_bytes` is below 256 MiB or twice `max_file_bytes`.
pub fn validate_hunts(cfg: &HuntsConfig) -> Result<(), ConfigError> {
    in_range("max_concurrent_runs", &cfg.max_concurrent_runs, &(1..=32))?;
    in_range(
        "max_active_runs_per_user",
        &cfg.max_active_runs_per_user,
        &(1..=100),
    )?;
    in_range(
        "max_live_hunts_per_user",
        &cfg.max_live_hunts_per_user,
        &(1..=1000),
    )?;
    in_range("scan_timeout_secs", &cfg.scan_timeout_secs, &(1..=600))?;
    in_range("max_file_bytes", &cfg.max_file_bytes, &(1..=1 << 30))?;
    in_range(
        "max_matches_per_run",
        &cfg.max_matches_per_run,
        &(1..=1_000_000),
    )?;
    in_range(
        "alert_limit_per_day",
        &cfg.alert_limit_per_day,
        &(1..=100_000),
    )?;
    if cfg.worker_memory_bytes < MIN_WORKER_MEMORY_BYTES {
        return Err(invalid(
            "worker_memory_bytes",
            format!("must be at least {MIN_WORKER_MEMORY_BYTES}"),
        ));
    }
    // The worker holds the whole file next to its rules and match state.
    if cfg.worker_memory_bytes < 2 * cfg.max_file_bytes {
        return Err(invalid(
            "worker_memory_bytes",
            "must be at least twice max_file_bytes".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        validate_hunts(&HuntsConfig::default()).unwrap();
    }

    #[test]
    fn partial_section_uses_defaults() {
        let cfg: HuntsConfig = toml::from_str("scan_timeout_secs = 5").unwrap();
        assert_eq!(
            cfg,
            HuntsConfig {
                scan_timeout_secs: 5,
                ..Default::default()
            }
        );
    }

    #[test]
    fn rejects_unknown_key() {
        assert!(toml::from_str::<HuntsConfig>("bogus = 1").is_err());
    }

    #[test]
    fn rejects_values_out_of_bounds() {
        for (field, below, above) in [
            ("max_concurrent_runs", 0_u64, 33_u64),
            ("max_active_runs_per_user", 0, 101),
            ("max_live_hunts_per_user", 0, 1001),
            ("scan_timeout_secs", 0, 601),
            ("max_file_bytes", 0, (1 << 30) + 1),
            ("max_matches_per_run", 0, 1_000_001),
            ("alert_limit_per_day", 0, 100_001),
        ] {
            for value in [below, above] {
                let cfg: HuntsConfig = toml::from_str(&format!("{field} = {value}")).unwrap();
                let err = validate_hunts(&cfg).expect_err(field).to_string();
                assert!(err.contains(&format!("hunts.{field}")), "{err}");
            }
        }
    }

    #[test]
    fn rejects_too_little_worker_memory() {
        let too_small = HuntsConfig {
            max_file_bytes: 1,
            worker_memory_bytes: MIN_WORKER_MEMORY_BYTES - 1,
            ..Default::default()
        };
        let below_two_files = HuntsConfig {
            max_file_bytes: 1 << 30,
            worker_memory_bytes: (2 << 30) - 1,
            ..Default::default()
        };
        for cfg in [too_small, below_two_files] {
            let err = validate_hunts(&cfg).unwrap_err().to_string();
            assert!(err.contains("hunts.worker_memory_bytes"), "{err}");
        }
    }
}
