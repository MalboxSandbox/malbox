//! Values accepted as CLI arguments.

use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeDelta, Utc};
use clap::{Args, ValueEnum};
use serde::Serialize;
use std::str::FromStr;

/// Guest operating system family.
#[derive(Clone, Copy, ValueEnum, Debug, PartialEq, Eq)]
pub(crate) enum Platform {
    /// Microsoft Windows guests.
    Windows,
    /// Linux guests.
    Linux,
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
        })
    }
}

/// How command results are rendered to stdout.
#[derive(Clone, Copy, ValueEnum, Debug, Default, PartialEq, Eq)]
pub(crate) enum OutputFormat {
    /// Human-readable tables and styled text.
    #[default]
    Text,
    /// Machine-readable JSON.
    Json,
}

/// Who may see a task besides its owner.
#[derive(Clone, Copy, ValueEnum, Debug, PartialEq, Eq)]
pub(crate) enum TaskVisibility {
    /// Only the owner (and holders of `task:all`).
    Private,
    /// Every user of the instance.
    Instance,
}

impl std::fmt::Display for TaskVisibility {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Private => "private",
            Self::Instance => "instance",
        })
    }
}

/// Built-in user role.
#[derive(Clone, Copy, ValueEnum, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Role {
    /// Read tasks.
    Viewer,
    /// Viewer, plus submit tasks.
    Submitter,
    /// Submitter, plus control tasks, download artifacts and write recipes.
    Analyst,
    /// Analyst, plus manage machines, recipes, transforms, identification and search.
    Operator,
    /// Every permission, including user management.
    Admin,
}

/// How much of a long list to read.
#[derive(Args, Debug, Clone, Copy)]
pub(crate) struct LimitArgs {
    /// Most entries to list
    #[arg(short = 'n', long, value_name = "N", default_value_t = 50, value_parser = parse_limit)]
    limit: usize,
    /// List everything
    #[arg(long, conflicts_with = "limit")]
    all: bool,
}

impl LimitArgs {
    /// The most entries to read; `None` for all.
    pub(crate) fn max(self) -> Option<usize> {
        (!self.all).then_some(self.limit)
    }
}

fn parse_limit(value: &str) -> Result<usize, String> {
    match value.parse() {
        Ok(0) | Err(_) => Err("expected a number above 0".into()),
        Ok(limit) => Ok(limit),
    }
}

/// A point in time, typed as an age (`90s`, `30m`, `2h`, `7d`, `4w`), a local
/// date or date and time, or an RFC 3339 timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Moment(DateTime<Utc>);

impl FromStr for Moment {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || format!("'{s}' is not an age (2h, 7d) or a date (2026-12-31)");
        if let Ok(at) = DateTime::parse_from_rfc3339(s) {
            return Ok(Self(at.to_utc()));
        }
        let local = NaiveDate::from_str(s)
            .map(|date| date.and_time(NaiveTime::MIN))
            .ok()
            .or_else(|| {
                [
                    "%Y-%m-%dT%H:%M:%S",
                    "%Y-%m-%dT%H:%M",
                    "%Y-%m-%d %H:%M:%S",
                    "%Y-%m-%d %H:%M",
                ]
                .iter()
                .find_map(|format| NaiveDateTime::parse_from_str(s, format).ok())
            });
        if let Some(local) = local {
            return local
                .and_local_timezone(Local)
                .earliest()
                .map(|at| Self(at.to_utc()))
                .ok_or_else(invalid);
        }
        let unit = s.chars().last().ok_or_else(invalid)?;
        let count: u32 = s
            .strip_suffix(unit)
            .and_then(|count| count.parse().ok())
            .ok_or_else(invalid)?;
        let seconds = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            'w' => 604_800,
            _ => return Err(invalid()),
        };
        Utc::now()
            .checked_sub_signed(TimeDelta::seconds(i64::from(count) * seconds))
            .map(Self)
            .ok_or_else(invalid)
    }
}

/// The form the task filters take: UTC without an offset.
impl std::fmt::Display for Moment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0.format("%Y-%m-%dT%H:%M:%S"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moments_are_ages_dates_or_timestamps() {
        let at: Moment = "2026-12-14T11:03:07+02:00".parse().unwrap();
        assert_eq!(at.to_string(), "2026-12-14T09:03:07");

        let day_ago: Moment = "1d".parse().unwrap();
        let age = Utc::now() - day_ago.0;
        assert!((86_400..86_405).contains(&age.num_seconds()), "{age}");

        assert!("2026-12-14".parse::<Moment>().is_ok());
        assert!("2026-12-14 08:30".parse::<Moment>().is_ok());
        for bad in ["", "d", "5", "5y", "-3d", "yesterday", "2026-13-01", "3é"] {
            assert!(bad.parse::<Moment>().is_err(), "{bad}");
        }
    }
}
