//! `job_logs`: diagnostic logs plugins and guests produced per job.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use crate::error::{JobLogError, Result};
use sqlx::PgPool;
use time::OffsetDateTime;

/// The columns of [`JobLog`], as a literal for `concat!`.
macro_rules! columns {
    () => {
        "id, task_id, job_id, attempt, plugin_name, name, format, size_bytes, truncated, \
         storage_key, created_on"
    };
}

/// How a job log's bytes are to be read: the `job_logs.format` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the column's check constraint fixes the set; readers match every format"
)]
pub enum LogFormat {
    /// Valid JSON, as the plugin declared it.
    Json,
    /// UTF-8 text.
    Text,
    /// Anything else.
    Bytes,
}

impl LogFormat {
    /// Database label of the format.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Text => "text",
            Self::Bytes => "bytes",
        }
    }
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A `job_logs.format` value that names no [`LogFormat`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown job log format `{0}`")]
pub struct UnknownLogFormat(pub String);

impl FromStr for LogFormat {
    type Err = UnknownLogFormat;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "json" => Ok(Self::Json),
            "text" => Ok(Self::Text),
            "bytes" => Ok(Self::Bytes),
            other => Err(UnknownLogFormat(other.to_owned())),
        }
    }
}

impl TryFrom<String> for LogFormat {
    type Error = UnknownLogFormat;

    fn try_from(s: String) -> std::result::Result<Self, Self::Error> {
        s.parse()
    }
}

/// A stored job log.
#[derive(sqlx::FromRow, Debug, Clone)]
pub struct JobLog {
    /// Row id.
    pub id: i64,
    /// Task the job belongs to.
    pub task_id: i32,
    /// Job that produced the log.
    pub job_id: i64,
    /// The job's attempt when the log was stored.
    pub attempt: i16,
    /// Plugin that produced the log.
    pub plugin_name: String,
    /// Name of the log.
    pub name: String,
    /// How to read the content.
    #[sqlx(try_from = "String")]
    pub format: LogFormat,
    /// Stored bytes, after truncation.
    pub size_bytes: i64,
    /// Whether the log was cut short.
    pub truncated: bool,
    /// Blob key of the content.
    pub storage_key: String,
    /// When the log was stored.
    pub created_on: OffsetDateTime,
}

/// A job log to insert.
#[derive(Debug)]
pub struct NewJobLog<'a> {
    /// Task the job belongs to.
    pub task_id: i32,
    /// Job that produced the log.
    pub job_id: i64,
    /// The job's current attempt.
    pub attempt: i16,
    /// Plugin that produced the log.
    pub plugin_name: &'a str,
    /// Name of the log.
    pub name: &'a str,
    /// How to read the content.
    pub format: LogFormat,
    /// Stored bytes.
    pub size_bytes: i64,
    /// Whether the log was cut short.
    pub truncated: bool,
    /// Blob key of the content.
    pub storage_key: &'a str,
}

/// Insert a job log.
///
/// # Errors
///
/// Returns [`JobLogError::InsertFailed`] when the insert fails.
pub async fn insert_job_log(pool: &PgPool, log: &NewJobLog<'_>) -> Result<JobLog> {
    sqlx::query_as::<_, JobLog>(concat!(
        "insert into job_logs (task_id, job_id, attempt, plugin_name, name, format, size_bytes, \
         truncated, storage_key) values ($1, $2, $3, $4, $5, $6, $7, $8, $9) returning ",
        columns!()
    ))
    .bind(log.task_id)
    .bind(log.job_id)
    .bind(log.attempt)
    .bind(log.plugin_name)
    .bind(log.name)
    .bind(log.format.as_str())
    .bind(log.size_bytes)
    .bind(log.truncated)
    .bind(log.storage_key)
    .fetch_one(pool)
    .await
    .map_err(|source| {
        JobLogError::InsertFailed {
            target: format!("log of job {}", log.job_id),
            source,
        }
        .into()
    })
}

/// The logs of a job, oldest first.
///
/// # Errors
///
/// Returns [`JobLogError::FetchFailed`] when the query fails.
pub async fn fetch_job_logs(pool: &PgPool, job_id: i64) -> Result<Vec<JobLog>> {
    sqlx::query_as::<_, JobLog>(concat!(
        "select ",
        columns!(),
        " from job_logs where job_id = $1 order by id"
    ))
    .bind(job_id)
    .fetch_all(pool)
    .await
    .map_err(|source| {
        JobLogError::FetchFailed {
            target: format!("logs of job {job_id}"),
            source,
        }
        .into()
    })
}

/// One job log by id.
///
/// # Errors
///
/// Returns [`JobLogError::FetchFailed`] when the query fails.
pub async fn fetch_job_log(pool: &PgPool, id: i64) -> Result<Option<JobLog>> {
    sqlx::query_as::<_, JobLog>(concat!(
        "select ",
        columns!(),
        " from job_logs where id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|source| {
        JobLogError::FetchFailed {
            target: format!("job log {id}"),
            source,
        }
        .into()
    })
}

/// Number of logs per job of a task; jobs without logs are absent.
///
/// # Errors
///
/// Returns [`JobLogError::FetchFailed`] when the query fails.
pub async fn count_task_job_logs(pool: &PgPool, task_id: i32) -> Result<HashMap<i64, i64>> {
    let rows = sqlx::query_as::<_, (i64, i64)>(
        "select job_id, count(*) from job_logs where task_id = $1 group by job_id",
    )
    .bind(task_id)
    .fetch_all(pool)
    .await
    .map_err(|source| JobLogError::FetchFailed {
        target: format!("log counts of task {task_id}"),
        source,
    })?;
    Ok(rows.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_labels_round_trip() {
        for f in [LogFormat::Json, LogFormat::Text, LogFormat::Bytes] {
            assert_eq!(f.as_str().parse::<LogFormat>(), Ok(f));
        }
        assert_eq!(
            LogFormat::try_from("JSON".to_owned()),
            Err(UnknownLogFormat("JSON".into()))
        );
    }
}
