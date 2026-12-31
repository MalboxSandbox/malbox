//! `machine_snapshots`: provider snapshots of machines, at most one active per machine.

use crate::error::{Result, SnapshotError};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

/// A saved snapshot of a machine.
// A row of the `machine_snapshots` table.
#[derive(Debug, Clone, sqlx::FromRow, Serialize, Deserialize, utoipa::ToSchema)]
pub struct MachineSnapshot {
    /// Snapshot ID.
    pub id: Uuid,
    /// Machine the snapshot was taken of.
    pub machine_id: i32,
    /// Snapshot name, unique per machine.
    pub name: String,
    /// The provider's own identifier for the snapshot.
    pub provider_snapshot_id: String,
    /// Free-form description, or `null`.
    pub description: Option<String>,
    /// Operator tags.
    pub tags: Option<Vec<String>>,
    /// Names of the guest plugins installed in the snapshot.
    #[schema(value_type = Option<Vec<String>>)]
    pub guest_plugins: Option<serde_json::Value>,
    /// Guest profile instance the snapshot was provisioned with: its template
    /// name, account, directories and the ports of its guest plugins. `null`
    /// for snapshots not created by provisioning.
    #[schema(value_type = Option<Object>)]
    pub guest_profile: Option<serde_json::Value>,
    /// Whether this is the machine's active snapshot, the one detonations use
    /// unless they name another.
    pub is_active: bool,
    /// When the snapshot was created (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    pub created_at: Option<OffsetDateTime>,
    /// When the snapshot was last modified (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
}

/// Whether [`insert_snapshot`] makes the new snapshot its machine's active one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SnapshotActivation {
    /// Deactivate the machine's other snapshots and mark the new one active.
    Activate,
    /// Insert the snapshot inactive, leaving the current active one in place.
    Inactive,
}

/// Insert a new snapshot record.
///
/// With [`SnapshotActivation::Activate`], deactivates all other snapshots for
/// this machine first.
///
/// # Errors
///
/// Returns [`SnapshotError::UpdateFailed`] when deactivating the other
/// snapshots fails, and [`SnapshotError::InsertFailed`] when the insert fails.
#[expect(
    clippy::too_many_arguments,
    reason = "one parameter per snapshot column"
)]
pub async fn insert_snapshot(
    pool: &PgPool,
    machine_id: i32,
    name: &str,
    provider_snapshot_id: &str,
    description: Option<&str>,
    tags: Option<&[String]>,
    guest_plugins: Option<&serde_json::Value>,
    guest_profile: Option<&serde_json::Value>,
    activation: SnapshotActivation,
) -> Result<MachineSnapshot> {
    let activate = activation == SnapshotActivation::Activate;
    let insert_failed = |source| SnapshotError::InsertFailed {
        name: name.to_string(),
        machine_id,
        source,
    };
    let mut tx = pool.begin().await.map_err(insert_failed)?;
    if activate {
        deactivate_all(&mut tx, machine_id).await?;
    }

    let plugins_val = guest_plugins
        .cloned()
        .unwrap_or_else(|| serde_json::Value::Array(vec![]));

    let snapshot = sqlx::query_as::<_, MachineSnapshot>(
        r#"
        INSERT INTO "machine_snapshots"
            (machine_id, name, provider_snapshot_id, description, tags, guest_plugins, guest_profile, is_active)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING *
        "#,
    )
    .bind(machine_id)
    .bind(name)
    .bind(provider_snapshot_id)
    .bind(description)
    .bind(tags)
    .bind(plugins_val)
    .bind(guest_profile)
    .bind(activate)
    .fetch_one(&mut *tx)
    .await
    .map_err(insert_failed)?;
    tx.commit().await.map_err(insert_failed)?;
    Ok(snapshot)
}

/// Fetch the active snapshot for a machine.
///
/// # Errors
///
/// Returns [`SnapshotError::FetchFailed`] when the query fails.
pub async fn fetch_active_snapshot(
    pool: &PgPool,
    machine_id: i32,
) -> Result<Option<MachineSnapshot>> {
    sqlx::query_as::<_, MachineSnapshot>(
        r#"
        SELECT * FROM "machine_snapshots"
        WHERE machine_id = $1 AND is_active = true
        LIMIT 1
        "#,
    )
    .bind(machine_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| SnapshotError::FetchFailed { source: e }.into())
}

/// Fetch all snapshots for a machine, ordered by creation time.
///
/// # Errors
///
/// Returns [`SnapshotError::FetchFailed`] when the query fails.
pub async fn fetch_snapshots_for_machine(
    pool: &PgPool,
    machine_id: i32,
) -> Result<Vec<MachineSnapshot>> {
    sqlx::query_as::<_, MachineSnapshot>(
        r#"
        SELECT * FROM "machine_snapshots"
        WHERE machine_id = $1
        ORDER BY created_at ASC
        "#,
    )
    .bind(machine_id)
    .fetch_all(pool)
    .await
    .map_err(|e| SnapshotError::FetchFailed { source: e }.into())
}

/// Activate a specific snapshot (deactivates all others for that machine).
///
/// # Errors
///
/// Returns [`SnapshotError::FetchFailed`] when the snapshot does not exist or
/// cannot be read, and [`SnapshotError::UpdateFailed`] when changing the
/// active flags fails.
pub async fn activate_snapshot(pool: &PgPool, snapshot_id: Uuid) -> Result<MachineSnapshot> {
    let update_failed = |source| SnapshotError::UpdateFailed {
        message: "failed to activate snapshot".to_string(),
        source,
    };
    // One transaction: a machine must not end up without an active snapshot.
    let mut tx = pool.begin().await.map_err(update_failed)?;
    let snapshot =
        sqlx::query_as::<_, MachineSnapshot>(r#"SELECT * FROM "machine_snapshots" WHERE id = $1"#)
            .bind(snapshot_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| SnapshotError::FetchFailed { source: e })?;

    deactivate_all(&mut tx, snapshot.machine_id).await?;

    let snapshot = sqlx::query_as::<_, MachineSnapshot>(
        r#"
        UPDATE "machine_snapshots"
        SET is_active = true
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(snapshot_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(update_failed)?;
    tx.commit().await.map_err(update_failed)?;
    Ok(snapshot)
}

/// Deactivate all snapshots for a machine.
async fn deactivate_all(conn: &mut PgConnection, machine_id: i32) -> Result<()> {
    sqlx::query(
        r#"
        UPDATE "machine_snapshots"
        SET is_active = false
        WHERE machine_id = $1 AND is_active = true
        "#,
    )
    .bind(machine_id)
    .execute(conn)
    .await
    .map_err(|e| SnapshotError::UpdateFailed {
        message: "failed to deactivate snapshots".to_string(),
        source: e,
    })?;
    Ok(())
}

/// Fetch a snapshot by ID.
///
/// # Errors
///
/// Returns [`SnapshotError::FetchFailed`] when the query fails.
pub async fn fetch_snapshot_by_id(pool: &PgPool, id: Uuid) -> Result<Option<MachineSnapshot>> {
    sqlx::query_as::<_, MachineSnapshot>(r#"SELECT * FROM "machine_snapshots" WHERE id = $1"#)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| SnapshotError::FetchFailed { source: e }.into())
}

/// Fetch a snapshot by machine ID and name.
///
/// # Errors
///
/// Returns [`SnapshotError::FetchFailed`] when the query fails.
pub async fn fetch_snapshot_by_name(
    pool: &PgPool,
    machine_id: i32,
    name: &str,
) -> Result<Option<MachineSnapshot>> {
    sqlx::query_as::<_, MachineSnapshot>(
        r#"
        SELECT * FROM "machine_snapshots"
        WHERE machine_id = $1 AND name = $2
        LIMIT 1
        "#,
    )
    .bind(machine_id)
    .bind(name)
    .fetch_optional(pool)
    .await
    .map_err(|e| SnapshotError::FetchFailed { source: e }.into())
}

/// Delete a single snapshot by ID.
///
/// # Errors
///
/// Returns [`SnapshotError::DeleteFailed`] when the delete fails.
pub async fn delete_snapshot(pool: &PgPool, snapshot_id: Uuid) -> Result<Option<MachineSnapshot>> {
    sqlx::query_as::<_, MachineSnapshot>(
        r#"
        DELETE FROM "machine_snapshots" WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(snapshot_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| SnapshotError::DeleteFailed { source: e }.into())
}

/// Delete all snapshots for a machine.
///
/// # Errors
///
/// Returns [`SnapshotError::DeleteFailed`] when the delete fails.
pub async fn delete_snapshots_for_machine(pool: &PgPool, machine_id: i32) -> Result<()> {
    sqlx::query(
        r#"
        DELETE FROM "machine_snapshots" WHERE machine_id = $1
        "#,
    )
    .bind(machine_id)
    .execute(pool)
    .await
    .map_err(|e| SnapshotError::DeleteFailed { source: e })?;
    Ok(())
}

/// A snapshot with the name and platform of its machine.
#[derive(Debug, Clone, sqlx::FromRow, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SnapshotWithMachine {
    /// Snapshot ID.
    pub id: Uuid,
    /// Machine the snapshot was taken of.
    pub machine_id: i32,
    /// Name of that machine.
    pub machine_name: String,
    /// Snapshot name.
    pub name: String,
    /// Free-form snapshot description, or `null`.
    pub description: Option<String>,
    /// Names of the guest plugins installed in the snapshot.
    #[schema(value_type = Option<Vec<String>>)]
    pub guest_plugins: Option<serde_json::Value>,
    /// Whether this is the machine's active snapshot.
    pub is_active: bool,
    /// The machine's platform: `windows` or `linux`.
    pub platform: String,
    /// When the snapshot was created (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    pub created_at: Option<OffsetDateTime>,
}

/// Snapshots of every machine on `platform` (a `machine_platform` label), newest first.
///
/// # Errors
///
/// Returns [`SnapshotError::FetchFailed`] when the query fails.
pub async fn fetch_snapshots_by_platform(
    pool: &PgPool,
    platform: &str,
) -> Result<Vec<SnapshotWithMachine>> {
    sqlx::query_as::<_, SnapshotWithMachine>(
        r"
        SELECT
            ms.id,
            ms.machine_id,
            m.name AS machine_name,
            ms.name,
            ms.description,
            ms.guest_plugins,
            ms.is_active,
            m.platform::text AS platform,
            ms.created_at
        FROM machine_snapshots ms
        JOIN machines m ON ms.machine_id = m.id
        WHERE m.platform::text = $1
        ORDER BY ms.created_at DESC
        ",
    )
    .bind(platform)
    .fetch_all(pool)
    .await
    .map_err(|e| SnapshotError::FetchFailed { source: e }.into())
}
