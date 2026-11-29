//! Throwaway-database harness shared by the DB integration tests.

use malbox_database::connect_and_migrate;
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool};

/// A freshly created, migrated database that is dropped by [`TestDb::drop`].
pub(crate) struct TestDb {
    admin_url: String,
    name: String,
    pub(crate) pool: PgPool,
}

impl TestDb {
    /// Create and migrate a uniquely named database.
    ///
    /// # Panics
    ///
    /// When `MALBOX_TEST_DATABASE_URL` (an admin URL) is unset or unusable.
    pub(crate) async fn create() -> Self {
        let admin_url = std::env::var("MALBOX_TEST_DATABASE_URL")
            .expect("MALBOX_TEST_DATABASE_URL must be set to run this ignored test");
        let name = format!("malbox_test_{}", uuid::Uuid::new_v4().simple());
        let mut admin = PgConnection::connect(&admin_url)
            .await
            .expect("admin connect");
        sqlx::query(AssertSqlSafe(format!("create database \"{name}\"")))
            .execute(&mut admin)
            .await
            .expect("create database");
        admin.close().await.expect("close admin");

        let (base, _) = admin_url.rsplit_once('/').expect("url has a database path");
        let pool = connect_and_migrate(&format!("{base}/{name}"))
            .await
            .expect("connect and migrate");
        Self {
            admin_url,
            name,
            pool,
        }
    }

    /// Close the pool and drop the database.
    pub(crate) async fn drop(self) {
        self.pool.close().await;
        let mut admin = PgConnection::connect(&self.admin_url)
            .await
            .expect("admin connect");
        sqlx::query(AssertSqlSafe(format!(
            "drop database if exists \"{}\" with (force)",
            self.name
        )))
        .execute(&mut admin)
        .await
        .expect("drop database");
    }
}
