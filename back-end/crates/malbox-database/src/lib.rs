//! Postgres persistence layer for the malbox daemon: connection setup,
//! embedded migrations, and per-table repository functions.

use malbox_config::core::{DATABASE_NAME, DatabaseConfig};
pub use sqlx::Error;
pub use sqlx::PgConnection;
pub use sqlx::PgPool;
pub use sqlx::error::DatabaseError;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

pub mod error;
pub mod outcome;
pub mod repositories;
pub mod utc_rfc3339;
mod viewer;

pub use viewer::Viewer;

/// Connect to the daemon's database and apply the embedded migrations.
/// Creating the database itself is provisioning and deliberately not done
/// here - the installer and dev tooling own that - so a missing database
/// fails with instructions. Errors are returned rather than panicking so
/// daemon startup can fail with an actionable message.
///
/// # Errors
///
/// Returns a configuration error when the database does not exist, a driver
/// error when connecting fails,
/// and [`error::DatabaseError::IncompatibleSchema`],
/// [`error::DatabaseError::NewerSchema`] or [`error::DatabaseError::Migrate`]
/// when the migrations cannot be applied.
pub async fn init_database(config: &DatabaseConfig) -> error::Result<sqlx::Pool<sqlx::Postgres>> {
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect_with(connect_options(config))
        .await
        .map_err(|err| {
            // 3D000 invalid_catalog_name: the database doesn't exist.
            if error_code(&err).as_deref() == Some("3D000") {
                sqlx::Error::Configuration(
                    format!(
                        "database \"{DATABASE_NAME}\" does not exist on {}:{} - \
                         run 'malbox daemon install', or create it manually: \
                         CREATE DATABASE \"{DATABASE_NAME}\"",
                        config.host, config.port
                    )
                    .into(),
                )
            } else {
                err
            }
        })?;

    run_migrations(&db).await?;

    Ok(db)
}

/// Connect to `url` and apply the embedded migrations. Used by tests that
/// create their own throwaway databases.
///
/// # Errors
///
/// Returns a driver error when connecting fails, and the schema or migrate
/// errors of [`init_database`] when the migrations cannot be applied.
pub async fn connect_and_migrate(url: &str) -> error::Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(url)
        .await?;
    run_migrations(&pool).await?;
    Ok(pool)
}

/// Apply the embedded migrations. A database whose applied migrations differ
/// from the embedded ones maps to [`error::DatabaseError::IncompatibleSchema`];
/// one migrated by a newer release to [`error::DatabaseError::NewerSchema`].
async fn run_migrations(pool: &PgPool) -> error::Result<()> {
    use sqlx::migrate::MigrateError;
    sqlx::migrate!().run(pool).await.map_err(|e| match e {
        MigrateError::VersionMismatch(version) => {
            error::DatabaseError::IncompatibleSchema { version }
        }
        MigrateError::VersionMissing(version) => error::DatabaseError::NewerSchema { version },
        other => error::DatabaseError::Migrate(other),
    })
}

/// Build connection options from the discrete config fields.
///
/// An omitted user resolves like psql: `PGUSER`, then the OS user. sqlx's
/// own fallback cannot be trusted here - 0.9 builds `whoami` without its
/// `std` feature, so the default username degrades to the stub value
/// "anonymous", a role that exists on no server.
fn connect_options(config: &DatabaseConfig) -> PgConnectOptions {
    let mut options = PgConnectOptions::new()
        .host(&config.host)
        .port(config.port)
        .database(DATABASE_NAME);

    let user = config
        .user
        .clone()
        .or_else(|| std::env::var("PGUSER").ok().filter(|user| !user.is_empty()))
        .or_else(os_user);
    if let Some(user) = user {
        options = options.username(&user);
    }
    if let Some(password) = &config.password {
        options = options.password(password);
    }

    options
}

/// The invoking OS user, mirroring libpq's default-username lookup.
fn os_user() -> Option<String> {
    ["USER", "LOGNAME"]
        .iter()
        .find_map(|var| std::env::var(var).ok().filter(|user| !user.is_empty()))
}

fn error_code(err: &sqlx::Error) -> Option<String> {
    match err {
        sqlx::Error::Database(db_err) => db_err.code().map(std::borrow::Cow::into_owned),
        _ => None,
    }
}
