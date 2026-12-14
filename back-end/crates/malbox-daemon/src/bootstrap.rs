//! First-start bootstrap: the initial `admin` account and the CLI's API key.

use std::io::Write;
use std::path::{Path, PathBuf};

use malbox_auth::{ApiKeyToken, generate_password, hash_password, validate_password};
use malbox_config::PathConfig;
use malbox_database::PgPool;
use malbox_database::repositories::api_keys::{self, NewApiKey};
use malbox_database::repositories::audit::{self, NewAuditEvent};
use malbox_database::repositories::users::{self, NewUser};
use tracing::warn;

use crate::error::{DaemonError, Result};

/// Username of the account created on first start.
const ADMIN_USERNAME: &str = "admin";
/// Name of the API key written for the CLI.
const CLI_KEY_NAME: &str = "cli";

fn io_error(what: &str, path: &Path, e: &std::io::Error) -> DaemonError {
    DaemonError::Internal(format!("failed to {what} {}: {e}", path.display()))
}

/// Write `contents` to `path`, readable by the owner only, replacing the file
/// atomically.
fn write_private(path: &Path, contents: &str) -> Result<()> {
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(&tmp)
        .map_err(|e| io_error("create", &tmp, &e))?;
    // An existing temp file keeps its old mode: tighten it before writing.
    #[cfg(unix)]
    std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .map_err(|e| io_error("restrict", &tmp, &e))?;
    file.write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| io_error("write", &tmp, &e))?;
    std::fs::rename(&tmp, path).map_err(|e| io_error("write", path, &e))
}

/// Create the secrets directory, private to the daemon's user.
fn ensure_secrets_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| io_error("create", dir, &e))?;
    #[cfg(unix)]
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .map_err(|e| io_error("restrict", dir, &e))?;
    Ok(())
}

/// The trimmed secret in `path` if the file exists (it must satisfy
/// `is_valid`), otherwise a freshly generated one, written to `path`.
///
/// Reusing an existing file lets operators pre-seed the secret, and makes a
/// failed first start retry with the secret already on disk.
fn load_or_create_secret(
    path: &Path,
    is_valid: impl Fn(&str) -> std::result::Result<(), String>,
    generate: impl FnOnce() -> String,
) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(content) => {
            let secret = content.trim().to_string();
            is_valid(&secret).map_err(|reason| {
                DaemonError::Configuration(format!("{} is not usable: {reason}", path.display()))
            })?;
            Ok(secret)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let secret = generate();
            write_private(path, &secret)?;
            Ok(secret)
        }
        Err(e) => Err(io_error("read", path, &e)),
    }
}

/// Where the bootstrap secrets live.
struct SecretFiles {
    password: PathBuf,
    token: PathBuf,
}

/// On a database without users, create the `admin` account and the CLI's API
/// key, leaving their secrets in `<config_dir>/secrets` for the operator.
/// Does nothing once any user exists.
pub(crate) async fn ensure_admin(db: &PgPool, paths: &PathConfig) -> Result<()> {
    if users::count_users(db).await? > 0 {
        return Ok(());
    }
    let dir = paths.config_dir.join("secrets");
    let files = SecretFiles {
        password: dir.join("initial-admin-password"),
        token: dir.join("cli-token"),
    };
    // The files are written before the rows: a failed insert is retried with
    // the same secrets on the next start.
    ensure_secrets_dir(&dir)?;
    let password = load_or_create_secret(
        &files.password,
        |p| validate_password(p).map_err(|e| e.to_string()),
        generate_password,
    )?;
    let token = load_or_create_secret(
        &files.token,
        |t| {
            ApiKeyToken::parse(t)
                .map(drop)
                .ok_or_else(|| "not a well-formed API key".to_string())
        },
        || ApiKeyToken::generate().expose().to_string(),
    )?;
    let token = ApiKeyToken::parse(&token)
        .ok_or_else(|| DaemonError::Internal("the CLI token failed its own check".to_string()))?;

    let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|e| DaemonError::Internal(format!("password hashing task failed: {e}")))?
        .map_err(|e| DaemonError::Internal(format!("password hashing failed: {e}")))?;

    let mut tx = db
        .begin()
        .await
        .map_err(malbox_database::error::DatabaseError::from)?;
    let admin = users::insert_user(
        &mut tx,
        &NewUser {
            username: ADMIN_USERNAME,
            display_name: None,
            password_hash: &password_hash,
            password_change_required: true,
            roles: &["admin".to_string()],
        },
    )
    .await?;
    api_keys::insert_api_key(
        &mut tx,
        &NewApiKey {
            user_id: admin.id,
            name: CLI_KEY_NAME,
            token_hash: &token.digest(),
            token_prefix: token.display_prefix(),
            permissions: None,
            expires_on: None,
        },
    )
    .await?;
    tx.commit()
        .await
        .map_err(malbox_database::error::DatabaseError::from)?;

    if let Err(e) = audit::record(
        db,
        &NewAuditEvent {
            actor_id: None,
            actor: None,
            credential: "system",
            action: "auth.bootstrap",
            target: Some(&format!("user:{}", admin.id)),
            detail: serde_json::json!({ "username": ADMIN_USERNAME }),
        },
    )
    .await
    {
        warn!(error = %e, "failed to record the bootstrap audit event");
    }
    // Paths only: the secrets themselves never reach the log.
    warn!(
        password_file = %files.password.display(),
        token_file = %files.token.display(),
        "created the initial `admin` account"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_if_long(s: &str) -> std::result::Result<(), String> {
        if s.len() >= 4 {
            Ok(())
        } else {
            Err("too short".to_string())
        }
    }

    #[test]
    fn generated_secret_is_written_private_and_reused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secrets = dir.path().join("secrets");
        ensure_secrets_dir(&secrets).expect("secrets dir");
        let path = secrets.join("secret");

        let first = load_or_create_secret(&path, valid_if_long, || "generated".to_string())
            .expect("create");
        assert_eq!(first, "generated");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "generated");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                |p: &Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(&secrets), 0o700);
        }

        let second = load_or_create_secret(&path, valid_if_long, || {
            unreachable!("an existing secret is never regenerated")
        })
        .expect("reuse");
        assert_eq!(second, "generated");
    }

    #[test]
    fn preseeded_secret_is_trimmed_and_must_be_valid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("secret");
        std::fs::write(&path, "  preseeded\n").expect("write");
        assert_eq!(
            load_or_create_secret(&path, valid_if_long, String::new).expect("load"),
            "preseeded"
        );

        std::fs::write(&path, "abc\n").expect("write");
        let err = load_or_create_secret(&path, valid_if_long, String::new)
            .expect_err("an invalid pre-seeded secret aborts startup");
        let message = err.to_string();
        assert!(message.contains("too short"), "{message}");
        assert!(
            message.contains(&path.display().to_string()),
            "the error names the file: {message}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "abc\n",
            "the operator's file is left alone"
        );
    }
}
