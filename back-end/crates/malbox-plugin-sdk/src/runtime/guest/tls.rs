//! Mutual-TLS credentials for the guest gRPC server.
//!
//! Provisioning (`malbox machine provision --plugins ...`) installs three PEM
//! files next to each guest plugin, in a `tls/` directory beside the
//! executable: the daemon's guest CA (`ca.pem`), and this machine's server
//! certificate and key (`server.pem`, `server.key`). The server presents the
//! certificate and accepts only clients holding a certificate from the CA.
//! There is no plaintext mode: without valid credentials the plugin refuses
//! to start.

use std::path::{Path, PathBuf};

use malbox_plugin_transport::plugin::guest_server_tls;
use tonic::transport::Server;

use crate::error::{Result, SdkError};

/// Environment variable that overrides the credentials directory.
pub const GUEST_TLS_DIR_ENV: &str = "MALBOX_GUEST_TLS_DIR";

/// CA certificate the daemon's client certificate must chain to.
const CA_FILE: &str = "ca.pem";
/// This machine's server certificate.
const CERT_FILE: &str = "server.pem";
/// Private key of [`CERT_FILE`].
const KEY_FILE: &str = "server.key";

/// The credentials directory: `$MALBOX_GUEST_TLS_DIR` if set, otherwise
/// `tls/` next to the running executable.
///
/// # Errors
///
/// Returns [`SdkError::Init`] if the executable path cannot be determined.
pub(super) fn tls_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os(GUEST_TLS_DIR_ENV) {
        return Ok(PathBuf::from(dir));
    }
    let exe = std::env::current_exe().map_err(|e| {
        SdkError::Init(format!(
            "cannot locate the plugin executable to find its tls/ directory \
             (set {GUEST_TLS_DIR_ENV}): {e}"
        ))
    })?;
    let dir = exe.parent().ok_or_else(|| {
        SdkError::Init(format!(
            "plugin executable {} has no parent directory (set {GUEST_TLS_DIR_ENV})",
            exe.display()
        ))
    })?;
    Ok(dir.join("tls"))
}

/// A server builder configured for mutual TLS with the credentials in `dir`.
///
/// # Errors
///
/// Returns [`SdkError::Init`] naming the expected files if one cannot be read
/// or the credentials are invalid.
pub(super) fn server(dir: &Path) -> Result<Server> {
    let read = |name: &str| {
        let path = dir.join(name);
        std::fs::read(&path).map_err(|e| {
            SdkError::Init(format!(
                "cannot read guest TLS file {}: {e}. Guest plugins need {} in {} \
                 (override with {GUEST_TLS_DIR_ENV}); provisioning installs them: \
                 re-provision the machine with `malbox machine provision --plugins ...`",
                path.display(),
                expected_files(),
                dir.display(),
            ))
        })
    };
    let config = guest_server_tls(read(CA_FILE)?, read(CERT_FILE)?, read(KEY_FILE)?);
    Server::builder().tls_config(config).map_err(|e| {
        SdkError::Init(format!(
            "invalid guest TLS credentials ({}) in {}: {e}",
            expected_files(),
            dir.display(),
        ))
    })
}

fn expected_files() -> String {
    format!("{CA_FILE}, {CERT_FILE} and {KEY_FILE}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_credentials_name_the_expected_paths() {
        let dir = tempfile::tempdir().unwrap();
        let err = server(dir.path()).unwrap_err().to_string();
        assert!(
            err.contains(&dir.path().join(CA_FILE).display().to_string()),
            "{err}"
        );
        assert!(err.contains(&expected_files()), "{err}");
        assert!(err.contains(GUEST_TLS_DIR_ENV), "{err}");
    }

    #[test]
    fn invalid_credentials_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for name in [CA_FILE, CERT_FILE, KEY_FILE] {
            std::fs::write(dir.path().join(name), "not pem").unwrap();
        }
        let err = server(dir.path()).unwrap_err().to_string();
        assert!(err.contains("invalid guest TLS credentials"), "{err}");
    }
}
