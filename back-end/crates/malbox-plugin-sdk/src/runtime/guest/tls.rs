//! Mutual-TLS credentials for the guest gRPC server.
//!
//! Provisioning embeds the daemon's guest CA and this machine's server
//! certificate and key into the binary's embedded configuration block. The server presents
//! the certificate and accepts only clients holding a certificate from the
//! CA. There is no plaintext mode: without valid credentials the plugin
//! refuses to start.

use malbox_plugin_transport::plugin::guest_server_tls;
use tonic::transport::Server;

use crate::error::{Result, SdkError};

/// A server builder configured for mutual TLS with the given PEM credentials.
///
/// # Errors
///
/// Returns [`SdkError::Init`] if the credentials are invalid.
pub(super) fn server(ca_pem: &str, cert_pem: &str, key_pem: &str) -> Result<Server> {
    let config = guest_server_tls(ca_pem, cert_pem, key_pem);
    Server::builder()
        .tls_config(config)
        .map_err(|e| SdkError::Init(format!("invalid guest TLS credentials: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_credentials_are_rejected() {
        let err = server("not pem", "not pem", "not pem")
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid guest TLS credentials"), "{err}");
    }
}
