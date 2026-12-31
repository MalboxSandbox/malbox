//! Daemon-managed certificate authority for mutual TLS with guest plugins.
//!
//! The daemon keeps a private CA in a directory under its data dir. The CA
//! signs one client certificate for the daemon and, whenever guest plugins
//! are provisioned onto a machine, one server certificate for that machine.
//! Guests accept only clients holding a certificate from this CA, and the
//! daemon accepts only guests presenting a certificate from this CA for the
//! server name of the snapshot guest profile it meant to reach.
//!
//! Rotation: delete the directory; the next daemon start creates a new CA,
//! after which every guest plugin snapshot must be re-provisioned.

use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PublicKeyData as _, SanType,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::{info, warn};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer as _;

/// CA certificate file name, also the trust anchor delivered to guests.
pub const CA_CERT_FILE: &str = "ca.pem";
/// CA private key file name.
const CA_KEY_FILE: &str = "ca.key";
/// Daemon client certificate file name.
const DAEMON_CERT_FILE: &str = "daemon.pem";
/// Daemon client private key file name.
const DAEMON_KEY_FILE: &str = "daemon.key";

/// Longest DNS label (RFC 1035).
const MAX_LABEL_LEN: usize = 63;
/// Hex digits of the machine-name digest appended to rewritten labels.
const NAME_DIGEST_LEN: usize = 8;

/// Lifetime of every certificate this CA issues, the CA's own included.
const VALIDITY: time::Duration = time::Duration::days(3650);
/// Certificates start this far in the past so guests whose clock lags the
/// host (e.g. right after a snapshot revert) still accept them.
const BACKDATE: time::Duration = time::Duration::days(1);

/// Failure loading, creating, or using the guest CA.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PkiError {
    /// Reading or writing a file in the CA directory failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// File or directory the operation targeted.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// A key or certificate file exists but cannot be parsed.
    #[error("{}: invalid key or certificate: {source}", path.display())]
    Invalid {
        /// The unparsable file.
        path: PathBuf,
        /// Parser error.
        #[source]
        source: rcgen::Error,
    },

    /// Key and certificate files parse but do not belong together.
    #[error("{}: {reason}", path.display())]
    Mismatch {
        /// The file that does not match.
        path: PathBuf,
        /// What does not match.
        reason: &'static str,
    },

    /// Only one half of the CA key pair is on disk while certificates issued
    /// by the CA may exist.
    #[error(
        "incomplete guest CA in {}: {present} exists but {missing} is missing; delete the \
         directory to create a new CA, then re-provision every guest plugin snapshot",
        dir.display()
    )]
    Incomplete {
        /// The CA directory.
        dir: PathBuf,
        /// The file that exists.
        present: &'static str,
        /// The file that is missing.
        missing: &'static str,
    },

    /// Generating a key or signing a certificate failed.
    #[error("certificate generation failed: {0}")]
    Generate(#[from] rcgen::Error),

    /// The system random number generator failed.
    #[error("no system randomness: {0}")]
    Random(#[from] getrandom::Error),

    /// A guest server name is not a lowercase DNS name.
    #[error("invalid guest server name {0:?}: expected lowercase DNS labels of [a-z0-9-]")]
    InvalidServerName(String),
}

/// Result alias for CA operations.
pub type Result<T, E = PkiError> = std::result::Result<T, E>;

/// A certificate and its private key, both PEM-encoded.
#[derive(Clone)]
pub struct IssuedCert {
    /// PEM certificate.
    pub cert_pem: String,
    /// PEM PKCS#8 private key.
    pub key_pem: String,
}

impl fmt::Debug for IssuedCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedCert")
            .field("cert_pem", &self.cert_pem)
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

/// The daemon's guest CA plus the daemon's own client certificate.
pub struct GuestPki {
    dir: PathBuf,
    ca_pem: String,
    issuer: Issuer<'static, KeyPair>,
    daemon: IssuedCert,
}

impl fmt::Debug for GuestPki {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestPki")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl GuestPki {
    /// Load the CA from `dir`, creating the directory, the CA, and the daemon
    /// client certificate on first use. Every file is written owner-only.
    ///
    /// A new CA always gets a new daemon certificate. A daemon certificate or
    /// key that is missing, unparsable, not issued by the CA, or not matching
    /// its key is reissued from the existing CA. A CA half-written by an
    /// interrupted first run (no daemon certificate yet) is recreated.
    ///
    /// # Errors
    ///
    /// Fails if `dir` or a file in it cannot be created or read, a CA file
    /// does not parse, the CA key does not match the CA certificate, only one
    /// half of the CA key pair exists after certificates were issued, or key
    /// generation or signing fails.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        create_private_dir(dir)?;
        let (ca_pem, ca_key, created) = load_or_create_ca(dir)?;
        let ca_path = dir.join(CA_CERT_FILE);
        let ca_der = cert_der(&ca_pem, &ca_path)?;
        let issuer =
            Issuer::from_ca_cert_pem(&ca_pem, ca_key).map_err(|source| PkiError::Invalid {
                path: ca_path.clone(),
                source,
            })?;

        let cert_path = dir.join(DAEMON_CERT_FILE);
        let key_path = dir.join(DAEMON_KEY_FILE);
        let existing = if !created && cert_path.exists() && key_path.exists() {
            let daemon = IssuedCert {
                cert_pem: read(&cert_path)?,
                key_pem: read(&key_path)?,
            };
            match check_daemon_cert(&daemon, &ca_der) {
                Ok(()) => Some(daemon),
                Err(reason) => {
                    warn!(
                        path = %cert_path.display(),
                        reason,
                        "reissuing daemon client certificate for guest plugins"
                    );
                    None
                }
            }
        } else {
            None
        };
        let daemon = if let Some(daemon) = existing {
            daemon
        } else {
            let daemon = issue(
                &issuer,
                &leaf_params(
                    &random_token(LOWER_ALNUM, 12)?,
                    ExtendedKeyUsagePurpose::ClientAuth,
                ),
            )?;
            write_private(&key_path, &daemon.key_pem)?;
            write_private(&cert_path, &daemon.cert_pem)?;
            info!(dir = %dir.display(), "issued daemon client certificate for guest plugins");
            daemon
        };

        Ok(Self {
            dir: dir.to_path_buf(),
            ca_pem,
            issuer,
            daemon,
        })
    }

    /// Directory holding the CA files.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// PEM CA certificate: the trust anchor on both ends.
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// The daemon's client certificate and key.
    pub fn daemon_cert(&self) -> &IssuedCert {
        &self.daemon
    }

    /// Issue a server certificate for guest plugins presenting `server_name`
    /// (the subject CN and only DNS SAN).
    ///
    /// # Errors
    ///
    /// Fails if `server_name` is not a valid DNS name, or key generation or
    /// signing fails.
    pub fn issue_guest_server(&self, server_name: &str) -> Result<IssuedCert> {
        if !is_dns_name(server_name) {
            return Err(PkiError::InvalidServerName(server_name.to_string()));
        }
        let mut params = leaf_params(server_name, ExtendedKeyUsagePurpose::ServerAuth);
        params.subject_alt_names = vec![SanType::DnsName(server_name.try_into()?)];
        issue(&self.issuer, &params)
    }
}

/// Certificate of the CA network simulators answer TLS connections with.
const NETWORK_CA_CERT_FILE: &str = "network-ca.pem";
/// Its private key.
const NETWORK_CA_KEY_FILE: &str = "network-ca.key";

/// The CA network simulators sign their server certificates with. Guests
/// trust it from provisioning on, so samples accept the simulated servers.
#[derive(Debug, Clone)]
pub struct NetworkCa(IssuedCert);

impl NetworkCa {
    /// Load the CA from `dir`, creating it, and the directory, when it is
    /// missing or its files do not belong together. Snapshots trust the CA
    /// they were provisioned with, so a new one needs new snapshots.
    ///
    /// # Errors
    ///
    /// Fails if `dir` or a file in it cannot be created or read, or if
    /// generating the CA fails.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        create_private_dir(dir)?;
        let cert_path = dir.join(NETWORK_CA_CERT_FILE);
        let key_path = dir.join(NETWORK_CA_KEY_FILE);
        if cert_path.exists() || key_path.exists() {
            if cert_path.exists() && key_path.exists() {
                let ca = IssuedCert {
                    cert_pem: read(&cert_path)?,
                    key_pem: read(&key_path)?,
                };
                if belong_together(&ca, &cert_path) {
                    return Ok(Self(ca));
                }
            }
            warn!(
                dir = %dir.display(),
                "replacing the incomplete network simulator CA; provision snapshots again for samples to trust simulated TLS servers"
            );
        }
        let (cert_pem, key) = generate_ca()?;
        let ca = IssuedCert {
            cert_pem,
            key_pem: key.serialize_pem(),
        };
        write_private(&cert_path, &ca.cert_pem)?;
        write_private(&key_path, &ca.key_pem)?;
        info!(dir = %dir.display(), "created network simulator CA");
        Ok(Self(ca))
    }

    /// PEM certificate, for guests to trust.
    pub fn cert_pem(&self) -> &str {
        &self.0.cert_pem
    }

    /// PEM private key, for simulators.
    pub fn key_pem(&self) -> &str {
        &self.0.key_pem
    }
}

/// Whether the certificate, read from `path`, is for the key.
fn belong_together(ca: &IssuedCert, path: &Path) -> bool {
    let Ok(key) = KeyPair::from_pem(&ca.key_pem) else {
        return false;
    };
    cert_der(&ca.cert_pem, path).is_ok_and(|der| {
        parse_cert(&der)
            .is_some_and(|cert| cert.public_key().raw == key.subject_public_key_info().as_slice())
    })
}

/// A new self-signed CA certificate, which carries no product name, and its
/// key.
fn generate_ca() -> Result<(String, KeyPair)> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    params.distinguished_name = common_name(&format!("{} Root CA", random_token(UPPER_ALNUM, 10)?));
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    set_validity(&mut params);
    Ok((params.self_signed(&key)?.pem(), key))
}

/// Whether `name` is non-empty dot-separated lowercase labels of `[a-z0-9-]`,
/// each 1..=63 long without a leading or trailing `-`, at most 253 in total.
fn is_dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=MAX_LABEL_LEN).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// `name` as a DNS label: itself when it already is a valid lowercase label,
/// else lowercased with every other character replaced by `-` and a digest of
/// the original name appended, so two names never map to the same label.
#[must_use]
pub fn dns_label(name: &str) -> String {
    let is_label_char = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    if !name.is_empty()
        && name.len() <= MAX_LABEL_LEN
        && name.chars().all(is_label_char)
        && !name.starts_with('-')
        && !name.ends_with('-')
    {
        return name.to_string();
    }
    let digest = hex::encode(Sha256::digest(name.as_bytes()));
    let mut label: String = name
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| if is_label_char(c) { c } else { '-' })
        .collect();
    label.truncate(MAX_LABEL_LEN - NAME_DIGEST_LEN - 1);
    let label = label.trim_matches('-');
    if label.is_empty() {
        format!("m-{}", &digest[..NAME_DIGEST_LEN])
    } else {
        format!("{label}-{}", &digest[..NAME_DIGEST_LEN])
    }
}

/// Read the CA from `dir` or create it. Returns `(cert_pem, key, created)`.
///
/// The certificate is written before the key, and the daemon certificate is
/// only issued once both exist, so a half CA without `daemon.pem` comes from
/// an interrupted first run and is recreated: nothing can have been issued.
fn load_or_create_ca(dir: &Path) -> Result<(String, KeyPair, bool)> {
    let cert_path = dir.join(CA_CERT_FILE);
    let key_path = dir.join(CA_KEY_FILE);
    let issued = dir.join(DAEMON_CERT_FILE).exists();
    match (cert_path.exists(), key_path.exists()) {
        (true, true) => {
            let key_pem = read(&key_path)?;
            let key = KeyPair::from_pem(&key_pem).map_err(|source| PkiError::Invalid {
                path: key_path.clone(),
                source,
            })?;
            let cert_pem = read(&cert_path)?;
            let der = cert_der(&cert_pem, &cert_path)?;
            let cert = parse_cert(&der).ok_or_else(|| PkiError::Mismatch {
                path: cert_path.clone(),
                reason: "CA certificate is not a valid X.509 certificate",
            })?;
            if cert.public_key().raw != key.subject_public_key_info().as_slice() {
                return Err(PkiError::Mismatch {
                    path: key_path,
                    reason: "CA key does not match the CA certificate's public key",
                });
            }
            Ok((cert_pem, key, false))
        }
        (true, false) if issued => Err(PkiError::Incomplete {
            dir: dir.to_path_buf(),
            present: CA_CERT_FILE,
            missing: CA_KEY_FILE,
        }),
        (false, true) if issued => Err(PkiError::Incomplete {
            dir: dir.to_path_buf(),
            present: CA_KEY_FILE,
            missing: CA_CERT_FILE,
        }),
        (cert_exists, key_exists) => {
            if cert_exists || key_exists {
                warn!(dir = %dir.display(), "recreating guest CA left half-written by an interrupted first run");
            }
            let (cert_pem, key) = generate_ca()?;
            write_private(&cert_path, &cert_pem)?;
            write_private(&key_path, &key.serialize_pem())?;
            info!(dir = %dir.display(), "created guest plugin CA");
            Ok((cert_pem, key, true))
        }
    }
}

/// DER bytes of the single PEM certificate in `pem`, read from `path`.
fn cert_der(pem: &str, path: &Path) -> Result<Vec<u8>> {
    x509_parser::pem::parse_x509_pem(pem.as_bytes())
        .ok()
        .filter(|(_, pem)| pem.label == "CERTIFICATE")
        .map(|(_, pem)| pem.contents)
        .ok_or_else(|| PkiError::Mismatch {
            path: path.to_path_buf(),
            reason: "not a PEM certificate",
        })
}

fn parse_cert(der: &[u8]) -> Option<X509Certificate<'_>> {
    X509Certificate::from_der(der).ok().map(|(_, cert)| cert)
}

/// Check that `daemon` parses, was issued by the CA in `ca_der`, and that its
/// key matches its certificate. Returns why not otherwise.
fn check_daemon_cert(daemon: &IssuedCert, ca_der: &[u8]) -> Result<(), &'static str> {
    let ca = parse_cert(ca_der).ok_or("CA certificate does not parse")?;
    let der = x509_parser::pem::parse_x509_pem(daemon.cert_pem.as_bytes())
        .map_err(|_| "daemon certificate is not PEM")?
        .1
        .contents;
    let cert = parse_cert(&der).ok_or("daemon certificate does not parse")?;
    if cert.issuer() != ca.subject() || cert.verify_signature(Some(ca.public_key())).is_err() {
        return Err("daemon certificate was not issued by the guest CA");
    }
    let key = KeyPair::from_pem(&daemon.key_pem).map_err(|_| "daemon key does not parse")?;
    if cert.public_key().raw != key.subject_public_key_info().as_slice() {
        return Err("daemon key does not match the daemon certificate");
    }
    Ok(())
}

/// Parameters for an end-entity certificate with the given purpose.
fn leaf_params(name: &str, purpose: ExtendedKeyUsagePurpose) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = common_name(name);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![purpose];
    params.use_authority_key_identifier_extension = true;
    set_validity(&mut params);
    params
}

fn issue(issuer: &Issuer<'_, KeyPair>, params: &CertificateParams) -> Result<IssuedCert> {
    let key = KeyPair::generate()?;
    let cert = params.signed_by(&key, issuer)?;
    Ok(IssuedCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

/// `[A-Z0-9]`, for the CA name.
const UPPER_ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
/// `[a-z0-9]`, for the daemon client name.
const LOWER_ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// `len` random characters of `alphabet`, so certificate names carry no
/// product name.
fn random_token(alphabet: &[u8], len: usize) -> Result<String> {
    // Bytes at or above the largest multiple of the alphabet size are redrawn,
    // so every symbol is equally likely.
    let limit = 256 - 256 % alphabet.len();
    let mut out = String::with_capacity(len);
    let mut bytes = [0u8; 32];
    while out.len() < len {
        getrandom::fill(&mut bytes)?;
        for &b in bytes.iter().filter(|&&b| usize::from(b) < limit) {
            if out.len() == len {
                break;
            }
            out.push(char::from(alphabet[usize::from(b) % alphabet.len()]));
        }
    }
    Ok(out)
}

fn common_name(name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn
}

fn set_validity(params: &mut CertificateParams) {
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - BACKDATE;
    params.not_after = now + VALIDITY;
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|source| PkiError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn create_private_dir(dir: &Path) -> Result<()> {
    let io_err = |source| PkiError::Io {
        path: dir.to_path_buf(),
        source,
    };
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).map_err(io_err)
}

/// Write `contents` to `path` readable by the owner only, replacing any
/// existing file atomically via `<file name>.tmp` beside it.
fn write_private(path: &Path, contents: &str) -> Result<()> {
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    let tmp_err = |source| PkiError::Io {
        path: tmp.clone(),
        source,
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp).map_err(tmp_err)?;
    file.write_all(contents.as_bytes()).map_err(tmp_err)?;
    file.sync_all().map_err(tmp_err)?;
    std::fs::rename(&tmp, path).map_err(|source| PkiError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_label_is_kept() {
        assert_eq!(dns_label("win10-x64"), "win10-x64");
    }

    #[test]
    fn invalid_names_are_rewritten_without_collisions() {
        let a = dns_label("Win 10");
        let b = dns_label("win-10");
        assert!(a.starts_with("win-10-"), "{a}");
        assert_ne!(a, b);
        let label = dns_label(&"A".repeat(200));
        assert!(label.len() <= MAX_LABEL_LEN, "{label}");
        assert!(dns_label("___").starts_with("m-"));
    }

    #[test]
    fn guest_server_name_must_be_dns() {
        let dir = tempfile::tempdir().unwrap();
        let pki = GuestPki::load_or_create(&dir.path().join("pki")).unwrap();
        assert!(pki.issue_guest_server("win10.guest.test").is_ok());
        for bad in ["Bad Name", "", "a..b", "-a", "a-", "Upper"] {
            assert!(
                matches!(
                    pki.issue_guest_server(bad),
                    Err(PkiError::InvalidServerName(_))
                ),
                "{bad}"
            );
        }
        assert_eq!(random_token(LOWER_ALNUM, 40).unwrap().len(), 40);
    }

    #[test]
    fn create_then_reload_keeps_ca_and_daemon_cert() {
        let dir = tempfile::tempdir().unwrap();
        let pki_dir = dir.path().join("pki");
        let first = GuestPki::load_or_create(&pki_dir).unwrap();
        let second = GuestPki::load_or_create(&pki_dir).unwrap();
        assert_eq!(first.ca_pem(), second.ca_pem());
        assert_eq!(first.daemon_cert().cert_pem, second.daemon_cert().cert_pem);
        assert!(!format!("{:?}", first.daemon_cert()).contains("PRIVATE KEY"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in [CA_CERT_FILE, CA_KEY_FILE, DAEMON_CERT_FILE, DAEMON_KEY_FILE] {
                let mode = std::fs::metadata(pki_dir.join(name))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600, "{name}");
            }
        }
    }

    #[test]
    fn missing_daemon_key_is_reissued_and_partial_ca_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let first = GuestPki::load_or_create(dir.path()).unwrap();
        std::fs::remove_file(dir.path().join(DAEMON_KEY_FILE)).unwrap();
        let second = GuestPki::load_or_create(dir.path()).unwrap();
        assert_eq!(first.ca_pem(), second.ca_pem());
        assert_ne!(first.daemon_cert().cert_pem, second.daemon_cert().cert_pem);

        std::fs::remove_file(dir.path().join(CA_KEY_FILE)).unwrap();
        let err = GuestPki::load_or_create(dir.path()).unwrap_err();
        assert!(matches!(err, PkiError::Incomplete { .. }), "{err}");
    }

    #[test]
    fn ca_key_only_after_issuing_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        GuestPki::load_or_create(dir.path()).unwrap();
        std::fs::remove_file(dir.path().join(CA_CERT_FILE)).unwrap();
        let err = GuestPki::load_or_create(dir.path()).unwrap_err();
        assert!(matches!(err, PkiError::Incomplete { .. }), "{err}");
    }

    #[test]
    fn interrupted_first_run_recreates_ca() {
        for leftover in [CA_KEY_FILE, CA_CERT_FILE] {
            let dir = tempfile::tempdir().unwrap();
            let first = GuestPki::load_or_create(dir.path()).unwrap();
            for name in [DAEMON_CERT_FILE, DAEMON_KEY_FILE, CA_CERT_FILE, CA_KEY_FILE] {
                if name != leftover {
                    std::fs::remove_file(dir.path().join(name)).unwrap();
                }
            }
            let second = GuestPki::load_or_create(dir.path()).unwrap();
            assert_ne!(first.ca_pem(), second.ca_pem(), "{leftover}");
        }
    }

    #[test]
    fn mismatched_ca_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        GuestPki::load_or_create(dir.path()).unwrap();
        GuestPki::load_or_create(other.path()).unwrap();
        std::fs::copy(other.path().join(CA_KEY_FILE), dir.path().join(CA_KEY_FILE)).unwrap();
        let err = GuestPki::load_or_create(dir.path()).unwrap_err();
        assert!(matches!(err, PkiError::Mismatch { .. }), "{err}");
        assert!(err.to_string().contains(CA_KEY_FILE), "{err}");
    }

    #[test]
    fn foreign_or_mismatched_daemon_cert_is_reissued() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let first = GuestPki::load_or_create(dir.path()).unwrap();
        let foreign = GuestPki::load_or_create(other.path()).unwrap();

        for name in [DAEMON_CERT_FILE, DAEMON_KEY_FILE] {
            std::fs::copy(other.path().join(name), dir.path().join(name)).unwrap();
        }
        let second = GuestPki::load_or_create(dir.path()).unwrap();
        assert_eq!(first.ca_pem(), second.ca_pem());
        assert_ne!(
            second.daemon_cert().cert_pem,
            foreign.daemon_cert().cert_pem
        );
        let ca_der = cert_der(second.ca_pem(), dir.path()).unwrap();
        assert_eq!(check_daemon_cert(second.daemon_cert(), &ca_der), Ok(()));

        // A key that does not match the certificate is reissued too.
        std::fs::copy(
            other.path().join(DAEMON_KEY_FILE),
            dir.path().join(DAEMON_KEY_FILE),
        )
        .unwrap();
        let third = GuestPki::load_or_create(dir.path()).unwrap();
        assert_ne!(third.daemon_cert().cert_pem, second.daemon_cert().cert_pem);
        assert_eq!(check_daemon_cert(third.daemon_cert(), &ca_der), Ok(()));
        assert!(!dir.path().join("daemon.pem.tmp").exists());
    }

    #[test]
    fn network_ca_is_kept_until_a_half_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let first = NetworkCa::load_or_create(dir.path()).unwrap();
        let again = NetworkCa::load_or_create(dir.path()).unwrap();
        assert_eq!(first.cert_pem(), again.cert_pem());
        assert!(!format!("{first:?}").contains("PRIVATE KEY"));

        std::fs::remove_file(dir.path().join(NETWORK_CA_KEY_FILE)).unwrap();
        let second = NetworkCa::load_or_create(dir.path()).unwrap();
        assert_ne!(first.cert_pem(), second.cert_pem());

        // A key from elsewhere does not sign for the certificate.
        NetworkCa::load_or_create(other.path()).unwrap();
        std::fs::copy(
            other.path().join(NETWORK_CA_KEY_FILE),
            dir.path().join(NETWORK_CA_KEY_FILE),
        )
        .unwrap();
        let third = NetworkCa::load_or_create(dir.path()).unwrap();
        assert_ne!(second.cert_pem(), third.cert_pem());
        // The guest plugin CA in the same directory is another one.
        let guest = GuestPki::load_or_create(dir.path()).unwrap();
        assert_ne!(guest.ca_pem(), third.cert_pem());
    }

    #[test]
    fn guest_server_cert_is_issued() {
        let dir = tempfile::tempdir().unwrap();
        let pki = GuestPki::load_or_create(dir.path()).unwrap();
        let cert = pki.issue_guest_server("win10.guest.test").unwrap();
        assert!(cert.cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(cert.key_pem.contains("PRIVATE KEY"));
    }
}
