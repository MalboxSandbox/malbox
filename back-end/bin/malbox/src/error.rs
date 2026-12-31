//! Error type returned by CLI commands and the API client.

use thiserror::Error;

/// Any failure a CLI command can report to the user.
#[derive(Error, Debug)]
#[non_exhaustive]
pub(crate) enum CliError {
    /// Loading or validating the daemon configuration failed.
    #[error("configuration error: {0}")]
    Config(#[from] malbox_config::ConfigError),
    /// A user-supplied argument was malformed.
    #[error("{0}")]
    InvalidArgument(String),
    /// A filesystem or terminal I/O operation failed.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// A file named on the command line could not be read or written.
    #[error("{path}: {source}")]
    File {
        /// The file.
        path: String,
        /// What went wrong with it.
        source: std::io::Error,
    },
    /// A command could not complete; the message explains why.
    #[error("{0}")]
    CommandFailed(String),
    /// JSON encoding or decoding failed.
    #[error("unexpected JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// YAML encoding or decoding failed.
    #[error("unexpected YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    /// TOML input could not be parsed.
    #[error("invalid TOML: {0}")]
    TomlDe(#[from] toml::de::Error),
    /// A value could not be encoded as TOML.
    #[error("cannot write TOML: {0}")]
    TomlSer(#[from] toml::ser::Error),
    /// An interactive prompt failed.
    #[error("cannot ask for input: {0}")]
    Dialoguer(#[from] dialoguer::Error),
    /// The daemon answered with an error status.
    #[error("{message}")]
    Api {
        /// HTTP status code.
        status: u16,
        /// The daemon's message.
        message: String,
    },
    /// The daemon did not accept the request's credential (or none was sent).
    #[error("not signed in, or the API key is no longer valid")]
    Unauthenticated,
    /// The daemon rejected a username and password.
    #[error("wrong username or password")]
    WrongPassword,
    /// The API token could not be loaded; reported by the first API request.
    #[error("cannot use the API token: {0}")]
    Token(String),
    /// The credential is valid but lacks the permission for this request.
    #[error("permission denied: {0}")]
    Forbidden(String),
    /// The named resource does not exist or is not visible to this account.
    #[error("{0}")]
    NotFound(String),
    /// No daemon answered.
    #[error("cannot reach the daemon at {url}\n{reason}")]
    Unreachable {
        /// Base URL of the daemon.
        url: String,
        /// Why the connection failed.
        reason: String,
    },
    /// The HTTP exchange broke off.
    #[error("the connection to the daemon failed: {0}")]
    Http(#[from] reqwest::Error),
    /// A question needed an answer and there is no terminal to ask on.
    #[error("{0} Pass -y to confirm without a terminal.")]
    NeedsConfirmation(String),
    /// The user answered "no".
    #[error("canceled, nothing was changed")]
    Declined,
    /// `--fail-on` matched the verdict.
    #[error("{0}")]
    VerdictGate(String),
}

impl CliError {
    /// Process exit code scripts can tell failures apart by. Clap exits with
    /// 2 for a malformed command line.
    pub(crate) fn exit_code(&self) -> u8 {
        match self {
            Self::InvalidArgument(_) | Self::NeedsConfirmation(_) => 2,
            Self::Unauthenticated | Self::WrongPassword | Self::Token(_) | Self::Forbidden(_) => 3,
            Self::NotFound(_) => 4,
            Self::Unreachable { .. } => 5,
            Self::VerdictGate(_) => 10,
            _ => 1,
        }
    }

    /// What to do about it, when that is known.
    pub(crate) fn hints(&self) -> &'static [&'static str] {
        match self {
            Self::Unreachable { .. } => &[
                "Start a local daemon: systemctl --user start malbox (or malbox daemon start)",
                "Use another daemon: malbox --api-url <URL> ..., or malbox auth login --url <URL>",
            ],
            Self::Unauthenticated | Self::Token(_) => {
                &["Create an API key in the web UI under Automation, then run: malbox auth login"]
            }
            Self::Forbidden(_) => &["See what your account may do: malbox auth whoami"],
            _ => &[],
        }
    }
}

/// Result alias using [`CliError`].
pub(crate) type Result<T, E = CliError> = std::result::Result<T, E>;
