use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Visibility a new task gets when the submitter does not choose one.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DefaultVisibility {
    /// Only the owner and principals holding `task:all` see the task.
    #[default]
    Private,
    /// Every authenticated user of the instance sees the task.
    Instance,
}

/// The `[auth]` section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthConfig {
    /// A browser session ends after this many seconds without a request; defaults to 2 hours.
    pub session_idle_secs: u64,
    /// A browser session ends this many seconds after login regardless of activity;
    /// defaults to 24 hours.
    pub session_absolute_secs: u64,
    /// Whether the session cookie carries `Secure`. Unset follows `http.tls_enabled`;
    /// set `true` behind a TLS-terminating proxy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cookie_secure: Option<bool>,
    /// Visibility of tasks submitted without an explicit one.
    pub default_task_visibility: DefaultVisibility,
    /// Whether anyone reaching the API may request an account, which an
    /// administrator then approves or rejects.
    pub allow_registration: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_idle_secs: 7200,
            session_absolute_secs: 86400,
            cookie_secure: None,
            default_task_visibility: DefaultVisibility::Private,
            allow_registration: false,
        }
    }
}

/// Checks the `[auth]` section for consistency.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidValue`] when `session_idle_secs` is below 60 or
/// `session_absolute_secs` is below `session_idle_secs`.
pub fn validate_auth(auth: &AuthConfig) -> Result<(), ConfigError> {
    if auth.session_idle_secs < 60 {
        return Err(ConfigError::InvalidValue {
            field: "auth.session_idle_secs".to_string(),
            message: "must be at least 60".to_string(),
        });
    }
    if auth.session_absolute_secs < auth.session_idle_secs {
        return Err(ConfigError::InvalidValue {
            field: "auth.session_absolute_secs".to_string(),
            message: "must be at least session_idle_secs".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_private() {
        let cfg = AuthConfig::default();
        validate_auth(&cfg).unwrap();
        assert_eq!(cfg.default_task_visibility, DefaultVisibility::Private);
        assert_eq!(cfg.cookie_secure, None);
        assert!(!cfg.allow_registration);
    }

    #[test]
    fn parses_overrides() {
        let cfg: AuthConfig = toml::from_str(
            "session_idle_secs = 600\ncookie_secure = true\ndefault_task_visibility = \"instance\"",
        )
        .unwrap();
        assert_eq!(cfg.session_idle_secs, 600);
        assert_eq!(cfg.session_absolute_secs, 86400);
        assert_eq!(cfg.cookie_secure, Some(true));
        assert_eq!(cfg.default_task_visibility, DefaultVisibility::Instance);
    }

    #[test]
    fn rejects_unknown_keys_and_values() {
        assert!(toml::from_str::<AuthConfig>("bogus = 1").is_err());
        assert!(toml::from_str::<AuthConfig>("default_task_visibility = \"public\"").is_err());
    }

    #[test]
    fn rejects_short_idle_and_absolute_below_idle() {
        let short = AuthConfig {
            session_idle_secs: 59,
            ..AuthConfig::default()
        };
        assert!(validate_auth(&short).is_err());
        let inverted = AuthConfig {
            session_idle_secs: 600,
            session_absolute_secs: 599,
            ..AuthConfig::default()
        };
        assert!(validate_auth(&inverted).is_err());
        let equal = AuthConfig {
            session_idle_secs: 600,
            session_absolute_secs: 600,
            ..AuthConfig::default()
        };
        validate_auth(&equal).unwrap();
    }
}
