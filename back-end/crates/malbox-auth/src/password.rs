//! Password and username policy, password hashing and generation.

use std::sync::LazyLock;

use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};

/// Minimum password length, in characters.
pub const MIN_PASSWORD_LEN: usize = 12;
/// Maximum password length, in characters.
pub const MAX_PASSWORD_LEN: usize = 128;

/// Minimum username length, in characters.
const MIN_USERNAME_LEN: usize = 2;
/// Maximum username length, in characters.
const MAX_USERNAME_LEN: usize = 32;

/// Argon2 memory cost in KiB (the OWASP minimum configuration).
const ARGON2_MEMORY_KIB: u32 = 19_456;
/// Argon2 number of passes.
const ARGON2_PASSES: u32 = 2;
/// Argon2 degree of parallelism.
const ARGON2_LANES: u32 = 1;
/// Salt length in bytes.
const SALT_LEN: usize = 16;

/// Length of a generated password, in characters.
const GENERATED_PASSWORD_LEN: usize = 24;
/// Characters a generated password is drawn from.
const PASSWORD_ALPHABET: &[u8; 62] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Why a password does not satisfy the policy.
///
/// The message is suitable as a user-facing field error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PasswordPolicyError {
    /// Fewer than [`MIN_PASSWORD_LEN`] characters.
    #[error("password must be at least {MIN_PASSWORD_LEN} characters")]
    TooShort,
    /// More than [`MAX_PASSWORD_LEN`] characters.
    #[error("password must be at most {MAX_PASSWORD_LEN} characters")]
    TooLong,
}

/// The username is not 2 to 32 characters of `a-z`, `0-9`, `.`, `_`, `-`
/// starting with a letter or digit.
///
/// The message is suitable as a user-facing field error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "username must be {MIN_USERNAME_LEN} to {MAX_USERNAME_LEN} characters of a-z, 0-9, '.', '_' or '-', starting with a letter or digit"
)]
pub struct UsernameError;

/// Hashing a password failed: the OS random source or Argon2 reported an error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("failed to hash password: {message}")]
pub struct PasswordHashError {
    message: String,
}

impl PasswordHashError {
    fn new(cause: &dyn std::fmt::Display) -> Self {
        Self {
            message: cause.to_string(),
        }
    }
}

/// Checks the length of a password, counted in characters. There are no
/// composition rules.
///
/// # Errors
///
/// Returns which bound the password violates.
pub fn validate_password(password: &str) -> Result<(), PasswordPolicyError> {
    // Byte length bounds character count from above, so most passwords need no scan.
    let len = if password.len() <= MAX_PASSWORD_LEN && password.is_ascii() {
        password.len()
    } else {
        password.chars().take(MAX_PASSWORD_LEN + 1).count()
    };
    if len < MIN_PASSWORD_LEN {
        Err(PasswordPolicyError::TooShort)
    } else if len > MAX_PASSWORD_LEN {
        Err(PasswordPolicyError::TooLong)
    } else {
        Ok(())
    }
}

/// Checks a username against `^[a-z0-9][a-z0-9._-]{1,31}$`.
///
/// # Errors
///
/// Returns [`UsernameError`] when the name does not match.
pub fn validate_username(name: &str) -> Result<(), UsernameError> {
    let bytes = name.as_bytes();
    let valid = (MIN_USERNAME_LEN..=MAX_USERNAME_LEN).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9'))
        && bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
    if valid { Ok(()) } else { Err(UsernameError) }
}

/// Hashes a password with Argon2id (v1.3, m = 19456 KiB, t = 2, p = 1) and a
/// random 16-byte salt, returning the PHC string.
///
/// This is deliberately slow and memory-hungry; callers on an async runtime
/// run it on a blocking thread.
///
/// # Errors
///
/// Fails if the OS random source or Argon2 reports an error.
pub fn hash_password(password: &str) -> Result<String, PasswordHashError> {
    let params = Params::new(ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES, None)
        .map_err(|e| PasswordHashError::new(&e))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|e| PasswordHashError::new(&e))?;

    argon2
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| PasswordHashError::new(&e))
}

/// A valid hash of a password nobody has, verified against when there is no
/// real hash so that the caller spends the same time either way.
static DUMMY_HASH: LazyLock<Option<String>> =
    LazyLock::new(|| hash_password("malbox-dummy-password").ok());

/// Computes the dummy hash [`verify_password`] uses for an unknown user, so
/// that the first such login is not slower than the rest.
///
/// Hashing is slow (tens of milliseconds); call once at startup, on a blocking
/// thread when on an async runtime. Later calls return at once.
pub fn prepare_dummy_hash() {
    LazyLock::force(&DUMMY_HASH);
}

/// Whether `password` matches the PHC string `phc`.
///
/// `None` stands for an unknown user or one without a local password: the
/// password is verified against a fixed dummy hash and the result is `false`,
/// so that case costs the same time as a wrong password. A malformed PHC
/// string yields `false`.
pub fn verify_password(password: &str, phc: Option<&str>) -> bool {
    if let Some(phc) = phc {
        return verify(password, phc);
    }
    if let Some(dummy) = DUMMY_HASH.as_deref() {
        verify(password, dummy);
    }
    false
}

/// Verifies with the algorithm and parameters recorded in the PHC string.
fn verify(password: &str, phc: &str) -> bool {
    Argon2::default()
        .verify_password(password.as_bytes(), phc)
        .is_ok()
}

/// Generates a random 24-character password from `[A-Za-z0-9]`.
///
/// # Panics
///
/// Panics if the OS random source fails.
pub fn generate_password() -> String {
    // Largest multiple of the alphabet size that fits a byte: bytes at or above
    // it are rejected so every character is equally likely.
    const LIMIT: usize = 248;
    const {
        assert!(
            LIMIT.is_multiple_of(PASSWORD_ALPHABET.len()) && LIMIT + PASSWORD_ALPHABET.len() > 256,
            "LIMIT is the largest multiple of the alphabet size within a byte"
        );
    };

    let mut password = String::with_capacity(GENERATED_PASSWORD_LEN);
    let mut buf = [0u8; 2 * GENERATED_PASSWORD_LEN];
    while password.len() < GENERATED_PASSWORD_LEN {
        getrandom::fill(&mut buf).expect("OS random source is available");
        password.extend(
            buf.iter()
                .map(|&b| usize::from(b))
                .filter(|&b| b < LIMIT)
                .map(|b| char::from(PASSWORD_ALPHABET[b % PASSWORD_ALPHABET.len()]))
                .take(GENERATED_PASSWORD_LEN - password.len()),
        );
    }
    password
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_length_edges() {
        assert_eq!(
            validate_password(&"a".repeat(11)),
            Err(PasswordPolicyError::TooShort)
        );
        assert_eq!(validate_password(&"a".repeat(12)), Ok(()));
        assert_eq!(validate_password(&"a".repeat(128)), Ok(()));
        assert_eq!(
            validate_password(&"a".repeat(129)),
            Err(PasswordPolicyError::TooLong)
        );
        assert_eq!(validate_password(""), Err(PasswordPolicyError::TooShort));
    }

    #[test]
    fn password_length_counts_characters() {
        // 2 bytes per character.
        assert_eq!(
            validate_password(&"é".repeat(11)),
            Err(PasswordPolicyError::TooShort)
        );
        assert_eq!(validate_password(&"é".repeat(12)), Ok(()));
        assert_eq!(validate_password(&"é".repeat(128)), Ok(()));
        assert_eq!(
            validate_password(&"é".repeat(129)),
            Err(PasswordPolicyError::TooLong)
        );
    }

    #[test]
    fn password_policy_messages_are_field_errors() {
        assert_eq!(
            PasswordPolicyError::TooShort.to_string(),
            "password must be at least 12 characters"
        );
        assert_eq!(
            PasswordPolicyError::TooLong.to_string(),
            "password must be at most 128 characters"
        );
    }

    #[test]
    fn username_policy() {
        for ok in ["ab", "a1", "0x", "alice", "a.b_c-d", "a-", &"a".repeat(32)] {
            assert_eq!(validate_username(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "a",
            "Alice",
            "aLice",
            ".ab",
            "_ab",
            "-ab",
            "a b",
            "a@b",
            "aé",
            "ab\n",
            &"a".repeat(33),
        ] {
            assert_eq!(validate_username(bad), Err(UsernameError), "{bad}");
        }
    }

    #[test]
    fn hash_and_verify() {
        let phc = hash_password("correct horse battery").unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
        assert!(verify_password("correct horse battery", Some(&phc)));
        assert!(!verify_password("wrong horse battery", Some(&phc)));
        assert!(!verify_password("", Some(&phc)));

        // Salted: the same password hashes differently each time.
        assert_ne!(phc, hash_password("correct horse battery").unwrap());
    }

    #[test]
    fn verify_without_hash_is_false() {
        assert!(DUMMY_HASH.is_some());
        assert!(!verify_password("correct horse battery", None));
        assert!(!verify_password("malbox-dummy-password", None));
    }

    #[test]
    fn verify_malformed_hash_is_false() {
        assert!(!verify_password("correct horse battery", Some("")));
        assert!(!verify_password("correct horse battery", Some("plaintext")));
        assert!(!verify_password(
            "correct horse battery",
            Some("$argon2id$v=19$m=19456,t=2,p=1$")
        ));
    }

    #[test]
    fn generated_passwords() {
        let a = generate_password();
        let b = generate_password();
        assert_eq!(a.len(), 24);
        assert!(a.bytes().all(|c| c.is_ascii_alphanumeric()), "{a}");
        assert_ne!(a, b);
        assert_eq!(validate_password(&a), Ok(()));
    }
}
