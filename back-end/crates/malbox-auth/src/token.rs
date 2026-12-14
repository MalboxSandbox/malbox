//! Secret bearer tokens for sessions and API keys.
//!
//! Only the SHA-256 digest of a token is stored. SHA-256 rather than a
//! password hash is deliberate: the tokens carry 256 bits of entropy and are
//! verified on every request.

use std::fmt;

use sha2::{Digest, Sha256};

/// Length of the hex-encoded 32 random bytes of a token.
const SECRET_HEX_LEN: usize = 64;
/// Length of the hex-encoded CRC-32 that ends an API key.
const CHECKSUM_HEX_LEN: usize = 8;
/// Number of leading characters of an API key that may be shown.
const DISPLAY_PREFIX_LEN: usize = 12;

/// 32 bytes from the OS random source as 64 lowercase hex characters.
fn random_secret_hex() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS random source is available");
    hex::encode(bytes)
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha256(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

fn checksum(secret_hex: &str) -> String {
    format!("{:08x}", crc32fast::hash(secret_hex.as_bytes()))
}

/// The secret of a browser session: 64 lowercase hex characters.
pub struct SessionToken(String);

impl SessionToken {
    /// Creates a fresh random token.
    ///
    /// # Panics
    ///
    /// Panics if the OS random source fails.
    pub fn generate() -> Self {
        Self(random_secret_hex())
    }

    /// Accepts `s` if it has the shape of a session token.
    pub fn parse(s: &str) -> Option<Self> {
        (s.len() == SECRET_HEX_LEN && is_lower_hex(s)).then(|| Self(s.to_owned()))
    }

    /// The token itself, to hand to its owner.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// SHA-256 of the token, the form it is stored and looked up in.
    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.0)
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken(..)")
    }
}

/// The secret of an API key: `mbx_`, 64 lowercase hex characters, and the
/// CRC-32 of those 64 characters as 8 lowercase hex characters.
///
/// The checksum lets a mistyped or truncated key be rejected without a
/// database lookup.
pub struct ApiKeyToken(String);

impl ApiKeyToken {
    /// What every API key starts with.
    pub const PREFIX: &'static str = "mbx_";

    /// Creates a fresh random token.
    ///
    /// # Panics
    ///
    /// Panics if the OS random source fails.
    pub fn generate() -> Self {
        let secret = random_secret_hex();
        let checksum = checksum(&secret);
        Self(format!("{}{secret}{checksum}", Self::PREFIX))
    }

    /// Accepts `s` if it has the shape of an API key and its checksum matches.
    pub fn parse(s: &str) -> Option<Self> {
        let body = s.strip_prefix(Self::PREFIX)?;
        if body.len() != SECRET_HEX_LEN + CHECKSUM_HEX_LEN || !is_lower_hex(body) {
            return None;
        }
        // `body` is ASCII, so any byte offset is a character boundary.
        let (secret, suffix) = body.split_at(SECRET_HEX_LEN);
        (checksum(secret) == suffix).then(|| Self(s.to_owned()))
    }

    /// The token itself, to hand to its owner.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// SHA-256 of the token, the form it is stored and looked up in.
    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.0)
    }

    /// The first 12 characters, safe to store and show to identify the key.
    pub fn display_prefix(&self) -> &str {
        self.0.get(..DISPLAY_PREFIX_LEN).unwrap_or(&self.0)
    }
}

impl fmt::Debug for ApiKeyToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ApiKeyToken({}..)", self.display_prefix())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Replaces the character at `index` with a different hex digit.
    fn flip(token: &str, index: usize) -> String {
        let mut bytes = token.as_bytes().to_vec();
        bytes[index] = if bytes[index] == b'0' { b'1' } else { b'0' };
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn session_token_round_trips() {
        let token = SessionToken::generate();
        assert_eq!(token.expose().len(), 64);
        let parsed = SessionToken::parse(token.expose()).unwrap();
        assert_eq!(parsed.expose(), token.expose());
        assert_eq!(parsed.digest(), token.digest());
        assert_ne!(token.digest(), SessionToken::generate().digest());
    }

    #[test]
    fn session_token_rejects_malformed() {
        let token = SessionToken::generate();
        assert!(SessionToken::parse("").is_none());
        assert!(SessionToken::parse(&token.expose()[1..]).is_none());
        assert!(SessionToken::parse(&format!("{}0", token.expose())).is_none());
        assert!(SessionToken::parse(&token.expose().to_uppercase().replace('0', "A")).is_none());
        assert!(SessionToken::parse(&"g".repeat(64)).is_none());
        assert!(SessionToken::parse(&"A".repeat(64)).is_none());
        assert!(SessionToken::parse(&"é".repeat(32)).is_none());
    }

    #[test]
    fn digest_is_sha256_of_the_token() {
        let token = SessionToken::parse(&"0".repeat(64)).unwrap();
        assert_eq!(
            hex::encode(token.digest()),
            "60e05bd1b195af2f94112fa7197a5c88289058840ce7c6df9693756bc6250f55"
        );
    }

    #[test]
    fn api_key_round_trips() {
        let token = ApiKeyToken::generate();
        assert_eq!(token.expose().len(), 76);
        assert!(token.expose().starts_with("mbx_"));
        let parsed = ApiKeyToken::parse(token.expose()).unwrap();
        assert_eq!(parsed.expose(), token.expose());
        assert_eq!(parsed.digest(), token.digest());
        assert_eq!(parsed.display_prefix(), &token.expose()[..12]);
    }

    #[test]
    fn api_key_rejects_malformed() {
        let token = ApiKeyToken::generate();
        let s = token.expose();

        // A flipped character in the secret or in the checksum.
        assert!(ApiKeyToken::parse(&flip(s, 10)).is_none());
        assert!(ApiKeyToken::parse(&flip(s, 75)).is_none());
        // Wrong prefix.
        assert!(ApiKeyToken::parse(&s.replacen("mbx_", "mbk_", 1)).is_none());
        assert!(ApiKeyToken::parse(&s[4..]).is_none());
        // Wrong length.
        assert!(ApiKeyToken::parse(&s[..75]).is_none());
        assert!(ApiKeyToken::parse(&format!("{s}0")).is_none());
        assert!(ApiKeyToken::parse("mbx_").is_none());
        assert!(ApiKeyToken::parse("").is_none());
        // Uppercase hex.
        assert!(ApiKeyToken::parse(&format!("mbx_{}", s[4..].to_uppercase())).is_none());
        // Multi-byte characters of the right byte length.
        assert!(ApiKeyToken::parse(&format!("mbx_{}", "é".repeat(36))).is_none());
    }

    #[test]
    fn debug_hides_the_secret() {
        let session = SessionToken::generate();
        assert_eq!(format!("{session:?}"), "SessionToken(..)");

        let key = ApiKeyToken::generate();
        let debug = format!("{key:?}");
        assert_eq!(debug, format!("ApiKeyToken({}..)", &key.expose()[..12]));
        assert!(!debug.contains(&key.expose()[12..]));
    }
}
