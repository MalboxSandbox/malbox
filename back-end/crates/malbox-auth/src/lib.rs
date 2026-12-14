//! Authentication and authorisation domain types for Malbox.
//!
//! Pure domain logic and cryptography: permissions, roles, password policy and
//! hashing, and the secret tokens behind sessions and API keys. The crate does
//! no I/O and is not async; storage and transport live in other crates.

mod password;
mod permission;
mod role;
mod token;

pub use password::{
    MAX_PASSWORD_LEN, MIN_PASSWORD_LEN, PasswordHashError, PasswordPolicyError, UsernameError,
    generate_password, hash_password, prepare_dummy_hash, validate_password, validate_username,
    verify_password,
};
pub use permission::{Permission, PermissionSet, UnknownPermissionError};
pub use role::{Role, UnknownRoleError, permissions_of};
pub use token::{ApiKeyToken, SessionToken};
