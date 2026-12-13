//! C-ABI event types and the Rust -> C conversion.
//!
//! These types mirror the SDK's `Event` enum in a form that can cross the C
//! ABI boundary. The flat `MalboxEvent` struct carries a discriminant tag and
//! one field per payload value.

pub(crate) mod convert;
pub mod types;

pub use types::{MalboxEvent, MalboxEventTag};

pub(crate) use convert::rust_event_to_c;
