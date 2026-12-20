//! Providers register themselves at compile time using the `inventory` crate.
//! The registry provides a way to look up providers by name and access their
//! capabilities.

use crate::provider::capabilities::{Allocate, Clone, GuestAccess, Migrate, Snapshot};
use std::sync::Arc;

pub mod capabilities;
pub mod config;

// Re-export toml::Value so providers don't need to depend on toml directly
pub use toml::Value as TomlValue;

// TODO: Refactor `ProviderHandle`, the struct would eventually get huge with capability additions
// and hard to maintain, for the time being, we keep this as functional. Should be
// modified in the future.

/// Handle to a provider with its capabilities.
///
/// This struct holds trait objects for each capability that a provider implements.
/// The Allocate capability is mandatory, while others are optional.
///
/// This struct is created by [`crate::register_provider!`] and should not be constructed manually.
pub struct ProviderHandle {
    /// Provider name (e.g., "libvirt", "vmware").
    name: String,
    /// Allocate capability (mandatory - all providers must implement this).
    allocate: Arc<dyn Allocate>,
    /// Snapshot capability (optional).
    snapshot: Option<Arc<dyn Snapshot>>,
    /// Clone capability (optional).
    clone: Option<Arc<dyn Clone>>,
    /// Migrate capability (optional).
    migrate: Option<Arc<dyn Migrate>>,
    /// `GuestAccess` capability (optional).
    guest_access: Option<Arc<dyn GuestAccess>>,
}

impl std::fmt::Debug for ProviderHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderHandle")
            .field("name", &self.name)
            .field("capabilities", &self.list_capabilities())
            .finish_non_exhaustive()
    }
}

impl ProviderHandle {
    /// Create a new provider handle with required Allocate capability.
    ///
    /// This is called by the macro-generated code. Provider authors should not
    /// call this directly - use [`crate::register_provider!`] instead.
    pub fn new(
        name: String,
        allocate: Arc<dyn Allocate>,
        snapshot: Option<Arc<dyn Snapshot>>,
        clone: Option<Arc<dyn Clone>>,
        migrate: Option<Arc<dyn Migrate>>,
        guest_access: Option<Arc<dyn GuestAccess>>,
    ) -> Self {
        Self {
            name,
            allocate,
            snapshot,
            clone,
            migrate,
            guest_access,
        }
    }

    /// Get the provider name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Get the Allocate capability.
    ///
    /// This is always available since all providers must implement Allocate.
    pub fn allocate(&self) -> Arc<dyn Allocate> {
        Arc::clone(&self.allocate)
    }

    /// Get the Snapshot capability if available.
    pub fn snapshot(&self) -> Option<Arc<dyn Snapshot>> {
        self.snapshot.clone()
    }

    /// Get the Clone capability if available.
    pub fn clone_capability(&self) -> Option<Arc<dyn Clone>> {
        self.clone.clone()
    }

    /// Get the Migrate capability if available.
    pub fn migrate(&self) -> Option<Arc<dyn Migrate>> {
        self.migrate.clone()
    }

    /// Get the `GuestAccess` capability if available.
    pub fn guest_access(&self) -> Option<Arc<dyn GuestAccess>> {
        self.guest_access.clone()
    }

    /// Check if provider has a specific capability by name.
    pub fn has_capability(&self, capability: &str) -> bool {
        match capability {
            "allocate" => true,
            "snapshot" => self.snapshot.is_some(),
            "clone" => self.clone.is_some(),
            "migrate" => self.migrate.is_some(),
            "guest_access" => self.guest_access.is_some(),
            _ => false,
        }
    }

    /// Get all capability names this provider supports.
    pub fn list_capabilities(&self) -> Vec<&'static str> {
        let mut caps = vec!["allocate"]; // Always present
        if self.snapshot.is_some() {
            caps.push("snapshot");
        }
        if self.clone.is_some() {
            caps.push("clone");
        }
        if self.migrate.is_some() {
            caps.push("migrate");
        }
        if self.guest_access.is_some() {
            caps.push("guest_access");
        }
        caps
    }
}

/// Metadata about a registered provider.
///
/// This struct is submitted to the inventory by provider crates.
/// It contains the provider name and a function to create a `ProviderHandle`.
#[derive(Debug)]
pub struct ProviderMetadata {
    /// Unique name for this provider (e.g., "libvirt", "vmware").
    pub name: &'static str,
    /// Function to create a provider handle with capabilities.
    /// Takes provider-specific configuration as TOML value and returns a `ProviderHandle`.
    pub create: fn(&TomlValue) -> Result<ProviderHandle, Box<dyn std::error::Error + Send + Sync>>,
}

/// Register a provider and its optional machinery capabilities at compile time.
///
/// Every provider implements [`Allocate`]. Optional capabilities are `Snapshot`,
/// `Clone`, `Migrate` and `GuestAccess`; the factory preserves constructor errors.
/// The provider type needs `fn new(&TomlValue) -> Result<Self, E>` and must
/// implement each listed capability trait.
///
/// # Examples
///
/// ```ignore
/// malbox_machinery::register_provider!(
///     ContainerProvider,
///     name = "container",
///     capabilities = [Snapshot, GuestAccess],
/// );
/// ```
///
/// Each capability may be listed once; the name must be a string literal.
#[macro_export]
macro_rules! register_provider {
    // Internal rules first, so `@...` input never reaches the `ty` matcher.
    (@validate Snapshot) => {};
    (@validate Clone) => {};
    (@validate Migrate) => {};
    (@validate GuestAccess) => {};
    (@validate $cap:ident) => {
        compile_error!(concat!("unsupported provider capability: ", stringify!($cap)));
    };
    (@unique [$($seen:ident)*]) => {};
    (@unique [$($seen:ident)*] $cap:ident $($rest:ident)*) => {
        $($crate::register_provider!(@distinct $seen $cap);)*
        $crate::register_provider!(@unique [$($seen)* $cap] $($rest)*);
    };
    (@distinct Snapshot Snapshot) => { $crate::register_provider!(@duplicate Snapshot); };
    (@distinct Clone Clone) => { $crate::register_provider!(@duplicate Clone); };
    (@distinct Migrate Migrate) => { $crate::register_provider!(@duplicate Migrate); };
    (@distinct GuestAccess GuestAccess) => { $crate::register_provider!(@duplicate GuestAccess); };
    (@distinct $a:ident $b:ident) => {};
    (@duplicate $cap:ident) => {
        compile_error!(concat!("duplicate provider capability: ", stringify!($cap)));
    };
    ($ty:ty, name = $name:literal, capabilities = [$($cap:ident),* $(,)?] $(,)?) => {
        const _: &str = $name;
        $($crate::register_provider!(@validate $cap);)*
        $crate::register_provider!(@unique [] $($cap)*);
        $crate::__submit_provider! {
            $crate::ProviderMetadata {
                name: $name,
                create: |config| {
                    let provider = ::std::sync::Arc::new(<$ty>::new(config)?);
                    macro_rules! capability {
                        $(($cap) => {
                            ::std::option::Option::Some(
                                ::std::sync::Arc::clone(&provider) as ::std::sync::Arc<dyn $crate::$cap>
                            )
                        };)*
                        (Snapshot) => { ::std::option::Option::None };
                        (Clone) => { ::std::option::Option::None };
                        (Migrate) => { ::std::option::Option::None };
                        (GuestAccess) => { ::std::option::Option::None };
                    }
                    let snapshot = capability!(Snapshot);
                    let clone = capability!(Clone);
                    let migrate = capability!(Migrate);
                    let guest_access = capability!(GuestAccess);
                    ::std::result::Result::Ok($crate::ProviderHandle::new(
                        $name.to_owned(),
                        provider,
                        snapshot,
                        clone,
                        migrate,
                        guest_access,
                    ))
                },
            }
        }
    };
}

// Collect all registered providers at compile time
inventory::collect!(ProviderMetadata);

/// Get provider metadata by name.
pub fn get_provider_metadata(name: &str) -> Option<&'static ProviderMetadata> {
    inventory::iter::<ProviderMetadata>().find(|p| p.name == name)
}

/// List all registered provider names.
pub fn list_providers() -> Vec<&'static str> {
    inventory::iter::<ProviderMetadata>()
        .map(|p| p.name)
        .collect()
}

/// Create a provider handle by name with configuration.
///
/// This looks up the provider in the registry and calls its create function
/// with the provider-specific configuration.
///
/// # Errors
///
/// Fails if no provider named `name` is registered, or if the provider's
/// factory rejects `config`.
pub fn create_provider(
    name: &str,
    config: &TomlValue,
) -> Result<ProviderHandle, Box<dyn std::error::Error + Send + Sync>> {
    let metadata = get_provider_metadata(name).ok_or_else(|| {
        format!(
            "Provider '{}' not found. Available providers: {:?}",
            name,
            list_providers()
        )
    })?;

    (metadata.create)(config)
}
