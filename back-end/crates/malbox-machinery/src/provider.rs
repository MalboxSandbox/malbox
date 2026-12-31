//! Providers register themselves at compile time using the `inventory` crate.
//! The registry provides a way to look up providers by name and access their
//! capabilities.

use crate::provider::capabilities::{
    Allocate, Clone, GuestAccess, Introspection, Migrate, NetworkControl, PacketCapture, Snapshot,
};
use std::sync::Arc;

pub mod capabilities;
pub mod config;

// Re-export toml::Value so providers don't need to depend on toml directly
pub use toml::Value as TomlValue;

/// A provider and the capabilities advertised by [`crate::register_provider!`].
pub struct ProviderHandle {
    name: &'static str,
    allocate: Arc<dyn Allocate>,
    capabilities: ProviderCapabilities,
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
    #[doc(hidden)]
    pub fn __from_registration(
        name: &'static str,
        allocate: Arc<dyn Allocate>,
        capabilities: ProviderCapabilities,
    ) -> Self {
        Self {
            name,
            allocate,
            capabilities,
        }
    }

    /// Get the provider name.
    pub fn name(&self) -> &str {
        self.name
    }

    /// Get the Allocate capability.
    ///
    /// This is always available since all providers must implement Allocate.
    pub fn allocate(&self) -> Arc<dyn Allocate> {
        Arc::clone(&self.allocate)
    }
}

// Keep storage, discovery and the downstream registration rules in the same order.
macro_rules! define_provider_capabilities {
    ($(($trait:ident, $field:ident, $name:literal)),+ $(,)?) => {
        #[doc(hidden)]
        #[derive(Default)]
        pub struct ProviderCapabilities {
            $(pub $field: Option<Arc<dyn $trait>>),+
        }

        impl std::fmt::Debug for ProviderCapabilities {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("ProviderCapabilities")
                    $(.field($name, &self.$field.is_some()))+
                    .finish()
            }
        }

        impl ProviderHandle {
            $(
                #[doc = concat!("Get the [`", stringify!($trait), "`] capability if advertised.")]
                pub fn $field(&self) -> Option<Arc<dyn $trait>> {
                    self.capabilities.$field.clone()
                }
            )+

            /// Check for an advertised capability by its exact name.
            pub fn has_capability(&self, capability: &str) -> bool {
                match capability {
                    "allocate" => true,
                    $($name => self.capabilities.$field.is_some(),)+
                    _ => false,
                }
            }

            /// List advertised capabilities in canonical order, starting with `allocate`.
            pub fn list_capabilities(&self) -> Vec<&'static str> {
                let mut caps = Vec::with_capacity(["allocate", $($name),+].len());
                caps.push("allocate");
                $(
                    if self.capabilities.$field.is_some() {
                        caps.push($name);
                    }
                )+
                caps
            }
        }

        #[doc(hidden)]
        #[macro_export]
        macro_rules! __provider_capability {
            $(
                (@distinct $trait $trait) => {
                    $crate::register_provider!(@duplicate $trait);
                };
                (@add $trait, $caps:ident, $provider:ident) => {
                    $crate::provider::ProviderCapabilities {
                        $field: ::std::option::Option::Some(
                            ::std::sync::Arc::clone(&$provider) as ::std::sync::Arc<dyn $crate::$trait>
                        ),
                        ..$caps
                    }
                };
            )+
            (@distinct $a:ident $b:ident) => {};
            (@add $unknown:ident, $caps:ident, $provider:ident) => {{
                $crate::register_provider!(@unsupported $unknown);
                $caps
            }};
        }
    };
}

define_provider_capabilities!(
    (Snapshot, snapshot, "snapshot"),
    (Clone, clone_capability, "clone"),
    (Migrate, migrate, "migrate"),
    (GuestAccess, guest_access, "guest_access"),
    (Introspection, introspection, "introspection"),
    (PacketCapture, packet_capture, "packet_capture"),
    (NetworkControl, network_control, "network_control"),
);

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
/// Every provider implements [`Allocate`]. List optional traits from [`capabilities`]
/// by name. The factory preserves constructor errors.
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
    (@unsupported $cap:ident) => {
        compile_error!(concat!("unsupported provider capability: ", stringify!($cap)));
    };
    (@unique [$($seen:ident)*]) => {};
    (@unique [$($seen:ident)*] $cap:ident $($rest:ident)*) => {
        $($crate::__provider_capability!(@distinct $seen $cap);)*
        $crate::register_provider!(@unique [$($seen)* $cap] $($rest)*);
    };
    (@duplicate $cap:ident) => {
        compile_error!(concat!("duplicate provider capability: ", stringify!($cap)));
    };
    ($ty:ty, name = $name:literal, capabilities = [$($cap:ident),* $(,)?] $(,)?) => {
        const _: &str = $name;
        $crate::register_provider!(@unique [] $($cap)*);
        $crate::__submit_provider! {
            $crate::ProviderMetadata {
                name: $name,
                create: |config| {
                    let provider = ::std::sync::Arc::new(<$ty>::new(config)?);
                    let caps = $crate::provider::ProviderCapabilities::default();
                    $(let caps = $crate::__provider_capability!(@add $cap, caps, provider);)*
                    ::std::result::Result::Ok($crate::ProviderHandle::__from_registration(
                        $name, provider, caps,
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
