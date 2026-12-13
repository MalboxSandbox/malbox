//! Procedural macros for the Malbox plugin framework.
//!
//! This crate provides attribute macros that plugin authors use to declare
//! plugins and wire up handler methods. It is not intended to be used
//! directly — import it via [`malbox_plugin_sdk`] instead:
//!
//! ```ignore
//! extern crate malbox_plugin_sdk as malbox;
//! ```
//!
//! See the [`malbox_plugin_sdk`] crate documentation for a full usage guide.

mod handlers_impl;
mod manifest_codegen;
mod metadata;

use proc_macro::TokenStream;

/// Applied to the `impl` block of a plugin type: scans it for handler
/// methods and generates the plugin trait impls and `fn main`.
///
/// Host or guest comes from `plugin.toml`'s `[plugin] type`, and the matching
/// `malbox-plugin-sdk` feature (`host` / `guest`) must be enabled. The plugin
/// type must implement `Default`, and `plugin.toml` must sit at the crate root.
///
/// Markers (each at most once, except `on_event`):
///
/// | Marker | Signature | Kind |
/// |---|---|---|
/// | `on_start` | `(&self)` or `(&self, cfg: T)` | both |
/// | `on_stop` | `(&self)` | both |
/// | `health_check` | `(&self) -> HealthStatus` | both |
/// | `analyze_artifact` | `(&self, ctx: &Context) -> Result<()>` | host |
/// | `run_detonation` | `(&self, ctx: &Context, d: &Detonation<'_>) -> Result<()>` | host |
/// | `create_process` | `(&self, ctx: &Context, spec: &LaunchSpec)` (host) or `(&self, ctx: &Context, launch: &PreparedLaunch)` (guest) `-> Result<LaunchOutcome>` | both |
/// | `resume_process` | `(&self, ctx: &Context, pid: u32) -> Result<()>` | both |
/// | `on_event(Variant)` | `(&self)`, `(&self, ctx: &Context)` or `(&self, ctx: &Context, payload)` | both |
///
/// # Example
/// ```ignore
/// #[derive(Default)]
/// struct MyPlugin;
///
/// #[malbox::handlers]
/// impl MyPlugin {
///     #[malbox::analyze_artifact]
///     fn analyze(&self, ctx: &Context) -> Result<()> {
///         Ok(())
///     }
///
///     #[malbox::on_event(SampleCreated)]
///     fn attach(&self, ctx: &Context, sample: &SampleProcess) -> Result<()> {
///         Ok(())
///     }
/// }
/// ```
#[proc_macro_attribute]
pub fn handlers(_attr: TokenStream, item: TokenStream) -> TokenStream {
    handlers_impl::expand_handlers(&item.into()).into()
}

/// Marks a method as the startup handler (used inside `#[malbox::handlers]`).
#[proc_macro_attribute]
pub fn on_start(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

/// Marks a method as the shutdown handler (used inside `#[malbox::handlers]`).
#[proc_macro_attribute]
pub fn on_stop(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

/// Marks a method as a handler of one event variant (used inside
/// `#[malbox::handlers]`): `#[malbox::on_event(SampleCreated)]`. `Custom`
/// accepts `kind = "..."` and `source = "..."` filters.
#[proc_macro_attribute]
pub fn on_event(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

/// Marks a method as a custom health check handler (used inside `#[malbox::handlers]`).
#[proc_macro_attribute]
pub fn health_check(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

/// Marks a method as the host `AnalyzeArtifact` job (used inside
/// `#[malbox::handlers]`).
#[proc_macro_attribute]
pub fn analyze_artifact(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

/// Marks a method as the host `RunDetonation` job (used inside
/// `#[malbox::handlers]`).
#[proc_macro_attribute]
pub fn run_detonation(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

/// Marks a method as the `CreateProcess` job's creation half (used inside
/// `#[malbox::handlers]`).
#[proc_macro_attribute]
pub fn create_process(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

/// Marks a method as the `CreateProcess` job's resume half (used inside
/// `#[malbox::handlers]`).
#[proc_macro_attribute]
pub fn resume_process(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}
