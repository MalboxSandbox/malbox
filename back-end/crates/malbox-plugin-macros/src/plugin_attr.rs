use crate::codegen;
use crate::metadata::PluginKind;
use proc_macro2::TokenStream;
use quote::quote;
use syn::{self, ItemStruct};

/// Expand `#[host_plugin]` or `#[guest_plugin]` on a struct.
///
/// Parses and validates `plugin.toml` at macro expansion time; it is the
/// single source of plugin identity (`name`, `version`, `description`,
/// `authors`) and of `state` / `execution` from `[runtime]`. A declared
/// `[plugin] api` must equal the SDK's plugin API. Generates a
/// `__malbox_meta()` fn, a `Default` impl (for non-unit structs), and a
/// `fn main()` that bootstraps the appropriate runtime.
pub(crate) fn expand_plugin(item: TokenStream, kind: PluginKind) -> syn::Result<TokenStream> {
    let input: ItemStruct = syn::parse2(item)?;

    let (manifest, toml_path) = read_manifest(&input)?;
    // rustc does not track files a proc macro reads; `include_bytes!` makes
    // edits to plugin.toml rebuild the crate.
    let toml_path_lit = toml_path.to_string_lossy().into_owned();
    check_declared_api(&manifest, &input)?;

    let struct_name = &input.ident;

    let state = match manifest.runtime.state {
        malbox_plugin_manifest::PluginStateConfig::Persistent => {
            quote! { malbox_plugin_sdk::meta::PluginState::Persistent }
        }
        malbox_plugin_manifest::PluginStateConfig::Ephemeral => {
            quote! { malbox_plugin_sdk::meta::PluginState::Ephemeral }
        }
        malbox_plugin_manifest::PluginStateConfig::Scoped => {
            quote! { malbox_plugin_sdk::meta::PluginState::Scoped }
        }
    };

    let execution = match manifest.runtime.execution {
        malbox_plugin_manifest::ExecutionContextConfig::Exclusive => {
            quote! { malbox_plugin_sdk::meta::ExecutionContext::Exclusive }
        }
        malbox_plugin_manifest::ExecutionContextConfig::Sequential => {
            quote! { malbox_plugin_sdk::meta::ExecutionContext::Sequential }
        }
        malbox_plugin_manifest::ExecutionContextConfig::Parallel => {
            quote! { malbox_plugin_sdk::meta::ExecutionContext::Parallel }
        }
        malbox_plugin_manifest::ExecutionContextConfig::Unrestricted => {
            quote! { malbox_plugin_sdk::meta::ExecutionContext::Unrestricted }
        }
    };

    let default_impl = generate_default_impl(struct_name, &input.fields);
    let main_fn = codegen::generate_main(struct_name, kind, &input.fields);

    // Runtime-config codegen (guest plugins only - host uses a fixed default).
    let runtime_const = match kind {
        PluginKind::Guest => generate_runtime_const(&manifest, &input)?,
        PluginKind::Host => proc_macro2::TokenStream::new(),
    };

    let info = &manifest.plugin;
    let name = &info.name;
    let version = &info.version;
    let authors = info.authors.join(", ");
    let description = info
        .description
        .as_deref()
        .filter(|d| !d.is_empty())
        .map(|d| quote! { .with_description(#d) });

    Ok(quote! {
        #input

        #default_impl

        impl #struct_name {
            #[doc(hidden)]
            pub fn __malbox_meta() -> malbox_plugin_sdk::meta::PluginMeta {
                malbox_plugin_sdk::meta::PluginMeta::new(#name, #version)
                    .with_authors(#authors)
                    .with_state(#state)
                    .with_execution(#execution)
                    #description
            }

            #runtime_const
        }

        const _: &[u8] = include_bytes!(#toml_path_lit);

        #main_fn
    })
}

/// Parse and validate `plugin.toml` at macro expansion time.
///
/// Returns the manifest and the path it was read from.
fn read_manifest(
    input: &syn::ItemStruct,
) -> syn::Result<(malbox_plugin_manifest::PluginManifest, std::path::PathBuf)> {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").map_err(|_| {
        syn::Error::new_spanned(input, "CARGO_MANIFEST_DIR not set during macro expansion")
    })?;
    let toml_path = std::path::Path::new(&manifest_dir).join("plugin.toml");
    // Unchecked: `check_declared_api` reports a declared API with a message
    // naming the SDK's API, which the strict parser would pre-empt.
    let manifest = malbox_plugin_manifest::parse_manifest_unchecked(&toml_path).map_err(|e| {
        let msg = match e {
            // The Io message already names the path.
            malbox_plugin_manifest::ManifestError::Io { .. } => {
                format!("{e} (plugin.toml must exist at the crate root)")
            }
            _ => format!("{}: {e}", toml_path.display()),
        };
        syn::Error::new_spanned(input, msg)
    })?;
    Ok((manifest, toml_path))
}

/// Reject a `[plugin] api` that differs from the API this SDK implements.
///
/// Compiled plugins may omit it: the SDK embeds the authoritative record in
/// the binary. A declared value that disagrees would make the daemon reject
/// the plugin, so fail the build instead.
fn check_declared_api(
    manifest: &malbox_plugin_manifest::PluginManifest,
    input: &syn::ItemStruct,
) -> syn::Result<()> {
    use malbox_plugin_manifest::api::PLUGIN_API;
    match manifest.plugin.api {
        Some(declared) if declared != PLUGIN_API => Err(syn::Error::new_spanned(
            input,
            format!(
                "plugin.toml declares api = \"{declared}\" but this malbox-plugin-sdk implements \
                 plugin API {PLUGIN_API}; set `api = \"{PLUGIN_API}\"` or remove the line"
            ),
        )),
        _ => Ok(()),
    }
}

/// Emit a `__MALBOX_RUNTIME` associated const containing the resolved runtime
/// configuration. Only called for `#[guest_plugin]`.
fn generate_runtime_const(
    manifest: &malbox_plugin_manifest::PluginManifest,
    input: &syn::ItemStruct,
) -> syn::Result<proc_macro2::TokenStream> {
    let resolved = malbox_plugin_manifest::ResolvedRuntimeConfig::from_raw(&manifest.runtime);
    resolved
        .validate(manifest.plugin.plugin_type)
        .map_err(|e| {
            syn::Error::new_spanned(input, format!("invalid [runtime] in plugin.toml: {e}"))
        })?;

    let port = resolved.port;
    let sample_dir = resolved.sample_dir.to_string_lossy().into_owned();
    let artifact_dir = resolved.artifact_dir.to_string_lossy().into_owned();
    let stash_dir = resolved.stash_dir.to_string_lossy().into_owned();
    let log_dir = resolved.log_dir.to_string_lossy().into_owned();
    let external_log_dir = resolved.external_log_dir.to_string_lossy().into_owned();
    let stash_threshold = resolved.stash_threshold_bytes;
    let stash_ttl = resolved.stash_ttl_secs;
    let log_filter = resolved.log_filter.clone();
    let analysis_timeout = resolved.analysis_timeout;

    let ac_art = &resolved.auto_collect_artifacts;
    let ac_art_enabled = ac_art.enabled;
    let ac_art_include: Vec<&str> = ac_art.include.iter().map(String::as_str).collect();
    let ac_art_exclude: Vec<&str> = ac_art.exclude.iter().map(String::as_str).collect();
    let ac_art_max = ac_art.max_file_size;
    let ac_art_rules = ac_art.rules.iter().map(|r| {
        let include = r.include.iter().map(String::as_str);
        let exclude = r.exclude.iter().map(String::as_str);
        let relation = u8::from(r.relation);
        let analyze = r.analyze;
        quote::quote! {
            malbox_plugin_sdk::runtime::guest::AutoCollectRuleRuntime {
                include: &[#(#include),*],
                exclude: &[#(#exclude),*],
                relation: #relation,
                analyze: #analyze,
            }
        }
    });

    let ac_ext = &resolved.auto_collect_external_logs;
    let ac_ext_enabled = ac_ext.enabled;
    let ac_ext_include: Vec<&str> = ac_ext.include.iter().map(String::as_str).collect();
    let ac_ext_exclude: Vec<&str> = ac_ext.exclude.iter().map(String::as_str).collect();
    let ac_ext_max = ac_ext.max_file_size;

    Ok(quote::quote! {
        #[doc(hidden)]
        pub const __MALBOX_RUNTIME:
            malbox_plugin_sdk::runtime::guest::GuestRuntimeConfig =
            malbox_plugin_sdk::runtime::guest::GuestRuntimeConfig {
                listen_addr: std::net::SocketAddr::V4(
                    std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, #port),
                ),
                sample_dir: #sample_dir,
                artifact_dir: #artifact_dir,
                stash_dir: #stash_dir,
                log_dir: #log_dir,
                external_log_dir: #external_log_dir,
                stash_threshold_bytes: #stash_threshold,
                stash_ttl_secs: #stash_ttl,
                log_filter: #log_filter,
                analysis_timeout: #analysis_timeout,
                auto_collect_artifacts: malbox_plugin_sdk::runtime::guest::AutoCollectRuntimeConfig {
                    enabled: #ac_art_enabled,
                    include: &[#(#ac_art_include),*],
                    exclude: &[#(#ac_art_exclude),*],
                    max_file_size: #ac_art_max,
                    rules: &[#(#ac_art_rules),*],
                },
                auto_collect_external_logs: malbox_plugin_sdk::runtime::guest::AutoCollectRuntimeConfig {
                    enabled: #ac_ext_enabled,
                    include: &[#(#ac_ext_include),*],
                    exclude: &[#(#ac_ext_exclude),*],
                    max_file_size: #ac_ext_max,
                    rules: &[],
                },
            };
    })
}

/// Generate a `Default` impl for non-unit structs so the macro-generated
/// `main()` can construct the plugin without user intervention.
///
/// Unit structs don't need `Default` - they're constructed directly.
fn generate_default_impl(struct_name: &syn::Ident, fields: &syn::Fields) -> TokenStream {
    match fields {
        syn::Fields::Unit => quote! {},
        syn::Fields::Named(named) => {
            let field_defaults = named.named.iter().map(|f| {
                let name = &f.ident;
                quote! { #name: ::std::default::Default::default() }
            });
            quote! {
                impl ::std::default::Default for #struct_name {
                    fn default() -> Self {
                        Self {
                            #(#field_defaults,)*
                        }
                    }
                }
            }
        }
        syn::Fields::Unnamed(unnamed) => {
            let field_defaults = unnamed.unnamed.iter().map(|_| {
                quote! { ::std::default::Default::default() }
            });
            quote! {
                impl ::std::default::Default for #struct_name {
                    fn default() -> Self {
                        Self(#(#field_defaults,)*)
                    }
                }
            }
        }
    }
}
