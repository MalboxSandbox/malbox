//! Code generated from the plugin's `plugin.toml`, read at macro expansion
//! time: plugin metadata and the guest runtime configuration.

use proc_macro2::TokenStream;
use quote::quote;

/// The plugin's `PluginMeta`, as an expression.
///
/// `plugin.toml` is the single source of plugin identity (`name`,
/// `version`, `description`, `authors`) and of `state` / `execution` from
/// `[runtime]`.
pub(crate) fn meta(manifest: &malbox_plugin_manifest::PluginManifest) -> TokenStream {
    use malbox_plugin_manifest::{ExecutionContextConfig, PluginStateConfig};
    let state = match manifest.runtime.state {
        PluginStateConfig::Persistent => quote! { Persistent },
        PluginStateConfig::Ephemeral => quote! { Ephemeral },
        PluginStateConfig::Scoped => quote! { Scoped },
    };
    let execution = match manifest.runtime.execution {
        ExecutionContextConfig::Exclusive => quote! { Exclusive },
        ExecutionContextConfig::Sequential => quote! { Sequential },
        ExecutionContextConfig::Parallel => quote! { Parallel },
        ExecutionContextConfig::Unrestricted => quote! { Unrestricted },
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
    quote! {
        ::malbox_plugin_sdk::meta::PluginMeta::new(#name, #version)
            .with_authors(#authors)
            .with_state(::malbox_plugin_sdk::meta::PluginState::#state)
            .with_execution(::malbox_plugin_sdk::meta::ExecutionContext::#execution)
            #description
    }
}

/// Parse and validate `plugin.toml` at macro expansion time.
///
/// Returns the manifest and the path it was read from.
pub(crate) fn read_manifest(
    input: &syn::Type,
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
pub(crate) fn check_declared_api(
    manifest: &malbox_plugin_manifest::PluginManifest,
    input: &syn::Type,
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

/// The resolved runtime configuration of a guest plugin, as a
/// `GuestRuntimeConfig` expression.
pub(crate) fn runtime_config(
    manifest: &malbox_plugin_manifest::PluginManifest,
    input: &syn::Type,
) -> syn::Result<TokenStream> {
    let resolved = malbox_plugin_manifest::ResolvedRuntimeConfig::from_raw(&manifest.runtime);
    resolved.validate().map_err(|e| {
        syn::Error::new_spanned(input, format!("invalid [runtime] in plugin.toml: {e}"))
    })?;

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
            ::malbox_plugin_sdk::runtime::guest::AutoCollectRuleRuntime {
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
            ::malbox_plugin_sdk::runtime::guest::GuestRuntimeConfig {
                stash_threshold_bytes: #stash_threshold,
                stash_ttl_secs: #stash_ttl,
                log_filter: #log_filter,
                analysis_timeout: #analysis_timeout,
                auto_collect_artifacts: ::malbox_plugin_sdk::runtime::guest::AutoCollectRuntimeConfig {
                    enabled: #ac_art_enabled,
                    include: &[#(#ac_art_include),*],
                    exclude: &[#(#ac_art_exclude),*],
                    max_file_size: #ac_art_max,
                    rules: &[#(#ac_art_rules),*],
                },
                auto_collect_external_logs: ::malbox_plugin_sdk::runtime::guest::AutoCollectRuntimeConfig {
                    enabled: #ac_ext_enabled,
                    include: &[#(#ac_ext_include),*],
                    exclude: &[#(#ac_ext_exclude),*],
                    max_file_size: #ac_ext_max,
                    rules: &[],
                },
            }
    })
}
