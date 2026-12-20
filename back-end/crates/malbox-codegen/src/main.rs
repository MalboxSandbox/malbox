//! `malbox-codegen`: emits compile-time plugin metadata and runtime-config headers for native
//! plugins from `plugin.toml`, and the C++ and Python catalogues of the plugin contract.
#![expect(
    clippy::print_stderr,
    reason = "CLI reports fatal errors to the user on stderr"
)]

mod catalogue;

use clap::{Parser, ValueEnum};
use malbox_plugin_core::api::PLUGIN_API;
use malbox_plugin_core::manifest::{
    PluginInfo, PluginManifest, ResolvedAutoCollectRule, ResolvedRuntimeConfig,
    parse_manifest_unchecked,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Lang {
    /// A plugin's C++ metadata and runtime-config header (needs `--manifest`).
    Cpp,
    /// The C++ SDK's `malbox/catalogue.hpp`.
    CppCatalogue,
    /// The Python SDK's `_catalogue.pyi` stub.
    PythonCatalogue,
}

#[derive(Parser)]
#[command(
    version,
    about = "Emit plugin metadata headers from plugin.toml and the SDK contract catalogues"
)]
struct Cli {
    /// The plugin's `plugin.toml`; only for `--lang cpp`.
    #[arg(long, required_if_eq("lang", "cpp"))]
    manifest: Option<PathBuf>,
    #[arg(long)]
    lang: Lang,
    #[arg(long)]
    output: PathBuf,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::from(0),
        Err(e) => {
            eprintln!("malbox-codegen: {e}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: &Cli) -> Result<(), String> {
    let output = match (cli.lang, &cli.manifest) {
        (Lang::Cpp, Some(path)) => plugin_header(path)?,
        (Lang::Cpp, None) => return Err("--lang cpp needs --manifest".to_owned()),
        (Lang::CppCatalogue | Lang::PythonCatalogue, Some(_)) => {
            return Err("--manifest is only accepted with --lang cpp".to_owned());
        }
        (Lang::CppCatalogue, None) => catalogue::cpp()?,
        (Lang::PythonCatalogue, None) => catalogue::python()?,
    };
    if let Some(parent) = cli.output.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    std::fs::write(&cli.output, output)
        .map_err(|e| format!("failed to write {}: {e}", cli.output.display()))?;
    Ok(())
}

/// The C++ header of the plugin whose manifest is at `path`.
fn plugin_header(path: &Path) -> Result<String, String> {
    let manifest = parse_manifest_unchecked(path).map_err(|e| e.to_string())?;
    check_declared_api(&manifest, path)?;
    let resolved = ResolvedRuntimeConfig::from_raw(&manifest.runtime);
    resolved
        .validate()
        .map_err(|e| format!("invalid [runtime] in {}: {e}", path.display()))?;
    Ok(emit_cpp(&manifest, &resolved))
}

/// Reject a `[plugin] api` that differs from the API this SDK implements,
/// matching the Rust `#[malbox::handlers]` macro. This also
/// covers the manifest-level supported-range check, since a C++ build only
/// links the SDK version it was generated for.
fn check_declared_api(manifest: &PluginManifest, path: &Path) -> Result<(), String> {
    match manifest.mismatched_build_api() {
        Some(declared) => Err(format!(
            "{} declares api = \"{declared}\" but this malbox SDK implements plugin API \
             {PLUGIN_API}; set `api = \"{PLUGIN_API}\"` or remove the line",
            path.display()
        )),
        None => Ok(()),
    }
}

/// `malbox::generated::plugin_meta`: the plugin's identity (`[plugin]`) and
/// lifecycle (`[runtime]`), so plugin.toml is its single source.
fn emit_cpp_meta(manifest: &PluginManifest) -> String {
    let info = &manifest.plugin;
    let PluginInfo {
        name,
        version,
        description,
        ..
    } = info;
    let state = manifest.runtime.state.variant_name();
    let execution = manifest.runtime.execution.variant_name();

    format!(
        "inline const ::malbox::PluginMeta plugin_meta{{\n\
         \x20   .name        = {name:?},\n\
         \x20   .version     = {version:?},\n\
         \x20   .description = {description:?},\n\
         \x20   .authors     = {authors:?},\n\
         \x20   .state       = ::malbox::PluginState::{state},\n\
         \x20   .execution   = ::malbox::ExecutionContext::{execution},\n\
         }};\n",
        description = description.as_deref().unwrap_or_default(),
        authors = info.authors.join(", "),
    )
}

/// The C++ header: `malbox::generated::plugin_meta` and
/// `malbox::generated::runtime_config`.
fn emit_cpp(manifest: &PluginManifest, r: &ResolvedRuntimeConfig) -> String {
    let plugin_meta = emit_cpp_meta(manifest);
    let ac_art_include = format_cpp_vector(&r.auto_collect_artifacts.include);
    let ac_art_exclude = format_cpp_vector(&r.auto_collect_artifacts.exclude);
    let ac_ext_include = format_cpp_vector(&r.auto_collect_external_logs.include);
    let ac_ext_exclude = format_cpp_vector(&r.auto_collect_external_logs.exclude);
    let ac_art_rules = format_cpp_rules(&r.auto_collect_artifacts.rules);
    let ac_ext_rules = format_cpp_rules(&r.auto_collect_external_logs.rules);

    format!(
        "// AUTO-GENERATED from plugin.toml by malbox-codegen - do not edit by hand.\n\
         #pragma once\n\
         #include <cstddef>\n\
         #include <cstdint>\n\
         #include <malbox/runtime.hpp>\n\
         \n\
         namespace malbox::generated {{\n\
         \n\
         {plugin_meta}\
         \n\
         inline const ::malbox::RuntimeConfig runtime_config{{\n\
         \x20   .stash_threshold_bytes  = {threshold},\n\
         \x20   .stash_ttl_secs         = {ttl},\n\
         \x20   .log_filter             = {log_filter:?},\n\
         \x20   .analysis_timeout       = {analysis_timeout},\n\
         \x20   .auto_collect_artifacts = {{\n\
         \x20       .enabled       = {ac_art_enabled},\n\
         \x20       .include       = {ac_art_include},\n\
         \x20       .exclude       = {ac_art_exclude},\n\
         \x20       .max_file_size = {ac_art_max},\n\
         \x20       .rules         = {ac_art_rules},\n\
         \x20   }},\n\
         \x20   .auto_collect_external_logs = {{\n\
         \x20       .enabled       = {ac_ext_enabled},\n\
         \x20       .include       = {ac_ext_include},\n\
         \x20       .exclude       = {ac_ext_exclude},\n\
         \x20       .max_file_size = {ac_ext_max},\n\
         \x20       .rules         = {ac_ext_rules},\n\
         \x20   }},\n\
         }};\n\
         }} // namespace malbox::generated\n",
        threshold = r.stash_threshold_bytes,
        ttl = r.stash_ttl_secs,
        log_filter = r.log_filter,
        analysis_timeout = r.analysis_timeout,
        ac_art_enabled = r.auto_collect_artifacts.enabled,
        ac_art_max = r.auto_collect_artifacts.max_file_size,
        ac_ext_enabled = r.auto_collect_external_logs.enabled,
        ac_ext_max = r.auto_collect_external_logs.max_file_size,
    )
}

fn format_cpp_vector(patterns: &[String]) -> String {
    if patterns.is_empty() {
        return "{}".to_string();
    }
    let items: Vec<String> = patterns.iter().map(|p| format!("{p:?}")).collect();
    format!("{{{}}}", items.join(", "))
}

fn format_cpp_rules(rules: &[ResolvedAutoCollectRule]) -> String {
    if rules.is_empty() {
        return "{}".to_string();
    }
    let items: Vec<String> = rules
        .iter()
        .map(|rule| {
            format!(
                "{{.include = {}, .exclude = {}, .relation = ::malbox::ArtifactRelation::{}, .analyze = {}}}",
                format_cpp_vector(&rule.include),
                format_cpp_vector(&rule.exclude),
                catalogue::pascal(rule.relation.as_str()),
                i32::from(rule.analyze),
            )
        })
        .collect();
    format!("{{{}}}", items.join(", "))
}
