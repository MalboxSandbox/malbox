//! `malbox-codegen`: emits compile-time plugin metadata and runtime-config headers for native
//! plugins from `plugin.toml`.
#![expect(
    clippy::print_stderr,
    reason = "CLI reports fatal errors to the user on stderr"
)]

use clap::{Parser, ValueEnum};
use malbox_plugin_manifest::{
    ExecutionContextConfig, PluginInfo, PluginManifest, PluginStateConfig, ResolvedAutoCollectRule,
    ResolvedRuntimeConfig, api::PLUGIN_API, parse_manifest_unchecked,
};
use malbox_plugin_transport::artifact::ArtifactRelation;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Clone, ValueEnum)]
enum Lang {
    Cpp,
}

#[derive(Parser)]
#[command(
    version,
    about = "Emit compile-time plugin metadata and runtime-config headers from plugin.toml"
)]
struct Cli {
    #[arg(long)]
    manifest: PathBuf,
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
    let manifest = parse_manifest_unchecked(&cli.manifest).map_err(|e| e.to_string())?;
    check_declared_api(&manifest, &cli.manifest)?;
    let resolved = ResolvedRuntimeConfig::from_raw(&manifest.runtime);
    resolved
        .validate(manifest.plugin.plugin_type)
        .map_err(|e| format!("invalid [runtime] in {}: {e}", cli.manifest.display()))?;

    let output = match cli.lang {
        Lang::Cpp => emit_cpp(&manifest, &resolved),
    };
    if let Some(parent) = cli.output.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    std::fs::write(&cli.output, output)
        .map_err(|e| format!("failed to write {}: {e}", cli.output.display()))?;
    Ok(())
}

/// Reject a `[plugin] api` that differs from the API this SDK implements,
/// matching the Rust `#[host_plugin]`/`#[guest_plugin]` macros. This also
/// covers the manifest-level supported-range check, since a C++ build only
/// links the SDK version it was generated for.
fn check_declared_api(manifest: &PluginManifest, path: &Path) -> Result<(), String> {
    match manifest.plugin.api {
        Some(declared) if declared != PLUGIN_API => Err(format!(
            "{} declares api = \"{declared}\" but this malbox SDK implements plugin API \
             {PLUGIN_API}; set `api = \"{PLUGIN_API}\"` or remove the line",
            path.display()
        )),
        _ => Ok(()),
    }
}

/// `malbox::generated::plugin_meta`: the plugin's identity (`[plugin]`) and
/// lifecycle (`[runtime]`), so plugin.toml is its single source.
fn emit_cpp_meta(manifest: &PluginManifest) -> String {
    let PluginInfo {
        name,
        version,
        description,
        authors,
        ..
    } = &manifest.plugin;
    let state = match manifest.runtime.state {
        PluginStateConfig::Persistent => "Persistent",
        PluginStateConfig::Ephemeral => "Ephemeral",
        PluginStateConfig::Scoped => "Scoped",
    };
    let execution = match manifest.runtime.execution {
        ExecutionContextConfig::Exclusive => "Exclusive",
        ExecutionContextConfig::Sequential => "Sequential",
        ExecutionContextConfig::Parallel => "Parallel",
        ExecutionContextConfig::Unrestricted => "Unrestricted",
    };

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
        authors = authors.join(", "),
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
         \x20   .port                   = {port},\n\
         \x20   .sample_dir             = {sample_dir:?},\n\
         \x20   .artifact_dir           = {artifact_dir:?},\n\
         \x20   .stash_dir              = {stash_dir:?},\n\
         \x20   .log_dir                = {log_dir:?},\n\
         \x20   .external_log_dir       = {external_log_dir:?},\n\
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
        port = r.port,
        sample_dir = r.sample_dir.to_string_lossy(),
        artifact_dir = r.artifact_dir.to_string_lossy(),
        stash_dir = r.stash_dir.to_string_lossy(),
        log_dir = r.log_dir.to_string_lossy(),
        external_log_dir = r.external_log_dir.to_string_lossy(),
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
                cpp_relation_name(rule.relation),
                i32::from(rule.analyze),
            )
        })
        .collect();
    format!("{{{}}}", items.join(", "))
}

/// C++ enumerator name: the capitalised database label (`extracted` -> `Extracted`).
fn cpp_relation_name(relation: ArtifactRelation) -> String {
    let label = relation.as_str();
    let mut chars = label.chars();
    chars.next().map_or_else(String::new, |first| {
        format!("{}{}", first.to_ascii_uppercase(), chars.as_str())
    })
}
