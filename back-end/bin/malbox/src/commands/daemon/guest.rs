use crate::commands::Command;
use crate::utils::install_renderer::InstallRenderer;
use clap::{Args, Parser, Subcommand, ValueEnum};
use malbox_build_preset::{PresetStore, VariantStore};
use malbox_cli_common::context::Context;
use malbox_cli_common::error::{CliError, Result};
use malbox_cli_common::utils::format::{self, Table};
use malbox_config::GuestConfig;
use malbox_guest::build::{PresetStore, VariantStore};
use malbox_guest::profile::{GuestPlatform, ProfileStore};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    about = "Guest profiles and build presets",
    after_help = "Examples:\n  \
                  malbox daemon guest profile default --platform windows --plugins scanner\n  \
                  malbox daemon guest build --source ./my-agent --build-preset hardened --count 4\n  \
                  malbox daemon guest build yara-scanner --build-preset hardened\n  \
                  malbox daemon guest validate ./my-agent.exe --build-preset hardened\n  \
                  malbox daemon guest variants my-agent"
)]
pub(crate) struct GuestCommand {
    #[command(subcommand)]
    command: GuestCommands,
}

#[derive(Subcommand)]
enum GuestCommands {
    /// Preview a guest profile: one snapshot instance and one detonation instance
    Profile(ProfileArgs),
    /// Build variants of a guest plugin with a build preset into the variant store
    Build(BuildArgs),
    /// Check a guest binary for leaks with a build preset's binary validation
    /// (exits 1 on findings)
    Validate(ValidateArgs),
    /// List the variant store
    Variants(VariantsArgs),
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("from").required(true).args(["plugin", "source"])))]
struct BuildArgs {
    /// Installed guest plugin to build from its recorded source commit
    plugin: Option<String>,
    /// Guest plugin source directory (with plugin.toml)
    #[arg(long)]
    source: Option<PathBuf>,
    /// Build preset [default: `[guest] default_build_preset`]
    #[arg(long)]
    build_preset: Option<String>,
    /// Platform to build for; repeatable [default: the plugin's `[build] platforms`]
    #[arg(long, value_parser = ["windows-x64", "linux-x64"])]
    platform: Vec<String>,
    /// Variants per platform
    #[arg(long, default_value_t = 4)]
    count: u32,
}

#[derive(Args)]
struct ValidateArgs {
    /// Binary to check
    file: PathBuf,
    /// Build preset whose `[validate]` and cargo profile apply
    /// [default: `[guest] default_build_preset`]
    #[arg(long)]
    build_preset: Option<String>,
}

#[derive(Args)]
struct VariantsArgs {
    /// Only this plugin's variants
    plugin: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum PlatformArg {
    Windows,
    Linux,
}

impl From<PlatformArg> for GuestPlatform {
    fn from(platform: PlatformArg) -> Self {
        match platform {
            PlatformArg::Windows => Self::Windows,
            PlatformArg::Linux => Self::Linux,
        }
    }
}

#[derive(Args)]
struct ProfileArgs {
    /// Guest profile template name
    name: String,
    /// Guest platform to resolve for
    #[arg(long, value_enum, default_value = "windows")]
    platform: PlatformArg,
    /// Machine name (its DNS label is `{machine_label}`)
    #[arg(long, default_value = "machine")]
    machine: String,
    /// Guest plugins to place in the snapshot
    #[arg(long, num_args = 1.., default_values_t = ["plugin".to_string()])]
    plugins: Vec<String>,
}

impl Command for GuestCommand {
    async fn execute(self, _ctx: &Context) -> Result<()> {
        match self.command {
            GuestCommands::Profile(args) => preview_profile(args).await,
            GuestCommands::Build(args) => build(args).await,
            GuestCommands::Validate(args) => validate(args).await,
            GuestCommands::Variants(args) => variants(args).await,
        }
    }
}

/// `[guest]` of the daemon config, or its defaults when there is none.
pub(crate) async fn load_guest_config() -> Result<GuestConfig> {
    match malbox_config::load_config().await {
        Ok(config) => Ok(config.guest.clone()),
        Err(malbox_config::ConfigError::NotFound) => Ok(GuestConfig::default()),
        Err(e) => Err(e.into()),
    }
}

fn random_seed() -> Result<u64> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|e| CliError::CommandFailed(format!("no randomness: {e}")))?;
    Ok(u64::from_le_bytes(bytes))
}

/// Stand-in for an agent's `GetFolders` answer.
fn example_folders(platform: GuestPlatform, sample_dir: &str) -> BTreeMap<String, String> {
    let folders: [(&str, &str); 7] = match platform {
        GuestPlatform::Linux => [
            ("temp", "/tmp"),
            ("home", "/home/u"),
            ("downloads", "/home/u/Downloads"),
            ("desktop", "/home/u/Desktop"),
            ("appdata", "/home/u/.config"),
            ("localappdata", "/home/u/.local/share"),
            ("programdata", "/var/lib"),
        ],
        _ => [
            ("temp", "C:\\Users\\u\\AppData\\Local\\Temp"),
            ("home", "C:\\Users\\u"),
            ("downloads", "C:\\Users\\u\\Downloads"),
            ("desktop", "C:\\Users\\u\\Desktop"),
            ("appdata", "C:\\Users\\u\\AppData\\Roaming"),
            ("localappdata", "C:\\Users\\u\\AppData\\Local"),
            ("programdata", "C:\\ProgramData"),
        ],
    };
    folders
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .chain([("sample_dir".to_string(), sample_dir.to_string())])
        .collect()
}

async fn preview_profile(args: ProfileArgs) -> Result<()> {
    let guest = load_guest_config().await?;
    let failed = |e: malbox_guest::profile::ProfileError| CliError::CommandFailed(e.to_string());
    let platform = GuestPlatform::from(args.platform);
    let template = ProfileStore::new(guest.profiles_dir)
        .load(&args.name)
        .map_err(failed)?;
    let mut profile = template
        .instantiate(
            platform,
            &malbox_guest::pki::dns_label(&args.machine),
            random_seed()?,
        )
        .map_err(failed)?;
    profile.add_plugins(&args.plugins).map_err(failed)?;
    let original = match platform {
        GuestPlatform::Windows => "sample.exe",
        _ => "sample",
    };
    let folders = example_folders(platform, &profile.dirs.sample);
    let task = profile
        .task(random_seed()?, original, &folders)
        .map_err(failed)?;
    println!("{}", serde_json::to_string_pretty(&profile)?);
    println!("{}", serde_json::to_string_pretty(&task)?);
    Ok(())
}

fn preset_error(e: &malbox_guest::build::PresetError) -> CliError {
    CliError::CommandFailed(e.to_string())
}

/// Check the sources of the installed plugin `name` out into `dest`, at the
/// commit its lockfile entry records; returns the plugin's source directory.
async fn installed_plugin_source(
    name: &str,
    dest: &std::path::Path,
    renderer: &InstallRenderer,
) -> Result<PathBuf> {
    use crate::commands::daemon::plugin::{failed, load_plugin_config};
    use malbox_plugin_registry::lockfile::Lockfile;
    use malbox_plugin_registry::resolve::SourceRef;

    let plugins = load_plugin_config().await?;
    let lockfile = Lockfile::load(&Lockfile::lockfile_path(&plugins.directory)).map_err(failed)?;
    let locked = lockfile.plugins.get(name).ok_or_else(|| {
        CliError::CommandFailed(format!("plugin '{name}' is not installed or not tracked"))
    })?;
    let commit = locked
        .commit
        .as_ref()
        .filter(|commit| !commit.is_empty() && !locked.repository.is_empty())
        .ok_or_else(|| {
            CliError::CommandFailed(format!(
                "{name} has no recorded source commit; pass --source <dir>"
            ))
        })?;
    malbox_plugin_registry::source::checkout(
        &format!("https://github.com/{}.git", locked.repository),
        &SourceRef::Commit(commit.clone()),
        dest,
        name,
        renderer,
    )
    .await
    .map_err(failed)?;
    Ok(match &locked.subdir {
        Some(subdir) => dest.join(subdir),
        None => dest.to_path_buf(),
    })
}

async fn build(args: BuildArgs) -> Result<()> {
    let guest = load_guest_config().await?;
    let presets = PresetStore::new(&guest.build_presets_dir);
    let name = args.build_preset.unwrap_or(guest.default_build_preset);
    let preset = presets.load(&name).map_err(|e| preset_error(&e))?;
    let store = VariantStore::new(&guest.variants_dir);
    let what = match (&args.plugin, &args.source) {
        (Some(plugin), _) => plugin.clone(),
        (None, Some(source)) => source.display().to_string(),
        (None, None) => String::new(),
    };
    let renderer = InstallRenderer::new(format!(
        "\u{27d0} Building guest variants of {what} with build preset {name}"
    ));
    // Keeps the checkout of an installed plugin's sources for the build.
    let checkout;
    let source = match (args.source, &args.plugin) {
        (Some(source), _) => source,
        (None, Some(plugin)) => {
            checkout = tempfile::tempdir()?;
            installed_plugin_source(plugin, checkout.path(), &renderer).await?
        }
        (None, None) => {
            return Err(CliError::CommandFailed(
                "name an installed plugin or pass --source <dir>".into(),
            ));
        }
    };
    let variants = malbox_plugin_registry::variants::build_variants(
        &source,
        &preset,
        presets.dir(),
        &args.platform,
        args.count,
        &store,
        &renderer,
    )
    .await
    .map_err(crate::commands::daemon::plugin::failed)?;
    renderer.finish_line(&format!(
        "{} variants stored in {}",
        variants.len(),
        store.dir().display()
    ));
    let mut table = Table::new(&["ID", "PLATFORM", "BUILD PRESET", "SHA256"]);
    for v in &variants {
        table.add_row(vec![
            v.id().to_string(),
            v.meta.platform.clone(),
            v.meta.build_preset.clone(),
            v.meta.sha256.clone(),
        ]);
    }
    table.print();
    Ok(())
}

async fn validate(args: ValidateArgs) -> Result<()> {
    let guest = load_guest_config().await?;
    let name = args.build_preset.unwrap_or(guest.default_build_preset);
    let preset = PresetStore::new(&guest.build_presets_dir)
        .load(&name)
        .map_err(|e| preset_error(&e))?;
    let bytes = std::fs::read(&args.file)?;
    let deny = malbox_plugin_registry::variants::deny_list(&preset, None).await;
    let findings = malbox_guest::build::validate(&bytes, &deny, preset.strips_symbols());
    if findings.is_empty() {
        println!("{}: no findings (build preset {name})", args.file.display());
        return Ok(());
    }
    for finding in &findings {
        println!("{finding}");
    }
    Err(CliError::CommandFailed(format!(
        "{}: {} findings (build preset {name})",
        args.file.display(),
        findings.len()
    )))
}

async fn variants(args: VariantsArgs) -> Result<()> {
    let guest = load_guest_config().await?;
    let variants = VariantStore::new(&guest.variants_dir).all(args.plugin.as_deref());
    if variants.is_empty() {
        format::empty_with_hint(
            "No guest variants found.",
            "Run 'malbox daemon guest build' to build some.",
        );
        return Ok(());
    }
    let mut table = Table::new(&[
        "PLUGIN",
        "VERSION",
        "PLATFORM",
        "BUILD PRESET",
        "KIND",
        "ID",
        "BUILT",
    ]);
    for v in &variants {
        let kind = match v.meta.kind {
            malbox_guest::build::VariantKind::Agent => "agent",
            _ => "helper",
        };
        table.add_row(vec![
            v.meta.plugin.clone(),
            v.meta.plugin_version.clone(),
            v.meta.platform.clone(),
            v.meta.build_preset.clone(),
            kind.to_string(),
            v.id().to_string(),
            v.meta.built_at.clone(),
        ]);
    }
    table.print();
    format::total(variants.len(), "variant");
    Ok(())
}
