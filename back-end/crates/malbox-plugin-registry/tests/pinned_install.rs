//! End-to-end tests of registry installs from checksum-pinned archives,
//! without network: path registries whose releases point at local archives.

mod common;

use common::{
    commit_all, edit_json, git_source, pack_guest_plugin, pack_script_plugin, path_source,
    release_path, write_plugin, write_registry_info, write_release,
};
use malbox_config::RegistrySourceConfig;
use malbox_installer::progress::NullObserver;
use malbox_plugin_registry::RegistryError;
use malbox_plugin_registry::install::{
    ExistingInstall, InstallOutcome, install_resolved_plugin, resolve_plugin,
};
use malbox_plugin_registry::lockfile::{InstallMethod, InstallSource, Lockfile, PinKind};
use malbox_plugin_registry::registries::{RefreshMode, RegistrySet};
use malbox_plugin_registry::resolve::{
    ApiCheck, InstallContext, InstallStrategy, RequestedStrategy, ResolveContext, ResolveOptions,
    parse_specifier,
};
use malbox_plugin_registry::target::Target;
use malbox_plugin_registry::update::{UpdateOptions, update_plugin};
use serde_json::json;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// A registry directory, an archive directory and a plugins directory.
struct Fixture {
    tmp: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            tmp: TempDir::new().expect("tempdir"),
        };
        write_registry_info(&fixture.registry());
        fixture
    }

    fn registry(&self) -> PathBuf {
        self.tmp.path().join("registry")
    }

    fn dist(&self) -> PathBuf {
        self.tmp.path().join("dist")
    }

    fn plugins_dir(&self) -> PathBuf {
        self.tmp.path().join("plugins")
    }

    /// Publish `version` of the script plugin `name`.
    fn publish(&self, name: &str, version: &str) -> common::Packed {
        write_plugin(&self.registry(), name);
        let packed = pack_script_plugin(&self.dist(), name, version);
        write_release(&self.registry(), name, version, &[&packed]);
        packed
    }

    fn source(&self) -> RegistrySourceConfig {
        path_source("local", &self.registry())
    }

    async fn open(&self, sources: &[RegistrySourceConfig], mode: RefreshMode) -> RegistrySet {
        RegistrySet::open(sources, &self.tmp.path().join("cache"), mode)
            .await
            .expect("registries open")
    }

    fn lockfile(&self) -> Lockfile {
        Lockfile::load(&Lockfile::lockfile_path(&self.plugins_dir())).expect("lockfile loads")
    }
}

fn resolve_ctx(registries: &RegistrySet) -> ResolveContext<'_> {
    ResolveContext {
        registries,
        host: Some(Target::LinuxX64),
        allow_direct: true,
        require_verified: false,
    }
}

/// Resolve `specifier` (prebuilt only) and install it into `plugins_dir`.
async fn install(
    specifier: &str,
    ctx: &ResolveContext<'_>,
    plugins_dir: &Path,
    mirror: Option<&str>,
) -> Result<InstallOutcome, RegistryError> {
    let options = ResolveOptions {
        strategy: RequestedStrategy::PrebuiltOnly,
        ..ResolveOptions::default()
    };
    let resolved = resolve_plugin(&parse_specifier(specifier)?, ctx, options).await?;
    let install_ctx = InstallContext {
        plugins_dir,
        asset_mirror: mirror,
    };
    install_resolved_plugin(
        resolved,
        &install_ctx,
        ExistingInstall::Reject,
        ApiCheck::Enforce,
        &NullObserver,
    )
    .await
}

#[tokio::test]
async fn registry_release_installs_and_is_locked() {
    let fixture = Fixture::new();
    let packed = fixture.publish("py-hello", "0.1.0");
    let registries = fixture
        .open(&[fixture.source()], RefreshMode::Offline)
        .await;
    assert!(registries.warnings.is_empty(), "{:?}", registries.warnings);

    let outcome = install(
        "py-hello",
        &resolve_ctx(&registries),
        &fixture.plugins_dir(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(outcome.version, "0.1.0");
    assert_eq!(outcome.plugin_type, "host");
    assert!(fixture.plugins_dir().join("py-hello/main.py").is_file());

    let written: serde_json::Value = serde_json::from_slice(
        &std::fs::read(Lockfile::lockfile_path(&fixture.plugins_dir())).unwrap(),
    )
    .unwrap();
    assert_eq!(written["schema_version"], 4);
    let lockfile = fixture.lockfile();
    let locked = &lockfile.plugins["py-hello"];
    assert_eq!(locked.source, InstallSource::Registry);
    assert_eq!(locked.install_method, InstallMethod::Prebuilt);
    assert_eq!(locked.pin, PinKind::Release);
    let registry = locked.registry.as_ref().expect("registry is recorded");
    assert_eq!((registry.name.as_str(), &registry.rev), ("local", &None));
    assert_eq!(locked.assets.len(), 1);
    assert_eq!(locked.assets[0].target, Target::Any);
    assert_eq!(locked.assets[0].sha256, packed.sha256);
    assert_eq!(locked.commit.as_deref(), Some("a".repeat(40).as_str()));

    let err = install(
        "py-hello",
        &resolve_ctx(&registries),
        &fixture.plugins_dir(),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RegistryError::AlreadyInstalled(_)), "{err}");
}

#[tokio::test]
async fn checksum_mismatch_installs_nothing() {
    let fixture = Fixture::new();
    let packed = fixture.publish("py-hello", "0.1.0");
    let flipped = if packed.sha256.starts_with('0') {
        "1"
    } else {
        "0"
    };
    edit_json(
        &release_path(&fixture.registry(), "py-hello", "0.1.0"),
        |r| {
            r["assets"][0]["sha256"] = json!(format!("{flipped}{}", &packed.sha256[1..]));
        },
    );
    let registries = fixture
        .open(&[fixture.source()], RefreshMode::Offline)
        .await;

    let err = install(
        "py-hello",
        &resolve_ctx(&registries),
        &fixture.plugins_dir(),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RegistryError::ChecksumMismatch(_)), "{err}");
    assert!(err.to_string().contains(&packed.sha256), "{err}");
    assert!(!fixture.plugins_dir().join("py-hello").exists());
    assert!(fixture.lockfile().plugins.is_empty());

    // A wrong size is caught as well.
    edit_json(
        &release_path(&fixture.registry(), "py-hello", "0.1.0"),
        |r| {
            r["assets"][0]["sha256"] = json!(packed.sha256);
            r["assets"][0]["size"] = json!(packed.size + 1);
        },
    );
    let registries = fixture
        .open(&[fixture.source()], RefreshMode::Offline)
        .await;
    let err = install(
        "py-hello",
        &resolve_ctx(&registries),
        &fixture.plugins_dir(),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RegistryError::ChecksumMismatch(_)), "{err}");
}

#[tokio::test]
async fn yanked_and_unverified_releases_are_refused() {
    let fixture = Fixture::new();
    fixture.publish("py-hello", "0.1.0");
    fixture.publish("py-hello", "0.2.0");
    edit_json(
        &release_path(&fixture.registry(), "py-hello", "0.2.0"),
        |r| {
            r["yanked"] = json!("broken");
        },
    );
    let registries = fixture
        .open(&[fixture.source()], RefreshMode::Offline)
        .await;
    let ctx = resolve_ctx(&registries);
    let resolve = async |specifier: &str, ctx: &ResolveContext<'_>| {
        resolve_plugin(
            &parse_specifier(specifier).unwrap(),
            ctx,
            ResolveOptions::default(),
        )
        .await
    };

    assert_eq!(resolve("py-hello", &ctx).await.unwrap().version, "0.1.0");
    let err = resolve("py-hello@0.2.0", &ctx).await.unwrap_err();
    assert!(
        matches!(&err, RegistryError::Yanked { reason, .. } if reason == "broken"),
        "{err}"
    );
    let err = resolve("py-hello@v0.3.0", &ctx).await.unwrap_err();
    assert!(
        matches!(&err, RegistryError::ReleaseNotFound { version, .. } if version == "0.3.0"),
        "{err}"
    );
    let err = resolve("py-hello@latest", &ctx).await.unwrap_err();
    assert!(matches!(err, RegistryError::InvalidSpecifier(_)), "{err}");

    // Every release has provenance "none".
    let verified = ResolveContext {
        require_verified: true,
        ..ctx
    };
    let err = resolve("py-hello", &verified).await.unwrap_err();
    assert!(
        matches!(err, RegistryError::NoCompatibleRelease { .. }),
        "{err}"
    );
    let err = resolve("py-hello@0.1.0", &verified).await.unwrap_err();
    assert!(
        matches!(err, RegistryError::UnverifiedBuild { .. }),
        "{err}"
    );
}

#[tokio::test]
async fn release_without_a_fitting_archive_falls_back_to_source() {
    let fixture = Fixture::new();
    fixture.publish("py-hello", "0.1.0");
    edit_json(
        &release_path(&fixture.registry(), "py-hello", "0.1.0"),
        |r| {
            r["assets"][0]["target"] = json!("windows-x64");
        },
    );
    edit_json(
        &fixture.registry().join("plugins/py-hello/plugin.json"),
        |p| {
            p["path"] = json!("plugins/py-hello");
        },
    );
    let registries = fixture
        .open(&[fixture.source()], RefreshMode::Offline)
        .await;
    let ctx = resolve_ctx(&registries);
    let specifier = parse_specifier("py-hello").unwrap();

    let resolved = resolve_plugin(&specifier, &ctx, ResolveOptions::default())
        .await
        .unwrap();
    match &resolved.strategy {
        InstallStrategy::Source {
            clone_url, subdir, ..
        } => {
            assert_eq!(clone_url, "https://github.com/example/py-hello.git");
            assert_eq!(subdir.as_deref(), Some("plugins/py-hello"));
        }
        other => panic!("expected a source build, got {other:?}"),
    }
    assert_eq!(resolved.pin, PinKind::Release);

    let prebuilt_only = ResolveOptions {
        strategy: RequestedStrategy::PrebuiltOnly,
        ..ResolveOptions::default()
    };
    let err = resolve_plugin(&specifier, &ctx, prebuilt_only)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, RegistryError::NoPlatformAsset { platform, .. } if platform == "linux-x64"),
        "{err}"
    );
}

#[tokio::test]
async fn guest_archives_are_merged_into_one_directory() {
    let fixture = Fixture::new();
    write_plugin(&fixture.registry(), "agent");
    write_plugin(&fixture.registry(), "split");
    for plugin in ["agent", "split"] {
        edit_json(
            &fixture
                .registry()
                .join("plugins")
                .join(plugin)
                .join("plugin.json"),
            |p| {
                p["type"] = json!("guest");
            },
        );
    }
    let [linux, windows] = pack_guest_plugin(&fixture.dist(), "agent", "0.1.0", ["same", "same"]);
    write_release(&fixture.registry(), "agent", "0.1.0", &[&linux, &windows]);
    let [linux, windows] = pack_guest_plugin(&fixture.dist(), "split", "0.1.0", ["one", "other"]);
    write_release(&fixture.registry(), "split", "0.1.0", &[&linux, &windows]);
    let registries = fixture
        .open(&[fixture.source()], RefreshMode::Offline)
        .await;
    let ctx = resolve_ctx(&registries);

    let outcome = install("agent", &ctx, &fixture.plugins_dir(), None)
        .await
        .unwrap();
    assert_eq!(outcome.plugin_type, "guest");
    let installed = fixture.plugins_dir().join("agent");
    let mut files: Vec<String> = std::fs::read_dir(&installed)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != malbox_plugin_core::manifest::PINS_FILE)
        .collect();
    files.sort();
    assert_eq!(files, ["agent", "agent.exe", "plugin.toml"]);
    let lockfile = fixture.lockfile();
    let targets: Vec<Target> = lockfile.plugins["agent"]
        .assets
        .iter()
        .map(|asset| asset.target)
        .collect();
    assert_eq!(targets, [Target::LinuxX64, Target::WindowsX64]);

    let err = install("split", &ctx, &fixture.plugins_dir(), None)
        .await
        .unwrap_err();
    assert!(matches!(err, RegistryError::InvalidPlugin { .. }), "{err}");
    assert!(err.to_string().contains("plugin.toml"), "{err}");
    assert!(!fixture.plugins_dir().join("split").exists());
}

/// An entry of a hand-made archive, relative to its plugin directory.
enum Entry<'a> {
    File(&'a str, &'a [u8]),
    Symlink(&'a str, &'a Path),
}

/// Pack `entries` under `<name>/` as the `target` archive of `name` 0.1.0,
/// symlinks included (unlike `pack_dir`).
fn pack_entries(
    out: &Path,
    name: &str,
    target: &'static str,
    entries: &[Entry<'_>],
) -> common::Packed {
    use sha2::Digest;
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(gz);
    for entry in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        match *entry {
            Entry::File(file, data) => {
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(u64::try_from(data.len()).expect("size fits"));
                builder
                    .append_data(&mut header, format!("{name}/{file}"), data)
                    .expect("append file");
            }
            Entry::Symlink(file, target) => {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                builder
                    .append_link(&mut header, format!("{name}/{file}"), target)
                    .expect("append symlink");
            }
        }
    }
    let bytes = builder
        .into_inner()
        .expect("finish tar")
        .finish()
        .expect("finish gzip");
    std::fs::create_dir_all(out).expect("create archive dir");
    let path = out.join(format!("{name}-0.1.0-{target}.tar.gz"));
    std::fs::write(&path, &bytes).expect("write archive");
    common::Packed {
        path,
        target,
        sha256: hex::encode(sha2::Sha256::digest(&bytes)),
        size: u64::try_from(bytes.len()).expect("size fits"),
    }
}

#[tokio::test]
async fn merged_archives_cannot_escape_or_overwrite() {
    let fixture = Fixture::new();
    let outside = fixture.tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    for plugin in ["linked", "clash"] {
        write_plugin(&fixture.registry(), plugin);
        edit_json(
            &fixture
                .registry()
                .join("plugins")
                .join(plugin)
                .join("plugin.json"),
            |p| {
                p["type"] = json!("guest");
            },
        );
    }
    let manifest = |name: &str| {
        format!(
            "[plugin]\nname = \"{name}\"\nversion = \"0.1.0\"\ntype = \"guest\"\napi = \"{}\"\n\n[runtime]\nstate = \"ephemeral\"\nexecution = \"exclusive\"\n",
            malbox_plugin_core::api::PLUGIN_API
        )
    };
    let dist = fixture.dist();

    let linked = manifest("linked");
    let linux = pack_entries(
        &dist,
        "linked",
        "linux-x64",
        &[
            Entry::File("plugin.toml", linked.as_bytes()),
            Entry::File("linked", b"elf"),
            Entry::Symlink("lib", &outside),
        ],
    );
    let windows = pack_entries(
        &dist,
        "linked",
        "windows-x64",
        &[
            Entry::File("plugin.toml", linked.as_bytes()),
            Entry::File("linked.exe", b"pe"),
            Entry::File("lib/authorized_keys", b"key"),
        ],
    );
    write_release(&fixture.registry(), "linked", "0.1.0", &[&linux, &windows]);

    let clash = manifest("clash");
    let linux = pack_entries(
        &dist,
        "clash",
        "linux-x64",
        &[
            Entry::File("plugin.toml", clash.as_bytes()),
            Entry::File("shared.txt", b"one"),
        ],
    );
    let windows = pack_entries(
        &dist,
        "clash",
        "windows-x64",
        &[
            Entry::File("plugin.toml", clash.as_bytes()),
            Entry::File("shared.txt", b"two"),
        ],
    );
    write_release(&fixture.registry(), "clash", "0.1.0", &[&linux, &windows]);

    let registries = fixture
        .open(&[fixture.source()], RefreshMode::Offline)
        .await;
    let ctx = resolve_ctx(&registries);

    let err = install("linked", &ctx, &fixture.plugins_dir(), None)
        .await
        .unwrap_err();
    assert!(matches!(err, RegistryError::InvalidPlugin { .. }), "{err}");
    assert!(!outside.join("authorized_keys").exists());
    assert!(!fixture.plugins_dir().join("linked").exists());

    let err = install("clash", &ctx, &fixture.plugins_dir(), None)
        .await
        .unwrap_err();
    assert!(matches!(err, RegistryError::InvalidPlugin { .. }), "{err}");
    assert!(err.to_string().contains("shared.txt"), "{err}");
    assert!(!fixture.plugins_dir().join("clash").exists());
}

#[tokio::test]
async fn archives_must_hold_the_listed_plugin() {
    let fixture = Fixture::new();
    write_plugin(&fixture.registry(), "listed");
    let other = pack_script_plugin(&fixture.dist(), "other", "0.1.0");
    write_release(&fixture.registry(), "listed", "0.1.0", &[&other]);
    let registries = fixture
        .open(&[fixture.source()], RefreshMode::Offline)
        .await;

    let err = install(
        "listed",
        &resolve_ctx(&registries),
        &fixture.plugins_dir(),
        None,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("archive holds plugin 'other', expected 'listed'"),
        "{err}"
    );
    assert!(!fixture.plugins_dir().join("listed").exists());
}

#[tokio::test]
async fn git_registries_may_not_point_at_local_files() {
    let fixture = Fixture::new();
    fixture.publish("py-hello", "0.1.0");
    commit_all(&fixture.registry(), "one");
    let sources = [git_source("team", &fixture.registry())];
    let registries = fixture.open(&sources, RefreshMode::Force).await;
    assert!(registries.warnings.is_empty(), "{:?}", registries.warnings);

    let err = install(
        "py-hello",
        &resolve_ctx(&registries),
        &fixture.plugins_dir(),
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, RegistryError::InvalidMetadata { .. }),
        "{err}"
    );
    assert!(!fixture.plugins_dir().join("py-hello").exists());
}

#[tokio::test]
async fn asset_mirror_serves_archives_by_sha256() {
    let fixture = Fixture::new();
    let packed = fixture.publish("py-hello", "0.1.0");
    let mirror = fixture.tmp.path().join("mirror");
    std::fs::create_dir(&mirror).unwrap();
    std::fs::rename(&packed.path, mirror.join(&packed.sha256)).unwrap();
    let registries = fixture
        .open(&[fixture.source()], RefreshMode::Offline)
        .await;
    let ctx = resolve_ctx(&registries);

    // The release URL points at a file that is gone.
    let err = install("py-hello", &ctx, &fixture.plugins_dir(), None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, RegistryError::InvalidMetadata { .. }),
        "{err}"
    );

    install(
        "py-hello",
        &ctx,
        &fixture.plugins_dir(),
        Some(mirror.to_str().unwrap()),
    )
    .await
    .unwrap();
    assert!(fixture.plugins_dir().join("py-hello/plugin.toml").is_file());
}

#[tokio::test]
async fn update_moves_to_the_next_release_of_the_same_registry() {
    let fixture = Fixture::new();
    fixture.publish("py-hello", "0.1.0");
    let registries = fixture
        .open(&[fixture.source()], RefreshMode::Offline)
        .await;
    install(
        "py-hello",
        &resolve_ctx(&registries),
        &fixture.plugins_dir(),
        None,
    )
    .await
    .unwrap();

    // A second registry listing a newer release of the same name must not
    // be picked: updates stay on the recorded registry.
    let other = fixture.tmp.path().join("other");
    write_registry_info(&other);
    write_plugin(&other, "py-hello");
    let newer = pack_script_plugin(&fixture.dist(), "py-hello", "9.0.0");
    write_release(&other, "py-hello", "9.0.0", &[&newer]);
    let sources = [path_source("other", &other), fixture.source()];

    let plugins_dir = fixture.plugins_dir();
    let update = async |registries: &RegistrySet| {
        let install_ctx = InstallContext {
            plugins_dir: &plugins_dir,
            asset_mirror: None,
        };
        update_plugin(
            "py-hello",
            &fixture.lockfile(),
            &resolve_ctx(registries),
            &install_ctx,
            UpdateOptions::default(),
            &NullObserver,
        )
        .await
        .unwrap()
    };

    let registries = fixture.open(&sources, RefreshMode::Offline).await;
    let outcome = update(&registries).await;
    assert!(!outcome.updated, "0.1.0 is the newest release of 'local'");

    fixture.publish("py-hello", "0.2.0");
    let registries = fixture.open(&sources, RefreshMode::Offline).await;
    let outcome = update(&registries).await;
    assert!(outcome.updated);
    assert_eq!(
        (outcome.old_version.as_str(), outcome.new_version.as_str()),
        ("0.1.0", "0.2.0")
    );
    let lockfile = fixture.lockfile();
    let locked = &lockfile.plugins["py-hello"];
    assert_eq!(locked.version, "0.2.0");
    assert_eq!(locked.registry.as_ref().unwrap().name, "local");
    let manifest = std::fs::read_to_string(plugins_dir.join("py-hello/plugin.toml")).unwrap();
    assert!(manifest.contains("version = \"0.2.0\""), "{manifest}");
}
