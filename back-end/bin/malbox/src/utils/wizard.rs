//! Interactive installation prompts shared by `install` and
//! `upgrade --reconfigure`.

use crate::utils::secrets::{StagedSecret, write_secret};
use dialoguer::{Confirm, Input, MultiSelect, Password, Select};
use malbox_cli_common::error::Result;
use malbox_cli_common::utils::format::{Brand, malbox_theme};
use malbox_cli_common::utils::progress::Spinner;
use malbox_installer::config::{
    DaemonSource, FrontendSource, ManagedRuntime, RuntimeAvailability, SearchStrategy,
    StorageStrategy,
};
use malbox_installer::features::{self, FeatureKind, default_features};
use malbox_installer::github::{Channel, Release};
use malbox_installer::manifest::SearchManifest;
use malbox_installer::steps::daemon::release_arch;
use malbox_installer::steps::opensearch::test_connection;
use std::path::PathBuf;

/// The resolved daemon installation strategy and selected features.
pub(crate) struct DaemonChoice {
    pub features: Vec<String>,
    pub source: DaemonSource,
}

pub(crate) fn prompt_channel(current: Channel) -> Result<Channel> {
    let default_idx = match current {
        Channel::Stable => 0,
        Channel::Nightly => 1,
    };
    let theme = malbox_theme();
    let choice = Select::with_theme(&theme)
        .with_prompt("Release channel")
        .items(["Stable", "Nightly"])
        .default(default_idx)
        .interact()?;
    Ok(match choice {
        0 => Channel::Stable,
        _ => Channel::Nightly,
    })
}

/// Default choice for `--yes`: prebuilt binary with all default features.
pub(crate) fn default_daemon_choice(release: &Release) -> DaemonChoice {
    let source = release_arch()
        .and_then(|arch| release.find_daemon_asset(arch))
        .map_or(DaemonSource::Compile, |asset| DaemonSource::Prebuilt {
            url: asset.browser_download_url.clone(),
        });
    DaemonChoice {
        features: default_features(),
        source,
    }
}

/// Ask the user: prebuilt binary (all features) or compile from source
/// (choose specific providers and provisioners).
pub(crate) fn prompt_daemon_choice(release: &Release, current: &[String]) -> Result<DaemonChoice> {
    let prebuilt_asset = release_arch().and_then(|arch| release.find_daemon_asset(arch));

    if let Some(asset) = prebuilt_asset {
        let theme = malbox_theme();
        let choice = Select::with_theme(&theme)
            .with_prompt("Daemon source")
            .items(["Download prebuilt binary", "Build from source"])
            .default(0)
            .interact()?;

        match choice {
            0 => Ok(DaemonChoice {
                features: default_features(),
                source: DaemonSource::Prebuilt {
                    url: asset.browser_download_url.clone(),
                },
            }),
            _ => Ok(DaemonChoice {
                features: prompt_custom_features(current)?,
                source: DaemonSource::Compile,
            }),
        }
    } else {
        println!(
            "  {} No prebuilt binary available for this platform - compiling from source",
            Brand::warning().apply_to("!")
        );
        Ok(DaemonChoice {
            features: prompt_custom_features(current)?,
            source: DaemonSource::Compile,
        })
    }
}

/// Categorized multi-select: providers first, then provisioners.
fn prompt_custom_features(current: &[String]) -> Result<Vec<String>> {
    let mut selected = Vec::new();
    let theme = malbox_theme();

    for (kind, label) in [
        (FeatureKind::Provider, "Virtualization providers"),
        (FeatureKind::Provisioner, "Machine provisioners"),
    ] {
        let entries: Vec<&features::DaemonFeature> = features::by_kind(kind).collect();
        if entries.is_empty() {
            continue;
        }

        let display: Vec<&str> = entries.iter().map(|f| f.display).collect();
        let defaults: Vec<bool> = entries
            .iter()
            .map(|f| current.iter().any(|c| c == f.feature))
            .collect();

        let indices = MultiSelect::with_theme(&theme)
            .with_prompt(label)
            .items(&display)
            .defaults(&defaults)
            .interact()?;

        selected.extend(indices.into_iter().map(|i| entries[i].feature.to_string()));
    }

    Ok(selected)
}

/// Front-end source: the prebuilt SPA bundle when the release ships one,
/// otherwise build from source.
pub(crate) fn resolve_frontend_source(release: &Release) -> FrontendSource {
    match release.find_web_asset() {
        Some(asset) => FrontendSource::Prebuilt {
            url: asset.browser_download_url.clone(),
        },
        None => FrontendSource::Compile,
    }
}

/// One entry of the search backend prompt.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchChoice {
    Builtin,
    Existing,
    Managed(ManagedRuntime),
}

/// Print why a setup option is not offered, e.g. `Container install unavailable: podman or docker not found`.
pub(crate) fn note_unavailable(option: &str, reason: &str) {
    println!(
        "  {}",
        Brand::dim().apply_to(format!("{option} unavailable: {reason}"))
    );
}

/// Search backend prompt shared by install and `upgrade --reconfigure`.
/// Managed items appear only for runtimes this host offers; `current`
/// preselects the recorded choice (falling back to the first item when it is
/// no longer offered) and pre-fills the cluster prompts.
pub(crate) async fn select_search(current: Option<&SearchManifest>) -> Result<SearchStrategy> {
    let available = RuntimeAvailability::opensearch();
    let mut choices = vec![
        (SearchChoice::Builtin, "Use PostgreSQL (built-in)"),
        (SearchChoice::Existing, "Use existing OpenSearch"),
    ];
    if available.native {
        choices.push((
            SearchChoice::Managed(ManagedRuntime::Native),
            "Install OpenSearch natively",
        ));
    } else {
        note_unavailable("Native install", "requires x86_64 or aarch64");
    }
    if available.container_engine.is_some() {
        choices.push((
            SearchChoice::Managed(ManagedRuntime::Container),
            "Install OpenSearch in container",
        ));
    } else {
        note_unavailable("Container install", "podman or docker not found");
    }

    let recorded = current.map(|c| match c.managed_runtime() {
        Some(runtime) => SearchChoice::Managed(runtime),
        None if c.strategy == "existing" => SearchChoice::Existing,
        None => SearchChoice::Builtin,
    });
    let default_idx = recorded
        .and_then(|r| choices.iter().position(|(c, _)| *c == r))
        .unwrap_or(0);

    let items: Vec<&str> = choices.iter().map(|(_, label)| *label).collect();
    let theme = malbox_theme();
    let choice = Select::with_theme(&theme)
        .with_prompt("Search backend")
        .items(&items)
        .default(default_idx)
        .interact()?;

    Ok(match choices[choice].0 {
        SearchChoice::Builtin => SearchStrategy::Postgres,
        SearchChoice::Existing => {
            prompt_opensearch_cluster(current.filter(|c| c.strategy == "existing")).await?
        }
        SearchChoice::Managed(runtime) => SearchStrategy::Setup { runtime },
    })
}

/// Prompt for an existing cluster and test it, mirroring `prompt_postgres_url`.
async fn prompt_opensearch_cluster(current: Option<&SearchManifest>) -> Result<SearchStrategy> {
    let theme = malbox_theme();
    loop {
        let url: String = Input::with_theme(&theme)
            .with_prompt("OpenSearch URL")
            .default(
                current
                    .and_then(|c| c.url.clone())
                    .unwrap_or_else(|| "https://localhost:9200".to_string()),
            )
            .interact_text()?;

        let username: String = Input::with_theme(&theme)
            .with_prompt("Username (optional)")
            .with_initial_text(current.and_then(|c| c.username.clone()).unwrap_or_default())
            .allow_empty(true)
            .interact_text()?;
        let username = (!username.trim().is_empty()).then(|| username.trim().to_string());

        // Staged until the choice is accepted, so a rejected or interrupted
        // attempt never replaces the daemon's live password.
        let staged_password = match &username {
            Some(_) => {
                let password = Password::with_theme(&theme)
                    .with_prompt("Password")
                    .interact()?;
                Some(StagedSecret::stage("opensearch-password", &password)?)
            }
            None => None,
        };

        let ca_cert = loop {
            let path: String = Input::with_theme(&theme)
                .with_prompt("CA certificate (optional)")
                .with_initial_text(
                    current
                        .and_then(|c| c.ca_cert.as_ref())
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                )
                .allow_empty(true)
                .interact_text()?;
            let path = path.trim();
            if path.is_empty() {
                break None;
            }
            let path = std::path::absolute(PathBuf::from(path))?;
            if path.exists() {
                break Some(path);
            }
            println!(
                "  {} {} does not exist",
                Brand::warning().apply_to("!"),
                path.display()
            );
        };

        let spinner = Spinner::start("Testing connection");
        let outcome = test_connection(
            &url,
            username.as_deref(),
            staged_password.as_ref().map(StagedSecret::path),
            ca_cert.as_deref(),
        )
        .await;
        drop(spinner);

        let accept = match outcome {
            Ok(()) => true,
            Err(e) => {
                println!("  {} {e}", Brand::warning().apply_to("!"));
                Confirm::with_theme(&theme)
                    .with_prompt("Continue anyway?")
                    .default(false)
                    .interact()?
            }
        };
        if accept {
            let password_file = staged_password.map(StagedSecret::commit).transpose()?;
            return Ok(SearchStrategy::Existing {
                url,
                username,
                password_file,
                ca_cert,
            });
        }
    }
}

/// Blob storage prompt (install time only).
pub(crate) fn select_storage() -> Result<StorageStrategy> {
    let theme = malbox_theme();
    let choice = Select::with_theme(&theme)
        .with_prompt("Blob storage")
        .items(["Local disk", "S3-compatible bucket"])
        .default(0)
        .interact()?;
    if choice == 0 {
        return Ok(StorageStrategy::Local);
    }

    println!(
        "  {}",
        Brand::dim().apply_to("Leave optional fields empty for AWS S3 and default AWS credentials")
    );
    let bucket: String = Input::with_theme(&theme)
        .with_prompt("Bucket")
        .validate_with(|s: &String| {
            if s.trim().is_empty() {
                Err("bucket must not be empty")
            } else {
                Ok(())
            }
        })
        .interact_text()?;
    let endpoint: String = Input::with_theme(&theme)
        .with_prompt("Endpoint URL (optional)")
        .allow_empty(true)
        .interact_text()?;
    let endpoint = (!endpoint.trim().is_empty()).then(|| endpoint.trim().to_string());
    let region: String = Input::with_theme(&theme)
        .with_prompt("Region")
        .default("us-east-1".to_string())
        .interact_text()?;
    let access_key_id: String = Input::with_theme(&theme)
        .with_prompt("Access key ID (optional)")
        .allow_empty(true)
        .interact_text()?;
    let access_key_id =
        (!access_key_id.trim().is_empty()).then(|| access_key_id.trim().to_string());
    let secret_access_key_file = match &access_key_id {
        Some(_) => {
            let secret = Password::with_theme(&theme)
                .with_prompt("Secret access key")
                .interact()?;
            Some(write_secret("s3-secret-access-key", &secret)?)
        }
        None => None,
    };
    let allow_http = endpoint
        .as_deref()
        .is_some_and(|e| e.starts_with("http://"));
    println!(
        "  {}",
        Brand::dim().apply_to("Connectivity is checked when the daemon starts")
    );

    Ok(StorageStrategy::S3 {
        bucket: bucket.trim().to_string(),
        endpoint,
        region,
        access_key_id,
        secret_access_key_file,
        allow_http,
    })
}
