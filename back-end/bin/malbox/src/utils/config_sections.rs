//! Comment-preserving updates of daemon config sections (`[search]`,
//! `[storage]`) from installer choices.

use std::path::Path;

use malbox_cli_common::error::{CliError, Result};
use malbox_cli_common::utils::format::Brand;
use malbox_installer::manifest::Manifest;
use malbox_installer::steps::config::{write_search_section, write_storage_section};

fn sync_section(
    name: &str,
    write: impl FnOnce(&Path) -> malbox_installer::Result<()>,
) -> Result<()> {
    let path = malbox_config::config_file_path().ok_or_else(|| {
        CliError::CommandFailed(
            "no configuration found - run `malbox daemon install` (or `malbox daemon config init`) first"
                .to_string(),
        )
    })?;
    write(&path).map_err(|e| CliError::CommandFailed(e.to_string()))?;
    println!(
        "  {} [{name}] updated in {}",
        Brand::success().apply_to("\u{2713}"),
        path.display()
    );
    Ok(())
}

/// Write the manifest's search choice into the daemon config's `[search]`.
pub(crate) fn sync_search_section(manifest: &Manifest) -> Result<()> {
    sync_section("search", |path| {
        write_search_section(path, &manifest.search)
    })
}

/// Write the manifest's storage choice into the daemon config's `[storage]`.
pub(crate) fn sync_storage_section(manifest: &Manifest) -> Result<()> {
    sync_section("storage", |path| {
        write_storage_section(path, &manifest.storage)
    })
}
