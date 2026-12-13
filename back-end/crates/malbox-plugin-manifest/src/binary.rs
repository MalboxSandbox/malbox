//! Reading the plugin API a plugin was built against, without running it.
//!
//! Compiled plugins (Rust, C++) carry the SDK's
//! [`info_record`](malbox_plugin_transport::api::info_record) in a dedicated
//! section of their ELF, PE or Mach-O binary. Interpreted plugins (Python) have
//! no such binary and declare `[plugin] api` in `plugin.toml` instead.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use malbox_plugin_transport::api::info_record::{self, DecodeError};
use malbox_plugin_transport::api::{ApiVersion, IncompatibleApi, check_compatible};
use serde::Deserialize;

use crate::error::ManifestError;
use crate::manifest::{PluginManifest, entry_point_in, parse_manifest};
use object::read::ReadCache;
use object::{FileKind, Object, ObjectSection};

/// Where a plugin's API version came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PluginApiSource {
    /// The info record embedded in the plugin binary by the SDK.
    BinaryRecord,
    /// The `[plugin] api` field of the manifest, for an interpreted plugin or
    /// a compiled one without a record (a quiet build).
    Manifest,
}

/// A plugin's API version and its provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedPluginApi {
    /// The API the plugin was built against.
    pub api: ApiVersion,
    /// Where `api` was read from.
    pub source: PluginApiSource,
}

/// Failure determining which plugin API a plugin targets.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PluginApiError {
    /// The plugin binary could not be read.
    #[error("cannot read plugin binary {}: {source}", path.display())]
    Io {
        /// Binary that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The binary is an executable format but could not be parsed.
    #[error("malformed plugin binary {}: {source}", path.display())]
    Malformed {
        /// Binary that failed to parse.
        path: PathBuf,
        /// Parser error.
        #[source]
        source: object::Error,
    },
    /// The binary carries no plugin info record: it was not built with the
    /// malbox SDK, or was packed.
    #[error("plugin binary {} has no plugin info record", path.display())]
    MissingRecord {
        /// Binary without a record.
        path: PathBuf,
    },
    /// The binary's info record is unreadable.
    #[error("invalid plugin info record in {}: {source}", path.display())]
    Record {
        /// Binary holding the record.
        path: PathBuf,
        /// Decode failure.
        #[source]
        source: DecodeError,
    },
    /// An interpreted plugin's manifest does not declare `[plugin] api`.
    #[error(
        "plugin entry point {} is not a compiled binary; declare the targeted plugin API as `api = \"MAJOR.MINOR\"` under [plugin] in plugin.toml",
        path.display()
    )]
    MissingDeclaration {
        /// Entry point without a record.
        path: PathBuf,
    },
    /// The manifest declares a different API than the binary was built with.
    #[error(
        "plugin.toml declares plugin API {declared}, but the binary was built against {embedded}"
    )]
    Mismatch {
        /// Value of `[plugin] api`.
        declared: ApiVersion,
        /// Value of the binary's info record.
        embedded: ApiVersion,
    },
}

/// Read the info record from a compiled plugin binary.
///
/// Returns `Ok(None)` when `path` is not an ELF, PE or Mach-O file (for
/// example a Python script). Only the headers and the record section are read.
///
/// # Errors
///
/// Returns [`PluginApiError::Io`] when the file cannot be opened or read,
/// [`PluginApiError::Malformed`] for a corrupt object file,
/// [`PluginApiError::MissingRecord`] when the record section is absent or holds
/// no record, and [`PluginApiError::Record`] for an undecodable record.
pub fn read_info_record(path: &Path) -> Result<Option<ApiVersion>, PluginApiError> {
    let file = File::open(path).map_err(|source| PluginApiError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let cache = ReadCache::new(file);
    let is_object = matches!(
        FileKind::parse(&cache),
        Ok(FileKind::Elf32
            | FileKind::Elf64
            | FileKind::Pe32
            | FileKind::Pe64
            | FileKind::MachO32
            | FileKind::MachO64)
    );
    if !is_object {
        return Ok(None);
    }
    let malformed = |source| PluginApiError::Malformed {
        path: path.to_path_buf(),
        source,
    };
    let object = object::File::parse(&cache).map_err(malformed)?;
    let missing = || PluginApiError::MissingRecord {
        path: path.to_path_buf(),
    };
    let section = object
        .section_by_name(info_record::SECTION_NAME)
        .or_else(|| object.section_by_name(info_record::MACHO_SECTION_NAME))
        .ok_or_else(missing)?;
    let data = section.data().map_err(malformed)?;
    match info_record::find(data) {
        Ok(api) => Ok(Some(api)),
        Err(DecodeError::NotARecord) => Err(missing()),
        Err(source) => Err(PluginApiError::Record {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Determine the plugin API a plugin targets from its entry point and the
/// manifest's optional `[plugin] api` declaration.
///
/// A compiled binary's info record is authoritative; a declared value must
/// match it. A binary without a record (a quiet build) and an interpreted
/// entry point must be accompanied by a declaration.
///
/// # Errors
///
/// Any error from [`read_info_record`], [`PluginApiError::Mismatch`] when the
/// declaration contradicts the record, and
/// [`PluginApiError::MissingDeclaration`] for an undeclared interpreted plugin.
pub fn resolve_plugin_api(
    declared: Option<ApiVersion>,
    entry_point: &Path,
) -> Result<ResolvedPluginApi, PluginApiError> {
    let embedded = match read_info_record(entry_point) {
        Ok(embedded) => embedded,
        // Quiet builds carry no record; the manifest declares their API.
        Err(PluginApiError::MissingRecord { .. }) if declared.is_some() => None,
        Err(e) => return Err(e),
    };
    match (embedded, declared) {
        (Some(embedded), Some(declared)) if embedded != declared => {
            Err(PluginApiError::Mismatch { declared, embedded })
        }
        (Some(api), _) => Ok(ResolvedPluginApi {
            api,
            source: PluginApiSource::BinaryRecord,
        }),
        (None, Some(api)) => Ok(ResolvedPluginApi {
            api,
            source: PluginApiSource::Manifest,
        }),
        (None, None) => Err(PluginApiError::MissingDeclaration {
            path: entry_point.to_path_buf(),
        }),
    }
}

/// Parse `plugin_dir/plugin.toml` like [`parse_manifest`], but explain a
/// schema failure by the plugin binary's embedded API when that API is
/// unsupported.
///
/// A compiled plugin built for a newer plugin API may use manifest keys this
/// build does not know yet; its manifest then fails to parse with an
/// unknown-field error although the root cause is the API mismatch.
///
/// # Errors
///
/// Any error from [`parse_manifest`]; a [`ManifestError::Parse`] becomes
/// [`ManifestError::UnsupportedApi`] when the entry point's info record names
/// an unsupported plugin API.
pub fn parse_plugin_manifest(plugin_dir: &Path) -> Result<PluginManifest, ManifestError> {
    let path = plugin_dir.join("plugin.toml");
    parse_manifest(&path).map_err(|err| {
        if matches!(err, ManifestError::Parse(_))
            && let Some(incompatible) = embedded_incompatibility(plugin_dir, &path)
        {
            ManifestError::UnsupportedApi(incompatible)
        } else {
            err
        }
    })
}

/// The `[plugin]` fields that locate the entry point, read leniently.
#[derive(Deserialize)]
struct EntryProbe {
    plugin: EntryProbeInfo,
}

#[derive(Deserialize)]
struct EntryProbeInfo {
    name: String,
    binary: Option<String>,
}

/// The incompatibility of the entry point's info record, if it has one.
fn embedded_incompatibility(plugin_dir: &Path, manifest: &Path) -> Option<IncompatibleApi> {
    let contents = std::fs::read_to_string(manifest).ok()?;
    let probe: EntryProbe = toml::from_str(&contents).ok()?;
    let dir_name = plugin_dir.file_name().map(|n| n.to_string_lossy());
    let entry = entry_point_in(
        plugin_dir,
        probe.plugin.binary.as_deref(),
        dir_name.as_deref().unwrap_or(&probe.plugin.name),
    );
    let api = read_info_record(&entry).ok()??;
    check_compatible(api).err()
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_plugin_transport::api::PLUGIN_API;

    #[test]
    fn script_entry_point_needs_a_declaration() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("main.py");
        std::fs::write(&script, "#!/usr/bin/env python3\n").unwrap();

        assert_eq!(read_info_record(&script).unwrap(), None);
        assert!(matches!(
            resolve_plugin_api(None, &script),
            Err(PluginApiError::MissingDeclaration { .. })
        ));
        let resolved = resolve_plugin_api(Some(PLUGIN_API), &script).unwrap();
        assert_eq!(resolved.source, PluginApiSource::Manifest);
        assert_eq!(resolved.api, PLUGIN_API);
    }

    #[test]
    fn binary_without_record_uses_the_declared_api() {
        // This test executable links no malbox SDK, so it carries no record.
        let exe = std::env::current_exe().unwrap();
        let resolved = resolve_plugin_api(Some(PLUGIN_API), &exe).unwrap();
        assert_eq!(resolved.api, PLUGIN_API);
        assert_eq!(resolved.source, PluginApiSource::Manifest);
    }

    #[test]
    fn binary_without_record_or_declaration_is_rejected() {
        let exe = std::env::current_exe().unwrap();
        assert!(matches!(
            resolve_plugin_api(None, &exe),
            Err(PluginApiError::MissingRecord { .. })
        ));
    }

    #[test]
    fn missing_file_is_an_io_error() {
        assert!(matches!(
            read_info_record(Path::new("/nonexistent/plugin")),
            Err(PluginApiError::Io { .. })
        ));
    }
}
