//! File identification: assigns every stored file a Malbox artifact type
//! (AL4-style taxonomy, e.g. `executable/windows/pe32`).
//!
//! An [`Identifier`] runs a fixed stage sequence modelled on AL4:
//! libmagic, custom libmagic rules (`custom: <type>` labels), an ordered
//! MIME/description/extension mapping table, structural refiners (PE, ZIP,
//! OLE, PDF, text, URI), YARA rules with `type` metadata, Magika, and finally
//! fallback types for "untrusted" MIME types. Each identification records an
//! [`IdentifyTrace`] naming the stage that decided the type.
//!
//! Stock content (mapping rows, YARA rules, magic rules, Magika labels) ships
//! inside the crate; user sources live in one directory:
//!
//! ```text
//! <dir>/identify.toml     mapping rows, label maps, types, disabled stock rules
//! <dir>/rules/*.yar|yara  YARA rules
//! <dir>/magic/*.magic     libmagic rules
//! ```
//!
//! The compiled state is an immutable snapshot swapped atomically on reload,
//! so identifications never wait on a reload.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

mod config;
mod engine;
mod error;
mod magic;
mod magika;
mod manage;
mod mapping;
mod refine;
mod rules;
mod snapshot;
mod stock;
mod types;
mod watch;

pub use config::{TypeConfig, UserConfig};
pub use error::{IdentifyError, SourceError};
pub use manage::{
    Applied, Counts, Draft, IdentifyEvent, MagikaStatus, Origin, Reload, RuleSummary,
    SourceContent, SourceFile, SourceKind, Sources, Status, StockView, TypeEntry,
};
pub use mapping::MappingRow;
pub use watch::SourcesWatcher;

use snapshot::Snapshot;

/// Identifies file contents. Implemented by [`Identifier`]; tests substitute
/// their own.
pub trait Identify: Send + Sync {
    /// Identifies `data`; `file_name` contributes its extension. Blocking
    /// (libmagic, YARA, Magika); call inside `spawn_blocking`.
    fn identify(&self, data: &[u8], file_name: Option<&str>) -> Identification;

    /// libmagic's description of `data`, without running the rest of the
    /// pipeline. Blocking; call inside `spawn_blocking`.
    fn describe(&self, data: &[u8]) -> String {
        self.identify(data, None).description
    }

    /// Canonical file extension (with leading dot) for an artifact type,
    /// used to name samples inside guests. Office types depend on whether
    /// `mime` is an OOXML MIME type.
    fn canonical_extension(&self, artifact_type: &str, mime: &str) -> Option<String>;
}

/// Result of identifying a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Identification {
    /// Malbox artifact type, e.g. `executable/windows/pe32`.
    pub artifact_type: String,
    /// MIME type reported by libmagic.
    pub mime: String,
    /// Human-readable libmagic description.
    pub description: String,
    /// How the type was decided.
    pub trace: IdentifyTrace,
}

/// How an identification reached its type: every stage that ran, in order.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[non_exhaustive]
pub struct IdentifyTrace {
    /// Generation of the identification sources used; `0` for an
    /// identification with unsaved draft sources.
    pub generation: u64,
    /// Stage that set the final type.
    pub decided_by: Stage,
    /// What in that stage decided, e.g. `stock row 57` or
    /// `stock:code_javascript score 1`.
    pub detail: String,
    /// Every stage that ran, in pipeline order.
    pub steps: Vec<TraceStep>,
}

/// One stage's contribution to an identification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[non_exhaustive]
pub struct TraceStep {
    /// Stage that ran.
    pub stage: Stage,
    /// What it found, e.g. `text/plain; ASCII text` or `no match`.
    pub outcome: String,
    /// Type this stage assigned; `null` if it assigned none.
    pub artifact_type: Option<String>,
}

/// Identification pipeline stages, in pipeline order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Stage {
    /// Zero-length input.
    Empty,
    /// The system libmagic database (MIME type and description).
    Libmagic,
    /// Stock and user libmagic rules emitting `custom: <type>`.
    CustomMagic,
    /// The ordered mapping table.
    Mapping,
    /// A structural refiner (PE, ZIP, OLE, PDF, text, URI).
    Refiner,
    /// YARA rules with `type` metadata.
    Yara,
    /// The Magika content-type model.
    Magika,
    /// Fallback types for untrusted MIME types.
    UntrustedMime,
    /// No stage assigned a type.
    #[default]
    Unmatched,
}

/// The production identifier: compiled stock and user sources from one
/// directory, hot-reloadable and editable through its management methods.
pub struct Identifier {
    dir: PathBuf,
    /// `<cache_dir>/identify`: the stock magic file and per-snapshot copies
    /// of user magic files.
    scratch: PathBuf,
    snapshot: ArcSwap<Snapshot>,
    /// Magic set of the stock file alone, shared by every snapshot without
    /// user magic files.
    stock_magic: Arc<magic::MagicSet>,
    magika: &'static magika::MagikaPool,
    /// Serialises source writes and reloads.
    write_lock: Mutex<()>,
    /// Serialises draft builds (validation and draft tests), which compile
    /// every source, so concurrent requests cannot multiply that CPU cost.
    draft_lock: Mutex<()>,
    /// Error of the last failed reload, cleared by the next successful one.
    last_error: Mutex<Option<String>>,
    events: broadcast::Sender<IdentifyEvent>,
}

impl std::fmt::Debug for Identifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identifier")
            .field("dir", &self.dir)
            .field("generation", &self.snapshot.load().generation)
            .finish_non_exhaustive()
    }
}

impl Identifier {
    /// Compiles the stock sources and the user sources in `dir` (missing
    /// files and directories are fine) as generation 1. Writes the stock
    /// magic file under `<cache_dir>/identify`, and loads the Magika model
    /// (a failure there only disables the Magika stage).
    ///
    /// # Errors
    ///
    /// [`IdentifyError::Sources`] when a user source is invalid, and
    /// [`IdentifyError::Io`] when `dir` or the cache directory cannot be
    /// read or written.
    pub fn open(dir: &Path, cache_dir: &Path) -> Result<Self, IdentifyError> {
        let scratch = cache_dir.join("identify");
        std::fs::create_dir_all(&scratch).map_err(error::io(&scratch))?;
        let stock_magic = scratch.join(snapshot::STOCK_MAGIC_FILE);
        std::fs::write(&stock_magic, stock::MAGIC).map_err(error::io(&stock_magic))?;
        let stock_magic = Arc::new(snapshot::stock_magic_set(&scratch));
        let sources = snapshot::SourceSet::read(dir)?;
        let snapshot = Snapshot::build(&sources, &scratch, &[&stock_magic], 1)
            .map_err(IdentifyError::Sources)?;
        let (events, _) = broadcast::channel(16);
        Ok(Self {
            dir: dir.to_path_buf(),
            scratch,
            snapshot: ArcSwap::from_pointee(snapshot),
            stock_magic,
            magika: magika::pool(),
            write_lock: Mutex::new(()),
            draft_lock: Mutex::new(()),
            last_error: Mutex::new(None),
            events,
        })
    }

    /// The user source directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn current(&self) -> Arc<Snapshot> {
        self.snapshot.load_full()
    }

    /// Compiles `sources`, sharing the magic set of the stock file or of the
    /// loaded snapshot when the user magic files match.
    fn build(
        &self,
        sources: &snapshot::SourceSet,
        generation: u64,
    ) -> Result<Snapshot, IdentifyError> {
        let current = self.current();
        Snapshot::build(
            sources,
            &self.scratch,
            &[&self.stock_magic, &current.magic],
            generation,
        )
        .map_err(IdentifyError::Sources)
    }
}

impl Identify for Identifier {
    fn identify(&self, data: &[u8], file_name: Option<&str>) -> Identification {
        engine::run(&self.current(), self.magika, data, file_name)
    }

    fn describe(&self, data: &[u8]) -> String {
        if data.is_empty() {
            return "empty".to_string();
        }
        magic::system(data).map_or_else(|_| "unknown".to_string(), |(description, _)| description)
    }

    fn canonical_extension(&self, artifact_type: &str, mime: &str) -> Option<String> {
        types::canonical_extension(&self.current().config.types, artifact_type, mime)
    }
}

/// Types the later stages may still replace (AL4's policy).
pub(crate) fn refinable(artifact_type: &str) -> bool {
    artifact_type == "unknown" || artifact_type == "text/plain"
}

/// Whether `t` is a usable artifact type: non-empty, no whitespace.
pub(crate) fn valid_type(t: &str) -> bool {
    !t.is_empty() && !t.contains(char::is_whitespace)
}

/// Lowercase extension of a file name, without the dot.
pub(crate) fn extension(name: &str) -> Option<String> {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_lowercase)
}
