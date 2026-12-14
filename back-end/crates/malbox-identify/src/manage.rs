//! Managing an [`Identifier`]'s sources: status and listings, reading and
//! writing user files with etag preconditions, validating and test-running
//! unsaved drafts, reloading from disk, and change events.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;

use crate::config::{TypeConfig, UserConfig, stock_magika_labels, stock_untrusted_mimes};
use crate::error::{self, IdentifyError, SourceError};
use crate::mapping::{MappingRow, stock_rows};
use crate::rules::{self, RuleInfo, STOCK_NAMESPACE};
use crate::snapshot::{
    self, CONFIG_FILE, MAGIC_DIR, RULES_DIR, Snapshot, SourceSet, read_files, read_optional,
};
use crate::{Identification, Identifier, engine, refine, stock, types};

/// Largest accepted rule or magic file.
const SOURCE_LIMIT: usize = 1 << 20;
/// Largest accepted `identify.toml`.
const CONFIG_LIMIT: usize = 256 << 10;

static RULE_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{0,63}\.(yar|yara)$").expect("valid regex"));
static MAGIC_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{0,63}\.magic$").expect("valid regex"));

/// Kind of a user source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceKind {
    /// YARA rules in `rules/`.
    Rules,
    /// libmagic rules in `magic/`.
    Magic,
}

impl SourceKind {
    fn dir(self) -> &'static str {
        match self {
            Self::Rules => RULES_DIR,
            Self::Magic => MAGIC_DIR,
        }
    }

    fn check_name(self, name: &str) -> Result<(), IdentifyError> {
        let pattern = match self {
            Self::Rules => &RULE_NAME,
            Self::Magic => &MAGIC_NAME,
        };
        if pattern.is_match(name) {
            Ok(())
        } else {
            Err(IdentifyError::InvalidName(name.to_string()))
        }
    }

    fn stock(self) -> (&'static str, &'static str) {
        match self {
            Self::Rules => (stock::RULES_NAME, stock::RULES),
            Self::Magic => (stock::MAGIC_NAME, stock::MAGIC),
        }
    }

    fn files(self, set: &mut SourceSet) -> &mut BTreeMap<String, Vec<u8>> {
        match self {
            Self::Rules => &mut set.rules,
            Self::Magic => &mut set.magic,
        }
    }
}

/// Whether content is stock (read-only) or a user file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Origin {
    /// Shipped with Malbox; read-only.
    Stock,
    /// In the user source directory.
    User,
}

/// Unsaved changes to validate or test, applied on top of the sources on
/// disk: rule and magic file contents by file name, and a replacement
/// `identify.toml`. Unknown fields are rejected.
#[derive(Debug, Clone, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    /// Rule files by name (`*.yar` or `*.yara`): a string adds or replaces
    /// the file, `null` deletes it. At most 1 MiB each.
    #[serde(default)]
    pub rules: BTreeMap<String, Option<String>>,
    /// Magic files by name (`*.magic`): a string adds or replaces the file,
    /// `null` deletes it. At most 1 MiB each.
    #[serde(default)]
    pub magic: BTreeMap<String, Option<String>>,
    /// Replacement `identify.toml`; omit or send `null` to keep the one on
    /// disk. At most 256 KiB once written as TOML.
    #[serde(default)]
    pub config: Option<UserConfig>,
}

/// Loaded generation, Magika state and source counts.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[non_exhaustive]
pub struct Status {
    /// Generation of the loaded sources; increases with every change.
    pub generation: u64,
    /// When the loaded sources were compiled, in Unix seconds.
    pub loaded_at_unix: i64,
    /// Error of the last failed reload while the sources on disk do not
    /// compile (the previous sources stay loaded); `null` otherwise.
    pub last_error: Option<String>,
    /// Magika model state.
    pub magika: MagikaStatus,
    /// Loaded source counts.
    pub counts: Counts,
}

/// Whether the Magika stage can run.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[non_exhaustive]
pub struct MagikaStatus {
    /// Whether the model loaded; without it the Magika stage is skipped.
    pub available: bool,
    /// Model name; `null` when unavailable.
    pub model: Option<String>,
    /// Why the model did not load; `null` when available.
    pub error: Option<String>,
}

/// Counts of the loaded sources.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[non_exhaustive]
pub struct Counts {
    /// User mapping rows.
    pub user_mapping_rows: usize,
    /// Stock mapping rows.
    pub stock_mapping_rows: usize,
    /// User YARA rules (typed or not).
    pub user_yara_rules: usize,
    /// Stock YARA rules (typed or not).
    pub stock_yara_rules: usize,
    /// Disabled stock YARA rules.
    pub disabled_stock_rules: usize,
    /// User magic files.
    pub user_magic_files: usize,
    /// User Magika label overrides.
    pub user_magika_labels: usize,
}

/// Every rule and magic file, user files first.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[non_exhaustive]
pub struct Sources {
    /// YARA files: the user files by name, then the stock `al4.yar`.
    pub rules: Vec<SourceFile>,
    /// Magic files: the user files by name, then the stock `al4.magic`.
    pub magic: Vec<SourceFile>,
    /// Etag of `identify.toml`; `null` when the file does not exist.
    pub config_etag: Option<String>,
}

/// One source file.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[non_exhaustive]
pub struct SourceFile {
    /// File name.
    pub name: String,
    /// Stock or user.
    pub origin: Origin,
    /// Lowercase hex SHA-256 of the contents; send it as `If-Match` to
    /// replace or delete the file.
    pub etag: Option<String>,
    /// Size in bytes.
    pub size: u64,
    /// Loaded rules declared in the file (YARA files only).
    pub rules: Vec<RuleSummary>,
}

/// One loaded YARA rule.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[non_exhaustive]
pub struct RuleSummary {
    /// YARA namespace: `stock` for stock rules, `default` for user rules.
    pub namespace: String,
    /// Rule identifier.
    pub name: String,
    /// The rule's `type` metadata: the artifact type it assigns; `null` for
    /// rules without one.
    pub artifact_type: Option<String>,
    /// The rule's `score` metadata (default 0).
    pub score: i64,
    /// The rule's `applies_to` metadata; `null` when absent.
    pub applies_to: Option<String>,
    /// Whether the rule is declared `private`.
    pub private: bool,
    /// `false` for stock rules listed in `disabled_stock_rules`.
    pub enabled: bool,
}

/// Contents of one source file.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[non_exhaustive]
pub struct SourceContent {
    /// File name.
    pub name: String,
    /// Stock or user.
    pub origin: Origin,
    /// File contents; invalid UTF-8 is replaced with U+FFFD.
    pub content: String,
    /// Lowercase hex SHA-256 of the file's bytes; send it as `If-Match` to
    /// replace or delete the file.
    pub etag: String,
}

/// Result of a successful write.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Applied {
    /// Generation now loaded.
    pub generation: u64,
    /// Etag of the written file; `None` after a delete.
    pub etag: Option<String>,
}

/// The stock tables, read-only.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[non_exhaustive]
pub struct StockView {
    /// Stock mapping rows, in order.
    pub mappings: Vec<MappingRow>,
    /// Stock Magika label to artifact type map.
    pub magika_labels: BTreeMap<String, String>,
    /// Stock untrusted MIME type to fallback artifact type map.
    pub untrusted_mimes: BTreeMap<String, String>,
    /// Stock settings by artifact type.
    pub types: BTreeMap<String, TypeConfig>,
}

/// A known artifact type.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[non_exhaustive]
pub struct TypeEntry {
    /// The artifact type.
    pub artifact_type: String,
    /// Canonical extension with the leading dot; `null` if the type has none.
    pub extension: Option<String>,
    /// `user` when only user sources name the type or `identify.toml` sets
    /// its extension; `stock` otherwise.
    pub origin: Origin,
}

/// Outcome of [`Identifier::reload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reload {
    /// The sources changed and compiled; this generation is loaded.
    Reloaded {
        /// New generation.
        generation: u64,
    },
    /// The sources on disk are what is loaded.
    Unchanged,
}

/// Identification sources were applied, or a reload of them failed.
// Serialized with `"kind": "identify"`; the HTTP API's event schema adds that
// property, since utoipa ignores a struct's serde `tag`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(tag = "kind", rename = "identify")]
pub struct IdentifyEvent {
    /// Generation of the sources loaded after the event.
    pub generation: u64,
    /// `false` when a reload failed and the previous sources stay loaded.
    pub ok: bool,
    /// Why the reload failed; `null` when it succeeded.
    pub error: Option<String>,
}

/// Lowercase hex SHA-256 of `bytes`.
fn etag(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Locks `m`, recovering from poisoning: every mutex here guards either
/// `()` or a value replaced whole, so a panic elsewhere cannot leave it
/// half-updated.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn check_size(len: usize, limit: usize) -> Result<(), IdentifyError> {
    if len > limit {
        Err(IdentifyError::TooLarge { limit })
    } else {
        Ok(())
    }
}

/// Checks a write's `If-Match` against the file's current contents.
/// `content` is the new contents; `None` deletes.
fn check_precondition(
    current: Option<&[u8]>,
    content: Option<&[u8]>,
    if_match: Option<&str>,
    name: &str,
) -> Result<(), IdentifyError> {
    let if_match = if_match.map(|tag| tag.trim().trim_matches('"'));
    match (current, if_match) {
        (None, _) if content.is_none() => Err(IdentifyError::NotFound(name.to_string())),
        (Some(_), None) => Err(IdentifyError::PreconditionFailed(
            "file exists; send If-Match with its etag".to_string(),
        )),
        (Some(bytes), Some(tag)) if tag != "*" && tag != etag(bytes) => Err(
            IdentifyError::PreconditionFailed("file changed on disk".to_string()),
        ),
        (None, Some(_)) => Err(IdentifyError::PreconditionFailed(
            "file does not exist".to_string(),
        )),
        _ => Ok(()),
    }
}

/// Writes through a hidden temporary file and a rename, so watchers and
/// readers never see a partial file.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), IdentifyError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(error::io(parent))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("source");
    let tmp = parent.join(format!(".{name}.tmp"));
    std::fs::write(&tmp, bytes).map_err(error::io(&tmp))?;
    std::fs::rename(&tmp, path).map_err(error::io(path))
}

fn config_text(config: &UserConfig) -> Result<String, IdentifyError> {
    toml::to_string_pretty(config)
        .map_err(|e| IdentifyError::Sources(vec![SourceError::new(CONFIG_FILE, e.to_string())]))
}

fn summary(info: &RuleInfo) -> RuleSummary {
    RuleSummary {
        namespace: info.namespace.to_string(),
        name: info.name.clone(),
        artifact_type: info.artifact_type.clone(),
        score: info.score,
        applies_to: info.applies_to.clone(),
        private: info.private,
        enabled: info.enabled,
    }
}

/// A source a write targets.
#[derive(Clone, Copy)]
enum Target<'a> {
    File(SourceKind, &'a str),
    Config,
}

impl Target<'_> {
    fn path(self, dir: &Path) -> PathBuf {
        match self {
            Self::File(kind, name) => dir.join(kind.dir()).join(name),
            Self::Config => dir.join(CONFIG_FILE),
        }
    }

    fn label(self) -> String {
        match self {
            Self::File(kind, name) => format!("{}/{name}", kind.dir()),
            Self::Config => CONFIG_FILE.to_string(),
        }
    }

    fn apply(self, set: &mut SourceSet, content: Option<&[u8]>) {
        match (self, content) {
            (Self::File(kind, name), Some(bytes)) => {
                kind.files(set).insert(name.to_string(), bytes.to_vec());
            }
            (Self::File(kind, name), None) => {
                kind.files(set).remove(name);
            }
            (Self::Config, content) => set.config = content.map(<[u8]>::to_vec),
        }
    }
}

impl Identifier {
    /// Loaded generation, last reload error, Magika state and counts.
    pub fn status(&self) -> Status {
        let snap = self.current();
        let infos = snap.rules.infos();
        let stock_rules = infos
            .iter()
            .filter(|i| i.namespace == STOCK_NAMESPACE)
            .count();
        Status {
            generation: snap.generation,
            loaded_at_unix: snap.loaded_at_unix,
            last_error: lock(&self.last_error).clone(),
            magika: self.magika.status(),
            counts: Counts {
                user_mapping_rows: snap.mappings.user_rows(),
                stock_mapping_rows: crate::mapping::Mappings::stock_rows(),
                user_yara_rules: infos.len() - stock_rules,
                stock_yara_rules: stock_rules,
                disabled_stock_rules: snap.config.disabled_stock_rules.len(),
                user_magic_files: snap.user_magic_files,
                user_magika_labels: snap.config.magika_labels.len(),
            },
        }
    }

    /// Rule and magic files on disk (user, then stock) with the loaded
    /// rules of each YARA file.
    ///
    /// # Errors
    ///
    /// [`IdentifyError::Io`] when the source directory cannot be read.
    pub fn sources(&self) -> Result<Sources, IdentifyError> {
        let snap = self.current();
        let infos = snap.rules.infos();
        let user_files = |kind: SourceKind| -> Result<Vec<SourceFile>, IdentifyError> {
            let keep = match kind {
                SourceKind::Rules => rules::is_rule_file,
                SourceKind::Magic => snapshot::is_magic_file,
            };
            Ok(read_files(&self.dir.join(kind.dir()), keep)?
                .into_iter()
                .map(|(name, bytes)| SourceFile {
                    rules: infos
                        .iter()
                        .filter(|i| i.file.as_deref() == Some(name.as_str()))
                        .map(summary)
                        .collect(),
                    etag: Some(etag(&bytes)),
                    size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                    origin: Origin::User,
                    name,
                })
                .collect())
        };
        let stock_file = |kind: SourceKind, rules: Vec<RuleSummary>| {
            let (name, content) = kind.stock();
            SourceFile {
                name: name.to_string(),
                origin: Origin::Stock,
                etag: Some(etag(content.as_bytes())),
                size: u64::try_from(content.len()).unwrap_or(u64::MAX),
                rules,
            }
        };
        let mut rules = user_files(SourceKind::Rules)?;
        rules.push(stock_file(
            SourceKind::Rules,
            infos
                .iter()
                .filter(|i| i.namespace == STOCK_NAMESPACE)
                .map(summary)
                .collect(),
        ));
        let mut magic = user_files(SourceKind::Magic)?;
        magic.push(stock_file(SourceKind::Magic, Vec::new()));
        Ok(Sources {
            rules,
            magic,
            config_etag: read_optional(&self.dir.join(CONFIG_FILE))?.map(|b| etag(&b)),
        })
    }

    /// Contents of one rule or magic file.
    ///
    /// # Errors
    ///
    /// [`IdentifyError::InvalidName`] for a malformed user file name,
    /// [`IdentifyError::NotFound`] when the file does not exist, and
    /// [`IdentifyError::Io`] when it cannot be read.
    pub fn read_source(
        &self,
        kind: SourceKind,
        origin: Origin,
        name: &str,
    ) -> Result<SourceContent, IdentifyError> {
        let (content, origin) = match origin {
            Origin::Stock => {
                let (stock_name, content) = kind.stock();
                if name != stock_name {
                    return Err(IdentifyError::NotFound(format!(
                        "stock {}/{name}",
                        kind.dir()
                    )));
                }
                (content.as_bytes().to_vec(), Origin::Stock)
            }
            Origin::User => {
                kind.check_name(name)?;
                let path = Target::File(kind, name).path(&self.dir);
                let bytes = read_optional(&path)?
                    .ok_or_else(|| IdentifyError::NotFound(format!("{}/{name}", kind.dir())))?;
                (bytes, Origin::User)
            }
        };
        Ok(SourceContent {
            name: name.to_string(),
            origin,
            etag: etag(&content),
            content: String::from_utf8_lossy(&content).into_owned(),
        })
    }

    /// Creates or replaces a user rule or magic file once the resulting
    /// sources compile. Creating needs no `if_match`; replacing needs the
    /// file's etag (or `*`).
    ///
    /// # Errors
    ///
    /// [`IdentifyError::InvalidName`], [`IdentifyError::TooLarge`] (1 MiB),
    /// [`IdentifyError::PreconditionFailed`], [`IdentifyError::Sources`]
    /// when the result does not compile (nothing is written), and
    /// [`IdentifyError::Io`].
    pub fn put_source(
        &self,
        kind: SourceKind,
        name: &str,
        content: &str,
        if_match: Option<&str>,
    ) -> Result<Applied, IdentifyError> {
        kind.check_name(name)?;
        check_size(content.len(), SOURCE_LIMIT)?;
        self.apply_change(Target::File(kind, name), Some(content.as_bytes()), if_match)
    }

    /// Deletes a user rule or magic file once the remaining sources compile.
    ///
    /// # Errors
    ///
    /// [`IdentifyError::InvalidName`], [`IdentifyError::NotFound`],
    /// [`IdentifyError::PreconditionFailed`] when `if_match` is not the
    /// file's etag (or `*`), [`IdentifyError::Sources`] and
    /// [`IdentifyError::Io`].
    pub fn delete_source(
        &self,
        kind: SourceKind,
        name: &str,
        if_match: &str,
    ) -> Result<Applied, IdentifyError> {
        kind.check_name(name)?;
        self.apply_change(Target::File(kind, name), None, Some(if_match))
    }

    /// The user configuration on disk and its etag (`None`: no file).
    ///
    /// # Errors
    ///
    /// [`IdentifyError::Sources`] when `identify.toml` does not parse, and
    /// [`IdentifyError::Io`].
    pub fn config(&self) -> Result<(UserConfig, Option<String>), IdentifyError> {
        let Some(bytes) = read_optional(&self.dir.join(CONFIG_FILE))? else {
            return Ok((UserConfig::default(), None));
        };
        let config = std::str::from_utf8(&bytes)
            .map_err(|e| e.to_string())
            .and_then(UserConfig::parse)
            .map_err(|e| IdentifyError::Sources(vec![SourceError::new(CONFIG_FILE, e)]))?;
        Ok((config, Some(etag(&bytes))))
    }

    /// Replaces `identify.toml` once the resulting sources compile. Comments
    /// of a hand-edited file are not preserved.
    ///
    /// # Errors
    ///
    /// As [`Identifier::put_source`], with a 256 KiB limit.
    pub fn put_config(
        &self,
        config: &UserConfig,
        if_match: Option<&str>,
    ) -> Result<Applied, IdentifyError> {
        let text = config_text(config)?;
        check_size(text.len(), CONFIG_LIMIT)?;
        self.apply_change(Target::Config, Some(text.as_bytes()), if_match)
    }

    /// The stock tables.
    pub fn stock(&self) -> StockView {
        StockView {
            mappings: stock_rows().to_vec(),
            magika_labels: stock_magika_labels().clone(),
            untrusted_mimes: stock_untrusted_mimes().clone(),
            types: types::stock_types().clone(),
        }
    }

    /// Checks that the sources on disk with `draft` applied compile.
    ///
    /// # Errors
    ///
    /// [`IdentifyError::Sources`] listing every problem,
    /// [`IdentifyError::InvalidName`], [`IdentifyError::TooLarge`] and
    /// [`IdentifyError::Io`].
    pub fn validate(&self, draft: &Draft) -> Result<(), IdentifyError> {
        let sources = self.draft_sources(draft)?;
        let _guard = lock(&self.draft_lock);
        self.build(&sources, 0).map(drop)
    }

    /// Identifies `data` with the loaded sources and, given a draft, with
    /// the sources on disk plus the draft (trace generation 0).
    ///
    /// # Errors
    ///
    /// As [`Identifier::validate`] for the draft.
    pub fn test(
        &self,
        data: &[u8],
        file_name: Option<&str>,
        draft: Option<&Draft>,
    ) -> Result<(Identification, Option<Identification>), IdentifyError> {
        let drafted = draft
            .map(|d| {
                let sources = self.draft_sources(d)?;
                let _guard = lock(&self.draft_lock);
                self.build(&sources, 0)
            })
            .transpose()?;
        let saved = engine::run(&self.current(), self.magika, data, file_name);
        let drafted = drafted.map(|s| engine::run(&s, self.magika, data, file_name));
        Ok((saved, drafted))
    }

    /// Every type the loaded sources can assign, with its extension.
    pub fn types(&self) -> Vec<TypeEntry> {
        static MAGIC_TYPE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"custom:\s*([^\s,]+)").expect("valid regex"));
        let snap = self.current();
        let mut all: BTreeMap<String, (Option<String>, Origin)> = BTreeMap::new();
        for (t, cfg) in types::stock_types() {
            all.insert(t.clone(), (cfg.extension.clone(), Origin::Stock));
        }
        let stock_names = stock_rows()
            .iter()
            .map(|r| r.artifact_type.as_str())
            .chain(stock_magika_labels().values().map(String::as_str))
            .chain(stock_untrusted_mimes().values().map(String::as_str))
            .chain(refine::output_types())
            .chain(
                MAGIC_TYPE
                    .captures_iter(stock::MAGIC)
                    .filter_map(|c| c.get(1))
                    .map(|m| m.as_str()),
            );
        let rule_types =
            snap.rules.infos().iter().filter_map(|i| {
                Some((i.artifact_type.as_deref()?, i.namespace == STOCK_NAMESPACE))
            });
        let user_names = snap
            .config
            .mapping
            .iter()
            .map(|r| r.artifact_type.as_str())
            .chain(snap.config.magika_labels.values().map(String::as_str))
            .chain(snap.config.untrusted_mimes.values().map(String::as_str));
        let named = stock_names
            .map(|t| (t, true))
            .chain(rule_types)
            .chain(user_names.map(|t| (t, false)));
        for (t, stock) in named {
            if t.contains('{') {
                continue;
            }
            let origin = if stock { Origin::Stock } else { Origin::User };
            all.entry(t.to_string()).or_insert((None, origin));
        }
        for (t, cfg) in &snap.config.types {
            let entry = all.entry(t.clone()).or_insert((None, Origin::User));
            if cfg.extension.is_some() {
                *entry = (cfg.extension.clone(), Origin::User);
            }
        }
        all.into_iter()
            .map(|(artifact_type, (extension, origin))| TypeEntry {
                artifact_type,
                extension,
                origin,
            })
            .collect()
    }

    /// Events for every applied change and failed reload.
    pub fn subscribe(&self) -> broadcast::Receiver<IdentifyEvent> {
        self.events.subscribe()
    }

    /// Recompiles the sources on disk and swaps them in when they compile;
    /// otherwise keeps the loaded ones and records the error (see
    /// [`Status::last_error`]). Sources identical to the loaded ones are
    /// [`Reload::Unchanged`].
    ///
    /// # Errors
    ///
    /// [`IdentifyError::Sources`] when the sources do not compile, and
    /// [`IdentifyError::Io`] when they cannot be read.
    pub fn reload(&self) -> Result<Reload, IdentifyError> {
        let _guard = lock(&self.write_lock);
        let current = self.current();
        let built = SourceSet::read(&self.dir).and_then(|sources| {
            if sources.fingerprint() == current.fingerprint {
                return Ok(None);
            }
            self.build(&sources, current.generation + 1).map(Some)
        });
        match built {
            Ok(Some(snapshot)) => {
                let generation = snapshot.generation;
                self.install(snapshot);
                Ok(Reload::Reloaded { generation })
            }
            Ok(None) => {
                // Broken files restored to what is loaded: nothing to swap,
                // but the error no longer applies.
                if lock(&self.last_error).take().is_some() {
                    let _ = self.events.send(IdentifyEvent {
                        generation: current.generation,
                        ok: true,
                        error: None,
                    });
                }
                Ok(Reload::Unchanged)
            }
            Err(e) => {
                let message = e.to_string();
                *lock(&self.last_error) = Some(message.clone());
                let _ = self.events.send(IdentifyEvent {
                    generation: current.generation,
                    ok: false,
                    error: Some(message),
                });
                Err(e)
            }
        }
    }

    fn install(&self, snapshot: Snapshot) {
        let generation = snapshot.generation;
        self.snapshot.store(Arc::new(snapshot));
        *lock(&self.last_error) = None;
        let _ = self.events.send(IdentifyEvent {
            generation,
            ok: true,
            error: None,
        });
    }

    /// The write protocol: precondition, compile the result, write, swap.
    fn apply_change(
        &self,
        target: Target<'_>,
        content: Option<&[u8]>,
        if_match: Option<&str>,
    ) -> Result<Applied, IdentifyError> {
        let _guard = lock(&self.write_lock);
        let path = target.path(&self.dir);
        let current = read_optional(&path)?;
        check_precondition(current.as_deref(), content, if_match, &target.label())?;
        let mut sources = SourceSet::read(&self.dir)?;
        target.apply(&mut sources, content);
        let generation = self.current().generation + 1;
        let snapshot = self.build(&sources, generation)?;
        match content {
            Some(bytes) => write_atomic(&path, bytes)?,
            None => std::fs::remove_file(&path).map_err(error::io(&path))?,
        }
        self.install(snapshot);
        Ok(Applied {
            generation,
            etag: content.map(etag),
        })
    }

    fn draft_sources(&self, draft: &Draft) -> Result<SourceSet, IdentifyError> {
        let mut sources = SourceSet::read(&self.dir)?;
        for (kind, files) in [
            (SourceKind::Rules, &draft.rules),
            (SourceKind::Magic, &draft.magic),
        ] {
            for (name, content) in files {
                kind.check_name(name)?;
                if let Some(c) = content {
                    check_size(c.len(), SOURCE_LIMIT)?;
                }
                Target::File(kind, name).apply(&mut sources, content.as_deref().map(str::as_bytes));
            }
        }
        if let Some(config) = &draft.config {
            let text = config_text(config)?;
            check_size(text.len(), CONFIG_LIMIT)?;
            sources.config = Some(text.into_bytes());
        }
        Ok(sources)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Identify, Stage};

    const RULE: &str = r#"rule mbx_foo { meta: type = "archive/foo" score = 100 strings: $m = "FOO1" condition: $m at 0 }"#;

    fn open() -> (tempfile::TempDir, Identifier) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let id =
            Identifier::open(&tmp.path().join("src"), &tmp.path().join("cache")).expect("open");
        (tmp, id)
    }

    #[test]
    fn unchanged_magic_files_keep_the_loaded_magic_set() {
        let (_tmp, id) = open();
        assert!(Arc::ptr_eq(&id.current().magic, &id.stock_magic));
        id.put_source(
            SourceKind::Magic,
            "t.magic",
            "0 string MBXT custom: archive/t\n",
            None,
        )
        .expect("magic compiles");
        let with_magic = Arc::clone(&id.current().magic);
        assert!(!Arc::ptr_eq(&with_magic, &id.stock_magic));
        id.put_source(SourceKind::Rules, "foo.yar", RULE, None)
            .expect("rule compiles");
        assert!(
            Arc::ptr_eq(&id.current().magic, &with_magic),
            "a rule change reuses the magic set, so threads keep their cookie"
        );
        assert_eq!(
            id.describe(b"MBXT data"),
            id.identify(b"MBXT data", None).description
        );
    }

    #[test]
    fn invalid_magic_is_reported_per_file() {
        let (_tmp, id) = open();
        let err = id
            .put_source(
                SourceKind::Magic,
                "bad.magic",
                "0 strang MBX custom: x\n",
                None,
            )
            .expect_err("invalid magic");
        let IdentifyError::Sources(errors) = err else {
            panic!("expected source errors, got {err:?}");
        };
        assert_eq!(errors[0].source, "magic/bad.magic", "{errors:?}");
    }

    #[test]
    fn put_requires_if_match_to_replace() {
        let (_tmp, id) = open();
        let first = id
            .put_source(SourceKind::Rules, "foo.yar", RULE, None)
            .expect("create without If-Match");
        assert_eq!(first.generation, 2);
        assert_eq!(id.identify(b"FOO1 data", None).artifact_type, "archive/foo");
        let again = id.put_source(SourceKind::Rules, "foo.yar", RULE, None);
        assert!(
            matches!(again, Err(IdentifyError::PreconditionFailed(_))),
            "{again:?}"
        );
        let stale = id.put_source(SourceKind::Rules, "foo.yar", RULE, Some("\"deadbeef\""));
        assert!(
            matches!(stale, Err(IdentifyError::PreconditionFailed(_))),
            "{stale:?}"
        );
        let etag = first.etag.expect("etag");
        let replaced = id
            .put_source(
                SourceKind::Rules,
                "foo.yar",
                RULE,
                Some(&format!("\"{etag}\"")),
            )
            .expect("replace with etag");
        assert_eq!(replaced.generation, 3);
        let missing = id.delete_source(SourceKind::Rules, "nope.yar", "*");
        assert!(
            matches!(missing, Err(IdentifyError::NotFound(_))),
            "{missing:?}"
        );
        let deleted = id
            .delete_source(
                SourceKind::Rules,
                "foo.yar",
                replaced.etag.as_deref().expect("etag"),
            )
            .expect("delete");
        assert_eq!(deleted.generation, 4);
        assert_ne!(id.identify(b"FOO1 data", None).artifact_type, "archive/foo");
    }

    #[test]
    fn invalid_sources_are_not_written() {
        let (_tmp, id) = open();
        let err = id
            .put_source(SourceKind::Rules, "bad.yar", "rule {", None)
            .expect_err("invalid YARA");
        let IdentifyError::Sources(errors) = err else {
            panic!("expected source errors, got {err:?}");
        };
        assert_eq!(errors[0].source, "rules/bad.yar");
        assert!(!id.dir().join("rules/bad.yar").exists());
        assert_eq!(id.status().generation, 1);
        let name = id.put_source(SourceKind::Rules, "Bad Name.yar", RULE, None);
        assert!(
            matches!(name, Err(IdentifyError::InvalidName(_))),
            "{name:?}"
        );
        let big = "x".repeat(SOURCE_LIMIT + 1);
        let size = id.put_source(SourceKind::Rules, "big.yar", &big, None);
        assert!(
            matches!(size, Err(IdentifyError::TooLarge { .. })),
            "{size:?}"
        );
    }

    #[test]
    fn reload_tracks_disk_and_reports_errors() {
        let (_tmp, id) = open();
        let mut events = id.subscribe();
        id.put_source(SourceKind::Rules, "foo.yar", RULE, None)
            .expect("put");
        assert!(events.try_recv().expect("put event").ok);
        assert_eq!(
            id.reload().expect("reload"),
            Reload::Unchanged,
            "API writes are loaded"
        );

        let path = id.dir().join("rules/foo.yar");
        std::fs::write(&path, "rule {").expect("break the file by hand");
        assert!(id.reload().is_err());
        assert!(id.status().last_error.is_some());
        assert_eq!(
            id.identify(b"FOO1 data", None).artifact_type,
            "archive/foo",
            "old rules apply"
        );
        let failed = events.try_recv().expect("failure event");
        assert!(!failed.ok && failed.error.is_some());

        std::fs::write(&path, RULE.replace("archive/foo", "archive/bar")).expect("fix");
        assert_eq!(
            id.reload().expect("reload"),
            Reload::Reloaded { generation: 3 }
        );
        assert!(id.status().last_error.is_none());
        assert!(events.try_recv().expect("fixed event").ok);
        assert_eq!(id.identify(b"FOO1 data", None).artifact_type, "archive/bar");
    }

    #[test]
    fn draft_test_leaves_saved_sources_alone() {
        let (_tmp, id) = open();
        let draft = Draft {
            rules: BTreeMap::from([("foo.yar".to_string(), Some(RULE.to_string()))]),
            ..Draft::default()
        };
        id.validate(&draft).expect("draft compiles");
        let (saved, drafted) = id.test(b"FOO1 data", None, Some(&draft)).expect("test");
        let drafted = drafted.expect("draft result");
        assert_eq!(drafted.artifact_type, "archive/foo");
        assert_eq!(drafted.trace.decided_by, Stage::Yara);
        assert_ne!(saved.artifact_type, "archive/foo");
        assert_eq!(id.status().generation, 1);
        let bad = Draft {
            rules: BTreeMap::from([("bad.yar".to_string(), Some("rule {".to_string()))]),
            ..Draft::default()
        };
        assert!(matches!(id.validate(&bad), Err(IdentifyError::Sources(_))));
    }

    #[test]
    fn config_round_trip_and_disabled_rules() {
        let (_tmp, id) = open();
        assert_eq!(id.config().expect("config"), (UserConfig::default(), None));
        let bad = UserConfig {
            disabled_stock_rules: vec!["no_such_rule".into()],
            ..UserConfig::default()
        };
        let err = id.put_config(&bad, None).expect_err("unknown stock rule");
        let IdentifyError::Sources(errors) = err else {
            panic!("expected source errors, got {err:?}");
        };
        assert_eq!(errors[0].source, "identify.toml");
        let good = UserConfig {
            disabled_stock_rules: vec!["code_javascript".into()],
            ..UserConfig::default()
        };
        let applied = id.put_config(&good, None).expect("put config");
        let (loaded, etag) = id.config().expect("config");
        assert_eq!(loaded, good);
        assert_eq!(etag, applied.etag);
        assert_eq!(id.status().counts.disabled_stock_rules, 1);
        let listed = id.sources().expect("sources");
        let stock = listed.rules.last().expect("stock file");
        assert_eq!(stock.origin, Origin::Stock);
        assert!(
            stock
                .rules
                .iter()
                .any(|r| r.name == "code_javascript" && !r.enabled)
        );
        assert!(
            id.types()
                .iter()
                .any(|t| t.artifact_type == "code/javascript")
        );
    }
}
