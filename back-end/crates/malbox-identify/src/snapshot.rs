//! User sources read from disk and the immutable compiled snapshot built
//! from them (plus the stock content).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::config::UserConfig;
use crate::error::{self, IdentifyError, SourceError};
use crate::magic::{self, MagicSet};
use crate::mapping::Mappings;
use crate::rules::{self, CompiledRules};

/// User configuration file, directly in the source directory.
pub(crate) const CONFIG_FILE: &str = "identify.toml";
/// Subdirectory of user YARA files.
pub(crate) const RULES_DIR: &str = "rules";
/// Subdirectory of user magic files.
pub(crate) const MAGIC_DIR: &str = "magic";
/// The stock magic file, written to the scratch directory at startup.
pub(crate) const STOCK_MAGIC_FILE: &str = "stock.magic";

/// Whether `path` names a magic file: `*.magic`, not hidden.
pub(crate) fn is_magic_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    !name.starts_with('.') && path.extension().is_some_and(|e| e == "magic")
}

/// Contents of `path`; `None` when it does not exist.
pub(crate) fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, IdentifyError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(error::io(path)(e)),
    }
}

/// Files directly in `dir` that `keep` accepts, by name; empty when `dir`
/// does not exist.
pub(crate) fn read_files(
    dir: &Path,
    keep: fn(&Path) -> bool,
) -> Result<BTreeMap<String, Vec<u8>>, IdentifyError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(error::io(dir)(e)),
    };
    let mut files = BTreeMap::new();
    for entry in entries {
        let path = entry.map_err(error::io(dir))?.path();
        if !keep(&path) || !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let bytes = std::fs::read(&path).map_err(error::io(&path))?;
        files.insert(name.to_string(), bytes);
    }
    Ok(files)
}

/// Every user source, by name.
#[derive(Debug, Clone, Default)]
pub(crate) struct SourceSet {
    pub(crate) rules: BTreeMap<String, Vec<u8>>,
    pub(crate) magic: BTreeMap<String, Vec<u8>>,
    pub(crate) config: Option<Vec<u8>>,
}

impl SourceSet {
    /// Reads the user sources under `dir`; missing files and directories are
    /// empty.
    pub(crate) fn read(dir: &Path) -> Result<Self, IdentifyError> {
        Ok(Self {
            rules: read_files(&dir.join(RULES_DIR), rules::is_rule_file)?,
            magic: read_files(&dir.join(MAGIC_DIR), is_magic_file)?,
            config: read_optional(&dir.join(CONFIG_FILE))?,
        })
    }

    /// SHA-256 over the user magic files' names and bytes.
    pub(crate) fn magic_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for (name, bytes) in &self.magic {
            hasher.update(name.len().to_le_bytes());
            hasher.update(name.as_bytes());
            hasher.update(bytes.len().to_le_bytes());
            hasher.update(bytes);
        }
        hasher.finalize().into()
    }

    /// SHA-256 over every source's relative path and bytes.
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        let mut add = |path: &str, bytes: &[u8]| {
            hasher.update(path.len().to_le_bytes());
            hasher.update(path.as_bytes());
            hasher.update(bytes.len().to_le_bytes());
            hasher.update(bytes);
        };
        if let Some(config) = &self.config {
            add(CONFIG_FILE, config);
        }
        for (name, bytes) in &self.rules {
            add(&format!("{RULES_DIR}/{name}"), bytes);
        }
        for (name, bytes) in &self.magic {
            add(&format!("{MAGIC_DIR}/{name}"), bytes);
        }
        hasher.finalize().into()
    }
}

/// Everything one identification needs, compiled; never mutated.
#[derive(Debug)]
pub(crate) struct Snapshot {
    pub(crate) generation: u64,
    pub(crate) loaded_at_unix: i64,
    pub(crate) fingerprint: [u8; 32],
    pub(crate) config: UserConfig,
    pub(crate) mappings: Mappings,
    pub(crate) rules: CompiledRules,
    pub(crate) magic: Arc<MagicSet>,
    pub(crate) user_magic_files: usize,
}

impl Snapshot {
    /// Compiles `sources` with the stock content. `scratch` holds the stock
    /// magic file and receives copies of the user magic files; a set in
    /// `reuse` built from the same user magic files is shared instead. Every
    /// invalid source is reported.
    pub(crate) fn build(
        sources: &SourceSet,
        scratch: &Path,
        reuse: &[&Arc<MagicSet>],
        generation: u64,
    ) -> Result<Self, Vec<SourceError>> {
        let mut errors = Vec::new();
        let config_error = |m: String| SourceError::new(CONFIG_FILE, m);
        let config = match &sources.config {
            None => UserConfig::default(),
            Some(bytes) => match std::str::from_utf8(bytes)
                .map_err(|e| e.to_string())
                .and_then(UserConfig::parse)
            {
                Ok(c) => c,
                Err(e) => {
                    errors.push(config_error(e));
                    UserConfig::default()
                }
            },
        };
        errors.extend(config.validate().into_iter().map(config_error));
        let mappings = Mappings::compile(&config.mapping)
            .map_err(|es| errors.extend(es.into_iter().map(config_error)))
            .ok();
        let user_rules: Vec<(&str, &[u8])> = sources
            .rules
            .iter()
            .map(|(n, s)| (n.as_str(), s.as_slice()))
            .collect();
        let rules = CompiledRules::compile(&user_rules, &config.disabled_stock_rules)
            .map_err(|es| errors.extend(es))
            .ok();
        let digest = sources.magic_digest();
        let magic = match reuse.iter().find(|m| *m.user_digest() == digest) {
            Some(set) => Some(Arc::clone(set)),
            None => build_magic(sources, scratch, digest)
                .map(Arc::new)
                .map_err(|es| errors.extend(es))
                .ok(),
        };
        match (mappings, rules, magic) {
            (Some(mappings), Some(rules), Some(magic)) if errors.is_empty() => Ok(Self {
                generation,
                loaded_at_unix: now_unix(),
                fingerprint: sources.fingerprint(),
                config,
                mappings,
                rules,
                magic,
                user_magic_files: sources.magic.len(),
            }),
            _ => Err(errors),
        }
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or_default()
}

/// The magic set of the stock file alone (no user magic files).
pub(crate) fn stock_magic_set(scratch: &Path) -> MagicSet {
    MagicSet::new(
        vec![scratch.join(STOCK_MAGIC_FILE)],
        None,
        SourceSet::default().magic_digest(),
    )
}

/// The stock magic file plus copies of the user magic files in a fresh
/// scratch directory, checked by loading them into libmagic. `digest` is
/// [`SourceSet::magic_digest`] of `sources`.
fn build_magic(
    sources: &SourceSet,
    scratch: &Path,
    digest: [u8; 32],
) -> Result<MagicSet, Vec<SourceError>> {
    if sources.magic.is_empty() {
        return Ok(stock_magic_set(scratch));
    }
    let scratch_error = |e: std::io::Error| {
        vec![SourceError::new(
            MAGIC_DIR,
            format!("cannot prepare magic files in {}: {e}", scratch.display()),
        )]
    };
    let dir = tempfile::Builder::new()
        .prefix(".magic-")
        .tempdir_in(scratch)
        .map_err(scratch_error)?;
    // libmagic warns on stderr when it loads several text magic files, so
    // the snapshot loads one file: the stock rules, then each user file.
    let mut combined = crate::stock::MAGIC.as_bytes().to_vec();
    let mut user_paths = Vec::with_capacity(sources.magic.len());
    for (name, bytes) in &sources.magic {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).map_err(scratch_error)?;
        user_paths.push(path);
        combined.push(b'\n');
        combined.extend_from_slice(bytes);
    }
    let combined_path = dir.path().join(".combined.magic");
    std::fs::write(&combined_path, &combined).map_err(scratch_error)?;
    let paths: Vec<PathBuf> = vec![combined_path];
    if let Err(all) = magic::validate(&paths) {
        // Pinpoint the files libmagic rejects on their own.
        let mut errors: Vec<SourceError> = sources
            .magic
            .keys()
            .zip(user_paths)
            .filter_map(|(name, path)| {
                magic::validate(&[path])
                    .err()
                    .map(|e| {
                        // libmagic reports the offending line only on stderr.
                        SourceError::new(
                            format!("{MAGIC_DIR}/{name}"),
                            format!(
                                "libmagic cannot load this file ({e}); the offending line is logged on the daemon's standard error"
                            ),
                        )
                    })
            })
            .collect();
        if errors.is_empty() {
            errors.push(SourceError::new(MAGIC_DIR, all));
        }
        return Err(errors);
    }
    Ok(MagicSet::new(paths, Some(dir), digest))
}
