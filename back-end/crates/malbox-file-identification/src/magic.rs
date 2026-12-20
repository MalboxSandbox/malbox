//! libmagic: the system database (MIME type and description) and the custom
//! rule files (stock `al4.magic` plus user `magic/*.magic`) whose matches
//! read `custom: <type>`.

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::Once;
use std::sync::atomic::{AtomicU64, Ordering};

use magic::cookie::{DatabasePaths, Flags, Load};
use tracing::warn;

thread_local! {
    static DESCRIPTION_COOKIE: Option<magic::Cookie<Load>> = load_system(Flags::default());
    static MIME_COOKIE: Option<magic::Cookie<Load>> = load_system(Flags::MIME_TYPE);
    /// Custom-rule cookie of this thread and the magic generation it was
    /// loaded for (`None` cookie: loading failed for that generation).
    static CUSTOM_COOKIE: RefCell<Option<(u64, Option<magic::Cookie<Load>>)>> =
        const { RefCell::new(None) };
}

static WARN_ONCE: Once = Once::new();

fn warn_once(msg: &str) {
    WARN_ONCE.call_once(|| warn!("{msg}"));
}

fn load_system(flags: Flags) -> Option<magic::Cookie<Load>> {
    let cookie = match magic::Cookie::open(flags) {
        Ok(c) => c,
        Err(e) => {
            warn_once(&format!("failed to open libmagic cookie: {e}"));
            return None;
        }
    };
    match cookie.load(&DatabasePaths::default()) {
        Ok(c) => Some(c),
        Err(e) => {
            warn_once(&format!("failed to load libmagic database: {e}"));
            None
        }
    }
}

/// `(description, mime)` from the system database.
pub(crate) fn system(data: &[u8]) -> Result<(String, String), String> {
    let description = DESCRIPTION_COOKIE.with(|c| c.as_ref().map(|c| c.buffer(data)));
    let mime = MIME_COOKIE.with(|c| c.as_ref().map(|c| c.buffer(data)));
    match (description, mime) {
        (Some(Ok(d)), Some(Ok(m))) => Ok((d, m)),
        (Some(Err(e)), _) | (_, Some(Err(e))) => Err(format!("libmagic failed: {e}")),
        _ => Err("libmagic unavailable".to_string()),
    }
}

/// Source of unique magic generations: every compiled set of magic files
/// gets its own, so a thread never reuses a cookie loaded for another set.
static MAGIC_GENERATION: AtomicU64 = AtomicU64::new(1);

/// The custom magic files of one snapshot. Snapshots whose user magic files
/// are identical share one set, so threads keep their loaded cookie.
#[derive(Debug)]
pub(crate) struct MagicSet {
    generation: u64,
    /// Digest of the user magic files the set was built from.
    user_digest: [u8; 32],
    /// Files libmagic loads.
    paths: Vec<PathBuf>,
    /// Holds the set's copies of the user files.
    _dir: Option<tempfile::TempDir>,
}

impl MagicSet {
    /// `paths` must stay readable while the set is in use; `dir` (if any)
    /// is kept alive with it. `user_digest` identifies the user magic files.
    pub(crate) fn new(
        paths: Vec<PathBuf>,
        dir: Option<tempfile::TempDir>,
        user_digest: [u8; 32],
    ) -> Self {
        Self {
            generation: MAGIC_GENERATION.fetch_add(1, Ordering::Relaxed),
            user_digest,
            paths,
            _dir: dir,
        }
    }

    /// Digest of the user magic files the set was built from.
    pub(crate) fn user_digest(&self) -> &[u8; 32] {
        &self.user_digest
    }
}

fn open_custom(paths: &[PathBuf]) -> Result<magic::Cookie<Load>, String> {
    let cookie = magic::Cookie::open(Flags::CONTINUE | Flags::RAW).map_err(|e| e.to_string())?;
    let db = DatabasePaths::try_from(paths).map_err(|e| e.to_string())?;
    cookie.load(&db).map_err(|e| e.to_string())
}

/// Checks that libmagic loads `paths`; the error is libmagic's message.
pub(crate) fn validate(paths: &[PathBuf]) -> Result<(), String> {
    open_custom(paths).map(drop)
}

/// The type of the first `custom: <type>` match, if any.
pub(crate) fn custom(set: &MagicSet, data: &[u8]) -> Result<Option<String>, String> {
    CUSTOM_COOKIE.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.as_ref().is_none_or(|(g, _)| *g != set.generation) {
            let cookie = open_custom(&set.paths)
                .inspect_err(|e| warn!(error = %e, "custom magic rules failed to load"))
                .ok();
            *slot = Some((set.generation, cookie));
        }
        let Some((_, Some(cookie))) = slot.as_ref() else {
            return Err("custom magic rules failed to load".to_string());
        };
        let out = cookie.buffer(data).map_err(|e| e.to_string())?;
        Ok(custom_type(&out))
    })
}

/// AL4's rule: of the matches (separated by a newline and a dash), the
/// first one starting with `custom:` names the type, up to the first comma.
fn custom_type(output: &str) -> Option<String> {
    output.split("\n- ").find_map(|segment| {
        let segment = segment.trim_start();
        let prefix = segment.get(..7)?;
        if !prefix.eq_ignore_ascii_case("custom:") {
            return None;
        }
        let t = segment[7..].split(',').next()?.trim();
        (!t.is_empty()).then(|| t.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_label_parsing() {
        assert_eq!(custom_type("data"), None);
        assert_eq!(
            custom_type("custom: archive/test, extra"),
            Some("archive/test".into())
        );
        assert_eq!(
            custom_type("ELF 64-bit\n- CUSTOM:  executable/android/oat"),
            Some("executable/android/oat".into())
        );
    }

    #[test]
    fn stock_magic_loads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("stock.magic");
        std::fs::write(&path, crate::stock::MAGIC).expect("write");
        validate(&[path]).expect("stock magic loads");
    }
}
