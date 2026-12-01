//! The Magika content-type model: one process-wide runtime and a pool of
//! inference sessions, plus the label to type resolution.

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};

use tracing::warn;

use crate::config::stock_magika_labels;
use crate::manage::MagikaStatus;

/// Inputs shorter than this skip Magika (too little signal).
pub(crate) const MIN_BYTES: usize = 200;

/// Labels that never decide a type.
const NEVER_DECIDE: [&str; 13] = [
    "txt",
    "txtascii",
    "txtutf8",
    "txtutf16",
    "unknown",
    "undefined",
    "empty",
    "randombytes",
    "randomtxt",
    "randomascii",
    "directory",
    "symlink",
    "unsupported",
];

/// Groups whose labels map to `<group>/<label>` when no table names them.
const GENERIC_GROUPS: [&str; 7] = [
    "code",
    "document",
    "archive",
    "executable",
    "audio",
    "video",
    "font",
];

/// Magika runtime (or why it is unavailable) and idle sessions.
pub(crate) struct MagikaPool {
    runtime: Result<magika::Runtime, String>,
    /// Idle sessions, at most `max_idle`; busier moments create extra
    /// sessions that are dropped afterwards.
    sessions: Mutex<Vec<magika::Session>>,
    max_idle: usize,
}

static POOL: LazyLock<MagikaPool> = LazyLock::new(|| {
    let runtime = magika::Runtime::new().map_err(|e| format!("{e:#}"));
    if let Err(e) = &runtime {
        warn!(error = %e, "Magika is unavailable; identification continues without it");
    }
    MagikaPool {
        runtime,
        sessions: Mutex::new(Vec::new()),
        max_idle: std::thread::available_parallelism().map_or(4, std::num::NonZero::get),
    }
});

/// The process-wide pool, loading the model on first use.
pub(crate) fn pool() -> &'static MagikaPool {
    &POOL
}

/// What Magika reported.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Prediction {
    pub(crate) label: &'static str,
    pub(crate) group: &'static str,
    pub(crate) mime_type: &'static str,
}

/// Why the model gave no prediction.
#[derive(Debug)]
pub(crate) enum Unavailable {
    /// The runtime failed to load.
    Runtime,
    /// Inference failed.
    Failed(String),
}

impl MagikaPool {
    /// Identifies `data`. Blocking.
    pub(crate) fn identify(&self, data: &[u8]) -> Result<Prediction, Unavailable> {
        let runtime = self.runtime.as_ref().map_err(|_| Unavailable::Runtime)?;
        // Poisoning is harmless: the Vec is only pushed to and popped from.
        let idle = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop();
        let mut session = match idle {
            Some(s) => s,
            None => runtime
                .session()
                .map_err(|e| Unavailable::Failed(format!("{e:#}")))?,
        };
        let result = session.identify_content(data);
        let mut idle = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if idle.len() < self.max_idle {
            idle.push(session);
        }
        drop(idle);
        let info = result
            .map_err(|e| Unavailable::Failed(format!("{e:#}")))?
            .info();
        Ok(Prediction {
            label: info.label,
            group: info.group,
            mime_type: info.mime_type,
        })
    }

    pub(crate) fn status(&self) -> MagikaStatus {
        match &self.runtime {
            Ok(_) => MagikaStatus {
                available: true,
                model: Some(magika::MODEL_NAME.to_string()),
                error: None,
            },
            Err(e) => MagikaStatus {
                available: false,
                model: None,
                error: Some(e.clone()),
            },
        }
    }
}

/// Type for a prediction and where it came from (`user`, `stock`,
/// `generic`); `None` when the label does not decide.
pub(crate) fn resolve(
    prediction: &Prediction,
    user: &BTreeMap<String, String>,
) -> Option<(String, &'static str)> {
    let label = prediction.label;
    if NEVER_DECIDE.contains(&label) {
        return None;
    }
    if let Some(t) = user.get(label) {
        return Some((t.clone(), "user"));
    }
    if let Some(t) = stock_magika_labels().get(label) {
        return Some((t.clone(), "stock"));
    }
    let group = prediction.group;
    if GENERIC_GROUPS.contains(&group) {
        return Some((format!("{group}/{label}"), "generic"));
    }
    (group == "image").then(|| (format!("image/{label}"), "generic"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(label: &'static str, group: &'static str) -> Prediction {
        Prediction {
            label,
            group,
            mime_type: "x/y",
        }
    }

    #[test]
    fn label_resolution_order() {
        let user = BTreeMap::from([("javascript".to_string(), "code/js".to_string())]);
        assert_eq!(
            resolve(&p("javascript", "code"), &user),
            Some(("code/js".into(), "user"))
        );
        assert_eq!(
            resolve(&p("javascript", "code"), &BTreeMap::new()),
            Some(("code/javascript".into(), "stock"))
        );
        assert_eq!(
            resolve(&p("kotlin", "code"), &BTreeMap::new()),
            Some(("code/kotlin".into(), "generic"))
        );
        assert_eq!(
            resolve(&p("png", "image"), &BTreeMap::new()),
            Some(("image/png".into(), "generic"))
        );
        assert_eq!(resolve(&p("txt", "text"), &BTreeMap::new()), None);
        assert_eq!(resolve(&p("ini", "text"), &BTreeMap::new()), None);
    }
}
