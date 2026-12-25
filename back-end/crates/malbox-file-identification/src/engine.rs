//! The identification stage sequence.

use crate::magika::{self, MagikaPool, Unavailable};
use crate::refine::{Facts, REFINERS};
use crate::rules::ScanOutcome;
use crate::snapshot::Snapshot;
use crate::{Identification, IdentifyTrace, Stage, TraceStep, config, magic};

/// The type so far and the stage that set it.
struct Decision {
    artifact_type: String,
    decided_by: Stage,
    detail: String,
}

struct Run {
    decision: Decision,
    steps: Vec<TraceStep>,
}

impl Run {
    /// Records a step that did not assign a type.
    fn note(&mut self, stage: Stage, outcome: impl Into<String>) {
        self.steps.push(TraceStep {
            stage,
            outcome: outcome.into(),
            artifact_type: None,
        });
    }

    /// Records a step that assigned `artifact_type`.
    fn decide(&mut self, stage: Stage, detail: String, artifact_type: String) {
        self.steps.push(TraceStep {
            stage,
            outcome: detail.clone(),
            artifact_type: Some(artifact_type.clone()),
        });
        self.decision = Decision {
            artifact_type,
            decided_by: stage,
            detail,
        };
    }

    fn refinable(&self) -> bool {
        crate::refinable(&self.decision.artifact_type)
    }
}

/// Identifies `data` with `snapshot`: empty input, libmagic, custom magic,
/// mapping table, refiners, YARA, Magika, untrusted MIME types.
pub(crate) fn run(
    snapshot: &Snapshot,
    magika: &MagikaPool,
    data: &[u8],
    file_name: Option<&str>,
) -> Identification {
    if data.is_empty() {
        return Identification {
            artifact_type: "empty".to_string(),
            mime: "application/x-empty".to_string(),
            description: "empty".to_string(),
            trace: IdentifyTrace {
                generation: snapshot.generation,
                decided_by: Stage::Empty,
                detail: "empty input".to_string(),
                steps: vec![TraceStep {
                    stage: Stage::Empty,
                    outcome: "empty input".to_string(),
                    artifact_type: Some("empty".to_string()),
                }],
            },
        };
    }
    let ext = file_name.and_then(crate::extension);
    let mut run = Run {
        decision: Decision {
            artifact_type: "unknown".to_string(),
            decided_by: Stage::Unmatched,
            detail: "no stage matched".to_string(),
        },
        steps: Vec::new(),
    };

    let (description, mime) = match magic::system(data) {
        Ok((description, mime)) => {
            run.note(Stage::Libmagic, format!("{mime}; {description}"));
            (description, mime)
        }
        Err(e) => {
            run.note(Stage::Libmagic, format!("failed: {e}"));
            (
                "unknown".to_string(),
                "application/octet-stream".to_string(),
            )
        }
    };
    let mime_lower = mime.to_lowercase();

    match magic::custom(&snapshot.magic, data) {
        Ok(Some(t)) => run.decide(Stage::CustomMagic, format!("custom: {t}"), t),
        Ok(None) => run.note(Stage::CustomMagic, "no match"),
        Err(e) => run.note(Stage::CustomMagic, format!("failed: {e}")),
    }

    if run.decision.decided_by != Stage::CustomMagic {
        match snapshot
            .mappings
            .find(&mime_lower, &description, ext.as_deref())
        {
            Some((t, row)) => run.decide(Stage::Mapping, row, t),
            None => run.note(Stage::Mapping, "no match"),
        }
    }

    refine(&mut run, data, &mime_lower, &description);

    match snapshot.rules.scan(
        data,
        &run.decision.artifact_type,
        &mime,
        &description,
        ext.as_deref(),
    ) {
        ScanOutcome::NotApplicable => {}
        ScanOutcome::NoMatch => run.note(Stage::Yara, "no match"),
        ScanOutcome::Matched {
            key,
            score,
            artifact_type,
        } => run.decide(Stage::Yara, format!("{key} score {score}"), artifact_type),
        ScanOutcome::Failed(e) => run.note(Stage::Yara, format!("failed: {e}")),
    }

    let magika_mime = magika_stage(&mut run, snapshot, magika, data);
    untrusted_stage(&mut run, snapshot, &mime_lower, magika_mime);

    let Run { decision, steps } = run;
    Identification {
        artifact_type: decision.artifact_type,
        mime,
        description,
        trace: IdentifyTrace {
            generation: snapshot.generation,
            decided_by: decision.decided_by,
            detail: decision.detail,
            steps,
        },
    }
}

/// Runs every refiner whose trigger matches the current type, in order.
fn refine(run: &mut Run, data: &[u8], mime_lower: &str, description: &str) {
    for refiner in &REFINERS {
        let facts = Facts {
            artifact_type: &run.decision.artifact_type,
            mime: mime_lower,
            description,
        };
        if !(refiner.applies)(&facts) {
            continue;
        }
        match (refiner.refine)(data, &facts) {
            Some(t) if t != run.decision.artifact_type => {
                run.decide(Stage::Refiner, format!("{}: {t}", refiner.name), t);
            }
            _ => run.note(Stage::Refiner, format!("{}: no change", refiner.name)),
        }
    }
}

/// Asks Magika about a still-unknown or plain-text file; returns the MIME
/// type it reported.
fn magika_stage(
    run: &mut Run,
    snapshot: &Snapshot,
    magika: &MagikaPool,
    data: &[u8],
) -> Option<&'static str> {
    if !run.refinable() {
        return None;
    }
    if data.len() < magika::MIN_BYTES {
        run.note(
            Stage::Magika,
            format!("skipped: below {} bytes", magika::MIN_BYTES),
        );
        return None;
    }
    match magika.identify(data) {
        Ok(prediction) => {
            if !magika::has_signature(prediction.label, data) {
                // Its MIME type names the same format: not used either.
                run.note(
                    Stage::Magika,
                    format!(
                        "label {} (rejected: the {} signature is missing)",
                        prediction.label, prediction.label
                    ),
                );
                return None;
            }
            match magika::resolve(&prediction, &snapshot.config.magika_labels) {
                Some((t, source)) => run.decide(
                    Stage::Magika,
                    format!("label {} ({source})", prediction.label),
                    t,
                ),
                None => run.note(
                    Stage::Magika,
                    format!("label {} (no decision)", prediction.label),
                ),
            }
            Some(prediction.mime_type)
        }
        Err(Unavailable::Runtime) => {
            run.note(Stage::Magika, "skipped: magika unavailable");
            None
        }
        Err(Unavailable::Failed(e)) => {
            run.note(Stage::Magika, format!("failed: {e}"));
            None
        }
    }
}

/// Falls back to the untrusted MIME table for libmagic's MIME type, then
/// Magika's.
fn untrusted_stage(
    run: &mut Run,
    snapshot: &Snapshot,
    mime_lower: &str,
    magika_mime: Option<&str>,
) {
    if !run.refinable() {
        return;
    }
    let lookup = |m: &str| {
        snapshot
            .config
            .untrusted_mimes
            .get(m)
            .or_else(|| config::stock_untrusted_mimes().get(m))
            .cloned()
    };
    let hit = lookup(mime_lower)
        .map(|t| (format!("libmagic mime {mime_lower}"), t))
        .or_else(|| {
            let m = magika_mime?;
            lookup(m).map(|t| (format!("magika mime {m}"), t))
        });
    match hit {
        Some((detail, t)) => run.decide(Stage::UntrustedMime, detail, t),
        None => run.note(Stage::UntrustedMime, "no match"),
    }
}
