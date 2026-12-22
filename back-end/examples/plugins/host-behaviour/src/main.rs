//! `host-behaviour`: normalises the bundle of one detonation collector
//! (`guest-rustinel` or `guest-cape-monitor`) into `malbox.behaviour/1`
//! events, scopes them to the sample's processes, evaluates SigmaHQ rules
//! and Malbox sequence rules, scores the result and reports it.
//!
//! Each bundle is evaluated on its own. The design is recorded in
//! `research/behaviour-detection.md`.

extern crate malbox_plugin_sdk as malbox;

mod bundle;
mod capemon;
mod event;
mod report;
mod routes;
mod rustinel;
mod scope;
mod score;
mod sequence;
mod sigma;

use bundle::Collector;
use event::Note;
use flate2::{Compression, write::GzEncoder};
use malbox::prelude::*;
use std::io::{self, BufReader, BufWriter, Write};
use std::sync::OnceLock;

/// Largest compressed `behaviour/events.ndjson.gz` pushed.
const MAX_EVENTS_ARTIFACT_BYTES: u64 = 200 << 20;
/// Each structured result has a separate reservation before keeping events.
const MAX_JSON_BYTES: usize = 8 << 20;
const EVENTS_ARTIFACT: &str = "behaviour/events.ndjson.gz";

#[derive(Default)]
struct Behaviour {
    rules: OnceLock<Rules>,
}

/// Rules loaded once at start.
struct Rules {
    sigma: sigma::SigmaRules,
    sequences: Vec<sequence::Rule>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Params {
    list_out_of_scope: bool,
}

#[malbox::handlers]
impl Behaviour {
    #[malbox::on_start]
    fn init(&self) -> Result<()> {
        let dir = malbox::data_dir("sigma").ok_or_else(|| {
            SdkError::Init("dataset 'sigma' is not installed; reinstall host-behaviour".into())
        })?;
        let sigma = sigma::SigmaRules::load_dir(&dir).map_err(SdkError::Init)?;
        let sequences = sequence::shipped().map_err(SdkError::Init)?;
        info!(
            sigma_files = sigma.stats.files,
            sigma_loaded = sigma.stats.loaded,
            sigma_failed = sigma.stats.failed,
            sigma_correlation_skipped = sigma.stats.correlation_skipped,
            sequence_rules = sequences.len(),
            "rules loaded"
        );
        self.rules
            .set(Rules { sigma, sequences })
            .map_err(|_rules| SdkError::Init("host-behaviour started twice".into()))
    }

    #[malbox::analyze_artifact]
    fn analyze(&self, ctx: &Context) -> Result<()> {
        let rules = self
            .rules
            .get()
            .ok_or_else(|| SdkError::Init("host-behaviour not started".into()))?;
        analyze(ctx, rules)
    }
}

fn analyze(ctx: &Context, rules: &Rules) -> Result<()> {
    let params: Params = ctx.task().parse_params()?;
    ctx.progress(0.05, "reading the collector bundle")?;
    let file = std::fs::File::open(ctx.task().sample_path())?;
    let read = bundle::read(
        BufReader::new(file),
        bundle::MAX_UNPACKED_BYTES,
        bundle::wanted,
    );
    let normalized = read.and_then(|(collector, files)| match collector {
        Collector::Rustinel => rustinel::normalize(&files),
        Collector::Capemon => capemon::normalize(&files),
    });
    let bundle = match normalized {
        Ok(bundle) => bundle,
        Err(e) => {
            warn!(task_id = ctx.task().id(), error = %e, "bundle not evaluated");
            return ctx
                .results()
                .push(report::failure(&e).into_plugin_result()?);
        }
    };

    ctx.progress(0.3, "evaluating rules")?;
    let scope = scope::compute(&bundle);
    let sigma_hits = rules.sigma.evaluate(&bundle.events, &scope);
    let sequence_hits = sequence::run(&rules.sequences, &bundle.events, &scope);
    let score = score::score(
        sigma_hits.rules.values().map(|r| &r.first),
        &sequence_hits,
        scope.fallback,
    );

    ctx.progress(0.8, "writing results")?;
    let limit = ctx
        .task()
        .remaining_bytes()
        .unwrap_or(u64::MAX)
        .saturating_sub(2 * MAX_JSON_BYTES as u64)
        .min(MAX_EVENTS_ARTIFACT_BYTES);
    let events = encode_events(
        &bundle.events,
        usize::try_from(limit).expect("at most 200 MiB"),
    )?;
    let mut notes = Vec::new();
    if events.is_none() {
        notes.push(Note::new(
            CalloutLevel::Note,
            format!(
                "Normalised events not kept: compressed size exceeds the available {limit} bytes."
            ),
        ));
    }
    let analysis = report::Analysis {
        bundle: &bundle,
        scope: &scope,
        sigma_stats: rules.sigma.stats,
        sequence_rules: rules.sequences.len(),
        sigma: &sigma_hits,
        sequence: &sequence_hits,
        score,
        list_out_of_scope: params.list_out_of_scope,
        notes: &notes,
    };
    let results = ctx.results();
    for result in report::results(&analysis)? {
        results.push(result)?;
    }
    if let Some(events) = events {
        results.push_artifact(
            EVENTS_ARTIFACT,
            ArtifactSource::Bytes(events),
            ArtifactOpts::new(ArtifactRelation::Output).analyze(false),
        )?;
    }
    info!(
        task_id = ctx.task().id(),
        events = bundle.events.len(),
        sigma = sigma_hits.total,
        sequences = sequence_hits.len(),
        score = score.score,
        "bundle evaluated"
    );
    Ok(())
}

/// Stop encoders at the byte limit, including gzip headers and trailers.
/// Never publish a partial document or mask unrelated encoding errors.
struct LimitedBuffer {
    data: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl Write for LimitedBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit - self.data.len() {
            self.exceeded = true;
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.data.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode(
    limit: usize,
    write: impl FnOnce(&mut LimitedBuffer) -> Result<()>,
) -> Result<Option<Vec<u8>>> {
    let mut out = LimitedBuffer {
        data: Vec::new(),
        limit,
        exceeded: false,
    };
    let result = write(&mut out);
    if out.exceeded {
        Ok(None)
    } else {
        result.map(|()| Some(out.data))
    }
}

fn encode_events(events: &[event::Event], limit: usize) -> Result<Option<Vec<u8>>> {
    encode(limit, |out| {
        let mut gz = GzEncoder::new(out, Compression::default());
        {
            let mut writer = BufWriter::new(&mut gz);
            for event in events {
                event.write_line(&mut writer)?;
                writer.write_all(b"\n")?;
            }
            writer.flush()?;
        }
        gz.finish()?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn gzip_limit_includes_trailer_and_never_returns_partial_data() {
        let events = [scope::tests::event(
            1,
            event::Kind::Other,
            2,
            serde_json::json!({"n": 123}),
        )];
        let data = encode_events(&events, 4096).unwrap().unwrap();
        assert!(encode_events(&events, data.len() - 1).unwrap().is_none());
        let exact = encode_events(&events, data.len()).unwrap().unwrap();
        let mut line = Vec::new();
        flate2::read::GzDecoder::new(&exact[..])
            .read_to_end(&mut line)
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&line).unwrap()["fields"]["n"],
            123
        );
    }
}
