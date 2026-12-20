extern crate malbox_plugin_sdk as malbox;

mod email;
mod msg;
mod ole;
mod onenote;
mod ooxml;
mod pdf;
mod script;
mod swf;
mod uu;
mod vbe_tables;

use malbox::prelude::*;
use malbox_plugin_extraction::heuristics::catalog;
use malbox_plugin_extraction::names::{ExecKind, base_name, exec_kind};
use malbox_plugin_extraction::passwords;
use malbox_plugin_extraction::sink::{EntryMeta, EntrySink, Outcome};
use std::io::Read;
use uu::Alphabet;

/// Extracts embedded files from documents and decodes encoded content.
#[derive(Default)]
struct DocumentExtractor;

#[malbox::handlers]
impl DocumentExtractor {
    #[malbox::analyze_artifact]
    #[allow(
        clippy::unused_self,
        reason = "the handlers macro invokes it as a method"
    )]
    fn process(&self, ctx: &Context) -> Result<()> {
        run(ctx)
    }
}

/// Handler outcome that is not an SDK error: the input could not be parsed.
pub(crate) type Parse<T> = std::result::Result<T, String>;

/// State shared by every handler for one artifact.
pub(crate) struct Job<'a> {
    pub(crate) sink: EntrySink<'a>,
    pub(crate) data: Vec<u8>,
    /// Artifact name as submitted or pushed.
    pub(crate) name: String,
    /// Artifact type.
    pub(crate) kind: String,
    /// Rows of the format-specific KV section.
    pub(crate) kv: Vec<(String, String)>,
}

impl Job<'_> {
    /// Artifact base name without its last extension; `sample` when empty.
    pub(crate) fn stem(&self) -> String {
        let base = base_name(&self.name);
        let stem = base.rsplit_once('.').map_or(base, |(s, _)| s);
        if stem.is_empty() {
            "sample".to_owned()
        } else {
            stem.to_owned()
        }
    }

    /// Push an embedded payload, flagging executables.
    pub(crate) fn push_embedded(&mut self, name: &str, data: Vec<u8>) -> Result<Outcome> {
        let head = &data[..data.len().min(4096)];
        let executable = !matches!(exec_kind(name, head), ExecKind::Other);
        let outcome = self.sink.push_bytes(&EntryMeta::named(name), data)?;
        if executable && outcome == Outcome::Extracted {
            self.sink.hit(catalog::EXECUTABLE_IN_DOCUMENT, name);
        }
        Ok(outcome)
    }

    /// Push `reader`; a read error on the (attacker-controlled) input lists
    /// the entry as `read error: …` and yields [`Outcome::Skipped`].
    pub(crate) fn push_reader(
        &mut self,
        meta: &EntryMeta,
        reader: &mut dyn Read,
    ) -> Result<Outcome> {
        match self.sink.push_reader(meta, reader) {
            Err(SdkError::Io(e)) => {
                self.sink.list(meta, format!("read error: {e}"));
                Ok(Outcome::Skipped)
            }
            other => other,
        }
    }

    /// Harvest passwords from message text and share them with the
    /// extractors when anything was extracted.
    pub(crate) fn share_passwords(&mut self, text: &str) -> Result<()> {
        if self.sink.extracted() == 0 {
            return Ok(());
        }
        let found = passwords::harvest(text);
        if !found.is_empty() {
            self.sink
                .ctx()
                .shared_put("passwords", serde_json::json!(found))?;
            self.kv
                .push(("passwords harvested".into(), found.len().to_string()));
        }
        Ok(())
    }
}

/// Which handler runs for an artifact type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Handler {
    Email,
    Msg,
    Pdf,
    OneNote,
    Office,
    Wsf,
    Script,
    Uu(Alphabet),
    Swf,
}

fn handler(kind: &str) -> Option<Handler> {
    Some(match kind {
        "document/email" => Handler::Email,
        "document/office/email" => Handler::Msg,
        "document/pdf" | "document/pdf/portfolio" => Handler::Pdf,
        "document/office/onenote" => Handler::OneNote,
        k if k.starts_with("document/office/") => Handler::Office,
        "code/wsf" => Handler::Wsf,
        k if k.starts_with("code/") => Handler::Script,
        "archive/uue" => Handler::Uu(Alphabet::Uu),
        "archive/xxe" => Handler::Uu(Alphabet::Xx),
        "archive/audiovisual/flash" => Handler::Swf,
        _ => return None,
    })
}

fn run(ctx: &Context) -> Result<()> {
    let task = ctx.task();
    let (kind, name) = task
        .artifact()
        .map_or_default(|a| (a.artifact_type, a.name));
    let Some(handler) = handler(&kind) else {
        ctx.warn(&format!("unsupported artifact type {kind:?}"))?;
        return Ok(());
    };
    let relation = match handler {
        Handler::Script | Handler::Swf => ArtifactRelation::Unpacked,
        _ => ArtifactRelation::Extracted,
    };
    let mut job = Job {
        sink: EntrySink::new(ctx, relation)?,
        data: task.sample_bytes()?,
        name,
        kind,
        kv: Vec::new(),
    };
    let parsed = match handler {
        Handler::Email => email::extract(&mut job)?,
        Handler::Msg => msg::extract(&mut job)?,
        Handler::Pdf => pdf::extract(&mut job)?,
        Handler::OneNote => onenote::extract(&mut job).map(Ok)?,
        Handler::Office => {
            if job.data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
                ole::extract(&mut job)?
            } else if job.data.starts_with(b"PK") {
                ooxml::extract(&mut job)?
            } else {
                Ok(())
            }
        }
        Handler::Wsf => script::extract_wsf(&mut job).map(Ok)?,
        Handler::Script => script::extract_encoded(&mut job).map(Ok)?,
        Handler::Uu(alphabet) => uu::extract(&mut job, alphabet).map(Ok)?,
        Handler::Swf => swf::extract(&mut job)?,
    };

    let code = job.kind.starts_with("code/");
    if code && job.sink.total() == 0 && !job.sink.has_hits() && parsed.is_ok() {
        return Ok(());
    }
    let kv = std::mem::take(&mut job.kv);
    let mut report = ReportBuilder::new("host-document-extractor", env!("CARGO_PKG_VERSION"))
        .display_name("Document Extractor");
    if !kv.is_empty() {
        let (id, title) = match handler {
            Handler::Email | Handler::Msg => ("email", "Email"),
            _ => ("document", "Document"),
        };
        report = report.section(id, title, |s| {
            s.kv(kv.into_iter().map(|(key, value)| KvPair {
                key,
                value,
                mono: false,
            }))
        });
    }
    if let Err(e) = &parsed {
        report = report.section("errors", "Errors", |s| {
            s.callout(
                CalloutLevel::Warn,
                format!("could not parse {}: {e}", job.kind),
            )
        });
    }
    let report = job.sink.finish(report).build();
    ctx.results().push(report.into_plugin_result()?)?;
    Ok(())
}

/// Read a little-endian `u32` at `at`.
pub(crate) fn le_u32(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use malbox::context::message::TaskResultMessage;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    /// Everything a test run produced.
    pub(crate) struct Output {
        pub(crate) artifacts: Vec<(String, Vec<u8>)>,
        pub(crate) messages: Vec<TaskResultMessage>,
        _dir: tempfile::TempDir,
    }

    impl Output {
        pub(crate) fn artifact(&self, name: &str) -> Option<&[u8]> {
            self.artifacts
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, d)| d.as_slice())
        }

        pub(crate) fn report(&self) -> Option<serde_json::Value> {
            self.messages
                .iter()
                .filter(|m| m.artifact.is_none())
                .filter_map(|m| serde_json::from_slice::<serde_json::Value>(&m.data).ok())
                .find(|v| v.get("schema_version").is_some())
        }

        pub(crate) fn labels(&self) -> Vec<String> {
            self.report()
                .and_then(|r| serde_json::from_value(r["verdict"]["labels"].clone()).ok())
                .unwrap_or_default()
        }
    }

    /// Run the plugin on `data` typed `kind` and named `name`.
    pub(crate) fn run_on(kind: &str, name: &str, data: &[u8]) -> Output {
        let dir = tempfile::tempdir().expect("tempdir");
        let path: PathBuf = dir.path().join("sample");
        std::fs::write(&path, data).expect("write sample");
        let config: HashMap<String, String> = [
            ("malbox.artifact_id", "1"),
            ("malbox.artifact_type", kind),
            ("malbox.artifact_name", name),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
        let (tx, mut rx) = mpsc::unbounded_channel::<TaskResultMessage>();
        let ctx = Context::test_new_full(1, path, config, Arc::new(()), Some(tx));
        run(&ctx).expect("run");
        drop(ctx);
        let mut messages = Vec::new();
        while let Ok(m) = rx.try_recv() {
            messages.push(m);
        }
        let artifacts = messages
            .iter()
            .filter(|m| m.artifact.is_some())
            .map(|m| (m.result_name.clone(), m.data.clone()))
            .collect();
        Output {
            artifacts,
            messages,
            _dir: dir,
        }
    }
}
