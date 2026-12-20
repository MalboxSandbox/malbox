//! [`EntrySink`]: the one place that applies limits, naming, debloating,
//! listing and indicators to every entry an extractor pushes.

use crate::debloat::{self, debloat_file};
use crate::heuristics::{Heuristic, Hits, catalog, column};
use crate::names::{ExecKind, artifact_name, base_name, double_extension, exec_kind};
use malbox_plugin_sdk::report::{CalloutLevel, Indicator, IndicatorKind, ReportBuilder};
use malbox_plugin_sdk::{
    ArtifactOpts, ArtifactRelation, ArtifactSource, Context, Result, SdkError,
};
use serde_json::{Value, json};
use std::fs::File;
use std::io::{self, Cursor, Read};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// Entry size limit when the daemon sent none.
pub const DEFAULT_MAX_ENTRY: u64 = 100 << 20;
/// Byte budget when the daemon sent none.
pub const DEFAULT_BUDGET: u64 = 512 << 20;
/// Largest file a host plugin can transfer (the SDK's inline limit).
pub const HOST_TRANSFER_MAX: u64 = 256 << 20;
/// Most rows in the entries table.
pub const MAX_LISTED: usize = 1000;
/// Most `file.name` indicators.
pub const MAX_NAME_INDICATORS: usize = 200;
/// Bytes read to classify an extracted file.
const HEAD_BYTES: u64 = 4096;

/// Metadata of one container entry.
#[derive(Debug, Clone, Default)]
pub struct EntryMeta {
    /// Path inside the container.
    pub name: String,
    /// Uncompressed size the container declares.
    pub declared_size: Option<u64>,
    /// Compressed size the container declares.
    pub compressed_size: Option<u64>,
    /// Modification time, `YYYY-MM-DD HH:MM:SS`.
    pub modified: Option<String>,
    /// Hidden attribute set.
    pub hidden: bool,
    /// Entry is encrypted.
    pub encrypted: bool,
    /// Compression method.
    pub method: Option<String>,
}

impl EntryMeta {
    /// Metadata with only a name.
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }
}

/// What happened to a pushed entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// Pushed as an artifact.
    Extracted,
    /// Listed but not pushed; later entries may still fit.
    Skipped,
    /// A task limit was reached; stop extracting.
    Stop,
}

/// Collects extracted entries, enforcing the job's limits.
#[derive(Debug)]
pub struct EntrySink<'a> {
    ctx: &'a Context,
    relation: ArtifactRelation,
    max_entry: u64,
    budget: u64,
    temp: TempDir,
    rows: Vec<Value>,
    unlisted: usize,
    total: usize,
    extracted: usize,
    bytes: u64,
    stopped: bool,
    name_indicators: Vec<String>,
    exe: usize,
    dll: usize,
    script: usize,
    container_archive: bool,
    hits: Hits,
}

impl<'a> EntrySink<'a> {
    /// A sink pushing entries with `relation`. The entry limit is the
    /// daemon's `max_file_size` (capped at [`HOST_TRANSFER_MAX`]), the byte
    /// budget its `remaining_bytes`.
    ///
    /// The budget is the task's remainder when the job started; extract-stage
    /// jobs running in parallel each see all of it. The daemon still enforces
    /// `max_total_bytes` at ingest and drops blobs past it, so an entry listed
    /// as extracted here may end up without stored content.
    ///
    /// # Errors
    ///
    /// Fails when the temporary directory cannot be created.
    pub fn new(ctx: &'a Context, relation: ArtifactRelation) -> Result<Self> {
        let task = ctx.task();
        Ok(Self {
            ctx,
            relation,
            max_entry: task
                .max_file_size()
                .unwrap_or(DEFAULT_MAX_ENTRY)
                .min(HOST_TRANSFER_MAX),
            budget: task.remaining_bytes().unwrap_or(DEFAULT_BUDGET),
            temp: tempfile::Builder::new()
                .prefix("malbox-extract")
                .tempdir()?,
            rows: Vec::new(),
            unlisted: 0,
            total: 0,
            extracted: 0,
            bytes: 0,
            stopped: false,
            name_indicators: Vec::new(),
            exe: 0,
            dll: 0,
            script: 0,
            container_archive: false,
            hits: Hits::default(),
        })
    }

    /// Mark the input as an archive, enabling the single-executable check.
    #[expect(clippy::fn_params_excessive_bools, reason = "setter for a bool field")]
    pub fn set_container_archive(&mut self, v: bool) {
        self.container_archive = v;
    }

    /// Record a heuristic hit.
    pub fn hit(&mut self, h: Heuristic, detail: impl Into<String>) {
        self.hits.hit(h, detail);
    }

    /// Whether any heuristic hit.
    pub fn has_hits(&self) -> bool {
        !self.hits.is_empty()
    }

    /// Whether a task limit stopped extraction.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// Entries pushed so far.
    pub fn extracted(&self) -> usize {
        self.extracted
    }

    /// Entries seen so far (pushed or listed).
    pub fn total(&self) -> usize {
        self.total
    }

    /// Bytes still pushable within the byte budget.
    pub fn remaining_budget(&self) -> u64 {
        self.budget.saturating_sub(self.bytes)
    }

    /// Scratch directory removed with the sink.
    pub fn temp_dir(&self) -> &Path {
        self.temp.path()
    }

    /// The job context.
    pub fn ctx(&self) -> &'a Context {
        self.ctx
    }

    /// List an entry without pushing it.
    pub fn list(&mut self, meta: &EntryMeta, status: impl Into<String>) {
        self.row(meta, None, &status.into());
    }

    fn row(&mut self, meta: &EntryMeta, written: Option<u64>, status: &str) {
        self.total += 1;
        if self.rows.len() >= MAX_LISTED {
            self.unlisted += 1;
            return;
        }
        let mut attrs = Vec::new();
        if meta.hidden {
            attrs.push("hidden");
        }
        if meta.encrypted {
            attrs.push("encrypted");
        }
        self.rows.push(json!({
            "name": meta.name,
            "size": meta.declared_size.or(written),
            "compressed": meta.compressed_size,
            "modified": meta.modified,
            "attributes": attrs.join(", "),
            "method": meta.method,
            "status": status,
        }));
    }

    /// Stream `reader` into a temporary file and push it.
    ///
    /// Read errors are returned without listing the entry, so callers can
    /// retry (another password) or list it themselves.
    ///
    /// # Errors
    ///
    /// Fails on read or write errors and on push errors other than the
    /// artifact limit.
    pub fn push_reader(&mut self, meta: &EntryMeta, reader: &mut dyn Read) -> Result<Outcome> {
        if self.stopped {
            self.list(meta, "limit reached");
            return Ok(Outcome::Stop);
        }
        if meta.declared_size.is_some_and(|s| s > debloat::MAX_INPUT) {
            self.list(meta, "skipped (too large)");
            return Ok(Outcome::Skipped);
        }
        let path = self.temp.path().join(format!("entry-{}", self.total));
        let cap = self.max_entry.max(debloat::MAX_INPUT);
        let copied = File::create(&path)
            .and_then(|mut f| io::copy(&mut Read::take(&mut *reader, cap + 1), &mut f));
        let n = match copied {
            Ok(n) => n,
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                return Err(SdkError::Io(e));
            }
        };
        let outcome = self.push_temp(meta, &path, n);
        let _ = std::fs::remove_file(&path);
        outcome
    }

    fn push_temp(&mut self, meta: &EntryMeta, path: &Path, mut n: u64) -> Result<Outcome> {
        if n > self.max_entry.max(debloat::MAX_INPUT) {
            self.list(meta, "skipped (too large)");
            return Ok(Outcome::Skipped);
        }
        if n > self.max_entry {
            match debloat_file(path)? {
                Some(d) if d.new_len <= self.max_entry => {
                    self.hits.hit(
                        catalog::BLOATED_FILE,
                        format!(
                            "{}: {} → {} bytes ({})",
                            meta.name, d.old_len, d.new_len, d.method
                        ),
                    );
                    n = d.new_len;
                }
                _ => {
                    self.list(meta, "skipped (too large)");
                    return Ok(Outcome::Skipped);
                }
            }
        }
        if self.bytes.saturating_add(n) > self.budget {
            return Ok(self.stop(meta, "byte budget"));
        }
        let kind = {
            let mut head = Vec::new();
            File::open(path)?.take(HEAD_BYTES).read_to_end(&mut head)?;
            exec_kind(&meta.name, &head)
        };
        let name = artifact_name(&meta.name, self.total);
        match self.ctx.results().push_artifact(
            &name,
            ArtifactSource::File(path.to_path_buf()),
            ArtifactOpts::new(self.relation),
        ) {
            Ok(()) => {}
            Err(SdkError::ArtifactLimit { .. }) => return Ok(self.stop(meta, "artifact limit")),
            Err(e) => return Err(e),
        }
        self.extracted += 1;
        self.bytes += n;
        self.row(meta, Some(n), "extracted");
        let base = base_name(&name).to_owned();
        if double_extension(&base) {
            self.hits.hit(catalog::DOUBLE_EXTENSION, base.clone());
        }
        if meta.hidden {
            self.hits.hit(catalog::HIDDEN_FILES, name);
        }
        match kind {
            ExecKind::Exe => self.exe += 1,
            ExecKind::Dll => self.dll += 1,
            ExecKind::Script => self.script += 1,
            _ => {}
        }
        if self.name_indicators.len() < MAX_NAME_INDICATORS && !self.name_indicators.contains(&base)
        {
            self.name_indicators.push(base);
        }
        Ok(Outcome::Extracted)
    }

    fn stop(&mut self, meta: &EntryMeta, why: &str) -> Outcome {
        self.stopped = true;
        self.list(meta, "limit reached");
        self.hits.hit(catalog::TRUNCATED, why);
        Outcome::Stop
    }

    /// [`push_reader`](Self::push_reader) over a file on disk (output of an
    /// external tool). The file is left in place.
    ///
    /// # Errors
    ///
    /// As [`push_reader`](Self::push_reader).
    pub fn push_file(&mut self, meta: &EntryMeta, path: &Path) -> Result<Outcome> {
        self.push_reader(meta, &mut File::open(path)?)
    }

    /// [`push_reader`](Self::push_reader) over in-memory bytes.
    ///
    /// # Errors
    ///
    /// As [`push_reader`](Self::push_reader).
    pub fn push_bytes(&mut self, meta: &EntryMeta, data: Vec<u8>) -> Result<Outcome> {
        self.push_reader(meta, &mut Cursor::new(data))
    }

    /// A fresh path under the scratch directory.
    pub fn scratch_path(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    /// Render the entries table, name indicators, archive-level heuristics,
    /// summary and heuristics into `report`.
    pub fn finish(mut self, report: ReportBuilder) -> ReportBuilder {
        let mut report = report;
        if self.total > 0 {
            let rows = std::mem::take(&mut self.rows);
            let unlisted = self.unlisted;
            report = report.section("entries", "Entries", |s| {
                let s = s.table(
                    [
                        column("name", "Name", "string"),
                        column("size", "Size", "number"),
                        column("compressed", "Compressed", "number"),
                        column("modified", "Modified", "string"),
                        column("attributes", "Attributes", "string"),
                        column("method", "Method", "string"),
                        column("status", "Status", "string"),
                    ],
                    rows,
                );
                if unlisted > 0 {
                    s.callout(
                        CalloutLevel::Info,
                        format!("{unlisted} more entries not listed"),
                    )
                } else {
                    s
                }
            });
        }
        for base in &self.name_indicators {
            report = report.indicator(
                Indicator::new(IndicatorKind::FileName, base.clone()).context("extracted entry"),
            );
        }
        if self.container_archive && self.total == 1 && self.exe + self.script == 1 {
            let name = self.name_indicators.first().cloned().unwrap_or_default();
            self.hits.hit(catalog::SINGLE_EXECUTABLE, name);
        }
        if self.total <= 5 && self.exe >= 1 && self.dll >= 1 {
            self.hits.hit(
                catalog::EXECUTABLE_COMBINATION,
                format!("{} executables, {} libraries", self.exe, self.dll),
            );
        }
        report = report.summary(format!(
            "extracted {} of {} entries",
            self.extracted, self.total
        ));
        self.hits.apply(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_plugin_sdk::context::message::TaskResultMessage;
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    fn ctx(config: &[(&str, &str)]) -> (Context, mpsc::UnboundedReceiver<TaskResultMessage>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let config: HashMap<String, String> = config
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let ctx = Context::test_new_full(1, PathBuf::new(), config, Arc::new(()), Some(tx));
        (ctx, rx)
    }

    #[test]
    fn oversized_entries_are_skipped() {
        let (ctx, mut rx) = ctx(&[("malbox.max_file_size", "10")]);
        let mut sink = EntrySink::new(&ctx, ArtifactRelation::Extracted).expect("sink");
        let big: Vec<u8> = (0..11u8).map(|i| i.wrapping_mul(97)).collect();
        assert_eq!(
            sink.push_bytes(&EntryMeta::named("big.bin"), big)
                .expect("push"),
            Outcome::Skipped
        );
        assert_eq!(sink.rows[0]["status"], "skipped (too large)");
        assert_eq!(
            sink.push_bytes(&EntryMeta::named("ok.bin"), vec![1; 5])
                .expect("push"),
            Outcome::Extracted
        );
        let msg = rx.try_recv().expect("artifact message");
        assert_eq!(msg.result_name, "ok.bin");
        assert!(msg.artifact.is_some(), "pushed as an artifact");
    }

    #[test]
    fn artifact_limit_stops_extraction() {
        let (ctx, _rx) = ctx(&[("malbox.max_artifacts", "1")]);
        let mut sink = EntrySink::new(&ctx, ArtifactRelation::Extracted).expect("sink");
        assert_eq!(
            sink.push_bytes(&EntryMeta::named("a"), vec![1])
                .expect("push"),
            Outcome::Extracted
        );
        assert_eq!(
            sink.push_bytes(&EntryMeta::named("b"), vec![2])
                .expect("push"),
            Outcome::Stop
        );
        assert_eq!(sink.rows[1]["status"], "limit reached");
        let report = sink.finish(ReportBuilder::new("t", "0")).build();
        let labels = report.verdict.expect("verdict").labels;
        assert!(labels.iter().any(|l| l == "truncated"), "{labels:?}");
    }
}
