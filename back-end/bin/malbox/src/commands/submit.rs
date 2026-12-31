//! `malbox submit`: samples in, tasks (and with `--wait`, verdicts) out.

mod guide;

use crate::api::tasks::TaskInfo;
use crate::commands::task::watch::{self, Mode};
use crate::commands::{Command, machine, report, snapshot};
use crate::context::{Context, print_json};
use crate::error::{CliError, Result};
use crate::output::format;
use crate::output::progress::Spinner;
use crate::output::text::{plural, view};
use crate::tui;
use crate::types::{Platform, TaskVisibility};
use clap::{ArgGroup, Parser, ValueEnum};
use reqwest::multipart;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Submit samples for analysis.
#[derive(Parser)]
#[command(
    group = ArgGroup::new("sample").args(["files", "hash"]),
    after_help = "Examples:\n  \
                  malbox submit                      asks for everything\n  \
                  malbox submit invoice.exe --watch\n  \
                  malbox submit *.dll --tags campaign-2024\n  \
                  malbox submit --hash 44d88612fea8a8f36de82e1278abb02f\n  \
                  malbox submit sample.bin --platform windows --snapshot office --timeout 300\n  \
                  malbox submit archive.zip --password infected --pick '*.exe'\n  \
                  malbox submit build.exe --fail-on suspicious    exits 10 on a match"
)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent clap flag"
)]
pub(crate) struct SubmitCommand {
    /// Files to analyze, one task each (asks if omitted)
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,
    /// Analyze a stored sample, or one a fetch connector can get, by MD5, SHA-1 or SHA-256
    #[arg(long, value_name = "HEX")]
    hash: Option<String>,

    /// Follow the analysis until it finishes (one sample)
    #[arg(short, long, help_heading = "Wait for the result")]
    watch: bool,
    /// Wait for the analysis and print its report
    #[arg(long, help_heading = "Wait for the result")]
    wait: bool,
    /// Wait, and exit with code 10 if the verdict is at least this bad
    #[arg(
        long,
        value_enum,
        value_name = "VERDICT",
        help_heading = "Wait for the result"
    )]
    fail_on: Option<FailOn>,

    /// Tags for the task (comma-separated or repeated)
    #[arg(long, value_delimiter = ',', value_name = "TAG")]
    tags: Vec<String>,
    /// Task priority; higher runs first
    #[arg(long, value_name = "N")]
    priority: Option<i64>,
    /// Who may see the task (default: the daemon's configured default)
    #[arg(long, value_enum)]
    visibility: Option<TaskVisibility>,

    /// Guest platform to detonate on
    #[arg(long, value_enum, help_heading = "Detonation")]
    platform: Option<Platform>,
    /// Machine to detonate on
    #[arg(long, value_name = "NAME|ID", help_heading = "Detonation")]
    machine: Option<String>,
    /// Machine snapshot to detonate on
    #[arg(long, value_name = "NAME|UUID", help_heading = "Detonation")]
    snapshot: Option<String>,
    /// Detonation timeout in seconds
    #[arg(long, value_name = "SECS", help_heading = "Detonation")]
    timeout: Option<i64>,
    /// Sample file name inside the guest (defaults to the local file name)
    #[arg(long, value_name = "NAME", help_heading = "Detonation")]
    target_filename: Option<String>,
    /// Never detonate (host analysis only)
    #[arg(long, help_heading = "Detonation")]
    no_detonate: bool,
    /// Maximum number of detonations for this task
    #[arg(long, value_name = "N", help_heading = "Detonation")]
    max_detonations: Option<u32>,
    /// Detonate files without their archive siblings
    #[arg(long, help_heading = "Detonation")]
    detonate_alone: bool,
    /// Watch detonations until their timeout, even after the sample has exited
    #[arg(long, help_heading = "Detonation")]
    full_window: bool,
    /// Network route of the detonation, such as drop or a route the daemon configures
    #[arg(long, value_name = "NAME", help_heading = "Detonation")]
    route: Option<String>,

    /// Password to try on encrypted content (repeatable)
    #[arg(
        long = "password",
        value_name = "PASSWORD",
        help_heading = "Extracted files"
    )]
    passwords: Vec<String>,
    /// Detonate only artifacts whose name matches (repeatable); adds a submission rule and a
    /// final never rule
    #[arg(
        long = "pick",
        value_name = "GLOB",
        conflicts_with = "detonate_children",
        help_heading = "Extracted files"
    )]
    pick: Vec<String>,
    /// Shortcut for a final catch-all rule: none = never, all = profile
    #[arg(long, value_parser = ["extracted", "none", "all"], help_heading = "Extracted files")]
    detonate_children: Option<String>,
    /// JSON file holding an array of artifact rules; checked before --pick and
    /// --detonate-children
    #[arg(long, value_name = "FILE", help_heading = "Extracted files")]
    artifact_rules: Option<PathBuf>,
    /// Keep analysing archives after extraction
    #[arg(long, help_heading = "Extracted files")]
    continue_after_extract: bool,

    /// Run only these plugins (comma-separated or repeated)
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "NAME",
        help_heading = "Plugins"
    )]
    plugins: Vec<String>,
    /// Plugin to skip (repeatable)
    #[arg(long = "exclude-plugin", value_name = "NAME", help_heading = "Plugins")]
    exclude_plugin: Vec<String>,
    /// Plugin parameter as plugin.key=value; value is JSON or a plain string
    /// (repeatable). `malbox plugin show <plugin>` lists a plugin's parameters
    #[arg(
        long = "param",
        value_name = "PLUGIN.KEY=VALUE",
        help_heading = "Plugins"
    )]
    params: Vec<String>,
    /// Ask plugins for a deeper (slower) scan
    #[arg(long, help_heading = "Plugins")]
    deep_scan: bool,
    /// Do not reuse cached host plugin results
    #[arg(long, help_heading = "Plugins")]
    ignore_cache: bool,
}

/// Verdict from which `--fail-on` fails.
#[derive(Clone, Copy, ValueEnum, Debug, PartialEq, Eq)]
enum FailOn {
    /// Suspicious or malicious
    Suspicious,
    /// Malicious only
    Malicious,
}

impl FailOn {
    fn matches(self, verdict: &str) -> bool {
        verdict == "malicious" || (self == Self::Suspicious && verdict == "suspicious")
    }
}

impl Command for SubmitCommand {
    async fn execute(mut self, ctx: &Context) -> Result<()> {
        if self.files.is_empty() && self.hash.is_none() {
            if ctx.json() || !tui::interactive() {
                return Err(CliError::InvalidArgument(
                    "name a file to submit, or a stored sample with --hash".into(),
                ));
            }
            guide::complete(ctx, &mut self).await?;
        }
        if self.watch && self.files.len() > 1 {
            return Err(CliError::InvalidArgument(
                "--watch follows one sample; use --wait for several".into(),
            ));
        }
        let options = self.options(ctx).await?;
        let mut submissions = Submissions {
            several: self.files.len() > 1,
            ..Submissions::default()
        };
        if let Some(hash) = &self.hash {
            let mut body = options;
            body.insert("source".into(), json!({ "hash": hash }));
            let spinner = Spinner::start(format!("Submitting {hash}"));
            let task = ctx.api.post(&["tasks"], &Value::Object(body)).await?;
            drop(spinner);
            submissions.add(ctx, &self, hash, task)?;
        } else if let [file] = &self.files[..] {
            let task = upload(ctx, file, &options).await?;
            submissions.add(ctx, &self, &file.display().to_string(), task)?;
        } else {
            for file in &self.files {
                match upload(ctx, file, &options).await {
                    Ok(task) => {
                        submissions.add(ctx, &self, &file.display().to_string(), task)?;
                    }
                    Err(e) => {
                        format::error(&format!("{}: {e}", file.display()), &[]);
                        submissions.failed += 1;
                    }
                }
            }
        }
        if self.watch || self.wait || self.fail_on.is_some() {
            self.wait_for(ctx, &mut submissions).await
        } else {
            submissions.print(ctx)?;
            submissions.check()
        }
    }
}

/// What was submitted so far.
#[derive(Default)]
struct Submissions {
    ids: Vec<i32>,
    /// What `--format json` prints: the daemon's answers, or the finished tasks.
    json: Vec<Value>,
    /// Whether several files were given, which prints an array.
    several: bool,
    /// Files that could not be submitted.
    failed: usize,
}

impl Submissions {
    fn add(
        &mut self,
        ctx: &Context,
        args: &SubmitCommand,
        name: &str,
        response: Value,
    ) -> Result<()> {
        let id = response["task_id"]
            .as_i64()
            .and_then(|id| i32::try_from(id).ok())
            .ok_or_else(|| CliError::CommandFailed("the daemon returned no task ID".into()))?;
        if !ctx.json() {
            format::success(format!("Submitted {name} as task {id}"));
            if !(args.watch || args.wait || args.fail_on.is_some() || args.files.len() > 1) {
                format::hint(format!("malbox task watch {id}"));
            }
        }
        self.ids.push(id);
        self.json.push(response);
        Ok(())
    }

    /// Prints one object for one sample and an array for several.
    fn print(&self, ctx: &Context) -> Result<()> {
        if !ctx.json() {
            return Ok(());
        }
        if self.several {
            print_json(&self.json)
        } else {
            self.json.first().map_or(Ok(()), print_json)
        }
    }

    fn check(&self) -> Result<()> {
        if self.failed == 0 {
            return Ok(());
        }
        Err(CliError::CommandFailed(format!(
            "{} not submitted",
            plural(self.failed, "file")
        )))
    }
}

impl SubmitCommand {
    /// Waits for every submitted task, prints the results and applies `--fail-on`.
    async fn wait_for(&self, ctx: &Context, submissions: &mut Submissions) -> Result<()> {
        submissions.json.clear();
        let mut unfinished = Vec::new();
        let mut matches = Vec::new();
        for &id in &submissions.ids {
            let task = if self.watch && !ctx.json() {
                println!();
                watch::follow(ctx, id, Mode::Tree).await?
            } else {
                let _spinner = Spinner::start(format!("Waiting for task {id}"));
                watch::follow(ctx, id, Mode::Quiet).await?
            };
            if ctx.json() {
                submissions.json.push(ctx.api.task(id).await?);
            } else if self.watch {
                watch::print_outcome(&task);
            } else {
                let path = ["tasks", &id.to_string(), "report"];
                println!();
                report::task_page(&view(&ctx.api.get(&path).await?)?, "the submitted file").print();
            }
            if task.status != "completed" {
                unfinished.push(format!("task {id} {}", task.status));
            } else if let Some(verdict) = self.gate(&task) {
                matches.push(format!("task {id} is {verdict}"));
            }
        }
        submissions.print(ctx)?;
        // An analysis that did not finish proves nothing, so it never passes.
        if !matches.is_empty() {
            return Err(CliError::VerdictGate(matches.join("\n")));
        }
        if !unfinished.is_empty() {
            return Err(CliError::CommandFailed(unfinished.join("\n")));
        }
        submissions.check()
    }

    /// The task's verdict if `--fail-on` matches it.
    fn gate<'t>(&self, task: &'t TaskInfo) -> Option<&'t str> {
        let fail_on = self.fail_on?;
        let verdict = task.verdict.as_ref().map(|v| v.classification.as_str());
        if verdict.is_none() {
            format::warn(format!("Task {}: no plugin gave a verdict", task.id));
        } else if task.partial {
            format::warn(format!("Task {}: the analysis is incomplete", task.id));
        }
        verdict.filter(|verdict| fail_on.matches(verdict))
    }

    /// The submission's options as the API's JSON fields.
    async fn options(&self, ctx: &Context) -> Result<Map<String, Value>> {
        let mut options = Map::new();
        let mut set = |key: &str, value: Option<Value>| {
            if let Some(value) = value {
                options.insert(key.into(), value);
            }
        };
        let list = |items: &[String]| (!items.is_empty()).then(|| json!(items));
        set("params", build_params(self)?);
        set("timeout", self.timeout.map(Value::from));
        set("priority", self.priority.map(Value::from));
        set("tags", list(&self.tags));
        set("visibility", self.visibility.map(|v| v.to_string().into()));
        set("platform", self.platform.map(|p| p.to_string().into()));
        set("plugins", list(&self.plugins));
        set("excluded_plugins", list(&self.exclude_plugin));
        set(
            "target_filename",
            self.target_filename.as_deref().map(Value::from),
        );
        let machine = match &self.machine {
            Some(machine) => Some(machine::resolve(ctx, machine).await?.0),
            None => None,
        };
        set("machine_id", machine.map(Value::from));
        if let Some(name) = &self.snapshot {
            let id = snapshot::resolve(ctx, name, machine, self.platform).await?;
            set("snapshot_id", Some(id.into()));
        }
        Ok(options)
    }
}

/// Uploads `file` with `options` as form fields: lists comma-separated and
/// objects as JSON.
async fn upload(ctx: &Context, file: &Path, options: &Map<String, Value>) -> Result<Value> {
    let content = tokio::fs::read(file)
        .await
        .map_err(|source| CliError::File {
            path: file.display().to_string(),
            source,
        })?;
    let name = file
        .file_name()
        .map_or_else(|| "data.bin".into(), |n| n.to_string_lossy().into_owned());
    let mut form =
        multipart::Form::new().part("file", multipart::Part::bytes(content).file_name(name));
    for (key, value) in options {
        let text = match value {
            Value::String(text) => text.clone(),
            Value::Array(items) => items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(","),
            other => other.to_string(),
        };
        form = form.text(key.clone(), text);
    }
    let _spinner = Spinner::start(format!("Uploading {}", file.display()));
    ctx.api.upload(&["tasks"], form).await
}

/// Builds the `params` JSON from the submit flags; only given keys are set.
fn build_params(args: &SubmitCommand) -> Result<Option<serde_json::Value>> {
    let mut params = serde_json::Map::new();
    if args.no_detonate {
        params.insert("detonate".into(), "never".into());
    }
    let rules = artifact_rules(args)?;
    if !rules.is_empty() {
        params.insert("artifact_rules".into(), rules.into());
    }
    if let Some(n) = args.max_detonations {
        params.insert("max_detonations".into(), n.into());
    }
    if args.deep_scan {
        params.insert("deep_scan".into(), true.into());
    }
    if args.ignore_cache {
        params.insert("ignore_cache".into(), true.into());
    }
    if !args.passwords.is_empty() {
        params.insert(
            "initial_data".into(),
            serde_json::json!({ "passwords": args.passwords }),
        );
    }
    if args.detonate_alone {
        params.insert("detonate_alone".into(), true.into());
    }
    if args.full_window {
        params.insert("full_window".into(), true.into());
    }
    if let Some(route) = &args.route {
        params.insert("detonation".into(), json!({ "route": route }));
    }
    let mut plugin_params: BTreeMap<String, serde_json::Map<String, serde_json::Value>> =
        BTreeMap::new();
    if args.continue_after_extract {
        plugin_params
            .entry("host-archive-extractor".into())
            .or_default()
            .insert("continue_after_extract".into(), true.into());
    }
    for raw in &args.params {
        let (plugin, key, value) = parse_param(raw)?;
        plugin_params.entry(plugin).or_default().insert(key, value);
    }
    if !plugin_params.is_empty() {
        params.insert("plugin_params".into(), serde_json::to_value(plugin_params)?);
    }
    Ok((!params.is_empty()).then_some(serde_json::Value::Object(params)))
}

/// `params.artifact_rules` from the flags: the `--artifact-rules` file's
/// rules, then the `--pick` and `--detonate-children` shortcuts.
fn artifact_rules(args: &SubmitCommand) -> Result<Vec<serde_json::Value>> {
    let mut rules: Vec<serde_json::Value> = match &args.artifact_rules {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| {
                CliError::InvalidArgument(format!(
                    "cannot read --artifact-rules {}: {e}",
                    path.display()
                ))
            })?;
            serde_json::from_str(&text).map_err(|e| {
                CliError::InvalidArgument(format!(
                    "--artifact-rules must hold a JSON array of rules: {e}"
                ))
            })?
        }
        None => Vec::new(),
    };
    let catch_all = |detonate: &str| serde_json::json!({"match": {}, "detonate": detonate});
    if !args.pick.is_empty() {
        rules.push(serde_json::json!({"match": {"name": args.pick}, "detonate": "submission"}));
        rules.push(catch_all("never"));
    }
    match args.detonate_children.as_deref() {
        Some("none") => rules.push(catch_all("never")),
        Some("all") => rules.push(catch_all("profile")),
        _ => {}
    }
    Ok(rules)
}

fn parse_param(raw: &str) -> Result<(String, String, serde_json::Value)> {
    let invalid = || CliError::InvalidArgument("invalid --param, expected plugin.key=value".into());
    let (path, value) = raw.split_once('=').ok_or_else(invalid)?;
    let (plugin, key) = path.split_once('.').ok_or_else(invalid)?;
    if plugin.is_empty() || key.is_empty() {
        return Err(invalid());
    }
    let value = serde_json::from_str(value)
        .unwrap_or_else(|_| serde_json::Value::String(value.to_string()));
    Ok((plugin.to_string(), key.to_string(), value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_params() {
        assert_eq!(
            parse_param("p.k=[\"a\"]").unwrap(),
            ("p".into(), "k".into(), serde_json::json!(["a"]))
        );
        assert_eq!(
            parse_param("p.k=plain").unwrap().2,
            serde_json::json!("plain")
        );
        assert!(parse_param("nokey=1").is_err());
        assert!(parse_param("p.k").is_err());
    }

    #[test]
    fn builds_extraction_params() {
        let args = SubmitCommand::try_parse_from([
            "submit",
            "kit.zip",
            "--pick",
            "*.exe",
            "--detonate-alone",
            "--full-window",
            "--route",
            "vpn-de",
            "--continue-after-extract",
            "--param",
            "host-archive-extractor.passwords=[\"x\"]",
        ])
        .unwrap();
        assert_eq!(
            build_params(&args).unwrap(),
            Some(serde_json::json!({
                "artifact_rules": [
                    {"match": {"name": ["*.exe"]}, "detonate": "submission"},
                    {"match": {}, "detonate": "never"},
                ],
                "detonate_alone": true,
                "full_window": true,
                "detonation": {"route": "vpn-de"},
                "plugin_params": {"host-archive-extractor": {
                    "continue_after_extract": true,
                    "passwords": ["x"],
                }},
            }))
        );

        let args = SubmitCommand::try_parse_from([
            "submit",
            "kit.zip",
            "--continue-after-extract",
            "--param",
            "host-archive-extractor.continue_after_extract=false",
        ])
        .unwrap();
        assert_eq!(
            build_params(&args).unwrap(),
            Some(serde_json::json!({
                "plugin_params": {"host-archive-extractor": {"continue_after_extract": false}},
            }))
        );
    }

    #[test]
    fn detonate_children_all_is_a_profile_catch_all() {
        let args =
            SubmitCommand::try_parse_from(["submit", "kit.zip", "--detonate-children", "all"])
                .unwrap();
        assert_eq!(
            build_params(&args).unwrap(),
            Some(serde_json::json!({
                "artifact_rules": [{"match": {}, "detonate": "profile"}],
            }))
        );
    }

    #[test]
    fn host_and_guest_params_keep_their_types() {
        let args = SubmitCommand::try_parse_from([
            "submit",
            "sample.elf",
            "--param",
            "guest-exec-checker.include_process_listing=false",
            "--param",
            "host-archive-extractor.passwords=[\"x\"]",
            "--param",
            "guest-exec-checker.limit=-7",
            "--param",
            "guest-exec-checker.label=\"true\"",
        ])
        .unwrap();
        assert_eq!(
            build_params(&args).unwrap(),
            Some(serde_json::json!({
                "plugin_params": {
                    "guest-exec-checker": {
                        "include_process_listing": false,
                        "label": "true",
                        "limit": -7,
                    },
                    "host-archive-extractor": {"passwords": ["x"]},
                },
            }))
        );
    }

    #[test]
    fn gates_match_their_verdict_and_worse() {
        for (gate, verdict, want) in [
            (FailOn::Suspicious, "clean", false),
            (FailOn::Suspicious, "unknown", false),
            (FailOn::Suspicious, "suspicious", true),
            (FailOn::Suspicious, "malicious", true),
            (FailOn::Malicious, "suspicious", false),
            (FailOn::Malicious, "malicious", true),
        ] {
            assert_eq!(gate.matches(verdict), want, "{gate:?} {verdict}");
        }
    }
}
