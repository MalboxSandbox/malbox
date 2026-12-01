//! File identification: maps libmagic output to Malbox's AssemblyLine-style
//! artifact type taxonomy, then lets custom YARA rules ([`CustomRules`])
//! refine files the built-in table leaves as `unknown` or `text/plain`.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use magic::cookie::{DatabasePaths, Flags, Load};
use tracing::warn;

mod watch;
pub use watch::RulesWatcher;

/// Result of identifying a file: artifact type plus raw libmagic output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identification {
    /// Malbox artifact type, e.g. `executable/windows/pe32`.
    pub artifact_type: String,
    /// MIME type reported by libmagic.
    pub mime: String,
    /// Human-readable libmagic description.
    pub description: String,
}

thread_local! {
    static DESCRIPTION_COOKIE: Option<magic::Cookie<Load>> = load_cookie(Flags::default());
    static MIME_COOKIE: Option<magic::Cookie<Load>> = load_cookie(Flags::MIME_TYPE);
}

static WARN_ONCE: Once = Once::new();

fn warn_once(msg: &str) {
    WARN_ONCE.call_once(|| warn!("{msg}"));
}

fn load_cookie(flags: Flags) -> Option<magic::Cookie<Load>> {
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

fn unknown() -> Identification {
    Identification {
        artifact_type: "unknown".to_string(),
        mime: "application/octet-stream".to_string(),
        description: "unknown".to_string(),
    }
}

/// Identify `data`. Blocking (libmagic, custom rules); call inside
/// `spawn_blocking`.
pub fn identify(data: &[u8], file_name: Option<&str>) -> Identification {
    let ext = file_name.and_then(extension);
    let builtin = builtin_identify(data, ext.as_deref());
    match CUSTOM_RULES.load_full() {
        Some(rules) => rules.refine(data, builtin, ext.as_deref()),
        None => builtin,
    }
}

fn builtin_identify(data: &[u8], ext: Option<&str>) -> Identification {
    if data.is_empty() {
        return Identification {
            artifact_type: "empty".to_string(),
            mime: "application/x-empty".to_string(),
            description: "empty".to_string(),
        };
    }
    let description = DESCRIPTION_COOKIE.with(|c| c.as_ref().map(|c| c.buffer(data)));
    let mime = MIME_COOKIE.with(|c| c.as_ref().map(|c| c.buffer(data)));
    let (description, mime) = match (description, mime) {
        (Some(Ok(d)), Some(Ok(m))) => (d, m),
        (Some(Err(e)), _) | (_, Some(Err(e))) => {
            warn_once(&format!("libmagic failed to analyse buffer: {e}"));
            return unknown();
        }
        _ => return unknown(),
    };
    let artifact_type = classify(&mime.to_lowercase(), &description.to_lowercase(), ext);
    let artifact_type = if artifact_type == IMAGE_MARKER {
        let m = mime.to_lowercase();
        format!("image/{}", m.strip_prefix("image/").unwrap_or_default())
    } else {
        artifact_type.to_string()
    };
    Identification {
        artifact_type,
        mime,
        description,
    }
}

/// Custom rules in effect, replaced by [`set_custom_rules`]. Readers take an
/// `Arc` without locking and scan with it, so a reload never waits on a scan.
static CUSTOM_RULES: ArcSwapOption<CustomRules> = ArcSwapOption::const_empty();

/// Longest a custom-rule scan may run; on timeout the built-in type is kept.
const RULE_SCAN_TIMEOUT: Duration = Duration::from_secs(5);

/// Built-in types custom rules may replace (AL4's policy).
fn refinable(artifact_type: &str) -> bool {
    artifact_type == "unknown" || artifact_type == "text/plain"
}

/// Why custom identification rules could not be loaded or watched.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RulesError {
    /// A rule directory or file could not be read.
    #[error("cannot read {path}: {source}")]
    Io {
        /// Directory or file that failed.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Rule files are not valid YARA; holds every compiler error, each
    /// naming its file and line.
    #[error("{0}")]
    Compile(String),
    /// A rule's `type` or `score` metadata has the wrong form, or a private
    /// rule declares a `type` it could never assign.
    #[error("rule `{rule}`: {reason}")]
    Metadata {
        /// Rule identifier.
        rule: String,
        /// What is wrong with its metadata.
        reason: &'static str,
    },
    /// The rules directory could not be watched for changes.
    #[error("cannot watch {path}: {source}")]
    Watch {
        /// Directory that could not be watched.
        path: PathBuf,
        /// Underlying watcher error.
        source: notify::Error,
    },
}

/// Compiled custom identification rules.
///
/// Each YARA rule with `type` metadata assigns that artifact type when it
/// matches; rules without it are helpers. Rules only run when the built-in
/// table yields `unknown` or `text/plain`. Among matching rules the highest
/// integer `score` (default 0) wins, and the earlier rule wins a tie. Rules
/// read libmagic's output and the file name through the string externals
/// `mime`, `magic` (description), `type` (built-in type) and `extension`
/// (lowercase, without the dot; empty when unknown); the first three match
/// AL4's `custom.yara` externals.
pub struct CustomRules {
    rules: yara_x::Rules,
    /// Rules that assign a type, by identifier (one namespace, so unique).
    typed: HashMap<String, TypedRule>,
}

/// What a matching typed rule contributes, resolved once at compile time.
#[derive(Debug)]
struct TypedRule {
    /// Declaration position across all files; the lower wins a score tie.
    index: usize,
    score: i64,
    artifact_type: String,
}

impl std::fmt::Debug for CustomRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomRules")
            .field("typed_rules", &self.typed.len())
            .finish_non_exhaustive()
    }
}

/// External variables rules can read; all strings.
const EXTERNALS: [&str; 4] = ["mime", "magic", "type", "extension"];

/// Whether `path` names a rule file: `*.yar` or `*.yara`, not hidden (editor
/// lock and swap files start with a dot).
fn is_rule_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    !name.starts_with('.') && path.extension().is_some_and(|e| e == "yar" || e == "yara")
}

impl CustomRules {
    /// Compiles every rule file (`*.yar`, `*.yara`, not hidden) directly
    /// inside `dir`, in file name order, as one rule set. `Ok(None)` when
    /// `dir` does not exist or holds no rule files.
    ///
    /// # Errors
    ///
    /// [`RulesError::Io`] when the directory or a file cannot be read, and
    /// the errors of [`CustomRules::compile`].
    pub fn load_dir(dir: &Path) -> Result<Option<Self>, RulesError> {
        let io_err = |path: &Path| {
            let path = path.to_path_buf();
            move |source| RulesError::Io { path, source }
        };
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(dir)(e)),
        };
        let mut files = Vec::new();
        for entry in entries {
            let path = entry.map_err(io_err(dir))?.path();
            if is_rule_file(&path) && path.is_file() {
                files.push(path);
            }
        }
        if files.is_empty() {
            return Ok(None);
        }
        files.sort();
        let sources = files
            .iter()
            .map(|path| {
                let source = std::fs::read_to_string(path).map_err(io_err(path))?;
                Ok((path.display().to_string(), source))
            })
            .collect::<Result<Vec<_>, RulesError>>()?;
        Self::compile(sources.iter().map(|(o, s)| (o.as_str(), s.as_str()))).map(Some)
    }

    /// Compiles `(origin, source)` pairs as one rule set; `origin` names the
    /// source in error messages.
    ///
    /// # Errors
    ///
    /// [`RulesError::Compile`] with every compiler error when a source is
    /// not valid YARA, and [`RulesError::Metadata`] when a `type` is not a
    /// non-empty string without whitespace, a `score` is not an integer, or
    /// a private rule declares a `type`.
    ///
    /// # Panics
    ///
    /// Never in practice: the external variable names are fixed, valid
    /// identifiers, each defined once.
    pub fn compile<'a>(
        sources: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, RulesError> {
        let mut compiler = yara_x::Compiler::new();
        // Accept libyara's looser regex syntax (unescaped `{`, unknown
        // escapes) so most libyara rule sets compile as they are.
        compiler.relaxed_re_syntax(true);
        for name in EXTERNALS {
            compiler
                .define_global(name, "")
                .expect("each external is a valid identifier defined once");
        }
        for (origin, source) in sources {
            // The compiler records every error and keeps going; they are
            // reported together below so one reload shows all of them.
            let _ = compiler.add_source(yara_x::SourceCode::from(source).with_origin(origin));
        }
        if !compiler.errors().is_empty() {
            let report: Vec<String> = compiler.errors().iter().map(ToString::to_string).collect();
            return Err(RulesError::Compile(report.join("\n")));
        }
        for warning in compiler.warnings() {
            warn!("identification rules: {warning}");
        }
        let rules = compiler.build();
        let mut typed = HashMap::new();
        // `Rules::iter` yields rules in declaration order (rule id order).
        for (index, rule) in rules.iter().enumerate() {
            let meta_error = |reason| RulesError::Metadata {
                rule: rule.identifier().to_string(),
                reason,
            };
            let (artifact_type, score) = rule_meta(&rule).map_err(meta_error)?;
            let Some(artifact_type) = artifact_type else {
                continue;
            };
            // Private rules never appear among the matching rules.
            if rule.is_private() {
                return Err(meta_error("private rules cannot assign a `type`"));
            }
            typed.insert(
                rule.identifier().to_string(),
                TypedRule {
                    index,
                    score,
                    artifact_type: artifact_type.to_string(),
                },
            );
        }
        Ok(Self { rules, typed })
    }

    /// Number of rules that assign an artifact type.
    pub fn typed_rules(&self) -> usize {
        self.typed.len()
    }

    fn refine(&self, data: &[u8], ident: Identification, ext: Option<&str>) -> Identification {
        if !refinable(&ident.artifact_type) {
            return ident;
        }
        match self.best_match(data, &ident, ext) {
            Ok(Some(artifact_type)) => Identification {
                artifact_type,
                ..ident
            },
            Ok(None) => ident,
            Err(e) => {
                warn!(error = %e, "custom identification rules failed; keeping the built-in type");
                ident
            }
        }
    }

    fn best_match(
        &self,
        data: &[u8],
        ident: &Identification,
        ext: Option<&str>,
    ) -> Result<Option<String>, yara_x::ScanError> {
        // A fresh scanner costs ~10 µs (measured, release, 50 rules) next to
        // libmagic's identification; caching one per thread would need a
        // self-referential type for no measurable gain.
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(RULE_SCAN_TIMEOUT);
        let values = [
            ident.mime.as_str(),
            ident.description.as_str(),
            ident.artifact_type.as_str(),
            ext.unwrap_or(""),
        ];
        for (name, value) in EXTERNALS.into_iter().zip(values) {
            scanner
                .set_global(name, value)
                .expect("externals are defined as strings at compile time");
        }
        let results = scanner.scan(data)?;
        // `matching_rules` yields rules in arbitrary order, so the tie-break
        // uses the declaration index recorded at compile time.
        let best = results
            .matching_rules()
            .filter_map(|rule| self.typed.get(rule.identifier()))
            .max_by_key(|t| (t.score, Reverse(t.index)));
        Ok(best.map(|t| t.artifact_type.clone()))
    }
}

/// A rule's `type` (if any) and `score` (default 0), validated.
fn rule_meta<'r>(rule: &yara_x::Rule<'_, 'r>) -> Result<(Option<&'r str>, i64), &'static str> {
    let mut artifact_type = None;
    let mut score = 0;
    for (key, value) in rule.metadata() {
        match (key, value) {
            ("type", yara_x::MetaValue::String(t))
                if !t.is_empty() && !t.contains(char::is_whitespace) =>
            {
                artifact_type = Some(t);
            }
            ("type", _) => return Err("`type` must be a non-empty string without whitespace"),
            ("score", yara_x::MetaValue::Integer(s)) => score = s,
            ("score", _) => return Err("`score` must be an integer"),
            _ => {}
        }
    }
    Ok((artifact_type, score))
}

/// Makes `rules` refine every later [`identify`] call in this process,
/// replacing any rules set before; `None` leaves only the built-in
/// identification. Identifications already running finish with the rules
/// they started with.
pub fn set_custom_rules(rules: Option<CustomRules>) {
    CUSTOM_RULES.store(rules.map(Arc::new));
}

fn extension(name: &str) -> Option<String> {
    std::path::Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_lowercase)
}

/// Returned by `classify` for rule 42; `identify` appends the MIME subtype.
const IMAGE_MARKER: &str = "image/";

/// Mapping rules over lowercased MIME (`m`), description (`d`) and extension
/// (`e`). First match wins. Empty input is handled by `identify` before this.
#[expect(
    clippy::too_many_lines,
    reason = "flat, ordered rule table; splitting would obscure first-match-wins precedence"
)]
fn classify(m: &str, d: &str, e: Option<&str>) -> &'static str {
    let e = e.unwrap_or("");
    if d.contains("mono/.net assembly") {
        return "executable/windows/dotnet";
    }
    if d.starts_with("pe32+") && d.contains("(dll)") {
        return "executable/windows/dll64";
    }
    if d.starts_with("pe32 ") && d.contains("(dll)") {
        return "executable/windows/dll32";
    }
    if d.starts_with("pe32+") {
        return "executable/windows/pe64";
    }
    if d.starts_with("pe32") || d.starts_with("ms-dos executable") {
        return "executable/windows/pe32";
    }
    if d.starts_with("elf 64-bit") {
        return "executable/linux/elf64";
    }
    if d.starts_with("elf 32-bit") {
        return "executable/linux/elf32";
    }
    if d.starts_with("mach-o") {
        return "executable/macos/macho";
    }
    if m == "application/x-msi" || (d.contains("composite document file") && e == "msi") {
        return "installer/windows/msi";
    }
    if m == "application/java-archive" || e == "jar" {
        return "java/jar";
    }
    if e == "apk" && m == "application/zip" {
        return "android/apk";
    }
    match m {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        | "application/msword" => return "document/office/word",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        | "application/vnd.ms-excel" => return "document/office/excel",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        | "application/vnd.ms-powerpoint" => return "document/office/powerpoint",
        "text/rtf" | "application/rtf" => return "document/office/rtf",
        _ => {}
    }
    if e == "one" {
        return "document/office/onenote";
    }
    if m == "application/x-ole-storage" || d.contains("composite document file") {
        return "document/office/ole";
    }
    if m == "application/pdf" {
        return "document/pdf";
    }
    if m == "application/x-ms-shortcut" || d.starts_with("ms windows shortcut") {
        return "shortcut/windows";
    }
    match m {
        "application/zip" => return "archive/zip",
        "application/x-7z-compressed" => return "archive/7-zip",
        "application/vnd.rar" => return "archive/rar",
        "application/gzip" => return "archive/gzip",
        "application/x-bzip2" => return "archive/bzip2",
        "application/x-xz" => return "archive/xz",
        "application/x-tar" => return "archive/tar",
        "application/vnd.ms-cab-compressed" => return "archive/cab",
        "application/x-iso9660-image" => return "archive/iso",
        "application/vnd.tcpdump.pcap" => return "network/pcap",
        _ => {}
    }
    if m.starts_with("application/x-rar") {
        return "archive/rar";
    }
    if d.starts_with("pcap capture file") {
        return "network/pcap";
    }
    if d.starts_with("pcapng capture file") {
        return "network/pcapng";
    }
    match e {
        "ps1" | "psm1" => return "code/powershell",
        "js" | "jse" => return "code/javascript",
        "vbs" | "vbe" => return "code/vbs",
        "bat" | "cmd" => return "code/batch",
        "hta" => return "code/hta",
        _ => {}
    }
    if m == "text/x-python" || e == "py" {
        return "code/python";
    }
    if m == "text/x-shellscript" || e == "sh" {
        return "code/shell";
    }
    match m {
        "text/html" => return "code/html",
        "application/json" => return "text/json",
        "text/xml" | "application/xml" => return "text/xml",
        _ => {}
    }
    if m.starts_with("image/") {
        return IMAGE_MARKER;
    }
    if m.starts_with("text/") {
        return "text/plain";
    }
    "unknown"
}

/// Canonical file extension (with leading dot) for an artifact type. The
/// Office types depend on whether the MIME type is OOXML.
pub fn canonical_extension(artifact_type: &str, mime: &str) -> Option<&'static str> {
    let ooxml = mime
        .to_lowercase()
        .starts_with("application/vnd.openxmlformats-officedocument.");
    Some(match artifact_type {
        "executable/windows/pe32" | "executable/windows/pe64" | "executable/windows/dotnet" => {
            ".exe"
        }
        "executable/windows/dll32" | "executable/windows/dll64" => ".dll",
        "installer/windows/msi" => ".msi",
        "code/powershell" => ".ps1",
        "code/javascript" => ".js",
        "code/vbs" => ".vbs",
        "code/batch" => ".bat",
        "code/hta" => ".hta",
        "code/python" => ".py",
        "code/shell" => ".sh",
        "document/office/word" if ooxml => ".docx",
        "document/office/word" => ".doc",
        "document/office/excel" if ooxml => ".xlsx",
        "document/office/excel" => ".xls",
        "document/office/powerpoint" if ooxml => ".pptx",
        "document/office/powerpoint" => ".ppt",
        "document/office/rtf" => ".rtf",
        "document/office/onenote" => ".one",
        "document/pdf" => ".pdf",
        "shortcut/windows" => ".lnk",
        "java/jar" => ".jar",
        "android/apk" => ".apk",
        "archive/zip" => ".zip",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(clippy::too_many_lines, reason = "test case table")]
    fn classify_rules() {
        // (row, mime, description, ext, empty, expected)
        type Case = (
            u32,
            &'static str,
            &'static str,
            Option<&'static str>,
            bool,
            &'static str,
        );
        let cases: &[Case] = &[
            (1, "", "", None, true, "empty"),
            (
                2,
                "application/x-dosexec",
                "pe32 executable (gui) intel 80386 mono/.net assembly",
                None,
                false,
                "executable/windows/dotnet",
            ),
            (
                3,
                "application/x-dosexec",
                "pe32+ executable (dll) (console) x86-64",
                None,
                false,
                "executable/windows/dll64",
            ),
            (
                4,
                "application/x-dosexec",
                "pe32 executable (dll) (gui) intel 80386",
                None,
                false,
                "executable/windows/dll32",
            ),
            (
                5,
                "application/x-dosexec",
                "pe32+ executable (gui) x86-64",
                None,
                false,
                "executable/windows/pe64",
            ),
            (
                6,
                "application/x-dosexec",
                "ms-dos executable",
                None,
                false,
                "executable/windows/pe32",
            ),
            (
                7,
                "application/x-executable",
                "elf 64-bit lsb executable, x86-64",
                None,
                false,
                "executable/linux/elf64",
            ),
            (
                8,
                "application/x-executable",
                "elf 32-bit lsb executable, intel 80386",
                None,
                false,
                "executable/linux/elf32",
            ),
            (
                9,
                "application/x-mach-binary",
                "mach-o 64-bit x86_64 executable",
                None,
                false,
                "executable/macos/macho",
            ),
            (
                10,
                "application/x-ole-storage",
                "composite document file v2 document",
                Some("msi"),
                false,
                "installer/windows/msi",
            ),
            (
                11,
                "application/zip",
                "zip archive data",
                Some("jar"),
                false,
                "java/jar",
            ),
            (
                12,
                "application/zip",
                "zip archive data",
                Some("apk"),
                false,
                "android/apk",
            ),
            (
                13,
                "application/msword",
                "composite document file v2 document",
                None,
                false,
                "document/office/word",
            ),
            (
                14,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "microsoft excel 2007+",
                None,
                false,
                "document/office/excel",
            ),
            (
                15,
                "application/vnd.ms-powerpoint",
                "composite document file v2 document",
                None,
                false,
                "document/office/powerpoint",
            ),
            (
                16,
                "text/rtf",
                "rich text format data",
                None,
                false,
                "document/office/rtf",
            ),
            (
                17,
                "application/octet-stream",
                "data",
                Some("one"),
                false,
                "document/office/onenote",
            ),
            (
                18,
                "application/x-ole-storage",
                "composite document file v2 document",
                None,
                false,
                "document/office/ole",
            ),
            (
                19,
                "application/pdf",
                "pdf document, version 1.7",
                None,
                false,
                "document/pdf",
            ),
            (
                20,
                "application/octet-stream",
                "ms windows shortcut, item id list present",
                None,
                false,
                "shortcut/windows",
            ),
            (
                21,
                "application/zip",
                "zip archive data",
                None,
                false,
                "archive/zip",
            ),
            (
                22,
                "application/x-7z-compressed",
                "7-zip archive data",
                None,
                false,
                "archive/7-zip",
            ),
            (
                23,
                "application/x-rar-compressed",
                "rar archive data",
                None,
                false,
                "archive/rar",
            ),
            (
                24,
                "application/gzip",
                "gzip compressed data",
                None,
                false,
                "archive/gzip",
            ),
            (
                25,
                "application/x-bzip2",
                "bzip2 compressed data",
                None,
                false,
                "archive/bzip2",
            ),
            (
                26,
                "application/x-xz",
                "xz compressed data",
                None,
                false,
                "archive/xz",
            ),
            (
                27,
                "application/x-tar",
                "posix tar archive",
                None,
                false,
                "archive/tar",
            ),
            (
                28,
                "application/vnd.ms-cab-compressed",
                "microsoft cabinet archive data",
                None,
                false,
                "archive/cab",
            ),
            (
                29,
                "application/x-iso9660-image",
                "iso 9660 cd-rom filesystem data",
                None,
                false,
                "archive/iso",
            ),
            (
                30,
                "application/octet-stream",
                "pcap capture file, microsecond ts",
                None,
                false,
                "network/pcap",
            ),
            (
                31,
                "application/octet-stream",
                "pcapng capture file - version 1.0",
                None,
                false,
                "network/pcapng",
            ),
            (
                32,
                "text/plain",
                "ascii text",
                Some("ps1"),
                false,
                "code/powershell",
            ),
            (
                33,
                "text/plain",
                "ascii text",
                Some("js"),
                false,
                "code/javascript",
            ),
            (
                34,
                "text/plain",
                "ascii text",
                Some("vbs"),
                false,
                "code/vbs",
            ),
            (
                35,
                "text/plain",
                "ascii text",
                Some("bat"),
                false,
                "code/batch",
            ),
            (
                36,
                "text/html",
                "html document",
                Some("hta"),
                false,
                "code/hta",
            ),
            (
                37,
                "text/x-python",
                "python script",
                None,
                false,
                "code/python",
            ),
            (
                38,
                "text/x-shellscript",
                "posix shell script",
                None,
                false,
                "code/shell",
            ),
            (39, "text/html", "html document", None, false, "code/html"),
            (
                40,
                "application/json",
                "json text data",
                None,
                false,
                "text/json",
            ),
            (41, "text/xml", "xml 1.0 document", None, false, "text/xml"),
            (42, "image/png", "png image data", None, false, IMAGE_MARKER),
            (43, "text/plain", "ascii text", None, false, "text/plain"),
            (
                44,
                "application/octet-stream",
                "data",
                None,
                false,
                "unknown",
            ),
        ];
        assert_eq!(cases.len(), 44);
        for (row, m, d, e, empty, want) in cases {
            let got = if *empty { "empty" } else { classify(m, d, *e) };
            assert_eq!(got, *want, "row {row}");
        }
    }

    #[test]
    fn ooxml_beats_zip() {
        assert_eq!(
            classify(
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "microsoft word 2007+",
                Some("docx"),
            ),
            "document/office/word"
        );
    }

    #[test]
    fn canonical_extensions() {
        let ooxml = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("executable/windows/pe32", "", Some(".exe")),
            ("executable/windows/pe64", "", Some(".exe")),
            ("executable/windows/dotnet", "", Some(".exe")),
            ("executable/windows/dll32", "", Some(".dll")),
            ("executable/windows/dll64", "", Some(".dll")),
            ("installer/windows/msi", "", Some(".msi")),
            ("code/powershell", "", Some(".ps1")),
            ("code/javascript", "", Some(".js")),
            ("code/vbs", "", Some(".vbs")),
            ("code/batch", "", Some(".bat")),
            ("code/hta", "", Some(".hta")),
            ("code/python", "", Some(".py")),
            ("code/shell", "", Some(".sh")),
            ("document/office/word", ooxml, Some(".docx")),
            ("document/office/word", "application/msword", Some(".doc")),
            (
                "document/office/excel",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                Some(".xlsx"),
            ),
            (
                "document/office/excel",
                "application/vnd.ms-excel",
                Some(".xls"),
            ),
            (
                "document/office/powerpoint",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                Some(".pptx"),
            ),
            (
                "document/office/powerpoint",
                "application/vnd.ms-powerpoint",
                Some(".ppt"),
            ),
            ("document/office/rtf", "", Some(".rtf")),
            ("document/office/onenote", "", Some(".one")),
            ("document/pdf", "", Some(".pdf")),
            ("shortcut/windows", "", Some(".lnk")),
            ("java/jar", "", Some(".jar")),
            ("android/apk", "", Some(".apk")),
            ("archive/zip", "", Some(".zip")),
            ("archive/7-zip", "", None),
            ("unknown", "", None),
        ];
        for (t, m, want) in cases {
            assert_eq!(canonical_extension(t, m), *want, "{t}");
        }
    }

    #[test]
    fn empty_input() {
        assert_eq!(identify(&[], Some("a.txt")).artifact_type, "empty");
    }

    fn ident(artifact_type: &str, mime: &str) -> Identification {
        Identification {
            artifact_type: artifact_type.to_string(),
            mime: mime.to_string(),
            description: "data".to_string(),
        }
    }

    fn rules(source: &str) -> CustomRules {
        CustomRules::compile([("test.yar", source)]).expect("test rules compile")
    }

    const FOO_RULE: &str = r#"
        rule foo { meta: type = "archive/foo" strings: $m = "FOO1" condition: $m at 0 }
    "#;

    #[test]
    fn custom_rules_refine_only_unknown_and_text() {
        let r = rules(FOO_RULE);
        let data = b"FOO1 payload";
        for builtin in ["unknown", "text/plain"] {
            let got = r.refine(data, ident(builtin, "application/octet-stream"), None);
            assert_eq!(got.artifact_type, "archive/foo", "{builtin}");
            assert_eq!(got.mime, "application/octet-stream", "libmagic output kept");
        }
        let pe = r.refine(data, ident("executable/windows/pe32", ""), None);
        assert_eq!(pe.artifact_type, "executable/windows/pe32");
        let miss = r.refine(b"BAR", ident("unknown", ""), None);
        assert_eq!(miss.artifact_type, "unknown");
    }

    #[test]
    fn highest_score_wins_then_earliest_rule() {
        let r = rules(
            r#"
            rule low { meta: type = "t/low" condition: true }
            rule high_a { meta: type = "t/high-a" score = 5 condition: true }
            rule high_b { meta: type = "t/high-b" score = 5 condition: true }
            rule helper { meta: score = 99 condition: true }
            "#,
        );
        let got = r.refine(b"x", ident("unknown", ""), None);
        assert_eq!(got.artifact_type, "t/high-a");
        assert_eq!(r.typed_rules(), 3);
    }

    #[test]
    fn externals_expose_libmagic_output_and_extension() {
        let r = rules(
            r#"
            rule ext { meta: type = "code/custom" condition:
                extension == "foo" and mime == "text/plain" and type == "text/plain"
                and magic matches /^ASCII text/ }
            "#,
        );
        let mut text = ident("text/plain", "text/plain");
        text.description = "ASCII text".to_string();
        let hit = r.refine(b"x", text.clone(), Some("foo"));
        assert_eq!(hit.artifact_type, "code/custom");
        let miss = r.refine(b"x", text, Some("bar"));
        assert_eq!(miss.artifact_type, "text/plain");
    }

    #[test]
    fn bad_metadata_is_rejected() {
        for source in [
            r#"rule a { meta: type = "" condition: true }"#,
            r#"rule a { meta: type = "two words" condition: true }"#,
            r"rule a { meta: type = 1 condition: true }",
            r#"rule a { meta: type = "t/a" score = "high" condition: true }"#,
            r#"private rule a { meta: type = "t/a" condition: true }"#,
        ] {
            let err = CustomRules::compile([("t.yar", source)]).expect_err(source);
            assert!(
                matches!(err, RulesError::Metadata { .. }),
                "{source}: {err}"
            );
        }
    }

    #[test]
    fn compile_errors_from_every_file_are_reported() {
        let err = CustomRules::compile([
            ("a.yar", "rule {"),
            ("b.yar", "rule ok { condition: true }"),
            ("c.yar", "rule c { condition: undefined_identifier }"),
        ])
        .expect_err("two broken files");
        let report = err.to_string();
        assert!(matches!(err, RulesError::Compile(_)), "{report}");
        assert!(
            report.contains("a.yar") && report.contains("c.yar"),
            "{report}"
        );
    }

    #[test]
    fn load_dir_reads_rule_files_in_name_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(
            CustomRules::load_dir(&dir.path().join("missing"))
                .expect("missing dir is fine")
                .is_none()
        );
        std::fs::write(dir.path().join("notes.txt"), "not a rule").expect("write");
        assert!(
            CustomRules::load_dir(dir.path())
                .expect("no rule files")
                .is_none()
        );
        // `b.yara` uses a private rule from `a.yar`: files form one rule set.
        std::fs::write(
            dir.path().join("a.yar"),
            "private rule magic_foo { strings: $m = \"FOO1\" condition: $m at 0 }",
        )
        .expect("write");
        std::fs::write(
            dir.path().join("b.yara"),
            r#"rule foo { meta: type = "archive/foo" condition: magic_foo }"#,
        )
        .expect("write");
        let r = CustomRules::load_dir(dir.path())
            .expect("rules compile")
            .expect("rule files found");
        assert_eq!(r.typed_rules(), 1);
        let got = r.refine(b"FOO1", ident("unknown", ""), None);
        assert_eq!(got.artifact_type, "archive/foo");
    }
}
