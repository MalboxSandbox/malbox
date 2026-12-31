//! Process control on the guest platform.
//!
//! [`prepare`] interprets a [`LaunchSpec`] the same way for every detonator;
//! [`create`] is the stock way of starting the result. A custom detonator
//! replaces `create` only.
//!
//! The stock [`create`] never lets the process inherit the detonator's
//! standard streams: they are connected to the null device, so a caller
//! capturing the detonator's output is not kept waiting by the sample.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{LaunchOutcome, LaunchSpec, ProcessEntry, WaitOutcome};

/// A [`LaunchSpec`] interpreted for this guest by [`prepare`]:
/// what to run, with which arguments, environment and working directory.
/// How the process is created (flags, parent, token, standard streams,
/// the suspension mechanism) is left to the creator.
///
/// There is no public constructor, so every detonator works from what
/// `prepare` decided. `Debug` shows how many environment variables there
/// are, not their values, so logging a launch does not leak them.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedLaunch {
    program: PathBuf,
    argv: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
    cwd: PathBuf,
    suspended: bool,
    /// The arguments quoted into one command line (Windows), without the
    /// terminating NUL.
    #[cfg(windows)]
    command_line: Vec<u16>,
}

impl std::fmt::Debug for PreparedLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedLaunch")
            .field("program", &self.program)
            .field("argv", &self.argv)
            .field("env_vars", &self.env.len())
            .field("cwd", &self.cwd)
            .field("suspended", &self.suspended)
            .finish_non_exhaustive()
    }
}

impl PreparedLaunch {
    /// Absolute path of the executable file to run.
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// The arguments the process receives; `argv[0]` is the program as the
    /// detonation package named it (an absolute path when it was found in the
    /// working directory).
    pub fn argv(&self) -> &[OsString] {
        &self.argv
    }

    /// The complete environment of the process: the launching process's own
    /// overlaid with the spec's variables, sorted by name.
    pub fn env(&self) -> &[(OsString, OsString)] {
        &self.env
    }

    /// Absolute working directory; it exists.
    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// Whether the process should be created stopped, to run once resumed.
    pub fn suspended(&self) -> bool {
        self.suspended
    }
}

/// Why a launch, resume, wait or kill failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LaunchError {
    /// The request itself is unusable (empty argv, bad PID, bad spec file).
    #[error("{0}")]
    Invalid(String),
    /// Reading the spec or spawning the process failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// An operating system call failed.
    #[error("{0}")]
    Os(String),
}

#[cfg(unix)]
#[path = "platform/unix.rs"]
mod imp;
#[cfg(windows)]
#[path = "platform/windows.rs"]
mod imp;

/// Interpret `spec` for this guest. Every detonator starts exactly what this
/// returns.
///
/// - The working directory is `spec.cwd` made absolute, else the current
///   one; it must exist.
/// - On Unix, `spec.sample` (relative to the working directory) gets its
///   owner execute bit.
/// - A relative `argv[0]` naming an existing file in the working directory
///   runs that file. Otherwise a name with a path separator is taken
///   relative to the working directory, and a bare name is searched on the
///   process's `PATH` (relative entries resolve against the working
///   directory). On Windows the search also tries the name with `.exe`
///   appended when it has no extension, then the system and Windows
///   directories; batch files are refused, since they would run through
///   `cmd.exe` with its own quoting rules.
/// - The environment is the launching process's own overlaid with
///   `spec.env` (names compared case-insensitively on Windows).
///
/// # Errors
///
/// [`LaunchError::Invalid`] for an empty `argv`, a NUL in any string, an
/// environment variable name that is empty or contains `=`, or a batch
/// file on Windows; [`LaunchError::Os`] when the working directory or the
/// program does not exist; [`LaunchError::Io`] when the execute bit cannot
/// be set.
pub fn prepare(spec: &LaunchSpec) -> Result<PreparedLaunch, LaunchError> {
    let Some(first) = spec.argv.first() else {
        return Err(LaunchError::Invalid("argv is empty".into()));
    };
    check_strings(spec)?;
    let cwd = match &spec.cwd {
        Some(cwd) => std::path::absolute(cwd)?,
        None => std::env::current_dir()?,
    };
    if !cwd.is_dir() {
        return Err(LaunchError::Os(format!(
            "cannot enter working directory {}",
            cwd.display()
        )));
    }
    // Before the program lookup, which requires an executable file: the
    // sample is often the program itself.
    #[cfg(unix)]
    if let Some(sample) = &spec.sample {
        imp::make_executable(&cwd.join(sample))?;
    }
    let env = merge_environment(std::env::vars_os(), &spec.env, imp::ENV_NAMES);
    let named = resolve_program(&cwd, first);
    let program = imp::find_executable(&named, &cwd, &env)?;
    let argv = std::iter::once(named.into_os_string())
        .chain(spec.argv[1..].iter().map(OsString::from))
        .collect();
    imp::prepared(PreparedLaunch {
        program,
        argv,
        env,
        cwd,
        suspended: spec.suspended,
        #[cfg(windows)]
        command_line: Vec::new(),
    })
}

/// Start `launch` the stock way: a new session (Unix) or console (Windows),
/// standard streams on the null device, stopped before its first
/// instruction when [`PreparedLaunch::suspended`] asks for it.
///
/// # Errors
///
/// [`LaunchError::Io`] or [`LaunchError::Os`] when the process cannot be
/// created.
pub fn create(launch: &PreparedLaunch) -> Result<LaunchOutcome, LaunchError> {
    imp::create(launch)
}

/// Let a process created suspended run.
///
/// # Errors
///
/// [`LaunchError::Os`] when the process cannot be resumed.
pub fn resume(pid: u32) -> Result<(), LaunchError> {
    imp::resume(pid)
}

/// Wait up to `timeout` for process `pid` to exit.
///
/// # Errors
///
/// [`LaunchError::Os`] when the process state cannot be read.
pub fn wait(pid: u32, timeout: Duration) -> Result<WaitOutcome, LaunchError> {
    imp::wait(pid, timeout)
}

/// Kill process `pid` and the processes it started.
///
/// # Errors
///
/// [`LaunchError::Os`] when the process cannot be killed.
pub fn kill(pid: u32) -> Result<(), LaunchError> {
    imp::kill(pid)
}

/// The processes running now, in no particular order. A process that has
/// exited is left out even while its parent or an open handle keeps its
/// record alive.
///
/// # Errors
///
/// [`LaunchError::Os`] when the process table cannot be read or the platform
/// has none this can read.
pub fn processes() -> Result<Vec<ProcessEntry>, LaunchError> {
    imp::processes()
}

/// Refuse NULs anywhere and unusable environment variable names.
fn check_strings(spec: &LaunchSpec) -> Result<(), LaunchError> {
    let nul = |what: &str| LaunchError::Invalid(format!("{what} contains a NUL byte"));
    if spec.argv.iter().any(|a| a.contains('\0')) {
        return Err(nul("an argument"));
    }
    if spec.cwd.as_deref().is_some_and(|c| c.contains('\0')) {
        return Err(nul("the working directory"));
    }
    for (key, value) in &spec.env {
        if key.is_empty() || key.contains(['=', '\0']) {
            return Err(LaunchError::Invalid(format!(
                "invalid environment variable name {key:?}"
            )));
        }
        if value.contains('\0') {
            return Err(nul(&format!("environment variable {key}")));
        }
    }
    Ok(())
}

/// How environment variable names compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "each platform uses one variant; the tests use both"
    )
)]
enum NameCase {
    /// Byte for byte (Unix).
    Sensitive,
    /// ASCII case folded: names differing only in case are one variable
    /// (Windows).
    Insensitive,
}

/// `inherited` overlaid with `extra`, sorted by name as `case` compares
/// names.
fn merge_environment(
    inherited: impl Iterator<Item = (OsString, OsString)>,
    extra: &BTreeMap<String, String>,
    case: NameCase,
) -> Vec<(OsString, OsString)> {
    let same = |a: &OsStr, b: &OsStr| match case {
        NameCase::Sensitive => a == b,
        NameCase::Insensitive => a.eq_ignore_ascii_case(b),
    };
    let mut vars: Vec<(OsString, OsString)> = inherited
        .filter(|(key, _)| !extra.keys().any(|k| same(key, OsStr::new(k))))
        .collect();
    vars.extend(extra.iter().map(|(k, v)| (k.into(), v.into())));
    match case {
        NameCase::Sensitive => vars.sort_by(|a, b| a.0.cmp(&b.0)),
        NameCase::Insensitive => vars.sort_by_cached_key(|(key, _)| key.to_ascii_uppercase()),
    }
    vars
}

/// `base/first` when `first` is a relative path to an existing file, else
/// `first` unchanged.
fn resolve_program(base: &Path, first: &str) -> PathBuf {
    let path = Path::new(first);
    if path.is_relative() {
        let local = base.join(path);
        if local.is_file() {
            return local;
        }
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_in_the_working_directory_wins_over_path_search() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("tool"), b"").expect("write");
        assert_eq!(resolve_program(dir.path(), "tool"), dir.path().join("tool"));
        assert_eq!(resolve_program(dir.path(), "other"), Path::new("other"));
    }

    #[test]
    fn empty_argv_is_invalid() {
        let e = prepare(&LaunchSpec::default()).expect_err("empty argv");
        assert!(matches!(e, LaunchError::Invalid(m) if m == "argv is empty"));
    }

    #[cfg(unix)]
    #[test]
    fn debug_output_does_not_show_environment_values() {
        let mut spec = LaunchSpec::new(vec!["sh".into()]);
        spec.env
            .insert("MALBOX_TOKEN".into(), "s3cr3t-value".into());
        let launch = prepare(&spec).expect("sh is on PATH");
        let shown = format!("{launch:?}");
        assert!(!shown.contains("s3cr3t-value"), "{shown}");
        assert!(shown.contains("env_vars"), "{shown}");
    }

    #[test]
    fn unusable_environment_names_and_nuls_are_invalid() {
        for (key, value) in [("", "v"), ("A=B", "v"), ("K", "a\0b")] {
            let mut spec = LaunchSpec::new(vec!["sh".into()]);
            spec.env.insert(key.into(), value.into());
            let e = prepare(&spec).expect_err("invalid environment");
            assert!(
                matches!(e, LaunchError::Invalid(_)),
                "{key:?}={value:?}: {e}"
            );
        }
        let spec = LaunchSpec::new(vec!["sh".into(), "a\0".into()]);
        assert!(matches!(prepare(&spec), Err(LaunchError::Invalid(_))));
    }

    fn vars(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect()
    }

    #[test]
    fn environment_overlay_respects_name_case_rules() {
        let inherited = vars(&[("Path", "C:\\w"), ("b", "1"), ("A", "2")]);
        let extra = BTreeMap::from([("PATH".to_string(), "C:\\x".to_string())]);
        assert_eq!(
            merge_environment(inherited.clone().into_iter(), &extra, NameCase::Insensitive),
            vars(&[("A", "2"), ("b", "1"), ("PATH", "C:\\x")]),
            "Windows: one variable per case-folded name, sorted case-folded"
        );
        assert_eq!(
            merge_environment(inherited.into_iter(), &extra, NameCase::Sensitive),
            vars(&[("A", "2"), ("PATH", "C:\\x"), ("Path", "C:\\w"), ("b", "1")]),
            "Unix: names are case-sensitive, sorted bytewise"
        );
    }
}
