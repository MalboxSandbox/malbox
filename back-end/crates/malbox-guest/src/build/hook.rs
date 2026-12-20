//! Operator hooks: host commands that post-process a built or bound binary.

use crate::build::{HookStage, Preset, PresetError};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::time::Instant;

/// How long one hook may run.
const HOOK_TIMEOUT: Duration = Duration::from_secs(300);
/// How long stderr is still read after the hook exits, for descendants that
/// hold it open; they are killed when it runs out.
const DRAIN_GRACE: Duration = Duration::from_secs(1);

/// Values of the hook placeholders besides `{input}` and `{output}`.
#[derive(Debug, Clone)]
pub struct HookVars {
    /// `{seed}`, rendered as 16 hex digits.
    pub seed: u64,
    /// `{platform}`: `windows-x64` or `linux-x64`.
    pub platform: String,
    /// `{plugin}`.
    pub plugin: String,
    /// `{presets_dir}`, also the hooks' working directory.
    pub presets_dir: PathBuf,
    /// `{profile}` (post-configure only): a JSON file holding the guest profile instance.
    pub profile: Option<PathBuf>,
}

/// Placeholders every hook may use.
const PLACEHOLDERS: [&str; 6] = [
    "input",
    "output",
    "seed",
    "platform",
    "plugin",
    "presets_dir",
];

/// Check that `arg` uses only placeholders valid at `stage`.
pub(crate) fn check(arg: &str, stage: HookStage) -> Result<(), String> {
    render(arg, |name| {
        let known = PLACEHOLDERS.contains(&name)
            || (name == "profile" && stage == HookStage::PostConfigure);
        known.then(String::new)
    })
    .map(drop)
    .map_err(|e| {
        let what = match e {
            RenderError::Unknown(name) => format!("unknown placeholder {{{name}}}"),
            RenderError::Unbalanced => unbalanced(arg),
        };
        format!("[[hook]] {}: {what}", stage.as_str())
    })
}

/// Why a hook argument does not render.
#[derive(Debug, PartialEq, Eq)]
enum RenderError<'a> {
    /// A placeholder without a value.
    Unknown(&'a str),
    /// A `{` or `}` that is neither doubled nor part of a placeholder.
    Unbalanced,
}

fn unbalanced(arg: &str) -> String {
    format!("unbalanced `{{`/`}}` in \"{arg}\"")
}

/// Expand `{name}` placeholders in `arg` with `value`; `{{` and `}}` are
/// literal braces. Fails on the first name `value` does not know or a
/// stray brace.
fn render(arg: &str, value: impl Fn(&str) -> Option<String>) -> Result<String, RenderError<'_>> {
    let mut out = String::with_capacity(arg.len());
    let mut rest = arg;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if let Some(after) = tail.strip_prefix("{{") {
            out.push('{');
            rest = after;
        } else if let Some(after) = tail.strip_prefix("}}") {
            out.push('}');
            rest = after;
        } else if let Some(open) = tail.strip_prefix('{')
            && let Some(end) = open.find(['{', '}'])
            && open.as_bytes()[end] == b'}'
        {
            let name = &open[..end];
            out.push_str(&value(name).ok_or(RenderError::Unknown(name))?);
            rest = &open[end + 1..];
        } else {
            return Err(RenderError::Unbalanced);
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// Run the hooks of `preset` for `stage` and `platform` in order, each on
/// the previous one's output (the first on `input`). Hook `i` writes
/// `<input>.h<i>`. Returns the final output: `input` when no hook applies.
///
/// # Errors
///
/// [`PresetError::Hook`] when a hook cannot start, exits non-zero, runs past
/// 300 s or writes no output; the message carries the hook's stderr.
pub async fn run_hooks(
    preset: &Preset,
    stage: HookStage,
    platform: &str,
    vars: &HookVars,
    input: &Path,
) -> Result<PathBuf, PresetError> {
    let mut current = input.to_path_buf();
    let hooks = preset.hooks.iter().filter(|h| h.applies(stage, platform));
    for (i, hook) in hooks.enumerate() {
        let mut output = input.as_os_str().to_owned();
        output.push(format!(".h{i}"));
        let output = PathBuf::from(output);
        let fail = |message: String| PresetError::Hook {
            preset: preset.name.clone(),
            hook: hook.run.join(" "),
            message,
        };
        match std::fs::remove_file(&output) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(fail(format!(
                    "cannot remove stale {}: {e}",
                    output.display()
                )));
            }
        }
        let value = |name: &str| -> Option<String> {
            let path = |p: &Path| p.to_string_lossy().into_owned();
            Some(match name {
                "input" => path(&current),
                "output" => path(&output),
                "seed" => format!("{:016x}", vars.seed),
                "platform" => vars.platform.clone(),
                "plugin" => vars.plugin.clone(),
                "presets_dir" => path(&vars.presets_dir),
                "profile" => path(vars.profile.as_deref()?),
                _ => return None,
            })
        };
        let argv = hook
            .run
            .iter()
            .map(|arg| {
                render(arg, value).map_err(|e| match e {
                    RenderError::Unknown(name) => {
                        fail(format!("no value for placeholder {{{name}}}"))
                    }
                    RenderError::Unbalanced => fail(unbalanced(arg)),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (program, rest) = argv
            .split_first()
            .ok_or_else(|| fail("empty command".to_string()))?;
        let (status, stderr) = run_command(program, rest, &vars.presets_dir, HOOK_TIMEOUT)
            .await
            .map_err(fail)?;
        if !status.success() {
            return Err(fail(format!("{status}: {}", stderr.trim())));
        }
        if !output.is_file() {
            return Err(fail(format!(
                "wrote no {}; stderr: {}",
                output.display(),
                stderr.trim()
            )));
        }
        current = output;
    }
    Ok(current)
}

/// Run `program args` in `dir` in its own process group and return its exit
/// status and stderr. Stderr is read while it runs and for at most
/// [`DRAIN_GRACE`] after it exits. When `timeout` runs out, or the grace
/// does, the whole group is killed, so descendants holding the pipe cannot
/// stall the build. The error describes a failure to start or a timeout.
async fn run_command(
    program: &str,
    args: &[String],
    dir: &Path,
    timeout: Duration,
) -> Result<(ExitStatus, String), String> {
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command.spawn().map_err(|e| format!("cannot start: {e}"))?;
    let pid = child.id();
    let mut pipe = child.stderr.take().expect("stderr is piped");
    let mut open = true;
    let mut stderr = Vec::new();
    let mut chunk = [0; 4096];
    let mut status = None;
    let mut deadline = Instant::now() + timeout;
    while open || status.is_none() {
        tokio::select! {
            read = pipe.read(&mut chunk), if open => match read {
                Ok(0) | Err(_) => open = false,
                Ok(n) => stderr.extend_from_slice(&chunk[..n]),
            },
            exit = child.wait(), if status.is_none() => {
                status = Some(exit.map_err(|e| format!("cannot wait: {e}"))?);
                deadline = deadline.min(Instant::now() + DRAIN_GRACE);
            }
            () = tokio::time::sleep_until(deadline) => {
                kill_group(&mut child, pid);
                if status.is_none() {
                    // Reap it; the kill makes this prompt.
                    let _ = child.wait().await;
                    return Err(format!("timed out after {timeout:?}"));
                }
                break;
            }
        }
    }
    let status = status.expect("the loop ends with the child reaped");
    Ok((status, String::from_utf8_lossy(&stderr).into_owned()))
}

/// Kill the process group led by `pid` (unix), else just `child`.
fn kill_group(child: &mut tokio::process::Child, pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pid) = pid.and_then(|p| i32::try_from(p).ok()) {
        // ESRCH: the group is already gone.
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGKILL,
        );
        return;
    }
    let _ = child.start_kill();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::Preset;

    fn preset(run: &str) -> Preset {
        Preset::parse(
            "r",
            &format!("[preset]\nname = \"r\"\n[[hook]]\nstage = \"post-link\"\nrun = {run}\n"),
        )
        .unwrap()
    }

    fn vars(dir: &Path) -> HookVars {
        HookVars {
            seed: 0xab,
            platform: "linux-x64".into(),
            plugin: "p".into(),
            presets_dir: dir.to_path_buf(),
            profile: None,
        }
    }

    #[tokio::test]
    async fn hook_must_write_output() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("bin");
        std::fs::write(&input, b"x").unwrap();

        let silent = preset(r#"["true", "{input}", "{output}"]"#);
        let err = run_hooks(
            &silent,
            HookStage::PostLink,
            "linux-x64",
            &vars(dir.path()),
            &input,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("wrote no"), "{err}");

        let failing = preset(r#"["sh", "-c", "echo nope >&2; exit 3"]"#);
        let err = run_hooks(
            &failing,
            HookStage::PostLink,
            "linux-x64",
            &vars(dir.path()),
            &input,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("nope"), "{err}");

        let stamp = preset(
            r#"["sh", "-c", "cat \"$0\" > \"$1\"; printf %s \"$2\" >> \"$1\"", "{input}", "{output}", "{seed}"]"#,
        );
        let out = run_hooks(
            &stamp,
            HookStage::PostLink,
            "linux-x64",
            &vars(dir.path()),
            &input,
        )
        .await
        .unwrap();
        assert_eq!(out, dir.path().join("bin.h0"));
        assert_eq!(std::fs::read(&out).unwrap(), b"x00000000000000ab");

        // Hooks of another stage or platform do not run.
        let out = run_hooks(
            &stamp,
            HookStage::PostConfigure,
            "linux-x64",
            &vars(dir.path()),
            &input,
        )
        .await
        .unwrap();
        assert_eq!(out, input);
    }

    #[test]
    fn placeholders_render_with_literal_braces() {
        let value = |n: &str| (n == "seed").then(|| "1".to_string());
        assert_eq!(render("a{{b}}-{seed}", value).unwrap(), "a{b}-1");
        assert_eq!(
            render("{nope}", value).unwrap_err(),
            RenderError::Unknown("nope")
        );
        for stray in ["{open", "close}", "{a{seed}}", "{seed}}"] {
            assert_eq!(
                render(stray, value).unwrap_err(),
                RenderError::Unbalanced,
                "{stray}"
            );
        }
        let err = check("{{open}", HookStage::PostLink).unwrap_err();
        assert_eq!(err, "[[hook]] post-link: unbalanced `{`/`}` in \"{{open}\"");
    }

    /// A hook past its timeout is killed with its whole process group,
    /// including a background child holding stderr.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn timed_out_hook_is_killed_with_its_group() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let script = format!("sleep 30 & echo $! > {}; wait", pid_file.display());
        let started = std::time::Instant::now();
        let err = run_command(
            "sh",
            &["-c".into(), script],
            dir.path(),
            Duration::from_millis(300),
        )
        .await
        .unwrap_err();
        assert!(err.starts_with("timed out after"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(10));

        let pid = std::fs::read_to_string(&pid_file).unwrap();
        let stat = format!("/proc/{}/stat", pid.trim());
        let gone = || {
            std::fs::read_to_string(&stat).map_or(true, |s| {
                s.rsplit(')')
                    .next()
                    .is_some_and(|r| r.trim_start().starts_with('Z'))
            })
        };
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while !gone() && std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(gone(), "background sleep {} survived", pid.trim());
    }

    /// A hook that exits while a background child still holds stderr
    /// finishes after the drain grace, not when the child does.
    #[cfg(unix)]
    #[tokio::test]
    async fn exited_hook_does_not_wait_for_stderr_holders() {
        let dir = tempfile::tempdir().unwrap();
        let started = std::time::Instant::now();
        let (status, stderr) = run_command(
            "sh",
            &["-c".into(), "sleep 30 & echo done >&2".into()],
            dir.path(),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
        assert!(status.success());
        assert_eq!(stderr.trim(), "done");
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
