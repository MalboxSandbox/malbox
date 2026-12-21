extern crate malbox_plugin_sdk as malbox;

use malbox::prelude::*;
use std::process::{Command, Stdio};

/// A host plugin that creates the sample process (`CreateProcess`) on a
/// Linux guest it reaches over SSH, instead of through the guest agent.
///
/// List it in a detonation's `plugins` and point `ssh_target` at the guest.
/// It honours the launch spec the way the stock launcher does: working
/// directory, extra environment, the sample made executable, a program in
/// the working directory preferred over `PATH`, and creation suspended when
/// asked. The guest needs a POSIX `sh` with `/proc`; nothing is installed
/// in it.
#[derive(Default)]
struct SshProcessCreator;

#[malbox::handlers]
impl SshProcessCreator {
    /// Start the process and report its guest pid. With `spec.suspended`
    /// the process has stopped itself before this returns, so the pid the
    /// daemon hands to other plugins belongs to a process that has not run
    /// the sample yet.
    #[malbox::create_process]
    fn create(&self, ctx: &Context, spec: &LaunchSpec) -> Result<LaunchOutcome> {
        let ssh = SshConfig::from_params(ctx.task().params())?;
        let pid = parse_pid(&ssh.run(&launch_command(spec)?)?)?;
        info!(pid, target = %ssh.ssh_target, suspended = spec.suspended, "Sample process created");
        Ok(LaunchOutcome::new(pid, spec.suspended))
    }

    /// Let a process `create` stopped run; returns once it is no longer
    /// stopped.
    #[malbox::resume_process]
    fn resume(&self, ctx: &Context, pid: u32) -> Result<()> {
        let ssh = SshConfig::from_params(ctx.task().params())?;
        ssh.run(&resume_command(pid))?;
        info!(pid, "Sample process resumed");
        Ok(())
    }
}

/// The plugin's `[parameters]` (see `plugin.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SshConfig {
    /// `[user@]host` of the guest.
    ssh_target: String,
    /// Private key file; empty uses the SSH client's defaults.
    ssh_identity: String,
    /// Extra `-o` options, e.g. `Port=2222`.
    ssh_options: Vec<String>,
}

impl SshConfig {
    fn from_params(params: serde_json::Map<String, serde_json::Value>) -> Result<Self> {
        let config: Self = serde_json::from_value(serde_json::Value::Object(params))?;
        if config.ssh_target.is_empty() {
            return Err(plugin_error(
                "ssh_target is not set: configure plugins.overrides.host-ssh-process-creator.parameters.ssh_target in malbox.toml",
            ));
        }
        Ok(config)
    }

    /// Arguments of the `ssh` invocation running `remote` in the guest.
    fn args(&self, remote: &str) -> Vec<String> {
        // Never prompt (there is no one to answer) and fail fast: the daemon
        // gives each launch request one minute.
        let mut args = vec![
            "-T".to_owned(),
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "ConnectTimeout=10".to_owned(),
        ];
        if !self.ssh_identity.is_empty() {
            args.extend(["-i".to_owned(), self.ssh_identity.clone()]);
        }
        for option in &self.ssh_options {
            args.extend(["-o".to_owned(), option.clone()]);
        }
        // `--` so a target cannot be read as an option. ssh hands the
        // command to the remote login shell as one string.
        args.extend(["--".to_owned(), self.ssh_target.clone(), remote.to_owned()]);
        args
    }

    /// Run `remote` in the guest and return its standard output.
    fn run(&self, remote: &str) -> Result<String> {
        let out = Command::new("ssh")
            .args(self.args(remote))
            .stdin(Stdio::null())
            .output()?;
        if !out.status.success() {
            return Err(plugin_error(&format!(
                "ssh {} failed ({}): {}",
                self.ssh_target,
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

fn plugin_error(message: &str) -> SdkError {
    SdkError::Plugin(message.into())
}

/// `value` as one POSIX shell word.
fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Shell snippet: the state letter of process `$pid` from `/proc` (empty
/// once it is gone). The comm field may contain spaces, so everything up to
/// its closing `) ` is dropped.
const STATE_OF_PID: &str = r#"$(sed 's/.*) //' "/proc/$pid/stat" 2>/dev/null | cut -c1)"#;

/// How many times, 50 ms apart, the scripts look for a state change.
const STATE_POLLS: u32 = 100;

/// The command line that starts `spec` in the guest and prints its pid.
///
/// The arguments travel as positional parameters of `sh -c`, each quoted
/// once, so no part of the spec is ever parsed as shell code.
fn launch_command(spec: &LaunchSpec) -> Result<String> {
    if spec.argv.is_empty() {
        return Err(plugin_error("argv is empty"));
    }
    let mut strings = spec
        .argv
        .iter()
        .chain(spec.cwd.iter())
        .chain(spec.sample.iter())
        .chain(spec.env.iter().flat_map(|(k, v)| [k, v]));
    if strings.any(|s| s.contains('\0')) {
        return Err(plugin_error("the launch spec contains a NUL byte"));
    }
    if let Some(name) = spec.env.keys().find(|k| k.is_empty() || k.contains('=')) {
        return Err(plugin_error(&format!(
            "invalid environment variable name {name:?}"
        )));
    }

    // `env -- NAME=value ...` overlays the spec's variables on the login
    // environment, like the stock launcher overlays its own.
    let env: String = spec
        .env
        .iter()
        .map(|(k, v)| format!(" {}", quote(&format!("{k}={v}"))))
        .collect();
    // The process keeps its pid through `exec`, so `$!` is the sample's
    // pid. Suspended, it stops itself first and runs the sample once
    // continued.
    let body = if spec.suspended {
        r#"kill -STOP $$; exec "$@""#
    } else {
        r#"exec "$@""#
    };

    let mut script = String::from("set -e\n");
    if let Some(cwd) = &spec.cwd {
        script += &format!("cd -- {}\n", quote(cwd));
    }
    if let Some(sample) = &spec.sample {
        // The sample is often the program itself.
        script += &format!("chmod u+x -- {}\n", quote(sample));
    }
    // A relative program found in the working directory wins over `PATH`.
    script += r#"case $1 in /*) ;; *) if [ -f "$1" ]; then p="$PWD/$1"; shift; set -- "$p" "$@"; fi ;; esac"#;
    script += "\n";
    // Fail the launch now rather than report a pid that dies on `exec`.
    script += &format!(
        r#"env --{env} sh -c 'command -v -- "$1" >/dev/null' sh "$1" || {{ echo "program not found: $1" >&2; exit 127; }}"#
    );
    script += "\n";
    // No terminal is allocated, so the process gets no SIGHUP when the SSH
    // session ends, and with its streams on /dev/null sshd does not wait
    // for it.
    script += &format!(
        "env --{env} sh -c {} sh \"$@\" </dev/null >/dev/null 2>&1 &\npid=$!\n",
        quote(body)
    );
    if spec.suspended {
        // Wait until it has actually stopped, so a resume cannot arrive
        // before the stop and leave it stopped for good.
        script += &format!(
            r#"i=0
while :; do
  st={STATE_OF_PID}
  [ "$st" = T ] && break
  if [ -z "$st" ] || [ "$st" = Z ]; then echo "process $pid exited before it stopped" >&2; exit 1; fi
  i=$((i + 1))
  if [ "$i" -ge {STATE_POLLS} ]; then kill -KILL "$pid" 2>/dev/null; echo "process $pid did not stop" >&2; exit 1; fi
  sleep 0.05
done
"#
        );
    }
    script += "echo \"$pid\"\n";

    let args: String = spec.argv.iter().map(|a| format!(" {}", quote(a))).collect();
    Ok(format!("sh -c {} sh{args}", quote(&script)))
}

/// The command line that continues process `pid` and waits until it is no
/// longer stopped.
fn resume_command(pid: u32) -> String {
    let script = format!(
        r#"pid={pid}
kill -CONT "$pid"
i=0
while [ "{STATE_OF_PID}" = T ]; do
  i=$((i + 1))
  if [ "$i" -ge {STATE_POLLS} ]; then echo "process $pid is still stopped" >&2; exit 1; fi
  sleep 0.05
done
"#
    );
    format!("sh -c {}", quote(&script))
}

/// The pid the launch script printed on its last line.
fn parse_pid(stdout: &str) -> Result<u32> {
    stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| l.trim().parse::<u32>().ok())
        .filter(|&pid| pid != 0)
        .ok_or_else(|| plugin_error(&format!("no pid in the launch output: {stdout:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::{Duration, Instant};

    fn spec(argv: &[&str]) -> LaunchSpec {
        LaunchSpec::new(argv.iter().map(|a| (*a).to_owned()).collect())
    }

    /// Run a remote command line the way the guest's login shell would.
    fn sh(remote: &str) -> std::process::Output {
        Command::new("sh")
            .args(["-c", remote])
            .output()
            .expect("run sh")
    }

    fn wait_for_file(path: &Path) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(text) = std::fs::read_to_string(path)
                && text.ends_with('\n')
            {
                return text;
            }
            assert!(
                Instant::now() < deadline,
                "{} never written",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn state(pid: u32) -> char {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("stat");
        let after = &stat[stat.rfind(") ").expect("comm") + 2..];
        after.chars().next().expect("state")
    }

    #[test]
    fn quoting_survives_any_character() {
        for value in [
            "plain",
            "a b",
            "it's",
            "$HOME `id` \"x\"",
            "line\nbreak",
            "",
        ] {
            let out = sh(&format!("printf %s {}", quote(value)));
            assert_eq!(String::from_utf8_lossy(&out.stdout), value);
        }
    }

    #[test]
    fn ssh_arguments_keep_the_remote_command_in_one_word() {
        let config = SshConfig {
            ssh_target: "sandbox@10.0.0.5".into(),
            ssh_identity: "/etc/malbox/guest_key".into(),
            ssh_options: vec!["Port=2222".into()],
        };
        let args = config.args("sh -c 'echo hi'");
        assert_eq!(
            args,
            [
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "-i",
                "/etc/malbox/guest_key",
                "-o",
                "Port=2222",
                "--",
                "sandbox@10.0.0.5",
                "sh -c 'echo hi'",
            ]
        );
    }

    #[test]
    fn config_requires_a_target() {
        let params = serde_json::json!({
            "ssh_target": "",
            "ssh_identity": "",
            "ssh_options": [],
        });
        let serde_json::Value::Object(params) = params else {
            unreachable!()
        };
        assert!(matches!(
            SshConfig::from_params(params),
            Err(SdkError::Plugin(_))
        ));
    }

    #[test]
    fn unusable_specs_are_refused_before_ssh() {
        assert!(launch_command(&spec(&[])).is_err());
        assert!(launch_command(&spec(&["a\0b"])).is_err());
        let mut bad_env = spec(&["true"]);
        bad_env.env.insert("A=B".into(), "x".into());
        assert!(launch_command(&bad_env).is_err());
    }

    #[test]
    fn pid_is_read_from_the_last_line() {
        assert_eq!(parse_pid("motd\n1234\n\n").expect("pid"), 1234);
        assert!(parse_pid("").is_err());
        assert!(parse_pid("0\n").is_err());
        assert!(parse_pid("not a pid\n").is_err());
    }

    // The launch script runs through the local `sh` here: the same quoting,
    // working directory, environment and suspension the guest would get,
    // without SSH.
    #[cfg(target_os = "linux")]
    #[test]
    fn launch_honours_the_spec_and_suspension() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("sample.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '%s|' \"$@\" > out.txt\necho \"$GREETING\" >> out.txt\n",
        )
        .expect("write sample");
        let mut launch = spec(&["sample.sh", "a b", "it's", "$HOME"]);
        launch.cwd = Some(dir.path().to_str().expect("utf-8").to_owned());
        launch.sample = Some("sample.sh".into());
        launch.env.insert("GREETING".into(), "hello 'world'".into());
        launch.suspended = true;

        let out = sh(&launch_command(&launch).expect("command"));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let pid = parse_pid(&String::from_utf8_lossy(&out.stdout)).expect("pid");
        assert_eq!(state(pid), 'T', "created stopped");
        assert!(
            !dir.path().join("out.txt").exists(),
            "the sample has not run"
        );

        let out = sh(&resume_command(pid));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            wait_for_file(&dir.path().join("out.txt")),
            "a b|it's|$HOME|hello 'world'\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_program_fails_the_launch() {
        let out = sh(&launch_command(&spec(&["no-such-program-malbox"])).expect("command"));
        assert_eq!(out.status.code(), Some(127));
        assert!(String::from_utf8_lossy(&out.stderr).contains("program not found"));
    }
}
