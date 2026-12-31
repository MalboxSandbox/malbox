//! Long-running tools inside a namespace, confined with `setpriv`.

use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::process::{Child, Command};

use crate::netns::Namespace;

/// How much of a tool's output an error quotes.
const TAIL_BYTES: u64 = 2048;

/// How to start a tool.
#[derive(Debug, Clone, Copy)]
pub struct Launch<'a> {
    /// Program and arguments.
    pub argv: &'a [String],
    /// Linux capabilities it keeps, such as `net_admin`.
    pub capabilities: &'a [String],
    /// User it runs as; root when `None`.
    pub user: Option<&'a str>,
    /// Working and home directory; its output goes to `output.log` there.
    pub dir: &'a Path,
}

/// A running tool. Dropping it kills the tool and its children.
#[derive(Debug)]
pub struct Process {
    child: Child,
    group: Option<Pid>,
    log: PathBuf,
}

/// The last `max` bytes of the file at `path`.
async fn read_end(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let mut file = tokio::fs::File::open(path).await?;
    let start = file.metadata().await?.len().saturating_sub(max);
    file.seek(SeekFrom::Start(start)).await?;
    let mut end = Vec::new();
    file.take(max).read_to_end(&mut end).await?;
    Ok(end)
}

/// Arguments of `ip` that run `launch` confined in `namespace`.
fn arguments(namespace: &Namespace, launch: &Launch<'_>) -> Vec<String> {
    let mut args: Vec<String> = ["netns", "exec", namespace.name(), "setpriv"]
        .map(str::to_string)
        .to_vec();
    if let Some(user) = launch.user {
        args.extend([
            format!("--reuid={user}"),
            format!("--regid={user}"),
            "--clear-groups".to_string(),
        ]);
    }
    let mut bounding = "--bounding-set=-all".to_string();
    for capability in launch.capabilities {
        bounding.push_str(",+");
        bounding.push_str(capability);
    }
    args.extend([
        bounding,
        "--inh-caps=-all".to_string(),
        "--no-new-privs".to_string(),
    ]);
    args.extend_from_slice(launch.argv);
    args
}

impl Process {
    /// Start `launch` in `namespace`.
    ///
    /// # Errors
    ///
    /// Fails when the output file or the process cannot be created.
    pub fn spawn(namespace: &Namespace, launch: &Launch<'_>) -> std::io::Result<Self> {
        let log = launch.dir.join("output.log");
        let output = std::fs::File::create(&log)?;
        let child = Command::new("ip")
            .args(arguments(namespace, launch))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", launch.dir)
            .env("LANG", "C.UTF-8")
            .env("PYTHONUNBUFFERED", "1")
            .current_dir(launch.dir)
            .stdin(Stdio::null())
            .stdout(output.try_clone()?)
            .stderr(output)
            .process_group(0)
            .kill_on_drop(true)
            .spawn()?;
        // `ip`, `setpriv` and the tool exec each other: one process.
        let group = child
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .map(Pid::from_raw);
        Ok(Self { child, group, log })
    }

    /// Process id while the tool runs.
    #[must_use]
    pub fn id(&self) -> Option<u32> {
        self.child.id()
    }

    /// Everything the tool wrote so far.
    pub async fn output(&self) -> String {
        let bytes = tokio::fs::read(&self.log).await.unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// The end of the tool's output, for errors.
    pub async fn tail(&self) -> String {
        let end = read_end(&self.log, TAIL_BYTES).await.unwrap_or_default();
        // The cut can be inside a character.
        let start = end.iter().take_while(|b| **b & 0xC0 == 0x80).count();
        String::from_utf8_lossy(&end[start..]).trim().to_string()
    }

    /// Why the tool is gone, when it exited. Kills the children it left.
    pub async fn exited(&mut self) -> Option<String> {
        let status = match self.child.try_wait() {
            Ok(None) => return None,
            Ok(Some(status)) => status.to_string(),
            Err(e) => e.to_string(),
        };
        self.signal(Signal::SIGKILL);
        self.group = None;
        let tail = self.tail().await;
        Some(if tail.is_empty() {
            status
        } else {
            format!("{status}: {tail}")
        })
    }

    /// Ask the tool to finish with SIGINT.
    pub fn interrupt(&self) {
        self.signal(Signal::SIGINT);
    }

    fn signal(&self, signal: Signal) {
        if let Some(group) = self.group {
            // It can have exited in the meantime.
            let _ = killpg(group, signal);
        }
    }

    /// Wait up to `grace` for the tool to exit, then kill it.
    pub async fn finish(mut self, grace: Duration) {
        let _ = tokio::time::timeout(grace, self.child.wait()).await;
        // Children it left behind keep the group alive.
        self.signal(Signal::SIGKILL);
        let _ = self.child.wait().await;
        self.group = None;
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.signal(Signal::SIGKILL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_keep_only_the_listed_capabilities() {
        let argv = ["tor".to_string(), "-f".to_string(), "torrc".to_string()];
        let mut launch = Launch {
            argv: &argv,
            capabilities: &[],
            user: Some("debian-tor"),
            dir: Path::new("/"),
        };
        assert_eq!(
            arguments(&Namespace::for_exit(3), &launch).join(" "),
            "netns exec mbx-x3 setpriv --reuid=debian-tor --regid=debian-tor --clear-groups \
             --bounding-set=-all --inh-caps=-all --no-new-privs tor -f torrc"
        );
        let capabilities = ["net_admin".to_string(), "net_raw".to_string()];
        launch.capabilities = &capabilities;
        launch.user = None;
        assert!(
            arguments(&Namespace::for_session(1), &launch)
                .contains(&"--bounding-set=-all,+net_admin,+net_raw".to_string())
        );
    }
}
