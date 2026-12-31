//! Simulator back ends: tools described by a TOML file rather than code.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use globset::Glob;
use serde::Deserialize;
use tokio::time::Instant;

use crate::netns::Namespace;
use crate::process::{Launch, Process};
use crate::{Fault, files};

const READY_POLL: Duration = Duration::from_millis(250);

/// How to run a simulator, from `<name>.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    command: Vec<String>,
    /// Configuration text next to the definition; a route can replace it.
    #[serde(default)]
    config_template: Option<String>,
    /// Directories created before the start.
    #[serde(default)]
    dirs: Vec<String>,
    #[serde(default)]
    capabilities: Vec<String>,
    /// File whose creation stops the tool; without it, SIGINT does.
    #[serde(default)]
    stop_file: Option<String>,
    #[serde(default = "default_stop_timeout")]
    stop_timeout_secs: u64,
    #[serde(default = "default_start_timeout")]
    start_timeout_secs: u64,
    #[serde(default)]
    ready: Ready,
    #[serde(default)]
    outputs: Vec<Output>,
}

fn default_stop_timeout() -> u64 {
    15
}

fn default_start_timeout() -> u64 {
    45
}

/// What must be true before guests are attached.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Ready {
    /// `tcp:<port>` or `udp:<port>`.
    listen: Vec<String>,
    /// A `REDIRECT` rule in the `iptables` nat table.
    nat_redirect: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    glob: String,
}

/// Values of the placeholders in a definition and its configuration.
#[derive(Debug, Clone)]
pub struct Values {
    /// The session's private directory.
    pub dir: PathBuf,
    /// Address the simulator resolves names to.
    pub dns_response: String,
    /// Configuration file replacing the back end's template.
    pub config: Option<String>,
    /// CA certificate the guests trust.
    pub ca_cert_pem: String,
    /// Its key.
    pub ca_key_pem: String,
}

/// Replace `{name}` for every known name. Returns the first unknown one.
fn substitute(text: &str, values: &BTreeMap<&str, String>) -> (String, Option<String>) {
    let mut out = String::with_capacity(text.len());
    let mut unknown = None;
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let name = after
            .find('}')
            .map(|end| &after[..end])
            .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        if let Some(name) = name {
            if let Some(value) = values.get(name) {
                out.push_str(value);
            } else {
                unknown.get_or_insert_with(|| name.to_string());
                out.push_str(&rest[start..start + name.len() + 2]);
            }
            rest = &after[name.len() + 1..];
        } else {
            out.push('{');
            rest = after;
        }
    }
    out.push_str(rest);
    (out, unknown)
}

impl Definition {
    /// Load back end `name`: the operator's in `config_dir`/`backends`, else
    /// the stock one. Also returns the directory it came from.
    ///
    /// # Errors
    ///
    /// [`Fault::Invalid`] when there is none, or it is malformed.
    pub async fn load(
        name: &str,
        config_dir: &Path,
        backends_dir: &Path,
    ) -> Result<(Self, PathBuf), Fault> {
        let own = config_dir.join("backends");
        let file = format!("{name}.toml");
        let dir = if files::is_plain(name) && own.join(&file).is_file() {
            own
        } else {
            backends_dir.to_path_buf()
        };
        let text = files::read(&dir, &file)
            .await
            .map_err(|e| Fault::Invalid(format!("unknown simulator backend '{name}': {e}")))?;
        let definition: Self = toml::from_str(&text)
            .map_err(|e| Fault::Invalid(format!("invalid backend {file}: {e}")))?;
        definition.check(&file)?;
        Ok((definition, dir))
    }

    fn check(&self, file: &str) -> Result<(), Fault> {
        let invalid = |what: String| Fault::Invalid(format!("invalid backend {file}: {what}"));
        if self.command.is_empty() {
            return Err(invalid("command is empty".to_string()));
        }
        for listen in &self.ready.listen {
            Socket::parse(listen)
                .ok_or_else(|| invalid(format!("'{listen}' is not tcp:<port> or udp:<port>")))?;
        }
        for output in &self.outputs {
            Glob::new(&output.glob).map_err(|e| invalid(e.to_string()))?;
        }
        for name in &self.dirs {
            if !files::is_plain(name) {
                return Err(invalid(format!("'{name}' is not a directory name")));
            }
        }
        for cap in &self.capabilities {
            if !cap.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                return Err(invalid(format!("'{cap}' is not a capability")));
            }
        }
        Ok(())
    }

    /// `text` with every placeholder replaced; it must know them all.
    fn expand(text: &str, values: &BTreeMap<&str, String>) -> Result<String, Fault> {
        match substitute(text, values) {
            (text, None) => Ok(text),
            (_, Some(name)) => Err(Fault::Invalid(format!(
                "unknown placeholder {{{name}}} in '{text}'"
            ))),
        }
    }

    /// Start the tool in `namespace` and wait until it is ready. Files are
    /// looked up in `config_dir`, the template in `definition_dir`.
    ///
    /// # Errors
    ///
    /// [`Fault::Invalid`] for a missing file or unknown placeholder,
    /// [`Fault::Unavailable`] with the tool's last output when it exits or is
    /// not ready in time.
    pub async fn start(
        self,
        namespace: &Namespace,
        definition_dir: &Path,
        config_dir: &Path,
        values: &Values,
    ) -> Result<Simulator, Fault> {
        let dir = &values.dir;
        let path = |name: &str| dir.join(name).display().to_string();
        let placeholders = BTreeMap::from([
            ("dir", dir.display().to_string()),
            ("config", path("config")),
            ("ca_cert", path("ca.pem")),
            ("ca_key", path("ca.key")),
            ("dns_response", values.dns_response.clone()),
        ]);
        let argv = self
            .command
            .iter()
            .map(|word| Self::expand(word, &placeholders))
            .collect::<Result<Vec<_>, _>>()?;
        let stop_file = self
            .stop_file
            .as_deref()
            .map(|file| Self::expand(file, &placeholders).map(PathBuf::from))
            .transpose()?;

        let config = match (&values.config, &self.config_template) {
            (Some(name), _) => Some(files::read(config_dir, name).await?),
            (None, Some(name)) => Some(files::read(definition_dir, name).await?),
            (None, None) => None,
        };
        if let Some(text) = config {
            // Unknown names stay: tools have placeholders of their own.
            let (text, _) = substitute(&text, &placeholders);
            tokio::fs::write(dir.join("config"), text).await?;
        }
        tokio::fs::write(dir.join("ca.pem"), &values.ca_cert_pem).await?;
        files::write_private(&dir.join("ca.key"), &values.ca_key_pem).await?;
        for name in &self.dirs {
            tokio::fs::create_dir_all(dir.join(name)).await?;
        }

        let process = Process::spawn(
            namespace,
            &Launch {
                argv: &argv,
                capabilities: &self.capabilities,
                user: None,
                dir,
            },
        )?;
        let mut simulator = Simulator {
            process,
            stop_file,
            stop_timeout: Duration::from_secs(self.stop_timeout_secs),
            outputs: self.outputs.into_iter().map(|o| o.glob).collect(),
            dir: dir.clone(),
        };
        simulator
            .wait_ready(
                namespace,
                &self.ready,
                Duration::from_secs(self.start_timeout_secs),
            )
            .await?;
        Ok(simulator)
    }
}

/// A running simulator.
#[derive(Debug)]
pub struct Simulator {
    process: Process,
    stop_file: Option<PathBuf>,
    stop_timeout: Duration,
    outputs: Vec<String>,
    dir: PathBuf,
}

impl Simulator {
    async fn wait_ready(
        &mut self,
        namespace: &Namespace,
        ready: &Ready,
        timeout: Duration,
    ) -> Result<(), Fault> {
        let wanted: BTreeSet<Socket> = ready
            .listen
            .iter()
            .filter_map(|listen| Socket::parse(listen))
            .collect();
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(why) = self.process.exited().await {
                return Err(Fault::Unavailable(format!(
                    "the simulator exited while starting ({why})"
                )));
            }
            let mut missing = String::new();
            let listening = listening(self.process.id()).await;
            if let Some(socket) = wanted.difference(&listening).next() {
                missing = format!("not listening on {socket:?}");
            } else if ready.nat_redirect && !has_redirect(namespace).await {
                missing = "no REDIRECT rule".to_string();
            }
            if missing.is_empty() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(Fault::Unavailable(format!(
                    "the simulator was not ready after {} s ({missing}): {}",
                    timeout.as_secs(),
                    self.process.tail().await
                )));
            }
            tokio::time::sleep(READY_POLL).await;
        }
    }

    /// Stop the tool. Returns why it had stopped by itself, if it had, and
    /// the output files.
    pub async fn stop(mut self) -> (Option<String>, Vec<PathBuf>) {
        let error = self.process.exited().await;
        if error.is_none() {
            let asked = match &self.stop_file {
                Some(path) => tokio::fs::write(path, "").await.is_ok(),
                None => false,
            };
            if !asked {
                self.process.interrupt();
            }
        }
        self.process.finish(self.stop_timeout).await;
        (error, find_outputs(&self.dir, &self.outputs))
    }
}

/// Regular files directly in `dir` matching any of `globs`, by name. Links
/// are left out: the tool talks to malware and may have been taken over.
fn find_outputs(dir: &Path, globs: &[String]) -> Vec<PathBuf> {
    let matchers: Vec<_> = globs
        .iter()
        .filter_map(|glob| Glob::new(glob).ok())
        .map(|glob| glob.compile_matcher())
        .collect();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_file()))
        .filter(|entry| matchers.iter().any(|m| m.is_match(entry.file_name())))
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

async fn has_redirect(namespace: &Namespace) -> bool {
    namespace
        .run("iptables", &["-t", "nat", "-S", "PREROUTING"], None)
        .await
        .is_ok_and(|rules| rules.contains("REDIRECT"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Socket {
    Tcp(u16),
    Udp(u16),
}

impl Socket {
    fn parse(text: &str) -> Option<Self> {
        let (protocol, port) = text.split_once(':')?;
        let port = port.parse().ok().filter(|port| *port != 0)?;
        match protocol {
            "tcp" => Some(Self::Tcp(port)),
            "udp" => Some(Self::Udp(port)),
            _ => None,
        }
    }
}

/// Socket states in `/proc/net` tables.
const TCP_LISTEN: &str = "0A";
const UDP_UNCONNECTED: &str = "07";

/// Ports something listens on in the network namespace of process `pid`.
async fn listening(pid: Option<u32>) -> BTreeSet<Socket> {
    let mut found = BTreeSet::new();
    let Some(pid) = pid else {
        return found;
    };
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        let text = tokio::fs::read_to_string(format!("/proc/{pid}/net/{table}"))
            .await
            .unwrap_or_default();
        if table.starts_with("tcp") {
            found.extend(open_ports(&text, TCP_LISTEN).map(Socket::Tcp));
        } else {
            found.extend(open_ports(&text, UDP_UNCONNECTED).map(Socket::Udp));
        }
    }
    found
}

/// Local ports of the sockets in `state` in a `/proc/net/{tcp,udp}` table.
fn open_ports<'a>(table: &'a str, state: &'a str) -> impl Iterator<Item = u16> + 'a {
    table.lines().skip(1).filter_map(move |line| {
        let mut fields = line.split_whitespace().skip(1);
        let local = fields.next()?;
        (fields.nth(1)? == state).then_some(())?;
        u16::from_str_radix(local.rsplit_once(':')?.1, 16).ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stock() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("backends")
    }

    #[test]
    fn placeholders_are_replaced_and_unknown_ones_named() {
        let values = BTreeMap::from([("dir", "/s/1".to_string())]);
        assert_eq!(
            Definition::expand("-l {dir}/a.log {} {A}", &values).expect("known"),
            "-l /s/1/a.log {} {A}"
        );
        let error = Definition::expand("{dir}/{workdir}", &values)
            .expect_err("unknown")
            .to_string();
        assert!(error.contains("unknown placeholder {workdir}"), "{error}");
        // A tool's own placeholders in its configuration are kept.
        assert_eq!(
            substitute("{dir} {servername} {", &values).0,
            "/s/1 {servername} {"
        );
    }

    #[tokio::test]
    async fn an_operators_definition_wins_over_the_stock_one() {
        let config = tempfile::tempdir().expect("tempdir");
        let own = config.path().join("backends");
        std::fs::create_dir(&own).expect("mkdir");

        let (_, dir) = Definition::load("fakenet-ng", config.path(), &stock())
            .await
            .expect("stock definition");
        assert_eq!(dir, stock());

        std::fs::write(own.join("fakenet-ng.toml"), "command = [\"mine\"]").expect("write");
        let (definition, dir) = Definition::load("fakenet-ng", config.path(), &stock())
            .await
            .expect("own definition");
        assert_eq!((definition.command, dir), (vec!["mine".to_string()], own));
    }

    #[tokio::test]
    async fn broken_definitions_are_the_operators_to_fix() {
        let config = tempfile::tempdir().expect("tempdir");
        let own = config.path().join("backends");
        std::fs::create_dir(&own).expect("mkdir");
        for (text, expected) in [
            ("command = []", "command is empty"),
            (
                "command = [\"a\"]\n[ready]\nlisten = [\"80\"]",
                "tcp:<port>",
            ),
            ("command = [\"a\"]\ndirs = [\"../x\"]", "directory name"),
            ("command = [\"a\"]\ncapabilites = []", "unknown field"),
        ] {
            std::fs::write(own.join("x.toml"), text).expect("write");
            let error = Definition::load("x", config.path(), &stock())
                .await
                .expect_err(text);
            assert!(
                matches!(&error, Fault::Invalid(e) if e.contains(expected)),
                "{error}"
            );
        }
        for name in ["missing", "../x"] {
            let error = Definition::load(name, config.path(), &stock())
                .await
                .expect_err(name);
            assert!(matches!(error, Fault::Invalid(_)), "{error}");
        }
    }

    #[test]
    fn listening_sockets_are_read_from_proc() {
        let tcp = "  sl  local_address rem_address   st tx_queue\n   \
                   0: 00000000:0050 00000000:0000 0A 00000000:00000000\n   \
                   1: 0100007F:01BB 0100007F:C350 01 00000000:00000000\n";
        assert_eq!(open_ports(tcp, TCP_LISTEN).collect::<Vec<_>>(), [80]);
    }

    #[test]
    fn links_are_not_collected() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["http_2.txt", "http_1.txt", "secret"] {
            std::fs::write(dir.path().join(name), "x").expect("write");
        }
        std::os::unix::fs::symlink("/etc/passwd", dir.path().join("http_3.txt")).expect("link");
        let found = find_outputs(dir.path(), &["http_*.txt".to_string()]);
        let names: Vec<_> = found.iter().filter_map(|p| p.file_name()).collect();
        assert_eq!(names, ["http_1.txt", "http_2.txt"]);
    }
}
