//! A snapshot of the guest's processes.

use malbox::prelude::*;

/// One running process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Process {
    /// Process id.
    pub pid: u32,
    /// Parent process id, where the platform listing reports it (Linux).
    pub ppid: Option<u32>,
    /// Executable name.
    pub name: String,
    /// Full command line where available, else the executable name.
    pub command: String,
}

/// The processes running now, sorted by pid.
///
/// Linux reads `/proc` (no external tool needed, and zombies are skipped:
/// they have already ended). Windows runs `tasklist`, which reports no parent
/// ids, so only the root process itself can be found there by pid.
pub fn list_processes() -> Vec<Process> {
    let mut processes = platform_list();
    processes.sort_by_key(|p| p.pid);
    processes
}

#[cfg(not(windows))]
fn platform_list() -> Vec<Process> {
    let entries = match std::fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(e) => {
            warn!(error = %e, "cannot read /proc");
            return Vec::new();
        }
    };
    entries
        .filter_map(|entry| {
            let pid = entry.ok()?.file_name().to_str()?.parse().ok()?;
            read_proc(pid)
        })
        .collect()
}

/// The process `pid` from `/proc`; `None` when it vanished meanwhile or is a
/// zombie.
#[cfg(not(windows))]
fn read_proc(pid: u32) -> Option<Process> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let stat = parse_stat(&stat)?;
    if stat.state == 'Z' {
        return None;
    }
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    // Kernel threads have no command line; `ps` shows them as `[name]`.
    let command = parse_cmdline(&cmdline).unwrap_or_else(|| format!("[{}]", stat.name));
    Some(Process {
        pid,
        ppid: Some(stat.ppid),
        name: stat.name,
        command,
    })
}

/// The fields of `/proc/<pid>/stat` the listing needs.
#[cfg(any(not(windows), test))]
#[derive(Debug, PartialEq, Eq)]
struct Stat {
    name: String,
    state: char,
    ppid: u32,
}

/// Parse `pid (comm) state ppid ...`. The command name is parenthesised and
/// may itself contain spaces and `)`, so it ends at the last `)`.
#[cfg(any(not(windows), test))]
fn parse_stat(stat: &str) -> Option<Stat> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = stat.get(open + 1..close)?.to_owned();
    let mut fields = stat.get(close + 1..)?.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse().ok()?;
    Some(Stat { name, state, ppid })
}

/// The NUL-separated arguments of `/proc/<pid>/cmdline` joined by spaces;
/// `None` when empty.
#[cfg(any(not(windows), test))]
fn parse_cmdline(raw: &[u8]) -> Option<String> {
    let args: Vec<_> = raw
        .split(|&b| b == 0)
        .filter(|arg| !arg.is_empty())
        .map(String::from_utf8_lossy)
        .collect();
    (!args.is_empty()).then(|| args.join(" "))
}

#[cfg(windows)]
fn platform_list() -> Vec<Process> {
    match std::process::Command::new("tasklist")
        .args(["/fo", "csv", "/nh"])
        .output()
    {
        Ok(output) => parse_tasklist(&String::from_utf8_lossy(&output.stdout)),
        Err(e) => {
            warn!(error = %e, "cannot run tasklist");
            Vec::new()
        }
    }
}

/// Parse `tasklist /fo csv /nh` lines: `"image","pid","session","#","mem"`.
#[cfg(any(windows, test))]
fn parse_tasklist(output: &str) -> Vec<Process> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.trim().trim_matches('"').split("\",\"");
            let name = fields.next()?.to_owned();
            let pid = fields.next()?.parse().ok()?;
            Some(Process {
                pid,
                ppid: None,
                command: name.clone(),
                name,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_with_parenthesised_name() {
        let stat = parse_stat("42 (evil) (x) S 7 42 42 0 -1 4194560").unwrap();
        assert_eq!(
            stat,
            Stat {
                name: "evil) (x".into(),
                state: 'S',
                ppid: 7,
            }
        );
        assert!(parse_stat("42 (truncated").is_none());
    }

    #[test]
    fn cmdline_joins_arguments() {
        assert_eq!(
            parse_cmdline(b"/bin/sh\0/tmp/sample.sh\0-x\0").as_deref(),
            Some("/bin/sh /tmp/sample.sh -x")
        );
        assert_eq!(parse_cmdline(b""), None);
    }

    #[test]
    fn tasklist_csv() {
        let processes = parse_tasklist(
            "\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"\r\n\
             \"sample.exe\",\"4120\",\"Console\",\"1\",\"5,104 K\"\r\n",
        );
        assert_eq!(processes.len(), 2);
        assert_eq!(processes[1].pid, 4120);
        assert_eq!(processes[1].name, "sample.exe");
        assert_eq!(processes[1].ppid, None);
    }
}
