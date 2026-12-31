//! Which of the guest's processes belong to the sample, from successive
//! process tables.
//!
//! The sample's processes are its root, the processes guest plugins name
//! ([`SAMPLE_PROCESS`](super::bus::SAMPLE_PROCESS)) and every descendant of
//! those. A process is identified by its pid and creation time. Whatever
//! cannot be told apart from the sample is possibly the sample's and holds
//! the observation open too, because ending it too early loses behaviour
//! while a mistake the other way only costs time. A new process is possibly
//! the sample's when
//!
//! - its parent is not known: the parent lived and died between two tables;
//! - a [broker](is_broker) started it, which starts programs on behalf of
//!   others (scheduled tasks, services, WMI, COM), unless it is a program
//!   the system [routinely](is_routine) starts that way.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::Duration;

use malbox_guest::launch::ProcessEntry;
use time::OffsetDateTime;
use tokio::time::Instant;

/// Pause between two process tables.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How long the guest agent may take to answer with one.
pub(crate) const POLL_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest time without a table that still counts as observed: after a
/// longer one the grace period starts over, and whether the sample runs is
/// unknown until the next table.
pub(crate) const MAX_GAP: Duration = Duration::from_secs(10);
/// Most processes of a usable table. A busy guest runs a few hundred, a few
/// thousand at most; a sample can start more, or have a table made up. A
/// larger table is refused, which holds the observation open.
pub(crate) const MAX_PROCESSES: usize = 8192;
/// Most named pids kept that no table shows. A plugin in the guest can name
/// any number of them, and forgetting one could end the observation too
/// early, so more end the tracking instead.
pub(crate) const MAX_NAMED: usize = 1024;
/// Most exited ancestors of running processes kept; more end the tracking,
/// like [`MAX_NAMED`].
const MAX_EXITED: usize = MAX_PROCESSES;

/// Why the sample's processes can no longer be told apart. The tracker that
/// returned it must not be asked anymore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum LostTrack {
    /// More than [`MAX_NAMED`] pids are waiting for a table to show them.
    #[error("plugins named more than {MAX_NAMED} processes that are not running")]
    Named,
    /// More than [`MAX_EXITED`] exited processes have running descendants.
    #[error("more than {MAX_EXITED} exited processes have running descendants")]
    Exited,
}

/// Whom a process belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    /// It ran before the sample did.
    Baseline,
    /// It started later, but not because of the sample.
    Unrelated,
    /// The sample may be behind it.
    Possible,
    Sample,
}

impl Owner {
    /// Whether a process of this owner keeps the observation going.
    fn holds(self) -> bool {
        matches!(self, Self::Possible | Self::Sample)
    }
}

/// One process: pids are reused, a pid with its creation time is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Id {
    pid: u32,
    start_time: u64,
}

#[derive(Debug)]
struct Process {
    ppid: u32,
    /// The process behind `ppid`; `None` when no table showed it, and for
    /// processes of the baseline.
    parent: Option<Id>,
    start_time: u64,
    name: String,
    owner: Owner,
}

/// No process that is possibly the sample's is running.
#[derive(Debug, Clone)]
struct Idle {
    /// Start of the grace period.
    since: Instant,
    exit: LastExit,
}

/// The end of the sample's last running process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LastExit {
    /// When the process was first missing from a table.
    pub(crate) at: OffsetDateTime,
    /// Its name and pid; `None` when it was never seen running.
    pub(crate) process: Option<(String, u32)>,
}

/// Follows the sample's processes through successive process tables.
#[derive(Debug)]
pub(crate) struct Tracker {
    /// The processes of the last table, by pid. Older ones are not needed: a
    /// process first seen now was created after that table, so a parent
    /// missing from it is unknown whatever the pid named before.
    last: HashMap<u32, Process>,
    /// The exited ancestors of the processes in `last`: naming one of their
    /// own ancestors takes in what still runs below them.
    exited: HashMap<Id, Process>,
    /// When the last table was read.
    read_at: Instant,
    /// The end of the tables was reported since the last one.
    silence_reported: bool,
    /// Pids named as the sample's that no table has shown yet.
    named: BTreeSet<u32>,
    /// Set while no process that is possibly the sample's is running.
    idle: Option<Idle>,
}

impl Tracker {
    /// Start from `baseline`, the processes running before the sample does,
    /// read at `now`. The root is added with [`name`](Self::name).
    pub(crate) fn new(baseline: Vec<ProcessEntry>, now: Instant) -> Self {
        let last = baseline
            .into_iter()
            .map(|entry| {
                let process = Process {
                    ppid: entry.ppid,
                    parent: None,
                    start_time: entry.start_time,
                    name: entry.name,
                    owner: Owner::Baseline,
                };
                (entry.pid, process)
            })
            .collect();
        Self {
            last,
            exited: HashMap::new(),
            read_at: now,
            silence_reported: false,
            named: BTreeSet::new(),
            idle: None,
        }
    }

    /// Whether the last table shows process `pid`.
    pub(crate) fn shows(&self, pid: u32) -> bool {
        self.last.contains_key(&pid)
    }

    /// Count process `pid` as the sample's, with every process it started
    /// since the baseline and will start.
    ///
    /// # Errors
    ///
    /// [`LostTrack::Named`] when too many named pids were never seen.
    pub(crate) fn name(&mut self, pid: u32) -> Result<(), LostTrack> {
        self.idle = None;
        // Still to be counted, with what they started.
        let mut found = Vec::new();
        let running = match self.last.get(&pid) {
            // What it started was counted with it.
            Some(process) if process.owner == Owner::Sample => return Ok(()),
            Some(process) => {
                found.push(Id {
                    pid,
                    start_time: process.start_time,
                });
                true
            }
            None => {
                if !self.named.insert(pid) {
                    return Ok(());
                }
                if self.named.len() > MAX_NAMED {
                    return Err(LostTrack::Named);
                }
                false
            }
        };
        // Its children seen before this was known count too, also when it
        // or they have exited themselves.
        let mut children: HashMap<Id, Vec<Id>> = HashMap::new();
        let last = self.last.iter().map(|(pid, process)| {
            let id = Id {
                pid: *pid,
                start_time: process.start_time,
            };
            (id, process)
        });
        for (id, process) in last.chain(self.exited.iter().map(|(id, process)| (*id, process))) {
            if !matches!(process.owner, Owner::Unrelated | Owner::Possible) {
                continue;
            }
            if !running && process.ppid == pid {
                found.push(id);
            } else if let Some(parent) = process.parent {
                children.entry(parent).or_default().push(id);
            }
        }
        while let Some(id) = found.pop() {
            let process = match self.last.get_mut(&id.pid) {
                Some(process) if process.start_time == id.start_time => Some(process),
                _ => self.exited.get_mut(&id),
            };
            if let Some(process) = process {
                process.owner = Owner::Sample;
            }
            found.extend(children.remove(&id).unwrap_or_default());
        }
        Ok(())
    }

    /// Take in the process table read at `now`.
    ///
    /// # Errors
    ///
    /// [`LostTrack::Exited`] when too many exited processes would have to be
    /// remembered.
    pub(crate) fn update(
        &mut self,
        table: Vec<ProcessEntry>,
        now: Instant,
    ) -> Result<(), LostTrack> {
        // What stays in `last` meanwhile has exited.
        let mut current = HashMap::with_capacity(table.len());
        let mut fresh = Vec::new();
        for entry in table {
            if current.contains_key(&entry.pid) {
                continue;
            }
            match self.last.entry(entry.pid) {
                // A reparented process keeps the parent that created it.
                Entry::Occupied(known) if known.get().start_time == entry.start_time => {
                    current.insert(entry.pid, known.remove());
                }
                _ => fresh.push(entry),
            }
        }
        self.place(fresh, &mut current);
        self.named.retain(|pid| !current.contains_key(pid));

        let running = current.values().any(|p| p.owner.holds());
        let unobserved = self.is_stale(now);
        match &mut self.idle {
            _ if running => self.idle = None,
            Some(idle) if unobserved => idle.since = now,
            Some(_) => {}
            None => {
                let exited = self
                    .last
                    .iter()
                    .filter(|(_, process)| process.owner.holds())
                    .max_by_key(|(_, process)| process.start_time)
                    .map(|(pid, process)| (process.name.clone(), *pid));
                self.idle = Some(Idle {
                    since: now,
                    exit: LastExit {
                        at: OffsetDateTime::now_utc(),
                        process: exited,
                    },
                });
            }
        }
        self.exited = self.exited_ancestors(&current)?;
        self.last = current;
        self.read_at = now;
        self.silence_reported = false;
        Ok(())
    }

    /// Add the processes `fresh`, first seen now, to those of their table
    /// known before, `current`.
    fn place(&self, mut fresh: Vec<ProcessEntry>, current: &mut HashMap<u32, Process>) {
        fresh.sort_by_key(|entry| entry.start_time);
        // Parents first: a process whose parent is new too waits for it.
        let by_pid: HashMap<u32, usize> = fresh
            .iter()
            .enumerate()
            .map(|(index, entry)| (entry.pid, index))
            .collect();
        let mut children = vec![Vec::new(); fresh.len()];
        let mut ready = VecDeque::new();
        for (index, entry) in fresh.iter().enumerate() {
            match by_pid.get(&entry.ppid) {
                Some(&parent)
                    if entry.ppid != entry.pid && fresh[parent].start_time <= entry.start_time =>
                {
                    children[parent].push(index);
                }
                _ => ready.push_back(index),
            }
        }
        let mut fresh: Vec<Option<ProcessEntry>> = fresh.into_iter().map(Some).collect();
        let mut unplaced = 0;
        loop {
            let circular = ready.is_empty();
            let index = if let Some(index) = ready.pop_front() {
                index
            } else {
                // Parents forming a circle: the pids were reused within one
                // clock tick, so who started whom is unknown.
                while fresh.get(unplaced).is_some_and(Option::is_none) {
                    unplaced += 1;
                }
                unplaced
            };
            let Some(slot) = fresh.get_mut(index) else {
                break;
            };
            let Some(entry) = slot.take() else {
                continue;
            };
            let parent = self.parent_of(&entry, current);
            let mut owner = self.owner_of(&entry, parent.map(|(_, process)| process));
            if circular && !owner.holds() {
                owner = Owner::Possible;
            }
            let process = Process {
                ppid: entry.ppid,
                parent: parent.map(|(id, _)| id),
                start_time: entry.start_time,
                name: entry.name,
                owner,
            };
            current.insert(entry.pid, process);
            ready.extend(std::mem::take(&mut children[index]));
        }
    }

    /// The exited processes through which one of `current` descends from
    /// others. Processes known to be the sample's need none: naming another
    /// process changes nothing about them.
    fn exited_ancestors(
        &mut self,
        current: &HashMap<u32, Process>,
    ) -> Result<HashMap<Id, Process>, LostTrack> {
        let mut kept = HashMap::new();
        for process in current.values().filter(|p| p.owner != Owner::Sample) {
            let mut next = process.parent;
            while let Some(id) = next {
                let running = current
                    .get(&id.pid)
                    .is_some_and(|p| p.start_time == id.start_time);
                if running || kept.contains_key(&id) {
                    break;
                }
                let ancestor = match self.last.entry(id.pid) {
                    Entry::Occupied(gone) if gone.get().start_time == id.start_time => {
                        Some(gone.remove())
                    }
                    _ => self.exited.remove(&id),
                };
                let Some(ancestor) = ancestor else {
                    break;
                };
                if kept.len() == MAX_EXITED {
                    return Err(LostTrack::Exited);
                }
                next = ancestor.parent;
                kept.insert(id, ancestor);
            }
        }
        Ok(kept)
    }

    /// The process that created `entry`, first seen now, when a table showed
    /// it; `current` holds the processes of its table placed so far.
    fn parent_of<'a>(
        &'a self,
        entry: &ProcessEntry,
        current: &'a HashMap<u32, Process>,
    ) -> Option<(Id, &'a Process)> {
        if entry.ppid == entry.pid {
            return None;
        }
        let parent = parent_in(current, entry.ppid, entry.start_time)
            // It exited since the last table.
            .or_else(|| parent_in(&self.last, entry.ppid, entry.start_time))?;
        let id = Id {
            pid: entry.ppid,
            start_time: parent.start_time,
        };
        Some((id, parent))
    }

    /// Whom `entry`, first seen now and created by `parent`, belongs to.
    fn owner_of(&self, entry: &ProcessEntry, parent: Option<&Process>) -> Owner {
        if self.named.contains(&entry.pid) {
            return Owner::Sample;
        }
        match parent {
            None if self.named.contains(&entry.ppid) => Owner::Sample,
            None => Owner::Possible,
            Some(parent) if parent.owner.holds() => parent.owner,
            Some(parent)
                if is_broker(entry.ppid, &parent.name) && !is_routine(&parent.name, entry) =>
            {
                Owner::Possible
            }
            Some(_) => Owner::Unrelated,
        }
    }

    /// Whether the last table is too old at `now` to say what is running.
    pub(crate) fn is_stale(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.read_at) > MAX_GAP
    }

    /// Whether to report at `now` that no tables arrive anymore: once, when
    /// the last one is [too old](Self::is_stale).
    pub(crate) fn reports_silence(&mut self, now: Instant) -> bool {
        self.is_stale(now) && !std::mem::replace(&mut self.silence_reported, true)
    }

    /// Whether a process of the sample is running at `now`; `None` when only
    /// processes that are [possibly](Self::possible) its are, or when the
    /// last table is [too old](Self::is_stale) to tell.
    pub(crate) fn sample_running(&self, now: Instant) -> Option<bool> {
        if self.is_stale(now) {
            return None;
        }
        if self.idle.is_some() {
            return Some(false);
        }
        let certain =
            !self.named.is_empty() || self.last.values().any(|p| p.owner == Owner::Sample);
        certain.then_some(true)
    }

    /// Name and pid of the running processes the sample may be behind,
    /// oldest first.
    pub(crate) fn possible(&self) -> Vec<(&str, u32)> {
        let mut found: Vec<_> = self
            .last
            .iter()
            .filter(|(_, process)| process.owner == Owner::Possible)
            .collect();
        found.sort_by_key(|(pid, process)| (process.start_time, **pid));
        found
            .into_iter()
            .map(|(pid, process)| (process.name.as_str(), *pid))
            .collect()
    }

    /// How long no process that is possibly the sample's has been running, as
    /// of the last table; `None` while one is.
    pub(crate) fn idle_for(&self) -> Option<Duration> {
        self.idle
            .as_ref()
            .map(|idle| self.read_at.saturating_duration_since(idle.since))
    }

    /// Start the grace period over at `now`: something may have started a
    /// process of the sample.
    pub(crate) fn restart_grace(&mut self, now: Instant) {
        if let Some(idle) = &mut self.idle {
            idle.since = now;
        }
    }

    /// The end of the sample's last process, while none is running.
    pub(crate) fn last_exit(&self) -> Option<&LastExit> {
        self.idle.as_ref().map(|idle| &idle.exit)
    }
}

/// The process `ppid` names in `table` as the parent of a process created at
/// `start_time`; a younger process only reuses the parent's pid.
fn parent_in(table: &HashMap<u32, Process>, ppid: u32, start_time: u64) -> Option<&Process> {
    table
        .get(&ppid)
        .filter(|parent| parent.start_time <= start_time)
}

/// Programs that start others on behalf of someone else's request, which
/// hides who asked: WMI, services, scheduled tasks and COM activation (all
/// `svchost.exe` groups on current Windows), COM surrogates, remoting, the
/// shell, and the Linux counterparts.
const BROKERS: [&str; 13] = [
    "wmiprvse.exe",
    "services.exe",
    "svchost.exe",
    "taskeng.exe",
    "dllhost.exe",
    "wsmprovhost.exe",
    "explorer.exe",
    "systemd",
    "cron",
    "crond",
    "atd",
    "dbus-daemon",
    "dbus-broker-lau",
];

/// Whether process `pid` called `name` starts programs on behalf of others.
/// Pid 1 does on Linux: it adopts every process whose parent exited.
fn is_broker(pid: u32, name: &str) -> bool {
    pid == 1
        || BROKERS
            .iter()
            .any(|broker| broker.eq_ignore_ascii_case(name))
}

/// Services the service control manager starts on its own, by path below the
/// system volume. In these lists, a `*` ends a component whose rest is a
/// version. Only administrators can write to any of the paths.
const ROUTINE_SERVICES: [&str; 9] = [
    r"windows\system32\svchost.exe",
    r"windows\system32\sppsvc.exe",
    r"windows\system32\searchindexer.exe",
    r"windows\system32\securityhealthservice.exe",
    r"windows\system32\sgrmbroker.exe",
    r"windows\system32\wbem\wmiapsrv.exe",
    r"windows\servicing\trustedinstaller.exe",
    r"program files (x86)\microsoft\copilot\application\*\elevation_service.exe",
    r"program files (x86)\microsoft\edgeupdate\microsoftedgeupdate.exe",
];

/// Maintenance tasks and COM servers `svchost.exe` starts on its own, by path
/// below the system volume. Interpreters and hosts of foreign code that end
/// when idle (`rundll32.exe`, `dllhost.exe`, script hosts) do not belong here.
const ROUTINE_TASKS: [&str; 28] = [
    r"windows\system32\apphostregistrationverifier.exe",
    r"windows\system32\applicationframehost.exe",
    r"windows\system32\audiodg.exe",
    r"windows\system32\backgroundtaskhost.exe",
    r"windows\system32\backgroundtransferhost.exe",
    r"windows\system32\compattelrunner.exe",
    r"windows\system32\consent.exe",
    r"windows\system32\ctfmon.exe",
    r"windows\system32\defrag.exe",
    r"windows\system32\devicecensus.exe",
    r"windows\system32\dstokenclean.exe",
    r"windows\system32\lpremove.exe",
    r"windows\system32\mousocoreworker.exe",
    r"windows\system32\runtimebroker.exe",
    r"windows\system32\sihclient.exe",
    r"windows\system32\smartscreen.exe",
    r"windows\system32\sppextcomobj.exe",
    r"windows\system32\taskhost.exe",
    r"windows\system32\taskhostw.exe",
    r"windows\system32\usoclient.exe",
    r"windows\system32\wbem\wmiadap.exe",
    r"windows\system32\wbem\wmiprvse.exe",
    r"windows\system32\wermgr.exe",
    r"windows\system32\wsqmcons.exe",
    r"windows\system32\wuauclt.exe",
    r"program files\windows defender\mpcmdrun.exe",
    r"program files\windowsapps\microsoft.windowsstore_*\winstore.app.exe",
    r"program files (x86)\microsoft\edgeupdate\microsoftedgeupdate.exe",
];

/// Programs the shell starts when a user logs in, by path below the system
/// volume. The browser does not belong here: a sample can have the shell open
/// a page in it. Nor does `OneDrive.exe`, which users can replace.
const ROUTINE_LOGON: [&str; 3] = [
    r"windows\system32\securityhealthsystray.exe",
    r"program files (x86)\microsoft\copilot\application\copilotapp.exe",
    r"program files (x86)\microsoft\copilot\application\copilotapp_proxy.exe",
];

/// Whether `entry` is a program its broker `parent` starts without anyone
/// asking, or whose work for others shows as processes of its own. Decided by
/// the full path: malware likes the names of system programs. A program whose
/// path is unknown is never routine.
fn is_routine(parent: &str, entry: &ProcessEntry) -> bool {
    let listed = |programs: &[&str]| {
        below_volume(&entry.path)
            .is_some_and(|path| programs.iter().any(|listed| is_path(listed, path)))
    };
    if parent.eq_ignore_ascii_case("services.exe") {
        listed(&ROUTINE_SERVICES)
    } else if parent.eq_ignore_ascii_case("svchost.exe") {
        listed(&ROUTINE_TASKS)
    } else if parent.eq_ignore_ascii_case("explorer.exe") {
        listed(&ROUTINE_LOGON)
    } else {
        ["/usr/lib/systemd/", "/lib/systemd/"]
            .iter()
            .any(|dir| entry.path.starts_with(dir))
    }
}

/// Whether `path` is the `listed` one, case aside; a `*` ends a component of
/// `listed` whose rest may be anything.
fn is_path(listed: &str, path: &str) -> bool {
    let mut parts = path.split('\\');
    listed.split('\\').all(|expected| {
        parts
            .next()
            .is_some_and(|part| match expected.strip_suffix('*') {
                Some(prefix) => part
                    .get(..prefix.len())
                    .is_some_and(|start| start.eq_ignore_ascii_case(prefix)),
                None => part.eq_ignore_ascii_case(expected),
            })
    }) && parts.next().is_none()
}

/// `path` of the form `\Device\HarddiskVolume2\Windows\x.exe` without its
/// volume.
fn below_volume(path: &str) -> Option<&str> {
    let (device, rest) = path.strip_prefix('\\')?.split_once('\\')?;
    let (volume, rest) = rest.split_once('\\')?;
    let local = device.eq_ignore_ascii_case("Device")
        && volume
            .get(..14)
            .is_some_and(|v| v.eq_ignore_ascii_case("HarddiskVolume"));
    local.then_some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: u32 = 100;
    const SVCHOST: u32 = 20;
    const WMI: u32 = 30;
    const SHELL: u32 = 40;
    const AGENT: u32 = 50;

    fn process(pid: u32, parent: u32, start_time: u64, path: &str) -> ProcessEntry {
        ProcessEntry {
            pid,
            ppid: parent,
            start_time,
            name: path
                .rsplit(['\\', '/'])
                .next()
                .expect("a last component")
                .to_string(),
            path: path.to_string(),
        }
    }

    fn system(name: &str) -> String {
        format!(r"\Device\HarddiskVolume2\Windows\System32\{name}")
    }

    fn baseline() -> Vec<ProcessEntry> {
        vec![
            process(10, 4, 1, &system("services.exe")),
            process(SVCHOST, 10, 2, &system("svchost.exe")),
            process(WMI, SVCHOST, 3, &system(r"wbem\WmiPrvSE.exe")),
            // Its parent, userinit.exe, is long gone.
            process(
                SHELL,
                35,
                4,
                r"\Device\HarddiskVolume2\Windows\explorer.exe",
            ),
            process(AGENT, SVCHOST, 5, r"\Device\HarddiskVolume2\agent.exe"),
        ]
    }

    /// One tracked guest: tables a second apart.
    struct Guest {
        tracker: Tracker,
        table: Vec<ProcessEntry>,
        now: Instant,
    }

    impl Guest {
        /// The sample's root was created suspended by the agent.
        fn new() -> Self {
            let mut table = baseline();
            table.push(process(ROOT, AGENT, 100, r"\Device\HarddiskVolume2\s.exe"));
            let now = Instant::now();
            let mut tracker = Tracker::new(table.clone(), now);
            tracker.name(ROOT).expect("tracked");
            assert_eq!(tracker.sample_running(now), Some(true));
            Self {
                tracker,
                table,
                now,
            }
        }

        fn start(&mut self, pid: u32, parent: u32, start_time: u64, path: &str) -> &mut Self {
            self.table.push(process(pid, parent, start_time, path));
            self
        }

        fn exit(&mut self, pid: u32) -> &mut Self {
            self.table.retain(|p| p.pid != pid);
            self
        }

        /// Read the next table; whether something in it holds the window.
        fn poll(&mut self) -> bool {
            self.poll_after(1)
        }

        fn poll_after(&mut self, secs: u64) -> bool {
            self.now += Duration::from_secs(secs);
            self.tracker
                .update(self.table.clone(), self.now)
                .expect("tracked");
            self.tracker.idle_for().is_none()
        }
    }

    #[test]
    fn a_child_outlives_the_root() {
        let mut guest = Guest::new();
        assert!(guest.start(101, ROOT, 110, "child").poll());
        assert!(guest.exit(ROOT).poll());
        // Started after the root is gone, by a member seen earlier.
        assert!(guest.start(102, 101, 120, "grandchild").exit(101).poll());
        assert!(!guest.exit(102).poll());
        assert_eq!(
            guest.tracker.last_exit().and_then(|e| e.process.clone()),
            Some(("grandchild".to_string(), 102))
        );
    }

    #[test]
    fn a_process_whose_parent_was_never_seen_is_the_samples() {
        let mut guest = Guest::new();
        // 101 was started by the root and exited between two tables.
        assert!(guest.exit(ROOT).start(102, 101, 120, "x.exe").poll());
        assert!(guest.poll());

        // The unseen parent's pid already names another, younger process.
        let mut guest = Guest::new();
        guest
            .exit(ROOT)
            .start(103, 101, 120, "y.exe")
            .start(101, AGENT, 130, "tool.exe");
        assert!(guest.poll());
        assert!(!guest.exit(103).poll(), "the reuser itself is unrelated");
    }

    #[test]
    fn a_reused_pid_is_another_process() {
        let mut guest = Guest::new();
        assert!(!guest.exit(ROOT).poll());
        assert!(!guest.start(ROOT, AGENT, 300, "tool.exe").poll());
        assert!(!guest.start(104, ROOT, 310, "child-of-tool.exe").poll());

        // The pid of an unrelated process that exited long ago names a
        // short-lived parent no table showed.
        guest.exit(ROOT).exit(104).poll();
        assert!(guest.start(105, ROOT, 400, "z.exe").poll());
    }

    #[test]
    fn unrelated_processes_do_not_hold_the_window() {
        let mut guest = Guest::new();
        guest
            .exit(ROOT)
            .start(201, AGENT, 110, "hollows_hunter64.exe")
            .start(202, 201, 110, "conhost.exe")
            .start(203, SVCHOST, 111, &system("taskhostw.exe"))
            .start(204, 10, 112, &system("svchost.exe"));
        assert!(!guest.poll());
        // The parent of the next one exited in between, but was seen.
        assert!(!guest.exit(201).start(205, 201, 113, "tool.exe").poll());
    }

    #[test]
    fn brokers_start_processes_for_the_sample() {
        for (broker, path) in [
            (WMI, system("cmd.exe")),
            (SVCHOST, system("rundll32.exe")),
            (SVCHOST, system("dllhost.exe")),
            (SHELL, system("svchost.exe")),
            (
                10,
                r"\Device\HarddiskVolume2\Users\Public\svchost.exe".to_string(),
            ),
            (
                SVCHOST,
                r"\\share\Windows\System32\taskhostw.exe".to_string(),
            ),
            // The path could not be read.
            (SVCHOST, "taskhostw.exe".to_string()),
        ] {
            let mut guest = Guest::new();
            guest.exit(ROOT).start(300, broker, 150, &path);
            assert!(guest.poll(), "{path} from {broker}");
            assert!(!guest.exit(300).poll());
        }
    }

    #[test]
    fn a_new_provider_host_is_routine_but_its_children_are_not() {
        let mut guest = Guest::new();
        guest
            .exit(ROOT)
            .start(301, SVCHOST, 150, &system(r"wbem\WmiPrvSE.exe"));
        assert!(!guest.poll());
        assert!(guest.start(302, 301, 160, "payload.exe").poll());
    }

    #[test]
    fn linux_orphans_are_the_samples_and_systemd_helpers_are_not() {
        let now = Instant::now();
        let table = vec![
            process(1, 0, 0, "/usr/lib/systemd/systemd"),
            process(2, 0, 0, "kthreadd"),
            process(50, 1, 5, "/opt/agent"),
            process(60, 50, 90, "/tmp/sample"),
        ];
        let mut tracker = Tracker::new(table.clone(), now);
        tracker.name(60).expect("tracked");
        let mut later = table[..3].to_vec();
        later.push(process(61, 2, 95, "kworker/0:1"));
        later.push(process(62, 1, 96, "/usr/lib/systemd/systemd-hostnamed"));
        tracker.update(later.clone(), now).expect("tracked");
        assert_eq!(tracker.sample_running(now), Some(false));
        // Double fork: init adopted it before a table showed its parent.
        later.push(process(63, 1, 97, "/tmp/daemon"));
        tracker.update(later, now).expect("tracked");
        assert_eq!(tracker.possible(), [("daemon", 63)]);
    }

    #[test]
    fn processes_created_in_one_tick_are_placed_whatever_their_order() {
        let mut guest = Guest::new();
        guest
            .exit(ROOT)
            .start(403, 402, 150, "c")
            .start(402, 401, 150, "b")
            .start(401, AGENT, 150, "a");
        assert!(!guest.poll());
        // Reused pids can even name each other.
        guest.start(501, 502, 160, "a").start(502, 501, 160, "b");
        assert!(guest.poll());
    }

    #[test]
    fn naming_a_baseline_process_holds_the_window() {
        let mut guest = Guest::new();
        assert!(!guest.exit(ROOT).poll());
        guest.tracker.name(SHELL).expect("tracked");
        assert_eq!(guest.tracker.sample_running(guest.now), Some(true));
        assert!(guest.poll(), "the shell never exits");
    }

    #[test]
    fn programs_windows_starts_at_logon_are_not_the_samples() {
        let volume = |path: &str| format!(r"\Device\HarddiskVolume3\{path}");
        let mut guest = Guest::new();
        guest
            .exit(ROOT)
            .start(901, SHELL, 110, &system("SecurityHealthSystray.exe"))
            .start(
                902,
                SHELL,
                111,
                &volume(r"Program Files (x86)\Microsoft\Copilot\Application\copilotapp.exe"),
            )
            .start(903, 902, 112, "renderer.exe")
            .start(
                904,
                10,
                113,
                &volume(
                    r"Program Files (x86)\Microsoft\Copilot\Application\159.0.1\elevation_service.exe",
                ),
            )
            .start(
                905,
                SVCHOST,
                114,
                &volume(
                    r"Program Files\WindowsApps\Microsoft.WindowsStore_1.0_x64__8w\WinStore.App.exe",
                ),
            );
        assert!(!guest.poll());

        for path in [
            r"Users\John\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
            r"Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"Program Files (x86)\Microsoft\Copilot\Application\1\copilotapp.exe",
            r"Users\Public\SecurityHealthSystray.exe",
        ] {
            let mut guest = Guest::new();
            guest.exit(ROOT).start(910, SHELL, 110, &volume(path));
            assert!(guest.poll(), "{path}");
        }
    }

    #[test]
    fn what_may_be_the_samples_is_not_reported_as_the_sample() {
        let mut guest = Guest::new();
        guest.start(920, SHELL, 110, "OneDrive.exe").poll();
        assert_eq!(
            guest.tracker.sample_running(guest.now),
            Some(true),
            "the root is"
        );

        guest.exit(ROOT).start(921, 920, 120, "helper.exe");
        assert!(guest.poll(), "it still holds the window");
        assert_eq!(guest.tracker.sample_running(guest.now), None);
        assert_eq!(
            guest.tracker.possible(),
            [("OneDrive.exe", 920), ("helper.exe", 921)]
        );

        // A plugin saw the sample inject into it.
        guest.tracker.name(920).expect("tracked");
        assert_eq!(guest.tracker.sample_running(guest.now), Some(true));
        assert_eq!(guest.tracker.possible(), []);

        assert!(!guest.exit(920).exit(921).poll());
        assert_eq!(guest.tracker.sample_running(guest.now), Some(false));
    }

    #[test]
    fn naming_a_process_takes_in_what_it_started_since_the_baseline() {
        let mut guest = Guest::new();
        guest
            .start(601, AGENT, 110, "notepad.exe")
            .start(602, 601, 120, "payload.exe")
            .start(603, 602, 130, "second.exe")
            .exit(ROOT);
        assert!(!guest.poll());
        guest.tracker.name(601).expect("tracked");
        guest.exit(601).exit(602);
        assert!(guest.poll(), "second.exe is the injected process's");
        assert!(!guest.exit(603).poll());

        // The named process exited before it was named.
        let mut guest = Guest::new();
        guest
            .start(611, AGENT, 110, "cmd.exe")
            .start(612, 611, 120, "stage2.exe")
            .exit(ROOT);
        assert!(!guest.poll());
        assert!(!guest.exit(611).poll());
        guest.tracker.name(611).expect("tracked");
        assert!(guest.poll());

        // Baseline children of the named process are not the sample's.
        let mut guest = Guest::new();
        guest.tracker.name(10).expect("tracked");
        assert!(!guest.exit(ROOT).exit(10).poll());
    }

    #[test]
    fn naming_a_process_takes_in_what_runs_below_exited_ones() {
        let mut guest = Guest::new();
        guest.start(621, AGENT, 110, "injected.exe").poll();
        guest.start(622, 621, 120, "cmd.exe").poll();
        guest.start(623, 622, 130, "helper.exe").poll();
        guest.start(624, 623, 140, "payload.exe").poll();
        guest.exit(ROOT).exit(622).exit(623).poll();
        assert!(!guest.poll(), "nothing ties it to the sample yet");
        guest.tracker.name(621).expect("tracked");
        assert!(guest.exit(621).poll(), "payload.exe still runs");
        assert_eq!(guest.tracker.sample_running(guest.now), Some(true));
        assert!(!guest.exit(624).poll());

        // The named process is gone too, and what started payload.exe was
        // never in the same table as it.
        let mut guest = Guest::new();
        guest.start(631, AGENT, 110, "injected.exe").poll();
        guest.exit(631).start(632, 631, 120, "cmd.exe").poll();
        guest.exit(632).start(633, 632, 130, "payload.exe");
        assert!(!guest.exit(ROOT).poll());
        guest.tracker.name(631).expect("tracked");
        assert!(guest.poll());
    }

    #[test]
    fn exited_processes_are_kept_only_while_a_descendant_runs() {
        let mut guest = Guest::new();
        guest.start(641, AGENT, 110, "a.exe").poll();
        guest.start(642, 641, 120, "b.exe").poll();
        guest.exit(641).poll();
        assert_eq!(guest.tracker.exited.len(), 1);
        guest.exit(642).poll();
        assert_eq!(guest.tracker.exited.len(), 0);

        // More of them than are kept: a chain whose links all exited.
        let exited = u32::try_from(MAX_EXITED).expect("fits") + 1;
        let mut guest = Guest::new();
        guest.start(1000, AGENT, 1000, "p.exe");
        for pid in 1001..=1000 + exited {
            guest.start(pid, pid - 1, u64::from(pid), "p.exe");
        }
        guest.poll();
        guest
            .table
            .retain(|p| p.pid < 1000 || p.pid == 1000 + exited);
        assert_eq!(
            guest.tracker.update(guest.table.clone(), guest.now),
            Err(LostTrack::Exited)
        );
    }

    #[test]
    fn long_parent_chains_are_placed_and_named_in_linear_time() {
        // Comparing every process with every other would take minutes.
        const LEN: u32 = 200_000;
        let mut guest = Guest::new();
        for pid in (1001..1000 + LEN).rev() {
            guest.start(pid, pid - 1, 150, "p.exe");
        }
        guest.start(1000, AGENT, 150, "p.exe").exit(ROOT);
        assert!(!guest.poll(), "all of them descend from the agent");
        guest.tracker.name(1000).expect("tracked");
        guest.table.retain(|p| p.pid < 1000 || p.pid == 999 + LEN);
        assert!(guest.poll(), "the last one descends from the named one");
    }

    #[test]
    fn a_circle_of_reused_pids_is_possibly_the_samples() {
        let mut guest = Guest::new();
        guest.exit(ROOT).start(651, AGENT, 110, "tool.exe").poll();
        // 651 exited, and its pid was reused within the tick 652 started in.
        guest
            .exit(651)
            .start(652, 651, 160, "b.exe")
            .start(651, 652, 160, "a.exe");
        assert!(guest.poll());
        assert_eq!(
            guest.tracker.possible(),
            [("a.exe", 651), ("b.exe", 652)],
            "who started whom is unknown"
        );
    }

    #[test]
    fn only_so_many_unseen_pids_are_named() {
        let mut guest = Guest::new();
        let limit = u32::try_from(MAX_NAMED).expect("fits");
        for pid in 0..limit {
            assert_eq!(guest.tracker.name(100_000 + pid), Ok(()));
        }
        assert_eq!(guest.tracker.name(100_000), Ok(()), "named before");
        assert_eq!(guest.tracker.name(ROOT), Ok(()), "running");
        assert_eq!(guest.tracker.name(200_000), Err(LostTrack::Named));
    }

    #[test]
    fn an_old_table_says_nothing_about_what_runs() {
        let mut guest = Guest::new();
        guest.poll();
        let later = guest.now + MAX_GAP;
        assert_eq!(guest.tracker.sample_running(later), Some(true));
        assert!(!guest.tracker.reports_silence(later));
        let later = later + Duration::from_millis(1);
        assert_eq!(guest.tracker.sample_running(later), None);
        assert!(guest.tracker.reports_silence(later));
        assert!(!guest.tracker.reports_silence(later), "once");
        // The next table ends the silence.
        assert!(guest.poll_after(60));
        assert_eq!(guest.tracker.sample_running(guest.now), Some(true));
        assert!(!guest.tracker.reports_silence(guest.now));
    }

    #[test]
    fn a_process_named_before_any_table_shows_it_counts_once_seen() {
        let mut guest = Guest::new();
        guest.tracker.name(700).expect("tracked");
        // Read before the process existed.
        assert!(!guest.exit(ROOT).poll());
        assert!(guest.start(700, AGENT, 180, "stage2.exe").poll());
    }

    #[test]
    fn the_grace_period_starts_over() {
        let mut guest = Guest::new();
        assert_eq!(guest.tracker.idle_for(), None);
        guest.exit(ROOT).poll();
        assert_eq!(guest.tracker.idle_for(), Some(Duration::ZERO));
        guest.poll_after(8);
        assert_eq!(guest.tracker.idle_for(), Some(Duration::from_secs(8)));

        // A new process of the sample.
        guest.start(800, WMI, 200, "late.exe").poll();
        assert_eq!(guest.tracker.idle_for(), None);
        guest.exit(800).poll();
        guest.poll_after(5);
        assert_eq!(guest.tracker.idle_for(), Some(Duration::from_secs(5)));

        // A named process, even one that is never seen.
        guest.tracker.name(801).expect("tracked");
        assert_eq!(guest.tracker.idle_for(), None);
        guest.poll();
        assert_eq!(guest.tracker.idle_for(), Some(Duration::ZERO));

        // Too long without a table to know what ran meanwhile.
        guest.poll_after(9);
        assert_eq!(guest.tracker.idle_for(), Some(Duration::from_secs(9)));
        guest.poll_after(60);
        assert_eq!(guest.tracker.idle_for(), Some(Duration::ZERO));

        guest.poll_after(5);
        guest.tracker.restart_grace(guest.now);
        assert_eq!(guest.tracker.idle_for(), Some(Duration::ZERO));
    }
}
