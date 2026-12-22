//! The sample's process tree, from a process table.

use std::collections::BTreeSet;

/// One running process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcEntry {
    pub pid: u32,
    pub ppid: u32,
}

/// Running processes descending from `roots`, sorted: the roots still in
/// `table` and every process whose parent is a root or another member.
///
/// Parent ids are taken at face value, so a reused pid can pull an unrelated
/// process in; HollowsHunter then scans one process too many.
pub fn closure(roots: &[u32], table: &[ProcEntry]) -> Vec<u32> {
    let mut parents: Vec<u32> = roots.to_vec();
    let mut seen: BTreeSet<u32> = roots.iter().copied().collect();
    let mut members: BTreeSet<u32> = roots
        .iter()
        .copied()
        .filter(|root| table.iter().any(|p| p.pid == *root))
        .collect();
    while let Some(parent) = parents.pop() {
        for child in table.iter().filter(|p| p.ppid == parent && p.pid != parent) {
            if seen.insert(child.pid) {
                members.insert(child.pid);
                parents.push(child.pid);
            }
        }
    }
    members.into_iter().collect()
}

/// The running processes, from a ToolHelp snapshot.
#[cfg(windows)]
pub fn process_table() -> Vec<ProcEntry> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let mut table = Vec::new();
    // SAFETY: the snapshot handle is checked before use and closed; `entry`
    // is a zeroed PROCESSENTRY32W with `dwSize` set, owned by this frame.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return table;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(u32::MAX);
        let mut more = Process32FirstW(snapshot, &raw mut entry) != 0;
        while more {
            table.push(ProcEntry {
                pid: entry.th32ProcessID,
                ppid: entry.th32ParentProcessID,
            });
            more = Process32NextW(snapshot, &raw mut entry) != 0;
        }
        CloseHandle(snapshot);
    }
    table
}

/// The plugin only runs on Windows; elsewhere there is nothing to scan.
#[cfg(not(windows))]
pub fn process_table() -> Vec<ProcEntry> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(pid: u32, ppid: u32) -> ProcEntry {
        ProcEntry { pid, ppid }
    }

    #[test]
    fn closure_follows_children_and_grandchildren_only() {
        let table = [
            entry(4, 0),
            entry(100, 4),
            entry(200, 100),
            entry(300, 200),
            entry(400, 4),
            entry(500, 400),
        ];
        assert_eq!(closure(&[100], &table), [100, 200, 300]);
    }

    #[test]
    fn closure_keeps_orphans_of_an_exited_root() {
        // Root 100 exited; its child 200 still names it as parent.
        let table = [entry(4, 0), entry(200, 100), entry(300, 200)];
        assert_eq!(closure(&[100], &table), [200, 300]);
    }

    #[test]
    fn closure_tolerates_parent_cycles_from_pid_reuse() {
        let table = [entry(100, 200), entry(200, 100)];
        assert_eq!(closure(&[100], &table), [100, 200]);
    }

    #[test]
    fn closure_of_several_roots_merges_their_trees() {
        let table = [
            entry(100, 4),
            entry(150, 100),
            entry(700, 4),
            entry(750, 700),
        ];
        assert_eq!(closure(&[700, 100], &table), [100, 150, 700, 750]);
    }
}
