//! HollowsHunter's output tree: `<scan dir>\scan_<time>\process_<pid>\`
//! holds pe-sieve's `scan_report.json`, `dump_report.json` and the dumped
//! modules and shellcode of one suspicious process.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use collector_support::OutputBudget;
use sha2::{Digest, Sha256};

/// Only used for incomplete scans without a usable dump report.
const SIDECARS: [&str; 5] = [
    ".tag",
    ".pattern.tag",
    ".imports.txt",
    ".not_fixed_imports.txt",
    ".iat_hooks.txt",
];

/// One dumped module or shellcode region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dump {
    pub pid: u32,
    pub path: PathBuf,
    pub file_name: String,
    pub sha256: String,
    pub size: u64,
    /// pe-sieve reported the dump as shellcode (no valid PE).
    pub shellcode: bool,
}

/// What pe-sieve's `scan_report.json` says about a process, merged over
/// every scan of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessFindings {
    pub image: Option<String>,
    pub implanted_pe: u64,
    pub implanted_shc: u64,
    pub replaced: u64,
}

impl ProcessFindings {
    /// An implanted PE or shellcode region was found.
    pub fn implanted(&self) -> bool {
        self.implanted_pe > 0 || self.implanted_shc > 0
    }
}

/// Every dump under the output root, deduplicated and capped.
#[derive(Debug, Default)]
pub struct Walk {
    /// Unique dumps, at most the cap, in path order.
    pub dumps: Vec<Dump>,
    /// Dumps whose content was already kept.
    pub duplicates: usize,
    /// Files skipped after reaching the configured count.
    pub over_cap: usize,
    /// Files exceeding either the individual or aggregate transport limit.
    pub over_budget: usize,
    /// Unreadable files/directories and missing files listed by pe-sieve.
    pub unreadable: usize,
    pub processes: BTreeMap<u32, ProcessFindings>,
}

impl Walk {
    /// A dump selected by `selected` (its index in `dumps`) is shellcode or
    /// comes from a process with an implant.
    pub fn has_implant_dump(&self, selected: impl Fn(usize) -> bool) -> bool {
        self.dumps.iter().enumerate().any(|(i, d)| {
            selected(i)
                && (d.shellcode
                    || self
                        .processes
                        .get(&d.pid)
                        .is_some_and(ProcessFindings::implanted))
        })
    }
}

/// Select dumps before charging the transport budget, so a large or
/// unreadable file never takes the place of a later, smaller one.
pub fn walk(root: &Path, max_dumps: usize, mut budget: OutputBudget) -> Walk {
    let mut result = Walk::default();
    let mut seen = BTreeSet::new();
    for (pid, dir) in process_dirs(root, &mut result.unreadable) {
        let findings = result.processes.entry(pid).or_default();
        merge_scan_report(findings, &dir.join("scan_report.json"));
        for (path, shellcode) in dump_files(&dir, &mut result.unreadable) {
            let (sha256, size) = match hash_file(&path, budget.remaining_bytes()) {
                Ok(Some(file)) => file,
                Ok(None) => {
                    result.over_budget += 1;
                    continue;
                }
                Err(error) => {
                    malbox::prelude::warn!(path = %path.display(), %error, "cannot read dump");
                    result.unreadable += 1;
                    continue;
                }
            };
            if !seen.insert(sha256.clone()) {
                result.duplicates += 1;
                continue;
            }
            if result.dumps.len() >= max_dumps {
                result.over_cap += 1;
                continue;
            }
            if !budget.take(size) {
                result.over_budget += 1;
                continue;
            }
            result.dumps.push(Dump {
                pid,
                shellcode,
                file_name: file_name(&path),
                path,
                sha256,
                size,
            });
        }
    }
    result
}

/// File names of the dumps of each process below `root`, for one scan.
/// The final walk counts any failures, including incomplete scan output.
pub fn dumped_files(root: &Path) -> BTreeMap<u32, Vec<String>> {
    let mut files: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut unreadable = 0;
    for (pid, dir) in process_dirs(root, &mut unreadable) {
        files.entry(pid).or_default().extend(
            dump_files(&dir, &mut unreadable)
                .into_iter()
                .map(|(p, _)| file_name(&p)),
        );
    }
    files
}

/// Visit readable entries, never following symlinks or aborting a walk
/// because one directory entry disappeared.
fn entries(
    dir: &Path,
    unreadable: &mut usize,
) -> impl Iterator<Item = (PathBuf, std::fs::FileType)> {
    let entries = std::fs::read_dir(dir)
        .inspect_err(|_| *unreadable += 1)
        .ok();
    entries.into_iter().flatten().filter_map(move |entry| {
        let entry = entry.inspect_err(|_| *unreadable += 1).ok()?;
        let kind = entry.file_type().inspect_err(|_| *unreadable += 1).ok()?;
        Some((entry.path(), kind))
    })
}

/// `(pid, dir)` of every `process_<pid>` directory below `root`, sorted by path.
fn process_dirs(root: &Path, unreadable: &mut usize) -> Vec<(u32, PathBuf)> {
    let mut found = Vec::new();
    // With no suspicious processes HollowsHunter may not create its root.
    if matches!(root.try_exists(), Ok(false)) {
        return found;
    }
    let mut pending = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = pending.pop() {
        for (path, kind) in entries(&dir, unreadable) {
            if !kind.is_dir() {
                continue;
            }
            if let Some(pid) = file_name(&path)
                .strip_prefix("process_")
                .and_then(|n| n.parse().ok())
            {
                found.push((pid, path));
            } else if depth < 2 {
                // <scan index>/<scan time>/process_<pid>
                pending.push((path, depth + 1));
            }
        }
    }
    found.sort_by(|a, b| a.1.cmp(&b.1));
    found
}

/// Resolve names against directory entries, not paths supplied by the
/// report. A module named e.g. `config.json` is still a payload.
fn dump_files(dir: &Path, unreadable: &mut usize) -> Vec<(PathBuf, bool)> {
    let mut listed = reported_dumps(&dir.join("dump_report.json"));
    let files: BTreeMap<_, _> = entries(dir, unreadable)
        .filter(|(_, kind)| kind.is_file())
        .map(|(path, _)| (file_name(&path).to_ascii_lowercase(), path))
        .filter(|(name, _)| !matches!(name.as_str(), "scan_report.json" | "dump_report.json"))
        .collect();
    let mut selected = Vec::new();
    for (name, path) in &files {
        let shellcode = if let Some(dumps) = &mut listed {
            let Some(shellcode) = dumps.remove(name) else {
                continue;
            };
            shellcode
        } else {
            // Preserve unusual extensions if the report is missing. Exclude
            // only a known pe-sieve suffix attached to a real sibling.
            if SIDECARS.iter().any(|suffix| {
                name.strip_suffix(suffix)
                    .is_some_and(|base| files.contains_key(base))
            }) {
                continue;
            }
            false
        };
        selected.push((path.clone(), shellcode));
    }
    if let Some(missing) = listed {
        *unreadable += missing.len();
    }
    selected
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn read_json(path: &Path) -> Option<serde_json::Value> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(4 << 20)
        .read_to_end(&mut bytes)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Fold one `scan_report.json` into `findings`.
fn merge_scan_report(findings: &mut ProcessFindings, path: &Path) {
    let Some(report) = read_json(path) else {
        return;
    };
    if findings.image.is_none() {
        findings.image = report["main_image_path"].as_str().map(str::to_owned);
    }
    let modified = &report["scanned"]["modified"];
    let count = |key: &str| modified[key].as_u64().unwrap_or(0);
    findings.implanted_pe = findings.implanted_pe.max(count("implanted_pe"));
    findings.implanted_shc = findings.implanted_shc.max(count("implanted_shc"));
    findings.replaced = findings.replaced.max(count("replaced"));
}

/// Each listed PE or shellcode region, keyed by its Windows basename.
fn reported_dumps(path: &Path) -> Option<BTreeMap<String, bool>> {
    let report = read_json(path)?;
    let mut dumps = BTreeMap::new();
    for dump in report["dumps"].as_array()? {
        let Some(name) = dump["dump_file"]
            .as_str()
            .and_then(|s| s.rsplit(['/', '\\']).next())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let shellcode = dump["is_shellcode"].as_u64() == Some(1) || dump["is_shellcode"] == true;
        dumps.insert(name.to_ascii_lowercase(), shellcode);
    }
    (!dumps.is_empty()).then_some(dumps)
}

/// Hash only files that can fit. Bound the read even if the file grows.
fn hash_file(path: &Path, limit: u64) -> io::Result<Option<(String, u64)>> {
    let file = File::open(path)?;
    if file.metadata()?.len() > limit {
        return Ok(None);
    }
    let mut hasher = Sha256::new();
    let size = io::copy(&mut file.take(limit + 1), &mut hasher)?;
    Ok((size <= limit).then(|| (format!("{:x}", hasher.finalize()), size)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, data: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }

    /// Two scans: pid 200 dumped in both (one identical dump), pid 300 once.
    fn fixture(root: &Path) {
        let first = root.join("1").join("scan_100").join("process_200");
        write(&first.join("400000.exe"), b"MZ payload");
        write(&first.join("400000.exe.tag"), b"hook tag");
        write(&first.join("1f0000.shc"), b"shellcode");
        write(
            &first.join("scan_report.json"),
            br#"{"pid":200,"main_image_path":"C:\\x\\a.exe","scanned":{"modified":{"implanted_pe":1,"implanted_shc":1}}}"#,
        );
        write(
            &first.join("dump_report.json"),
            br#"{"pid":200,"dumps":[{"dump_file":"1f0000.shc","is_shellcode":1},{"dump_file":"400000.exe","is_shellcode":0}]}"#,
        );
        let second = root.join("2").join("scan_120").join("process_200");
        write(&second.join("400000.exe"), b"MZ payload");
        write(&second.join("scan_report.json"), b"{ not json");
        let other = root.join("2").join("scan_120").join("process_300");
        write(&other.join("10000000.dll"), b"MZ library");
        write(&other.join("10000000.dll.imports.txt"), b"kernel32.dll");
    }

    #[test]
    fn walk_dedupes_by_content_and_skips_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path());

        let walk = walk(dir.path(), 50, OutputBudget::new(None));

        let names: Vec<(u32, &str, bool)> = walk
            .dumps
            .iter()
            .map(|d| (d.pid, d.file_name.as_str(), d.shellcode))
            .collect();
        assert_eq!(
            names,
            [
                (200, "1f0000.shc", true),
                (200, "400000.exe", false),
                (300, "10000000.dll", false)
            ]
        );
        assert_eq!(walk.duplicates, 1);
        assert_eq!(walk.over_cap, 0);
        assert_eq!(walk.dumps[1].size, 10);
        assert_eq!(walk.dumps[1].sha256.len(), 64);
        let findings = &walk.processes[&200];
        assert_eq!(findings.image.as_deref(), Some(r"C:\x\a.exe"));
        assert!(findings.implanted());
        assert!(!walk.processes[&300].implanted());
        assert!(walk.has_implant_dump(|_| true));
        // Dump 2 comes from pid 300, which has no implant.
        assert!(!walk.has_implant_dump(|i| i == 2));
    }

    #[test]
    fn walk_caps_the_number_of_dumps() {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path());

        let walk = walk(dir.path(), 2, OutputBudget::new(None));

        assert_eq!(walk.dumps.len(), 2);
        assert_eq!(walk.over_cap, 1);
        assert_eq!(walk.duplicates, 1);
    }

    #[test]
    fn walk_of_a_missing_root_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let walk = walk(&dir.path().join("hh"), 50, OutputBudget::new(None));
        assert!(walk.dumps.is_empty());
        assert!(!walk.has_implant_dump(|_| true));
    }

    #[test]
    fn listed_payloads_override_extensions_and_missing_files_are_counted() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("process_42");
        write(&dir.join("10.stage.txt"), b"one");
        write(&dir.join("20.cfg.json"), b"two");
        write(&dir.join("20.cfg.json.tag"), b"tag");
        write(&dir.join("30.payload.tag"), b"three");
        write(
            &dir.join("dump_report.json"),
            br#"{"dumps":[
            {"dump_file":"10.stage.txt"},{"dump_file":"C:\\tmp\\20.cfg.json","is_shellcode":true},
            {"dump_file":"30.payload.tag"},{"dump_file":"missing.exe"}]}"#,
        );
        let walk = walk(root.path(), 10, OutputBudget::new(None));
        assert_eq!(walk.unreadable, 1);
        assert_eq!(walk.dumps.len(), 3);
        assert!(walk.dumps[1].shellcode);
        assert_eq!(
            dumped_files(root.path())[&42],
            ["10.stage.txt", "20.cfg.json", "30.payload.tag"]
        );
    }

    #[test]
    fn large_dumps_do_not_use_the_last_slot_or_starve_small_dumps() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("process_42");
        write(&dir.join("1.large"), b"large");
        write(&dir.join("2.txt"), b"ok");
        write(&dir.join("3.json"), b"123");
        write(&dir.join("4.tag"), b"!");
        let walk = walk(root.path(), 2, OutputBudget::new(Some(4)));
        assert_eq!(walk.over_budget, 2);
        assert_eq!(walk.dumps[0].file_name, "2.txt");
        assert_eq!(walk.dumps[1].file_name, "4.tag");
    }

    #[test]
    fn daemon_per_file_limit_applies_before_hashing() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("process_42");
        write(&dir.join("2.small"), b"ok");
        File::create(dir.join("1.large"))
            .unwrap()
            .set_len((256 << 20) + 1)
            .unwrap();
        let walk = walk(root.path(), 1, OutputBudget::new(None));
        assert_eq!(walk.over_budget, 1);
        assert_eq!(walk.dumps[0].file_name, "2.small");
    }

    #[test]
    fn dumped_files_lists_payloads_per_process() {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path());
        let files = dumped_files(&dir.path().join("2"));
        assert_eq!(files[&200], ["400000.exe"]);
        assert_eq!(files[&300], ["10000000.dll"]);
    }
}
