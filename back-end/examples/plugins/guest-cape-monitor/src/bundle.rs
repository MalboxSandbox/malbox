//! The `cape/logs` bundle and the artifacts pushed beside it.
//!
//! Bundle bytes: [`MAGIC`] followed by a gzip-compressed tar holding
//! `malbox.json`, `analysis.conf`, the analyzer's log, `files.json` and the
//! collected logs. Bodies of uploaded files, payloads and dumps are pushed as
//! their own artifacts (see [`outputs`]) and left out.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::GzEncoder;
use malbox::ArtifactRelation;

use crate::resultserver::{MAX_STREAMS, UPLOAD_DIRS, plain_name, store};
pub(crate) use store::open_regular;

/// Identifies `metadata/sandbox/cape-logs`.
pub const MAGIC: &[u8; 8] = b"MBXCAPE\x01";

/// Top-level files of the results directory put in the bundle.
const FILES: [&str; 2] = ["analysis.log", "files.json"];
/// All other upload directories belong in the bundle.
const ARTIFACTS: [(&str, ArtifactRelation); 4] = [
    ("files", ArtifactRelation::Dropped),
    ("CAPE", ArtifactRelation::Unpacked),
    ("procdump", ArtifactRelation::Unpacked),
    ("memory", ArtifactRelation::Memdump),
];

/// An upload pushed as an artifact of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// Path relative to the results directory, `/`-separated.
    pub cape_path: String,
    pub path: PathBuf,
    pub relation: ArtifactRelation,
    pub analyze: bool,
}

/// Uploads to push: `files/` (dropped), `CAPE/` (unpacked), `procdump/`
/// (unpacked, analysed when `analyze_procdumps`) and `memory/` (stored
/// dumps), in path order.
pub fn outputs(results: &Path, analyze_procdumps: bool) -> io::Result<Vec<Output>> {
    let _root = store::pin_dir(results)?;
    let mut out = Vec::new();
    for (dir, relation) in ARTIFACTS {
        let analyze = dir != "memory" && (dir != "procdump" || analyze_procdumps);
        for (cape_path, path) in walk(results, dir)? {
            let _file = open_regular(&path)?;
            out.push(Output {
                cape_path,
                path,
                relation,
                analyze,
            });
        }
    }
    Ok(out)
}

/// Write the bundle to `out`; returns its size in bytes.
pub fn build(
    out: &Path,
    manifest: &[u8],
    analysis_conf: Option<&Path>,
    results: &Path,
) -> io::Result<u64> {
    let _root = store::pin_dir(results)?;
    let mut file = BufWriter::new(File::create_new(out)?);
    file.write_all(MAGIC)?;
    let mut tar = tar::Builder::new(GzEncoder::new(file, Compression::default()));
    tar.mode(tar::HeaderMode::Deterministic);

    let mut header = tar::Header::new_gnu();
    header.set_size(manifest.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, "malbox.json", manifest)?;
    if let Some(conf) = analysis_conf {
        let _dir = conf
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(store::pin_dir)
            .transpose()?;
        if store::file_size(conf)?.is_some() {
            tar.append_file("analysis.conf", &mut open_regular(conf)?)?;
        }
    }
    for name in FILES {
        let path = results.join(name);
        if store::file_size(&path)?.is_some() {
            tar.append_file(name, &mut open_regular(&path)?)?;
        }
    }
    for dir in std::iter::once("logs").chain(UPLOAD_DIRS) {
        if ARTIFACTS.iter().any(|&(artifact, _)| dir == artifact) {
            continue;
        }
        for (name, path) in walk(results, dir)? {
            tar.append_file(name, &mut open_regular(&path)?)?;
        }
    }
    let mut file = tar.into_inner()?.finish()?;
    file.flush()?;
    Ok(file.get_ref().metadata()?.len())
}

/// Regular files under `root/dir`, as (`dir/…` relative path, full path),
/// sorted; uploads still in transfer are skipped.
fn walk(root: &Path, dir: &str) -> io::Result<Vec<(String, PathBuf)>> {
    let mut found = Vec::new();
    // Visit only directories the protocol can populate, never recurse into
    // guest-created directories, junctions or symlink cycles.
    let mut path = root.to_path_buf();
    for component in dir.split('/') {
        path.push(component);
        match store::check_dir(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(found),
            Err(e) => return Err(e),
        }
    }
    for (index, entry) in fs::read_dir(path)?.enumerate() {
        if index >= MAX_STREAMS + UPLOAD_DIRS.len() {
            return Err(io::Error::other("too many entries in CAPE results"));
        }
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if entry.file_type()?.is_file() && plain_name(name) {
            found.push((format!("{dir}/{name}"), entry.path()));
        }
    }
    found.sort_unstable();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        let results = dir.path().join("results");
        for (path, body) in [
            ("analysis.log", "log"),
            ("files.json", "{}\n"),
            ("logs/1234.bson", "bson"),
            ("aux/js_console/a.json", "js"),
            ("shots/0001.jpg", "jpg"),
            ("browser/history", "browser"),
            ("curtain/frame", "curtain"),
            ("htmldump/window", "html"),
            ("tracee/events", "trace"),
            ("files/drop.exe", "MZ"),
            ("CAPE/payload.bin", "payload"),
            ("procdump/1234_1.dmp", "dump"),
            ("memory/1234.dmp", "mem"),
            ("files/.mbx-upload-3", "partial"),
        ] {
            let path = results.join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, body).expect("write");
        }
        fs::write(dir.path().join("analysis.conf"), "[analysis]\n").expect("conf");
        dir
    }

    #[test]
    fn bundle_has_the_magic_and_the_logs_only() {
        let dir = fixture();
        let out = dir.path().join("bundle.mbxcape");
        let size = build(
            &out,
            br#"{"schema":1}"#,
            Some(&dir.path().join("analysis.conf")),
            &dir.path().join("results"),
        )
        .expect("build");
        let bytes = fs::read(&out).expect("read");
        assert_eq!(bytes.len() as u64, size);
        assert_eq!(&bytes[..8], MAGIC);

        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&bytes[8..]));
        let mut names = Vec::new();
        let mut manifest = String::new();
        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let name = entry.path().expect("path").to_string_lossy().into_owned();
            if name == "malbox.json" {
                entry.read_to_string(&mut manifest).expect("manifest");
            }
            names.push(name);
        }
        assert_eq!(
            names,
            [
                "malbox.json",
                "analysis.conf",
                "analysis.log",
                "files.json",
                "logs/1234.bson",
                "aux/js_console/a.json",
                "browser/history",
                "curtain/frame",
                "htmldump/window",
                "shots/0001.jpg",
                "tracee/events",
            ]
        );
        assert_eq!(manifest, r#"{"schema":1}"#);
    }

    #[cfg(unix)]
    #[test]
    fn redirected_top_level_logs_are_not_archived() {
        use std::os::unix::fs::symlink;
        let dir = fixture();
        let results = dir.path().join("results");
        let log = results.join("analysis.log");
        fs::remove_file(&log).expect("remove");
        symlink(dir.path().join("analysis.conf"), log).expect("redirect");
        assert!(build(&dir.path().join("out"), b"{}", None, &results).is_err());
    }

    #[test]
    fn outputs_follow_the_mapping_table() {
        let dir = fixture();
        let results = dir.path().join("results");
        let found: Vec<(String, ArtifactRelation, bool)> = outputs(&results, false)
            .expect("outputs")
            .into_iter()
            .map(|o| (o.cape_path, o.relation, o.analyze))
            .collect();
        assert_eq!(
            found,
            [
                (
                    "files/drop.exe".to_string(),
                    ArtifactRelation::Dropped,
                    true
                ),
                (
                    "CAPE/payload.bin".to_string(),
                    ArtifactRelation::Unpacked,
                    true
                ),
                (
                    "procdump/1234_1.dmp".to_string(),
                    ArtifactRelation::Unpacked,
                    false
                ),
                (
                    "memory/1234.dmp".to_string(),
                    ArtifactRelation::Memdump,
                    false
                ),
            ]
        );
        assert!(outputs(&results, true).expect("outputs")[2].analyze);
    }
}
