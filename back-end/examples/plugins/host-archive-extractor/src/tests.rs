use crate::run;
use malbox::Context;
use malbox::context::message::TaskResultMessage;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipWriter};

struct Output {
    messages: Vec<TaskResultMessage>,
    _dir: tempfile::TempDir,
}

impl Output {
    fn artifacts(&self) -> Vec<(&str, &[u8])> {
        self.messages
            .iter()
            .filter(|m| m.artifact.is_some())
            .map(|m| (m.result_name.as_str(), m.data.as_slice()))
            .collect()
    }

    fn report(&self) -> Option<Value> {
        self.messages
            .iter()
            .find(|m| m.result_name == malbox::REPORT_RESULT_NAME)
            .map(|m| serde_json::from_slice(&m.data).expect("report json"))
    }

    fn labels(&self) -> Vec<String> {
        self.report()
            .and_then(|r| r["verdict"]["labels"].as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    }

    fn dropped(&self) -> bool {
        self.messages.iter().any(|m| m.result_name == "malbox.drop")
    }

    fn entry_rows(&self) -> Vec<Value> {
        let report = self.report().expect("report");
        let section = report["sections"]
            .as_array()
            .expect("sections")
            .iter()
            .find(|s| s["id"] == "entries")
            .cloned()
            .expect("entries section");
        section["blocks"][0]["rows"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }
}

fn run_on(kind: &str, name: &str, data: &[u8], extra: &[(&str, &str)]) -> Output {
    let dir = tempfile::tempdir().expect("tempdir");
    let path: PathBuf = dir.path().join("sample");
    std::fs::write(&path, data).expect("write sample");
    run_path(kind, name, &path, extra, dir)
}

fn run_path(
    kind: &str,
    name: &str,
    path: &Path,
    extra: &[(&str, &str)],
    dir: tempfile::TempDir,
) -> Output {
    let mut config: HashMap<String, String> = [
        ("malbox.artifact_id", "1"),
        ("malbox.artifact_type", kind),
        ("malbox.artifact_name", name),
        ("malbox.params", r#"{"default_passwords": ["infected"]}"#),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    for (k, v) in extra {
        config.insert((*k).to_owned(), (*v).to_owned());
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<TaskResultMessage>();
    let ctx = Context::test_new_full(1, path.to_path_buf(), config, Arc::new(()), Some(tx));
    run(&ctx).expect("run");
    drop(ctx);
    let mut messages = Vec::new();
    while let Ok(m) = rx.try_recv() {
        messages.push(m);
    }
    Output {
        messages,
        _dir: dir,
    }
}

fn zip_of(entries: &[(&str, &[u8])], opts: SimpleFileOptions) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        w.start_file(*name, opts).expect("start file");
        w.write_all(data).expect("write entry");
    }
    w.finish().expect("finish").into_inner()
}

fn aes_zip(password: &'static str) -> Vec<u8> {
    zip_of(
        &[("a.exe", b"MZ\x90\x00 tiny executable")],
        SimpleFileOptions::default().with_aes_encryption(AesMode::Aes256, password),
    )
}

/// Minimal PE32 image of 0x400 bytes with one section at 0x200.
fn test_pe() -> Vec<u8> {
    let mut pe = vec![0u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C] = 0x40;
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..0x46].copy_from_slice(&0x14cu16.to_le_bytes());
    pe[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
    pe[0x54..0x56].copy_from_slice(&0xE0u16.to_le_bytes());
    pe[0x56..0x58].copy_from_slice(&0x0102u16.to_le_bytes());
    pe[0x58..0x5A].copy_from_slice(&0x10bu16.to_le_bytes());
    let section = 0x58 + 0xE0;
    pe[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    pe
}

#[test]
fn encrypted_zip_opens_with_default_password() {
    let out = run_on("archive/zip", "kit.zip", &aes_zip("infected"), &[]);
    assert_eq!(out.artifacts().len(), 1);
    assert_eq!(out.artifacts()[0].0, "a.exe");
    let labels = out.labels();
    for l in ["password-protected", "single-executable"] {
        assert!(labels.iter().any(|x| x == l), "{l} in {labels:?}");
    }
    let report = out.report().expect("report");
    let indicators = report["indicators"].as_array().expect("indicators");
    assert!(
        indicators
            .iter()
            .any(|i| i["kind"] == "custom.archive.password" && i["value"] == "infected"),
        "{indicators:?}"
    );
    assert!(!labels.iter().any(|l| l == "zip-smuggling"), "{labels:?}");
    assert!(out.dropped(), "archive is dropped after extraction");
}

#[test]
fn unknown_password_reports_failure() {
    let out = run_on("archive/zip", "kit.zip", &aes_zip("nope"), &[]);
    assert!(out.artifacts().is_empty());
    assert!(out.labels().iter().any(|l| l == "password-unknown"));
    assert!(!out.dropped());
}

#[test]
fn continue_after_extract_keeps_the_archive() {
    let out = run_on(
        "archive/zip",
        "kit.zip",
        &aes_zip("infected"),
        &[(
            "malbox.params",
            r#"{"default_passwords": ["infected"], "continue_after_extract": true}"#,
        )],
    );
    assert_eq!(out.artifacts().len(), 1);
    assert!(!out.dropped());
}

#[test]
fn truncated_zip_is_repaired() {
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let data = zip_of(
        &[
            ("one.txt", &[b'1'; 400]),
            ("two.txt", &[b'2'; 400]),
            ("three.txt", &[b'3'; 400]),
        ],
        stored,
    );
    let cut = &data[..data.len() * 7 / 10];
    let out = run_on("archive/zip", "broken.zip", cut, &[]);
    assert!(!out.artifacts().is_empty());
    assert!(out.labels().iter().any(|l| l == "repaired-archive"));
}

#[test]
fn prefixed_zip_is_smuggling() {
    let mut data: Vec<u8> = (0..128u32)
        .map(|i| u8::try_from(i * 7 % 251).expect("byte"))
        .collect();
    data.extend(zip_of(&[("x.txt", b"hello")], SimpleFileOptions::default()));
    let out = run_on("archive/zip", "p.zip", &data, &[]);
    let names: Vec<&str> = out.artifacts().iter().map(|a| a.0).collect();
    assert!(names.contains(&"zip_prefix.bin"), "{names:?}");
    assert!(names.contains(&"x.txt"), "{names:?}");
    assert!(out.labels().iter().any(|l| l == "zip-smuggling"));
}

#[test]
fn encrypted_7z_is_extracted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("src");
    std::fs::create_dir(&src).expect("src");
    std::fs::write(src.join("inner.txt"), b"secret content").expect("inner");
    let archive = dir.path().join("a.7z");
    sevenz_rust2::compress_to_path_encrypted(&src, &archive, "infected".into()).expect("7z");
    let out = run_path("archive/7-zip", "a.7z", &archive, &[], dir);
    let artifacts = out.artifacts();
    assert!(
        artifacts
            .iter()
            .any(|(n, d)| n.ends_with("inner.txt") && *d == b"secret content"),
        "{:?}",
        artifacts.iter().map(|a| a.0).collect::<Vec<_>>()
    );
}

#[test]
fn tgz_becomes_tar() {
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(3);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, "f.txt", &b"abc"[..])
        .expect("append");
    let tar = tar.into_inner().expect("tar");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar).expect("gz");
    let out = run_on("archive/gzip", "x.tgz", &gz.finish().expect("gz"), &[]);
    assert_eq!(out.artifacts().len(), 1);
    assert_eq!(out.artifacts()[0].0, "x.tar");
}

#[test]
fn listing_is_capped_and_limit_reported() {
    let names: Vec<String> = (0..1005).map(|i| format!("f{i}.txt")).collect();
    let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
    let data = zip_of(&entries, SimpleFileOptions::default());
    let out = run_on(
        "archive/zip",
        "many.zip",
        &data,
        &[("malbox.max_artifacts", "5")],
    );
    assert_eq!(out.artifacts().len(), 5);
    assert_eq!(out.entry_rows().len(), 1000);
    let report = out.report().expect("report");
    let entries = report["sections"]
        .as_array()
        .expect("sections")
        .iter()
        .find(|s| s["id"] == "entries")
        .cloned()
        .expect("entries");
    assert_eq!(entries["blocks"][1]["text"], "5 more entries not listed");
    let labels = out.labels();
    assert!(labels.iter().any(|l| l == "truncated"), "{labels:?}");
    assert!(!labels.iter().any(|l| l == "zip-smuggling"), "{labels:?}");
}

#[test]
fn symlinks_are_listed_not_pushed() {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    w.add_symlink("link", "/etc/passwd", SimpleFileOptions::default())
        .expect("symlink");
    w.start_file("real.txt", SimpleFileOptions::default())
        .expect("file");
    w.write_all(b"data").expect("write");
    let data = w.finish().expect("finish").into_inner();
    let out = run_on("archive/zip", "l.zip", &data, &[]);
    let names: Vec<&str> = out.artifacts().iter().map(|a| a.0).collect();
    assert_eq!(names, ["real.txt"]);
    assert!(out.labels().iter().any(|l| l == "symlinks"));
}

#[test]
fn bloated_entry_is_debloated() {
    let mut big = test_pe();
    big.resize(big.len() + (12 << 20), 0);
    let data = zip_of(&[("big.exe", &big)], SimpleFileOptions::default());
    let out = run_on(
        "archive/zip",
        "bloat.zip",
        &data,
        &[("malbox.max_file_size", "1048576")],
    );
    let artifacts = out.artifacts();
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].0, "big.exe");
    assert_eq!(artifacts[0].1.len(), 1024);
    assert!(out.labels().iter().any(|l| l == "bloated"));
}

/// Inverse of [`crate::msi::decode_stream_name`] for table-alphabet names.
fn encode_stream_name(name: &str) -> String {
    const TABLE: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    let idx = |c: u8| {
        u16::try_from(TABLE.iter().position(|t| *t == c).expect("table char")).expect("index")
    };
    let bytes = name.as_bytes();
    let units: Vec<u16> = bytes
        .chunks(2)
        .map(|pair| match pair {
            [a, b] => 0x3800 + idx(*a) + (idx(*b) << 6),
            [a] => 0x4800 + idx(*a),
            _ => unreachable!("chunks of two"),
        })
        .collect();
    String::from_utf16(&units).expect("utf16")
}

#[test]
fn msi_stream_names_round_trip() {
    let encoded = encode_stream_name("Binary.test");
    assert_ne!(encoded, "Binary.test");
    assert_eq!(crate::msi::decode_stream_name(&encoded), "Binary.test");
    let table = format!("\u{4840}{}", encode_stream_name("File"));
    assert_eq!(crate::msi::decode_stream_name(&table), "File");
}

#[test]
fn sevenzip_cli_extracts_tar() {
    let bin = sevenzip();
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("payload.txt");
    std::fs::write(&src, b"via seven zip").expect("payload");
    let archive = dir.path().join("t.tar");
    let status = std::process::Command::new(bin)
        .current_dir(dir.path())
        .args(["a", "-ttar", "t.tar", "payload.txt"])
        .stdout(std::process::Stdio::null())
        .status()
        .expect("7z runs");
    assert!(status.success(), "7z a failed");
    // Unknown container type routes to 7-Zip.
    let out = run_path("archive/iso", "t.tar", &archive, &[], dir);
    let artifacts = out.artifacts();
    assert!(
        artifacts
            .iter()
            .any(|(n, d)| *n == "payload.txt" && *d == b"via seven zip"),
        "{:?}",
        artifacts.iter().map(|a| a.0).collect::<Vec<_>>()
    );
}

#[test]
fn misidentified_cab_is_a_warning_not_a_failure() {
    sevenzip();
    // Neither the cab reader nor 7-Zip can open this, like the raw DEFLATE
    // resource streams that Magika takes for cabinets.
    let mut state = 0x2545_f491_u32;
    let data: Vec<u8> = (0..2048)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect();
    let out = run_on("archive/cab", "costura.costura.dll.compressed", &data, &[]);
    assert_eq!(out.artifacts(), Vec::<(&str, &[u8])>::new());
    assert!(!out.dropped());
    let report = out.report().expect("report").to_string();
    assert!(
        report.contains(
            "Not a readable cab archive: 7-Zip cannot open the file as an archive; nothing was extracted"
        ),
        "{report}"
    );
    // 7-Zip failed too: no warning claims it was used.
    assert!(!report.contains("used 7-Zip"), "{report}");
}

/// The 7-Zip binary the 7-Zip tests run; the nix dev shell provides `7zz`.
fn sevenzip() -> PathBuf {
    crate::sevenzip_cli::find_7zz("")
        .expect("7zz or 7z must be on PATH for this test; the nix dev shell provides 7zz")
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn rar_is_extracted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("version.rar");
    std::fs::copy(fixture("version.rar"), &path).expect("copy");
    let out = run_path("archive/rar", "version.rar", &path, &[], dir);
    assert!(!out.artifacts().is_empty());
}

#[test]
fn encrypted_rar_uses_candidates() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("crypted.rar");
    std::fs::copy(fixture("crypted.rar"), &path).expect("copy");
    let params = json!({"default_passwords": ["infected", "unrar"]}).to_string();
    let out = run_path(
        "archive/rar",
        "crypted.rar",
        &path,
        &[("malbox.params", &params)],
        dir,
    );
    assert!(!out.artifacts().is_empty());
    assert!(out.labels().iter().any(|l| l == "password-protected"));
}

#[test]
fn executable_with_library_is_flagged() {
    let exe = test_pe();
    let mut dll = test_pe();
    dll[0x56..0x58].copy_from_slice(&0x2102u16.to_le_bytes());
    let data = zip_of(
        &[("a.exe", &exe), ("lib.dll", &dll)],
        SimpleFileOptions::default().with_aes_encryption(AesMode::Aes256, "infected"),
    );
    let out = run_on("archive/zip", "kit.zip", &data, &[]);
    assert_eq!(out.artifacts().len(), 2);
    let labels = out.labels();
    for l in ["password-protected", "executable-and-library"] {
        assert!(labels.iter().any(|x| x == l), "{l} in {labels:?}");
    }
    assert!(
        !labels.iter().any(|x| x == "single-executable"),
        "{labels:?}"
    );
}

#[test]
fn smuggled_entry_after_many_legit_entries_is_found() {
    let names: Vec<String> = (0..1001).map(|i| format!("f{i}.txt")).collect();
    let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
    let mut data = zip_of(&entries, SimpleFileOptions::default());
    // A lone local header + data appended after the end-of-central-directory.
    let hidden = zip_of(
        &[("hidden.txt", b"smuggled payload")],
        SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
    );
    let local_end = hidden
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .expect("central directory");
    data.extend_from_slice(&hidden[..local_end]);
    let out = run_on("archive/zip", "many.zip", &data, &[]);
    let artifacts = out.artifacts();
    assert!(
        artifacts
            .iter()
            .any(|(n, d)| *n == "smuggled/hidden.txt" && *d == b"smuggled payload"),
        "hidden entry found"
    );
    assert!(out.labels().iter().any(|l| l == "zip-smuggling"));
}

#[test]
fn corrupt_7z_is_not_reported_as_encrypted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("src");
    std::fs::create_dir(&src).expect("src");
    let body: Vec<u8> = (0..200_000u32)
        .map(|i| u8::try_from(i % 251).expect("byte"))
        .collect();
    std::fs::write(src.join("a.bin"), &body).expect("a");
    std::fs::write(src.join("b.bin"), &body).expect("b");
    let archive = dir.path().join("c.7z");
    sevenz_rust2::compress_to_path(&src, &archive).expect("7z");
    let mut bytes = std::fs::read(&archive).expect("read");
    for b in &mut bytes[40..200] {
        *b ^= 0x5A;
    }
    std::fs::write(&archive, &bytes).expect("write");
    let out = run_path("archive/7-zip", "c.7z", &archive, &[], dir);
    let labels = out.labels();
    assert!(
        !labels.iter().any(|l| l == "password-unknown"),
        "{labels:?}"
    );
    let rows = out.entry_rows();
    assert!(rows.iter().all(|r| r["status"] != "encrypted"), "{rows:?}");
}
