//! `assets.lock`: the pinned downloads that make up a guest plugin's
//! `[build] assets` directory. Building or packaging a plugin that has one
//! fetches them into the staged plugin, so the files never need to be in the
//! plugin's repository.
//!
//! Each line holds five tab-separated fields, `kind url sha256 member dest`;
//! blank lines and lines starting with `#` are ignored.
//!
//! | `kind`  | Effect |
//! |---------|--------|
//! | `file`  | download `url` to `<assets>/<dest>`; `member` is `-` |
//! | `zip`   | download, extract the file `member` to `<assets>/<dest>` |
//! | `targz` | download, extract the directory `member` to `<assets>/<dest>/` |
//! | `local` | copy `<plugin dir>/<member>` to `<assets>/<dest>`; `url` and `sha256` are `-` |

use crate::download::fetch_hashed;
use crate::error::{RegistryError, Result};
use crate::source::walk_tree;
use malbox_installer::progress::ProgressObserver;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};

/// File name of the lock, next to `plugin.toml`.
pub(crate) const LOCK_FILE: &str = "assets.lock";

/// Largest download, and largest extracted content, of one lock entry.
const MAX_BYTES: u64 = 1 << 30;
/// Most archive entries extracted for one lock entry.
const MAX_ENTRIES: usize = 100_000;
/// Progress label of asset downloads.
const LABEL: &str = "guest asset";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Zip,
    TarGz,
    Local,
}

/// One line of the lock.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    line: usize,
    kind: Kind,
    url: String,
    sha256: String,
    /// Archive member or plugin-relative path; empty for `file`.
    member: String,
    dest: PathBuf,
}

/// Whether `path` is non-empty and made only of normal components, so joining
/// it can never leave the directory it is joined to.
fn is_inside(path: &Path) -> bool {
    path.components().next().is_some()
        && path.components().all(|c| matches!(c, Component::Normal(_)))
}

fn parse(lock: &Path, text: &str) -> Result<Vec<Entry>> {
    let invalid = |line: usize, reason: &str| RegistryError::InvalidPlugin {
        path: lock.to_path_buf(),
        reason: format!("line {line}: {reason}"),
    };
    let mut entries = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let raw = raw.trim_end_matches('\r');
        if raw.trim().is_empty() || raw.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = raw.split('\t').collect();
        let [kind, url, sha256, member, dest] = fields[..] else {
            return Err(invalid(
                line,
                "expected 5 tab-separated fields: kind url sha256 member dest",
            ));
        };
        let kind = match kind {
            "file" => Kind::File,
            "zip" => Kind::Zip,
            "targz" => Kind::TarGz,
            "local" => Kind::Local,
            other => return Err(invalid(line, &format!("unknown kind '{other}'"))),
        };
        let dest = PathBuf::from(dest);
        if !is_inside(&dest) {
            return Err(invalid(
                line,
                "dest must be a relative path inside the assets directory",
            ));
        }
        let downloaded = kind != Kind::Local;
        if downloaded {
            if url == "-" {
                return Err(invalid(line, "a download needs a url"));
            }
            if sha256.len() != 64
                || !sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(invalid(line, "sha256 must be 64 lowercase hex digits"));
            }
        } else if url != "-" || sha256 != "-" {
            return Err(invalid(line, "a local entry has '-' as url and sha256"));
        }
        let member = match kind {
            Kind::File if member == "-" => String::new(),
            Kind::File => return Err(invalid(line, "a file entry has '-' as member")),
            _ if is_inside(Path::new(member)) => member.to_string(),
            _ => {
                return Err(invalid(line, "member must be a relative path without '..'"));
            }
        };
        entries.push(Entry {
            line,
            kind,
            url: url.to_string(),
            sha256: sha256.to_string(),
            member,
            dest,
        });
    }
    Ok(entries)
}

/// Fill `dest_root` (replaced if it exists) from `<plugin_dir>/assets.lock`.
///
/// # Errors
///
/// [`RegistryError::InvalidPlugin`] for a malformed lock, a member missing
/// from its archive or the plugin directory, or an archive or local entry
/// holding anything but regular files and directories;
/// [`RegistryError::ChecksumMismatch`] for a download that does not match its
/// hash or is too large; network and I/O errors.
pub(crate) async fn fill(
    plugin_dir: &Path,
    dest_root: &Path,
    observer: &dyn ProgressObserver,
) -> Result<()> {
    let lock = plugin_dir.join(LOCK_FILE);
    let entries = parse(&lock, &std::fs::read_to_string(&lock)?)?;
    if dest_root.exists() {
        std::fs::remove_dir_all(dest_root)?;
    }
    std::fs::create_dir_all(dest_root)?;
    for entry in &entries {
        let target = dest_root.join(&entry.dest);
        let fail = |reason: String| RegistryError::InvalidPlugin {
            path: lock.clone(),
            reason: format!("line {}: {reason}", entry.line),
        };
        match entry.kind {
            Kind::Local => copy_local(plugin_dir, &entry.member, &target).map_err(|e| match e {
                RegistryError::Io(io) => fail(format!("{}: {io}", entry.member)),
                other => other,
            })?,
            kind => {
                let bytes =
                    fetch_hashed(&entry.url, &entry.sha256, MAX_BYTES, LABEL, observer).await?;
                let unpacked = match kind {
                    Kind::Zip => extract_zip(&bytes, &entry.member, &target),
                    Kind::TarGz => extract_tar_gz(&bytes, &entry.member, &target),
                    _ => write_file(&target, &bytes),
                };
                unpacked.map_err(|e| fail(format!("{}: {e}", entry.url)))?;
            }
        }
    }
    Ok(())
}

fn write_file(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(target, bytes)
}

/// Read at most [`MAX_BYTES`] from `reader`.
fn read_capped(reader: impl Read) -> std::io::Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(MAX_BYTES + 1).read_to_end(&mut data)?;
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_BYTES {
        return Err(std::io::Error::other(format!(
            "extracted content exceeds {MAX_BYTES} bytes"
        )));
    }
    Ok(data)
}

fn extract_zip(bytes: &[u8], member: &str, target: &Path) -> std::io::Result<()> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(std::io::Error::other)?;
    let file = archive
        .by_name(member)
        .map_err(|_| std::io::Error::other(format!("member {member} not found")))?;
    if !file.is_file() {
        return Err(std::io::Error::other(format!(
            "member {member} is not a file"
        )));
    }
    write_file(target, &read_capped(file)?)
}

fn extract_tar_gz(bytes: &[u8], member: &str, target: &Path) -> std::io::Result<()> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    let (mut found, mut total) = (0_usize, 0_u64);
    for entry in archive.entries()? {
        let entry = entry?;
        let path = entry.path()?.into_owned();
        let Ok(relative) = path.strip_prefix(member) else {
            continue;
        };
        found += 1;
        if found > MAX_ENTRIES {
            return Err(std::io::Error::other(format!(
                "member {member} has more than {MAX_ENTRIES} entries"
            )));
        }
        if relative
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(std::io::Error::other(format!(
                "unsafe path {} in the archive",
                path.display()
            )));
        }
        let out = target.join(relative);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            std::fs::create_dir_all(&out)?;
        } else if kind.is_file() {
            let data = read_capped(entry)?;
            total = total.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            if total > MAX_BYTES {
                return Err(std::io::Error::other(format!(
                    "member {member} exceeds {MAX_BYTES} bytes"
                )));
            }
            write_file(&out, &data)?;
        } else {
            return Err(std::io::Error::other(format!(
                "{} is not a regular file or directory",
                path.display()
            )));
        }
    }
    if found == 0 {
        return Err(std::io::Error::other(format!("member {member} not found")));
    }
    Ok(())
}

/// Copy `<plugin_dir>/<member>` to `target`, refusing symlinks on the way to
/// it and inside it.
fn copy_local(plugin_dir: &Path, member: &str, target: &Path) -> Result<()> {
    let mut source = plugin_dir.to_path_buf();
    let mut meta = None;
    for component in Path::new(member).components() {
        source.push(component);
        let current = std::fs::symlink_metadata(&source)?;
        if current.is_symlink() {
            return Err(RegistryError::InvalidPlugin {
                path: source,
                reason: "asset sources may not be symlinks".into(),
            });
        }
        meta = Some(current);
    }
    match meta {
        Some(meta) if meta.is_dir() => walk_tree(&source, Some(target), &[]),
        Some(meta) if meta.is_file() => Ok(write_file(target, &std::fs::read(&source)?)?),
        _ => Err(RegistryError::InvalidPlugin {
            path: source,
            reason: "only regular files and directories can be assets".into(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::download::sha256_hex;
    use malbox_installer::NullObserver;
    use std::io::Write;

    fn tar_gz(entries: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(gz);
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            // Written raw: `set_path` refuses the `..` a hostile archive may hold.
            header.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
            let data = data.unwrap_or_default();
            header.set_entry_type(if path.ends_with('/') {
                tar::EntryType::Directory
            } else {
                tar::EntryType::Regular
            });
            header.set_size(u64::try_from(data.len()).expect("small"));
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, data).expect("append");
        }
        builder.into_inner().expect("tar").finish().expect("gzip")
    }

    fn zip_with(name: &str, data: &[u8]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file(name, zip::write::SimpleFileOptions::default())
            .expect("start");
        writer.write_all(data).expect("write");
        writer.finish().expect("finish").into_inner()
    }

    /// Write `bytes` as `name` in `dir`; returns its `file://` URL and hash.
    fn served(dir: &Path, name: &str, bytes: &[u8]) -> (String, String) {
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("write");
        (format!("file://{}", path.display()), sha256_hex(bytes))
    }

    #[tokio::test]
    async fn every_kind_fills_the_assets_directory() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let plugin = tmp.path().join("plugin");
        std::fs::create_dir_all(plugin.join("extra")).expect("mkdir");
        std::fs::write(plugin.join("extra/conf.py"), "conf").expect("write");
        let (file_url, file_sha) = served(tmp.path(), "tool.exe", b"tool");
        let (zip_url, zip_sha) = served(tmp.path(), "t.zip", &zip_with("t-1/t.exe", b"zipped"));
        let tarball = tar_gz(&[
            ("pax_global_header", Some(b"ignored")),
            ("repo-1/analyzer/", None),
            ("repo-1/analyzer/lib/a.py", Some(b"a")),
            ("repo-1/docs/readme", Some(b"not wanted")),
        ]);
        let (tar_url, tar_sha) = served(tmp.path(), "r.tar.gz", &tarball);
        std::fs::write(
            plugin.join(LOCK_FILE),
            format!(
                "# kind\turl\tsha256\tmember\tdest\n\n\
                 file\t{file_url}\t{file_sha}\t-\tbin/tool.exe\n\
                 zip\t{zip_url}\t{zip_sha}\tt-1/t.exe\tt.exe\n\
                 targz\t{tar_url}\t{tar_sha}\trepo-1/analyzer\tanalyzer\n\
                 local\t-\t-\textra/conf.py\tanalyzer/lib/conf.py\n"
            ),
        )
        .expect("lock");
        let dest = tmp.path().join("staged/assets");
        std::fs::create_dir_all(&dest).expect("mkdir");
        std::fs::write(dest.join("stale"), "old").expect("write");

        fill(&plugin, &dest, &NullObserver).await.expect("fill");

        let read = |p: &str| std::fs::read_to_string(dest.join(p)).expect(p);
        assert_eq!(read("bin/tool.exe"), "tool");
        assert_eq!(read("t.exe"), "zipped");
        assert_eq!(read("analyzer/lib/a.py"), "a");
        assert_eq!(read("analyzer/lib/conf.py"), "conf");
        assert!(!dest.join("stale").exists(), "the directory is rebuilt");
        assert!(!dest.join("analyzer/docs").exists() && !dest.join("docs").exists());
    }

    #[tokio::test]
    async fn a_download_with_another_hash_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (url, _) = served(tmp.path(), "tool.exe", b"tool");
        std::fs::write(
            tmp.path().join(LOCK_FILE),
            format!("file\t{url}\t{}\t-\ttool.exe\n", "0".repeat(64)),
        )
        .expect("lock");
        let err = fill(tmp.path(), &tmp.path().join("assets"), &NullObserver)
            .await
            .expect_err("hash mismatch");
        assert!(matches!(err, RegistryError::ChecksumMismatch(_)), "{err}");
    }

    #[tokio::test]
    async fn unsafe_archive_entries_and_missing_members_are_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        for (archive, member, expected) in [
            (
                tar_gz(&[("r/a/../../escape", Some(b"x"))]),
                "r/a",
                "unsafe path",
            ),
            (tar_gz(&[("r/b/x", Some(b"x"))]), "r/a", "not found"),
        ] {
            let (url, sha) = served(tmp.path(), "r.tar.gz", &archive);
            std::fs::write(
                tmp.path().join(LOCK_FILE),
                format!("targz\t{url}\t{sha}\t{member}\tout\n"),
            )
            .expect("lock");
            let err = fill(tmp.path(), &tmp.path().join("assets"), &NullObserver)
                .await
                .expect_err(expected);
            assert!(err.to_string().contains(expected), "{err}");
            assert!(!tmp.path().join("escape").exists());
        }
    }

    #[tokio::test]
    async fn a_symlinked_local_source_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let plugin = tmp.path().join("plugin");
        std::fs::create_dir(&plugin).expect("mkdir");
        std::fs::write(tmp.path().join("secret"), "x").expect("write");
        std::os::unix::fs::symlink(tmp.path().join("secret"), plugin.join("conf")).expect("link");
        std::fs::write(plugin.join(LOCK_FILE), "local\t-\t-\tconf\tconf\n").expect("lock");
        let err = fill(&plugin, &tmp.path().join("assets"), &NullObserver)
            .await
            .expect_err("symlink");
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[test]
    fn malformed_lines_name_their_line() {
        let lock = Path::new("assets.lock");
        let sha = "a".repeat(64);
        for (text, expected) in [
            ("file\thttps://x\tabc\t-\tt\n", "sha256"),
            (&format!("file\thttps://x\t{sha}\t-\t../t\n"), "dest"),
            (&format!("zip\thttps://x\t{sha}\t/abs\tt\n"), "member"),
            (&format!("rar\thttps://x\t{sha}\t-\tt\n"), "unknown kind"),
            ("local\thttps://x\t-\tm\tt\n", "local entry"),
            ("file\thttps://x\n", "5 tab-separated"),
        ] {
            let err = parse(lock, &format!("# header\n{text}")).expect_err(expected);
            let message = err.to_string();
            assert!(
                message.contains("line 2") && message.contains(expected),
                "{text}: {message}"
            );
        }
    }
}
