//! Reading what a container wrote to its bind-mounted output directory.
//!
//! The container keeps running while these walk its files and can rename,
//! replace or symlink anything at any time. Every directory is opened with
//! `O_NOFOLLOW` relative to its already-open parent and every file with
//! `O_NOFOLLOW`, so a symlink planted anywhere never makes this privileged
//! process read or measure host files.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::stat::{Mode, SFlag, fstatat};

/// Deepest directory nesting walked.
const MAX_DEPTH: usize = 64;

fn dir_flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
}

fn file_flags() -> OFlag {
    // O_NONBLOCK: opening a FIFO the container planted must not hang.
    OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK
}

fn open_dir(path: &Path) -> nix::Result<Dir> {
    Dir::open(path, dir_flags(), Mode::empty())
}

fn open_subdir(parent: &Dir, name: &CStr) -> nix::Result<Dir> {
    Dir::openat(parent, name, dir_flags(), Mode::empty())
}

/// Entry names of `dir` without `.` and `..`, sorted.
fn names(dir: &mut Dir) -> io::Result<Vec<CString>> {
    let mut names = Vec::new();
    for entry in dir.iter() {
        let name = entry?.file_name().to_owned();
        if name.as_bytes() != b"." && name.as_bytes() != b".." {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

fn too_deep() -> io::Error {
    io::Error::other(format!("output nested deeper than {MAX_DEPTH} directories"))
}

/// Bytes allocated below `root` (`st_blocks * 512`), symlinks not followed.
/// A missing `root` uses nothing.
pub(crate) fn disk_usage(root: &Path) -> io::Result<u64> {
    match open_dir(root) {
        Ok(mut dir) => usage_below(&mut dir, 0),
        Err(Errno::ENOENT) => Ok(0),
        Err(e) => Err(e.into()),
    }
}

fn usage_below(dir: &mut Dir, depth: usize) -> io::Result<u64> {
    let mut total = 0u64;
    for name in names(dir)? {
        let stat = match fstatat(&*dir, name.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::ENOENT) => continue,
            Err(e) => return Err(e.into()),
        };
        total = total.saturating_add(u64::try_from(stat.st_blocks).unwrap_or(0) * 512);
        if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT == SFlag::S_IFDIR {
            if depth >= MAX_DEPTH {
                return Err(too_deep());
            }
            match open_subdir(dir, &name) {
                Ok(mut sub) => total = total.saturating_add(usage_below(&mut sub, depth + 1)?),
                Err(Errno::ENOENT | Errno::ELOOP | Errno::ENOTDIR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(total)
}

/// Why [`read_file`] failed.
#[derive(Debug)]
pub(crate) enum ReadError {
    /// No regular file at the path.
    NotFound,
    /// The file is larger than the cap.
    TooLarge,
    /// Anything else.
    Io(io::Error),
}

/// The regular file `rel` below `root`, at most `cap` bytes.
pub(crate) fn read_file(root: &Path, rel: &Path, cap: u64) -> Result<Vec<u8>, ReadError> {
    let not_found = |e: Errno| match e {
        Errno::ENOENT | Errno::ELOOP | Errno::ENOTDIR => ReadError::NotFound,
        e => ReadError::Io(e.into()),
    };
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => parts.push(
                CString::new(part.as_encoded_bytes())
                    .map_err(|e| ReadError::Io(io::Error::other(e)))?,
            ),
            Component::CurDir => {}
            _ => {
                return Err(ReadError::Io(io::Error::other(
                    "path leaves the output directory",
                )));
            }
        }
    }
    let (file_name, dirs) = parts.split_last().ok_or(ReadError::NotFound)?;
    let mut dir = open_dir(root).map_err(not_found)?;
    for part in dirs {
        dir = open_subdir(&dir, part).map_err(not_found)?;
    }
    let fd: OwnedFd =
        openat(&dir, file_name.as_c_str(), file_flags(), Mode::empty()).map_err(not_found)?;
    let file = File::from(fd);
    if !file.metadata().map_err(ReadError::Io)?.is_file() {
        return Err(ReadError::NotFound);
    }
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(ReadError::Io)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > cap {
        return Err(ReadError::TooLarge);
    }
    Ok(bytes)
}

/// Most files copied out of one output directory.
pub(crate) const MAX_COLLECTED_FILES: usize = 10_000;

/// Files copied out of an output directory.
#[derive(Debug, Default)]
pub(crate) struct Collected {
    /// `(path relative to the walked directory, private copy)`, depth first
    /// in name order.
    pub(crate) files: Vec<(String, PathBuf)>,
    /// Relative paths of files skipped for exceeding the per-file cap.
    pub(crate) oversized: Vec<String>,
    /// Bytes copied in total.
    pub(crate) bytes: u64,
    /// Whether collection stopped at the total byte or file budget.
    pub(crate) truncated: bool,
}

/// Size limits of one collection.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Largest single file copied, in bytes.
    pub(crate) per_file: u64,
    /// Bytes copied in total.
    pub(crate) total: u64,
}

/// Copy every regular file below `root` into `dest` (as `0`, `1`, …) within
/// `limits`. Symlinks and special files are skipped; a missing `root` yields
/// nothing. The container may keep writing meanwhile, so the budget, not
/// the directory's size when the run ended, bounds what lands on the host.
pub(crate) fn collect_files(root: &Path, dest: &Path, limits: Limits) -> io::Result<Collected> {
    let mut collected = Collected::default();
    let mut dir = match open_dir(root) {
        Ok(dir) => dir,
        Err(Errno::ENOENT) => return Ok(collected),
        Err(e) => return Err(e.into()),
    };
    std::fs::create_dir_all(dest)?;
    collect_below(&mut dir, "", dest, limits, 0, &mut collected)?;
    Ok(collected)
}

fn collect_below(
    dir: &mut Dir,
    prefix: &str,
    dest: &Path,
    limits: Limits,
    depth: usize,
    collected: &mut Collected,
) -> io::Result<()> {
    for name in names(dir)? {
        if collected.truncated {
            return Ok(());
        }
        let rel = format!("{prefix}{}", name.to_string_lossy());
        match open_subdir(dir, &name) {
            Ok(mut sub) => {
                if depth >= MAX_DEPTH {
                    return Err(too_deep());
                }
                collect_below(
                    &mut sub,
                    &format!("{rel}/"),
                    dest,
                    limits,
                    depth + 1,
                    collected,
                )?;
                continue;
            }
            Err(Errno::ENOTDIR) => {}
            // Symlinks, and entries gone since the listing.
            Err(Errno::ELOOP | Errno::ENOENT) => continue,
            Err(e) => return Err(e.into()),
        }
        let fd = match openat(&*dir, name.as_c_str(), file_flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::ELOOP | Errno::ENOENT | Errno::ENXIO) => continue,
            Err(e) => return Err(e.into()),
        };
        let file = File::from(fd);
        if !file.metadata()?.is_file() {
            continue;
        }
        let remaining = limits.total.saturating_sub(collected.bytes);
        if collected.files.len() >= MAX_COLLECTED_FILES || remaining == 0 {
            collected.truncated = true;
            return Ok(());
        }
        let allowed = limits.per_file.min(remaining);
        let copy = dest.join(collected.files.len().to_string());
        let copied = io::copy(
            &mut file.take(allowed.saturating_add(1)),
            &mut File::create(&copy)?,
        )?;
        if copied <= allowed {
            collected.bytes += copied;
            collected.files.push((rel, copy));
            continue;
        }
        std::fs::remove_file(&copy)?;
        if allowed == limits.per_file {
            collected.oversized.push(rel);
        } else {
            collected.truncated = true;
        }
    }
    Ok(())
}
