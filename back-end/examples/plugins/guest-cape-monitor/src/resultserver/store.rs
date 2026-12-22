//! Keep result paths on the local filesystem. On the Windows guest, open
//! reparse points themselves, verify the handle and deny delete sharing so a
//! directory cannot be replaced with a junction during collection.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::Path;

#[cfg(windows)]
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_READ, FILE_SHARE_WRITE,
};

fn redirected() -> io::Error {
    io::Error::other("CAPE path is redirected or has an unexpected file type")
}

fn check(metadata: &Metadata) -> io::Result<()> {
    #[cfg(windows)]
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(redirected());
    }
    if metadata.is_symlink() {
        return Err(redirected());
    }
    Ok(())
}

pub(crate) fn check_dir(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    check(&metadata)?;
    if !metadata.is_dir() {
        return Err(redirected());
    }
    Ok(())
}

pub(crate) fn pin_dir(path: &Path) -> io::Result<File> {
    check_dir(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    options
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    check(&metadata)?;
    if !metadata.is_dir() {
        return Err(redirected());
    }
    Ok(file)
}

pub(super) fn prepare(root: &Path) -> io::Result<Vec<File>> {
    let mut pins = Vec::with_capacity(super::UPLOAD_DIRS.len() + 3);
    if let Some(parent) = root.parent().filter(|p| !p.as_os_str().is_empty()) {
        pins.push(pin_dir(parent)?);
    }
    for dir in ["", "logs"].into_iter().chain(super::UPLOAD_DIRS) {
        let path = if dir.is_empty() {
            root.to_path_buf()
        } else {
            root.join(dir)
        };
        match fs::create_dir(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        pins.push(pin_dir(&path)?);
    }
    Ok(pins)
}

pub(crate) fn file_size(path: &Path) -> io::Result<Option<u64>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            check(&metadata)?;
            if !metadata.is_file() {
                return Err(redirected());
            }
            Ok(Some(metadata.len()))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
fn single_link(file: &File) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the File owns the live handle and info is writable for the call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.nNumberOfLinks == 1)
}

fn regular(file: File) -> io::Result<File> {
    let metadata = file.metadata()?;
    check(&metadata)?;
    if !metadata.is_file() {
        return Err(redirected());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(redirected());
        }
    }
    #[cfg(windows)]
    if !single_link(&file)? {
        return Err(redirected());
    }
    Ok(file)
}

pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    file_size(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    options
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ);
    regular(options.open(path)?)
}

pub(super) fn append(path: &Path) -> io::Result<File> {
    file_size(path)?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(windows)]
    options
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    regular(options.open(path)?)
}
