//! Artifact naming and file-name checks.

use regex::Regex;
use std::sync::LazyLock;

/// Longest artifact name, in characters.
const MAX_NAME_CHARS: usize = 1024;

static DOUBLE_EXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\.(pdf|docx?|docm|xlsx?|xlsm|pptx?|rtf|txt|jpe?g|png|gif|bmp|mp3|mp4|avi|zip|rar)\s*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1|lnk|cpl|msi)$",
    )
    .expect("double extension regex is valid")
});
static SPACED_EXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i) {5,}\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1|lnk|cpl|msi)$")
        .expect("spaced extension regex is valid")
});

/// A safe relative artifact name for an archive member: `\` becomes `/`,
/// control characters `_`; empty, `.`, `..` and a leading drive component
/// are dropped; capped at 1024 characters. Falls back to `entry_{index}`.
pub fn artifact_name(raw: &str, index: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '\\' => '/',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let mut parts: Vec<&str> = cleaned
        .split('/')
        .filter(|p| !matches!(*p, "" | "." | ".."))
        .collect();
    if parts.first().is_some_and(|p| is_drive(p)) {
        parts.remove(0);
    }
    let joined: String = parts.join("/").chars().take(MAX_NAME_CHARS).collect();
    if joined.is_empty() {
        format!("entry_{index}")
    } else {
        joined
    }
}

fn is_drive(part: &str) -> bool {
    let b = part.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// The last path component of `name` (either separator).
pub fn base_name(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

/// The lowercase extension of `name`'s base name, without the dot.
pub fn extension(name: &str) -> Option<String> {
    let base = base_name(name);
    base.rfind('.')
        .map(|i| base[i + 1..].to_ascii_lowercase())
        .filter(|e| !e.is_empty())
}

/// Whether the base name hides an executable extension behind a document
/// one (`invoice.pdf.exe`) or behind a run of spaces (`a     .exe`).
pub fn double_extension(name: &str) -> bool {
    let base = base_name(name);
    DOUBLE_EXT.is_match(base) || SPACED_EXT.is_match(base)
}

/// Coarse executable class of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecKind {
    /// A PE executable or ELF binary.
    Exe,
    /// A PE library.
    Dll,
    /// A script or shortcut Windows runs directly.
    Script,
    /// Anything else.
    Other,
}

/// Classify a file from its name and first bytes.
pub fn exec_kind(name: &str, head: &[u8]) -> ExecKind {
    let ext = extension(name);
    if head.starts_with(b"MZ") {
        let pe_dll = pe_offset(head).and_then(|e| {
            let chars = read_u16(head, e.checked_add(22)?)?;
            Some(chars & 0x2000 != 0)
        });
        return match pe_dll {
            Some(true) => ExecKind::Dll,
            None if matches!(ext.as_deref(), Some("dll" | "ocx" | "cpl" | "sys")) => ExecKind::Dll,
            _ => ExecKind::Exe,
        };
    }
    if head.starts_with(b"\x7fELF") {
        return ExecKind::Exe;
    }
    match ext.as_deref() {
        Some("bat" | "cmd" | "js" | "jse" | "vbs" | "vbe" | "wsf" | "hta" | "ps1" | "lnk") => {
            ExecKind::Script
        }
        _ => ExecKind::Other,
    }
}

/// Offset of the `PE\0\0` signature when it lies within `head`.
pub(crate) fn pe_offset(head: &[u8]) -> Option<usize> {
    if !head.starts_with(b"MZ") {
        return None;
    }
    let e = usize::try_from(read_u32(head, 0x3C)?).ok()?;
    (head.get(e..e.checked_add(4)?)? == b"PE\0\0").then_some(e)
}

pub(crate) fn read_u16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

pub(crate) fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_name_strips_traversal_and_drive() {
        assert_eq!(artifact_name("..\\C:\\a/./b//c.exe", 0), "a/b/c.exe");
        assert_eq!(artifact_name("", 7), "entry_7");
    }

    #[test]
    fn double_extension_detects_deceptive_names() {
        assert!(double_extension("invoice.pdf.exe"));
        assert!(double_extension("a     .exe"));
        assert!(!double_extension("setup.exe"));
    }

    #[test]
    fn exec_kind_reads_dll_characteristic() {
        let mut head = vec![0u8; 0x80];
        head[..2].copy_from_slice(b"MZ");
        head[0x3C] = 0x40;
        head[0x40..0x44].copy_from_slice(b"PE\0\0");
        head[0x40 + 22..0x40 + 24].copy_from_slice(&0x2102u16.to_le_bytes());
        assert_eq!(exec_kind("x.bin", &head), ExecKind::Dll);
    }
}
