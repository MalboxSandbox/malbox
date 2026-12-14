//! The ordered mapping table: libmagic MIME type, description and file
//! extension to artifact type. User rows run before the stock rows; the first
//! row whose conditions all hold wins.

use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::stock;

/// One mapping row, as written in `identify.toml` (`[[mapping]]`) and the
/// stock table. At least one of `mime`, `description` and `extension` is
/// required, and all given conditions must hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MappingRow {
    /// Type to assign; `{mime_subtype}` is replaced by the part of the
    /// lowercased MIME type after `/`.
    #[serde(rename = "type")]
    pub artifact_type: String,
    /// Regex searched (case-insensitively) in the lowercased MIME type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// Regex searched (case-insensitively) in the libmagic description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Lowercase extensions without the dot; one must match the file name's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StockTable {
    mapping: Vec<MappingRow>,
}

/// Where a compiled row came from, for the trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowOrigin {
    User,
    Stock,
}

#[derive(Debug)]
struct CompiledRow {
    artifact_type: String,
    mime: Option<Regex>,
    description: Option<Regex>,
    extension: Vec<String>,
    origin: RowOrigin,
    /// 1-based position within its origin.
    index: usize,
}

impl CompiledRow {
    fn compile(row: &MappingRow, origin: RowOrigin, index: usize) -> Result<Self, String> {
        let at = |msg: &str| format!("mapping row {index}: {msg}");
        if !crate::valid_type(&row.artifact_type) {
            return Err(at("`type` must be a non-empty string without whitespace"));
        }
        if row.mime.is_none() && row.description.is_none() && row.extension.is_empty() {
            return Err(at(
                "needs at least one of `mime`, `description` or `extension`",
            ));
        }
        let regex = |field: &str, pattern: &Option<String>| {
            pattern
                .as_deref()
                .map(|p| {
                    RegexBuilder::new(p)
                        .case_insensitive(true)
                        .build()
                        .map_err(|e| at(&format!("`{field}` is not a valid regex: {e}")))
                })
                .transpose()
        };
        let mime = regex("mime", &row.mime)?;
        let description = regex("description", &row.description)?;
        for ext in &row.extension {
            if ext.is_empty()
                || ext.starts_with('.')
                || ext.chars().any(|c| c.is_uppercase() || c.is_whitespace())
            {
                return Err(at(&format!(
                    "extension `{ext}` must be lowercase, without the dot or whitespace"
                )));
            }
        }
        Ok(Self {
            artifact_type: row.artifact_type.clone(),
            mime,
            description,
            extension: row.extension.clone(),
            origin,
            index,
        })
    }

    fn matches(&self, mime: &str, description: &str, ext: Option<&str>) -> bool {
        self.mime.as_ref().is_none_or(|r| r.is_match(mime))
            && self
                .description
                .as_ref()
                .is_none_or(|r| r.is_match(description))
            && (self.extension.is_empty()
                || ext.is_some_and(|e| self.extension.iter().any(|x| x == e)))
    }

    fn label(&self) -> String {
        match self.origin {
            RowOrigin::User => format!("user row {}", self.index),
            RowOrigin::Stock => format!("stock row {}", self.index),
        }
    }
}

/// Stock rows: parsed and compiled once per process.
struct Stock {
    rows: Vec<MappingRow>,
    compiled: Vec<CompiledRow>,
}

static STOCK: LazyLock<Stock> = LazyLock::new(|| {
    let table: StockTable =
        toml::from_str(stock::MAPPINGS).expect("stock mappings.toml is valid (unit-tested)");
    let compiled = table
        .mapping
        .iter()
        .enumerate()
        .map(|(i, row)| {
            CompiledRow::compile(row, RowOrigin::Stock, i + 1)
                .expect("stock mapping rows compile (unit-tested)")
        })
        .collect();
    Stock {
        rows: table.mapping,
        compiled,
    }
});

/// The stock rows as written.
pub(crate) fn stock_rows() -> &'static [MappingRow] {
    &STOCK.rows
}

/// User rows followed by the stock rows.
#[derive(Debug)]
pub(crate) struct Mappings {
    user: Vec<CompiledRow>,
}

impl Mappings {
    /// Compiles user rows; errors name the 1-based row.
    pub(crate) fn compile(user: &[MappingRow]) -> Result<Self, Vec<String>> {
        let mut rows = Vec::with_capacity(user.len());
        let mut errors = Vec::new();
        for (i, row) in user.iter().enumerate() {
            match CompiledRow::compile(row, RowOrigin::User, i + 1) {
                Ok(r) => rows.push(r),
                Err(e) => errors.push(e),
            }
        }
        if errors.is_empty() {
            Ok(Self { user: rows })
        } else {
            Err(errors)
        }
    }

    /// Only the stock rows.
    #[cfg(test)]
    pub(crate) fn stock() -> Self {
        Self { user: Vec::new() }
    }

    pub(crate) fn user_rows(&self) -> usize {
        self.user.len()
    }

    pub(crate) fn stock_rows() -> usize {
        STOCK.compiled.len()
    }

    /// Type and row label of the first matching row. `mime` must be
    /// lowercase; `ext` lowercase without the dot.
    pub(crate) fn find(
        &self,
        mime: &str,
        description: &str,
        ext: Option<&str>,
    ) -> Option<(String, String)> {
        let row = self
            .user
            .iter()
            .chain(&STOCK.compiled)
            .find(|r| r.matches(mime, description, ext))?;
        let subtype = mime.split_once('/').map_or("", |(_, s)| s);
        Some((
            row.artifact_type.replace("{mime_subtype}", subtype),
            row.label(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify(m: &str, d: &str, e: Option<&str>) -> String {
        Mappings::stock()
            .find(m, d, e)
            .map_or_else(|| "unknown".to_string(), |(t, _)| t)
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "test case table")]
    fn classify_rules() {
        // (row, mime, description, ext, empty, expected)
        type Case = (
            u32,
            &'static str,
            &'static str,
            Option<&'static str>,
            bool,
            &'static str,
        );
        let cases: &[Case] = &[
            (1, "", "", None, true, "empty"),
            (
                2,
                "application/x-dosexec",
                "pe32 executable (gui) intel 80386 mono/.net assembly",
                None,
                false,
                "executable/windows/dotnet",
            ),
            (
                3,
                "application/x-dosexec",
                "pe32+ executable (dll) (console) x86-64",
                None,
                false,
                "executable/windows/dll64",
            ),
            (
                4,
                "application/x-dosexec",
                "pe32 executable (dll) (gui) intel 80386",
                None,
                false,
                "executable/windows/dll32",
            ),
            (
                5,
                "application/x-dosexec",
                "pe32+ executable (gui) x86-64",
                None,
                false,
                "executable/windows/pe64",
            ),
            (
                6,
                "application/x-dosexec",
                "ms-dos executable",
                None,
                false,
                "executable/windows/pe32",
            ),
            (
                7,
                "application/x-executable",
                "elf 64-bit lsb executable, x86-64",
                None,
                false,
                "executable/linux/elf64",
            ),
            (
                8,
                "application/x-executable",
                "elf 32-bit lsb executable, intel 80386",
                None,
                false,
                "executable/linux/elf32",
            ),
            (
                9,
                "application/x-mach-binary",
                "mach-o 64-bit x86_64 executable",
                None,
                false,
                "executable/macos/macho",
            ),
            (
                10,
                "application/x-ole-storage",
                "composite document file v2 document",
                Some("msi"),
                false,
                "installer/windows/msi",
            ),
            (
                11,
                "application/zip",
                "zip archive data",
                Some("jar"),
                false,
                "java/jar",
            ),
            (
                12,
                "application/zip",
                "zip archive data",
                Some("apk"),
                false,
                "android/apk",
            ),
            (
                13,
                "application/msword",
                "composite document file v2 document",
                None,
                false,
                "document/office/word",
            ),
            (
                14,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "microsoft excel 2007+",
                None,
                false,
                "document/office/excel",
            ),
            (
                15,
                "application/vnd.ms-powerpoint",
                "composite document file v2 document",
                None,
                false,
                "document/office/powerpoint",
            ),
            (
                16,
                "text/rtf",
                "rich text format data",
                None,
                false,
                "document/office/rtf",
            ),
            (
                17,
                "application/octet-stream",
                "data",
                Some("one"),
                false,
                "document/office/onenote",
            ),
            (
                18,
                "application/x-ole-storage",
                "composite document file v2 document",
                None,
                false,
                "document/office/ole",
            ),
            (
                19,
                "application/pdf",
                "pdf document, version 1.7",
                None,
                false,
                "document/pdf",
            ),
            (
                20,
                "application/octet-stream",
                "ms windows shortcut, item id list present",
                None,
                false,
                "shortcut/windows",
            ),
            (
                21,
                "application/zip",
                "zip archive data",
                None,
                false,
                "archive/zip",
            ),
            (
                22,
                "application/x-7z-compressed",
                "7-zip archive data",
                None,
                false,
                "archive/7-zip",
            ),
            (
                23,
                "application/x-rar-compressed",
                "rar archive data",
                None,
                false,
                "archive/rar",
            ),
            (
                24,
                "application/gzip",
                "gzip compressed data",
                None,
                false,
                "archive/gzip",
            ),
            (
                25,
                "application/x-bzip2",
                "bzip2 compressed data",
                None,
                false,
                "archive/bzip2",
            ),
            (
                26,
                "application/x-xz",
                "xz compressed data",
                None,
                false,
                "archive/xz",
            ),
            (
                27,
                "application/x-tar",
                "posix tar archive",
                None,
                false,
                "archive/tar",
            ),
            (
                28,
                "application/vnd.ms-cab-compressed",
                "microsoft cabinet archive data",
                None,
                false,
                "archive/cab",
            ),
            (
                29,
                "application/x-iso9660-image",
                "iso 9660 cd-rom filesystem data",
                None,
                false,
                "archive/iso",
            ),
            (
                30,
                "application/octet-stream",
                "pcap capture file, microsecond ts",
                None,
                false,
                "network/pcap",
            ),
            (
                31,
                "application/octet-stream",
                "pcapng capture file - version 1.0",
                None,
                false,
                "network/pcapng",
            ),
            (
                32,
                "text/plain",
                "ascii text",
                Some("ps1"),
                false,
                "code/powershell",
            ),
            (
                33,
                "text/plain",
                "ascii text",
                Some("js"),
                false,
                "code/javascript",
            ),
            (
                34,
                "text/plain",
                "ascii text",
                Some("vbs"),
                false,
                "code/vbs",
            ),
            (
                35,
                "text/plain",
                "ascii text",
                Some("bat"),
                false,
                "code/batch",
            ),
            (
                36,
                "text/html",
                "html document",
                Some("hta"),
                false,
                "code/hta",
            ),
            (
                37,
                "text/x-python",
                "python script",
                None,
                false,
                "code/python",
            ),
            (
                38,
                "text/x-shellscript",
                "posix shell script",
                None,
                false,
                "code/shell",
            ),
            (39, "text/html", "html document", None, false, "code/html"),
            (
                40,
                "application/json",
                "json text data",
                None,
                false,
                "text/json",
            ),
            (41, "text/xml", "xml 1.0 document", None, false, "text/xml"),
            (42, "image/png", "png image data", None, false, "image/png"),
            (43, "text/plain", "ascii text", None, false, "text/plain"),
            (
                44,
                "application/octet-stream",
                "data",
                None,
                false,
                "unknown",
            ),
        ];
        assert_eq!(cases.len(), 44);
        for (row, m, d, e, empty, want) in cases {
            let got = if *empty {
                "empty".to_string()
            } else {
                classify(m, d, *e)
            };
            assert_eq!(got, *want, "row {row}");
        }
    }

    #[test]
    fn ooxml_beats_zip() {
        assert_eq!(
            classify(
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "microsoft word 2007+",
                Some("docx"),
            ),
            "document/office/word"
        );
    }

    #[test]
    fn vendored_trusted_mime_row_applies() {
        let (t, label) = Mappings::stock()
            .find("application/x-chrome-extension", "data", None)
            .expect("trusted MIME row");
        assert_eq!(t, "application/chrome/extension");
        assert!(label.starts_with("stock row "), "{label}");
    }

    #[test]
    fn image_subtype_is_substituted() {
        assert_eq!(classify("image/x-foo", "data", None), "image/x-foo");
    }

    #[test]
    fn user_rows_win_and_are_labelled() {
        let user = Mappings::compile(&[MappingRow {
            artifact_type: "archive/custom-zip".into(),
            mime: Some("^application/zip$".into()),
            description: None,
            extension: vec!["czip".into()],
        }])
        .expect("valid row");
        let hit = user.find("application/zip", "zip archive data", Some("czip"));
        assert_eq!(
            hit,
            Some(("archive/custom-zip".into(), "user row 1".into()))
        );
        let (t, _) = user
            .find("application/zip", "zip archive data", Some("zip"))
            .expect("stock row");
        assert_eq!(t, "archive/zip");
    }

    #[test]
    fn invalid_rows_are_rejected() {
        let bad = [
            MappingRow {
                artifact_type: "a b".into(),
                mime: Some("x".into()),
                description: None,
                extension: vec![],
            },
            MappingRow {
                artifact_type: "t/a".into(),
                mime: None,
                description: None,
                extension: vec![],
            },
            MappingRow {
                artifact_type: "t/a".into(),
                mime: Some("(".into()),
                description: None,
                extension: vec![],
            },
            MappingRow {
                artifact_type: "t/a".into(),
                mime: None,
                description: None,
                extension: vec![".EXE".into()],
            },
        ];
        let errors = Mappings::compile(&bad).expect_err("all rows invalid");
        assert_eq!(errors.len(), 4, "{errors:?}");
        assert!(errors[0].starts_with("mapping row 1:"), "{errors:?}");
    }
}
