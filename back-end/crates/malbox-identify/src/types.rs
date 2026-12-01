//! Canonical file extensions per artifact type.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::Deserialize;

use crate::config::TypeConfig;
use crate::stock;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StockTypes {
    types: BTreeMap<String, TypeConfig>,
}

static STOCK_TYPES: LazyLock<BTreeMap<String, TypeConfig>> = LazyLock::new(|| {
    toml::from_str::<StockTypes>(stock::TYPES)
        .expect("stock types.toml is valid (unit-tested)")
        .types
});

/// Stock `[types]` entries.
pub(crate) fn stock_types() -> &'static BTreeMap<String, TypeConfig> {
    &STOCK_TYPES
}

/// Canonical extension (with leading dot) for `artifact_type`: the Office
/// word/excel/powerpoint types depend on whether `mime` is OOXML; other types
/// use the user `[types]` entry, then the stock one.
pub(crate) fn canonical_extension(
    user: &BTreeMap<String, TypeConfig>,
    artifact_type: &str,
    mime: &str,
) -> Option<String> {
    let ooxml = mime
        .to_lowercase()
        .starts_with("application/vnd.openxmlformats-officedocument.");
    let office = match artifact_type {
        "document/office/word" => Some(if ooxml { ".docx" } else { ".doc" }),
        "document/office/excel" => Some(if ooxml { ".xlsx" } else { ".xls" }),
        "document/office/powerpoint" => Some(if ooxml { ".pptx" } else { ".ppt" }),
        _ => None,
    };
    if let Some(ext) = office {
        return Some(ext.to_string());
    }
    user.get(artifact_type)
        .and_then(|t| t.extension.clone())
        .or_else(|| STOCK_TYPES.get(artifact_type)?.extension.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_extensions() {
        let ooxml = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("executable/windows/pe32", "", Some(".exe")),
            ("executable/windows/pe64", "", Some(".exe")),
            ("executable/windows/dotnet", "", Some(".exe")),
            ("executable/windows/dll32", "", Some(".dll")),
            ("executable/windows/dll64", "", Some(".dll")),
            ("installer/windows/msi", "", Some(".msi")),
            ("code/powershell", "", Some(".ps1")),
            ("code/javascript", "", Some(".js")),
            ("code/vbs", "", Some(".vbs")),
            ("code/batch", "", Some(".bat")),
            ("code/hta", "", Some(".hta")),
            ("code/python", "", Some(".py")),
            ("code/shell", "", Some(".sh")),
            ("document/office/word", ooxml, Some(".docx")),
            ("document/office/word", "application/msword", Some(".doc")),
            (
                "document/office/excel",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                Some(".xlsx"),
            ),
            (
                "document/office/excel",
                "application/vnd.ms-excel",
                Some(".xls"),
            ),
            (
                "document/office/powerpoint",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                Some(".pptx"),
            ),
            (
                "document/office/powerpoint",
                "application/vnd.ms-powerpoint",
                Some(".ppt"),
            ),
            ("document/office/rtf", "", Some(".rtf")),
            ("document/office/onenote", "", Some(".one")),
            ("document/pdf", "", Some(".pdf")),
            ("shortcut/windows", "", Some(".lnk")),
            ("java/jar", "", Some(".jar")),
            ("android/apk", "", Some(".apk")),
            ("archive/zip", "", Some(".zip")),
            ("archive/7-zip", "", Some(".7z")),
            ("unknown", "", None),
        ];
        let user = BTreeMap::new();
        for (t, m, want) in cases {
            assert_eq!(canonical_extension(&user, t, m).as_deref(), *want, "{t}");
        }
    }

    #[test]
    fn user_types_win() {
        let user = BTreeMap::from([(
            "archive/zip".to_string(),
            TypeConfig {
                extension: Some(".zipx".into()),
                description: None,
            },
        )]);
        assert_eq!(
            canonical_extension(&user, "archive/zip", "").as_deref(),
            Some(".zipx")
        );
    }
}
