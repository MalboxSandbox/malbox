//! ZIP content check (AL4's `zip_ident`): tells JAR, APK, IPA and
//! OOXML documents apart from plain ZIP archives by their member names.

use std::io::Cursor;

use super::Facts;

pub(super) fn applies(facts: &Facts<'_>) -> bool {
    matches!(
        facts.artifact_type,
        "archive/zip" | "java/jar" | "android/apk"
    )
}

pub(super) fn refine(data: &[u8], _: &Facts<'_>) -> Option<String> {
    let archive = ::zip::ZipArchive::new(Cursor::new(data)).ok()?;
    let names: Vec<_> = archive.file_names().collect::<Result<_, _>>().ok()?;
    Some(classify(names.iter().map(AsRef::as_ref)).to_string())
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per member name pattern, as in AssemblyLine"
)]
#[derive(Default)]
struct Seen {
    jar: bool,
    ipa: bool,
    word: bool,
    excel: bool,
    ppt: bool,
    doc_props: bool,
    doc_rels: bool,
    doc_types: bool,
    android_manifest: bool,
    android_dex: bool,
    nuspec: bool,
    psmdcp: bool,
}

#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "member names are matched exactly, as in AL4"
)]
fn classify<'a>(names: impl Iterator<Item = &'a str>) -> &'static str {
    let mut seen = Seen::default();
    let (mut files, mut classes, mut jars) = (0usize, 0usize, 0usize);
    for name in names {
        if name.starts_with("META-INF/") {
            seen.jar = true;
        } else if name == "AndroidManifest.xml" {
            seen.android_manifest = true;
        } else if name == "classes.dex" {
            seen.android_dex = true;
        } else if name.starts_with("Payload/") && name.ends_with(".app/Info.plist") {
            seen.ipa = true;
        } else if name.ends_with(".nuspec") {
            seen.nuspec = true;
        } else if name.starts_with("package/services/metadata/core-properties/")
            && name.ends_with(".psmdcp")
        {
            seen.psmdcp = true;
        } else if name.ends_with(".class") {
            classes += 1;
        } else if name.ends_with(".jar") {
            jars += 1;
        } else if name.starts_with("word/") {
            seen.word = true;
        } else if name.starts_with("xl/") {
            seen.excel = true;
        } else if name.starts_with("ppt/") {
            seen.ppt = true;
        } else if name.starts_with("docProps/") {
            seen.doc_props = true;
        } else if name.starts_with("_rels/") {
            seen.doc_rels = true;
        } else if name == "[Content_Types].xml" {
            seen.doc_types = true;
        }
        files += 1;
    }
    if 0 < files && files < (classes + jars) * 2 {
        seen.jar = true;
    }
    if seen.jar && seen.android_manifest && seen.android_dex {
        "android/apk"
    } else if seen.ipa {
        "ios/ipa"
    } else if seen.jar {
        "java/jar"
    } else if (seen.doc_props || seen.doc_rels) && seen.doc_types {
        if seen.word {
            "document/office/word"
        } else if seen.excel {
            "document/office/excel"
        } else if seen.ppt {
            "document/office/powerpoint"
        } else if seen.nuspec && seen.psmdcp {
            // A NuGet package; AssemblyLine keeps it a ZIP archive.
            "archive/zip"
        } else {
            "document/office/unknown"
        }
    } else {
        "archive/zip"
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;

    use super::*;

    /// A stored (uncompressed) ZIP holding empty members `names`.
    pub(crate) fn build_zip(names: &[&str]) -> Vec<u8> {
        let mut writer = ::zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = ::zip::write::SimpleFileOptions::default()
            .compression_method(::zip::CompressionMethod::Stored);
        for name in names {
            writer.start_file(*name, options).expect("start member");
            writer.write_all(b"x").expect("write member");
        }
        writer.finish().expect("finish zip").into_inner()
    }

    #[test]
    fn member_names_decide() {
        let facts = Facts {
            artifact_type: "archive/zip",
            mime: "application/zip",
            description: "Zip archive data",
        };
        let cases: &[(&[&str], &str)] = &[
            (&["META-INF/MANIFEST.MF", "a/B.class"], "java/jar"),
            (
                &["META-INF/MANIFEST.MF", "AndroidManifest.xml", "classes.dex"],
                "android/apk",
            ),
            (&["Payload/A.app/Info.plist"], "ios/ipa"),
            (
                &["[Content_Types].xml", "_rels/.rels", "word/document.xml"],
                "document/office/word",
            ),
            (
                &["[Content_Types].xml", "docProps/app.xml", "xl/workbook.xml"],
                "document/office/excel",
            ),
            (
                &["[Content_Types].xml", "_rels/.rels"],
                "document/office/unknown",
            ),
            (&["a.txt", "b.txt"], "archive/zip"),
        ];
        for (names, want) in cases {
            assert_eq!(
                refine(&build_zip(names), &facts).as_deref(),
                Some(*want),
                "{names:?}"
            );
        }
        assert_eq!(refine(b"PK\x03\x04 broken", &facts), None);
    }
}
