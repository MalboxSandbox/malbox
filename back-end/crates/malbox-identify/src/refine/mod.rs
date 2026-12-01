//! Structural refiners: parse the file to sharpen a type the earlier stages
//! assigned (AL4's `zip_ident`, `dos_ident`, Office encryption and
//! CLSID checks, PDF markers, CSV/JSON checks and `uri_ident`). A refiner
//! runs only when its trigger matches the current type; a parse failure
//! keeps the type.

mod ole;
mod pdf;
mod pe;
mod text;
mod uri;
mod zip;

/// What a refiner sees besides the bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Facts<'a> {
    pub(crate) artifact_type: &'a str,
    pub(crate) mime: &'a str,
    pub(crate) description: &'a str,
}

/// One refiner: its name in the trace, its trigger and the refinement.
pub(crate) struct Refiner {
    pub(crate) name: &'static str,
    pub(crate) applies: fn(&Facts<'_>) -> bool,
    pub(crate) refine: fn(&[u8], &Facts<'_>) -> Option<String>,
}

/// Refiners in the order they run.
pub(crate) const REFINERS: [Refiner; 6] = [
    Refiner {
        name: "pe",
        applies: pe::applies,
        refine: pe::refine,
    },
    Refiner {
        name: "zip",
        applies: zip::applies,
        refine: zip::refine,
    },
    Refiner {
        name: "ole",
        applies: ole::applies,
        refine: ole::refine,
    },
    Refiner {
        name: "pdf",
        applies: pdf::applies,
        refine: pdf::refine,
    },
    Refiner {
        name: "text",
        applies: text::applies,
        refine: text::refine,
    },
    Refiner {
        name: "uri",
        applies: uri::applies,
        refine: uri::refine,
    },
];

/// Every fixed type a refiner can assign (`uri/<scheme>` aside).
pub(crate) fn output_types() -> impl Iterator<Item = &'static str> {
    [
        "executable/windows/pe32",
        "executable/windows/pe64",
        "executable/windows/dll32",
        "executable/windows/dll64",
        "executable/windows/dos",
        "android/apk",
        "ios/ipa",
        "java/jar",
        "archive/zip",
        "document/office/word",
        "document/office/excel",
        "document/office/powerpoint",
        "document/office/unknown",
        "document/office/passwordprotected",
        "quarantine/mcafee",
        "document/pdf/passwordprotected",
        "document/pdf/portfolio",
        "text/json",
        "text/csv",
        "text/plain",
    ]
    .into_iter()
    .chain(ole::CLSID_TYPES.iter().map(|(_, t)| *t))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs every applicable refiner in order, like the engine.
    pub(crate) fn refine_all(
        data: &[u8],
        artifact_type: &str,
        mime: &str,
        description: &str,
    ) -> String {
        let mut current = artifact_type.to_string();
        for r in &REFINERS {
            let facts = Facts {
                artifact_type: &current,
                mime,
                description,
            };
            if (r.applies)(&facts)
                && let Some(t) = (r.refine)(data, &facts)
            {
                current = t;
            }
        }
        current
    }

    #[test]
    fn refiners_chain() {
        // A docx-shaped zip typed archive/zip by the mapping table.
        let docx =
            zip::tests::build_zip(&["[Content_Types].xml", "_rels/.rels", "word/document.xml"]);
        assert_eq!(
            refine_all(&docx, "archive/zip", "application/zip", "Zip archive data"),
            "document/office/word"
        );
    }
}
