//! PDF markers (AL4's `pdf_ident`): `/Encrypt` anywhere means a
//! password-protected document; otherwise `/Type/Catalog/Collection` means a
//! portfolio.

use memchr::memmem;

use super::Facts;

pub(super) fn applies(facts: &Facts<'_>) -> bool {
    facts.artifact_type == "document/pdf"
}

pub(super) fn refine(data: &[u8], _: &Facts<'_>) -> Option<String> {
    if memmem::find(data, b"/Encrypt").is_some() {
        Some("document/pdf/passwordprotected".to_string())
    } else if memmem::find(data, b"/Type/Catalog/Collection").is_some() {
        Some("document/pdf/portfolio".to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers() {
        let facts = Facts {
            artifact_type: "document/pdf",
            mime: "application/pdf",
            description: "PDF document",
        };
        assert_eq!(
            refine(b"%PDF-1.7 /Encrypt 5 0 R /Type/Catalog/Collection", &facts).as_deref(),
            Some("document/pdf/passwordprotected")
        );
        assert_eq!(
            refine(b"%PDF-1.7 << /Type/Catalog/Collection >>", &facts).as_deref(),
            Some("document/pdf/portfolio")
        );
        assert_eq!(refine(b"%PDF-1.7 plain", &facts), None);
    }
}
