//! Binary validation: strings, section names and symbols that give a guest
//! binary away.

use memchr::memmem;
use object::{Object, ObjectSection};

/// One binary validation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// `deny-string`, `deny-section` or `symbols`.
    pub rule: &'static str,
    /// What was found.
    pub detail: String,
    /// File offset of the first occurrence, when it has one.
    pub offset: Option<usize>,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.rule, self.detail)?;
        if let Some(offset) = self.offset {
            write!(f, " at {offset:#x}")?;
        }
        Ok(())
    }
}

/// Validate `bytes` against `deny` (case-insensitive, ASCII and UTF-16LE; empty
/// entries are skipped) and, when `expect_stripped`, against a symbol table.
/// Section names are matched against `deny` when `bytes` is an object file.
#[must_use]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "one switch; an enum would only rename it"
)]
pub fn validate(bytes: &[u8], deny: &[String], expect_stripped: bool) -> Vec<Finding> {
    let deny: Vec<String> = deny
        .iter()
        .filter(|d| !d.is_empty())
        .map(|d| d.to_ascii_lowercase())
        .collect();
    let mut findings = Vec::new();
    let lower = bytes.to_ascii_lowercase();
    for needle in &deny {
        let utf16: Vec<u8> = needle.encode_utf16().flat_map(u16::to_le_bytes).collect();
        for (encoding, pattern) in [("ASCII", needle.as_bytes()), ("UTF-16LE", &utf16[..])] {
            let mut hits = memmem::find_iter(&lower, pattern);
            if let Some(first) = hits.next() {
                let count = 1 + hits.count();
                findings.push(Finding {
                    rule: "deny-string",
                    detail: format!("\"{needle}\" ({encoding}, {count}x)"),
                    offset: Some(first),
                });
            }
        }
    }
    let Ok(file) = object::File::parse(bytes) else {
        return findings;
    };
    for section in file.sections() {
        let Ok(name) = section.name() else { continue };
        let lower = name.to_ascii_lowercase();
        if deny.iter().any(|d| lower.contains(d.as_str())) {
            findings.push(Finding {
                rule: "deny-section",
                detail: format!("section {name}"),
                offset: section
                    .file_range()
                    .and_then(|(offset, _)| usize::try_from(offset).ok()),
            });
        }
    }
    if expect_stripped {
        let count = file.symbols().count();
        if count > 0 {
            findings.push(Finding {
                rule: "symbols",
                detail: format!("{count} symbols in a binary the build preset strips"),
                offset: None,
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::write;

    fn elf(section: &[u8], symbol: Option<&[u8]>) -> Vec<u8> {
        let mut obj = write::Object::new(
            object::BinaryFormat::Elf,
            object::Architecture::X86_64,
            object::Endianness::Little,
        );
        let id = obj.add_section(Vec::new(), section.to_vec(), object::SectionKind::Data);
        obj.append_section_data(id, b"data", 1);
        if let Some(name) = symbol {
            obj.add_symbol(write::Symbol {
                name: name.to_vec(),
                value: 0,
                size: 0,
                kind: object::SymbolKind::Data,
                scope: object::SymbolScope::Linkage,
                weak: false,
                section: write::SymbolSection::Section(id),
                flags: object::SymbolFlags::None,
            });
        }
        obj.write().unwrap()
    }

    fn rules(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule).collect()
    }

    #[test]
    fn validate_finds_ascii_and_utf16_and_sections() {
        let deny = ["malbox".to_string(), String::new()];
        let mut bytes = b"xx MalBox yy".to_vec();
        bytes.extend("MALBOX".encode_utf16().flat_map(u16::to_le_bytes));
        let findings = validate(&bytes, &deny, true);
        assert_eq!(rules(&findings), ["deny-string", "deny-string"]);
        assert_eq!(findings[0].offset, Some(3));
        assert!(findings[1].detail.contains("UTF-16LE"), "{findings:?}");

        let findings = validate(&elf(b".malbox", None), &deny, true);
        assert!(rules(&findings).contains(&"deny-section"), "{findings:?}");

        let clean = elf(b".rodata", None);
        assert_eq!(validate(&clean, &deny, true), []);

        let symbols = elf(b".rodata", Some(b"slot"));
        assert_eq!(rules(&validate(&symbols, &deny, true)), ["symbols"]);
        assert_eq!(validate(&symbols, &deny, false), []);
    }
}
