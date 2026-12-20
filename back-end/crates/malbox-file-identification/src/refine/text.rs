//! Plain-text checks: JSON documents (objects or arrays) and, when libmagic
//! suspects CSV, delimiter-consistent tables.

use super::Facts;

const DELIMITERS: [u8; 4] = *b",;\t|";
const MAX_RECORDS: usize = 100;
/// Leading bytes the CSV check reads; 100 records of a real table fit.
const CSV_PREFIX: usize = 64 * 1024;

pub(super) fn applies(facts: &Facts<'_>) -> bool {
    facts.artifact_type == "text/plain"
}

pub(super) fn refine(data: &[u8], facts: &Facts<'_>) -> Option<String> {
    if is_json_document(data) {
        return Some("text/json".to_string());
    }
    let csv_suspect =
        matches!(facts.mime, "text/csv" | "application/csv") || facts.description == "CSV text";
    if !csv_suspect {
        return None;
    }
    let prefix = csv_prefix(data);
    DELIMITERS
        .iter()
        .any(|d| is_table(prefix, *d))
        .then(|| "text/csv".to_string())
}

/// Whether `data` is a JSON object or array. Validates without building the
/// document, so a huge file costs no memory.
fn is_json_document(data: &[u8]) -> bool {
    let first = data.iter().copied().find(|b| !b.is_ascii_whitespace());
    matches!(first, Some(b'{' | b'['))
        && serde_json::from_slice::<serde::de::IgnoredAny>(data).is_ok()
}

/// At most [`CSV_PREFIX`] leading bytes, cut after the last full line so no
/// truncated record reaches the width check.
fn csv_prefix(data: &[u8]) -> &[u8] {
    if data.len() <= CSV_PREFIX {
        return data;
    }
    let head = &data[..CSV_PREFIX];
    memchr::memrchr(b'\n', head).map_or(head, |end| &head[..=end])
}

/// More than two records (of the first 100), all with the same number of
/// fields, more than one.
fn is_table(data: &[u8], delimiter: u8) -> bool {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .delimiter(delimiter)
        .from_reader(data);
    let mut widths = Vec::new();
    for record in reader.byte_records().take(MAX_RECORDS) {
        match record {
            Ok(r) => widths.push(r.len()),
            Err(_) => return false,
        }
    }
    widths.len() > 2 && widths[0] > 1 && widths.iter().all(|w| *w == widths[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(mime: &'static str) -> Facts<'static> {
        Facts {
            artifact_type: "text/plain",
            mime,
            description: "ASCII text",
        }
    }

    #[test]
    fn json_and_csv() {
        assert_eq!(
            refine(br#"{"a": [1, 2]}"#, &facts("text/plain")).as_deref(),
            Some("text/json")
        );
        assert_eq!(
            refine(b"[1, 2]", &facts("text/plain")).as_deref(),
            Some("text/json")
        );
        assert_eq!(refine(b"\"1\"", &facts("text/plain")), None);
        let csv = b"a,b,c\n1,2,3\n4,5,6\n";
        assert_eq!(refine(csv, &facts("text/csv")).as_deref(), Some("text/csv"));
        assert_eq!(
            refine(csv, &facts("text/plain")),
            None,
            "CSV needs libmagic's hint"
        );
        assert_eq!(
            refine(b"a;b\n1;2\n3;4\n", &facts("text/csv")).as_deref(),
            Some("text/csv")
        );
        assert_eq!(refine(b"a,b\n1,2,3\n4\n", &facts("text/csv")), None);
    }

    #[test]
    fn large_inputs_are_checked_without_reading_everything() {
        let mut csv = b"a,b,c\n".repeat(CSV_PREFIX / 6 + 100);
        csv.extend_from_slice(b"1,2");
        assert!(csv.len() > CSV_PREFIX);
        assert_eq!(
            refine(&csv, &facts("text/csv")).as_deref(),
            Some("text/csv")
        );
        let mut json = b"[".to_vec();
        json.extend(b"1,".repeat(200_000));
        json.extend(b"1]");
        assert_eq!(
            refine(&json, &facts("text/plain")).as_deref(),
            Some("text/json")
        );
        assert_eq!(refine(b"[1, 2", &facts("text/plain")), None);
    }
}
