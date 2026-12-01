//! URI files (AL4's `uri_ident`): YAML with a top-level `uri` key, tagged
//! `uri` by the stock magic rules, become `uri/<scheme>`; anything else is
//! plain text. Only the `uri` line matters, so it is read without a YAML
//! parser.

use super::Facts;

pub(super) fn applies(facts: &Facts<'_>) -> bool {
    facts.artifact_type == "uri"
}

#[expect(clippy::unnecessary_wraps, reason = "shared refiner signature")]
pub(super) fn refine(data: &[u8], _: &Facts<'_>) -> Option<String> {
    Some(scheme(data).map_or_else(|| "text/plain".to_string(), |s| format!("uri/{s}")))
}

/// AL4 URI files are a few lines; anything larger is not one.
const MAX_URI_FILE: usize = 64 * 1024;

fn scheme(data: &[u8]) -> Option<String> {
    if data.len() > MAX_URI_FILE {
        return None;
    }
    let text = std::str::from_utf8(data).ok()?;
    let value = text.lines().find_map(|line| line.strip_prefix("uri:"))?;
    // A YAML comment starts at ` #`; a URL fragment `#` has no space before.
    let value = value.split(" #").next().unwrap_or_default().trim();
    let url = url::Url::parse(unquote(value)).ok()?;
    (!url.scheme().is_empty()).then(|| url.scheme().to_string())
}

/// `value` without one pair of surrounding YAML quotes.
fn unquote(value: &str) -> &str {
    ['"', '\'']
        .into_iter()
        .find_map(|q| value.strip_prefix(q)?.strip_suffix(q))
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_from_yaml() {
        let facts = Facts {
            artifact_type: "uri",
            mime: "text/plain",
            description: "custom: uri",
        };
        assert_eq!(
            refine(b"# Assemblyline URI file\nuri: https://x.test/a\n", &facts).as_deref(),
            Some("uri/https")
        );
        assert_eq!(
            refine(b"uri: not a url\n", &facts).as_deref(),
            Some("text/plain")
        );
        assert_eq!(refine(b"- a\n- b\n", &facts).as_deref(), Some("text/plain"));
        assert_eq!(
            refine(
                b"# Assemblyline URI file\nuri: 'ftp://x.test/a#b' # c\n",
                &facts
            )
            .as_deref(),
            Some("uri/ftp")
        );
        assert_eq!(
            refine(b"  uri: https://x.test/\n", &facts).as_deref(),
            Some("text/plain")
        );
        let mut big = b"uri: https://x.test/\n".to_vec();
        big.resize(MAX_URI_FILE + 1, b' ');
        assert_eq!(refine(&big, &facts).as_deref(), Some("text/plain"));
    }
}
