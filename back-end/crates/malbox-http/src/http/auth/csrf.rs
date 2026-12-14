//! Same-origin check for cookie-authenticated requests.

use axum::http::HeaderMap;
use axum::http::header::{HOST, ORIGIN};

/// Whether the request was made by a page of this origin.
///
/// Browsers send `Sec-Fetch-Site` on every request; when present it decides.
/// Otherwise `Origin` must name the host the request was sent to. A request
/// with neither is refused: cookie sessions are for same-origin browser
/// pages, everything else authenticates with an API key.
pub(crate) fn is_same_origin(headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site") {
        return site.as_bytes() == b"same-origin";
    }
    let (Some(origin), Some(host)) = (
        headers.get(ORIGIN).and_then(|v| v.to_str().ok()),
        headers.get(HOST).and_then(|v| v.to_str().ok()),
    ) else {
        return false;
    };
    origin
        .split_once("://")
        .is_some_and(|(_, authority)| authority.eq_ignore_ascii_case(host))
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|&(name, value)| {
                (
                    name.parse::<axum::http::HeaderName>().expect("header name"),
                    HeaderValue::from_static(value),
                )
            })
            .collect()
    }

    #[test]
    fn sec_fetch_site_decides_when_present() {
        assert!(is_same_origin(&headers(&[(
            "sec-fetch-site",
            "same-origin"
        )])));
        for site in ["cross-site", "same-site", "none"] {
            assert!(
                !is_same_origin(&headers(&[
                    ("sec-fetch-site", site),
                    ("origin", "http://malbox.test"),
                    ("host", "malbox.test"),
                ])),
                "{site} is refused even when Origin matches Host"
            );
        }
    }

    #[test]
    fn origin_must_match_host_without_sec_fetch_site() {
        assert!(is_same_origin(&headers(&[
            ("origin", "https://Malbox.Test:8443"),
            ("host", "malbox.test:8443"),
        ])));
        assert!(!is_same_origin(&headers(&[
            ("origin", "https://evil.test"),
            ("host", "malbox.test"),
        ])));
        assert!(
            !is_same_origin(&headers(&[
                ("origin", "https://malbox.test:8443"),
                ("host", "malbox.test"),
            ])),
            "a different port is a different origin"
        );
        assert!(!is_same_origin(&headers(&[
            ("origin", "null"),
            ("host", "malbox.test")
        ])));
    }

    #[test]
    fn missing_headers_are_refused() {
        assert!(!is_same_origin(&HeaderMap::new()));
        assert!(!is_same_origin(&headers(&[("host", "malbox.test")])));
        assert!(!is_same_origin(&headers(&[(
            "origin",
            "http://malbox.test"
        )])));
    }
}
