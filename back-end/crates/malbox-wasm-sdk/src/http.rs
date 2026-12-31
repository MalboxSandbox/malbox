//! HTTPS requests to the destinations in `[capabilities] egress`.
//!
//! `{secret.NAME}` in the URL or a header value is replaced by the host with
//! the secret's value; the plugin never sees it, and it is redacted from
//! responses.

use std::fmt::Write as _;
use std::hash::{BuildHasher as _, Hasher as _};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::bindings::malbox::plugin::host::{self, Header, HttpError};
use crate::{Failure, FailureCode};

/// Seconds to wait after a 429 or 5xx response without `Retry-After`.
const DEFAULT_RETRY_SECS: u32 = 60;
/// Longest `Retry-After` honoured: the server picks it, and the scheduler
/// caps any wait at one day anyway.
const MAX_RETRY_SECS: u32 = 86_400;

/// An HTTP request under construction.
#[derive(Debug, Clone)]
pub struct Request {
    method: String,
    url: String,
    headers: Vec<Header>,
    body: Option<Vec<u8>>,
}

impl Request {
    /// A request with `method` to `url`.
    pub fn new(method: &str, url: &str) -> Self {
        Self {
            method: method.to_owned(),
            url: url.to_owned(),
            headers: Vec::new(),
            body: None,
        }
    }

    /// A `GET` request to `url`.
    pub fn get(url: &str) -> Self {
        Self::new("GET", url)
    }

    /// A `POST` request to `url`.
    pub fn post(url: &str) -> Self {
        Self::new("POST", url)
    }

    /// Add a header.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push(Header {
            name: name.to_owned(),
            value: value.to_owned(),
        });
        self
    }

    /// Set the raw body.
    #[must_use]
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Set an `application/x-www-form-urlencoded` body.
    #[must_use]
    pub fn form(self, fields: &[(&str, &str)]) -> Self {
        let body = fields
            .iter()
            .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        self.header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
    }

    /// Set a JSON body.
    ///
    /// # Errors
    ///
    /// [`Failure::Failed`] when `value` cannot be serialized.
    pub fn json(self, value: &impl Serialize) -> Result<Self, Failure> {
        let body = serde_json::to_vec(value)
            .map_err(|e| Failure::Failed(format!("serializing request body: {e}")))?;
        Ok(self.header("Content-Type", "application/json").body(body))
    }

    /// Set a `multipart/form-data` body (RFC 7578).
    #[must_use]
    pub fn multipart(self, parts: &[Part<'_>]) -> Self {
        let boundary = random_boundary();
        let body = encode_multipart(&boundary, parts);
        self.header(
            "Content-Type",
            &format!("multipart/form-data; boundary={boundary}"),
        )
        .body(body)
    }

    /// Send the request.
    ///
    /// # Errors
    ///
    /// [`Failure::Transient`] for an exhausted rate limit (with its wait) or
    /// a network failure (scheduler default wait, the failure as reason),
    /// [`Failure::Failed`] when the host denies the request (egress, scheme,
    /// header or secret).
    pub fn send(self) -> Result<Response, Failure> {
        let request = host::Request {
            method: self.method,
            url: self.url,
            headers: self.headers,
            body: self.body,
        };
        match host::http(&request) {
            Ok(response) => Ok(Response(response)),
            Err(HttpError::Quota(secs)) => Err(Failure::retry(secs, "rate limit reached")),
            Err(HttpError::Network(reason)) => Err(Failure::retry(0, reason)),
            Err(HttpError::Denied(reason)) => Err(Failure::Failed(reason)),
        }
    }
}

/// Percent-encoding for form fields: unreserved characters kept, space as `+`.
fn form_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            b' ' => out.push('+'),
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// One field of a `multipart/form-data` body: a text value or a file.
#[derive(Debug, Clone, Copy)]
pub struct Part<'a> {
    name: &'a str,
    file_name: Option<&'a str>,
    content_type: Option<&'a str>,
    data: &'a [u8],
}

impl<'a> Part<'a> {
    /// A text field `name` holding `value`.
    pub fn text(name: &'a str, value: &'a str) -> Self {
        Self {
            name,
            file_name: None,
            content_type: None,
            data: value.as_bytes(),
        }
    }

    /// A file field `name` holding `data` as `file_name`, with
    /// `Content-Type: application/octet-stream` unless overridden.
    pub fn file(name: &'a str, file_name: &'a str, data: &'a [u8]) -> Self {
        Self {
            name,
            file_name: Some(file_name),
            content_type: Some("application/octet-stream"),
            data,
        }
    }

    /// Set the part's `Content-Type`.
    #[must_use]
    pub fn content_type(mut self, content_type: &'a str) -> Self {
        self.content_type = Some(content_type);
        self
    }
}

/// `malbox-` and 32 random hex digits: no body realistically contains it.
fn random_boundary() -> String {
    let half = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    format!("malbox-{:016x}{:016x}", half(), half())
}

/// `text` as a quoted-string parameter value: `"`, CR and LF escaped as
/// browsers do (RFC 7578 §4.2).
fn quote_param(text: &str) -> String {
    text.replace('"', "%22")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// The `multipart/form-data` body of `parts`, delimited by `boundary`.
fn encode_multipart(boundary: &str, parts: &[Part<'_>]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        let mut head = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"",
            quote_param(part.name)
        );
        if let Some(file_name) = part.file_name {
            let _ = write!(head, "; filename=\"{}\"", quote_param(file_name));
        }
        head.push_str("\r\n");
        if let Some(content_type) = part.content_type {
            let _ = write!(head, "Content-Type: {content_type}\r\n");
        }
        head.push_str("\r\n");
        body.extend_from_slice(head.as_bytes());
        body.extend_from_slice(part.data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    body
}

/// An HTTP response.
#[derive(Debug, Clone)]
pub struct Response(host::Response);

impl Response {
    /// The status code.
    pub fn status(&self) -> u16 {
        self.0.status
    }

    /// The first value of header `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.0
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    /// The raw body.
    pub fn bytes(&self) -> &[u8] {
        &self.0.body
    }

    /// The body as text, invalid UTF-8 replaced.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.body).into_owned()
    }

    /// The body as JSON.
    ///
    /// # Errors
    ///
    /// [`Failure::Failed`] when it does not deserialize into `T`.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, Failure> {
        serde_json::from_slice(&self.0.body)
            .map_err(|e| Failure::Failed(format!("invalid JSON response: {e}")))
    }

    /// The response, unless its status is an error.
    ///
    /// # Errors
    ///
    /// [`Failure::Transient`] for 429 and 5xx (waiting `Retry-After` seconds,
    /// at most a day, else 60), [`Failure::Failed`] for other 4xx, with code
    /// [`FailureCode::Configuration`] for 401 and 403 (a missing or refused
    /// credential).
    pub fn raise_for_status(self) -> Result<Self, Failure> {
        match self.status() {
            status @ (429 | 500..=599) => {
                let wait = self
                    .header("Retry-After")
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .unwrap_or(DEFAULT_RETRY_SECS)
                    .min(MAX_RETRY_SECS);
                Err(Failure::retry(wait, format!("HTTP {status}")))
            }
            status @ 400..=499 => {
                let body: String = self.text().chars().take(256).collect();
                let message = format!("HTTP {status}: {body}");
                Err(match status {
                    401 | 403 => Failure::failed(FailureCode::Configuration, message),
                    _ => Failure::Failed(message),
                })
            }
            _ => Ok(self),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Part, encode_multipart, form_encode, random_boundary};

    #[test]
    fn form_fields_are_percent_encoded() {
        assert_eq!(form_encode("get_info"), "get_info");
        assert_eq!(form_encode("a b&c=d/é"), "a+b%26c%3Dd%2F%C3%A9");
    }

    #[test]
    fn multipart_body_is_encoded() {
        let body = encode_multipart(
            "B",
            &[
                Part::text("query", "get_info"),
                Part::file("file", "a\"b\r\n.exe", b"MZ\x00\x01"),
            ],
        );
        let expected: &[u8] = b"--B\r\n\
Content-Disposition: form-data; name=\"query\"\r\n\
\r\n\
get_info\r\n\
--B\r\n\
Content-Disposition: form-data; name=\"file\"; filename=\"a%22b%0D%0A.exe\"\r\n\
Content-Type: application/octet-stream\r\n\
\r\n\
MZ\x00\x01\r\n\
--B--\r\n";
        assert_eq!(body, expected);
    }

    #[test]
    fn boundary_is_random_hex() {
        let boundary = random_boundary();
        let digits = boundary.strip_prefix("malbox-").unwrap();
        assert_eq!(digits.len(), 32);
        assert!(digits.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(random_boundary(), boundary);
    }
}
