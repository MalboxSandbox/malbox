//! The `http` host import: egress and secret checks, the request itself and
//! redaction of what comes back. The checks are pure functions.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tracing::warn;

use crate::bindings::malbox::plugin::host::{Header, Request, Response};
use crate::host::HostError;

/// Largest response body the guest receives.
const MAX_RESPONSE_BYTES: usize = 16 << 20;

/// Secret values shorter than this are not redacted: they would garble
/// unrelated text.
const MIN_REDACTED_LEN: usize = 4;

/// What replaces a secret value in text the guest or the logs see.
const REDACTED: &str = "[secret]";

/// Request headers the guest may not set: the host owns routing, framing and
/// proxying. A guest `Host` header would reach other virtual hosts behind a
/// granted address.
const FORBIDDEN_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Whether a plugin may not connect to `ip`: loopback, unspecified,
/// link-local (cloud metadata), multicast and broadcast addresses, IPv4 ones
/// mapped into IPv6 included. Private ranges stay reachable for internal
/// services the operator grants.
pub(crate) fn is_refused_destination(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
        }
    }
}

/// The system resolver, minus the addresses [`is_refused_destination`]
/// refuses: a granted name cannot be pointed (or rebound) at the daemon's
/// host or its metadata service. IP-literal URLs never reach a resolver; the
/// manifest and configuration parsers refuse such literals.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let allowed: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|addr| !is_refused_destination(addr.ip()))
                .collect();
            if allowed.is_empty() {
                return Err(format!("{host} resolves to no address plugins may reach").into());
            }
            let addrs: Addrs = Box::new(allowed.into_iter());
            Ok(addrs)
        })
    }
}

/// The secrets of one run: the values read from the plugin's secret files,
/// and which names it was granted.
#[derive(Debug, Default)]
pub(crate) struct Secrets {
    /// Values of the granted secrets whose file exists, by name.
    pub(crate) values: BTreeMap<String, String>,
    /// Every granted name, set or not.
    pub(crate) granted: Vec<String>,
    /// The plugin's secret directory, `<secrets_dir>/<plugin>`.
    pub(crate) dir: PathBuf,
}

impl Secrets {
    /// Read the granted secrets from `dir`, one file per name, trailing
    /// whitespace trimmed. A missing file leaves the secret unset; any other
    /// read failure is logged and leaves it unset too.
    pub(crate) fn load(dir: PathBuf, granted: &[String]) -> Self {
        let values = granted
            .iter()
            .filter_map(|name| {
                let path = dir.join(name);
                match std::fs::read_to_string(&path) {
                    Ok(value) => Some((name.clone(), value.trim_end().to_owned())),
                    Err(e) if e.kind() == ErrorKind::NotFound => None,
                    Err(e) => {
                        warn!(path = %path.display(), error = %e, "cannot read plugin secret");
                        None
                    }
                }
            })
            .collect();
        Self {
            values,
            granted: granted.to_vec(),
            dir,
        }
    }

    /// Values long enough to redact.
    fn redactable(&self) -> impl Iterator<Item = &str> {
        self.values
            .values()
            .map(String::as_str)
            .filter(|v| v.len() >= MIN_REDACTED_LEN)
    }

    /// `text` with every secret value replaced by `[secret]`.
    pub(crate) fn redact(&self, text: &str) -> String {
        self.redactable()
            .fold(text.to_owned(), |text, value| text.replace(value, REDACTED))
    }

    /// `data` with every secret value replaced by `[secret]`.
    pub(crate) fn redact_bytes(&self, data: Vec<u8>) -> Vec<u8> {
        self.redactable().fold(data, |data, value| {
            replace_bytes(&data, value.as_bytes(), REDACTED.as_bytes())
        })
    }

    /// `text` with every `{secret.NAME}` replaced by the secret's value.
    ///
    /// # Errors
    ///
    /// A configuration error naming the first reference to a secret that is not granted
    /// or not set.
    pub(crate) fn fill(&self, text: &str) -> Result<String, HostError> {
        let filled = self
            .values
            .iter()
            .fold(text.to_owned(), |text, (name, value)| {
                text.replace(&format!("{{secret.{name}}}"), value)
            });
        let Some(start) = filled.find("{secret.") else {
            return Ok(filled);
        };
        let rest = &filled[start + "{secret.".len()..];
        let name = rest.split('}').next().unwrap_or(rest);
        let reason = if self.granted.iter().any(|g| g == name) {
            format!(
                "secret {name} is not set (expected file {})",
                self.dir.join(name).display()
            )
        } else {
            format!("secret {name} is not granted: list it in [capabilities] secrets")
        };
        Err(HostError::configuration(reason))
    }
}

/// `data` with every occurrence of `from` replaced by `to`.
fn replace_bytes(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() || data.len() < from.len() {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

/// A request that passed every check, secrets filled in, ready to send.
#[derive(Debug)]
pub(crate) struct Prepared {
    pub(crate) method: reqwest::Method,
    pub(crate) url: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Option<Vec<u8>>,
}

/// The destination of `url` when it is HTTPS to a granted `(host, port)`.
///
/// # Errors
///
/// A configuration error for no egress at all or an ungranted destination, a
/// plugin error for a malformed or non-HTTPS URL.
pub(crate) fn check_egress(
    egress: &BTreeSet<(String, u16)>,
    url: &str,
) -> Result<(String, u16), HostError> {
    if egress.is_empty() {
        return Err(HostError::configuration("no egress granted"));
    }
    let parsed = Url::parse(url).map_err(|e| HostError::plugin(format!("invalid url: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(HostError::plugin("only https is allowed"));
    }
    let destination = destination(&parsed)?;
    if !egress.contains(&destination) {
        return Err(HostError::configuration(format!(
            "egress denied: {}:{}",
            destination.0, destination.1
        )));
    }
    Ok(destination)
}

fn destination(url: &Url) -> Result<(String, u16), HostError> {
    let host = url
        .host_str()
        .ok_or_else(|| HostError::plugin("url has no host"))?
        .to_ascii_lowercase();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| HostError::plugin("url has no port"))?;
    Ok((host, port))
}

/// Check `req` against `egress` and fill in its secrets: the URL and header
/// values get `{secret.NAME}` substituted, the body never. A host listed in
/// `redirect` (tests) is swapped for that base URL.
///
/// # Errors
///
/// A plugin error for an invalid URL, method or header in
/// [`FORBIDDEN_HEADERS`]; a configuration error for an ungranted destination,
/// an ungranted or unset secret, or a substitution that changes the
/// destination.
pub(crate) fn prepare(
    req: Request,
    egress: &BTreeSet<(String, u16)>,
    secrets: &Secrets,
    redirect: &BTreeMap<String, String>,
) -> Result<Prepared, HostError> {
    let checked = check_egress(egress, &req.url)?;
    let method = reqwest::Method::from_bytes(req.method.as_bytes())
        .map_err(|_| HostError::plugin(format!("invalid method {:?}", req.method)))?;
    if let Some(header) = req.headers.iter().find(|h| {
        FORBIDDEN_HEADERS
            .iter()
            .any(|f| h.name.eq_ignore_ascii_case(f))
    }) {
        return Err(HostError::plugin(format!(
            "header {} is set by the host",
            header.name
        )));
    }
    let filled = secrets.fill(&req.url)?;
    let parsed = Url::parse(&filled)
        .map_err(|_| HostError::configuration("url is invalid once its secrets are filled in"))?;
    if parsed.scheme() != "https" || destination(&parsed)? != checked {
        return Err(HostError::configuration(
            "secret substitution changed the destination",
        ));
    }
    let url = match redirect.get(&checked.0) {
        Some(base) => {
            let query = parsed.query().map_or_default(|q| format!("?{q}"));
            format!("{}{}{query}", base.trim_end_matches('/'), parsed.path())
        }
        None => filled,
    };
    let headers = req
        .headers
        .into_iter()
        .map(|h| Ok((h.name, secrets.fill(&h.value)?)))
        .collect::<Result<_, HostError>>()?;
    Ok(Prepared {
        method,
        url,
        headers,
        body: req.body,
    })
}

/// `e` and its causes, joined with `: `. reqwest's `Display` names only the
/// outermost failure ("error sending request"), not why.
fn error_chain(e: &dyn std::error::Error) -> String {
    std::iter::successors(Some(e), |e| e.source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

/// Send `req` within `timeout` and return the response with every secret
/// value redacted.
///
/// # Errors
///
/// Unavailable for transport failures (redacted), a limit error for bodies
/// over 16 MiB.
pub(crate) async fn send(
    client: &reqwest::Client,
    req: Prepared,
    timeout: Duration,
    secrets: &Secrets,
) -> Result<Response, HostError> {
    let network = |e: reqwest::Error| HostError::unavailable(secrets.redact(&error_chain(&e)));
    let mut builder = client.request(req.method, &req.url).timeout(timeout);
    for (name, value) in req.headers {
        builder = builder.header(name, value);
    }
    if let Some(body) = req.body {
        builder = builder.body(body);
    }
    let mut response = builder.send().await.map_err(network)?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| Header {
            name: name.to_string(),
            value: secrets.redact(&String::from_utf8_lossy(value.as_bytes())),
        })
        .collect();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network)? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(HostError::limit("response larger than 16 MiB"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Response {
        status,
        headers,
        body: secrets.redact_bytes(body),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn egress() -> BTreeSet<(String, u16)> {
        BTreeSet::from([("api.example".to_owned(), 443)])
    }

    fn denied(result: Result<impl std::fmt::Debug, HostError>) -> String {
        result.expect_err("denied").reason
    }

    fn secrets() -> Secrets {
        Secrets {
            values: BTreeMap::from([("key".to_owned(), "s3cr3t-value".to_owned())]),
            granted: vec!["key".to_owned(), "missing".to_owned()],
            dir: PathBuf::from("/etc/malbox/secrets/p"),
        }
    }

    fn get(url: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Request {
        Request {
            method: "GET".to_owned(),
            url: url.to_owned(),
            headers: headers
                .iter()
                .map(|(name, value)| Header {
                    name: (*name).to_owned(),
                    value: (*value).to_owned(),
                })
                .collect(),
            body: body.map(<[u8]>::to_vec),
        }
    }

    #[test]
    fn egress_allows_only_granted_https_destinations() {
        assert_eq!(
            check_egress(&egress(), "https://api.example/x").unwrap(),
            ("api.example".to_owned(), 443)
        );
        assert_eq!(
            check_egress(&egress(), "https://API.example/x").unwrap(),
            ("api.example".to_owned(), 443)
        );
        assert_eq!(
            denied(check_egress(&egress(), "http://api.example/x")),
            "only https is allowed"
        );
        assert_eq!(
            denied(check_egress(&egress(), "https://other.example/")),
            "egress denied: other.example:443"
        );
        assert_eq!(
            denied(check_egress(&egress(), "https://api.example:8443/")),
            "egress denied: api.example:8443"
        );
        assert_eq!(
            denied(check_egress(&BTreeSet::new(), "https://api.example/")),
            "no egress granted"
        );
    }

    #[test]
    fn secrets_fill_url_and_headers_but_never_the_body() {
        let prepared = prepare(
            get(
                "https://api.example/q?k={secret.key}",
                &[("Authorization", "Bearer {secret.key}")],
                Some(b"{secret.key}"),
            ),
            &egress(),
            &secrets(),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(prepared.url, "https://api.example/q?k=s3cr3t-value");
        assert_eq!(
            prepared.headers,
            [("Authorization".to_owned(), "Bearer s3cr3t-value".to_owned())]
        );
        assert_eq!(prepared.body.as_deref(), Some(&b"{secret.key}"[..]));
    }

    #[test]
    fn unset_or_ungranted_secrets_are_denied() {
        let missing = prepare(
            get("https://api.example/", &[("X", "{secret.missing}")], None),
            &egress(),
            &secrets(),
            &BTreeMap::new(),
        );
        assert_eq!(
            missing.expect_err("denied"),
            HostError::configuration(
                "secret missing is not set (expected file /etc/malbox/secrets/p/missing)"
            )
        );
        let ungranted = prepare(
            get("https://api.example/{secret.other}", &[], None),
            &egress(),
            &secrets(),
            &BTreeMap::new(),
        );
        assert_eq!(
            denied(ungranted),
            "secret other is not granted: list it in [capabilities] secrets"
        );
    }

    #[test]
    fn redirect_swaps_the_origin() {
        let prepared = prepare(
            get("https://api.example/a/b?c=d", &[], None),
            &egress(),
            &secrets(),
            &BTreeMap::from([("api.example".to_owned(), "http://127.0.0.1:9/".to_owned())]),
        )
        .unwrap();
        assert_eq!(prepared.url, "http://127.0.0.1:9/a/b?c=d");
    }

    #[test]
    fn responses_are_redacted() {
        let secrets = secrets();
        assert_eq!(
            secrets.redact_bytes(b"token=s3cr3t-value; again s3cr3t-value".to_vec()),
            b"token=[secret]; again [secret]"
        );
        assert_eq!(secrets.redact("x s3cr3t-value"), "x [secret]");
        let short = Secrets {
            values: BTreeMap::from([("k".to_owned(), "abc".to_owned())]),
            ..Secrets::default()
        };
        assert_eq!(short.redact("abc"), "abc", "short values are left alone");
    }

    #[test]
    fn host_owned_headers_are_denied() {
        for name in ["Host", "transfer-encoding", "Content-Length"] {
            let result = prepare(
                get("https://api.example/", &[(name, "x")], None),
                &egress(),
                &secrets(),
                &BTreeMap::new(),
            );
            assert_eq!(denied(result), format!("header {name} is set by the host"));
        }
    }

    #[test]
    fn host_local_addresses_are_refused() {
        for refused in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = refused.parse().expect("ip");
            assert!(is_refused_destination(ip), "{refused} allowed");
        }
        for allowed in [
            "10.0.0.1",
            "192.168.1.10",
            "93.184.215.14",
            "2606:4700::1111",
        ] {
            let ip: IpAddr = allowed.parse().expect("ip");
            assert!(!is_refused_destination(ip), "{allowed} refused");
        }
    }

    #[tokio::test]
    async fn resolver_refuses_names_of_host_local_addresses() {
        let name: Name = "localhost".parse().expect("name");
        let err = PublicResolver
            .resolve(name)
            .await
            .err()
            .expect("localhost resolved");
        assert!(
            err.to_string().contains("no address plugins may reach"),
            "{err}"
        );
    }
}
