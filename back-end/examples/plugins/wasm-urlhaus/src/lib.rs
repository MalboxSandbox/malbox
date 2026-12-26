//! Example indicator connector: looks domains, IPv4 addresses and URLs up on
//! URLhaus.
//!
//! The SDK calls [`Connector::indicator`] once per indicator the host has no
//! fresh answer for. The host stores every answer per indicator and builds
//! each task's report from the stored answers, so an indicator seen in many
//! tasks costs one request while its answer is fresh; `[connector] ttl_secs`
//! and `ttl_missing_secs` set how long that is. The API key is filled in by
//! the host (`{secret.auth_key}`).

use malbox_wasm_sdk::Failure;
use malbox_wasm_sdk::connector::{Connector, Context};
use malbox_wasm_sdk::http::Request;
use malbox_wasm_sdk::report::{Classification, Enrichment, Indicator, IndicatorKind};
use serde::Deserialize;

const API: &str = "https://urlhaus-api.abuse.ch/v1";

/// The fields of a host (`/host/`) or URL (`/url/`) answer this connector
/// uses.
#[derive(Deserialize)]
struct Answer {
    query_status: String,
    urlhaus_reference: Option<String>,
    /// Host answers: when URLhaus first saw a malicious URL on it.
    firstseen: Option<String>,
    /// URL answers: when the URL was added.
    date_added: Option<String>,
    /// Host answers: how many malicious URLs it served.
    url_count: Option<String>,
    /// URL answers: `online`, `offline` or `unknown`.
    url_status: Option<String>,
    threat: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    /// Host answers: its malicious URLs.
    #[serde(default)]
    urls: Vec<HostUrl>,
    /// URL answers: the files it served.
    #[serde(default)]
    payloads: Vec<Payload>,
}

#[derive(Deserialize)]
struct HostUrl {
    url_status: Option<String>,
    threat: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Payload {
    response_sha256: Option<String>,
    signature: Option<String>,
}

struct UrlHaus;

impl Connector for UrlHaus {
    fn indicator(_ctx: &Context, indicator: &Indicator) -> Result<Option<Enrichment>, Failure> {
        let (endpoint, field) = match indicator.kind {
            IndicatorKind::NetworkUrl => ("url", "url"),
            _ => ("host", "host"),
        };
        let answer: Answer = Request::post(&format!("{API}/{endpoint}/"))
            .header("Auth-Key", "{secret.auth_key}")
            .form(&[(field, &indicator.value)])
            .send()?
            .raise_for_status()?
            .json()?;
        match answer.query_status.as_str() {
            "ok" => Ok(Some(enrichment(answer))),
            // Unknown, or a value URLhaus does not take (a private address):
            // either way it knows nothing about it.
            "no_results" | "invalid_host" | "invalid_url" => Ok(None),
            other => Err(Failure::Failed(format!("URLhaus answered {other}"))),
        }
    }
}

/// What a known indicator's answer says. Anything URLhaus lists served
/// malware: malicious while one of its URLs is still online, suspicious
/// once all are offline.
fn enrichment(answer: Answer) -> Enrichment {
    let online = answer.url_status.as_deref() == Some("online")
        || answer
            .urls
            .iter()
            .any(|u| u.url_status.as_deref() == Some("online"));
    let classification = if online {
        Classification::Malicious
    } else {
        Classification::Suspicious
    };

    let mut labels: Vec<String> = Vec::new();
    let threats = answer
        .threat
        .iter()
        .chain(answer.urls.iter().filter_map(|u| u.threat.as_ref()));
    let tags = answer
        .tags
        .iter()
        .flatten()
        .chain(answer.urls.iter().filter_map(|u| u.tags.as_ref()).flatten());
    for label in threats.chain(tags) {
        if !labels.contains(label) {
            labels.push(label.clone());
        }
    }

    let summary = match (&answer.url_count, &answer.url_status) {
        (Some(count), _) => format!("served {count} malicious URLs"),
        (None, Some(status)) => format!("malware URL, {status}"),
        (None, None) => "listed by URLhaus".to_owned(),
    };
    let mut e = Enrichment::new()
        .verdict(classification, None)
        .summary(summary);
    for label in labels {
        e = e.label(label);
    }
    let first_seen = answer.firstseen.or(answer.date_added);
    for (key, value) in [
        ("first seen", first_seen),
        ("status", answer.url_status),
        ("reference", answer.urlhaus_reference),
    ] {
        if let Some(value) = value {
            e = e.field(key, value);
        }
    }
    for payload in answer.payloads {
        if let Some(sha256) = payload.response_sha256 {
            let mut related = Indicator::new(IndicatorKind::HashSha256, sha256);
            if let Some(family) = payload.signature {
                related = related.context(format!("payload ({family})"));
            }
            e = e.related(related);
        }
    }
    e
}

malbox_wasm_sdk::export_connector!(UrlHaus);
