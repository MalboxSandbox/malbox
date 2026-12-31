//! The OpenAPI 3.2 document of the HTTP API.
//!
//! Each handler module describes its operations with `#[utoipa::path]` and
//! lists them in its `ApiDoc`. [`openapi`] merges those and completes every
//! operation from the route access table: its `security` requirements and its
//! `401`/`403` responses follow from the route's [`Access`], so they cannot
//! drift from what the guard enforces. A handler documents only the `403`
//! causes it adds itself; the guard's causes are appended to them. The daemon
//! serves the document at `GET /openapi.json`. `docs/openapi.json` is
//! [`docs_openapi`], the same document with the docs site's page metadata,
//! which the tests below keep current.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use axum::http::Method;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use utoipa::openapi::extensions::Extensions;
use utoipa::openapi::path::Operation;
use utoipa::openapi::response::ResponseBuilder;
use utoipa::openapi::schema::{OneOfBuilder, Schema};
use utoipa::openapi::security::{
    ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme,
};
use utoipa::openapi::{Components, Content, OpenApiVersion, Ref, RefOr};
use utoipa::{OpenApi, PartialSchema, ToSchema};

use super::auth::routes::{Access, RouteAccess, Routes};
use super::{alerts, api_router, audit, auth, events, hunts, identify, images, indicators};
use super::{machines, marketplace};
use super::{plugins, recipes};
use super::{registrations, samples, search, tasks, transforms, users};

/// Security scheme of an API key sent as `Authorization: Bearer <token>`.
const BEARER: &str = "bearerAuth";
/// Security scheme of the browser session cookie.
const SESSION: &str = "sessionCookie";
/// Prefix of every docs page title, which reads "Malbox - <subject>".
const DOCS_TITLE_PREFIX: &str = "Malbox - ";
/// `403` cause of the same-origin check on cookie-authenticated writes, which
/// runs on every route, public ones included.
const CROSS_ORIGIN: &str = "a session-cookie request came from another origin";

/// Body of every error response except a `422` that names fields.
#[derive(ToSchema)]
#[expect(
    dead_code,
    reason = "describes the JSON built by `Error::into_response`"
)]
pub(crate) struct ErrorBody {
    /// Human-readable reason.
    error: String,
}

/// Body of a `422` response from the handler: the messages for each invalid
/// field.
#[derive(ToSchema)]
#[expect(
    dead_code,
    reason = "describes the JSON built by `Error::into_response`"
)]
pub(crate) struct ValidationErrorBody {
    /// Messages per invalid request field.
    errors: BTreeMap<String, Vec<String>>,
}

/// Body of a `422` response that is either the handler's field messages
/// ([`ValidationErrorBody`]) or, for a request body that does not deserialize
/// (a missing or wrongly typed field), a single message ([`ErrorBody`]).
pub(crate) struct UnprocessableBody;

impl PartialSchema for UnprocessableBody {
    fn schema() -> RefOr<Schema> {
        OneOfBuilder::new()
            .item(Ref::from_schema_name(ValidationErrorBody::name()))
            .item(Ref::from_schema_name(ErrorBody::name()))
            .into()
    }
}

impl ToSchema for UnprocessableBody {}

/// Document root: metadata, servers, tags, and the routes outside any module.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Malbox API",
        description = "HTTP API of the Malbox daemon. Authenticate with an API key \
            (`Authorization: Bearer <token>`) or a browser session cookie."
    ),
    servers((url = "http://localhost:8080", description = "Local Malbox daemon (default `[http]` host and port)")),
    paths(super::health, get_openapi),
    components(schemas(ErrorBody, ValidationErrorBody, UnprocessableBody)),
    tags(
        (name = "system", description = "Daemon health and this API description."),
        (name = "auth", description = "Sign in, inspect the current credential, sign out, and change your password."),
        (name = "api-keys", description = "Your API keys. Browser session only."),
        (name = "sessions", description = "Your browser sessions. Browser session only."),
        (name = "users", description = "User administration."),
        (name = "roles", description = "Built-in roles and their permissions."),
        (name = "registrations", description = "Account requests and their approval."),
        (name = "audit", description = "Security audit log."),
        (name = "tasks", description = "Submit, list, inspect, share and cancel analysis tasks."),
        (name = "artifacts", description = "A task's artifact tree: download, reprioritise, cancel, rescan and promote artifacts."),
        (name = "jobs", description = "A task's plugin jobs."),
        (name = "reports", description = "Task reports and single plugin reports."),
        (name = "samples", description = "Samples and their reports across visible tasks."),
        (name = "events", description = "Live server-sent events of task progress."),
        (name = "search", description = "Search, facets and histograms over analysis results."),
        (name = "indicators", description = "Indicators of compromise, what the indicator connectors answered about them, where they were seen, and manual lookups."),
        (name = "hunts", description = "Saved YARA rules, their runs over stored files, and their matches."),
        (name = "alerts", description = "Your inbox of livehunt matches."),
        (name = "machines", description = "Analysis machines and their provisioning."),
        (name = "snapshots", description = "Machine snapshots."),
        (name = "images", description = "Machine images."),
        (name = "plugins", description = "Installed and available plugins."),
        (name = "marketplace", description = "Plugin registries, and installing, updating and removing plugins."),
        (name = "recipes", description = "Recipes: saved chains of transform steps."),
        (name = "transforms", description = "Custom transforms that recipe steps can use."),
        (name = "identify", description = "File identification sources and configuration."),
    )
)]
struct RootDoc;

pub(crate) fn routes() -> Routes {
    Routes::new().get("/openapi.json", Access::Public, get_openapi)
}

/// OpenAPI document
///
/// Returns the OpenAPI 3.2 document of this API, the description that this
/// reference is generated from. Use it to generate a client or to import the
/// API into a tool. Needs no credentials.
#[utoipa::path(
    get,
    path = "/openapi.json",
    tag = "system",
    operation_id = "get_openapi",
    responses((status = 200, description = "The OpenAPI 3.2 document.", body = Object, content_type = "application/json"))
)]
async fn get_openapi() -> Response {
    // Built once: the document only changes with the binary.
    static DOCUMENT: LazyLock<String> = LazyLock::new(|| {
        openapi()
            .to_json()
            .expect("the OpenAPI document serializes to JSON")
    });
    ([(CONTENT_TYPE, "application/json")], DOCUMENT.as_str()).into_response()
}

/// The OpenAPI 3.2 document of every route the daemon serves.
///
/// Operations come from the handlers' `#[utoipa::path]` attributes; security
/// requirements and the `401`/`403` responses come from each route's access
/// level, so they match what the request guard enforces.
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut doc = RootDoc::openapi()
        .merge_from(auth::ApiDoc::openapi())
        .merge_from(users::ApiDoc::openapi())
        .merge_from(registrations::ApiDoc::openapi())
        .merge_from(audit::ApiDoc::openapi())
        .merge_from(tasks::ApiDoc::openapi())
        .merge_from(samples::ApiDoc::openapi())
        .merge_from(events::ApiDoc::openapi())
        .merge_from(search::ApiDoc::openapi())
        .merge_from(indicators::ApiDoc::openapi())
        .merge_from(hunts::ApiDoc::openapi())
        .merge_from(alerts::ApiDoc::openapi())
        .merge_from(machines::ApiDoc::openapi())
        .merge_from(images::ApiDoc::openapi())
        .merge_from(plugins::ApiDoc::openapi())
        .merge_from(marketplace::ApiDoc::openapi())
        .merge_from(recipes::ApiDoc::openapi())
        .merge_from(transforms::ApiDoc::openapi())
        .merge_from(identify::ApiDoc::openapi());
    doc.openapi = OpenApiVersion::Version32;
    add_security_schemes(doc.components.get_or_insert_with(Components::default));
    // The upload limit shapes body layers only, not the access table.
    for route in api_router(0).table() {
        if let Some(op) = operation_mut(&mut doc, route) {
            apply_access(op, route);
        }
    }
    doc
}

/// [`openapi`] as committed in `docs/openapi.json`, from which the docs site
/// builds the endpoint pages.
///
/// Each operation carries Mintlify page metadata (`x-mint.metadata`): its
/// `og:title`, which Mintlify also uses as the browser and search result
/// title, reads "Malbox - <summary>" like every other docs page, while the
/// page heading stays the summary.
pub fn docs_openapi() -> utoipa::openapi::OpenApi {
    let mut doc = openapi();
    for item in doc.paths.paths.values_mut() {
        let ops = [
            &mut item.get,
            &mut item.post,
            &mut item.put,
            &mut item.patch,
            &mut item.delete,
        ];
        for op in ops.into_iter().flatten() {
            let Some(summary) = op.summary.as_deref() else {
                continue;
            };
            let metadata = serde_json::json!({
                "metadata": { "og:title": format!("{DOCS_TITLE_PREFIX}{summary}") }
            });
            op.extensions
                .get_or_insert_with(Extensions::default)
                .insert("x-mint".to_owned(), metadata);
        }
    }
    doc
}

fn add_security_schemes(components: &mut Components) {
    components.add_security_scheme(
        BEARER,
        SecurityScheme::Http(
            HttpBuilder::new()
                .scheme(HttpAuthScheme::Bearer)
                .description(Some(
                    "An API key created on the **Automation** page, sent as \
                     `Authorization: Bearer <token>`. A key holds at most its owner's \
                     permissions, optionally restricted further.",
                ))
                .build(),
        ),
    );
    components.add_security_scheme(
        SESSION,
        SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
            "malbox_session",
            "The browser session cookie set by `POST /v1/auth/login`. Named \
             `__Host-malbox_session` when `[auth] cookie_secure` is on, which it is \
             by default when `[http] tls_enabled` is set. Writes with a cookie must \
             come from the API's own origin.",
        ))),
    );
}

/// The operation serving `route`, if the document describes it.
fn operation_mut<'a>(
    doc: &'a mut utoipa::openapi::OpenApi,
    route: &RouteAccess,
) -> Option<&'a mut Operation> {
    let item = doc.paths.paths.get_mut(route.path)?;
    let slot = match route.method {
        Method::GET => &mut item.get,
        Method::POST => &mut item.post,
        Method::PUT => &mut item.put,
        Method::PATCH => &mut item.patch,
        Method::DELETE => &mut item.delete,
        _ => return None,
    };
    slot.as_mut()
}

/// Set `op`'s security requirements and default `401`/`403` responses from
/// the access level of `route`. A session cookie may send methods other than
/// GET, HEAD and OPTIONS only from the API's own origin, on every route. A
/// `401` the handler documents is kept; a `403` it documents gets the guard's
/// causes appended.
fn apply_access(op: &mut Operation, route: &RouteAccess) {
    let none = Vec::<String>::new;
    let write = !matches!(route.method, Method::GET | Method::HEAD | Method::OPTIONS);
    let mut causes = Vec::new();
    let requirements = match route.access {
        Access::Public => {
            if write {
                add_forbidden(op, &[CROSS_ORIGIN.to_owned()]);
            }
            return;
        }
        Access::Account => vec![
            SecurityRequirement::new(BEARER, none()),
            SecurityRequirement::new(SESSION, none()),
        ],
        Access::Authenticated => {
            causes.push("the account must change its password first".to_owned());
            vec![
                SecurityRequirement::new(BEARER, none()),
                SecurityRequirement::new(SESSION, none()),
            ]
        }
        Access::Session => {
            causes.push(
                "the request used an API key: this endpoint needs a browser session".to_owned(),
            );
            causes.push("the account must change its password first".to_owned());
            vec![SecurityRequirement::new(SESSION, none())]
        }
        Access::Permission(p) => {
            causes.push(format!("the credential lacks `{p}`"));
            causes.push("the account must change its password first".to_owned());
            vec![
                SecurityRequirement::new(BEARER, [p.as_str()]),
                SecurityRequirement::new(SESSION, [p.as_str()]),
            ]
        }
    };
    if write {
        causes.push(CROSS_ORIGIN.to_owned());
    }
    op.security = Some(requirements);
    op.responses
        .responses
        .entry("401".to_owned())
        .or_insert_with(|| error_response("Missing or invalid credentials.").into());
    add_forbidden(op, &causes);
}

/// Document the `403` causes the guard adds to `op`: appended to the `403`
/// the handler documents, or as the whole `403` when it documents none.
fn add_forbidden(op: &mut Operation, causes: &[String]) {
    if causes.is_empty() {
        return;
    }
    let causes = causes.join("; ");
    match op.responses.responses.get_mut("403") {
        Some(RefOr::T(documented)) => {
            documented.description =
                format!("{} Also forbidden when {causes}.", documented.description);
        }
        // A `$ref` response is shared, so it cannot take per-route causes.
        Some(RefOr::Ref(_)) => {}
        None => {
            op.responses.responses.insert(
                "403".to_owned(),
                error_response(&format!("Forbidden: {causes}.")).into(),
            );
        }
    }
}

fn error_response(description: &str) -> utoipa::openapi::Response {
    ResponseBuilder::new()
        .description(description)
        .content(
            "application/json",
            Content::new(Some(Ref::from_schema_name(ErrorBody::name()))),
        )
        .build()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use super::*;

    /// Longest operation summary. The summary is the title of the endpoint's
    /// docs page, which wraps onto a second line beyond about this length on
    /// a 1440-pixel-wide window.
    const MAX_SUMMARY_CHARS: usize = 32;

    /// `(METHOD, path)` of every operation in `doc`.
    fn operations(doc: &utoipa::openapi::OpenApi) -> Vec<(String, String, &Operation)> {
        let mut ops = Vec::new();
        for (path, item) in &doc.paths.paths {
            for (method, op) in [
                ("GET", &item.get),
                ("POST", &item.post),
                ("PUT", &item.put),
                ("PATCH", &item.patch),
                ("DELETE", &item.delete),
            ] {
                if let Some(op) = op {
                    ops.push((method.to_owned(), path.clone(), op));
                }
            }
        }
        ops
    }

    #[test]
    fn every_route_has_exactly_one_operation() {
        let doc = openapi();
        let documented: BTreeSet<(String, String)> = operations(&doc)
            .into_iter()
            .map(|(m, p, _)| (m, p))
            .collect();
        let routed: BTreeSet<(String, String)> = api_router(0)
            .table()
            .iter()
            .map(|r| (r.method.to_string(), r.path.to_owned()))
            .collect();
        let undocumented: Vec<_> = routed.difference(&documented).collect();
        let unrouted: Vec<_> = documented.difference(&routed).collect();
        assert!(
            undocumented.is_empty() && unrouted.is_empty(),
            "routes without an operation: {undocumented:?}\noperations without a route: {unrouted:?}"
        );
    }

    #[test]
    fn operations_have_unique_ids_one_declared_tag_and_a_summary() {
        let doc = openapi();
        let tags: BTreeSet<&str> = doc.tags.iter().flatten().map(|t| t.name.as_str()).collect();
        let mut ids = BTreeSet::new();
        for (method, path, op) in operations(&doc) {
            let id = op.operation_id.as_deref().unwrap_or_default();
            assert!(!id.is_empty(), "{method} {path} has no operation_id");
            assert!(ids.insert(id.to_owned()), "duplicate operation_id {id}");
            let op_tags = op.tags.as_deref().unwrap_or_default();
            assert!(
                op_tags.len() == 1 && tags.contains(op_tags[0].as_str()),
                "{method} {path} must have exactly one declared tag, has {op_tags:?}"
            );
            let summary = op.summary.as_deref().unwrap_or_default();
            assert!(
                !summary.is_empty(),
                "{method} {path} has no summary (the first line of its doc comment)"
            );
            assert!(
                summary.chars().count() <= MAX_SUMMARY_CHARS,
                "{method} {path}: summary {summary:?} is longer than {MAX_SUMMARY_CHARS} characters"
            );
        }
    }

    /// `docs/openapi.json` is the current docs document. Regenerate it from
    /// `back-end/` with
    /// `cargo run -q -p malbox-http --example openapi > ../docs/openapi.json`.
    #[test]
    fn committed_document_is_current() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../docs/openapi.json");
        let mut current = docs_openapi()
            .to_pretty_json()
            .expect("the document serializes to JSON");
        current.push('\n');
        let committed = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        assert!(
            committed == current,
            "docs/openapi.json is stale; regenerate it from back-end/ with \
             `cargo run -q -p malbox-http --example openapi > ../docs/openapi.json`"
        );
    }

    #[tokio::test]
    async fn daemon_serves_the_generated_document() {
        use http_body_util::BodyExt;

        let response = get_openapi().await;
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let served: serde_json::Value = serde_json::from_slice(&body).expect("JSON body");
        assert_eq!(
            served,
            serde_json::to_value(openapi()).expect("document as JSON")
        );
    }

    #[test]
    fn handler_403_keeps_its_cause_and_gains_the_guards() {
        let doc = openapi();
        let forbidden = |path: &str| {
            let item = &doc.paths.paths[path];
            let op = item.put.as_ref().or(item.post.as_ref()).expect("operation");
            match &op.responses.responses["403"] {
                RefOr::T(r) => r.description.clone(),
                RefOr::Ref(_) => panic!("{path}: 403 is a reference"),
            }
        };
        let recipe = forbidden("/v1/recipes/{id}");
        assert!(
            recipe.contains("`recipe:manage`")
                && recipe.contains("lacks `recipe:write`")
                && recipe.contains(CROSS_ORIGIN),
            "{recipe}"
        );
        let register = forbidden("/v1/auth/register");
        assert!(
            register.contains("allow_registration") && register.contains(CROSS_ORIGIN),
            "{register}"
        );
    }
}
