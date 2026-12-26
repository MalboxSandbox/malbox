//! The `OpenSearch` search backend: documents rendered from the base tables
//! are indexed into one index per [`SearchIndex`].

mod compile;
mod mapping;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use ::opensearch::auth::Credentials;
use ::opensearch::cert::{Certificate, CertificateValidation};
use ::opensearch::http::response::Response;
use ::opensearch::http::transport::{SingleNodeConnectionPool, TransportBuilder};
use ::opensearch::indices::{IndicesCreateParts, IndicesDeleteParts, IndicesExistsParts};
use ::opensearch::{BulkParts, OpenSearch, SearchParts};
use async_trait::async_trait;
use malbox_config::{OpenSearchConfig, SearchBackendKind};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use tracing::warn;
use url::Url;

use crate::backend::{
    BackendDetails, Batch, FacetRequest, HistogramRequest, SearchBackend, SearchRequest,
};
use crate::cursor::Cursor;
use crate::docs::render_docs;
use crate::error::SearchError;
use crate::hits::{FacetBucket, FacetResult, Histogram, HistogramBucket, Hit, SearchPage, Total};
use crate::index::SearchIndex;
use crate::query::Operator;
use compile::compile;
use mapping::index_body;

/// Bulk operations per request.
const BULK_CHUNK: usize = 1_000;
/// Encoded bytes per bulk request; a single larger operation is sent alone.
const BULK_MAX_BYTES: usize = 10 * 1024 * 1024;
/// Totals are counted exactly up to this many matches.
const TOTAL_CAP: u64 = 10_000;
/// Error bodies are cut to this many bytes in messages.
const ERROR_BODY_MAX: usize = 500;

/// Search served by an `OpenSearch` node or cluster.
pub struct OpenSearchBackend {
    client: OpenSearch,
    cfg: OpenSearchConfig,
}

impl fmt::Debug for OpenSearchBackend {
    /// Only non-secret settings: the client holds the credentials.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenSearchBackend")
            .field("url", &self.cfg.url)
            .field("index_prefix", &self.cfg.index_prefix)
            .finish_non_exhaustive()
    }
}

/// A [`SearchError::Backend`] naming `what` failed, with `e`'s cause chain
/// (e.g. `connection refused`), which the transport error alone hides.
fn backend_err(what: &str, e: impl std::error::Error) -> SearchError {
    let mut msg = format!("{what}: {e}");
    let mut source = e.source();
    while let Some(cause) = source {
        let cause_msg = cause.to_string();
        if !msg.contains(&cause_msg) {
            msg.push_str(": ");
            msg.push_str(&cause_msg);
        }
        source = cause.source();
    }
    SearchError::Backend(msg)
}

/// The most specific `reason` of an `OpenSearch` error body.
fn error_reason(body: &str) -> String {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let error = parsed.as_ref().and_then(|v| v.get("error"));
    error
        .and_then(|e| {
            e.pointer("/root_cause/0/reason")
                .or_else(|| e.get("reason"))
        })
        .and_then(Value::as_str)
        .map_or_else(
            || "the search engine rejected the query".to_owned(),
            str::to_owned,
        )
}

/// `Ok(response)` for 2xx; otherwise a [`SearchError::Backend`] naming the
/// status and (a prefix of) the error body.
async fn check(what: &str, resp: Response) -> Result<Response, SearchError> {
    let status = resp.status_code();
    if status.is_success() {
        return Ok(resp);
    }
    let mut body = resp.text().await.unwrap_or_default();
    if body.len() > ERROR_BODY_MAX {
        let mut end = ERROR_BODY_MAX;
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        body.truncate(end);
    }
    Err(SearchError::Backend(format!(
        "{what} failed: {status}: {body}"
    )))
}

async fn json_body<T: DeserializeOwned>(what: &str, resp: Response) -> Result<T, SearchError> {
    check(what, resp)
        .await?
        .json()
        .await
        .map_err(|e| backend_err(&format!("{what} response"), e))
}

#[derive(Deserialize)]
struct SearchResponse {
    hits: SearchHits,
}

#[derive(Deserialize)]
struct SearchHits {
    total: TotalHits,
    hits: Vec<RawHit>,
}

#[derive(Deserialize)]
struct TotalHits {
    value: u64,
    relation: String,
}

#[derive(Deserialize)]
struct RawHit {
    #[serde(rename = "_source")]
    source: Value,
    #[serde(default)]
    sort: Vec<Value>,
}

#[derive(Deserialize)]
struct AggResponse {
    #[serde(default)]
    aggregations: BTreeMap<String, Buckets>,
}

#[derive(Deserialize)]
struct Buckets {
    buckets: Vec<Bucket>,
}

#[derive(Deserialize)]
struct Bucket {
    key: Value,
    doc_count: u64,
}

#[derive(Deserialize)]
struct BulkResponse {
    errors: bool,
    #[serde(default)]
    items: Vec<BTreeMap<String, BulkItem>>,
}

#[derive(Deserialize)]
struct BulkItem {
    status: u16,
    #[serde(rename = "_index", default)]
    index: Option<String>,
    #[serde(rename = "_id", default)]
    id: Option<String>,
    #[serde(default)]
    error: Option<Value>,
}

/// One bulk operation, encoded as its NDJSON lines: the action line and, for
/// index operations, the document.
struct BulkOp {
    index: SearchIndex,
    id: i64,
    ndjson: String,
}

impl BulkOp {
    fn new(index: SearchIndex, name: &str, op: &str, id: i64, doc: Option<&Value>) -> Self {
        let mut ndjson = json!({ op: { "_index": name, "_id": id.to_string() } }).to_string();
        ndjson.push('\n');
        if let Some(doc) = doc {
            ndjson.push_str(&doc.to_string());
            ndjson.push('\n');
        }
        Self { index, id, ndjson }
    }
}

/// Whether `OpenSearch` accepted a bulk request's size.
enum BulkSent {
    /// The request was processed (rejected items are handled).
    Done,
    /// HTTP 413: the request body is too large.
    TooLarge,
}

/// Split `ops` into consecutive chunks of at most `max_ops` operations and
/// `max_bytes` encoded bytes; an operation larger than `max_bytes` goes alone.
fn chunk_ops(ops: &[BulkOp], max_ops: usize, max_bytes: usize) -> Vec<&[BulkOp]> {
    let mut chunks = Vec::new();
    let mut start = 0;
    let mut bytes = 0;
    for (i, op) in ops.iter().enumerate() {
        let len = op.ndjson.len();
        if i > start && (i - start == max_ops || bytes + len > max_bytes) {
            chunks.push(&ops[start..i]);
            start = i;
            bytes = 0;
        }
        bytes += len;
    }
    if start < ops.len() {
        chunks.push(&ops[start..]);
    }
    chunks
}

fn parse_hit(index: SearchIndex, source: Value) -> Result<Hit, SearchError> {
    let parsed = match index {
        SearchIndex::Samples => serde_json::from_value(source).map(Hit::Sample),
        SearchIndex::Tasks => serde_json::from_value(source).map(Hit::Task),
        SearchIndex::Results => serde_json::from_value(source).map(Hit::Result),
        SearchIndex::Indicators => serde_json::from_value(source).map(Hit::Indicator),
    };
    parsed.map_err(|e| SearchError::Internal(format!("unreadable {index} document: {e}")))
}

/// `_source` fields of a [`crate::hits::SampleHit`].
const SAMPLE_HIT_FIELDS: &[&str] = &[
    "id",
    "sha256",
    "sha1",
    "md5",
    "sha512",
    "ssdeep",
    "size",
    "magic",
    "type",
    "created",
    "verdict",
    "score",
    "task_count",
    "indicator_count",
    "plugins",
];

/// `_source` fields of a [`crate::hits::TaskHit`].
const TASK_HIT_FIELDS: &[&str] = &[
    "id",
    "status",
    "target",
    "platform",
    "owner",
    "tags",
    "created",
    "completed",
    "verdict",
    "score",
    "sha256",
    "partial",
    "error_count",
    "artifact_count",
];

/// `_source` fields of a [`crate::hits::ResultHit`].
const RESULT_HIT_FIELDS: &[&str] = &[
    "id",
    "task_id",
    "artifact_id",
    "sha256",
    "type",
    "plugin",
    "plugin_version",
    "verdict",
    "score",
    "confidence",
    "labels",
    "summary",
    "ttps",
    "source",
    "created",
    "indicator_count",
    "indicators",
];

/// `_source` fields of a [`crate::hits::IndicatorHit`].
const INDICATOR_HIT_FIELDS: &[&str] = &[
    "id",
    "kind",
    "value",
    "verdict",
    "score",
    "labels",
    "connectors",
    "sightings",
    "first_seen",
    "last_seen",
    "created",
];

/// The `_source` fields [`parse_hit`] reads for `index`: search hits fetch
/// only these, not the (large) indicator fields kept for matching.
fn hit_source_fields(index: SearchIndex) -> &'static [&'static str] {
    match index {
        SearchIndex::Samples => SAMPLE_HIT_FIELDS,
        SearchIndex::Tasks => TASK_HIT_FIELDS,
        SearchIndex::Results => RESULT_HIT_FIELDS,
        SearchIndex::Indicators => INDICATOR_HIT_FIELDS,
    }
}

impl OpenSearchBackend {
    /// A client for the node at `cfg.url`; nothing is contacted until first use.
    ///
    /// # Errors
    ///
    /// [`SearchError::Config`] for an invalid URL, an unreadable password file
    /// or CA certificate, or a client that cannot be built.
    pub fn new(cfg: &OpenSearchConfig) -> Result<Self, SearchError> {
        let config_err = |what: &str, e: &dyn std::fmt::Display| {
            SearchError::Config(format!("search.opensearch: {what}: {e}"))
        };
        let url = Url::parse(&cfg.url).map_err(|e| config_err("invalid url", &e))?;
        let mut builder = TransportBuilder::new(SingleNodeConnectionPool::new(url))
            .disable_proxy()
            .timeout(Duration::from_secs(30));
        if let Some(user) = &cfg.username {
            let password = match &cfg.password_file {
                Some(path) => std::fs::read_to_string(path)
                    .map_err(|e| config_err(&format!("reading {}", path.display()), &e))?
                    .trim()
                    .to_owned(),
                None => String::new(),
            };
            builder = builder.auth(Credentials::Basic(user.clone(), password));
        }
        if let Some(path) = &cfg.ca_cert {
            let pem = std::fs::read(path)
                .map_err(|e| config_err(&format!("reading {}", path.display()), &e))?;
            let cert = Certificate::from_pem(&pem)
                .map_err(|e| config_err(&format!("parsing {}", path.display()), &e))?;
            builder = builder.cert_validation(CertificateValidation::Full(cert));
        }
        let transport = builder
            .build()
            .map_err(|e| config_err("building client", &e))?;
        Ok(Self {
            client: OpenSearch::new(transport),
            cfg: cfg.clone(),
        })
    }

    /// The underlying client.
    pub fn client(&self) -> &OpenSearch {
        &self.client
    }

    /// Name of the `OpenSearch` index holding `index`: `{prefix}-{index}`.
    pub fn index_name(&self, index: SearchIndex) -> String {
        format!("{}-{}", self.cfg.index_prefix, index.as_str())
    }

    async fn create_index(&self, index: SearchIndex) -> Result<(), SearchError> {
        let name = self.index_name(index);
        let resp = self
            .client
            .indices()
            .create(IndicesCreateParts::Index(&name))
            .body(index_body(index, &self.cfg))
            .send()
            .await
            .map_err(|e| backend_err(&format!("creating index {name}"), e))?;
        check(&format!("creating index {name}"), resp).await?;
        Ok(())
    }

    /// Delete every index of this backend; missing indices are ignored.
    ///
    /// # Errors
    ///
    /// [`SearchError::Backend`] when a delete fails.
    pub async fn delete_indices(&self) -> Result<(), SearchError> {
        for index in SearchIndex::ALL {
            let name = self.index_name(index);
            let resp = self
                .client
                .indices()
                .delete(IndicesDeleteParts::Index(&[&name]))
                .send()
                .await
                .map_err(|e| backend_err(&format!("deleting index {name}"), e))?;
            if resp.status_code().as_u16() != 404 {
                check(&format!("deleting index {name}"), resp).await?;
            }
        }
        Ok(())
    }

    /// Bulk operations for one index of `batch`. Drains are serialized and
    /// render the latest committed state, so the last write wins.
    async fn bulk_ops(
        &self,
        conn: &mut PgConnection,
        index: SearchIndex,
        batch: &Batch,
    ) -> Result<Vec<BulkOp>, SearchError> {
        let name = self.index_name(index);
        let mut ops = Vec::new();
        let upserts = batch.upserts.get(&index).map_or(&[][..], Vec::as_slice);
        if !upserts.is_empty() {
            let docs: BTreeMap<i64, Value> = render_docs(conn, index, upserts)
                .await?
                .into_iter()
                .collect();
            for &id in upserts {
                // Rows gone since the change was queued become deletes.
                ops.push(match docs.get(&id) {
                    Some(doc) => BulkOp::new(index, &name, "index", id, Some(doc)),
                    None => BulkOp::new(index, &name, "delete", id, None),
                });
            }
        }
        for &id in batch.deletes.get(&index).into_iter().flatten() {
            ops.push(BulkOp::new(index, &name, "delete", id, None));
        }
        Ok(ops)
    }

    /// Send `ops` in size-capped chunks. A chunk rejected as too large is
    /// split in half and retried; a single operation still too large is skipped.
    async fn send_ops(&self, ops: &[BulkOp]) -> Result<(), SearchError> {
        let mut pending = chunk_ops(ops, BULK_CHUNK, BULK_MAX_BYTES);
        pending.reverse();
        while let Some(chunk) = pending.pop() {
            if matches!(self.send_bulk(chunk).await?, BulkSent::Done) {
                continue;
            }
            if let [op] = chunk {
                warn!(
                    index = %op.index,
                    id = op.id,
                    bytes = op.ndjson.len(),
                    "search: OpenSearch rejected a document as too large; skipped"
                );
            } else {
                let (first, second) = chunk.split_at(chunk.len() / 2);
                pending.push(second);
                pending.push(first);
            }
        }
        Ok(())
    }

    async fn send_bulk(&self, ops: &[BulkOp]) -> Result<BulkSent, SearchError> {
        let lines: Vec<&str> = ops.iter().map(|op| op.ndjson.as_str()).collect();
        let resp = self
            .client
            .bulk(BulkParts::None)
            .body(lines)
            .send()
            .await
            .map_err(|e| backend_err("bulk request failed", e))?;
        let status = resp.status_code();
        if status.as_u16() == 413 {
            return Ok(BulkSent::TooLarge);
        }
        if !status.is_success() {
            return Err(SearchError::Backend(format!(
                "bulk request failed: {status}"
            )));
        }
        let body: BulkResponse = resp
            .json()
            .await
            .map_err(|e| backend_err("bulk response", e))?;
        if !body.errors {
            return Ok(BulkSent::Done);
        }
        for item in body.items {
            for (op, result) in item {
                let ignorable = op == "delete" && result.status == 404;
                if (200..300).contains(&result.status) || ignorable {
                    continue;
                }
                let reason = result
                    .error
                    .as_ref()
                    .and_then(|e| e.get("reason").or_else(|| e.get("type")))
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("status {}", result.status), str::to_owned);
                if result.status == 400 {
                    // The document itself is rejected (mapping or parse error):
                    // retrying cannot help, so skip it instead of wedging the queue.
                    warn!(
                        index = result.index.as_deref().unwrap_or_default(),
                        id = result.id.as_deref().unwrap_or_default(),
                        reason,
                        "search: OpenSearch rejected a document; skipped"
                    );
                    continue;
                }
                return Err(SearchError::Backend(format!("bulk item failed: {reason}")));
            }
        }
        Ok(BulkSent::Done)
    }

    async fn post_search<T: DeserializeOwned>(
        &self,
        index: SearchIndex,
        body: Value,
    ) -> Result<T, SearchError> {
        let name = self.index_name(index);
        let resp = self
            .client
            .search(SearchParts::Index(&[&name]))
            .body(body)
            .send()
            .await
            .map_err(|e| backend_err(&format!("searching {name}"), e))?;
        let status = resp.status_code().as_u16();
        // A request error is the query's fault; availability, auth and missing
        // indices stay backend errors.
        if (400..500).contains(&status) && !matches!(status, 401 | 403 | 404 | 408 | 429) {
            let body = resp.text().await.unwrap_or_default();
            return Err(SearchError::InvalidParam {
                param: "q",
                message: error_reason(&body),
            });
        }
        json_body(&format!("searching {name}"), resp).await
    }
}

#[async_trait]
impl SearchBackend for OpenSearchBackend {
    fn kind(&self) -> SearchBackendKind {
        SearchBackendKind::Opensearch
    }

    fn supports(&self, _op: Operator) -> bool {
        true
    }

    async fn ensure_ready(&self) -> Result<bool, SearchError> {
        let mut created = false;
        for index in SearchIndex::ALL {
            let name = self.index_name(index);
            let resp = self
                .client
                .indices()
                .exists(IndicesExistsParts::Index(&[&name]))
                .send()
                .await
                .map_err(|e| backend_err(&format!("checking index {name}"), e))?;
            if resp.status_code().as_u16() == 404 {
                self.create_index(index).await?;
                created = true;
            } else {
                check(&format!("checking index {name}"), resp).await?;
            }
        }
        Ok(created)
    }

    async fn reset(&self) -> Result<(), SearchError> {
        self.delete_indices().await?;
        for index in SearchIndex::ALL {
            self.create_index(index).await?;
        }
        Ok(())
    }

    async fn apply(&self, conn: &mut PgConnection, batch: &Batch) -> Result<(), SearchError> {
        let indices: BTreeSet<SearchIndex> = batch
            .upserts
            .keys()
            .chain(batch.deletes.keys())
            .copied()
            .collect();
        let mut ops = Vec::new();
        for index in indices {
            ops.extend(self.bulk_ops(conn, index, batch).await?);
        }
        self.send_ops(&ops).await
    }

    async fn search(&self, req: &SearchRequest) -> Result<SearchPage, SearchError> {
        let limit = usize::try_from(req.limit).unwrap_or(usize::MAX);
        let mut body = json!({
            "query": compile(&req.query)?,
            "size": req.limit.saturating_add(1),
            "sort": [{ "created": "desc" }, { "id": "desc" }],
            "track_total_hits": TOTAL_CAP,
            "_source": { "includes": hit_source_fields(req.index) },
        });
        if let (Some(after), Value::Object(map)) = (req.after, &mut body) {
            map.insert(
                "search_after".into(),
                json!([after.created_ns()?, after.id]),
            );
        }
        let resp: SearchResponse = self.post_search(req.index, body).await?;
        let mut raw = resp.hits.hits;
        let has_more = raw.len() > limit;
        raw.truncate(limit);
        let next_cursor = if has_more {
            raw.last()
                .map(|hit| {
                    let sort_value = |i: usize| hit.sort.get(i).and_then(Value::as_i64);
                    match (sort_value(0), sort_value(1)) {
                        (Some(created_ns), Some(id)) => Ok(Cursor {
                            created_us: created_ns / 1000,
                            id,
                        }
                        .encode()),
                        _ => Err(SearchError::Internal(
                            "search hit without sort values".into(),
                        )),
                    }
                })
                .transpose()?
        } else {
            None
        };
        let items = raw
            .into_iter()
            .map(|hit| parse_hit(req.index, hit.source))
            .collect::<Result<Vec<_>, _>>()?;
        let total = Total {
            value: resp.hits.total.value,
            relation: if resp.hits.total.relation == "eq" {
                "eq"
            } else {
                "gte"
            },
        };
        Ok(SearchPage {
            items,
            next_cursor,
            has_more,
            total,
        })
    }

    async fn facets(&self, req: &FacetRequest) -> Result<FacetResult, SearchError> {
        // Aggregations are named by position: field names contain dots.
        let aggs: Map<String, Value> = req
            .fields
            .iter()
            .enumerate()
            .map(|(i, f)| {
                (
                    format!("f{i}"),
                    json!({ "terms": { "field": f.os_path, "size": req.size } }),
                )
            })
            .collect();
        let body = json!({ "size": 0, "query": compile(&req.query)?, "aggs": aggs });
        let mut resp: AggResponse = self.post_search(req.index, body).await?;
        let mut facets = BTreeMap::new();
        for (i, field) in req.fields.iter().enumerate() {
            let buckets = resp
                .aggregations
                .remove(&format!("f{i}"))
                .map_or_default(|b| b.buckets);
            facets.insert(
                field.name.to_string(),
                buckets
                    .into_iter()
                    .map(|b| FacetBucket {
                        value: match b.key {
                            Value::String(s) => s,
                            other => other.to_string(),
                        },
                        count: b.doc_count,
                    })
                    .collect(),
            );
        }
        Ok(FacetResult {
            facets,
            window_days: None,
        })
    }

    async fn histogram(&self, req: &HistogramRequest) -> Result<Histogram, SearchError> {
        let body = json!({
            "size": 0,
            "query": compile(&req.query)?,
            "aggs": { "h": { "date_histogram": {
                "field": "created",
                "calendar_interval": req.interval.as_str(),
                "min_doc_count": 1,
                "time_zone": "UTC",
            } } },
        });
        let mut resp: AggResponse = self.post_search(req.index, body).await?;
        let buckets = resp
            .aggregations
            .remove("h")
            .map_or_default(|b| b.buckets)
            .into_iter()
            .map(|b| {
                let start = b
                    .key
                    .as_i64()
                    .and_then(|ms| {
                        OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok()
                    })
                    .ok_or_else(|| {
                        SearchError::Internal(format!("invalid histogram bucket key {}", b.key))
                    })?;
                Ok(HistogramBucket {
                    start,
                    count: b.doc_count,
                })
            })
            .collect::<Result<Vec<_>, SearchError>>()?;
        Ok(Histogram {
            interval: req.interval.as_str(),
            buckets,
            window_days: None,
        })
    }

    fn details(&self) -> BackendDetails {
        BackendDetails::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unreachable_backend_error_names_the_cause() {
        // Port 1 (tcpmux) is never served on a dev or CI host.
        let backend = OpenSearchBackend::new(&OpenSearchConfig {
            url: "http://127.0.0.1:1".into(),
            username: None,
            password_file: None,
            ca_cert: None,
            index_prefix: "malbox".into(),
            shards: 1,
            replicas: 0,
        })
        .unwrap();
        let err = backend.ensure_ready().await.unwrap_err().to_string();
        assert!(
            err.to_lowercase().contains("connection refused"),
            "the transport error should carry its cause: {err}"
        );
    }

    #[test]
    fn chunks_are_capped_by_ops_and_bytes() {
        let op = |id: i64, len: usize| BulkOp {
            index: SearchIndex::Results,
            id,
            ndjson: "x".repeat(len),
        };
        let ops = vec![op(1, 4), op(2, 4), op(3, 20), op(4, 4), op(5, 4), op(6, 4)];
        let ids = |chunks: Vec<&[BulkOp]>| -> Vec<Vec<i64>> {
            chunks
                .iter()
                .map(|c| c.iter().map(|o| o.id).collect())
                .collect()
        };
        // The oversized op goes alone; the byte cap splits the rest.
        assert_eq!(
            ids(chunk_ops(&ops, 10, 10)),
            vec![vec![1, 2], vec![3], vec![4, 5], vec![6]]
        );
        assert_eq!(
            ids(chunk_ops(&ops, 2, 100)),
            vec![vec![1, 2], vec![3, 4], vec![5, 6]]
        );
        assert!(chunk_ops(&[], 2, 100).is_empty());
    }

    #[test]
    fn debug_hides_credentials() {
        let backend = OpenSearchBackend::new(&OpenSearchConfig {
            url: "http://127.0.0.1:9200".into(),
            username: Some("secret-user".into()),
            password_file: None,
            ca_cert: None,
            index_prefix: "malbox".into(),
            shards: 1,
            replicas: 0,
        })
        .expect("backend");
        let debug = format!("{backend:?}");
        assert!(debug.contains("http://127.0.0.1:9200") && debug.contains("malbox"));
        assert!(!debug.contains("secret-user"), "{debug}");
    }

    #[test]
    fn source_includes_are_exactly_the_hit_fields() {
        use crate::hits::{IndicatorRef, ResultHit, SampleHit, TaskHit};
        use time::macros::datetime;

        let created = datetime!(2026-11-28 12:00 UTC);
        let sample = Hit::Sample(SampleHit {
            id: 1,
            sha256: "a".into(),
            sha1: "b".into(),
            md5: "c".into(),
            sha512: "d".into(),
            ssdeep: "3:aaX8v:aV".into(),
            size: 2,
            magic: "PE32".into(),
            kind: Some("pe".into()),
            created,
            verdict: None,
            score: Some(3),
            task_count: 4,
            indicator_count: 5,
            plugins: vec!["yara".into()],
        });
        let task = Hit::Task(TaskHit {
            id: 2,
            status: "completed".into(),
            target: "x.exe".into(),
            platform: None,
            owner: Some("me".into()),
            tags: vec!["t".into()],
            created,
            completed: Some(created),
            verdict: None,
            score: None,
            sha256: None,
            partial: false,
            error_count: 0,
            artifact_count: 1,
        });
        let result = Hit::Result(ResultHit {
            id: 3,
            task_id: 2,
            artifact_id: 4,
            sha256: "a".into(),
            kind: "pe".into(),
            plugin: "yara".into(),
            plugin_version: "1".into(),
            verdict: Some("malicious".into()),
            score: Some(90),
            confidence: None,
            labels: vec![],
            summary: Some("s".into()),
            ttps: vec!["T1055".into()],
            source: "static".into(),
            created,
            indicator_count: 1,
            indicators: vec![IndicatorRef {
                kind: "network.domain".into(),
                value: "evil.example".into(),
            }],
        });
        for (index, hit) in [
            (SearchIndex::Samples, sample),
            (SearchIndex::Tasks, task),
            (SearchIndex::Results, result),
        ] {
            let Value::Object(mut doc) = serde_json::to_value(&hit).expect("serialize") else {
                panic!("{index} hit is not an object");
            };
            let fields: BTreeSet<&str> = doc.keys().map(String::as_str).collect();
            let includes: BTreeSet<&str> = hit_source_fields(index).iter().copied().collect();
            assert_eq!(includes, fields, "{index}: includes drifted from the hit");
            // The stored document also carries matching-only fields, which
            // `_source.includes` filters out of the returned source.
            doc.insert("indicator_values".into(), json!(["evil.example"]));
            doc.insert("network.domain".into(), json!(["evil.example"]));
            doc.insert("custom_indicators".into(), json!(["tag\u{1f}x"]));
            doc.retain(|k, _| hit_source_fields(index).contains(&k.as_str()));
            assert_eq!(parse_hit(index, Value::Object(doc)).expect("parse"), hit);
        }
    }
}
