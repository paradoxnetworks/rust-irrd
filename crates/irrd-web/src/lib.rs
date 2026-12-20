//! HTTP: GraphQL, metrics, health checks, the dashboard API and the embedded dashboard.
mod api;
mod rpki_api;
pub mod prefix_lists;
mod status;
pub mod sampler;

use async_graphql::dynamic::Schema;
use async_graphql::Executor;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, FromRequest, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use irrd_metrics as m;
use irrd_mirror::Mirror;
use irrd_query::Engine;
use serde_json::json;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tower_http::compression::CompressionLayer;

#[derive(Clone, Debug)]
pub struct WebConfig {
    /// Bearer token for operator actions.
    pub admin_token: Option<String>,
    /// Permit operator actions with no token. Off by default: a reload is a costly, public-facing act.
    pub allow_unauthenticated_admin: bool,
    /// Bearer token required for /graphql, if set.
    pub graphql_token: Option<String>,
    pub graphql_playground: bool,
    pub graphql_timeout: Duration,
    pub graphql_max_request_bytes: usize,
    pub graphql_max_response_bytes: usize,
    pub history_scan_limit: usize,
    /// Longest one history query scans for; like the row limit, the answer then says it stopped early.
    pub history_scan_time: Duration,
    pub data_dir: PathBuf,
    /// WHOIS listen addresses, for the status page header.
    pub whois_listen: Vec<String>,
    /// "IRRD in <name> running version ..." on the status page's first line.
    pub status_server_name: Option<String>,
    pub branding: Branding,
    /// HTTP connections open at once; further ones are closed. Live event streams get at most half, and
    /// at most `MAX_EVENT_STREAMS`, so they cannot hold every connection.
    pub max_connections: usize,
    /// A request's headers must arrive within this, counted from when the connection starts waiting for
    /// them, and so must a GraphQL request body. Responses are not timed: streams and long answers stay.
    pub read_timeout: Duration,
    /// A client that takes not one byte of a response for this long is disconnected.
    pub write_stall: Duration,
}

/// Dashboard branding; logos are loaded at startup and served from /brand/.
#[derive(Clone, Debug, Default)]
pub struct Branding {
    pub name: Option<String>,
    pub node: Option<String>,
    pub powered_by_url: Option<String>,
    pub powered_by_name: Option<String>,
    pub powered_by_label: Option<String>,
    pub about: Option<String>,
    /// (content type, bytes)
    pub logo: Option<(&'static str, Vec<u8>)>,
    pub logo_dark: Option<(&'static str, Vec<u8>)>,
}

impl Branding {
    /// Read a logo file: SVG or PNG by extension.
    pub fn load_logo(path: &str) -> std::io::Result<(&'static str, Vec<u8>)> {
        let kind = if path.ends_with(".svg") { "image/svg+xml" } else { "image/png" };
        Ok((kind, std::fs::read(path)?))
    }
}

impl Default for WebConfig {
    fn default() -> Self {
        WebConfig {
            admin_token: None,
            allow_unauthenticated_admin: false,
            graphql_token: None,
            graphql_playground: true,
            graphql_timeout: Duration::from_secs(60),
            graphql_max_request_bytes: 1 << 20,
            graphql_max_response_bytes: 256 << 20,
            history_scan_limit: 500_000,
            history_scan_time: Duration::from_secs(2),
            data_dir: PathBuf::new(),
            whois_listen: vec![],
            status_server_name: None,
            branding: Branding::default(),
            max_connections: 10_000,
            read_timeout: Duration::from_secs(30),
            write_stall: Duration::from_secs(120),
        }
    }
}

/// The schemas a GraphQL request can run on: `data`, with the configured limits, and `introspection`, the same
/// schema with room for introspection queries (GraphiQL's nests 15 deep). Only requests that select nothing but
/// `__schema`, `__type` and `__typename` go to `introspection`: they read the fixed schema, never data.
pub struct GraphqlSchemas {
    pub data: Schema,
    pub introspection: Schema,
}

/// True when every operation's root selections are `__schema`, `__type` or `__typename` fields. A fragment at
/// the root does not count: it could select anything.
pub fn introspection_only(doc: &async_graphql::parser::types::ExecutableDocument) -> bool {
    use async_graphql::parser::types::Selection;
    doc.operations.iter().all(|(_, op)| {
        op.node.selection_set.node.items.iter().all(|s| match &s.node {
            Selection::Field(f) => matches!(f.node.name.node.as_str(), "__schema" | "__type" | "__typename"),
            _ => false,
        })
    })
}

/// The introspection fields that return lists: each one on a path multiplies what the fields under it return
/// (`interfaces { possibleTypes { .. } }` by the number of object classes), on either schema. No data field
/// has one of these names.
const INTROSPECTION_LISTS: [&str; 8] = ["types", "directives", "fields", "inputFields", "interfaces", "possibleTypes", "enumValues", "args"];
/// How many of them one path of a query may nest: what the standard introspection query (graphql-js's, sent by
/// GraphiQL, Apollo and graphql-codegen) needs for `types { fields { args } }`.
const MAX_INTROSPECTION_LISTS: usize = 3;
/// Fields a request may select below them, over all its operations. Each is answered once per element of the
/// lists above it, some 10 kB of response at worst; the standard query selects about 210.
const MAX_INTROSPECTION_LIST_FIELDS: usize = 1000;
/// Fragments spreading fragments are followed this far; a longer chain counts as too deep.
const MAX_FRAGMENT_CHAIN: usize = 32;

/// What a document asks of introspection, fragments followed and counted wherever they are spread.
#[derive(Clone, Copy, Default)]
pub struct IntrospectionCost {
    /// The most introspection list fields on one path: the response grows with a power of it.
    pub lists: usize,
    /// Field selections below an introspection list.
    pub fields: usize,
    /// All field selections.
    all: usize,
}

/// Introspection is resolved in one go, so neither the time limit nor the response limit can stop it once it
/// runs: what it will cost is bounded here, before.
pub fn introspection_cost(doc: &async_graphql::parser::types::ExecutableDocument) -> IntrospectionCost {
    use async_graphql::parser::types::{ExecutableDocument, Selection, SelectionSet};
    type Fragments<'a> = std::collections::HashMap<&'a str, IntrospectionCost>;
    fn cost<'a>(doc: &'a ExecutableDocument, set: &'a SelectionSet, fragments: &mut Fragments<'a>, chain: usize) -> IntrospectionCost {
        let mut total = IntrospectionCost::default();
        for s in &set.items {
            let c = match &s.node {
                Selection::Field(f) => {
                    let under = cost(doc, &f.node.selection_set.node, fragments, chain);
                    let list = INTROSPECTION_LISTS.contains(&f.node.name.node.as_str());
                    IntrospectionCost { lists: under.lists.saturating_add(list.into()), fields: if list { under.all } else { under.fields }, all: under.all.saturating_add(1) }
                }
                Selection::InlineFragment(f) => cost(doc, &f.node.selection_set.node, fragments, chain),
                Selection::FragmentSpread(f) => {
                    let name = f.node.fragment_name.node.as_str();
                    match (fragments.get(name), doc.fragments.get(name)) {
                        (Some(known), _) => *known,
                        _ if chain == MAX_FRAGMENT_CHAIN => IntrospectionCost { lists: usize::MAX, ..Default::default() },
                        // Each fragment is walked once. A cycle counts nothing the second time round, and
                        // neither does an unknown fragment: async-graphql refuses both before anything runs.
                        (None, Some(def)) => {
                            fragments.insert(name, IntrospectionCost::default());
                            let c = cost(doc, &def.node.selection_set.node, fragments, chain + 1);
                            fragments.insert(name, c);
                            c
                        }
                        (None, None) => IntrospectionCost::default(),
                    }
                }
            };
            total = IntrospectionCost { lists: total.lists.max(c.lists), fields: total.fields.saturating_add(c.fields), all: total.all.saturating_add(c.all) };
        }
        total
    }
    let mut fragments = Fragments::new();
    doc.operations.iter().map(|(_, op)| cost(doc, &op.node.selection_set.node, &mut fragments, 0)).fold(IntrospectionCost::default(), |a, c| IntrospectionCost {
        lists: a.lists.max(c.lists),
        fields: a.fields.saturating_add(c.fields),
        all: a.all.saturating_add(c.all),
    })
}

pub struct AppState {
    pub engine: Arc<Engine>,
    pub mirror: Arc<Mirror>,
    pub schema: Option<GraphqlSchemas>,
    pub cfg: WebConfig,
    pub started: Instant,
    pub samples: sampler::Samples,
    /// go-irr style prefix lists; `None` when off.
    pub prefix_lists: Option<prefix_lists::PrefixLists>,
    /// Cancelled at shutdown: ends live streams, which would otherwise hold the graceful HTTP shutdown open.
    pub shutdown: tokio_util::sync::CancellationToken,
}

pub type Shared = Arc<AppState>;

#[derive(rust_embed::Embed)]
#[folder = "../../web/dist"]
struct Ui;

pub fn router(state: Shared) -> Router {
    let graphql_limit = state.cfg.graphql_max_request_bytes;
    let path_sources = prefix_lists::VENDORS.iter().fold(Router::new(), |r, &(vendor, _)| {
        r.route(&format!("/{vendor}/{{af}}/{{target}}/{{sources}}"), get(move |st, path, q| prefix_lists::handle_path_sources(st, vendor, path, q)))
    });
    Router::new()
        .route("/graphql", post(graphql_post).get(graphql_get).layer(DefaultBodyLimit::max(graphql_limit)))
        .route("/metrics", get(metrics))
        .route("/healthz", get(healthz))
        .route("/v1/status/", get(status_page))
        .route("/api/branding", get(branding))
        .route("/api/prefix-lists", get(prefix_list_info))
        .route("/arista/{af}/{target}", get(prefix_list_vendor::<0>))
        .route("/eos/{af}/{target}", get(prefix_list_vendor::<1>))
        .route("/juniper/{af}/{target}", get(prefix_list_vendor::<2>))
        .route("/bird/{af}/{target}", get(prefix_list_vendor::<3>))
        .route("/routeros6/{af}/{target}", get(prefix_list_vendor::<4>))
        .route("/routeros7/{af}/{target}", get(prefix_list_vendor::<5>))
        .route("/ios-xr/{af}/{target}", get(prefix_list_vendor::<6>))
        .route("/ext-acl/{af}/{target}", get(prefix_list_vendor::<7>))
        .route("/cisco/{af}/{target}", get(prefix_list_vendor::<8>))
        .route("/json/{af}/{target}", get(prefix_list_vendor::<9>))
        .route("/junos-prefix-list/{af}/{target}", get(prefix_list_vendor::<10>))
        .route("/junos-route-filter-list/{af}/{target}", get(prefix_list_vendor::<11>))
        .route("/nokia/{af}/{target}", get(prefix_list_vendor::<12>))
        .route("/nokia-mdcli/{af}/{target}", get(prefix_list_vendor::<13>))
        .route("/srlinux/{af}/{target}", get(prefix_list_vendor::<14>))
        .route("/huawei/{af}/{target}", get(prefix_list_vendor::<15>))
        .route("/huawei-xpl/{af}/{target}", get(prefix_list_vendor::<16>))
        .route("/openbgpd/{af}/{target}", get(prefix_list_vendor::<17>))
        .route("/openbgpd-prefix-set/{af}/{target}", get(prefix_list_vendor::<18>))
        .merge(path_sources)
        .route("/brand/{file}", get(brand_logo))
        .route("/v1/status", get(status_page))
        .route("/readyz", get(readyz))
        .nest("/api", api::routes())
        .fallback(ui)
        .layer(CompressionLayer::new())
        .with_state(state)
}

/// Live event streams open at once, when `max_connections` leaves room for that many.
pub(crate) const MAX_EVENT_STREAMS: usize = 256;

/// Fails a write the peer has taken no byte of for `stall`: a client that asks and never reads would
/// otherwise hold its connection, and its share of `max_connections`, for ever. Reads pass through.
struct WriteStall<T> {
    io: T,
    stall: Duration,
    /// Running while a write is pending.
    timer: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<T> WriteStall<T> {
    fn check(&mut self, cx: &mut std::task::Context<'_>, written: std::task::Poll<std::io::Result<usize>>) -> std::task::Poll<std::io::Result<usize>> {
        if written.is_ready() {
            self.timer = None;
            return written;
        }
        use std::future::Future;
        let stall = self.stall;
        match self.timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(stall))).as_mut().poll(cx) {
            std::task::Poll::Ready(()) => std::task::Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "client read nothing of the response"))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WriteStall<T> {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WriteStall<T> {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        let written = std::pin::Pin::new(&mut self.io).poll_write(cx, buf);
        self.check(cx, written)
    }
    fn poll_write_vectored(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, bufs: &[std::io::IoSlice<'_>]) -> std::task::Poll<std::io::Result<usize>> {
        let written = std::pin::Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.check(cx, written)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Serve the router on `listener` until `state.shutdown`; then let requests in progress finish. As
/// `axum::serve`, with the limits of `WebConfig` that it has no place for, and without protocol upgrades,
/// which no route uses.
pub async fn serve(listener: tokio::net::TcpListener, state: Shared) {
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    let app = router(state.clone());
    // HTTP/1 only, as built (axum without `http2`). Said here, so that no time is spent telling the versions
    // apart: that wait, for a connection's first bytes, has no timeout.
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new()).http1_only();
    builder.http1().timer(TokioTimer::new()).header_read_timeout(state.cfg.read_timeout);
    let mut connections = tokio::task::JoinSet::new();
    let mut refusal_logged: Option<Instant> = None;
    loop {
        let accepted = tokio::select! {
            _ = state.shutdown.cancelled() => break,
            a = listener.accept() => a,
        };
        let (stream, peer) = match accepted {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(error = %e, "http accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        while connections.try_join_next().is_some() {}
        if connections.len() >= state.cfg.max_connections {
            // One line per 10 s: a flood of connections must not become a flood of log lines.
            if refusal_logged.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
                tracing::warn!(%peer, max_connections = state.cfg.max_connections, "http connection refused: too many connections");
                refusal_logged = Some(Instant::now());
            }
            continue;
        }
        let io = TokioIo::new(WriteStall { io: stream, stall: state.cfg.write_stall, timer: None });
        let service = hyper_util::service::TowerToHyperService::new(app.clone());
        let (builder, shutdown) = (builder.clone(), state.shutdown.clone());
        connections.spawn(async move {
            let connection = builder.serve_connection(io, service);
            tokio::pin!(connection);
            tokio::select! {
                // An error here is the client's: a reset, a malformed request, a timeout.
                _ = connection.as_mut() => return,
                _ = shutdown.cancelled() => connection.as_mut().graceful_shutdown(),
            }
            let _ = connection.await;
        });
    }
    while connections.join_next().await.is_some() {}
}

/// Constant-time comparison: tokens must not leak through response timing.
pub(crate) fn token_matches(headers: &HeaderMap, expected: &str) -> bool {
    let Some(given) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")) else {
        return false;
    };
    let (a, b) = (given.as_bytes(), expected.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Parsed queries by text. Clients repeat the same query text, usually with variables; parsing is
/// about a tenth of a small query's cost. Validation still runs on every request.
static PARSED: LazyLock<moka::sync::Cache<String, async_graphql::parser::types::ExecutableDocument>> = LazyLock::new(|| {
    moka::sync::Cache::builder().max_capacity(PARSED_CACHE_BYTES).weigher(|q: &String, _| q.len().try_into().unwrap_or(u32::MAX)).build()
});
/// Budget in query-text bytes. A parsed document is several times its text, so this is a few tens of MB at most.
const PARSED_CACHE_BYTES: u64 = 4 << 20;
/// Operations in one batched request. IRRd takes one per request; clients that batch send a handful.
const MAX_BATCH: usize = 32;
/// Dashboard and prefix-list queries on the blocking pool at once; the rest wait their turn.
// ponytail: a fixed share of the pool's headroom; a setting if the dashboard ever queues behind it.
pub(crate) static QUERY_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);
/// Longer queries are parsed each time: they are rare and would crowd out the rest.
const PARSED_CACHE_MAX_QUERY: usize = 16 << 10;

/// Hands each request a cached parse of its query. Queries that fail to parse are left for async-graphql
/// to parse and report, so errors are unchanged.
fn use_parsed_cache(batch: &mut async_graphql::BatchRequest) {
    for req in batch.iter_mut() {
        if let Some(doc) = PARSED.get(&req.query) {
            m::GRAPHQL_PARSE_CACHE.with_label_values(&["hit"]).inc();
            req.set_parsed_query(doc);
        } else if req.query.len() <= PARSED_CACHE_MAX_QUERY {
            m::GRAPHQL_PARSE_CACHE.with_label_values(&["miss"]).inc();
            if let Ok(doc) = async_graphql::parser::parse_query(&req.query) {
                PARSED.insert(req.query.clone(), doc.clone());
                req.set_parsed_query(doc);
            }
        }
    }
}

async fn graphql_post(State(s): State<Shared>, headers: HeaderMap, request: axum::extract::Request) -> Response {
    // The body under a deadline: one sent a byte at a time would otherwise hold its connection for ever.
    let body = match tokio::time::timeout(s.cfg.read_timeout, axum::body::Bytes::from_request(request, &())).await {
        Ok(Ok(b)) => b,
        Ok(Err(rejection)) => return rejection.into_response(),
        Err(_) => return (StatusCode::REQUEST_TIMEOUT, Json(json!({"errors": [{"message": "Request body not received in time."}]}))).into_response(),
    };
    let started = Instant::now();
    let finish = |status: &str, resp: Response| {
        m::GRAPHQL_REQUESTS.with_label_values(&[status]).inc();
        m::GRAPHQL_DURATION.observe(started.elapsed().as_secs_f64());
        resp
    };
    if let Some(t) = &s.cfg.graphql_token {
        if !token_matches(&headers, t) {
            return finish("unauthorized", (StatusCode::UNAUTHORIZED, Json(json!({"errors": [{"message": "Authentication required."}]}))).into_response());
        }
    }
    let Some(schemas) = &s.schema else {
        return finish("disabled", (StatusCode::NOT_FOUND, "GraphQL is disabled").into_response());
    };
    let batch: async_graphql::BatchRequest = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => {
            return finish("invalid", (StatusCode::BAD_REQUEST, Json(json!({"errors": [{"message": format!("Invalid request: {e}")}]}))).into_response())
        }
    };
    if matches!(&batch, async_graphql::BatchRequest::Batch(b) if b.len() > MAX_BATCH) {
        let message = format!("A batch may hold at most {MAX_BATCH} operations.");
        return finish("batch_too_large", (StatusCode::BAD_REQUEST, Json(json!({"errors": [{"message": message}]}))).into_response());
    }
    // One deadline and one share of the server for the whole request, held until its answer is built.
    let request = irrd_graphql::request_context(&s.engine);
    let mut batch = batch.data(request.clone());
    use_parsed_cache(&mut batch);
    let (mut lists, mut fields) = (0, 0usize);
    for r in batch.iter_mut() {
        let cost = r.parsed_query().map(introspection_cost).unwrap_or_default();
        (lists, fields) = (lists.max(cost.lists), fields.saturating_add(cost.fields));
    }
    if lists > MAX_INTROSPECTION_LISTS || fields > MAX_INTROSPECTION_LIST_FIELDS {
        let message = if lists > MAX_INTROSPECTION_LISTS { "Query nests introspection lists too deep." } else { "Query selects too many introspection fields." };
        return finish("introspection_limit", (StatusCode::BAD_REQUEST, Json(json!({"errors": [{"message": message}]}))).into_response());
    }
    // The introspection schema only when every request in the batch is introspection alone.
    let introspection = batch.iter_mut().all(|r| r.parsed_query().is_ok_and(introspection_only));
    let schema = if introspection { &schemas.introspection } else { &schemas.data };
    let result = tokio::time::timeout(s.cfg.graphql_timeout, schema.execute_batch(batch)).await;
    let Ok(mut resp) = result else {
        return finish("timeout", (StatusCode::GATEWAY_TIMEOUT, Json(json!({"errors": [{"message": "Query exceeded the request time limit."}]}))).into_response());
    };
    // A request stopped at a limit holds nulls where its fields were no longer resolved: the limit is its
    // answer, for every operation, as they share the budget.
    if let Some(message) = request.stopped() {
        let stop = |_| async_graphql::Response::from_errors(vec![async_graphql::ServerError::new(message, None)]);
        resp = match resp {
            async_graphql::BatchResponse::Single(r) => async_graphql::BatchResponse::Single(stop(r)),
            async_graphql::BatchResponse::Batch(v) => async_graphql::BatchResponse::Batch(v.into_iter().map(stop).collect()),
        };
    }
    let ok = resp.is_ok();
    let bytes = match serde_json::to_vec(&resp) {
        Ok(b) => b,
        Err(e) => return finish("error", (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()),
    };
    drop((resp, request));
    if bytes.len() > s.cfg.graphql_max_response_bytes {
        return finish("too_large", (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"errors": [{"message": "Query response exceeds the configured maximum size."}]}))).into_response());
    }
    finish(if ok { "ok" } else { "query_error" }, ([(header::CONTENT_TYPE, "application/json")], bytes).into_response())
}

async fn graphql_get(State(s): State<Shared>) -> Response {
    if !s.cfg.graphql_playground {
        return (StatusCode::METHOD_NOT_ALLOWED, "Use POST").into_response();
    }
    Html(async_graphql::http::GraphiQLSource::build().endpoint("/graphql").finish()).into_response()
}

async fn metrics(State(s): State<Shared>) -> Response {
    m::UPTIME.set(s.started.elapsed().as_secs_f64());
    let (hits, misses) = s.engine.cache_stats();
    m::SET_CACHE_HITS.set(hits as i64);
    m::SET_CACHE_MISSES.set(misses as i64);
    let (in_flight, refused) = s.engine.budget_stats();
    m::RESPONSE_BYTES_IN_FLIGHT.set(in_flight as i64);
    m::RESPONSE_BUDGET_REFUSALS.set(refused as i64);
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], m::render()).into_response()
}

/// go-irr's paths, one route per vendor so they can't shadow the dashboard's own pages.
async fn prefix_list_vendor<const V: usize>(
    st: State<Shared>,
    axum::extract::Path((af, target)): axum::extract::Path<(String, String)>,
    q: axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let vendor = prefix_lists::VENDORS[V].0.to_string();
    prefix_lists::handle(st, axum::extract::Path((vendor, af, target)), q).await
}

/// Whether prefix lists are on, and with what, for the dashboard's generator.
async fn prefix_list_info(State(s): State<Shared>) -> Json<serde_json::Value> {
    Json(match &s.prefix_lists {
        None => serde_json::json!({"enabled": false}),
        Some(p) => serde_json::json!({
            "enabled": true,
            "vendors": prefix_lists::VENDORS.iter().map(|(v, _)| *v).collect::<Vec<_>>(),
            "sources": p.cfg.sources,
            "allow_source_override": p.cfg.allow_source_override,
            "cache_seconds": p.cfg.cache.as_secs(),
        }),
    })
}

async fn branding(State(s): State<Shared>) -> Json<serde_json::Value> {
    let b = &s.cfg.branding;
    Json(serde_json::json!({
        "name": b.name,
        "node": b.node,
        "powered_by_url": b.powered_by_url,
        "powered_by_name": b.powered_by_name,
        "powered_by_label": b.powered_by_label,
        "about": b.about,
        "logo": b.logo.as_ref().map(|_| "/brand/logo"),
        "logo_dark": b.logo_dark.as_ref().or(b.logo.as_ref()).map(|_| if b.logo_dark.is_some() { "/brand/logo-dark" } else { "/brand/logo" }),
    }))
}

/// The configured logos, for `<img>` only: an SVG opened directly runs no script and loads nothing.
async fn brand_logo(State(s): State<Shared>, axum::extract::Path(file): axum::extract::Path<String>) -> Response {
    let b = &s.cfg.branding;
    let logo = match file.as_str() {
        "logo" => b.logo.as_ref(),
        "logo-dark" => b.logo_dark.as_ref(),
        _ => None,
    };
    match logo {
        Some((kind, bytes)) => (
            [
                (header::CONTENT_TYPE, *kind),
                (header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'"),
                (header::CACHE_CONTROL, "public, max-age=3600"),
            ],
            bytes.clone(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// IRRd's text status page.
async fn status_page(State(s): State<Shared>) -> Response {
    match status::page(s).await {
        Ok(text) => ([(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "status page failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response()
        }
    }
}

async fn healthz() -> &'static str {
    "ok\n"
}

/// 503 until every required source has data. Later upstream problems don't flip this: the data is still served.
async fn readyz(State(s): State<Shared>) -> Response {
    let mirror = s.mirror.clone();
    let r = tokio::task::spawn_blocking(move || mirror.ready()).await;
    match r {
        Ok(Ok((true, _))) => (StatusCode::OK, Json(json!({"ready": true, "waiting_for": []}))).into_response(),
        Ok(Ok((false, waiting))) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"ready": false, "waiting_for": waiting}))).into_response(),
        Ok(Err(e)) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"ready": false, "error": e.to_string()}))).into_response(),
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"ready": false, "error": e.to_string()}))).into_response(),
    }
}

async fn ui(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    // Unknown paths are client-side routes, handled by the app. Asset misses should still 404.
    let (asset, name) = match Ui::get(path) {
        Some(a) => (a, path),
        None if path.starts_with("assets/") => return StatusCode::NOT_FOUND.into_response(),
        None => match Ui::get("index.html") {
            Some(a) => (a, "index.html"),
            None => return StatusCode::NOT_FOUND.into_response(),
        },
    };
    let cache = if name.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    Response::builder()
        .header(header::CONTENT_TYPE, asset.metadata.mimetype())
        .header(header::CACHE_CONTROL, cache)
        .body(Body::from(asset.data.into_owned()))
        .expect("static headers are valid")
}

#[cfg(test)]
mod tests;
