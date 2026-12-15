//! JSON API behind the dashboard. Password hashes are removed from all object text returned here.
use crate::{token_matches, Shared};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::Stream;
use irrd_core::{parse_asn, ObjectClass, Prefix};
use irrd_metrics as m;
use irrd_query::{QueryError, RouteLookup};
use irrd_rpsl::{attributes, normalise, remove_auth_hashes};
use irrd_storage::{ObjectRecord, UpdateEvent};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/overview", get(overview))
        .route("/timeseries", get(timeseries))
        .route("/sources", get(sources))
        .route("/sources/{name}", get(source))
        .route("/sources/{name}/history", get(source_history))
        .route("/sources/{name}/{action}", post(source_action))
        .route("/events", get(events))
        .route("/events/stream", get(events_stream))
        .route("/events/{seq}", get(event_detail))
        .route("/search", get(search))
        .route("/object/{source}/{class}/{*pk}", get(object))
        .route("/set/{name}/members", get(set_members))
        .route("/reverse", get(reverse))
        .route("/rpki/lookup", get(crate::rpki_api::lookup))
        .route("/rpki/summary", get(crate::rpki_api::summary))
        .route("/bgp/rib", get(crate::rpki_api::bgp_rib))
        .fallback(|| async { ApiError(StatusCode::NOT_FOUND, "no such API endpoint".into()) })
}

pub(crate) struct ApiError(pub(crate) StatusCode, pub(crate) String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!(error = %e, "api error");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
}

impl From<QueryError> for ApiError {
    fn from(e: QueryError) -> Self {
        match e {
            QueryError::Internal(err) => err.into(),
            QueryError::Invalid(m) => ApiError(StatusCode::BAD_REQUEST, m),
            QueryError::Limit(m) => ApiError(StatusCode::UNPROCESSABLE_ENTITY, m),
        }
    }
}

pub(crate) async fn blocking<T: Send + 'static, E: Into<ApiError> + Send + 'static>(f: impl FnOnce() -> Result<T, E> + Send + 'static) -> Result<T, ApiError> {
    let slot = crate::QUERY_SLOTS.acquire().await;
    // The slot goes with the work: a client that disconnects ends this future, not the query.
    let f = move || {
        let _slot = slot;
        f()
    };
    match tokio::task::spawn_blocking(f).await {
        Ok(r) => r.map_err(Into::into),
        Err(e) => Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

async fn overview(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    let st = s.clone();
    let statuses = blocking(move || st.mirror.all_status()).await?;
    let mut by_class: BTreeMap<String, u64> = BTreeMap::new();
    let mut updates = 0;
    let mut states: BTreeMap<&str, u64> = BTreeMap::new();
    let (mut enabled, mut synced, mut troubled) = (0, 0, 0);
    for st in &statuses {
        for (c, n) in &st.counts {
            *by_class.entry(c.clone()).or_default() += n;
        }
        updates += st.updates_applied;
        *states.entry(st.state.name()).or_default() += 1;
        if st.enabled {
            enabled += 1;
        }
        match st.state {
            irrd_mirror::SyncState::Synchronised => synced += 1,
            irrd_mirror::SyncState::Degraded | irrd_mirror::SyncState::Offline | irrd_mirror::SyncState::CatchingUp => troubled += 1,
            _ => {}
        }
    }
    let total: u64 = by_class.values().sum();
    let last = s.samples.0.lock().back().copied();
    let (cache_hits, cache_misses) = s.engine.cache_stats();
    let ratio = if cache_hits + cache_misses > 0 { cache_hits as f64 / (cache_hits + cache_misses) as f64 } else { 0.0 };
    let mut rpki = irrd_mirror::rpki::STATUS.lock().clone();
    if let Some(r) = rpki.as_mut() {
        r.rtr_clients = m::RTR_CLIENTS.get();
        fn redact(s: &str) -> String {
            irrd_core::redact_url_credentials(s).into_owned()
        }
        r.roa_source = redact(&r.roa_source);
        r.slurm_source = r.slurm_source.as_deref().map(redact);
        r.last_error = r.last_error.as_deref().map(redact);
    }
    Ok(Json(json!({
        "rpki": rpki,
        "total_objects": total,
        "routes": by_class.get("route").copied().unwrap_or(0),
        "routes6": by_class.get("route6").copied().unwrap_or(0),
        "as_sets": by_class.get("as-set").copied().unwrap_or(0),
        "by_class": by_class,
        "sources_total": statuses.len(),
        "sources_enabled": enabled,
        "sources_synchronised": synced,
        "sources_behind_or_error": troubled,
        "states": states,
        "nrtm_updates_applied": updates,
        "whois_qps": last.map_or(0.0, |l| l.whois_qps),
        "graphql_qps": last.map_or(0.0, |l| l.graphql_qps),
        "whois_connections": m::WHOIS_CONNECTIONS.get(),
        "disk_bytes": last.map_or(0, |l| l.disk_bytes),
        "rss_bytes": m::rss_bytes(),
        "uptime_seconds": s.started.elapsed().as_secs(),
        "cache_hit_ratio": ratio,
        "version": build_version(),
        "admin_requires_token": s.cfg.admin_token.is_some(),
        "admin_enabled": s.cfg.admin_token.is_some() || s.cfg.allow_unauthenticated_admin,
        "sources": statuses.iter().map(|st| json!({
            "name": st.name, "state": st.state, "lag": st.lag, "objects": st.objects, "local_serial": st.local_serial,
            "upstream_serial": st.upstream_serial, "last_success_ms": st.last_success_ms, "last_error": st.last_error, "protocol": st.protocol,
        })).collect::<Vec<_>>(),
    })))
}

/// What the dashboard shows as the version: the commit this binary was built from, or the package version
/// when the build could not tell.
pub(crate) fn build_version() -> &'static str {
    match env!("IRRD_COMMIT") {
        "" => env!("CARGO_PKG_VERSION"),
        commit => commit,
    }
}

async fn timeseries(State(s): State<Shared>) -> Json<Value> {
    let samples: Vec<_> = s.samples.0.lock().iter().copied().collect();
    Json(json!({"interval_seconds": crate::sampler::INTERVAL.as_secs(), "samples": samples}))
}

async fn sources(State(s): State<Shared>) -> Result<Json<Value>, ApiError> {
    let st = s.clone();
    Ok(Json(blocking(move || st.mirror.all_status()?.into_iter().map(|x| with_fan_in(&st, x)).collect::<anyhow::Result<Value>>()).await?))
}

/// A source's status plus `fan_in`: its NRTMv3 journal range and the clients following it, when it keeps one.
fn with_fan_in(s: &Shared, status: irrd_mirror::SourceStatus) -> anyhow::Result<Value> {
    let mut v = json!(status);
    if status.config.keep_journal {
        let journal = s.engine.store.journal(&status.name, |_, _| None, &mut |_| {})?;
        v["fan_in"] = json!({
            "journal": journal.map(|(oldest, newest)| json!({"oldest": oldest, "newest": newest})),
            "followers": s.engine.followers(&status.name),
        });
    }
    Ok(v)
}

fn not_found(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("{what} not found"))
}

async fn source(State(s): State<Shared>, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    let h = s.mirror.source(&name).ok_or_else(|| not_found("source"))?.clone();
    let st = s.clone();
    Ok(Json(blocking(move || with_fan_in(&st, st.mirror.status(&h)?)).await?))
}

async fn source_history(State(s): State<Shared>, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    let h = s.mirror.source(&name).ok_or_else(|| not_found("source"))?;
    Ok(Json(json!(h.records())))
}

/// Operator actions and dumps: the admin token, or `allow_unauthenticated_admin`.
pub(crate) fn admin_allowed(s: &Shared, headers: &HeaderMap) -> Result<(), ApiError> {
    match &s.cfg.admin_token {
        Some(t) if token_matches(headers, t) => Ok(()),
        Some(_) => Err(ApiError(StatusCode::UNAUTHORIZED, "A valid admin token is required.".into())),
        None if s.cfg.allow_unauthenticated_admin => Ok(()),
        None => Err(ApiError(StatusCode::FORBIDDEN, "Operator actions are disabled: set web.admin_token in the configuration.".into())),
    }
}

async fn source_action(State(s): State<Shared>, Path((name, action)): Path<(String, String)>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    admin_allowed(&s, &headers)?;
    let h = s.mirror.source(&name).ok_or_else(|| not_found("source"))?.clone();
    tracing::info!(source = %name, %action, "operator action");
    let st = s.clone();
    let n = name.clone();
    match action.as_str() {
        "sync" => h.request_sync(),
        "reload" => h.request_reload(),
        "pause" => blocking(move || st.mirror.set_flags(&n, |f| f.paused = true)).await?,
        "resume" => {
            blocking(move || st.mirror.set_flags(&n, |f| f.paused = false)).await?;
            h.request_sync();
        }
        "disable" => blocking(move || st.mirror.set_flags(&n, |f| f.disabled = true)).await?,
        "enable" => {
            blocking(move || st.mirror.set_flags(&n, |f| f.disabled = false)).await?;
            h.request_sync();
        }
        other => return Err(ApiError(StatusCode::NOT_FOUND, format!("unknown action {other}"))),
    }
    Ok(Json(json!({"ok": true})))
}

// ---------- events ----------

#[derive(Deserialize, Default, Clone)]
pub struct EventFilter {
    source: Option<String>,
    class: Option<String>,
    op: Option<String>,
    status: Option<String>,
    asn: Option<String>,
    prefix: Option<String>,
    set: Option<String>,
    pk: Option<String>,
    q: Option<String>,
    since_ms: Option<u64>,
    until_ms: Option<u64>,
    before_seq: Option<u64>,
    limit: Option<usize>,
}

/// Event without object text: what lists and the live stream carry.
#[derive(Serialize)]
struct EventRow<'a> {
    seq: u64,
    ts_ms: u64,
    source: &'a str,
    serial: u64,
    op: &'a str,
    class: Option<&'a str>,
    pk: Option<&'a str>,
    origin_asn: Option<u32>,
    latency_us: u64,
    status: irrd_storage::EventStatus,
    error: Option<&'a str>,
    has_prev: bool,
}

fn row(e: &UpdateEvent) -> EventRow<'_> {
    EventRow {
        seq: e.seq,
        ts_ms: e.ts_ms,
        source: &e.source,
        serial: e.serial,
        op: &e.op,
        class: e.class.as_deref(),
        pk: e.pk.as_deref(),
        origin_asn: e.origin_asn,
        latency_us: e.latency_us,
        status: e.status,
        error: e.error.as_deref(),
        has_prev: e.prev_text.is_some(),
    }
}

/// The address part of a route-class primary key: `192.0.2.0/24AS65000` to a prefix.
fn pk_prefix(pk: &str) -> Option<Prefix> {
    Prefix::parse(pk.rsplit_once("AS").map_or(pk, |x| x.0))
}

fn matches(e: &UpdateEvent, f: &EventFilter) -> bool {
    let ci = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    let contains = |h: &str, n: &str| h.to_uppercase().contains(&n.to_uppercase());
    let pk = e.pk.as_deref().unwrap_or("");
    if f.source.as_deref().is_some_and(|s| !s.is_empty() && !s.split(',').any(|x| ci(x, &e.source))) {
        return false;
    }
    if f.class.as_deref().is_some_and(|c| !c.is_empty() && !c.split(',').any(|x| Some(x) == e.class.as_deref())) {
        return false;
    }
    if f.op.as_deref().is_some_and(|o| !o.is_empty() && !ci(o, &e.op)) {
        return false;
    }
    if let Some(st) = f.status.as_deref().filter(|s| !s.is_empty()) {
        let actual = serde_json::to_value(e.status).ok();
        if actual.as_ref().and_then(Value::as_str).is_none_or(|a| !ci(a, st)) {
            return false;
        }
    }
    if let Some(a) = f.asn.as_deref().filter(|a| !a.is_empty()) {
        let want = parse_asn(a, true).ok();
        if want.is_none() || e.origin_asn != want {
            return false;
        }
    }
    if let Some(p) = f.prefix.as_deref().filter(|p| !p.is_empty()) {
        match (Prefix::parse(p), pk_prefix(pk)) {
            (Some(want), Some(have)) if want.v6 == have.v6 => {
                let (w, h) = (want.range(), have.range());
                if !(h.first >= w.first && h.last <= w.last || w.first >= h.first && w.last <= h.last) {
                    return false;
                }
            }
            _ => {
                if !contains(pk, p) {
                    return false;
                }
            }
        }
    }
    if let Some(sn) = f.set.as_deref().filter(|s| !s.is_empty()) {
        let is_set = matches!(e.class.as_deref(), Some("as-set" | "route-set"));
        if !is_set || !contains(pk, sn) {
            return false;
        }
    }
    if f.pk.as_deref().is_some_and(|p| !p.is_empty() && !contains(pk, p)) {
        return false;
    }
    if let Some(q) = f.q.as_deref().filter(|q| !q.is_empty()) {
        let any = contains(pk, q) || contains(&e.source, q) || e.class.as_deref().is_some_and(|c| contains(c, q)) || e.error.as_deref().is_some_and(|m| contains(m, q)) || e.serial.to_string() == q;
        if !any {
            return false;
        }
    }
    f.since_ms.is_none_or(|t| e.ts_ms >= t) && f.until_ms.is_none_or(|t| e.ts_ms <= t)
}

async fn events(State(s): State<Shared>, Query(f): Query<EventFilter>) -> Result<Json<Value>, ApiError> {
    let limit = f.limit.unwrap_or(200).clamp(1, 2000);
    let (scan_limit, scan_time) = (s.cfg.history_scan_limit, s.cfg.history_scan_time);
    let st = s.clone();
    blocking(move || -> Result<_, anyhow::Error> {
        let mut rows: Vec<Value> = vec![];
        let mut last_seen = None;
        let mut scanned = 0usize;
        // A filter that matches little reads (and decodes) every row up to the limit: bound that by time too.
        let started = std::time::Instant::now();
        let mut out_of_time = false;
        st.mirror.store.history(f.before_seq, scan_limit, &mut |e| {
            scanned += 1;
            last_seen = Some(e.seq);
            if f.since_ms.is_some_and(|t| e.ts_ms < t) {
                return false; // Sequence order is time order: nothing older can match.
            }
            if matches(&e, &f) {
                rows.push(json!(row(&e)));
            }
            out_of_time = started.elapsed() > scan_time;
            rows.len() < limit && !out_of_time
        })?;
        let truncated = scanned >= scan_limit || out_of_time;
        Ok(Json(json!({"events": rows, "next_before_seq": last_seen, "scan_limit_reached": truncated})))
    })
    .await
}

fn attr_multiset(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in attributes(text).flatten() {
        m.entry(name.to_ascii_lowercase()).or_default().push(value.into_owned());
    }
    m
}

/// Per attribute, what a change removed and added.
fn changed_attributes(prev: &str, new: &str) -> Vec<Value> {
    let (a, b) = (attr_multiset(prev), attr_multiset(new));
    let mut names: Vec<&String> = a.keys().chain(b.keys()).collect();
    names.sort();
    names.dedup();
    let empty = vec![];
    names
        .into_iter()
        .filter_map(|n| {
            let (old, new) = (a.get(n).unwrap_or(&empty), b.get(n).unwrap_or(&empty));
            let removed: Vec<&String> = old.iter().filter(|v| !new.contains(v)).collect();
            let added: Vec<&String> = new.iter().filter(|v| !old.contains(v)).collect();
            (!removed.is_empty() || !added.is_empty()).then(|| json!({"attribute": n, "removed": removed, "added": added}))
        })
        .collect()
}

async fn event_detail(State(s): State<Shared>, Path(seq): Path<u64>) -> Result<Json<Value>, ApiError> {
    let st = s.clone();
    let result = blocking(move || -> Result<_, anyhow::Error> {
        let store = &st.mirror.store;
        let Some(e) = store.history_event(seq)? else { return Ok(None) };
        // A modification may arrive as DEL then ADD with separate serials: find the partner operation.
        let mut correlated = None;
        if e.pk.is_some() {
            let same = |o: &UpdateEvent| o.source == e.source && o.class == e.class && o.pk == e.pk && o.op != e.op;
            if e.op == "ADD" {
                store.history(Some(seq), 20, &mut |o| {
                    if same(&o) {
                        correlated = Some(o);
                        return false;
                    }
                    true
                })?;
            } else {
                for n in seq + 1..seq + 20 {
                    if let Some(o) = store.history_event(n)? {
                        if same(&o) {
                            correlated = Some(o);
                            break;
                        }
                    }
                }
            }
        }
        // Before/after across a correlated pair.
        let (before, after) = match (e.op.as_str(), &correlated) {
            ("DEL", Some(c)) => (e.prev_text.clone(), c.text.clone()),
            ("DEL", None) => (e.prev_text.clone(), None),
            (_, Some(c)) => (e.prev_text.clone().or_else(|| c.prev_text.clone()), e.text.clone()),
            _ => (e.prev_text.clone(), e.text.clone()),
        };
        let changed = match (&before, &after) {
            (Some(a), Some(b)) => changed_attributes(a, b),
            _ => vec![],
        };
        Ok(Some(json!({
            "event": e,
            "correlated": correlated.as_ref().map(row),
            "before": before,
            "after": after,
            "kind": match (&before, &after) { (Some(_), Some(_)) => "modify", (None, Some(_)) => "add", (Some(_), None) => "delete", _ => "none" },
            "changed_attributes": changed,
        })))
    })
    .await?;
    result.map(Json).ok_or_else(|| not_found("event"))
}

/// Live feed. Batches under load; a client that can't keep up gets a `dropped` count, the mirror never waits.
/// A stream is open until its client leaves, so their number is limited: each costs a connection, and the
/// serialising of every event.
async fn events_stream(State(s): State<Shared>) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let rx = s.mirror.events.subscribe();
    // Counted after subscribing, so that streams opened at the same moment cannot all pass.
    if s.mirror.events.receiver_count() > crate::MAX_EVENT_STREAMS.min(s.cfg.max_connections / 2) {
        return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "too many live event streams".into()));
    }
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        let mut batch: Vec<Value> = Vec::new();
        let mut dropped = 0u64;
        let first = rx.recv().await;
        match first {
            Ok(e) => batch.push(json!(row(&e))),
            Err(RecvError::Lagged(n)) => dropped += n,
            Err(RecvError::Closed) => return None,
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        while batch.len() < 500 {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Ok(e)) => batch.push(json!(row(&e))),
                Ok(Err(RecvError::Lagged(n))) => dropped += n,
                Ok(Err(RecvError::Closed)) | Err(_) => break,
            }
        }
        if dropped > 0 {
            m::EVENTS_DROPPED.inc_by(dropped);
        }
        let data = json!({"events": batch, "dropped": dropped}).to_string();
        Some((Ok(Event::default().event("updates").data(data)), rx))
    });
    let stream = futures_util::StreamExt::take_until(stream, s.shutdown.clone().cancelled_owned());
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

// ---------- explorer ----------

#[derive(Serialize)]
struct ObjectView {
    source: String,
    class: &'static str,
    pk: String,
    updated_ms: u64,
    text: String,
    /// Route objects in prefix searches only: `null` with the BGP receiver off, else what the BGP sessions
    /// carry for the object's prefix ([`crate::rpki_api::seen_in_bgp`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    bgp: Option<Value>,
}

fn view(o: ObjectRecord) -> ObjectView {
    let text = remove_auth_hashes(&o.text).into_owned();
    ObjectView { source: o.source, class: o.class.name(), pk: o.pk, updated_ms: o.updated_ms, text, bgp: None }
}

/// Fill the BGP column of the route objects shown: one exact RIB lookup each, the read lock held only for it.
fn with_bgp(s: &Shared, lists: [&mut Vec<ObjectView>; 3]) {
    let bgp = s.engine.bgp();
    let rpki = s.engine.rpki_view();
    for o in lists.into_iter().flatten().filter(|o| o.class == "route" || o.class == "route6") {
        o.bgp = Some(match (&bgp, pk_prefix(&o.pk)) {
            (None, _) => Value::Null,
            (Some(b), Some(p)) => {
                let origin = o.pk.rsplit_once("AS").and_then(|(_, a)| a.parse().ok());
                crate::rpki_api::seen_in_bgp(b, rpki.as_deref(), &p, origin)
            }
            // A key that is not `<prefix>AS<origin>` (storage never makes one): nothing to look up.
            (Some(_), None) => {
                tracing::debug!(pk = %o.pk, source = %o.source, "search: route key without a prefix, no BGP column");
                Value::Null
            }
        });
    }
}

fn views(v: Vec<ObjectRecord>, limit: usize) -> (Vec<ObjectView>, usize) {
    let total = v.len();
    (v.into_iter().take(limit).map(view).collect(), total)
}

#[derive(Deserialize)]
struct SearchQuery {
    q: String,
    sources: Option<String>,
    limit: Option<usize>,
}

fn selected(s: &Shared, sources: &Option<String>) -> Result<Vec<String>, QueryError> {
    match sources.as_deref().filter(|x| !x.is_empty()) {
        Some(list) => s.engine.resolve_sources(Some(&list.split(',').map(str::to_string).collect::<Vec<_>>())),
        None => Ok(s.engine.source_names()),
    }
}

/// Decide what the operator typed: an AS number, an address, a set name, or anything else.
/// Under one budget, as `reverse`: every match is read before `limit` applies, so the searches of a request
/// share its deadline and response limit, and count against the server-wide one.
async fn search(State(s): State<Shared>, Query(q): Query<SearchQuery>) -> Result<Json<Value>, ApiError> {
    let st = s.clone();
    blocking(move || st.engine.budget().enter(|| -> Result<_, QueryError> {
        let term = q.q.trim().to_string();
        if term.is_empty() {
            return Err(QueryError::Invalid("Empty search".into()));
        }
        let sources = selected(&st, &q.sources)?;
        let limit = q.limit.unwrap_or(200).clamp(1, 5000);
        let e = &st.engine;
        // The node answering: the BGP column is its own sites' view, as in the RPKI answers.
        let node = &st.cfg.branding.node;
        let text = |v: Vec<Prefix>| v.iter().map(Prefix::to_string).collect::<Vec<_>>();
        if let Some(asn) = term.strip_prefix(['A', 'a']).and_then(|_| parse_asn(&term, false).ok()).or_else(|| term.parse::<u32>().ok()) {
            let objects = e.text_search(&sources, &format!("AS{asn}"))?;
            let v4: Vec<Prefix> = e.routes_for_origin(&sources, asn, Some(4))?.into_iter().collect();
            let v6: Vec<Prefix> = e.routes_for_origin(&sources, asn, Some(6))?.into_iter().collect();
            let (objs, total) = views(objects, limit);
            return Ok(Json(json!({
                "kind": "asn", "query": term, "asn": asn, "node": node, "objects": objs, "objects_total": total,
                "prefixes_v4_total": v4.len(), "prefixes_v6_total": v6.len(),
                "prefixes_v4": text(v4.into_iter().take(limit).collect()), "prefixes_v6": text(v6.into_iter().take(limit).collect()),
            })));
        }
        if let Some(p) = Prefix::parse(&term) {
            let classes = [ObjectClass::Route, ObjectClass::Route6, ObjectClass::Inetnum, ObjectClass::Inet6Num];
            let (mut exact, ex_total) = views(e.route_search(&sources, p.range(), RouteLookup::Exact, Some(&classes))?, limit);
            let (mut less, less_total) = views(e.route_search(&sources, p.range(), RouteLookup::LessSpecificWithExact, Some(&classes)).map(|v| v.into_iter().filter(|o| !exact.iter().any(|x| x.pk == o.pk && x.source == o.source)).collect())?, limit);
            let (mut more, more_total) = views(e.route_search(&sources, p.range(), RouteLookup::MoreSpecificWithoutExact, Some(&[ObjectClass::Route, ObjectClass::Route6]))?, limit);
            with_bgp(&st, [&mut exact, &mut less, &mut more]);
            return Ok(Json(json!({
                "kind": "prefix", "query": term, "prefix": p.to_string(), "node": node,
                "exact": exact, "exact_total": ex_total, "less_specific": less, "less_specific_total": less_total,
                "more_specific": more, "more_specific_total": more_total,
            })));
        }
        let holders = e.sources_with_set(&sources, &term)?;
        if !holders.is_empty() {
            let direct = e.members_for_set(&sources, &term, false, 0, &[], None)?;
            let (objs, total) = views(e.text_search(&sources, &term)?, limit);
            return Ok(Json(json!({
                "kind": "set", "query": term, "name": term.to_uppercase(), "node": node, "sources_with_set": holders,
                "direct_members": *direct, "objects": objs, "objects_total": total,
            })));
        }
        let mut objects = e.text_search(&sources, &term)?;
        objects.extend(e.attr_search(&sources, "mnt-by", std::slice::from_ref(&term))?);
        objects.sort_by(|a, b| (&a.source, a.class, &a.pk).cmp(&(&b.source, b.class, &b.pk)));
        objects.dedup_by(|a, b| a.source == b.source && a.class == b.class && a.pk == b.pk);
        let (objs, total) = views(objects, limit);
        Ok(Json(json!({"kind": "objects", "query": term, "node": node, "objects": objs, "objects_total": total})))
    }))
    .await
}

async fn object(State(s): State<Shared>, Path((source, class, pk)): Path<(String, String, String)>) -> Result<Json<Value>, ApiError> {
    let st = s.clone();
    let result = blocking(move || -> Result<_, QueryError> {
        let class = ObjectClass::from_name(&class).ok_or_else(|| QueryError::Invalid(format!("Unknown object class: {class}")))?;
        // Only sources this server serves: a disabled or removed source's data may still be in storage.
        let source = source.to_uppercase();
        if !st.engine.source_names().contains(&source) {
            return Ok(None);
        }
        let r = st.engine.store.reader().map_err(QueryError::Internal)?;
        let Some(o) = r.get(&source, class, &pk).map_err(QueryError::Internal)? else { return Ok(None) };
        let attrs: Vec<Value> = attributes(&remove_auth_hashes(&o.text))
            .flatten()
            .map(|(n, v)| json!({"name": n.to_ascii_lowercase(), "value": v.as_ref(), "normalised": normalise(&v).as_ref()}))
            .collect();
        Ok(Some(json!({"object": view(o), "attributes": attrs})))
    })
    .await?;
    result.map(Json).ok_or_else(|| not_found("object"))
}

#[derive(Deserialize)]
struct MembersQuery {
    recursive: Option<bool>,
    sources: Option<String>,
    prefixes: Option<bool>,
    ip_version: Option<u8>,
    limit: Option<usize>,
}

async fn set_members(State(s): State<Shared>, Path(name): Path<String>, Query(q): Query<MembersQuery>) -> Result<Json<Value>, ApiError> {
    let st = s.clone();
    blocking(move || -> Result<_, QueryError> {
        let sources = selected(&st, &q.sources)?;
        let limit = q.limit.unwrap_or(10_000).clamp(1, 100_000);
        if q.prefixes.unwrap_or(false) {
            let p = st.engine.routes_for_as_set(&sources, &name, q.ip_version, &[])?;
            return Ok(Json(json!({"name": name.to_uppercase(), "total": p.len(), "prefixes": p.iter().take(limit).map(Prefix::to_string).collect::<Vec<_>>()})));
        }
        let m = st.engine.members_for_set(&sources, &name, q.recursive.unwrap_or(false), 0, &[], None)?;
        Ok(Json(json!({"name": name.to_uppercase(), "total": m.len(), "members": m.iter().take(limit).collect::<Vec<_>>()})))
    })
    .await
}

#[derive(Deserialize)]
struct ReverseQuery {
    attr: String,
    value: String,
    sources: Option<String>,
    limit: Option<usize>,
}

async fn reverse(State(s): State<Shared>, Query(q): Query<ReverseQuery>) -> Result<Json<Value>, ApiError> {
    let st = s.clone();
    blocking(move || st.engine.budget().enter(|| -> Result<_, QueryError> {
        let sources = selected(&st, &q.sources)?;
        let (objs, total) = views(st.engine.attr_search(&sources, &q.attr, std::slice::from_ref(&q.value))?, q.limit.unwrap_or(200).clamp(1, 5000));
        Ok(Json(json!({"objects": objs, "objects_total": total})))
    }))
    .await
}

