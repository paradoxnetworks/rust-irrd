//! The RPKI explorer's API: what the RPKI says about a prefix or an AS, what the BGP sessions carry for
//! it, and what the validator did. The `bgp` parts are `null` when the BGP receiver is off.
use crate::api::{blocking, ApiError};
use crate::Shared;
use axum::extract::{Query, State};
use axum::Json;
use irrd_bgp::rib::{Route, SessionStatus};
use irrd_bgp::wire::{AsPath, Segment};
use irrd_bgp::BgpView;
use irrd_core::rpki::{Roa, RouterKey, PSEUDO_SOURCE};
use irrd_core::rpki_view::{RovState, RpkiView};
use irrd_core::{parse_asn, ObjectClass, Prefix};
use irrd_query::{QueryError, RouteLookup};
use serde::Deserialize;
use std::sync::Arc;
use serde_json::{json, Value};

#[derive(Deserialize)]
pub(crate) struct LookupQuery {
    pub(crate) q: String,
    pub(crate) limit: Option<usize>,
    pub(crate) family: Option<String>,
    pub(crate) state: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct RibQuery {
    session: Option<String>,
}

/// `GET /api/bgp/rib?session=`: every route of one BGP session, one line each, `<prefix>\t<AS path>` with
/// the path as BIRD prints `BGP.as_path`, in prefix order (IPv4 first). Admin token only: a diagnostic, for
/// comparing this node's RIB with the collector's `birdc show route all` (`real_table_matches_bird`, see
/// docs/OPERATIONS.md). The read lock is held only to copy the routes out, in `blocking()`.
pub(crate) async fn bgp_rib(State(s): State<Shared>, Query(q): Query<RibQuery>, headers: axum::http::HeaderMap) -> Result<axum::response::Response, ApiError> {
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;
    crate::api::admin_allowed(&s, &headers)?;
    let session = q.session.filter(|n| !n.is_empty()).ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "?session= names the BGP session to dump".into()))?;
    let bgp = s.engine.bgp().ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "the BGP receiver is off ([bgp] listen)".into()))?;
    let text = blocking(move || {
        let routes = {
            let rib = bgp.read();
            if !rib.has_session(&session) {
                return Err(ApiError(StatusCode::NOT_FOUND, format!("no BGP session {session}")));
            }
            rib.session_routes(&session)
        };
        let mut out = String::with_capacity(routes.len() * 48);
        for (p, path) in routes {
            use std::fmt::Write;
            let _ = writeln!(out, "{p}\t{path}");
        }
        Ok(out)
    })
    .await?;
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response())
}

#[derive(Deserialize)]
pub(crate) struct SummaryQuery {
    limit: Option<usize>,
}

fn limit(l: Option<usize>) -> usize {
    l.unwrap_or(200).clamp(1, 5000)
}

/// An IRR scan that hit the request's time or size limits ends the IRR part early instead of failing the
/// request: a short prefix covers most of the IRR, and the RPKI part is cheap. `None` when it was cut.
fn within_limits<T>(r: Result<T, QueryError>) -> Result<Option<T>, QueryError> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(QueryError::Limit(why)) => {
            tracing::debug!(%why, "RPKI lookup: IRR part cut at the query limits");
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Routes copied out of the RIB for one answer, at most: the more-specific routes of a short prefix such as
/// `0.0.0.0/0` (the whole table) under a state filter, which needs each route's state, computed only once
/// the lock is released; or an AS's routes, which its tallies need. A scan that stops here or at the
/// request's deadline says `*_truncated: true`, and its totals count what was scanned. Unfiltered totals
/// are exact counts, made under the lock without copying.
pub(crate) const SCAN_CAP: usize = 200_000;

/// The covering ROAs an invalid route lists as the reason, at most; `conflicts_total` counts them all.
const CONFLICTS_CAP: usize = 10;

/// A lookup's `family` and `state` filters. They cut every list of routes, ROAs and prefixes in the answer
/// (a ROA has no state: only the family cuts ROAs), never the summary.
#[derive(Clone, Copy, Default)]
struct Filter {
    /// `Some(true)`: IPv6 only.
    v6: Option<bool>,
    state: Option<StateFilter>,
}

#[derive(Clone, Copy)]
enum StateFilter {
    Valid,
    Invalid,
    NotFound,
}

impl Filter {
    /// Empty is no filter; an unknown value is refused rather than ignored.
    fn parse(family: Option<&str>, state: Option<&str>) -> Result<Filter, QueryError> {
        let given = |s: Option<&str>| s.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        let v6 = match given(family).as_deref() {
            None => None,
            Some("4") => Some(false),
            Some("6") => Some(true),
            Some(f) => return Err(QueryError::Invalid(format!("family is 4 or 6, not {f}"))),
        };
        let state = match given(state).as_deref() {
            None => None,
            Some("valid") => Some(StateFilter::Valid),
            Some("invalid") => Some(StateFilter::Invalid),
            Some("not_found") => Some(StateFilter::NotFound),
            Some(s) => return Err(QueryError::Invalid(format!("state is valid, invalid or not_found, not {s}"))),
        };
        Ok(Filter { v6, state })
    }

    fn family(&self, p: &Prefix) -> bool {
        self.v6.is_none_or(|v6| v6 == p.v6)
    }

    /// `None` is unknown (no RPKI data), which no state filter keeps.
    fn state(&self, s: Option<RovState>) -> bool {
        use RovState::*;
        match self.state {
            None => true,
            Some(f) => matches!(
                (f, s),
                (StateFilter::Valid, Some(Valid)) | (StateFilter::Invalid, Some(InvalidAsn | InvalidLength)) | (StateFilter::NotFound, Some(NotFound))
            ),
        }
    }

    fn keeps(&self, p: &Prefix, s: Option<RovState>) -> bool {
        self.family(p) && self.state(s)
    }

    fn json(&self) -> Value {
        let state = self.state.map(|s| match s {
            StateFilter::Valid => "valid",
            StateFilter::Invalid => "invalid",
            StateFilter::NotFound => "not_found",
        });
        json!({"family": self.v6.map(|v6| if v6 { 6 } else { 4 }), "state": state})
    }
}

fn vrp(r: &Roa) -> Value {
    json!({"prefix": r.prefix.to_string(), "asn": r.asn, "max_length": r.max_length, "ta": r.trust_anchor, "expires": r.expires})
}

fn router_key(k: &RouterKey) -> Value {
    json!({"ski": k.ski, "pubkey": k.pubkey, "ta": k.ta, "expires": k.expires})
}

/// The RPKI state of an announcement; `None` without RPKI data.
fn rov(view: Option<&RpkiView>, p: &Prefix, origin: Option<u32>) -> Option<RovState> {
    view.map(|v| v.rov(p, origin))
}

fn state_name(s: Option<RovState>) -> &'static str {
    s.map_or("unknown", RovState::name)
}

/// The RPKI state of an announcement, or `unknown` without RPKI data.
fn rov_name(view: Option<&RpkiView>, p: &Prefix, origin: Option<u32>) -> &'static str {
    state_name(rov(view, p, origin))
}

fn is_invalid(s: Option<RovState>) -> bool {
    matches!(s, Some(RovState::InvalidAsn | RovState::InvalidLength))
}

/// For an invalid announcement of `p`, why: the ROAs covering it, none of which validates it. Cut at
/// [`CONFLICTS_CAP`], with their total. Nothing for any other state.
fn add_conflicts(o: &mut Value, view: Option<&RpkiView>, p: &Prefix, s: Option<RovState>) {
    if let (Some(v), true) = (view, is_invalid(s)) {
        let covering = v.covering(p);
        o["conflicts"] = covering.iter().take(CONFLICTS_CAP).map(|r| vrp(r)).collect();
        o["conflicts_total"] = json!(covering.len());
    }
}

/// The hops of a path, as (nearer AS, farther AS) pairs: consecutive distinct ASes of its AS_SEQUENCEs, so
/// a prepend is one hop. An AS_SET has no order, so no hop goes into, out of or across it.
fn hops(path: &AsPath) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut prev = None;
    for seg in &path.0 {
        match seg {
            Segment::Seq(ases) => {
                for &a in ases {
                    match prev {
                        Some(p) if p == a => continue,
                        Some(p) => out.push((p, a)),
                        None => {}
                    }
                    prev = Some(a);
                }
            }
            Segment::Set(_) => prev = None,
        }
    }
    out
}

/// One prefix and path, and the sessions that carry it.
struct Merged {
    prefix: Prefix,
    origin: Option<u32>,
    path: Arc<AsPath>,
    sessions: Vec<String>,
}

/// Routes merged across sessions: one row per prefix and path, its sessions by name; a prefix's rows by
/// their first session. Each RIB lookup lists a prefix's routes together, which this relies on.
fn merge(routes: Vec<Route>) -> Vec<Merged> {
    fn finish(group: &mut [Merged]) {
        for row in group.iter_mut() {
            row.sessions.sort();
        }
        group.sort_by(|a, b| a.sessions[0].cmp(&b.sessions[0]));
    }
    let mut out: Vec<Merged> = Vec::new();
    let mut start = 0;
    for r in routes {
        if out.get(start).is_some_and(|row| row.prefix != r.prefix) {
            finish(&mut out[start..]);
            start = out.len();
        }
        match out[start..].iter_mut().find(|row| row.path == r.path) {
            Some(row) => row.sessions.push(r.session),
            None => out.push(Merged { prefix: r.prefix, origin: r.origin, path: r.path, sessions: vec![r.session] }),
        }
    }
    finish(&mut out[start..]);
    out
}

/// Each row with its RPKI state, computed once per prefix and origin. Never under the RIB's lock.
/// `in_time` is asked every [`TIME_CHECK`] rows, the first included: once it says no, the rest are left
/// out and the second value is `false`.
fn with_states(rows: Vec<Merged>, view: Option<&RpkiView>, in_time: &dyn Fn() -> bool) -> (Vec<(Merged, Option<RovState>)>, bool) {
    let mut last: Option<(Prefix, Option<u32>, Option<RovState>)> = None;
    let mut out = Vec::with_capacity(rows.len());
    for (i, row) in rows.into_iter().enumerate() {
        if i % TIME_CHECK == 0 && !in_time() {
            return (out, false);
        }
        let s = match last {
            Some((p, o, s)) if p == row.prefix && o == row.origin => s,
            _ => rov(view, &row.prefix, row.origin),
        };
        last = Some((row.prefix, row.origin, s));
        out.push((row, s));
    }
    (out, true)
}

/// Rows between checks of the request's deadline while states are computed.
const TIME_CHECK: usize = 1024;

/// One BGP route row: its path as sent (an AS_SET as an array), the sessions carrying it, its RPKI state
/// (with the ROAs that make it invalid), and both directions of the ASPA check on each hop (no hops
/// without RPKI data). `relation` to the query, on prefix lookups.
fn bgp_route(row: &Merged, s: Option<RovState>, view: Option<&RpkiView>, relation: Option<&str>) -> Value {
    let path: Vec<Value> = row
        .path
        .0
        .iter()
        .flat_map(|seg| match seg {
            Segment::Seq(ases) => ases.iter().map(|&a| json!(a)).collect(),
            Segment::Set(ases) => vec![json!(ases)],
        })
        .collect();
    // Without loaded ASPAs every hop would read "no ASPA": no marks rather than wrong ones.
    let hops: Vec<Value> = view.filter(|v| v.aspa_loaded()).map_or_else(Vec::new, |v| {
        hops(&row.path)
            .into_iter()
            .map(|(a, b)| {
                let m = v.aspa_hop(a, b);
                json!({"from": a, "to": b, "a_lists_b": m.a_lists_b, "b_lists_a": m.b_lists_a})
            })
            .collect()
    });
    let mut o = json!({"prefix": row.prefix.to_string(), "origin": row.origin, "path": path, "sessions": row.sessions, "state": state_name(s), "hops": hops});
    if let Some(r) = relation {
        o["relation"] = json!(r);
    }
    add_conflicts(&mut o, view, &row.prefix, s);
    o
}

/// The rows the filter keeps, the first `limit` of them as JSON, and how many it keeps.
fn filtered(rows: &[(Merged, Option<RovState>)], filter: Filter, limit: usize, json: impl Fn(&Merged, Option<RovState>) -> Value) -> (Vec<Value>, usize) {
    let mut kept = rows.iter().filter(|(r, s)| filter.keeps(&r.prefix, *s));
    let out = kept.by_ref().take(limit).map(|(r, s)| json(r, *s)).collect::<Vec<_>>();
    let total = out.len() + kept.count();
    (out, total)
}

fn bgp_sessions(sessions: &[SessionStatus]) -> Vec<Value> {
    sessions.iter().map(|s| json!({"name": s.name, "state": s.state.name(), "prefixes": s.prefixes})).collect()
}

/// The search's BGP column for one route object of `p` from `origin`: whether that origin announces exactly
/// `p`, and every origin that does, each with the RPKI state of its announcement. One exact lookup.
pub(crate) fn seen_in_bgp(bgp: &BgpView, view: Option<&RpkiView>, p: &Prefix, origin: Option<u32>) -> Value {
    let mut origins: Vec<Option<u32>> = bgp.exact(p).into_iter().map(|r| r.origin).collect();
    origins.sort_unstable();
    origins.dedup();
    let seen = origin.is_some() && origins.contains(&origin);
    let origins: Vec<Value> = origins.into_iter().map(|o| json!({"asn": o, "state": rov_name(view, p, o)})).collect();
    json!({"seen": seen, "origins": origins})
}

/// `GET /api/rpki/lookup?q=&limit=&family=&state=`: an AS number (`AS65000`, `as65000`, `AS 65000`,
/// `65000`) or a prefix or address. IRR routes come from every source but the RPKI pseudo-source. `family`
/// (4 or 6) and `state` (`valid`, `invalid`, `not_found`) cut the lists, not the summary.
pub(crate) async fn lookup(State(s): State<Shared>, Query(q): Query<LookupQuery>) -> Result<Json<Value>, ApiError> {
    let st = s.clone();
    blocking(move || st.engine.budget().enter(|| lookup_now(&st, &q, SCAN_CAP).map(Json))).await
}

/// One lookup, with the RIB scans bounded at `scan_cap` routes ([`SCAN_CAP`] when served).
pub(crate) fn lookup_now(st: &Shared, q: &LookupQuery, scan_cap: usize) -> Result<Value, QueryError> {
    let term = q.q.trim().to_string();
    let filter = Filter::parse(q.family.as_deref(), q.state.as_deref())?;
    let ctx = Ctx {
        st,
        view: st.engine.rpki_view(),
        sources: st.engine.source_names().into_iter().filter(|s| s != PSEUDO_SOURCE).collect(),
        limit: limit(q.limit),
        filter,
        scan_cap,
    };
    let compact: String = term.split_whitespace().collect();
    if let Ok(asn) = parse_asn(&compact, true) {
        return asn_lookup(&ctx, &term, asn);
    }
    if let Some(p) = Prefix::parse(&term) {
        // A /0 covers the whole table: its IRR, ROA and BGP walks take seconds on a real node.
        if p.len == 0 {
            return Err(QueryError::Invalid(format!("{p} is the default route: it covers the whole table, so it is not looked up. Look up a longer prefix.")));
        }
        return prefix_lookup(&ctx, &term, p);
    }
    Err(QueryError::Invalid(format!("Not an AS number, address or prefix: {term}")))
}

/// What both lookups work with.
struct Ctx<'a> {
    st: &'a Shared,
    view: Option<Arc<RpkiView>>,
    sources: Vec<String>,
    limit: usize,
    filter: Filter,
    scan_cap: usize,
}

fn prefix_lookup(ctx: &Ctx, term: &str, p: Prefix) -> Result<Value, QueryError> {
    let (view, limit, filter) = (ctx.view.as_deref(), ctx.limit, ctx.filter);
    // Every ROA here is of `p`'s family: the family filter keeps all or none.
    let family = filter.family(&p);
    let (rpki, roas_covering, more_specific_roas) = match view {
        None => (Value::Null, Value::Null, Value::Null),
        Some(v) => {
            let covering = v.covering(&p);
            let (more, total) = v.more_specific(&p, limit);
            let rpki = json!({
                "covering": if family { covering.iter().take(limit).map(|r| vrp(r)).collect() } else { vec![] },
                "more_specific": if family { more.into_iter().map(vrp).collect() } else { vec![] },
                "more_specific_total": if family { total } else { 0 },
                // The ROA index counts without a scan: never cut.
                "more_specific_truncated": false,
            });
            (rpki, json!(covering.len()), json!(total))
        }
    };
    let (bgp, routes_line, more_specific_routes, default_route) = match ctx.st.engine.bgp() {
        None => (Value::Null, Value::Null, Value::Null, Value::Null),
        Some(b) => {
            // One read of the RIB for the whole answer, copied out compact; session names, merging and states
            // after the lock is released. Without a state filter only the page is copied (whole prefixes, and
            // enough routes for `limit` rows however many sessions agree), and the merged rows are counted
            // exactly in place. A state filter needs each route's state: the scan copies up to `scan_cap`.
            let (sessions, mut covering, (more, more_seen), rows_total) = {
                let rib = b.read();
                let sessions = rib.sessions();
                let want = if filter.state.is_some() { ctx.scan_cap } else { limit.saturating_mul(sessions.len().max(1)) };
                let more = rib.more_specific_scan(&p, want);
                (sessions, rib.covering(&p), more, rib.more_specific_rows(&p))
            };
            let copied_all = more.len() == more_seen;
            // The routes containing `p`: the most specific first (for an address, the route that carries it).
            // At most one per session and prefix length: no deadline.
            covering.sort_by_key(|r| std::cmp::Reverse(r.prefix.len));
            let (covering, _) = with_states(merge(covering), view, &|| true);
            let (more, in_time) = with_states(merge(more.into_routes()), view, &|| ctx.st.engine.in_time().is_ok());
            let (routes, routes_total) = filtered(&covering, filter, limit, |r, s| {
                bgp_route(r, s, view, Some(if r.prefix == p { "exact" } else { "covering" }))
            });
            let (more_routes, kept) = filtered(&more, filter, limit, |r, s| bgp_route(r, s, view, Some("more_specific")));
            // Unfiltered, or cut only by family (all or none of `p`'s more specifics): the exact count.
            let (more_total, more_truncated) = match filter.state {
                None => (if filter.family(&p) { rows_total } else { 0 }, !in_time),
                Some(_) => (kept, !copied_all || !in_time),
            };
            let bgp = json!({
                "sessions": bgp_sessions(&sessions),
                "routes": routes, "routes_total": routes_total,
                "more_specific": more_routes, "more_specific_total": more_total, "more_specific_truncated": more_truncated,
            });
            // Before any filter: the decisive line leaves a default route out, and the verdict says so.
            let default_route = covering.iter().any(|(r, _)| r.prefix.len == 0);
            (bgp, json!(decisive(&covering, &p, view)), json!(rows_total), json!(default_route))
        }
    };
    let classes = [ObjectClass::Route, ObjectClass::Route6];
    let e = &ctx.st.engine;
    // The exact routes, then the more specific ones: what was found before a limit stays.
    let mut keys = Vec::new();
    let mut truncated = false;
    for lookup in [RouteLookup::Exact, RouteLookup::MoreSpecificWithoutExact] {
        match within_limits(e.route_keys(&ctx.sources, p.range(), lookup, Some(&classes)))? {
            Some(k) => keys.extend(k),
            None => {
                truncated = true;
                break;
            }
        }
    }
    // Route keys are `<prefix>AS<origin>`; one that is not is still listed, without origin or state.
    let mut routes: Vec<(Option<Prefix>, Option<u32>, String, String)> = keys
        .into_iter()
        .map(|(source, _, pk)| {
            let parsed = pk.rsplit_once("AS");
            (parsed.and_then(|(p, _)| Prefix::parse(p)), parsed.and_then(|(_, a)| a.parse().ok()), source, pk)
        })
        .collect();
    routes.sort();
    let mut irr_total = 0;
    let mut irr = Vec::new();
    for (rp, origin, source, pk) in &routes {
        let state = view.zip(*rp).zip(*origin).map(|((v, rp), o)| v.rov(&rp, Some(o)));
        // A key that does not parse has no family or state: only no filter keeps it.
        let keep = match rp {
            Some(rp) => filter.keeps(rp, state),
            None => filter.v6.is_none() && filter.state.is_none(),
        };
        if keep {
            irr_total += 1;
            if irr.len() < limit {
                irr.push(json!({"source": source, "pk": pk, "origin": origin, "state": state.map(RovState::name)}));
            }
        }
    }
    Ok(json!({
        "kind": "prefix", "aspa_loaded": ctx.view.as_deref().map(RpkiView::aspa_loaded), "query": term, "prefix": p.to_string(), "input_was_address": !term.contains('/'),
        "node": ctx.st.cfg.branding.node, "filter": filter.json(),
        "summary": {
            "routes": routes_line, "default_route": default_route, "more_specific_routes": more_specific_routes,
            "roas_covering": roas_covering, "more_specific_roas": more_specific_roas, "irr_routes": routes.len(),
        },
        "rpki": rpki, "bgp": bgp,
        "irr": irr, "irr_total": irr_total, "irr_truncated": truncated,
    }))
}

/// The decisive line of a prefix lookup: the most specific routes carrying `p`, one per origin, each with
/// the ROA that makes it valid or the ROAs that make it invalid. A default route counts only when it is
/// what was asked. `covering` is most specific first.
fn decisive(covering: &[(Merged, Option<RovState>)], p: &Prefix, view: Option<&RpkiView>) -> Vec<Value> {
    let mut rows = covering.iter().filter(|(r, _)| r.prefix.len > 0 || p.len == 0).peekable();
    let Some(len) = rows.peek().map(|(r, _)| r.prefix.len) else { return vec![] };
    let mut lines: Vec<(Option<u32>, Value)> = Vec::new();
    for (r, s) in rows.take_while(|(r, _)| r.prefix.len == len) {
        if lines.iter().any(|(o, _)| *o == r.origin) {
            continue;
        }
        let roa = view.filter(|_| *s == Some(RovState::Valid)).and_then(|v| {
            v.covering(&r.prefix).into_iter().find(|roa| Some(roa.asn) == r.origin && roa.asn != 0 && r.prefix.len <= roa.max_length).map(vrp)
        });
        let mut line = json!({"prefix": r.prefix.to_string(), "origin": r.origin, "state": state_name(*s), "roa": roa});
        add_conflicts(&mut line, view, &r.prefix, *s);
        lines.push((r.origin, line));
    }
    lines.sort_by_key(|(o, _)| *o);
    lines.into_iter().map(|(_, l)| l).collect()
}

/// One row of an AS's prefix table.
struct PrefixRow<'a> {
    prefix: Prefix,
    /// `None` with BGP off, or when a cut scan did not show it announced: what it did not reach is unknown.
    /// For a prefix the AS does not originate itself (one of its ROAs'), whether a route it originates falls
    /// within one of those ROAs.
    announced: Option<bool>,
    sessions: Vec<String>,
    /// The AS's ROAs covering the prefix.
    roas: Vec<&'a Roa>,
    state: Option<RovState>,
}

fn asn_lookup(ctx: &Ctx, term: &str, asn: u32) -> Result<Value, QueryError> {
    let (view, limit, filter) = (ctx.view.as_deref(), ctx.limit, ctx.filter);
    let rpki = view.map(|v| {
        let customers = v.customers_of(asn);
        json!({
            "aspa": v.aspa(asn).map(|(providers, expires)| json!({"providers": providers, "expires": expires})),
            "customers": &customers[..customers.len().min(limit)],
            "customers_total": customers.len(),
            "router_keys": v.router_keys(asn).into_iter().map(router_key).collect::<Vec<_>>(),
        })
    });
    let own_roas: Vec<&Roa> = view.map_or_else(Vec::new, |v| v.by_asn(asn));
    // Every route the AS originates (the tallies need them all), up to the scan bound, copied out compact;
    // session names, merging and states after the lock is released, within the request's time.
    let bgp = ctx.st.engine.bgp().map(|b| {
        let (sessions, (routes, seen)) = {
            let rib = b.read();
            (rib.sessions(), rib.by_origin_scan(asn, ctx.scan_cap))
        };
        let copied_all = seen == routes.len();
        let (rows, in_time) = with_states(merge(routes.into_routes()), view, &|| ctx.st.engine.in_time().is_ok());
        (sessions, rows, !copied_all || !in_time)
    });
    // A cut scan saw only some of the AS's routes: a prefix it did not see may still be announced.
    let truncated = bgp.as_ref().is_some_and(|(_, _, t)| *t);
    // The state of each originated prefix, as computed for its routes.
    let states: std::collections::HashMap<Prefix, Option<RovState>> = bgp.iter().flat_map(|(_, rows, _)| rows.iter().map(|(r, s)| (r.prefix, *s))).collect();
    // The prefixes the AS originates, each with every session carrying it, in prefix order.
    let originated: Option<std::collections::BTreeMap<Prefix, Vec<String>>> = bgp.as_ref().map(|(_, rows, _)| {
        let mut m = std::collections::BTreeMap::<Prefix, Vec<String>>::new();
        for (r, _) in rows {
            m.entry(r.prefix).or_default().extend(r.sessions.iter().cloned());
        }
        for sessions in m.values_mut() {
            sessions.sort();
            sessions.dedup();
        }
        m
    });
    let announced_list: Vec<Prefix> = originated.as_ref().map_or_else(Vec::new, |m| m.keys().copied().collect());
    // Whether an originated route falls within a ROA's prefix and max length.
    let used = |roa: &Roa| {
        let (r, len) = (roa.prefix.range(), roa.prefix.len);
        let start = announced_list.partition_point(|q| (q.v6, q.net) < (roa.prefix.v6, r.first));
        announced_list[start..]
            .iter()
            .take_while(|q| q.v6 == roa.prefix.v6 && q.net <= r.last)
            .any(|q| q.len >= len && q.len <= roa.max_length && q.truncate(len) == roa.prefix)
    };
    let mut roa_used = std::collections::BTreeMap::<Prefix, bool>::new();
    let mut roas_not_announced = 0;
    for roa in &own_roas {
        let u = originated.is_some() && used(roa);
        roas_not_announced += usize::from(!u);
        *roa_used.entry(roa.prefix).or_default() |= u;
    }
    let all: std::collections::BTreeSet<Prefix> = announced_list.iter().copied().chain(roa_used.keys().copied()).collect();
    let mut rows: Vec<PrefixRow> = all
        .into_iter()
        .map(|p| {
            let sessions = originated.as_ref().and_then(|m| m.get(&p)).cloned();
            let seen = sessions.is_some() || roa_used.get(&p).copied().unwrap_or(false);
            let announced = originated.as_ref().and_then(|_| (seen || !truncated).then_some(seen));
            let roas = view.map_or_else(Vec::new, |v| v.covering(&p).into_iter().filter(|r| r.asn == asn).collect());
            PrefixRow { prefix: p, announced, sessions: sessions.unwrap_or_default(), roas, state: states.get(&p).copied().unwrap_or_else(|| rov(view, &p, Some(asn))) }
        })
        .collect();
    let without_roa = |r: &PrefixRow| r.announced == Some(true) && view.is_some() && r.roas.is_empty();
    // Problems first: invalid, announced without a ROA, a ROA not announced; then the valid ones.
    let rank = |r: &PrefixRow| {
        if is_invalid(r.state) {
            0
        } else if without_roa(r) {
            1
        } else if r.announced == Some(false) {
            2
        } else {
            3
        }
    };
    rows.sort_by_key(|r| (rank(r), r.prefix));

    // Without RPKI data no route is invalid.
    let irr = match view {
        Some(_) => within_limits(ctx.st.engine.origin_routes(&ctx.sources, asn))?,
        None => Some(vec![]),
    };
    let irr_truncated = irr.is_none();
    let mut invalid: Vec<(Prefix, String, RovState)> = match (view, irr) {
        (Some(v), Some(routes)) => routes
            .into_iter()
            .map(|(source, p)| (p, source, v.rov(&p, Some(asn))))
            .filter(|(_, _, state)| is_invalid(Some(*state)))
            .collect(),
        _ => vec![],
    };
    invalid.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let kept_invalid: Vec<&(Prefix, String, RovState)> = invalid.iter().filter(|(p, _, s)| filter.keeps(p, Some(*s))).collect();
    let irr_invalid: Vec<Value> = kept_invalid
        .iter()
        .take(limit)
        .map(|(p, source, state)| json!({"source": source, "pk": format!("{p}AS{asn}"), "prefix": p.to_string(), "origin": asn, "state": state.name()}))
        .collect();

    let has_both = view.is_some() && originated.is_some();
    let announced_summary = originated.as_ref().map(|m| {
        let mut n = [0usize; 4];
        for row in rows.iter().filter(|r| m.contains_key(&r.prefix)) {
            n[match row.state {
                Some(RovState::Valid) => 0,
                Some(RovState::InvalidAsn | RovState::InvalidLength) => 1,
                Some(RovState::NotFound) => 2,
                None => 3,
            }] += 1;
        }
        json!({"prefixes": m.len(), "valid": n[0], "invalid": n[1], "not_found": n[2], "unknown": n[3]})
    });
    let loaded = view.filter(|v| v.aspa_loaded());
    let summary = json!({
        "announced": announced_summary,
        "roas": view.map(|_| own_roas.len()),
        "roas_not_announced": (has_both && !truncated).then_some(roas_not_announced),
        "announced_without_roa": has_both.then(|| rows.iter().filter(|r| without_roa(r)).count()),
        "aspa": loaded.and_then(|v| v.aspa(asn)).map(|(providers, _)| json!({"providers": providers.len()})),
        "customers": loaded.map(|v| v.customers_of(asn).len()),
        "router_keys": loaded.map(|v| v.router_keys(asn).len()),
        "irr_invalid": invalid.len(),
        // The BGP scan stopped early: the tallies are lower bounds, and what it did not reach is unknown.
        "truncated": truncated,
    });

    let mut kept_rows = rows.iter().filter(|r| filter.keeps(&r.prefix, r.state));
    let prefixes: Vec<Value> = kept_rows
        .by_ref()
        .take(limit)
        .map(|r| {
            let mut o = json!({
                "prefix": r.prefix.to_string(), "announced": r.announced, "sessions": r.sessions,
                "roas": r.roas.iter().map(|x| vrp(x)).collect::<Vec<_>>(), "state": state_name(r.state),
            });
            add_conflicts(&mut o, view, &r.prefix, r.state);
            o
        })
        .collect();
    let prefixes_total = prefixes.len() + kept_rows.count();

    let bgp = bgp.map(|(sessions, rows, truncated)| {
        let (routes, total) = filtered(&rows, filter, limit, |r, s| bgp_route(r, s, view, None));
        json!({"sessions": bgp_sessions(&sessions), "routes": routes, "routes_total": total, "routes_truncated": truncated})
    });
    Ok(json!({
        "kind": "asn", "aspa_loaded": ctx.view.as_deref().map(RpkiView::aspa_loaded), "query": term, "asn": asn, "node": ctx.st.cfg.branding.node, "filter": filter.json(),
        "summary": summary,
        "prefixes": prefixes, "prefixes_total": prefixes_total,
        "rpki": rpki, "bgp": bgp,
        "irr_invalid": irr_invalid, "irr_invalid_total": kept_invalid.len(), "irr_truncated": irr_truncated,
    }))
}

/// `GET /api/rpki/summary?limit=`: the last accepted validator run (its repositories not synced cut at
/// `limit`), what is in use, and the BGP sessions. In `blocking()`, as the lookups: the RIB's lock may be
/// held by a session's clear, and no async worker waits for it.
pub(crate) async fn summary(State(s): State<Shared>, Query(q): Query<SummaryQuery>) -> Result<Json<Value>, ApiError> {
    blocking(move || Ok::<_, ApiError>(Json(summary_now(&s, limit(q.limit))))).await
}

fn summary_now(s: &Shared, limit: usize) -> Value {
    let validator = irrd_mirror::rpki::STATUS.lock().as_ref().is_some_and(|st| st.validator);
    let run = irrd_mirror::rpki::SUMMARY.lock().clone();
    let summary = run.map(|run| {
        let mut v = json!(*run);
        if let Some(repos) = v["repos_not_synced"].as_array_mut() {
            repos.truncate(limit);
        }
        v["repos_not_synced_total"] = json!(run.repos_not_synced.len());
        v
    });
    let view = s.engine.rpki_view();
    let count = |f: fn(&RpkiView) -> usize| view.as_deref().map_or(0, f);
    json!({
        "node": s.cfg.branding.node,
        "validator": validator,
        "summary": summary,
        "counts": {"vrps": count(RpkiView::vrp_count), "aspas": count(RpkiView::aspa_count), "router_keys": count(RpkiView::router_key_count)},
        "bgp": s.engine.bgp().map(|b| json!({"sessions": bgp_sessions(&b.sessions())})),
    })
}
