//! IRRd-compatible GraphQL schema, generated from the same attribute tables as IRRd's `SchemaGenerator`.
use async_graphql::dataloader::{DataLoader, Loader};
use async_graphql::dynamic::*;
use async_graphql::parser::types::{Selection, SelectionSet};
use async_graphql::{Name, Value};
use irrd_core::scope::ScopeStatus;
use irrd_core::rpki::{Roa, RpkiStatus, PSEUDO_SOURCE};
use irrd_core::{parse_asn, ObjectClass, Prefix};
use irrd_query::{Engine, QueryError, RouteLookup};
use irrd_rpsl::{attributes, normalise, parse_object, remove_auth_hashes, schema, LookupAttr, ParsedObject};
use irrd_storage::{ObjectRecord, Reader};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;

#[derive(Clone, Debug)]
pub struct GraphqlLimits {
    pub max_depth: usize,
    pub max_complexity: usize,
    /// Queries on the blocking pool at once, over all requests.
    pub max_concurrent: usize,
}

impl Default for GraphqlLimits {
    fn default() -> Self {
        GraphqlLimits { max_depth: 12, max_complexity: 10_000, max_concurrent: 1000 }
    }
}

/// Fields of one request that query at the same time; the rest wait their turn. Aliases put thousands of
/// fields in a request, and each would otherwise take a thread of the pool WHOIS shares.
const REQUEST_CONCURRENCY: usize = 8;

/// What one HTTP request's operations share: add it to the request with `data`, and keep a clone until the
/// response is built. Without it, fields query without a shared deadline or a per-request limit.
#[derive(Clone)]
pub struct RequestContext {
    engine: Arc<Engine>,
    budget: Arc<irrd_query::Budget>,
    slots: Arc<Semaphore>,
    /// The request's own reference loader, made at its first reference: what it reads is the request's to
    /// answer for.
    loader: Arc<OnceLock<DataLoader<RefLoader>>>,
    /// The limit that ended the request, set by the first field that met it.
    stopped: Arc<OnceLock<String>>,
}

impl RequestContext {
    /// The limit this request ran into below its top-level fields, if it did. Fields resolved after that
    /// are null without an error of their own, so the response is not an answer: send this error instead.
    pub fn stopped(&self) -> Option<&str> {
        self.stopped.get().map(String::as_str)
    }

    /// `shared` is the schema-wide limit on blocking queries.
    fn loader(&self, shared: &Arc<Semaphore>) -> &DataLoader<RefLoader> {
        self.loader.get_or_init(|| {
            let request = Some((self.budget.clone(), self.slots.clone(), shared.clone()));
            DataLoader::new(RefLoader { engine: self.engine.clone(), request }, tokio::spawn)
        })
    }
}

pub fn request_context(engine: &Arc<Engine>) -> RequestContext {
    let (budget, slots) = (engine.budget(), Arc::new(Semaphore::new(REQUEST_CONCURRENCY)));
    RequestContext { engine: engine.clone(), budget, slots, loader: Default::default(), stopped: Default::default() }
}

/// What a resolved reference is counted as against the request's budget, besides the object read for it:
/// its place in the response tree. Nested references repeat the same few objects without end.
const REF_NODE_BYTES: usize = 128;

/// What a selected field is counted as for each object it is resolved on, whatever its value: its key and
/// value in the response tree. Strings and lists count their content on top, when they are copied.
const FIELD_BYTES: usize = 64;

/// What a field that always fails is counted as: an error with its message, path and location.
const ERROR_BYTES: usize = 256;

/// Count `n` bytes of response against the request's budget. A request that cannot pay is stopped.
fn charge(ctx: &ResolverContext, n: usize) -> async_graphql::Result<()> {
    let Some(r) = ctx.data_opt::<RequestContext>() else { return Ok(()) };
    r.engine.charge_to(&r.budget, n).map_err(|e| {
        let e = gql_err(e);
        let _ = r.stopped.set(e.message.clone());
        e
    })
}

/// Whether the request was stopped: its remaining fields resolve to null, with no copy and no error each.
fn stopped(ctx: &ResolverContext) -> bool {
    ctx.data_opt::<RequestContext>().is_some_and(|r| r.stopped.get().is_some())
}

/// Stop the request for `message`. The first field to do so reports it; the fields that fail with it at the
/// same time (one batch of references is shared by every object of a list) resolve to null.
fn stop<T: Default>(ctx: &ResolverContext, message: &str) -> async_graphql::Result<T> {
    match ctx.data_opt::<RequestContext>() {
        Some(r) if r.stopped.set(message.to_string()).is_err() => Ok(T::default()),
        _ => Err(async_graphql::Error::new(message)),
    }
}

/// Bytes a field's value adds to the response.
fn value_bytes(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len(),
        Value::List(l) => l.iter().map(value_bytes).sum::<usize>() + std::mem::size_of_val(l.as_slice()),
        Value::Object(m) => m.values().map(value_bytes).sum(),
        _ => 0,
    }
}

/// Fields `set` selects on an object, fragments followed where `is` holds for their type condition: what
/// async-graphql resolves for it, `__typename` and fields without a value included.
fn selected(ctx: &ResolverContext, set: &SelectionSet, is: &dyn Fn(&str) -> bool) -> usize {
    let count = |set| selected(ctx, set, is);
    set.items
        .iter()
        .map(|s| match &s.node {
            Selection::Field(_) => 1,
            Selection::InlineFragment(f) => match &f.node.type_condition {
                Some(c) if !is(c.node.on.node.as_str()) => 0,
                _ => count(&f.node.selection_set.node),
            },
            // Validation has refused unknown fragments and cycles before anything is resolved.
            Selection::FragmentSpread(f) => match ctx.query_env.fragments.get(&f.node.fragment_name.node) {
                Some(d) if is(d.node.type_condition.node.on.node.as_str()) => count(&d.node.selection_set.node),
                _ => 0,
            },
        })
        .sum()
}

/// Count the fields selected on the objects a field returns, before any is resolved: aliases repeat a field
/// thousands of times on every object, and a number, an enum, a null or `__typename` is never copied here.
fn charge_fields(ctx: &ResolverContext, nodes: &[Arc<Node>], per_node: usize) -> async_graphql::Result<()> {
    let set = &ctx.item.node.selection_set.node;
    let mut per_class: HashMap<ObjectClass, usize> = HashMap::new();
    let fields: usize = nodes
        .iter()
        .map(|n| {
            let c = n.rec.class;
            let is = |t: &str| t == c.graphql_type() || t == "RPSLObject" || (t == "RPSLContact" && matches!(c, ObjectClass::Person | ObjectClass::Role));
            *per_class.entry(c).or_insert_with(|| selected(ctx, set, &is))
        })
        .sum();
    charge(ctx, nodes.len() * per_node + fields * FIELD_BYTES)
}

/// A point read counted against the current budget, as the engine's own reads are.
fn read(engine: &Engine, r: &Reader<'_>, source: &str, class: ObjectClass, pk: &str) -> Result<Option<ObjectRecord>, QueryError> {
    let o = r.get(source, class, pk).map_err(QueryError::Internal)?;
    if let Some(o) = &o {
        engine.charge(o.text.len())?;
    }
    Ok(o)
}

/// The schema-wide limit on blocking queries.
struct Slots(Arc<Semaphore>);

/// Depth allowed for introspection-only requests. GraphiQL's schema query (graphql-js
/// `getIntrospectionQuery`) nests 15 deep through `ofType`; with the data limit of 12 its Documentation
/// Explorer failed with "Query is nested too deep".
pub const INTROSPECTION_MAX_DEPTH: usize = 20;

fn camel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut up = false;
    for c in s.chars() {
        if c == '-' || c == '_' {
            up = true;
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// An object in a response. Attribute parsing is deferred: most queries read few fields.
struct Node {
    rec: ObjectRecord,
    parsed: OnceLock<Option<ParsedObject>>,
    attrs: OnceLock<HashMap<String, Vec<String>>>,
}

impl Node {
    fn new(rec: ObjectRecord) -> Arc<Self> {
        Arc::new(Node { rec, parsed: OnceLock::new(), attrs: OnceLock::new() })
    }
    fn parsed(&self) -> Option<&ParsedObject> {
        self.parsed
            .get_or_init(|| {
                parse_object(&self.rec.text, Some(&self.rec.source)).ok().or_else(|| {
                    // An RPKI pseudo-object for a host prefix reads `route: 192.0.2.1`, as in IRRd.
                    let (p, _, _) = Roa::from_pseudo_pk(&self.rec.pk).filter(|_| self.rec.source == PSEUDO_SOURCE)?;
                    parse_object(&self.rec.text.replacen(&format!("{}\n", p.addr()), &format!("{p}\n"), 1), Some(PSEUDO_SOURCE)).ok()
                })
            })
            .as_ref()
    }
    /// Values per attribute, cleaned as in IRRd's `parsed_data`.
    fn attrs(&self) -> &HashMap<String, Vec<String>> {
        self.attrs.get_or_init(|| {
            let fields = schema::fields(self.rec.class);
            let mut m: HashMap<String, Vec<String>> = HashMap::new();
            for (name, value) in attributes(&self.rec.text).flatten() {
                let name = name.to_ascii_lowercase();
                let f = fields.iter().find(|f| f.name == name);
                let norm = normalise(&value);
                let e = m.entry(name.clone()).or_default();
                match f {
                    Some(f) if f.list && self.rec.class == ObjectClass::RouteSet && (name == "members" || name == "mp-members") => {
                        e.extend(norm.split([',', ' ', '\t']).filter(|i| !i.is_empty()).map(str::to_string))
                    }
                    Some(f) if f.list => e.extend(norm.split([',', ' ', '\t']).filter(|i| !i.is_empty()).map(str::to_uppercase)),
                    Some(f) if !f.referring.is_empty() || f.primary || name == "source" => e.push(norm.to_uppercase()),
                    // As RPSLAuthField: only hashes and key references count as values, and hashes are masked.
                    _ if name == "auth" => {
                        let upper = norm.to_uppercase();
                        let hash = ["CRYPT-PW ", "MD5-PW ", "BCRYPT-PW "].iter().any(|h| upper.starts_with(h)) && norm.matches(' ').count() == 1 && !norm.contains(',');
                        if hash || upper.starts_with("PGPKEY-") || norm == "IRRD-INTERNAL-AUTH" {
                            e.push(remove_auth_hashes(&norm).into_owned());
                        }
                    }
                    _ => e.push(norm.into_owned()),
                }
            }
            m
        })
    }
}

fn gql_err(e: QueryError) -> async_graphql::Error {
    match e {
        QueryError::Internal(err) => {
            tracing::error!(error = %err, "graphql query failed");
            async_graphql::Error::new("An internal error occurred while processing this query.")
        }
        other => async_graphql::Error::new(other.to_string()),
    }
}

/// Run a query on the blocking pool, within the request's and the schema's limits and under the request's
/// budget. A request that is dropped (timed out) while its fields wait here never starts them.
async fn blocking<T: Send + 'static>(ctx: &ResolverContext<'_>, f: impl FnOnce() -> Result<T, QueryError> + Send + 'static) -> async_graphql::Result<T> {
    let request = ctx.data_opt::<RequestContext>().cloned();
    let closed = |_| async_graphql::Error::new("query limit closed");
    let own = match &request {
        Some(r) => Some(r.slots.clone().acquire_owned().await.map_err(closed)?),
        None => None,
    };
    let shared = ctx.data::<Slots>()?.0.clone().acquire_owned().await.map_err(closed)?;
    let run = move || {
        let _permits = (own, shared);
        match &request {
            Some(r) => r.budget.enter(f),
            None => f(),
        }
    };
    match tokio::task::spawn_blocking(run).await {
        Ok(r) => r.map_err(gql_err),
        Err(e) => Err(async_graphql::Error::new(format!("query task failed: {e}"))),
    }
}

// ---------- reference loader ----------

/// Batches `mntByObjs`-style lookups so that N objects sharing a maintainer cost one read.
struct RefLoader {
    engine: Arc<Engine>,
    /// The budget and slots of the request it loads for, and the schema-wide slots. `None` for the schema's
    /// own loader, used by requests without a `RequestContext`.
    request: Option<(Arc<irrd_query::Budget>, Arc<Semaphore>, Arc<Semaphore>)>,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct RefKey {
    /// `None` searches all sources: `members` references aren't source-sticky in IRRd.
    source: Option<String>,
    class: ObjectClass,
    pk: String,
}

impl Loader<RefKey> for RefLoader {
    type Value = Vec<Arc<Node>>;
    type Error = Arc<String>;

    async fn load(&self, keys: &[RefKey]) -> Result<HashMap<RefKey, Self::Value>, Self::Error> {
        let engine = self.engine.clone();
        let keys = keys.to_vec();
        // A batch is one blocking query: it waits its turn as `blocking` does.
        let (budget, slot) = match &self.request {
            Some((b, own, shared)) => {
                let own = own.clone().acquire_owned().await.map_err(|e| Arc::new(e.to_string()))?;
                let shared = shared.clone().acquire_owned().await.map_err(|e| Arc::new(e.to_string()))?;
                (Some(b.clone()), Some((own, shared)))
            }
            None => (None, None),
        };
        let load = move || -> anyhow_like::Result<HashMap<RefKey, Vec<Arc<Node>>>> {
            let _slot = slot;
            let r = engine.store.reader().map_err(|e| e.to_string())?;
            let all = engine.source_names();
            let mut out = HashMap::new();
            for k in keys {
                engine.in_time().map_err(|e| e.to_string())?;
                let sources = k.source.as_ref().map_or(all.as_slice(), std::slice::from_ref);
                let mut v = vec![];
                for s in sources {
                    if let Some(o) = read(&engine, &r, s, k.class, &k.pk).map_err(|e| e.to_string())? {
                        v.push(Node::new(o));
                    }
                }
                out.insert(k, v);
            }
            Ok(out)
        };
        let result = tokio::task::spawn_blocking(move || match &budget {
            Some(b) => b.enter(load),
            None => load(),
        })
        .await;
        match result {
            Ok(Ok(m)) => Ok(m),
            Ok(Err(e)) => Err(Arc::new(e)),
            Err(e) => Err(Arc::new(e.to_string())),
        }
    }
}

mod anyhow_like {
    pub type Result<T> = std::result::Result<T, String>;
}

// ---------- rpslObjects ----------

/// Primary-key queries up to this many keys run on the async worker rather than the blocking pool.
const INLINE_MAX_PKS: usize = 16;

const LOOKUP_ARGS: [&str; 10] = ["admin-c", "mbrs-by-ref", "member-of", "members", "mnt-by", "mp-members", "origin", "person", "role", "tech-c"];

#[derive(Default)]
struct RpslArgs {
    pks: Option<Vec<String>>,
    sources: Option<Vec<String>>,
    classes: Option<Vec<String>>,
    lookups: Vec<(LookupAttr, Vec<String>)>,
    ip: Vec<(&'static str, String)>,
    asns: Option<Vec<u32>>,
    text: Option<String>,
    limit: Option<usize>,
    /// Route preference filter that no object can match: route preference isn't implemented, so every
    /// object is visible.
    status_excludes_all: bool,
    /// `scopeFilterStatus`; absent means IRRd's default of in_scope.
    scope: Option<Vec<ScopeStatus>>,
    /// `rpkiStatus`; absent means IRRd's default of valid and not_found.
    rpki: Option<Vec<RpkiStatus>>,
}

fn asn_of(value: &Value) -> Result<u32, String> {
    match value {
        Value::Number(n) => n.as_u64().filter(|v| *v <= u32::MAX as u64).map(|v| v as u32).ok_or_else(|| format!("Invalid AS number: {n}")),
        Value::String(s) => parse_asn(s, true),
        other => Err(format!("Invalid AS number: {other}")),
    }
}

fn run_rpsl_objects(engine: &Engine, a: RpslArgs) -> Result<Vec<Arc<Node>>, QueryError> {
    // IRRd: status filters alone are too broad, except an rpkiStatus of exactly [valid] or [invalid].
    let by_rpki = matches!(a.rpki.as_deref(), Some([RpkiStatus::Valid]) | Some([RpkiStatus::Invalid]));
    let specific = a.pks.is_some() || !a.lookups.is_empty() || !a.ip.is_empty() || a.asns.is_some() || a.text.is_some() || by_rpki;
    if !specific {
        return Err(QueryError::Invalid("Your query must be more specific.".into()));
    }
    let sources = engine.resolve_sources(a.sources.as_deref())?;
    if a.status_excludes_all {
        return Ok(vec![]);
    }
    let allowed_rpki = a.rpki.clone().unwrap_or_else(|| vec![RpkiStatus::Valid, RpkiStatus::NotFound]);
    let allowed_scope = a.scope.clone().unwrap_or_else(|| vec![ScopeStatus::InScope]);
    let classes: Option<Vec<ObjectClass>> = a.classes.as_ref().map(|c| c.iter().filter_map(|n| ObjectClass::from_name(&n.to_lowercase())).collect());
    let reader = engine.store.reader().map_err(QueryError::Internal)?;
    let want_asns: Option<HashSet<u32>> = a.asns.as_ref().map(|v| v.iter().copied().collect());

    // Use the most selective available index, then verify all remaining conditions on the objects.
    let mut candidates: Vec<ObjectRecord> = Vec::new();
    let mut ip_rest = a.ip.as_slice();
    if let Some(pks) = &a.pks {
        // Known classes make each key a few point reads (bloom-filtered) instead of a range scan.
        // Sorted by class id, the order the scan returns them in.
        let point_classes = classes.as_ref().map(|c| {
            let mut c = c.clone();
            c.sort_by_key(|c| *c as u8);
            c.dedup();
            c
        });
        // Each key once: the client chooses the list, and a repeated key would read its object again.
        let mut seen = HashSet::new();
        let pks: Vec<&str> = pks.iter().map(|p| p.trim()).filter(|p| seen.insert(p.to_uppercase())).collect();
        for s in &sources {
            for pk in &pks {
                engine.in_time()?;
                match &point_classes {
                    Some(cs) => {
                        for c in cs {
                            candidates.extend(read(engine, &reader, s, *c, pk)?);
                        }
                    }
                    None => {
                        let mut charged = Ok(());
                        reader.by_pk(s, pk, &mut |o| {
                            charged = engine.charge(o.text.len());
                            candidates.push(o);
                            charged.is_ok()
                        }).map_err(QueryError::Internal)?;
                        charged?;
                    }
                }
            }
        }
    } else if let Some(((kind, ip), rest)) = a.ip.split_first() {
        ip_rest = rest;
        let p = Prefix::parse(ip).ok_or_else(|| QueryError::Invalid(format!("Invalid IP: {ip}")))?;
        candidates = ip_search(engine, &sources, kind, p, classes.as_deref())?;
    } else if let (Some(asns), Some(want)) = (&a.asns, &want_asns) {
        let mut blocks = as_blocks_starting_at(engine, &reader, &sources, want)?;
        // Each ASN once, in the order first named: a repeated one would read all its routes again.
        let mut todo = want.clone();
        for asn in asns.iter().filter(|a| todo.remove(a)) {
            let pk = format!("AS{asn}");
            for s in &sources {
                candidates.extend(read(engine, &reader, s, ObjectClass::AutNum, &pk)?);
            }
            candidates.extend(engine.attr_search(&sources, "origin", std::slice::from_ref(&pk))?);
            for (s, pk) in blocks.remove(asn).unwrap_or_default() {
                candidates.extend(read(engine, &reader, &s, ObjectClass::AsBlock, &pk)?);
            }
        }
    } else if let Some(t) = &a.text {
        candidates = engine.text_search(&sources, t)?;
    } else if let Some((attr, values)) = a.lookups.first() {
        candidates = engine.attr_search(&sources, attr.name(), values)?;
    } else if let Some([status]) = a.rpki.as_deref() {
        candidates = engine.routes_with_rpki_status(&sources, *status, a.limit)?;
    }
    drop(reader);

    let text_keys: Option<HashSet<(String, ObjectClass, String)>> = match (&a.text, a.pks.is_some() || !a.ip.is_empty() || a.asns.is_some()) {
        (Some(t), true) => Some(engine.text_search(&sources, t)?.into_iter().map(|o| (o.source, o.class, o.pk)).collect()),
        _ => None,
    };
    let want_pks: Option<HashSet<String>> = a.pks.as_ref().map(|v| v.iter().map(|p| p.trim().to_uppercase()).collect());
    // Each lookup's values once, as a set: the client chooses the lists, and every candidate is checked
    // against each of them.
    let lookups: Vec<(LookupAttr, HashSet<String>)> = a.lookups.iter().map(|(attr, values)| (*attr, values.iter().map(|v| v.to_ascii_uppercase()).collect())).collect();
    let mut out = Vec::new();
    for (n, o) in candidates.into_iter().enumerate() {
        if n % 4096 == 0 {
            engine.in_time()?;
        }
        if classes.as_ref().is_some_and(|c| !c.contains(&o.class)) {
            continue;
        }
        if want_pks.as_ref().is_some_and(|w| !w.contains(&o.pk)) {
            continue;
        }
        if text_keys.as_ref().is_some_and(|k| !k.contains(&(o.source.clone(), o.class, o.pk.clone()))) {
            continue;
        }
        // Objects RPKI doesn't apply to count as not_found, as in IRRd's table.
        if !allowed_rpki.contains(&engine.object_status(&o).unwrap_or(RpkiStatus::NotFound)) {
            continue;
        }
        // Likewise objects outside the scope filter's reach are in_scope.
        if !allowed_scope.contains(&engine.scope_status(&o).unwrap_or(ScopeStatus::InScope)) {
            continue;
        }
        let node = Node::new(o);
        let keep = (|| {
            let needs_parse = !lookups.is_empty() || a.asns.is_some() || !ip_rest.is_empty();
            if !needs_parse {
                return true;
            }
            let Some(p) = node.parsed() else { return false };
            if let Some(asns) = &want_asns {
                if !p.asn.is_some_and(|(first, _)| asns.contains(&first)) {
                    return false;
                }
            }
            for (attr, values) in &lookups {
                if !p.values(*attr).any(|v| values.contains(&v.to_ascii_uppercase())) {
                    return false;
                }
            }
            for (kind, ip) in ip_rest {
                let (Some(q), Some(r)) = (Prefix::parse(ip), p.ip) else { return false };
                let q = q.range();
                let inside = r.first >= q.first && r.last <= q.last;
                let covers = r.first <= q.first && r.last >= q.last;
                let ok = match *kind {
                    "ip_exact" => r == q,
                    "ip_less_specific" => covers,
                    "ip_less_specific_one_level" => covers && r != q,
                    "ip_more_specific" => inside && r != q,
                    _ => covers || inside,
                };
                if !ok {
                    return false;
                }
            }
            true
        })();
        if keep {
            out.push(node);
        }
        if a.limit.is_some_and(|l| out.len() >= l) {
            break;
        }
    }
    Ok(out)
}

fn ip_search(engine: &Engine, sources: &[String], kind: &str, p: Prefix, classes: Option<&[ObjectClass]>) -> Result<Vec<ObjectRecord>, QueryError> {
    // Unlike WHOIS !r, GraphQL address filters consider all classes with addresses.
    let default = [ObjectClass::Route, ObjectClass::Route6, ObjectClass::Inetnum, ObjectClass::Inet6Num];
    let classes = classes.unwrap_or(&default);
    let range = p.range();
    let s = |l| engine.route_search(sources, range, l, Some(classes));
    match kind {
        "ip_exact" => s(RouteLookup::Exact),
        "ip_less_specific" => s(RouteLookup::LessSpecificWithExact),
        "ip_less_specific_one_level" => s(RouteLookup::LessSpecificOneLevel),
        "ip_more_specific" => s(RouteLookup::MoreSpecificWithoutExact),
        _ => {
            let mut v = s(RouteLookup::LessSpecificWithExact)?;
            v.extend(s(RouteLookup::MoreSpecificWithoutExact)?);
            Ok(v)
        }
    }
}

/// The keys of the as-blocks that start at one of `asns`, by that ASN: one scan per source, however many ASNs.
fn as_blocks_starting_at(engine: &Engine, r: &Reader<'_>, sources: &[String], asns: &HashSet<u32>) -> Result<HashMap<u32, Vec<(String, String)>>, QueryError> {
    let mut found: HashMap<u32, Vec<(String, String)>> = HashMap::new();
    for s in sources {
        engine.in_time()?;
        r.class_scan(s, ObjectClass::AsBlock, &mut |pk| {
            if let Some(first) = pk.split(" - ").next().and_then(|a| parse_asn(a, false).ok()).filter(|a| asns.contains(a)) {
                found.entry(first).or_default().push((s.clone(), pk.to_string()));
            }
            true
        }).map_err(QueryError::Internal)?;
    }
    Ok(found)
}

// ---------- schema ----------

fn string_list(ctx: &ResolverContext, name: &str) -> async_graphql::Result<Option<Vec<String>>> {
    match ctx.args.get(name) {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => Ok(Some(v.list()?.iter().map(|i| i.string().map(str::to_string)).collect::<Result<Vec<_>, _>>()?)),
    }
}

fn opt_str(ctx: &ResolverContext, name: &str) -> async_graphql::Result<Option<String>> {
    match ctx.args.get(name) {
        Some(v) if !v.is_null() => Ok(Some(v.string()?.to_string())),
        _ => Ok(None),
    }
}

fn engine_of(ctx: &ResolverContext) -> async_graphql::Result<Arc<Engine>> {
    ctx.data::<Arc<Engine>>().cloned()
}

/// A result row for the plain objects below. Built as GraphQL values directly: member and prefix lists can be large.
fn row<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (Name::new(k), v)).collect())
}

fn strings(items: impl IntoIterator<Item = String>) -> Value {
    Value::List(items.into_iter().map(Value::String).collect())
}

fn node_value(node: Arc<Node>) -> FieldValue<'static> {
    let ty = node.rec.class.graphql_type();
    FieldValue::owned_any(node).with_type(ty)
}

fn node_of<'a>(ctx: &'a ResolverContext) -> async_graphql::Result<&'a Arc<Node>> {
    ctx.parent_value.try_downcast_ref::<Arc<Node>>()
}

fn sync_field(name: impl Into<String>, ty: TypeRef, f: impl for<'a> Fn(&Node) -> Option<Value> + Send + Sync + 'static) -> Field {
    Field::new(name, ty, move |ctx| {
        // Aliases repeat a field thousands of times, each with its own copy of the value: every copy counts
        // against the request's budget, and once that is spent no further copy is made.
        if stopped(&ctx) {
            return FieldFuture::Value(None);
        }
        let v = node_of(&ctx).map(|n| f(n)).and_then(|v| {
            charge(&ctx, v.as_ref().map_or(0, value_bytes))?;
            Ok(v)
        });
        FieldFuture::new(async move { Ok(v?.map(FieldValue::value)) })
    })
}

fn is_list(f: &schema::Field) -> bool {
    f.list || f.multiple
}

fn gql_type(f: &schema::Field) -> TypeRef {
    if is_list(f) { TypeRef::named_nn_list(TypeRef::STRING) } else { TypeRef::named(TypeRef::STRING) }
}

/// Classes this reference resolves to: the rules of `_grapql_type_for_reference_field`.
fn reference_classes(f: &schema::Field) -> Vec<ObjectClass> {
    f.referring.iter().filter(|c| !matches!(**c, "aut-num" | "inet-rtr")).filter_map(|c| ObjectClass::from_name(c)).collect()
}

fn reference_type(classes: &[ObjectClass]) -> Option<TypeRef> {
    match classes {
        [] => None,
        [c] => Some(TypeRef::named_nn_list(c.graphql_type())),
        _ => Some(TypeRef::named_nn_list("RPSLContactUnion")),
    }
}

fn reference_field(f: &'static schema::Field, classes: Vec<ObjectClass>, ty: TypeRef) -> Field {
    let sticky = f.name != "members";
    let abstract_type = classes.len() > 1;
    Field::new(format!("{}Objs", camel(f.name)), ty, move |ctx| {
        let classes = classes.clone();
        FieldFuture::new(async move {
            if stopped(&ctx) {
                return Ok(None);
            }
            let node = node_of(&ctx)?.clone();
            let Some(pks) = node.attrs().get(f.name) else { return Ok(Some(FieldValue::list(Vec::<FieldValue>::new()))) };
            let source = sticky.then(|| node.rec.source.clone());
            let keys: Vec<RefKey> = pks
                .iter()
                .flat_map(|pk| classes.iter().map({ let source = source.clone(); move |c| RefKey { source: source.clone(), class: *c, pk: pk.clone() } }))
                .collect();
            let loader = match ctx.data_opt::<RequestContext>() {
                Some(r) => r.loader(&ctx.data::<Slots>()?.0),
                None => ctx.data::<DataLoader<RefLoader>>()?,
            };
            let loaded = match loader.load_many(keys.clone()).await {
                Ok(l) => l,
                Err(e) => return stop(&ctx, e.as_str()),
            };
            let nodes: Vec<Arc<Node>> = keys.iter().filter_map(|k| loaded.get(k)).flatten().cloned().collect();
            charge_fields(&ctx, &nodes, REF_NODE_BYTES)?;
            // Concrete-typed lists take the bare value; only interfaces and unions need the type tag.
            Ok(Some(FieldValue::list(nodes.into_iter().map(|n| if abstract_type { node_value(n) } else { FieldValue::owned_any(n) }))))
        })
    })
}

fn field_value(n: &Node, f: &schema::Field) -> Option<Value> {
    let v = n.attrs().get(f.name).filter(|v| !v.is_empty())?;
    Some(if is_list(f) {
        Value::List(v.iter().cloned().map(Value::String).collect())
    } else {
        Value::String(v.join("\n"))
    })
}

fn add_common(mut o: Object) -> Object {
    o = o
        .field(sync_field("rpslPk", TypeRef::named(TypeRef::STRING), |n| Some(Value::String(n.rec.pk.clone()))))
        .field(sync_field("objectClass", TypeRef::named(TypeRef::STRING), |n| Some(Value::String(n.rec.class.name().into()))))
        .field(sync_field("objectText", TypeRef::named(TypeRef::STRING), |n| Some(Value::String(remove_auth_hashes(&n.rec.text).into_owned()))))
        .field(sync_field("updated", TypeRef::named(TypeRef::STRING), |n| Some(Value::String(irrd_whois::iso8601(n.rec.updated_ms)))))
        .field(Field::new("journal", TypeRef::named_list("RPSLJournalEntry"), |ctx| {
            if stopped(&ctx) {
                return FieldFuture::Value(None);
            }
            // Every alias on every object is another error in the response.
            let e = charge(&ctx, ERROR_BYTES).err().unwrap_or_else(|| async_graphql::Error::new("Journal access is not available: this server keeps no local journal."));
            FieldFuture::new(async { Err::<Option<FieldValue>, _>(e) })
        }));
    o
}

fn object_type(class: ObjectClass) -> Object {
    let mut o = add_common(Object::new(class.graphql_type())).implement("RPSLObject");
    let fields = schema::fields(class);
    for f in fields {
        let fref: &'static schema::Field = f;
        o = o.field(sync_field(camel(f.name), gql_type(f), move |n| field_value(n, fref)));
        let classes = reference_classes(f);
        if let Some(ty) = reference_type(&classes) {
            o = o.field(reference_field(fref, classes, ty));
        }
    }
    let addr = |r: Option<irrd_core::IpRange>, last: bool| r.map(|r| Value::String(irrd_core::addr(r.v6, if last { r.last } else { r.first }).to_string()));
    match class {
        ObjectClass::Route | ObjectClass::Route6 => {
            o = o
                .field(sync_field("ipFirst", TypeRef::named(TypeRef::STRING), move |n| addr(n.parsed()?.ip, false)))
                .field(sync_field("ipLast", TypeRef::named(TypeRef::STRING), move |n| addr(n.parsed()?.ip, true)))
                .field(sync_field("prefix", TypeRef::named("IP"), |n| Some(Value::String(n.parsed()?.prefix?.to_string()))))
                .field(sync_field("prefixLength", TypeRef::named(TypeRef::INT), |n| Some(Value::from(n.parsed()?.prefix?.len as i32))))
                .field(sync_field("asn", TypeRef::named("ASN"), |n| Some(Value::from(n.parsed()?.asn?.0))))
                .field(Field::new("rpkiStatus", TypeRef::named("RPKIStatus"), |ctx| {
                    let v = node_of(&ctx).and_then(|n| {
                        let st = engine_of(&ctx)?.object_status(&n.rec).unwrap_or(RpkiStatus::NotFound);
                        Ok(Value::Enum(Name::new(st.name())))
                    });
                    FieldFuture::new(async move { Ok(Some(FieldValue::value(v?))) })
                }))
                // Set on RPKI pseudo-objects only, from their `/ML` key.
                .field(sync_field("rpkiMaxLength", TypeRef::named(TypeRef::INT), |n| {
                    (n.rec.source == PSEUDO_SOURCE).then(|| Roa::from_pseudo_pk(&n.rec.pk)).flatten().map(|(_, _, ml)| Value::from(ml as i32))
                }))
                .field(sync_field("routePreferenceStatus", TypeRef::named("RoutePreferenceStatus"), |_| Some(Value::Enum(Name::new("visible")))));
        }
        ObjectClass::Inetnum | ObjectClass::Inet6Num => {
            o = o
                .field(sync_field("ipFirst", TypeRef::named(TypeRef::STRING), move |n| addr(n.parsed()?.ip, false)))
                .field(sync_field("ipLast", TypeRef::named(TypeRef::STRING), move |n| addr(n.parsed()?.ip, true)));
            if class == ObjectClass::Inet6Num {
                o = o
                    .field(sync_field("prefix", TypeRef::named("IP"), |n| Some(Value::String(n.parsed()?.ip?.cover().to_string()))))
                    .field(sync_field("prefixLength", TypeRef::named(TypeRef::INT), |n| Some(Value::from(n.parsed()?.ip?.cover().len as i32))));
            }
        }
        ObjectClass::AutNum => {
            o = o.field(sync_field("asn", TypeRef::named("ASN"), |n| Some(Value::from(n.parsed()?.asn?.0))));
        }
        ObjectClass::AsBlock => {
            o = o
                .field(sync_field("asnFirst", TypeRef::named("ASN"), |n| Some(Value::from(n.parsed()?.asn?.0))))
                .field(sync_field("asnLast", TypeRef::named("ASN"), |n| Some(Value::from(n.parsed()?.asn?.1))));
        }
        _ => {}
    }
    o
}

fn interface_rpsl_object() -> Interface {
    let s = || TypeRef::named(TypeRef::STRING);
    let l = || TypeRef::named_nn_list(TypeRef::STRING);
    Interface::new("RPSLObject")
        .field(InterfaceField::new("rpslPk", s()))
        .field(InterfaceField::new("objectClass", s()))
        .field(InterfaceField::new("objectText", s()))
        .field(InterfaceField::new("updated", s()))
        .field(InterfaceField::new("journal", TypeRef::named_list("RPSLJournalEntry")))
        .field(InterfaceField::new("source", s()))
        .field(InterfaceField::new("mntBy", l()))
        .field(InterfaceField::new("remarks", l()))
        .field(InterfaceField::new("notify", l()))
        .field(InterfaceField::new("changed", l()))
}

fn interface_contact() -> Interface {
    let s = || TypeRef::named(TypeRef::STRING);
    let l = || TypeRef::named_nn_list(TypeRef::STRING);
    let mut i = Interface::new("RPSLContact")
        .field(InterfaceField::new("rpslPk", s()))
        .field(InterfaceField::new("objectClass", s()))
        .field(InterfaceField::new("objectText", s()))
        .field(InterfaceField::new("updated", s()));
    for n in ["address", "eMail", "faxNo", "phone", "mntBy", "notify", "remarks", "changed"] {
        i = i.field(InterfaceField::new(n, l()));
    }
    i.field(InterfaceField::new("nicHdl", s())).field(InterfaceField::new("source", s()))
}

fn enum_of(name: &str, items: &[&str]) -> Enum {
    items.iter().fold(Enum::new(name), |e, i| e.item(EnumItem::new(*i)))
}

fn plain_object(name: &str, fields: &[(&'static str, TypeRef)]) -> Object {
    let mut o = Object::new(name);
    for (fname, ty) in fields {
        let key: &'static str = fname;
        o = o.field(Field::new(key, ty.clone(), move |ctx| {
            if stopped(&ctx) {
                return FieldFuture::Value(None);
            }
            // Every selection of a prefix or member list is another copy of it, counted before it is made.
            let v = ctx.parent_value.try_downcast_ref::<Value>().and_then(|o| {
                let v = match o {
                    Value::Object(m) => m.get(key).filter(|v| !matches!(v, Value::Null)),
                    _ => None,
                };
                charge(&ctx, v.map_or(0, value_bytes))?;
                Ok(v.cloned())
            });
            FieldFuture::new(async move { Ok(v?.map(FieldValue::value)) })
        }));
    }
    o
}

/// The rows of a field that returns `ty`, counted against the request's budget with the fields selected on them.
fn row_list(ctx: &ResolverContext, ty: &str, items: Vec<Value>) -> async_graphql::Result<Option<FieldValue<'static>>> {
    let fields = selected(ctx, &ctx.item.node.selection_set.node, &|t| t == ty);
    charge(ctx, items.iter().map(value_bytes).sum::<usize>() + items.len() * fields * FIELD_BYTES)?;
    Ok(Some(FieldValue::list(items.into_iter().map(FieldValue::owned_any))))
}

fn rpsl_objects_field() -> Field {
    let mut f = Field::new("rpslObjects", TypeRef::named_nn_list("RPSLObject"), |ctx| {
        FieldFuture::new(async move {
            let engine = engine_of(&ctx)?;
            let mut a = RpslArgs { pks: string_list(&ctx, "rpslPk")?, sources: string_list(&ctx, "sources")?, classes: string_list(&ctx, "objectClass")?, ..Default::default() };
            for name in LOOKUP_ARGS {
                if let Some(values) = string_list(&ctx, &camel(name))? {
                    a.lookups.push((LookupAttr::from_name(name).expect("LOOKUP_ARGS are lookup attributes"), values));
                }
            }
            for (arg, kind) in [
                ("ipExact", "ip_exact"), ("ipLessSpecific", "ip_less_specific"), ("ipLessSpecificOneLevel", "ip_less_specific_one_level"),
                ("ipMoreSpecific", "ip_more_specific"), ("ipAny", "ip_any"),
            ] {
                if let Some(ip) = opt_str(&ctx, arg)? {
                    a.ip.push((kind, ip));
                }
            }
            if let Some(v) = ctx.args.get("asn") {
                if !v.is_null() {
                    let mut asns = vec![];
                    for i in v.list()?.iter() {
                        asns.push(asn_of(i.as_value()).map_err(async_graphql::Error::new)?);
                    }
                    a.asns = Some(asns);
                }
            }
            a.text = opt_str(&ctx, "textSearch")?;
            if let Some(v) = ctx.args.get("recordLimit") {
                if !v.is_null() {
                    a.limit = Some(v.i64()?.max(0) as usize);
                }
            }
            if let Some(v) = ctx.args.get("rpkiStatus") {
                if !v.is_null() {
                    let mut wanted = vec![];
                    for i in v.list()?.iter() {
                        let name = i.enum_name()?;
                        wanted.push(RpkiStatus::from_name(name).ok_or_else(|| async_graphql::Error::new(format!("Invalid RPKI status: {name}")))?);
                    }
                    a.rpki = Some(wanted);
                }
            }
            if let Some(v) = ctx.args.get("scopeFilterStatus") {
                if !v.is_null() {
                    let mut wanted = vec![];
                    for i in v.list()?.iter() {
                        let name = i.enum_name()?;
                        wanted.push(ScopeStatus::from_name(name).ok_or_else(|| async_graphql::Error::new(format!("Invalid scope filter status: {name}")))?);
                    }
                    a.scope = Some(wanted);
                }
            }
            // Route preference isn't implemented: every object is visible.
            for (arg, fixed) in [("routePreferenceStatus", "visible")] {
                if let Some(v) = ctx.args.get(arg) {
                    if !v.is_null() {
                        let listed = v.list()?.iter().filter_map(|i| i.enum_name().ok().map(str::to_string)).collect::<Vec<_>>();
                        if !listed.iter().any(|l| l == fixed) {
                            a.status_excludes_all = true;
                        }
                    }
                }
            }
            // A few primary keys cost a few point reads: cheaper inline than a handoff to the blocking pool.
            let point_lookup = a.pks.as_ref().is_some_and(|p| p.len() <= INLINE_MAX_PKS) && a.text.is_none();
            let nodes = if point_lookup {
                match ctx.data_opt::<RequestContext>() {
                    Some(r) => r.budget.enter(|| run_rpsl_objects(&engine, a)),
                    None => run_rpsl_objects(&engine, a),
                }
                .map_err(gql_err)?
            } else {
                blocking(&ctx, move || run_rpsl_objects(&engine, a)).await?
            };
            charge_fields(&ctx, &nodes, 0)?;
            Ok(Some(FieldValue::list(nodes.into_iter().map(node_value))))
        })
    });
    let sl = || TypeRef::named_nn_list(TypeRef::STRING);
    for name in LOOKUP_ARGS {
        f = f.argument(InputValue::new(camel(name), sl()));
    }
    for name in ["objectClass", "rpslPk", "sources"] {
        f = f.argument(InputValue::new(name, sl()));
    }
    for name in ["ipExact", "ipLessSpecific", "ipLessSpecificOneLevel", "ipMoreSpecific", "ipAny"] {
        f = f.argument(InputValue::new(name, TypeRef::named("IP")));
    }
    f.argument(InputValue::new("asn", TypeRef::named_nn_list("ASN")))
        .argument(InputValue::new("rpkiStatus", TypeRef::named_nn_list("RPKIStatus")))
        .argument(InputValue::new("scopeFilterStatus", TypeRef::named_nn_list("ScopeFilterStatus")))
        .argument(InputValue::new("routePreferenceStatus", TypeRef::named_nn_list("RoutePreferenceStatus")))
        .argument(InputValue::new("textSearch", TypeRef::named(TypeRef::STRING)))
        .argument(InputValue::new("recordLimit", TypeRef::named(TypeRef::INT)))
        .argument(InputValue::new("sqlTrace", TypeRef::named(TypeRef::BOOLEAN)))
}

fn ip_version(ctx: &ResolverContext) -> async_graphql::Result<Option<u8>> {
    match ctx.args.get("ipVersion") {
        Some(v) if !v.is_null() => match v.i64()? {
            4 => Ok(Some(4)),
            6 => Ok(Some(6)),
            n => Err(async_graphql::Error::new(format!("Invalid IP version: {n}"))),
        },
        _ => Ok(None),
    }
}

/// Upper-cased and deduplicated set names, as `set_names_set` in IRRd.
fn set_names(ctx: &ResolverContext) -> async_graphql::Result<Vec<String>> {
    let mut names: Vec<String> = string_list(ctx, "setNames")?.unwrap_or_default().iter().map(|s| s.to_uppercase()).collect();
    names.sort();
    names.dedup();
    Ok(names)
}

pub fn build_schema(engine: Arc<Engine>, limits: &GraphqlLimits) -> Result<Schema, SchemaError> {
    let s = || TypeRef::named(TypeRef::STRING);
    let snn = || TypeRef::named_nn(TypeRef::STRING);
    let sl = || TypeRef::named_nn_list(TypeRef::STRING);
    let bnn = || TypeRef::named_nn(TypeRef::BOOLEAN);
    let int = || TypeRef::named(TypeRef::INT);
    let ips = || TypeRef::named_nn_list("IP");

    let database_status = Field::new("databaseStatus", TypeRef::named_list("DatabaseStatus"), |ctx| {
        FieldFuture::new(async move {
            let engine = engine_of(&ctx)?;
            let sources = string_list(&ctx, "sources")?;
            let rows = blocking(&ctx, move || irrd_whois::database_status(&engine, sources.as_deref())).await?;
            let rows = rows.into_iter().filter(|(_, v)| v.get("error").is_none()).map(|(name, v)| {
                let mut out = serde_json::Map::new();
                out.insert("source".into(), name.into());
                out.insert("source_type".into(), v["source_type"].clone());
                if let Some(o) = v.as_object() {
                    for (k, val) in o {
                        out.insert(camel(k), val.clone());
                    }
                }
                Value::from_json(serde_json::Value::Object(out)).unwrap_or(Value::Null)
            });
            row_list(&ctx, "DatabaseStatus", rows.collect())
        })
    })
    .argument(InputValue::new("sources", sl()));

    let asn_prefixes = Field::new("asnPrefixes", TypeRef::named_nn_list("ASNPrefixes"), |ctx| {
        FieldFuture::new(async move {
            let engine = engine_of(&ctx)?;
            let ver = ip_version(&ctx)?;
            let mut asns = vec![];
            for v in ctx.args.try_get("asns")?.list()?.iter() {
                asns.push(asn_of(v.as_value()).map_err(async_graphql::Error::new)?);
            }
            let sources = string_list(&ctx, "sources")?;
            let rows = blocking(&ctx, move || {
                let sources = engine.resolve_sources(sources.as_deref())?;
                asns.iter()
                    .map(|a| {
                        let p = engine.routes_for_origin(&sources, *a, ver)?;
                        Ok(row([("asn", Value::from(*a)), ("prefixes", strings(p.iter().map(Prefix::to_string)))]))
                    })
                    .collect::<Result<Vec<_>, QueryError>>()
            })
            .await?;
            row_list(&ctx, "ASNPrefixes", rows)
        })
    })
    .argument(InputValue::new("asns", TypeRef::named_nn_list_nn("ASN")))
    .argument(InputValue::new("ipVersion", int()))
    .argument(InputValue::new("sources", sl()));

    let as_set_prefixes = Field::new("asSetPrefixes", TypeRef::named_nn_list("AsSetPrefixes"), |ctx| {
        FieldFuture::new(async move {
            let engine = engine_of(&ctx)?;
            let ver = ip_version(&ctx)?;
            let names = set_names(&ctx)?;
            let exclude = string_list(&ctx, "excludeSets")?.unwrap_or_default();
            let sources = string_list(&ctx, "sources")?;
            let rows = blocking(&ctx, move || {
                let sources = engine.resolve_sources(sources.as_deref())?;
                names
                    .iter()
                    .map(|n| {
                        let p = engine.routes_for_as_set(&sources, n, ver, &exclude)?;
                        Ok(row([("rpslPk", Value::String(n.clone())), ("prefixes", strings(p.iter().map(Prefix::to_string)))]))
                    })
                    .collect::<Result<Vec<_>, QueryError>>()
            })
            .await?;
            row_list(&ctx, "AsSetPrefixes", rows)
        })
    })
    .argument(InputValue::new("setNames", TypeRef::named_nn_list_nn(TypeRef::STRING)))
    .argument(InputValue::new("ipVersion", int()))
    .argument(InputValue::new("sources", sl()))
    .argument(InputValue::new("excludeSets", sl()))
    .argument(InputValue::new("sqlTrace", TypeRef::named(TypeRef::BOOLEAN)));

    let recursive_set_members = Field::new("recursiveSetMembers", TypeRef::named_nn_list("SetMembers"), |ctx| {
        FieldFuture::new(async move {
            let engine = engine_of(&ctx)?;
            let names = set_names(&ctx)?;
            let depth = match ctx.args.get("depth") {
                Some(v) if !v.is_null() => v.i64()?,
                _ => 0,
            };
            let exclude = string_list(&ctx, "excludeSets")?.unwrap_or_default();
            let sources = string_list(&ctx, "sources")?;
            let rows = blocking(&ctx, move || {
                let sources = engine.resolve_sources(sources.as_deref())?;
                let mut out = vec![];
                for n in &names {
                    for root in engine.sources_with_set(&sources, n)? {
                        let members = engine.members_for_set(&sources, n, true, depth, &exclude, Some(&root))?;
                        out.push(row([("rpslPk", Value::String(n.clone())), ("rootSource", Value::String(root)), ("members", strings(members.iter().cloned()))]));
                    }
                }
                Ok(out)
            })
            .await?;
            row_list(&ctx, "SetMembers", rows)
        })
    })
    .argument(InputValue::new("setNames", TypeRef::named_nn_list_nn(TypeRef::STRING)))
    .argument(InputValue::new("depth", int()))
    .argument(InputValue::new("sources", sl()))
    .argument(InputValue::new("excludeSets", sl()))
    .argument(InputValue::new("sqlTrace", TypeRef::named(TypeRef::BOOLEAN)));

    let query = Object::new("Query").field(rpsl_objects_field()).field(database_status).field(asn_prefixes).field(as_set_prefixes).field(recursive_set_members);

    let mut b = Schema::build("Query", None, None)
        .register(query)
        .register(Scalar::new("ASN").description("32-bit AS number, in the full unsigned range. Input may be a number or ASxxxx."))
        .register(Scalar::new("IP"))
        .register(enum_of("RPKIStatus", &["valid", "invalid", "not_found"]))
        .register(enum_of("ScopeFilterStatus", &["in_scope", "out_scope_as", "out_scope_prefix"]))
        .register(enum_of("RoutePreferenceStatus", &["visible", "suppressed"]))
        .register(interface_rpsl_object())
        .register(interface_contact())
        .register(Union::new("RPSLContactUnion").possible_type("RPSLPerson").possible_type("RPSLRole"))
        .register(plain_object("DatabaseStatus", &[
            ("source_type", snn()), ("source", snn()), ("authoritative", bnn()), ("objectClassFilter", sl()),
            ("rpkiRovFilter", bnn()), ("scopefilterEnabled", bnn()), ("routePreference", int()), ("localJournalKept", bnn()),
            ("serialOldestJournal", int()), ("serialNewestJournal", int()), ("serialLastExport", int()), ("serialNewestMirror", int()),
            ("nrtm4ClientSessionId", s()), ("nrtm4ClientVersion", int()), ("nrtm4ServerSessionId", s()), ("nrtm4ServerVersion", int()),
            ("nrtm4ServerLastUpdateNotificationFileUpdate", s()), ("nrtm4ServerLastSnapshotVersion", int()),
            ("rpslDataUpdated", s()), ("lastUpdate", s()), ("synchronisedSerials", bnn()), ("aliased_sources", sl()),
        ]))
        .register(plain_object("RPSLJournalEntry", &[
            ("rpslPk", snn()), ("source", snn()), ("serialNrtm", TypeRef::named_nn(TypeRef::INT)), ("operation", snn()),
            ("origin", s()), ("objectClass", snn()), ("objectText", snn()), ("timestamp", snn()),
        ]))
        .register(plain_object("ASNPrefixes", &[("asn", TypeRef::named_nn("ASN")), ("prefixes", ips())]))
        .register(plain_object("AsSetPrefixes", &[("rpslPk", snn()), ("prefixes", ips())]))
        .register(plain_object("SetMembers", &[("rpslPk", snn()), ("rootSource", snn()), ("members", sl())]));
    for c in ObjectClass::ALL {
        let mut o = object_type(*c);
        if matches!(c, ObjectClass::Person | ObjectClass::Role) {
            o = o.implement("RPSLContact");
        }
        b = b.register(o);
    }
    let loader = DataLoader::new(RefLoader { engine: engine.clone(), request: None }, tokio::spawn);
    b.data(engine).data(loader).data(Slots(Arc::new(Semaphore::new(limits.max_concurrent)))).limit_depth(limits.max_depth).limit_complexity(limits.max_complexity).finish()
}

#[cfg(test)]
mod tests;
