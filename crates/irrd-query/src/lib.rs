//! Query semantics shared by WHOIS and GraphQL, a port of IRRd's `QueryResolver`.
use irrd_core::hash::KeyHash;
use irrd_core::rpki::{RoaSet, RpkiStatus, PSEUDO_SOURCE};
use irrd_core::scope::{ScopeFilter, ScopeStatus};
use irrd_core::{parse_asn, IpRange, ObjectClass, Prefix};
use irrd_rpsl::LookupAttr;
use irrd_storage::{ObjectRecord, Reader, Store};
use moka::sync::Cache;
use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum QueryError {
    /// The client's fault; the message is shown verbatim.
    #[error("{0}")]
    Invalid(String),
    /// A configured limit stopped the query. Never return partial sets: a truncated
    /// expansion would silently produce a wrong router filter.
    #[error("{0}")]
    Limit(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

pub type QResult<T> = Result<T, QueryError>;

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_set_depth: usize,
    pub max_set_members: usize,
    pub max_query_time: Duration,
    /// Object text bytes one query may collect; under a `Budget`, all queries of the request together.
    pub max_response_bytes: usize,
    /// Object text bytes all requests under a `Budget` may hold at once. A request that would pass it fails.
    pub max_total_response_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_set_depth: 256,
            max_set_members: 5_000_000,
            max_query_time: Duration::from_secs(60),
            max_response_bytes: 512 << 20,
            max_total_response_bytes: 2048 << 20,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RouteLookup {
    Exact,
    LessSpecificOneLevel,
    LessSpecificWithExact,
    MoreSpecificWithoutExact,
}

#[derive(Clone, Debug, Default)]
pub struct SourceInfo {
    pub name: String,
    pub object_class_filter: Option<Vec<String>>,
    pub nrtm_configured: bool,
    /// `rpki_excluded`: this source's routes are never validated and always `not_found`.
    pub rpki_excluded: bool,
    /// `scopefilter_excluded`: this source's objects are always in scope.
    pub scopefilter_excluded: bool,
    /// `keep_journal`: serve this source's NRTMv3 journal to `-g`.
    pub keep_journal: bool,
    /// Client addresses allowed `-g` for this source. IRRd's default: none.
    pub nrtm_access_list: Vec<irrd_core::Prefix>,
}

/// What hides a source's routes from prefix lists and set expansion: RPKI-invalid, or out of scope.
struct RouteCheck {
    roas: Option<Arc<RoaSet>>,
    scope: Option<Arc<ScopeFilter>>,
}

impl RouteCheck {
    fn visible(&self, p: &Prefix, asn: u32) -> bool {
        self.roas.as_ref().is_none_or(|c| c.validate(p, asn).is_visible())
            && self.scope.as_ref().is_none_or(|f| f.route_status(p, asn) == ScopeStatus::InScope)
    }
}

#[derive(Clone)]
struct CachedSet {
    value: Arc<Vec<String>>,
    routes_epoch: Option<u64>,
}

#[derive(Hash, PartialEq, Eq)]
struct CacheKey {
    kind: u8,
    name: String,
    sources: Vec<String>,
    excluded: Vec<String>,
    depth: usize,
    root_source: Option<String>,
    sets_epoch: u64,
    /// `Engine::filters` when the expansion started: one that was running while the ROAs, the scope filter
    /// or the sources changed is stored under the old value, where nothing looks any more.
    filters: u64,
}

/// One request's share of the server. Every engine call made inside `enter` shares its deadline, however
/// many calls the request makes, and the object text they collect counts against
/// `Limits::max_total_response_bytes` until the budget is dropped: hold it until the answer is sent.
pub struct Budget {
    deadline: Instant,
    /// Everything counted against the server-wide limit, given back on drop.
    bytes: AtomicUsize,
    /// The part of it that is answer: at most `Limits::max_response_bytes` for the whole request.
    answer: AtomicUsize,
    in_flight: Arc<AtomicUsize>,
    /// The answer bytes of all requests of this one's client, when it was made with `budget_for`.
    client: Option<Arc<AtomicUsize>>,
}

thread_local! {
    static CURRENT: std::cell::RefCell<Option<Arc<Budget>>> = const { std::cell::RefCell::new(None) };
}

impl Budget {
    /// Run `f` on this thread under the budget.
    pub fn enter<T>(self: &Arc<Self>, f: impl FnOnce() -> T) -> T {
        struct Restore(Option<Arc<Budget>>);
        impl Drop for Restore {
            fn drop(&mut self) {
                CURRENT.with(|c| *c.borrow_mut() = self.0.take());
            }
        }
        let _restore = Restore(CURRENT.with(|c| c.borrow_mut().replace(self.clone())));
        f()
    }
}

impl Drop for Budget {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(*self.bytes.get_mut(), Relaxed);
        if let Some(c) = &self.client {
            c.fetch_sub(*self.answer.get_mut(), Relaxed);
        }
    }
}

/// Bytes a cache entry holds, key included: the client chooses the key's sources and exclusions, so an
/// entry for a set that doesn't exist can still be large.
fn cache_weight(k: &CacheKey, v: &CachedSet) -> u32 {
    let strings = |l: &[String]| l.iter().map(|s| s.len() + 24).sum::<usize>();
    let bytes = strings(&v.value) + strings(&k.sources) + strings(&k.excluded) + k.name.len() + k.root_source.as_ref().map_or(0, String::len) + 128;
    bytes.min(u32::MAX as usize) as u32
}

pub struct Engine {
    pub store: Arc<Store>,
    /// All enabled sources in deterministic priority order. Replaced whole on a configuration reload.
    sources: parking_lot::RwLock<Arc<Vec<SourceInfo>>>,
    pub limits: Limits,
    cache: Cache<CacheKey, CachedSet>,
    cache_hits: std::sync::atomic::AtomicU64,
    cache_misses: std::sync::atomic::AtomicU64,
    /// Counts changes of `roas`, `scope` and `sources`, each bumped after the change is in place.
    filters: std::sync::atomic::AtomicU64,
    /// `Some` when RPKI-aware (a ROA source is configured), even before the first ROA import.
    roas: parking_lot::RwLock<Option<Arc<RoaSet>>>,
    /// `Some` when a scope filter is configured.
    scope: parking_lot::RwLock<Option<Arc<ScopeFilter>>>,
    /// The RPKI data in use, indexed for the dashboard's RPKI explorer. Not used by queries.
    rpki_view: parking_lot::RwLock<Option<Arc<irrd_core::rpki_view::RpkiView>>>,
    /// The BGP receiver's routes, for the RPKI explorer; `None` unless `[bgp] listen` is set. Not used by queries.
    bgp: parking_lot::RwLock<Option<irrd_bgp::BgpView>>,
    /// Who mirrored which source from us over NRTMv3 lately, for the dashboard. In memory only.
    followers: parking_lot::Mutex<std::collections::HashMap<(String, std::net::IpAddr), Follower>>,
    /// Object text bytes held by requests under a `Budget`.
    in_flight: Arc<AtomicUsize>,
    /// Queries refused at `max_total_response_bytes`.
    budget_refusals: std::sync::atomic::AtomicU64,
}

/// A client that mirrored a source from this server with `-g`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Follower {
    /// Never serialised: the dashboard is public, and a mirror's address is its operator's business.
    #[serde(skip)]
    pub address: std::net::IpAddr,
    /// What it sent with `-V`: a rust-irrd node sends its name.
    pub agent: Option<String>,
    /// The serial it has once it applies our last answer.
    pub serial: u64,
    pub last_seen_ms: u64,
}

/// Followers not seen for this long are dropped from the list.
const FOLLOWER_TTL_MS: u64 = 24 * 3600 * 1000;

/// Bounds an index scan that collects keys before any object is read. Every 4096 entries it checks the
/// deadline and counts the keys kept since against the server-wide limit: a scan over a large block or a
/// busy maintainer holds millions of them. Smaller scans are not counted.
struct Scan<'a> {
    engine: &'a Engine,
    deadline: Instant,
    seen: usize,
    kept: usize,
    stop: Option<QueryError>,
}

impl Scan<'_> {
    /// One entry visited, `kept` bytes of it held. False ends the scan.
    fn step(&mut self, kept: usize) -> bool {
        self.seen += 1;
        self.kept += kept;
        if self.seen.is_multiple_of(4096) && self.stop.is_none() {
            self.stop = self.in_time().and_then(|()| self.engine.hold(std::mem::take(&mut self.kept))).err();
        }
        self.stop.is_none()
    }

    fn in_time(&self) -> QResult<()> {
        past(self.deadline)
    }

    fn finish(self) -> QResult<()> {
        self.stop.map_or(Ok(()), Err)
    }
}

/// Fails once `deadline` has passed.
fn past(deadline: Instant) -> QResult<()> {
    if Instant::now() > deadline {
        return Err(QueryError::Limit("Query exceeded the configured time limit.".into()));
    }
    Ok(())
}

/// One set expansion's mutable state.
struct Expansion<'a> {
    reader: &'a Reader<'a>,
    sources: &'a [String],
    excluded: &'a HashSet<String>,
    root_class: Option<ObjectClass>,
    deadline: Instant,
    count: usize,
}

impl Engine {
    pub fn new(store: Arc<Store>, sources: Vec<SourceInfo>, limits: Limits, cache_mb: u64) -> Self {
        let cache = Cache::builder()
            .max_capacity(cache_mb * 1024 * 1024)
            .weigher(|k: &CacheKey, v: &CachedSet| cache_weight(k, v))
            .build();
        Engine { store, sources: parking_lot::RwLock::new(Arc::new(sources)), limits, cache, cache_hits: Default::default(), cache_misses: Default::default(), filters: Default::default(), roas: Default::default(), scope: Default::default(), rpki_view: Default::default(), bgp: Default::default(), followers: Default::default(), in_flight: Default::default(), budget_refusals: Default::default() }
    }

    /// A budget for one request, its deadline `max_query_time` from now.
    pub fn budget(&self) -> Arc<Budget> {
        Arc::new(Budget { deadline: self.deadline(), bytes: AtomicUsize::new(0), answer: AtomicUsize::new(0), in_flight: self.in_flight.clone(), client: None })
    }

    /// A budget for one request of a client whose requests share `held`: together they may hold one
    /// `max_response_bytes` of answer, so that one client cannot take all of `max_total_response_bytes`
    /// by keeping several large answers unsent. A request beyond that fails; one alone never does.
    pub fn budget_for(&self, held: Arc<AtomicUsize>) -> Arc<Budget> {
        Arc::new(Budget { deadline: self.deadline(), bytes: AtomicUsize::new(0), answer: AtomicUsize::new(0), in_flight: self.in_flight.clone(), client: Some(held) })
    }

    /// Object text bytes held under budgets now, and queries refused at the limit since start.
    pub fn budget_stats(&self) -> (usize, u64) {
        (self.in_flight.load(Relaxed), self.budget_refusals.load(Relaxed))
    }

    /// Count `n` bytes of object text against the current budget, if there is one.
    pub fn charge(&self, n: usize) -> QResult<()> {
        CURRENT.with(|c| c.borrow().as_ref().map_or(Ok(()), |b| self.charge_to(b, n)))
    }

    /// Count `n` bytes of answer (object text read, or a copy of it made for the response) against a
    /// budget. Fails, and keeps failing, once the request holds more than `max_response_bytes`.
    pub fn charge_to(&self, b: &Budget, n: usize) -> QResult<()> {
        let answer = b.answer.fetch_add(n, Relaxed) + n;
        let of_client = b.client.as_ref().map(|c| c.fetch_add(n, Relaxed) + n);
        self.hold_in(b, n)?;
        if answer > self.limits.max_response_bytes {
            return Err(QueryError::Limit("Query response exceeds the configured maximum size.".into()));
        }
        if of_client.is_some_and(|c| c > self.limits.max_response_bytes) {
            if n > 0 {
                self.budget_refusals.fetch_add(1, Relaxed);
            }
            return Err(QueryError::Limit("Too many large answers to this client are in progress at once. Retry later.".into()));
        }
        Ok(())
    }

    /// Count `n` bytes that are held but are not answer against the current budget: the server-wide limit only.
    fn hold(&self, n: usize) -> QResult<()> {
        CURRENT.with(|c| c.borrow().as_ref().map_or(Ok(()), |b| self.hold_in(b, n)))
    }

    fn hold_in(&self, b: &Budget, n: usize) -> QResult<()> {
        b.bytes.fetch_add(n, Relaxed);
        if b.in_flight.fetch_add(n, Relaxed) + n > self.limits.max_total_response_bytes {
            // A check that adds nothing is not another refusal.
            if n > 0 {
                self.budget_refusals.fetch_add(1, Relaxed);
            }
            return Err(QueryError::Limit("The server is answering too many large queries at once. Retry later.".into()));
        }
        Ok(())
    }

    fn scan(&self) -> Scan<'_> {
        Scan { engine: self, deadline: self.deadline(), seen: 0, kept: 0, stop: None }
    }

    /// Fails once the request's time is up. Only a `Budget` makes that possible at the start of a call.
    pub fn in_time(&self) -> QResult<()> {
        past(self.deadline())
    }

    pub fn note_follower(&self, source: &str, mut f: Follower) {
        // Client-chosen text shown on the dashboard: keep it short and printable.
        f.agent = f.agent.map(|a| a.chars().filter(|c| c.is_ascii_graphic()).take(64).collect()).filter(|a: &String| !a.is_empty());
        self.followers.lock().insert((source.to_string(), f.address), f);
    }

    /// Clients seen mirroring `source` in the last day, most recent first.
    pub fn followers(&self, source: &str) -> Vec<Follower> {
        let now = irrd_storage::now_ms();
        let mut m = self.followers.lock();
        m.retain(|_, f| now.saturating_sub(f.last_seen_ms) < FOLLOWER_TTL_MS);
        let mut v: Vec<_> = m.iter().filter(|((s, _), _)| s == source).map(|(_, f)| f.clone()).collect();
        v.sort_by_key(|f| std::cmp::Reverse(f.last_seen_ms));
        v
    }

    pub fn sources(&self) -> Arc<Vec<SourceInfo>> {
        self.sources.read().clone()
    }

    /// Swap in a new source list. Cached set expansions are dropped: they may span sources now gone.
    pub fn set_sources(&self, sources: Vec<SourceInfo>) {
        *self.sources.write() = Arc::new(sources);
        self.filters_changed();
    }

    /// After a change to what set expansion reads besides the store. `invalidate_all` only drops what is
    /// cached already; the counter in the key keeps out what an expansion still running inserts later.
    fn filters_changed(&self) {
        self.filters.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.cache.invalidate_all();
    }

    /// The cache key of an expansion that starts now: take it before reading anything else.
    fn cache_key(&self, kind: u8, name: &str, sources: &[String], excluded: Vec<String>, depth: usize, root_source: Option<&str>) -> CacheKey {
        CacheKey {
            kind,
            name: name.to_string(),
            sources: sources.to_vec(),
            excluded,
            depth,
            root_source: root_source.map(str::to_string),
            sets_epoch: self.store.sets_epoch(),
            filters: self.filters.load(std::sync::atomic::Ordering::Acquire),
        }
    }

    /// Install a ROA set, making the engine RPKI-aware. Cached expansions are dropped: route visibility changed.
    pub fn set_roas(&self, roas: Arc<RoaSet>) {
        *self.roas.write() = Some(roas);
        self.filters_changed();
    }

    /// Install the RPKI data the explorer shows. Changes nothing queries answer.
    pub fn set_rpki_view(&self, view: Arc<irrd_core::rpki_view::RpkiView>) {
        *self.rpki_view.write() = Some(view);
    }

    /// No RPKI data loaded any more (cleared as too old): the explorer shows none.
    pub fn clear_rpki_view(&self) {
        *self.rpki_view.write() = None;
    }

    pub fn rpki_view(&self) -> Option<Arc<irrd_core::rpki_view::RpkiView>> {
        self.rpki_view.read().clone()
    }

    /// Install the BGP receiver's view, the RIB its sessions fill. Changes nothing queries answer.
    pub fn set_bgp(&self, view: irrd_bgp::BgpView) {
        *self.bgp.write() = Some(view);
    }

    pub fn bgp(&self) -> Option<irrd_bgp::BgpView> {
        self.bgp.read().clone()
    }

    pub fn rpki_aware(&self) -> bool {
        self.roas.read().is_some()
    }

    pub fn roa_count(&self) -> Option<usize> {
        self.roas.read().as_ref().map(|r| r.count)
    }

    /// RPKI status of a route in a source. Pseudo-IRR objects are valid by definition; excluded sources,
    /// and everything when not RPKI-aware, are not_found.
    pub fn route_status(&self, source: &str, prefix: &Prefix, asn: u32) -> RpkiStatus {
        if source == PSEUDO_SOURCE {
            return RpkiStatus::Valid;
        }
        let Some(roas) = self.roas.read().clone() else { return RpkiStatus::NotFound };
        if self.sources.read().iter().any(|s| s.name == source && s.rpki_excluded) {
            return RpkiStatus::NotFound;
        }
        roas.validate(prefix, asn)
    }

    /// Status of an object, when RPKI applies to it: route and route6 objects, when RPKI-aware.
    pub fn object_status(&self, o: &ObjectRecord) -> Option<RpkiStatus> {
        if !matches!(o.class, ObjectClass::Route | ObjectClass::Route6) || !self.rpki_aware() {
            return None;
        }
        if o.source == PSEUDO_SOURCE {
            return Some(RpkiStatus::Valid);
        }
        // Route keys are canonical `<prefix>AS<origin>`.
        let (p, asn) = o.pk.rsplit_once("AS")?;
        Some(self.route_status(&o.source, &Prefix::parse(p)?, asn.parse().ok()?))
    }

    /// False only for RPKI-invalid routes: what IRRd's default query filter hides.
    pub fn rpki_visible(&self, o: &ObjectRecord) -> bool {
        self.object_status(o).is_none_or(RpkiStatus::is_visible)
    }

    /// Install the scope filter (`None` or empty: off). Cached expansions are dropped.
    pub fn set_scope(&self, f: Option<ScopeFilter>) {
        *self.scope.write() = f.filter(|f| !f.is_empty()).map(Arc::new);
        self.filters_changed();
    }

    /// Whether the scope filter applies to this source: IRRd's `scopefilter_enabled` in `!j` and GraphQL.
    pub fn scope_enabled(&self, source: &str) -> bool {
        self.scope_check(source).is_some()
    }

    fn scope_check(&self, source: &str) -> Option<Arc<ScopeFilter>> {
        if self.sources.read().iter().any(|s| s.name == source && s.scopefilter_excluded) {
            return None;
        }
        self.scope.read().clone()
    }

    /// Scope status of an object the filter applies to (route, route6, aut-num in a filtered source).
    pub fn scope_status(&self, o: &ObjectRecord) -> Option<ScopeStatus> {
        self.scope_check(&o.source)?.object_status(o.class, &o.pk)
    }

    /// False only for out-of-scope objects: what IRRd's default query filter hides.
    pub fn scope_visible(&self, o: &ObjectRecord) -> bool {
        self.scope_status(o).is_none_or(|s| s == ScopeStatus::InScope)
    }

    fn route_check(&self, source: &str) -> RouteCheck {
        RouteCheck { roas: self.rpki_check(source), scope: self.scope_check(source) }
    }

    /// The ROAs to check this source's routes against, if any: one lookup per source, not per route.
    fn rpki_check(&self, source: &str) -> Option<Arc<RoaSet>> {
        if source == PSEUDO_SOURCE || self.sources.read().iter().any(|s| s.name == source && s.rpki_excluded) {
            return None;
        }
        self.roas.read().clone()
    }

    pub fn source_names(&self) -> Vec<String> {
        self.sources().iter().map(|s| s.name.clone()).collect()
    }

    pub fn cache_stats(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (self.cache_hits.load(Relaxed), self.cache_misses.load(Relaxed))
    }

    /// Validate a client-chosen source list; `None` means all.
    pub fn resolve_sources(&self, requested: Option<&[String]>) -> QResult<Vec<String>> {
        match requested {
            None => Ok(self.source_names()),
            Some(list) => {
                let all = self.sources();
                let known = |s: &String| all.iter().any(|i| i.name == *s);
                // Each source once, in the order first named: a repeated name would repeat every query's work.
                // Unknown names end it at once, so the list never outgrows the configured sources.
                let mut upper: Vec<String> = Vec::new();
                for s in list.iter().map(|s| s.to_uppercase()) {
                    if !known(&s) {
                        return Err(QueryError::Invalid("One or more selected sources are unavailable.".into()));
                    }
                    if !upper.contains(&s) {
                        upper.push(s);
                    }
                }
                Ok(upper)
            }
        }
    }

    fn reader(&self) -> QResult<Reader<'_>> {
        Ok(self.store.reader()?)
    }

    /// The current budget's deadline, else `max_query_time` from now.
    fn deadline(&self) -> Instant {
        CURRENT.with(|c| c.borrow().as_ref().map(|b| b.deadline)).unwrap_or_else(|| Instant::now() + self.limits.max_query_time)
    }

    /// Exact key lookup, first match in source order. With `rpki_filter`, RPKI-invalid routes are skipped;
    /// with `scope_filter`, out-of-scope objects.
    pub fn key_lookup(&self, sources: &[String], class: &str, pk: &str, rpki_filter: bool, scope_filter: bool) -> QResult<Vec<ObjectRecord>> {
        let Some(class) = ObjectClass::from_name(&class.to_lowercase()) else { return Ok(vec![]) };
        let r = self.reader()?;
        for s in sources {
            if let Some(o) = r.get(s, class, pk.trim())? {
                if (rpki_filter && !self.rpki_visible(&o)) || (scope_filter && !self.scope_visible(&o)) {
                    continue;
                }
                return Ok(vec![o]);
            }
        }
        Ok(vec![])
    }

    /// Prefixes for an origin, all selected sources merged and deduplicated. RPKI-invalid routes are always
    /// left out, as IRRd's preloader does.
    pub fn routes_for_origin(&self, sources: &[String], asn: u32, ip_version: Option<u8>) -> QResult<BTreeSet<Prefix>> {
        self.in_time()?;
        let r = self.reader()?;
        let mut out = BTreeSet::new();
        for s in sources {
            let check = self.route_check(s);
            r.origin_prefixes(s, asn, ip_version, &mut |p| {
                if check.visible(&p, asn) {
                    out.insert(p);
                }
            })?;
        }
        Ok(out)
    }

    /// Every route and route6 prefix of an origin in each source, RPKI-invalid ones included (unlike
    /// [`Engine::routes_for_origin`]): what the RPKI explorer checks.
    pub fn origin_routes(&self, sources: &[String], asn: u32) -> QResult<Vec<(String, Prefix)>> {
        let r = self.reader()?;
        let mut out = Vec::new();
        for s in sources {
            self.in_time()?;
            r.origin_prefixes(s, asn, None, &mut |p| out.push((s.clone(), p)))?;
        }
        Ok(out)
    }

    /// All objects matching a route search, restricted to route/route6 unless `classes` says otherwise.
    pub fn route_search(
        &self,
        sources: &[String],
        range: IpRange,
        lookup: RouteLookup,
        classes: Option<&[ObjectClass]>,
    ) -> QResult<Vec<ObjectRecord>> {
        let r = self.reader()?;
        let keys = self.route_hits(&r, sources, range, lookup, classes)?;
        self.fetch(&r, keys.into_iter())
    }

    /// [`Engine::route_search`] without reading the objects: (source, class, primary key) of each match.
    pub fn route_keys(
        &self,
        sources: &[String],
        range: IpRange,
        lookup: RouteLookup,
        classes: Option<&[ObjectClass]>,
    ) -> QResult<Vec<(String, ObjectClass, String)>> {
        self.route_hits(&self.reader()?, sources, range, lookup, classes)
    }

    fn route_hits(
        &self,
        r: &Reader<'_>,
        sources: &[String],
        range: IpRange,
        lookup: RouteLookup,
        classes: Option<&[ObjectClass]>,
    ) -> QResult<Vec<(String, ObjectClass, String)>> {
        let wanted = |c: ObjectClass| match classes {
            Some(list) => list.contains(&c),
            None => matches!(c, ObjectClass::Route | ObjectClass::Route6),
        };
        type Hit = (String, ObjectClass, String, u128);
        let mut hits: Vec<Hit> = Vec::new();
        // A search over a large block visits millions of index entries before any object is read.
        let mut scan = self.scan();
        let mut hit = |s: &String, c: ObjectClass, pk: &str, size: u128| {
            if !wanted(c) {
                return scan.step(0);
            }
            hits.push((s.clone(), c, pk.to_string(), size));
            scan.step(std::mem::size_of::<Hit>() + s.len() + pk.len())
        };
        for s in sources {
            match lookup {
                RouteLookup::Exact => r.ip_exact(s, range, &mut |c, pk| hit(s, c, pk, 0))?,
                RouteLookup::LessSpecificOneLevel | RouteLookup::LessSpecificWithExact => {
                    let exact = lookup == RouteLookup::LessSpecificWithExact;
                    r.ip_less_specific(s, range, exact, &mut |c, pk, rg| hit(s, c, pk, rg.last - rg.first))?
                }
                RouteLookup::MoreSpecificWithoutExact => r.ip_more_specific(s, range, &mut |c, pk, _| hit(s, c, pk, 0))?,
            }
        }
        scan.finish()?;
        if lookup == RouteLookup::LessSpecificOneLevel {
            // "One level" means every object of the smallest covering size, across all selected sources.
            if let Some(min) = hits.iter().map(|h| h.3).min() {
                hits.retain(|h| h.3 == min);
            }
        }
        Ok(hits.into_iter().map(|(s, c, p, _)| (s, c, p)).collect())
    }

    /// Every route and route6 with this RPKI status, up to `limit`: GraphQL `rpslObjects(rpkiStatus: [x])`
    /// on its own. A full scan of the route keys; only matches are read.
    pub fn routes_with_rpki_status(&self, sources: &[String], status: RpkiStatus, limit: Option<usize>) -> QResult<Vec<ObjectRecord>> {
        let r = self.reader()?;
        let deadline = self.deadline();
        let mut keys = Vec::new();
        let mut timed_out = false;
        let mut scanned = 0usize;
        'sources: for s in sources {
            let check = self.rpki_check(s);
            for c in [ObjectClass::Route, ObjectClass::Route6] {
                r.class_scan(s, c, &mut |pk| {
                    let st = if s == PSEUDO_SOURCE {
                        RpkiStatus::Valid
                    } else {
                        let parsed = pk.rsplit_once("AS").and_then(|(p, a)| Some((Prefix::parse(p)?, a.parse::<u32>().ok()?)));
                        match (&check, parsed) {
                            (Some(roas), Some((p, asn))) => roas.validate(&p, asn),
                            _ => RpkiStatus::NotFound,
                        }
                    };
                    if st == status {
                        keys.push((s.clone(), c, pk.to_string()));
                    }
                    scanned += 1;
                    if scanned.is_multiple_of(4096) && Instant::now() > deadline {
                        timed_out = true;
                    }
                    !timed_out && limit.is_none_or(|l| keys.len() < l)
                })?;
                past(deadline)?;
                if limit.is_some_and(|l| keys.len() >= l) {
                    break 'sources;
                }
            }
        }
        self.fetch(&r, keys.into_iter())
    }

    fn fetch(&self, r: &Reader<'_>, keys: impl Iterator<Item = (String, ObjectClass, String)>) -> QResult<Vec<ObjectRecord>> {
        let mut out = Vec::new();
        let mut bytes = 0usize;
        let deadline = self.deadline();
        for (s, c, pk) in keys {
            if let Some(o) = r.get(&s, c, &pk)? {
                bytes += o.text.len();
                self.charge(o.text.len())?;
                out.push(o);
            }
            if bytes > self.limits.max_response_bytes {
                return Err(QueryError::Limit("Query response exceeds the configured maximum size.".into()));
            }
            if out.len() % 4096 == 0 {
                past(deadline)?;
            }
        }
        Ok(out)
    }

    /// Inverse lookup on an indexed attribute (`-i`, `!o`, GraphQL lookups).
    pub fn attr_search(&self, sources: &[String], attr: &str, values: &[String]) -> QResult<Vec<ObjectRecord>> {
        let Some(a) = LookupAttr::from_name(attr).filter(|a| *a != LookupAttr::NameWord) else {
            let names: Vec<_> = LookupAttr::ALL.iter().map(|a| a.name()).collect();
            return Err(QueryError::Invalid(format!(
                "Inverse attribute search not supported for {attr},only supported for attributes: {}",
                names.join(", ")
            )));
        };
        let r = self.reader()?;
        // Each value once: a repeated one would scan its index entries again, and the client chooses the list.
        let mut values: Vec<String> = values.iter().map(|v| v.trim().to_uppercase()).collect();
        values.sort();
        values.dedup();
        type Key = (String, ObjectClass, String);
        let mut keys: Vec<Key> = Vec::new();
        let mut scan = self.scan();
        for s in sources {
            for v in &values {
                // Values that match nothing never reach the scan's own check.
                scan.in_time()?;
                r.attr_lookup(s, a, v, &mut |c, pk| {
                    keys.push((s.clone(), c, pk.to_string()));
                    scan.step(std::mem::size_of::<Key>() + s.len() + pk.len())
                })?;
            }
        }
        scan.finish()?;
        keys.sort();
        keys.dedup();
        self.fetch(&r, keys.into_iter())
    }

    /// Free-text query. In order: AS number, IP resource, else primary key or a word of a person/role name.
    pub fn text_search(&self, sources: &[String], value: &str) -> QResult<Vec<ObjectRecord>> {
        let r = self.reader()?;
        if let Ok(asn) = parse_asn(value, false) {
            let pk = format!("AS{asn}");
            let mut keys = Vec::new();
            for s in sources {
                r.class_scan(s, ObjectClass::AsBlock, &mut |block| {
                    if let Some((a, b)) = block.split_once(" - ") {
                        if let (Ok(a), Ok(b)) = (parse_asn(a, false), parse_asn(b, false)) {
                            if a <= asn && asn <= b {
                                keys.push((s.clone(), ObjectClass::AsBlock, block.to_string()));
                            }
                        }
                    }
                    true
                })?;
                keys.push((s.clone(), ObjectClass::AutNum, pk.clone()));
            }
            return self.fetch(&r, keys.into_iter());
        }
        if let Some(p) = Prefix::parse(value) {
            let mut keys = Vec::new();
            for s in sources {
                r.ip_less_specific(s, p.range(), true, &mut |c, pk, _| {
                    keys.push((s.clone(), c, pk.to_string()));
                    true
                })?;
            }
            return self.fetch(&r, keys.into_iter());
        }
        let mut out = Vec::new();
        let mut keys = Vec::new();
        for s in sources {
            r.by_pk(s, value, &mut |o| {
                out.push(o);
                true
            })?;
            // ponytail: IRRd's ILIKE matches any substring via a full scan; this matches whole words via an index.
            let name_words: Vec<&str> = value.split_whitespace().collect();
            if let [word] = name_words[..] {
                r.attr_lookup(s, LookupAttr::NameWord, word, &mut |c, pk| {
                    keys.push((s.clone(), c, pk.to_string()));
                    true
                })?;
            }
        }
        keys.retain(|(s, c, pk)| !out.iter().any(|o| o.source == *s && o.class == *c && o.pk == *pk));
        out.extend(self.fetch(&r, keys.into_iter())?);
        Ok(out)
    }

    // ---------- set expansion ----------

    /// Members of a set and any `mbrs-by-ref`-qualified `member-of` objects, IRRd's `set_members()`.
    /// The first source holding the set wins, as-sets before route-sets.
    fn set_members(&self, ex: &Expansion, name: &str, sources: &[String], classes: &[ObjectClass]) -> QResult<Option<(ObjectClass, Vec<String>)>> {
        for class in [ObjectClass::AsSet, ObjectClass::RouteSet] {
            if !classes.contains(&class) {
                continue;
            }
            for s in sources {
                let Some(set) = ex.reader.set(s, class, name)? else { continue };
                let mut members = set.members;
                if !set.mbrs_by_ref.is_empty() {
                    self.members_by_ref(ex.reader, s, name, class, &set.mbrs_by_ref, &mut members)?;
                }
                return Ok(Some((class, members)));
            }
        }
        Ok(None)
    }

    fn members_by_ref(
        &self,
        r: &Reader<'_>,
        source: &str,
        set_name: &str,
        set_class: ObjectClass,
        allowed: &[String],
        out: &mut Vec<String>,
    ) -> QResult<()> {
        let any = allowed.iter().any(|m| m == "ANY");
        let mut candidates = Vec::new();
        r.attr_lookup(source, LookupAttr::MemberOf, set_name, &mut |c, pk| {
            let ok = match set_class {
                ObjectClass::AsSet => c == ObjectClass::AutNum,
                _ => matches!(c, ObjectClass::Route | ObjectClass::Route6),
            };
            if ok {
                candidates.push((c, pk.to_string()));
            }
            true
        })?;
        for (c, pk) in candidates {
            let Some(o) = r.get(source, c, &pk)? else { continue };
            let Ok(parsed) = irrd_rpsl::parse_object(&o.text, Some(source)) else { continue };
            if !self.rpki_visible(&o) || !self.scope_visible(&o) {
                continue;
            }
            if any || parsed.values(LookupAttr::MntBy).any(|m| allowed.iter().any(|a| a == m)) {
                match parsed.prefix {
                    Some(p) => out.push(p.to_string()),
                    None => out.push(parsed.pk),
                }
            }
        }
        Ok(())
    }

    /// `_find_set_members`: members of all named sets, and those names that have no set object.
    fn find_set_members(&self, ex: &mut Expansion, names: &[String], limit_source: Option<&str>) -> QResult<(BTreeSet<String>, BTreeSet<String>)> {
        let mut members = BTreeSet::new();
        let mut leaves = BTreeSet::new();
        let limited: Vec<String>;
        let sources: &[String] = match limit_source {
            Some(l) => {
                limited = vec![l.to_string()];
                &limited
            }
            None => ex.sources,
        };
        // Per RFC 2622 5.3 route-sets can refer to as-sets, but as-sets only to other as-sets.
        let as_only = [ObjectClass::AsSet];
        let both = [ObjectClass::AsSet, ObjectClass::RouteSet];
        for name in names {
            let classes: &[ObjectClass] = if ex.root_class == Some(ObjectClass::AsSet) { &as_only } else { &both };
            match self.set_members(ex, name, sources, classes)? {
                None => {
                    leaves.insert(name.clone());
                }
                Some((class, m)) => {
                    members.extend(m);
                    ex.root_class.get_or_insert(class);
                }
            }
            if Instant::now() > ex.deadline {
                return Err(QueryError::Limit("Set expansion exceeded the configured time limit.".into()));
            }
        }
        ex.count += members.len();
        if ex.count > self.limits.max_set_members {
            return Err(QueryError::Limit(format!(
                "Set expansion exceeded the configured maximum of {} members.",
                self.limits.max_set_members
            )));
        }
        Ok((members, leaves))
    }

    /// `_recursive_set_resolve` as a loop. `depth` 0 means unlimited (bounded by `max_set_depth`).
    fn recursive_resolve(&self, ex: &mut Expansion, root: &str, mut depth: i64, root_source: Option<&str>) -> QResult<BTreeSet<String>> {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut result: BTreeSet<String> = BTreeSet::new();
        let mut frontier: BTreeSet<String> = BTreeSet::from([root.to_string()]);
        let mut level = 0usize;
        let mut limit_source = root_source;
        loop {
            if frontier.iter().all(|m| seen.contains(m)) {
                return Ok(result);
            }
            seen.extend(frontier.iter().cloned());
            level += 1;
            if level > self.limits.max_set_depth {
                return Err(QueryError::Limit(format!(
                    "Set expansion exceeded the configured maximum depth of {}.",
                    self.limits.max_set_depth
                )));
            }
            let names: Vec<String> = frontier.iter().cloned().collect();
            let (sub_members, leaves) = self.find_set_members(ex, &names, limit_source)?;
            limit_source = None; // Only the root object is restricted to root_source.
            let mut level_members = BTreeSet::new();
            let mut resolved_as = BTreeSet::new();
            for m in &sub_members {
                if matches!(ex.root_class, None | Some(ObjectClass::RouteSet))
                    && Prefix::parse(m.split('^').next().unwrap_or("")).is_some()
                {
                    level_members.insert(m.clone());
                    continue;
                }
                if let Ok(asn) = parse_asn(m, false) {
                    if ex.root_class == Some(ObjectClass::RouteSet) {
                        for s in ex.sources {
                            let check = self.route_check(s);
                            ex.reader.origin_prefixes(s, asn, None, &mut |p| {
                                if check.visible(&p, asn) {
                                    level_members.insert(p.to_string());
                                }
                            })?;
                        }
                        resolved_as.insert(m.clone());
                        // An AS can originate any number of routes: they count as members too.
                        if result.len() + level_members.len() > self.limits.max_set_members {
                            return Err(QueryError::Limit(format!(
                                "Set expansion exceeded the configured maximum of {} members.",
                                self.limits.max_set_members
                            )));
                        }
                        if Instant::now() > ex.deadline {
                            return Err(QueryError::Limit("Set expansion exceeded the configured time limit.".into()));
                        }
                    } else {
                        level_members.insert(m.clone());
                    }
                }
            }
            depth -= 1;
            if depth == 0 {
                result.extend(level_members);
                result.extend(sub_members);
                result.extend(leaves);
                return Ok(result);
            }
            frontier = sub_members
                .iter()
                .filter(|m| {
                    !level_members.contains(*m)
                        && !seen.contains(*m)
                        && !resolved_as.contains(*m)
                        && !ex.excluded.contains(*m)
                })
                .cloned()
                .collect();
            result.extend(level_members);
        }
    }

    /// `!i`/`recursiveSetMembers`: members of an as-set or route-set, sorted, without the set itself.
    pub fn members_for_set(
        &self,
        sources: &[String],
        name: &str,
        recursive: bool,
        depth: i64,
        excluded: &[String],
        root_source: Option<&str>,
    ) -> QResult<Arc<Vec<String>>> {
        let name = name.trim().to_uppercase();
        let mut excl_sorted: Vec<String> = excluded.iter().map(|e| e.to_uppercase()).collect();
        excl_sorted.sort();
        let routes_epoch = self.store.routes_epoch();
        let key = self.cache_key(recursive as u8, &name, sources, excl_sorted.clone(), depth.max(0) as usize, root_source);
        if let Some(hit) = self.cache.get(&key) {
            if hit.routes_epoch.is_none_or(|e| e == routes_epoch) {
                self.record_cache(true);
                return Ok(hit.value);
            }
        }
        self.record_cache(false);
        let r = self.reader()?;
        let excl: HashSet<String> = excl_sorted.into_iter().collect();
        let mut ex = Expansion { reader: &r, sources, excluded: &excl, root_class: None, deadline: self.deadline(), count: 0 };
        let mut members = if recursive {
            self.recursive_resolve(&mut ex, &name, depth, root_source)?
        } else {
            let (mut m, leaves) = self.find_set_members(&mut ex, std::slice::from_ref(&name), root_source)?;
            m.extend(leaves);
            m
        };
        members.remove(&name);
        let depends_on_routes = recursive && ex.root_class != Some(ObjectClass::AsSet);
        let value = Arc::new(members.into_iter().collect::<Vec<_>>());
        self.cache.insert(key, CachedSet { value: value.clone(), routes_epoch: depends_on_routes.then_some(routes_epoch) });
        Ok(value)
    }

    /// `!a`/`asSetPrefixes`: every prefix originated by any member of an as-set.
    pub fn routes_for_as_set(
        &self,
        sources: &[String],
        name: &str,
        ip_version: Option<u8>,
        excluded: &[String],
    ) -> QResult<BTreeSet<Prefix>> {
        let name = name.trim().to_uppercase();
        let mut excl_sorted: Vec<String> = excluded.iter().map(|e| e.to_uppercase()).collect();
        excl_sorted.sort();
        // The ASNs of the set are cached, as for `!i`: they change with the sets, not with the routes. The
        // prefixes are read each time, so the family is not part of the key.
        let key = self.cache_key(2, &name, sources, excl_sorted.clone(), 0, None);
        let deadline = self.deadline();
        let r = self.reader()?;
        let members = match self.cache.get(&key) {
            Some(hit) => {
                self.record_cache(true);
                hit.value
            }
            None => {
                self.record_cache(false);
                let excl: HashSet<String> = excl_sorted.into_iter().collect();
                let mut ex = Expansion { reader: &r, sources, excluded: &excl, root_class: Some(ObjectClass::AsSet), deadline, count: 0 };
                let members = self.recursive_resolve(&mut ex, &name, 0, None)?;
                let value = Arc::new(members.into_iter().filter(|m| parse_asn(m, false).is_ok()).collect::<Vec<_>>());
                self.cache.insert(key, CachedSet { value: value.clone(), routes_epoch: None });
                value
            }
        };
        let mut asns: Vec<u32> = members.iter().filter_map(|m| parse_asn(m, false).ok()).collect();
        asns.sort_unstable();
        asns.dedup();
        let checks: Vec<_> = sources.iter().map(|s| self.route_check(s)).collect();
        // A hash set, sorted once at the end, is cheaper than a B-tree for millions of prefixes. A prefix already
        // in it is not validated again: another route made it visible, and adding it twice changes nothing.
        let mut out: HashSet<Prefix, KeyHash> = HashSet::default();
        // ponytail: limits are checked per chunk, not per ASN, so a set may overshoot max_set_members by one chunk's
        // prefixes before the error; the answer is the same error either way.
        for chunk in asns.chunks(1024) {
            for (s, check) in sources.iter().zip(&checks) {
                r.origin_prefixes_many(s, chunk, ip_version, &mut |asn, p| {
                    if !out.contains(&p) && check.visible(&p, asn) {
                        out.insert(p);
                    }
                })?;
            }
            if out.len() > self.limits.max_set_members {
                return Err(QueryError::Limit(format!(
                    "Set expansion exceeded the configured maximum of {} prefixes.",
                    self.limits.max_set_members
                )));
            }
            if Instant::now() > deadline {
                return Err(QueryError::Limit("Set expansion exceeded the configured time limit.".into()));
            }
        }
        let mut sorted: Vec<Prefix> = out.into_iter().collect();
        sorted.sort_unstable();
        Ok(sorted.into_iter().collect())
    }

    /// Sources that hold this set, for `recursiveSetMembers`' per-source answer.
    pub fn sources_with_set(&self, sources: &[String], name: &str) -> QResult<Vec<String>> {
        let r = self.reader()?;
        let mut out = Vec::new();
        for s in sources {
            if r.set(s, ObjectClass::AsSet, name)?.is_some() || r.set(s, ObjectClass::RouteSet, name)?.is_some() {
                out.push(s.clone());
            }
        }
        Ok(out)
    }

    fn record_cache(&self, hit: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        if hit { &self.cache_hits } else { &self.cache_misses }.fetch_add(1, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irrd_rpsl::parse_object;
    use irrd_storage::{rocks::RocksConfig, Op, TimedOp};

    fn engine(limits: Limits, datasets: &[(&str, &[&str])]) -> (tempfile::TempDir, Engine) {
        let d = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
        let mut infos = vec![];
        for (source, objs) in datasets {
            let mut w = store.begin_import(source, 1 << 16).unwrap();
            for t in *objs {
                let text = format!("{t}source: {source}\n");
                w.add(&text, &parse_object(&text, None).unwrap()).unwrap();
            }
            w.finish(|_| {}).unwrap();
            infos.push(SourceInfo { name: source.to_string(), ..Default::default() });
        }
        (d, Engine::new(store, infos, limits, 16))
    }

    fn simple(objs: &'static [&'static str]) -> (tempfile::TempDir, Engine, Vec<String>) {
        let (d, e) = engine(Limits::default(), &[("T", objs)]);
        let s = e.source_names();
        (d, e, s)
    }

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    /// The engine hands out the BGP receiver's view: the same RIB the sessions write.
    #[test]
    fn bgp_view_is_shared() {
        let (_d, e, _) = simple(&[]);
        assert!(e.bgp().is_none(), "no [bgp] listen: no view");
        let view = irrd_bgp::BgpView::new();
        e.set_bgp(view.clone());
        view.write().set_state("collector", irrd_bgp::rib::SessionState::Established, 1);
        assert_eq!(e.bgp().unwrap().sessions()[0].name, "collector");
    }

    #[test]
    fn a_budget_shares_one_deadline_and_caps_text_in_flight() {
        let objs = &["route: 192.0.2.0/24\norigin: AS1\n", "route: 192.0.3.0/24\norigin: AS1\n"];
        let all = Prefix::parse("0.0.0.0/0").unwrap().range();
        let search = |e: &Engine| e.route_search(&e.source_names(), all, RouteLookup::MoreSpecificWithoutExact, None);
        // Room for one answer (two objects of 42 bytes), not two.
        let (_d, e) = engine(Limits { max_total_response_bytes: 100, ..Default::default() }, &[("T", objs)]);
        let first = e.budget();
        assert_eq!(first.enter(|| search(&e)).unwrap().len(), 2);
        let second = e.budget();
        assert!(matches!(second.enter(|| search(&e)), Err(QueryError::Limit(_))), "the first answer is still held");
        assert_eq!(search(&e).unwrap().len(), 2, "calls outside a budget are not counted");
        drop((first, second));
        assert_eq!(e.budget_stats(), (0, 1), "nothing held, one refusal counted");
        assert_eq!(e.budget().enter(|| search(&e)).unwrap().len(), 2, "room again once they are sent");
        // The deadline is the budget's, not a new one per call.
        let (_d, e) = engine(Limits { max_query_time: Duration::from_millis(30), ..Default::default() }, &[("T", objs)]);
        let b = e.budget();
        assert!(b.enter(|| e.routes_for_origin(&e.source_names(), 1, None)).is_ok());
        std::thread::sleep(Duration::from_millis(60));
        assert!(matches!(b.enter(|| e.routes_for_origin(&e.source_names(), 1, None)), Err(QueryError::Limit(_))));
        assert!(e.routes_for_origin(&e.source_names(), 1, None).is_ok());
    }

    /// 5000 routes of one origin and one maintainer: more than one 4096-entry batch of index keys.
    fn many_routes(limits: Limits) -> (tempfile::TempDir, Engine, usize) {
        let objs: Vec<String> = (0..5000).map(|i| format!("route: 10.{}.{}.0/24\norigin: AS1\nmnt-by: M\n", i / 256, i % 256)).collect();
        let refs: Vec<&str> = objs.iter().map(String::as_str).collect();
        let (d, e) = engine(limits, &[("T", &refs)]);
        (d, e, objs.iter().map(|o| o.len() + "source: T\n".len()).sum())
    }

    #[test]
    fn index_keys_of_a_large_scan_count_against_the_server_wide_limit() {
        let (_d, e, text) = many_routes(Limits::default());
        let s = e.source_names();
        let all = Prefix::parse("10.0.0.0/8").unwrap().range();
        // One batch of keys is at least this, and three batches more than twice it.
        let batch = 4096 * std::mem::size_of::<(String, ObjectClass, String)>();
        let searches: [&dyn Fn() -> QResult<Vec<ObjectRecord>>; 3] = [
            &|| e.route_search(&s, all, RouteLookup::MoreSpecificWithoutExact, None),
            &|| e.attr_search(&s, "mnt-by", &v(&["M"])),
            // A repeated value is looked up once.
            &|| e.attr_search(&s, "mnt-by", &v(&["M", "m", " M "])),
        ];
        for search in searches {
            let b = e.budget();
            assert_eq!(b.enter(search).unwrap().len(), 5000);
            let keys = e.budget_stats().0 - text;
            assert!(keys > batch && keys < 2 * batch + 4096 * 32, "{keys} bytes of keys counted");
            drop(b);
            assert_eq!(e.budget_stats().0, 0);
        }
        // Room for the text, not for the keys as well: refused, as for text.
        let (_d, e, text) = many_routes(Limits { max_total_response_bytes: text + batch / 2, ..Default::default() });
        let r = e.budget().enter(|| e.attr_search(&s, "mnt-by", &v(&["M"])));
        assert!(matches!(&r, Err(QueryError::Limit(m)) if m.starts_with("The server is answering too many large queries")));
        assert_eq!(e.budget_stats(), (0, 1));
        assert_eq!(e.attr_search(&s, "mnt-by", &v(&["M"])).unwrap().len(), 5000, "{text} bytes, outside a budget");
    }

    #[test]
    fn a_check_that_adds_nothing_is_not_another_refusal() {
        let (_d, e) = engine(Limits { max_total_response_bytes: 10, ..Default::default() }, &[("T", &["mntner: M\n"])]);
        let b = e.budget();
        assert!(e.charge_to(&b, 11).is_err());
        assert_eq!(e.budget_stats(), (11, 1));
        // Still over, and asked again without adding anything.
        assert!(e.charge_to(&b, 0).is_err());
        assert_eq!(e.budget_stats(), (11, 1));
    }

    #[test]
    fn attr_search_stops_at_the_deadline_even_when_nothing_matches() {
        let (_d, e) = engine(Limits { max_query_time: Duration::ZERO, ..Default::default() }, &[("T", &["mntner: M\n"])]);
        let b = e.budget();
        std::thread::sleep(Duration::from_millis(2));
        let r = b.enter(|| e.attr_search(&e.source_names(), "mnt-by", &v(&["NOBODY"])));
        assert!(matches!(&r, Err(QueryError::Limit(m)) if m == "Query exceeded the configured time limit."));
    }

    #[test]
    fn a_budget_caps_the_text_of_all_its_queries_together() {
        let objs = &["route: 192.0.2.0/24\norigin: AS1\n", "route: 192.0.3.0/24\norigin: AS1\n"];
        // Each answer is 84 bytes: one fits, two under one budget do not.
        let (_d, e) = engine(Limits { max_response_bytes: 100, ..Default::default() }, &[("T", objs)]);
        let search = || e.attr_search(&e.source_names(), "origin", &v(&["AS1"]));
        let b = e.budget();
        assert_eq!(b.enter(search).unwrap().len(), 2);
        let r = b.enter(search);
        assert!(matches!(&r, Err(QueryError::Limit(m)) if m == "Query response exceeds the configured maximum size."));
        assert_eq!(e.budget().enter(search).unwrap().len(), 2, "another request has its own");
        assert_eq!(search().unwrap().len(), 2);
    }

    #[test]
    fn a_client_holds_one_answer_limit_over_all_its_requests() {
        let objs = &["route: 192.0.2.0/24\norigin: AS1\n", "route: 192.0.3.0/24\norigin: AS1\n"];
        // Each answer is 84 bytes: the server has room for many, one client for one.
        let (_d, e) = engine(Limits { max_response_bytes: 100, ..Default::default() }, &[("T", objs)]);
        let search = || e.attr_search(&e.source_names(), "origin", &v(&["AS1"]));
        let (client, other) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let first = e.budget_for(client.clone());
        assert_eq!(first.enter(search).unwrap().len(), 2);
        // Its second, while the first is still being sent, is refused; another client's is not.
        let second = e.budget_for(client.clone());
        let r = second.enter(search);
        assert!(matches!(&r, Err(QueryError::Limit(m)) if m == "Too many large answers to this client are in progress at once. Retry later."));
        assert_eq!(e.budget_for(other.clone()).enter(search).unwrap().len(), 2);
        assert_eq!(e.budget_stats().1, 1, "counted as a refusal");
        // Each gives back what it took, the refused one too.
        drop(second);
        assert_eq!(client.load(Relaxed), 84);
        drop(first);
        assert_eq!((client.load(Relaxed), other.load(Relaxed), e.budget_stats().0), (0, 0, 0));
        assert_eq!(e.budget_for(client).enter(search).unwrap().len(), 2, "room again once it is sent");
    }

    #[test]
    fn route_set_prefixes_count_as_members() {
        let objs: &[&str] = &[
            "route-set: RS-X\nmembers: AS1\n",
            "route: 192.0.2.0/24\norigin: AS1\n",
            "route: 198.51.100.0/24\norigin: AS1\n",
            "route: 203.0.113.0/24\norigin: AS1\n",
        ];
        let (_d, e) = engine(Limits { max_set_members: 3, ..Default::default() }, &[("T", objs)]);
        assert_eq!(e.members_for_set(&e.source_names(), "RS-X", true, 0, &[], None).unwrap().len(), 3);
        let (_d, e) = engine(Limits { max_set_members: 2, ..Default::default() }, &[("T", objs)]);
        let r = e.members_for_set(&e.source_names(), "RS-X", true, 0, &[], None);
        assert!(matches!(r, Err(QueryError::Limit(_))), "one member, but three prefixes");
    }

    #[test]
    fn repeated_sources_count_once() {
        let (_d, e, _) = simple(&["route: 192.0.2.0/24\norigin: AS1\n"]);
        assert_eq!(e.resolve_sources(Some(&v(&["t", "T", "t"]))).unwrap(), v(&["T"]));
        assert!(e.resolve_sources(Some(&v(&["T", "NOPE"]))).is_err());
        // Thousands of unknown names are refused at the first, not compared with each other.
        let many: Vec<String> = (0..200_000).map(|i| format!("X{i}")).collect();
        let began = Instant::now();
        assert!(e.resolve_sources(Some(&many)).is_err());
        assert!(began.elapsed() < Duration::from_secs(1), "{:?}", began.elapsed());
    }

    #[test]
    fn route_search_stops_at_the_time_limit() {
        let objs: Vec<String> = (0..5000u32).map(|i| format!("route: 10.{}.{}.0/24\norigin: AS1\n", i >> 8, i & 255)).collect();
        let objs: Vec<&str> = objs.iter().map(String::as_str).collect();
        let (_d, e) = engine(Limits { max_query_time: Duration::ZERO, ..Default::default() }, &[("T", &objs)]);
        let all = Prefix::parse("0.0.0.0/0").unwrap().range();
        // No inetnum matches, so no object is read: the limit has to come from the index scan itself.
        let r = e.route_search(&e.source_names(), all, RouteLookup::MoreSpecificWithoutExact, Some(&[ObjectClass::Inetnum]));
        assert!(matches!(r, Err(QueryError::Limit(_))), "stopped while collecting");
    }

    #[test]
    fn cache_weight_counts_the_key() {
        let key = |excluded: Vec<String>| CacheKey { kind: 1, name: "AS-X".into(), sources: v(&["T"]), excluded, depth: 0, root_source: None, sets_epoch: 0, filters: 0 };
        let empty = CachedSet { value: Arc::new(vec![]), routes_epoch: None };
        let small = cache_weight(&key(vec![]), &empty);
        let big = cache_weight(&key(vec!["A".repeat(60_000)]), &empty);
        assert!(big >= small + 60_000, "{small} {big}");
    }

    #[test]
    fn nested_as_set() {
        let (_d, e, s) = simple(&[
            "as-set: AS-A\nmembers: AS1, AS-B\n",
            "as-set: AS-B\nmembers: AS2, AS-C, AS-MISSING\n",
            "as-set: AS-C\nmembers: AS3\n",
        ]);
        assert_eq!(*e.members_for_set(&s, "as-a", true, 0, &[], None).unwrap(), v(&["AS1", "AS2", "AS3"]));
        // Non-recursive returns direct members including sub-set names.
        assert_eq!(*e.members_for_set(&s, "AS-A", false, 0, &[], None).unwrap(), v(&["AS-B", "AS1"]));
        // Depth 1 stops after one level and includes names.
        assert_eq!(*e.members_for_set(&s, "AS-A", true, 1, &[], None).unwrap(), v(&["AS-B", "AS1"]));
        assert_eq!(*e.members_for_set(&s, "AS-A", true, 2, &[], None).unwrap(), v(&["AS-C", "AS-MISSING", "AS1", "AS2"]));
        assert!(e.members_for_set(&s, "AS-NOPE", true, 0, &[], None).unwrap().is_empty());
        // Exclusion drops a branch.
        assert_eq!(*e.members_for_set(&s, "AS-A", true, 0, &v(&["as-b"]), None).unwrap(), v(&["AS1"]));
    }

    #[test]
    fn cycles_terminate() {
        let (_d, e, s) = simple(&[
            "as-set: AS-A\nmembers: AS1, AS-B\n",
            "as-set: AS-B\nmembers: AS2, AS-A, AS-B\n",
            "as-set: AS-SELF\nmembers: AS-SELF, AS9\n",
        ]);
        assert_eq!(*e.members_for_set(&s, "AS-A", true, 0, &[], None).unwrap(), v(&["AS1", "AS2"]));
        assert_eq!(*e.members_for_set(&s, "AS-SELF", true, 0, &[], None).unwrap(), v(&["AS9"]));
    }

    #[test]
    fn limits_error_instead_of_truncating() {
        let objs: &[&str] = &["as-set: AS-A\nmembers: AS1, AS2, AS3, AS-B\n", "as-set: AS-B\nmembers: AS-C\n", "as-set: AS-C\nmembers: AS4\n"];
        let (_d, e) = engine(Limits { max_set_members: 2, ..Default::default() }, &[("T", objs)]);
        assert!(matches!(e.members_for_set(&e.source_names(), "AS-A", true, 0, &[], None), Err(QueryError::Limit(_))));
        let (_d, e) = engine(Limits { max_set_depth: 2, ..Default::default() }, &[("T", objs)]);
        assert!(matches!(e.members_for_set(&e.source_names(), "AS-A", true, 0, &[], None), Err(QueryError::Limit(_))));
        let (_d, e) = engine(Limits { max_query_time: Duration::ZERO, ..Default::default() }, &[("T", objs)]);
        assert!(matches!(e.members_for_set(&e.source_names(), "AS-A", true, 0, &[], None), Err(QueryError::Limit(_))));
    }

    #[test]
    fn route_set_resolves_asns_to_prefixes_and_as_set_refuses_route_sets() {
        let (_d, e, s) = simple(&[
            "route-set: RS-A\nmembers: 192.0.2.0/24^+, AS1, AS-X, RS-B\nmp-members: 2001:db8::/32\n",
            "route-set: RS-B\nmembers: 198.51.100.0/24\n",
            "as-set: AS-X\nmembers: AS2\n",
            "as-set: AS-ROOT\nmembers: AS3, RS-B\n",
            "route: 203.0.113.0/24\norigin: AS1\n",
            "route: 203.0.114.0/24\norigin: AS2\n",
            "route6: 2001:db8:1::/48\norigin: AS1\n",
        ]);
        assert_eq!(
            *e.members_for_set(&s, "RS-A", true, 0, &[], None).unwrap(),
            v(&["192.0.2.0/24^+", "198.51.100.0/24", "2001:db8:1::/48", "2001:db8::/32", "203.0.113.0/24", "203.0.114.0/24"])
        );
        assert_eq!(*e.members_for_set(&s, "AS-ROOT", true, 0, &[], None).unwrap(), v(&["AS3"]));
    }

    #[test]
    fn mbrs_by_ref_requires_matching_maintainer() {
        let (_d, e, s) = simple(&[
            "as-set: AS-REF\nmembers: AS1\nmbrs-by-ref: MNT-A\n",
            "as-set: AS-ANY\nmbrs-by-ref: ANY\n",
            "as-set: AS-NOREF\nmembers: AS1\n",
            "aut-num: AS2\nmember-of: AS-REF, AS-ANY, AS-NOREF\nmnt-by: MNT-A\n",
            "aut-num: AS3\nmember-of: AS-REF, AS-ANY\nmnt-by: MNT-B\n",
            "route-set: RS-REF\nmbrs-by-ref: MNT-A\n",
            "route: 192.0.2.0/24\norigin: AS9\nmember-of: RS-REF\nmnt-by: MNT-A\n",
        ]);
        assert_eq!(*e.members_for_set(&s, "AS-REF", true, 0, &[], None).unwrap(), v(&["AS1", "AS2"]));
        assert_eq!(*e.members_for_set(&s, "AS-ANY", true, 0, &[], None).unwrap(), v(&["AS2", "AS3"]));
        assert_eq!(*e.members_for_set(&s, "AS-NOREF", true, 0, &[], None).unwrap(), v(&["AS1"]));
        assert_eq!(*e.members_for_set(&s, "RS-REF", true, 0, &[], None).unwrap(), v(&["192.0.2.0/24"]));
    }

    #[test]
    fn source_precedence_for_duplicate_set_names() {
        let a: &[&str] = &["as-set: AS-DUP\nmembers: AS1\n"];
        let b: &[&str] = &["as-set: AS-DUP\nmembers: AS2\n", "as-set: AS-ONLYB\nmembers: AS3\n"];
        let (_d, e) = engine(Limits::default(), &[("A", a), ("B", b)]);
        let ab = v(&["A", "B"]);
        let ba = v(&["B", "A"]);
        assert_eq!(*e.members_for_set(&ab, "AS-DUP", true, 0, &[], None).unwrap(), v(&["AS1"]));
        assert_eq!(*e.members_for_set(&ba, "AS-DUP", true, 0, &[], None).unwrap(), v(&["AS2"]));
        assert_eq!(*e.members_for_set(&ab, "AS-DUP", true, 0, &[], Some("B")).unwrap(), v(&["AS2"]), "root_source");
        assert_eq!(e.sources_with_set(&ab, "AS-DUP").unwrap(), ab);
        assert_eq!(e.sources_with_set(&ab, "AS-ONLYB").unwrap(), v(&["B"]));
        // Cache keys differ by source order: both answers stay correct when repeated.
        assert_eq!(*e.members_for_set(&ab, "AS-DUP", true, 0, &[], None).unwrap(), v(&["AS1"]));
    }

    #[test]
    fn as_set_prefixes_merge_sources_and_filter_family() {
        let a: &[&str] = &["as-set: AS-A\nmembers: AS1, AS2\n", "route: 192.0.2.0/24\norigin: AS1\n", "route6: 2001:db8::/32\norigin: AS1\n"];
        let b: &[&str] = &["route: 192.0.2.0/24\norigin: AS1\n", "route: 198.51.100.0/24\norigin: AS2\n"];
        let (_d, e) = engine(Limits::default(), &[("A", a), ("B", b)]);
        let s = e.source_names();
        let f = |ver| e.routes_for_as_set(&s, "AS-A", ver, &[]).unwrap().iter().map(|p| p.to_string()).collect::<Vec<_>>();
        assert_eq!(f(Some(4)), ["192.0.2.0/24", "198.51.100.0/24"]);
        assert_eq!(f(Some(6)), ["2001:db8::/32"]);
        assert_eq!(f(None).len(), 3);
    }

    #[test]
    fn cache_never_serves_stale_results_after_changes() {
        let (_d, e, s) = simple(&[
            "as-set: AS-A\nmembers: AS1\n",
            "route-set: RS-A\nmembers: AS1\n",
            "route: 192.0.2.0/24\norigin: AS1\n",
        ]);
        let apply = |t: &str| {
            let text = format!("{t}source: T\n");
            let parsed = parse_object(&text, None).unwrap();
            e.store.apply("T", vec![TimedOp { op: Op::Upsert { text, parsed }, serial: 2, received_at: Instant::now() }], |_| {}).unwrap();
        };
        assert_eq!(*e.members_for_set(&s, "AS-A", true, 0, &[], None).unwrap(), v(&["AS1"]));
        assert_eq!(*e.members_for_set(&s, "AS-A", true, 0, &[], None).unwrap(), v(&["AS1"]));
        assert_eq!(e.cache_stats().0, 1, "second query is a cache hit");
        apply("as-set: AS-A\nmembers: AS1, AS2\n");
        assert_eq!(*e.members_for_set(&s, "AS-A", true, 0, &[], None).unwrap(), v(&["AS1", "AS2"]), "set edit");
        assert_eq!(*e.members_for_set(&s, "RS-A", true, 0, &[], None).unwrap(), v(&["192.0.2.0/24"]));
        apply("route: 198.51.100.0/24\norigin: AS1\n");
        assert_eq!(*e.members_for_set(&s, "RS-A", true, 0, &[], None).unwrap(), v(&["192.0.2.0/24", "198.51.100.0/24"]), "route-set sees new route");
        let hits = e.cache_stats().0;
        apply("route: 203.0.113.0/24\norigin: AS9\n");
        e.members_for_set(&s, "AS-A", true, 0, &[], None).unwrap();
        assert_eq!(e.cache_stats().0, hits + 1, "route edit does not evict as-set expansions");
    }

    #[test]
    fn as_set_prefixes_cache_the_expansion_and_stay_current() {
        let a: &[&str] = &["as-set: AS-A\nmembers: AS1, AS-B\n", "as-set: AS-B\nmembers: AS2\n", "route: 192.0.2.0/24\norigin: AS1\n", "route6: 2001:db8::/32\norigin: AS1\n"];
        let b: &[&str] = &["as-set: AS-A\nmembers: AS3\n", "route: 198.51.100.0/24\norigin: AS3\n", "route: 10.1.0.0/16\norigin: AS2\n"];
        let (_d, e) = engine(Limits::default(), &[("A", a), ("B", b)]);
        let (ab, ba) = (v(&["A", "B"]), v(&["B", "A"]));
        let apply = |t: &str| {
            let text = format!("{t}source: A\n");
            let parsed = parse_object(&text, None).unwrap();
            e.store.apply("A", vec![TimedOp { op: Op::Upsert { text, parsed }, serial: 2, received_at: Instant::now() }], |_| {}).unwrap();
        };
        let f = |s: &[String], ver, excl: &[&str]| e.routes_for_as_set(s, "as-a", ver, &v(excl)).unwrap().iter().map(|p| p.to_string()).collect::<Vec<_>>();
        assert_eq!(f(&ab, Some(4), &[]), ["10.1.0.0/16", "192.0.2.0/24"]);
        assert_eq!(e.cache_stats(), (0, 1));
        // The other family and a repeat reuse the expansion; the answers are those of an empty cache.
        assert_eq!(f(&ab, Some(6), &[]), ["2001:db8::/32"]);
        assert_eq!(f(&ab, None, &[]), ["10.1.0.0/16", "192.0.2.0/24", "2001:db8::/32"]);
        assert_eq!(f(&ab, Some(4), &[]), ["10.1.0.0/16", "192.0.2.0/24"]);
        assert_eq!(e.cache_stats(), (3, 1));
        // Source order, exclusions and `!i` of the same set each have their own entry.
        assert_eq!(f(&ba, Some(4), &[]), ["198.51.100.0/24"]);
        assert_eq!(f(&ab, Some(4), &["AS-B"]), ["192.0.2.0/24"]);
        assert_eq!(*e.members_for_set(&ab, "AS-A", true, 0, &[], None).unwrap(), v(&["AS1", "AS2"]));
        assert_eq!(f(&ab, Some(4), &[]), ["10.1.0.0/16", "192.0.2.0/24"]);
        assert_eq!(e.cache_stats(), (4, 4));
        // A new route shows at once, from the cached ASNs.
        apply("route: 203.0.113.0/24\norigin: AS1\n");
        assert_eq!(f(&ab, Some(4), &[]), ["10.1.0.0/16", "192.0.2.0/24", "203.0.113.0/24"]);
        assert_eq!(e.cache_stats(), (5, 4));
        // A set edit, the scope filter and ROAs each change the answer.
        apply("as-set: AS-B\nmembers: AS3\n");
        assert_eq!(f(&ab, Some(4), &[]), ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]);
        e.set_scope(Some(ScopeFilter::new(&["198.51.100.0/24".into()], &[]).unwrap()));
        assert_eq!(f(&ab, Some(4), &[]), ["192.0.2.0/24", "203.0.113.0/24"]);
        let roas = irrd_core::rpki::load_roas(br#"{"roas": [{"asn": 64496, "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "t"}]}"#, None).unwrap();
        e.set_roas(Arc::new(RoaSet::new(&roas)));
        assert_eq!(f(&ab, Some(4), &[]), ["203.0.113.0/24"]);
        // Limits are errors on a repeat too.
        let (_d, e) = engine(Limits { max_set_members: 1, ..Default::default() }, &[("A", a), ("B", b)]);
        for _ in 0..2 {
            assert!(matches!(e.routes_for_as_set(&ab, "AS-A", None, &[]), Err(QueryError::Limit(_))));
        }
    }

    #[test]
    fn an_expansion_that_outlives_a_filter_change_is_not_served() {
        let (_d, e, s) = simple(&["route-set: RS-A\nmembers: AS1\n", "as-set: AS-A\nmembers: AS1\n", "route: 192.0.2.0/24\norigin: AS1\n", "route: 10.1.0.0/16\norigin: AS1\n"]);
        let stale = || CachedSet { value: Arc::new(v(&["STALE"])), routes_epoch: None };
        let scope = || Some(ScopeFilter::new(&["10.0.0.0/8".into()], &[]).unwrap());
        let changes: [&dyn Fn(); 3] = [&|| e.set_scope(scope()), &|| e.set_roas(Arc::new(RoaSet::new(&[]))), &|| e.set_sources((*e.sources()).clone())];
        for change in changes {
            // Expansions that started before the change, and insert their results after it.
            let (members, asns) = (e.cache_key(1, "RS-A", &s, vec![], 0, None), e.cache_key(2, "AS-A", &s, vec![], 0, None));
            change();
            e.cache.insert(members, stale());
            e.cache.insert(asns, stale());
            assert_eq!(*e.members_for_set(&s, "RS-A", true, 0, &[], None).unwrap(), v(&["192.0.2.0/24"]));
            assert_eq!(e.routes_for_as_set(&s, "AS-A", None, &[]).unwrap().len(), 1);
        }
    }

    #[test]
    fn searches() {
        let (_d, e, s) = simple(&[
            "route: 10.0.0.0/8\norigin: AS1\nmnt-by: M\n",
            "route: 10.1.0.0/16\norigin: AS2\n",
            "route: 10.1.0.0/16\norigin: AS3\n",
            "route: 10.1.2.0/24\norigin: AS4\n",
            "inetnum: 10.1.2.0 - 10.1.2.255\n",
            "aut-num: AS5\n",
            "as-block: AS1 - AS10\n",
            "as-block: AS100 - AS200\n",
            "person: Jan Jansen\nnic-hdl: JJ1\n",
            "mntner: MNT\nmnt-by: MNT\n",
        ]);
        let pks = |o: Vec<ObjectRecord>| o.into_iter().map(|x| x.pk).collect::<Vec<_>>();
        let r = |p: &str| Prefix::parse(p).unwrap().range();
        assert_eq!(pks(e.route_search(&s, r("10.1.2.0/24"), RouteLookup::LessSpecificOneLevel, None).unwrap()), ["10.1.0.0/16AS2", "10.1.0.0/16AS3"]);
        assert_eq!(pks(e.route_search(&s, r("10.1.2.0/24"), RouteLookup::Exact, None).unwrap()), ["10.1.2.0/24AS4"], "inetnum not in route searches");
        assert_eq!(pks(e.route_search(&s, r("10.1.2.0/24"), RouteLookup::LessSpecificWithExact, None).unwrap()).len(), 4);
        assert_eq!(pks(e.route_search(&s, r("10.0.0.0/8"), RouteLookup::MoreSpecificWithoutExact, None).unwrap()).len(), 3);
        assert_eq!(pks(e.text_search(&s, "AS5").unwrap()), ["AS1 - AS10", "AS5"]);
        assert_eq!(pks(e.text_search(&s, "10.1.2.4").unwrap()), ["10.1.2.0 - 10.1.2.255", "10.1.2.0/24AS4", "10.1.0.0/16AS2", "10.1.0.0/16AS3", "10.0.0.0/8AS1"]);
        assert_eq!(pks(e.text_search(&s, "jj1").unwrap()), ["JJ1"]);
        assert_eq!(pks(e.text_search(&s, "jansen").unwrap()), ["JJ1"]);
        assert_eq!(pks(e.text_search(&s, "mnt").unwrap()), ["MNT"]);
        assert_eq!(pks(e.attr_search(&s, "mnt-by", &v(&["m"])).unwrap()), ["10.0.0.0/8AS1"]);
        assert!(matches!(e.attr_search(&s, "descr", &v(&["m"])), Err(QueryError::Invalid(_))));
        assert!(matches!(e.attr_search(&s, "name-word", &v(&["m"])), Err(QueryError::Invalid(_))));
        assert!(e.resolve_sources(Some(&v(&["t"]))).is_ok());
        assert!(e.resolve_sources(Some(&v(&["nope"]))).is_err());
        assert_eq!(e.key_lookup(&s, "route", "10.0.0.0/8as1", true, true).unwrap().len(), 1);
        assert!(e.key_lookup(&s, "bogus", "x", true, true).unwrap().is_empty());
    }

    #[test]
    fn rpki_filtering_follows_irrd() {
        let (_d, e) = engine(
            Limits::default(),
            &[
                ("A", &[
                    "route: 192.0.2.0/24\norigin: AS65000\nmember-of: RS-X\nmnt-by: M\n",
                    "route: 192.0.2.0/25\norigin: AS65000\n",
                    "route: 198.51.100.0/24\norigin: AS65000\n",
                    "route-set: RS-X\nmembers: AS65000\nmbrs-by-ref: ANY\n",
                    "as-set: AS-X\nmembers: AS65000\n",
                ]),
                ("B", &["route: 192.0.2.0/24\norigin: AS65000\n"]),
            ],
        );
        let s = e.source_names();
        let p = |x: &str| Prefix::parse(x).unwrap();
        // Not RPKI-aware: nothing is hidden and nothing has a status.
        assert_eq!(e.routes_for_origin(&s, 65000, None).unwrap().len(), 3);
        let r = e.key_lookup(&s, "route", "192.0.2.0/25AS65000", true, true).unwrap();
        assert_eq!(e.object_status(&r[0]), None);

        let roas = irrd_core::rpki::load_roas(br#"{"roas": [{"asn": 65000, "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "t"}]}"#, None).unwrap();
        e.set_roas(Arc::new(RoaSet::new(&roas)));
        // /25 is longer than the max length: invalid. 198.51.100.0/24 has no ROA: not_found.
        let got: Vec<String> = e.routes_for_origin(&s, 65000, None).unwrap().iter().map(|p| p.to_string()).collect();
        assert_eq!(got, ["192.0.2.0/24", "198.51.100.0/24"]);
        assert!(e.key_lookup(&s, "route", "192.0.2.0/25AS65000", true, true).unwrap().is_empty());
        let r = e.key_lookup(&s, "route", "192.0.2.0/25AS65000", false, true).unwrap();
        assert_eq!(e.object_status(&r[0]), Some(RpkiStatus::Invalid));
        assert_eq!(e.route_status("A", &p("198.51.100.0/24"), 65000), RpkiStatus::NotFound);
        assert_eq!(e.route_status("A", &p("192.0.2.0/24"), 65000), RpkiStatus::Valid);
        assert_eq!(e.route_status(PSEUDO_SOURCE, &p("10.0.0.0/8"), 1), RpkiStatus::Valid);
        assert_eq!(e.object_status(&e.key_lookup(&s, "as-set", "AS-X", true, true).unwrap()[0]), None, "only routes have a status");
        // Route-set expansion leaves out invalid routes, both by origin and by mbrs-by-ref.
        let m = e.members_for_set(&s, "RS-X", true, 0, &[], None).unwrap();
        assert!(!m.contains(&"192.0.2.0/25".to_string()), "{m:?}");
        assert!(m.contains(&"192.0.2.0/24".to_string()));
        // routes_with_rpki_status scans; invalid ones exist only in A.
        let inv = e.routes_with_rpki_status(&s, RpkiStatus::Invalid, None).unwrap();
        assert_eq!(inv.iter().map(|o| (o.source.as_str(), o.pk.as_str())).collect::<Vec<_>>(), [("A", "192.0.2.0/25AS65000")]);
        assert_eq!(e.routes_with_rpki_status(&s, RpkiStatus::Valid, Some(1)).unwrap().len(), 1, "limit");
        // An excluded source is never validated.
        let mut infos = (*e.sources()).clone();
        infos[0].rpki_excluded = true;
        e.set_sources(infos);
        assert_eq!(e.route_status("A", &p("192.0.2.0/25"), 65000), RpkiStatus::NotFound);
        assert_eq!(e.routes_for_origin(&s, 65000, None).unwrap().len(), 3);
    }

    #[test]
    fn scope_filter_follows_irrd() {
        let (_d, e) = engine(
            Limits::default(),
            &[
                ("A", &[
                    "route: 192.0.2.0/24\norigin: AS65000\n",
                    "route: 10.1.0.0/16\norigin: AS65000\nmember-of: RS-X\nmnt-by: M\n",
                    "route: 198.51.100.0/24\norigin: AS64500\n",
                    "aut-num: AS64500\n",
                    "route-set: RS-X\nmembers: AS65000\nmbrs-by-ref: ANY\n",
                    "as-set: AS-X\nmembers: AS65000, AS64500\n",
                ]),
                ("B", &["route: 10.2.0.0/16\norigin: AS65000\n"]),
            ],
        );
        let s = e.source_names();
        let strs = |v: BTreeSet<Prefix>| v.iter().map(|p| p.to_string()).collect::<Vec<_>>();
        assert_eq!(e.routes_for_origin(&s, 65000, None).unwrap().len(), 3, "no filter configured");
        e.set_scope(Some(ScopeFilter::new(&["10.0.0.0/8".into()], &["64496-64511".into()]).unwrap()));
        // Prefix lists and set expansion always leave out-of-scope routes out.
        assert_eq!(strs(e.routes_for_origin(&s, 65000, None).unwrap()), ["192.0.2.0/24"]);
        assert!(e.routes_for_origin(&s, 64500, None).unwrap().is_empty(), "origin out of scope");
        assert_eq!(strs(e.routes_for_as_set(&s, "AS-X", None, &[]).unwrap()), ["192.0.2.0/24"]);
        let m = e.members_for_set(&s, "RS-X", true, 0, &[], None).unwrap();
        assert_eq!(*m, ["192.0.2.0/24"], "neither by origin nor by mbrs-by-ref");
        // Key lookups hide them unless the caller turns the filter off.
        assert!(e.key_lookup(&s, "aut-num", "AS64500", true, true).unwrap().is_empty());
        let a = e.key_lookup(&s, "aut-num", "AS64500", true, false).unwrap();
        assert_eq!(e.scope_status(&a[0]), Some(ScopeStatus::OutScopeAs));
        assert!(e.scope_enabled("A"));
        // An excluded source is never filtered.
        let mut infos = (*e.sources()).clone();
        infos[1].scopefilter_excluded = true;
        e.set_sources(infos);
        assert!(!e.scope_enabled("B"));
        assert_eq!(strs(e.routes_for_origin(&s, 65000, None).unwrap()), ["10.2.0.0/16", "192.0.2.0/24"]);
        e.set_scope(None);
        assert!(!e.scope_enabled("A"));
    }
}
