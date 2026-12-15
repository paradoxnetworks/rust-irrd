//! The routing information base: the routes each BGP session announced, for the RPKI explorer.
//!
//! Per address family a `BTreeMap` from (network, length) to the (session, path) pairs there, with a
//! count of prefixes per length so covering lookups probe only the lengths in use (as `RpkiView` does).
//! AS paths are interned: a full table has about a million prefixes but some hundred thousand distinct
//! paths, so each route holds a 4-byte path id into a refcounted store. An origin index maps the origin
//! AS of each route to its (prefix, session) keys.
//!
//! Nothing is dropped without a count: [`Rib::apply`] returns per-reason counts in [`Applied`], which the
//! sessions log and export as metrics.
use crate::wire::{AsPath, Segment, Update, MAX_AS_PATH_LEN, PATH_TOO_LONG};
use irrd_core::Prefix;
use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::mem::size_of;
use std::sync::Arc;

/// RFC 7999 BLACKHOLE, 65535:666.
pub const BLACKHOLE: u32 = 0xFFFF_029A;

type SessionId = u32;
type PathId = u32;
/// Each session's path for one prefix, by session id.
type Slot = Box<[(SessionId, PathId)]>;

/// What one UPDATE did, counted in prefixes. Every announced prefix is counted in exactly one of
/// `announced`, `dropped_blackhole`, `treat_as_withdraw` and `path_too_long`; the last three remove any
/// route the session had for the prefix, as the announcement replaces it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Applied {
    /// Prefixes stored (new or replacing the session's earlier route).
    pub announced: usize,
    /// Prefixes in the withdrawn routes, whether or not the session had a route for them.
    pub withdrawn: usize,
    /// Announced prefixes carrying a blackhole community: not stored.
    pub dropped_blackhole: usize,
    /// Announced prefixes withdrawn under RFC 7606 treat-as-withdraw (also: an announcement without an AS
    /// path, which the decoder reports as a missing well-known attribute).
    pub treat_as_withdraw: usize,
    /// Announced prefixes withdrawn because the AS path is longer than [`MAX_AS_PATH_LEN`] (the decoder's
    /// treat-as-withdraw for that, [`PATH_TOO_LONG`], counts here too).
    pub path_too_long: usize,
}

/// One session's route for a prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub prefix: Prefix,
    pub session: String,
    pub path: Arc<AsPath>,
    /// The origin AS; `None` when the path ends in an AS_SET.
    pub origin: Option<u32>,
}

/// A session's BGP state, as the session task reports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SessionState {
    #[default]
    Idle,
    Connect,
    /// Our OPEN sent, the peer's awaited.
    OpenSent,
    /// The peer's OPEN accepted and our KEEPALIVE sent; the peer's awaited.
    OpenConfirm,
    Established,
}

impl SessionState {
    pub fn name(self) -> &'static str {
        match self {
            SessionState::Idle => "idle",
            SessionState::Connect => "connect",
            SessionState::OpenSent => "open_sent",
            SessionState::OpenConfirm => "open_confirm",
            SessionState::Established => "established",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionStatus {
    pub name: String,
    pub state: SessionState,
    /// Prefixes in the RIB from this session.
    pub prefixes: usize,
    /// UPDATE messages applied since the session's routes were last cleared: it starts again from 0 on
    /// each connection, as the routes do.
    pub updates: u64,
    /// When the session entered `state`, in milliseconds since the Unix epoch, as the session task said.
    pub since_ms: u64,
}

struct Session {
    name: String,
    state: SessionState,
    since_ms: u64,
    updates: u64,
    prefixes: usize,
    /// The paths this session's routes reference, with how many of its routes do: for [`Rib::share`].
    paths: HashMap<PathId, u32>,
    /// Estimated heap bytes of the distinct paths in `paths`.
    path_bytes: usize,
}

/// Estimated heap bytes one route costs: its prefix map key (counted whole for each session there), its
/// entry in the key's session list and its origin index entry.
const ROUTE_BYTES: usize = size_of::<((u128, u8), Slot)>() * 3 / 2 + ALLOC + size_of::<(SessionId, PathId)>() + size_of::<OriginKey>() * 3 / 2;

/// An origin index key: ordered by family, network, length, then session, so an AS's routes come out in
/// prefix order. (A struct rather than `(Prefix, SessionId)`: 32 bytes instead of 48.)
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct OriginKey {
    v6: bool,
    net: u128,
    len: u8,
    session: SessionId,
}

struct StoredPath {
    path: Arc<AsPath>,
    origin: Option<u32>,
    refs: u32,
}

/// Interned AS paths with refcounts; a path is freed when its last route goes.
#[derive(Default)]
struct PathStore {
    by_id: Vec<Option<StoredPath>>,
    free: Vec<PathId>,
    ids: HashMap<Arc<AsPath>, PathId>,
    /// Estimated heap bytes of the stored paths.
    heap: usize,
}

impl PathStore {
    /// The id of `path`, adding a reference.
    fn intern(&mut self, path: &AsPath) -> PathId {
        if let Some(&id) = self.ids.get(path) {
            self.by_id[id as usize].as_mut().expect("interned path is stored").refs += 1;
            return id;
        }
        let path = Arc::new(path.clone());
        let stored = StoredPath { origin: path.origin(), path: Arc::clone(&path), refs: 1 };
        let id = match self.free.pop() {
            Some(id) => {
                self.by_id[id as usize] = Some(stored);
                id
            }
            None => {
                self.by_id.push(Some(stored));
                PathId::try_from(self.by_id.len() - 1).expect("fewer than 2^32 distinct paths")
            }
        };
        self.heap += path_heap(&path);
        self.ids.insert(path, id);
        id
    }

    fn release(&mut self, id: PathId) {
        let slot = &mut self.by_id[id as usize];
        let stored = slot.as_mut().expect("released path is stored");
        stored.refs -= 1;
        if stored.refs == 0 {
            let stored = slot.take().expect("checked above");
            self.heap -= path_heap(&stored.path);
            self.ids.remove(&stored.path);
            self.free.push(id);
        }
    }

    fn get(&self, id: PathId) -> &StoredPath {
        self.by_id[id as usize].as_ref().expect("routed path is stored")
    }

    fn len(&self) -> usize {
        self.ids.len()
    }
}

/// Allocator overhead per allocation, header and rounding (glibc: 8-byte header, 16-byte granules).
const ALLOC: usize = 16;

/// Heap bytes of one interned path: the Arc allocation, its segment list and each segment's ASes.
fn path_heap(p: &AsPath) -> usize {
    let segs: usize = p.0.iter().map(|s| match s {
        Segment::Seq(a) | Segment::Set(a) => a.capacity() * size_of::<u32>() + ALLOC,
    }).sum();
    2 * size_of::<usize>() + size_of::<AsPath>() + ALLOC + p.0.capacity() * size_of::<Segment>() + ALLOC + segs
}

/// Estimated heap bytes of an origin index set of `len` routes: a set of up to 11 still takes a whole B-tree
/// node; larger ones are about two-thirds full. An empty set is not stored.
fn origin_set_bytes(len: usize) -> usize {
    const NODE: usize = 11;
    match len {
        0 => 0,
        1..=NODE => NODE * size_of::<OriginKey>() + 16 + ALLOC,
        _ => len * size_of::<OriginKey>() * 3 / 2,
    }
}

/// Heap bytes of a hash map's table: each slot and its control byte.
fn table<K, V>(m: &HashMap<K, V>) -> usize {
    m.capacity() * 8 / 7 * (size_of::<(K, V)>() + 1)
}

/// RFC 4271 path length: each AS of an AS_SEQUENCE counts, an AS_SET counts as one.
fn path_len(p: &AsPath) -> usize {
    p.0.iter().map(|s| match s {
        Segment::Seq(a) => a.len(),
        Segment::Set(_) => 1,
    }).sum()
}

/// The routes of every session.
pub struct Rib {
    sessions: Vec<Session>,
    /// Per family (IPv4, IPv6): (network, length) to each session's path there, by session id.
    prefixes: [BTreeMap<(u128, u8), Slot>; 2],
    /// Per family, the number of prefixes of each length.
    lengths: [[u32; 129]; 2],
    /// Origin AS to its routes.
    by_origin: HashMap<u32, BTreeSet<OriginKey>>,
    paths: PathStore,
    routes: usize,
    /// Estimated heap bytes of the origin index's sets, kept as routes are indexed and unindexed, so that
    /// [`Rib::bytes`] takes constant time.
    origin_bytes: usize,
    /// Communities that mark a blackhole route besides [`BLACKHOLE`]: the daemon's
    /// `bgp.blackhole_communities`, set by the sessions' `serve`.
    pub blackhole_communities: Vec<u32>,
}

impl Default for Rib {
    fn default() -> Self {
        Rib::new()
    }
}

impl Rib {
    pub fn new() -> Rib {
        Rib {
            sessions: Vec::new(),
            prefixes: Default::default(),
            lengths: [[0; 129]; 2],
            by_origin: HashMap::new(),
            paths: PathStore::default(),
            routes: 0,
            origin_bytes: 0,
            blackhole_communities: Vec::new(),
        }
    }

    fn session_id(&self, name: &str) -> Option<SessionId> {
        self.sessions.iter().position(|s| s.name == name).map(|i| i as SessionId)
    }

    fn session_mut(&mut self, name: &str) -> (SessionId, &mut Session) {
        let id = match self.session_id(name) {
            Some(id) => id,
            None => {
                let s = Session { name: name.to_string(), state: SessionState::Idle, since_ms: 0, updates: 0, prefixes: 0, paths: HashMap::new(), path_bytes: 0 };
                self.sessions.push(s);
                SessionId::try_from(self.sessions.len() - 1).expect("fewer than 2^32 sessions")
            }
        };
        (id, &mut self.sessions[id as usize])
    }

    /// Record a session's state, and when it entered it; the session task calls this on each change.
    pub fn set_state(&mut self, session: &str, state: SessionState, since_ms: u64) {
        let (_, s) = self.session_mut(session);
        s.state = state;
        s.since_ms = since_ms;
    }

    /// Apply one UPDATE from `session`: its withdrawn routes, then its announcements.
    pub fn apply(&mut self, session: &str, u: &Update) -> Applied {
        let (sid, s) = self.session_mut(session);
        s.updates += 1;
        let mut a = Applied { withdrawn: u.withdrawn.len(), ..Applied::default() };
        for p in &u.withdrawn {
            self.remove(sid, p);
        }
        if u.announced.is_empty() {
            return a;
        }
        let dropped = match &u.path {
            _ if u.treat_as_withdraw == Some(PATH_TOO_LONG) => Some(&mut a.path_too_long),
            _ if u.treat_as_withdraw.is_some() => Some(&mut a.treat_as_withdraw),
            None => {
                tracing::debug!(session, prefixes = u.announced.len(), "BGP UPDATE without an AS path, treated as withdraw");
                Some(&mut a.treat_as_withdraw)
            }
            Some(path) if path_len(path) > MAX_AS_PATH_LEN => {
                tracing::debug!(session, prefixes = u.announced.len(), length = path_len(path), "BGP AS path too long, treated as withdraw");
                Some(&mut a.path_too_long)
            }
            Some(_) if u.communities.iter().any(|&c| c == BLACKHOLE || self.blackhole_communities.contains(&c)) => {
                tracing::debug!(session, prefixes = u.announced.len(), "BGP blackhole routes dropped");
                Some(&mut a.dropped_blackhole)
            }
            Some(_) => None,
        };
        if let Some(count) = dropped {
            *count = u.announced.len();
            for p in &u.announced {
                self.remove(sid, p);
            }
            return a;
        }
        let path = u.path.as_ref().expect("checked above");
        for p in &u.announced {
            let id = self.paths.intern(path);
            self.insert(sid, p, id);
        }
        a.announced = u.announced.len();
        a
    }

    fn origin_key(p: &Prefix, session: SessionId) -> OriginKey {
        OriginKey { v6: p.v6, net: p.net, len: p.len, session }
    }

    fn index_origin(&mut self, origin: Option<u32>, key: OriginKey) {
        if let Some(asn) = origin {
            let set = self.by_origin.entry(asn).or_default();
            let before = origin_set_bytes(set.len());
            set.insert(key);
            self.origin_bytes = self.origin_bytes - before + origin_set_bytes(set.len());
        }
    }

    fn unindex_origin(&mut self, origin: Option<u32>, key: &OriginKey) {
        if let Some(asn) = origin {
            if let Some(set) = self.by_origin.get_mut(&asn) {
                let before = origin_set_bytes(set.len());
                set.remove(key);
                self.origin_bytes = self.origin_bytes - before + origin_set_bytes(set.len());
                if set.is_empty() {
                    self.by_origin.remove(&asn);
                }
            }
        }
    }

    /// Store `session`'s route for `p` with path `id`, whose reference the caller took.
    fn insert(&mut self, sid: SessionId, p: &Prefix, id: PathId) {
        let f = p.v6 as usize;
        let key = Self::origin_key(p, sid);
        let new_origin = self.paths.get(id).origin;
        let slot = self.prefixes[f].entry((p.net, p.len)).or_insert_with(|| Box::new([]));
        match slot.binary_search_by_key(&sid, |e| e.0) {
            Ok(i) => {
                let old = std::mem::replace(&mut slot[i].1, id);
                let old_origin = self.paths.get(old).origin;
                self.session_ref(sid, id);
                self.session_unref(sid, old);
                self.paths.release(old);
                if old_origin != new_origin {
                    self.unindex_origin(old_origin, &key);
                    self.index_origin(new_origin, key);
                }
            }
            Err(i) => {
                if slot.is_empty() {
                    self.lengths[f][p.len as usize] += 1;
                }
                let mut v = std::mem::take(slot).into_vec();
                v.insert(i, (sid, id));
                *slot = v.into_boxed_slice();
                self.sessions[sid as usize].prefixes += 1;
                self.routes += 1;
                self.session_ref(sid, id);
                self.index_origin(new_origin, key);
            }
        }
    }

    /// Remove `session`'s route for `p`, if it has one.
    fn remove(&mut self, sid: SessionId, p: &Prefix) {
        let f = p.v6 as usize;
        let Some(slot) = self.prefixes[f].get_mut(&(p.net, p.len)) else { return };
        let Ok(i) = slot.binary_search_by_key(&sid, |e| e.0) else { return };
        let mut v = std::mem::take(slot).into_vec();
        let (_, id) = v.remove(i);
        if v.is_empty() {
            self.prefixes[f].remove(&(p.net, p.len));
            self.lengths[f][p.len as usize] -= 1;
        } else {
            *slot = v.into_boxed_slice();
        }
        self.sessions[sid as usize].prefixes -= 1;
        self.routes -= 1;
        let origin = self.paths.get(id).origin;
        self.session_unref(sid, id);
        self.paths.release(id);
        self.unindex_origin(origin, &Self::origin_key(p, sid));
    }

    /// One more of `sid`'s routes references path `id` (stored).
    fn session_ref(&mut self, sid: SessionId, id: PathId) {
        let s = &mut self.sessions[sid as usize];
        let n = s.paths.entry(id).or_insert(0);
        if *n == 0 {
            s.path_bytes += path_heap(&self.paths.get(id).path);
        }
        *n += 1;
    }

    /// One fewer of `sid`'s routes references path `id` (still stored).
    fn session_unref(&mut self, sid: SessionId, id: PathId) {
        let s = &mut self.sessions[sid as usize];
        let n = s.paths.get_mut(&id).expect("the session references the path");
        *n -= 1;
        if *n == 0 {
            s.paths.remove(&id);
            s.path_bytes -= path_heap(&self.paths.get(id).path);
        }
    }

    /// Drop all of `session`'s routes (the session went down) and reset its UPDATE count; the session stays
    /// listed. Returns how many routes went.
    ///
    /// Clear a session in one call, under one [`BgpView::write`] guard together with the state change that
    /// ends it; never in chunks: readers must never see a session half cleared, or down with routes.
    pub fn clear(&mut self, session: &str) -> usize {
        let Some(sid) = self.session_id(session) else { return 0 };
        let mut n = 0;
        for f in 0..2 {
            let (lengths, paths) = (&mut self.lengths[f], &mut self.paths);
            self.prefixes[f].retain(|&(_, len), slot| {
                let Ok(i) = slot.binary_search_by_key(&sid, |e| e.0) else { return true };
                let mut v = std::mem::take(slot).into_vec();
                paths.release(v.remove(i).1);
                n += 1;
                if v.is_empty() {
                    lengths[len as usize] -= 1;
                    return false;
                }
                *slot = v.into_boxed_slice();
                true
            });
        }
        let origin_bytes = &mut self.origin_bytes;
        self.by_origin.retain(|_, set| {
            let before = origin_set_bytes(set.len());
            set.retain(|k| k.session != sid);
            *origin_bytes = *origin_bytes - before + origin_set_bytes(set.len());
            !set.is_empty()
        });
        let s = &mut self.sessions[sid as usize];
        s.prefixes = 0;
        s.updates = 0;
        s.paths = HashMap::new();
        s.path_bytes = 0;
        self.routes -= n;
        n
    }

    /// The number of prefixes `session` has in the RIB.
    pub fn count(&self, session: &str) -> usize {
        self.session_id(session).map_or(0, |sid| self.sessions[sid as usize].prefixes)
    }

    /// Distinct AS paths stored.
    pub fn path_count(&self) -> usize {
        self.paths.len()
    }

    /// Estimated heap bytes: the prefix maps with B-tree node slack (nodes hold 11 entries and are about
    /// two-thirds full), each prefix's session list, the origin index (a set of up to 11 routes still takes a
    /// whole node) and the interned paths. Kept as the RIB changes: constant time, so the sessions check the
    /// memory budget (`bgp.max_rib_mb`) after each UPDATE.
    pub fn bytes(&self) -> usize {
        let keys: usize = self.prefixes.iter().map(BTreeMap::len).sum();
        let prefix_maps = keys * size_of::<((u128, u8), Slot)>() * 3 / 2
            + keys * ALLOC
            + self.routes * size_of::<(SessionId, PathId)>();
        let paths = self.paths.heap + table(&self.paths.ids) + self.paths.by_id.capacity() * size_of::<Option<StoredPath>>();
        let session_paths: usize = self.sessions.iter().map(|s| table(&s.paths)).sum();
        prefix_maps + self.origin_bytes + table(&self.by_origin) + paths + session_paths
    }

    /// `session`'s estimated share of [`Rib::bytes`]: each of its routes, and each distinct path it
    /// references (a path shared with another session counts for both). What the memory budget compares to
    /// choose the session to end: many routes on few paths may cost less than fewer routes with long, distinct
    /// paths. Kept as the RIB changes: constant time.
    pub fn share(&self, session: &str) -> usize {
        self.session_id(session).map_or(0, |sid| {
            let s = &self.sessions[sid as usize];
            s.prefixes * ROUTE_BYTES + s.path_bytes + table(&s.paths)
        })
    }

    /// [`Rib::share`] computed by walking the RIB, for the test.
    #[cfg(test)]
    fn share_walk(&self, session: &str) -> usize {
        let Some(sid) = self.session_id(session) else { return 0 };
        let mut ids = std::collections::HashSet::new();
        let mut routes = 0;
        for m in &self.prefixes {
            for slot in m.values() {
                for &(s, id) in slot.iter() {
                    if s == sid {
                        routes += 1;
                        ids.insert(id);
                    }
                }
            }
        }
        let s = &self.sessions[sid as usize];
        assert_eq!(ids.len(), s.paths.len());
        routes * ROUTE_BYTES + ids.iter().map(|&id| path_heap(&self.paths.get(id).path)).sum::<usize>() + table(&s.paths)
    }

    /// [`Rib::bytes`] with the origin index walked rather than its kept total: what the test checks it against.
    #[cfg(test)]
    fn bytes_walk(&self) -> usize {
        let walked: usize = self.by_origin.values().map(|set| origin_set_bytes(set.len())).sum();
        self.bytes() - self.origin_bytes + walked
    }

    fn route(&self, p: Prefix, sid: SessionId, id: PathId) -> Route {
        let stored = self.paths.get(id);
        Route { prefix: p, session: self.sessions[sid as usize].name.clone(), path: Arc::clone(&stored.path), origin: stored.origin }
    }

    fn routes_at(&self, p: Prefix) -> impl Iterator<Item = Route> + '_ {
        let slot = self.prefixes[p.v6 as usize].get(&(p.net, p.len));
        slot.into_iter().flat_map(move |s| s.iter().map(move |&(sid, id)| self.route(p, sid, id)))
    }

    /// The routes for exactly `p`, by session.
    pub fn exact(&self, p: &Prefix) -> Vec<Route> {
        self.routes_at(*p).collect()
    }

    /// The routes whose prefix contains `p`, `p` itself included: by prefix length, then session.
    pub fn covering(&self, p: &Prefix) -> Vec<Route> {
        let f = p.v6 as usize;
        (0..=p.len).filter(|&len| self.lengths[f][len as usize] > 0).flat_map(|len| self.routes_at(p.truncate(len))).collect()
    }

    /// The routes for prefixes strictly inside `p`, in address order: the first `limit`, and how many there
    /// are.
    pub fn more_specific(&self, p: &Prefix, limit: usize) -> (Vec<Route>, usize) {
        let r = p.range();
        let (mut out, mut total) = (Vec::new(), 0);
        // Every key from `p`'s network up to its last address with a longer length lies inside `p`.
        for (&(net, len), slot) in self.prefixes[p.v6 as usize].range((r.first, 0)..=(r.last, u8::MAX)) {
            if len <= p.len {
                continue;
            }
            total += slot.len();
            for &(sid, id) in slot.iter().take(limit.saturating_sub(out.len())) {
                out.push(self.route(Prefix { v6: p.v6, net, len }, sid, id));
            }
        }
        (out, total)
    }

    /// The routes originated by `asn`, in prefix order (IPv4 first): the first `limit`, and how many there
    /// are.
    pub fn by_origin(&self, asn: u32, limit: usize) -> (Vec<Route>, usize) {
        let Some(set) = self.by_origin.get(&asn) else { return (Vec::new(), 0) };
        let routes = set.iter().take(limit).map(|k| {
            let slot = &self.prefixes[k.v6 as usize][&(k.net, k.len)];
            let i = slot.binary_search_by_key(&k.session, |e| e.0).expect("indexed route exists");
            self.route(Prefix { v6: k.v6, net: k.net, len: k.len }, k.session, slot[i].1)
        });
        (routes.collect(), set.len())
    }

    /// The session names by id, for [`Scanned::into_routes`].
    fn names(&self) -> Vec<String> {
        self.sessions.iter().map(|s| s.name.clone()).collect()
    }

    fn compact(&self, p: Prefix, sid: SessionId, id: PathId) -> CompactRoute {
        let stored = self.paths.get(id);
        (p, sid, Arc::clone(&stored.path), stored.origin)
    }

    /// [`Rib::more_specific`] for an answer computed after the lock is released: compact (no session names
    /// copied per route), whole prefixes until at least `max` routes, so that merging them across sessions
    /// sees every session of each prefix. And how many routes there are.
    pub fn more_specific_scan(&self, p: &Prefix, max: usize) -> (Scanned, usize) {
        let r = p.range();
        let (mut routes, mut total) = (Vec::new(), 0);
        for (&(net, len), slot) in self.prefixes[p.v6 as usize].range((r.first, 0)..=(r.last, u8::MAX)) {
            if len <= p.len {
                continue;
            }
            total += slot.len();
            if routes.len() < max {
                let q = Prefix { v6: p.v6, net, len };
                routes.extend(slot.iter().map(|&(sid, id)| self.compact(q, sid, id)));
            }
        }
        (Scanned { names: self.names(), routes }, total)
    }

    /// The distinct (prefix, path) pairs strictly inside `p`: the routes of [`Rib::more_specific`] merged
    /// across sessions. A walk of the range that allocates nothing (paths are interned: one id per path).
    pub fn more_specific_rows(&self, p: &Prefix) -> usize {
        let r = p.range();
        self.prefixes[p.v6 as usize]
            .range((r.first, 0)..=(r.last, u8::MAX))
            .filter(|(&(_, len), _)| len > p.len)
            .map(|(_, slot)| (0..slot.len()).filter(|&i| !slot[..i].iter().any(|e| e.1 == slot[i].1)).count())
            .sum()
    }

    /// [`Rib::by_origin`] for an answer computed after the lock is released: compact, whole prefixes until
    /// at least `max` routes. And how many routes there are.
    pub fn by_origin_scan(&self, asn: u32, max: usize) -> (Scanned, usize) {
        let Some(set) = self.by_origin.get(&asn) else { return (Scanned { names: Vec::new(), routes: Vec::new() }, 0) };
        let mut routes = Vec::new();
        let mut last = None;
        for k in set {
            let q = Prefix { v6: k.v6, net: k.net, len: k.len };
            if routes.len() >= max && last != Some(q) {
                break;
            }
            let slot = &self.prefixes[k.v6 as usize][&(k.net, k.len)];
            let i = slot.binary_search_by_key(&k.session, |e| e.0).expect("indexed route exists");
            routes.push(self.compact(q, k.session, slot[i].1));
            last = Some(q);
        }
        (Scanned { names: self.names(), routes }, set.len())
    }

    /// Every route of `session`, in prefix order (IPv4 first): for the RIB dump an operator compares with a
    /// collector's table. A walk of the whole RIB.
    pub fn session_routes(&self, session: &str) -> Vec<(Prefix, Arc<AsPath>)> {
        let Some(sid) = self.session_id(session) else { return Vec::new() };
        let mut out = Vec::with_capacity(self.sessions[sid as usize].prefixes);
        for (f, m) in self.prefixes.iter().enumerate() {
            for (&(net, len), slot) in m {
                if let Ok(i) = slot.binary_search_by_key(&sid, |e| e.0) {
                    out.push((Prefix { v6: f == 1, net, len }, Arc::clone(&self.paths.get(slot[i].1).path)));
                }
            }
        }
        out
    }

    /// Whether `session` is known (configured, or has applied an update).
    pub fn has_session(&self, session: &str) -> bool {
        self.session_id(session).is_some()
    }

    /// Every session that has applied an update or reported a state, by name.
    pub fn sessions(&self) -> Vec<SessionStatus> {
        let mut out: Vec<SessionStatus> = self
            .sessions
            .iter()
            .map(|s| SessionStatus { name: s.name.clone(), state: s.state, prefixes: s.prefixes, updates: s.updates, since_ms: s.since_ms })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }
}

type CompactRoute = (Prefix, SessionId, Arc<AsPath>, Option<u32>);

/// Routes copied out of the RIB without their sessions' names, which [`Scanned::into_routes`] resolves once
/// the lock is released: the copy under the lock allocates no string per route.
pub struct Scanned {
    names: Vec<String>,
    routes: Vec<CompactRoute>,
}

impl Scanned {
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// The routes, each with its session's name.
    pub fn into_routes(self) -> Vec<Route> {
        let names = self.names;
        self.routes.into_iter().map(|(prefix, sid, path, origin)| Route { prefix, session: names[sid as usize].clone(), path, origin }).collect()
    }
}

/// A shared handle on the RIB: the sessions write through [`BgpView::write`], the web API reads. A lock
/// rather than snapshots: a copy of two full tables would double the memory the budget allows. Each read
/// holds the lock for one lookup only.
///
/// The lock is a blocking one, and a session's clear holds it for about half a second with a full table:
/// async code never waits for it on a runtime worker. It takes [`BgpView::try_write`] or
/// [`BgpView::try_read`], and waits on the blocking pool (`spawn_blocking`, the web layer's `blocking()`)
/// when the lock is taken.
#[derive(Clone, Default)]
pub struct BgpView(Arc<RwLock<Rib>>);

impl BgpView {
    pub fn new() -> BgpView {
        BgpView::default()
    }

    /// A view on a RIB filled by a test.
    #[cfg(any(test, feature = "test-util"))]
    pub fn from_rib(rib: Rib) -> BgpView {
        BgpView(Arc::new(RwLock::new(rib)))
    }

    /// Write access, for the session tasks.
    pub fn write(&self) -> RwLockWriteGuard<'_, Rib> {
        self.0.write()
    }

    /// Write access if no one holds the lock now: async code takes this, and waits for the lock only off the
    /// workers (as the sessions' `with_rib` does).
    pub fn try_write(&self) -> Option<RwLockWriteGuard<'_, Rib>> {
        self.0.try_write()
    }

    /// Read access if no writer holds the lock now, for async code that must not wait for it.
    pub fn try_read(&self) -> Option<RwLockReadGuard<'_, Rib>> {
        self.0.try_read()
    }

    /// Read access, for an answer that needs several lookups from one consistent RIB: hold it only to copy
    /// out what that answer needs (cut at its limit), never across an await or serialisation.
    pub fn read(&self) -> RwLockReadGuard<'_, Rib> {
        self.0.read()
    }

    pub fn exact(&self, p: &Prefix) -> Vec<Route> {
        self.0.read().exact(p)
    }

    pub fn covering(&self, p: &Prefix) -> Vec<Route> {
        self.0.read().covering(p)
    }

    pub fn more_specific(&self, p: &Prefix, limit: usize) -> (Vec<Route>, usize) {
        self.0.read().more_specific(p, limit)
    }

    pub fn by_origin(&self, asn: u32, limit: usize) -> (Vec<Route>, usize) {
        self.0.read().by_origin(asn, limit)
    }

    pub fn sessions(&self) -> Vec<SessionStatus> {
        self.0.read().sessions()
    }

    pub fn bytes(&self) -> usize {
        self.0.read().bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{AsPath, Segment, Update};

    fn p(s: &str) -> Prefix {
        Prefix::parse(s).unwrap()
    }

    fn path(ases: &[u32]) -> AsPath {
        AsPath(vec![Segment::Seq(ases.to_vec())])
    }

    fn announce(prefixes: &[&str], ases: &[u32]) -> Update {
        Update { announced: prefixes.iter().map(|s| p(s)).collect(), path: Some(path(ases)), ..Update::default() }
    }

    fn withdraw(prefixes: &[&str]) -> Update {
        Update { withdrawn: prefixes.iter().map(|s| p(s)).collect(), ..Update::default() }
    }

    /// (prefix, session, path, origin) of each route, for comparisons.
    fn flat(routes: &[Route]) -> Vec<(String, String, Vec<Segment>, Option<u32>)> {
        routes.iter().map(|r| (r.prefix.to_string(), r.session.clone(), r.path.0.clone(), r.origin)).collect()
    }

    #[test]
    fn announce_withdraw_replace() {
        let mut rib = Rib::new();
        let a = rib.apply("a", &announce(&["192.0.2.0/24", "2001:db8::/32"], &[64500, 64501]));
        assert_eq!(a, Applied { announced: 2, ..Applied::default() });
        assert_eq!(rib.count("a"), 2);
        assert_eq!(
            flat(&rib.exact(&p("192.0.2.0/24"))),
            vec![("192.0.2.0/24".into(), "a".into(), vec![Segment::Seq(vec![64500, 64501])], Some(64501))]
        );

        // A new announcement of the same prefix replaces the route; the old path goes when unused.
        rib.apply("a", &announce(&["192.0.2.0/24"], &[64500, 64502]));
        assert_eq!(rib.count("a"), 2);
        let r = rib.exact(&p("192.0.2.0/24"));
        assert_eq!((r.len(), r[0].origin), (1, Some(64502)));
        assert_eq!(rib.path_count(), 2);

        // The same prefix from another session is a second route.
        rib.apply("b", &announce(&["192.0.2.0/24"], &[65000, 64502]));
        assert_eq!(rib.exact(&p("192.0.2.0/24")).len(), 2);

        // Withdrawals, including of a prefix that isn't there, are counted; the IPv6 route goes.
        let a = rib.apply("a", &withdraw(&["2001:db8::/32", "198.51.100.0/24"]));
        assert_eq!(a, Applied { withdrawn: 2, ..Applied::default() });
        assert_eq!(rib.count("a"), 1);
        assert!(rib.exact(&p("2001:db8::/32")).is_empty());
        assert_eq!(rib.path_count(), 2, "64500 64501 is unused now");

        // Withdrawn first, then announced, as in the message.
        let both = Update { withdrawn: vec![p("192.0.2.0/24")], ..announce(&["192.0.2.0/24"], &[64500, 64503]) };
        assert_eq!(rib.apply("a", &both), Applied { announced: 1, withdrawn: 1, ..Applied::default() });
        assert_eq!(rib.exact(&p("192.0.2.0/24")).iter().find(|r| r.session == "a").unwrap().origin, Some(64503));

        let s = rib.sessions();
        assert_eq!(s.iter().map(|s| (s.name.as_str(), s.prefixes, s.updates)).collect::<Vec<_>>(), vec![("a", 1, 4), ("b", 1, 1)]);
    }

    #[test]
    fn paths_are_interned() {
        let mut rib = Rib::new();
        let prefixes: Vec<Prefix> = (0..1000u128).map(|i| Prefix { v6: false, net: (10 << 24) | (i << 8), len: 24 }).collect();
        for chunk in prefixes.chunks(100) {
            // Separate updates with equal paths share the one stored path.
            rib.apply("a", &Update { announced: chunk.to_vec(), path: Some(path(&[64500, 64501, 64502])), ..Update::default() });
        }
        assert_eq!((rib.count("a"), rib.path_count()), (1000, 1));
        let r = rib.exact(&prefixes[0]);
        let s = rib.exact(&prefixes[999]);
        assert!(Arc::ptr_eq(&r[0].path, &s[0].path), "one Arc for all routes");
        let with_paths = rib.bytes();

        rib.apply("a", &Update { withdrawn: prefixes.clone(), ..Update::default() });
        assert_eq!((rib.count("a"), rib.path_count()), (0, 0));
        assert!(rib.bytes() < with_paths);

        // A freed path id is reused.
        rib.apply("a", &announce(&["192.0.2.0/24"], &[1, 2]));
        rib.apply("a", &announce(&["198.51.100.0/24"], &[3, 4]));
        assert_eq!(rib.path_count(), 2);
    }

    /// `bytes()` is kept current as routes come and go (the session checks it after each UPDATE): it always
    /// equals the estimate computed by walking the RIB.
    #[test]
    fn bytes_kept_incrementally() {
        let mut rib = Rib::new();
        let mut seed = 7u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            seed >> 33
        };
        for step in 0..3000 {
            let session = ["a", "b", "c"][(next() % 3) as usize];
            let prefixes: Vec<Prefix> = (0..1 + next() % 8).map(|_| Prefix { v6: false, net: (10 << 24) | ((next() % 64) << 8) as u128, len: 24 }).collect();
            let origin = 64500 + (next() % 20) as u32;
            let u = match next() % 10 {
                0..=5 => Update { announced: prefixes, path: Some(path(&[64496, (next() % 4) as u32, origin])), ..Update::default() },
                6..=8 => Update { withdrawn: prefixes, ..Update::default() },
                _ => {
                    rib.clear(session);
                    assert_eq!(rib.bytes(), rib.bytes_walk(), "step {step}: clear");
                    continue;
                }
            };
            rib.apply(session, &u);
            assert_eq!(rib.bytes(), rib.bytes_walk(), "step {step}");
            for s in ["a", "b", "c"] {
                assert_eq!(rib.share(s), rib.share_walk(s), "step {step}: share of {s}");
            }
        }
        assert!(rib.origin_bytes > 0);
        for s in ["a", "b", "c"] {
            rib.clear(s);
        }
        assert_eq!(rib.origin_bytes, 0);
    }

    /// A session's share counts its routes and each distinct path it references; a path two sessions share
    /// counts for both. Few routes with long distinct paths can outweigh many routes on one short path.
    #[test]
    fn share_counts_routes_and_paths() {
        let mut rib = Rib::new();
        let cheap: Vec<Prefix> = (0..200u128).map(|i| Prefix { v6: false, net: (10 << 24) | (i << 8), len: 24 }).collect();
        rib.apply("cheap", &Update { announced: cheap, path: Some(path(&[64500, 64501])), ..Update::default() });
        for i in 0..40u32 {
            let long: Vec<u32> = (0..200).map(|k| 1_000_000 + i * 1000 + k).collect();
            rib.apply("costly", &Update { announced: vec![Prefix { v6: false, net: (11 << 24) | (u128::from(i) << 8), len: 24 }], path: Some(path(&long)), ..Update::default() });
        }
        assert!(rib.count("costly") < rib.count("cheap"));
        assert!(rib.share("costly") > rib.share("cheap"), "{} vs {}", rib.share("costly"), rib.share("cheap"));
        // A shared path counts for each session that references it.
        rib.apply("other", &announce(&["192.0.2.0/24"], &[64500, 64501]));
        assert!(rib.share("other") >= path_heap(&path(&[64500, 64501])));
        assert_eq!(rib.share("nobody"), 0);
        rib.clear("costly");
        assert_eq!(rib.share("costly"), 0);
    }

    /// One session's routes in prefix order, IPv4 first, for the RIB dump.
    #[test]
    fn session_routes_in_order() {
        let mut rib = Rib::new();
        rib.apply("a", &announce(&["2001:db8::/32", "198.51.100.0/24", "192.0.2.0/24"], &[64500, 64501]));
        rib.apply("b", &announce(&["192.0.2.0/24", "203.0.113.0/24"], &[64502]));
        let got: Vec<(String, Vec<Segment>)> = rib.session_routes("a").into_iter().map(|(p, path)| (p.to_string(), path.0.clone())).collect();
        let want = path(&[64500, 64501]).0;
        assert_eq!(got, vec![("192.0.2.0/24".into(), want.clone()), ("198.51.100.0/24".into(), want.clone()), ("2001:db8::/32".into(), want)]);
        assert!(rib.session_routes("nobody").is_empty());
    }

    #[test]
    fn blackhole_dropped() {
        let mut rib = Rib::new();
        // 64500:666 is a blackhole community only once configured.
        let u = Update { communities: vec![0xFBF4_029A], ..announce(&["192.0.2.0/24"], &[64500]) };
        assert_eq!(rib.apply("a", &u), Applied { announced: 1, ..Applied::default() });
        rib.blackhole_communities = vec![0xFBF4_029A];
        for community in [0xFFFF_029A, 0xFBF4_029A] {
            let u = Update { communities: vec![0xFDE8_0001, community], ..announce(&["192.0.2.0/24", "198.51.100.1/32"], &[64500]) };
            assert_eq!(rib.apply("a", &u), Applied { dropped_blackhole: 2, ..Applied::default() });
            // The blackhole announcement replaces the earlier route: the RIB must not keep a stale one.
            assert_eq!(rib.count("a"), 0, "{community:x}");
            assert_eq!(rib.path_count(), 0);
        }
        // Other communities are fine; 65535:667 and 666:666 aren't blackhole communities.
        let u = Update { communities: vec![0xFFFF_029B, 0x029A_029A], ..announce(&["192.0.2.0/24"], &[64500]) };
        assert_eq!(rib.apply("a", &u), Applied { announced: 1, ..Applied::default() });
    }

    #[test]
    fn treat_as_withdraw_and_long_paths_are_counted() {
        let mut rib = Rib::new();
        rib.apply("a", &announce(&["192.0.2.0/24", "198.51.100.0/24"], &[64500]));
        let u = Update { treat_as_withdraw: Some("missing well-known attribute"), ..announce(&["192.0.2.0/24"], &[64500]) };
        let u = Update { withdrawn: vec![p("203.0.113.0/24")], ..u };
        assert_eq!(rib.apply("a", &u), Applied { withdrawn: 1, treat_as_withdraw: 1, ..Applied::default() });
        assert_eq!(rib.count("a"), 1);

        // No AS_PATH: the decoder sets treat-as-withdraw for that; the RIB doesn't store a route without one.
        let u = Update { path: None, ..announce(&["198.51.100.0/24"], &[]) };
        assert_eq!(rib.apply("a", &u), Applied { treat_as_withdraw: 1, ..Applied::default() });
        assert_eq!(rib.count("a"), 0);

        // 255 ASes is the limit, an AS_SET counting as one (RFC 4271 path length).
        let at_limit = AsPath(vec![Segment::Seq((1..=254).collect()), Segment::Set(vec![1000, 1001, 1002])]);
        let u = Update { path: Some(at_limit), ..announce(&["192.0.2.0/24"], &[]) };
        assert_eq!(rib.apply("a", &u), Applied { announced: 1, ..Applied::default() });
        let too_long = AsPath(vec![Segment::Seq((1..=255).collect()), Segment::Set(vec![1000])]);
        let u = Update { path: Some(too_long), ..announce(&["192.0.2.0/24", "2001:db8::/32"], &[]) };
        assert_eq!(rib.apply("a", &u), Applied { path_too_long: 2, ..Applied::default() });
        assert_eq!((rib.count("a"), rib.path_count()), (0, 0));

        // The decoder refuses a path over 255 ASes as treat-as-withdraw; that counts as too long.
        rib.apply("a", &announce(&["192.0.2.0/24"], &[64500]));
        let u = Update { treat_as_withdraw: Some(crate::wire::PATH_TOO_LONG), path: None, ..announce(&["192.0.2.0/24"], &[]) };
        assert_eq!(rib.apply("a", &u), Applied { path_too_long: 1, ..Applied::default() });
        assert_eq!(rib.count("a"), 0);
    }

    #[test]
    fn clear_is_per_session() {
        let mut rib = Rib::new();
        rib.apply("a", &announce(&["192.0.2.0/24", "2001:db8::/32"], &[64500, 64501]));
        rib.apply("b", &announce(&["192.0.2.0/24", "198.51.100.0/24"], &[64500, 64501]));
        rib.apply("b", &announce(&["203.0.113.0/24"], &[65000]));
        assert_eq!(rib.path_count(), 2);
        assert_eq!(rib.clear("b"), 3);
        assert_eq!(rib.clear("nobody"), 0);
        assert_eq!((rib.count("a"), rib.count("b")), (2, 0));
        assert_eq!(rib.path_count(), 1);
        assert_eq!(flat(&rib.exact(&p("192.0.2.0/24")))[0].1, "a");
        assert!(rib.exact(&p("198.51.100.0/24")).is_empty());
        assert_eq!(rib.by_origin(65000, 10), (vec![], 0));
        assert_eq!(rib.by_origin(64501, 10).1, 2);
        assert_eq!(rib.covering(&p("198.51.100.0/25")).len(), 0, "the /24 length is still used by a's route");
        // The session stays listed, with no prefixes.
        assert_eq!(rib.sessions().iter().map(|s| (s.name.as_str(), s.prefixes)).collect::<Vec<_>>(), vec![("a", 2), ("b", 0)]);
        assert_eq!(rib.clear("a"), 2);
        assert_eq!((rib.path_count(), rib.covering(&p("192.0.2.0/24")).len()), (0, 0));
    }

    /// A session's UPDATE count goes with its routes: after a reconnect it counts the new session's.
    #[test]
    fn clear_resets_updates() {
        let mut rib = Rib::new();
        rib.apply("a", &announce(&["192.0.2.0/24"], &[64500]));
        rib.apply("a", &withdraw(&["192.0.2.0/24"]));
        rib.apply("b", &announce(&["192.0.2.0/24"], &[64500]));
        rib.clear("a");
        let s = rib.sessions();
        assert_eq!(s.iter().map(|s| (s.name.as_str(), s.updates)).collect::<Vec<_>>(), vec![("a", 0), ("b", 1)]);
    }

    #[test]
    fn covering_and_more_specific() {
        let mut rib = Rib::new();
        rib.apply("a", &announce(&["10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.3.0/24", "10.2.0.0/16", "11.0.0.0/8"], &[1]));
        rib.apply("b", &announce(&["10.1.0.0/16", "10.1.2.0/24"], &[2]));
        rib.apply("a", &announce(&["2001:db8::/32", "2001:db8:1::/48"], &[3]));

        let cov = rib.covering(&p("10.1.2.0/24"));
        let got: Vec<_> = cov.iter().map(|r| (r.prefix.to_string(), r.session.as_str())).collect();
        assert_eq!(
            got,
            vec![("10.0.0.0/8".into(), "a"), ("10.1.0.0/16".into(), "a"), ("10.1.0.0/16".into(), "b"), ("10.1.2.0/24".into(), "a"), ("10.1.2.0/24".into(), "b")]
        );
        assert_eq!(rib.covering(&p("10.1.2.128/25")).len(), 5, "an address inside, not itself in the RIB");
        assert_eq!(rib.covering(&p("2001:db8:1::/48")).len(), 2, "families kept apart");
        assert!(rib.covering(&p("12.0.0.0/8")).is_empty());

        // Strictly more specific, in address order, the first `limit` of them and the total.
        let (ms, total) = rib.more_specific(&p("10.0.0.0/8"), 3);
        assert_eq!(total, 6);
        assert_eq!(ms.iter().map(|r| (r.prefix.to_string(), r.session.as_str())).collect::<Vec<_>>(), vec![
            ("10.1.0.0/16".into(), "a"),
            ("10.1.0.0/16".into(), "b"),
            ("10.1.2.0/24".into(), "a")
        ]);
        let (ms, total) = rib.more_specific(&p("10.1.0.0/16"), 100);
        assert_eq!((ms.len(), total), (3, 3));
        assert_eq!(rib.more_specific(&p("10.1.3.0/24"), 10), (vec![], 0));
        assert_eq!(rib.more_specific(&p("0.0.0.0/0"), 0).1, 8, "IPv4 only");
        assert_eq!(rib.more_specific(&p("::/0"), 10).1, 2);
    }

    /// The scans for answers computed after the lock: whole prefixes, session names resolved afterwards,
    /// and the merged rows (prefix and path) counted without copying.
    #[test]
    fn scans_take_whole_prefixes_and_count_rows() {
        let mut rib = Rib::new();
        for s in ["rc1", "rc2"] {
            rib.apply(s, &announce(&["10.0.0.0/16", "10.1.0.0/16"], &[1, 2]));
        }
        rib.apply("rc3", &announce(&["10.0.0.0/16"], &[3, 2]));
        rib.apply("rc1", &announce(&["10.2.0.0/16"], &[1, 2]));
        let all = p("10.0.0.0/8");
        // 10.0/16: two paths; 10.1/16 and 10.2/16: one each.
        assert_eq!(rib.more_specific_rows(&all), 4);
        assert_eq!((rib.more_specific_rows(&p("10.0.0.0/16")), rib.more_specific_rows(&p("::/0"))), (0, 0));
        // Cut at one route, the scan still takes all of 10.0.0.0/16's three.
        let (scan, total) = rib.more_specific_scan(&all, 1);
        assert_eq!((scan.len(), total), (3, 6));
        assert_eq!(flat(&scan.into_routes()), flat(&rib.more_specific(&all, 3).0));
        let (scan, total) = rib.more_specific_scan(&all, 100);
        assert_eq!((scan.len(), total), (6, 6));
        assert_eq!(flat(&scan.into_routes()), flat(&rib.more_specific(&all, 100).0));
        let (scan, total) = rib.by_origin_scan(2, 1);
        assert_eq!((scan.len(), total), (3, 6));
        assert_eq!(flat(&scan.into_routes()), flat(&rib.by_origin(2, 3).0));
        let (scan, total) = rib.by_origin_scan(2, 100);
        assert_eq!(flat(&scan.into_routes()), flat(&rib.by_origin(2, 100).0));
        assert_eq!(total, 6);
        assert_eq!(rib.by_origin_scan(9, 10).1, 0);
        assert!(rib.more_specific_scan(&all, 0).0.is_empty());
    }

    #[test]
    fn by_origin_index_follows_replacements() {
        let mut rib = Rib::new();
        rib.apply("a", &announce(&["192.0.2.0/24", "2001:db8::/32", "198.51.100.0/24"], &[64500, 64501]));
        rib.apply("b", &announce(&["192.0.2.0/24"], &[64502, 64501]));
        let (r, total) = rib.by_origin(64501, 10);
        assert_eq!(total, 4);
        assert_eq!(r.iter().map(|r| (r.prefix.to_string(), r.session.as_str())).collect::<Vec<_>>(), vec![
            ("192.0.2.0/24".into(), "a"),
            ("192.0.2.0/24".into(), "b"),
            ("198.51.100.0/24".into(), "a"),
            ("2001:db8::/32".into(), "a")
        ]);
        assert_eq!(rib.by_origin(64501, 1).0.len(), 1);
        assert_eq!(rib.by_origin(64501, 1).1, 4);

        // Re-announced from another origin: the route moves in the index.
        rib.apply("a", &announce(&["192.0.2.0/24"], &[64500, 64999]));
        assert_eq!(rib.by_origin(64501, 10).1, 3);
        assert_eq!(flat(&rib.by_origin(64999, 10).0), vec![(
            "192.0.2.0/24".into(),
            "a".into(),
            vec![Segment::Seq(vec![64500, 64999])],
            Some(64999)
        )]);
        // Same origin, a different path: still indexed once.
        rib.apply("a", &announce(&["192.0.2.0/24"], &[64511, 64999]));
        assert_eq!(rib.by_origin(64999, 10).1, 1);
        // An AS_SET at the end has no origin: not in the index.
        let set = Update { path: Some(AsPath(vec![Segment::Seq(vec![64500]), Segment::Set(vec![64999, 1])])), ..announce(&["192.0.2.0/24"], &[]) };
        rib.apply("a", &set);
        assert_eq!(rib.by_origin(64999, 10).1, 0);
        assert_eq!(rib.exact(&p("192.0.2.0/24")).iter().find(|r| r.session == "a").unwrap().origin, None);
        rib.apply("b", &withdraw(&["192.0.2.0/24"]));
        assert_eq!(rib.by_origin(64501, 10).1, 2);
        assert_eq!(rib.by_origin(4_000_000, 10), (vec![], 0));
    }

    #[test]
    fn session_status_and_shared_view() {
        let view = BgpView::new();
        let other = view.clone();
        view.write().set_state("a", SessionState::Connect, 1_000);
        view.write().apply("a", &announce(&["192.0.2.0/24"], &[64500]));
        view.write().set_state("a", SessionState::Established, 2_000);
        assert_eq!(other.sessions(), vec![SessionStatus {
            name: "a".into(),
            state: SessionState::Established,
            prefixes: 1,
            updates: 1,
            since_ms: 2_000
        }]);
        assert_eq!(SessionState::OpenSent.name(), "open_sent");
        assert_eq!(SessionState::OpenConfirm.name(), "open_confirm");
        assert_eq!(other.exact(&p("192.0.2.0/24")).len(), 1);
        assert_eq!(other.covering(&p("192.0.2.1/32")).len(), 1);
        assert_eq!(other.more_specific(&p("192.0.0.0/16"), 1).1, 1);
        assert_eq!(other.by_origin(64500, 1).1, 1);
        assert!(other.bytes() > 0);
        let injected = BgpView::from_rib(Rib::new());
        assert!(injected.sessions().is_empty());
    }

    /// splitmix64: a seeded generator for the synthetic table.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    /// The process' resident set size in bytes: /proc/self/statm's resident pages times the page size from
    /// the auxiliary vector (AT_PAGESZ).
    fn rss() -> usize {
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: usize = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
        let auxv = std::fs::read("/proc/self/auxv").unwrap();
        let words: Vec<u64> = auxv.chunks_exact(8).map(|c| u64::from_ne_bytes(c.try_into().unwrap())).collect();
        let page = words.chunks_exact(2).find(|kv| kv[0] == 6).map_or(4096, |kv| kv[1] as usize);
        pages * page
    }

    #[test]
    #[ignore = "full-table memory test: cargo test -p irrd-bgp --release -- --ignored memory_budget_for_full_table"]
    fn memory_budget_for_full_table() {
        const V4: u64 = 1_000_000;
        const V6: u64 = 220_000;
        const PATHS: u64 = 300_000;
        let mut rng = Rng(0x5EED);
        let paths: Vec<AsPath> = (0..PATHS)
            .map(|_| {
                let n = 4 + rng.next() % 5;
                path(&(0..n).map(|_| 1 + (rng.next() % 400_000) as u32).collect::<Vec<_>>())
            })
            .collect();
        // Distinct prefixes: an odd multiplier is a bijection modulo a power of two.
        let v4 = |i: u64| Prefix { v6: false, net: (((i.wrapping_mul(0x9E37_79B1)) & 0xFF_FFFF) << 8) as u128, len: 24 };
        let v6 = |i: u64| Prefix { v6: true, net: (0x2000_0000_0000u128 | (i.wrapping_mul(0x9E37_79B1) & 0xFFFF_FFFF) as u128) << 80, len: 48 };
        let prefixes: Vec<Prefix> = (0..V4).map(v4).chain((0..V6).map(v6)).collect();

        let before = rss();
        let start = std::time::Instant::now();
        let mut rib = Rib::new();
        // 305,000 updates of 4 prefixes per session: every path is used, each prefix with another path in "b".
        for (session, offset) in [("a", 0), ("b", PATHS / 2)] {
            for (i, chunk) in prefixes.chunks(4).enumerate() {
                let path = paths[((i as u64 + offset) % PATHS) as usize].clone();
                rib.apply(session, &Update { announced: chunk.to_vec(), path: Some(path), ..Update::default() });
            }
        }
        let load = start.elapsed();
        let after = rss();
        let routes = rib.count("a") + rib.count("b");
        assert_eq!(routes, 2 * (V4 + V6) as usize);

        let t = std::time::Instant::now();
        let cov = rib.covering(&prefixes[17]);
        let t_cov = t.elapsed();
        let t = std::time::Instant::now();
        let (_, all) = rib.more_specific(&p("0.0.0.0/0"), 100);
        let t_ms = t.elapsed();
        let origin = rib.exact(&prefixes[0])[0].origin.unwrap();
        let t = std::time::Instant::now();
        let (_, by_origin) = rib.by_origin(origin, 100);
        let t_origin = t.elapsed();
        let bytes = rib.bytes();
        let paths = rib.path_count();
        let t = std::time::Instant::now();
        let cleared = rib.clear("b");
        let t_clear = t.elapsed();

        let mb = |b: usize| b as f64 / 1e6;
        eprintln!(
            "routes {routes}, paths {paths}, bytes() {:.1} MB, RSS {:.1} MB -> {:.1} MB (delta {:.1} MB); load {load:?}; \
             covering {} in {t_cov:?}, more_specific(0/0) total {all} in {t_ms:?}, by_origin AS{origin} {by_origin} in {t_origin:?}, \
             clear {cleared} in {t_clear:?}",
            mb(bytes),
            mb(before),
            mb(after),
            mb(after.saturating_sub(before)),
            cov.len()
        );
        assert_eq!(all, V4 as usize * 2);
        assert_eq!(cleared, (V4 + V6) as usize);
        assert!(bytes < 600_000_000, "bytes() {} MB", mb(bytes));
        assert!(after.saturating_sub(before) < 600_000_000, "RSS delta {} MB", mb(after - before));
    }
}
