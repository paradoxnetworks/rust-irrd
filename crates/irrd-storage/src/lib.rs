//! IRR storage: objects and purpose-built indexes over an embedded key-value engine.
//!
//! Every data key starts with a 4-byte *generation*. Each source points at one active generation;
//! a snapshot import fills a fresh generation and switches the pointer in one atomic write.
//! Readers resolve the pointer inside their own snapshot, so they can never see a half-imported or
//! half-removed dataset. See `docs/ARCHITECTURE.md` for all key layouts.
mod kv;
#[cfg(feature = "redb-backend")]
pub mod redb_backend;
pub mod rocks;

pub use kv::{Batch, Durability, Kv, KvRead, Table};

use anyhow::{bail, Context, Result};
use irrd_core::{IpRange, ObjectClass, Prefix};
use irrd_rpsl::{parse_object, LookupAttr, ParsedObject};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Bump on any change to key layouts or to what the parser extracts into indexes: stored index
/// entries are removed by re-parsing the stored text, so the two must agree. A mismatch refuses to open.
const SCHEMA_VERSION: u32 = 1;
/// Longest attribute value that gets a reverse index entry. Longer ones are free text, never a reference.
const MAX_ATTR_KEY: usize = 512;

const KEY_SCHEMA: &[u8] = b"schema";
const KEY_NEXT_GEN: &[u8] = b"next_gen";
const KEY_NEXT_SEQ: &[u8] = b"next_seq";

fn state_key(source: &str) -> Vec<u8> {
    [b"state/", source.as_bytes()].concat()
}
fn sync_log_key(source: &str) -> Vec<u8> {
    [b"synclog/", source.as_bytes()].concat()
}
fn gen_key(source: &str) -> Vec<u8> {
    [b"gen/", source.as_bytes()].concat()
}
fn journal_key(source: &str, serial: u64) -> Vec<u8> {
    [source.as_bytes(), &[0], &serial.to_be_bytes()].concat()
}
/// `[start, end)` of one source's journal keys. Source names never contain a NUL.
fn journal_bounds(source: &str) -> (Vec<u8>, Vec<u8>) {
    ([source.as_bytes(), &[0]].concat(), [source.as_bytes(), &[1]].concat())
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

// ---------- key encoding ----------

fn net_bytes(v6: bool, n: u128) -> Vec<u8> {
    if v6 { n.to_be_bytes().to_vec() } else { (n as u32).to_be_bytes().to_vec() }
}

fn obj_key(gen: u32, class: ObjectClass, pk: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(6 + pk.len());
    k.extend_from_slice(&gen.to_be_bytes());
    k.extend_from_slice(pk.as_bytes());
    k.push(0);
    k.push(class as u8);
    k
}

fn cls_key(gen: u32, class: ObjectClass, pk: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(5 + pk.len());
    k.extend_from_slice(&gen.to_be_bytes());
    k.push(class as u8);
    k.extend_from_slice(pk.as_bytes());
    k
}

fn origin_key(gen: u32, asn: u32, p: &Prefix) -> Vec<u8> {
    let mut k = Vec::with_capacity(26);
    k.extend_from_slice(&gen.to_be_bytes());
    k.extend_from_slice(&asn.to_be_bytes());
    k.push(p.v6 as u8);
    k.extend_from_slice(&net_bytes(p.v6, p.net));
    k.push(p.len);
    k
}

fn ip_key_prefix(gen: u32, cover: &Prefix) -> Vec<u8> {
    let mut k = Vec::with_capacity(48);
    k.extend_from_slice(&gen.to_be_bytes());
    k.push(cover.v6 as u8);
    k.extend_from_slice(&net_bytes(cover.v6, cover.net));
    k.push(cover.len);
    k
}

fn ip_key(gen: u32, cover: &Prefix, class: ObjectClass, pk: &str) -> Vec<u8> {
    let mut k = ip_key_prefix(gen, cover);
    k.push(class as u8);
    k.extend_from_slice(pk.as_bytes());
    k
}

fn attr_key_prefix(gen: u32, attr: LookupAttr, value: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(8 + value.len());
    k.extend_from_slice(&gen.to_be_bytes());
    k.push(attr as u8);
    k.extend_from_slice(value.as_bytes());
    k.push(0);
    k
}

fn attr_key(gen: u32, attr: LookupAttr, value: &str, class: ObjectClass, pk: &str) -> Vec<u8> {
    let mut k = attr_key_prefix(gen, attr, value);
    k.push(class as u8);
    k.extend_from_slice(pk.as_bytes());
    k
}

/// Exclusive upper bound of all keys beginning with `prefix`.
fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut e = prefix.to_vec();
    while let Some(last) = e.last_mut() {
        if *last < 0xff {
            *last += 1;
            return e;
        }
        e.pop();
    }
    vec![0xff; prefix.len() + 1]
}

fn encode_obj(updated_ms: u64, text: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + text.len());
    v.extend_from_slice(&updated_ms.to_le_bytes());
    v.extend_from_slice(text.as_bytes());
    v
}

fn decode_obj(v: &[u8]) -> Result<(u64, &str)> {
    if v.len() < 8 {
        bail!("corrupt object record: {} bytes", v.len());
    }
    Ok((u64::from_le_bytes(v[..8].try_into()?), std::str::from_utf8(&v[8..])?))
}

/// Set record: members joined by NUL, a 0x01 separator, then `mbrs-by-ref` joined by NUL.
fn encode_set(o: &ParsedObject) -> Vec<u8> {
    let mut v = Vec::new();
    let as_set_members = o.values(LookupAttr::Members);
    let members: Vec<&str> = if o.class == ObjectClass::RouteSet { o.route_set_members.iter().map(String::as_str).collect() } else { as_set_members.collect() };
    v.extend_from_slice(members.join("\0").as_bytes());
    v.push(1);
    for (i, m) in o.values(LookupAttr::MbrsByRef).enumerate() {
        if i > 0 {
            v.push(0);
        }
        v.extend_from_slice(m.as_bytes());
    }
    v
}

/// Add or remove every index entry of an object.
fn index_entries(b: &mut Batch, gen: u32, o: &ParsedObject, add: bool) {
    let mut emit = |t: Table, k: &[u8], v: &[u8]| {
        if add { b.put(t, k, v) } else { b.del(t, k) }
    };
    emit(Table::Cls, &cls_key(gen, o.class, &o.pk), b"");
    if let (Some(p), Some((asn, _))) = (&o.prefix, o.asn) {
        emit(Table::Origin, &origin_key(gen, asn, p), b"");
    }
    if let Some(r) = &o.ip {
        let cover = r.cover();
        let is_cidr = cover.range() == *r;
        let mut val = Vec::new();
        if !is_cidr {
            val.extend_from_slice(&r.first.to_be_bytes());
            val.extend_from_slice(&r.last.to_be_bytes());
        }
        emit(Table::Ip, &ip_key(gen, &cover, o.class, &o.pk), &val);
    }
    for (attr, value) in &o.lookups {
        if value.len() <= MAX_ATTR_KEY && !value.contains('\0') {
            emit(Table::Attr, &attr_key(gen, *attr, value, o.class, &o.pk), b"");
        }
    }
    if matches!(o.class, ObjectClass::AsSet | ObjectClass::RouteSet) {
        emit(Table::Set, &cls_key(gen, o.class, &o.pk), &encode_set(o));
    }
}

/// Whether a change to this class can alter any set expansion result.
fn touches_sets(o: &ParsedObject) -> bool {
    matches!(o.class, ObjectClass::AsSet | ObjectClass::RouteSet) || o.values(LookupAttr::MemberOf).next().is_some()
}

// ---------- persistent per-source state ----------

/// What survives restarts for one source. Written in the same atomic batch as the data it describes.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SourceState {
    /// Last NRTMv3 serial reflected in the data.
    pub serial: Option<u64>,
    pub nrtm4: Option<Nrtm4State>,
    pub counts: BTreeMap<String, u64>,
    pub last_update_ms: u64,
    pub last_import_ms: u64,
    /// Next mirror run must reload from a snapshot.
    pub force_reload: bool,
    /// Operator pause; persists across restarts.
    pub paused: bool,
    /// Operator disable; persists across restarts. Overrides nothing in config except the worker.
    pub disabled: bool,
    pub updates_applied: u64,
    /// The `object_class_filter` the stored data was mirrored with (sorted; None for all classes). A
    /// different filter in the configuration means the data is incomplete, so the mirror reloads.
    #[serde(default)]
    pub class_filter: Option<Vec<String>>,
    /// Source `RPKI` only: the Unix time its ROAs count their age from, which is when their export was
    /// built, or when it was last fetched if it doesn't say. Absent in a store written before this existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roas_since: Option<i64>,
    /// Source `RPKI` only: how many of its ROAs each trust anchor gave, for the check that a validator run
    /// with failed fetches does not replace a fuller set (the pseudo-object keys do not carry the trust
    /// anchor). Absent in a store written before this existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roas_by_ta: Option<BTreeMap<String, u64>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Nrtm4State {
    pub session_id: String,
    pub version: u64,
    pub current_key: Option<String>,
    pub next_key: Option<String>,
    /// `snapshot-N`/`delta-N` to `[url, hash]`, to detect a server rewriting history.
    pub file_hashes: BTreeMap<String, (String, String)>,
}

// ---------- history ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventStatus {
    /// Committed to the object store.
    Applied,
    /// A DEL for an object that did not exist.
    NotFound,
    /// Dropped by the source's class filter.
    Filtered,
    /// Not parseable; the object store is unchanged. `error` has the reason.
    Rejected,
}

/// One change in a source's NRTMv3 journal, which `-g` serves to downstream mirrors. As IRRd's journal it
/// keeps the upstream's serials, and a full import of the source empties it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub serial: u64,
    pub ts_ms: u64,
    /// `ADD` or `DEL`.
    pub op: String,
    /// Object text without password hashes; for a DEL, the object as it was.
    pub text: String,
}

/// One NRTM operation as received and processed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateEvent {
    pub seq: u64,
    pub ts_ms: u64,
    pub source: String,
    /// NRTMv3 serial, or NRTMv4 delta version.
    pub serial: u64,
    /// `ADD` or `DEL`.
    pub op: String,
    pub class: Option<String>,
    pub pk: Option<String>,
    pub origin_asn: Option<u32>,
    pub latency_us: u64,
    pub status: EventStatus,
    pub error: Option<String>,
    /// New text for ADD. Never stored with password hashes.
    pub text: Option<String>,
    /// Text the object had before this operation, if it existed.
    pub prev_text: Option<String>,
}

// ---------- store ----------

pub struct Store {
    kv: Arc<dyn Kv>,
    next_gen: Mutex<u32>,
    next_seq: AtomicU64,
    /// Serialises writers per source; never held by readers.
    source_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Bumped after each commit that can change a set expansion. Part of expansion cache keys.
    sets_epoch: AtomicU64,
    /// Bumped after each commit that adds or removes a route object.
    routes_epoch: AtomicU64,
    /// Keep operation history in `Table::Hist`.
    pub history_enabled: bool,
    /// Sources whose applied operations go to `Table::Jrnl`.
    journaled: parking_lot::RwLock<HashSet<String>>,
}

/// One incoming mirror operation.
pub enum Op {
    Upsert { text: String, parsed: ParsedObject },
    Delete { class: ObjectClass, pk: String },
    /// Could not be applied; recorded in history only.
    Reject { op: &'static str, text: String, error: String },
    /// Dropped by policy; recorded in history only.
    Filter { op: &'static str, class: ObjectClass, pk: String },
}

pub struct TimedOp {
    pub op: Op,
    pub serial: u64,
    pub received_at: std::time::Instant,
}

impl Store {
    pub fn open_rocks(path: &Path, cfg: rocks::RocksConfig) -> Result<Self> {
        Self::open(Arc::new(rocks::Rocks::open(path, cfg)?))
    }

    pub fn open(kv: Arc<dyn Kv>) -> Result<Self> {
        let (next_gen, next_seq) = {
            let r = kv.read()?;
            match r.get(Table::Meta, KEY_SCHEMA)? {
                Some(v) if v == SCHEMA_VERSION.to_be_bytes() => {}
                Some(v) => bail!(
                    "data directory has storage schema {:?}, this build uses {SCHEMA_VERSION}: \
                     delete the directory and let the daemon re-import (see docs/OPERATIONS.md)",
                    v
                ),
                None => {
                    let mut b = Batch::default();
                    b.put(Table::Meta, KEY_SCHEMA, &SCHEMA_VERSION.to_be_bytes());
                    kv.write(&b, Durability::Sync)?;
                }
            }
            let gen = r.get(Table::Meta, KEY_NEXT_GEN)?.map_or(Ok(1), |v| decode_u32(&v))?;
            let seq = r.get(Table::Meta, KEY_NEXT_SEQ)?.map_or(Ok(1), |v| decode_u64(&v))?;
            (gen, seq)
        };
        let store = Store {
            kv,
            next_gen: Mutex::new(next_gen),
            next_seq: AtomicU64::new(next_seq),
            source_locks: Mutex::new(HashMap::new()),
            sets_epoch: AtomicU64::new(1),
            routes_epoch: AtomicU64::new(1),
            history_enabled: true,
            journaled: Default::default(),
        };
        store.recover()?;
        Ok(store)
    }

    /// Remove generations no source points at: interrupted imports and interrupted cleanups.
    fn recover(&self) -> Result<()> {
        let next = *self.next_gen.lock();
        let mut active: Vec<u32> = Vec::new();
        {
            let r = self.kv.read()?;
            r.scan(Table::Meta, b"gen/", b"gen0", &mut |_, v| {
                if let Ok(g) = decode_u32(v) {
                    active.push(g);
                }
                true
            })?;
        }
        active.sort_unstable();
        let mut from = 0u32;
        for g in active.iter().copied().chain(std::iter::once(next)) {
            if from < g {
                self.drop_generations(from, g)?;
            }
            from = g.saturating_add(1);
        }
        Ok(())
    }

    fn drop_generations(&self, from: u32, to: u32) -> Result<()> {
        for t in [Table::Obj, Table::Cls, Table::Origin, Table::Ip, Table::Attr, Table::Set] {
            self.kv.delete_range(t, &from.to_be_bytes(), &to.to_be_bytes())?;
        }
        Ok(())
    }

    pub fn kv(&self) -> &Arc<dyn Kv> {
        &self.kv
    }

    pub fn sets_epoch(&self) -> u64 {
        self.sets_epoch.load(Ordering::Acquire)
    }

    pub fn routes_epoch(&self) -> u64 {
        self.routes_epoch.load(Ordering::Acquire)
    }

    fn bump_epochs(&self) {
        self.sets_epoch.fetch_add(1, Ordering::AcqRel);
        self.routes_epoch.fetch_add(1, Ordering::AcqRel);
    }

    fn lock_source(&self, source: &str) -> Arc<Mutex<()>> {
        self.source_locks.lock().entry(source.to_string()).or_default().clone()
    }

    /// A consistent read view across all sources.
    pub fn reader(&self) -> Result<Reader<'_>> {
        Ok(Reader { r: self.kv.read()?, gens: Default::default() })
    }

    pub fn source_state(&self, source: &str) -> Result<SourceState> {
        match self.kv.read()?.get(Table::Meta, &state_key(source))? {
            Some(v) => Ok(serde_json::from_slice(&v)?),
            None => Ok(SourceState::default()),
        }
    }

    /// The mirror's sync history for a source, as it saved it (opaque here).
    pub fn sync_log(&self, source: &str) -> Result<Option<Vec<u8>>> {
        self.kv.read()?.get(Table::Meta, &sync_log_key(source))
    }

    /// Replace a source's saved sync history, durably.
    pub fn put_sync_log(&self, source: &str, value: &[u8]) -> Result<()> {
        let mut b = Batch::default();
        b.put(Table::Meta, &sync_log_key(source), value);
        self.kv.write(&b, Durability::Sync)
    }

    /// Update state only, durably. For state changes with no data attached: pause, force_reload, keys.
    pub fn update_state(&self, source: &str, f: impl FnOnce(&mut SourceState)) -> Result<SourceState> {
        let lock = self.lock_source(source);
        let _g = lock.lock();
        let mut st = self.source_state(source)?;
        f(&mut st);
        let mut b = Batch::default();
        b.put(Table::Meta, &state_key(source), &serde_json::to_vec(&st)?);
        self.kv.write(&b, Durability::Sync)?;
        Ok(st)
    }

    fn alloc_gen(&self) -> Result<u32> {
        let mut g = self.next_gen.lock();
        let gen = *g;
        let mut b = Batch::default();
        b.put(Table::Meta, KEY_NEXT_GEN, &(gen + 1).to_be_bytes());
        self.kv.write(&b, Durability::Sync)?;
        *g = gen + 1;
        Ok(gen)
    }

    /// Start filling a new generation. Queries keep using the active one until `finish`.
    pub fn begin_import(self: &Arc<Self>, source: &str, batch_bytes: usize) -> Result<ImportWriter> {
        Ok(ImportWriter {
            store: self.clone(),
            source: source.to_string(),
            gen: self.alloc_gen()?,
            batch: Batch::default(),
            batch_bytes,
            seen: HashSet::new(),
            counts: BTreeMap::new(),
            objects: 0,
            duplicates: 0,
            now: now_ms(),
        })
    }

    /// Apply one group of operations and update the checkpoint in a single atomic, fsync'd write.
    /// Either all changes and the new checkpoint are durable, or none are.
    pub fn apply(
        &self,
        source: &str,
        ops: Vec<TimedOp>,
        update: impl FnOnce(&mut SourceState),
    ) -> Result<Vec<UpdateEvent>> {
        let lock = self.lock_source(source);
        let _g = lock.lock();
        let r = self.kv.read()?;
        let gen = match r.get(Table::Meta, &gen_key(source))? {
            Some(v) => decode_u32(&v)?,
            None => bail!("source {source} has no imported data to apply changes to"),
        };
        let mut st: SourceState = match r.get(Table::Meta, &state_key(source))? {
            Some(v) => serde_json::from_slice(&v)?,
            None => SourceState::default(),
        };
        let mut b = Batch::default();
        // Read-your-writes within the group: a group may touch the same object repeatedly.
        let mut overlay: HashMap<Vec<u8>, Option<String>> = HashMap::new();
        // Text removed by a DEL earlier in the group, used to correlate DEL+ADD modifications.
        let mut removed: HashMap<Vec<u8>, String> = HashMap::new();
        let mut sets_changed = false;
        let mut events = Vec::with_capacity(ops.len());
        let now = now_ms();

        let lookup = |overlay: &HashMap<Vec<u8>, Option<String>>, key: &[u8]| -> Result<Option<String>> {
            if let Some(v) = overlay.get(key) {
                return Ok(v.clone());
            }
            match r.get(Table::Obj, key)? {
                Some(v) => Ok(Some(decode_obj(&v)?.1.to_string())),
                None => Ok(None),
            }
        };
        let unindex = |b: &mut Batch, key: &[u8], old: &str, class: ObjectClass, sets: &mut bool| -> Result<()> {
            let old_parsed = parse_object(old, Some(source)).context("stored object no longer parses")?;
            debug_assert_eq!(old_parsed.class, class);
            *sets |= touches_sets(&old_parsed);
            index_entries(b, gen, &old_parsed, false);
            b.del(Table::Obj, key);
            Ok(())
        };

        for t in ops {
            let mut ev = UpdateEvent {
                seq: 0,
                ts_ms: now,
                source: source.to_string(),
                serial: t.serial,
                op: "ADD".into(),
                class: None,
                pk: None,
                origin_asn: None,
                latency_us: 0,
                status: EventStatus::Applied,
                error: None,
                text: None,
                prev_text: None,
            };
            match t.op {
                Op::Upsert { text, parsed } => {
                    let key = obj_key(gen, parsed.class, &parsed.pk);
                    let old = lookup(&overlay, &key)?;
                    if let Some(old) = &old {
                        unindex(&mut b, &key, old, parsed.class, &mut sets_changed)?;
                        count(&mut st, parsed.class, -1);
                    }
                    index_entries(&mut b, gen, &parsed, true);
                    b.put(Table::Obj, &key, &encode_obj(now, &text));
                    count(&mut st, parsed.class, 1);
                    sets_changed |= touches_sets(&parsed);
                    ev.class = Some(parsed.class.name().into());
                    ev.origin_asn = parsed.asn.filter(|(a, b)| a == b).map(|(a, _)| a);
                    ev.prev_text = old.or_else(|| removed.remove(&key));
                    ev.pk = Some(parsed.pk);
                    ev.text = Some(irrd_rpsl::remove_auth_hashes(&text).into_owned());
                    overlay.insert(key, Some(text));
                }
                Op::Delete { class, pk } => {
                    let key = obj_key(gen, class, &pk);
                    ev.op = "DEL".into();
                    ev.class = Some(class.name().into());
                    match lookup(&overlay, &key)? {
                        Some(old) => {
                            unindex(&mut b, &key, &old, class, &mut sets_changed)?;
                            count(&mut st, class, -1);
                            ev.origin_asn = parse_object(&old, Some(source)).ok().and_then(|o| o.asn).filter(|(a, b)| a == b).map(|(a, _)| a);
                            removed.insert(key.clone(), old.clone());
                            ev.prev_text = Some(old);
                            overlay.insert(key, None);
                        }
                        None => ev.status = EventStatus::NotFound,
                    }
                    ev.pk = Some(pk);
                }
                Op::Reject { op, text, error } => {
                    ev.op = op.into();
                    ev.status = EventStatus::Rejected;
                    ev.error = Some(error);
                    ev.text = Some(irrd_rpsl::remove_auth_hashes(&text).into_owned());
                }
                Op::Filter { op, class, pk } => {
                    ev.op = op.into();
                    ev.status = EventStatus::Filtered;
                    ev.class = Some(class.name().into());
                    ev.pk = Some(pk);
                }
            }
            ev.prev_text = ev.prev_text.map(|p| irrd_rpsl::remove_auth_hashes(&p).into_owned());
            ev.latency_us = t.received_at.elapsed().as_micros() as u64;
            events.push(ev);
        }

        if self.journaled.read().contains(source) {
            for ev in events.iter().filter(|e| e.status == EventStatus::Applied) {
                let text = if ev.op == "DEL" { &ev.prev_text } else { &ev.text };
                if let Some(text) = text {
                    let e = JournalEntry { serial: ev.serial, ts_ms: ev.ts_ms, op: ev.op.clone(), text: text.clone() };
                    b.put(Table::Jrnl, &journal_key(source, ev.serial), &serde_json::to_vec(&e)?);
                }
            }
        }
        if self.history_enabled {
            for ev in &mut events {
                ev.seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
                b.put(Table::Hist, &ev.seq.to_be_bytes(), &serde_json::to_vec(ev)?);
            }
            b.put(Table::Meta, KEY_NEXT_SEQ, &self.next_seq.load(Ordering::Relaxed).to_be_bytes());
        }
        st.updates_applied += events.iter().filter(|e| e.status == EventStatus::Applied).count() as u64;
        st.last_update_ms = now;
        update(&mut st);
        b.put(Table::Meta, &state_key(source), &serde_json::to_vec(&st)?);
        self.kv.write(&b, Durability::Sync)?;
        if sets_changed {
            self.sets_epoch.fetch_add(1, Ordering::AcqRel);
        }
        let is_route = |e: &UpdateEvent| matches!(e.class.as_deref(), Some("route" | "route6"));
        if events.iter().any(|e| e.status == EventStatus::Applied && is_route(e)) {
            self.routes_epoch.fetch_add(1, Ordering::AcqRel);
        }
        Ok(events)
    }

    /// Delete a source's dataset and state; used when a source is removed by the operator.
    pub fn remove_source(&self, source: &str) -> Result<()> {
        let lock = self.lock_source(source);
        let _g = lock.lock();
        let gen = self.kv.read()?.get(Table::Meta, &gen_key(source))?.map(|v| decode_u32(&v)).transpose()?;
        let mut b = Batch::default();
        b.del(Table::Meta, &gen_key(source));
        b.del(Table::Meta, &state_key(source));
        b.del(Table::Meta, &sync_log_key(source));
        self.kv.write(&b, Durability::Sync)?;
        let (js, je) = journal_bounds(source);
        self.kv.delete_range(Table::Jrnl, &js, &je)?;
        if let Some(g) = gen {
            self.drop_generations(g, g + 1)?;
        }
        self.bump_epochs();
        Ok(())
    }

    // ---------- NRTMv3 journal ----------

    /// Journal applied operations for exactly these sources from now on. Journals of other sources are
    /// deleted: one resumed later would have a silent gap, which downstream mirrors could not detect.
    pub fn set_journaled(&self, sources: HashSet<String>) -> Result<()> {
        let mut j = self.journaled.write();
        for s in self.journal_sources()? {
            if !sources.contains(&s) {
                let (a, b) = journal_bounds(&s);
                self.kv.delete_range(Table::Jrnl, &a, &b)?;
            }
        }
        *j = sources;
        Ok(())
    }

    pub fn is_journaled(&self, source: &str) -> bool {
        self.journaled.read().contains(source)
    }

    /// Sources with journal entries, skipping from one source's keys to the next.
    fn journal_sources(&self) -> Result<Vec<String>> {
        let r = self.kv.read()?;
        let (mut start, mut out) = (vec![], vec![]);
        loop {
            let mut next = None;
            r.scan(Table::Jrnl, &start, &[0xff; 64], &mut |k, _| {
                next = k.iter().position(|&b| b == 0).map(|i| k[..i].to_vec());
                false
            })?;
            let Some(name) = next else { return Ok(out) };
            start = [name.as_slice(), &[1]].concat();
            out.push(String::from_utf8_lossy(&name).into_owned());
        }
    }

    /// The oldest and newest serial in a source's journal, and the entries from `first` to `last`, from
    /// one consistent view. `None` when the journal is empty.
    pub fn journal(
        &self,
        source: &str,
        range: impl FnOnce(u64, u64) -> Option<(u64, u64)>,
        f: &mut dyn FnMut(JournalEntry),
    ) -> Result<Option<(u64, u64)>> {
        let r = self.kv.read()?;
        let (start, end) = journal_bounds(source);
        let serial = |k: &[u8]| decode_u64(&k[k.len() - 8..]).ok();
        let (mut oldest, mut newest) = (None, None);
        r.scan(Table::Jrnl, &start, &end, &mut |k, _| {
            oldest = serial(k);
            false
        })?;
        r.scan_rev(Table::Jrnl, &start, &end, &mut |k, _| {
            newest = serial(k);
            false
        })?;
        let (Some(oldest), Some(newest)) = (oldest, newest) else { return Ok(None) };
        if let Some((first, last)) = range(oldest, newest) {
            let mut failure = None;
            let to = journal_key(source, last.saturating_add(1));
            r.scan(Table::Jrnl, &journal_key(source, first), if last == u64::MAX { &end } else { &to }, &mut |_, v| {
                match serde_json::from_slice(v) {
                    Ok(e) => f(e),
                    Err(e) => failure = Some(e),
                }
                failure.is_none()
            })?;
            if let Some(e) = failure {
                return Err(e.into());
            }
        }
        Ok(Some((oldest, newest)))
    }

    /// Delete journal entries older than `max_age_ms`, always keeping each source's newest, so that a
    /// quiet source still tells its mirrors where it is.
    pub fn trim_journal(&self, max_age_ms: u64) -> Result<()> {
        let cutoff = now_ms().saturating_sub(max_age_ms);
        for s in self.journal_sources()? {
            let (start, end) = journal_bounds(&s);
            let mut keep: Option<Vec<u8>> = None;
            let mut newest: Option<Vec<u8>> = None;
            {
                let r = self.kv.read()?;
                r.scan(Table::Jrnl, &start, &end, &mut |k, v| match serde_json::from_slice::<JournalEntry>(v) {
                    Ok(e) if e.ts_ms < cutoff => true,
                    _ => {
                        keep = Some(k.to_vec());
                        false
                    }
                })?;
                r.scan_rev(Table::Jrnl, &start, &end, &mut |k, _| {
                    newest = Some(k.to_vec());
                    false
                })?;
            }
            if let Some(cut) = keep.or(newest) {
                if cut > start {
                    self.kv.delete_range(Table::Jrnl, &start, &cut)?;
                }
            }
        }
        Ok(())
    }

    // ---------- history reads and retention ----------

    /// Newest-first history scan. Visits at most `scan_limit` rows to keep filtered queries bounded.
    pub fn history(
        &self,
        before_seq: Option<u64>,
        scan_limit: usize,
        f: &mut dyn FnMut(UpdateEvent) -> bool,
    ) -> Result<()> {
        let r = self.kv.read()?;
        let end = before_seq.unwrap_or(u64::MAX).to_be_bytes();
        let mut n = 0;
        let mut failure = None;
        r.scan_rev(Table::Hist, &[0u8; 8], &end, &mut |_, v| {
            n += 1;
            if n > scan_limit {
                return false;
            }
            match serde_json::from_slice(v) {
                Ok(ev) => f(ev),
                Err(e) => {
                    failure = Some(e);
                    false
                }
            }
        })?;
        match failure {
            Some(e) => Err(e.into()),
            None => Ok(()),
        }
    }

    pub fn history_event(&self, seq: u64) -> Result<Option<UpdateEvent>> {
        match self.kv.read()?.get(Table::Hist, &seq.to_be_bytes())? {
            Some(v) => Ok(Some(serde_json::from_slice(&v)?)),
            None => Ok(None),
        }
    }

    /// Delete events older than `max_age_ms`, then the oldest events while the table exceeds `max_bytes`.
    /// Returns the number of size-based trim steps taken.
    pub fn trim_history(&self, max_age_ms: u64, max_bytes: u64) -> Result<u64> {
        let cutoff = now_ms().saturating_sub(max_age_ms);
        let mut first_kept: Option<u64> = None;
        let mut oldest: Option<u64> = None;
        {
            let r = self.kv.read()?;
            r.scan(Table::Hist, &[0u8; 8], &[0xffu8; 8], &mut |k, v| {
                let Ok(seq) = decode_u64(k) else { return true };
                oldest.get_or_insert(seq);
                let ev: Result<UpdateEvent, _> = serde_json::from_slice(v);
                match ev {
                    Ok(e) if e.ts_ms < cutoff => true,
                    _ => {
                        first_kept = Some(seq);
                        false
                    }
                }
            })?;
        }
        let Some(oldest) = oldest else { return Ok(0) };
        let newest = self.next_seq.load(Ordering::Relaxed);
        let age_end = first_kept.unwrap_or(newest);
        if age_end > oldest {
            self.kv.delete_range(Table::Hist, &oldest.to_be_bytes(), &age_end.to_be_bytes())?;
        }
        // Only the events that are left count. The size of the whole table would still include rows deleted
        // earlier (by age just now, or by an earlier run) until RocksDB has compacted them away, which it
        // can't while any reader from before the delete is open; a cut computed from that deletes history
        // that is within the limit, again on every run.
        let mut steps = 0;
        let live = self.kv.range_size(Table::Hist, &age_end.to_be_bytes(), &[0xffu8; 8]);
        if let Some(size) = live.filter(|size| *size > max_bytes && newest > age_end) {
            // Assume events are of similar size; drop the excess fraction from the old end.
            let excess = (size - max_bytes) as f64 / size as f64;
            let cut = (age_end + ((newest - age_end) as f64 * excess).ceil() as u64).min(newest);
            self.kv.delete_range(Table::Hist, &age_end.to_be_bytes(), &cut.to_be_bytes())?;
            // The limit is on disk use: don't wait for a later compaction to free what was cut.
            self.kv.reclaim_range(Table::Hist, &[0u8; 8], &cut.to_be_bytes())?;
            steps = 1;
        }
        Ok(steps)
    }
}

fn count(st: &mut SourceState, class: ObjectClass, delta: i64) {
    let c = st.counts.entry(class.name().to_string()).or_insert(0);
    *c = c.saturating_add_signed(delta);
}

fn decode_u32(v: &[u8]) -> Result<u32> {
    Ok(u32::from_be_bytes(v.try_into().context("expected 4 bytes")?))
}
fn decode_u64(v: &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(v.try_into().context("expected 8 bytes")?))
}

// ---------- import ----------

/// Fills one unreachable generation. Dropping it without `finish` leaves the active dataset
/// untouched; the partial generation is removed by `abort` or at next startup.
pub struct ImportWriter {
    store: Arc<Store>,
    source: String,
    gen: u32,
    batch: Batch,
    batch_bytes: usize,
    // ponytail: 8 bytes per object held during import (~130MB for RIPE with HashSet overhead);
    // spill to a sorted run if a source ever reaches hundreds of millions of objects.
    seen: HashSet<u64>,
    counts: BTreeMap<String, u64>,
    pub objects: u64,
    /// Objects replaced by a later one with the same class and key in the same import.
    pub duplicates: u64,
    now: u64,
}

fn hash_key(k: &[u8]) -> u64 {
    // FNV-1a. Collisions only cost one extra read in `add`.
    k.iter().fold(0xcbf29ce484222325u64, |h, b| (h ^ *b as u64).wrapping_mul(0x100000001b3))
}

impl ImportWriter {
    pub fn add(&mut self, text: &str, parsed: &ParsedObject) -> Result<()> {
        let key = obj_key(self.gen, parsed.class, &parsed.pk);
        if !self.seen.insert(hash_key(&key)) {
            // Likely duplicate: replace it precisely so its old index entries don't linger.
            self.write_batch()?;
            let existing = self.store.kv.read()?.get(Table::Obj, &key)?;
            if let Some(v) = existing {
                let old = parse_object(decode_obj(&v)?.1, Some(&self.source))?;
                index_entries(&mut self.batch, self.gen, &old, false);
                self.duplicates += 1;
                *self.counts.entry(parsed.class.name().to_string()).or_insert(1) -= 1;
                self.objects -= 1;
            }
        }
        index_entries(&mut self.batch, self.gen, parsed, true);
        self.batch.put(Table::Obj, &key, &encode_obj(self.now, text));
        *self.counts.entry(parsed.class.name().to_string()).or_insert(0) += 1;
        self.objects += 1;
        if self.batch.size_bytes() >= self.batch_bytes {
            self.write_batch()?;
        }
        Ok(())
    }

    fn write_batch(&mut self) -> Result<()> {
        if !self.batch.is_empty() {
            self.store.kv.write(&self.batch, Durability::Deferred)?;
            self.batch = Batch::default();
        }
        Ok(())
    }

    /// Persist everything, then switch queries to this generation in one atomic write.
    pub fn finish(mut self, update: impl FnOnce(&mut SourceState)) -> Result<SourceState> {
        self.write_batch()?;
        self.store.kv.flush()?;
        let lock = self.store.lock_source(&self.source);
        let _g = lock.lock();
        let r = self.store.kv.read()?;
        let old_gen = r.get(Table::Meta, &gen_key(&self.source))?.map(|v| decode_u32(&v)).transpose()?;
        let mut st: SourceState = match r.get(Table::Meta, &state_key(&self.source))? {
            Some(v) => serde_json::from_slice(&v)?,
            None => SourceState::default(),
        };
        drop(r);
        st.counts = std::mem::take(&mut self.counts);
        st.last_import_ms = now_ms();
        st.last_update_ms = st.last_import_ms;
        st.force_reload = false;
        update(&mut st);
        // As IRRd, a full import starts the journal afresh: its serials continue from the snapshot's.
        let (js, je) = journal_bounds(&self.source);
        self.store.kv.delete_range(Table::Jrnl, &js, &je)?;
        let mut b = Batch::default();
        b.put(Table::Meta, &gen_key(&self.source), &self.gen.to_be_bytes());
        b.put(Table::Meta, &state_key(&self.source), &serde_json::to_vec(&st)?);
        self.store.kv.write(&b, Durability::Sync)?;
        self.store.bump_epochs();
        if let Some(g) = old_gen {
            // Open readers keep their snapshot; new ones resolve to the new generation.
            self.store.drop_generations(g, g + 1)?;
        }
        Ok(st)
    }

    /// Discard the partial generation now, rather than at next startup.
    pub fn abort(self) -> Result<()> {
        self.store.drop_generations(self.gen, self.gen + 1)
    }
}

// ---------- reads ----------

pub struct ObjectRecord {
    pub source: String,
    pub class: ObjectClass,
    pub pk: String,
    pub updated_ms: u64,
    pub text: String,
}

pub struct SetRecord {
    pub class: ObjectClass,
    pub members: Vec<String>,
    pub mbrs_by_ref: Vec<String>,
}

pub struct Reader<'a> {
    r: Box<dyn KvRead + 'a>,
    /// Generations already read through this snapshot. They can't change within it, and a lookup
    /// would otherwise cost two reads.
    gens: std::cell::RefCell<Vec<(String, Option<u32>)>>,
}

fn split_nul(b: &[u8]) -> impl Iterator<Item = String> + '_ {
    b.split(|c| *c == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned())
}

impl Reader<'_> {
    /// Active generation as seen by this reader's snapshot.
    pub fn generation(&self, source: &str) -> Result<Option<u32>> {
        if let Some((_, g)) = self.gens.borrow().iter().find(|(s, _)| s == source) {
            return Ok(*g);
        }
        let g = self.r.get(Table::Meta, &gen_key(source))?.map(|v| decode_u32(&v)).transpose()?;
        self.gens.borrow_mut().push((source.to_string(), g));
        Ok(g)
    }

    pub fn state(&self, source: &str) -> Result<SourceState> {
        match self.r.get(Table::Meta, &state_key(source))? {
            Some(v) => Ok(serde_json::from_slice(&v)?),
            None => Ok(SourceState::default()),
        }
    }

    pub fn get(&self, source: &str, class: ObjectClass, pk: &str) -> Result<Option<ObjectRecord>> {
        let Some(gen) = self.generation(source)? else { return Ok(None) };
        let pk = pk.to_uppercase();
        let Some(v) = self.r.get(Table::Obj, &obj_key(gen, class, &pk))? else { return Ok(None) };
        let (updated_ms, text) = decode_obj(&v)?;
        Ok(Some(ObjectRecord { source: source.into(), class, pk, updated_ms, text: text.into() }))
    }

    /// All objects with this primary key, of any class.
    pub fn by_pk(&self, source: &str, pk: &str, f: &mut dyn FnMut(ObjectRecord) -> bool) -> Result<()> {
        let Some(gen) = self.generation(source)? else { return Ok(()) };
        let pk = pk.to_uppercase();
        let mut start = gen.to_be_bytes().to_vec();
        start.extend_from_slice(pk.as_bytes());
        start.push(0);
        let end = prefix_end(&start);
        self.scan_objects(source, &start, &end, f)
    }

    fn scan_objects(
        &self,
        source: &str,
        start: &[u8],
        end: &[u8],
        f: &mut dyn FnMut(ObjectRecord) -> bool,
    ) -> Result<()> {
        let mut fail = None;
        self.r.scan(Table::Obj, start, end, &mut |k, v| {
            match decode_full_obj(source, k, v) {
                Ok(o) => f(o),
                Err(e) => {
                    fail = Some(e);
                    false
                }
            }
        })?;
        fail.map_or(Ok(()), Err)
    }

    /// Prefixes originated by `asn`, from a covering index without touching any object.
    pub fn origin_prefixes(&self, source: &str, asn: u32, ip_version: Option<u8>, f: &mut dyn FnMut(Prefix)) -> Result<()> {
        let Some(gen) = self.generation(source)? else { return Ok(()) };
        let start = origin_key_prefix(gen, asn, ip_version);
        let end = prefix_end(&start);
        self.r.scan(Table::Origin, &start, &end, &mut |k, _| {
            f(decode_origin_key(k).1);
            true
        })
    }

    /// `origin_prefixes` for many ASNs at once, in one pass over the source's origin index. `asns` must be
    /// sorted and free of duplicates; the visitor gets each prefix with its origin.
    pub fn origin_prefixes_many(&self, source: &str, asns: &[u32], ip_version: Option<u8>, f: &mut dyn FnMut(u32, Prefix)) -> Result<()> {
        let Some(gen) = self.generation(source)? else { return Ok(()) };
        debug_assert!(asns.windows(2).all(|w| w[0] < w[1]), "asns sorted and unique");
        let ranges: Vec<_> = asns
            .iter()
            .map(|&asn| {
                let start = origin_key_prefix(gen, asn, ip_version);
                let end = prefix_end(&start);
                (start, end)
            })
            .collect();
        self.r.scan_many(Table::Origin, &ranges, &mut |k, _| {
            let (asn, p) = decode_origin_key(k);
            f(asn, p)
        })
    }

    fn ip_entries_at(
        &self,
        gen: u32,
        cover: &Prefix,
        f: &mut dyn FnMut(ObjectClass, &str, Option<IpRange>) -> bool,
    ) -> Result<bool> {
        let start = ip_key_prefix(gen, cover);
        let end = prefix_end(&start);
        let plen = start.len();
        let mut cont = true;
        self.r.scan(Table::Ip, &start, &end, &mut |k, v| {
            cont = decode_ip_entry(k, v, plen, cover.v6, f);
            cont
        })?;
        Ok(cont)
    }

    /// Objects with exactly this address range.
    pub fn ip_exact(&self, source: &str, range: IpRange, f: &mut dyn FnMut(ObjectClass, &str) -> bool) -> Result<()> {
        let Some(gen) = self.generation(source)? else { return Ok(()) };
        let cover = range.cover();
        self.ip_entries_at(gen, &cover, &mut |c, pk, r| {
            if r.unwrap_or(cover.range()) == range { f(c, pk) } else { true }
        })?;
        Ok(())
    }

    /// Objects whose range contains `range`, most specific first. Includes exact matches when asked.
    /// Probes every covering prefix length: at most 33 or 129 seeks.
    pub fn ip_less_specific(
        &self,
        source: &str,
        range: IpRange,
        include_exact: bool,
        f: &mut dyn FnMut(ObjectClass, &str, IpRange) -> bool,
    ) -> Result<()> {
        let Some(gen) = self.generation(source)? else { return Ok(()) };
        let cover = range.cover();
        for len in (0..=cover.len).rev() {
            let at = cover.truncate(len);
            let cont = self.ip_entries_at(gen, &at, &mut |c, pk, r| {
                let r = r.unwrap_or(at.range());
                let contains = r.first <= range.first && r.last >= range.last;
                if !contains || (!include_exact && r == range) {
                    return true;
                }
                f(c, pk, r)
            })?;
            if !cont {
                break;
            }
        }
        Ok(())
    }

    /// Objects strictly inside `range`. A range inside a CIDR block always has its cover inside it too,
    /// so one scan over the block suffices.
    pub fn ip_more_specific(
        &self,
        source: &str,
        range: IpRange,
        f: &mut dyn FnMut(ObjectClass, &str, IpRange) -> bool,
    ) -> Result<()> {
        let Some(gen) = self.generation(source)? else { return Ok(()) };
        let cover = range.cover();
        let start = ip_key_prefix(gen, &Prefix { len: 0, ..cover });
        let start = &start[..start.len() - 1];
        let mut end = gen.to_be_bytes().to_vec();
        end.push(cover.v6 as u8);
        end.extend_from_slice(&net_bytes(cover.v6, cover.range().last));
        end.push(0xff);
        end.push(0xff);
        let plen = start.len() + 1;
        self.r.scan(Table::Ip, start, &end, &mut |k, v| {
            decode_ip_entry(k, v, plen, cover.v6, &mut |c, pk, r| {
                let at = entry_cover(k, plen, cover.v6);
                let r = r.unwrap_or(at.range());
                if r.first < range.first || r.last > range.last || r == range {
                    return true;
                }
                f(c, pk, r)
            })
        })
    }

    /// Objects where an indexed attribute has exactly this value.
    pub fn attr_lookup(
        &self,
        source: &str,
        attr: LookupAttr,
        value: &str,
        f: &mut dyn FnMut(ObjectClass, &str) -> bool,
    ) -> Result<()> {
        let Some(gen) = self.generation(source)? else { return Ok(()) };
        let start = attr_key_prefix(gen, attr, &value.to_uppercase());
        let end = prefix_end(&start);
        let n = start.len();
        self.r.scan(Table::Attr, &start, &end, &mut |k, _| {
            let Some(class) = ObjectClass::from_id(k[n]) else { return true };
            f(class, std::str::from_utf8(&k[n + 1..]).unwrap_or(""))
        })
    }

    pub fn class_scan(&self, source: &str, class: ObjectClass, f: &mut dyn FnMut(&str) -> bool) -> Result<()> {
        let Some(gen) = self.generation(source)? else { return Ok(()) };
        let start = cls_key(gen, class, "");
        let end = prefix_end(&start);
        let n = start.len();
        self.r.scan(Table::Cls, &start, &end, &mut |k, _| f(std::str::from_utf8(&k[n..]).unwrap_or("")))
    }

    pub fn set(&self, source: &str, class: ObjectClass, pk: &str) -> Result<Option<SetRecord>> {
        let Some(gen) = self.generation(source)? else { return Ok(None) };
        let Some(v) = self.r.get(Table::Set, &cls_key(gen, class, &pk.to_uppercase()))? else { return Ok(None) };
        let sep = v.iter().position(|b| *b == 1).unwrap_or(v.len());
        Ok(Some(SetRecord {
            class,
            members: split_nul(&v[..sep]).collect(),
            mbrs_by_ref: split_nul(v.get(sep + 1..).unwrap_or(&[])).collect(),
        }))
    }
}

/// Origin index key: generation, ASN, address family (0 v4, 1 v6), network bytes, length.
fn origin_key_prefix(gen: u32, asn: u32, ip_version: Option<u8>) -> Vec<u8> {
    let mut k = gen.to_be_bytes().to_vec();
    k.extend_from_slice(&asn.to_be_bytes());
    if let Some(v) = ip_version {
        k.push((v == 6) as u8);
    }
    k
}

fn decode_origin_key(k: &[u8]) -> (u32, Prefix) {
    let asn = u32::from_be_bytes(k[4..8].try_into().expect("origin key holds an ASN"));
    let v6 = k[8] == 1;
    let n = if v6 { 16 } else { 4 };
    let mut bytes = [0u8; 16];
    bytes[16 - n..].copy_from_slice(&k[9..9 + n]);
    (asn, Prefix { v6, net: u128::from_be_bytes(bytes), len: k[9 + n] })
}

fn decode_full_obj(source: &str, k: &[u8], v: &[u8]) -> Result<ObjectRecord> {
    if k.len() < 6 {
        bail!("corrupt object key");
    }
    let class = ObjectClass::from_id(k[k.len() - 1]).context("corrupt class in object key")?;
    let pk = std::str::from_utf8(&k[4..k.len() - 2])?.to_string();
    let (updated_ms, text) = decode_obj(v)?;
    Ok(ObjectRecord { source: source.into(), class, pk, updated_ms, text: text.into() })
}

fn entry_cover(k: &[u8], plen: usize, v6: bool) -> Prefix {
    let n = if v6 { 16 } else { 4 };
    let mut bytes = [0u8; 16];
    bytes[16 - n..].copy_from_slice(&k[5..5 + n]);
    Prefix { v6, net: u128::from_be_bytes(bytes), len: k[plen - 1] }
}

fn decode_ip_entry(
    k: &[u8],
    v: &[u8],
    plen: usize,
    v6: bool,
    f: &mut dyn FnMut(ObjectClass, &str, Option<IpRange>) -> bool,
) -> bool {
    let Some(class) = k.get(plen).copied().and_then(ObjectClass::from_id) else { return true };
    let pk = std::str::from_utf8(&k[plen + 1..]).unwrap_or("");
    let range = (v.len() == 32).then(|| IpRange {
        v6,
        first: u128::from_be_bytes(v[..16].try_into().unwrap_or([0; 16])),
        last: u128::from_be_bytes(v[16..].try_into().unwrap_or([0; 16])),
    });
    f(class, pk, range)
}

#[cfg(test)]
mod tests;
