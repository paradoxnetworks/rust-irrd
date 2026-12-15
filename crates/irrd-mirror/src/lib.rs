//! One worker thread per source drives snapshot imports and NRTM. The sync state here is the single
//! source of truth: the metrics, WHOIS status and dashboard all read it, and it only reports data as
//! current after the corresponding commit returned.
pub mod rpki;

use irrd_import::{fetch_small, import_files, ImportOptions, ImportStats, Progress};
use irrd_metrics as m;
use irrd_nrtm::{v3, v4, NrtmError};
use irrd_storage::{now_ms, EventStatus, SourceState, Store, UpdateEvent};
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NrtmProtocol {
    None,
    V3,
    V4,
}

fn default_true() -> bool {
    true
}
fn default_port() -> u16 {
    43
}

/// `[[sources]]` in the configuration file.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Lower sorts first in default query order. Ties sort by name.
    #[serde(default)]
    pub priority: i32,
    /// Snapshot location(s): one URL or a list for split dumps.
    #[serde(default)]
    pub snapshot_url: Vec<String>,
    /// URL of a file holding the serial the snapshot corresponds to, e.g. RADB.CURRENTSERIAL. Needed for NRTMv3.
    pub snapshot_serial_url: Option<String>,
    pub nrtm_protocol: Option<NrtmProtocol>,
    pub nrtm_host: Option<String>,
    #[serde(default = "default_port")]
    pub nrtm_port: u16,
    /// What status pages and errors call `nrtm_host`, which they then never show: e.g. a hub's name when
    /// `nrtm_host` is its address.
    pub nrtm_host_name: Option<String>,
    /// `host:port` for NRTMv3 when no address of `nrtm_host` connects, e.g. the upstream behind a hub.
    pub nrtm_fallback: Option<String>,
    pub nrtm4_notification_url: Option<String>,
    /// PEM or JWK public key of the NRTMv4 server, the initial trust anchor.
    pub nrtm4_public_key: Option<String>,
    pub poll_interval_seconds: Option<u64>,
    pub retry_interval_seconds: Option<u64>,
    pub max_backoff_seconds: Option<u64>,
    /// Re-import from snapshot at this interval, for sources without NRTM. 0 turns it off.
    pub snapshot_refresh_interval_hours: Option<u64>,
    /// Keep only these classes; applied consistently to snapshots and updates.
    pub object_class_filter: Option<Vec<String>>,
    /// Refuse a snapshot with fewer objects than this.
    #[serde(default)]
    pub snapshot_min_objects: u64,
    /// Refuse a snapshot shrinking the source by more than this percentage.
    pub snapshot_max_shrink_percent: Option<f64>,
    /// Reload from snapshot on a serial gap inside an NRTMv3 stream, instead of warning.
    #[serde(default)]
    pub reload_on_serial_gap: bool,
    /// Daemon readiness waits for this source's first import.
    #[serde(default = "default_true")]
    pub required: bool,
    /// Never RPKI-validate this source's routes: they are all `not_found`, as IRRd's `rpki_excluded`.
    #[serde(default)]
    pub rpki_excluded: bool,
    /// Never apply the scope filter to this source, as IRRd's `scopefilter_excluded`.
    #[serde(default)]
    pub scopefilter_excluded: bool,
    /// Journal the NRTMv3 operations applied, with the upstream's serials, and serve them to `-g` so that
    /// other mirrors can follow this one, as IRRd's `keep_journal`.
    #[serde(default)]
    pub keep_journal: bool,
    /// Client prefixes allowed to mirror this source with `-g`. Empty: nobody, IRRd's default.
    #[serde(default)]
    pub nrtm_access_list: Vec<String>,
}

impl SourceConfig {
    pub fn protocol(&self) -> NrtmProtocol {
        self.nrtm_protocol.unwrap_or_else(|| {
            if self.nrtm4_notification_url.is_some() {
                NrtmProtocol::V4
            } else if self.nrtm_host.is_some() {
                NrtmProtocol::V3
            } else {
                NrtmProtocol::None
            }
        })
    }

    /// Refuse contradictory configuration at startup rather than failing later in a worker.
    pub fn validate(&self) -> Result<(), String> {
        let n = &self.name;
        if n.is_empty() || n != &n.to_uppercase() || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(format!("source name {n:?} must be upper-case letters, digits, - or _"));
        }
        match self.protocol() {
            NrtmProtocol::V3 => {
                if self.nrtm_host.is_none() {
                    return Err(format!("{n}: nrtm_protocol v3 needs nrtm_host"));
                }
                if !self.snapshot_url.is_empty() && self.snapshot_serial_url.is_none() {
                    return Err(format!("{n}: NRTMv3 with a snapshot needs snapshot_serial_url to know where to resume"));
                }
            }
            NrtmProtocol::V4 => {
                if self.nrtm4_notification_url.is_none() || self.nrtm4_public_key.is_none() {
                    return Err(format!("{n}: nrtm_protocol v4 needs nrtm4_notification_url and nrtm4_public_key"));
                }
            }
            NrtmProtocol::None => {
                if self.snapshot_url.is_empty() {
                    return Err(format!("{n}: neither a snapshot nor NRTM is configured"));
                }
            }
        }
        if let Some(f) = &self.nrtm_fallback {
            let has_port = f.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
            if self.protocol() != NrtmProtocol::V3 || !has_port {
                return Err(format!("{n}: nrtm_fallback {f:?} needs nrtm_protocol v3 and the form host:port"));
            }
        }
        if self.keep_journal && self.protocol() != NrtmProtocol::V3 {
            // IRRd journals NRTMv4 and snapshot sources with serials of its own; ours keeps the upstream's.
            return Err(format!("{n}: keep_journal needs nrtm_protocol v3, whose serials the journal keeps"));
        }
        if let Some(p) = self.nrtm_access_list.iter().find(|p| irrd_core::Prefix::parse(p).is_none()) {
            return Err(format!("{n}: nrtm_access_list entry {p:?} is not an address or prefix"));
        }
        if let Some(classes) = &self.object_class_filter {
            for c in classes {
                if irrd_core::ObjectClass::from_name(c).is_none() {
                    return Err(format!("{n}: unknown class {c} in object_class_filter"));
                }
            }
        }
        Ok(())
    }

    fn shown_nrtm_host(&self) -> Option<&str> {
        self.nrtm_host_name.as_deref().or(self.nrtm_host.as_deref())
    }

    /// Error text for status pages and history: `nrtm_host` replaced by `nrtm_host_name`, when set.
    fn shown(&self, msg: String) -> String {
        match (&self.nrtm_host, &self.nrtm_host_name) {
            (Some(h), Some(n)) if !h.is_empty() => msg.replace(h.as_str(), n),
            _ => msg,
        }
    }

    fn classes(&self) -> Option<HashSet<String>> {
        self.object_class_filter.as_ref().map(|v| v.iter().cloned().collect())
    }
}

#[derive(Clone, Debug)]
pub struct MirrorDefaults {
    pub poll_interval: Duration,
    pub retry_interval: Duration,
    pub max_backoff: Duration,
    pub snapshot_refresh: Duration,
    pub nrtm_timeout: Duration,
    pub import_threads: usize,
    pub import_batch_bytes: usize,
    pub max_object_bytes: usize,
    pub group_size: usize,
    /// Shortest time between automatic snapshot reloads of one source.
    pub min_reload_interval: Duration,
    /// Rejected attempts tolerated before reloading from a snapshot.
    pub rejects_before_reload: u32,
    /// Failed attempts before a reachable-but-failing source is reported offline.
    pub errors_before_offline: u32,
    /// Shortest time between NRTMv3 `-q sources` checks of one source (journal resets, lag display).
    pub range_check_interval: Duration,
    /// This node's name, sent to a hub (`nrtm_host` with an `nrtm_fallback`) so that it can show who follows it.
    pub agent: Option<String>,
}

impl Default for MirrorDefaults {
    fn default() -> Self {
        MirrorDefaults {
            poll_interval: Duration::from_secs(300),
            retry_interval: Duration::from_secs(60),
            max_backoff: Duration::from_secs(3600),
            snapshot_refresh: Duration::from_secs(24 * 3600),
            nrtm_timeout: Duration::from_secs(300),
            import_threads: std::thread::available_parallelism().map_or(4, |n| n.get().min(8)),
            import_batch_bytes: 8 << 20,
            max_object_bytes: 16 << 20,
            group_size: 1000,
            min_reload_interval: Duration::from_secs(3600),
            rejects_before_reload: 3,
            errors_before_offline: 3,
            range_check_interval: Duration::from_secs(6 * 3600),
            agent: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SyncState {
    /// Nothing attempted yet in this run.
    Starting,
    Synchronised,
    CatchingUp,
    Importing,
    /// Serving data, but the last synchronisation failed.
    Degraded,
    /// Upstream unreachable through repeated attempts, or no data at all.
    Offline,
    Paused,
    Disabled,
}

impl SyncState {
    const ALL: [SyncState; 8] = [
        SyncState::Starting, SyncState::Synchronised, SyncState::CatchingUp, SyncState::Importing,
        SyncState::Degraded, SyncState::Offline, SyncState::Paused, SyncState::Disabled,
    ];
    pub fn name(self) -> &'static str {
        match self {
            SyncState::Starting => "starting",
            SyncState::Synchronised => "synchronised",
            SyncState::CatchingUp => "catching-up",
            SyncState::Importing => "importing",
            SyncState::Degraded => "degraded",
            SyncState::Offline => "offline",
            SyncState::Paused => "paused",
            SyncState::Disabled => "disabled",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncRecord {
    pub ts_ms: u64,
    pub kind: String,
    pub ok: bool,
    pub message: String,
    pub duration_ms: u64,
    pub ops: u64,
    /// Sequence number of the newest history event when this happened; finds "changes before this error".
    pub last_event_seq: Option<u64>,
    /// Where an NRTMv3 sync went: the hub, or the upstream itself. None for other kinds.
    #[serde(default)]
    pub from: Option<SyncFrom>,
}

/// The server an NRTMv3 sync used, by the name status pages show.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SyncFrom {
    /// A hub serving its journal (`nrtm_host` of a source with `nrtm_fallback`), not the upstream.
    pub hub: bool,
    pub host: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ImportStatus {
    pub running: bool,
    pub bytes: u64,
    pub parsed: u64,
    pub imported: u64,
    pub skipped: u64,
    pub errors: u64,
    pub elapsed_secs: f64,
    pub objects_per_sec: f64,
    pub last: Option<ImportStats>,
}

/// A view of one source for status displays.
#[derive(Clone, Debug, Serialize)]
pub struct SourceStatus {
    pub name: String,
    pub enabled: bool,
    pub state: SyncState,
    pub protocol: NrtmProtocol,
    pub upstream: String,
    pub priority: i32,
    pub required: bool,
    pub paused: bool,
    pub last_success_ms: Option<u64>,
    pub next_attempt_ms: Option<u64>,
    pub local_serial: Option<u64>,
    pub upstream_serial: Option<u64>,
    pub lag: Option<u64>,
    pub objects: u64,
    pub counts: std::collections::BTreeMap<String, u64>,
    pub updates_applied: u64,
    pub updates_per_sec: f64,
    pub serial_gaps: u64,
    pub rejected_ops: u64,
    pub last_error: Option<String>,
    pub last_error_ms: Option<u64>,
    pub consecutive_errors: u32,
    pub via_fallback: Option<bool>,
    /// Why, when `via_fallback`: the hub was unreachable, or its journal didn't reach back far enough.
    pub fallback_reason: Option<String>,
    pub has_data: bool,
    pub import: ImportStatus,
    pub nrtm4_session: Option<String>,
    pub config: SanitizedConfig,
}

/// Configuration as shown to dashboard users; there are no secrets in it today, but it stays explicit.
#[derive(Clone, Debug, Serialize)]
pub struct SanitizedConfig {
    pub snapshot_url: Vec<String>,
    pub snapshot_serial_url: Option<String>,
    pub nrtm_host: Option<String>,
    pub nrtm_port: u16,
    pub nrtm_fallback: Option<String>,
    pub keep_journal: bool,
    pub nrtm4_notification_url: Option<String>,
    pub object_class_filter: Option<Vec<String>>,
    pub poll_interval_seconds: u64,
    pub retry_interval_seconds: u64,
    pub max_backoff_seconds: u64,
}

#[derive(Default)]
struct Runtime {
    state: Option<SyncState>,
    last_success_ms: Option<u64>,
    next_attempt_ms: Option<u64>,
    upstream_serial: Option<u64>,
    last_error: Option<String>,
    last_error_ms: Option<u64>,
    consecutive_errors: u32,
    consecutive_rejects: u32,
    serial_gaps: u64,
    rejected_ops: u64,
    records: VecDeque<SyncRecord>,
    last_import: Option<ImportStats>,
    rate: Option<(u64, Instant, f64)>,
    import_started: Option<Instant>,
    last_auto_reload: Option<Instant>,
    last_range_check: Option<Instant>,
    /// The last NRTMv3 sync came from `nrtm_fallback`, not `nrtm_host`.
    via_fallback: Option<bool>,
    fallback_reason: Option<String>,
    /// Where the current NRTMv3 pass went, for its sync record.
    last_from: Option<SyncFrom>,
}

/// The longest error or history message kept, in bytes. Such text can quote a whole line an upstream sent,
/// and it is held in memory 200 records deep, saved on every pass and served by the API.
const MAX_MESSAGE_BYTES: usize = 2000;

/// `msg`, cut (on a character boundary) when longer than `MAX_MESSAGE_BYTES`, and saying so. The result,
/// note included, is within the limit, so applying this again changes nothing.
fn bounded(mut msg: String) -> String {
    let len = msg.len();
    if len > MAX_MESSAGE_BYTES {
        let note = format!(" ... (truncated, {len} bytes in all)");
        let mut cut = MAX_MESSAGE_BYTES - note.len();
        while !msg.is_char_boundary(cut) {
            cut -= 1;
        }
        msg.truncate(cut);
        msg.push_str(&note);
    }
    msg
}

/// What survives a restart of a source's sync history and last outcome.
#[derive(Serialize, Deserialize)]
struct SavedLog {
    records: Vec<SyncRecord>,
    last_success_ms: Option<u64>,
    last_error: Option<String>,
    last_error_ms: Option<u64>,
    upstream_serial: Option<u64>,
    last_import: Option<ImportStats>,
}

#[derive(Default)]
struct Requests {
    sync_now: bool,
    reload_now: bool,
    wake: bool,
}

pub struct SourceHandle {
    pub cfg: SourceConfig,
    store: Arc<Store>,
    runtime: Mutex<Runtime>,
    requests: Mutex<Requests>,
    condvar: Condvar,
    progress: Mutex<Arc<Progress>>,
    /// Set when a configuration reload removes or replaces this source: its worker exits between operations.
    retired: AtomicBool,
}

impl SourceHandle {
    /// A handle with the sync history saved by earlier runs, so a restart doesn't erase it.
    fn new(cfg: SourceConfig, store: Arc<Store>) -> Self {
        let mut rt = Runtime::default();
        match store.sync_log(&cfg.name).map(|v| v.map(|b| serde_json::from_slice::<SavedLog>(&b))) {
            Ok(Some(Ok(saved))) => {
                if let Some(ms) = saved.last_success_ms {
                    m::LAST_SYNC.with_label_values(&[&cfg.name]).set((ms / 1000) as i64);
                }
                // Saved by a version that kept messages whole: cut here, so the next save is small again.
                rt.records = saved.records.into_iter().map(|r| SyncRecord { message: bounded(r.message), ..r }).collect();
                rt.last_success_ms = saved.last_success_ms;
                rt.last_error = saved.last_error.map(bounded);
                rt.last_error_ms = saved.last_error_ms;
                rt.upstream_serial = saved.upstream_serial;
                rt.last_import = saved.last_import.map(ImportStats::bounded);
            }
            Ok(None) => {}
            Ok(Some(Err(e))) => tracing::warn!(source = %cfg.name, error = %e, "saved sync history is unreadable; starting a new one"),
            Err(e) => tracing::warn!(source = %cfg.name, error = %e, "cannot read saved sync history"),
        }
        SourceHandle {
            cfg,
            store,
            runtime: Mutex::new(rt),
            requests: Default::default(),
            condvar: Condvar::new(),
            progress: Mutex::new(Arc::new(Progress::default())),
            retired: AtomicBool::new(false),
        }
    }

    pub fn request_sync(&self) {
        let mut r = self.requests.lock();
        r.sync_now = true;
        r.wake = true;
        self.condvar.notify_all();
    }

    pub fn request_reload(&self) {
        let mut r = self.requests.lock();
        r.reload_now = true;
        r.wake = true;
        self.condvar.notify_all();
    }

    fn wake(&self) {
        self.requests.lock().wake = true;
        self.condvar.notify_all();
    }

    /// Sleep until `until` or a request; returns immediately when one is pending.
    fn wait(&self, dur: Duration) {
        let mut r = self.requests.lock();
        if !r.wake {
            self.condvar.wait_for(&mut r, dur);
        }
        r.wake = false;
    }

    fn set_state(&self, state: SyncState) {
        let mut rt = self.runtime.lock();
        if rt.state != Some(state) {
            for s in SyncState::ALL {
                m::SYNC_STATE.with_label_values(&[&self.cfg.name, s.name()]).set((s == state) as i64);
            }
            rt.state = Some(state);
        }
    }

    fn record(&self, kind: &str, ok: bool, message: String, started: Instant, ops: u64, last_event_seq: Option<u64>) {
        let mut rt = self.runtime.lock();
        if rt.records.len() >= 200 {
            rt.records.pop_front();
        }
        let from = if kind == "nrtm" { rt.last_from.take() } else { None };
        rt.records.push_back(SyncRecord {
            ts_ms: now_ms(),
            kind: kind.into(),
            ok,
            message: bounded(message),
            duration_ms: started.elapsed().as_millis() as u64,
            ops,
            last_event_seq,
            from,
        });
        let saved = SavedLog {
            records: rt.records.iter().cloned().collect(),
            last_success_ms: rt.last_success_ms,
            last_error: rt.last_error.clone(),
            last_error_ms: rt.last_error_ms,
            upstream_serial: rt.upstream_serial,
            last_import: rt.last_import.clone(),
        };
        drop(rt);
        let res = serde_json::to_vec(&saved).map_err(anyhow::Error::from).and_then(|b| self.store.put_sync_log(&self.cfg.name, &b));
        if let Err(e) = res {
            tracing::warn!(source = %self.cfg.name, error = %e, "cannot save sync history");
        }
    }

    /// Sync history, newest first, with credentials removed from any URL in the messages.
    pub fn records(&self) -> Vec<SyncRecord> {
        let mut out: Vec<SyncRecord> = self.runtime.lock().records.iter().rev().cloned().collect();
        for r in &mut out {
            r.message = irrd_core::redact_url_credentials(&r.message).into_owned();
        }
        out
    }
}

/// What a configuration reload changed, by source name.
#[derive(Debug, Default, PartialEq)]
pub struct Reconfigured {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

/// All workers, their status, and the live event feed.
pub struct Mirror {
    pub store: Arc<Store>,
    sources: parking_lot::RwLock<Vec<Arc<SourceHandle>>>,
    pub defaults: MirrorDefaults,
    /// Fire-and-forget: a lagging subscriber loses notifications, never blocks a commit.
    pub events: broadcast::Sender<Arc<UpdateEvent>>,
    shutdown: AtomicBool,
    threads: Mutex<HashMap<String, std::thread::JoinHandle<()>>>,
    pub enabled: bool,
}

impl Mirror {
    pub fn new(store: Arc<Store>, sources: Vec<SourceConfig>, defaults: MirrorDefaults, enabled: bool) -> Arc<Self> {
        let (events, _) = broadcast::channel(16_384);
        let handles = sources.into_iter().map(|c| Arc::new(SourceHandle::new(c, store.clone()))).collect();
        Arc::new(Mirror {
            store,
            sources: parking_lot::RwLock::new(handles),
            defaults,
            events,
            shutdown: AtomicBool::new(false),
            threads: Mutex::new(HashMap::new()),
            enabled,
        })
    }

    pub fn start(self: &Arc<Self>) {
        for h in self.sources() {
            self.spawn(h);
        }
    }

    fn spawn(self: &Arc<Self>, h: Arc<SourceHandle>) {
        let name = h.cfg.name.clone();
        let mirror = self.clone();
        let t = std::thread::Builder::new().name(format!("mirror-{name}")).spawn(move || worker(mirror, h)).expect("spawning a thread");
        self.threads.lock().insert(name, t);
    }

    /// Stop workers between operations. A running import is cancelled; its staged data is discarded.
    pub fn stop(&self) {
        self.shutdown.store(true, Relaxed);
        for h in self.sources() {
            h.progress.lock().cancel.store(true, Relaxed);
            h.wake();
        }
        let threads: Vec<_> = self.threads.lock().drain().collect();
        for (_, t) in threads {
            let _ = t.join();
        }
    }

    /// True once this source's worker should exit.
    fn stopping(&self, h: &SourceHandle) -> bool {
        self.shutdown.load(Relaxed) || h.retired.load(Relaxed)
    }

    /// Apply a new source list from a configuration reload. Sources whose settings are unchanged keep
    /// running untouched. Removed and changed ones are stopped between operations (a running import is
    /// cancelled), then changed and added ones start afresh. Stored data is kept: a removed source is no
    /// longer mirrored, and a re-added one resumes from its stored state. Blocks until old workers exit.
    pub fn reconfigure(self: &Arc<Self>, new: Vec<SourceConfig>) -> Reconfigured {
        let old = self.sources();
        let mut out = Reconfigured::default();
        for h in &old {
            match new.iter().find(|c| c.name == h.cfg.name) {
                Some(c) if *c == h.cfg => {}
                found => {
                    if found.is_some() { &mut out.changed } else { &mut out.removed }.push(h.cfg.name.clone());
                    h.retired.store(true, Relaxed);
                    h.progress.lock().cancel.store(true, Relaxed);
                    h.wake();
                }
            }
        }
        // Old workers must be gone before a replacement writes to the same source.
        for h in old.iter().filter(|h| h.retired.load(Relaxed)) {
            let t = self.threads.lock().remove(&h.cfg.name);
            if let Some(t) = t {
                let _ = t.join();
            }
        }
        let mut list = vec![];
        let mut fresh = vec![];
        for c in new {
            match old.iter().find(|h| h.cfg == c && !h.retired.load(Relaxed)) {
                Some(h) => list.push(h.clone()),
                None => {
                    if !out.changed.contains(&c.name) {
                        out.added.push(c.name.clone());
                    }
                    let h = Arc::new(SourceHandle::new(c, self.store.clone()));
                    fresh.push(h.clone());
                    list.push(h);
                }
            }
        }
        *self.sources.write() = list;
        if !self.shutdown.load(Relaxed) {
            for h in fresh {
                self.spawn(h);
            }
        }
        out
    }

    pub fn sources(&self) -> Vec<Arc<SourceHandle>> {
        self.sources.read().clone()
    }

    pub fn source(&self, name: &str) -> Option<Arc<SourceHandle>> {
        self.sources.read().iter().find(|s| s.cfg.name == name).cloned()
    }

    /// Persist the operator's pause/disable choice and let the worker act on it.
    pub fn set_flags(&self, name: &str, f: impl FnOnce(&mut SourceState)) -> anyhow::Result<()> {
        let h = self.source(name).ok_or_else(|| anyhow::anyhow!("unknown source"))?;
        self.store.update_state(name, f)?;
        h.wake();
        Ok(())
    }

    pub fn status(&self, h: &SourceHandle) -> anyhow::Result<SourceStatus> {
        let st = self.store.source_state(&h.cfg.name)?;
        let has_data = self.store.reader()?.generation(&h.cfg.name)?.is_some();
        let rt = h.runtime.lock();
        let cfg = &h.cfg;
        let local_serial = st.nrtm4.as_ref().map(|n| n.version).or(st.serial);
        let p = h.progress.lock().clone();
        let elapsed = rt.import_started.map_or(0.0, |t| t.elapsed().as_secs_f64());
        let imported = p.imported.load(Relaxed);
        let running = rt.import_started.is_some();
        let d = &self.defaults;
        Ok(SourceStatus {
            name: cfg.name.clone(),
            enabled: cfg.enabled && !st.disabled && self.enabled,
            state: rt.state.unwrap_or(SyncState::Starting),
            protocol: cfg.protocol(),
            upstream: irrd_core::redact_url_credentials(&match cfg.protocol() {
                NrtmProtocol::V3 => format!("{}:{}", cfg.shown_nrtm_host().unwrap_or(""), cfg.nrtm_port),
                NrtmProtocol::V4 => cfg.nrtm4_notification_url.clone().unwrap_or_default(),
                NrtmProtocol::None => cfg.snapshot_url.first().cloned().unwrap_or_default(),
            })
            .into_owned(),
            priority: cfg.priority,
            required: cfg.required,
            paused: st.paused,
            last_success_ms: rt.last_success_ms.or((st.last_update_ms > 0).then_some(st.last_update_ms)),
            next_attempt_ms: rt.next_attempt_ms,
            local_serial,
            upstream_serial: rt.upstream_serial,
            lag: match (rt.upstream_serial, local_serial) {
                (Some(u), Some(l)) => Some(u.saturating_sub(l)),
                _ => None,
            },
            objects: st.counts.values().sum(),
            counts: st.counts.clone(),
            updates_applied: st.updates_applied,
            updates_per_sec: rt.rate.map_or(0.0, |r| r.2),
            serial_gaps: rt.serial_gaps,
            rejected_ops: rt.rejected_ops,
            last_error: rt.last_error.as_deref().map(|e| irrd_core::redact_url_credentials(e).into_owned()),
            last_error_ms: rt.last_error_ms,
            consecutive_errors: rt.consecutive_errors,
            via_fallback: rt.via_fallback,
            fallback_reason: rt.fallback_reason.clone(),
            has_data,
            import: ImportStatus {
                running,
                bytes: p.bytes.load(Relaxed),
                parsed: p.parsed.load(Relaxed),
                imported,
                skipped: p.skipped.load(Relaxed),
                errors: p.errors.load(Relaxed),
                elapsed_secs: elapsed,
                objects_per_sec: if elapsed > 0.0 { imported as f64 / elapsed } else { 0.0 },
                last: rt.last_import.clone(),
            },
            nrtm4_session: st.nrtm4.as_ref().map(|n| n.session_id.clone()),
            config: SanitizedConfig {
                snapshot_url: cfg.snapshot_url.iter().map(|u| irrd_core::redact_url_credentials(u).into_owned()).collect(),
                snapshot_serial_url: cfg.snapshot_serial_url.as_deref().map(|u| irrd_core::redact_url_credentials(u).into_owned()),
                nrtm_host: cfg.shown_nrtm_host().map(str::to_string),
                nrtm_port: cfg.nrtm_port,
                nrtm_fallback: cfg.nrtm_fallback.clone(),
                keep_journal: cfg.keep_journal,
                nrtm4_notification_url: cfg.nrtm4_notification_url.as_deref().map(|u| irrd_core::redact_url_credentials(u).into_owned()),
                object_class_filter: cfg.object_class_filter.clone(),
                poll_interval_seconds: poll_interval(cfg, d).as_secs(),
                retry_interval_seconds: cfg.retry_interval_seconds.map_or(d.retry_interval.as_secs(), |s| s),
                max_backoff_seconds: cfg.max_backoff_seconds.map_or(d.max_backoff.as_secs(), |s| s),
            },
        })
    }

    pub fn all_status(&self) -> anyhow::Result<Vec<SourceStatus>> {
        self.sources().iter().map(|h| self.status(h)).collect()
    }

    /// Ready once every enabled required source has data. A source going offline later stays ready:
    /// old data is still served and one upstream must never make the daemon unusable.
    pub fn ready(&self) -> anyhow::Result<(bool, Vec<String>)> {
        let r = self.store.reader()?;
        let mut waiting = vec![];
        for h in self.sources() {
            if h.cfg.enabled && h.cfg.required && r.generation(&h.cfg.name)?.is_none() {
                waiting.push(h.cfg.name.clone());
            }
        }
        Ok((waiting.is_empty(), waiting))
    }
}

fn poll_interval(cfg: &SourceConfig, d: &MirrorDefaults) -> Duration {
    let p = cfg.poll_interval_seconds.map_or(d.poll_interval, Duration::from_secs);
    // draft-ietf-grow-nrtm-v4 section 5: clients MUST NOT check more than once per minute.
    if cfg.protocol() == NrtmProtocol::V4 { p.max(Duration::from_secs(60)) } else { p }
}

/// Publish to metrics and the UI. Runs after the durable commit, and cannot block or fail the mirror.
fn publish(mirror: &Mirror, h: &SourceHandle, events: Vec<UpdateEvent>) {
    let name = &h.cfg.name;
    {
        let mut rt = h.runtime.lock();
        rt.rejected_ops += events.iter().filter(|e| e.status == EventStatus::Rejected).count() as u64;
    }
    for e in events {
        let status = match e.status {
            EventStatus::Applied => "applied",
            EventStatus::NotFound => "not_found",
            EventStatus::Filtered => "filtered",
            EventStatus::Rejected => {
                tracing::error!(source = %name, serial = e.serial, error = e.error.as_deref().unwrap_or(""),
                    "operation rejected: this object may now differ from upstream until a later update repairs it");
                "rejected"
            }
        };
        m::NRTM_OPS.with_label_values(&[name, &e.op, status]).inc();
        let _ = mirror.events.send(Arc::new(e));
    }
}

fn newest_seq(store: &Store) -> Option<u64> {
    let mut seq = None;
    let _ = store.history(None, 1, &mut |e| {
        seq = Some(e.seq);
        false
    });
    seq
}

fn import_options(cfg: &SourceConfig, d: &MirrorDefaults) -> ImportOptions {
    ImportOptions {
        batch_bytes: d.import_batch_bytes,
        threads: d.import_threads,
        class_filter: cfg.classes(),
        max_object_bytes: d.max_object_bytes,
        min_objects: cfg.snapshot_min_objects,
        max_shrink_percent: cfg.snapshot_max_shrink_percent,
        ..ImportOptions::new(&cfg.name)
    }
}

/// Read the serial before the dump: a newer dump then only replays, idempotently, what NRTM re-sends.
fn run_snapshot_import(mirror: &Mirror, h: &SourceHandle) -> anyhow::Result<ImportStats> {
    let cfg = &h.cfg;
    let serial = match &cfg.snapshot_serial_url {
        Some(url) => {
            let raw = fetch_small(url, 64, Duration::from_secs(60))?;
            let text = String::from_utf8_lossy(&raw);
            Some(text.trim().parse::<u64>().map_err(|_| anyhow::anyhow!("serial file {url} holds {text:?}, not a number"))?)
        }
        None => None,
    };
    let progress = Arc::new(Progress::default());
    if mirror.stopping(h) {
        progress.cancel.store(true, Relaxed);
    }
    *h.progress.lock() = progress.clone();
    h.runtime.lock().import_started = Some(Instant::now());
    let result = import_files(&mirror.store, &cfg.snapshot_url, import_options(cfg, &mirror.defaults), progress, |st| {
        st.serial = serial;
        st.nrtm4 = None;
    });
    h.runtime.lock().import_started = None;
    result
}

enum Pass {
    Done { ops: u64, message: String },
    Reload { reason: String },
}

fn run_nrtm_v3(mirror: &Mirror, h: &SourceHandle, st: &SourceState) -> Result<Pass, NrtmError> {
    let cfg = &h.cfg;
    let d = &mirror.defaults;
    let Some(local) = st.serial else {
        return Ok(Pass::Reload { reason: "no serial known for this dataset".into() });
    };
    let classes = cfg.classes();
    let v3cfg = v3::V3Config {
        source: &cfg.name,
        host: cfg.nrtm_host.as_deref().unwrap_or(""),
        port: cfg.nrtm_port,
        fallback: cfg.nrtm_fallback.as_deref(),
        agent: d.agent.as_deref(),
        timeout: d.nrtm_timeout,
        class_filter: classes.as_ref(),
        group_size: d.group_size,
        max_object_bytes: d.max_object_bytes,
        reload_on_gap: cfg.reload_on_serial_gap,
        stop: Some(&|| mirror.stopping(h)),
    };
    // `-q sources` is a second connection, so only every range_check_interval rather than every poll. It is
    // still needed: a journal reset to lower serials answers `-g` with "no newer updates", like an idle one.
    // Not when following a hub: the hub watches its own upstream for resets, and a hub that is merely behind
    // this node, as after a switch from the upstream, would look like one.
    let following = cfg.nrtm_fallback.is_some();
    let check = !following && h.runtime.lock().last_range_check.is_none_or(|t| t.elapsed() >= d.range_check_interval);
    if check {
        let range = v3::query_range(&v3cfg);
        h.runtime.lock().last_range_check = Some(Instant::now());
        if let Ok(Some((oldest, newest))) = range {
            h.runtime.lock().upstream_serial = Some(newest);
            if newest > local {
                h.set_state(SyncState::CatchingUp);
            }
            if local < newest && local + 1 < oldest {
                return Ok(Pass::Reload { reason: format!("serial {} no longer in upstream journal {oldest}-{newest}", local + 1) });
            }
            if newest < local {
                return Ok(Pass::Reload { reason: format!("upstream serial {newest} is behind local {local}: upstream journal was reset") });
            }
        }
    }
    let mut fallback_reason = None;
    let upstream = || SyncFrom { hub: false, host: cfg.nrtm_fallback.as_deref().unwrap_or("").rsplit_once(':').map_or("", |(h, _)| h).to_string() };
    let from_hub = SyncFrom { hub: following, host: cfg.shown_nrtm_host().unwrap_or("").to_string() };
    h.runtime.lock().last_from = Some(from_hub.clone());
    let out = match v3::sync(&mirror.store, &v3cfg, local, &mut |e| publish(mirror, h, e)) {
        // The hub is behind this node, as after this node caught up from the upstream: it will have the next
        // serial within its own poll interval, so wait for it rather than going to the upstream again.
        Err(NrtmError::NeedsReload(why)) if following && hub_behind(&why, local + 1).is_some() => {
            let hub = hub_behind(&why, local + 1).unwrap_or(0);
            h.runtime.lock().via_fallback = Some(false);
            h.runtime.lock().fallback_reason = None;
            return Ok(Pass::Done { ops: 0, message: format!("up to date at {local}; the hub is at {hub}, catching up") });
        }
        // The hub's journal starts after the next serial (it reloaded, or began journaling later). The upstream
        // has it: catch up from there this once, never reload.
        Err(NrtmError::NeedsReload(why)) if following => {
            let fallback = cfg.nrtm_fallback.as_deref().unwrap_or("");
            let Some((host, port)) = fallback.rsplit_once(':').and_then(|(h, p)| Some((h, p.parse().ok()?))) else {
                return Err(NrtmError::NeedsReload(why));
            };
            tracing::info!(source = %cfg.name, reason = %cfg.shown(why), fallback, "the hub cannot serve this serial; catching up from the upstream");
            let direct = v3::V3Config { host, port, fallback: None, agent: None, ..v3cfg };
            h.runtime.lock().last_from = Some(upstream());
            let mut out = v3::sync(&mirror.store, &direct, local, &mut |e| publish(mirror, h, e))?;
            out.via_fallback = true;
            fallback_reason = Some(format!("the hub's journal starts after serial {}", local + 1));
            out
        }
        r => r?,
    };
    if out.gaps > 0 {
        h.runtime.lock().serial_gaps += out.gaps;
    }
    let msg = if out.up_to_date { format!("up to date at {local}") } else { format!("{} ops to serial {}", out.ops, out.last_serial.unwrap_or(local)) };
    {
        let mut rt = h.runtime.lock();
        rt.via_fallback = Some(out.via_fallback);
        rt.fallback_reason = if out.via_fallback { fallback_reason.or(Some("the hub was unreachable".into())) } else { None };
        rt.last_from = Some(if out.via_fallback { upstream() } else { from_hub });
    }
    if let Some(s) = out.last_serial.or(out.up_to_date.then_some(local)) {
        let mut rt = h.runtime.lock();
        rt.upstream_serial = Some(rt.upstream_serial.unwrap_or(0).max(s));
    }
    Ok(Pass::Done { ops: out.ops, message: msg })
}

fn run_nrtm_v4(mirror: &Mirror, h: &SourceHandle, force: bool) -> Result<Pass, NrtmError> {
    let cfg = &h.cfg;
    let classes = cfg.classes();
    let v4cfg = v4::V4Config {
        source: &cfg.name,
        notification_url: cfg.nrtm4_notification_url.as_deref().unwrap_or(""),
        initial_public_key: cfg.nrtm4_public_key.as_deref().unwrap_or(""),
        class_filter: classes.as_ref(),
        timeout: Duration::from_secs(120),
        import: import_options(cfg, &mirror.defaults),
    };
    let progress = Arc::new(Progress::default());
    *h.progress.lock() = progress.clone();
    let first_load = force || mirror.store.reader().map_err(NrtmError::Other)?.generation(&cfg.name).map_err(NrtmError::Other)?.is_none();
    if first_load {
        h.set_state(SyncState::Importing);
        h.runtime.lock().import_started = Some(Instant::now());
    }
    let out = v4::sync(&mirror.store, &v4cfg, force, progress, &mut |e| publish(mirror, h, e));
    let mut rt = h.runtime.lock();
    rt.import_started = None;
    let out = out?;
    rt.upstream_serial = Some(out.upstream_version);
    if let Some(s) = &out.loaded_snapshot {
        rt.last_import = Some(s.clone());
    }
    let msg = match (&out.loaded_snapshot, out.stale_seconds) {
        (Some(s), _) => format!("snapshot loaded: {} objects, then {} deltas to version {}", s.imported, out.deltas_applied, out.local_version),
        (None, Some(age)) => format!("{} deltas; notification file stale by {age}s", out.deltas_applied),
        (None, None) => format!("{} deltas, at version {}", out.deltas_applied, out.local_version),
    };
    Ok(Pass::Done { ops: out.deltas_applied, message: msg })
}

fn update_gauges(mirror: &Mirror, h: &SourceHandle) {
    let name = &h.cfg.name;
    let Ok(st) = mirror.store.source_state(name) else { return };
    for (class, n) in &st.counts {
        m::OBJECTS.with_label_values(&[name, class]).set(*n as i64);
    }
    let local = st.nrtm4.as_ref().map(|n| n.version).or(st.serial);
    if let Some(l) = local {
        m::NRTM_LOCAL_SERIAL.with_label_values(&[name]).set(l as i64);
    }
    let mut rt = h.runtime.lock();
    if let Some(u) = rt.upstream_serial {
        m::NRTM_UPSTREAM_SERIAL.with_label_values(&[name]).set(u as i64);
        if let Some(l) = local {
            m::NRTM_LAG.with_label_values(&[name]).set(u.saturating_sub(l) as i64);
        }
    }
    match rt.rate {
        None => rt.rate = Some((st.updates_applied, Instant::now(), 0.0)),
        Some((last_n, last_t, _)) if last_t.elapsed() >= Duration::from_secs(1) => {
            let rate = st.updates_applied.saturating_sub(last_n) as f64 / last_t.elapsed().as_secs_f64();
            rt.rate = Some((st.updates_applied, Instant::now(), rate));
        }
        _ => {}
    }
}

/// Stored data mirrored under a different class filter lacks (or holds extra) objects: reload it from
/// a snapshot. Recorded with the reload flag, so a failed or interrupted reload is retried. A source
/// stored before the filter was recorded is reloaded once.
fn note_class_filter(mirror: &Mirror, name: &str, classes: Option<HashSet<String>>) {
    let want = classes.map(|c| {
        let mut v: Vec<String> = c.into_iter().collect();
        v.sort();
        v
    });
    let has_data = mirror.store.reader().and_then(|r| r.generation(name)).map(|g| g.is_some()).unwrap_or(false);
    let res = mirror.store.update_state(name, |st| {
        if st.class_filter != want && has_data {
            tracing::info!(source = %name, was = ?st.class_filter, now = ?want, "object_class_filter changed: reloading from a snapshot");
            st.force_reload = true;
        }
        st.class_filter = want.clone();
    });
    if let Err(e) = res {
        tracing::error!(source = %name, error = %e, "cannot record the class filter");
    }
}

fn worker(mirror: Arc<Mirror>, h: Arc<SourceHandle>) {
    let cfg = &h.cfg;
    let d = &mirror.defaults;
    let name = &cfg.name;
    let retry = cfg.retry_interval_seconds.map_or(d.retry_interval, Duration::from_secs);
    let max_backoff = cfg.max_backoff_seconds.map_or(d.max_backoff, Duration::from_secs);
    let refresh = cfg.snapshot_refresh_interval_hours.map_or(d.snapshot_refresh, |h| Duration::from_secs(h * 3600));
    let poll = poll_interval(cfg, d);
    if cfg.protocol() == NrtmProtocol::V3 && poll < POLITE_POLL {
        tracing::warn!(source = %name, poll_secs = poll.as_secs(), "NRTMv3 poll interval under 5 minutes: upstreams have blocked clients for less");
    }
    update_gauges(&mirror, &h);
    note_class_filter(&mirror, name, cfg.classes());

    while !mirror.stopping(&h) {
        let st = match mirror.store.source_state(name) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(source = %name, error = %e, "cannot read source state");
                h.wait(retry);
                continue;
            }
        };
        if !cfg.enabled || st.disabled || !mirror.enabled {
            h.set_state(SyncState::Disabled);
            let mut r = h.requests.lock();
            r.sync_now = false;
            r.reload_now = false;
            drop(r);
            h.wait(Duration::from_secs(5));
            continue;
        }
        if st.paused {
            h.set_state(SyncState::Paused);
            h.requests.lock().sync_now = false;
            h.wait(Duration::from_secs(5));
            continue;
        }
        let (explicit_reload, explicit_sync) = {
            let mut r = h.requests.lock();
            let v = (r.reload_now, r.sync_now);
            r.reload_now = false;
            r.sync_now = false;
            v
        };

        let has_data = mirror.store.reader().and_then(|r| r.generation(name)).map(|g| g.is_some()).unwrap_or(false);
        let protocol = cfg.protocol();
        let started = Instant::now();
        let last_event = newest_seq(&mirror.store);

        // Snapshot-only sources refresh on a schedule; others only when they must.
        let due_refresh = protocol == NrtmProtocol::None && refresh > Duration::ZERO && now_ms().saturating_sub(st.last_import_ms) > refresh.as_millis() as u64;
        let need_import = protocol != NrtmProtocol::V4
            && (!has_data || st.force_reload || explicit_reload || due_refresh);

        let outcome: Result<Pass, NrtmError> = if need_import {
            if cfg.snapshot_url.is_empty() {
                Err(NrtmError::Rejected("a snapshot reload is needed but no snapshot_url is configured".into()))
            } else {
                h.set_state(SyncState::Importing);
                tracing::info!(source = %name, "starting snapshot import");
                match run_snapshot_import(&mirror, &h) {
                    Ok(stats) => {
                        tracing::info!(source = %name, objects = stats.imported, errors = stats.errors, rate = stats.objects_per_sec, "snapshot import complete");
                        m::IMPORT_RUNS.with_label_values(&[name, "ok"]).inc();
                        let msg = format!("snapshot: {} objects, {} errors, {:.0}/s", stats.imported, stats.errors, stats.objects_per_sec);
                        h.runtime.lock().last_import = Some(stats);
                        Ok(Pass::Done { ops: 0, message: msg })
                    }
                    Err(e) => {
                        m::IMPORT_RUNS.with_label_values(&[name, "error"]).inc();
                        Err(NrtmError::from_fetch("snapshot import", e))
                    }
                }
            }
        } else {
            match protocol {
                NrtmProtocol::V3 => run_nrtm_v3(&mirror, &h, &st),
                NrtmProtocol::V4 => run_nrtm_v4(&mirror, &h, st.force_reload || explicit_reload),
                NrtmProtocol::None => Ok(Pass::Done { ops: 0, message: "nothing to do".into() }),
            }
        };
        if mirror.stopping(&h) {
            break;
        }

        let next_wait = match outcome {
            Ok(Pass::Done { ops, message }) => {
                {
                    let mut rt = h.runtime.lock();
                    rt.last_success_ms = Some(now_ms());
                    rt.consecutive_errors = 0;
                    rt.consecutive_rejects = 0;
                    rt.last_error = None;
                }
                // v4 cleared its flag in `activate`; imports do too. A delta-only pass leaves no flag.
                m::LAST_SYNC.with_label_values(&[name]).set((now_ms() / 1000) as i64);
                h.record(if need_import { "snapshot" } else { "nrtm" }, true, message, started, ops, last_event);
                // Straight after a snapshot, catch up on NRTM at once rather than a poll interval later.
                if need_import && protocol != NrtmProtocol::None {
                    h.set_state(SyncState::CatchingUp);
                    Duration::ZERO
                } else {
                    h.set_state(SyncState::Synchronised);
                    jittered(poll)
                }
            }
            Ok(Pass::Reload { reason }) => {
                handle_reload(&mirror, &h, &reason, started, last_event);
                Duration::ZERO
            }
            Err(NrtmError::NeedsReload(reason)) => {
                handle_reload(&mirror, &h, &reason, started, last_event);
                Duration::ZERO
            }
            Err(e) => {
                let rejected = matches!(e, NrtmError::Rejected(_));
                let whole = cfg.shown(e.to_string());
                let msg = bounded(whole.clone());
                let errors = h.runtime.lock().consecutive_errors + 1;
                let wait = retry_wait(&e, retry, max_backoff, errors);
                tracing::warn!(source = %name, error = %msg, rejected, refused = matches!(e, NrtmError::Refused { .. }), wait_secs = wait.as_secs(), "synchronisation failed");
                m::SYNC_ERRORS.with_label_values(&[name]).inc();
                let mut rt = h.runtime.lock();
                rt.consecutive_errors += 1;
                rt.last_error = Some(msg.clone());
                rt.last_error_ms = Some(now_ms());
                if rejected {
                    rt.consecutive_rejects += 1;
                }
                let rejects = rt.consecutive_rejects;
                drop(rt);
                h.record(if need_import { "snapshot" } else { "nrtm" }, false, msg.clone(), started, 0, last_event);
                let unreachable = !has_data || (!rejected && errors >= d.errors_before_offline);
                h.set_state(if unreachable { SyncState::Offline } else { SyncState::Degraded });
                if rejected && rejects >= d.rejects_before_reload && has_data {
                    handle_reload(&mirror, &h, &format!("{rejects} rejected attempts, last: {whole}"), started, last_event);
                }
                wait
            }
        };
        let _ = explicit_sync;
        update_gauges(&mirror, &h);
        if next_wait > Duration::ZERO {
            h.runtime.lock().next_attempt_ms = Some(now_ms() + next_wait.as_millis() as u64);
            h.wait(next_wait);
            h.runtime.lock().next_attempt_ms = None;
        }
    }
    tracing::info!(source = %name, "mirror worker stopped");
}

/// Schedule a snapshot reload, persistently, so a restart can't resume from a broken position.
/// Reloads are rate limited: a broken upstream must not cause a download loop.
fn handle_reload(mirror: &Mirror, h: &SourceHandle, reason: &str, started: Instant, last_event: Option<u64>) {
    let name = &h.cfg.name;
    let reason = &bounded(reason.to_string());
    tracing::warn!(source = %name, %reason, "incremental recovery impossible, reloading from snapshot");
    h.record("reload-needed", false, reason.to_string(), started, 0, last_event);
    let min = mirror.defaults.min_reload_interval;
    let wait = {
        let mut rt = h.runtime.lock();
        rt.last_error = Some(reason.to_string());
        rt.last_error_ms = Some(now_ms());
        let wait = rt.last_auto_reload.map_or(Duration::ZERO, |t| min.saturating_sub(t.elapsed()));
        if wait.is_zero() {
            rt.last_auto_reload = Some(Instant::now());
        }
        wait
    };
    if let Err(e) = mirror.store.update_state(name, |st| st.force_reload = true) {
        tracing::error!(source = %name, error = %e, "cannot persist reload flag");
    }
    if !wait.is_zero() {
        h.set_state(SyncState::Degraded);
        tracing::warn!(source = %name, wait_secs = wait.as_secs(), "delaying reload: last automatic reload was recent");
        h.wait(wait);
    }
}

/// Longest wait a `Retry-After` can ask for: a typo upstream must not stop a source for a month.
const MAX_REFUSED_WAIT: Duration = Duration::from_secs(24 * 3600);

/// How long to wait after a failed pass. A refusal (access denied, HTTP 429) waits for the upstream's
/// `Retry-After` if it gave one, else at least the longest backoff: it told us to stop, and asking again soon is
/// how a mirror gets banned. Everything else backs off exponentially.
/// The hub's newest serial when its NRTMv3 error says it is behind us: IRRd answers a request starting past
/// its newest + 1 with "Serials <newest> - <start> do not exist". When the journal merely starts later, the
/// first number is our start instead.
fn hub_behind(err: &str, start: u64) -> Option<u64> {
    let rest = &err[err.find("Serials ")? + "Serials ".len()..];
    let (a, rest) = rest.split_once(" - ")?;
    let b = rest.split_whitespace().next()?;
    let (a, b): (u64, u64) = (a.trim().parse().ok()?, b.parse().ok()?);
    (b == start && a < start).then_some(a)
}

fn retry_wait(e: &NrtmError, base: Duration, max: Duration, errors: u32) -> Duration {
    let normal = backoff(base, max, errors);
    match e {
        NrtmError::Refused { retry_after, .. } => retry_after.unwrap_or(max).max(normal).min(MAX_REFUSED_WAIT),
        _ => normal,
    }
}

fn backoff(base: Duration, max: Duration, errors: u32) -> Duration {
    let factor = 1u32 << errors.saturating_sub(1).min(16);
    jittered(base.saturating_mul(factor).min(max))
}

/// IRRd's default import_timer. Below it we warn: upstreams have blocked clients polling every minute.
const POLITE_POLL: Duration = Duration::from_secs(300);

/// Up to 10% longer, from the clock's low bits, so a fleet restarted together drifts apart instead of
/// polling an upstream in lockstep.
fn jittered(d: Duration) -> Duration {
    d.mul_f64(1.0 + (now_ms() % 100) as f64 / 1000.0)
}

#[cfg(test)]
mod tests;
