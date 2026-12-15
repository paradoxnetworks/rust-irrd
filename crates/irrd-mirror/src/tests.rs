use super::*;
use irrd_core::ObjectClass;
use irrd_storage::rocks::RocksConfig;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::AtomicU64;

/// A scriptable NRTMv3 upstream: answers `-q sources` and `-g` from shared state.
struct Upstream {
    port: u16,
    /// Response to the next `-g` query.
    stream: Arc<Mutex<String>>,
    range: Arc<Mutex<String>>,
    queries: Arc<AtomicU64>,
    /// `-q sources` queries seen.
    range_queries: Arc<AtomicU64>,
}

fn upstream() -> Upstream {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let stream = Arc::new(Mutex::new(String::new()));
    let range = Arc::new(Mutex::new("T:3:X:1-1000\n".to_string()));
    let queries = Arc::new(AtomicU64::new(0));
    let range_queries = Arc::new(AtomicU64::new(0));
    let (s2, r2, q2, rq2) = (stream.clone(), range.clone(), queries.clone(), range_queries.clone());
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut line = String::new();
            if r.read_line(&mut line).is_err() {
                continue;
            }
            let mut c = c;
            if line.starts_with("-q") {
                rq2.fetch_add(1, Relaxed);
                let _ = c.write_all(r2.lock().as_bytes());
            } else {
                q2.fetch_add(1, Relaxed);
                let _ = c.write_all(s2.lock().as_bytes());
            }
        }
    });
    Upstream { port, stream, range, queries, range_queries }
}

struct Fix {
    _d: tempfile::TempDir,
    dump: std::path::PathBuf,
    serial_file: std::path::PathBuf,
    mirror: Arc<Mirror>,
}

fn fixture(up: &Upstream, dump: &str, serial: u64, tweak: impl FnOnce(&mut MirrorDefaults)) -> Fix {
    let d = tempfile::tempdir().unwrap();
    let dump_path = d.path().join("dump");
    let serial_file = d.path().join("serial");
    std::fs::write(&dump_path, dump).unwrap();
    std::fs::write(&serial_file, serial.to_string()).unwrap();
    let store = Arc::new(Store::open_rocks(&d.path().join("db"), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
    let mut defaults = MirrorDefaults {
        poll_interval: Duration::from_millis(50),
        retry_interval: Duration::from_millis(20),
        max_backoff: Duration::from_millis(100),
        min_reload_interval: Duration::ZERO,
        nrtm_timeout: Duration::from_secs(2),
        range_check_interval: Duration::ZERO,
        ..Default::default()
    };
    tweak(&mut defaults);
    let cfg = SourceConfig {
        name: "T".into(),
        enabled: true,
        priority: 0,
        snapshot_url: vec![dump_path.to_str().unwrap().into()],
        snapshot_serial_url: Some(serial_file.to_str().unwrap().into()),
        nrtm_protocol: Some(NrtmProtocol::V3),
        nrtm_host: Some("127.0.0.1".into()),
        nrtm_port: up.port,
        nrtm4_notification_url: None,
        nrtm4_public_key: None,
        poll_interval_seconds: None,
        retry_interval_seconds: None,
        max_backoff_seconds: None,
        snapshot_refresh_interval_hours: None,
        object_class_filter: None,
        snapshot_min_objects: 0,
        snapshot_max_shrink_percent: None,
        reload_on_serial_gap: false,
        required: true,
        rpki_excluded: false, scopefilter_excluded: false, keep_journal: false, nrtm_access_list: vec![], nrtm_fallback: None, nrtm_host_name: None,
    };
    let mirror = Mirror::new(store, vec![cfg], defaults, true);
    Fix { _d: d, dump: dump_path, serial_file, mirror }
}

fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(20) {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for: {what}");
}

const NOTHING: &str = "% Warning: there are no newer updates available\n\n";

#[test]
fn imports_then_mirrors_then_stays_synchronised() {
    let up = upstream();
    *up.range.lock() = "T:3:X:1-10\n".into();
    *up.stream.lock() = NOTHING.into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n", 10, |_| {});
    let mut rx = f.mirror.events.subscribe();
    assert!(!f.mirror.ready().unwrap().0);
    f.mirror.start();
    let h = f.mirror.source("T").unwrap().clone();
    eventually("ready", || f.mirror.ready().unwrap().0);
    eventually("synchronised", || f.mirror.status(&h).unwrap().state == SyncState::Synchronised);
    assert_eq!(f.mirror.status(&h).unwrap().local_serial, Some(10));

    *up.range.lock() = "T:3:X:1-11\n".into();
    *up.stream.lock() = "%START Version: 3 T 11-11\n\nADD 11\n\nas-set: AS-NEW\nsource: T\n\n%END T\n".into();
    eventually("update applied", || f.mirror.store.source_state("T").unwrap().serial == Some(11));
    *up.stream.lock() = NOTHING.into();
    let ev = rx.blocking_recv().unwrap();
    assert_eq!((ev.serial, ev.pk.as_deref()), (11, Some("AS-NEW")));
    let s = f.mirror.status(&h).unwrap();
    assert!(f.mirror.store.reader().unwrap().get("T", ObjectClass::AsSet, "AS-NEW").unwrap().is_some());
    assert_eq!(s.updates_applied, 1);
    f.mirror.stop();
}

#[test]
fn journal_loss_triggers_reload_and_resumes_from_new_serial() {
    let up = upstream();
    *up.stream.lock() = NOTHING.into();
    *up.range.lock() = "T:3:X:1-10\n".into();
    let f = fixture(&up, "as-set: AS-OLD\nsource: T\n", 10, |_| {});
    f.mirror.start();
    let h = f.mirror.source("T").unwrap().clone();
    eventually("first import", || f.mirror.status(&h).unwrap().state == SyncState::Synchronised);

    std::fs::write(&f.dump, "as-set: AS-RELOADED\nsource: T\n").unwrap();
    std::fs::write(&f.serial_file, "500").unwrap();
    *up.range.lock() = "T:3:X:400-500\n".into();
    *up.stream.lock() = "%% ERROR: Serials 11 - 400 do not exist\n".into();
    eventually("reload", || f.mirror.store.source_state("T").unwrap().serial == Some(500));
    *up.stream.lock() = NOTHING.into();
    let r = f.mirror.store.reader().unwrap();
    assert!(r.get("T", ObjectClass::AsSet, "AS-RELOADED").unwrap().is_some());
    assert!(r.get("T", ObjectClass::AsSet, "AS-OLD").unwrap().is_none());
    // The worker catches up right after a reload, so it may still see the old error once before this settles.
    eventually("reload flag clears", || !f.mirror.store.source_state("T").unwrap().force_reload && f.mirror.status(&h).unwrap().state == SyncState::Synchronised);
    assert!(h.records().iter().any(|x| x.kind == "reload-needed"));
    f.mirror.stop();
}

#[test]
fn range_checked_once_per_interval_not_every_poll() {
    let up = upstream();
    *up.range.lock() = "T:3:X:1-100\n".into();
    *up.stream.lock() = NOTHING.into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n", 100, |d| d.range_check_interval = Duration::from_secs(3600));
    f.mirror.start();
    eventually("several polls", || up.queries.load(Relaxed) >= 5);
    assert_eq!(up.range_queries.load(Relaxed), 1, "one -q sources, then -g only");
    f.mirror.stop();
}

#[test]
fn upstream_reset_detected_via_range() {
    let up = upstream();
    *up.range.lock() = "T:3:X:1-100\n".into();
    *up.stream.lock() = NOTHING.into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n", 100, |_| {});
    f.mirror.start();
    let h = f.mirror.source("T").unwrap().clone();
    eventually("import", || f.mirror.status(&h).unwrap().state == SyncState::Synchronised);
    std::fs::write(&f.serial_file, "5").unwrap();
    *up.range.lock() = "T:3:X:1-5\n".into();
    eventually("serial follows the reset upstream", || f.mirror.store.source_state("T").unwrap().serial == Some(5));
    f.mirror.stop();
}

/// A follower ahead of its hub, or behind the start of its journal, catches up from the upstream instead of
/// reloading, and returns to the hub afterwards.
#[test]
fn follower_catches_up_from_the_upstream_when_the_hub_cannot_serve() {
    let (hub, real) = (upstream(), upstream());
    // IRRd's answer when its journal starts after the serial asked for.
    *hub.stream.lock() = "%% ERROR: Serials 101 - 150 do not exist\n\n".into();
    *real.stream.lock() = "%START Version: 3 T 101-101\n\nADD 101\n\nas-set: AS-NEW\nsource: T\n\n%END T\n".into();
    let f = fixture(&hub, "as-set: AS-A\nsource: T\n", 100, |_| {});
    let mut cfg = f.mirror.source("T").unwrap().cfg.clone();
    cfg.nrtm_fallback = Some(format!("127.0.0.1:{}", real.port));
    let d = MirrorDefaults { poll_interval: Duration::from_millis(50), min_reload_interval: Duration::ZERO, range_check_interval: Duration::ZERO, ..Default::default() };
    let m = Mirror::new(f.mirror.store.clone(), vec![cfg], d, true);
    m.start();
    let h = m.source("T").unwrap().clone();
    eventually("caught up from the upstream", || m.status(&h).unwrap().via_fallback == Some(true));
    assert_eq!(m.store.source_state("T").unwrap().serial, Some(101));
    let s = m.status(&h).unwrap();
    assert_eq!(s.via_fallback, Some(true));
    assert_eq!(s.fallback_reason.as_deref(), Some("the hub's journal starts after serial 101"));
    let last_nrtm = || h.records().into_iter().find(|r| r.kind == "nrtm").and_then(|r| r.from);
    eventually("the history says it came from the upstream", || last_nrtm() == Some(SyncFrom { hub: false, host: "127.0.0.1".into() }));
    assert!(m.store.reader().unwrap().get("T", ObjectClass::AsSet, "AS-NEW").unwrap().is_some());
    *hub.stream.lock() = NOTHING.into();
    eventually("back on the hub", || m.status(&h).unwrap().via_fallback == Some(false));
    eventually("and the history says so", || last_nrtm().is_some_and(|f| f.hub));
    assert_eq!(hub.range_queries.load(Relaxed), 0, "no reset check against a hub");
    assert!(m.status(&h).unwrap().last_error.is_none());
    m.stop();
}

/// A hub behind this node (it polls the upstream less recently) is waited for, not bypassed.
#[test]
fn follower_waits_for_a_hub_that_is_behind() {
    let (hub, real) = (upstream(), upstream());
    // IRRd's answer to a start past its newest + 1: "Serials <newest> - <start> do not exist".
    *hub.stream.lock() = "%% ERROR: Serials 99 - 101 do not exist\n\n".into();
    *real.stream.lock() = NOTHING.into();
    let f = fixture(&hub, "as-set: AS-A\nsource: T\n", 100, |_| {});
    let mut cfg = f.mirror.source("T").unwrap().cfg.clone();
    cfg.nrtm_fallback = Some(format!("127.0.0.1:{}", real.port));
    let d = MirrorDefaults { poll_interval: Duration::from_millis(50), min_reload_interval: Duration::ZERO, ..Default::default() };
    let m = Mirror::new(f.mirror.store.clone(), vec![cfg], d, true);
    m.start();
    let h = m.source("T").unwrap().clone();
    eventually("several polls of the hub", || hub.queries.load(Relaxed) >= 3);
    let s = m.status(&h).unwrap();
    assert_eq!(s.state, SyncState::Synchronised, "{s:?}");
    assert_eq!((s.local_serial, s.via_fallback), (Some(100), Some(false)));
    assert_eq!(real.queries.load(Relaxed), 0, "the upstream is left alone");
    m.stop();
}

#[test]
fn offline_upstream_keeps_serving_and_recovers() {
    // Nothing listens on this port.
    let port = { TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port() };
    let up = upstream();
    *up.stream.lock() = NOTHING.into();
    *up.range.lock() = "T:3:X:1-10\n".into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n", 10, |_| {});
    // First import happens with a reachable config; simulate failure with a bad NRTM port on a second mirror.
    let mut cfg = f.mirror.source("T").unwrap().cfg.clone();
    cfg.nrtm_port = port;
    cfg.nrtm_host_name = Some("hub.example".into());
    let d = MirrorDefaults { poll_interval: Duration::from_millis(50), retry_interval: Duration::from_millis(5), max_backoff: Duration::from_millis(20), nrtm_timeout: Duration::from_millis(200), ..Default::default() };
    let down = Mirror::new(f.mirror.store.clone(), vec![cfg], d, true);
    down.start();
    let h = down.source("T").unwrap().clone();
    eventually("offline after repeated errors", || down.status(&h).unwrap().state == SyncState::Offline);
    let s = down.status(&h).unwrap();
    let err = s.last_error.unwrap();
    assert!(err.contains("connect to hub.example:"), "{err}");
    assert!(!err.contains("127.0.0.1"), "the name stands in for the address everywhere it is shown: {err}");
    assert_eq!(s.upstream, format!("hub.example:{port}"));
    assert_eq!(s.config.nrtm_host.as_deref(), Some("hub.example"));
    assert!(h.records().iter().all(|r| !r.message.contains("127.0.0.1")));
    assert!(s.consecutive_errors >= 3);
    assert!(down.ready().unwrap().0, "still ready: data is being served");
    assert!(f.mirror.store.reader().unwrap().get("T", ObjectClass::AsSet, "AS-A").unwrap().is_some());
    down.stop();
}

#[test]
fn broken_snapshot_leaves_source_offline_not_crashed_and_retries() {
    let up = upstream();
    *up.stream.lock() = NOTHING.into();
    *up.range.lock() = "T:3:X:1-10\n".into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n", 10, |_| {});
    std::fs::remove_file(&f.dump).unwrap();
    f.mirror.start();
    let h = f.mirror.source("T").unwrap().clone();
    eventually("offline", || f.mirror.status(&h).unwrap().state == SyncState::Offline);
    assert!(!f.mirror.ready().unwrap().0);
    std::fs::write(&f.dump, "as-set: AS-A\nsource: T\n").unwrap();
    eventually("recovers by itself", || f.mirror.status(&h).unwrap().state == SyncState::Synchronised);
    f.mirror.stop();
}

#[test]
fn pause_resume_disable_and_operator_reload() {
    let up = upstream();
    *up.stream.lock() = NOTHING.into();
    *up.range.lock() = "T:3:X:1-10\n".into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n", 10, |_| {});
    f.mirror.start();
    let h = f.mirror.source("T").unwrap().clone();
    eventually("sync", || f.mirror.status(&h).unwrap().state == SyncState::Synchronised);

    f.mirror.set_flags("T", |s| s.paused = true).unwrap();
    eventually("paused", || f.mirror.status(&h).unwrap().state == SyncState::Paused);
    std::thread::sleep(Duration::from_millis(100));
    let q = up.queries.load(Relaxed);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(up.queries.load(Relaxed), q, "no upstream traffic while paused");
    assert!(f.mirror.store.source_state("T").unwrap().paused, "persisted");
    f.mirror.set_flags("T", |s| s.paused = false).unwrap();
    eventually("resumed", || up.queries.load(Relaxed) > q);

    f.mirror.set_flags("T", |s| s.disabled = true).unwrap();
    eventually("disabled", || f.mirror.status(&h).unwrap().state == SyncState::Disabled);
    f.mirror.set_flags("T", |s| s.disabled = false).unwrap();
    eventually("enabled", || f.mirror.status(&h).unwrap().state == SyncState::Synchronised);

    std::fs::write(&f.dump, "as-set: AS-MANUAL\nsource: T\n").unwrap();
    h.request_reload();
    eventually("operator reload", || f.mirror.store.reader().unwrap().get("T", ObjectClass::AsSet, "AS-MANUAL").unwrap().is_some());
    h.request_sync();
    f.mirror.stop();
}

#[test]
fn repeated_rejects_escalate_to_reload() {
    let up = upstream();
    *up.stream.lock() = NOTHING.into();
    *up.range.lock() = "T:3:X:1-10\n".into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n", 10, |_| {});
    f.mirror.start();
    let h = f.mirror.source("T").unwrap().clone();
    eventually("sync", || f.mirror.status(&h).unwrap().state == SyncState::Synchronised);
    std::fs::write(&f.dump, "as-set: AS-AFTER\nsource: T\n").unwrap();
    std::fs::write(&f.serial_file, "20").unwrap();
    *up.range.lock() = "T:3:X:1-20\n".into();
    *up.stream.lock() = "%START Version: 3 OTHER 11-20\n\n%END OTHER\n".into();
    eventually("reload after rejects", || f.mirror.store.source_state("T").unwrap().serial == Some(20));
    assert!(h.records().iter().any(|x| x.kind == "reload-needed" && x.message.contains("rejected")));
    f.mirror.stop();
}

#[test]
fn slow_event_subscribers_do_not_affect_commits() {
    let up = upstream();
    *up.stream.lock() = NOTHING.into();
    *up.range.lock() = "T:3:X:1-10\n".into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n", 10, |_| {});
    let mut never_reads = f.mirror.events.subscribe();
    f.mirror.start();
    let h = f.mirror.source("T").unwrap().clone();
    eventually("sync", || f.mirror.status(&h).unwrap().state == SyncState::Synchronised);
    let mut s = String::from("%START Version: 3 T 11-20010\n\n");
    for i in 0..20_000 {
        s.push_str(&format!("ADD {}\n\nas-set: AS-B{i}\nsource: T\n\n", i + 11));
    }
    s.push_str("%END T\n");
    *up.stream.lock() = s;
    eventually("20k ops committed", || f.mirror.store.source_state("T").unwrap().serial == Some(20010));
    *up.stream.lock() = NOTHING.into();
    assert!(matches!(never_reads.try_recv(), Err(broadcast::error::TryRecvError::Lagged(_))), "subscriber lost events, the mirror did not wait");
    f.mirror.stop();
}

#[test]
fn config_validation() {
    let up = upstream();
    let f = fixture(&up, "", 1, |_| {});
    let base = f.mirror.source("T").unwrap().cfg.clone();
    assert!(base.validate().is_ok());
    let mut c = base.clone();
    c.name = "lower".into();
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.snapshot_serial_url = None;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.nrtm_protocol = Some(NrtmProtocol::V4);
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.object_class_filter = Some(vec!["bogus".into()]);
    assert!(c.validate().is_err());
    let mut c = base;
    c.nrtm_protocol = Some(NrtmProtocol::None);
    c.snapshot_url.clear();
    assert!(c.validate().is_err());
}

#[test]
fn reconfigure_keeps_unchanged_restarts_changed_and_adds_removes() {
    let up = upstream();
    *up.range.lock() = "T:3:X:1-10\n".into();
    *up.stream.lock() = NOTHING.into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n", 10, |_| {});
    f.mirror.start();
    let has = |m: &Mirror, s: &str| m.store.reader().unwrap().generation(s).unwrap().is_some();
    eventually("T imported", || has(&f.mirror, "T"));
    let t = f.mirror.source("T").unwrap();

    // Unchanged: same handle, nothing restarted.
    let same = f.mirror.reconfigure(vec![t.cfg.clone()]);
    assert_eq!(same, Reconfigured::default());
    assert!(Arc::ptr_eq(&t, &f.mirror.source("T").unwrap()));

    // Added: a second source over the same dump, under its own name, starts and imports.
    let mut u = t.cfg.clone();
    u.name = "U".into();
    let dump = f.dump.parent().unwrap().join("dump-u");
    std::fs::write(&dump, "as-set: AS-U\nsource: U\n").unwrap();
    u.snapshot_url = vec![dump.to_str().unwrap().into()];
    u.nrtm_protocol = Some(NrtmProtocol::None);
    let added = f.mirror.reconfigure(vec![t.cfg.clone(), u.clone()]);
    assert_eq!(added.added, vec!["U".to_string()]);
    assert!(Arc::ptr_eq(&t, &f.mirror.source("T").unwrap()), "adding U leaves T alone");
    eventually("U imported", || has(&f.mirror, "U"));

    // Changed: T gets a new handle and its old worker has exited; U stays.
    let mut t2 = t.cfg.clone();
    t2.priority = 5;
    let u_handle = f.mirror.source("U").unwrap();
    let changed = f.mirror.reconfigure(vec![t2.clone(), u.clone()]);
    assert_eq!(changed.changed, vec!["T".to_string()]);
    assert!(t.retired.load(Relaxed));
    let t_new = f.mirror.source("T").unwrap();
    assert!(!Arc::ptr_eq(&t, &t_new));
    assert_eq!(t_new.cfg.priority, 5);
    assert!(Arc::ptr_eq(&u_handle, &f.mirror.source("U").unwrap()));
    eventually("new T worker running", || f.mirror.status(&t_new).map(|s| s.state == SyncState::Synchronised).unwrap_or(false));

    // Removed: U's worker stops and it leaves the list; its stored data stays.
    let removed = f.mirror.reconfigure(vec![t2]);
    assert_eq!(removed.removed, vec!["U".to_string()]);
    assert!(f.mirror.source("U").is_none());
    assert!(u_handle.retired.load(Relaxed));
    assert!(!f.mirror.threads.lock().contains_key("U"), "U's thread was joined");
    assert!(has(&f.mirror, "U"), "data is kept");
    f.mirror.stop();
}

#[test]
fn class_filter_change_reloads_from_snapshot() {
    let up = upstream();
    *up.range.lock() = "T:3:X:1-10\n".into();
    *up.stream.lock() = NOTHING.into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n\ninet6num: 2001:db8::/32\nsource: T\n", 10, |_| {});
    f.mirror.start();
    let r = || f.mirror.store.reader().unwrap();
    eventually("unfiltered import", || r().get("T", ObjectClass::Inet6Num, "2001:DB8::/32").unwrap().is_some());
    assert_eq!(f.mirror.store.source_state("T").unwrap().class_filter, None);

    // Narrowing the filter: the stored inet6num goes on the reload.
    let mut only_sets = f.mirror.source("T").unwrap().cfg.clone();
    only_sets.object_class_filter = Some(vec!["as-set".into()]);
    f.mirror.reconfigure(vec![only_sets.clone()]);
    eventually("filtered reload", || r().get("T", ObjectClass::Inet6Num, "2001:DB8::/32").unwrap().is_none());
    assert!(r().get("T", ObjectClass::AsSet, "AS-A").unwrap().is_some());
    assert_eq!(f.mirror.store.source_state("T").unwrap().class_filter, Some(vec!["as-set".to_string()]));

    // Widening the filter: the stored data lacks inet6num, so the source reloads without being asked.
    let mut wider = only_sets.clone();
    wider.object_class_filter = Some(vec!["inet6num".into(), "as-set".into()]);
    f.mirror.reconfigure(vec![wider]);
    eventually("reloaded with inet6num", || r().get("T", ObjectClass::Inet6Num, "2001:DB8::/32").unwrap().is_some());
    let st = f.mirror.store.source_state("T").unwrap();
    assert_eq!(st.class_filter, Some(vec!["as-set".to_string(), "inet6num".to_string()]));
    eventually("reload flag clears", || !f.mirror.store.source_state("T").unwrap().force_reload);

    // Same filter in another order: nothing to do.
    let imports = f.mirror.store.source_state("T").unwrap().last_import_ms;
    let mut same = only_sets;
    same.object_class_filter = Some(vec!["as-set".into(), "inet6num".into()]);
    f.mirror.reconfigure(vec![same]);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(f.mirror.store.source_state("T").unwrap().last_import_ms, imports);
    f.mirror.stop();
}

/// An upstream line of any length ends up in the error text; what is kept of it is bounded.
#[test]
fn error_text_from_the_upstream_is_cut_where_it_is_recorded() {
    assert_eq!(bounded("connect to 192.0.2.1:43: timed out".into()), "connect to 192.0.2.1:43: timed out");
    assert_eq!(bounded("x".repeat(MAX_MESSAGE_BYTES)), "x".repeat(MAX_MESSAGE_BYTES), "at the limit: unchanged");
    // The note counts towards the limit, and the cut falls inside a two-byte character: it moves back to
    // that character's start.
    let note = format!(" ... (truncated, {} bytes in all)", 2 * MAX_MESSAGE_BYTES);
    assert_eq!(note.len() % 2, 1, "or the cut below is on a boundary");
    let cut = bounded("\u{e9}".repeat(MAX_MESSAGE_BYTES));
    assert!(cut.starts_with("\u{e9}\u{e9}") && cut.ends_with(&note), "{cut}");
    assert_eq!((cut.find(" ...").unwrap(), cut.len()), (MAX_MESSAGE_BYTES - note.len() - 1, MAX_MESSAGE_BYTES - 1));
    // Cut once, the text says how long it was however often it passes through here.
    assert_eq!(bounded(bounded(cut.clone())), cut);

    let up = upstream();
    *up.stream.lock() = NOTHING.into();
    *up.range.lock() = "T:3:X:1-10\n".into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n", 10, |_| {});
    f.mirror.start();
    let h = f.mirror.source("T").unwrap().clone();
    eventually("sync", || f.mirror.status(&h).unwrap().state == SyncState::Synchronised);
    *up.range.lock() = "T:3:X:1-20\n".into();
    *up.stream.lock() = format!("%START Version: 3 T 11-20\n\nADD {}\n\n%END T\n", "z".repeat(300_000));
    eventually("reload after rejects", || h.records().iter().any(|r| r.kind == "reload-needed"));
    f.mirror.stop();
    let small = MAX_MESSAGE_BYTES;
    for r in h.records() {
        assert!(r.message.len() <= small, "{} bytes in a {} record", r.message.len(), r.kind);
    }
    // The size given is that of the whole error, in the record and in the last error alike.
    let whole = "bad serial in NRTM stream: ADD ".len() + 300_000;
    let failed = h.records().into_iter().find(|r| r.kind == "nrtm" && !r.ok).unwrap();
    assert!(failed.message.starts_with("bad serial in NRTM stream: ADD zzz"), "the start of the error is still there: {:.200}", failed.message);
    assert!(failed.message.ends_with(&format!("zzz ... (truncated, {whole} bytes in all)")), "{}", &failed.message[small - 100..]);
    let reload = h.records().into_iter().find(|r| r.kind == "reload-needed").unwrap();
    let whole = whole + reload.message.find("bad serial").unwrap();
    assert!(reload.message.ends_with(&format!("zzz ... (truncated, {whole} bytes in all)")), "{}", &reload.message[small - 100..]);
    assert!(h.runtime.lock().last_error.as_ref().unwrap().len() <= small);
    assert!(f.mirror.store.sync_log("T").unwrap().unwrap().len() < 200 * (small + 300));
}

/// A history saved before messages were bounded still loads, cut to the limit.
#[test]
fn oversized_saved_history_loads_and_is_cut() {
    let up = upstream();
    let f = fixture(&up, "", 1, |_| {});
    let long = format!("bad serial in NRTM stream: ADD {}", "z".repeat(100_000));
    let saved = serde_json::json!({
        "records": [{"ts_ms": 5, "kind": "nrtm", "ok": false, "message": long, "duration_ms": 1, "ops": 0, "last_event_seq": null}],
        "last_success_ms": 4, "last_error": long, "last_error_ms": 5, "upstream_serial": 9,
        "last_import": {"bytes": 1, "parsed": 1, "imported": 0, "skipped": 0, "errors": 1, "duplicates": 0, "unknown_classes": {long.as_str(): 3},
                        "error_samples": [long], "elapsed_secs": 1.0, "objects_per_sec": 1.0},
    });
    f.mirror.store.put_sync_log("T", &serde_json::to_vec(&saved).unwrap()).unwrap();
    let again = Mirror::new(f.mirror.store.clone(), vec![f.mirror.source("T").unwrap().cfg.clone()], MirrorDefaults::default(), true);
    let h = again.source("T").unwrap();
    let recs = h.records();
    assert_eq!((recs.len(), recs[0].ts_ms), (1, 5));
    let note = format!(" ... (truncated, {} bytes in all)", long.len());
    let want = format!("{}{note}", &long[..MAX_MESSAGE_BYTES - note.len()]);
    assert_eq!(recs[0].message, want);
    let rt = h.runtime.lock();
    assert_eq!((rt.last_error.as_deref(), rt.last_success_ms, rt.upstream_serial), (Some(want.as_str()), Some(4), Some(9)));
    // The statistics of the last import quote the dump, and are saved with every record too.
    let stats = rt.last_import.as_ref().unwrap();
    assert_eq!((stats.error_samples.len(), stats.unknown_classes.values().sum::<u64>()), (1, 3));
    assert!(stats.error_samples[0].len() <= 500 && stats.unknown_classes.keys().all(|k| k.len() <= 64));
}

#[test]
fn sync_history_survives_restart() {
    let up = upstream();
    *up.range.lock() = "T:3:X:1-10\n".into();
    *up.stream.lock() = NOTHING.into();
    let f = fixture(&up, "as-set: AS-A\nsource: T\n", 10, |_| {});
    f.mirror.start();
    let h = f.mirror.source("T").unwrap();
    eventually("synchronised", || f.mirror.status(&h).unwrap().state == SyncState::Synchronised);
    f.mirror.stop();
    let before = h.records();
    assert!(before.iter().any(|r| r.kind == "snapshot" && r.ok));
    let last_success = h.runtime.lock().last_success_ms;

    // A new process over the same store: history and last outcome come back before any sync runs.
    let again = Mirror::new(f.mirror.store.clone(), vec![h.cfg.clone()], MirrorDefaults::default(), true);
    let h2 = again.source("T").unwrap();
    let after = h2.records();
    assert_eq!(after.len(), before.len());
    assert_eq!((after[0].ts_ms, &after[0].kind, &after[0].message), (before[0].ts_ms, &before[0].kind, &before[0].message));
    assert_eq!(h2.runtime.lock().last_success_ms, last_success);
    assert!(h2.runtime.lock().last_import.is_some());

    // Removing the source removes its history too.
    f.mirror.store.remove_source("T").unwrap();
    assert!(f.mirror.store.sync_log("T").unwrap().is_none());
}

#[test]
fn refusals_wait_long_and_honour_retry_after() {
    let (base, max) = (Duration::from_secs(60), Duration::from_secs(3600));
    let refused = |r: Option<u64>| NrtmError::Refused { message: "x".into(), retry_after: r.map(Duration::from_secs) };
    // A plain failure starts short and doubles; a refusal without Retry-After goes straight to the longest wait.
    assert!(retry_wait(&NrtmError::Transient("x".into()), base, max, 1) < Duration::from_secs(70));
    assert!(retry_wait(&refused(None), base, max, 1) >= max);
    // Retry-After is honoured: longer than our backoff, and shorter when the upstream says so.
    assert!(retry_wait(&refused(Some(7200)), base, max, 1) >= Duration::from_secs(7200));
    let short = retry_wait(&refused(Some(120)), base, max, 1);
    assert!(short >= Duration::from_secs(120) && short < Duration::from_secs(200), "{short:?}");
    // But never days on end.
    assert_eq!(retry_wait(&refused(Some(90 * 24 * 3600)), base, max, 1), MAX_REFUSED_WAIT);
}
