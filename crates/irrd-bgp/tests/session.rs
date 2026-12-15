//! The receive-only sessions over localhost, driven by the test speaker.
#[path = "common/speaker.rs"]
mod speaker;

use irrd_bgp::rib::SessionState;
use irrd_bgp::{serve, BgpView, Config, Neighbor};
use speaker::*;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const LOCAL_AS: u32 = 65000;
const PEER_AS: u32 = 64500;
const LO1: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
const LO2: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2));

fn config(neighbors: &[(&str, IpAddr)]) -> Config {
    Config {
        listen: vec!["127.0.0.1:0".into()],
        local_as: LOCAL_AS,
        router_id: "192.0.2.1".parse().unwrap(),
        hold_time: 90,
        max_prefixes: 1000,
        max_rib_bytes: 600 << 20,
        blackhole_communities: vec![],
        neighbors: neighbors.iter().map(|&(name, address)| Neighbor { name: name.into(), address, remote_as: PEER_AS }).collect(),
    }
}

struct Receiver {
    view: BgpView,
    addr: SocketAddr,
    cancel: CancellationToken,
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn receiver(cfg: Config) -> Receiver {
    let (view, cancel) = (BgpView::new(), CancellationToken::new());
    let bound = serve(cfg, view.clone(), cancel.clone()).expect("listening");
    Receiver { view, addr: bound[0], cancel }
}

/// Wait up to `secs` for `f`.
async fn until(secs: f64, f: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs_f64(secs);
    while Instant::now() < end {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    f()
}

fn state(view: &BgpView, name: &str) -> Option<SessionState> {
    view.sessions().into_iter().find(|s| s.name == name).map(|s| s.state)
}

fn count(view: &BgpView, name: &str) -> usize {
    view.sessions().into_iter().find(|s| s.name == name).map_or(0, |s| s.prefixes)
}

fn dropped(session: &str, reason: &str) -> u64 {
    irrd_metrics::BGP_DROPPED.with_label_values(&[session, reason]).get()
}

/// `n` IPv4 /24s from 10.<k>.0.0.
fn v4s(k: u8, n: usize) -> Vec<irrd_core::Prefix> {
    (0..n).map(|i| prefix(&format!("10.{k}.{}.0/24", i))).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_peer_closed_unread() {
    let r = receiver(config(&[("unknown-peer-test", LO2)]));
    let before = irrd_metrics::BGP_REFUSED.get();
    let mut s = Speaker::new(connect(r.addr, Some(LO1)).await.unwrap());
    let _ = s.send(&open(PEER_AS, 90, 1, &[V4])).await;
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), s.recv()).await.unwrap(), None, "closed");
    assert!(s.received.is_empty(), "no byte sent: {:?}", s.received);
    assert!(until(5.0, || irrd_metrics::BGP_REFUSED.get() > before).await, "counted");
    // The configured session never left Idle: no OPEN was read.
    assert_eq!(state(&r.view, "unknown-peer-test"), Some(SessionState::Idle));
    assert_eq!(r.view.sessions()[0].updates, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_up_and_table() {
    let name = "table-test";
    let r = receiver(config(&[(name, LO1)]));
    assert_eq!(irrd_metrics::BGP_SESSION_UP.with_label_values(&[name]).get(), 0, "listed as down before any connection");
    let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4, V6]).await;
    s.send(&announce(&[prefix("192.0.2.0/24"), prefix("198.51.100.0/24")], &seq(&[PEER_AS, 64501]), &[])).await.unwrap();
    s.send(&announce(&[prefix("2001:db8::/32")], &seq(&[PEER_AS, 4_200_000_000]), &[])).await.unwrap();
    let set = irrd_bgp::wire::AsPath(vec![irrd_bgp::wire::Segment::Seq(vec![PEER_AS]), irrd_bgp::wire::Segment::Set(vec![64502, 64503])]);
    s.send(&announce(&[prefix("203.0.113.0/24")], &set, &[(64500 << 16) | 100])).await.unwrap();
    assert!(until(5.0, || count(&r.view, name) == 4).await);
    let exact = r.view.exact(&prefix("2001:db8::/32"));
    assert_eq!((exact.len(), exact[0].session.as_str(), exact[0].origin), (1, name, Some(4_200_000_000)));
    assert_eq!(r.view.exact(&prefix("192.0.2.0/24"))[0].path.0, seq(&[PEER_AS, 64501]).0);
    assert_eq!(r.view.exact(&prefix("203.0.113.0/24"))[0].origin, None, "ends in an AS_SET");
    let st = r.view.sessions().into_iter().find(|x| x.name == name).unwrap();
    assert_eq!((st.state, st.updates), (SessionState::Established, 3));
    assert_eq!(irrd_metrics::BGP_SESSION_UP.with_label_values(&[name]).get(), 1);
    // Set just after the RIB is: wait for it.
    assert!(until(5.0, || irrd_metrics::BGP_PREFIXES.with_label_values(&[name]).get() == 4).await);
    assert_eq!(irrd_metrics::BGP_UPDATES.with_label_values(&[name]).get(), 3);
    // Withdrawn again, from both families.
    s.send(&withdraw(&[prefix("2001:db8::/32")])).await.unwrap();
    s.send(&withdraw(&[prefix("192.0.2.0/24")])).await.unwrap();
    assert!(until(5.0, || count(&r.view, name) == 2).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_as_mismatch_notifies() {
    let name = "as-mismatch-test";
    let r = receiver(config(&[(name, LO1)]));
    let mut s = Speaker::new(connect(r.addr, Some(LO1)).await.unwrap());
    s.send(&open(64999, 90, 1, &[V4])).await.unwrap();
    assert_eq!(s.recv().await.expect("our OPEN")[18], OPEN, "sent before the peer's OPEN is checked");
    let m = s.recv().await.expect("a NOTIFICATION");
    assert_eq!(notification(&m), (2, 2));
    assert_eq!(s.recv().await, None, "then closed");
    assert!(until(5.0, || state(&r.view, name) == Some(SessionState::Idle)).await);
    assert_eq!(irrd_metrics::BGP_SESSION_UP.with_label_values(&[name]).get(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hold_timer_expiry_clears_routes() {
    let name = "hold-test";
    let r = receiver(Config { hold_time: 3, ..config(&[(name, LO1)]) });
    let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    s.send(&announce(&v4s(1, 5), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(2.0, || count(&r.view, name) == 5).await);
    let started = Instant::now();
    // The speaker sends nothing more; the receiver keeps sending KEEPALIVEs every second, then gives up.
    let m = s.recv_skip_keepalives(Duration::from_secs(5)).await.expect("a NOTIFICATION");
    assert_eq!(notification(&m), (4, 0));
    assert!(until(5.0 - started.elapsed().as_secs_f64(), || count(&r.view, name) == 0 && state(&r.view, name) == Some(SessionState::Idle)).await);
    assert!(r.view.exact(&prefix("10.1.0.0/24")).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_prefixes_cease() {
    let name = "max-prefix-test";
    let r = receiver(Config { max_prefixes: 10, ..config(&[(name, LO1)]) });
    let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    s.send(&announce(&v4s(2, 10), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, name) == 10).await, "10 is within the limit");
    s.send(&announce(&[prefix("10.2.200.0/24")], &seq(&[PEER_AS]), &[])).await.unwrap();
    let m = s.recv_skip_keepalives(Duration::from_secs(5)).await.expect("a NOTIFICATION");
    assert_eq!(notification(&m), (6, 1));
    assert!(until(5.0, || count(&r.view, name) == 0 && state(&r.view, name) == Some(SessionState::Idle)).await);
    // The gauge follows the RIB: it is set to 0 when the session's task ends, after the NOTIFICATION is sent.
    assert!(until(5.0, || irrd_metrics::BGP_PREFIXES.with_label_values(&[name]).get() == 0).await);
}

/// The memory budget (ruling R16b): when an UPDATE takes the RIB past `max_rib_bytes`, the session with the
/// most routes ends with Cease 6/8 (out of resources), whichever session's UPDATE crossed it; its routes go
/// and the end is counted against it. Here the big session crosses the budget itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rib_budget_cease() {
    let (small, big) = ("budget-test-small", "budget-test-big");
    let r = receiver(Config { max_rib_bytes: 20_000, ..config(&[(small, LO1), (big, LO2)]) });
    let before = irrd_metrics::BGP_LIMIT_CEASES.with_label_values(&[big, "max_rib_mb"]).get();
    let mut a = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    a.send(&announce(&v4s(20, 10), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, small) == 10).await, "10 routes are within the budget");
    let mut b = Speaker::establish(r.addr, Some(LO2), PEER_AS, 90, &[V4]).await;
    for chunk in v4s(21, 250).chunks(50) {
        if b.send(&announce(chunk, &seq(&[PEER_AS, 64501]), &[])).await.is_err() {
            break;
        }
    }
    let m = b.recv_skip_keepalives(Duration::from_secs(5)).await.expect("a NOTIFICATION");
    assert_eq!(notification(&m), (6, 8));
    assert!(until(5.0, || count(&r.view, big) == 0 && state(&r.view, big) == Some(SessionState::Idle)).await);
    assert_eq!(irrd_metrics::BGP_LIMIT_CEASES.with_label_values(&[big, "max_rib_mb"]).get(), before + 1);
    assert_eq!((count(&r.view, small), state(&r.view, small)), (10, Some(SessionState::Established)));
    assert!(r.view.bytes() <= 20_000);
    a.send(&keepalive()).await.unwrap();
}

/// Rulings R16b/R16c, test 1: A loads many cheap routes, B's small UPDATE crosses the budget, and A's share of
/// the RIB is larger: A is ended, its routes gone in the same step that applied B's UPDATE, and B stays up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rib_budget_ceases_the_largest_session() {
    let (big, small) = ("budget-largest-big", "budget-largest-small");
    let r = receiver(Config { max_rib_bytes: 30_000, ..config(&[(big, LO1), (small, LO2)]) });
    let (big_before, small_before) = (
        irrd_metrics::BGP_LIMIT_CEASES.with_label_values(&[big, "max_rib_mb"]).get(),
        irrd_metrics::BGP_LIMIT_CEASES.with_label_values(&[small, "max_rib_mb"]).get(),
    );
    let mut a = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    let mut b = Speaker::establish(r.addr, Some(LO2), PEER_AS, 90, &[V4]).await;
    b.send(&announce(&v4s(25, 5), &seq(&[PEER_AS, 64502]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, small) == 5).await);
    // A fills the RIB up to just under the budget, a route at a time.
    for (i, p) in v4s(26, 250).into_iter().enumerate() {
        a.send(&announce(&[p], &seq(&[PEER_AS, 64501]), &[])).await.unwrap();
        assert!(until(5.0, || count(&r.view, big) == i + 1).await);
        if r.view.bytes() > 30_000 - 1_500 {
            break;
        }
    }
    assert!(r.view.bytes() <= 30_000, "A alone stayed within the budget");
    {
        let rib = r.view.read();
        assert!(rib.share(big) > rib.share(small));
    }
    // B's small UPDATE crosses it (new prefixes, a new path and a new origin).
    b.send(&announce(&v4s(27, 10), &seq(&[PEER_AS, 64503]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, small) == 15).await);
    // Seen in the same read as B's routes: A's went in the step that applied them.
    {
        let rib = r.view.read();
        assert_eq!((rib.count(small), rib.count(big)), (15, 0));
        assert!(rib.bytes() <= 30_000);
        assert_eq!(rib.sessions().iter().find(|s| s.name == big).unwrap().state, SessionState::Idle);
    }
    let m = a.recv_skip_keepalives(Duration::from_secs(5)).await.expect("a NOTIFICATION to A");
    assert_eq!(notification(&m), (6, 8));
    assert_eq!(a.recv().await, None, "then closed");
    assert!(until(5.0, || irrd_metrics::BGP_LIMIT_CEASES.with_label_values(&[big, "max_rib_mb"]).get() == big_before + 1).await);
    assert_eq!(irrd_metrics::BGP_LIMIT_CEASES.with_label_values(&[small, "max_rib_mb"]).get(), small_before);
    assert_eq!((count(&r.view, big), state(&r.view, big)), (0, Some(SessionState::Idle)));
    assert_eq!((count(&r.view, small), state(&r.view, small)), (15, Some(SessionState::Established)));
    assert!(b.drain(Duration::from_millis(300)).await.iter().all(|m| m[18] == KEEPALIVE), "B is not ceased");
    b.send(&keepalive()).await.unwrap();
    // A may connect again: its task ended without clearing anything twice.
    let mut a = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    a.send(&announce(&v4s(28, 1), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, big) == 1).await);
}

/// Long paths of 200 ASes, distinct per route, all from origin 64999.
fn long_path(i: u32) -> irrd_bgp::wire::AsPath {
    let mut ases: Vec<u32> = (0..199).map(|k| 1_000_000 + i * 1000 + k).collect();
    ases.insert(0, PEER_AS);
    ases.push(64999);
    seq(&ases)
}

/// Ruling R16c, test 2: the share is in bytes, not prefixes. B has fewer prefixes than A but long, distinct
/// paths, so the larger share; A's UPDATE crosses the budget: B is ended, A keeps its routes (by prefix
/// count A would have gone).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rib_budget_share_is_in_bytes() {
    let (cheap, costly) = ("budget-bytes-cheap", "budget-bytes-costly");
    let r = receiver(Config { max_rib_bytes: 40_000, ..config(&[(cheap, LO1), (costly, LO2)]) });
    let mut a = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    let mut b = Speaker::establish(r.addr, Some(LO2), PEER_AS, 90, &[V4]).await;
    for (i, p) in v4s(30, 25).into_iter().enumerate() {
        b.send(&announce(&[p], &long_path(i as u32), &[])).await.unwrap();
    }
    assert!(until(5.0, || count(&r.view, costly) == 25).await);
    let mut crossed = false;
    for (i, p) in v4s(31, 250).into_iter().enumerate() {
        a.send(&announce(&[p], &seq(&[PEER_AS, 64501]), &[])).await.unwrap();
        assert!(until(5.0, || count(&r.view, cheap) == i + 1).await);
        if count(&r.view, costly) == 0 {
            crossed = true;
            assert!(i + 1 > 25, "A has more prefixes than B had: {}", i + 1);
            break;
        }
    }
    assert!(crossed, "A's routes took the RIB over the budget");
    let m = b.recv_skip_keepalives(Duration::from_secs(5)).await.expect("a NOTIFICATION to B");
    assert_eq!(notification(&m), (6, 8));
    assert_eq!(state(&r.view, cheap), Some(SessionState::Established));
    assert!(a.drain(Duration::from_millis(300)).await.iter().all(|m| m[18] == KEEPALIVE), "A is not ceased");
    assert!(r.view.bytes() <= 40_000);
    a.send(&keepalive()).await.unwrap();
}

/// Ruling R16c, test 3: two crossings in a row, and a reader never sees the RIB over the budget. The first
/// crossing ends A (the larger share); B goes on until it crosses again alone, and ends itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rib_budget_never_left_over() {
    let (a_name, b_name) = ("budget-twice-a", "budget-twice-b");
    const MAX: usize = 30_000;
    let r = receiver(Config { max_rib_bytes: MAX, ..config(&[(a_name, LO1), (b_name, LO2)]) });
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (view, halt) = (r.view.clone(), stop.clone());
    let sampler = std::thread::spawn(move || {
        let mut most = 0;
        while !halt.load(std::sync::atomic::Ordering::Relaxed) {
            most = most.max(view.bytes());
        }
        most
    });
    let mut a = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    let mut b = Speaker::establish(r.addr, Some(LO2), PEER_AS, 90, &[V4]).await;
    for (i, p) in v4s(32, 250).into_iter().enumerate() {
        a.send(&announce(&[p], &seq(&[PEER_AS, 64501]), &[])).await.unwrap();
        assert!(until(5.0, || count(&r.view, a_name) == i + 1).await);
        if r.view.bytes() > MAX - 1_500 {
            break;
        }
    }
    // First crossing: B's UPDATEs, A the larger share.
    let mut sent = 0;
    for p in v4s(33, 250) {
        if b.send(&announce(&[p], &seq(&[PEER_AS, 64502]), &[])).await.is_err() {
            break;
        }
        sent += 1;
        if !until(2.0, || count(&r.view, b_name) == sent || state(&r.view, b_name) == Some(SessionState::Idle)).await {
            panic!("B's route {sent} not applied");
        }
        if state(&r.view, b_name) == Some(SessionState::Idle) {
            break;
        }
    }
    let m = a.recv_skip_keepalives(Duration::from_secs(5)).await.expect("a NOTIFICATION to A");
    assert_eq!(notification(&m), (6, 8), "the first crossing ends A");
    // Second crossing: B alone, so B goes.
    let m = b.recv_skip_keepalives(Duration::from_secs(5)).await.expect("a NOTIFICATION to B");
    assert_eq!(notification(&m), (6, 8), "the second crossing ends B, {sent} routes sent");
    assert!(until(5.0, || state(&r.view, b_name) == Some(SessionState::Idle) && count(&r.view, b_name) == 0).await);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let most = sampler.join().unwrap();
    assert!(most <= MAX, "the RIB was seen over the budget: {most} > {MAX}");
}

/// Ruling R16d: a session whose UPDATE takes it past its own `max_prefixes` gets Cease 6/1, and nothing else:
/// even if that UPDATE also crosses the memory budget, no other session is ended for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_prefixes_first_no_eviction() {
    let (a_name, b_name) = ("prefix-first-a", "prefix-first-b");
    let r = receiver(Config { max_prefixes: 20, max_rib_bytes: 24_000, ..config(&[(a_name, LO1), (b_name, LO2)]) });
    let b_before = irrd_metrics::BGP_LIMIT_CEASES.with_label_values(&[b_name, "max_rib_mb"]).get();
    let mut a = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    let mut b = Speaker::establish(r.addr, Some(LO2), PEER_AS, 90, &[V4]).await;
    // B: 20 routes with long distinct paths, the larger share, within its prefix limit.
    for (i, p) in v4s(34, 20).into_iter().enumerate() {
        b.send(&announce(&[p], &long_path(i as u32), &[])).await.unwrap();
    }
    assert!(until(5.0, || count(&r.view, b_name) == 20).await);
    assert!(r.view.bytes() <= 24_000, "B alone is within the budget: {}", r.view.bytes());
    // A: one UPDATE of 30 prefixes, past its limit of 20 and, with new paths of its own, past the budget.
    let routes: Vec<_> = v4s(35, 30);
    a.send(&announce(&routes, &long_path(100), &[])).await.unwrap();
    let m = a.recv_skip_keepalives(Duration::from_secs(5)).await.expect("a NOTIFICATION to A");
    assert_eq!(notification(&m), (6, 1));
    assert!(until(5.0, || count(&r.view, a_name) == 0 && state(&r.view, a_name) == Some(SessionState::Idle)).await);
    assert_eq!((count(&r.view, b_name), state(&r.view, b_name)), (20, Some(SessionState::Established)), "B is untouched");
    assert_eq!(irrd_metrics::BGP_LIMIT_CEASES.with_label_values(&[b_name, "max_rib_mb"]).get(), b_before);
    assert!(b.drain(Duration::from_millis(300)).await.iter().all(|m| m[18] == KEEPALIVE), "B is not ceased");
    b.send(&keepalive()).await.unwrap();
}

/// No async worker waits for the RIB lock: while another holder keeps the write lock (as a full table's
/// clear does, for about half a second), a session's UPDATE waits off the workers, and another task on the
/// same runtime, with one worker, keeps running.
#[test]
fn rib_lock_does_not_block_the_runtime() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    rt.block_on(async {
        let name = "lock-test";
        let r = receiver(config(&[(name, LO1)]));
        let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
        s.send(&announce(&v4s(22, 1), &seq(&[PEER_AS]), &[])).await.unwrap();
        assert!(until(5.0, || count(&r.view, name) == 1).await);
        let ticks = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let t = ticks.clone();
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                t.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        // Hold the write lock from another thread, as the clear of a full table does.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let view = r.view.clone();
        let holder = std::thread::spawn(move || {
            let _guard = view.write();
            locked_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(800));
        });
        locked_rx.recv().unwrap();
        // The session reads this UPDATE and needs the write lock.
        s.send(&announce(&v4s(23, 1), &seq(&[PEER_AS]), &[])).await.unwrap();
        // Measured with this (non-worker) thread's own clock: the runtime's timers are what may stall.
        std::thread::sleep(Duration::from_millis(100));
        let at = ticks.load(std::sync::atomic::Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(300));
        let progressed = ticks.load(std::sync::atomic::Ordering::Relaxed) - at;
        assert!(progressed >= 5, "the runtime stalled while the RIB was locked: {progressed} ticks in 300 ms");
        tokio::task::spawn_blocking(move || holder.join().unwrap()).await.unwrap();
        assert!(until(5.0, || count(&r.view, name) == 2).await, "the UPDATE is applied once the lock is free");
        ticker.abort();
    });
}

/// Ruling R18: a peer's hold time of 0 is accepted, as OpenBGPD does (RFC 4271 4.2): no hold timer and no
/// KEEPALIVEs, so the session stays up however long the peer is silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_hold_time_zero_accepted() {
    let name = "hold-zero-test";
    let r = receiver(Config { hold_time: 3, ..config(&[(name, LO1)]) });
    let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 0, &[V4]).await;
    s.send(&announce(&v4s(24, 2), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, name) == 2).await);
    // With our 3 seconds alone there would be a KEEPALIVE every second and a 4/0 after 3 silent seconds.
    assert_eq!(s.drain(Duration::from_millis(3500)).await, Vec::<Vec<u8>>::new(), "nothing sent, not closed");
    assert_eq!((count(&r.view, name), state(&r.view, name)), (2, Some(SessionState::Established)));
}

/// Review focus 1: a session that drops mid-table takes only its own routes; the other session's stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drop_mid_table_clears_only_that_session() {
    let (a, b) = ("drop-test-a", "drop-test-b");
    let r = receiver(config(&[(a, LO1), (b, LO2)]));
    let mut sa = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    let mut sb = Speaker::establish(r.addr, Some(LO2), PEER_AS, 90, &[V4]).await;
    let table = v4s(3, 200);
    for chunk in table.chunks(20) {
        sa.send(&announce(chunk, &seq(&[PEER_AS, 1]), &[])).await.unwrap();
    }
    // b sends half of the same table, then the connection drops.
    for chunk in table[..100].chunks(20) {
        sb.send(&announce(chunk, &seq(&[PEER_AS, 2]), &[])).await.unwrap();
    }
    assert!(until(5.0, || count(&r.view, a) == 200 && count(&r.view, b) == 100).await);
    drop(sb);
    assert!(until(5.0, || state(&r.view, b) == Some(SessionState::Idle)).await);
    assert_eq!((count(&r.view, a), count(&r.view, b)), (200, 0));
    assert_eq!(state(&r.view, a), Some(SessionState::Established));
    for p in &table {
        let routes = r.view.exact(p);
        assert_eq!(routes.iter().map(|r| r.session.as_str()).collect::<Vec<_>>(), vec![a], "{p}");
    }
    // b comes back: a new session, whose UPDATE count starts again.
    let mut sb = Speaker::establish(r.addr, Some(LO2), PEER_AS, 90, &[V4]).await;
    sb.send(&announce(&table[..5], &seq(&[PEER_AS, 2]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, b) == 5).await);
    assert_eq!(r.view.sessions().into_iter().find(|s| s.name == b).unwrap().updates, 1);
    sa.send(&keepalive()).await.unwrap();
}

/// Everything the receiver sends is an OPEN, a KEEPALIVE or a NOTIFICATION; shutdown sends Cease 6/2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn never_sends_update() {
    let name = "never-update-test";
    let r = receiver(Config { hold_time: 3, ..config(&[(name, LO1)]) });
    let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 3, &[V4, V6]).await;
    for i in 0..3 {
        s.send(&announce(&v4s(4 + i, 50), &seq(&[PEER_AS]), &[])).await.unwrap();
        s.send(&keepalive()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
    s.send(&announce(&[prefix("2001:db8:4::/48")], &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, name) == 151).await);
    r.cancel.cancel();
    let rest = s.drain(Duration::from_secs(5)).await;
    assert_eq!(rest.last().map(|m| notification(m)), Some((6, 2)), "administrative shutdown");
    let mut types = vec![];
    let mut all = &s.received[..];
    while !all.is_empty() {
        assert!(all[..16].iter().all(|&b| b == 0xff), "marker");
        let len = usize::from(u16::from_be_bytes([all[16], all[17]]));
        types.push(all[18]);
        all = &all[len..];
    }
    assert!(types.iter().all(|t| [OPEN, KEEPALIVE, NOTIFICATION].contains(t)), "{types:?}");
    assert!(types.contains(&OPEN) && types.contains(&KEEPALIVE) && types.contains(&NOTIFICATION), "{types:?}");
    assert!(types.iter().filter(|&&t| t == KEEPALIVE).count() >= 2, "KEEPALIVEs every hold/3: {types:?}");
    assert!(until(5.0, || count(&r.view, name) == 0 && state(&r.view, name) == Some(SessionState::Idle)).await);
}

/// A second connection from a neighbour whose session is up is refused with Cease 6/7; the session stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_connection_refused() {
    let name = "collision-test";
    let r = receiver(config(&[(name, LO1)]));
    let mut first = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    first.send(&announce(&v4s(8, 3), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, name) == 3).await);
    let mut second = Speaker::new(connect(r.addr, Some(LO1)).await.unwrap());
    let m = second.recv().await.expect("a NOTIFICATION");
    assert_eq!(notification(&m), (6, 7));
    assert_eq!(second.recv().await, None);
    first.send(&announce(&v4s(9, 1), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, name) == 4).await, "the first session carries on");
    assert_eq!(state(&r.view, name), Some(SessionState::Established));
}

/// A prefix of a family the session did not negotiate resets it (RFC 4760; OpenBGPD's 3/9 for MP).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unnegotiated_family_resets() {
    let name = "family-test";
    let r = receiver(config(&[(name, LO1)]));
    let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    s.send(&announce(&v4s(10, 2), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, name) == 2).await);
    s.send(&announce(&[prefix("2001:db8:10::/48")], &seq(&[PEER_AS]), &[])).await.unwrap();
    let m = s.recv_skip_keepalives(Duration::from_secs(5)).await.expect("a NOTIFICATION");
    assert_eq!(notification(&m), (3, 9));
    assert!(until(5.0, || count(&r.view, name) == 0 && state(&r.view, name) == Some(SessionState::Idle)).await);

    // An IPv6-only session: IPv4 NLRI is 3/10.
    let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V6]).await;
    s.send(&announce(&v4s(10, 1), &seq(&[PEER_AS]), &[])).await.unwrap();
    let m = s.recv_skip_keepalives(Duration::from_secs(5)).await.expect("a NOTIFICATION");
    assert_eq!(notification(&m), (3, 10));
}

/// Recorded ruling: ROUTE-REFRESH (type 5; the capability is never advertised) resets the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_refresh_resets() {
    let name = "refresh-test";
    let r = receiver(config(&[(name, LO1)]));
    let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    s.send(&announce(&v4s(11, 2), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, name) == 2).await);
    s.send(&frame(5, &[0, 1, 0, 1])).await.unwrap();
    let m = s.recv_skip_keepalives(Duration::from_secs(5)).await.expect("a NOTIFICATION");
    assert_eq!(notification(&m), (1, 3));
    assert!(until(5.0, || count(&r.view, name) == 0 && state(&r.view, name) == Some(SessionState::Idle)).await);
}

/// Every drop is counted in irrd_bgp_dropped_total by reason; the session stays up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drops_are_counted() {
    let name = "drops-test";
    // 64500:666 is configured as a blackhole community besides RFC 7999's 65535:666.
    let r = receiver(Config { blackhole_communities: vec![0xFBF4_029A], ..config(&[(name, LO1)]) });
    let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    // Blackhole: 3 prefixes, 2 with the RFC 7999 community and 1 with the configured one.
    s.send(&announce(&v4s(12, 2), &seq(&[PEER_AS]), &[0xFFFF_029A])).await.unwrap();
    s.send(&announce(&[prefix("10.16.0.0/24")], &seq(&[PEER_AS]), &[0xFBF4_029A])).await.unwrap();
    // Treat-as-withdraw: a MULTI_EXIT_DISC of 3 octets, 2 prefixes.
    let mut a = attrs(&seq(&[PEER_AS]), &[], true);
    a.extend_from_slice(&[0x80, 4, 3, 0, 0, 0]);
    s.send(&update_raw(&[], &a, &[24, 10, 13, 0, 24, 10, 13, 1])).await.unwrap();
    // A path of 256 ASes: 1 prefix.
    let long = irrd_bgp::wire::AsPath(vec![
        irrd_bgp::wire::Segment::Seq((1..=200).collect()),
        irrd_bgp::wire::Segment::Seq((201..=256).collect()),
    ]);
    s.send(&announce(&[prefix("10.14.0.0/24")], &long, &[])).await.unwrap();
    // Two attributes discarded (LOCAL_PREF of 2 octets, ATOMIC_AGGREGATE of 1); the route stands.
    let mut a = attrs(&seq(&[PEER_AS]), &[], true);
    a.extend_from_slice(&[0x40, 5, 2, 0, 0, 0x40, 6, 1, 0]);
    s.send(&update_raw(&[], &a, &[24, 10, 15, 0])).await.unwrap();
    assert!(until(5.0, || dropped(name, "attribute_discard") == 2).await);
    assert_eq!(dropped(name, "blackhole"), 3);
    assert_eq!(dropped(name, "treat_as_withdraw"), 2);
    assert_eq!(dropped(name, "path_too_long"), 1);
    assert_eq!(count(&r.view, name), 1);
    assert_eq!(state(&r.view, name), Some(SessionState::Established));
}

/// On a dual-stack listener an IPv4 neighbour arrives as an IPv4-mapped IPv6 address; it is matched as IPv4.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv4_mapped_peer_matches() {
    let name = "mapped-test";
    let cfg = Config { listen: vec!["[::]:0".into()], ..config(&[(name, LO1)]) };
    let (view, cancel) = (BgpView::new(), CancellationToken::new());
    let Ok(bound) = serve(cfg, view.clone(), cancel.clone()) else {
        eprintln!("skipped: no IPv6 in this environment");
        return;
    };
    let to = SocketAddr::new(LO1, bound[0].port());
    let mut s = Speaker::establish(to, Some(LO1), PEER_AS, 90, &[V4]).await;
    s.send(&announce(&v4s(16, 1), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&view, name) == 1).await);
    cancel.cancel();
}

/// As OpenBGPD: the receiver sends its OPEN as soon as the neighbour check passes, without waiting for the
/// peer's (a peer that delays its own OPEN would otherwise wait forever).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_open_first() {
    let name = "open-first-test";
    let r = receiver(config(&[(name, LO1)]));
    let mut s = Speaker::new(connect(r.addr, Some(LO1)).await.unwrap());
    let m = tokio::time::timeout(Duration::from_secs(5), s.recv()).await.expect("an OPEN unprompted").expect("an OPEN");
    assert_eq!(m[18], OPEN);
    assert!(until(5.0, || state(&r.view, name) == Some(SessionState::OpenSent)).await);
    // Then the usual exchange: the peer's OPEN, our KEEPALIVE, theirs.
    s.send(&open(PEER_AS, 90, 1, &[V4])).await.unwrap();
    assert_eq!(s.recv().await.expect("a KEEPALIVE")[18], KEEPALIVE);
    assert!(until(5.0, || state(&r.view, name) == Some(SessionState::OpenConfirm)).await);
    s.send(&keepalive()).await.unwrap();
    assert!(until(5.0, || state(&r.view, name) == Some(SessionState::Established)).await);
}

/// A session task that panics still ends like any other: its routes go, it is idle, and the neighbour can
/// connect again (not refused as a collision).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panicking_session_is_cleaned_up() {
    let name = "panic-test";
    let r = receiver(config(&[(name, LO1)]));
    let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    s.send(&announce(&v4s(17, 3), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, name) == 3).await);
    irrd_bgp::session::test_hooks::panic_on_next_update(name);
    s.send(&announce(&v4s(18, 1), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert_eq!(s.drain(Duration::from_secs(5)).await.len(), 0, "the connection closes");
    assert!(until(5.0, || count(&r.view, name) == 0 && state(&r.view, name) == Some(SessionState::Idle)).await);
    assert_eq!(irrd_metrics::BGP_SESSION_UP.with_label_values(&[name]).get(), 0);
    assert!(r.view.exact(&prefix("10.17.0.0/24")).is_empty());
    let mut s = Speaker::establish(r.addr, Some(LO1), PEER_AS, 90, &[V4]).await;
    s.send(&announce(&v4s(19, 2), &seq(&[PEER_AS]), &[])).await.unwrap();
    assert!(until(5.0, || count(&r.view, name) == 2).await, "reconnected");
}
