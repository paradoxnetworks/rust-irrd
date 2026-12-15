//! Passive, receive-only BGP sessions (RFC 4271), after OpenBGPD's session engine (session.c,
//! session_bgp.c) where it applies to a passive speaker that announces nothing.
//!
//! - One listener per `listen` address. A connection is checked against the neighbours by its source
//!   address before any byte is read (an IPv4-mapped IPv6 address compares as IPv4); any other is closed
//!   unread, logged and counted in `irrd_bgp_refused_connections_total`.
//! - A second connection from a neighbour whose session task still runs is refused with Cease 6/7
//!   (connection collision): there is one session per neighbour.
//! - Each session is a task. As OpenBGPD, it sends its OPEN as soon as the connection is accepted (OpenSent),
//!   checks the AS in the peer's OPEN, answers with a KEEPALIVE (OpenConfirm) and is established on the
//!   peer's KEEPALIVE. Then it applies each UPDATE to the RIB, sends a KEEPALIVE every third of the hold time
//!   and ends the session when the hold timer expires (NOTIFICATION 4/0).
//! - On any end, a panic of the session task included, the session's routes are cleared and its state set
//!   to idle under one write guard, and the neighbour may connect again.
//! - Cease 6/1 past `max_prefixes`, checked first (ruling R16d): the session is cleared and set idle under the
//!   write guard of the UPDATE that took it past, and that UPDATE ends no other session. The memory budget
//!   (rulings R16b, R16c): when an UPDATE takes the RIB's
//!   estimated heap ([`Rib::bytes`], all sessions together) past `max_rib_bytes`, then under the same write
//!   guard the session with the largest share of it ([`Rib::share`]: its routes and the paths they
//!   reference), if larger than the sender's, is cleared and set idle, and then gets Cease 6/8 (out of
//!   resources) through [`Peer::evict`]; if the RIB is still over the budget, or no share is larger, the
//!   sender goes the same way. A collector that fills the RIB must not get another, smaller session ended in
//!   its place, and the RIB never stays over the budget. Both limits counted against the ended session in
//!   `irrd_bgp_limit_ceases_total{session,limit}`. Cease 6/2 on shutdown. ROUTE-REFRESH is never advertised and resets the
//!   session (1/3, an unsupported message type), as does a prefix of a family the session did not negotiate.
//! - Dropped data (blackhole routes, RFC 7606 treat-as-withdraw, over-long paths, discarded attributes) is
//!   counted in `irrd_bgp_dropped_total{session,reason}` and logged with the session's name, at most one line
//!   per reason per session per minute, with the number of lines suppressed since the last.
//! - No async worker waits for the RIB's lock ([`with_rib`]): a session's clear holds it for about half a
//!   second with a full table, which would otherwise stall every other task on the worker.
use crate::rib::{Applied, BgpView, Rib, SessionState};
use crate::wire::{self, Message, Negotiated, Update, WireError, ERR_CEASE, ERR_FSM, ERR_HOLD, ERR_OPEN, HEADER_LEN, MAX_MSG_LEN};
use crate::{Config, Neighbor};
use irrd_metrics as m;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// How long a connection may take to send its OPEN: RFC 4271 section 8.2.2's suggested large hold timer.
const OPEN_WAIT: Duration = Duration::from_secs(240);
/// A write that takes longer ends the session: the peer stopped reading.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// At most one log line per reason per session this often.
const LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Cease subcodes (RFC 4486).
const CEASE_MAX_PREFIX: u8 = 1;
const CEASE_SHUTDOWN: u8 = 2;
const CEASE_COLLISION: u8 = 7;
const CEASE_OUT_OF_RESOURCES: u8 = 8;
/// Finite State Machine Error subcodes (RFC 6608).
const FSM_OPENSENT: u8 = 1;
const FSM_OPENCONFIRM: u8 = 2;
const FSM_ESTABLISHED: u8 = 3;

struct Peer {
    n: Neighbor,
    /// A session task runs for this neighbour.
    busy: AtomicBool,
    /// The latest session's eviction token: cancelled, under the RIB's write guard, when the memory budget
    /// ended that session from another session's UPDATE, which cleared its routes and set it idle there and
    /// then. Its task then sends Cease 6/8 and ends without clearing again; nothing it does touches the RIB
    /// after. Replaced when the next session starts.
    evict: parking_lot::Mutex<Option<CancellationToken>>,
}

struct Shared {
    cfg: Config,
    view: BgpView,
    peers: HashMap<IpAddr, Arc<Peer>>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// Bind every `cfg.listen` address and serve the neighbours' sessions into `view` until `cancel`. Returns
/// the bound addresses. Must be called within a tokio runtime.
pub fn serve(cfg: Config, view: BgpView, cancel: CancellationToken) -> io::Result<Vec<SocketAddr>> {
    let mut listeners = vec![];
    for a in &cfg.listen {
        let addr: SocketAddr = a.parse().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("BGP listen address {a}: {e}")))?;
        let l = std::net::TcpListener::bind(addr).map_err(|e| io::Error::new(e.kind(), format!("binding BGP listener {addr}: {e}")))?;
        l.set_nonblocking(true)?;
        listeners.push(TcpListener::from_std(l)?);
    }
    let bound = listeners.iter().map(TcpListener::local_addr).collect::<io::Result<Vec<_>>>()?;
    view.write().blackhole_communities.clone_from(&cfg.blackhole_communities);
    // Every configured session is listed, down, from the start: `irrd_bgp_session_up == 0` alerts on one that
    // never came up.
    let now = now_ms();
    {
        // Before any session task exists: nothing else writes the new view yet, so this does not wait.
        let mut rib = view.write();
        for n in &cfg.neighbors {
            rib.set_state(&n.name, SessionState::Idle, now);
            m::BGP_SESSION_UP.with_label_values(&[&n.name]).set(0);
            m::BGP_PREFIXES.with_label_values(&[&n.name]).set(0);
        }
    }
    let peers = cfg.neighbors.iter().map(|n| (n.address.to_canonical(), Arc::new(Peer { n: n.clone(), busy: AtomicBool::new(false), evict: Default::default() }))).collect();
    let shared = Arc::new(Shared { cfg, view, peers });
    for l in listeners {
        tokio::spawn(accept_loop(l, shared.clone(), cancel.clone()));
    }
    Ok(bound)
}

/// Run `f` under the RIB's write guard without an async worker waiting for the lock: taken at once when
/// free (one UPDATE's apply takes microseconds), else waited for on the blocking pool, while a clear holds it.
/// A panic in `f` goes on in the caller.
///
/// `f` runs on an async worker when the lock was free: a long step in it (a clear) goes through
/// [`off_worker`].
async fn with_rib<R: Send + 'static>(view: &BgpView, f: impl FnOnce(&mut Rib) -> R + Send + 'static) -> R {
    if let Some(mut rib) = view.try_write() {
        return f(&mut rib);
    }
    let view = view.clone();
    match tokio::task::spawn_blocking(move || f(&mut view.write())).await {
        Ok(r) => r,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(e) => panic!("RIB update cancelled: {e}"),
    }
}

async fn accept_loop(listener: TcpListener, sh: Arc<Shared>, cancel: CancellationToken) {
    let mut logs = LogLimit::default();
    loop {
        let (stream, from) = tokio::select! {
            _ = cancel.cancelled() => return,
            a = listener.accept() => match a {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(error = %e, "BGP accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let Some(peer) = sh.peers.get(&from.ip().to_canonical()).cloned() else {
            // Closed before any byte is read.
            drop(stream);
            m::BGP_REFUSED.inc();
            if let Some(suppressed) = logs.allow(("refused", ""), Instant::now()) {
                tracing::warn!(%from, suppressed, "BGP connection from an address not in bgp.neighbors closed unread");
            }
            continue;
        };
        if peer.busy.swap(true, Ordering::AcqRel) {
            tracing::warn!(session = %peer.n.name, %from, "BGP connection refused: this neighbour's session is running (Cease, connection collision)");
            tokio::spawn(async move {
                let mut stream = stream;
                let note = wire::encode_notification(ERR_CEASE, CEASE_COLLISION, &[]);
                let _ = tokio::time::timeout(WRITE_TIMEOUT, async {
                    stream.write_all(&note).await?;
                    stream.shutdown().await
                })
                .await;
            });
            continue;
        }
        let (sh, cancel) = (sh.clone(), cancel.clone());
        tokio::spawn(async move {
            // Released when this task ends, however it ends.
            let _busy = Busy(peer.clone());
            let name = peer.n.name.clone();
            let n = name.clone();
            with_rib(&sh.view, move |rib| rib.set_state(&n, SessionState::Connect, now_ms())).await;
            tracing::info!(session = %name, %from, "BGP connection accepted");
            let evict = CancellationToken::new();
            *peer.evict.lock() = Some(evict.clone());
            let evicted = evict.clone();
            let mut s = Session { name: name.clone(), peer: peer.n.clone(), sh: sh.clone(), conn: Conn::new(stream), state: SessionState::Connect, logs: LogLimit::default(), evict };
            // The session runs as a task of its own, so that a panic in it ends the session like any other end:
            // its connection is dropped as it unwinds, and the routes are cleared below.
            let end = match tokio::spawn(async move { s.run(&cancel).await }).await {
                Ok(end) => end,
                Err(e) => End::warn(format!("session task failed: {e}")),
            };
            // The routes go and the state changes under one guard, off the async workers: clearing a full table
            // takes a while. A session the memory budget ended was cleared then, under the guard that cancelled
            // its token.
            let view = sh.view.clone();
            let n = name.clone();
            let cleared = tokio::task::spawn_blocking(move || {
                let mut rib = view.write();
                let cleared = if evicted.is_cancelled() { 0 } else { rib.clear(&n) };
                rib.set_state(&n, SessionState::Idle, now_ms());
                m::BGP_SESSION_UP.with_label_values(&[&n]).set(0);
                m::BGP_PREFIXES.with_label_values(&[&n]).set(0);
                m::BGP_RIB_BYTES.set(rib.bytes() as i64);
                cleared
            })
            .await;
            let cleared = match cleared {
                Ok(n) => n,
                Err(e) => {
                    tracing::error!(session = %name, error = %e, "clearing the BGP session's routes failed; they may still be shown");
                    return;
                }
            };
            if end.quiet {
                tracing::info!(session = %name, routes = cleared, "BGP session ended: {}", end.reason);
            } else {
                tracing::warn!(session = %name, routes = cleared, "BGP session ended: {}", end.reason);
            }
        });
    }
}

/// Run `f`, a long synchronous step (clearing a session's routes), without holding up the async tasks queued
/// on this worker: in `block_in_place` on the multi-thread runtime (the daemon's), as is on any other.
fn off_worker<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// Marks a neighbour's session task as running; dropped when the task ends, panics included.
struct Busy(Arc<Peer>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

/// Test-only: make a session panic, to check that a panicking session still ends cleanly.
#[cfg(any(test, feature = "test-util"))]
pub mod test_hooks {
    use std::sync::Mutex;

    static PANIC_ON_UPDATE: Mutex<Vec<String>> = Mutex::new(Vec::new());

    /// The session named `session` panics on its next UPDATE (once).
    pub fn panic_on_next_update(session: &str) {
        PANIC_ON_UPDATE.lock().unwrap().push(session.to_string());
    }

    pub(crate) fn take(session: &str) -> bool {
        let mut v = PANIC_ON_UPDATE.lock().unwrap();
        let armed = v.iter().position(|s| s == session);
        armed.map(|i| v.remove(i)).is_some()
    }
}

/// The limit that ended a session from within its UPDATE's write guard.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Limit {
    /// `max_prefixes`: Cease 6/1.
    Prefixes,
    /// The memory budget: Cease 6/8.
    Budget,
}

/// Why a session ended; `quiet` for an orderly end (logged at info).
struct End {
    reason: String,
    quiet: bool,
}

impl End {
    fn warn(reason: impl Into<String>) -> End {
        End { reason: reason.into(), quiet: false }
    }
}

/// Log lines allowed per key: one per [`LOG_INTERVAL`], counting the ones suppressed in between.
#[derive(Default)]
struct LogLimit(HashMap<(&'static str, &'static str), (Instant, u64)>);

impl LogLimit {
    /// `Some(suppressed)` if a line for `key` may be logged at `now`, with the number of lines suppressed
    /// since the last one; `None` (and one more suppressed) if not.
    fn allow(&mut self, key: (&'static str, &'static str), now: Instant) -> Option<u64> {
        match self.0.get_mut(&key) {
            Some((last, n)) if now.duration_since(*last) < LOG_INTERVAL => {
                *n += 1;
                None
            }
            Some((last, n)) => {
                *last = now;
                Some(std::mem::take(n))
            }
            None => {
                self.0.insert(key, (now, 0));
                Some(0)
            }
        }
    }
}

/// A connection's framing: messages are read whole into `buf`. Reading is cancel-safe (`read_buf`), so a
/// read can race timers in `select!` without losing octets.
struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
    /// Where the next message starts in `buf`.
    start: usize,
}

enum ReadError {
    /// A bad message header: the NOTIFICATION to send.
    Wire(WireError),
    Closed(String),
}

impl Conn {
    fn new(stream: TcpStream) -> Conn {
        Conn { stream, buf: Vec::with_capacity(2 * MAX_MSG_LEN), start: 0 }
    }

    async fn read_message(&mut self) -> Result<Vec<u8>, ReadError> {
        loop {
            let avail = &self.buf[self.start..];
            if let Some((header, _)) = avail.split_first_chunk::<HEADER_LEN>() {
                let len = wire::frame_len(header).map_err(ReadError::Wire)?;
                if avail.len() >= len {
                    let msg = avail[..len].to_vec();
                    self.start += len;
                    return Ok(msg);
                }
            }
            // What is left is less than one message: move it to the front, and make room for a whole one.
            self.buf.drain(..self.start);
            self.start = 0;
            self.buf.reserve(MAX_MSG_LEN);
            match self.stream.read_buf(&mut self.buf).await {
                Ok(0) => return Err(ReadError::Closed("connection closed by the peer".into())),
                Ok(_) => {}
                Err(e) => return Err(ReadError::Closed(format!("read failed: {e}"))),
            }
        }
    }

    async fn send(&mut self, msg: &[u8]) -> Result<(), String> {
        match tokio::time::timeout(WRITE_TIMEOUT, self.stream.write_all(msg)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(format!("write failed: {e}")),
            Err(_) => Err("write timed out: the peer stopped reading".into()),
        }
    }
}

enum Event {
    Message(Result<Vec<u8>, ReadError>),
    Hold,
    Keepalive,
    Shutdown,
    Evicted,
}

struct Session {
    name: String,
    peer: Neighbor,
    sh: Arc<Shared>,
    conn: Conn,
    state: SessionState,
    logs: LogLimit,
    /// Cancelled when the memory budget ends this session for another's UPDATE ([`Peer::evict`]).
    evict: CancellationToken,
}

impl Session {
    async fn set_state(&mut self, state: SessionState) {
        self.state = state;
        let (name, own) = (self.name.clone(), self.evict.clone());
        with_rib(&self.sh.view, move |rib| {
            // Ended by the memory budget: it is idle, and stays so.
            if !own.is_cancelled() {
                rib.set_state(&name, state, now_ms());
            }
        })
        .await;
    }

    /// Send a NOTIFICATION and end.
    async fn fail(&mut self, code: u8, subcode: u8, data: &[u8], reason: String) -> End {
        let _ = self.conn.send(&wire::encode_notification(code, subcode, data)).await;
        let _ = tokio::time::timeout(WRITE_TIMEOUT, self.conn.stream.shutdown()).await;
        End::warn(format!("{reason}; sent NOTIFICATION {code}/{subcode}"))
    }

    async fn run(&mut self, cancel: &CancellationToken) -> End {
        let cfg = &self.sh.cfg;
        let (local_as, our_hold, router_id) = (cfg.local_as, cfg.hold_time, u32::from(cfg.router_id));
        let (max_prefixes, max_rib_bytes) = (cfg.max_prefixes, cfg.max_rib_bytes);
        // Until the OPEN: a 2-byte, IPv4-only session (unused: an UPDATE before the OPEN is an FSM error).
        let mut negotiated = Negotiated { four_byte: false, ipv4: true, ipv6: false };
        let mut hold = Some(OPEN_WAIT);
        let mut keepalive: Option<Duration> = None;
        let mut deadline = Instant::now() + OPEN_WAIT;
        let mut next_keepalive = Instant::now();
        // Our OPEN goes out as soon as the neighbour check passed (session.c `session_accept`, then
        // `session_open`): OpenSent.
        if let Err(e) = self.conn.send(&wire::encode_open(local_as, our_hold, router_id)).await {
            return End::warn(e);
        }
        self.set_state(SessionState::OpenSent).await;
        loop {
            let event = tokio::select! {
                biased;
                _ = cancel.cancelled() => Event::Shutdown,
                _ = self.evict.cancelled() => Event::Evicted,
                _ = tokio::time::sleep_until(deadline), if hold.is_some() => Event::Hold,
                _ = tokio::time::sleep_until(next_keepalive), if keepalive.is_some() => Event::Keepalive,
                r = self.conn.read_message() => Event::Message(r),
            };
            let raw = match event {
                Event::Evicted => {
                    m::BGP_LIMIT_CEASES.with_label_values(&[&self.name, "max_rib_mb"]).inc();
                    let reason = format!(
                        "memory budget reached (bgp.max_rib_mb, {max_rib_bytes} bytes) by another session's UPDATE; this session had the largest share, and its routes were dropped then"
                    );
                    return self.fail(ERR_CEASE, CEASE_OUT_OF_RESOURCES, &[], reason).await;
                }
                Event::Shutdown => {
                    // Cease, administrative shutdown: the peer has had our OPEN.
                    let _ = self.conn.send(&wire::encode_notification(ERR_CEASE, CEASE_SHUTDOWN, &[])).await;
                    let _ = tokio::time::timeout(WRITE_TIMEOUT, self.conn.stream.shutdown()).await;
                    return End { reason: "shutting down".into(), quiet: true };
                }
                Event::Hold if self.state == SessionState::OpenSent => {
                    let reason = format!("no OPEN within {} seconds", OPEN_WAIT.as_secs());
                    return self.fail(ERR_HOLD, 0, &[], reason).await;
                }
                Event::Hold => return self.fail(ERR_HOLD, 0, &[], "hold timer expired".into()).await,
                Event::Keepalive => {
                    if let Err(e) = self.conn.send(&wire::encode_keepalive()).await {
                        return End::warn(e);
                    }
                    next_keepalive += keepalive.unwrap_or_default();
                    continue;
                }
                Event::Message(Err(ReadError::Closed(reason))) => return End::warn(reason),
                Event::Message(Err(ReadError::Wire(e))) => return self.fail(e.code, e.subcode, &e.data, e.reason.to_string()).await,
                Event::Message(Ok(raw)) => raw,
            };
            // RFC 4271 section 8: any message restarts the hold timer.
            if let Some(h) = hold {
                deadline = Instant::now() + h;
            }
            let msg = match wire::decode_negotiated(&raw, negotiated) {
                Ok(msg) => msg,
                Err(e) => return self.fail(e.code, e.subcode, &e.data, e.reason.to_string()).await,
            };
            match (self.state, msg) {
                (_, Message::Notification { code, subcode, data }) => {
                    return End::warn(format!("peer sent NOTIFICATION {code}/{subcode} {}", notification_text(&data)));
                }
                (SessionState::OpenSent, Message::Open(open)) => {
                    if open.asn != self.peer.remote_as {
                        let reason = format!("peer AS {} is not the configured {}", open.asn, self.peer.remote_as);
                        return self.fail(ERR_OPEN, wire::OPEN_AS, &[], reason).await;
                    }
                    for what in &open.ignored {
                        tracing::warn!(session = %self.name, "BGP OPEN: {what} ignored");
                    }
                    negotiated = Negotiated::from_open(&open);
                    // RFC 4271 section 4.2: the smaller hold time; 0 turns the timers off (a peer's 0 is accepted, as
                    // OpenBGPD does).
                    let h = our_hold.min(open.hold_time);
                    hold = (h > 0).then(|| Duration::from_secs(u64::from(h)));
                    keepalive = hold.map(|h| h / 3);
                    if let Some(h) = hold {
                        deadline = Instant::now() + h;
                    }
                    if let Err(e) = self.conn.send(&wire::encode_keepalive()).await {
                        return End::warn(e);
                    }
                    next_keepalive = Instant::now() + keepalive.unwrap_or_default();
                    self.set_state(SessionState::OpenConfirm).await;
                    tracing::info!(
                        session = %self.name, peer_as = open.asn, hold = h, ipv4 = negotiated.ipv4, ipv6 = negotiated.ipv6,
                        four_byte = negotiated.four_byte, "BGP OPEN received"
                    );
                }
                (SessionState::OpenSent, _) => return self.fail(ERR_FSM, FSM_OPENSENT, &[], "message before OPEN".into()).await,
                (SessionState::OpenConfirm, Message::Keepalive) => {
                    self.set_state(SessionState::Established).await;
                    m::BGP_SESSION_UP.with_label_values(&[&self.name]).set(1);
                    tracing::info!(session = %self.name, "BGP session established");
                }
                (SessionState::OpenConfirm, _) => return self.fail(ERR_FSM, FSM_OPENCONFIRM, &[], "message other than KEEPALIVE after OPEN".into()).await,
                (_, Message::Keepalive) => {}
                (_, Message::Update(u)) => {
                    #[cfg(any(test, feature = "test-util"))]
                    if test_hooks::take(&self.name) {
                        panic!("test hook: session {} panics", self.name);
                    }
                    m::BGP_UPDATES.with_label_values(&[&self.name]).inc();
                    let (name, sh, own) = (self.name.clone(), self.sh.clone(), self.evict.clone());
                    let done = with_rib(&self.sh.view, move |rib| {
                        // Ended by the memory budget meanwhile: its routes are gone, and stay so.
                        if own.is_cancelled() {
                            return None;
                        }
                        let a = rib.apply(&name, &u);
                        // Its own prefix limit first (ruling R16d): a session past it goes, cleared and set idle
                        // here, and the memory budget does not end any other session for its UPDATE.
                        if rib.count(&name) > max_prefixes {
                            let count = rib.count(&name);
                            off_worker(|| {
                                rib.clear(&name);
                                rib.set_state(&name, SessionState::Idle, now_ms());
                            });
                            own.cancel();
                            return Some((u, a, count, rib.bytes(), None, Some(Limit::Prefixes)));
                        }
                        // Over the memory budget (ruling R16c), all under this guard, so the RIB never stays
                        // over it: the session with the largest share of the RIB, if larger than this one's,
                        // is cleared and set idle now, then told to send its Cease. If the RIB is still over
                        // budget, or no session's share is larger, this session goes the same way.
                        let mut evicted = None;
                        if rib.bytes() > max_rib_bytes {
                            let mine = rib.share(&name);
                            let victim = rib.sessions().into_iter().filter(|s| s.name != name).map(|s| (rib.share(&s.name), s.name)).filter(|v| v.0 > mine).max();
                            if let Some((share, v)) = victim {
                                let routes = off_worker(|| {
                                    let n = rib.clear(&v);
                                    rib.set_state(&v, SessionState::Idle, now_ms());
                                    n
                                });
                                if let Some(tok) = sh.peers.values().find(|p| p.n.name == v).and_then(|p| p.evict.lock().clone()) {
                                    tok.cancel();
                                }
                                evicted = Some((v, share, mine, routes));
                            }
                        }
                        let ceased = (rib.bytes() > max_rib_bytes).then_some(Limit::Budget);
                        if ceased.is_some() {
                            off_worker(|| {
                                rib.clear(&name);
                                rib.set_state(&name, SessionState::Idle, now_ms());
                            });
                            own.cancel();
                        }
                        Some((u, a, rib.count(&name), rib.bytes(), evicted, ceased))
                    })
                    .await;
                    let Some((u, applied, count, bytes, evicted, ceased)) = done else { continue };
                    m::BGP_PREFIXES.with_label_values(&[&self.name]).set(count as i64);
                    m::BGP_RIB_BYTES.set(bytes as i64);
                    self.report(&u, &applied);
                    if let Some((other, share, mine, routes)) = evicted {
                        m::BGP_SESSION_UP.with_label_values(&[&other]).set(0);
                        m::BGP_PREFIXES.with_label_values(&[&other]).set(0);
                        tracing::warn!(
                            session = %self.name, ceased = %other, ceased_share = share, own_share = mine, routes,
                            "BGP memory budget (bgp.max_rib_mb) reached; the session with the largest share of the RIB was ended and its routes dropped"
                        );
                    }
                    if ceased == Some(Limit::Budget) {
                        m::BGP_LIMIT_CEASES.with_label_values(&[&self.name, "max_rib_mb"]).inc();
                        let reason = format!(
                            "memory budget reached (bgp.max_rib_mb, {max_rib_bytes} bytes) and no other session has a larger share of the RIB; this session's routes were dropped"
                        );
                        return self.fail(ERR_CEASE, CEASE_OUT_OF_RESOURCES, &[], reason).await;
                    }
                    if ceased == Some(Limit::Prefixes) {
                        m::BGP_LIMIT_CEASES.with_label_values(&[&self.name, "max_prefixes"]).inc();
                        let reason = format!("prefix limit reached ({count} > bgp.max_prefixes {max_prefixes})");
                        return self.fail(ERR_CEASE, CEASE_MAX_PREFIX, &[], reason).await;
                    }
                }
                (_, Message::Open(_)) => return self.fail(ERR_FSM, FSM_ESTABLISHED, &[], "OPEN on an established session".into()).await,
            }
        }
    }

    /// Count and log what an UPDATE dropped.
    fn report(&mut self, u: &Update, a: &Applied) {
        let now = Instant::now();
        for d in &u.discarded {
            m::BGP_DROPPED.with_label_values(&[&self.name, "attribute_discard"]).inc();
            if let Some(suppressed) = self.logs.allow(("attribute_discard", d.reason), now) {
                tracing::warn!(session = %self.name, attribute = d.attribute, suppressed, "BGP UPDATE: {}, attribute discarded (RFC 7606)", d.reason);
            }
        }
        let withdraw_reason = u.treat_as_withdraw.unwrap_or("UPDATE without an AS_PATH");
        for (reason, n, detail, what) in [
            ("blackhole", a.dropped_blackhole, "", "blackhole routes dropped"),
            ("treat_as_withdraw", a.treat_as_withdraw, withdraw_reason, "routes treated as withdrawn (RFC 7606)"),
            ("path_too_long", a.path_too_long, "", "routes with an AS path over 255 ASes treated as withdrawn"),
        ] {
            if n == 0 {
                continue;
            }
            m::BGP_DROPPED.with_label_values(&[&self.name, reason]).inc_by(n as u64);
            if let Some(suppressed) = self.logs.allow((reason, detail), now) {
                tracing::warn!(session = %self.name, prefixes = n, suppressed, detail, "BGP UPDATE: {what}");
            }
        }
    }
}

/// A NOTIFICATION's data for the log: RFC 8203 / 9003 shutdown communication as text, else hex.
fn notification_text(data: &[u8]) -> String {
    if let Some((&len, text)) = data.split_first() {
        if usize::from(len) == text.len() {
            if let Ok(s) = std::str::from_utf8(text) {
                return format!("({s:?})");
            }
        }
    }
    if data.is_empty() {
        return String::new();
    }
    let hex: String = data.iter().take(64).map(|b| format!("{b:02x}")).collect();
    format!("(data {hex})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_limit_once_a_minute_per_key() {
        let mut l = LogLimit::default();
        let t0 = Instant::now();
        let k = ("treat_as_withdraw", "bad ORIGIN value");
        assert_eq!(l.allow(k, t0), Some(0));
        assert_eq!(l.allow(k, t0 + Duration::from_secs(1)), None);
        assert_eq!(l.allow(k, t0 + Duration::from_secs(59)), None);
        // Another reason has its own budget.
        assert_eq!(l.allow(("blackhole", ""), t0 + Duration::from_secs(2)), Some(0));
        // A minute on: logged, with the two suppressed in between.
        assert_eq!(l.allow(k, t0 + Duration::from_secs(60)), Some(2));
        assert_eq!(l.allow(k, t0 + Duration::from_secs(61)), None);
        assert_eq!(l.allow(k, t0 + Duration::from_secs(121)), Some(1));
    }

    #[test]
    fn notification_data_for_logs() {
        assert_eq!(notification_text(&[]), "");
        assert_eq!(notification_text(b"\x08rebooted"), "(\"rebooted\")");
        assert_eq!(notification_text(&[0xfb, 0xf4]), "(data fbf4)");
    }
}
