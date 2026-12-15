//! An RPKI-to-Router cache server serving the VRPs and ASPAs rust-irrd loads: protocol versions 0
//! (RFC 6810), 1 (RFC 8210) and 2 (draft-ietf-sidrops-8210bis-28, which adds ASPA). It replaces StayRTR
//! and follows its behaviour:
//!
//! - The serial starts at 0 with the first data and goes up by one for each change. The changes since
//!   each of the last three serials are kept; an older serial gets a Cache Reset.
//! - Each protocol version has its own random session ID. A Serial Query for another session gets a
//!   Corrupt Data error and the connection is closed.
//! - With no data (none loaded yet, or no VRPs) queries get a No Data Available error.
//! - Every change is announced to connected routers with a Serial Notify.
//! - BGPsec router keys are not served, as StayRTR with `-disable.bgpsec`.
//!
//! From 8210bis: the first query fixes the session's version; PDUs in a response follow the section
//! 11.2 ordering for every version; ASPA PDUs go to version 2 sessions only, one per customer AS.
use irrd_core::Prefix;
use irrd_metrics as m;
use parking_lot::{Mutex, RwLock};
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio_util::sync::CancellationToken;

/// A validated ROA payload: the unit RTR announces and withdraws.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Vrp {
    pub prefix: Prefix,
    pub asn: u32,
    pub max_len: u8,
}

/// Validated ASPA payloads: customer AS to its providers, ascending and without duplicates.
pub type Aspas = BTreeMap<u32, Vec<u32>>;

/// Highest protocol version spoken.
const VERSION: u8 = 2;
/// Serials whose changes are kept, as StayRTR's `KeepDifference`.
const KEEP_DIFFS: usize = 3;
/// 8210bis limits PDUs to 64 KiB.
const MAX_PDU: u32 = 65535;

const SERIAL_NOTIFY: u8 = 0;
const SERIAL_QUERY: u8 = 1;
const RESET_QUERY: u8 = 2;
const CACHE_RESPONSE: u8 = 3;
const IPV4_PREFIX: u8 = 4;
const IPV6_PREFIX: u8 = 6;
const END_OF_DATA: u8 = 7;
const CACHE_RESET: u8 = 8;
const ERROR_REPORT: u8 = 10;
const ASPA: u8 = 11;

const E_CORRUPT_DATA: u16 = 0;
const E_NO_DATA: u16 = 2;
const E_UNSUPPORTED_VERSION: u16 = 4;
const E_UNSUPPORTED_PDU: u16 = 5;
const E_UNEXPECTED_VERSION: u16 = 8;

/// Timing parameters sent in version 1 and 2 End of Data PDUs (StayRTR's defaults: 3600, 600, 7200).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Intervals {
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
}

impl Default for Intervals {
    fn default() -> Self {
        Intervals { refresh: 3600, retry: 600, expire: 7200 }
    }
}

/// 8210bis 11.2.1 order of announcements: IPv4 before IPv6 (PDU type), then higher address, max length,
/// prefix length and ASN first.
fn announce_order(a: &Vrp, b: &Vrp) -> Ordering {
    let k = |v: &Vrp| (v.prefix.v6, Reverse(v.prefix.net), Reverse(v.max_len), Reverse(v.prefix.len), Reverse(v.asn));
    k(a).cmp(&k(b))
}

/// 8210bis 11.2.1 order of withdrawals: lower address, max length, prefix length and ASN first.
fn withdraw_order(a: &Vrp, b: &Vrp) -> Ordering {
    let k = |v: &Vrp| (v.prefix.v6, v.prefix.net, v.max_len, v.prefix.len, v.asn);
    k(a).cmp(&k(b))
}

/// VRP changes, for the caller to mirror into storage.
#[derive(Debug, Default)]
pub struct Changes {
    pub added: Vec<Vrp>,
    pub removed: Vec<Vrp>,
    /// Customer ASes whose ASPA appeared, changed or went.
    pub aspas_changed: usize,
}

/// Changes from an older serial to the current one.
#[derive(Default)]
struct Diff {
    /// `true` announces.
    vrps: Vec<(Vrp, bool)>,
    /// Customer AS: whether the router had an ASPA for it at the older serial, and the providers now
    /// (`None`: gone).
    aspas: BTreeMap<u32, (bool, Option<Vec<u32>>)>,
}

impl Diff {
    /// `self` followed by `next`.
    fn then(&self, next: &Diff) -> Diff {
        let mut vrps: HashMap<Vrp, bool> = self.vrps.iter().copied().collect();
        for &(v, announce) in &next.vrps {
            match vrps.get(&v) {
                Some(&prev) if prev != announce => {
                    vrps.remove(&v);
                }
                _ => {
                    vrps.insert(v, announce);
                }
            }
        }
        let mut aspas = self.aspas.clone();
        for (c, (had, now)) in &next.aspas {
            aspas.entry(*c).and_modify(|e| e.1 = now.clone()).or_insert((*had, now.clone()));
        }
        Diff { vrps: vrps.into_iter().collect(), aspas }
    }
}

struct Inner {
    /// Set once data has been loaded in this process; until then `vrps` only holds what storage had.
    serving: bool,
    serial: u32,
    /// Sorted in announcement order, so a Reset Query is answered straight from it.
    vrps: Arc<Vec<Vrp>>,
    aspas: Arc<Aspas>,
    diffs: VecDeque<(u32, Arc<Diff>)>,
}

pub struct Cache {
    inner: RwLock<Inner>,
    sessions: [u16; VERSION as usize + 1],
    intervals: Intervals,
    notify: watch::Sender<u32>,
}

impl Cache {
    pub fn new(intervals: Intervals) -> Arc<Self> {
        Arc::new(Cache {
            inner: RwLock::new(Inner { serving: false, serial: 0, vrps: Arc::default(), aspas: Arc::default(), diffs: VecDeque::new() }),
            sessions: [random_u16(0), random_u16(1), random_u16(2)],
            intervals,
            notify: watch::channel(0).0,
        })
    }

    /// Start from the VRPs kept in storage, so the first `update` returns only what changed since.
    /// They are not served: StayRTR serves only data it loaded.
    pub fn seed(&self, mut vrps: Vec<Vrp>) {
        let mut i = self.inner.write();
        if !i.serving {
            vrps.sort_unstable_by(announce_order);
            vrps.dedup();
            i.vrps = Arc::new(vrps);
        }
    }

    /// Replace the data. The first update starts serving at serial 0; later ones that change something
    /// add a serial and notify routers.
    pub fn update(&self, mut vrps: Vec<Vrp>, aspas: Aspas) -> Changes {
        vrps.sort_unstable_by(announce_order);
        vrps.dedup();
        let mut i = self.inner.write();
        let (added, removed) = sorted_diff(&i.vrps, &vrps);
        let mut diff = Diff { vrps: added.iter().map(|v| (*v, true)).chain(removed.iter().map(|v| (*v, false))).collect(), aspas: BTreeMap::new() };
        for (c, p) in &aspas {
            if i.aspas.get(c) != Some(p) {
                diff.aspas.insert(*c, (i.aspas.contains_key(c), Some(p.clone())));
            }
        }
        for c in i.aspas.keys().filter(|c| !aspas.contains_key(c)) {
            diff.aspas.insert(*c, (true, None));
        }
        let changes = Changes { added, removed, aspas_changed: diff.aspas.len() };
        if !i.serving {
            i.serving = true;
            i.vrps = Arc::new(vrps);
            i.aspas = Arc::new(aspas);
            m::RTR_SERIAL.set(i.serial as i64);
            drop(i);
            self.notify.send_replace(0);
            return changes;
        }
        if diff.vrps.is_empty() && diff.aspas.is_empty() {
            return changes;
        }
        let diff = Arc::new(diff);
        for (_, old) in i.diffs.iter_mut() {
            *old = Arc::new(old.then(&diff));
        }
        let from = i.serial;
        // StayRTR: the serial moves only once there was data to move from.
        if !i.vrps.is_empty() {
            i.serial = i.serial.wrapping_add(1);
        }
        i.diffs.push_back((from, diff));
        while i.diffs.len() > KEEP_DIFFS {
            i.diffs.pop_front();
        }
        i.vrps = Arc::new(vrps);
        i.aspas = Arc::new(aspas);
        let serial = i.serial;
        drop(i);
        m::RTR_SERIAL.set(serial as i64);
        self.notify.send_replace(serial);
        changes
    }

    /// The current serial, once serving.
    pub fn serial(&self) -> Option<u32> {
        let i = self.inner.read();
        i.serving.then_some(i.serial)
    }

    pub fn aspa_count(&self) -> usize {
        self.inner.read().aspas.len()
    }

    /// Serial and everything, if there is data to serve.
    fn snapshot(&self) -> Option<(u32, Arc<Vec<Vrp>>, Arc<Aspas>)> {
        let i = self.inner.read();
        (i.serving && !i.vrps.is_empty()).then(|| (i.serial, i.vrps.clone(), i.aspas.clone()))
    }

    /// Changes from `serial` to the current serial, `None` when they are not kept.
    fn since(&self, serial: u32) -> Option<(u32, Arc<Diff>)> {
        let i = self.inner.read();
        if serial == i.serial {
            return Some((i.serial, Arc::default()));
        }
        i.diffs.iter().find(|(from, _)| *from == serial).map(|(_, d)| (i.serial, d.clone()))
    }
}

/// Added and removed between two sets sorted in announcement order.
fn sorted_diff(old: &[Vrp], new: &[Vrp]) -> (Vec<Vrp>, Vec<Vrp>) {
    let (mut added, mut removed) = (vec![], vec![]);
    let (mut a, mut b) = (old.iter().peekable(), new.iter().peekable());
    loop {
        match (a.peek(), b.peek()) {
            (Some(x), Some(y)) => match announce_order(x, y) {
                Ordering::Less => removed.push(*a.next().unwrap()),
                Ordering::Greater => added.push(*b.next().unwrap()),
                Ordering::Equal => {
                    a.next();
                    b.next();
                }
            },
            (Some(_), None) => removed.push(*a.next().unwrap()),
            (None, Some(_)) => added.push(*b.next().unwrap()),
            (None, None) => return (added, removed),
        }
    }
}

/// Session IDs only need to differ between restarts; no crate needed for that.
fn random_u16(salt: u64) -> u16 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(salt);
    h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
    h.finish() as u16
}

// ---------- PDUs ----------

fn header(out: &mut Vec<u8>, version: u8, kind: u8, field: u16, len: u32) {
    out.push(version);
    out.push(kind);
    out.extend_from_slice(&field.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
}

fn prefix_pdu(out: &mut Vec<u8>, version: u8, v: &Vrp, announce: bool) {
    let (kind, len) = if v.prefix.v6 { (IPV6_PREFIX, 32) } else { (IPV4_PREFIX, 20) };
    header(out, version, kind, 0, len);
    out.extend_from_slice(&[announce as u8, v.prefix.len, v.max_len, 0]);
    if v.prefix.v6 {
        out.extend_from_slice(&v.prefix.net.to_be_bytes());
    } else {
        out.extend_from_slice(&(v.prefix.net as u32).to_be_bytes());
    }
    out.extend_from_slice(&v.asn.to_be_bytes());
}

/// 8210bis 5.12: flags in the third octet; a withdrawal has no providers.
fn aspa_pdu(out: &mut Vec<u8>, customer: u32, providers: Option<&[u32]>) {
    let p = providers.unwrap_or(&[]);
    out.extend_from_slice(&[2, ASPA, providers.is_some() as u8, 0]);
    out.extend_from_slice(&((12 + 4 * p.len()) as u32).to_be_bytes());
    out.extend_from_slice(&customer.to_be_bytes());
    for a in p {
        out.extend_from_slice(&a.to_be_bytes());
    }
}

fn end_of_data(out: &mut Vec<u8>, version: u8, session: u16, serial: u32, iv: Intervals) {
    if version == 0 {
        header(out, 0, END_OF_DATA, session, 12);
        out.extend_from_slice(&serial.to_be_bytes());
    } else {
        header(out, version, END_OF_DATA, session, 24);
        for n in [serial, iv.refresh, iv.retry, iv.expire] {
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

/// RFC 8210 section 5.11. The text is UTF-8 without a terminator.
fn error_report(version: u8, code: u16, offending: &[u8], text: &str) -> Vec<u8> {
    let offending = &offending[..offending.len().min(MAX_PDU as usize / 2)];
    let mut out = Vec::new();
    header(&mut out, version, ERROR_REPORT, code, (16 + offending.len() + text.len()) as u32);
    out.extend_from_slice(&(offending.len() as u32).to_be_bytes());
    out.extend_from_slice(offending);
    out.extend_from_slice(&(text.len() as u32).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    out
}

struct Pdu {
    version: u8,
    kind: u8,
    field: u16,
    /// Header and body, as received.
    raw: Vec<u8>,
}

async fn read_pdu(r: &mut (impl AsyncReadExt + Unpin)) -> Result<Pdu, String> {
    let mut h = [0u8; 8];
    r.read_exact(&mut h).await.map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
    if !(8..=MAX_PDU).contains(&len) {
        return Err(format!("PDU length {len} out of range"));
    }
    let mut raw = h.to_vec();
    raw.resize(len as usize, 0);
    r.read_exact(&mut raw[8..]).await.map_err(|e| e.to_string())?;
    Ok(Pdu { version: h[0], kind: h[1], field: u16::from_be_bytes([h[2], h[3]]), raw })
}

// ---------- server ----------

/// What one router may hold of the server. None of it changes a PDU; a session over a limit is closed.
#[derive(Copy, Clone)]
struct Limits {
    /// Sessions at once, over all listen addresses. Further connections are closed at once.
    max_clients: usize,
    /// Of those, the most to one client (`client_key`); 0: no limit of its own.
    max_per_client: usize,
    /// The first PDU has to arrive within this.
    handshake: Duration,
    /// After that, the longest silence between two PDUs.
    idle: Duration,
    /// The longest a write may wait without the router taking a single byte.
    write_stall: Duration,
    /// The longest one answer may take to send. A router reading a trickle would otherwise hold the answer,
    /// and the data set it was made from, for as long as it likes, one more with every update.
    answer: Duration,
}

/// A router sends its first query right after connecting.
const HANDSHAKE: Duration = Duration::from_secs(30);
/// A router is silent between queries for its Refresh Interval, which it may have from its own
/// configuration (version 0 has no timers in End of Data). RFC 8210 section 6 allows up to 86400 s,
/// then a retry after up to 7200 s; only a session silent for longer than both is dropped.
const IDLE: Duration = Duration::from_secs(86400 + 7200);
const WRITE_STALL: Duration = Duration::from_secs(120);
/// A full table is some tens of MB: at this, a router has to take it at a few tens of kB/s.
const ANSWER: Duration = Duration::from_secs(900);

/// Who a connection counts as: an IPv4 address (also when it arrives IPv4-mapped), or an IPv6 /64, since
/// one host has all of its /64 to send from.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

/// Sessions open per client, so that one address cannot take every place.
#[derive(Default)]
struct PerClient(Mutex<HashMap<IpAddr, usize>>);

/// One session's count in `PerClient`, given back on drop.
struct ClientSlot(Arc<PerClient>, IpAddr);

impl PerClient {
    /// None when the client has `max` sessions already (0: no limit).
    fn admit(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<ClientSlot> {
        let key = client_key(ip);
        let mut open = self.0.lock();
        let n = open.get(&key).copied().unwrap_or(0);
        if max != 0 && n >= max {
            return None;
        }
        open.insert(key, n + 1);
        Some(ClientSlot(self.clone(), key))
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut open = self.0 .0.lock();
        match open.get_mut(&self.1) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                open.remove(&self.1);
            }
        }
    }
}

/// Listen on each address and serve RTR until `shutdown`, to at most `max_clients` routers at once and
/// `max_per_client` of them from one IPv4 address or IPv6 /64 (0: no limit of its own).
/// Returns the bound addresses.
pub async fn serve(
    cache: Arc<Cache>,
    listen: &[String],
    max_clients: usize,
    max_per_client: usize,
    shutdown: CancellationToken,
) -> std::io::Result<Vec<SocketAddr>> {
    let lim = Limits { max_clients, max_per_client, handshake: HANDSHAKE, idle: IDLE, write_stall: WRITE_STALL, answer: ANSWER };
    serve_limits(cache, listen, lim, shutdown).await
}

async fn serve_limits(cache: Arc<Cache>, listen: &[String], lim: Limits, shutdown: CancellationToken) -> std::io::Result<Vec<SocketAddr>> {
    let slots = Arc::new(Semaphore::new(lim.max_clients));
    let per_client = Arc::new(PerClient::default());
    let mut bound = vec![];
    for addr in listen {
        let listener = TcpListener::bind(addr).await?;
        bound.push(listener.local_addr()?);
        let (cache, shutdown, slots, per_client) = (cache.clone(), shutdown.clone(), slots.clone(), per_client.clone());
        tokio::spawn(async move {
            loop {
                let (stream, peer) = tokio::select! {
                    _ = shutdown.cancelled() => break,
                    a = listener.accept() => match a {
                        Ok(a) => a,
                        Err(e) => {
                            tracing::warn!(error = %e, "RTR accept failed");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    },
                };
                // The client's own share first: one over it must not cost anyone else a place.
                let Some(own) = per_client.admit(peer.ip(), lim.max_per_client) else {
                    tracing::warn!(%peer, max = lim.max_per_client, "RTR client refused: too many sessions from this client (rpki.rtr_max_clients_per_client)");
                    drop(stream);
                    continue;
                };
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    tracing::warn!(%peer, max_clients = lim.max_clients, "RTR client refused: too many clients");
                    drop(stream);
                    continue;
                };
                let (cache, shutdown) = (cache.clone(), shutdown.clone());
                tokio::spawn(async move {
                    let _permit = (permit, own);
                    m::RTR_CLIENTS.inc();
                    tracing::info!(%peer, "RTR client connected");
                    let reason = client(cache, stream, shutdown, lim).await;
                    m::RTR_CLIENTS.dec();
                    tracing::info!(%peer, reason, "RTR client disconnected");
                });
            }
        });
    }
    Ok(bound)
}

/// Unbuffered: answers are gathered in chunks before they are written, and each write has to show progress.
type Writer = tokio::net::tcp::OwnedWriteHalf;

/// One router session. Returns why it ended.
async fn client(cache: Arc<Cache>, stream: TcpStream, shutdown: CancellationToken, lim: Limits) -> String {
    let (mut rd, mut w) = stream.into_split();
    // Reading on its own task keeps a half-read PDU safe while notifications are written.
    let (tx, mut rx) = mpsc::channel(4);
    let reader = tokio::spawn(async move {
        loop {
            let r = read_pdu(&mut rd).await;
            let stop = r.is_err();
            if tx.send(r).await.is_err() || stop {
                break;
            }
        }
    });
    let mut notify = cache.notify.subscribe();
    notify.mark_unchanged();
    let mut version: Option<u8> = None;
    let mut queried = false;
    let mut deadline = tokio::time::Instant::now() + lim.handshake;
    let reason = loop {
        tokio::select! {
            _ = shutdown.cancelled() => break "shutting down".to_string(),
            _ = tokio::time::sleep_until(deadline) => {
                let (what, t) = if queried { ("no PDU for", lim.idle) } else { ("no first PDU within", lim.handshake) };
                break format!("{what} {} s", t.as_secs_f32());
            }
            r = notify.changed() => {
                if r.is_err() {
                    break "shutting down".into();
                }
                let serial = *notify.borrow_and_update();
                // Not before the version is agreed (8210bis section 7).
                if let Some(v) = version {
                    let mut out = Vec::with_capacity(12);
                    header(&mut out, v, SERIAL_NOTIFY, cache.sessions[v as usize], 12);
                    out.extend_from_slice(&serial.to_be_bytes());
                    if let Err(e) = send(&mut w, &out, lim.write_stall).await {
                        break e;
                    }
                }
            }
            msg = rx.recv() => {
                let pdu = match msg {
                    Some(Ok(p)) => p,
                    Some(Err(e)) => break e,
                    None => break "closed".into(),
                };
                match tokio::time::timeout(lim.answer, respond(&cache, &mut version, &pdu, &mut w, lim.write_stall)).await {
                    Ok(Ok(None)) => {}
                    Ok(Ok(Some(why))) => break why,
                    Ok(Err(e)) => break e,
                    Err(_) => break format!("client did not take an answer within {} s", lim.answer.as_secs_f32()),
                }
                // From the end of the answer: the time a slow router took to read it is not silence.
                queried = true;
                deadline = tokio::time::Instant::now() + lim.idle;
            }
        }
    };
    reader.abort();
    let _ = w.shutdown().await;
    reason
}

/// Write all of `bytes`. A router that takes nothing for `stall` ends the session: it would otherwise
/// hold the answer, and the data set it was made from, for as long as it likes. One that takes a trickle
/// is ended by `Limits::answer`.
async fn send(w: &mut Writer, mut bytes: &[u8], stall: Duration) -> Result<(), String> {
    while !bytes.is_empty() {
        match tokio::time::timeout(stall, w.write(bytes)).await {
            Err(_) => return Err(format!("client read nothing for {} s", stall.as_secs_f32())),
            Ok(Err(e)) => return Err(e.to_string()),
            Ok(Ok(0)) => return Err("closed".into()),
            Ok(Ok(n)) => bytes = &bytes[n..],
        }
    }
    Ok(())
}

/// Write `out` once it holds a good chunk, so a full answer never sits in memory whole.
async fn spill(w: &mut Writer, out: &mut Vec<u8>, stall: Duration) -> Result<(), String> {
    if out.len() >= 1 << 16 {
        send(w, out, stall).await?;
        out.clear();
    }
    Ok(())
}

/// Answer one PDU. `Ok(Some(reason))` closes the session after the answer.
async fn respond(cache: &Cache, version: &mut Option<u8>, pdu: &Pdu, w: &mut Writer, stall: Duration) -> Result<Option<String>, String> {
    let fatal = |v: u8, code: u16, text: &str| (error_report(v, code, &pdu.raw, text), Some(text.to_string()));
    if pdu.kind == ERROR_REPORT {
        // Never answered, whatever its version.
        tracing::warn!(code = pdu.field, "RTR client sent an error report");
        return Ok(Some(format!("client error report, code {}", pdu.field)));
    }
    let (out, close) = if pdu.version > VERSION {
        // 8210bis section 7: answer with the highest version we speak, so the router can downgrade.
        fatal(VERSION, E_UNSUPPORTED_VERSION, "Unsupported protocol version: this cache speaks versions 0 to 2")
    } else if let Some(v) = version.filter(|v| *v != pdu.version) {
        fatal(v, E_UNEXPECTED_VERSION, "Unexpected protocol version: the session was opened with another one")
    } else {
        let v = pdu.version;
        let session = cache.sessions[v as usize];
        match (pdu.kind, pdu.raw.len()) {
            (RESET_QUERY, 8) => {
                *version = Some(v);
                match cache.snapshot() {
                    None => (error_report(v, E_NO_DATA, &[], "No data available"), None),
                    Some((serial, vrps, aspas)) => {
                        let mut out = Vec::with_capacity(1 << 16 | 1 << 10);
                        header(&mut out, v, CACHE_RESPONSE, session, 8);
                        for vrp in vrps.iter() {
                            prefix_pdu(&mut out, v, vrp, true);
                            spill(w, &mut out, stall).await?;
                        }
                        if v >= 2 {
                            for (c, p) in aspas.iter() {
                                aspa_pdu(&mut out, *c, Some(p));
                                spill(w, &mut out, stall).await?;
                            }
                        }
                        end_of_data(&mut out, v, session, serial, cache.intervals);
                        (out, None)
                    }
                }
            }
            (SERIAL_QUERY, 12) => {
                *version = Some(v);
                let serial = u32::from_be_bytes([pdu.raw[8], pdu.raw[9], pdu.raw[10], pdu.raw[11]]);
                if pdu.field != session {
                    fatal(v, E_CORRUPT_DATA, "Session ID mismatch: client is desynchronized")
                } else if cache.snapshot().is_none() {
                    (error_report(v, E_NO_DATA, &[], "No data available"), None)
                } else {
                    match cache.since(serial) {
                        None => {
                            let mut out = vec![];
                            header(&mut out, v, CACHE_RESET, 0, 8);
                            (out, None)
                        }
                        Some((now, diff)) => {
                            let mut out = Vec::with_capacity(32 * diff.vrps.len() + 64);
                            header(&mut out, v, CACHE_RESPONSE, session, 8);
                            write_diff(&mut out, v, &diff);
                            end_of_data(&mut out, v, session, now, cache.intervals);
                            (out, None)
                        }
                    }
                }
            }
            (RESET_QUERY | SERIAL_QUERY, _) => fatal(v, E_CORRUPT_DATA, "Wrong length for a query PDU"),
            (kind, _) => fatal(version.unwrap_or(v), E_UNSUPPORTED_PDU, &format!("Unsupported PDU type {kind}")),
        }
    };
    send(w, &out, stall).await?;
    Ok(close)
}

/// A diff in 8210bis 11.2 order: by PDU type (IPv4, IPv6, ASPA), announcements before withdrawals.
fn write_diff(out: &mut Vec<u8>, v: u8, diff: &Diff) {
    for v6 in [false, true] {
        let mut ann: Vec<Vrp> = diff.vrps.iter().filter(|(x, a)| *a && x.prefix.v6 == v6).map(|(x, _)| *x).collect();
        let mut wd: Vec<Vrp> = diff.vrps.iter().filter(|(x, a)| !*a && x.prefix.v6 == v6).map(|(x, _)| *x).collect();
        ann.sort_unstable_by(announce_order);
        wd.sort_unstable_by(withdraw_order);
        for x in &ann {
            prefix_pdu(out, v, x, true);
        }
        for x in &wd {
            prefix_pdu(out, v, x, false);
        }
    }
    if v >= 2 {
        for (c, (_, now)) in &diff.aspas {
            if let Some(p) = now {
                aspa_pdu(out, *c, Some(p));
            }
        }
        // A withdrawal only for what the router had; one that came and went since is not sent.
        for (c, (had, now)) in &diff.aspas {
            if now.is_none() && *had {
                aspa_pdu(out, *c, None);
            }
        }
    }
}

#[cfg(test)]
mod tests;
