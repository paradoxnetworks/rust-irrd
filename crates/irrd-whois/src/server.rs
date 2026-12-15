use crate::session::Session;
use irrd_metrics as m;
use irrd_query::Engine;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

#[derive(Clone, Debug)]
pub struct WhoisConfig {
    pub listen: Vec<SocketAddr>,
    pub max_connections: usize,
    pub max_concurrent_queries: usize,
    /// Connections one client (an IPv4 address or an IPv6 /64) may have open; 0: no limit of its own.
    pub max_connections_per_client: usize,
    /// Queries of one client answered at once; its further ones wait for them. 0: no limit of its own.
    pub max_queries_per_client: usize,
    pub idle_timeout_secs: u64,
    /// Sustained queries per second per client address; 0 disables.
    pub rate_limit_qps: f64,
    pub rate_limit_burst: f64,
    pub max_query_bytes: usize,
    /// Log a connection whose queries, replies and waits for the client add up to this; 0 disables.
    pub slow_log_secs: f64,
    /// Longest an answer may take to send at the minimum rate; a larger one has to be taken faster.
    pub max_send_time: Duration,
}

impl Default for WhoisConfig {
    fn default() -> Self {
        WhoisConfig {
            listen: vec![],
            max_connections: 10_000,
            max_concurrent_queries: 1000,
            max_connections_per_client: 1000,
            max_queries_per_client: 250,
            idle_timeout_secs: 30,
            rate_limit_qps: 0.0,
            rate_limit_burst: 100.0,
            max_query_bytes: 64 * 1024,
            slow_log_secs: 2.0,
            max_send_time: MAX_SEND_TIME,
        }
    }
}

// ponytail: one mutex per query over a small map; shard it if rate limiting ever shows up in profiles.
struct RateLimiter {
    qps: f64,
    burst: f64,
    /// Buckets by client, and when idle ones were last cleared out.
    buckets: Mutex<(Buckets, Instant)>,
}

/// Tokens left and when they were last counted, per client.
type Buckets = HashMap<IpAddr, (f64, Instant)>;

/// Who a connection counts as: an IPv4 address (also when it arrives IPv4-mapped), or an IPv6 /64, since
/// one host has all of its /64 to send from.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

impl RateLimiter {
    fn new(qps: f64, burst: f64) -> Self {
        RateLimiter { qps, burst, buckets: Mutex::new((HashMap::new(), Instant::now())) }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        if self.qps <= 0.0 {
            return true;
        }
        let now = Instant::now();
        let mut guard = self.buckets.lock();
        let (b, pruned) = &mut *guard;
        // At most once a second: with this many clients in earnest, a scan on every query would be the cost.
        if b.len() > 100_000 && now.duration_since(*pruned) >= Duration::from_secs(1) {
            // A full bucket is the same as no entry, so entries idle long enough to refill can go.
            let refill = Duration::from_secs_f64(self.burst / self.qps);
            b.retain(|_, (_, t)| now.duration_since(*t) < refill);
            *pruned = now;
        }
        let (tokens, last) = b.entry(client_key(ip)).or_insert((self.burst, now));
        *tokens = (*tokens + now.duration_since(*last).as_secs_f64() * self.qps).min(self.burst);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// What each client (`client_key`) has open: so that one address cannot take every connection or query slot.
struct Clients {
    max_connections: usize,
    max_queries: usize,
    open: Mutex<HashMap<IpAddr, Open>>,
    refusal_logged: Mutex<Option<Instant>>,
}

/// Per client with a connection open: how many, the slots its queries run in, and the answer bytes its
/// queries hold (`Engine::budget_for`).
type Open = (usize, Arc<Semaphore>, Arc<AtomicUsize>);

/// One connection's place in `Clients`, given back on drop.
struct ClientSlot {
    clients: Arc<Clients>,
    key: IpAddr,
    queries: Arc<Semaphore>,
    held: Arc<AtomicUsize>,
}

impl Clients {
    fn new(max_connections: usize, max_queries: usize) -> Arc<Self> {
        Arc::new(Clients { max_connections, max_queries, open: Default::default(), refusal_logged: Default::default() })
    }

    /// None when the client has `max_connections` open already.
    fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<ClientSlot> {
        let key = client_key(ip);
        let mut open = self.open.lock();
        let queries = if self.max_queries == 0 { Semaphore::MAX_PERMITS } else { self.max_queries };
        let (n, queries, held) = open.entry(key).or_insert_with(|| (0, Arc::new(Semaphore::new(queries)), Arc::default()));
        if self.max_connections != 0 && *n >= self.max_connections {
            drop(open);
            // One line per 10 s: a flood of connections must not become a flood of log lines.
            let mut logged = self.refusal_logged.lock();
            if logged.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
                tracing::warn!(client = %key, max = self.max_connections, "whois connection refused: too many connections from this client (server.whois_max_connections_per_client)");
                *logged = Some(Instant::now());
            }
            return None;
        }
        *n += 1;
        Some(ClientSlot { clients: self.clone(), key, queries: queries.clone(), held: held.clone() })
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut open = self.clients.open.lock();
        if let Some((n, ..)) = open.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.key);
            }
        }
    }
}

/// Bind and accept until `shutdown` fires; then let running connections finish, for up to 10 seconds.
pub async fn serve(engine: Arc<Engine>, cfg: WhoisConfig, shutdown: CancellationToken) -> std::io::Result<Vec<SocketAddr>> {
    let conn_limit = Arc::new(Semaphore::new(cfg.max_connections));
    let query_limit = Arc::new(Semaphore::new(cfg.max_concurrent_queries));
    let rate = Arc::new(RateLimiter::new(cfg.rate_limit_qps, cfg.rate_limit_burst));
    let clients = Clients::new(cfg.max_connections_per_client, cfg.max_queries_per_client);
    let tracker = TaskTracker::new();
    let mut bound = vec![];
    for addr in &cfg.listen {
        let listener = TcpListener::bind(addr).await?;
        bound.push(listener.local_addr()?);
        let (engine, cfg, shutdown, conn_limit, query_limit, rate, clients, t) =
            (engine.clone(), cfg.clone(), shutdown.clone(), conn_limit.clone(), query_limit.clone(), rate.clone(), clients.clone(), tracker.clone());
        tracker.spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = shutdown.cancelled() => break,
                    a = listener.accept() => a,
                };
                let (stream, peer) = match accepted {
                    Ok(a) => a,
                    Err(e) => {
                        tracing::warn!(error = %e, "whois accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    m::WHOIS_REJECTED.inc();
                    drop(stream);
                    continue;
                };
                let Some(slot) = clients.admit(peer.ip()) else {
                    m::WHOIS_REJECTED.inc();
                    drop(stream);
                    continue;
                };
                let (engine, cfg, shutdown, query_limit, rate) =
                    (engine.clone(), cfg.clone(), shutdown.clone(), query_limit.clone(), rate.clone());
                t.spawn(async move {
                    let _permit = permit;
                    m::WHOIS_CONNECTIONS.inc();
                    let opened = Instant::now();
                    let mut u = Usage::default();
                    let served = async {
                        stream.set_nodelay(true)?;
                        let (read, write) = stream.into_split();
                        // Behind a proxy (no per-client query limit) every client is the one address: no share then.
                        let held = (cfg.max_queries_per_client != 0).then(|| slot.held.clone());
                        connection(read, write, peer, engine, &cfg, shutdown, (query_limit, slot.queries.clone(), held), rate, &mut u).await
                    };
                    if let Err(e) = served.await {
                        tracing::debug!(%peer, error = %e, "whois connection ended");
                    }
                    u.log_if_slow(peer, opened.elapsed(), cfg.slow_log_secs);
                    m::WHOIS_CONNECTIONS.dec();
                });
            }
        });
    }
    tracker.close();
    let t = tracker.clone();
    let s = shutdown.clone();
    tokio::spawn(async move {
        s.cancelled().await;
        if tokio::time::timeout(Duration::from_secs(10), t.wait()).await.is_err() {
            tracing::warn!("whois connections still open after the shutdown grace period");
        }
    });
    Ok(bound)
}

#[allow(clippy::too_many_arguments)] // ponytail: shared per-server handles, one call site
async fn connection(
    read: impl tokio::io::AsyncRead + Unpin,
    mut write: impl tokio::io::AsyncWrite + Unpin,
    peer: SocketAddr,
    engine: Arc<Engine>,
    cfg: &WhoisConfig,
    shutdown: CancellationToken,
    // The server's query slots, this client's share of them, and the answer bytes its queries hold.
    (query_limit, own_queries, own_held): (Arc<Semaphore>, Arc<Semaphore>, Option<Arc<AtomicUsize>>),
    rate: Arc<RateLimiter>,
    u: &mut Usage,
) -> std::io::Result<()> {
    // The server's timeout, not the one the client set with !t: an answer is held until it is sent.
    let send_timeout = Duration::from_secs(cfg.idle_timeout_secs);
    let mut read = BufReader::with_capacity(8192, read);
    let mut session = Some(Session::new(engine.clone(), cfg.idle_timeout_secs));
    if let Some(s) = &mut session {
        s.client = Some(peer.ip());
    }
    let mut line = Vec::with_capacity(256);
    loop {
        line.clear();
        let timeout = Duration::from_secs(session.as_ref().map_or(30, |s| s.timeout_secs));
        let waited = Instant::now();
        let n = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            r = tokio::time::timeout(timeout, read_bounded(&mut read, &mut line, cfg.max_query_bytes)) => match r {
                Ok(r) => r?,
                Err(_) => return Ok(()), // idle timeout
            },
        };
        if n == 0 {
            return Ok(());
        }
        // The read that ends the connection (EOF, idle timeout) is not a wait for a query.
        u.client += waited.elapsed();
        if line.len() > cfg.max_query_bytes {
            write_bounded(&mut write, b"F Query too long\n", send_timeout, MIN_SEND_RATE, cfg.max_send_time).await?;
            return Ok(());
        }
        let query = irrd_rpsl::decode_backslashreplace(&line).trim().to_string();
        if query.is_empty() {
            continue;
        }
        u.note(&query);
        if query.eq_ignore_ascii_case("!q") {
            return Ok(());
        }
        if !rate.allow(peer.ip()) {
            m::WHOIS_RATE_LIMITED.inc();
            write_bounded(&mut write, b"F Rate limit exceeded\n", send_timeout, MIN_SEND_RATE, cfg.max_send_time).await?;
            return Ok(());
        }
        let started = Instant::now();
        // The client's own slot first: waiting for it must not hold one of the server's.
        let own = own_queries.clone().acquire_owned().await.expect("semaphore never closes");
        let permit = (query_limit.clone().acquire_owned().await.expect("semaphore never closes"), own);
        let mut s = session.take().expect("session is returned after each query");
        // Held until the answer has been sent: its text counts against the server-wide limit until then.
        let budget = match &own_held {
            Some(held) => engine.budget_for(held.clone()),
            None => engine.budget(),
        };
        let b = budget.clone();
        let (s, response) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let r = b.enter(|| s.handle(&query));
            (s, r)
        })
        .await
        .map_err(std::io::Error::other)?;
        m::WHOIS_QUERIES.inc();
        m::WHOIS_DURATION.observe(started.elapsed().as_secs_f64());
        u.server += started.elapsed();
        if let Some(kind) = response.error_kind {
            m::WHOIS_ERRORS.with_label_values(&[kind]).inc();
        }
        let writing = Instant::now();
        write_bounded(&mut write, &response.bytes, send_timeout, MIN_SEND_RATE, cfg.max_send_time).await?;
        u.write += writing.elapsed();
        u.bytes += response.bytes.len() as u64;
        drop((response, budget));
        let keep = s.multiple_commands;
        session = Some(s);
        if !keep {
            let _ = write.shutdown().await;
            return Ok(());
        }
    }
}

/// Where a connection's time went, for the slow-connection log.
#[derive(Default, Debug)]
struct Usage {
    queries: u32,
    /// The first few queries, shortened.
    first: Vec<String>,
    /// Waiting for a query slot and answering.
    server: Duration,
    /// Handing replies to the client's socket: long when the client or path reads slowly.
    write: Duration,
    /// Waiting for the client's next query (from connect, for the first).
    client: Duration,
    bytes: u64,
}

impl Usage {
    const KEPT: usize = 3;
    const KEPT_CHARS: usize = 100;

    fn note(&mut self, query: &str) {
        self.queries += 1;
        if self.first.len() < Self::KEPT {
            self.first.push(query.chars().take(Self::KEPT_CHARS).collect());
        }
    }

    fn busy(&self) -> Duration {
        self.server + self.write + self.client
    }

    fn is_slow(&self, threshold_secs: f64) -> bool {
        threshold_secs > 0.0 && self.queries > 0 && self.busy().as_secs_f64() >= threshold_secs
    }

    fn log_if_slow(&self, peer: SocketAddr, open: Duration, threshold_secs: f64) {
        if !self.is_slow(threshold_secs) {
            return;
        }
        m::WHOIS_SLOW.inc();
        let ms = |d: Duration| d.as_millis() as u64;
        tracing::warn!(
            %peer,
            queries = self.queries,
            first = ?self.first,
            busy_ms = ms(self.busy()),
            server_ms = ms(self.server),
            write_ms = ms(self.write),
            client_wait_ms = ms(self.client),
            open_ms = ms(open),
            bytes = self.bytes,
            "slow whois connection"
        );
    }
}

/// Slowest a client may take its answer, in bytes per second, counted over the whole answer.
// ponytail: fixed at 512 kbit/s; a setting if a real client on a slow link is ever dropped by it.
const MIN_SEND_RATE: usize = 64 * 1024;

/// Longest an answer may take to send at the minimum rate; a larger one (38 MB and up, at 64 KiB/s) has
/// to be taken faster, in proportion. Without it the largest answer allowed, 512 MB, could be held for over two hours,
/// and four of those are all of `limits.max_total_response_mb`.
// ponytail: fixed; the largest answer needs 7 Mbit/s. A setting if a real client is ever dropped by it.
const MAX_SEND_TIME: Duration = Duration::from_secs(600);

/// Send in pieces. Each has `timeout` to leave, and the whole answer `timeout` plus its size at
/// `min_rate` bytes per second, or plus `longest` if that is less: a client that stops reading, or reads a
/// trickle, is dropped rather than left holding its answer, its connection and its share of the server-wide text limit.
async fn write_bounded<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, bytes: &[u8], timeout: Duration, min_rate: usize, longest: Duration) -> std::io::Result<()> {
    const PIECE: usize = 64 * 1024;
    let started = Instant::now();
    let rate = (min_rate as f64).max(bytes.len() as f64 / longest.as_secs_f64());
    for (i, piece) in bytes.chunks(PIECE).enumerate() {
        let due = timeout + Duration::from_secs_f64(((i + 1) * PIECE) as f64 / rate);
        let left = due.saturating_sub(started.elapsed()).min(timeout);
        match tokio::time::timeout(left, w.write_all(piece)).await {
            Ok(r) => r?,
            Err(_) => {
                m::WHOIS_WRITE_TIMEOUTS.inc();
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "client stopped reading"));
            }
        }
    }
    Ok(())
}

async fn read_bounded<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R, out: &mut Vec<u8>, max: usize) -> std::io::Result<usize> {
    let mut total = 0;
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            return Ok(total);
        }
        let (take, done) = match avail.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (avail.len(), false),
        };
        if out.len() <= max {
            out.extend_from_slice(&avail[..take]);
        }
        r.consume(take);
        total += take;
        if done || out.len() > max {
            return Ok(total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irrd_query::{Limits, SourceInfo};
    use irrd_storage::{rocks::RocksConfig, Store};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;

    async fn start(cfg: WhoisConfig) -> (tempfile::TempDir, SocketAddr, CancellationToken) {
        let (d, addr, token, _) = start_with(cfg, Limits::default()).await;
        (d, addr, token)
    }

    async fn start_with(cfg: WhoisConfig, limits: Limits) -> (tempfile::TempDir, SocketAddr, CancellationToken, Arc<Engine>) {
        let d = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
        let t = "route: 192.0.2.0/24\norigin: AS1\nsource: T\n";
        let mut w = store.begin_import("T", 4096).unwrap();
        w.add(t, &irrd_rpsl::parse_object(t, None).unwrap()).unwrap();
        w.finish(|_| {}).unwrap();
        let info = SourceInfo { name: "T".into(), ..Default::default() };
        let e = Arc::new(Engine::new(store, vec![info], limits, 8));
        let token = CancellationToken::new();
        let cfg = WhoisConfig { listen: vec!["127.0.0.1:0".parse().unwrap()], ..cfg };
        let bound = serve(e.clone(), cfg, token.clone()).await.unwrap();
        (d, bound[0], token, e)
    }

    #[tokio::test]
    async fn queries_count_against_the_server_wide_text_limit() {
        // Room for the one 42-byte object once, not twice.
        let (_d, addr, t, e) = start_with(WhoisConfig::default(), Limits { max_total_response_bytes: 60, ..Default::default() }).await;
        let ask = || async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"!r192.0.2.0/24\n").await.unwrap();
            read_all(&mut s).await
        };
        let all = irrd_core::Prefix::parse("0.0.0.0/0").unwrap().range();
        let held = e.budget();
        assert_eq!(held.enter(|| e.route_search(&e.source_names(), all, irrd_query::RouteLookup::MoreSpecificWithoutExact, None)).unwrap().len(), 1);
        assert_eq!(ask().await, "F The server is answering too many large queries at once. Retry later.\n");
        drop(held);
        assert_eq!(ask().await, "A42\nroute: 192.0.2.0/24\norigin: AS1\nsource: T\nC\n");
        // Each answer gave its share back once sent.
        assert!(ask().await.starts_with("A42\n"));
        assert_eq!(e.budget_stats(), (0, 1));
        t.cancel();
    }

    #[test]
    fn rate_limit_counts_an_ipv6_64_as_one_client() {
        let r = RateLimiter::new(0.001, 1.0);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(r.allow(ip("2001:db8::1")));
        assert!(!r.allow(ip("2001:db8::2")), "same /64");
        assert!(r.allow(ip("2001:db8:0:1::1")), "another /64");
        assert!(r.allow(ip("192.0.2.1")));
        assert!(!r.allow(ip("::ffff:192.0.2.1")), "the same IPv4 client, IPv4-mapped");
        assert!(r.allow(ip("192.0.2.2")));
    }

    async fn read_all(s: &mut TcpStream) -> String {
        let mut v = vec![];
        s.read_to_end(&mut v).await.unwrap();
        String::from_utf8(v).unwrap()
    }

    #[tokio::test]
    async fn single_query_closes() {
        let (_d, addr, t) = start(WhoisConfig::default()).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"!gAS1\r\n").await.unwrap();
        assert_eq!(read_all(&mut s).await, "A13\n192.0.2.0/24\nC\n");
        t.cancel();
    }

    #[tokio::test]
    async fn persistent_session_then_quit() {
        let (_d, addr, t) = start(WhoisConfig::default()).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"!!\n!gAS1\n\n!gAS2\n!q\n").await.unwrap();
        assert_eq!(read_all(&mut s).await, "A13\n192.0.2.0/24\nC\nD\n");
        t.cancel();
    }

    #[tokio::test]
    async fn connection_limit_enforced() {
        let (_d, addr, t) = start(WhoisConfig { max_connections: 1, ..Default::default() }).await;
        let mut first = TcpStream::connect(addr).await.unwrap();
        first.write_all(b"!!\n!gAS1\n").await.unwrap();
        let mut buf = [0u8; 19];
        first.read_exact(&mut buf).await.unwrap();
        let mut second = TcpStream::connect(addr).await.unwrap();
        let _ = second.write_all(b"!gAS1\n").await;
        let mut v = vec![];
        let _ = second.read_to_end(&mut v).await;
        assert!(v.is_empty(), "second connection is dropped");
        t.cancel();
    }

    #[tokio::test]
    async fn rate_limit_enforced() {
        let (_d, addr, t) = start(WhoisConfig { rate_limit_qps: 0.001, rate_limit_burst: 2.0, ..Default::default() }).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"!!\n!gAS1\n").await.unwrap();
        let mut got = read_some(&mut s, 19).await;
        s.write_all(b"!gAS1\n").await.unwrap();
        got.push_str(&read_all(&mut s).await);
        assert!(got.ends_with("F Rate limit exceeded\n"), "{got}");
        t.cancel();
    }

    async fn read_some(s: &mut TcpStream, n: usize) -> String {
        let mut buf = vec![0u8; n];
        s.read_exact(&mut buf).await.unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[tokio::test]
    async fn slow_connections_are_counted() {
        let (_d, addr, t) = start(WhoisConfig { slow_log_secs: 0.15, ..Default::default() }).await;
        let before = m::WHOIS_SLOW.get();
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"!!\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        s.write_all(b"!gAS1\n!q\n").await.unwrap();
        assert_eq!(read_all(&mut s).await, "A13\n192.0.2.0/24\nC\n");
        // The connection task logs after the socket closes.
        for _ in 0..50 {
            if m::WHOIS_SLOW.get() > before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(m::WHOIS_SLOW.get() > before);
        t.cancel();
    }

    #[test]
    fn slowness_counts_server_write_and_client_waits() {
        let mut u = Usage {
            server: Duration::from_millis(500),
            write: Duration::from_millis(700),
            client: Duration::from_millis(900),
            ..Default::default()
        };
        assert!(!u.is_slow(2.0), "a connection without queries is not logged");
        for q in ["!!", "!sRADB", "!a4AS-ONE", "!a4AS-TWO"] {
            u.note(q);
        }
        assert_eq!(u.first, ["!!", "!sRADB", "!a4AS-ONE"]);
        assert!(u.is_slow(2.0));
        assert!(!u.is_slow(2.2));
        assert!(!u.is_slow(0.0), "0 disables");
        u.note(&"x".repeat(500));
        assert_eq!(u.queries, 5);
    }

    #[tokio::test]
    async fn a_client_that_stops_reading_is_dropped() {
        let (mut ours, mut theirs) = tokio::io::duplex(1024);
        let answer = vec![b'x'; 200_000];
        let before = m::WHOIS_WRITE_TIMEOUTS.get();
        let e = write_bounded(&mut ours, &answer, Duration::from_millis(100), MIN_SEND_RATE, MAX_SEND_TIME).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        assert!(m::WHOIS_WRITE_TIMEOUTS.get() > before);
        // One that reads, however slowly per piece, gets all of it.
        let (mut ours, mut theirs2) = tokio::io::duplex(1024);
        let reader = tokio::spawn(async move {
            let mut v = vec![];
            theirs2.read_to_end(&mut v).await.unwrap();
            v.len()
        });
        write_bounded(&mut ours, &answer, Duration::from_millis(100), MIN_SEND_RATE, MAX_SEND_TIME).await.unwrap();
        drop(ours);
        assert_eq!(reader.await.unwrap(), answer.len());
        // One that keeps reading, every piece in time, but far below the rate asked (at most 1 MB/s against
        // 100) is dropped once the answer is overdue: well before it would have finished.
        let (mut ours, mut trickle) = tokio::io::duplex(1024);
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while trickle.read(&mut buf).await.is_ok_and(|n| n > 0) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        let large = vec![b'x'; 4 << 20];
        let began = Instant::now();
        let e = write_bounded(&mut ours, &large, Duration::from_millis(500), 100 << 20, MAX_SEND_TIME).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
        reader.abort();
        let _ = theirs.read(&mut [0u8; 1]).await;
    }

    #[tokio::test]
    async fn a_large_answer_has_to_be_taken_faster_than_the_minimum_rate() {
        // 4 MB at a minimum of 1 KiB/s could take over an hour. This client takes it at 1 MB/s at most, every
        // piece in time; with 300 ms for the whole answer it is dropped well before it would have finished.
        let (mut ours, mut trickle) = tokio::io::duplex(1024);
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while trickle.read(&mut buf).await.is_ok_and(|n| n > 0) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        let large = vec![b'x'; 4 << 20];
        let began = Instant::now();
        let e = write_bounded(&mut ours, &large, Duration::from_millis(200), 1024, Duration::from_millis(300)).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
        reader.abort();
        // An answer the minimum rate sends within the longest time is held to the minimum rate only.
        let (mut ours, mut theirs) = tokio::io::duplex(1024);
        let reader = tokio::spawn(async move {
            let mut v = vec![];
            theirs.read_to_end(&mut v).await.unwrap();
            v.len()
        });
        write_bounded(&mut ours, &large[..200_000], Duration::from_millis(200), MIN_SEND_RATE, MAX_SEND_TIME).await.unwrap();
        drop(ours);
        assert_eq!(reader.await.unwrap(), 200_000);
    }

    #[tokio::test]
    async fn an_error_reply_to_a_client_that_does_not_read_times_out() {
        let d = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
        let e = Arc::new(Engine::new(store, vec![], Limits::default(), 8));
        let limits = || (Arc::new(Semaphore::new(1)), Arc::new(Semaphore::new(1)), None);
        let peer: SocketAddr = "192.0.2.1:1".parse().unwrap();
        // The reply does not fit the 8 bytes the client's side holds unread.
        for (cfg, sent) in [
            (WhoisConfig { idle_timeout_secs: 1, max_query_bytes: 10, ..Default::default() }, &b"xxxxxxxxxxxxxxxxxxxx"[..]),
            (WhoisConfig { idle_timeout_secs: 1, rate_limit_qps: 0.001, rate_limit_burst: 0.0, ..Default::default() }, b"!v\n"),
        ] {
            let (ours, mut theirs) = tokio::io::duplex(8);
            // It sends, and reads nothing.
            let client = tokio::spawn(async move {
                theirs.write_all(sent).await.unwrap();
                theirs
            });
            let (read, write) = tokio::io::split(ours);
            let rate = Arc::new(RateLimiter::new(cfg.rate_limit_qps, cfg.rate_limit_burst));
            let mut u = Usage::default();
            let served = connection(read, write, peer, e.clone(), &cfg, CancellationToken::new(), limits(), rate, &mut u);
            let r = tokio::time::timeout(Duration::from_secs(5), served).await.expect("the connection ends although the client never reads");
            assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
            drop(client.await.unwrap());
        }
    }

    /// One query on a connection of its own, served by `connection`; the reader takes the answer as `read` says.
    async fn serve_one<F: std::future::Future<Output = Vec<u8>> + Send + 'static>(
        e: &Arc<Engine>,
        cfg: &WhoisConfig,
        held: Option<Arc<AtomicUsize>>,
        query: &'static str,
        read: impl FnOnce(tokio::io::DuplexStream) -> F,
    ) -> (std::io::Result<()>, Vec<u8>) {
        let (ours, mut theirs) = tokio::io::duplex(1024);
        theirs.write_all(query.as_bytes()).await.unwrap();
        let reader = tokio::spawn(read(theirs));
        let (r, w) = tokio::io::split(ours);
        let limits = (Arc::new(Semaphore::new(1)), Arc::new(Semaphore::new(1)), held);
        let rate = Arc::new(RateLimiter::new(0.0, 0.0));
        let mut u = Usage::default();
        let served = connection(r, w, "192.0.2.1:1".parse().unwrap(), e.clone(), cfg, CancellationToken::new(), limits, rate, &mut u);
        let r = tokio::time::timeout(Duration::from_secs(20), served).await.expect("the connection ends");
        (r, reader.await.unwrap())
    }

    /// An engine over one route object of `remarks` bytes of remarks.
    fn engine_with_object(remarks: usize) -> (tempfile::TempDir, Arc<Engine>) {
        let d = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
        let mut t = "route: 192.0.2.0/24\norigin: AS1\n".to_string();
        for _ in 0..remarks / 100 {
            t.push_str(&format!("remarks: {}\n", "x".repeat(90)));
        }
        t.push_str("source: T\n");
        let mut w = store.begin_import("T", 4096).unwrap();
        w.add(&t, &irrd_rpsl::parse_object(&t, None).unwrap()).unwrap();
        w.finish(|_| {}).unwrap();
        let info = SourceInfo { name: "T".into(), ..Default::default() };
        (d, Arc::new(Engine::new(store, vec![info], Limits::default(), 8)))
    }

    #[tokio::test]
    async fn an_answer_read_at_a_trickle_is_cut_at_the_longest_send_time() {
        // 4 MB, taken at 1 MB/s at most: every piece in time, and far above the minimum rate, so that only
        // the longest send time (0.3 s, after the 1 s any answer has) ends it.
        let (_d, e) = engine_with_object(4 << 20);
        let cfg = WhoisConfig { idle_timeout_secs: 1, max_send_time: Duration::from_millis(300), ..Default::default() };
        let began = Instant::now();
        let (r, got) = serve_one(&e, &cfg, None, "!r192.0.2.0/24\n", |mut theirs| async move {
            let (mut got, mut buf) = (vec![], [0u8; 1024]);
            while let Ok(n @ 1..) = theirs.read(&mut buf).await {
                got.extend_from_slice(&buf[..n]);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            got
        })
        .await;
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(3), "{:?}", began.elapsed());
        assert!(got.starts_with(b"A") && got.len() < 4 << 20, "{} bytes", got.len());
    }

    #[tokio::test]
    async fn one_client_holds_one_answer_limit_of_the_server_wide_one() {
        let (_d, e) = engine_with_object(0);
        let cfg = WhoisConfig::default();
        let all = |mut theirs: tokio::io::DuplexStream| async move {
            let mut v = vec![];
            theirs.read_to_end(&mut v).await.unwrap();
            v
        };
        // Its other connections hold answers up to the limit for one: this one's is refused.
        let held = Arc::new(AtomicUsize::new(Limits::default().max_response_bytes));
        let (r, got) = serve_one(&e, &cfg, Some(held.clone()), "!r192.0.2.0/24\n", all).await;
        r.unwrap();
        assert_eq!(String::from_utf8(got).unwrap(), "F Too many large answers to this client are in progress at once. Retry later.\n");
        assert_eq!(held.load(std::sync::atomic::Ordering::Relaxed), Limits::default().max_response_bytes, "and gave back what it took");
        // Another client is answered meanwhile, and so is this one once the others are sent.
        for held in [None, Some(Arc::default())] {
            let (r, got) = serve_one(&e, &cfg, held.clone(), "!r192.0.2.0/24\n", all).await;
            r.unwrap();
            assert!(got.starts_with(b"A42\n"), "{}", String::from_utf8_lossy(&got));
            assert!(held.is_none_or(|h: Arc<AtomicUsize>| h.load(std::sync::atomic::Ordering::Relaxed) == 0));
        }
    }

    #[tokio::test]
    async fn one_client_gets_a_share_of_the_connections() {
        let (_d, addr, t) = start(WhoisConfig { max_connections_per_client: 2, ..Default::default() }).await;
        let before = m::WHOIS_REJECTED.get();
        let mut held = vec![];
        for _ in 0..2 {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"!!\n!gAS1\n").await.unwrap();
            assert_eq!(read_some(&mut s, 19).await, "A13\n192.0.2.0/24\nC\n");
            held.push(s);
        }
        let mut third = TcpStream::connect(addr).await.unwrap();
        let _ = third.write_all(b"!gAS1\n").await;
        let mut v = vec![];
        let _ = third.read_to_end(&mut v).await;
        assert!(v.is_empty(), "the third connection of one client is dropped");
        assert!(m::WHOIS_REJECTED.get() > before);
        // A place comes back when a connection ends.
        held.pop().unwrap().write_all(b"!q\n").await.unwrap();
        let mut answer = String::new();
        for _ in 0..50 {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let _ = s.write_all(b"!gAS1\n").await;
            let mut v = vec![];
            let _ = s.read_to_end(&mut v).await;
            answer = String::from_utf8(v).unwrap();
            if !answer.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(answer, "A13\n192.0.2.0/24\nC\n");
        t.cancel();
    }

    #[test]
    fn clients_are_counted_by_address_or_ipv6_64() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let c = Clients::new(2, 3);
        let a = c.admit(ip("2001:db8::1")).unwrap();
        let b = c.admit(ip("2001:db8::2")).unwrap();
        assert!(c.admit(ip("2001:db8::3")).is_none(), "same /64");
        // Its connections share its query slots and its count of answer bytes; another client has its own.
        assert!(Arc::ptr_eq(&a.queries, &b.queries) && Arc::ptr_eq(&a.held, &b.held));
        assert_eq!(a.queries.available_permits(), 3);
        let other = c.admit(ip("192.0.2.1")).unwrap();
        assert!(!Arc::ptr_eq(&a.queries, &other.queries) && !Arc::ptr_eq(&a.held, &other.held));
        let mapped = c.admit(ip("::ffff:192.0.2.1")).unwrap();
        assert!(c.admit(ip("192.0.2.1")).is_none(), "the same IPv4 client, IPv4-mapped");
        drop(a);
        let again = c.admit(ip("2001:db8::4")).unwrap();
        drop((b, other, mapped, again));
        assert!(c.open.lock().is_empty(), "nothing is kept for a client without connections");
        // 0: no limit of its own.
        let c = Clients::new(0, 0);
        let all: Vec<_> = (0..100).map(|_| c.admit(ip("192.0.2.1")).unwrap()).collect();
        assert_eq!(all[0].queries.available_permits(), Semaphore::MAX_PERMITS);
    }

    #[tokio::test]
    async fn a_clients_queries_wait_for_its_own_slots() {
        let d = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
        let e = Arc::new(Engine::new(store, vec![], Limits::default(), 8));
        let cfg = WhoisConfig::default();
        let (server, own) = (Arc::new(Semaphore::new(10)), Arc::new(Semaphore::new(1)));
        // The client's one slot is taken (by a query on another of its connections).
        let taken = own.clone().try_acquire_owned().unwrap();
        let (ours, mut theirs) = tokio::io::duplex(1024);
        let (read, write) = tokio::io::split(ours);
        let (s2, o2) = (server.clone(), own.clone());
        let conn = tokio::spawn(async move {
            let rate = Arc::new(RateLimiter::new(0.0, 0.0));
            connection(read, write, "192.0.2.1:1".parse().unwrap(), e, &cfg, CancellationToken::new(), (s2, o2, None), rate, &mut Usage::default()).await
        });
        theirs.write_all(b"!v\n").await.unwrap();
        let mut buf = [0u8; 1];
        assert!(tokio::time::timeout(Duration::from_millis(200), theirs.read(&mut buf)).await.is_err(), "no answer while its slot is taken");
        assert_eq!(server.available_permits(), 10, "and none of the server's slots held while it waits");
        drop(taken);
        let mut v = vec![];
        theirs.read_to_end(&mut v).await.unwrap();
        assert!(v.starts_with(b"A"), "{}", String::from_utf8_lossy(&v));
        conn.await.unwrap().unwrap();
        assert_eq!((server.available_permits(), own.available_permits()), (10, 1));
    }

    #[tokio::test]
    async fn oversized_query_rejected_without_buffering() {
        let (_d, addr, t) = start(WhoisConfig { max_query_bytes: 100, ..Default::default() }).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&vec![b'x'; 5000]).await.unwrap();
        assert_eq!(read_all(&mut s).await, "F Query too long\n");
        t.cancel();
    }

    #[tokio::test]
    async fn idle_timeout_and_shutdown_close_connections() {
        let (_d, addr, t) = start(WhoisConfig { idle_timeout_secs: 1, ..Default::default() }).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"!!\n").await.unwrap();
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), read_all(&mut s)).await.unwrap(), "");
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"!!\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        t.cancel();
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), read_all(&mut s2)).await.unwrap(), "");
    }
}
