use super::*;
use tokio::io::AsyncWriteExt;

fn vrp(p: &str, asn: u32, max_len: u8) -> Vrp {
    Vrp { prefix: Prefix::parse(p).unwrap(), asn, max_len }
}

#[derive(Debug, PartialEq)]
enum Got {
    Notify(u8, u16, u32),
    Response(u8, u16),
    Prefix(u8, bool, String, u8, u32),
    Aspa(bool, u32, Vec<u32>),
    End(u8, u16, u32, usize),
    Reset(u8),
    Error(u8, u16, String),
}

async fn next(s: &mut TcpStream) -> Got {
    let p = tokio::time::timeout(Duration::from_secs(5), read_pdu(s)).await.expect("PDU in time").expect("PDU");
    let b = &p.raw;
    let u32at = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    match p.kind {
        SERIAL_NOTIFY => Got::Notify(p.version, p.field, u32at(8)),
        CACHE_RESPONSE => Got::Response(p.version, p.field),
        IPV4_PREFIX | IPV6_PREFIX => {
            let v6 = p.kind == IPV6_PREFIX;
            let addr = if v6 {
                std::net::IpAddr::from(<[u8; 16]>::try_from(&b[12..28]).unwrap())
            } else {
                std::net::IpAddr::from(<[u8; 4]>::try_from(&b[12..16]).unwrap())
            };
            let asn = u32at(if v6 { 28 } else { 16 });
            Got::Prefix(p.version, b[8] == 1, format!("{addr}/{}", b[9]), b[10], asn)
        }
        ASPA => Got::Aspa(b[2] == 1, u32at(8), (12..b.len()).step_by(4).map(u32at).collect()),
        END_OF_DATA => Got::End(p.version, p.field, u32at(8), b.len()),
        CACHE_RESET => Got::Reset(p.version),
        ERROR_REPORT => {
            let enc = u32at(8) as usize;
            let tl = u32at(12 + enc) as usize;
            Got::Error(p.version, p.field, String::from_utf8_lossy(&b[16 + enc..16 + enc + tl]).into())
        }
        k => panic!("unexpected PDU type {k}"),
    }
}

/// Everything up to and including End of Data, Cache Reset or an error.
async fn answer(s: &mut TcpStream) -> Vec<Got> {
    let mut out = vec![];
    loop {
        let g = next(s).await;
        let done = matches!(g, Got::End(..) | Got::Reset(_) | Got::Error(..));
        out.push(g);
        if done {
            return out;
        }
    }
}

fn reset_query(v: u8) -> Vec<u8> {
    let mut o = vec![];
    header(&mut o, v, RESET_QUERY, 0, 8);
    o
}

fn serial_query(v: u8, session: u16, serial: u32) -> Vec<u8> {
    let mut o = vec![];
    header(&mut o, v, SERIAL_QUERY, session, 12);
    o.extend_from_slice(&serial.to_be_bytes());
    o
}

async fn start(cache: &Arc<Cache>) -> (SocketAddr, CancellationToken) {
    let stop = CancellationToken::new();
    let a = serve(cache.clone(), &["127.0.0.1:0".into()], 100, 0, stop.clone()).await.unwrap()[0];
    (a, stop)
}

const LIMITS: Limits = Limits { max_clients: 100, max_per_client: 0, handshake: HANDSHAKE, idle: IDLE, write_stall: WRITE_STALL, answer: ANSWER };

/// One session with its own limits: the router's end, and why the server ended it.
async fn session(cache: &Arc<Cache>, lim: Limits) -> (TcpStream, tokio::task::JoinHandle<String>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    let (stream, _) = l.accept().await.unwrap();
    (s, tokio::spawn(client(cache.clone(), stream, CancellationToken::new(), lim)))
}

async fn ended(h: tokio::task::JoinHandle<String>) -> String {
    tokio::time::timeout(Duration::from_secs(10), h).await.expect("the session ends").unwrap()
}

/// A full answer of 20 MB, more than the socket buffers of a connection hold.
fn big_cache() -> Arc<Cache> {
    let cache = Cache::new(Intervals { refresh: 3600, retry: 600, expire: 7200 });
    let vrps = (0..1_000_000u32).map(|i| Vrp { prefix: Prefix { net: (i as u128) << 8, len: 24, v6: false }, asn: 64500, max_len: 24 });
    cache.update(vrps.collect(), Aspas::new());
    cache
}

#[tokio::test]
async fn a_router_that_stops_reading_is_dropped() {
    let (mut s, h) = session(&big_cache(), Limits { write_stall: Duration::from_millis(300), ..LIMITS }).await;
    s.write_all(&reset_query(1)).await.unwrap();
    assert_eq!(ended(h).await, "client read nothing for 0.3 s");
    // What was written before is intact, and then the connection is closed.
    let mut got = vec![];
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut got)).await.expect("closed").unwrap();
    assert_eq!(got[..8], [1, CACHE_RESPONSE, got[2], got[3], 0, 0, 0, 8]);
    assert!(got.len() < 20_000_000);
}

#[tokio::test]
async fn a_slow_router_that_keeps_reading_gets_everything() {
    let stall = Duration::from_millis(500);
    let (mut s, h) = session(&big_cache(), Limits { write_stall: stall, ..LIMITS }).await;
    s.write_all(&reset_query(1)).await.unwrap();
    // 8 for the Cache Response, 20 for each prefix, 24 for End of Data.
    let mut got = vec![0u8; 8 + 20 * 1_000_000 + 24];
    let began = std::time::Instant::now();
    for chunk in got.chunks_mut(1 << 20) {
        s.read_exact(chunk).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(began.elapsed() > 2 * stall, "the transfer took longer than the stall timeout");
    assert_eq!(got[got.len() - 24..][..2], [1, END_OF_DATA]);
    // And the session is still open for the next query.
    s.write_all(&serial_query(1, u16::from_be_bytes([got[2], got[3]]), 0)).await.unwrap();
    assert!(matches!(answer(&mut s).await[..], [Got::Response(1, _), Got::End(1, _, 0, 24)]));
    assert!(!h.is_finished());
}

#[tokio::test]
async fn a_router_that_reads_a_trickle_is_dropped() {
    // Every write makes progress well within the stall timeout; the answer as a whole would take minutes.
    let lim = Limits { write_stall: Duration::from_secs(5), answer: Duration::from_millis(600), ..LIMITS };
    let (mut s, h) = session(&big_cache(), lim).await;
    s.write_all(&reset_query(1)).await.unwrap();
    let reader = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let mut got = 0;
        while let Ok(n @ 1..) = s.read(&mut buf).await {
            got += n;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        got
    });
    assert_eq!(ended(h).await, "client did not take an answer within 0.6 s");
    let got = tokio::time::timeout(Duration::from_secs(60), reader).await.expect("closed").unwrap();
    assert!(got < 20_000_000, "{got}");
}

#[tokio::test]
async fn one_client_gets_a_share_of_the_sessions() {
    let cache = Cache::new(Intervals { refresh: 3600, retry: 600, expire: 7200 });
    cache.update(vec![vrp("192.0.2.0/24", 64500, 24)], Aspas::new());
    let stop = CancellationToken::new();
    let lim = Limits { max_per_client: 2, ..LIMITS };
    let a = serve_limits(cache.clone(), &["127.0.0.1:0".into()], lim, stop.clone()).await.unwrap();
    let mut held = vec![];
    for _ in 0..2 {
        let mut s = TcpStream::connect(a[0]).await.unwrap();
        s.write_all(&reset_query(1)).await.unwrap();
        assert_eq!(answer(&mut s).await.len(), 3);
        held.push(s);
    }
    // The third from the same address is closed without an answer.
    let mut s = TcpStream::connect(a[0]).await.unwrap();
    let _ = s.write_all(&reset_query(1)).await;
    let mut got = vec![];
    let r = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await.expect("closed");
    assert!(r.is_err() || got.is_empty(), "{got:?}");
    // Another client is served: the limit is each client's own.
    let from = tokio::net::TcpSocket::new_v4().unwrap();
    from.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let mut other = from.connect(a[0]).await.unwrap();
    other.write_all(&reset_query(1)).await.unwrap();
    assert_eq!(answer(&mut other).await.len(), 3);
    // A place that comes free is given out again.
    held.pop();
    for attempt in 0.. {
        let mut s = TcpStream::connect(a[0]).await.unwrap();
        s.write_all(&reset_query(1)).await.unwrap();
        let mut h = [0u8; 8];
        if s.read_exact(&mut h).await.is_ok() {
            assert_eq!(h[1], CACHE_RESPONSE);
            break;
        }
        assert!(attempt < 100, "the place of a closed session is never given out again");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.cancel();
}

#[test]
fn clients_are_counted_by_address_or_ipv6_64() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let c = Arc::new(PerClient::default());
    let a = c.admit(ip("2001:db8::1"), 2).unwrap();
    let b = c.admit(ip("2001:db8::2"), 2).unwrap();
    assert!(c.admit(ip("2001:db8::3"), 2).is_none(), "same /64");
    let other = c.admit(ip("2001:db8:0:1::1"), 2).unwrap();
    let v4 = c.admit(ip("192.0.2.1"), 1).unwrap();
    assert!(c.admit(ip("::ffff:192.0.2.1"), 1).is_none(), "the same IPv4 client, IPv4-mapped");
    drop(a);
    let again = c.admit(ip("2001:db8::4"), 2).unwrap();
    drop((b, other, v4, again));
    assert!(c.0.lock().is_empty(), "nothing is kept for a client without sessions");
    // 0: no limit of its own.
    assert_eq!((0..100).filter_map(|_| c.admit(ip("192.0.2.1"), 0)).count(), 100);
}

#[tokio::test]
async fn silent_and_idle_sessions_are_dropped() {
    let cache = Cache::new(Intervals { refresh: 3600, retry: 600, expire: 7200 });
    let lim = Limits { handshake: Duration::from_millis(200), idle: Duration::from_millis(1500), ..LIMITS };
    // Nothing sent, and most of a header only.
    let (_s, h) = session(&cache, lim).await;
    assert_eq!(ended(h).await, "no first PDU within 0.2 s");
    let (mut s, h) = session(&cache, lim).await;
    s.write_all(&reset_query(1)[..7]).await.unwrap();
    assert_eq!(ended(h).await, "no first PDU within 0.2 s");
    // After a query the handshake limit no longer applies; the idle limit counts from each PDU.
    let (mut s, h) = session(&cache, lim).await;
    for _ in 0..3 {
        s.write_all(&reset_query(1)).await.unwrap();
        assert_eq!(answer(&mut s).await, [Got::Error(1, E_NO_DATA, "No data available".into())]);
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!h.is_finished());
    }
    assert_eq!(ended(h).await, "no PDU for 1.5 s");
    let mut rest = vec![];
    assert_eq!(s.read_to_end(&mut rest).await.unwrap(), 0, "closed without another PDU");
}

#[tokio::test]
async fn no_more_clients_than_the_limit() {
    let cache = Cache::new(Intervals { refresh: 3600, retry: 600, expire: 7200 });
    cache.update(vec![vrp("192.0.2.0/24", 64500, 24)], Aspas::new());
    let stop = CancellationToken::new();
    let a = serve_limits(cache.clone(), &["127.0.0.1:0".into()], Limits { max_clients: 2, ..LIMITS }, stop.clone()).await.unwrap()[0];
    let mut held = vec![];
    for _ in 0..2 {
        let mut s = TcpStream::connect(a).await.unwrap();
        s.write_all(&reset_query(1)).await.unwrap();
        assert_eq!(answer(&mut s).await.len(), 3);
        held.push(s);
    }
    // The third is closed without an answer.
    let mut s = TcpStream::connect(a).await.unwrap();
    let _ = s.write_all(&reset_query(1)).await;
    let mut got = vec![];
    let r = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await.expect("closed");
    assert!(r.is_err() || got.is_empty(), "{got:?}");
    // The two before it are not disturbed, and a place that comes free is given out again.
    held[0].write_all(&serial_query(1, cache.sessions[1], 0)).await.unwrap();
    assert_eq!(answer(&mut held[0]).await.len(), 2);
    held.pop();
    for attempt in 0.. {
        let mut s = TcpStream::connect(a).await.unwrap();
        s.write_all(&reset_query(1)).await.unwrap();
        let mut h = [0u8; 8];
        if s.read_exact(&mut h).await.is_ok() {
            assert_eq!(h[1], CACHE_RESPONSE);
            break;
        }
        assert!(attempt < 100, "the place of a closed session is never given out again");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.cancel();
}

fn aspas(list: &[(u32, &[u32])]) -> Aspas {
    list.iter().map(|(c, p)| (*c, p.to_vec())).collect()
}

#[tokio::test]
async fn no_data_then_full_reset_in_8210bis_order() {
    let cache = Cache::new(Intervals::default());
    let (addr, _stop) = start(&cache).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&reset_query(1)).await.unwrap();
    assert_eq!(answer(&mut s).await, [Got::Error(1, E_NO_DATA, "No data available".into())], "nothing loaded yet");

    // Seeded data is not served.
    cache.seed(vec![vrp("10.0.0.0/8", 1, 8)]);
    s.write_all(&reset_query(1)).await.unwrap();
    assert!(matches!(answer(&mut s).await[..], [Got::Error(1, E_NO_DATA, _)]));

    let ch = cache.update(
        vec![vrp("10.0.0.0/8", 1, 8), vrp("10.0.0.0/8", 1, 8), vrp("192.0.2.0/24", 0, 24), vrp("192.0.2.0/24", 64500, 24), vrp("2001:db8::/32", 2, 48)],
        aspas(&[(64500, &[1, 2])]),
    );
    assert_eq!((ch.added.len(), ch.removed.len()), (3, 0), "the seed counts as known");
    let s1 = cache.sessions[1];
    assert_eq!(next(&mut s).await, Got::Notify(1, s1, 0), "the version was agreed by the first query");
    s.write_all(&reset_query(1)).await.unwrap();
    assert_eq!(
        answer(&mut s).await,
        [
            Got::Response(1, s1),
            // Higher address first; at equal address the higher ASN first, so AS0 comes last.
            Got::Prefix(1, true, "192.0.2.0/24".into(), 24, 64500),
            Got::Prefix(1, true, "192.0.2.0/24".into(), 24, 0),
            Got::Prefix(1, true, "10.0.0.0/8".into(), 8, 1),
            Got::Prefix(1, true, "2001:db8::/32".into(), 48, 2),
            Got::End(1, s1, 0, 24),
        ],
        "version 1: no ASPA"
    );

    let mut s2 = TcpStream::connect(addr).await.unwrap();
    s2.write_all(&reset_query(2)).await.unwrap();
    let got = answer(&mut s2).await;
    assert_eq!(got[0], Got::Response(2, cache.sessions[2]));
    assert_eq!(got[got.len() - 2], Got::Aspa(true, 64500, vec![1, 2]), "ASPA after the prefixes (PDU type order)");
    assert_eq!(got[got.len() - 1], Got::End(2, cache.sessions[2], 0, 24));

    let mut s0 = TcpStream::connect(addr).await.unwrap();
    s0.write_all(&reset_query(0)).await.unwrap();
    let got = answer(&mut s0).await;
    assert_eq!(got.last().unwrap(), &Got::End(0, cache.sessions[0], 0, 12), "version 0 End of Data has no timers");
}

#[tokio::test]
async fn serial_queries_diffs_notify_and_cache_reset() {
    let cache = Cache::new(Intervals { refresh: 60, retry: 30, expire: 600 });
    let a = vrp("10.0.0.0/8", 1, 8);
    let b = vrp("11.0.0.0/8", 1, 8);
    let c = vrp("12.0.0.0/8", 1, 8);
    cache.update(vec![a, b], aspas(&[(10, &[1]), (20, &[2])]));
    let (addr, _stop) = start(&cache).await;
    let s2 = cache.sessions[2];
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&reset_query(2)).await.unwrap();
    answer(&mut s).await;

    // Serial 0 -> 1: b withdrawn, c announced; AS10 changed, AS20 gone, AS30 new.
    cache.update(vec![a, c], aspas(&[(10, &[1, 5]), (30, &[3])]));
    assert_eq!(next(&mut s).await, Got::Notify(2, s2, 1));
    s.write_all(&serial_query(2, s2, 0)).await.unwrap();
    assert_eq!(
        answer(&mut s).await,
        [
            Got::Response(2, s2),
            Got::Prefix(2, true, "12.0.0.0/8".into(), 8, 1),
            Got::Prefix(2, false, "11.0.0.0/8".into(), 8, 1),
            Got::Aspa(true, 10, vec![1, 5]),
            Got::Aspa(true, 30, vec![3]),
            Got::Aspa(false, 20, vec![]),
            Got::End(2, s2, 1, 24),
        ]
    );

    // 1 -> 2: c goes again and AS30 too. From serial 0 they cancel out; b stays withdrawn.
    cache.update(vec![a], aspas(&[(10, &[1, 5])]));
    assert_eq!(next(&mut s).await, Got::Notify(2, s2, 2));
    s.write_all(&serial_query(2, s2, 0)).await.unwrap();
    assert_eq!(
        answer(&mut s).await,
        [Got::Response(2, s2), Got::Prefix(2, false, "11.0.0.0/8".into(), 8, 1), Got::Aspa(true, 10, vec![1, 5]), Got::Aspa(false, 20, vec![]), Got::End(2, s2, 2, 24)]
    );
    // Up to date: an empty answer. Unchanged data adds no serial.
    cache.update(vec![a], aspas(&[(10, &[1, 5])]));
    s.write_all(&serial_query(2, s2, 2)).await.unwrap();
    assert_eq!(answer(&mut s).await, [Got::Response(2, s2), Got::End(2, s2, 2, 24)]);

    // Only the last three serials' changes are kept: from 2, 3 and 4 to 5.
    for n in 0..3u32 {
        cache.update(vec![a, vrp(&format!("20.{n}.0.0/16"), 1, 16)], Aspas::new());
        next(&mut s).await;
    }
    s.write_all(&serial_query(2, s2, 1)).await.unwrap();
    assert_eq!(answer(&mut s).await, [Got::Reset(2)]);
    s.write_all(&serial_query(2, s2, 2)).await.unwrap();
    assert_eq!(
        answer(&mut s).await,
        [Got::Response(2, s2), Got::Prefix(2, true, "20.2.0.0/16".into(), 16, 1), Got::Aspa(false, 10, vec![]), Got::End(2, s2, 5, 24)]
    );
    s.write_all(&serial_query(2, s2, 99)).await.unwrap();
    assert_eq!(answer(&mut s).await, [Got::Reset(2)], "a future serial");

    // Another session's serial: Corrupt Data, then the cache closes the connection.
    s.write_all(&serial_query(2, s2.wrapping_add(1), 5)).await.unwrap();
    assert!(matches!(&answer(&mut s).await[..], [Got::Error(2, E_CORRUPT_DATA, t)] if t.contains("Session ID")));
    let mut buf = [0u8; 1];
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap().unwrap(), 0);
}

#[tokio::test]
async fn version_negotiation_and_bad_pdus() {
    let cache = Cache::new(Intervals::default());
    cache.update(vec![vrp("10.0.0.0/8", 1, 8)], Aspas::new());
    let (addr, _stop) = start(&cache).await;

    // A version above 2: error in version 2, then closed.
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&reset_query(3)).await.unwrap();
    assert!(matches!(answer(&mut s).await[..], [Got::Error(2, E_UNSUPPORTED_VERSION, _)]));

    // A version change mid-session.
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&reset_query(1)).await.unwrap();
    answer(&mut s).await;
    s.write_all(&reset_query(0)).await.unwrap();
    assert!(matches!(answer(&mut s).await[..], [Got::Error(1, E_UNEXPECTED_VERSION, _)]));

    // A cache-to-router PDU sent to the cache, and a query of the wrong length.
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut o = vec![];
    header(&mut o, 1, CACHE_RESET, 0, 8);
    s.write_all(&o).await.unwrap();
    assert!(matches!(answer(&mut s).await[..], [Got::Error(1, E_UNSUPPORTED_PDU, _)]));
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut o = vec![];
    header(&mut o, 1, RESET_QUERY, 0, 12);
    o.extend_from_slice(&[0; 4]);
    s.write_all(&o).await.unwrap();
    assert!(matches!(answer(&mut s).await[..], [Got::Error(1, E_CORRUPT_DATA, _)]));

    // An error report from the router is not answered; the session ends.
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&error_report(7, 1, &[], "x")).await.unwrap();
    let mut buf = [0u8; 1];
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap().unwrap(), 0);

    // No Serial Notify before a version is agreed.
    let mut s = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    cache.update(vec![vrp("10.0.0.0/8", 1, 8), vrp("11.0.0.0/8", 1, 8)], Aspas::new());
    assert!(tokio::time::timeout(Duration::from_millis(300), s.read(&mut buf)).await.is_err(), "silent");
}

#[test]
fn sorted_diff_and_withdraw_order() {
    let mut old = vec![vrp("10.0.0.0/8", 1, 8), vrp("10.0.0.0/8", 2, 8), vrp("2001:db8::/32", 1, 32)];
    let mut new = vec![vrp("10.0.0.0/8", 2, 8), vrp("11.0.0.0/8", 1, 8)];
    old.sort_unstable_by(announce_order);
    new.sort_unstable_by(announce_order);
    let (added, removed) = sorted_diff(&old, &new);
    assert_eq!(added, [vrp("11.0.0.0/8", 1, 8)]);
    assert_eq!(removed.len(), 2);
    let mut w = vec![vrp("10.0.0.0/8", 2, 9), vrp("10.0.0.0/8", 0, 8), vrp("9.0.0.0/8", 5, 8)];
    w.sort_unstable_by(withdraw_order);
    assert_eq!(w, [vrp("9.0.0.0/8", 5, 8), vrp("10.0.0.0/8", 0, 8), vrp("10.0.0.0/8", 2, 9)], "AS0 withdrawals first");
}

// ---------- StayRTR as the oracle ----------

struct Lcg(u64);
impl Lcg {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

/// A VRP from small pools, so that successive sets overlap and several VRPs share a prefix.
fn random_vrp(rng: &mut Lcg) -> Vrp {
    let asn = [0, 1, 64500, 4200000000][rng.below(4) as usize];
    if rng.below(3) == 0 {
        let len = 32 + 16 * rng.below(2) as u8;
        vrp(&format!("2001:db8:{:x}::/{len}", if len == 32 { 0 } else { rng.below(6) }), asn, len + rng.below(3) as u8 * 8)
    } else {
        let len = 16 + 8 * rng.below(2) as u8;
        vrp(&format!("10.{}.{}.0/{len}", rng.below(3), if len == 16 { 0 } else { rng.below(4) }), asn, len + rng.below(3) as u8 * 4)
    }
}

/// A running StayRTR serving `file`, reloaded on SIGHUP only.
struct StayRtr {
    child: std::process::Child,
    addr: String,
    file: std::path::PathBuf,
    writes: u32,
    _dir: tempfile::TempDir,
}

impl Drop for StayRtr {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl StayRtr {
    fn start() -> Self {
        let port = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rpki.json");
        std::fs::write(&file, r#"{"roas": []}"#).unwrap();
        let addr = format!("127.0.0.1:{}", port());
        let child = std::process::Command::new("stayrtr")
            .args(["-bind", &addr, "-metrics.addr", &format!("127.0.0.1:{}", port()), "-cache"])
            .arg(&file)
            .args(["-checktime=false", "-refresh", "86400", "-disable.bgpsec", "-loglevel", "error"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        StayRtr { child, addr, file, writes: 0, _dir: dir }
    }

    async fn connect(&self) -> TcpStream {
        for _ in 0..100 {
            if let Ok(s) = TcpStream::connect(&self.addr).await {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("StayRTR did not start listening");
    }

    /// Replace the export and have it read. The caller waits for the Serial Notify.
    fn load(&mut self, vrps: &[Vrp]) {
        self.writes += 1;
        let roas: Vec<String> = vrps.iter().map(|v| format!(r#"{{"prefix": "{}", "maxLength": {}, "asn": "AS{}", "ta": "x"}}"#, v.prefix, v.max_len, v.asn)).collect();
        // The counter keeps the file's hash new even when the VRPs are the same.
        std::fs::write(&self.file, format!(r#"{{"metadata": {{"counts": {}}}, "roas": [{}]}}"#, self.writes, roas.join(","))).unwrap();
        assert!(std::process::Command::new("kill").arg("-HUP").arg(self.child.id().to_string()).status().unwrap().success());
    }
}

/// One answer as PDUs, session IDs zeroed (each cache picks its own) and errors reduced. Both caches order a response
/// by 8210bis section 11, but by different drafts of it and StayRTR not always the same way twice, so
/// the payload PDUs between the first and the last are compared as a set.
async fn raw_answer(s: &mut TcpStream) -> Vec<Vec<u8>> {
    let mut out = vec![];
    loop {
        let Ok(p) = tokio::time::timeout(Duration::from_secs(5), read_pdu(s)).await.expect("PDU in time") else {
            // Closed: only StayRTR does that without an answer (see the session ID check).
            return out;
        };
        let mut raw = p.raw;
        if matches!(p.kind, CACHE_RESPONSE | END_OF_DATA) {
            raw[2..4].fill(0);
        }
        if p.kind == ERROR_REPORT {
            // Version, code and text. Two things differ on purpose: StayRTR ends the text with a NUL
            // and never includes the PDU the error is about; we follow RFC 8210 section 5.11.
            let enc = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
            let text = raw[16 + enc..].strip_suffix(&[0]).unwrap_or(&raw[16 + enc..]).to_vec();
            raw.truncate(4);
            raw.extend(text);
        }
        out.push(raw);
        if matches!(p.kind, END_OF_DATA | CACHE_RESET | ERROR_REPORT) {
            let n = out.len();
            if n > 2 {
                out[1..n - 1].sort();
            }
            return out;
        }
    }
}

async fn notify(s: &mut TcpStream) -> (u8, u8, u32, usize) {
    let p = tokio::time::timeout(Duration::from_secs(5), read_pdu(s)).await.expect("Serial Notify in time").expect("PDU");
    (p.version, p.kind, u32::from_be_bytes([p.raw[8], p.raw[9], p.raw[10], p.raw[11]]), p.raw.len())
}

async fn ask(addr: &str, query: &[u8]) -> Vec<Vec<u8>> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(query).await.unwrap();
    raw_answer(&mut s).await
}

async fn session_of(addr: &str, v: u8) -> u16 {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&reset_query(v)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), read_pdu(&mut s)).await.unwrap().unwrap().field
}

/// Against the real StayRTR, when installed: the same VRP sets loaded into both, then every query a
/// router can send, in versions 0 and 1 (StayRTR 0.6.4 has no version 2).
#[tokio::test]
async fn same_answers_as_stayrtr() {
    if std::process::Command::new("stayrtr").arg("-version").output().is_err() {
        eprintln!("stayrtr not installed: skipping the comparison with it");
        return;
    }
    let mut theirs = StayRtr::start();
    let cache = Cache::new(Intervals::default());
    let (addr, _stop) = start(&cache).await;
    let ours = addr.to_string();
    theirs.connect().await;

    for v in [0, 1] {
        assert_eq!(ask(&ours, &reset_query(v)).await, ask(&theirs.addr, &reset_query(v)).await, "no data yet, version {v}");
    }
    // A session on each that hears the notifications.
    let mut watch_theirs = theirs.connect().await;
    let mut watch_ours = TcpStream::connect(addr).await.unwrap();
    for w in [&mut watch_theirs, &mut watch_ours] {
        w.write_all(&reset_query(1)).await.unwrap();
        raw_answer(w).await;
    }

    let mut rng = Lcg(8210);
    let mut set: Vec<Vrp> = (0..40).map(|_| random_vrp(&mut rng)).collect();
    let mut sessions = None;
    for round in 0..8u32 {
        if round > 0 {
            // Some go, some come (back).
            set.retain(|_| rng.below(4) > 0);
            set.extend((0..rng.below(12)).map(|_| random_vrp(&mut rng)));
        }
        theirs.load(&set);
        cache.update(set.clone(), Aspas::new());
        // Also for the first data, which moves no serial.
        let (o, t) = (notify(&mut watch_ours).await, notify(&mut watch_theirs).await);
        assert_eq!(o, t, "Serial Notify, round {round}");
        let (so, st) = match sessions {
            Some(s) => s,
            None => {
                let mut s = ([0; 2], [0; 2]);
                for v in [0, 1] {
                    s.0[v] = session_of(&ours, v as u8).await;
                    s.1[v] = session_of(&theirs.addr, v as u8).await;
                }
                *sessions.insert(s)
            }
        };
        for v in [0u8, 1] {
            let what = format!("round {round}, version {v}");
            assert_eq!(ask(&ours, &reset_query(v)).await, ask(&theirs.addr, &reset_query(v)).await, "Reset Query, {what}");
            // The serial before, the current one, one yet to come and one too old to have its changes kept.
            // Not those in between: StayRTR 0.6.4 leaves a gap in its list of kept changes
            // (`AddSDsDiff` appends to a slice it has already sized), and answers a router two serials
            // behind with no changes at all.
            for serial in (round.saturating_sub(1)..=round + 1).chain((round > KEEP_DIFFS as u32).then_some(0)) {
                let (o, t) = (so[v as usize], st[v as usize]);
                assert_eq!(ask(&ours, &serial_query(v, o, serial)).await, ask(&theirs.addr, &serial_query(v, t, serial)).await, "Serial Query from {serial}, {what}");
            }
            let (o, t) = (so[v as usize].wrapping_add(1), st[v as usize].wrapping_add(1));
            // StayRTR queues the error and closes at once, which sometimes wins: then nothing arrives.
            let (o, t) = (ask(&ours, &serial_query(v, o, round)).await, ask(&theirs.addr, &serial_query(v, t, round)).await);
            assert!(o.len() == 1 && (t.is_empty() || t == o), "another session's serial, {what}: {o:?} and {t:?}");
        }
    }
}
