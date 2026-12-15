//! BIRD as the test oracle: the same seeded table goes from the test speaker to our receiver and to a BIRD
//! started in a temporary directory; every prefix's AS path in our RIB must equal BIRD's `BGP.as_path`,
//! except the blackhole routes, which BIRD keeps and we drop.
//!
//! The table goes over two sessions each: a 4-byte one, and a 2-byte one (no 4-byte AS capability, RFC
//! 6793's OLD speaker) where each 4-byte AS is AS_TRANS in AS_PATH and the real path comes in AS4_PATH, so the
//! AS4_PATH merge is compared with BIRD's.
//!
//! `real_table_matches_bird` (ignored) compares a real table instead: a collector's `birdc show route all`
//! and this node's RIB dump (`/api/bgp/rib`); see docs/OPERATIONS.md.
#[path = "common/speaker.rs"]
mod speaker;

use irrd_bgp::rib::BLACKHOLE;
use irrd_bgp::wire::{AsPath, Segment};
use irrd_bgp::{serve, BgpView, Config, Neighbor};
use irrd_core::Prefix;
use speaker::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const PEER_AS: u32 = 64500;
const LOCAL_AS: u32 = 65000;
const ROUTES: usize = 20_000;
const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LO2: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const LO3: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
const LO4: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4));
const AS_TRANS: u32 = 23456;

/// splitmix64: a seeded generator, so every run sends the same table.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// An AS number other than 0, AS_TRANS and the receiver's own; 2-byte about half the time.
    fn asn(&mut self) -> u32 {
        loop {
            let a = if self.below(2) == 0 { self.below(65_536) as u32 } else { self.next() as u32 };
            if a != 0 && a != 23456 && a != LOCAL_AS && a != u32::MAX {
                return a;
            }
        }
    }
}

/// One set of path attributes and the prefixes announced with it.
struct Group {
    path: AsPath,
    communities: Vec<u32>,
    prefixes: Vec<Prefix>,
}

/// 64500:666, configured as a further blackhole community (`Config::blackhole_communities`).
const BLACKHOLE_CONFIGURED: u32 = (64500 << 16) | 666;

fn blackhole(g: &Group) -> bool {
    g.communities.iter().any(|&c| c == BLACKHOLE || c == BLACKHOLE_CONFIGURED)
}

/// A seeded table: `ROUTES` distinct prefixes (about 70% IPv4) over 1,500 attribute sets with paths of 1 to
/// 12 ASes (prepends, AS_SETs, 4-byte ASes) and 0 to 4 communities; a few sets carry a blackhole community.
fn table() -> Vec<Group> {
    let mut rng = Rng(0x5eed_b16d);
    let mut groups: Vec<Group> = (0..1500)
        .map(|i| {
            let mut segs = vec![];
            let mut seq = vec![PEER_AS];
            for _ in 0..rng.below(8) {
                let a = rng.asn();
                for _ in 0..1 + (rng.below(6) / 5) * rng.below(4) {
                    seq.push(a);
                }
            }
            segs.push(Segment::Seq(seq));
            match rng.below(20) {
                // An aggregate's AS_SET at the end, or in the middle.
                0 => segs.push(Segment::Set((0..1 + rng.below(4)).map(|_| rng.asn()).collect())),
                1 => {
                    segs.push(Segment::Set((0..1 + rng.below(3)).map(|_| rng.asn()).collect()));
                    segs.push(Segment::Seq(vec![rng.asn()]));
                }
                _ => {}
            }
            let mut communities: Vec<u32> = (0..rng.below(5)).map(|_| ((rng.asn() & 0xffff).max(1) << 16) | rng.below(1000) as u32).collect();
            if i % 300 == 7 {
                communities.push(if i % 600 == 7 { BLACKHOLE } else { BLACKHOLE_CONFIGURED });
            }
            Group { path: AsPath(segs), communities, prefixes: vec![] }
        })
        .collect();
    let mut seen = HashSet::new();
    while seen.len() < ROUTES {
        let p = if rng.below(10) < 7 {
            let len = 8 + rng.below(17) as u8;
            // 1.0.0.0 to 223.255.255.255, unicast space, but not 127/8: BIRD ignores loopback routes as bogus
            // (its own address check; OpenBGPD, which this receiver ports, has none by default).
            let first = [1 + rng.below(126), 128 + rng.below(96)][rng.below(2) as usize] as u32;
            let addr = Ipv4Addr::from(first << 24 | (rng.next() as u32 & 0x00ff_ffff));
            Prefix::new(IpAddr::V4(addr), 32).unwrap().truncate(len)
        } else {
            let len = 16 + rng.below(33) as u8;
            // 2000::/3, global unicast.
            let random = (u128::from(rng.next()) << 64) | u128::from(rng.next());
            let addr = Ipv6Addr::from((1u128 << 125) | (random >> 3));
            Prefix::new(IpAddr::V6(addr), 128).unwrap().truncate(len)
        };
        if seen.insert(p) {
            let g = rng.below(groups.len() as u64) as usize;
            groups[g].prefixes.push(p);
        }
    }
    groups
}

/// What a 2-byte session carries for group `i`: AS4_PATH, or none when every AS fits in 2 bytes. As RFC 6793
/// section 4.2.2 has it, OLD speakers on the way prepended 2-byte ASes that AS4_PATH lacks: the first 1 to
/// all of the path's leading 2-byte ASes are only in AS_PATH. Every 11th such group sends an AS4_PATH longer
/// than AS_PATH instead, which RFC 6793 says to ignore (the path keeps its AS_TRANS).
fn as4_path(path: &AsPath, i: usize) -> Option<AsPath> {
    let ases = |s: &Segment| match s {
        Segment::Seq(a) | Segment::Set(a) => a.clone(),
    };
    if path.0.iter().flat_map(ases).all(|a| a <= 0xffff) {
        return None;
    }
    if i.is_multiple_of(11) {
        let mut longer = path.0.clone();
        if let Some(Segment::Seq(first)) = longer.first_mut() {
            first.insert(0, 4_200_000_001);
        }
        return Some(AsPath(longer));
    }
    let Segment::Seq(first) = &path.0[0] else { unreachable!("the table's paths start with PEER_AS") };
    let leading = first.iter().take_while(|&&a| a <= 0xffff).count();
    let k = 1 + i % leading;
    let mut as4 = path.0.clone();
    if k == first.len() {
        as4.remove(0);
    } else {
        as4[0] = Segment::Seq(first[k..].to_vec());
    }
    Some(AsPath(as4))
}

/// The path as BIRD prints `BGP.as_path`: ASes separated by spaces, an AS_SET in braces.
fn bird_text(p: &AsPath) -> String {
    p.0.iter()
        .map(|s| match s {
            Segment::Seq(a) => a.iter().map(u32::to_string).collect::<Vec<_>>().join(" "),
            Segment::Set(a) => format!("{{{}}}", a.iter().map(u32::to_string).collect::<Vec<_>>().join(" ")),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn on_path(bin: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(bin)).find(|p| p.is_file())
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// BIRD as a child process: killed when dropped.
struct Bird(Child);

impl Drop for Bird {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn birdc(birdc: &Path, sock: &Path, cmd: &str) -> Option<String> {
    let out = Command::new(birdc).arg("-s").arg(sock).args(cmd.split(' ')).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Routes in a table, from `show route count table <t>`: "N of M routes for K networks in table t".
fn bird_count(c: &Path, sock: &Path, table: &str) -> Option<usize> {
    let out = birdc(c, sock, &format!("show route count table {table}"))?;
    out.lines().find_map(|l| l.split_whitespace().next()?.parse().ok().filter(|_| l.contains(" routes for ")))
}

/// `show route all` parsed to prefix -> `BGP.as_path`.
fn bird_paths(c: &Path, sock: &Path, table: &str) -> HashMap<Prefix, String> {
    let out = birdc(c, sock, &format!("show route all table {table}")).expect("birdc show route all");
    let (paths, extra) = parse_bird_routes(&out);
    assert_eq!(extra, 0, "one route per net in table {table}");
    paths
}

/// `birdc show route all` output parsed to prefix -> `BGP.as_path` of the net's first route (BIRD lists the
/// best first), with the number of further routes skipped. A route without `BGP.as_path` (not from BGP) is
/// not listed.
fn parse_bird_routes(out: &str) -> (HashMap<Prefix, String>, usize) {
    let mut paths = HashMap::new();
    let mut extra = 0;
    let mut net: Option<Prefix> = None;
    for line in out.lines() {
        if line.starts_with(|c: char| c.is_ascii_hexdigit()) {
            if let Some(p) = line.split_whitespace().next().and_then(Prefix::parse) {
                net = Some(p);
                continue;
            }
        }
        if let Some(path) = line.trim_start().strip_prefix("BGP.as_path:") {
            let p = net.expect("an as_path follows a net line");
            match paths.entry(p) {
                std::collections::hash_map::Entry::Occupied(_) => extra += 1,
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(path.trim().to_string());
                }
            }
        }
    }
    (paths, extra)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rib_matches_bird() {
    let (Some(bird), Some(birdc_bin)) = (on_path("bird"), on_path("birdc")) else {
        eprintln!("bird not installed: skipping the comparison with it (CI installs bird2)");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (sock, conf) = (dir.path().join("bird.ctl"), dir.path().join("bird.conf"));
    let (p4, p6, q4, q6) = (free_port(), free_port(), free_port(), free_port());
    // One passive eBGP protocol per family, each on its own port and with its own neighbour address (BIRD
    // leaves a second protocol for the same neighbour idle); no kernel or device protocol. Multihop and
    // `gateway recursive` keep the routes whatever their next hop resolves to.
    // BIRD 2.16 and later withdraw routes with an AS_SET (RFC 9774) unless `allow as sets`; earlier
    // versions (bookworm's 2.0.12) keep them and don't know the option.
    // The 2-byte sessions' routes go to tables of their own (as2v4, as2v6), so each table has one route per net.
    let protocol = |name: &str, port: u16, neighbor: IpAddr, family: &str, table: &str, sets: &str| {
        format!(
            "protocol bgp {name} {{\n  local 127.0.0.1 port {port} as {LOCAL_AS};\n  neighbor {neighbor} as {PEER_AS};\n  passive;\n  multihop;\n{sets}  {family} {{ table {table}; import all; export none; gateway recursive; }};\n}}\n"
        )
    };
    let text = |sets: &str| {
        format!(
            "router id 192.0.2.254;\nlog \"{}\" all;\nipv4 table as2v4;\nipv6 table as2v6;\n{}{}{}{}",
            dir.path().join("bird.log").display(),
            protocol("v4", p4, LO, "ipv4", "master4", sets),
            protocol("v6", p6, LO2, "ipv6", "master6", sets),
            protocol("v4_2byte", q4, LO3, "ipv4", "as2v4", sets),
            protocol("v6_2byte", q6, LO4, "ipv6", "as2v6", sets)
        )
    };
    std::fs::write(&conf, text("  allow as sets;\n")).unwrap();
    if !Command::new(&bird).arg("-p").arg("-c").arg(&conf).status().is_ok_and(|s| s.success()) {
        std::fs::write(&conf, text("")).unwrap();
    }
    let child = Command::new(&bird)
        .arg("-f")
        .arg("-c")
        .arg(&conf)
        .arg("-s")
        .arg(&sock)
        .arg("-P")
        .arg(dir.path().join("bird.pid"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting bird");
    let _bird = Bird(child);
    let started = Instant::now();
    // Up, and both protocols waiting for their neighbour.
    while birdc(&birdc_bin, &sock, "show protocols").is_none_or(|out| out.matches(" Passive").count() < 4) {
        assert!(started.elapsed() < Duration::from_secs(10), "bird did not start; log: {:?}", std::fs::read_to_string(dir.path().join("bird.log")));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let view = BgpView::new();
    let cancel = CancellationToken::new();
    let cfg = Config {
        listen: vec!["127.0.0.1:0".into()],
        local_as: LOCAL_AS,
        router_id: "192.0.2.1".parse().unwrap(),
        blackhole_communities: vec![BLACKHOLE_CONFIGURED],
        neighbors: vec![
            Neighbor { name: "oracle".into(), address: LO, remote_as: PEER_AS },
            Neighbor { name: "oracle-2byte".into(), address: LO2, remote_as: PEER_AS },
        ],
        ..Config::default()
    };
    let ours = serve(cfg, view.clone(), cancel.clone()).unwrap()[0];
    let mut to_us = Speaker::establish(ours, Some(LO), PEER_AS, 240, &[V4, V6]).await;
    let mut to_bird4 = Speaker::establish(SocketAddr::new(LO, p4), Some(LO), PEER_AS, 240, &[V4]).await;
    let mut to_bird6 = Speaker::establish(SocketAddr::new(LO, p6), Some(LO2), PEER_AS, 240, &[V6]).await;
    let open2 = |families: &[(u16, u8)]| open_2byte(PEER_AS as u16, 240, 0x0a00_0001, families);
    let mut to_us2 = Speaker::establish_with(ours, Some(LO2), &open2(&[V4, V6])).await;
    let mut to_bird2_4 = Speaker::establish_with(SocketAddr::new(LO, q4), Some(LO3), &open2(&[V4])).await;
    let mut to_bird2_6 = Speaker::establish_with(SocketAddr::new(LO, q6), Some(LO4), &open2(&[V6])).await;

    let groups = table();
    let (mut v4, mut v6, mut black, mut with_as4) = (0, 0, 0, 0);
    for (i, g) in groups.iter().enumerate() {
        let as4 = as4_path(&g.path, i);
        for (fam, prefixes) in [(false, g.prefixes.iter().filter(|p| !p.v6).copied().collect::<Vec<_>>()), (true, g.prefixes.iter().filter(|p| p.v6).copied().collect())] {
            if prefixes.is_empty() {
                continue;
            }
            let bird = if fam { &mut to_bird6 } else { &mut to_bird4 };
            for m in announce_all(&prefixes, &g.path, &g.communities) {
                to_us.send(&m).await.unwrap();
                bird.send(&m).await.unwrap();
            }
            let bird2 = if fam { &mut to_bird2_6 } else { &mut to_bird2_4 };
            for m in announce_all_2byte(&prefixes, &g.path, as4.as_ref(), &g.communities) {
                to_us2.send(&m).await.unwrap();
                bird2.send(&m).await.unwrap();
            }
            if as4.is_some() {
                with_as4 += prefixes.len();
            }
            if fam { v6 += prefixes.len() } else { v4 += prefixes.len() }
            if blackhole(g) {
                black += prefixes.len();
            }
        }
    }
    assert_eq!(v4 + v6, ROUTES);
    assert!(black > 0, "the table has blackhole routes");
    assert!(with_as4 > ROUTES / 4, "the 2-byte session carries AS4_PATH: {with_as4} routes");

    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let bird_done = [("master4", v4), ("master6", v6), ("as2v4", v4), ("as2v6", v6)].iter().all(|&(t, n)| bird_count(&birdc_bin, &sock, t) == Some(n));
        let ours_done = ["oracle", "oracle-2byte"].iter().all(|n| view.sessions().iter().find(|s| s.name == *n).is_some_and(|s| s.prefixes == ROUTES - black));
        if bird_done && ours_done {
            break;
        }
        if Instant::now() > end {
            let mut theirs = bird_paths(&birdc_bin, &sock, "master4");
            theirs.extend(bird_paths(&birdc_bin, &sock, "master6"));
            let missing: Vec<String> = groups
                .iter()
                .flat_map(|g| g.prefixes.iter().map(move |p| (p, g)))
                .filter(|(p, _)| !theirs.contains_key(p))
                .take(10)
                .map(|(p, g)| format!("{p} {} {:?}", bird_text(&g.path), g.communities))
                .collect();
            let log = std::fs::read_to_string(dir.path().join("bird.log")).unwrap_or_default();
            let log: Vec<&str> = log.lines().filter(|l| !l.contains("<TRACE>")).take(20).collect();
            eprintln!("bird log:\n{}", log.join("\n"));
            panic!(
                "tables incomplete: bird {:?}/{:?} of {v4}/{v6} (missing e.g. {missing:?}), ours {:?} of {}",
                bird_count(&birdc_bin, &sock, "master4"),
                bird_count(&birdc_bin, &sock, "master6"),
                view.sessions(),
                ROUTES - black
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    for (session, tables) in [("oracle", ["master4", "master6"]), ("oracle-2byte", ["as2v4", "as2v6"])] {
        let mut theirs = bird_paths(&birdc_bin, &sock, tables[0]);
        theirs.extend(bird_paths(&birdc_bin, &sock, tables[1]));
        assert_eq!(theirs.len(), ROUTES, "BIRD has every route of {session}");
        let (mut equal, mut dropped, mut trans, mut wide) = (0, 0, 0, 0);
        let mut mismatches = BTreeMap::new();
        for g in &groups {
            for p in &g.prefixes {
                let routes: Vec<_> = view.exact(p).into_iter().filter(|r| r.session == session).collect();
                let bird_path = theirs.get(p).unwrap_or_else(|| panic!("BIRD lacks {p} of {session}"));
                if blackhole(g) {
                    // BIRD keeps it, we drop it: exactly the blackhole routes differ.
                    assert!(routes.is_empty(), "blackhole route {p} stored from {session}");
                    dropped += 1;
                    continue;
                }
                assert_eq!(routes.len(), 1, "{p} from {session}");
                let ours = bird_text(&routes[0].path);
                if &ours == bird_path {
                    equal += 1;
                    let ases = || routes[0].path.0.iter().flat_map(|s| match s {
                        Segment::Seq(a) | Segment::Set(a) => a.clone(),
                    });
                    trans += usize::from(ases().any(|a| a == AS_TRANS));
                    wide += usize::from(ases().any(|a| a > 0xffff));
                } else {
                    mismatches.insert(p.to_string(), (ours, bird_path.clone()));
                }
            }
        }
        assert!(mismatches.is_empty(), "{session}: {} of {ROUTES} differ (ours, BIRD), e.g. {:?}", mismatches.len(), mismatches.iter().take(5).collect::<Vec<_>>());
        assert_eq!((equal, dropped), (ROUTES - black, black), "{session}");
        if session == "oracle-2byte" {
            // The merge was exercised both ways: 4-byte ASes from AS4_PATH, and AS_TRANS kept where it was ignored.
            assert!(wide > 1000 && trans > 100, "{session}: {wide} paths with 4-byte ASes, {trans} with AS_TRANS");
        }
        eprintln!(
            "BIRD oracle, {session}: {equal} routes equal ({v4} IPv4 and {v6} IPv6 in all; {wide} with 4-byte ASes, {trans} with AS_TRANS), {dropped} blackhole routes kept by BIRD and dropped here"
        );
    }
    to_us.send(&keepalive()).await.unwrap();
    to_us2.send(&keepalive()).await.unwrap();
    cancel.cancel();
}

/// The comparison on real data: a collector's table as BIRD holds it against this node's RIB for the same
/// session, prefix by prefix. Ignored: it reads two files an operator takes on a node (docs/OPERATIONS.md,
/// "Comparing a session with the collector"):
///
/// - `BGP_ORACLE_BIRD`: `birdc show route all export <protocol>` on the collector, for the protocol of its
///   session to this node (both tables), as text;
/// - `BGP_ORACLE_RIB`: `GET /api/bgp/rib?session=<name>` from this node at the same time: `<prefix>\t<path>`.
///
/// Reports the prefixes only BIRD has, only we have, and whose paths differ, with examples. Taken at slightly
/// different times, a busy table differs by a few routes of churn: `BGP_ORACLE_MAX_DIFFERENCES` (default 0)
/// is how many differences pass.
#[test]
#[ignore = "needs a collector's birdc dump and this node's RIB dump; see docs/OPERATIONS.md"]
fn real_table_matches_bird() {
    let file = |var: &str| {
        let path = std::env::var(var).unwrap_or_else(|_| panic!("set {var}"));
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{var}={path}: {e}"))
    };
    let (theirs, extra) = parse_bird_routes(&file("BGP_ORACLE_BIRD"));
    let mut ours = HashMap::new();
    for (n, line) in file("BGP_ORACLE_RIB").lines().enumerate() {
        let (p, path) = line.split_once('\t').unwrap_or_else(|| panic!("RIB dump line {}: no tab: {line:?}", n + 1));
        let p = Prefix::parse(p).unwrap_or_else(|| panic!("RIB dump line {}: not a prefix: {line:?}", n + 1));
        assert!(ours.insert(p, path.to_string()).is_none(), "RIB dump line {}: {p} twice", n + 1);
    }
    let max: usize = std::env::var("BGP_ORACLE_MAX_DIFFERENCES").map_or(0, |v| v.parse().expect("BGP_ORACLE_MAX_DIFFERENCES is a number"));
    let mut only_bird: Vec<&Prefix> = theirs.keys().filter(|p| !ours.contains_key(p)).collect();
    let mut only_ours: Vec<&Prefix> = ours.keys().filter(|p| !theirs.contains_key(p)).collect();
    let mut differ: Vec<(&Prefix, &String, &String)> = ours.iter().filter_map(|(p, o)| theirs.get(p).filter(|t| *t != o).map(|t| (p, o, t))).collect();
    only_bird.sort();
    only_ours.sort();
    differ.sort();
    let equal = ours.len() - only_ours.len() - differ.len();
    eprintln!("BIRD {} routes ({extra} further routes per net skipped: use `show route all export <protocol>`), ours {}", theirs.len(), ours.len());
    eprintln!("equal {equal}; only in BIRD {}; only ours {}; path differs {}", only_bird.len(), only_ours.len(), differ.len());
    for p in only_bird.iter().take(20) {
        eprintln!("  only in BIRD: {p} {}", theirs[*p]);
    }
    for p in only_ours.iter().take(20) {
        eprintln!("  only ours:    {p} {}", ours[*p]);
    }
    for (p, o, t) in differ.iter().take(20) {
        eprintln!("  differs:      {p}\n    ours: {o}\n    BIRD: {t}");
    }
    assert!(!theirs.is_empty() && !ours.is_empty(), "both dumps have routes");
    let differences = only_bird.len() + only_ours.len() + differ.len();
    assert!(differences <= max, "{differences} differences (BGP_ORACLE_MAX_DIFFERENCES={max})");
}
