//! End-to-end tests against the real binary: real sockets, a scripted upstream, and SIGKILL.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// An NRTMv3 upstream with an endless journal: serial N adds as-set AS-S<N>. Serves a slow stream, so that a kill lands mid-stream.
fn upstream(newest: Arc<AtomicU64>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let newest = newest.clone();
            std::thread::spawn(move || {
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut q = String::new();
                if r.read_line(&mut q).is_err() {
                    return;
                }
                let mut c = c;
                let top = newest.load(SeqCst);
                if q.starts_with("-q") {
                    let _ = writeln!(c, "T:3:X:1-{top}");
                    return;
                }
                let start: u64 = q.trim().rsplit(':').next().unwrap().split('-').next().unwrap().parse().unwrap();
                if start > top {
                    let _ = write!(c, "% Warning: there are no newer updates available\n\n");
                    return;
                }
                let _ = write!(c, "%START Version: 3 T {start}-{top}\n\n");
                for s in start..=top {
                    if write!(c, "ADD {s}\n\nas-set: AS-S{s}\nmembers: AS{s}\nsource: T\n\n").is_err() {
                        return;
                    }
                }
                let _ = writeln!(c, "%END T");
            });
        }
    });
    port
}

struct Daemon {
    child: Child,
    whois: u16,
    http: u16,
    config: std::path::PathBuf,
}

impl Daemon {
    fn start(dir: &std::path::Path, extra: &str) -> Daemon {
        let (whois, http) = (free_port(), free_port());
        let config = dir.join("config.toml");
        std::fs::write(&config, format!(
            "[server]\nwhois_listen = \"127.0.0.1:{whois}\"\nhttp_listen = \"127.0.0.1:{http}\"\n\
             [storage]\npath = \"{}\"\nblock_cache_mb = 16\nwrite_buffer_mb = 8\n\
             [performance]\nnrtm_group_size = 50\n\
             [mirroring]\npoll_interval_seconds = 1\nretry_interval_seconds = 1\nmax_backoff_seconds = 1\n{extra}",
            dir.join("db").display()
        )).unwrap();
        Self::run(config, whois, http)
    }

    fn run(config: std::path::PathBuf, whois: u16, http: u16) -> Daemon {
        let child = Command::new(env!("CARGO_BIN_EXE_rust-irrd")).arg("--config").arg(&config).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let d = Daemon { child, whois, http, config };
        let t = Instant::now();
        while TcpStream::connect(("127.0.0.1", http)).is_err() {
            assert!(t.elapsed() < Duration::from_secs(30), "daemon did not listen");
            std::thread::sleep(Duration::from_millis(20));
        }
        d
    }

    fn restart(self) -> Daemon {
        let (c, w, h) = (self.config.clone(), self.whois, self.http);
        drop(self);
        Self::run(c, w, h)
    }

    fn kill9(&mut self) {
        self.child.kill().unwrap(); // SIGKILL on Unix
        self.child.wait().unwrap();
    }

    fn sigterm(&mut self) -> std::process::ExitStatus {
        Command::new("kill").arg("-TERM").arg(self.child.id().to_string()).status().unwrap();
        self.child.wait().unwrap()
    }

    fn q(&self, query: &str) -> String {
        whois(self.whois, query)
    }

    fn serial(&self) -> Option<u64> {
        let r = self.q("!jT");
        r.lines().nth(1)?.rsplit('-').next()?.parse().ok()
    }

    fn http_get(&self, path: &str) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", self.http)).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
        let mut b = String::new();
        s.read_to_string(&mut b).unwrap();
        (b.split_whitespace().nth(1).unwrap().parse().unwrap(), b)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn whois(port: u16, query: &str) -> String {
    // The listener can lag the HTTP one by a moment after a (re)start.
    let t = Instant::now();
    let mut s = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(e) if t.elapsed() < Duration::from_secs(10) => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("whois on {port}: {e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    writeln!(s, "{query}").unwrap();
    let mut b = String::new();
    let _ = s.read_to_string(&mut b);
    b
}

fn eventually(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(secs) {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out: {what}");
}

fn write_dump(path: &std::path::Path, n: u64) {
    let mut f = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
    for i in 0..n {
        writeln!(f, "route: 10.{}.{}.0/24\norigin: AS{}\nmnt-by: MNT-X\nsource: T\n", i / 65536, (i / 256) % 256, 65000 + i % 1000).unwrap();
    }
}

fn source_toml(dir: &std::path::Path, nrtm_port: u16) -> String {
    format!(
        "[[sources]]\nname = \"T\"\nsnapshot_url = \"{}\"\nsnapshot_serial_url = \"{}\"\nnrtm_protocol = \"v3\"\nnrtm_host = \"127.0.0.1\"\nnrtm_port = {nrtm_port}\n",
        dir.join("dump").display(),
        dir.join("serial").display()
    )
}

/// The core promise: after any crash, the checkpoint exactly describes the data.
#[test]
fn sigkill_during_nrtm_never_splits_data_from_checkpoint() {
    let d = tempfile::tempdir().unwrap();
    write_dump(&d.path().join("dump"), 100);
    std::fs::write(d.path().join("serial"), "1000").unwrap();
    let newest = Arc::new(AtomicU64::new(1000));
    let port = upstream(newest.clone());
    let mut daemon = Daemon::start(d.path(), &source_toml(d.path(), port));
    eventually("first import", 30, || daemon.serial() == Some(1000));
    let mut top = 1000;
    let mut mid_stream_kills = 0;
    for round in 0..8 {
        top += 20_000;
        newest.store(top, SeqCst);
        eventually("stream under way", 30, || daemon.serial().is_some_and(|s| s > top - 20_000));
        std::thread::sleep(Duration::from_millis(30 + round * 15));
        daemon.kill9();
        daemon = daemon.restart();
        eventually("whois back", 30, || daemon.serial().is_some());
        // Stop the upstream from racing the check: serial and data are read after restart, and anything
        // the serial claims must exist, in full, with nothing after it missing when resumed.
        let at = daemon.serial().unwrap();
        assert!(at >= 1000);
        if at < top {
            mid_stream_kills += 1;
        }
        if at > 1000 {
            let hit = daemon.q(&format!("!mas-set,AS-S{at}"));
            assert!(hit.starts_with('A'), "serial {at} claimed but object missing: {hit}");
        }
        eventually("catches up without gaps", 120, || daemon.serial() == Some(top));
    }
    assert!(mid_stream_kills >= 4, "only {mid_stream_kills} of 8 kills landed mid-stream: test proved little");
    // Every operation of the whole journal arrived exactly once and in full.
    for s in (1001..=top).step_by(997).chain([1001, top]) {
        let r = daemon.q(&format!("!iAS-S{s}"));
        assert!(r.contains(&format!("AS{s}\n")), "serial {s} lost: {r}");
    }
    let (_, body) = daemon.http_get("/api/sources/T");
    assert!(body.contains(&format!("\"as-set\":{}", top - 1000)), "per-class count matches objects after crashes");
}

#[test]
fn sigkill_during_import_and_reimport_preserves_active_data() {
    let d = tempfile::tempdir().unwrap();
    write_dump(&d.path().join("dump"), 300_000);
    std::fs::write(d.path().join("serial"), "5").unwrap();
    let newest = Arc::new(AtomicU64::new(5));
    let port = upstream(newest);
    let mut daemon = Daemon::start(d.path(), &source_toml(d.path(), port));
    assert_eq!(daemon.http_get("/readyz").0, 503, "not ready before first import");
    // Crash in the first import.
    std::thread::sleep(Duration::from_millis(200));
    daemon.kill9();
    daemon = daemon.restart();
    assert_ne!(daemon.q("!gAS65000").chars().next(), Some('A'), "partial first import never visible");
    eventually("import completes after restart", 120, || daemon.serial() == Some(5));
    assert_eq!(daemon.http_get("/readyz").0, 200);
    let before = daemon.q("!gAS65000");
    assert!(before.starts_with('A'));
    let size_after_first = dir_size(&d.path().join("db"));

    // Crash a re-import: the old data stays, with its serial.
    let admin = std::fs::read_to_string(&daemon.config).unwrap();
    let admin = admin.replace("[[sources]]", "[web]\nallow_unauthenticated_admin = true\n[[sources]]");
    std::fs::write(&daemon.config, admin).unwrap();
    daemon = daemon.restart();
    eventually("back", 30, || daemon.serial() == Some(5));
    post(daemon.http, "/api/sources/T/reload");
    eventually("reimport running", 30, || daemon.http_get("/api/sources/T").1.contains("\"state\":\"importing\""));
    // Queries are answered throughout, from the old generation.
    assert_eq!(daemon.q("!gAS65000"), before);
    daemon.kill9();
    daemon = daemon.restart();
    eventually("back", 30, || daemon.serial().is_some());
    assert_eq!(daemon.serial(), Some(5));
    assert_eq!(daemon.q("!gAS65000"), before, "active data survives a crashed re-import");
    // The orphaned generation is cleaned up: repeated crashes don't accumulate disk.
    std::thread::sleep(Duration::from_secs(1));
    let size = dir_size(&d.path().join("db"));
    assert!(size < size_after_first * 4, "{size} vs {size_after_first}");
}

fn post(port: u16, path: &str) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(s, "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    let mut b = String::new();
    s.read_to_string(&mut b).unwrap();
    assert!(b.starts_with("HTTP/1.1 200"), "{b}");
}

fn dir_size(p: &std::path::Path) -> u64 {
    std::fs::read_dir(p).unwrap().flatten().map(|e| e.metadata().map_or(0, |m| m.len())).sum()
}

#[test]
fn concurrent_reads_stay_consistent_while_mirroring_and_shutdown_is_graceful() {
    let d = tempfile::tempdir().unwrap();
    write_dump(&d.path().join("dump"), 1000);
    std::fs::write(d.path().join("serial"), "1000").unwrap();
    let newest = Arc::new(AtomicU64::new(1000));
    let port = upstream(newest.clone());
    let mut daemon = Daemon::start(d.path(), &source_toml(d.path(), port));
    eventually("import", 30, || daemon.serial() == Some(1000));
    let stop = Arc::new(AtomicBool::new(false));
    let whois_port = daemon.whois;
    let readers: Vec<_> = (0..16)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut n = 0u64;
                let mut last = 0u64;
                while !stop.load(SeqCst) {
                    let r = whois(whois_port, "!jT");
                    let s: u64 = r.lines().nth(1).unwrap().rsplit('-').next().unwrap().parse().unwrap();
                    assert!(s >= last, "serial went backwards");
                    last = s;
                    assert!(whois(whois_port, "!gAS65000").starts_with('A'), "route data vanished");
                    // Any committed serial's object must be readable straight away.
                    if s > 1000 {
                        assert!(whois(whois_port, &format!("!mas-set,AS-S{s}")).starts_with('A'), "serial {s} visible before its object");
                    }
                    n += 1;
                }
                n
            })
        })
        .collect();
    for top in [10_000, 30_000, 60_000] {
        newest.store(top, SeqCst);
        eventually("caught up", 120, || daemon.serial() == Some(top));
    }
    stop.store(true, SeqCst);
    let total: u64 = readers.into_iter().map(|r| r.join().unwrap()).sum();
    assert!(total > 100, "readers made progress: {total}");
    let (st, _) = daemon.http_get("/metrics");
    assert_eq!(st, 200);
    assert!(daemon.sigterm().success(), "clean exit on SIGTERM");
    let daemon = daemon.restart();
    eventually("serial persisted", 30, || daemon.serial() == Some(60_000));
}

#[test]
fn offline_source_does_not_affect_others() {
    let d = tempfile::tempdir().unwrap();
    write_dump(&d.path().join("dump"), 100);
    let dead = free_port();
    let toml = format!(
        "[[sources]]\nname = \"T\"\nsnapshot_url = \"{}\"\nnrtm_protocol = \"none\"\nsnapshot_refresh_interval_hours = 0\n\
         [[sources]]\nname = \"DOWN\"\nrequired = false\nsnapshot_url = \"http://127.0.0.1:{dead}/x\"\nnrtm_protocol = \"none\"\n",
        d.path().join("dump").display()
    );
    let daemon = Daemon::start(d.path(), &toml);
    eventually("T is served", 30, || daemon.q("!gAS65000").starts_with('A'));
    eventually("DOWN reported offline", 30, || daemon.http_get("/api/sources/DOWN").1.contains("\"state\":\"offline\""));
    assert_eq!(daemon.http_get("/readyz").0, 200, "an optional source can't hold up readiness");
    assert_eq!(daemon.http_get("/healthz").0, 200);
}

#[test]
fn sighup_reloads_sources_without_restart() {
    let d = tempfile::tempdir().unwrap();
    write_dump(&d.path().join("dump"), 10);
    std::fs::write(d.path().join("dump-u"), "route: 192.0.2.0/24\norigin: AS64999\nsource: U\n").unwrap();
    let t = format!("[[sources]]\nname = \"T\"\nsnapshot_url = \"{}\"\nnrtm_protocol = \"none\"\nsnapshot_refresh_interval_hours = 0\n", d.path().join("dump").display());
    let u = format!("[[sources]]\nname = \"U\"\nrequired = false\nsnapshot_url = \"{}\"\nnrtm_protocol = \"none\"\nsnapshot_refresh_interval_hours = 0\n", d.path().join("dump-u").display());
    let daemon = Daemon::start(d.path(), &t);
    eventually("T is served", 30, || daemon.q("!gAS65000").starts_with('A'));
    let base = std::fs::read_to_string(&daemon.config).unwrap();
    let pid = daemon.child.id().to_string();
    let hup = || assert!(Command::new("kill").arg("-HUP").arg(&pid).status().unwrap().success());

    // Add U.
    std::fs::write(&daemon.config, format!("{base}{u}")).unwrap();
    hup();
    eventually("U is served", 30, || daemon.q("!gAS64999").contains("192.0.2.0/24"));
    assert!(daemon.q("!gAS65000").starts_with('A'), "T still served");

    // A broken file changes nothing, and the daemon keeps running.
    std::fs::write(&daemon.config, format!("{base}{u}[[sources]]\nname = \"U\"\n")).unwrap();
    hup();
    std::thread::sleep(Duration::from_millis(500));
    assert!(daemon.q("!gAS64999").contains("192.0.2.0/24"));
    assert_eq!(daemon.http_get("/api/sources/U").0, 200);

    // Remove U: no longer a known source.
    std::fs::write(&daemon.config, &base).unwrap();
    hup();
    eventually("U gone", 30, || daemon.http_get("/api/sources/U").0 == 404);
    assert!(daemon.q("!sU").starts_with('F'), "U is unknown to queries");
    assert!(daemon.q("!gAS65000").starts_with('A'));
}

/// ROA polls that ended as `result`, from the metrics.
fn roa_polls(daemon: &Daemon, result: &str) -> u64 {
    let prefix = format!("irrd_rpki_roa_imports_total{{result=\"{result}\"}} ");
    daemon.http_get("/metrics").1.lines().find_map(|l| l.strip_prefix(&prefix)?.trim().parse().ok()).unwrap_or(0)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn open_store(dir: &std::path::Path) -> irrd_storage::Store {
    irrd_storage::Store::open_rocks(&dir.join("db"), irrd_storage::rocks::RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap()
}

#[test]
fn rpki_validation_and_restart_with_feed_down() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("dump"), "route: 192.0.2.0/24\norigin: AS65000\nsource: T\n\nroute: 192.0.2.0/25\norigin: AS65001\nsource: T\n").unwrap();
    let roas = d.path().join("roas.json");
    std::fs::write(&roas, r#"{"roas": [{"asn": 65000, "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "test"}]}"#).unwrap();
    let toml = format!(
        "[rpki]\nroa_source = \"{}\"\npriority = 0\nroa_import_timer = 1\n[[sources]]\nname = \"T\"\nsnapshot_url = \"{}\"\nnrtm_protocol = \"none\"\nsnapshot_refresh_interval_hours = 0\n",
        roas.display(),
        d.path().join("dump").display()
    );
    let daemon = Daemon::start(d.path(), &toml);
    eventually("routes validated", 30, || daemon.q("!r192.0.2.0/24").contains("rpki-ov-state:  valid"));
    assert!(!daemon.q("!r192.0.2.0/24,M").contains("AS65001"), "invalid hidden");
    assert_eq!(daemon.q("!gAS65001"), "D\n");
    let pseudo = daemon.q("!sRPKI\n");
    assert_eq!(pseudo, "C\n");
    // ROAs are installed for validation first, the pseudo-source objects written just after: on a slow machine
    // the second can lag the first.
    eventually("RPKI pseudo-source served", 30, || whois(daemon.whois, "-s RPKI -T route 192.0.2.0/24").contains("source:         RPKI  # Trust Anchor: test"));
    assert!(daemon.q("!s-lc").contains("RPKI,T"), "priority 0 puts RPKI first");
    let metrics = daemon.http_get("/metrics").1;
    assert!(metrics.contains("irrd_rpki_roas 1"), "{metrics}");
    // This export doesn't say when it was built, so it is as old as its last fetch. Two polls on from
    // some seconds later, an unchanged poll after the load has finished, and has stored its time.
    let loaded = unix_now();
    std::thread::sleep(Duration::from_secs(2));
    let polls = roa_polls(&daemon, "unchanged");
    eventually("unchanged polls", 30, || roa_polls(&daemon, "unchanged") >= polls + 2);

    // Restart with the feed gone: the stored ROAs keep validating.
    std::fs::remove_file(&roas).unwrap();
    let daemon = daemon.restart();
    eventually("restored ROAs in use", 30, || daemon.q("!r192.0.2.0/24").contains("rpki-ov-state:  valid"));
    assert!(!daemon.q("!r192.0.2.0/24,M").contains("AS65001"));
    eventually("failed import counted", 30, || roa_polls(&daemon, "error") >= 1);

    // The same a day later: stored ROAs over 24 hours old are not used, nor served as pseudo-objects.
    let (config, whois_port, http_port) = (daemon.config.clone(), daemon.whois, daemon.http);
    drop(daemon);
    let store = open_store(d.path());
    let since = store.source_state("RPKI").unwrap().roas_since;
    assert!(since.is_some_and(|t| t > loaded), "the daemon keeps the time of the last fetch: {since:?}, loaded at {loaded}");
    let day_ago = unix_now() - 24 * 3600 - 60;
    store.update_state("RPKI", |st| st.roas_since = Some(day_ago)).unwrap();
    drop(store);
    let daemon = Daemon::run(config, whois_port, http_port);
    eventually("failed import counted", 30, || roa_polls(&daemon, "error") >= 1);
    let answer = daemon.q("!r192.0.2.0/24");
    assert!(answer.contains("rpki-ov-state:  not_found"), "day-old ROAs still validate: {answer}");
    assert!(daemon.q("!r192.0.2.0/24,M").contains("AS65001"), "nothing is invalid without ROAs");
    assert!(!whois(daemon.whois, "-s RPKI -T route 192.0.2.0/24").contains("AS65000"), "day-old pseudo-objects still served");
}

/// ROAs age from when their export was built: kept across a restart, and dropped while running once a
/// feed that is down has left them over 24 hours old.
#[test]
fn rpki_roas_age_out_with_the_feed_down() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("dump"), "route: 192.0.2.0/24\norigin: AS65000\nsource: T\n\nroute: 192.0.2.0/25\norigin: AS65001\nsource: T\n").unwrap();
    let roas = d.path().join("roas.json");
    // Built 20 seconds short of 24 hours ago.
    let built = unix_now() - 24 * 3600 + 20;
    std::fs::write(&roas, format!(r#"{{"metadata": {{"generated": {built}}}, "roas": [{{"asn": 65000, "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "test"}}]}}"#)).unwrap();
    let toml = format!(
        "[rpki]\nroa_source = \"{}\"\nroa_import_timer = 1\n[[sources]]\nname = \"T\"\nsnapshot_url = \"{}\"\nnrtm_protocol = \"none\"\nsnapshot_refresh_interval_hours = 0\n",
        roas.display(),
        d.path().join("dump").display()
    );
    let daemon = Daemon::start(d.path(), &toml);
    eventually("routes validated", 15, || daemon.q("!r192.0.2.0/24").contains("rpki-ov-state:  valid"));
    eventually("RPKI pseudo-source served", 10, || whois(daemon.whois, "-s RPKI -T route 192.0.2.0/24").contains("AS65000"));
    eventually("unchanged polls", 10, || roa_polls(&daemon, "unchanged") >= 2);

    // The daemon stored the build time with the pseudo-objects, and unchanged polls left it alone.
    let (config, whois_port, http_port) = (daemon.config.clone(), daemon.whois, daemon.http);
    drop(daemon);
    assert_eq!(open_store(d.path()).source_state("RPKI").unwrap().roas_since, Some(built));

    // Restarted with the feed gone, the restored ROAs are still in use, until they are 24 hours old.
    std::fs::remove_file(&roas).unwrap();
    let daemon = Daemon::run(config, whois_port, http_port);
    // (Before the restore, just after the start, nothing is found either: that is not what is waited for.)
    eventually("ROAs dropped at 24 hours", 90, || unix_now() - built > 24 * 3600 && daemon.q("!r192.0.2.0/24").contains("rpki-ov-state:  not_found"));
    assert!(daemon.q("!r192.0.2.0/24,M").contains("AS65001"), "nothing is invalid without ROAs");
    eventually("pseudo-objects cleared", 30, || !whois(daemon.whois, "-s RPKI -T route 192.0.2.0/24").contains("AS65000"));
}

/// Fan-in: a mirror follows another rust-irrd over NRTMv3 instead of the upstream, with the upstream's
/// serials, so it could switch between them without a reload.
#[test]
fn mirrors_follow_a_journaling_mirror() {
    let (hd, sd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    for d in [&hd, &sd] {
        write_dump(&d.path().join("dump"), 100);
        std::fs::write(d.path().join("serial"), "1000").unwrap();
    }
    let newest = Arc::new(AtomicU64::new(1000));
    let port = upstream(newest.clone());
    let hub_toml = format!("{}keep_journal = true\nnrtm_access_list = [\"127.0.0.1/32\"]\n", source_toml(hd.path(), port));
    let hub = Daemon::start(hd.path(), &hub_toml);
    eventually("hub imports", 30, || hub.serial() == Some(1000));
    let spoke_toml = format!("{}nrtm_fallback = \"127.0.0.1:{port}\"\n[web.branding]\nnode = \"spoke-1\"\n", source_toml(sd.path(), hub.whois));
    let spoke = Daemon::start(sd.path(), &spoke_toml);
    eventually("spoke imports", 30, || spoke.serial() == Some(1000));
    // The hub's journal is empty until the upstream moves: the spoke waits rather than failing.
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(spoke.serial(), Some(1000));
    let (_, body) = spoke.http_get("/api/sources/T");
    assert!(body.contains("\"consecutive_errors\":0"), "an empty hub journal is not an error: {body}");
    for top in [1010, 1500] {
        newest.store(top, SeqCst);
        eventually("hub follows the upstream", 30, || hub.serial() == Some(top));
        eventually("spoke follows the hub", 30, || spoke.serial() == Some(top));
    }
    assert!(spoke.q("!iAS-S1500").contains("AS1500\n"));
    assert_eq!(hub.q("-q sources"), "T:3:X:1001-1500\n\n\n");
    let (_, body) = spoke.http_get("/api/sources/T");
    assert!(body.contains("\"serial_gaps\":0"), "{body}");
    assert!(body.contains("\"via_fallback\":false"), "from the hub, not the upstream: {body}");
    let (_, body) = hub.http_get("/api/sources/T");
    assert!(body.contains("\"journal\":{\"oldest\":1001,\"newest\":1500}"), "{body}");
    assert!(body.contains("\"agent\":\"spoke-1\"") && body.contains("\"serial\":1500"), "the hub shows who follows it: {body}");
    assert!(!body.contains("\"address\""), "but never a follower's address: {body}");
}

// ---- the built-in validator ----

/// The synthetic repository builder of the `irrd-rpki` tests (a trust anchor, a CA and signed objects), used
/// from here as it is: it needs a `common::data_dir()` that names its test keys.
mod common {
    pub fn data_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/irrd-rpki/tests/data")
    }
}
#[path = "../crates/irrd-rpki/tests/common/synth.rs"]
mod synth;

/// An `rsync --daemon` serving `<root>/127.0.0.1:<port>/repo` as module `repo`.
struct Rsyncd {
    port: u16,
    child: Child,
    _conf: tempfile::TempDir,
}

impl Drop for Rsyncd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn rsyncd(root: &std::path::Path) -> Option<Rsyncd> {
    use std::os::unix::fs::MetadataExt;
    if !Command::new("rsync").arg("--version").stdout(Stdio::null()).status().is_ok_and(|s| s.success()) {
        eprintln!("rsync binary not found: skipping");
        return None;
    }
    let conf = tempfile::tempdir().unwrap();
    let md = std::fs::metadata(conf.path()).unwrap();
    for _ in 0..20 {
        let port = free_port();
        let module = root.join(format!("127.0.0.1:{port}/repo"));
        std::fs::create_dir_all(&module).unwrap();
        let cfg = conf.path().join("rsyncd.conf");
        std::fs::write(
            &cfg,
            format!("use chroot = no\nuid = {}\ngid = {}\n[repo]\npath = {}\nread only = yes\n", md.uid(), md.gid(), module.display()),
        )
        .unwrap();
        let mut child = Command::new("rsync")
            .args(["--daemon", "--no-detach", "--address", "127.0.0.1", "--port", &port.to_string(), "--config"])
            .arg(&cfg)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(5) {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                // Another process may hold the port: our daemon then fails to bind and exits, while the
                // connect reached the foreign listener. Give it time to fail, then check.
                std::thread::sleep(Duration::from_millis(200));
                if child.try_wait().unwrap().is_none() {
                    return Some(Rsyncd { port, child, _conf: conf });
                }
                break;
            }
            if child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(root.join(format!("127.0.0.1:{port}")));
    }
    panic!("rsync daemon did not start");
}

/// The VRPs a router gets over RTR (version 1, Reset Query): (prefix bytes, max length, ASN).
fn rtr_vrps(port: u16) -> Vec<(Vec<u8>, u8, u32)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(&[1, 2, 0, 0, 0, 0, 0, 8]).unwrap();
    let mut out = vec![];
    loop {
        let mut h = [0u8; 8];
        s.read_exact(&mut h).unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(h[4..8].try_into().unwrap()) as usize - 8];
        s.read_exact(&mut body).unwrap();
        match h[1] {
            // IPv4 prefix: flags, length, max length, zero, prefix, ASN.
            4 => out.push((body[4..8].to_vec(), body[2], u32::from_be_bytes(body[8..12].try_into().unwrap()))),
            7 => return out,
            10 => panic!("RTR error report: {body:?}"),
            _ => {}
        }
    }
}

fn metric(daemon: &Daemon, name: &str) -> Option<i64> {
    let prefix = format!("{name} ");
    daemon.http_get("/metrics").1.lines().find_map(|l| l.strip_prefix(&prefix)?.trim().parse().ok())
}

/// `tal_dir` instead of `roa_source`: the daemon fetches a repository over rsync, validates it, and serves
/// the result as ROAs for validation, as pseudo-source objects and over RTR. A run that then fails (no TALs
/// left) publishes nothing, and the loaded set stays in place.
#[test]
fn rpki_builtin_validator_serves_pseudo_source() {
    let d = tempfile::tempdir().unwrap();
    let Some(rsyncd) = rsyncd(&d.path().join("srv")) else { return };
    let host = format!("127.0.0.1:{}", rsyncd.port);
    let root = d.path().join("srv");
    let mut s = synth::Synth::new(unix_now());
    let mut ta = s.ta_at(0, &host, None);
    let mut ca = s.ca_at(&mut ta, 1, "ca", synth::Res::all(), &host, None, vec![]);
    s.roa(&mut ca, "r1.roa", 65000, &["192.0.2.0/24"]);
    s.publish_valid(&root, &ca);
    s.publish_valid(&root, &ta);
    std::fs::write(root.join(format!("{host}/repo/ta.cer")), &ta.cert).unwrap();
    let tals = d.path().join("tals");
    std::fs::create_dir_all(&tals).unwrap();
    let spki = irrd_rpki::b64::encode(&s.keys[0].spki());
    std::fs::write(tals.join("synth.tal"), format!("rsync://{host}/repo/ta.cer\n\n{spki}\n")).unwrap();

    std::fs::write(d.path().join("dump"), "route: 192.0.2.0/24\norigin: AS65000\nsource: T\n\nroute: 192.0.2.0/25\norigin: AS65001\nsource: T\n").unwrap();
    let rtr = free_port();
    let toml = format!(
        "[rpki]\ntal_dir = \"{}\"\npriority = 0\nroa_import_timer = 2\nrtr_listen = [\"127.0.0.1:{rtr}\"]\n[[sources]]\nname = \"T\"\nsnapshot_url = \"{}\"\nnrtm_protocol = \"none\"\nsnapshot_refresh_interval_hours = 0\n",
        tals.display(),
        d.path().join("dump").display()
    );
    let daemon = Daemon::start(d.path(), &toml);
    eventually("routes validated from the built-in validator", 60, || daemon.q("!r192.0.2.0/24").contains("rpki-ov-state:  valid"));
    assert!(!daemon.q("!r192.0.2.0/24,M").contains("AS65001"), "invalid hidden");
    eventually("RPKI pseudo-source served", 30, || whois(daemon.whois, "-s RPKI -T route 192.0.2.0/24").contains("source:         RPKI  # Trust Anchor: synth"));
    eventually("VRPs on RTR", 30, || rtr_vrps(rtr) == [(vec![192, 0, 2, 0], 24, 65000)]);
    assert!(d.path().join("db/rpki-cache/ta/synth/ta.cer").exists(), "the cache is under storage.path by default");
    assert!(d.path().join("db/rpki-cache").join(irrd_rpki::fetch::CACHE_MARKER).is_file(), "the new cache is marked");

    // The dashboard shows the validator, not a URL, and the run is in the metrics.
    let (_, overview) = daemon.http_get("/api/overview");
    assert!(overview.contains("\"roa_source\":\"built-in validator\"") && overview.contains("\"validator\":true"), "{overview}");
    assert_eq!(metric(&daemon, "irrd_rpki_run_success"), Some(1));
    assert_eq!(metric(&daemon, "irrd_rpki_roas"), Some(1));
    let metrics = daemon.http_get("/metrics").1;
    assert!(metrics.contains("irrd_rpki_vrps{ta=\"synth\"} 1"), "{metrics}");
    assert!(metrics.contains("irrd_rpki_repos{"), "{metrics}");

    // The next runs fail (no TAL to run): nothing is published, the loaded set is still in place.
    std::fs::remove_file(tals.join("synth.tal")).unwrap();
    let errors = roa_polls(&daemon, "error");
    eventually("failed run counted", 60, || roa_polls(&daemon, "error") > errors);
    assert_eq!(metric(&daemon, "irrd_rpki_run_success"), Some(0));
    assert!(daemon.q("!r192.0.2.0/24").contains("rpki-ov-state:  valid"), "the previous ROAs stay");
    assert!(whois(daemon.whois, "-s RPKI -T route 192.0.2.0/24").contains("AS65000"), "and the pseudo-objects");
    assert_eq!(rtr_vrps(rtr), [(vec![192, 0, 2, 0], 24, 65000)]);
    let (_, overview) = daemon.http_get("/api/overview");
    assert!(overview.contains("no TAL files found"), "{overview}");
}

/// A BGP message with `body` (marker, length, type).
fn bgp_message(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![0xff; 16];
    m.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    m.push(ty);
    m.extend_from_slice(body);
    m
}

fn bgp_read(s: &mut TcpStream) -> Vec<u8> {
    let mut m = vec![0; 19];
    s.read_exact(&mut m).unwrap();
    let len = usize::from(u16::from_be_bytes([m[16], m[17]]));
    m.resize(len, 0);
    s.read_exact(&mut m[19..]).unwrap();
    m
}

/// `[bgp]` starts the receiver: a neighbour's session comes up, its route shows in the metrics, and SIGTERM
/// ends the session with Cease, administrative shutdown (6/2).
#[test]
fn bgp_sessions_run_in_the_daemon() {
    let d = tempfile::tempdir().unwrap();
    let bgp = free_port();
    let extra = format!(
        "[bgp]\nlisten = [\"127.0.0.1:{bgp}\"]\nlocal_as = 65000\nrouter_id = \"192.0.2.1\"\n\
         [[bgp.neighbors]]\nname = \"c1\"\naddress = \"127.0.0.1\"\nremote_as = 64500\n"
    );
    let mut daemon = Daemon::start(d.path(), &extra);
    assert_eq!(metric(&daemon, "irrd_bgp_session_up{session=\"c1\"}"), Some(0), "listed, down");
    let mut s = TcpStream::connect(("127.0.0.1", bgp)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    // OPEN: AS 64500, hold 90, BGP identifier 10.0.0.1, capabilities MP IPv4 unicast and 4-byte AS 64500.
    let open = [4, 0xfb, 0xf4, 0, 90, 10, 0, 0, 1, 14, 2, 12, 1, 4, 0, 1, 0, 1, 65, 4, 0, 0, 0xfb, 0xf4];
    s.write_all(&bgp_message(1, &open)).unwrap();
    assert_eq!(bgp_read(&mut s)[18], 1, "OPEN");
    assert_eq!(bgp_read(&mut s)[18], 4, "KEEPALIVE");
    s.write_all(&bgp_message(4, &[])).unwrap();
    // UPDATE: ORIGIN IGP, AS_PATH 64500, NEXT_HOP 127.0.0.1; NLRI 192.0.2.0/24.
    let update = [0, 0, 0, 20, 0x40, 1, 1, 0, 0x40, 2, 6, 2, 1, 0, 0, 0xfb, 0xf4, 0x40, 3, 4, 127, 0, 0, 1, 24, 192, 0, 2];
    s.write_all(&bgp_message(2, &update)).unwrap();
    eventually("route received", 10, || metric(&daemon, "irrd_bgp_prefixes{session=\"c1\"}") == Some(1));
    assert_eq!(metric(&daemon, "irrd_bgp_session_up{session=\"c1\"}"), Some(1));
    assert!(daemon.sigterm().success(), "clean exit on SIGTERM");
    let mut m = bgp_read(&mut s);
    while m[18] == 4 {
        m = bgp_read(&mut s);
    }
    assert_eq!((m[18], m[19], m[20]), (3, 6, 2), "NOTIFICATION Cease, administrative shutdown");
}
