//! A whole run (`irrd_rpki::fetch`): a synthetic trust anchor and CAs (`common/synth.rs`) served by local
//! `rsync --daemon`s and an in-process HTTP server, fetched, validated and committed as rpki-client does.
//! The HTTP client is the test-only one that fetches `https://` URIs as plain HTTP (certificates must name
//! `https://` notification URIs). Tests skip with a message when the `rsync` binary is missing.
//!
//! Layout of the world:
//! - daemon A (`rsync://127.0.0.1:A/repo`): the trust anchor's certificate (`repo/ta.cer`, also
//!   `repo/tas/ta.cer`) and publication point (`repo/ta/`), and CA `rs`, rsync only (`repo/rs/`);
//! - daemon B (`rsync://127.0.0.1:B/repo`): CA `rr` (`repo/rr/`), which also has an RRDP notification URI;
//! - the HTTP server: the trust anchor at `/ta.cer` and `rr`'s RRDP notification and snapshot.

mod common;
#[path = "common/synth.rs"]
mod synth;

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use irrd_rpki::fetch::{run_with_http, RepoOutcome, test_hooks, Config, Error, PanicSite, Run, CACHE_MARKER};
use irrd_rpki::rrdp::Http;
use synth::{Ca, Res, Synth, Tree};

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
const SESSION: &str = "9cc1e4ac-4a22-4f1c-8c4b-1c8fbd0f1c01";
const NS: &str = "http://www.ripe.net/rpki/rrdp";

// ---- the HTTP server ----

#[derive(Clone)]
enum Resp {
    Ok(Vec<u8>),
    Status(u16),
    /// A chunked body, one byte every `gap`, `n` times: never idle long enough for the I/O timeout.
    Drip { gap: Duration, n: usize },
    /// `n` bytes, chunked (no Content-Length to refuse up front).
    Big(usize),
}

type Routes = Arc<Mutex<HashMap<String, Resp>>>;

struct Server {
    port: u16,
    routes: Routes,
    stop: Arc<AtomicBool>,
}

impl Server {
    fn start() -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let port = l.local_addr().unwrap().port();
        let routes: Routes = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (r, s) = (routes.clone(), stop.clone());
        std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                match l.accept() {
                    Ok((c, _)) => {
                        let r = r.clone();
                        std::thread::spawn(move || {
                            let _ = handle(c, &r);
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Server { port, routes, stop }
    }

    /// The URI certificates and TALs name (`https://`; the test client fetches it as `http://`).
    fn uri(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{path}", self.port)
    }

    fn set(&self, path: &str, r: Resp) {
        self.routes.lock().unwrap().insert(path.to_string(), r);
    }

    /// Everything answers 503.
    fn down(&self) {
        let mut r = self.routes.lock().unwrap();
        for v in r.values_mut() {
            *v = Resp::Status(503);
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn handle(mut c: TcpStream, routes: &Routes) -> std::io::Result<()> {
    c.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut buf = Vec::new();
    let mut b = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = c.read(&mut b)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&b[..n]);
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
    let resp = routes.lock().unwrap().get(&path).cloned();
    match resp {
        None => c.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        Some(Resp::Status(s)) => {
            c.write_all(format!("HTTP/1.1 {s} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
        }
        Some(Resp::Ok(body)) => {
            c.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes())?;
            c.write_all(&body)
        }
        Some(Resp::Drip { gap, n }) => {
            c.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")?;
            for _ in 0..n {
                c.write_all(b"1\r\n \r\n")?;
                c.flush()?;
                std::thread::sleep(gap);
            }
            c.write_all(b"0\r\n\r\n")
        }
        Some(Resp::Big(n)) => {
            c.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")?;
            let chunk = vec![0x30u8; 64 * 1024];
            let mut left = n;
            while left > 0 {
                let k = left.min(chunk.len());
                c.write_all(format!("{k:x}\r\n").as_bytes())?;
                c.write_all(&chunk[..k])?;
                c.write_all(b"\r\n")?;
                left -= k;
            }
            c.write_all(b"0\r\n\r\n")
        }
    }
}

// ---- rsync daemons ----

fn have_rsync() -> bool {
    let ok = Command::new("rsync").arg("--version").stdout(Stdio::null()).status().is_ok_and(|s| s.success());
    if !ok {
        eprintln!("rsync binary not found: skipping");
    }
    ok
}

struct Daemon {
    port: u16,
    child: Option<Child>,
    _conf: tempfile::TempDir,
}

impl Daemon {
    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

fn daemon_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    // A different range from tests/rsync.rs, so the two test binaries running at once do not collide.
    30_000 + ((std::process::id().wrapping_mul(31).wrapping_add(n.wrapping_mul(7919))) % 10_000) as u16
}

/// `rsync --daemon` serving `<root>/127.0.0.1:<port>/repo` as module `repo`: the layout `Synth::publish`
/// writes with `Tree::Valid` and host `127.0.0.1:<port>`.
fn daemon(root: &Path) -> Daemon {
    let conf = tempfile::tempdir().unwrap();
    let md = std::fs::metadata(conf.path()).unwrap();
    for _ in 0..20 {
        let port = daemon_port();
        let module = root.join(format!("127.0.0.1:{port}/repo"));
        std::fs::create_dir_all(&module).unwrap();
        let cfg = conf.path().join("rsyncd.conf");
        std::fs::write(
            &cfg,
            format!(
                "use chroot = no\nuid = {}\ngid = {}\nlog file = {}\n[repo]\npath = {}\nread only = yes\n",
                md.uid(),
                md.gid(),
                conf.path().join("log").display(),
                module.display()
            ),
        )
        .unwrap();
        let mut child = Command::new("rsync")
            .args(["--daemon", "--no-detach", "--address", "127.0.0.1", "--port", &port.to_string(), "--config"])
            .arg(&cfg)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(5) {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                // Another process may hold the port: our daemon then fails to bind and exits, while the
                // connect above reached the foreign listener. Give it time to fail, then check.
                std::thread::sleep(Duration::from_millis(200));
                if child.try_wait().unwrap().is_none() {
                    return Daemon { port, child: Some(child), _conf: conf };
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

// ---- the world ----

struct World {
    tmp: tempfile::TempDir,
    http: Server,
    a: Daemon,
    b: Daemon,
    s: Synth,
    ta: Ca,
    rs: Ca,
    rr: Ca,
    /// Manifest number of each publication point.
    numbers: HashMap<String, u64>,
    /// (host, CA name) of the publication points in the RRDP snapshot (published below `srv-b`).
    rrdp_cas: Vec<(String, String)>,
    /// CA `rr2` (see [`World::add_rr2`]).
    rr2: Option<Ca>,
}

impl World {
    fn srv_a(&self) -> PathBuf {
        self.tmp.path().join("srv-a")
    }
    fn srv_b(&self) -> PathBuf {
        self.tmp.path().join("srv-b")
    }
    fn cache(&self) -> PathBuf {
        self.tmp.path().join("cache")
    }
    fn tal_dir(&self) -> PathBuf {
        self.tmp.path().join("tals")
    }
    fn module_a(&self) -> PathBuf {
        self.srv_a().join(format!("{}/repo", self.a.host()))
    }

    /// The world with everything up: the TAL names the HTTPS and the rsync location of the trust anchor.
    fn new() -> World {
        let tmp = tempfile::tempdir().unwrap();
        let http = Server::start();
        let a = daemon(&tmp.path().join("srv-a"));
        let b = daemon(&tmp.path().join("srv-b"));
        let mut s = Synth::new(NOW);
        let mut ta = s.ta_at(0, &a.host(), None);
        let mut rs = s.ca_at(&mut ta, 1, "rs", Res::all(), &a.host(), None, vec![]);
        let notify = http.uri("/notify.xml");
        let mut rr = s.ca_at(&mut ta, 2, "rr", Res::all(), &b.host(), Some(&notify), vec![]);
        s.roa(&mut rs, "r1.roa", 64500, &["10.0.0.0/16"]);
        s.roa(&mut rr, "r2.roa", 64501, &["192.0.2.0/24"]);
        let rrdp_cas = vec![(b.host(), "rr".to_string())];
        let mut w = World { tmp, http, a, b, s, ta, rs, rr, numbers: HashMap::new(), rrdp_cas, rr2: None };
        std::fs::create_dir_all(w.cache()).unwrap();
        std::fs::create_dir_all(w.tal_dir()).unwrap();
        w.publish_all();
        let ta_https = w.http.uri("/ta.cer");
        let ta_rsync = format!("rsync://{}/repo/ta.cer", w.a.host());
        w.write_tal("synth", &[&ta_https, &ta_rsync]);
        w
    }

    /// CA `rr2` at `rsync://localhost:<B>/repo/rr2/` (no rsync server serves that host string), with the
    /// same notification URI as `rr`: a different repository on the same RRDP transport.
    fn add_rr2(&mut self) {
        let host = format!("localhost:{}", self.b.port);
        let notify = self.http.uri("/notify.xml");
        let mut rr2 = self.s.ca_at(&mut self.ta, 3, "rr2", Res::all(), &host, Some(&notify), vec![]);
        self.s.roa(&mut rr2, "r4.roa", 64503, &["198.51.100.0/24"]);
        self.s.publish(&self.srv_b(), &rr2, Tree::Valid, 1, NOW - DAY, NOW + 7 * DAY);
        self.rrdp_cas.push((host, "rr2".into()));
        self.rr2 = Some(rr2);
        self.publish("ta");
        self.serve_rrdp(1);
    }

    fn write_tal(&self, name: &str, uris: &[&str]) {
        self.write_tal_key(name, uris, self.ta.key);
    }

    fn write_tal_key(&self, name: &str, uris: &[&str], key: usize) {
        let spki = irrd_rpki::b64::encode(&self.s.keys[key].spki());
        std::fs::write(self.tal_dir().join(format!("{name}.tal")), format!("{}\n\n{spki}\n", uris.join("\n"))).unwrap();
    }

    fn publish(&mut self, which: &str) {
        let n = {
            let e = self.numbers.entry(which.to_string()).or_insert(0);
            *e += 1;
            *e
        };
        let (root, ca) = match which {
            "ta" => (self.srv_a(), &self.ta),
            "rs" => (self.srv_a(), &self.rs),
            _ => (self.srv_b(), &self.rr),
        };
        // A later manifest number needs a later issuance date (`mft_compare_issued`).
        let this = NOW - DAY + 60 * n as i64;
        self.s.publish(&root, ca, Tree::Valid, n, this, NOW + 7 * DAY);
        // rsync's quick check compares size and whole-second mtime: a republished file of the same size
        // within the second of the last fetch would look unchanged. Each publication is a minute later.
        let dir = root.join(format!("{}/repo/{}", ca.host, ca.name));
        let t = std::time::SystemTime::now() + Duration::from_secs(60 * n);
        for e in std::fs::read_dir(dir).unwrap() {
            std::fs::File::options().write(true).open(e.unwrap().path()).unwrap().set_modified(t).unwrap();
        }
    }

    /// Every publication point, the trust anchor's certificate and `rr`'s RRDP documents.
    fn publish_all(&mut self) {
        for p in ["ta", "rs", "rr"] {
            self.publish(p);
        }
        let m = self.module_a();
        std::fs::write(m.join("ta.cer"), &self.ta.cert).unwrap();
        std::fs::create_dir_all(m.join("tas")).unwrap();
        std::fs::write(m.join("tas/ta.cer"), &self.ta.cert).unwrap();
        self.http.set("/ta.cer", Resp::Ok(self.ta.cert.clone()));
        self.serve_rrdp(1);
    }

    /// `rr`'s publication point (as on daemon B) as an RRDP snapshot with serial `serial`.
    fn serve_rrdp(&self, serial: i64) {
        let mut snap = format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"{serial}\">\n");
        for (host, name) in &self.rrdp_cas {
            let dir = self.srv_b().join(format!("{host}/repo/{name}"));
            let mut names: Vec<_> =
                std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            names.sort();
            for n in names {
                let data = std::fs::read(dir.join(&n)).unwrap();
                snap += &format!(
                    "  <publish uri=\"rsync://{host}/repo/{name}/{n}\">{}</publish>\n",
                    irrd_rpki::b64::encode(&data)
                );
            }
        }
        snap += "</snapshot>\n";
        let hash: String = ring::digest::digest(&ring::digest::SHA256, snap.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        let note = format!(
            "<notification xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"{serial}\">\n  <snapshot uri=\"{}\" hash=\"{hash}\"/>\n</notification>\n",
            self.http.uri("/snapshot.xml")
        );
        self.http.set("/snapshot.xml", Resp::Ok(snap.into_bytes()));
        self.http.set("/notify.xml", Resp::Ok(note.into_bytes()));
    }

    fn config(&self) -> Config {
        let mut c = Config::new(self.tal_dir(), self.cache());
        c.limits.rrdp.random_reinit = false;
        c
    }

    fn run_cfg(&self, cfg: &Config, cancel: &AtomicBool) -> Result<Run, Error> {
        let http = Http::https_as_plain_for_tests(Duration::from_secs(2), Duration::from_secs(10)).unwrap();
        run_with_http(cfg, &http, NOW, cancel)
    }

    fn run(&self) -> Result<Run, Error> {
        self.run_cfg(&self.config(), &AtomicBool::new(false))
    }
}

/// (ASN, prefix, ta) of every VRP in the JSON.
fn vrps(run: &Run) -> Vec<(u64, String, String)> {
    let v: serde_json::Value = serde_json::from_slice(&run.json).unwrap();
    v["roas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["asn"].as_u64().unwrap(), r["prefix"].as_str().unwrap().to_string(), r["ta"].as_str().unwrap().to_string()))
        .collect()
}

fn metadata(run: &Run, key: &str) -> u64 {
    let v: serde_json::Value = serde_json::from_slice(&run.json).unwrap();
    v["metadata"][key].as_u64().unwrap_or_else(|| panic!("metadata {key}"))
}

fn both() -> Vec<(u64, String, String)> {
    vec![(64500, "10.0.0.0/16".into(), "synth".into()), (64501, "192.0.2.0/24".into(), "synth".into())]
}

/// Every regular file below `root`, cache-relative, with its contents; directories starting with `.` at the
/// top (the fresh trees) are left out when `valid_only`.
fn files(root: &Path, valid_only: bool) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, rel: &str, valid_only: bool, out: &mut BTreeMap<String, Vec<u8>>) {
        let dir = if rel.is_empty() { root.to_path_buf() } else { root.join(rel) };
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd {
            let e = e.unwrap();
            let name = e.file_name().into_string().unwrap();
            if rel.is_empty() && valid_only && name.starts_with('.') {
                continue;
            }
            let r = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            let md = std::fs::symlink_metadata(e.path()).unwrap();
            if md.is_dir() {
                walk(root, &r, valid_only, out);
            } else {
                out.insert(r, std::fs::read(e.path()).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, "", valid_only, &mut out);
    out
}

// ---- tests ----

#[test]
fn run_end_to_end() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), both(), "fetch {:?}, rejected {:?}", r.fetch, r.output_stats.rejected);
    // The trust anchor over HTTPS (first in TAL order), `rr` over RRDP, the rest (TA and `rs`, one module)
    // over rsync.
    assert_eq!((r.fetch.http_repos, r.fetch.rrdp_repos, r.fetch.rsync_repos), (1, 1, 1), "{:?}", r.fetch);
    assert_eq!((r.fetch.rrdp_fails, r.fetch.rsync_fails), (0, 0));
    // Moved into the valid tree; the fresh trees keep only the RRDP mirror.
    let c = w.cache();
    assert_eq!(std::fs::read(c.join("ta/synth/ta.cer")).unwrap(), w.ta.cert);
    assert!(c.join(format!("{}/repo/rs/r1.roa", w.a.host())).is_file());
    assert!(c.join(format!("{}/repo/rr/r2.roa", w.b.host())).is_file());
    assert!(files(&c.join(".rsync"), false).is_empty() && files(&c.join(".ta"), false).is_empty());
    assert_eq!(r.output_stats.repositories, 3);
    // Measured metadata (carry item 3).
    // The TA, its publication point (manifest, CRL, two CA certificates), rs's and rr's (ROA, CRL, manifest).
    assert_eq!(metadata(&r, "cachedir_new_files"), 11, "{}", String::from_utf8_lossy(&r.json));
    assert_eq!(metadata(&r, "elapsedtime"), r.elapsed.as_secs());
    assert!(r.cache_bytes > 0);
    assert_eq!(r.fetch.by_method_outcome[&("rrdp", "ok")], 1);
    assert_eq!(r.fetch.by_method_outcome[&("rsync", "ok")], 1);
    assert_eq!(r.fetch.by_method_outcome[&("https", "ok")], 1);
    r.publish_metrics();
    assert_eq!(irrd_metrics::RPKI_REPOS.with_label_values(&["rrdp", "ok"]).get(), 1);
    assert_eq!(irrd_metrics::RPKI_CACHE_BYTES.get(), r.cache_bytes as i64);
    assert_eq!(irrd_metrics::RPKI_RUN_SECONDS.get(), r.elapsed.as_secs() as i64);
    assert_eq!(irrd_metrics::RPKI_VRPS.with_label_values(&["synth"]).get(), 2);

    // A second run: RRDP unchanged, rsync skips what the valid tree holds; same output.
    let r2 = w.run().unwrap();
    assert_eq!(vrps(&r2), both());
}

#[test]
fn rrdp_down_falls_back_to_rsync() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    w.http.down();
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), both());
    // The TA from rsync after HTTPS failed; `rr` from daemon B after RRDP failed.
    assert_eq!((r.fetch.rrdp_fails, r.fetch.rrdp_repos), (1, 0), "{:?}", r.fetch);
    assert_eq!(r.fetch.rsync_repos, 3, "{:?}", r.fetch);
    assert_eq!(r.fetch.by_method_outcome[&("rsync", "ok")], 3);
    // a transport that failed over to another is not a failed repository
    assert_eq!(r.fetch.unsynced_repositories(), 0, "{:?}", r.fetch);
    assert!(w.cache().join(format!("{}/repo/rr/r2.roa", w.b.host())).is_file());
    // The failed RRDP repository is not kept (rpki-client clears it, and its cleanup drops it).
    assert!(files(&w.cache().join(".rrdp"), false).is_empty());
}

#[test]
fn both_down_uses_cache() {
    if !have_rsync() {
        return;
    }
    let mut w = World::new();
    let r1 = w.run().unwrap();
    let valid = files(&w.cache(), true);
    w.http.down();
    w.a.stop();
    w.b.stop();
    let r2 = w.run().unwrap();
    // Every fetch failed; the run still completes and publishes the cached set.
    assert_eq!(vrps(&r2), vrps(&r1));
    assert_eq!(r2.fetch.rrdp_fails, 1, "{:?}", r2.fetch);
    // rsync: the TA's rsync URI, module A, and `rr`'s fallback to module B.
    assert_eq!((r2.fetch.rsync_fails, r2.fetch.rsync_repos), (3, 0), "{:?}", r2.fetch);
    // the TA, module A and `rr`: each served from the cache
    assert_eq!(r2.fetch.unsynced_repositories(), 3, "{:?}", r2.fetch);
    assert_eq!(r1.fetch.unsynced_repositories(), 0, "{:?}", r1.fetch);
    assert_eq!(files(&w.cache(), true), valid, "the valid tree changed");
}

#[test]
fn cold_start_no_network_errs() {
    if !have_rsync() {
        return;
    }
    let mut w = World::new();
    w.http.down();
    w.a.stop();
    w.b.stop();
    match w.run() {
        Err(Error::TrustAnchors(t)) => assert_eq!(t, vec!["synth".to_string()]),
        other => panic!("expected a trust anchor failure, got {:?}", other.map(|r| r.output_stats)),
    }
    // Nothing but the cache marker, written first.
    let left: Vec<String> = files(&w.cache(), false).into_keys().collect();
    assert_eq!(left, [CACHE_MARKER], "{left:?}");
}

#[test]
fn ta_unavailable_leaves_cache_untouched() {
    if !have_rsync() {
        return;
    }
    let mut w = World::new();
    w.run().unwrap();
    let before = files(&w.cache(), true);
    // A second TAL that nothing serves and nothing cached.
    w.write_tal("gone", &[&w.http.uri("/gone/ta.cer")]);
    // Something a commit would bring into the valid tree: a new ROA at `rs`.
    w.s.roa(&mut w.rs, "r3.roa", 64502, &["10.1.0.0/16"]);
    w.publish("rs");
    match w.run() {
        Err(Error::TrustAnchors(t)) => assert_eq!(t, vec!["gone".to_string()]),
        other => panic!("expected a trust anchor failure, got {:?}", other.map(|r| r.output_stats)),
    }
    // No commit: neither the synth TAL's valid tree nor anything else changed.
    assert_eq!(files(&w.cache(), true), before);
}

/// Ruling R20 with a cached trust anchor that cannot be read (an I/O error, not a certificate that is there
/// but invalid) while the live fetch fails: unavailable, so the run fails and nothing is committed. Root
/// reads everything, so the failures are made with the file system's shape: `ta/synth` a regular file
/// (lstat of `ta/synth/ta.cer` fails with ENOTDIR), and `ta/synth/ta.cer` a directory.
#[test]
fn unreadable_cached_ta_is_unavailable() {
    if !have_rsync() {
        return;
    }
    for shape in ["parent is a file", "a directory"] {
        let mut w = World::new();
        w.run().unwrap();
        let ta = w.cache().join("ta/synth/ta.cer");
        assert!(ta.is_file());
        if shape == "a directory" {
            std::fs::remove_file(&ta).unwrap();
            std::fs::create_dir(&ta).unwrap();
            std::fs::write(ta.join("x"), b"x").unwrap();
        } else {
            std::fs::remove_dir_all(ta.parent().unwrap()).unwrap();
            std::fs::write(ta.parent().unwrap(), b"not a directory").unwrap();
        }
        let before = files(&w.cache(), false);
        w.http.down();
        w.a.stop();
        w.b.stop();
        match w.run() {
            Err(Error::TrustAnchors(t)) => assert_eq!(t, vec!["synth".to_string()], "{shape}"),
            other => panic!("{shape}: expected a trust anchor failure, got {:?}", other.map(|r| r.output_stats)),
        }
        assert_eq!(files(&w.cache(), false), before, "{shape}: the cache changed");
    }
}

#[test]
fn cancel_returns_cancelled() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    w.run().unwrap();
    let before = files(&w.cache(), true);
    w.http.set("/notify.xml", Resp::Drip { gap: Duration::from_millis(200), n: 1000 });
    let cancel = Arc::new(AtomicBool::new(false));
    let c = cancel.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(700));
        c.store(true, Ordering::Relaxed);
    });
    let start = Instant::now();
    let r = w.run_cfg(&w.config(), &cancel);
    t.join().unwrap();
    assert!(matches!(r, Err(Error::Cancelled)), "{:?}", r.map(|r| r.output_stats));
    assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
    assert_eq!(files(&w.cache(), true), before);
}

#[test]
fn path_traversal_sia_rejected() {
    if !have_rsync() {
        return;
    }
    let mut w = World::new();
    // A CA in the trust anchors' namespace (host "ta"), and one whose repository leaves the module.
    let ta_host = w.s.ca_at(&mut w.ta, 3, "evil", Res::all(), "ta", None, vec![]);
    let up = w.s.ca_at(&mut w.ta, 4, "up", Res::all(), &format!("{}/repo/../..", w.a.host()), None, vec![]);
    drop((ta_host, up));
    w.publish("ta");
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), both());
    let st = &r.output_stats;
    assert_eq!(st.rejected("repo", "repository host \"ta\" is reserved for trust anchors"), 1, "{:?}", st.rejected);
    assert_eq!(st.invalid_certificates, 1, "{:?}", st.rejected);
    // Nothing fetched for either: module A (TA and rs), RRDP for rr, the TA over HTTPS.
    assert_eq!((r.fetch.rsync_repos + r.fetch.rsync_fails, r.fetch.rrdp_repos, r.fetch.http_repos), (1, 1, 1));
    let c = w.cache();
    assert!(!c.join("ta/repo").exists() && !c.join(".rsync/ta").exists());
    // Nothing was written next to the cache.
    let mut top: Vec<_> = std::fs::read_dir(w.tmp.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    top.sort();
    assert_eq!(top, ["cache", "srv-a", "srv-b", "tals"]);
}

/// Carry item 9: the trust anchor over rsync by a file URI with a sub-path, `rsync_fetch(.., tr->uri, ..)`.
#[test]
fn ta_over_rsync_file_uri() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    std::fs::remove_file(w.tal_dir().join("synth.tal")).unwrap();
    w.write_tal("synth", &[&format!("rsync://{}/repo/tas/ta.cer", w.a.host())]);
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), both());
    assert_eq!((r.fetch.http_repos, r.fetch.rsync_repos), (0, 2), "{:?}", r.fetch);
    assert_eq!(std::fs::read(w.cache().join("ta/synth/ta.cer")).unwrap(), w.ta.cert);
    // Only the certificate, not the module, came down.
    assert!(!w.cache().join("ta/synth/tas").exists() && !w.cache().join("ta/synth/rs").exists());
}

/// Carry item 6: rsync with `--compare-dest` leaves out what the valid tree holds; the walk and the commit
/// find those files there.
#[test]
fn compare_dest_skips_are_found_in_valid_tree() {
    if !have_rsync() {
        return;
    }
    let mut w = World::new();
    w.http.down();
    let r1 = w.run().unwrap();
    assert_eq!(vrps(&r1), both());
    // Only `rs` changes: a new ROA, so a new CRL and manifest.
    w.s.roa(&mut w.rs, "r3.roa", 64502, &["10.1.0.0/16"]);
    w.publish("rs");
    let r2 = w.run().unwrap();
    let mut want = both();
    want.insert(1, (64502, "10.1.0.0/16".into(), "synth".into()));
    assert_eq!(vrps(&r2), want);
    // Moved in: `rs`'s r1.roa, r3.roa, ca.crl and ca.mft (all rewritten on the server). The TA's publication
    // point and `rr` were not transferred, so their files were found in the valid tree.
    assert_eq!(metadata(&r2, "cachedir_new_files"), 4, "{}", String::from_utf8_lossy(&r2.json));
    // Removed from the fresh trees unused: the trust anchor fetched again (no --compare-dest for it; the
    // identical cached one is kept, `proc_parser_ta_cmp`) and the two copies of it at the module's top,
    // which no manifest lists.
    assert_eq!(metadata(&r2, "cachedir_del_superfluous_files"), 3);
    assert!(files(&w.cache().join(".rsync"), false).is_empty());
}

/// Carry item 7: rsync runs without `--delete`; what the server dropped, and what it serves but no manifest
/// lists, does not survive the commit.
#[test]
fn stale_rsync_files_removed() {
    if !have_rsync() {
        return;
    }
    let mut w = World::new();
    w.http.down();
    w.run().unwrap();
    let rs_dir = w.module_a().join("rs");
    // r1.roa is withdrawn; junk.roa is served but listed nowhere.
    w.rs.files.retain(|(f, _)| f != "r1.roa");
    std::fs::remove_file(rs_dir.join("r1.roa")).unwrap();
    std::fs::write(rs_dir.join("junk.roa"), vec![0x30; 200]).unwrap();
    w.publish("rs");
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), vec![(64501, "192.0.2.0/24".into(), "synth".into())]);
    let valid_rs = w.cache().join(format!("{}/repo/rs", w.a.host()));
    assert!(!valid_rs.join("r1.roa").exists(), "withdrawn ROA kept");
    assert!(!valid_rs.join("junk.roa").exists(), "unlisted file moved into the valid tree");
    assert!(files(&w.cache().join(".rsync"), false).is_empty(), "stale files left in .rsync");
    assert!(metadata(&r, "cachedir_del_files") >= 1 && metadata(&r, "cachedir_del_superfluous_files") >= 1);
}

/// Carry item 8: a notification served one byte at a time never trips the 30 s I/O timeout; the repository
/// timeout (`repo_timeout`) aborts it and the repository falls back to rsync.
#[test]
fn slow_rrdp_trips_repo_timeout() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    w.http.set("/notify.xml", Resp::Drip { gap: Duration::from_millis(500), n: 1000 });
    let mut cfg = w.config();
    cfg.limits.repo_timeout = Duration::from_secs(2);
    let start = Instant::now();
    let r = w.run_cfg(&cfg, &AtomicBool::new(false)).unwrap();
    assert!(start.elapsed() < Duration::from_secs(15), "{:?}", start.elapsed());
    assert_eq!(vrps(&r), both());
    assert_eq!((r.fetch.rrdp_fails, r.fetch.rsync_repos), (1, 2), "{:?}", r.fetch);
}

/// Carry item 8: past the run's deadline (`timeout - repo_timeout / 2`) fetching stops: the slow repository
/// is given up without the rsync fallback and validated from the cache.
#[test]
fn deadline_stops_fetching() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    let r1 = w.run().unwrap();
    w.http.set("/notify.xml", Resp::Drip { gap: Duration::from_millis(500), n: 1000 });
    let mut cfg = w.config();
    // Deadline at 10 - 16 / 2 = 2 s; the repository alarm (16 s) never fires first.
    cfg.limits.timeout = Some(Duration::from_secs(10));
    cfg.limits.repo_timeout = Duration::from_secs(16);
    let start = Instant::now();
    let r = w.run_cfg(&cfg, &AtomicBool::new(false)).unwrap();
    assert!(start.elapsed() < Duration::from_secs(8), "{:?}", start.elapsed());
    assert_eq!(vrps(&r), vrps(&r1));
    // RRDP failed and rsync was not tried for `rr`: module A for the TA and `rs` only.
    assert_eq!((r.fetch.rrdp_fails, r.fetch.rsync_repos, r.fetch.rsync_fails), (1, 1, 0), "{:?}", r.fetch);
    // `rr` was given up at the deadline: not synced
    assert!(r.fetch.unsynced_repositories() >= 1, "{:?}", r.fetch);
}

/// Past `MAX_REPO_PER_TAL` (as past the deadline) fetching stops: the repositories found from then on are not
/// fetched at all (outcome `cache`) and count as not synced, like the ones whose sync failed.
#[test]
fn repositories_past_the_cap_are_not_synced() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    let r1 = w.run().unwrap();
    assert_eq!(r1.fetch.unsynced_repositories(), 0, "{:?}", r1.fetch);
    let mut cfg = w.config();
    cfg.limits.max_repo_per_tal = 1;
    let r = w.run_cfg(&cfg, &AtomicBool::new(false)).unwrap();
    let skipped = r.fetch.by_method_outcome.get(&("none", "cache")).copied().unwrap_or(0);
    assert!(skipped > 0, "{:?}", r.fetch);
    assert_eq!(r.fetch.unsynced_repositories(), skipped, "{:?}", r.fetch);
}

/// rpki-client's hard timeout (`alarm(timeout)`, "excessive runtime"): the run fails and publishes nothing.
#[test]
fn hard_timeout_errs() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    w.run().unwrap();
    let before = files(&w.cache(), true);
    // Both trust anchor URIs drip; the TA moves to the second at the deadline, and the hard timeout hits.
    std::fs::remove_file(w.tal_dir().join("synth.tal")).unwrap();
    w.write_tal("synth", &[&w.http.uri("/a/ta.cer"), &w.http.uri("/b/ta.cer")]);
    w.http.set("/a/ta.cer", Resp::Drip { gap: Duration::from_millis(300), n: 1000 });
    w.http.set("/b/ta.cer", Resp::Drip { gap: Duration::from_millis(300), n: 1000 });
    let mut cfg = w.config();
    cfg.limits.timeout = Some(Duration::from_secs(3));
    cfg.limits.repo_timeout = Duration::from_secs(4);
    let start = Instant::now();
    let r = w.run_cfg(&cfg, &AtomicBool::new(false));
    assert!(matches!(r, Err(Error::Timeout(_))), "{:?}", r.map(|r| r.output_stats));
    assert!(start.elapsed() < Duration::from_secs(8), "{:?}", start.elapsed());
    assert_eq!(files(&w.cache(), true), before);
}

/// Ruling R24: the commit deletes whatever in the cache the run did not use, so a run refuses a non-empty
/// directory without the marker (it may be anything: the IRR database, a home directory) and touches
/// nothing in it.
#[test]
fn foreign_cache_dir_refused() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    std::fs::create_dir_all(w.cache().join("db")).unwrap();
    std::fs::write(w.cache().join("db/CURRENT"), b"precious").unwrap();
    std::fs::write(w.cache().join("notes.txt"), b"mine").unwrap();
    let before = files(&w.cache(), false);
    match w.run() {
        Err(e @ Error::NotACache(_)) => assert!(e.to_string().contains(CACHE_MARKER), "{e}"),
        other => panic!("expected the cache to be refused, got {:?}", other.map(|r| r.output_stats)),
    }
    assert_eq!(files(&w.cache(), false), before, "the directory changed");
    // The operator marks it as the cache: the run goes ahead, and the stray files go with the cleanup.
    std::fs::write(w.cache().join(CACHE_MARKER), b"").unwrap();
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), both());
    assert!(!w.cache().join("notes.txt").exists());
}

/// An empty or missing cache directory is the cache: the marker is created before anything else, and the
/// commit's cleanup keeps it.
#[test]
fn empty_cache_dir_gets_marker() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    std::fs::create_dir_all(w.cache()).unwrap();
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), both());
    assert!(w.cache().join(CACHE_MARKER).is_file(), "marker created");
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), both());
    assert!(w.cache().join(CACHE_MARKER).is_file(), "marker survives the commit");
    // A marker that is not a regular file does not count.
    let w = World::new();
    std::fs::create_dir_all(w.cache()).unwrap();
    std::os::unix::fs::symlink("/", w.cache().join(CACHE_MARKER)).unwrap();
    assert!(matches!(w.run(), Err(Error::NotACache(_))));
    // A missing directory is created, with the marker.
    let w = World::new();
    w.run().unwrap();
    assert!(w.cache().join(CACHE_MARKER).is_file());
}

/// A log writer into a shared buffer.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The run-complete line carries what the commit did to the cache.
#[test]
fn run_complete_log_has_commit_counters() {
    if !have_rsync() {
        return;
    }
    // A scoped subscriber races with the other tests' threads over tracing's interest cache: this binary's
    // global one, with this run's lines told apart by a span (the calling thread logs the end of the run).
    static LOG: std::sync::OnceLock<LogBuf> = std::sync::OnceLock::new();
    let buf = LOG.get_or_init(|| {
        let buf = LogBuf::default();
        let b = buf.clone();
        tracing_subscriber::fmt().with_writer(move || b.clone()).with_ansi(false).init();
        buf
    });
    let w = World::new();
    let r = tracing::info_span!("commit_counters_test").in_scope(|| w.run()).unwrap();
    let log = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let line = log
        .lines()
        .find(|l| l.contains("commit_counters_test") && l.contains("RPKI: run complete"))
        .unwrap_or_else(|| panic!("{log}"));
    let c = &r.cachedir;
    for (k, v) in [
        ("new_files", c.new_files),
        ("del_files", c.del_files),
        ("del_dirs", c.del_dirs),
        ("extra_files", c.extra_files),
        ("del_extra_files", c.del_extra_files),
        ("invalid_withdrawn", c.invalid_withdrawn),
    ] {
        assert!(line.contains(&format!("{k}={v}")), "{k}: {line}");
    }
}

#[test]
fn bad_config_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let http = Http::https_as_plain_for_tests(Duration::from_secs(1), Duration::from_secs(1)).unwrap();
    let no = AtomicBool::new(false);
    let mut cfg = Config::new(tmp.path().join("tals"), tmp.path().join("cache"));
    std::fs::create_dir_all(&cfg.tal_dir).unwrap();
    assert!(matches!(run_with_http(&cfg, &http, NOW, &no), Err(Error::NoTals(_))));
    std::fs::write(cfg.tal_dir.join(".hidden.tal"), "x").unwrap();
    assert!(matches!(run_with_http(&cfg, &http, NOW, &no), Err(Error::NoTals(_))));
    std::fs::write(cfg.tal_dir.join("bad.tal"), "not a tal").unwrap();
    assert!(matches!(run_with_http(&cfg, &http, NOW, &no), Err(Error::Tal { .. })));
    cfg.max_parallel = 0;
    assert!(matches!(run_with_http(&cfg, &http, NOW, &no), Err(Error::Config(_))));
}

/// Two repositories (different modules, `rr` and `rr2`) under one notification URI share one RRDP sync.
#[test]
fn shared_notify_syncs_once() {
    if !have_rsync() {
        return;
    }
    let mut w = World::new();
    w.add_rr2();
    let r = w.run().unwrap();
    let mut want = both();
    want.insert(2, (64503, "198.51.100.0/24".into(), "synth".into()));
    assert_eq!(vrps(&r), want);
    assert_eq!((r.fetch.rrdp_repos, r.fetch.rrdp_fails), (1, 0), "{:?}", r.fetch);
    assert_eq!(r.fetch.by_method_outcome[&("rrdp", "ok")], 2);
    assert_eq!(r.output_stats.repositories, 4);
}

/// A panic in a sync fails that repository, which falls back to its cache; the run completes.
#[test]
fn sync_panic_falls_back_to_cache() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    let r1 = w.run().unwrap();
    // RRDP down, so `rr` falls back to rsync from daemon B, whose sync panics.
    w.http.down();
    test_hooks::panic_at(PanicSite::Sync, &format!("rsync://{}/", w.b.host()));
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), vrps(&r1));
    assert_eq!(r.fetch.panics, 1, "{:?}", r.fetch);
    assert_eq!(r.fetch.rsync_fails, 1, "{:?}", r.fetch);
    // The other syncs (the TA, module A) ran and succeeded.
    assert_eq!(r.fetch.rsync_repos, 2, "{:?}", r.fetch);
}

/// A panic in the walk's thread while a sync is running (a dripping notification) propagates promptly,
/// instead of hanging on the watchdog and the workers, and the cache lock is released.
#[test]
fn walk_panic_does_not_hang() {
    if !have_rsync() {
        return;
    }
    let mut w = World::new();
    w.add_rr2();
    w.http.set("/notify.xml", Resp::Drip { gap: Duration::from_millis(300), n: 1000 });
    // rr2 is looked up after rr, whose RRDP sync is then running.
    test_hooks::panic_at(PanicSite::Lookup, &format!("rsync://localhost:{}/", w.b.port));
    for _ in 0..2 {
        let start = Instant::now();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.run()));
        // Ok(Err(Busy)) the second time would mean the first run left its lock behind.
        assert!(r.is_err(), "expected the injected panic, got {:?}", r.map(|r| r.map(|r| r.output_stats)));
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
    }
}

/// The trust anchor over HTTPS is capped at MAX_FILE_SIZE while it streams (no Content-Length here); the
/// next URI (rsync) is used.
#[test]
fn oversized_ta_refused() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    w.http.set("/ta.cer", Resp::Big(irrd_rpki::cert::MAX_FILE_SIZE + 1));
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), both());
    assert_eq!((r.fetch.http_fails, r.fetch.http_repos, r.fetch.rsync_repos), (1, 0, 2), "{:?}", r.fetch);
    assert_eq!(r.fetch.by_method_outcome[&("rsync", "ok")], 2);
}

/// Ruling R20: a trust anchor that is present but invalid (here: not the TAL's key) takes only its own TAL
/// out; the others publish and the commit happens. (Unavailable both live and cached still fails the run:
/// `cold_start_no_network_errs`, `ta_unavailable_leaves_cache_untouched`.)
#[test]
fn invalid_ta_is_per_tal() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    let ta_https = w.http.uri("/ta.cer");
    let ta_rsync = format!("rsync://{}/repo/ta.cer", w.a.host());
    w.write_tal_key("bad", &[&ta_https, &ta_rsync], 5);
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), both());
    assert_eq!(r.output_stats.failed_tas, vec!["bad".to_string()]);
    assert!(r.output_stats.unavailable_tas.is_empty());
    let ta_rejects: u64 = r.output_stats.rejected.get("ta").map_or(0, |m| m.values().sum());
    assert_eq!(ta_rejects, 1, "{:?}", r.output_stats.rejected);
    assert!(metadata(&r, "cachedir_new_files") > 0);
    assert!(w.cache().join(format!("{}/repo/rs/r1.roa", w.a.host())).is_file());
}

fn sha256_hex(d: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, d).as_ref().iter().map(|b| format!("{b:02X}")).collect()
}

/// Full-size divergence (Task 13 live run): a run's commit moves the RRDP files it validated into the valid
/// tree, so the next delta replaces and withdraws files that are only there. rpki-client looks for them in
/// the RRDP tree, then the valid tree (`rrdp_handle_file`, `rrdp_filename(rr, uri, 1)`); a delta that
/// cannot find them fails and every run would refetch the snapshot. Here the snapshot is gone, so a delta
/// failure would show as an RRDP failure (and a fallback to rsync).
#[test]
fn rrdp_delta_applies_to_files_in_the_valid_tree() {
    if !have_rsync() {
        return;
    }
    let mut w = World::new();
    let r = w.run().unwrap();
    assert_eq!(vrps(&r), both());
    let host = w.b.host();
    let dir = w.srv_b().join(format!("{host}/repo/rr"));
    let valid = w.cache().join(format!("{host}/repo/rr"));
    let old: BTreeMap<String, Vec<u8>> =
        ["ca.mft", "ca.crl", "r2.roa"].iter().map(|f| (f.to_string(), std::fs::read(dir.join(f)).unwrap())).collect();
    for (f, d) in &old {
        assert_eq!(&std::fs::read(valid.join(f)).unwrap(), d, "{f} moved into the valid tree");
    }

    // Serial 2: r2.roa withdrawn, a new manifest and CRL.
    w.rr.files.retain(|(f, _)| f != "r2.roa");
    std::fs::remove_file(dir.join("r2.roa")).unwrap();
    w.publish("rr");
    let uri = |f: &str| format!("rsync://{host}/repo/rr/{f}");
    let mut delta = format!("<delta xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"2\">\n");
    for f in ["ca.mft", "ca.crl"] {
        let new = std::fs::read(dir.join(f)).unwrap();
        delta += &format!(
            "  <publish uri=\"{}\" hash=\"{}\">{}</publish>\n",
            uri(f),
            sha256_hex(&old[f]),
            irrd_rpki::b64::encode(&new)
        );
    }
    delta += &format!("  <withdraw uri=\"{}\" hash=\"{}\"/>\n</delta>\n", uri("r2.roa"), sha256_hex(&old["r2.roa"]));
    let note = format!(
        "<notification xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"2\">\n  <snapshot uri=\"{}\" hash=\"{}\"/>\n  <delta serial=\"2\" uri=\"{}\" hash=\"{}\"/>\n</notification>\n",
        w.http.uri("/snapshot-2.xml"),
        "00".repeat(32),
        w.http.uri("/delta-2.xml"),
        sha256_hex(delta.as_bytes())
    );
    w.http.set("/delta-2.xml", Resp::Ok(delta.into_bytes()));
    w.http.set("/notify.xml", Resp::Ok(note.into_bytes()));

    // A later run (`now` after the state's last reset, or the state is reinitialized).
    let mut cfg = w.config();
    cfg.limits.rrdp.now = Some(NOW + 60);
    let r = w.run_cfg(&cfg, &AtomicBool::new(false)).unwrap();
    assert_eq!((r.fetch.rrdp_repos, r.fetch.rrdp_fails), (1, 0), "{:?}", r.fetch);
    assert_eq!(vrps(&r), vec![(64500, "10.0.0.0/16".into(), "synth".into())]);
    assert_eq!(std::fs::read(valid.join("ca.mft")).unwrap(), std::fs::read(dir.join("ca.mft")).unwrap());
    // `repo_cleanup_rrdp`: the withdrawn ROA, unused, is gone from the valid tree and the RRDP tree (it is
    // not moved back into the RRDP tree as an unused file of an RRDP repository would be).
    let left: Vec<String> = files(&w.cache(), false).into_keys().filter(|f| f.ends_with("r2.roa")).collect();
    assert!(left.is_empty(), "{left:?}");
}

/// Each repository of the run is recorded with the method and outcome it is counted under, and a repository
/// that did not sync says why (the error as logged, at most 200 characters).
#[test]
fn run_records_each_repository_outcome() {
    if !have_rsync() {
        return;
    }
    let mut w = World::new();
    let r1 = w.run().unwrap();
    let counted = |r: &Run| r.fetch.by_method_outcome.values().sum::<u64>() as usize;
    assert_eq!(r1.fetch.repos.len(), counted(&r1), "{:?}", r1.fetch);
    // One entry per outcome, with its URI: the TA over HTTPS, `rr` over RRDP, module A over rsync.
    let one = |r: &Run, method: &str, outcome: &str| -> RepoOutcome {
        let v: Vec<_> = r.fetch.repos.iter().filter(|o| o.method == method && o.outcome == outcome).cloned().collect();
        assert_eq!(v.len(), 1, "{method}/{outcome} in {:?}", r.fetch.repos);
        v[0].clone()
    };
    assert_eq!(one(&r1, "https", "ok").uri, w.http.uri("/ta.cer"));
    assert!(one(&r1, "rrdp", "ok").uri.starts_with(&format!("rsync://{}/", w.b.host())), "{:?}", r1.fetch.repos);
    assert!(one(&r1, "rsync", "ok").uri.starts_with(&format!("rsync://{}/", w.a.host())), "{:?}", r1.fetch.repos);
    assert!(r1.fetch.repos.iter().all(|o| o.reason.is_none()), "{:?}", r1.fetch.repos);

    // Everything down: every repository fails and says why.
    w.http.down();
    w.a.stop();
    w.b.stop();
    let r2 = w.run().unwrap();
    assert_eq!(r2.fetch.repos.len(), counted(&r2), "{:?}", r2.fetch);
    assert_eq!(r2.fetch.repos.len(), 3);
    for o in &r2.fetch.repos {
        assert_eq!(o.outcome, "failed", "{o:?}");
        let why = o.reason.as_deref().unwrap_or_else(|| panic!("no reason: {o:?}"));
        assert!(!why.is_empty() && why.chars().count() <= 200, "{o:?}");
    }
    // `rr` fell back from RRDP to rsync, which failed too: it is the rsync module B's repository.
    assert!(r2.fetch.repos.iter().any(|o| o.uri.starts_with(&format!("rsync://{}/", w.b.host()))), "{:?}", r2.fetch.repos);
}

/// A repository not fetched at all (past the repository cap) is recorded as `none/cache` with the reason.
#[test]
fn repositories_not_fetched_say_so() {
    if !have_rsync() {
        return;
    }
    let w = World::new();
    w.run().unwrap();
    let mut cfg = w.config();
    cfg.limits.max_repo_per_tal = 1;
    let r = w.run_cfg(&cfg, &AtomicBool::new(false)).unwrap();
    let skipped: Vec<_> = r.fetch.repos.iter().filter(|o| o.method == "none").collect();
    assert!(!skipped.is_empty() && skipped.iter().all(|o| o.outcome == "cache" && o.reason.as_deref().is_some_and(|w| w.contains("not fetched"))), "{:?}", r.fetch.repos);
}
