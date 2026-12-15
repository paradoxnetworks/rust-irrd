//! RRDP sync against an in-process HTTP server (plain HTTP through the test-only `Http` constructor; the
//! production client is HTTPS only). The published objects are real RPKI objects from `tests/data/objects`,
//! so every hash in the documents is a real SHA-256.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use irrd_rpki::b64;
use irrd_rpki::rrdp::{sync, sync_tracked, Error, Http, Limits, RrdpOutcome};
use std::collections::BTreeSet;

const SESSION: &str = "9cc1e4ac-4a22-4f1c-8c4b-1c8fbd0f1c01";
const SESSION2: &str = "5d3e0d4e-2b1c-4a56-9f3e-0a7d1b6c2e11";
const T0: i64 = 1_800_000_000;

fn obj(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/objects").join(name)).unwrap()
}

fn sha256(d: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, d).as_ref().try_into().unwrap()
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02X}")).collect()
}

// ---- the HTTP fixture server ----

#[derive(Clone)]
enum Resp {
    Ok { body: Vec<u8>, last_modified: Option<String> },
    Status(u16),
    Redirect(String),
    /// Chunked transfer (no Content-Length): `n` chunks, `gap` apart.
    Chunked { chunk: Vec<u8>, n: usize, gap: Duration },
    /// Headers announcing a body, then silence.
    Stall,
}

type Routes = Arc<Mutex<HashMap<String, Resp>>>;
type Log = Arc<Mutex<Vec<(String, Option<String>)>>>;

struct Server {
    port: u16,
    routes: Routes,
    log: Log,
    stop: Arc<AtomicBool>,
}

impl Server {
    fn start() -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let port = l.local_addr().unwrap().port();
        let routes: Routes = Arc::default();
        let log: Log = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (r, lg, s) = (routes.clone(), log.clone(), stop.clone());
        std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                match l.accept() {
                    Ok((c, _)) => {
                        let (r, lg) = (r.clone(), lg.clone());
                        std::thread::spawn(move || {
                            let _ = handle(c, &r, &lg);
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Server { port, routes, log, stop }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn set(&self, path: &str, r: Resp) {
        self.routes.lock().unwrap().insert(path.to_string(), r);
    }

    fn ok(&self, path: &str, body: Vec<u8>) {
        self.set(path, Resp::Ok { body, last_modified: None });
    }

    fn requests(&self) -> Vec<(String, Option<String>)> {
        self.log.lock().unwrap().clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn handle(mut c: TcpStream, routes: &Routes, log: &Log) -> std::io::Result<()> {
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
    let ims = head
        .lines()
        .find_map(|l| l.strip_prefix("if-modified-since: ").or_else(|| l.strip_prefix("If-Modified-Since: ")))
        .map(|s| s.trim().to_string());
    log.lock().unwrap().push((path.clone(), ims.clone()));
    let resp = routes.lock().unwrap().get(&path).cloned();
    match resp {
        None => c.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        Some(Resp::Status(s)) => {
            c.write_all(format!("HTTP/1.1 {s} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
        }
        Some(Resp::Redirect(to)) => c.write_all(
            format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
        ),
        Some(Resp::Ok { body, last_modified }) => {
            if last_modified.is_some() && last_modified == ims {
                return c.write_all(b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n");
            }
            let lm = last_modified.map(|l| format!("Last-Modified: {l}\r\n")).unwrap_or_default();
            c.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{lm}Connection: close\r\n\r\n", body.len())
                    .as_bytes(),
            )?;
            c.write_all(&body)
        }
        Some(Resp::Chunked { chunk, n, gap }) => {
            c.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")?;
            for _ in 0..n {
                c.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())?;
                c.write_all(&chunk)?;
                c.write_all(b"\r\n")?;
                c.flush()?;
                std::thread::sleep(gap);
            }
            c.write_all(b"0\r\n\r\n")
        }
        Some(Resp::Stall) => {
            c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\nxx")?;
            c.flush()?;
            std::thread::sleep(Duration::from_secs(5));
            Ok(())
        }
    }
}

// ---- documents ----

const NS: &str = "http://www.ripe.net/rpki/rrdp";

fn snapshot_xml(session: &str, serial: i64, files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut s = format!("<?xml version=\"1.0\" encoding=\"US-ASCII\"?>\n<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{session}\" serial=\"{serial}\">\n");
    for (uri, data) in files {
        s += &format!("  <publish uri=\"{uri}\">{}</publish>\n", b64::encode(data));
    }
    s += "</snapshot>\n";
    s.into_bytes()
}

enum D<'a> {
    Add(&'a str, &'a [u8]),
    Upd(&'a str, &'a [u8], &'a [u8]),
    Del(&'a str, &'a [u8]),
}

fn delta_xml(session: &str, serial: i64, items: &[D]) -> Vec<u8> {
    let mut s = format!("<delta xmlns=\"{NS}\" version=\"1\" session_id=\"{session}\" serial=\"{serial}\">\n");
    for i in items {
        match i {
            D::Add(u, d) => s += &format!("  <publish uri=\"{u}\">{}</publish>\n", b64::encode(d)),
            D::Upd(u, old, new) => {
                s += &format!("  <publish uri=\"{u}\" hash=\"{}\">{}</publish>\n", hex(&sha256(old)), b64::encode(new))
            }
            D::Del(u, old) => s += &format!("  <withdraw uri=\"{u}\" hash=\"{}\"/>\n", hex(&sha256(old))),
        }
    }
    s += "</delta>\n";
    s.into_bytes()
}

/// What the notification file says and what the server holds.
struct Note {
    session: String,
    serial: i64,
    snapshot: Vec<u8>,
    /// serial, document
    deltas: Vec<(i64, Vec<u8>)>,
    /// Make the notification lie about the snapshot hash / the hash of the delta with this serial.
    wrong_snapshot_hash: bool,
    wrong_delta_hash: Option<i64>,
    last_modified: Option<String>,
    /// Do not register the snapshot (404).
    no_snapshot: bool,
}

impl Note {
    fn new(session: &str, serial: i64, snapshot: Vec<u8>) -> Note {
        Note {
            session: session.into(),
            serial,
            snapshot,
            deltas: vec![],
            wrong_snapshot_hash: false,
            wrong_delta_hash: None,
            last_modified: None,
            no_snapshot: false,
        }
    }

    fn delta(mut self, serial: i64, doc: Vec<u8>) -> Note {
        self.deltas.push((serial, doc));
        self
    }
}

struct Fixture {
    srv: Server,
    cache: tempfile::TempDir,
    notify: String,
    http: Http,
    clock: std::cell::Cell<i64>,
}

impl Fixture {
    fn new() -> Fixture {
        let srv = Server::start();
        let notify = srv.url("/rrdp/notification.xml");
        Fixture {
            srv,
            cache: tempfile::tempdir().unwrap(),
            notify,
            http: Http::plain_for_tests().unwrap(),
            clock: std::cell::Cell::new(T0),
        }
    }

    fn serve(&self, n: &Note) {
        let snap_url = self.srv.url(&format!("/rrdp/snapshot-{}.xml", n.serial));
        let snap_hash = if n.wrong_snapshot_hash { [0u8; 32] } else { sha256(&n.snapshot) };
        if !n.no_snapshot {
            self.srv.ok(&format!("/rrdp/snapshot-{}.xml", n.serial), n.snapshot.clone());
        }
        let mut xml = format!(
            "<notification xmlns=\"{NS}\" version=\"1\" session_id=\"{}\" serial=\"{}\">\n  <snapshot uri=\"{snap_url}\" hash=\"{}\"/>\n",
            n.session,
            n.serial,
            hex(&snap_hash)
        );
        for (s, doc) in &n.deltas {
            let path = format!("/rrdp/delta-{}-{s}.xml", n.session);
            self.srv.ok(&path, doc.clone());
            let h = if n.wrong_delta_hash == Some(*s) { [1u8; 32] } else { sha256(doc) };
            xml += &format!("  <delta serial=\"{s}\" uri=\"{}\" hash=\"{}\"/>\n", self.srv.url(&path), hex(&h));
        }
        xml += "</notification>\n";
        self.srv.set(
            "/rrdp/notification.xml",
            Resp::Ok { body: xml.into_bytes(), last_modified: n.last_modified.clone() },
        );
    }

    fn limits(&self) -> Limits {
        let t = self.clock.get();
        self.clock.set(t + 100);
        Limits { now: Some(t), random_reinit: false, ..Limits::default() }
    }

    fn sync(&self) -> Result<RrdpOutcome, Error> {
        self.sync_with(&self.limits())
    }

    fn sync_with(&self, l: &Limits) -> Result<RrdpOutcome, Error> {
        sync(&self.notify, self.cache.path(), &self.http, l, &AtomicBool::new(false))
    }

    /// [`sync_tracked`]: the outcome and the URIs withdrawn.
    fn sync_withdrawn(&self) -> (Result<RrdpOutcome, Error>, BTreeSet<String>) {
        let mut w = BTreeSet::from(["stale".to_string()]);
        let r = sync_tracked(&self.notify, self.cache.path(), &self.http, &self.limits(), &AtomicBool::new(false), &mut w);
        (r, w)
    }

    fn name(&self) -> String {
        hex(&sha256(self.notify.as_bytes()))
    }

    fn repo(&self) -> PathBuf {
        self.cache.path().join(".rrdp").join(self.name())
    }

    fn file(&self, rel: &str) -> Option<Vec<u8>> {
        std::fs::read(self.repo().join(rel)).ok()
    }

    fn state(&self) -> Vec<String> {
        std::fs::read_to_string(self.repo().join(".state")).unwrap().lines().map(str::to_string).collect()
    }

    /// Every file below the repository, relative, sorted.
    fn tree(&self) -> Vec<String> {
        fn walk(d: &Path, base: &Path, out: &mut Vec<String>) {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, base, out);
                } else {
                    out.push(p.strip_prefix(base).unwrap().display().to_string());
                }
            }
        }
        let mut v = vec![];
        walk(&self.repo(), &self.repo(), &mut v);
        v.sort();
        v
    }

    fn rrdp_entries(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.cache.path().join(".rrdp"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }
}

const A: &str = "rsync://rpki.example/repo/a.roa";
const B: &str = "rsync://rpki.example/repo/sub/b.crl";
const C: &str = "rsync://rpki.example/repo/c.mft";
const D1: &str = "rsync://rpki.example/repo/d.asa";

fn roa() -> Vec<u8> {
    obj("lir-ca.roa")
}
fn crl() -> Vec<u8> {
    obj("lir-ca.crl")
}
fn mft() -> Vec<u8> {
    obj("lir-ca.mft")
}
fn asa() -> Vec<u8> {
    obj("lir-ca.asa")
}

/// Sync a snapshot of A and B at serial 1.
fn base(f: &Fixture) {
    f.serve(&Note::new(SESSION, 1, snapshot_xml(SESSION, 1, &[(A, &roa()), (B, &crl())])));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
}

// ---- tests ----

#[test]
fn snapshot_then_delta() {
    let f = Fixture::new();
    base(&f);
    assert_eq!(f.file("rpki.example/repo/a.roa"), Some(roa()));
    assert_eq!(f.file("rpki.example/repo/sub/b.crl"), Some(crl()));
    let st = f.state();
    assert_eq!(&st[..2], &[SESSION.to_string(), "1".to_string()]);
    assert_eq!(st[3], "-");
    assert_eq!(st.len(), 4);

    // serial 2: add C, replace A
    let d2 = delta_xml(SESSION, 2, &[D::Add(C, &mft()), D::Upd(A, &roa(), &asa())]);
    f.serve(&Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[])).delta(2, d2.clone()));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Delta(1));
    assert_eq!(f.file("rpki.example/repo/a.roa"), Some(asa()));
    assert_eq!(f.file("rpki.example/repo/c.mft"), Some(mft()));
    assert_eq!(f.file("rpki.example/repo/sub/b.crl"), Some(crl()));
    let st = f.state();
    assert_eq!(&st[..2], &[SESSION.to_string(), "2".to_string()]);
    assert_eq!(st[4], format!("2 {}", hex(&sha256(&d2))));

    // serial 4: withdraw B, add D; two deltas. B stays until the run's commit removes it
    // (`repo_cleanup_rrdp`); the sync reports it.
    let d3 = delta_xml(SESSION, 3, &[D::Del(B, &crl())]);
    let d4 = delta_xml(SESSION, 4, &[D::Add(D1, &asa())]);
    f.serve(&Note::new(SESSION, 4, snapshot_xml(SESSION, 4, &[])).delta(2, d2).delta(3, d3).delta(4, d4));
    let (r, withdrawn) = f.sync_withdrawn();
    assert_eq!(r.unwrap(), RrdpOutcome::Delta(2));
    assert_eq!(withdrawn, BTreeSet::from([B.to_string()]));
    assert_eq!(
        f.tree(),
        [".state", "rpki.example/repo/a.roa", "rpki.example/repo/c.mft", "rpki.example/repo/d.asa", "rpki.example/repo/sub/b.crl"]
    );
    assert_eq!(f.state()[1], "4");
    // only the snapshot of serial 1 and the two deltas were fetched after it
    let reqs: Vec<String> = f.srv.requests().into_iter().map(|r| r.0).collect();
    assert!(!reqs.iter().any(|p| p == "/rrdp/snapshot-4.xml" || p == "/rrdp/snapshot-2.xml"), "{reqs:?}");
    // staging and old directories are gone
    assert_eq!(f.rrdp_entries(), [f.name()]);
}

#[test]
fn unchanged_when_serial_is_not_ahead() {
    let f = Fixture::new();
    base(&f);
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Unchanged);
    // our serial may be up to 2 ahead of the notification's
    let mut n = Note::new(SESSION, 5, snapshot_xml(SESSION, 5, &[(A, &roa())]));
    n.deltas = vec![];
    f.serve(&n);
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    f.serve(&Note::new(SESSION, 3, snapshot_xml(SESSION, 3, &[(C, &mft())])));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Unchanged);
    assert_eq!(f.state()[1], "5");
    // 3 ahead: the snapshot
    f.serve(&Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[(C, &mft())])));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.state()[1], "2");
    assert_eq!(f.tree(), [".state", "rpki.example/repo/c.mft"]);
}

#[test]
fn not_modified_uses_if_modified_since() {
    let f = Fixture::new();
    let lm = "Wed, 03 Dec 2026 10:00:00 GMT".to_string();
    let mut n = Note::new(SESSION, 1, snapshot_xml(SESSION, 1, &[(A, &roa())]));
    n.last_modified = Some(lm.clone());
    f.serve(&n);
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.state()[3], lm);
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Unchanged);
    let reqs = f.srv.requests();
    let notif: Vec<_> = reqs.iter().filter(|r| r.0 == "/rrdp/notification.xml").collect();
    assert_eq!(notif.len(), 2);
    assert_eq!(notif[0].1, None);
    assert_eq!(notif[1].1.as_deref(), Some(lm.as_str()));
    // the snapshot was not fetched again
    assert_eq!(reqs.iter().filter(|r| r.0 == "/rrdp/snapshot-1.xml").count(), 1);
}

#[test]
fn session_change_takes_snapshot() {
    let f = Fixture::new();
    base(&f);
    let d2 = delta_xml(SESSION2, 2, &[D::Add(C, &mft())]);
    f.serve(&Note::new(SESSION2, 2, snapshot_xml(SESSION2, 2, &[(D1, &asa())])).delta(2, d2));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.tree(), [".state", "rpki.example/repo/d.asa"]);
    assert_eq!(&f.state()[..2], &[SESSION2.to_string(), "2".to_string()]);
}

#[test]
fn delta_gap_takes_snapshot() {
    let f = Fixture::new();
    base(&f);
    // our serial 1; the notification lists deltas 3 and 4 only: no delta 2
    let d3 = delta_xml(SESSION, 3, &[D::Add(C, &mft())]);
    let d4 = delta_xml(SESSION, 4, &[D::Add(D1, &asa())]);
    f.serve(&Note::new(SESSION, 4, snapshot_xml(SESSION, 4, &[(C, &mft())])).delta(3, d3).delta(4, d4));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.tree(), [".state", "rpki.example/repo/c.mft"]);
    assert_eq!(f.state()[1], "4");
}

#[test]
fn serial_going_backwards_takes_snapshot() {
    let f = Fixture::new();
    f.serve(&Note::new(SESSION, 10, snapshot_xml(SESSION, 10, &[(A, &roa())])));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    f.serve(&Note::new(SESSION, 5, snapshot_xml(SESSION, 5, &[(C, &mft())])));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.state()[1], "5");
    assert_eq!(f.tree(), [".state", "rpki.example/repo/c.mft"]);
}

#[test]
fn changed_delta_takes_snapshot() {
    // A delta we hold a hash for may not change (`unexpected delta mutation`).
    let f = Fixture::new();
    base(&f);
    let d2 = delta_xml(SESSION, 2, &[D::Add(C, &mft())]);
    let d3 = delta_xml(SESSION, 3, &[D::Add(D1, &asa())]);
    f.serve(&Note::new(SESSION, 3, snapshot_xml(SESSION, 3, &[])).delta(2, d2.clone()).delta(3, d3));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Delta(2));
    assert_eq!(f.state().len(), 6);
    // serial 4; delta 3 is now a different document, delta 4 is new: the state lists 2 and 3, so the
    // changed 3 is caught
    let d3b = delta_xml(SESSION, 3, &[D::Add(A, &roa())]);
    let d4 = delta_xml(SESSION, 4, &[D::Add(B, &crl())]);
    f.serve(&Note::new(SESSION, 4, snapshot_xml(SESSION, 4, &[(A, &roa())])).delta(2, d2).delta(3, d3b).delta(4, d4));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.tree(), [".state", "rpki.example/repo/a.roa"]);
}

#[test]
fn bad_snapshot_hash_keeps_previous() {
    let f = Fixture::new();
    base(&f);
    let before = (f.tree(), f.state());
    let mut n = Note::new(SESSION2, 7, snapshot_xml(SESSION2, 7, &[(C, &mft())]));
    n.wrong_snapshot_hash = true;
    f.serve(&n);
    let e = f.sync().unwrap_err();
    assert!(matches!(e, Error::Digest(_)), "{e}");
    assert_eq!((f.tree(), f.state()), before);
    assert_eq!(f.file("rpki.example/repo/a.roa"), Some(roa()));
    assert_eq!(f.rrdp_entries(), [f.name()]);
}

#[test]
fn bad_delta_hash_falls_back_to_snapshot() {
    let f = Fixture::new();
    base(&f);
    let d2 = delta_xml(SESSION, 2, &[D::Add(C, &mft())]);
    let mut n = Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[(C, &mft())])).delta(2, d2);
    n.wrong_delta_hash = Some(2);
    f.serve(&n);
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.tree(), [".state", "rpki.example/repo/c.mft"]);
}

#[test]
fn withdraw_hash_mismatch_rejected() {
    let f = Fixture::new();
    base(&f);
    let before = (f.tree(), f.state());
    // the withdraw names the hash of another file
    let d2 = delta_xml(SESSION, 2, &[D::Add(C, &mft()), D::Del(A, &crl())]);
    let mut n = Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[(C, &mft())])).delta(2, d2);
    // no snapshot to fall back to
    n.no_snapshot = true;
    f.serve(&n);
    match f.sync().unwrap_err() {
        Error::AfterDeltaFailure { delta, .. } => {
            assert!(matches!(*delta, Error::Publish(ref m) if m.contains("bad file digest")), "{delta}")
        }
        e => panic!("{e}"),
    }
    assert_eq!((f.tree(), f.state()), before);
    assert_eq!(f.file("rpki.example/repo/a.roa"), Some(roa()));
    assert!(f.file("rpki.example/repo/c.mft").is_none());

    // with a good snapshot rpki-client's fallback applies: the result is the snapshot
    let d2 = delta_xml(SESSION, 2, &[D::Del(A, &crl())]);
    f.serve(&Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[(C, &mft())])).delta(2, d2));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.tree(), [".state", "rpki.example/repo/c.mft"]);
}

#[test]
fn delta_publish_rules() {
    // each bad delta fails on its own and (with no snapshot) leaves the repository alone
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("update hash mismatch", delta_xml(SESSION, 2, &[D::Upd(A, &crl(), &asa())]), "bad file digest"),
        ("update of a missing file", delta_xml(SESSION, 2, &[D::Upd(C, &mft(), &asa())]), "does not exist"),
        ("withdraw of a missing file", delta_xml(SESSION, 2, &[D::Del(C, &mft())]), "does not exist"),
        ("add of an existing file", delta_xml(SESSION, 2, &[D::Add(A, &roa())]), "duplicate publish"),
        ("add below a file", delta_xml(SESSION, 2, &[D::Add("rsync://rpki.example/repo/a.roa/x", &roa())]), "conflicts"),
        ("add over a directory", delta_xml(SESSION, 2, &[D::Add("rsync://rpki.example/repo/sub", &roa())]), "directory"),
        ("host ta", delta_xml(SESSION, 2, &[D::Add("rsync://ta/repo/x.roa", &roa())]), "reserved"),
        ("too small", delta_xml(SESSION, 2, &[D::Add(C, b"tiny")]), "too small"),
        ("empty delta", delta_xml(SESSION, 2, &[]), "empty delta"),
    ];
    for (what, d2, want) in cases {
        let f = Fixture::new();
        base(&f);
        let before = (f.tree(), f.state());
        let mut n = Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[])).delta(2, d2);
        n.no_snapshot = true;
        f.serve(&n);
        match f.sync() {
            Err(Error::AfterDeltaFailure { delta, .. }) => {
                assert!(delta.to_string().contains(want), "{what}: {delta}")
            }
            other => panic!("{what}: {other:?}"),
        }
        assert_eq!((f.tree(), f.state()), before, "{what}");
    }
}

#[test]
fn publish_uri_safety_in_snapshot() {
    for (what, uri, want) in [
        ("dot dot", "rsync://rpki.example/repo/../../x.roa", "attribute 'uri'"),
        ("dot file", "rsync://rpki.example/.state", "attribute 'uri'"),
        ("not rsync", "https://rpki.example/repo/x.roa", "attribute 'uri'"),
        ("host ta", "rsync://ta/ripe/x.cer", "reserved"),
        ("host alone", "rsync://rpki.example", "cache path"),
        ("empty component", "rsync://rpki.example/repo//x.roa", "cache path"),
        ("backslash", "rsync://rpki.example/repo\\x.roa", "cache path"),
    ] {
        let f = Fixture::new();
        base(&f);
        let before = (f.tree(), f.state());
        f.serve(&Note::new(SESSION2, 2, snapshot_xml(SESSION2, 2, &[(uri, &roa())])));
        let e = f.sync().unwrap_err();
        assert!(e.to_string().contains(want), "{what}: {e}");
        assert_eq!((f.tree(), f.state()), before, "{what}");
        assert!(!f.cache.path().join("x.roa").exists());
    }
}

#[test]
fn snapshot_duplicate_publish_rejected() {
    let f = Fixture::new();
    f.serve(&Note::new(SESSION, 1, snapshot_xml(SESSION, 1, &[(A, &roa()), (A, &roa())])));
    let e = f.sync().unwrap_err();
    assert!(matches!(e, Error::Publish(ref m) if m.contains("duplicate")), "{e}");
    assert!(!f.repo().exists());
    assert_eq!(f.rrdp_entries(), Vec::<String>::new());
}

#[test]
fn symlink_in_repository_is_not_followed() {
    let f = Fixture::new();
    base(&f);
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("victim"), b"untouched").unwrap();
    std::os::unix::fs::symlink(outside.path(), f.repo().join("rpki.example/repo/link")).unwrap();
    // The delta path refuses a repository that holds a symlink; the snapshot then replaces the tree.
    let d2 = delta_xml(SESSION, 2, &[D::Add("rsync://rpki.example/repo/link/victim", &roa())]);
    f.serve(&Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[(C, &mft())])).delta(2, d2));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(std::fs::read(outside.path().join("victim")).unwrap(), b"untouched");
    assert_eq!(f.tree(), [".state", "rpki.example/repo/c.mft"]);
}

#[test]
fn doctype_rejected() {
    // in the notification
    let f = Fixture::new();
    base(&f);
    let before = (f.tree(), f.state());
    f.srv.ok(
        "/rrdp/notification.xml",
        format!("<!DOCTYPE notification [<!ENTITY x \"y\">]>\n<notification xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"2\"/>").into_bytes(),
    );
    let e = f.sync().unwrap_err();
    assert!(matches!(e, Error::Xml(_, ref x) if x.reason == "DOCTYPE not allowed"), "{e}");
    assert_eq!((f.tree(), f.state()), before);

    // in the snapshot (the hash is right, so only the DOCTYPE can be the reason)
    let mut snap = b"<!DOCTYPE snapshot>\n".to_vec();
    snap.extend(snapshot_xml(SESSION2, 3, &[(C, &mft())]));
    f.serve(&Note::new(SESSION2, 3, snap));
    let e = f.sync().unwrap_err();
    assert!(matches!(e, Error::Xml(_, ref x) if x.reason == "DOCTYPE not allowed"), "{e}");
    assert_eq!((f.tree(), f.state()), before);

    // in a delta (no snapshot to fall back to)
    let mut d = b"<!DOCTYPE delta>".to_vec();
    d.extend(delta_xml(SESSION, 2, &[D::Add(C, &mft())]));
    let mut n = Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[])).delta(2, d);
    n.no_snapshot = true;
    f.serve(&n);
    match f.sync().unwrap_err() {
        Error::AfterDeltaFailure { delta, .. } => {
            assert!(matches!(*delta, Error::Xml(_, ref x) if x.reason == "DOCTYPE not allowed"), "{delta}")
        }
        e => panic!("{e}"),
    }
    assert_eq!((f.tree(), f.state()), before);
}

#[test]
fn schema_violations_rejected() {
    let bad_snapshots: Vec<(&str, String, &str)> = vec![
        ("unknown element", format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\"><extra/></snapshot>"), "unexpected elem"),
        ("unknown attribute", format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\" foo=\"x\"></snapshot>"), "non conforming attribute 'foo'"),
        ("missing serial", format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\"></snapshot>"), "incomplete"),
        ("wrong namespace", format!("<snapshot xmlns=\"urn:x\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\"></snapshot>"), "non conforming attribute 'xmlns'"),
        ("session mismatch", format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION2}\" serial=\"1\"></snapshot>"), "session_id mismatch"),
        ("serial mismatch", format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"2\"></snapshot>"), "serial mismatch"),
        ("entity", format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\">&foo;</snapshot>"), "undefined entity"),
        ("unclosed", format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\">"), "unexpected end"),
        ("bad base64", format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\"><publish uri=\"{A}\">{}</publish></snapshot>", "!".repeat(200)), "bad base64"),
        ("nested publish", format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\"><publish uri=\"{A}\"><publish uri=\"{B}\"/></publish></snapshot>"), "entered publish elem unexpectedly"),
        ("withdraw in snapshot", format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\"><withdraw uri=\"{A}\" hash=\"{}\"/></snapshot>", "0".repeat(64)), "unexpected elem"),
        ("not ascii", format!("<snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\">\u{e9}</snapshot>"), "non-ASCII"),
    ];
    for (what, doc, want) in bad_snapshots {
        let f = Fixture::new();
        f.serve(&Note::new(SESSION, 1, doc.into_bytes()));
        let e = f.sync().unwrap_err();
        assert!(e.to_string().contains(want), "{what}: {e}");
        assert!(!f.repo().exists(), "{what}");
    }
    // accepted: a bogus xmlns on publish, entities in attributes, comments
    let f = Fixture::new();
    let doc = format!(
        "<?xml version=\"1.0\"?><!-- c --><snapshot xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\"><publish xmlns=\"x\" uri=\"rsync://rpki.example/repo/a&#46;roa\">{}</publish></snapshot>",
        b64::encode(&roa())
    );
    f.serve(&Note::new(SESSION, 1, doc.into_bytes()));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.file("rpki.example/repo/a.roa"), Some(roa()));

    let bad_notifications: Vec<(&str, String, &str)> = vec![
        ("no snapshot", format!("<notification xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\"></notification>"), "exited notification elem"),
        ("version 2", format!("<notification xmlns=\"{NS}\" version=\"2\" session_id=\"{SESSION}\" serial=\"1\"></notification>"), "non conforming attribute 'version'"),
        ("uuid v1", "<notification xmlns=\"http://www.ripe.net/rpki/rrdp\" version=\"1\" session_id=\"9cc1e4ac-4a22-1f1c-8c4b-1c8fbd0f1c01\" serial=\"1\"></notification>".into(), "non conforming attribute 'session_id'"),
        ("snapshot other origin", format!("<notification xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\"><snapshot uri=\"http://127.0.0.2/s.xml\" hash=\"{}\"/></notification>", "0".repeat(64)), "non conforming attribute 'uri'"),
        ("short hash", format!("<notification xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\"><snapshot uri=\"URL\" hash=\"abcd\"/></notification>"), "non conforming attribute 'hash'"),
    ];
    for (what, doc, want) in bad_notifications {
        let f = Fixture::new();
        f.srv.ok("/rrdp/notification.xml", doc.replace("URL", &f.srv.url("/s.xml")).into_bytes());
        let e = f.sync().unwrap_err();
        assert!(e.to_string().contains(want), "{what}: {e}");
    }

    // delta list with a hole, duplicate serial, serial above the notification's
    let snap = f.srv.url("/s.xml");
    let h = "0".repeat(64);
    let head = format!("<notification xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"5\"><snapshot uri=\"{snap}\" hash=\"{h}\"/>");
    for (what, deltas, want) in [
        ("hole", vec![3, 5], "holes"),
        ("duplicate", vec![3, 3], "duplicate delta serial"),
        ("above", vec![6], "bad delta serial"),
    ] {
        let mut x = head.clone();
        for s in deltas {
            x += &format!("<delta serial=\"{s}\" uri=\"{}\" hash=\"{h}\"/>", f.srv.url("/d.xml"));
        }
        x += "</notification>";
        f.srv.ok("/rrdp/notification.xml", x.into_bytes());
        let e = f.sync().unwrap_err();
        assert!(e.to_string().contains(want), "{what}: {e}");
    }
}

#[test]
fn oversized_body_rejected() {
    let f = Fixture::new();
    base(&f);
    let before = (f.tree(), f.state());
    let l = Limits { max_body: 4096, ..f.limits() };

    // a snapshot that announces its size
    let big = snapshot_xml(SESSION2, 2, &[(C, &mft()), (D1, &asa()), (A, &roa())]);
    assert!(big.len() > 4096);
    f.serve(&Note::new(SESSION2, 2, big));
    let e = f.sync_with(&l).unwrap_err();
    assert!(matches!(e, Error::Http(ref m) if m.contains("Content-Length")), "{e}");
    assert_eq!((f.tree(), f.state()), before);

    // a snapshot that does not (chunked), and goes on and on
    let n = Note::new(SESSION2, 2, snapshot_xml(SESSION2, 2, &[]));
    f.serve(&n);
    f.set_chunked_snapshot(2, b"<!-- padding padding padding padding padding -->".to_vec(), 400);
    let e = f.sync_with(&l).unwrap_err();
    assert!(matches!(e, Error::TooLarge(4096)), "{e}");
    assert_eq!((f.tree(), f.state()), before);

    // and a notification
    f.srv.set("/rrdp/notification.xml", Resp::Chunked { chunk: b"<!-- x -->".repeat(100), n: 50, gap: Duration::ZERO });
    let e = f.sync_with(&l).unwrap_err();
    assert!(matches!(e, Error::TooLarge(4096)), "{e}");
    assert_eq!((f.tree(), f.state()), before);
}

impl Fixture {
    /// Replace the snapshot of `serial` by an endless chunked body. The notification must list the
    /// snapshot hash of whatever was served before; the body is cut off by the limit before the hash matters.
    fn set_chunked_snapshot(&self, serial: i64, chunk: Vec<u8>, n: usize) {
        self.srv.set(&format!("/rrdp/snapshot-{serial}.xml"), Resp::Chunked { chunk, n, gap: Duration::ZERO });
    }
}

#[test]
fn http_status_and_transport_errors_keep_previous() {
    let f = Fixture::new();
    base(&f);
    let before = (f.tree(), f.state());
    f.srv.set("/rrdp/notification.xml", Resp::Status(500));
    let e = f.sync().unwrap_err();
    assert!(matches!(e, Error::Http(ref m) if m.contains("500")), "{e}");
    f.srv.set("/rrdp/notification.xml", Resp::Status(404));
    assert!(matches!(f.sync().unwrap_err(), Error::Http(_)));
    // a 304 nobody asked for is no success either
    f.srv.set("/rrdp/notification.xml", Resp::Status(304));
    assert!(matches!(f.sync().unwrap_err(), Error::Http(_)));
    // nothing listens
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let e = sync(
        &format!("http://127.0.0.1:{dead}/n.xml"),
        f.cache.path(),
        &f.http,
        &f.limits(),
        &AtomicBool::new(false),
    )
    .unwrap_err();
    assert!(matches!(e, Error::Http(_)), "{e}");
    assert_eq!((f.tree(), f.state()), before);
}

#[test]
fn redirects_same_origin_only_and_bounded() {
    let f = Fixture::new();
    let n = Note::new(SESSION, 1, snapshot_xml(SESSION, 1, &[(A, &roa())]));
    f.serve(&n);
    // follow: notification.xml -> r1 -> real one
    let real = f.srv.routes.lock().unwrap().get("/rrdp/notification.xml").cloned().unwrap();
    f.srv.set("/real.xml", real);
    f.srv.set("/rrdp/notification.xml", Resp::Redirect("/r1.xml".into()));
    f.srv.set("/r1.xml", Resp::Redirect(f.srv.url("/real.xml")));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);

    // a redirect to another origin (another port on localhost) is refused
    let other = Server::start();
    other.ok("/x.xml", b"<a/>".to_vec());
    let g = Fixture::new();
    g.srv.set("/rrdp/notification.xml", Resp::Redirect(other.url("/x.xml")));
    let e = g.sync().unwrap_err();
    assert!(e.to_string().contains("cross origin"), "{e}");
    assert!(other.requests().is_empty());

    // 11 redirects are followed, the 12th is not
    let h = Fixture::new();
    for i in 0..11 {
        h.srv.set(&if i == 0 { "/rrdp/notification.xml".to_string() } else { format!("/hop{i}") }, Resp::Redirect(format!("/hop{}", i + 1)));
    }
    // 11 redirects: notification -> hop1 -> ... -> hop11 (the file); needs the snapshot too
    h.srv.ok("/rrdp/snapshot-1.xml", snapshot_xml(SESSION, 1, &[(A, &roa())]));
    h.srv.set(
        "/hop11",
        Resp::Ok {
            body: format!(
                "<notification xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\"><snapshot uri=\"{}\" hash=\"{}\"/></notification>",
                h.srv.url("/rrdp/snapshot-1.xml"),
                hex(&sha256(&snapshot_xml(SESSION, 1, &[(A, &roa())])))
            )
            .into_bytes(),
            last_modified: None,
        },
    );
    assert_eq!(h.sync().unwrap(), RrdpOutcome::Snapshot);
    let k = Fixture::new();
    for i in 0..12 {
        k.srv.set(&if i == 0 { "/rrdp/notification.xml".to_string() } else { format!("/hop{i}") }, Resp::Redirect(format!("/hop{}", i + 1)));
    }
    let e = k.sync().unwrap_err();
    assert!(e.to_string().contains("too many redirections"), "{e}");
}

#[test]
fn plain_http_refused_by_default() {
    let srv = Server::start();
    let cache = tempfile::tempdir().unwrap();
    let http = Http::new().unwrap();
    let e = sync(&srv.url("/n.xml"), cache.path(), &http, &Limits::default(), &AtomicBool::new(false)).unwrap_err();
    assert!(matches!(e, Error::NotifyUri(ref m) if m.contains("https")), "{e}");
    assert!(srv.requests().is_empty());
    assert!(!cache.path().join(".rrdp").exists());
    // other bad notification URIs
    for u in ["https://", "https://host", "ftp://host/x", "rsync://host/x", "https://host/a/../b", "https://ho st/x"] {
        let e = sync(u, cache.path(), &http, &Limits::default(), &AtomicBool::new(false)).unwrap_err();
        assert!(matches!(e, Error::NotifyUri(_)), "{u}: {e}");
    }
}

#[test]
fn plain_http_snapshot_uri_in_https_notification_would_be_refused() {
    // The notification came from a plain-http test server, so snapshot URIs must be http on the same
    // origin; one that names another origin is refused when the notification is parsed.
    let f = Fixture::new();
    f.srv.ok(
        "/rrdp/notification.xml",
        format!(
            "<notification xmlns=\"{NS}\" version=\"1\" session_id=\"{SESSION}\" serial=\"1\"><snapshot uri=\"http://localhost:{}/s.xml\" hash=\"{}\"/></notification>",
            f.srv.port,
            "0".repeat(64)
        )
        .into_bytes(),
    );
    let e = f.sync().unwrap_err();
    assert!(e.to_string().contains("non conforming attribute 'uri'"), "{e}");
}

#[test]
fn crash_mid_apply_leaves_repo_intact() {
    let f = Fixture::new();
    base(&f);
    let before = (f.tree(), f.state());
    let rrdp = f.cache.path().join(".rrdp");
    let name = f.name();

    // A crash during apply left a half-written staging directory next to the repository: the walk's view
    // (the repository directory) is untouched, and the next sync removes the leftover.
    let staging = rrdp.join(format!("{name}.staging"));
    std::fs::create_dir_all(staging.join("rpki.example/repo")).unwrap();
    std::fs::write(staging.join("rpki.example/repo/a.roa"), b"half").unwrap();
    std::fs::write(staging.join(".state"), "garbage").unwrap();
    assert_eq!((f.tree(), f.state()), before);
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Unchanged);
    assert!(!staging.exists());
    assert_eq!((f.tree(), f.state()), before);

    // ... and a new update does not trip over a leftover that is a file or a symlink either
    std::fs::write(&staging, b"a file").unwrap();
    let d2 = delta_xml(SESSION, 2, &[D::Add(C, &mft())]);
    f.serve(&Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[])).delta(2, d2));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Delta(1));
    assert!(!staging.exists());
    std::os::unix::fs::symlink(f.cache.path(), &staging).unwrap();
    let d3 = delta_xml(SESSION, 3, &[D::Add(D1, &asa())]);
    let d2 = delta_xml(SESSION, 2, &[D::Add(C, &mft())]);
    f.serve(&Note::new(SESSION, 3, snapshot_xml(SESSION, 3, &[])).delta(2, d2).delta(3, d3));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Delta(1));
    assert!(!staging.exists());
    assert!(f.cache.path().join(".rrdp").exists());
    assert_eq!(f.tree(), [".state", "rpki.example/repo/a.roa", "rpki.example/repo/c.mft", "rpki.example/repo/d.asa", "rpki.example/repo/sub/b.crl"]);

    // A crash between the two renames of the swap leaves only `<hash>.old`: it is the repository.
    let repo = f.repo();
    let old = rrdp.join(format!("{name}.old"));
    std::fs::rename(&repo, &old).unwrap();
    let state_before = std::fs::read_to_string(old.join(".state")).unwrap();
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Unchanged);
    assert!(!old.exists());
    assert_eq!(std::fs::read_to_string(repo.join(".state")).unwrap(), state_before);
    assert_eq!(f.file("rpki.example/repo/c.mft"), Some(mft()));

    // A crash after the swap but before the old tree was removed leaves both: the repository wins.
    std::fs::create_dir_all(old.join("stale")).unwrap();
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Unchanged);
    assert!(!old.exists());
}

#[test]
fn failed_snapshot_into_empty_cache_leaves_nothing() {
    let f = Fixture::new();
    let mut n = Note::new(SESSION, 1, snapshot_xml(SESSION, 1, &[(A, &roa())]));
    n.wrong_snapshot_hash = true;
    f.serve(&n);
    assert!(matches!(f.sync().unwrap_err(), Error::Digest(_)));
    assert!(!f.repo().exists());
    assert_eq!(f.rrdp_entries(), Vec::<String>::new());
}

#[test]
fn cancel_stops_the_sync() {
    let f = Fixture::new();
    base(&f);
    let before = (f.tree(), f.state());
    // before anything starts
    let yes = AtomicBool::new(true);
    let e = sync(&f.notify, f.cache.path(), &f.http, &f.limits(), &yes).unwrap_err();
    assert!(matches!(e, Error::Cancelled), "{e}");
    // in the middle of a slow body
    f.serve(&Note::new(SESSION2, 2, snapshot_xml(SESSION2, 2, &[])));
    f.srv.set("/rrdp/notification.xml", Resp::Chunked { chunk: b"<!-- x -->".to_vec(), n: 1000, gap: Duration::from_millis(5) });
    let cancel = Arc::new(AtomicBool::new(false));
    let c2 = cancel.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        c2.store(true, Ordering::Relaxed);
    });
    let started = std::time::Instant::now();
    let e = sync(&f.notify, f.cache.path(), &f.http, &f.limits(), &cancel).unwrap_err();
    t.join().unwrap();
    assert!(matches!(e, Error::Cancelled), "{e}");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!((f.tree(), f.state()), before);
}

#[test]
fn io_timeout_is_idle_not_total() {
    // 1 s idle timeout: a body that takes 2.4 s but never pauses 1 s is fine, a stall is not.
    let srv = Server::start();
    let http = Http::plain_with_timeouts(Duration::from_secs(1), Duration::from_secs(1)).unwrap();
    srv.set("/stall.xml", Resp::Stall);
    let t = std::time::Instant::now();
    assert!(http_get_all(&http, &srv.url("/stall.xml")).is_err(), "a stalled body must time out");
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    srv.set("/slow.xml", Resp::Chunked { chunk: b"0123456789".to_vec(), n: 8, gap: Duration::from_millis(300) });
    let t = std::time::Instant::now();
    let got = http_get_all(&http, &srv.url("/slow.xml")).unwrap();
    assert_eq!(got.len(), 80);
    assert!(t.elapsed() >= Duration::from_millis(2000), "{:?}", t.elapsed());
}

#[allow(clippy::let_and_return)] // the binding ends the borrow of `no` before it drops
fn http_get_all(http: &Http, uri: &str) -> Result<Vec<u8>, String> {
    let no = AtomicBool::new(false);
    let fetched = http.get(uri, None, 1 << 20, &no).map_err(|e| e.to_string())?;
    let out = match fetched {
        irrd_rpki::rrdp::http::Fetched::Body(mut b, _) => {
            let mut v = Vec::new();
            b.read_to_end(&mut v).map_err(|e| e.to_string()).map(|_| v)
        }
        irrd_rpki::rrdp::http::Fetched::NotModified => Err("304".into()),
    };
    out
}

#[test]
fn deltas_over_the_limit_take_the_snapshot() {
    let f = Fixture::new();
    base(&f);
    // serial 1 -> 5 with every delta available, but at most 3 deltas per run
    let mut n = Note::new(SESSION, 5, snapshot_xml(SESSION, 5, &[(C, &mft())]));
    let uris = ["rsync://rpki.example/repo/e2", "rsync://rpki.example/repo/e3", "rsync://rpki.example/repo/e4", "rsync://rpki.example/repo/e5"];
    for (i, u) in uris.iter().enumerate() {
        n = n.delta(i as i64 + 2, delta_xml(SESSION, i as i64 + 2, &[D::Add(u, &asa())]));
    }
    f.serve(&n);
    let l = Limits { max_deltas: 3, ..f.limits() };
    assert_eq!(f.sync_with(&l).unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.tree(), [".state", "rpki.example/repo/c.mft"]);
}

#[test]
fn state_file_is_rpki_clients() {
    let f = Fixture::new();
    let mut n = Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[(A, &roa())]));
    let d2 = delta_xml(SESSION, 2, &[D::Add(C, &mft())]);
    n.last_modified = Some("Wed, 03 Dec 2026 10:00:00 GMT".into());
    n = n.delta(2, d2.clone());
    f.serve(&n);
    f.sync().unwrap();
    assert_eq!(
        f.state(),
        [
            SESSION.to_string(),
            "2".to_string(),
            T0.to_string(),
            "Wed, 03 Dec 2026 10:00:00 GMT".to_string(),
            format!("2 {}", hex(&sha256(&d2)))
        ]
    );
    // the repository directory is named by the upper-case hex SHA-256 of the notification URI
    let name = f.name();
    assert_eq!(name.len(), 64);
    assert!(name.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)));
    assert!(f.cache.path().join(".rrdp").join(name).join("rpki.example/repo/a.roa").is_file());
}

#[test]
fn old_state_reinitialises() {
    // 13 weeks since the last reset: rpki-client starts over with a snapshot even though deltas would do.
    let f = Fixture::new();
    base(&f);
    let d2 = delta_xml(SESSION, 2, &[D::Add(C, &mft())]);
    f.serve(&Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[(D1, &asa())])).delta(2, d2));
    let l = Limits { now: Some(T0 + 13 * 7 * 86400), ..f.limits() };
    assert_eq!(f.sync_with(&l).unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.tree(), [".state", "rpki.example/repo/d.asa"]);
    assert_eq!(f.state()[2], (T0 + 13 * 7 * 86400).to_string());
}

#[test]
fn corrupt_state_starts_over() {
    let f = Fixture::new();
    base(&f);
    std::fs::write(f.repo().join(".state"), "x\nnot a number\n").unwrap();
    f.serve(&Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[(C, &mft())])));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.tree(), [".state", "rpki.example/repo/c.mft"]);
}

#[test]
fn large_snapshot_streams() {
    // 300 objects of 2 KB each: the snapshot is about 800 KB and every file lands.
    let f = Fixture::new();
    let data = asa();
    let mut files = Vec::new();
    for i in 0..300 {
        let mut d = data.clone();
        d.extend(i.to_string().bytes());
        files.push((format!("rsync://rpki.example/repo/o{i}.asa"), d));
    }
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(u, d)| (u.as_str(), d.as_slice())).collect();
    f.serve(&Note::new(SESSION, 1, snapshot_xml(SESSION, 1, &refs)));
    assert_eq!(f.sync().unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(f.tree().len(), 301);
    assert_eq!(f.file("rpki.example/repo/o299.asa").unwrap().len(), data.len() + 3);
}

#[test]
fn oversized_object_rejected() {
    let f = Fixture::new();
    base(&f);
    let before = (f.tree(), f.state());
    // 2 MB of base64 text decodes to more than the 1,000,000 allowed here
    let big = vec![7u8; 1_500_000];
    f.serve(&Note::new(SESSION2, 2, snapshot_xml(SESSION2, 2, &[(C, &big)])));
    let l = Limits { max_file_size: 1_000_000, ..f.limits() };
    let e = f.sync_with(&l).unwrap_err();
    assert!(e.to_string().contains("too big"), "{e}");
    assert_eq!((f.tree(), f.state()), before);
}

/// `rr->deleted` lives as long as the run's sync of the repository: the withdrawals of a delta that then
/// fails stand (rpki-client has handled them; `rrdp_clear` keeps the list) unless the snapshot publishes the
/// URI again; a sync that fails altogether reports none (`rrdp_finish` frees the list).
#[test]
fn withdrawals_survive_a_failed_delta_unless_published_again() {
    let f = Fixture::new();
    f.serve(&Note::new(SESSION, 1, snapshot_xml(SESSION, 1, &[(A, &roa()), (B, &crl()), (C, &mft())])));
    let (r, w) = f.sync_withdrawn();
    assert_eq!(r.unwrap(), RrdpOutcome::Snapshot);
    assert!(w.is_empty(), "{w:?}");
    // delta 2 withdraws A and B, then fails (an update of a file that is not there); the snapshot of serial 2
    // still publishes A
    let d2 = delta_xml(SESSION, 2, &[D::Del(A, &roa()), D::Del(B, &crl()), D::Upd(D1, &asa(), &asa())]);
    f.serve(&Note::new(SESSION, 2, snapshot_xml(SESSION, 2, &[(A, &roa()), (C, &mft())])).delta(2, d2.clone()));
    let (r, w) = f.sync_withdrawn();
    assert_eq!(r.unwrap(), RrdpOutcome::Snapshot);
    assert_eq!(w, BTreeSet::from([B.to_string()]));
    // the same, but the snapshot fails too: nothing withdrawn
    let d3 = delta_xml(SESSION, 3, &[D::Del(A, &roa()), D::Upd(D1, &asa(), &asa())]);
    let mut n = Note::new(SESSION, 3, snapshot_xml(SESSION, 3, &[])).delta(3, d3);
    n.wrong_snapshot_hash = true;
    f.serve(&n);
    let (r, w) = f.sync_withdrawn();
    assert!(r.is_err());
    assert!(w.is_empty(), "{w:?}");
}
