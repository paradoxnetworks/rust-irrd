//! The native rsync client against a real `rsync --daemon` (compared with the tree the `rsync` binary
//! produces with rpki-client 9.7's arguments), and against a fake protocol-27 server for hostile input.
//! Tests that need the `rsync` binary skip with a message when it is missing.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, UNIX_EPOCH};

use irrd_rpki::rsync::{sync, sync_with, Error, Limits, Skip};

// ---- the rsync binary and daemon ----

fn have_rsync() -> bool {
    let ok = Command::new("rsync").arg("--version").stdout(Stdio::null()).status().is_ok_and(|s| s.success());
    if !ok {
        eprintln!("rsync binary not found: skipping");
    }
    ok
}

struct Daemon {
    port: u16,
    child: Child,
    _conf: tempfile::TempDir,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A port for a daemon, below Linux's ephemeral range: the fake servers (bound to port 0) cannot take it
/// between the choice and the daemon's bind. A port in use makes the daemon exit, and another is tried.
fn daemon_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    20_000 + ((std::process::id().wrapping_mul(31).wrapping_add(n.wrapping_mul(7919))) % 10_000) as u16
}

/// `rsync --daemon --no-detach` serving `root` as module `mod`.
fn daemon(root: &Path) -> Daemon {
    let conf = tempfile::tempdir().unwrap();
    let md = std::fs::metadata(conf.path()).unwrap();
    for _ in 0..20 {
        let port = daemon_port();
        let cfg = conf.path().join("rsyncd.conf");
        std::fs::write(
            &cfg,
            format!(
                "use chroot = no\nuid = {}\ngid = {}\nlog file = {}\n[mod]\npath = {}\nread only = yes\n",
                md.uid(),
                md.gid(),
                conf.path().join("log").display(),
                root.display()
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
                return Daemon { port, child, _conf: conf };
            }
            if child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    panic!("rsync daemon did not start");
}

/// rpki-client 9.7 `rsync.c` `exec_rsync`'s argument list.
const RPKI_CLIENT_ARGS: &[&str] = &[
    "-rtO",
    "--no-motd",
    "--min-size=100",
    "--max-size=8000000",
    "--contimeout=15",
    "--timeout=30",
    "--include=*/",
    "--include=*.cer",
    "--include=*.crl",
    "--include=*.mft",
    "--include=*.roa",
    "--include=*.asa",
    "--include=*.tak",
    "--include=*.spl",
    "--exclude=*",
];

/// The oracle: the `rsync` binary run as rpki-client runs it.
fn rsync_binary(uri: &str, dest: &Path, compare: Option<&Path>) {
    let mut c = Command::new("rsync");
    c.args(RPKI_CLIENT_ARGS);
    if let Some(cmp) = compare {
        c.arg("--compare-dest").arg(cmp);
    }
    let st = c.arg(uri).arg(dest).stdout(Stdio::null()).status().unwrap();
    assert!(st.success(), "rsync binary failed: {st}");
}

// ---- trees ----

#[derive(Debug, PartialEq, Eq)]
enum Node {
    Dir,
    File { data: Vec<u8>, mtime: i64 },
    Symlink,
    Other,
}

fn tree(root: &Path) -> BTreeMap<String, Node> {
    fn walk(root: &Path, rel: &str, out: &mut BTreeMap<String, Node>) {
        let dir = if rel.is_empty() { root.to_path_buf() } else { root.join(rel) };
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let name = e.file_name().into_string().unwrap();
            let r = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            let md = std::fs::symlink_metadata(e.path()).unwrap();
            if md.is_dir() {
                out.insert(r.clone(), Node::Dir);
                walk(root, &r, out);
            } else if md.is_file() {
                out.insert(r, Node::File { data: std::fs::read(e.path()).unwrap(), mtime: md.mtime() });
            } else if md.file_type().is_symlink() {
                out.insert(r, Node::Symlink);
            } else {
                out.insert(r, Node::Other);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, "", &mut out);
    out
}

fn put(root: &Path, rel: &str, data: &[u8], mtime: i64) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, data).unwrap();
    let f = std::fs::File::options().write(true).open(&p).unwrap();
    f.set_modified(UNIX_EPOCH + Duration::from_secs(mtime as u64)).unwrap();
}

/// Deterministic pseudo-random bytes.
fn noise(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

const T: i64 = 1_700_000_000;

fn module_with_repository(root: &Path) {
    put(root, "ca.cer", &noise(1500, 1), T);
    put(root, "ca.crl", &noise(400, 2), T + 1);
    put(root, "ca.mft", &noise(2000, 3), T + 2);
    put(root, "a/b/c.roa", &noise(900, 4), T + 3);
    put(root, "a/b/d.asa", &noise(300, 5), T + 4);
    put(root, "a/e.tak", &noise(250, 6), T + 5);
    put(root, "a/f.spl", &noise(260, 7), T + 6);
    // several blocks (the block length for this size is 1000)
    put(root, "big.cer", &noise(1_000_000, 8), T + 7);
    put(root, "-dash.cer", &noise(500, 9), T + 8);
    put(root, "small.roa", &noise(99, 10), T + 9);
    put(root, "edge.roa", &noise(100, 11), T + 10);
    put(root, "readme.txt", b"not rpki", T);
    std::fs::create_dir_all(root.join("empty/deeper")).unwrap();
}

fn uri(d: &Daemon) -> String {
    format!("rsync://127.0.0.1:{}/mod", d.port)
}

// ---- tests against the daemon ----

#[test]
fn first_sync_matches_rsync_binary() {
    if !have_rsync() {
        return;
    }
    let src = tempfile::tempdir().unwrap();
    module_with_repository(src.path());
    let d = daemon(src.path());
    let ours = tempfile::tempdir().unwrap();
    let theirs = tempfile::tempdir().unwrap();
    let dest = ours.path().join(".rsync/127.0.0.1/mod");
    let n = sync(&uri(&d), &dest, &Limits::default(), &AtomicBool::new(false)).unwrap();
    rsync_binary(&uri(&d), theirs.path(), None);
    let (a, b) = (tree(&dest), tree(theirs.path()));
    assert_eq!(a, b);
    // the size filters and the include list did their work
    assert!(a.contains_key("edge.roa") && !a.contains_key("small.roa") && !a.contains_key("readme.txt"));
    assert!(matches!(a.get("big.cer"), Some(Node::File { data, mtime }) if data.len() == 1_000_000 && *mtime == T + 7));
    assert_eq!(n, a.values().filter(|n| matches!(n, Node::File { .. })).count());
}

#[test]
fn incremental_change_and_delete() {
    if !have_rsync() {
        return;
    }
    let src = tempfile::tempdir().unwrap();
    module_with_repository(src.path());
    let d = daemon(src.path());
    let ours = tempfile::tempdir().unwrap();
    let theirs = tempfile::tempdir().unwrap();
    let no = AtomicBool::new(false);
    sync(&uri(&d), ours.path(), &Limits::default(), &no).unwrap();
    rsync_binary(&uri(&d), theirs.path(), None);
    let unchanged_ino = std::fs::metadata(ours.path().join("ca.crl")).unwrap().ino();

    // a few bytes in the middle of a large file, an mtime-only change, a new file, a removed file
    let mut big = std::fs::read(src.path().join("big.cer")).unwrap();
    big[500_000..500_010].copy_from_slice(b"0123456789");
    put(src.path(), "big.cer", &big, T + 100);
    put(src.path(), "ca.mft", &noise(2000, 3), T + 101);
    put(src.path(), "a/new.roa", &noise(700, 12), T + 102);
    std::fs::remove_file(src.path().join("a/b/c.roa")).unwrap();

    let r = sync_with(&uri(&d), ours.path(), None, &Limits::default(), &no).unwrap();
    rsync_binary(&uri(&d), theirs.path(), None);
    assert_eq!(tree(ours.path()), tree(theirs.path()));
    assert_eq!(r.changed, 3);
    // the big file went as a delta: most of it was copied from the old version
    assert!(r.matched_bytes >= 990_000, "{r:?}");
    assert!(r.literal_bytes < 10_000 + 2000 + 700 + 4000, "{r:?}");
    // rpki-client does not pass --delete: a file removed on the server stays (its cleanup removes it later)
    assert!(ours.path().join("a/b/c.roa").is_file());
    assert_eq!(std::fs::metadata(ours.path().join("ca.crl")).unwrap().ino(), unchanged_ino);

    // nothing to do on a third run
    let r = sync_with(&uri(&d), ours.path(), None, &Limits::default(), &no).unwrap();
    assert_eq!((r.changed, r.literal_bytes, r.matched_bytes), (0, 0, 0));
}

#[test]
fn compare_dest_matches_rsync_binary() {
    if !have_rsync() {
        return;
    }
    let src = tempfile::tempdir().unwrap();
    module_with_repository(src.path());
    let d = daemon(src.path());
    // the valid tree holds an identical copy of some files, an outdated copy of one
    let valid = tempfile::tempdir().unwrap();
    put(valid.path(), "ca.cer", &noise(1500, 1), T);
    put(valid.path(), "a/b/c.roa", &noise(900, 4), T + 3);
    let mut old = noise(1_000_000, 8);
    old[10..20].copy_from_slice(b"..........");
    put(valid.path(), "big.cer", &old, T - 50);
    let ours = tempfile::tempdir().unwrap();
    let theirs = tempfile::tempdir().unwrap();
    let r = sync_with(&uri(&d), ours.path(), Some(valid.path()), &Limits::default(), &AtomicBool::new(false)).unwrap();
    rsync_binary(&uri(&d), theirs.path(), Some(valid.path()));
    let a = tree(ours.path());
    assert_eq!(a, tree(theirs.path()));
    assert!(!a.contains_key("ca.cer") && !a.contains_key("a/b/c.roa") && a.contains_key("big.cer"));
    // the outdated copy in the valid tree was the basis of the delta
    assert!(r.matched_bytes >= 990_000, "{r:?}");
}

#[test]
fn excluded_extensions_not_fetched() {
    if !have_rsync() {
        return;
    }
    let src = tempfile::tempdir().unwrap();
    for (i, name) in [
        "x.cer", "x.crl", "x.mft", "x.roa", "x.asa", "x.tak", "x.spl", "x.gbr", "x.txt", "x.CER", "x", "x.cer.bak",
        "d/y.roa", "d/y.sig", "only/z.txt",
    ]
    .iter()
    .enumerate()
    {
        put(src.path(), name, &noise(200, i as u32), T);
    }
    let d = daemon(src.path());
    let ours = tempfile::tempdir().unwrap();
    let theirs = tempfile::tempdir().unwrap();
    sync(&uri(&d), ours.path(), &Limits::default(), &AtomicBool::new(false)).unwrap();
    rsync_binary(&uri(&d), theirs.path(), None);
    let a = tree(ours.path());
    assert_eq!(a, tree(theirs.path()));
    let files: Vec<&str> = a.iter().filter(|(_, n)| matches!(n, Node::File { .. })).map(|(k, _)| k.as_str()).collect();
    // rpki-client 9.7 does not include *.gbr
    assert_eq!(files, ["d/y.roa", "x.asa", "x.cer", "x.crl", "x.mft", "x.roa", "x.spl", "x.tak"]);
    // directories come along (--include=*/), even when nothing in them is fetched
    assert_eq!(a.get("only"), Some(&Node::Dir));
}

#[test]
fn oversized_file_skipped_like_rsync_binary() {
    if !have_rsync() {
        return;
    }
    let src = tempfile::tempdir().unwrap();
    put(src.path(), "huge.cer", &noise(8_000_001, 1), T);
    put(src.path(), "max.cer", &noise(8_000_000, 2), T);
    let d = daemon(src.path());
    let ours = tempfile::tempdir().unwrap();
    let theirs = tempfile::tempdir().unwrap();
    let r = sync_with(&uri(&d), ours.path(), None, &Limits::default(), &AtomicBool::new(false)).unwrap();
    rsync_binary(&uri(&d), theirs.path(), None);
    let a = tree(ours.path());
    assert_eq!(a, tree(theirs.path()));
    assert!(a.contains_key("max.cer") && !a.contains_key("huge.cer"));
    assert_eq!(r.skipped, [("huge.cer".to_string(), Skip::OverMaxSize)]);
}

#[test]
fn hostile_flist_path_rejected() {
    if !have_rsync() {
        return;
    }
    // symlinks escaping the module: rsync sends them as symlinks (-rtO has no -l); they are refused, never
    // followed or created
    let outside = tempfile::tempdir().unwrap();
    put(outside.path(), "secret.cer", &noise(300, 1), T);
    let src = tempfile::tempdir().unwrap();
    put(src.path(), "ok.cer", &noise(300, 2), T);
    std::os::unix::fs::symlink(outside.path().join("secret.cer"), src.path().join("evil.cer")).unwrap();
    // a symlink to a directory: not a directory for --include=*/, so not even listed
    std::os::unix::fs::symlink(outside.path(), src.path().join("up")).unwrap();
    std::os::unix::fs::symlink(outside.path(), src.path().join("up.cer")).unwrap();
    let d = daemon(src.path());
    let ours = tempfile::tempdir().unwrap();
    let theirs = tempfile::tempdir().unwrap();
    let r = sync_with(&uri(&d), ours.path(), None, &Limits::default(), &AtomicBool::new(false)).unwrap();
    rsync_binary(&uri(&d), theirs.path(), None);
    let a = tree(ours.path());
    assert_eq!(a, tree(theirs.path()));
    assert_eq!(a.keys().collect::<Vec<_>>(), ["ok.cer"]);
    assert_eq!(r.skipped, [("evil.cer".to_string(), Skip::Symlink), ("up.cer".to_string(), Skip::Symlink)]);

    // a symlink in our own destination is never written through
    let dest = tempfile::tempdir().unwrap();
    put(src.path(), "sub/x.cer", &noise(300, 3), T);
    std::os::unix::fs::symlink(outside.path(), dest.path().join("sub")).unwrap();
    let e = sync(&uri(&d), dest.path(), &Limits::default(), &AtomicBool::new(false)).unwrap_err();
    assert!(matches!(e, Error::Local(ref m) if m.contains("symbolic link")), "{e}");
    assert_eq!(tree(outside.path()).len(), 1);
    assert!(!dest.path().join("ok.cer").exists());
}

#[test]
fn module_root_with_mtime_zero() {
    if !have_rsync() {
        return;
    }
    // RIPE's module root "." has mtime 0 (1970-01-01). rsync's sender compares each entry's mtime with a
    // running value that starts at 0 (flist.c send_file_entry), so the first entry goes out with
    // XMIT_SAME_TIME and no mtime on the wire.
    let src = tempfile::tempdir().unwrap();
    module_with_repository(src.path());
    std::fs::File::open(src.path()).unwrap().set_modified(UNIX_EPOCH).unwrap();
    let d = daemon(src.path());
    let ours = tempfile::tempdir().unwrap();
    let theirs = tempfile::tempdir().unwrap();
    sync(&uri(&d), ours.path(), &Limits::default(), &AtomicBool::new(false)).unwrap();
    rsync_binary(&uri(&d), theirs.path(), None);
    let a = tree(ours.path());
    assert_eq!(a, tree(theirs.path()));
    assert!(matches!(a.get("big.cer"), Some(Node::File { mtime, .. }) if *mtime == T + 7));
}

#[test]
fn unknown_module_is_a_daemon_error() {
    if !have_rsync() {
        return;
    }
    let src = tempfile::tempdir().unwrap();
    let d = daemon(src.path());
    let dest = tempfile::tempdir().unwrap();
    let e = sync(&format!("rsync://127.0.0.1:{}/nope", d.port), dest.path(), &Limits::default(), &AtomicBool::new(false))
        .unwrap_err();
    assert!(matches!(e, Error::Daemon(ref m) if m.contains("Unknown module")), "{e}");
}

#[test]
fn bad_uris_rejected() {
    let dest = tempfile::tempdir().unwrap();
    let no = AtomicBool::new(false);
    for u in ["https://h/m", "rsync://", "rsync://h", "rsync://h/", "rsync:///m", "rsync://h/m/../x", "rsync://h/m /x", "rsync://h:x/m"] {
        let e = sync(u, dest.path(), &Limits::default(), &no).unwrap_err();
        assert!(matches!(e, Error::Uri(_)), "{u}: {e}");
    }
}

#[test]
fn connect_refused_is_connect_error() {
    let dest = tempfile::tempdir().unwrap();
    // port 1 (tcpmux) is closed on any test host; a free port found at random could be taken by a parallel test
    let e = sync("rsync://127.0.0.1:1/m", dest.path(), &Limits::default(), &AtomicBool::new(false)).unwrap_err();
    assert!(matches!(e, Error::Connect(_)), "{e}");
}

// ---- a fake protocol-27 server for hostile input ----

const SEED: i32 = 0x1234_5678;

struct Fake {
    port: u16,
    handle: JoinHandle<()>,
}

/// Accept one connection, do the daemon handshake, read the filter list, then hand over to `script`.
fn fake(script: impl FnOnce(&mut TcpStream) + Send + 'static) -> Fake {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(b"@RSYNCD: 31.0\n").unwrap();
        assert_eq!(read_line(&mut s), "@RSYNCD: 27");
        assert_eq!(read_line(&mut s), "mod");
        s.write_all(b"@RSYNCD: OK\n").unwrap();
        let mut args = Vec::new();
        loop {
            let l = read_line(&mut s);
            if l.is_empty() {
                break;
            }
            args.push(l);
        }
        assert_eq!(args, ["--server", "--sender", "-tr", ".", "mod/"]);
        s.write_all(&SEED.to_le_bytes()).unwrap();
        let mut rules = Vec::new();
        loop {
            let n = read_i32(&mut s);
            if n == 0 {
                break;
            }
            let mut b = vec![0; n as usize];
            s.read_exact(&mut b).unwrap();
            rules.push(String::from_utf8(b).unwrap());
        }
        assert_eq!(
            rules,
            ["+ */", "+ *.cer", "+ *.crl", "+ *.mft", "+ *.roa", "+ *.asa", "+ *.tak", "+ *.spl", "- *"]
        );
        script(&mut s);
    });
    Fake { port, handle }
}

impl Fake {
    fn uri(&self) -> String {
        format!("rsync://127.0.0.1:{}/mod", self.port)
    }
}

fn read_line(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut b = [0u8];
    loop {
        s.read_exact(&mut b).unwrap();
        if b[0] == b'\n' {
            return String::from_utf8(out).unwrap();
        }
        out.push(b[0]);
    }
}

/// Read until the client closes (a server that closes with unread data makes the client's reads fail with
/// a reset, which would hide the error under test).
fn drain(s: &mut TcpStream) {
    let mut b = [0u8; 4096];
    while matches!(s.read(&mut b), Ok(n) if n > 0) {}
}

fn read_i32(s: &mut TcpStream) -> i32 {
    let mut b = [0u8; 4];
    s.read_exact(&mut b).unwrap();
    i32::from_le_bytes(b)
}

/// One multiplexed frame.
fn frame(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut v = ((u32::from(tag) + 7) << 24 | data.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(data);
    v
}

fn data(s: &mut TcpStream, d: &[u8]) {
    for c in d.chunks(0xff_ffff) {
        let _ = s.write_all(&frame(0, c));
    }
}

const REG: u32 = 0o100644;
const DIR: u32 = 0o040755;

/// A file-list entry without name compression.
fn entry(path: &str, size: u32, mtime: u32, mode: u32) -> Vec<u8> {
    let mut v = vec![0x01]; // FLIST_TOP_LEVEL: never zero
    v.push(path.len() as u8);
    v.extend_from_slice(path.as_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(&mtime.to_le_bytes());
    v.extend_from_slice(&mode.to_le_bytes());
    v
}

/// A file list ending with the terminator and the io_error int.
fn flist(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut v: Vec<u8> = entries.concat();
    v.push(0);
    v.extend_from_slice(&0i32.to_le_bytes());
    v
}

/// Read one generator request: index, sum header, block sums. `None` for -1.
fn request(s: &mut TcpStream) -> Option<(i32, [i32; 4])> {
    let idx = read_i32(s);
    if idx == -1 {
        return None;
    }
    let h = [read_i32(s), read_i32(s), read_i32(s), read_i32(s)];
    let mut sums = vec![0u8; h[0] as usize * (4 + h[2] as usize)];
    s.read_exact(&mut sums).unwrap();
    Some((idx, h))
}

fn md4_file(content: &[u8]) -> [u8; 16] {
    // MD4(seed || data), computed with the crate's own MD4 through a 1-file sync would be circular; use
    // the reference vectors' implementation below.
    md4(&[&SEED.to_le_bytes()[..], content].concat())
}

/// A straightforward MD4 (RFC 1320) for the fake server, independent of the crate's.
fn md4(msg: &[u8]) -> [u8; 16] {
    let mut m = msg.to_vec();
    let bits = (msg.len() as u64).wrapping_mul(8);
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&bits.to_le_bytes());
    let mut st = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for blk in m.chunks(64) {
        let x: Vec<u32> = blk.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        let [mut a, mut b, mut c, mut d] = st;
        let r = |v: u32, s: u32| v.rotate_left(s);
        for i in 0..16 {
            let k = [3, 7, 11, 19][i % 4];
            let f = (b & c) | (!b & d);
            let t = r(a.wrapping_add(f).wrapping_add(x[i]), k);
            (a, b, c, d) = (d, t, b, c);
        }
        for i in 0..16 {
            let k = [3, 5, 9, 13][i % 4];
            let g = (b & c) | (b & d) | (c & d);
            let idx = (i % 4) * 4 + i / 4;
            let t = r(a.wrapping_add(g).wrapping_add(x[idx]).wrapping_add(0x5a82_7999), k);
            (a, b, c, d) = (d, t, b, c);
        }
        for i in 0..16 {
            let k = [3, 9, 11, 15][i % 4];
            let h = b ^ c ^ d;
            let idx = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][i];
            let t = r(a.wrapping_add(h).wrapping_add(x[idx]).wrapping_add(0x6ed9_eba1), k);
            (a, b, c, d) = (d, t, b, c);
        }
        st = [st[0].wrapping_add(a), st[1].wrapping_add(b), st[2].wrapping_add(c), st[3].wrapping_add(d)];
    }
    let mut out = [0u8; 16];
    for (o, s) in out.chunks_mut(4).zip(st) {
        o.copy_from_slice(&s.to_le_bytes());
    }
    out
}

/// Send file `idx` as literal data with header `h` (echoed) and checksum `sum`.
fn send_file(s: &mut TcpStream, idx: i32, h: [i32; 4], content: &[u8], sum: [u8; 16]) {
    let mut v = idx.to_le_bytes().to_vec();
    for x in h {
        v.extend_from_slice(&x.to_le_bytes());
    }
    for c in content.chunks(32 * 1024) {
        v.extend_from_slice(&(c.len() as i32).to_le_bytes());
        v.extend_from_slice(c);
    }
    v.extend_from_slice(&0i32.to_le_bytes());
    v.extend_from_slice(&sum);
    data(s, &v);
}

/// The end of a session: phase-1 `-1` already exchanged by the caller; read the phase-2 `-1`, answer it,
/// send the statistics, read the goodbye.
fn finish(s: &mut TcpStream) {
    assert_eq!(request(s), None);
    let mut v = (-1i32).to_le_bytes().to_vec();
    for _ in 0..3 {
        v.extend_from_slice(&0i32.to_le_bytes());
    }
    data(s, &v);
    assert_eq!(read_i32(s), -1);
}

fn limits() -> Limits {
    Limits { io_timeout: Duration::from_secs(5), ..Limits::default() }
}

fn run(f: Fake, dest: &Path) -> Result<irrd_rpki::rsync::Report, Error> {
    let r = sync_with(&f.uri(), dest, None, &limits(), &AtomicBool::new(false));
    // the server thread ends once the client is gone
    let _ = f.handle.join();
    r
}

#[test]
fn fake_server_well_behaved_transfer() {
    // a full session against the fake server, with a redo after a bad first checksum; the local copy is the
    // basis, so the requests carry block sums (no basis gives rsync's all-zero header)
    let content = noise(500, 1);
    let c2 = content.clone();
    let f = fake(move |s| {
        data(
            s,
            &flist(&[entry(".", 0, T as u32, DIR), entry("a.cer", 500, T as u32, REG), entry("b.cer", 300, T as u32, REG)]),
        );
        let (i1, h1) = request(s).unwrap();
        assert_eq!((i1, h1), (1, [1, 700, 2, 600]));
        let (i2, h2) = request(s).unwrap();
        assert_eq!((i2, h2), (2, [0, 0, 0, 0]));
        assert_eq!(request(s), None);
        send_file(s, i1, h1, &c2, [0; 16]); // wrong: the client asks again
        send_file(s, i2, h2, &c2[..300], md4_file(&c2[..300]));
        data(s, &(-1i32).to_le_bytes());
        let (idx, h) = request(s).unwrap();
        assert_eq!((idx, h), (1, [1, 700, 16, 600]), "a redo asks with full-length checksums");
        send_file(s, idx, h, &c2, md4_file(&c2));
        finish(s);
    });
    let dest = tempfile::tempdir().unwrap();
    put(dest.path(), "a.cer", &noise(600, 9), T - 1);
    let r = run(f, dest.path()).unwrap();
    assert_eq!(r.changed, 2);
    assert_eq!(
        tree(dest.path()),
        BTreeMap::from([
            ("a.cer".into(), Node::File { data: content.clone(), mtime: T }),
            ("b.cer".into(), Node::File { data: content[..300].to_vec(), mtime: T }),
        ])
    );
}

#[test]
fn checksum_mismatch_twice_fails() {
    let content = noise(500, 1);
    let f = fake(move |s| {
        data(s, &flist(&[entry("a.cer", 500, T as u32, REG)]));
        let (idx, h) = request(s).unwrap();
        assert_eq!(request(s), None);
        send_file(s, idx, h, &content, [0; 16]);
        data(s, &(-1i32).to_le_bytes());
        let (idx, h) = request(s).unwrap();
        send_file(s, idx, h, &content, [1; 16]);
        let _ = request(s);
    });
    let dest = tempfile::tempdir().unwrap();
    let e = run(f, dest.path()).unwrap_err();
    assert!(matches!(e, Error::Checksum(ref m) if m.contains("a.cer")), "{e}");
    assert!(tree(dest.path()).is_empty());
}

fn hostile_flist(entries: Vec<Vec<u8>>) -> Error {
    let f = fake(move |s| {
        data(s, &flist(&entries));
        drain(s);
    });
    let dest = tempfile::tempdir().unwrap();
    let e = run(f, dest.path()).unwrap_err();
    assert!(tree(dest.path()).is_empty(), "{e}");
    e
}

#[test]
fn hostile_flist_paths() {
    for p in ["../x.cer", "a/../../x.cer", "..", "/etc/x.cer", "a//x.cer", "a/./x.cer", "./x.cer", "a/", "a/.."] {
        let e = hostile_flist(vec![entry("a", 0, 0, DIR), entry(p, 200, T as u32, REG)]);
        assert!(matches!(e, Error::Path(_)), "{p}: {e}");
    }
    // a file below something that is not a directory of the list
    let e = hostile_flist(vec![entry("a.cer", 200, 0, REG), entry("a.cer/x.cer", 200, 0, REG)]);
    assert!(matches!(e, Error::Path(ref m) if m.contains("parent")), "{e}");
    let e = hostile_flist(vec![entry("x/y.cer", 200, 0, REG)]);
    assert!(matches!(e, Error::Path(ref m) if m.contains("parent")), "{e}");
    // the same name twice
    let e = hostile_flist(vec![entry("a.cer", 200, 0, REG), entry("a.cer", 300, 0, REG)]);
    assert!(matches!(e, Error::Path(ref m) if m.contains("duplicate")), "{e}");
    // a name that reuses more of the previous name than there is
    let mut bad = vec![0x21, 50, 1];
    bad.extend_from_slice(b"x");
    bad.extend_from_slice(&[0; 12]);
    let e = hostile_flist(vec![entry("a.cer", 200, 0, REG), bad]);
    assert!(matches!(e, Error::Protocol(ref m) if m.contains("previous name")), "{e}");
    // a negative size (an int64 after the -1 marker)
    let mut neg = vec![0x01, 5];
    neg.extend_from_slice(b"a.cer");
    neg.extend_from_slice(&(-1i32).to_le_bytes());
    neg.extend_from_slice(&(-5i64).to_le_bytes());
    neg.extend_from_slice(&[0; 8]);
    let e = hostile_flist(vec![neg]);
    assert!(matches!(e, Error::Protocol(ref m) if m.contains("negative")), "{e}");
}

/// `entry` with `flags` in place of FLIST_TOP_LEVEL, the mtime and the mode left out as the flags say.
fn entry_flags(flags: u8, path: &str, size: u32, mtime: u32, mode: u32) -> Vec<u8> {
    let mut v = vec![flags, path.len() as u8];
    v.extend_from_slice(path.as_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    if flags & 0x80 == 0 {
        v.extend_from_slice(&mtime.to_le_bytes());
    }
    if flags & 0x02 == 0 {
        v.extend_from_slice(&mode.to_le_bytes());
    }
    v
}

#[test]
fn same_time_on_the_first_entry_is_mtime_zero() {
    // rsync's receiver (flist.c receive_file_entry) keeps the previous mtime in a static that starts at 0, and
    // its sender sends an mtime-0 first entry with XMIT_SAME_TIME (RIPE's module root)
    let content = noise(300, 1);
    let f = fake(move |s| {
        data(
            s,
            &flist(&[
                entry_flags(0x81, ".", 0, 0, DIR),
                // repeats the first entry's time, 0, too
                entry_flags(0x81, "a.cer", 300, 0, REG),
                entry("b.cer", 300, T as u32, REG),
            ]),
        );
        let (i1, h1) = request(s).unwrap();
        let (i2, h2) = request(s).unwrap();
        assert_eq!((i1, i2), (1, 2));
        assert_eq!(request(s), None);
        send_file(s, i1, h1, &content, md4_file(&content));
        send_file(s, i2, h2, &content, md4_file(&content));
        data(s, &(-1i32).to_le_bytes());
        finish(s);
    });
    let dest = tempfile::tempdir().unwrap();
    let r = run(f, dest.path()).unwrap();
    assert_eq!(r.changed, 2);
    assert_eq!(
        tree(dest.path()),
        BTreeMap::from([
            ("a.cer".into(), Node::File { data: noise(300, 1), mtime: 0 }),
            ("b.cer".into(), Node::File { data: noise(300, 1), mtime: T }),
        ])
    );
}

#[test]
fn unknown_file_types_skipped() {
    // the previous mode starts at 0 as well, so FLIST_MODE_SAME on the first entry is mode 0. Mode 0, like any
    // type outside dir/file/symlink/device/special, is skipped by rsync's generator ("skipping non-regular
    // file") and passed over by openrsync's uploader: reported as skipped, the rest is fetched
    let content = noise(300, 1);
    let f = fake(move |s| {
        data(
            s,
            &flist(&[
                entry_flags(0x03, "odd.cer", 300, T as u32, 0),
                entry("ok.cer", 300, T as u32, REG),
                entry("type17.cer", 300, T as u32, 0o170644),
            ]),
        );
        let (idx, h) = request(s).unwrap();
        assert_eq!(idx, 1);
        assert_eq!(request(s), None);
        send_file(s, idx, h, &content, md4_file(&content));
        data(s, &(-1i32).to_le_bytes());
        finish(s);
    });
    let dest = tempfile::tempdir().unwrap();
    let r = run(f, dest.path()).unwrap();
    assert_eq!(tree(dest.path()).keys().collect::<Vec<_>>(), ["ok.cer"]);
    assert_eq!(
        r.skipped,
        [("odd.cer".to_string(), Skip::UnknownType), ("type17.cer".to_string(), Skip::UnknownType)]
    );
}

#[test]
fn bad_names_and_special_files_skipped() {
    // names outside rpki-client's file name characters and device/special files are refused, not created;
    // what is below a refused directory goes with it
    let content = noise(300, 1);
    let f = fake(move |s| {
        data(
            s,
            &flist(&[
                entry("bad dir", 0, 0, DIR),
                entry("bad dir/x.cer", 300, 0, REG),
                entry("fifo.cer", 0, 0, 0o010644),
                entry("ok.cer", 300, T as u32, REG),
                entry("sp ace.cer", 300, 0, REG),
            ]),
        );
        let (idx, h) = request(s).unwrap();
        assert_eq!(idx, 3);
        assert_eq!(request(s), None);
        send_file(s, idx, h, &content, md4_file(&content));
        data(s, &(-1i32).to_le_bytes());
        finish(s);
    });
    let dest = tempfile::tempdir().unwrap();
    let r = run(f, dest.path()).unwrap();
    assert_eq!(tree(dest.path()).keys().collect::<Vec<_>>(), ["ok.cer"]);
    assert_eq!(
        r.skipped,
        [
            ("bad dir".to_string(), Skip::BadName),
            ("bad dir/x.cer".to_string(), Skip::BadName),
            ("fifo.cer".to_string(), Skip::Special),
            ("sp ace.cer".to_string(), Skip::BadName),
        ]
    );
}

#[test]
fn compressed_names_hit_the_memory_budget() {
    // FLIST_NAME_SAME: each entry reuses 250 bytes of the previous 255-byte name and sends 5, about 20 bytes on
    // the wire for 255 bytes of name; the budget counts the decoded names and trips long before the entry cap
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let f = fake(move |s| {
        let mut first = vec![0x01, 255];
        first.extend_from_slice(&[b'a'; 255]);
        first.extend_from_slice(&[0; 12]);
        if s.write_all(&frame(0, &first)).is_err() {
            return;
        }
        let mut i = 0u32;
        while !stop2.load(Ordering::Relaxed) {
            let mut batch = Vec::new();
            for _ in 0..1000 {
                batch.extend_from_slice(&[0x21, 250, 5]);
                batch.extend_from_slice(format!("{:05}", i % 100_000).as_bytes());
                batch.extend_from_slice(&[0; 12]);
                i += 1;
            }
            if s.write_all(&frame(0, &batch)).is_err() {
                return;
            }
        }
    });
    let dest = tempfile::tempdir().unwrap();
    let l = Limits { max_entries: 100_000, max_flist_bytes: 10 * 1024 * 1024, ..limits() };
    let e = sync_with(&f.uri(), dest.path(), None, &l, &AtomicBool::new(false)).unwrap_err();
    stop.store(true, Ordering::Relaxed);
    let _ = f.handle.join();
    assert!(matches!(e, Error::TooLarge(ref m) if m.contains("memory")), "{e}");
}

/// One 255-byte name of invalid bytes, then `n` entries (or endless with `None`) reusing 250 bytes of it.
fn non_utf8_names(s: &mut TcpStream, n: Option<u32>, stop: &AtomicBool) {
    let mut first = vec![0x01, 255];
    first.extend_from_slice(&[0xff; 255]);
    first.extend_from_slice(&[0; 8]);
    first.extend_from_slice(&REG.to_le_bytes());
    if s.write_all(&frame(0, &first)).is_err() {
        return;
    }
    let mut i = 0u32;
    while !stop.load(Ordering::Relaxed) && n.is_none_or(|n| i < n) {
        let mut batch = Vec::new();
        for _ in 0..1000 {
            if n.is_some_and(|n| i == n) {
                break;
            }
            batch.extend_from_slice(&[0x21, 250, 5]);
            batch.extend_from_slice(format!("{:05}", i % 100_000).as_bytes());
            batch.extend_from_slice(&[0; 8]);
            batch.extend_from_slice(&REG.to_le_bytes());
            i += 1;
        }
        if s.write_all(&frame(0, &batch)).is_err() {
            return;
        }
    }
}

#[test]
fn non_utf8_compressed_names_are_bounded() {
    // a lossy UTF-8 copy would turn each 0xff into a 3-byte U+FFFD (765 bytes for a 255-byte name, more than
    // the entry is charged); a refused name keeps only a bounded display string
    let f = fake(|s| {
        non_utf8_names(s, Some(2000), &AtomicBool::new(false));
        data(s, &[0, 0, 0, 0, 0]);
        // nothing is requested: both phases are empty
        assert_eq!(request(s), None);
        data(s, &(-1i32).to_le_bytes());
        finish(s);
    });
    let dest = tempfile::tempdir().unwrap();
    let r = run(f, dest.path()).unwrap();
    assert_eq!(r.skipped.len(), 2001);
    assert!(r.skipped.iter().all(|(p, why)| *why == Skip::BadName && p.len() <= 64), "{:?}", r.skipped[0]);
    assert!(tree(dest.path()).is_empty());

    // and endless, the budget trips (on the decoded names) before the entry cap
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let f = fake(move |s| non_utf8_names(s, None, &stop2));
    let l = Limits { max_entries: 100_000, max_flist_bytes: 10 * 1024 * 1024, ..limits() };
    let e = sync_with(&f.uri(), dest.path(), None, &l, &AtomicBool::new(false)).unwrap_err();
    stop.store(true, Ordering::Relaxed);
    let _ = f.handle.join();
    assert!(matches!(e, Error::TooLarge(ref m) if m.contains("memory")), "{e}");
}

#[test]
fn long_name_lengths_checked() {
    // FLIST_NAME_LONG: the length is an int, refused when negative or PATH_MAX and over
    for (n, why) in [(-1i32, "negative name length"), (4096, "name too long"), (i32::MAX, "name too long")] {
        let mut v = vec![0x41];
        v.extend_from_slice(&n.to_le_bytes());
        let e = hostile_flist(vec![v]);
        assert!(matches!(e, Error::Protocol(ref m) if m.contains(why)), "{n}: {e}");
    }
}

#[test]
fn empty_data_frames_are_ignored() {
    // rsync's keep-alive in old protocols is a zero-length MSG_DATA frame
    let content = noise(300, 1);
    let f = fake(move |s| {
        let _ = s.write_all(&frame(0, &[]));
        data(s, &flist(&[entry("a.cer", 300, T as u32, REG)]));
        let _ = s.write_all(&frame(0, &[]));
        let (idx, h) = request(s).unwrap();
        assert_eq!(request(s), None);
        let _ = s.write_all(&frame(0, &[]));
        send_file(s, idx, h, &content, md4_file(&content));
        data(s, &(-1i32).to_le_bytes());
        finish(s);
    });
    let dest = tempfile::tempdir().unwrap();
    assert_eq!(run(f, dest.path()).unwrap().changed, 1);
}

#[test]
fn endless_file_list_hits_the_cap() {
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let f = fake(move |s| {
        let mut i = 0u32;
        while !stop2.load(Ordering::Relaxed) {
            let batch: Vec<u8> = (0..100).flat_map(|k| entry(&format!("f{:09}.cer", i + k), 200, 0, REG)).collect();
            i += 100;
            if s.write_all(&frame(0, &batch)).is_err() {
                return;
            }
        }
    });
    let dest = tempfile::tempdir().unwrap();
    let l = Limits { max_entries: 10_000, ..limits() };
    let e = sync_with(&f.uri(), dest.path(), None, &l, &AtomicBool::new(false)).unwrap_err();
    stop.store(true, Ordering::Relaxed);
    let _ = f.handle.join();
    assert!(matches!(e, Error::TooLarge(ref m) if m.contains("file list")), "{e}");
}

#[test]
fn oversized_file_aborts() {
    // the list says 500 bytes; the server streams more than the maximum file size
    let f = fake(|s| {
        data(s, &flist(&[entry("a.cer", 500, T as u32, REG)]));
        let (idx, h) = request(s).unwrap();
        let mut v = idx.to_le_bytes().to_vec();
        for x in h {
            v.extend_from_slice(&x.to_le_bytes());
        }
        data(s, &v);
        let chunk = noise(32 * 1024, 2);
        for _ in 0..40 {
            let mut v = (chunk.len() as i32).to_le_bytes().to_vec();
            v.extend_from_slice(&chunk);
            data(s, &v);
        }
        drain(s);
    });
    let dest = tempfile::tempdir().unwrap();
    let l = Limits { max_file_size: 1_000_000, ..limits() };
    let e = sync_with(&f.uri(), dest.path(), None, &l, &AtomicBool::new(false)).unwrap_err();
    let _ = f.handle.join();
    assert!(matches!(e, Error::TooLarge(ref m) if m.contains("a.cer")), "{e}");
    assert!(tree(dest.path()).is_empty());
}

fn hostile_transfer(reply: impl FnOnce(&mut TcpStream, i32, [i32; 4]) + Send + 'static) -> Error {
    let f = fake(move |s| {
        data(s, &flist(&[entry("a.cer", 500, T as u32, REG)]));
        let (idx, h) = request(s).unwrap();
        reply(s, idx, h);
        drain(s);
    });
    let dest = tempfile::tempdir().unwrap();
    let e = run(f, dest.path()).unwrap_err();
    assert!(tree(dest.path()).is_empty(), "{e}");
    e
}

fn header(idx: i32, h: [i32; 4]) -> Vec<u8> {
    let mut v = idx.to_le_bytes().to_vec();
    for x in h {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

#[test]
fn hostile_transfer_stream() {
    // an unknown multiplex tag
    let e = hostile_transfer(|s, _, _| {
        let _ = s.write_all(&frame(50, b"x"));
    });
    assert!(matches!(e, Error::Protocol(ref m) if m.contains("tag")), "{e}");
    // a tag below the offset
    let e = hostile_transfer(|s, _, _| {
        let _ = s.write_all(&[0, 0, 0, 3]);
    });
    assert!(matches!(e, Error::Protocol(ref m) if m.contains("tag")), "{e}");
    // an oversized out-of-band message
    let e = hostile_transfer(|s, _, _| {
        let _ = s.write_all(&frame(2, &vec![b'x'; 70_000]));
    });
    assert!(matches!(e, Error::Protocol(ref m) if m.contains("message")), "{e}");
    // a fatal error from the server
    let e = hostile_transfer(|s, _, _| {
        let _ = s.write_all(&frame(1, b"rsync: read error\n"));
    });
    assert!(matches!(e, Error::Remote(ref m) if m.contains("read error")), "{e}");
    // an index that was not asked for
    let e = hostile_transfer(|s, _, h| data(s, &header(7, h)));
    assert!(matches!(e, Error::Protocol(ref m) if m.contains("index")), "{e}");
    // a sum header that is not the one sent
    let e = hostile_transfer(|s, idx, _| data(s, &header(idx, [3, 700, 2, 0])));
    assert!(matches!(e, Error::Protocol(ref m) if m.contains("header")), "{e}");
    // a literal token over the chunk size, a negative one past the blocks, an early end of stream
    let e = hostile_transfer(|s, idx, h| {
        let mut v = header(idx, h);
        v.extend_from_slice(&(40_000i32).to_le_bytes());
        data(s, &v);
    });
    assert!(matches!(e, Error::Protocol(ref m) if m.contains("literal")), "{e}");
    let e = hostile_transfer(|s, idx, h| {
        let mut v = header(idx, h);
        v.extend_from_slice(&(-5i32).to_le_bytes());
        data(s, &v);
    });
    assert!(matches!(e, Error::Protocol(ref m) if m.contains("block")), "{e}");
    let e = hostile_transfer(|s, idx, h| {
        let mut v = header(idx, h);
        v.extend_from_slice(&(100i32).to_le_bytes());
        v.extend_from_slice(&[0; 10]);
        data(s, &v);
        let _ = s.shutdown(std::net::Shutdown::Write);
    });
    assert!(matches!(e, Error::Net(_)), "{e}");
}

#[test]
fn cancel_mid_transfer() {
    let f = fake(|s| {
        data(s, &flist(&[entry("a.cer", 500, T as u32, REG)]));
        let (idx, h) = request(s).unwrap();
        let mut v = header(idx, h);
        v.extend_from_slice(&(100i32).to_le_bytes());
        v.extend_from_slice(&[7; 100]);
        data(s, &v);
        // then nothing, well within the I/O timeout
        drain(s);
    });
    let dest = tempfile::tempdir().unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let c2 = cancel.clone();
    let setter = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        c2.store(true, Ordering::Relaxed);
    });
    let t = Instant::now();
    let l = Limits { io_timeout: Duration::from_secs(30), ..Limits::default() };
    let e = sync_with(&f.uri(), dest.path(), None, &l, &cancel).unwrap_err();
    setter.join().unwrap();
    let _ = f.handle.join();
    assert!(matches!(e, Error::Cancelled), "{e}");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    assert!(tree(dest.path()).is_empty());
}

#[test]
fn io_timeout() {
    let f = fake(|s| {
        drain(s);
    });
    let dest = tempfile::tempdir().unwrap();
    let l = Limits { io_timeout: Duration::from_millis(500), ..Limits::default() };
    let t = Instant::now();
    let e = sync_with(&f.uri(), dest.path(), None, &l, &AtomicBool::new(false)).unwrap_err();
    let _ = f.handle.join();
    assert!(matches!(e, Error::Timeout(_)), "{e}");
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[test]
fn failed_sync_leaves_previous_files_intact() {
    let dest = tempfile::tempdir().unwrap();
    put(dest.path(), "a.cer", b"old a", T);
    put(dest.path(), "b.cer", b"old b", T);
    let before = tree(dest.path());
    let (a, b) = (noise(300, 1), noise(300, 2));
    let f = fake(move |s| {
        data(s, &flist(&[entry("a.cer", 300, T as u32 + 1, REG), entry("b.cer", 300, T as u32 + 1, REG)]));
        let (i1, h1) = request(s).unwrap();
        let (i2, h2) = request(s).unwrap();
        assert_eq!(request(s), None);
        // the first file arrives complete and correct, the second one breaks off
        send_file(s, i1, h1, &a, md4_file(&a));
        let mut v = header(i2, h2);
        v.extend_from_slice(&(300i32).to_le_bytes());
        v.extend_from_slice(&b[..100]);
        data(s, &v);
    });
    let e = run(f, dest.path()).unwrap_err();
    assert!(matches!(e, Error::Net(_)), "{e}");
    assert_eq!(tree(dest.path()), before);
}

#[test]
fn local_conflicts() {
    // a non-empty directory where the server has a file: refused before anything is written (rsync without
    // --force cannot delete it either)
    let content = noise(300, 1);
    let f = fake(move |s| {
        data(s, &flist(&[entry("a.cer", 300, T as u32, REG), entry("b.cer", 300, T as u32, REG)]));
        drain(s);
        drop(content);
    });
    let dest = tempfile::tempdir().unwrap();
    put(dest.path(), "a.cer/inner.cer", b"x", T);
    let e = run(f, dest.path()).unwrap_err();
    assert!(matches!(e, Error::Local(ref m) if m.contains("a.cer")), "{e}");
    assert!(!dest.path().join("b.cer").exists());

    // a file where the server has a directory is replaced (as rsync does), an empty directory where the server
    // has a file too
    let content = noise(300, 1);
    let f = fake(move |s| {
        data(s, &flist(&[entry("d", 0, 0, DIR), entry("d/x.cer", 300, T as u32, REG), entry("e.cer", 300, T as u32, REG)]));
        let (i1, h1) = request(s).unwrap();
        let (i2, h2) = request(s).unwrap();
        assert_eq!(request(s), None);
        send_file(s, i1, h1, &content, md4_file(&content));
        send_file(s, i2, h2, &content, md4_file(&content));
        data(s, &(-1i32).to_le_bytes());
        finish(s);
    });
    let dest = tempfile::tempdir().unwrap();
    put(dest.path(), "d", b"a file", T);
    std::fs::create_dir(dest.path().join("e.cer")).unwrap();
    let r = run(f, dest.path()).unwrap();
    assert_eq!(r.changed, 2);
    assert_eq!(tree(dest.path()).keys().collect::<Vec<_>>(), ["d", "d/x.cer", "e.cer"]);
}

#[test]
fn stale_staging_is_removed() {
    // a crash left the staging directory behind: the next sync removes it first
    let dest = tempfile::tempdir().unwrap();
    let staging: PathBuf = dest.path().join(".~tmp~");
    std::fs::create_dir(&staging).unwrap();
    std::fs::write(staging.join("0"), b"junk").unwrap();
    // an empty file list ends the session at once (rsync's client and server both exit)
    let f = fake(|s| data(s, &flist(&[])));
    let r = run(f, dest.path()).unwrap();
    assert_eq!(r.changed, 0);
    assert!(tree(dest.path()).is_empty());
}
