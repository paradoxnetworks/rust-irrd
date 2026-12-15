use super::*;
use crate::durable::Durable;
use std::io::Write;

const S1: &str = "9cc1e4ac-4a22-4f1c-8c4b-1c8fbd0f1c01";
const S2: &str = "5d3e0d4e-2b1c-4a56-9f3e-0a7d1b6c2e11";

fn item(serial: i64, fill: u8) -> DeltaItem {
    DeltaItem { uri: format!("https://h/d{serial}.xml"), hash: [fill; 32], serial }
}

fn nx(session: &str, serial: i64, deltas: Vec<DeltaItem>) -> Notification {
    Notification { session_id: session.into(), serial, deltas, ..Notification::default() }
}

fn repo(session: &str, serial: i64, deltas: &[(i64, u8)]) -> State {
    State {
        session_id: Some(session.into()),
        serial,
        last_reset: 1,
        last_mod: None,
        deltas: deltas.iter().map(|(s, f)| format!("{s} {}", hex(&[*f; 32]))).collect(),
    }
}

fn decide(n: &mut Notification, r: &State) -> Task {
    notification_done(n, r, MAX_RRDP_DELTAS, "https://h/n.xml")
}

#[test]
fn decision_table() {
    let ds = |a: i64, b: i64| (a..=b).map(|s| item(s, 0)).collect::<Vec<_>>();
    // new repository, other session, serial 0: snapshot
    assert_eq!(decide(&mut nx(S1, 3, ds(2, 3)), &State::default()), Task::Snapshot);
    assert_eq!(decide(&mut nx(S1, 3, ds(2, 3)), &repo(S2, 1, &[])), Task::Snapshot);
    assert_eq!(decide(&mut nx(S1, 3, ds(2, 3)), &repo(S1, 0, &[])), Task::Snapshot);
    // in step: deltas
    let mut n = nx(S1, 3, ds(2, 3));
    assert_eq!(decide(&mut n, &repo(S1, 1, &[])), Task::Delta);
    assert_eq!(n.deltas.iter().map(|d| d.serial).collect::<Vec<_>>(), [2, 3]);
    // deltas below the first needed one are dropped
    let mut n = nx(S1, 5, ds(2, 5));
    assert_eq!(decide(&mut n, &repo(S1, 3, &[])), Task::Delta);
    assert_eq!(n.deltas.iter().map(|d| d.serial).collect::<Vec<_>>(), [4, 5]);
    // up to date, or ahead by at most 2
    assert_eq!(decide(&mut nx(S1, 3, ds(2, 3)), &repo(S1, 3, &[])), Task::Unchanged);
    assert_eq!(decide(&mut nx(S1, 3, ds(2, 3)), &repo(S1, 5, &[])), Task::Unchanged);
    // ahead by 3: the snapshot
    assert_eq!(decide(&mut nx(S1, 3, ds(2, 3)), &repo(S1, 6, &[])), Task::Snapshot);
    // gap: the first delta is not ours + 1
    assert_eq!(decide(&mut nx(S1, 6, ds(4, 6)), &repo(S1, 1, &[])), Task::Snapshot);
    // no deltas at all
    assert_eq!(decide(&mut nx(S1, 6, vec![]), &repo(S1, 1, &[])), Task::Snapshot);
    // the list stops short of the notification's serial (rpki-client would assert)
    assert_eq!(decide(&mut nx(S1, 6, ds(2, 4)), &repo(S1, 1, &[])), Task::Snapshot);
    // too many to process
    assert_eq!(notification_done(&mut nx(S1, 10, ds(2, 10)), &repo(S1, 1, &[]), 8, "u"), Task::Snapshot);
    assert_eq!(notification_done(&mut nx(S1, 9, ds(2, 9)), &repo(S1, 1, &[]), 8, "u"), Task::Delta);
}

#[test]
fn delta_mutation_is_detected() {
    // stored: 2 -> 0x22, 3 -> 0x33
    let r = repo(S1, 3, &[(2, 0x22), (3, 0x33)]);
    let mut n = nx(S1, 5, vec![item(2, 0x22), item(3, 0x33), item(4, 0x44), item(5, 0x55)]);
    assert_eq!(decide(&mut n, &r), Task::Delta);
    assert_eq!(n.deltas.iter().map(|d| d.serial).collect::<Vec<_>>(), [4, 5]);
    // delta 3 changed
    let mut n = nx(S1, 5, vec![item(2, 0x22), item(3, 0x99), item(4, 0x44), item(5, 0x55)]);
    assert_eq!(decide(&mut n, &r), Task::Snapshot);
    // deltas that were not stored cannot be compared
    let mut n = nx(S1, 5, vec![item(1, 0x01), item(2, 0x22), item(3, 0x33), item(4, 0x44), item(5, 0x55)]);
    assert_eq!(decide(&mut n, &r), Task::Delta);
}

#[test]
fn collected_deltas_are_the_new_state() {
    let n = nx(S1, 3, vec![item(2, 0xAB), item(3, 0xCD)]);
    assert_eq!(
        collect_deltas(&n, 300),
        [format!("2 {}", "AB".repeat(32)), format!("3 {}", "CD".repeat(32))]
    );
    // only the last max_deltas serials are kept: keep_serial = serial - max + 1
    let n = nx(S1, 10, (4..=10).map(|s| item(s, 1)).collect());
    let kept: Vec<_> = collect_deltas(&n, 3).iter().map(|l| l.split(' ').next().unwrap().to_string()).collect();
    assert_eq!(kept, ["8", "9", "10"]);
}

#[test]
fn small_helpers() {
    assert!(valid_uuid(S1));
    assert!(valid_uuid("9CC1E4AC-4A22-4F1C-BC4B-1C8FBD0F1C01"));
    assert!(!valid_uuid("9cc1e4ac-4a22-5f1c-8c4b-1c8fbd0f1c01")); // version 5
    assert!(!valid_uuid("9cc1e4ac-4a22-4f1c-cc4b-1c8fbd0f1c01")); // variant
    assert!(!valid_uuid("9cc1e4ac-4a22-4f1c-8c4b-1c8fbd0f1c0")); // short
    assert!(!valid_uuid("9cc1e4ac-4a22-4f1c-8c4b-1c8fbd0f1c011")); // long
    assert!(!valid_uuid("9cc1e4ac_4a22-4f1c-8c4b-1c8fbd0f1c01"));
    assert!(!valid_uuid("zcc1e4ac-4a22-4f1c-8c4b-1c8fbd0f1c01"));
    assert_eq!(hex_decode32(&"aB".repeat(32)), Some([0xAB; 32]));
    assert_eq!(hex_decode32(&"ab".repeat(31)), None);
    assert_eq!(hex_decode32(&"ab".repeat(33)), None);
    assert_eq!(hex_decode32(&"gg".repeat(32)), None);
    assert_eq!(decode_len(0), 1);
    assert_eq!(decode_len(4), 4);
    assert_eq!(decode_len(5), 7);
    assert_eq!(hex(&[0x0a, 0xff]), "0AFF");
}

/// Timing of a large snapshot's apply (objects written, then the state): `RPKI_BENCH_DIR` is a directory on
/// the disk to measure (not tmpfs, where a sync costs nothing), `RPKI_BENCH_OBJECTS` the object count
/// (default 50,000, about RIPE's repository). Run with `--ignored --nocapture`.
#[test]
#[ignore = "timing on a real disk: set RPKI_BENCH_DIR"]
fn bench_snapshot_apply() {
    let Ok(dir) = std::env::var("RPKI_BENCH_DIR") else { return };
    let n: usize = std::env::var("RPKI_BENCH_OBJECTS").ok().and_then(|v| v.parse().ok()).unwrap_or(50_000);
    let d = tempfile::tempdir_in(dir).unwrap();
    let data = vec![0x5a; 2048];
    let t = std::time::Instant::now();
    let s = Staging::empty(&d.path().join("s")).unwrap();
    for i in 0..n {
        put(&s, &format!("rsync://h.example/repo/{}/{i}.roa", i / 50), &data).unwrap();
    }
    let objects = t.elapsed();
    s.write_state(&repo(S1, 1, &[])).unwrap();
    let total = t.elapsed();
    eprintln!(
        "{n} objects: {:.1} s writing, {:.1} s to the durable state ({:.3} ms per object)",
        objects.as_secs_f64(),
        total.as_secs_f64(),
        total.as_secs_f64() * 1000.0 / n as f64
    );
}

/// A file system flush that records, at each call, whether the state file existed then; fails if told to.
struct Flushes {
    root: PathBuf,
    calls: std::rc::Rc<RefCell<Vec<bool>>>,
    fail: bool,
}

impl FsFlush for Flushes {
    fn flush(&self) -> std::io::Result<()> {
        self.calls.borrow_mut().push(self.root.join(STATE_FILE).exists());
        if self.fail {
            return Err(std::io::Error::other("flush failed"));
        }
        Ok(())
    }
}

fn recorded(s: &mut Staging, fail: bool) -> std::rc::Rc<RefCell<Vec<bool>>> {
    let calls = std::rc::Rc::default();
    s.fs = Box::new(Flushes { root: s.root.clone(), calls: std::rc::Rc::clone(&calls), fail });
    calls
}

#[test]
fn objects_are_flushed_once_before_the_state() {
    // no flush while objects are written; one, before the state file exists, when the state is written
    let (_d, mut s) = staging();
    let calls = recorded(&mut s, false);
    for i in 0..20 {
        put(&s, &format!("rsync://h.example/m/{}/{i}.roa", i / 5), b"data").unwrap();
    }
    assert!(calls.borrow().is_empty());
    s.write_state(&repo(S1, 1, &[])).unwrap();
    assert_eq!(*calls.borrow(), [false]);
    assert!(s.root.join(STATE_FILE).is_file());

    // a failed flush (a late write-back error) fails the sync before the state is written
    let (_d, mut s) = staging();
    let calls = recorded(&mut s, true);
    put(&s, U, b"one").unwrap();
    let e = s.write_state(&repo(S1, 1, &[])).unwrap_err();
    assert!(matches!(e, Error::Io(ref m) if m.contains("flush failed")), "{e}");
    assert_eq!(*calls.borrow(), [false]);
    assert!(!s.root.join(STATE_FILE).exists());
    assert!(!s.root.join(format!("{STATE_FILE}.tmp")).exists());

    // the real flush, on the file system of the test's directory
    let (_d, s) = staging();
    put(&s, U, b"one").unwrap();
    s.write_state(&repo(S1, 1, &[])).unwrap();
}

fn staging() -> (tempfile::TempDir, Staging) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("s");
    let s = Staging::empty(&root).unwrap();
    (d, s)
}

const U: &str = "rsync://h.example/m/a/b.roa";

fn put(s: &Staging, uri: &str, data: &[u8]) -> Result<(), Error> {
    s.apply(PubKind::Add, uri, None, data)
}

#[test]
fn staging_publish_update_withdraw() {
    let (_d, s) = staging();
    put(&s, U, b"one").unwrap();
    assert_eq!(std::fs::read(s.root.join("h.example/m/a/b.roa")).unwrap(), b"one");
    // duplicate
    assert!(matches!(put(&s, U, b"x"), Err(Error::Publish(m)) if m.contains("duplicate")));
    // update needs the hash of the current content
    let bad = sha256(b"other");
    assert!(matches!(s.apply(PubKind::Upd, U, Some(&bad), b"two"), Err(Error::Publish(m)) if m.contains("bad file digest")));
    s.apply(PubKind::Upd, U, Some(&sha256(b"one")), b"two").unwrap();
    assert_eq!(std::fs::read(s.root.join("h.example/m/a/b.roa")).unwrap(), b"two");
    // a withdraw is recorded (`rr->deleted`); the file stays for the run's commit to remove
    assert!(matches!(s.apply(PubKind::Del, U, Some(&sha256(b"one")), b""), Err(Error::Publish(_))));
    s.apply(PubKind::Del, U, Some(&sha256(b"two")), b"").unwrap();
    assert_eq!(std::fs::read(s.root.join("h.example/m/a/b.roa")).unwrap(), b"two");
    assert!(s.deleted.borrow().contains(U));
    // a withdrawn URI cannot be updated or withdrawn again
    for kind in [PubKind::Upd, PubKind::Del] {
        let e = s.apply(kind, U, Some(&sha256(b"two")), b"x");
        assert!(matches!(e, Err(Error::Publish(m)) if m.contains("already deleted")));
    }
    // publishing it again is fine (no duplicate check: `O_EXCL` only when not withdrawn), and undoes the
    // withdraw
    put(&s, U, b"three").unwrap();
    assert_eq!(std::fs::read(s.root.join("h.example/m/a/b.roa")).unwrap(), b"three");
    assert!(s.deleted.borrow().is_empty());
    assert!(matches!(put(&s, U, b"x"), Err(Error::Publish(m)) if m.contains("duplicate")));
    // a case that differs is another file
    put(&s, "rsync://h.example/m/a/B.roa", b"x").unwrap();
}

/// `rrdp_handle_file` opens the file a delta replaces or withdraws in the RRDP tree first, then in the valid
/// tree (`rrdp_filename(rr, uri, 1)`), where the last run's commit moved the files it used.
#[test]
fn staging_finds_replaced_and_withdrawn_files_in_the_valid_tree() {
    let d = tempfile::tempdir().unwrap();
    let cache = d.path().join("cache");
    std::fs::create_dir_all(cache.join("h/m")).unwrap();
    std::fs::write(cache.join("h/m/a"), b"aaaa").unwrap();
    std::fs::write(cache.join("h/m/b"), b"bbbb").unwrap();
    std::fs::write(cache.join("h/m/c"), b"cccc").unwrap();
    let s = Staging::empty(&cache.join(".rrdp-staging")).unwrap().with_valid(&cache);
    // the staging copy wins over the valid tree
    put(&s, "rsync://h/m/c", b"CCCC").unwrap();
    // update: the hash is checked against the valid tree's copy; the new file goes into the RRDP tree
    let e = s.apply(PubKind::Upd, "rsync://h/m/a", Some(&sha256(b"other")), b"AAAA");
    assert!(matches!(e, Err(Error::Publish(m)) if m.contains("bad file digest")));
    s.apply(PubKind::Upd, "rsync://h/m/a", Some(&sha256(b"aaaa")), b"AAAA").unwrap();
    assert_eq!(std::fs::read(s.root.join("h/m/a")).unwrap(), b"AAAA");
    assert_eq!(std::fs::read(cache.join("h/m/a")).unwrap(), b"aaaa");
    // withdraw: recorded; the valid tree is the commit's to clean
    s.apply(PubKind::Del, "rsync://h/m/b", Some(&sha256(b"bbbb")), b"").unwrap();
    assert!(s.deleted.borrow().contains("rsync://h/m/b"));
    assert!(cache.join("h/m/b").exists());
    let e = s.apply(PubKind::Upd, "rsync://h/m/c", Some(&sha256(b"cccc")), b"x");
    assert!(matches!(e, Err(Error::Publish(m)) if m.contains("bad file digest")));
    s.apply(PubKind::Upd, "rsync://h/m/c", Some(&sha256(b"CCCC")), b"x").unwrap();
    // in neither tree
    let e = s.apply(PubKind::Del, "rsync://h/m/z", Some(&sha256(b"zzzz")), b"");
    assert!(matches!(e, Err(Error::Publish(m)) if m.contains("does not exist")));
    // a symlink in the valid tree is not followed
    std::os::unix::fs::symlink(cache.join("h/m"), cache.join("h/link")).unwrap();
    let e = s.apply(PubKind::Upd, "rsync://h/link/a", Some(&sha256(b"aaaa")), b"x");
    assert!(matches!(e, Err(Error::Publish(m)) if m.contains("symbolic link")));
    // without a valid tree (a staging tree alone) only the RRDP tree counts
    let alone = Staging::empty(&d.path().join("alone")).unwrap();
    let e = alone.apply(PubKind::Upd, "rsync://h/m/a", Some(&sha256(b"aaaa")), b"x");
    assert!(matches!(e, Err(Error::Publish(m)) if m.contains("does not exist")));
}

#[test]
fn staging_refuses_unsafe_paths() {
    let (d, s) = staging();
    let outside = d.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("v"), b"v").unwrap();
    for uri in [
        "rsync://h/../x",
        "rsync://h/a/./b",
        "rsync://h//x",
        "rsync://h",
        "rsync://h/",
        "rsync://h/x/",
        "rsync://h/a\\b",
        "rsync://h/.hidden",
        "rsync://.h/x",
        "http://h/x",
    ] {
        let e = s.apply(PubKind::Add, uri, None, b"x");
        assert!(e.is_err(), "{uri}: {e:?}");
    }
    // the TA namespace
    for uri in ["rsync://ta/x/y", "rsync://TA/x/y", "RSYNC://Ta/x/y"] {
        assert!(matches!(put(&s, uri, b"x"), Err(Error::Publish(m)) if m.contains("reserved")), "{uri}");
    }
    // a symlink in the tree: not followed for reading, writing or withdrawing
    std::fs::create_dir(s.root.join("h")).unwrap();
    std::os::unix::fs::symlink(&outside, s.root.join("h/link")).unwrap();
    std::os::unix::fs::symlink(outside.join("v"), s.root.join("h/flink")).unwrap();
    for (kind, uri) in [
        (PubKind::Add, "rsync://h/link/new"),
        (PubKind::Add, "rsync://h/link"),
        (PubKind::Add, "rsync://h/flink"),
        (PubKind::Upd, "rsync://h/flink"),
        (PubKind::Del, "rsync://h/link/v"),
    ] {
        let h = sha256(b"v");
        assert!(matches!(s.apply(kind, uri, Some(&h), b"zz"), Err(Error::Publish(m)) if m.contains("symbolic link")), "{uri}");
    }
    assert_eq!(std::fs::read(outside.join("v")).unwrap(), b"v");
    assert!(!outside.join("new").exists());
    // a path through an existing file, and onto a directory
    put(&s, "rsync://h/f", b"x").unwrap();
    assert!(matches!(put(&s, "rsync://h/f/g", b"x"), Err(Error::Publish(m)) if m.contains("conflicts")));
    put(&s, "rsync://h/d/e", b"x").unwrap();
    assert!(matches!(put(&s, "rsync://h/d", b"x"), Err(Error::Publish(m)) if m.contains("directory")));
}

#[test]
fn staging_copy_shares_data_but_not_writes() {
    let d = tempfile::tempdir().unwrap();
    let live = d.path().join("live");
    let s = Staging::empty(&live).unwrap();
    put(&s, "rsync://h/m/a", b"aaaa").unwrap();
    put(&s, "rsync://h/m/b", b"bbbb").unwrap();
    let copy = Staging::copy_of(&live, &d.path().join("copy")).unwrap();
    copy.apply(PubKind::Upd, "rsync://h/m/a", Some(&sha256(b"aaaa")), b"AAAA").unwrap();
    copy.apply(PubKind::Del, "rsync://h/m/b", Some(&sha256(b"bbbb")), b"").unwrap();
    put(&copy, "rsync://h/m/c", b"cccc").unwrap();
    assert_eq!(std::fs::read(live.join("h/m/a")).unwrap(), b"aaaa");
    assert_eq!(std::fs::read(live.join("h/m/b")).unwrap(), b"bbbb");
    assert!(!live.join("h/m/c").exists());
    assert_eq!(std::fs::read(d.path().join("copy/h/m/a")).unwrap(), b"AAAA");
}

fn run_snapshot(doc: &str, session: &str, serial: i64, s: &Staging) -> Result<usize, Error> {
    let mut r = xml::Reader::new(doc.as_bytes(), XmlLimits::default());
    let limits = Limits { min_file_size: 4, ..Limits::default() };
    apply_snapshot(&mut r, s, session, serial, &limits)
}

fn run_delta(doc: &str, session: &str, serial: i64, s: &Staging) -> Result<usize, Error> {
    let mut r = xml::Reader::new(doc.as_bytes(), XmlLimits::default());
    let limits = Limits { min_file_size: 4, ..Limits::default() };
    apply_delta(&mut r, s, session, serial, &limits)
}

fn root(name: &str, extra: &str) -> String {
    format!("<{name} xmlns=\"{RRDP_XMLNS}\" version=\"1\" session_id=\"{S1}\" serial=\"4\"{extra}>")
}

#[test]
fn snapshot_text_handling() {
    let (_d, s) = staging();
    // base64 split over lines and with spaces, an empty-looking snapshot, entities and CDATA in the data
    let doc = format!(
        "{}<publish uri=\"rsync://h/m/a\">\n  YWJj\n  ZGVm\r\n</publish><publish uri=\"rsync://h/m/b\">YWJj<![CDATA[ZGVm]]>&#10;</publish></snapshot>",
        root("snapshot", "")
    );
    assert_eq!(run_snapshot(&doc, S1, 4, &s).unwrap(), 2);
    assert_eq!(std::fs::read(s.root.join("h/m/a")).unwrap(), b"abcdef");
    assert_eq!(std::fs::read(s.root.join("h/m/b")).unwrap(), b"abcdef");
    let (_d, s) = staging();
    assert_eq!(run_snapshot(&format!("{}</snapshot>", root("snapshot", "")), S1, 4, &s).unwrap(), 0);
    // text outside the publish elements is ignored, as in rpki-client
    let (_d, s) = staging();
    assert_eq!(run_snapshot(&format!("{}hello</snapshot>", root("snapshot", "")), S1, 4, &s).unwrap(), 0);
}

#[test]
fn snapshot_schema_errors() {
    for (what, doc) in [
        ("two roots", format!("{}</snapshot><snapshot/>", root("snapshot", ""))),
        ("publish without uri", format!("{}<publish>YWJj</publish></snapshot>", root("snapshot", ""))),
        ("publish with hash", format!("{}<publish uri=\"rsync://h/m/a\" hash=\"{}\">YWJj</publish></snapshot>", root("snapshot", ""), "0".repeat(64))),
        ("data too small", format!("{}<publish uri=\"rsync://h/m/a\"></publish></snapshot>", root("snapshot", ""))),
        ("extra root attribute", root("snapshot", " x=\"1\"") + "</snapshot>"),
        ("version 2", format!("<snapshot xmlns=\"{RRDP_XMLNS}\" version=\"2\" session_id=\"{S1}\" serial=\"4\"></snapshot>")),
        ("serial 0", format!("<snapshot xmlns=\"{RRDP_XMLNS}\" version=\"1\" session_id=\"{S1}\" serial=\"0\"></snapshot>")),
        ("not a snapshot", format!("<delta xmlns=\"{RRDP_XMLNS}\" version=\"1\" session_id=\"{S1}\" serial=\"4\"></delta>")),
    ] {
        let (_d, s) = staging();
        assert!(run_snapshot(&doc, S1, 4, &s).is_err(), "{what}");
    }
}

#[test]
fn delta_schema_and_semantics() {
    let (_d, s) = staging();
    put(&s, "rsync://h/m/a", b"abcdef").unwrap();
    let h = hex(&sha256(b"abcdef"));
    // update + withdraw + add
    let doc = format!(
        "{}<publish uri=\"rsync://h/m/a\" hash=\"{h}\">YWJjZGVmZw==</publish><publish uri=\"rsync://h/m/n\">YWJj</publish><withdraw uri=\"rsync://h/m/n\" hash=\"{}\"/></delta>",
        root("delta", ""),
        hex(&sha256(b"abc"))
    );
    assert_eq!(run_delta(&doc, S1, 4, &s).unwrap(), 3);
    assert_eq!(std::fs::read(s.root.join("h/m/a")).unwrap(), b"abcdefg");
    // the withdrawn file stays until the run's commit (`repo_cleanup_rrdp`)
    assert!(s.root.join("h/m/n").exists());
    assert_eq!(*s.deleted.borrow(), BTreeSet::from(["rsync://h/m/n".to_string()]));
    for (what, doc) in [
        ("empty", format!("{}</delta>", root("delta", ""))),
        ("withdraw without hash", format!("{}<withdraw uri=\"rsync://h/m/a\"/></delta>", root("delta", ""))),
        ("withdraw with content", format!("{}<withdraw uri=\"rsync://h/m/a\" hash=\"{h}\">x</withdraw></delta>", root("delta", ""))),
        ("publish unknown attribute", format!("{}<publish uri=\"rsync://h/m/z\" foo=\"1\">YWJj</publish></delta>", root("delta", ""))),
        // a bogus xmlns is tolerated on snapshot publish elements only
        ("publish xmlns", format!("{}<publish xmlns=\"x\" uri=\"rsync://h/m/z\">YWJj</publish></delta>", root("delta", ""))),
        ("session", root("delta", "").replace(S1, S2) + "<publish uri=\"rsync://h/m/z\">YWJj</publish></delta>"),
        ("serial", root("delta", "").replace("\"4\"", "\"5\"") + "<publish uri=\"rsync://h/m/z\">YWJj</publish></delta>"),
        ("snapshot element", format!("{}<snapshot/></delta>", root("delta", ""))),
        ("bad hash length", format!("{}<withdraw uri=\"rsync://h/m/a\" hash=\"abcd\"/></delta>", root("delta", ""))),
    ] {
        let (_d, s) = staging();
        put(&s, "rsync://h/m/a", b"abcdef").unwrap();
        assert!(run_delta(&doc, S1, 4, &s).is_err(), "{what}");
    }
}

#[test]
fn pending_content_limits() {
    let mut p = Pending { kind: PubKind::Add, uri: "u".into(), hash: None, text: vec![] };
    // line feeds are free, other white space counts
    p.add("\n\n\n", 8).unwrap();
    assert!(p.text.is_empty());
    p.add("AAAA", 8).unwrap(); // decode_len 4
    p.add("AAAA", 8).unwrap(); // 8 chars: 7
    assert!(p.add("A", 8).is_err()); // 9 chars would decode to up to 10 bytes
    let mut p = Pending { kind: PubKind::Add, uri: "u".into(), hash: None, text: vec![] };
    assert!(p.add("AAAAAAAAAAAA", 8).is_err());
}

#[test]
fn notification_must_be_origin_bound() {
    let http = Http::plain_for_tests().unwrap();
    let notify = "http://127.0.0.1:8080/n.xml";
    let doc = |snap: &str| {
        format!(
            "<notification xmlns=\"{RRDP_XMLNS}\" version=\"1\" session_id=\"{S1}\" serial=\"2\"><snapshot uri=\"{snap}\" hash=\"{}\"/><delta serial=\"2\" uri=\"{snap}\" hash=\"{}\"/></notification>",
            "ab".repeat(32),
            "cd".repeat(32)
        )
    };
    let parse = |d: &str| {
        let mut r = xml::Reader::new(d.as_bytes(), XmlLimits::default());
        parse_notification(&mut r, notify, &State::default(), &http, &Limits::default())
    };
    let n = parse(&doc("http://127.0.0.1:8080/x/s.xml")).unwrap();
    assert_eq!(n.serial, 2);
    assert_eq!(n.session_id, S1);
    assert_eq!(n.snapshot_hash, [0xab; 32]);
    assert_eq!(n.deltas, [DeltaItem { uri: "http://127.0.0.1:8080/x/s.xml".into(), hash: [0xcd; 32], serial: 2 }]);
    for snap in ["http://127.0.0.1:8081/s.xml", "http://127.0.0.1/s.xml", "https://127.0.0.1:8080/s.xml", "http://127.0.0.1:8080", "/s.xml"] {
        assert!(parse(&doc(snap)).is_err(), "{snap}");
    }
    // the delta cap and the retention rule: with serial 400 and no state only the last 300 serials count
    let mut d = format!("<notification xmlns=\"{RRDP_XMLNS}\" version=\"1\" session_id=\"{S1}\" serial=\"400\"><snapshot uri=\"http://127.0.0.1:8080/s\" hash=\"{}\"/>", "ab".repeat(32));
    for s in 1..=400 {
        d += &format!("<delta serial=\"{s}\" uri=\"http://127.0.0.1:8080/d{s}\" hash=\"{}\"/>", "cd".repeat(32));
    }
    d += "</notification>";
    let n = parse(&d).unwrap();
    assert_eq!(n.deltas.first().unwrap().serial, 101);
    assert_eq!(n.deltas.len(), 300);
    let mut r = xml::Reader::new(d.as_bytes(), XmlLimits::default());
    let e = parse_notification(&mut r, notify, &State::default(), &http, &Limits { max_notification_deltas: 10, ..Limits::default() });
    assert!(matches!(e, Err(Error::Schema(m)) if m.contains("too many delta")));
    // with a state whose first stored delta is 398, deltas up to it are not queued
    let st = repo(S1, 399, &[(398, 1), (399, 2)]);
    let mut r = xml::Reader::new(d.as_bytes(), XmlLimits::default());
    let n = parse_notification(&mut r, notify, &st, &http, &Limits::default()).unwrap();
    assert_eq!(n.deltas.iter().map(|d| d.serial).collect::<Vec<_>>(), [399, 400]);
}

/// A file whose write or sync fails on demand.
struct Flaky {
    fail_write: bool,
    fail_sync: bool,
    synced: bool,
}

impl Write for Flaky {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.fail_write {
            return Err(std::io::Error::other("write failed"));
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Durable for Flaky {
    fn sync(&mut self) -> std::io::Result<()> {
        self.synced = true;
        if self.fail_sync {
            return Err(std::io::Error::other("sync failed"));
        }
        Ok(())
    }
}

#[test]
fn state_is_synced_and_errors_surface() {
    let mut f = Flaky { fail_write: false, fail_sync: false, synced: false };
    write_durable(&mut f, b"x").unwrap();
    assert!(f.synced);
    // a late write-back error reported by fsync fails the write
    let mut f = Flaky { fail_write: false, fail_sync: true, synced: false };
    assert_eq!(write_durable(&mut f, b"x").unwrap_err().to_string(), "sync failed");
    let mut f = Flaky { fail_write: true, fail_sync: false, synced: false };
    assert_eq!(write_durable(&mut f, b"x").unwrap_err().to_string(), "write failed");
    assert!(!f.synced);
    // a real full device (needs no root): the error reaches the caller as Error::Io
    if let Ok(mut full) = std::fs::OpenOptions::new().write(true).open("/dev/full") {
        assert!(write_durable(&mut full, b"x").is_err());
    }
    // directories sync; a missing one is an error
    let (_d, s) = staging();
    put(&s, U, b"one").unwrap();
    sync_dir(&s.root).unwrap();
    assert!(matches!(sync_dir(&s.root.join("nope")), Err(Error::Io(m)) if m.contains("sync")));
}

#[test]
fn copy_fallback_is_independent() {
    let d = tempfile::tempdir().unwrap();
    let live = d.path().join("live");
    let s = Staging::empty(&live).unwrap();
    put(&s, "rsync://h/m/a", b"aaaa").unwrap();
    // hard links refused (as on a file system without them): every file is copied
    let copy = Staging::copy_with(&live, &d.path().join("copy"), &|_, _| Err(std::io::Error::other("no links"))).unwrap();
    let (a, b) = (std::fs::metadata(live.join("h/m/a")).unwrap(), std::fs::metadata(d.path().join("copy/h/m/a")).unwrap());
    {
        use std::os::unix::fs::MetadataExt;
        assert_ne!(a.ino(), b.ino());
    }
    assert_eq!(std::fs::read(d.path().join("copy/h/m/a")).unwrap(), b"aaaa");
    copy.apply(PubKind::Upd, "rsync://h/m/a", Some(&sha256(b"aaaa")), b"AAAA").unwrap();
    assert_eq!(std::fs::read(live.join("h/m/a")).unwrap(), b"aaaa");
    // copy_new: refuses an existing target and reports a missing source with its own reason
    assert!(matches!(copy_new(&live.join("h/m/a"), &d.path().join("copy/h/m/a")), Err(Error::Io(m)) if m.contains("copy to")));
    assert!(matches!(copy_new(&live.join("none"), &d.path().join("x")), Err(Error::Io(m)) if m.contains("copy ")));
    // the copies are made durable by the one flush before the state, like the objects
    let mut copy = copy;
    let calls = recorded(&mut copy, false);
    copy.write_state(&repo(S1, 1, &[])).unwrap();
    assert_eq!(*calls.borrow(), [false]);
}
