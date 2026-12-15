use super::*;
use irrd_core::ObjectClass;
use irrd_storage::rocks::RocksConfig;
use p256::ecdsa::{signature::Signer, SigningKey};
use p256::pkcs8::{EncodePublicKey, LineEnding};
use serde_json::json;
use std::io::Write;

const SESSION: &str = "ca128382-78d9-41d1-8927-1ecef15275be";

fn pem(k: &SigningKey) -> String {
    k.verifying_key().to_public_key_pem(LineEnding::LF).unwrap()
}

fn sign(payload: &[u8], key: &SigningKey, alg: &str) -> String {
    let h = URL_SAFE_NO_PAD.encode(json!({"alg": alg}).to_string());
    let p = URL_SAFE_NO_PAD.encode(payload);
    let sig: Signature = key.sign(format!("{h}.{p}").as_bytes());
    format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn now() -> String {
    time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap().split('.').next().unwrap().trim_end_matches('Z').to_string() + "Z"
}

fn seq(records: &[serde_json::Value]) -> Vec<u8> {
    let mut v = vec![];
    for r in records {
        v.push(RS);
        v.extend_from_slice(r.to_string().as_bytes());
        v.push(b'\n');
    }
    v
}

fn hdr(kind: &str, version: u64) -> serde_json::Value {
    json!({"nrtm_version": 4, "type": kind, "source": "T", "session_id": SESSION, "version": version})
}

/// A mirror server's repository on disk, with helpers to publish files.
struct Repo {
    dir: tempfile::TempDir,
    key: SigningKey,
    snapshot: serde_json::Value,
    deltas: Vec<serde_json::Value>,
}

impl Repo {
    fn new() -> Self {
        Repo { dir: tempfile::tempdir().unwrap(), key: SigningKey::random(&mut rand_core::OsRng), snapshot: json!(null), deltas: vec![] }
    }
    fn url(&self) -> String {
        format!("file://{}/update-notification-file.jose", self.dir.path().display())
    }
    fn publish(&self, name: &str, data: &[u8], version: u64) -> serde_json::Value {
        std::fs::write(self.dir.path().join(name), data).unwrap();
        json!({"version": version, "url": name, "hash": sha256_hex(data)})
    }
    fn set_snapshot(&mut self, version: u64, objects: &[&str]) {
        let mut recs = vec![hdr("snapshot", version)];
        recs.extend(objects.iter().map(|o| json!({"object": o})));
        self.snapshot = self.publish(&format!("snap.{version}.json"), &seq(&recs), version);
    }
    fn add_delta(&mut self, version: u64, changes: &[serde_json::Value]) {
        let mut recs = vec![hdr("delta", version)];
        recs.extend_from_slice(changes);
        let r = self.publish(&format!("delta.{version}.json"), &seq(&recs), version);
        self.deltas.push(r);
    }
    fn unf(&self) -> serde_json::Value {
        let high = self.deltas.last().map_or(0, |d| d["version"].as_u64().unwrap()).max(self.snapshot["version"].as_u64().unwrap());
        json!({"nrtm_version": 4, "timestamp": now(), "type": "notification", "source": "T", "session_id": SESSION,
               "version": high, "snapshot": self.snapshot, "deltas": self.deltas, "metadata": {}})
    }
    fn write_unf(&self, unf: &serde_json::Value) {
        let jws = sign(unf.to_string().as_bytes(), &self.key, "ES256");
        std::fs::write(self.dir.path().join("update-notification-file.jose"), jws).unwrap();
    }
    fn publish_unf(&self) {
        self.write_unf(&self.unf());
    }
}

struct Client {
    _d: tempfile::TempDir,
    store: Arc<Store>,
    key: String,
    url: String,
}

impl Client {
    fn new(repo: &Repo) -> Self {
        let d = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
        Client { _d: d, store, key: pem(&repo.key), url: repo.url() }
    }
    fn sync(&self) -> Result<V4Outcome, NrtmError> {
        self.sync_opts(false, &mut |_| {})
    }
    fn sync_opts(&self, force: bool, ev: &mut dyn FnMut(Vec<UpdateEvent>)) -> Result<V4Outcome, NrtmError> {
        let cfg = V4Config {
            source: "T",
            notification_url: &self.url,
            initial_public_key: &self.key,
            class_filter: None,
            timeout: Duration::from_secs(5),
            import: ImportOptions::new("T"),
        };
        sync(&self.store, &cfg, force, Default::default(), ev)
    }
    fn has(&self, class: ObjectClass, pk: &str) -> bool {
        self.store.reader().unwrap().get("T", class, pk).unwrap().is_some()
    }
    fn version(&self) -> u64 {
        self.store.source_state("T").unwrap().nrtm4.map_or(0, |n| n.version)
    }
}

const O1: &str = "as-set: AS-ONE\nmembers: AS1\nsource: T\n";
const O2: &str = "as-set: AS-TWO\nsource: T\n";

fn add(o: &str) -> serde_json::Value {
    json!({"action": "add_modify", "object": o})
}
fn del(class: &str, pk: &str) -> serde_json::Value {
    json!({"action": "delete", "object_class": class, "primary_key": pk})
}

fn repo_with_snapshot() -> Repo {
    let mut r = Repo::new();
    r.set_snapshot(1, &[O1]);
    r.publish_unf();
    r
}

#[test]
fn snapshot_then_deltas() {
    let mut r = repo_with_snapshot();
    let c = Client::new(&r);
    let o = c.sync().unwrap();
    assert!(o.loaded_snapshot.is_some());
    assert_eq!(c.version(), 1);
    assert!(c.has(ObjectClass::AsSet, "AS-ONE"));

    r.add_delta(2, &[add(O2), del("AS-SET", "as-one")]);
    r.add_delta(3, &[add("aut-num: AS5\nsource: T\n")]);
    r.publish_unf();
    let mut events = vec![];
    let o = c.sync_opts(false, &mut |e| events.extend(e)).unwrap();
    assert!(o.loaded_snapshot.is_none());
    assert_eq!((o.deltas_applied, c.version()), (2, 3));
    assert!(c.has(ObjectClass::AsSet, "AS-TWO"));
    assert!(!c.has(ObjectClass::AsSet, "AS-ONE"), "delete is case-insensitive");
    assert!(c.has(ObjectClass::AutNum, "AS5"));
    assert_eq!(events.iter().map(|e| e.serial).collect::<Vec<_>>(), [2, 2, 3]);

    // Nothing new: no-op.
    let o = c.sync().unwrap();
    assert_eq!((o.deltas_applied, o.loaded_snapshot.is_none()), (0, true));
}

#[test]
fn new_client_skips_deltas_before_snapshot() {
    let mut r = repo_with_snapshot();
    r.add_delta(2, &[add(O2)]);
    r.set_snapshot(2, &[O1, O2]);
    r.add_delta(3, &[del("as-set", "AS-ONE")]);
    r.publish_unf();
    let c = Client::new(&r);
    let o = c.sync().unwrap();
    assert_eq!(o.deltas_applied, 1, "only the delta after the snapshot");
    assert_eq!(c.version(), 3);
    assert!(!c.has(ObjectClass::AsSet, "AS-ONE"));
    assert!(c.has(ObjectClass::AsSet, "AS-TWO"));
}

#[test]
fn gzip_files_hash_compressed_bytes() {
    let mut r = Repo::new();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&seq(&[hdr("snapshot", 1), json!({"object": O1})])).unwrap();
    r.snapshot = r.publish("snap.json.gz", &gz.finish().unwrap(), 1);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&seq(&[hdr("delta", 2), add(O2)])).unwrap();
    let d = r.publish("delta.json.gz", &gz.finish().unwrap(), 2);
    r.deltas.push(d);
    r.publish_unf();
    let c = Client::new(&r);
    c.sync().unwrap();
    assert!(c.has(ObjectClass::AsSet, "AS-TWO"));
}

fn assert_rejected(c: &Client, why: &str) {
    match c.sync() {
        Err(NrtmError::Rejected(m)) => eprintln!("{why}: {m}"),
        other => panic!("{why}: expected rejection, got {other:?}"),
    }
}

#[test]
fn bad_signatures_rejected_before_anything_is_trusted() {
    let r = repo_with_snapshot();
    let c = Client::new(&r);
    // Wrong key
    let other = SigningKey::random(&mut rand_core::OsRng);
    std::fs::write(r.dir.path().join("update-notification-file.jose"), sign(r.unf().to_string().as_bytes(), &other, "ES256")).unwrap();
    assert_rejected(&c, "wrong key");
    // alg none, even with a real signature attached
    std::fs::write(r.dir.path().join("update-notification-file.jose"), sign(r.unf().to_string().as_bytes(), &r.key, "none")).unwrap();
    assert_rejected(&c, "alg none");
    std::fs::write(r.dir.path().join("update-notification-file.jose"), sign(r.unf().to_string().as_bytes(), &r.key, "HS256")).unwrap();
    assert_rejected(&c, "alg HS256");
    // Tampered payload with a signature for the original
    let good = sign(r.unf().to_string().as_bytes(), &r.key, "ES256");
    let parts: Vec<&str> = good.split('.').collect();
    let mut tampered = r.unf();
    tampered["version"] = json!(99);
    let forged = format!("{}.{}.{}", parts[0], URL_SAFE_NO_PAD.encode(tampered.to_string()), parts[2]);
    std::fs::write(r.dir.path().join("update-notification-file.jose"), forged).unwrap();
    assert_rejected(&c, "tampered");
    std::fs::write(r.dir.path().join("update-notification-file.jose"), "garbage").unwrap();
    assert_rejected(&c, "garbage");
    assert_eq!(c.version(), 0);
    assert!(!c.has(ObjectClass::AsSet, "AS-ONE"));
}

#[test]
fn key_rotation_is_one_way() {
    let mut r = repo_with_snapshot();
    let c = Client::new(&r);
    c.sync().unwrap();
    let old = SigningKey::from_bytes(&r.key.to_bytes()).unwrap();
    let next = SigningKey::random(&mut rand_core::OsRng);
    // Announce next key, signed by the current one.
    let mut u = r.unf();
    u["next_signing_key"] = json!(pem(&next));
    r.write_unf(&u);
    c.sync().unwrap();
    assert_eq!(c.store.source_state("T").unwrap().nrtm4.unwrap().next_key.as_deref(), Some(pem(&next).as_str()));
    // Server switches to it.
    r.key = next;
    r.add_delta(2, &[add(O2)]);
    r.publish_unf();
    let o = c.sync().unwrap();
    assert!(o.rotated_key);
    assert!(c.has(ObjectClass::AsSet, "AS-TWO"));
    // The old key must never validate again.
    r.key = old;
    r.publish_unf();
    assert_rejected(&c, "old key after rotation");
}

#[test]
fn notification_file_rules() {
    let r = repo_with_snapshot();
    let c = Client::new(&r);
    let cases: &[(&str, &str, serde_json::Value)] = &[
        ("nrtm_version", "nrtm_version", json!(3)),
        ("type", "type", json!("snapshot")),
        ("source", "source", json!("OTHER")),
        ("session not uuid", "session_id", json!("nope")),
        ("session not v4", "session_id", json!("ca128382-78d9-11d1-8927-1ecef15275be")),
        ("timestamp offset", "timestamp", json!("2026-01-01T00:00:00+01:00")),
        ("timestamp junk", "timestamp", json!("yesterday")),
        ("version mismatch", "version", json!(7)),
    ];
    for (why, field, value) in cases {
        let mut u = r.unf();
        u[*field] = value.clone();
        r.write_unf(&u);
        assert_rejected(&c, why);
    }
    for (why, snap) in [
        ("absolute url", json!({"version": 1, "url": "https://evil.example/x", "hash": "a".repeat(64)})),
        ("path traversal", json!({"version": 1, "url": "../../etc/passwd", "hash": "a".repeat(64)})),
        ("root path", json!({"version": 1, "url": "/etc/passwd", "hash": "a".repeat(64)})),
        ("short hash", json!({"version": 1, "url": "s", "hash": "abc"})),
        ("missing hash", json!({"version": 1, "url": "s"})),
    ] {
        let mut u = r.unf();
        u["snapshot"] = snap;
        r.write_unf(&u);
        assert_rejected(&c, why);
    }
    let mut u = r.unf();
    u["next_signing_key"] = json!("not a key");
    r.write_unf(&u);
    assert_rejected(&c, "bad next key");
    let mut u = r.unf();
    u["deltas"] = json!([
        {"version": 2, "url": "a", "hash": "a".repeat(64)},
        {"version": 4, "url": "b", "hash": "a".repeat(64)}]);
    u["version"] = json!(4);
    r.write_unf(&u);
    assert_rejected(&c, "non contiguous");
    assert!(!c.has(ObjectClass::AsSet, "AS-ONE"));
}

#[test]
fn stale_file_warns_but_processes() {
    let r = repo_with_snapshot();
    let c = Client::new(&r);
    let mut u = r.unf();
    u["timestamp"] = json!("2020-01-01T00:00:00Z");
    r.write_unf(&u);
    let o = c.sync().unwrap();
    assert!(o.stale_seconds.unwrap() > 86400);
    assert!(c.has(ObjectClass::AsSet, "AS-ONE"));
}

#[test]
fn snapshot_corruption_rejected_keeping_old_data() {
    let mut r = repo_with_snapshot();
    let c = Client::new(&r);
    c.sync().unwrap();
    // Wrong hash on a new session's snapshot: old data must stay.
    let mut u = r.unf();
    u["session_id"] = json!("aaaaaaaa-78d9-41d1-8927-1ecef15275be");
    r.set_snapshot(2, &[O2]);
    let mut s = r.snapshot.clone();
    s["hash"] = json!("b".repeat(64));
    u["snapshot"] = s;
    u["version"] = json!(2);
    r.write_unf(&u);
    assert_rejected(&c, "snapshot hash");
    assert!(c.has(ObjectClass::AsSet, "AS-ONE"));
    assert!(!c.has(ObjectClass::AsSet, "AS-TWO"), "staged objects invisible");
    assert_eq!(c.version(), 1);
    // Header mismatches.
    for bad in [hdr("delta", 2), hdr("snapshot", 9), json!({"nrtm_version": 3, "type": "snapshot", "source": "T", "session_id": SESSION, "version": 2})] {
        let mut r2 = Repo::new();
        r2.snapshot = r2.publish("s", &seq(&[bad, json!({"object": O2})]), 2);
        r2.publish_unf();
        assert_rejected(&Client::new(&r2), "snapshot header");
    }
    // Record that isn't an object.
    let mut r3 = Repo::new();
    r3.snapshot = r3.publish("s", &seq(&[hdr("snapshot", 1), json!({"nope": 1})]), 1);
    r3.publish_unf();
    assert_rejected(&Client::new(&r3), "snapshot record");
}

#[test]
fn snapshot_is_held_to_the_import_limits() {
    let mut r = Repo::new();
    r.set_snapshot(1, &[O1, O2]);
    r.publish_unf();
    let c = Client::new(&r);
    let sync_with = |import: ImportOptions| {
        let cfg = V4Config { source: "T", notification_url: &c.url, initial_public_key: &c.key, class_filter: None, timeout: Duration::from_secs(5), import };
        sync(&c.store, &cfg, false, Default::default(), &mut |_| {})
    };
    // Decompressed bytes: the file has 213.
    let e = sync_with(ImportOptions { max_bytes: 150, ..ImportOptions::new("T") }).unwrap_err();
    assert!(matches!(&e, NrtmError::Rejected(m) if m.contains("exceeds the 150 byte limit")), "{e:?}");
    // The deadline is on the whole download, checked at every read of it.
    let e = sync_with(ImportOptions { max_duration: Duration::ZERO, ..ImportOptions::new("T") }).unwrap_err();
    assert!(e.to_string().contains("past the import's deadline"), "{e:?}");
    assert!(!c.has(ObjectClass::AsSet, "AS-ONE"), "nothing of a refused snapshot is loaded");
    assert_eq!(c.version(), 0);
    sync_with(ImportOptions::new("T")).unwrap();
    assert!(c.has(ObjectClass::AsSet, "AS-TWO"));
}

#[test]
fn snapshot_chunk_is_bounded_in_bytes() {
    // As for a dump: 100 objects of 1 KiB, and the byte limit ends the import near the 48th. By then all but
    // the last 4 KiB must have been handed on, not held for a 4096-object chunk that never fills.
    let objects: Vec<String> = (0..100).map(|i| format!("as-set: AS-C{i:02}\nremarks: {}\nsource: T\n", "x".repeat(990))).collect();
    let mut r = Repo::new();
    r.set_snapshot(1, &objects.iter().map(String::as_str).collect::<Vec<_>>());
    r.publish_unf();
    let c = Client::new(&r);
    let sync_with = |import: ImportOptions, p: Arc<Progress>| {
        let cfg = V4Config { source: "T", notification_url: &c.url, initial_public_key: &c.key, class_filter: None, timeout: Duration::from_secs(5), import };
        sync(&c.store, &cfg, false, p, &mut |_| {})
    };
    let p = Arc::new(Progress::default());
    let e = sync_with(ImportOptions { batch_bytes: 4096, max_bytes: 51_000, ..ImportOptions::new("T") }, p.clone()).unwrap_err();
    assert!(matches!(&e, NrtmError::Rejected(m) if m.contains("exceeds the 51000 byte limit")), "{e:?}");
    let parsed = p.parsed.load(std::sync::atomic::Ordering::Relaxed);
    assert!((40..=50).contains(&parsed), "{parsed}");
    assert_eq!(c.version(), 0);
    // Nothing is lost at the chunk boundaries.
    let stats = sync_with(ImportOptions { batch_bytes: 4096, ..ImportOptions::new("T") }, Default::default()).unwrap().loaded_snapshot.unwrap();
    assert_eq!(stats.imported, 100);
    assert!(c.has(ObjectClass::AsSet, "AS-C00") && c.has(ObjectClass::AsSet, "AS-C99"));
}

#[test]
fn snapshot_limit_counts_every_decompressed_byte() {
    // Empty records are skipped (RFC 7464), so a compressed run of separators stages nothing and, uncounted,
    // would keep every reader busy until the deadline.
    let mut r = Repo::new();
    let mut data = seq(&[hdr("snapshot", 1), json!({"object": O1})]);
    data.extend(std::iter::repeat_n(RS, 2000));
    r.snapshot = r.publish("snap.json", &data, 1);
    r.publish_unf();
    let c = Client::new(&r);
    let import = ImportOptions { max_bytes: 1000, ..ImportOptions::new("T") };
    let cfg = V4Config { source: "T", notification_url: &c.url, initial_public_key: &c.key, class_filter: None, timeout: Duration::from_secs(5), import };
    let e = sync(&c.store, &cfg, false, Default::default(), &mut |_| {}).unwrap_err();
    assert!(matches!(&e, NrtmError::Rejected(m) if m.contains("exceeds the 1000 byte limit")), "{e:?}");
    assert_eq!(c.version(), 0);
}

#[test]
fn delta_is_held_to_the_import_limits() {
    let mut r = repo_with_snapshot();
    let c = Client::new(&r);
    c.sync().unwrap();
    // Gzip, as a bomb would be: the limits are on what comes out of it.
    let many: Vec<_> = std::iter::once(hdr("delta", 2)).chain((0..200).map(|i| add(&format!("aut-num: AS{i}\nsource: T\n")))).collect();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&seq(&many)).unwrap();
    let d = r.publish("delta.2.json.gz", &gz.finish().unwrap(), 2);
    r.deltas.push(d);
    r.publish_unf();
    let sync_with = |import: ImportOptions| {
        let cfg = V4Config { source: "T", notification_url: &c.url, initial_public_key: &c.key, class_filter: None, timeout: Duration::from_secs(5), import };
        sync(&c.store, &cfg, false, Default::default(), &mut |_| {})
    };
    // All records of a delta are held in memory until its one commit: their total is bounded, and by no
    // more than a delta's download is, whatever a snapshot may take.
    assert_eq!(delta_limit(&ImportOptions::new("T")), MAX_DELTA_BYTES);
    assert_eq!(delta_limit(&ImportOptions { max_bytes: 2000, ..ImportOptions::new("T") }), 2000);
    let e = sync_with(ImportOptions { max_bytes: 2000, ..ImportOptions::new("T") }).unwrap_err();
    assert!(matches!(&e, NrtmError::Rejected(m) if m.contains("delta 2: exceeds the 2000 byte limit")), "{e:?}");
    // One record is bounded as an object is, not by the size of the whole file.
    let e = sync_with(ImportOptions { max_object_bytes: 40, ..ImportOptions::new("T") }).unwrap_err();
    assert!(matches!(&e, NrtmError::Rejected(m) if m.contains("delta 2: JSON sequence record too long")), "{e:?}");
    assert_eq!(c.version(), 1, "a refused delta applies nothing");
    assert!(!c.has(ObjectClass::AutNum, "AS0"));
    sync_with(ImportOptions::new("T")).unwrap();
    assert_eq!(c.version(), 2);
    assert!(c.has(ObjectClass::AutNum, "AS199"));
}

#[test]
fn delta_failures_are_all_or_nothing_and_never_skipped() {
    let mut r = repo_with_snapshot();
    let c = Client::new(&r);
    c.sync().unwrap();
    r.add_delta(2, &[add(O2)]);
    // Delta 3 starts valid and then has an invalid record: none of it may apply.
    r.add_delta(3, &[add("aut-num: AS3\nsource: T\n"), json!({"action": "explode"})]);
    r.add_delta(4, &[add("aut-num: AS4\nsource: T\n")]);
    r.publish_unf();
    assert_rejected(&c, "invalid delta record");
    assert_eq!(c.version(), 2, "valid delta before the bad one is kept");
    assert!(c.has(ObjectClass::AsSet, "AS-TWO"));
    assert!(!c.has(ObjectClass::AutNum, "AS3"), "partial delta not applied");
    assert!(!c.has(ObjectClass::AutNum, "AS4"), "later delta not applied past a rejected one");
    // Retried with the same state, same result.
    assert_rejected(&c, "still invalid");
    assert_eq!(c.version(), 2);
}

#[test]
fn delta_hash_mismatch_and_empty_delta_rejected() {
    let mut r = repo_with_snapshot();
    let c = Client::new(&r);
    c.sync().unwrap();
    r.add_delta(2, &[add(O2)]);
    std::fs::write(r.dir.path().join("delta.2.json"), seq(&[hdr("delta", 2), add("aut-num: AS666\nsource: T\n")])).unwrap();
    r.publish_unf();
    assert_rejected(&c, "tampered delta");
    assert!(!c.has(ObjectClass::AutNum, "AS666"));

    let mut r = repo_with_snapshot();
    let c = Client::new(&r);
    c.sync().unwrap();
    r.add_delta(2, &[]);
    r.publish_unf();
    assert_rejected(&c, "delta without changes");
}

#[test]
fn delta_with_wrong_session_rejected() {
    let mut r = repo_with_snapshot();
    let c = Client::new(&r);
    c.sync().unwrap();
    let bad = json!({"nrtm_version": 4, "type": "delta", "source": "T", "session_id": "aaaaaaaa-78d9-41d1-8927-1ecef15275be", "version": 2});
    let d = r.publish("d", &seq(&[bad, add(O2)]), 2);
    r.deltas.push(d);
    r.publish_unf();
    assert_rejected(&c, "delta from another session");
}

#[test]
fn invalid_objects_inside_valid_delta_do_not_block() {
    let mut r = repo_with_snapshot();
    let c = Client::new(&r);
    c.sync().unwrap();
    r.add_delta(2, &[add("route: bad\norigin: AS1\nsource: T\n"), add("unknownclass: X\nsource: T\n"), del("bogus", "X"), add(O2)]);
    r.publish_unf();
    let mut ev = vec![];
    c.sync_opts(false, &mut |e| ev.extend(e)).unwrap();
    assert_eq!(c.version(), 2);
    assert!(c.has(ObjectClass::AsSet, "AS-TWO"));
    assert_eq!(ev.iter().filter(|e| e.status == irrd_storage::EventStatus::Rejected).count(), 3, "section 9.2: logged, not fatal");
}

#[test]
fn session_change_and_journal_loss_reinitialise() {
    let mut r = repo_with_snapshot();
    let c = Client::new(&r);
    c.sync().unwrap();
    // Deltas moved past us: delta 2 no longer listed, snapshot 5 available.
    r.set_snapshot(5, &[O2]);
    r.add_delta(5, &[add(O2)]);
    r.deltas.remove(0);
    r.add_delta(6, &[add("aut-num: AS6\nsource: T\n")]);
    r.publish_unf();
    let o = c.sync().unwrap();
    assert!(o.loaded_snapshot.is_some(), "gap in available deltas forces snapshot");
    assert!(!c.has(ObjectClass::AsSet, "AS-ONE"));
    assert_eq!(c.version(), 6);
    // New session id forces snapshot too.
    let mut u = r.unf();
    u["session_id"] = json!("aaaaaaaa-78d9-41d1-8927-1ecef15275be");
    let new_session = u["session_id"].as_str().unwrap().to_string();
    let snap = seq(&[json!({"nrtm_version": 4, "type": "snapshot", "source": "T", "session_id": new_session, "version": 1}), json!({"object": O1})]);
    let s = r.publish("snap-new", &snap, 1);
    u["snapshot"] = s;
    u["deltas"] = json!([]);
    u["version"] = json!(1);
    r.write_unf(&u);
    let o = c.sync().unwrap();
    assert!(o.loaded_snapshot.is_some());
    assert_eq!(c.version(), 1, "a new session may restart at a lower version");
    assert!(c.has(ObjectClass::AsSet, "AS-ONE"));
}

#[test]
fn older_version_and_rewritten_history_rejected() {
    let mut r = repo_with_snapshot();
    let c = Client::new(&r);
    c.sync().unwrap();
    r.add_delta(2, &[add(O2)]);
    r.add_delta(3, &[add("aut-num: AS3\nsource: T\n")]);
    r.publish_unf();
    c.sync().unwrap();
    assert_eq!(c.version(), 3);
    // Version went backwards.
    let mut u = r.unf();
    u["deltas"] = json!([]);
    u["version"] = json!(1);
    r.write_unf(&u);
    assert_rejected(&c, "older version");
    // Same version, a delta's hash silently changed.
    let mut u = r.unf();
    u["deltas"][0]["hash"] = json!("c".repeat(64));
    r.write_unf(&u);
    assert_rejected(&c, "history rewrite");
    assert_eq!(c.version(), 3);
}

#[test]
fn forced_reload_uses_snapshot() {
    let r = repo_with_snapshot();
    let c = Client::new(&r);
    c.sync().unwrap();
    let o = c.sync_opts(true, &mut |_| {}).unwrap();
    assert!(o.loaded_snapshot.is_some());
}

#[test]
fn restart_resumes_from_committed_version() {
    let mut r = repo_with_snapshot();
    let d = tempfile::tempdir().unwrap();
    let open = || Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
    let key = pem(&r.key);
    let url = r.url();
    let run = |s: &Arc<Store>| {
        let cfg = V4Config { source: "T", notification_url: &url, initial_public_key: &key, class_filter: None, timeout: Duration::from_secs(5), import: ImportOptions::new("T") };
        sync(s, &cfg, false, Default::default(), &mut |_| {})
    };
    {
        let s = open();
        run(&s).unwrap();
    }
    r.add_delta(2, &[add(O2)]);
    r.publish_unf();
    let s = open();
    assert_eq!(s.source_state("T").unwrap().nrtm4.unwrap().version, 1);
    let o = run(&s).unwrap();
    assert!(o.loaded_snapshot.is_none(), "restart continues with deltas");
    assert_eq!(o.deltas_applied, 1);
}

#[test]
fn jwk_keys_accepted() {
    let k = SigningKey::random(&mut rand_core::OsRng);
    let pk: p256::PublicKey = (*k.verifying_key()).into();
    let vk = parse_key(&pk.to_jwk_string()).unwrap();
    assert_eq!(vk, *k.verifying_key());
    assert!(parse_key("nonsense").is_err());
    assert!(parse_key("{\"kty\":\"EC\"}").is_err());
}

#[test]
fn url_rules() {
    assert_eq!(join_url("https://h/a/update-notification-file.jose", "s/x.json").unwrap(), "https://h/a/s/x.json");
    assert!(join_url("https://h/a/u", "https://evil/x").is_err());
    assert!(join_url("https://h/a/u", "a/../../x").is_err());
}
