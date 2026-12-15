use super::*;
use std::time::Instant;

fn stores() -> Vec<(tempfile::TempDir, Arc<Store>)> {
    let mut v = vec![];
    let d = tempfile::tempdir().unwrap();
    v.push((
        Store::open_rocks(d.path(), rocks::RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).map(Arc::new).unwrap(),
        d,
    ));
    #[cfg(feature = "redb-backend")]
    {
        let d = tempfile::tempdir().unwrap();
        let kv: Arc<dyn Kv> = Arc::new(redb_backend::Redb::open(d.path(), 8).unwrap());
        v.push((Arc::new(Store::open(kv).unwrap()), d));
    }
    v.into_iter().map(|(s, d)| (d, s)).collect()
}

fn import(s: &Arc<Store>, source: &str, objs: &[&str], serial: u64) {
    let mut w = s.begin_import(source, 1024).unwrap();
    for t in objs {
        w.add(t, &parse_object(t, None).unwrap()).unwrap();
    }
    w.finish(|st| st.serial = Some(serial)).unwrap();
}

fn up(text: &str, serial: u64) -> TimedOp {
    TimedOp {
        op: Op::Upsert { text: text.into(), parsed: parse_object(text, None).unwrap() },
        serial,
        received_at: Instant::now(),
    }
}
fn del(class: ObjectClass, pk: &str, serial: u64) -> TimedOp {
    TimedOp { op: Op::Delete { class, pk: pk.into() }, serial, received_at: Instant::now() }
}

fn origins(s: &Store, source: &str, asn: u32, v: Option<u8>) -> Vec<String> {
    let mut out = vec![];
    s.reader().unwrap().origin_prefixes(source, asn, v, &mut |p| out.push(p.to_string())).unwrap();
    out
}

fn attr(s: &Store, source: &str, a: LookupAttr, value: &str) -> Vec<String> {
    let mut out = vec![];
    s.reader().unwrap().attr_lookup(source, a, value, &mut |c, pk| { out.push(format!("{c}/{pk}")); true }).unwrap();
    out
}

const R1: &str = "route: 192.0.2.0/24\norigin: AS1\nmnt-by: M1\nmember-of: RS-A\nsource: T\n";
const R1B: &str = "route: 192.0.2.0/24\norigin: AS1\nmnt-by: M2\nsource: T\n";
const R6: &str = "route6: 2001:db8::/32\norigin: AS1\nmnt-by: M1\nsource: T\n";

#[test]
fn import_query_and_counts() {
    for (_d, s) in stores() {
        import(&s, "T", &[R1, R6, "as-set: AS-A\nmembers: AS1, AS-B\nmbrs-by-ref: M1\nsource: T\n"], 7);
        let r = s.reader().unwrap();
        assert!(r.get("T", ObjectClass::Route, "192.0.2.0/24as1").unwrap().is_some(), "pk lookup is case-insensitive");
        assert!(r.get("OTHER", ObjectClass::Route, "192.0.2.0/24AS1").unwrap().is_none());
        let set = r.set("T", ObjectClass::AsSet, "as-a").unwrap().unwrap();
        assert_eq!(set.members, ["AS1", "AS-B"]);
        assert_eq!(set.mbrs_by_ref, ["M1"]);
        drop(r);
        assert_eq!(origins(&s, "T", 1, Some(4)), ["192.0.2.0/24"]);
        assert_eq!(origins(&s, "T", 1, Some(6)), ["2001:db8::/32"]);
        assert_eq!(origins(&s, "T", 1, None).len(), 2);
        assert!(origins(&s, "T", 2, None).is_empty());
        assert_eq!(attr(&s, "T", LookupAttr::MntBy, "m1").len(), 2);
        let st = s.source_state("T").unwrap();
        assert_eq!(st.serial, Some(7));
        assert_eq!(st.counts["route"], 1);
    }
}

#[test]
fn modification_leaves_no_stale_index_entries() {
    for (_d, s) in stores() {
        import(&s, "T", &[R1], 1);
        let e = s.apply("T", vec![up(R1B, 2)], |st| st.serial = Some(2)).unwrap();
        assert_eq!(e[0].prev_text.as_deref(), Some(R1));
        assert!(attr(&s, "T", LookupAttr::MntBy, "M1").is_empty(), "old mnt-by entry removed");
        assert!(attr(&s, "T", LookupAttr::MemberOf, "RS-A").is_empty());
        assert_eq!(attr(&s, "T", LookupAttr::MntBy, "M2").len(), 1);
        let st = s.source_state("T").unwrap();
        assert_eq!((st.serial, st.counts["route"]), (Some(2), 1));
    }
}

#[test]
fn delete_removes_everything_and_missing_is_reported() {
    for (_d, s) in stores() {
        import(&s, "T", &[R1, R6], 1);
        let e = s
            .apply(
                "T",
                vec![del(ObjectClass::Route, "192.0.2.0/24AS1", 2), del(ObjectClass::Route, "198.51.100.0/24AS1", 3)],
                |st| st.serial = Some(3),
            )
            .unwrap();
        assert_eq!(e[0].status, EventStatus::Applied);
        assert_eq!(e[1].status, EventStatus::NotFound);
        assert_eq!(e[0].origin_asn, Some(1), "DEL events carry the deleted object's origin");
        assert_eq!(origins(&s, "T", 1, Some(4)), Vec::<String>::new());
        assert_eq!(s.source_state("T").unwrap().counts["route"], 0);
        let mut hits = 0;
        s.reader().unwrap().ip_exact("T", Prefix::parse("192.0.2.0/24").unwrap().range(), &mut |_, _| { hits += 1; true }).unwrap();
        assert_eq!(hits, 0);
    }
}

#[test]
fn group_sees_its_own_writes() {
    for (_d, s) in stores() {
        import(&s, "T", &[R1], 1);
        let e = s
            .apply("T", vec![del(ObjectClass::Route, "192.0.2.0/24AS1", 2), up(R1B, 3), up(R1, 4), del(ObjectClass::Route, "192.0.2.0/24AS1", 5)], |st| st.serial = Some(5))
            .unwrap();
        assert_eq!(e[1].prev_text.as_deref(), Some(R1), "DEL+ADD correlated");
        assert_eq!(e[2].prev_text.as_deref(), Some(R1B));
        assert_eq!(e[3].status, EventStatus::Applied);
        let st = s.source_state("T").unwrap();
        assert_eq!(st.counts["route"], 0);
        assert!(attr(&s, "T", LookupAttr::MntBy, "M2").is_empty());
        assert!(attr(&s, "T", LookupAttr::MntBy, "M1").is_empty());
    }
}

#[test]
fn prefix_queries_with_nesting_and_ranges() {
    for (_d, s) in stores() {
        import(&s, "T", &[
            "route: 10.0.0.0/8\norigin: AS1\nsource: T\n",
            "route: 10.1.0.0/16\norigin: AS2\nsource: T\n",
            "route: 10.1.0.0/16\norigin: AS3\nsource: T\n",
            "route: 10.1.2.0/24\norigin: AS4\nsource: T\n",
            "route: 11.0.0.0/8\norigin: AS5\nsource: T\n",
            "inetnum: 10.1.0.1 - 10.1.0.200\nsource: T\n",
            "route6: 2001:db8::/32\norigin: AS6\nsource: T\n",
            "route6: 2001:db8:1::/48\norigin: AS6\nsource: T\n",
            "route6: ::/0\norigin: AS7\nsource: T\n",
        ], 1);
        let r = s.reader().unwrap();
        let p = |x: &str| Prefix::parse(x).unwrap().range();
        let less = |q: &str, ex: bool| {
            let mut o = vec![];
            r.ip_less_specific("T", p(q), ex, &mut |_, pk, _| { o.push(pk.to_string()); true }).unwrap();
            o
        };
        let more = |q: &str| {
            let mut o = vec![];
            r.ip_more_specific("T", p(q), &mut |_, pk, _| { o.push(pk.to_string()); true }).unwrap();
            o.sort();
            o
        };
        let exact = |q: &str| {
            let mut o = vec![];
            r.ip_exact("T", p(q), &mut |_, pk| { o.push(pk.to_string()); true }).unwrap();
            o
        };
        assert_eq!(exact("10.1.0.0/16"), ["10.1.0.0/16AS2", "10.1.0.0/16AS3"]);
        assert!(exact("10.1.0.0/17").is_empty());
        assert_eq!(less("10.1.2.3/32", true), ["10.1.2.0/24AS4", "10.1.0.0/16AS2", "10.1.0.0/16AS3", "10.0.0.0/8AS1"]);
        assert_eq!(less("10.1.2.0/24", false), ["10.1.0.0/16AS2", "10.1.0.0/16AS3", "10.0.0.0/8AS1"]);
        assert_eq!(more("10.0.0.0/8"), ["10.1.0.0/16AS2", "10.1.0.0/16AS3", "10.1.0.1 - 10.1.0.200", "10.1.2.0/24AS4"]);
        assert!(more("11.0.0.0/8").is_empty());
        assert_eq!(less("10.1.0.100/32", true)[0], "10.1.0.1 - 10.1.0.200", "non-CIDR range found via its cover");
        assert_eq!(less("10.1.0.0/32", true), ["10.1.0.0/16AS2", "10.1.0.0/16AS3", "10.0.0.0/8AS1"], "address outside the range, inside its cover");
        assert_eq!(less("2001:db8:1:2::/64", true), ["2001:DB8:1::/48AS6", "2001:DB8::/32AS6", "::/0AS7"]);
        assert_eq!(more("2001:db8::/32"), ["2001:DB8:1::/48AS6"]);
        assert_eq!(more("::/0"), ["2001:DB8:1::/48AS6", "2001:DB8::/32AS6"]);
    }
}

#[test]
fn reimport_is_atomic_and_old_snapshot_stays_consistent() {
    for (_d, s) in stores() {
        import(&s, "T", &[R1], 1);
        let before = s.reader().unwrap();
        let mut w = s.begin_import("T", 1).unwrap();
        w.add(R6, &parse_object(R6, None).unwrap()).unwrap();
        // Staged data must be invisible, even after its batches hit the engine.
        assert_eq!(origins(&s, "T", 1, None), ["192.0.2.0/24"]);
        w.finish(|st| st.serial = Some(9)).unwrap();
        assert_eq!(origins(&s, "T", 1, None), ["2001:db8::/32"]);
        assert_eq!(s.source_state("T").unwrap().serial, Some(9));
        // A reader opened before activation still sees the complete old dataset.
        assert!(before.get("T", ObjectClass::Route, "192.0.2.0/24AS1").unwrap().is_some());
        assert!(before.get("T", ObjectClass::Route6, "2001:DB8::/32AS1").unwrap().is_none());
    }
}

#[test]
fn duplicate_in_snapshot_keeps_last_without_stale_indexes() {
    for (_d, s) in stores() {
        import(&s, "T", &[R1, R1B], 1);
        assert!(attr(&s, "T", LookupAttr::MntBy, "M1").is_empty());
        assert_eq!(attr(&s, "T", LookupAttr::MntBy, "M2").len(), 1);
        assert_eq!(s.source_state("T").unwrap().counts["route"], 1);
    }
}

#[test]
fn sources_are_isolated() {
    for (_d, s) in stores() {
        import(&s, "A", &["route: 192.0.2.0/24\norigin: AS1\nsource: A\n"], 1);
        import(&s, "B", &["route: 198.51.100.0/24\norigin: AS1\nsource: B\n"], 5);
        assert_eq!(origins(&s, "A", 1, None), ["192.0.2.0/24"]);
        assert_eq!(origins(&s, "B", 1, None), ["198.51.100.0/24"]);
        import(&s, "A", &[], 2);
        assert!(origins(&s, "A", 1, None).is_empty());
        assert_eq!(origins(&s, "B", 1, None).len(), 1);
    }
}

#[test]
fn crash_during_import_is_invisible_and_cleaned_on_restart() {
    let d = tempfile::tempdir().unwrap();
    let cfg = || rocks::RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 };
    {
        let s = Arc::new(Store::open_rocks(d.path(), cfg()).unwrap());
        import(&s, "T", &[R1], 1);
        s.apply("T", vec![up(R1B, 2)], |st| st.serial = Some(2)).unwrap();
        let mut w = s.begin_import("T", 1).unwrap();
        w.add(R6, &parse_object(R6, None).unwrap()).unwrap();
        s.kv().flush().unwrap();
        drop(w); // the process dies mid-import: nothing is finalised
    }
    let s = Store::open_rocks(d.path(), cfg()).unwrap();
    let st = s.source_state("T").unwrap();
    assert_eq!(st.serial, Some(2), "checkpoint committed with its data");
    assert_eq!(origins(&s, "T", 1, None), ["192.0.2.0/24"]);
    assert_eq!(attr(&s, "T", LookupAttr::MntBy, "M2").len(), 1);
    // The orphan generation is gone from the index tables.
    let mut leftovers = 0;
    let r = s.kv().read().unwrap();
    r.scan(Table::Cls, &[0], &[0xff; 5], &mut |_, _| { leftovers += 1; true }).unwrap();
    assert_eq!(leftovers, 1);
}

#[test]
fn checkpoint_and_data_commit_together_on_failure() {
    let (_d, s) = stores().remove(0);
    import(&s, "T", &[R1], 1);
    // An ADD to a source with no dataset fails as a whole: nothing partially applied.
    assert!(s.apply("NOPE", vec![up(R6, 2)], |st| st.serial = Some(2)).is_err());
    assert_eq!(s.source_state("NOPE").unwrap().serial, None);
}

#[test]
fn epoch_moves_only_for_set_relevant_changes() {
    let (_d, s) = stores().remove(0);
    import(&s, "T", &[R1B], 1);
    let e0 = s.sets_epoch();
    s.apply("T", vec![up(R6, 2)], |_| {}).unwrap();
    assert_eq!(s.sets_epoch(), e0, "plain route change does not invalidate set expansions");
    s.apply("T", vec![up("as-set: AS-X\nmembers: AS1\nsource: T\n", 3)], |_| {}).unwrap();
    assert!(s.sets_epoch() > e0);
    let e1 = s.sets_epoch();
    s.apply("T", vec![up("aut-num: AS1\nmember-of: AS-X\nsource: T\n", 4)], |_| {}).unwrap();
    assert!(s.sets_epoch() > e1);
    let e2 = s.sets_epoch();
    s.apply("T", vec![del(ObjectClass::AutNum, "AS1", 5)], |_| {}).unwrap();
    assert!(s.sets_epoch() > e2, "removing a member-of object also invalidates");
}

#[test]
fn history_retained_filtered_and_trimmed() {
    let (_d, s) = stores().remove(0);
    import(&s, "T", &[], 1);
    let e = s.apply("T", vec![up(R1, 2), TimedOp {
        op: Op::Reject { op: "ADD", text: "garbage".into(), error: "bad".into() }, serial: 3, received_at: Instant::now(),
    }, up("mntner: M\nauth: MD5-PW $1$x\nsource: T\n", 4)], |_| {}).unwrap();
    assert_eq!(e[1].status, EventStatus::Rejected);
    assert!(!e[2].text.as_ref().unwrap().contains("$1$x"), "history never keeps password hashes");
    let mut seen = vec![];
    s.history(None, 100, &mut |ev| { seen.push(ev.serial); true }).unwrap();
    assert_eq!(seen, [4, 3, 2], "newest first");
    let mut seen2 = vec![];
    s.history(Some(e[2].seq), 100, &mut |ev| { seen2.push(ev.serial); true }).unwrap();
    assert_eq!(seen2, [3, 2], "pagination");
    assert!(s.history_event(e[0].seq).unwrap().is_some());
    s.trim_history(3_600_000, u64::MAX).unwrap();
    assert!(s.history_event(e[0].seq).unwrap().is_some(), "young events are kept");
    std::thread::sleep(std::time::Duration::from_millis(5));
    s.trim_history(0, u64::MAX).unwrap();
    assert!(s.history_event(e[0].seq).unwrap().is_none(), "aged out");
    assert!(s.history_event(e[2].seq).unwrap().is_none());
}

#[test]
fn schema_mismatch_refuses_to_open() {
    let d = tempfile::tempdir().unwrap();
    let kv: Arc<dyn Kv> = Arc::new(rocks::Rocks::open(d.path(), rocks::RocksConfig::default()).unwrap());
    let mut b = Batch::default();
    b.put(Table::Meta, KEY_SCHEMA, &999u32.to_be_bytes());
    kv.write(&b, Durability::Sync).unwrap();
    assert!(Store::open(kv).is_err());
}

#[test]
fn origin_prefixes_many_matches_one_at_a_time() {
    for (_d, s) in stores() {
        let mut objs = vec![];
        // Neighbouring ASNs, both families, an ASN in the query with no routes (4), and ASNs with routes that are
        // not queried: AS3 with a few (stepped over) and AS6 with many (sought past).
        for asn in [1u32, 2, 3, 5, 6, 4_200_000_000] {
            objs.push(format!("route: 192.0.{}.0/24\norigin: AS{asn}\nsource: T\n", asn % 250));
            objs.push(format!("route: 198.51.{}.0/24\norigin: AS{asn}\nsource: T\n", asn % 250));
            objs.push(format!("route6: 2001:db8:{:x}::/48\norigin: AS{asn}\nsource: T\n", asn % 0xffff));
        }
        for i in 0..40 {
            objs.push(format!("route: 10.6.{i}.0/24\norigin: AS6\nsource: T\n"));
        }
        let refs: Vec<&str> = objs.iter().map(String::as_str).collect();
        import(&s, "T", &refs, 1);
        let asns = [1u32, 2, 4, 5, 4_200_000_000];
        for v in [None, Some(4), Some(6)] {
            let mut many = vec![];
            s.reader().unwrap().origin_prefixes_many("T", &asns, v, &mut |asn, p| many.push(format!("AS{asn} {p}"))).unwrap();
            let one: Vec<String> = asns.iter().flat_map(|&a| origins(&s, "T", a, v).into_iter().map(move |p| format!("AS{a} {p}"))).collect();
            assert_eq!(many, one, "family {v:?}");
            assert!(!many.is_empty());
        }
        let mut none = vec![];
        s.reader().unwrap().origin_prefixes_many("T", &[], None, &mut |_, p| none.push(p)).unwrap();
        s.reader().unwrap().origin_prefixes_many("MISSING", &asns, None, &mut |_, p| none.push(p)).unwrap();
        assert!(none.is_empty());
    }
}

fn journal(s: &Store, source: &str) -> (Option<(u64, u64)>, Vec<JournalEntry>) {
    let mut out = vec![];
    let r = s.journal(source, |a, b| Some((a, b)), &mut |e| out.push(e)).unwrap();
    (r, out)
}

#[test]
fn journal_keeps_applied_ops_with_upstream_serials() {
    for (_d, s) in stores() {
        import(&s, "T", &[R1], 10);
        import(&s, "U", &[], 1);
        s.set_journaled(["T".to_string()].into()).unwrap();
        s.apply("T", vec![
            up("mntner: M\nauth: MD5-PW $1$x\nsource: T\n", 11),
            TimedOp { op: Op::Filter { op: "ADD", class: ObjectClass::Person, pk: "P".into() }, serial: 12, received_at: Instant::now() },
            del(ObjectClass::AsSet, "AS-NOPE", 13),
            del(ObjectClass::Route, "192.0.2.0/24AS1", 15),
        ], |_| {}).unwrap();
        s.apply("U", vec![up("mntner: N\nsource: U\n", 2)], |_| {}).unwrap();
        let (range, ops) = journal(&s, "T");
        assert_eq!(range, Some((11, 15)));
        let serials: Vec<_> = ops.iter().map(|o| (o.serial, o.op.as_str())).collect();
        assert_eq!(serials, [(11, "ADD"), (15, "DEL")], "filtered and not-found ops are not journaled: gaps, as in IRRd");
        assert!(!ops[0].text.contains("$1$x"), "never serves password hashes");
        assert!(ops[1].text.starts_with("route:"), "a DEL carries the object as it was: {}", ops[1].text);
        assert_eq!(journal(&s, "U").0, None, "only journaled sources");

        let mut part = vec![];
        s.journal("T", |_, _| Some((12, 15)), &mut |e| part.push(e.serial)).unwrap();
        assert_eq!(part, [15]);

        import(&s, "T", &[R1], 40);
        assert_eq!(journal(&s, "T").0, None, "a full import starts the journal afresh");
        s.apply("T", vec![up("mntner: M\nsource: T\n", 41)], |_| {}).unwrap();
        assert_eq!(journal(&s, "T").0, Some((41, 41)));

        s.set_journaled(Default::default()).unwrap();
        assert_eq!(journal(&s, "T").0, None, "a journal that stops is deleted, never resumed with a gap");
    }
}

#[test]
fn journal_trim_keeps_the_newest() {
    let (_d, s) = stores().remove(0);
    import(&s, "T", &[], 1);
    s.set_journaled(["T".to_string()].into()).unwrap();
    s.apply("T", vec![up("mntner: A\nsource: T\n", 2), up("mntner: B\nsource: T\n", 3)], |_| {}).unwrap();
    s.trim_journal(3_600_000).unwrap();
    assert_eq!(journal(&s, "T").0, Some((2, 3)), "young entries stay");
    std::thread::sleep(std::time::Duration::from_millis(5));
    s.trim_journal(0).unwrap();
    assert_eq!(journal(&s, "T").0, Some((3, 3)), "the newest stays so a quiet source still has a range");
}

fn history_count(s: &Store) -> u64 {
    let mut n = 0u64;
    s.history(None, usize::MAX, &mut |_| { n += 1; true }).unwrap();
    n
}

/// `n` more history events of similar size, numbered from `from`.
fn history_events(s: &Arc<Store>, from: u64, n: u64) {
    for chunk in 0..n / 500 {
        let ops = (0..500)
            .map(|i| {
                let n = from + chunk * 500 + i;
                up(&format!("route: 10.{}.{}.0/24\norigin: AS{n}\nmnt-by: M{n}\nsource: T\n", n >> 8, n & 255), 2 + n)
            })
            .collect();
        s.apply("T", ops, |_| {}).unwrap();
    }
}

const ALL: (&[u8], &[u8]) = (&[0u8; 8], &[0xffu8; 8]);

/// RocksDB keeps range-deleted rows in its files until compaction, and can't compact them away while a
/// reader from before the delete is open. A trim that runs again before then must not cut the same
/// excess a second, third, ... time: with and without such a reader.
#[test]
fn history_size_trim_does_not_refire_on_a_stale_size() {
    for hold_reader in [false, true] {
        let (_d, s) = stores().remove(0);
        import(&s, "T", &[], 1);
        const N: u64 = 6000;
        history_events(&s, 0, N);
        // Compacted to the bottom level, as old history is: that is the size a trim has to work with.
        s.kv.reclaim_range(Table::Hist, ALL.0, ALL.1).unwrap();
        assert_eq!(history_count(&s), N);
        let size = s.kv.range_size(Table::Hist, ALL.0, ALL.1).unwrap();
        let max = size / 3 * 2;
        // A long query or export, open across all the trim runs.
        let reader = hold_reader.then(|| s.kv.read().unwrap());
        let mut steps = 0;
        for _ in 0..12 {
            steps += s.trim_history(u64::MAX, max).unwrap();
        }
        let left = history_count(&s);
        assert!(left < N, "over the limit: the oldest events go");
        // A third had to go. Events aren't all the same size on disk, so allow a little more than that.
        assert!(left >= N * 6 / 10, "{left} of {N} events left after {steps} trim steps for a third too much (reader open: {hold_reader})");
        assert_eq!(s.trim_history(u64::MAX, max).unwrap(), 0, "nothing more to trim");
        drop(reader);
        // The cut rows are gone from disk too, once nothing reads them any more.
        s.kv.reclaim_range(Table::Hist, ALL.0, ALL.1).unwrap();
        let after = s.kv.range_size(Table::Hist, ALL.0, ALL.1).unwrap();
        // Within 2%: the cut was sized on files a reader pinned, and the same rows compact to slightly different sizes.
        assert!(after <= max + max / 50, "and the table is back under the limit: {after} of {max}, {left} events left (reader open: {hold_reader})");
        // The newest events are the ones kept.
        let mut newest = 0;
        s.history(None, 1, &mut |ev| { newest = ev.serial; true }).unwrap();
        assert_eq!(newest, 2 + N - 1);
    }
}

/// Rows the age trim has just removed are still in the files. They must not count toward the size and
/// set off a size trim of events that are within both limits.
#[test]
fn history_age_trim_does_not_set_off_a_size_trim() {
    let (_d, s) = stores().remove(0);
    import(&s, "T", &[], 1);
    history_events(&s, 0, 4000);
    std::thread::sleep(std::time::Duration::from_secs(1));
    let young_from = now_ms();
    std::thread::sleep(std::time::Duration::from_secs(1));
    history_events(&s, 4000, 2000);
    s.kv.reclaim_range(Table::Hist, ALL.0, ALL.1).unwrap();
    let size = s.kv.range_size(Table::Hist, ALL.0, ALL.1).unwrap();
    // The young third fits in half of the size; all of it doesn't.
    let reader = s.kv.read().unwrap();
    for _ in 0..3 {
        assert_eq!(s.trim_history(now_ms() - young_from, size / 2).unwrap(), 0, "no size step: what is left is within the limit");
        assert_eq!(history_count(&s), 2000, "the old events aged out, the young ones all stay");
    }
    drop(reader);
}
