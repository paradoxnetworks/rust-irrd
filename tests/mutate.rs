//! Mutation tests for the parsers that read data from the network: valid inputs are damaged at random
//! and fed back in. Whatever the parser answers, it must not panic. The seed is fixed, so a failure
//! repeats; the failing input is printed.
use irrd_query::{Engine, Limits, SourceInfo};
use irrd_storage::{rocks::RocksConfig, Store};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

struct Lcg(u64);
impl Lcg {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((self.0 >> 33) as usize) % n.max(1)
    }
}

/// Text that tends to sit on a parser's edges.
const TOKENS: &[&str] = &[
    "0", "-1", "255", "4294967295", "4294967296", "99999999999999999999", "/0", "/33", "/129", "AS", "AS-", "::", ":", ",", "-", "\"", "null", "[]", "{}",
    "\n", "\n\n", "\r\n", " ", "\t", "+", "#", "%", "\0", "é", "\u{202e}", "%START", "%END", "ADD", "DEL", "!", "LAST", "^", "..", "1.2.3.4", "*",
];

/// One to four random edits: a flipped byte, an inserted token, a removed or repeated range, a cut.
fn mutate(rng: &mut Lcg, seed: &[u8]) -> Vec<u8> {
    let mut b = seed.to_vec();
    for _ in 0..1 + rng.below(4) {
        let at = rng.below(b.len() + 1);
        let end = (at + rng.below(12)).min(b.len());
        match rng.below(5) {
            0 if at < b.len() => b[at] ^= 1 << rng.below(8),
            1 => {
                b.splice(at..end, TOKENS[rng.below(TOKENS.len())].bytes());
            }
            2 => {
                b.drain(at..end);
            }
            3 => {
                let again = b[at..end].to_vec();
                b.splice(at..at, again);
            }
            4 => b.truncate(at),
            _ => b.insert(at, rng.below(256) as u8),
        }
    }
    b
}

/// `rounds` damaged copies of each seed through `f`, naming the input if `f` panics.
fn hammer(seeds: &[&[u8]], rounds: usize, mut f: impl FnMut(&[u8])) {
    let mut rng = Lcg(0x1bd1);
    for seed in seeds {
        f(seed);
        for _ in 0..rounds {
            let input = mutate(&mut rng, seed);
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&input))).is_err() {
                panic!("panicked on {:?}", String::from_utf8_lossy(&input));
            }
        }
    }
}

const OBJECTS: &[&str] = &[
    "route: 192.0.2.0/24\ndescr: x\norigin: AS65000\nmnt-by: MNT-A\nsource: A\n",
    "route6: 2001:db8::/32\norigin: AS65000\nmember-of: RS-A\nsource: A\n",
    "as-set: AS-TEST\nmembers: AS65000, AS65001,\n  AS-SUB\n+ AS1.10\nmbrs-by-ref: ANY\nsource: A\n",
    "route-set: RS-A\nmembers: 192.0.2.0/24^+, 10.0.0.0/8^24-32, RS-B^-\nmp-members: 2001:db8::/32^48\nsource: A\n",
    "mntner: MNT-A\nauth: MD5-PW $1$secrethash\nauth: PGPKEY-ABCDEF01\nmnt-by: MNT-A\nsource: A\n",
    "aut-num: AS65000\nas-name: X\nimport: from AS1 accept ANY\nmember-of: AS-TEST\nsource: A\n",
    "person: Jan van Jan\nnic-hdl: JJ1-TEST\ne-mail: a@example.net\nsource: A # comment\n",
    "inetnum: 192.0.2.0 - 192.0.2.255\nnetname: N\nstatus: ASSIGNED PA\nsource: A\n",
    "inet6num: 2001:db8::/32\nnetname: N\nsource: A\n",
    "key-cert: PGPKEY-ABCDEF01\ncertif: -----BEGIN PGP PUBLIC KEY BLOCK-----\ncertif:\ncertif: mQENBF\nsource: A\n",
];

fn seeds<'a>(texts: &'a [&'a str]) -> Vec<&'a [u8]> {
    texts.iter().map(|t| t.as_bytes()).collect()
}

fn store() -> (tempfile::TempDir, Arc<Store>) {
    let d = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
    let mut w = store.begin_import("A", 4096).unwrap();
    for t in OBJECTS {
        w.add(t, &irrd_rpsl::parse_object(t, None).unwrap()).unwrap();
    }
    w.finish(|st| st.serial = Some(100)).unwrap();
    (d, store)
}

#[test]
fn rpsl_objects_and_dump_paragraphs() {
    hammer(&seeds(OBJECTS), 3000, |b| {
        let text = irrd_rpsl::decode_backslashreplace(b);
        let _ = irrd_rpsl::parse_object(&text, None);
        let _ = irrd_rpsl::parse_object(&text, Some("A"));
    });
    let dump = OBJECTS.join("\n# comment\n\n");
    hammer(&[dump.as_bytes()], 5000, |b| {
        for (max, strip) in [(64, true), (1 << 20, false)] {
            let mut p = irrd_rpsl::Paragraphs::new(b, max, strip);
            while let Ok(Some(text)) = p.next_paragraph() {
                let _ = irrd_rpsl::parse_object(&text, Some("A"));
            }
        }
    });
}

#[test]
fn roa_export_and_slurm() {
    let export: &[u8] = br#"{"metadata": {"buildtime": "2026-01-01T00:00:00Z", "generated": 1767225600},
        "roas": [
            {"asn": "AS65000", "prefix": "192.0.2.0/24", "maxLength": 25, "ta": "x", "expires": 1767229200},
            {"asn": 0, "prefix": "198.51.100.0/24", "maxLength": 32, "ta": "x"},
            {"asn": 65001, "prefix": "2001:db8::/32", "maxLength": "48", "ta": "x"}],
        "aspas": [{"customer_asid": 65000, "expires": 1767229200, "providers": [65001, 65002]},
            {"customer_asid": 65003, "providers": [0, 65001]}, {"customer_asid": 65004, "providers": []}]}"#;
    let slurm: &[u8] = br#"{"slurmVersion": 1,
        "validationOutputFilters": {"prefixFilters": [{"asn": 1}, {"prefix": "198.51.100.0/24"}, {"asn": 3, "prefix": "203.0.113.0/24"}]},
        "locallyAddedAssertions": {"prefixAssertions": [{"asn": 1, "prefix": "192.0.2.0/24"}, {"asn": 5, "prefix": "2001:db8::/32", "maxPrefixLength": 48}]}}"#;
    assert!(irrd_core::rpki::load_export(export, Some(slurm), 1767225700).is_ok());
    hammer(&[export], 5000, |b| {
        let _ = irrd_core::rpki::load_export(b, Some(slurm), 1767225700);
    });
    hammer(&[slurm], 5000, |b| {
        let _ = irrd_core::rpki::load_export(export, Some(b), 1767225700);
    });
    // Damaged bytes rarely stay JSON, so the checks behind the parser get damaged values instead.
    let mut rng = Lcg(0x70a);
    let (export_v, slurm_v): (Value, Value) = (serde_json::from_slice(export).unwrap(), serde_json::from_slice(slurm).unwrap());
    let mut accepted = 0;
    for _ in 0..20000 {
        let (mut e, mut s) = (export_v.clone(), slurm_v.clone());
        for _ in 0..1 + rng.below(3) {
            let doc = if rng.below(3) == 0 { &mut s } else { &mut e };
            let n = leaves(doc);
            *leaf(doc, &mut rng.below(n)).unwrap() = odd_value(&mut rng);
        }
        let (e, s) = (e.to_string(), s.to_string());
        match std::panic::catch_unwind(|| irrd_core::rpki::load_export(e.as_bytes(), Some(s.as_bytes()), 1767225700)) {
            Ok(r) => accepted += r.is_ok() as usize,
            Err(_) => panic!("panicked on {e} with SLURM {s}"),
        }
    }
    assert!(accepted > 1000, "only {accepted} damaged exports loaded: the values no longer reach the checks");
}

fn leaves(v: &Value) -> usize {
    match v {
        Value::Array(a) => a.iter().map(leaves).sum(),
        Value::Object(o) => o.values().map(leaves).sum(),
        _ => 1,
    }
}

/// The `n`th scalar, counting down through `n`.
fn leaf<'a>(v: &'a mut Value, n: &mut usize) -> Option<&'a mut Value> {
    match v {
        Value::Array(a) => a.iter_mut().find_map(|x| leaf(x, n)),
        Value::Object(o) => o.values_mut().find_map(|x| leaf(x, n)),
        _ if *n == 0 => Some(v),
        _ => {
            *n -= 1;
            None
        }
    }
}

fn odd_value(rng: &mut Lcg) -> Value {
    const ODD: &[&str] = &[
        "", "AS", "AS0", "AS4294967295", "AS4294967296", "as65000", "AS1.10", "-1", "65000", "0.0.0.0/0", "::/0", "192.0.2.0/33", "192.0.2.1/24", "2001:db8::/129",
        "2001:db8::1/32", "192.0.2.0", "192.0.2.0/", "/24", "192.0.2.0/24/24", "::ffff:192.0.2.0/120", "1970-01-01T00:00:00Z", "9999-99-99T99:99:99Z", "x",
    ];
    match rng.below(6) {
        0 => json!(ODD[rng.below(ODD.len())]),
        1 => json!([0u64, 1, 24, 32, 33, 128, 129, 255, 256, 65535, 4294967295, 4294967296, u64::MAX][rng.below(13)]),
        2 => json!([-1i64, i64::MIN, -4294967296][rng.below(3)]),
        3 => json!(1767225600.5),
        4 => Value::Null,
        _ => json!([ODD[rng.below(ODD.len())], rng.below(70000)]),
    }
}

#[test]
fn whois_queries() {
    let (_d, store) = store();
    let info = SourceInfo { name: "A".into(), nrtm_configured: true, ..Default::default() };
    let engine = Arc::new(Engine::new(store, vec![info], Limits::default(), 8));
    let queries = [
        "!!", "!v", "!t30", "!nclient", "!sA", "!s-lc", "!jA", "!j-*", "!fno-rpki-filter", "!fno-scope-filter", "!gAS65000", "!6AS65000", "!iAS-TEST,1",
        "!iRS-A", "!a4AS-TEST", "!a6AS-TEST", "!aAS-TEST", "!r192.0.2.0/24", "!r192.0.2.0/25,l", "!r192.0.0.0/16,M", "!r2001:db8::/32,o", "!maut-num,AS65000",
        "!mroute,192.0.2.0/24AS65000", "!oMNT-A", "!AA", "-g A:3:1-LAST", "-q sources", "-q version", "-t route", "-v as-set", "-i origin AS65000",
        "-i mnt-by,member-of MNT-A", "-T route,route6 -s A 192.0.2.0/24", "-x 192.0.2.0/24", "-l 192.0.2.0/25", "-L 192.0.2.128/25", "-M 192.0.0.0/16",
        "-K -r -a AS65000", "-V agent -B Jan", "192.0.2.1", "AS65000", "AS-TEST", "JJ1-TEST",
    ];
    hammer(&seeds(&queries), 300, |b| {
        let mut s = irrd_whois::Session::new(engine.clone(), 30);
        s.client = Some(std::net::Ipv4Addr::LOCALHOST.into());
        let q = String::from_utf8_lossy(b);
        // A session reads one line at a time.
        for line in q.lines() {
            s.handle(line);
        }
    });
}

#[test]
fn nrtm3_streams() {
    let (_d, store) = store();
    let cfg = irrd_nrtm::v3::V3Config {
        source: "A",
        host: "",
        port: 0,
        fallback: None,
        agent: None,
        timeout: Duration::from_secs(1),
        class_filter: None,
        group_size: 2,
        max_object_bytes: 1 << 16,
        reload_on_gap: false,
        stop: None,
    };
    let stream = "% Comment\n\n%START Version: 3 A 101-104\n\nADD 101\n\nas-set: AS-A\nmembers: AS1\nsource: A\n\nDEL 102\n\nroute: 192.0.2.0/24\norigin: AS65000\nsource: A\n\nADD 103\n\naut-num: AS1\nsource: A\n\nDEL 104\n\naut-num: AS1\n\n%END A\n";
    hammer(&[stream.as_bytes()], 3000, |b| {
        // Whatever an earlier stream applied, this one continues from the stored serial.
        let local = store.source_state("A").unwrap().serial.unwrap_or(0);
        let _ = irrd_nrtm::v3::apply_stream(&store, &cfg, b, local, &mut |_| {});
    });
}
