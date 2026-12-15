//! JSON output (`output::json`) against rpki-client 9.7 on the RIPE fixture, and through the daemon's loader.

mod common;

use common::*;
use irrd_core::Prefix;
use irrd_rpki::validate::{validate_cache, Output, TrustAnchor};
use irrd_rpki::{aspa, cert, mft, output, roa, Config, Run};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Metadata that depends on the machine and the moment, not on validation.
const ENV_DEPENDENT: [&str; 5] = ["buildmachine", "buildtime", "elapsedtime", "usertime", "systemtime"];

fn run() -> Output {
    let ta = TrustAnchor::load(&data_dir().join("tals/ripe.tal")).expect("tests/data/tals/ripe.tal");
    validate_cache(fixture_cache(), &[ta], fixture_now(), &AtomicBool::new(false)).expect("validation run")
}

/// The raw text of the top-level array `"key": [` ... `]`: rpki-client indents with one tab, and the array
/// closes at the first line that is exactly `\t]`.
fn raw_array<'a>(json: &'a str, key: &str) -> &'a str {
    let start = json.find(&format!("\n\t\"{key}\": [")).unwrap_or_else(|| panic!("no {key} array")) + 1;
    let end = json[start..].find("\n\t]").unwrap_or_else(|| panic!("{key} not closed")) + start + 3;
    &json[start..end]
}

#[test]
fn oracle_reduced_fixture_identical() {
    let out = run();
    let ours = String::from_utf8(output::json(&out, fixture_now())).expect("utf8");
    let Some(theirs) = rpki_client_json(fixture_cache(), &data_dir().join("tals/ripe.tal"), fixture_now()) else {
        return;
    };
    let theirs = String::from_utf8(theirs).expect("utf8");
    assert_identical(&ours, &theirs);
}

/// The comparison of Task 8: `ours` and `theirs` (rpki-client's) JSON agree. The `roas`, `bgpsec_keys` and
/// `aspas` arrays are compared byte for byte from the raw text, `nonfunc_cas` as a set of lines, and the
/// metadata by key order and by every counter both define.
fn assert_identical(ours: &str, theirs: &str) {
    // The arrays, byte for byte from the raw text.
    // On a full-size cache a failed `assert_eq!` would print two copies of a 100 MB array; the arrays are
    // all compared first and their differences summarised, then the test fails.
    let mut differ = Vec::new();
    for key in ["roas", "bgpsec_keys", "aspas"] {
        let (o, t) = (raw_array(ours, key), raw_array(theirs, key));
        if o != t {
            report_line_diff(key, o, t);
            differ.push(key);
        }
    }
    // `nonfunc_cas` is ordered by rpki-client's `certid`, the order certificates were processed in, which
    // depends on its worker timing; the lines (one object each) must be the same set.
    let lines = |j: &str, key: &str| {
        let mut l: Vec<String> = raw_array(j, key).lines().map(|l| l.trim_end_matches(',').to_string()).collect();
        l.sort();
        l
    };
    if lines(ours, "nonfunc_cas") != lines(theirs, "nonfunc_cas") {
        report_line_diff("nonfunc_cas", raw_array(ours, "nonfunc_cas"), raw_array(theirs, "nonfunc_cas"));
        differ.push("nonfunc_cas");
    }
    assert!(differ.is_empty(), "arrays differ from rpki-client: {differ:?}");
    // The metadata object: same keys in the same order; the counters we both define are equal.
    assert_eq!(raw_array_free_head(ours), raw_array_free_head(theirs), "metadata key order");
    let o: serde_json::Value = serde_json::from_str(ours).expect("our JSON parses");
    let t: serde_json::Value = serde_json::from_str(theirs).expect("oracle JSON parses");
    assert_eq!(
        o.as_object().unwrap().keys().collect::<Vec<_>>(),
        t.as_object().unwrap().keys().collect::<Vec<_>>(),
        "top-level key order"
    );
    for (k, v) in t["metadata"].as_object().unwrap() {
        // The cachedir_* counters describe the cache-directory sweep, which this crate does not do.
        if ENV_DEPENDENT.contains(&k.as_str()) || k.starts_with("cachedir_") || k.starts_with("ccr_") {
            continue;
        }
        if k == "talfiles" {
            // The path as given on the command line: the oracle ran on a copy of the TAL.
            let base = |v: &serde_json::Value| -> Vec<String> {
                v.as_array().unwrap().iter().map(|p| p.as_str().unwrap().rsplit('/').next().unwrap().to_string()).collect()
            };
            assert_eq!(base(&o["metadata"][k]), base(v), "talfiles");
            continue;
        }
        assert_eq!(o["metadata"].get(k), Some(v), "metadata {k}");
    }
}

/// Print how the raw array texts `ours` and `theirs` differ: the lines only one side has (as multisets, at
/// most 50 of each shown), or, when both have the same lines, the first line where the order differs.
fn report_line_diff(key: &str, ours: &str, theirs: &str) {
    fn sorted(s: &str) -> Vec<&str> {
        let mut l: Vec<&str> = s.lines().map(|l| l.trim_end_matches(',')).collect();
        l.sort_unstable();
        l
    }
    let (o, t) = (sorted(ours), sorted(theirs));
    let (mut i, mut j) = (0, 0);
    let (mut only_o, mut only_t) = (Vec::new(), Vec::new());
    while i < o.len() || j < t.len() {
        if j == t.len() || (i < o.len() && o[i] < t[j]) {
            only_o.push(o[i]);
            i += 1;
        } else if i == o.len() || t[j] < o[i] {
            only_t.push(t[j]);
            j += 1;
        } else {
            i += 1;
            j += 1;
        }
    }
    eprintln!(
        "{key}: {} lines ours, {} theirs; {} only ours, {} only theirs",
        o.len(),
        t.len(),
        only_o.len(),
        only_t.len()
    );
    for l in only_o.iter().take(50) {
        eprintln!("  ours only:   {l}");
    }
    for l in only_t.iter().take(50) {
        eprintln!("  theirs only: {l}");
    }
    if only_o.is_empty() && only_t.is_empty() {
        let at = ours.lines().zip(theirs.lines()).position(|(a, b)| a != b);
        eprintln!("  same lines, different order or separators; first difference at line {at:?}");
        if let Some(n) = at {
            eprintln!("  ours:   {}", ours.lines().nth(n).unwrap_or_default());
            eprintln!("  theirs: {}", theirs.lines().nth(n).unwrap_or_default());
        }
    }
}

/// The metadata object's key names in order (the lines of the form `\t\t"name": `), to compare layout.
fn raw_array_free_head(json: &str) -> Vec<&str> {
    let head = &json[..json.find("\n\t\"roas\": [").expect("roas")];
    head.lines()
        .filter_map(|l| l.strip_prefix("\t\t\""))
        .filter_map(|l| l.split_once("\": ").map(|x| x.0))
        // rpki-client's CCR hashes are not produced by this crate (see `output::json`).
        .filter(|k| !k.starts_with("ccr_"))
        .collect()
}

#[test]
fn json_roundtrips_through_load_export() {
    let out = run();
    let json = output::json(&out, fixture_now());
    let export = irrd_core::rpki::load_export(&json, None, fixture_now()).expect("load_export");
    assert_eq!(export.roas.len(), out.vrps.len());
    assert_eq!(export.aspas.len(), out.aspas.len());
}

// ---- Full-size and live comparisons (dev host only) ----
//
// Both tests are ignored: they fetch the whole public RPKI (five TALs, minutes, a few GB of cache). Run them
// with `cargo test --release -p irrd-rpki --test oracle -- --ignored --test-threads 1 --nocapture`; set
// `IRRD_RPKI_ORACLE_DIR` to the directory for their caches (default `/var/tmp/irrd-rpki-oracle-full`). It must
// be traversable by rpki-client's unprivileged user. The full-size test leaves our cache there, so the live
// test then measures a warm run; rpki-client's live cache is kept there too.

/// Serialises the two full-size tests: they share our cache, and a run holds the cache's lock.
static FULL: Mutex<()> = Mutex::new(());

fn full_dir() -> PathBuf {
    std::env::var_os("IRRD_RPKI_ORACLE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/tmp/irrd-rpki-oracle-full"))
}

/// The full-size cache persists between these tests and may predate the cache marker: mark it, as an
/// operator would for a cache of their own (ruling R24).
fn mark_cache(cache: &Path) {
    std::fs::create_dir_all(cache).expect("mkdir cache");
    let marker = cache.join(irrd_rpki::fetch::CACHE_MARKER);
    if !marker.exists() {
        std::fs::write(marker, b"").expect("cache marker");
    }
}

/// The production TALs and their `.constraints` (`config/tals`), the ones rpki-client 9.7 ships.
fn tal_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/tals")
}

fn tal_files() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(tal_dir())
        .expect("config/tals")
        .map(|e| e.expect("tal entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "tal"))
        .collect();
    v.sort();
    v
}

fn trust_anchors() -> Vec<TrustAnchor> {
    tal_files().iter().map(|t| TrustAnchor::load(t).expect("TAL")).collect()
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs() as i64
}

/// Whether rpki-client is installed; says loudly that the test is skipped when it is not.
fn have_rpki_client() -> bool {
    match Command::new("rpki-client").arg("-V").stdout(Stdio::null()).stderr(Stdio::null()).status() {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("\n*** SKIP: rpki-client not found in PATH; the comparison with rpki-client 9.7 did NOT run ***\n");
            false
        }
        Err(e) => panic!("running rpki-client: {e}"),
    }
}

/// Send this process's log (the runs' fetch failures, rejections) to `<dir>/<name>.log`, once.
fn log_to(dir: &Path, name: &str) {
    let f = std::fs::File::create(dir.join(format!("{name}.log"))).expect("log file");
    let _ = tracing_subscriber::fmt()
        .with_writer(Mutex::new(f))
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .try_init();
}

fn sh(cmd: &mut Command) {
    let st = cmd.status().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(st.success(), "{cmd:?}: {st}");
}

/// Make `p` world-writable (rpki-client drops privileges to `_rpki-client`).
fn open_up(p: &Path) {
    sh(Command::new("chmod").arg("a+rwx").arg(p));
}

/// The TALs and their constraints copied to `<dir>/tals`, where rpki-client's user can read them; the `.tal`
/// paths in name order.
fn tal_copies(dir: &Path) -> Vec<PathBuf> {
    let d = dir.join("tals");
    std::fs::create_dir_all(&d).expect("mkdir tals");
    let out = tal_files()
        .iter()
        .map(|t| {
            let dst = d.join(t.file_name().expect("name"));
            std::fs::copy(t, &dst).expect("copy tal");
            let c = t.with_extension("constraints");
            if c.exists() {
                std::fs::copy(&c, dst.with_extension("constraints")).expect("copy constraints");
            }
            dst
        })
        .collect();
    sh(Command::new("chmod").arg("-R").arg("a+rX").arg(&d));
    out
}

/// This process's peak and current resident memory (`VmHWM`, `VmRSS`).
fn memory() -> String {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let get = |k: &str| {
        s.lines().find_map(|l| l.strip_prefix(k)).map(|v| v.trim().to_string()).unwrap_or_else(|| "?".into())
    };
    format!("peak RSS {}, RSS {}", get("VmHWM:"), get("VmRSS:"))
}

fn report_run(label: &str, r: &Run) {
    let s = &r.output_stats;
    eprintln!(
        "{label}: {:.1} s; VRPs {} (unique {}), VAPs {} (unique {}), BGPsec keys {}, ROAs {} (failed {}, invalid {}), \
         certificates {} (invalid {}), manifests {} (failed {}), repositories {}; cache {} bytes; {}",
        r.elapsed.as_secs_f64(),
        s.vrps,
        s.unique_vrps,
        s.vaps,
        s.unique_vaps,
        s.bgpsec_pubkeys,
        s.roas,
        s.failed_roas,
        s.invalid_roas,
        s.certificates,
        s.invalid_certificates,
        s.manifests,
        s.failed_manifests,
        s.repositories,
        r.cache_bytes,
        memory()
    );
    eprintln!("{label}: fetch {:?}", r.fetch);
    eprintln!("{label}: commit {:?}", r.cachedir);
    eprintln!("{label}: failed TAs {:?}, skipped {:?}", s.failed_tas, s.skipped);
    for (kind, reasons) in &s.rejected {
        for (reason, n) in reasons {
            eprintln!("{label}: rejected {kind:5} {n:7}  {reason}");
        }
    }
}

/// rpki-client `-n -j -P <now>` on a hard-linked copy of `cache` (it removes files from the cache it is given;
/// a copy keeps ours intact without doubling the disk use). Its stderr is kept in `<dir>/rpki-client-noop.stderr`.
fn rpki_client_noop(cache: &Path, dir: &Path, now: i64) -> String {
    let scratch = dir.join("rpki-client-noop");
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("mkdir scratch");
    let (copy, out) = (scratch.join("cache"), scratch.join("out"));
    sh(Command::new("cp").arg("-al").arg(cache).arg(&copy));
    // The copy's directories are its own; its files are ours (hard links) and only gain read permission.
    sh(Command::new("chmod").arg("-R").arg("a+rX").arg(&copy));
    sh(Command::new("find").arg(&copy).args(["-type", "d", "-exec", "chmod", "a+rwx", "{}", "+"]));
    std::fs::create_dir(&out).expect("mkdir out");
    open_up(&scratch);
    open_up(&out);
    let mut cmd = Command::new("rpki-client");
    cmd.arg("-n").arg("-j").arg("-P").arg(now.to_string()).arg("-d").arg(&copy);
    for t in tal_copies(&scratch) {
        cmd.arg("-t").arg(t);
    }
    cmd.arg(&out);
    let t = Instant::now();
    let r = cmd.output().expect("running rpki-client");
    std::fs::write(dir.join("rpki-client-noop.stderr"), &r.stderr).expect("write stderr");
    assert!(r.status.success(), "rpki-client -n failed ({}), see rpki-client-noop.stderr", r.status);
    eprintln!("rpki-client -n: {:.1} s", t.elapsed().as_secs_f64());
    let json = String::from_utf8(std::fs::read(out.join("json")).expect("rpki-client wrote no json")).expect("utf8");
    std::fs::remove_dir_all(&scratch).expect("remove scratch");
    json
}

/// Our `run()` builds a full-size cache from the live RPKI; then `validate_cache` and rpki-client `-n -P <now>`
/// evaluate that same tree at the same time, and the outputs must be identical as in
/// `oracle_reduced_fixture_identical`.
#[test]
#[ignore = "dev host: fetches the whole RPKI and runs rpki-client; see the comment above"]
fn oracle_full_cache_identical() {
    let _serial = FULL.lock().unwrap_or_else(|e| e.into_inner());
    if !have_rpki_client() {
        return;
    }
    let dir = full_dir();
    std::fs::create_dir_all(&dir).expect("mkdir oracle dir");
    log_to(&dir, "full");
    let cache = dir.join("irrd-cache");
    mark_cache(&cache);
    let now = unix_now();
    let r = irrd_rpki::run(&Config::new(tal_dir(), &cache), now, &AtomicBool::new(false)).expect("our run");
    report_run("run", &r);

    let t = Instant::now();
    let out = validate_cache(&cache, &trust_anchors(), now, &AtomicBool::new(false)).expect("validate_cache");
    eprintln!("validate_cache: {:.1} s, {}", t.elapsed().as_secs_f64(), memory());
    for (kind, reasons) in &out.stats.rejected {
        for (reason, n) in reasons {
            eprintln!("validate_cache: rejected {kind:5} {n:7}  {reason}");
        }
    }
    let ours = String::from_utf8(output::json(&out, now)).expect("utf8");
    // What the run published and what the committed tree validates to: reported, not asserted (the
    // comparison with rpki-client is on the committed tree).
    let published = String::from_utf8(r.json.clone()).expect("utf8");
    for key in ["roas", "bgpsec_keys", "aspas"] {
        if raw_array(&published, key) != raw_array(&ours, key) {
            eprintln!("note: the run's own {key} differ from validate_cache on the committed tree:");
            report_line_diff(key, raw_array(&published, key), raw_array(&ours, key));
        }
    }

    let theirs = rpki_client_noop(&cache, &dir, now);
    std::fs::write(dir.join("full-ours.json"), &ours).expect("write ours");
    std::fs::write(dir.join("full-theirs.json"), &theirs).expect("write theirs");
    eprintln!("full-size: {} VRPs, {} ASPAs, {} BGPsec keys (ours)", out.vrps.len(), out.aspas.len(), out.brks.len());
    assert_identical(&ours, &theirs);
}

/// A VRP or an ASPA as both JSON outputs list it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Payload {
    Vrp { prefix: Prefix, max_len: u8, asn: u32, ta: String, expires: i64 },
    Aspa { customer: u32, providers: Vec<u32>, expires: i64 },
}

impl std::fmt::Display for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Payload::Vrp { prefix, max_len, asn, ta, expires } => {
                write!(f, "VRP AS{asn} {prefix}-{max_len} ta {ta} expires {expires}")
            }
            Payload::Aspa { customer, providers, expires } => {
                write!(f, "ASPA AS{customer} providers {providers:?} expires {expires}")
            }
        }
    }
}

fn payloads(json: &[u8]) -> BTreeSet<Payload> {
    let v: serde_json::Value = serde_json::from_slice(json).expect("JSON");
    let int = |x: &serde_json::Value| x.as_i64().expect("integer");
    let mut out = BTreeSet::new();
    for r in v["roas"].as_array().expect("roas") {
        out.insert(Payload::Vrp {
            prefix: Prefix::parse(r["prefix"].as_str().expect("prefix")).expect("prefix parses"),
            max_len: int(&r["maxLength"]) as u8,
            asn: int(&r["asn"]) as u32,
            ta: r["ta"].as_str().expect("ta").to_string(),
            expires: int(&r["expires"]),
        });
    }
    for a in v["aspas"].as_array().expect("aspas") {
        out.insert(Payload::Aspa {
            customer: int(&a["customer_asid"]) as u32,
            providers: a["providers"].as_array().expect("providers").iter().map(|p| int(p) as u32).collect(),
            expires: int(&a["expires"]),
        });
    }
    out
}

/// Where VRPs and ASPA customers are published in a cache's valid tree: the `.roa` and `.asa` files that
/// parse, by (prefix, maxLength, AS) and by customer AS.
#[derive(Default)]
struct Index {
    roas: HashMap<(Prefix, u8, u32), Vec<String>>,
    aspas: HashMap<u32, Vec<String>>,
}

fn signed_files(cache: &Path) -> Vec<String> {
    fn walk(root: &Path, rel: &str, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(root.join(rel)) else { return };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            // The fresh trees (`.rrdp`, `.rsync`, `.ta`) are not the valid tree.
            if rel.is_empty() && name.starts_with('.') {
                continue;
            }
            let r = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                walk(root, &r, out);
            } else if ft.is_file() && (name.ends_with(".roa") || name.ends_with(".asa")) {
                out.push(r);
            }
        }
    }
    let mut out = Vec::new();
    walk(cache, "", &mut out);
    out
}

fn index(cache: &Path) -> Index {
    let files = signed_files(cache);
    let chunk = files.len().div_ceil(16).max(1);
    let parts: Vec<Index> = std::thread::scope(|s| {
        let hs: Vec<_> = files
            .chunks(chunk)
            .map(|c| {
                s.spawn(move || {
                    let mut ix = Index::default();
                    for f in c {
                        let Ok(der) = std::fs::read(cache.join(f)) else { continue };
                        if f.ends_with(".roa") {
                            if let Ok(r) = roa::parse(&der) {
                                for (p, m) in r.ips {
                                    ix.roas.entry((p, m, r.asid)).or_default().push(f.clone());
                                }
                            }
                        } else if let Ok(a) = aspa::parse(&der) {
                            ix.aspas.entry(a.customer).or_default().push(f.clone());
                        }
                    }
                    ix
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().expect("index thread")).collect()
    });
    let mut ix = Index::default();
    for p in parts {
        for (k, v) in p.roas {
            ix.roas.entry(k).or_default().extend(v);
        }
        for (k, v) in p.aspas {
            ix.aspas.entry(k).or_default().extend(v);
        }
    }
    ix
}

/// A certificate named by an rsync URI, from whichever cache has it: at its host path, or, for a trust
/// anchor, under `ta/<tal>/`.
fn find_cert(caches: [&Path; 2], uri: &str) -> Option<cert::Cert> {
    let rel = uri.strip_prefix("rsync://")?;
    let base = rel.rsplit('/').next()?;
    for c in caches {
        let mut cands = vec![c.join(rel)];
        if let Ok(rd) = std::fs::read_dir(c.join("ta")) {
            cands.extend(rd.flatten().map(|e| e.path().join(base)));
        }
        for p in cands {
            if let Ok(der) = std::fs::read(&p) {
                if let Ok(x) = cert::parse(&der) {
                    return Some(x);
                }
            }
        }
    }
    None
}

/// The manifests (cache-relative) on the way from a signed object up to its trust anchor: its own
/// publication point's first, then each issuing CA's.
fn manifest_chain(caches: [&Path; 2], file: &str) -> Vec<String> {
    let ee = caches.iter().find_map(|c| {
        let der = std::fs::read(c.join(file)).ok()?;
        if file.ends_with(".roa") {
            roa::parse(&der).ok().map(|r| r.ee)
        } else {
            aspa::parse(&der).ok().map(|a| a.ee)
        }
    });
    let mut out = Vec::new();
    let mut aia = ee.and_then(|e| e.aia_uri);
    while let Some(uri) = aia.take() {
        if out.len() > 32 {
            break;
        }
        let Some(c) = find_cert(caches, &uri) else { break };
        if let Some(m) = c.mft_uri.as_deref().and_then(|m| m.strip_prefix("rsync://")) {
            out.push(m.to_string());
        }
        aia = c.aia_uri;
    }
    out
}

/// A manifest's number in hex, or what is wrong with it.
fn mft_number(cache: &Path, rel: &str) -> String {
    match std::fs::read(cache.join(rel)) {
        Err(_) => "absent".into(),
        Ok(der) => match mft::parse(&der) {
            Ok(m) => format!("#{}", m.number.iter().map(|b| format!("{b:02X}")).collect::<String>()),
            Err(r) => format!("unparsable ({r})"),
        },
    }
}

/// Explain one payload that only one side has: the files that publish it in either cache and, for each, the
/// manifest numbers along its chain in both caches. Explained when some manifest on a chain differs between
/// the two runs (a repository change, or one run serving a repository from its cache).
fn explain(p: &Payload, caches: [&Path; 2], ix: [&Index; 2]) -> (bool, String) {
    let mut files: Vec<String> = Vec::new();
    for i in ix {
        let f = match p {
            Payload::Vrp { prefix, max_len, asn, .. } => i.roas.get(&(*prefix, *max_len, *asn)),
            Payload::Aspa { customer, .. } => i.aspas.get(customer),
        };
        files.extend(f.into_iter().flatten().cloned());
    }
    files.sort();
    files.dedup();
    if files.is_empty() {
        return (false, "    published in neither cache\n".into());
    }
    let mut explained = false;
    let mut s = String::new();
    for f in &files {
        let read = |c: &Path| std::fs::read(c.join(f)).ok();
        let file_state = match (read(caches[0]), read(caches[1])) {
            (Some(x), Some(y)) if x == y => "same in both",
            (Some(_), Some(_)) => "CHANGED",
            (Some(_), None) => "only in ours",
            (None, Some(_)) => "only in theirs",
            (None, None) => "in neither (index raced a change)",
        };
        s += &format!("    source rsync://{f} ({file_state})\n");
        for m in manifest_chain(caches, f) {
            let (x, y) = (mft_number(caches[0], &m), mft_number(caches[1], &m));
            let changed = x != y;
            explained |= changed;
            s += &format!(
                "      manifest rsync://{m}: ours {x}, theirs {y}{}\n",
                if changed { "  <- changed between the runs" } else { "" }
            );
        }
    }
    (explained, s)
}

/// rpki-client (a live sync into its own cache) and our `run()` start together against the live RPKI; the VRP
/// and ASPA set differences are printed with their sources, and the test fails only on a difference that no
/// manifest change between the two runs explains.
#[test]
#[ignore = "dev host: fetches the whole RPKI twice (us and rpki-client); see the comment above"]
fn live_diff_report() {
    let _serial = FULL.lock().unwrap_or_else(|e| e.into_inner());
    if !have_rpki_client() {
        return;
    }
    let dir = full_dir();
    let live = dir.join("rpki-client-live");
    let (rc_cache, rc_out) = (live.join("cache"), live.join("out"));
    for d in [&live, &rc_cache, &rc_out] {
        std::fs::create_dir_all(d).expect("mkdir");
        open_up(d);
    }
    log_to(&dir, "live");
    let _ = std::fs::remove_file(rc_out.join("json"));
    let mut cmd = Command::new("rpki-client");
    cmd.arg("-j").arg("-d").arg(&rc_cache);
    for t in tal_copies(&live) {
        cmd.arg("-t").arg(t);
    }
    cmd.arg(&rc_out).stdout(Stdio::null()).stderr(std::fs::File::create(live.join("stderr")).expect("stderr file"));

    let start = Instant::now();
    let mut child = cmd.spawn().expect("running rpki-client");
    let theirs_started = start.elapsed();
    let waiter = std::thread::spawn(move || (child.wait(), start.elapsed()));
    let ours_started = start.elapsed();
    let cache = dir.join("irrd-cache");
    mark_cache(&cache);
    let r = irrd_rpki::run(&Config::new(tal_dir(), &cache), unix_now(), &AtomicBool::new(false));
    let ours_done = start.elapsed();
    let (st, theirs_done) = waiter.join().expect("waiter");
    let st = st.expect("waiting for rpki-client");
    eprintln!(
        "live: rpki-client started at {:.1} s, done at {:.1} s ({st}); ours started at {:.1} s, done at {:.1} s",
        theirs_started.as_secs_f64(),
        theirs_done.as_secs_f64(),
        ours_started.as_secs_f64(),
        ours_done.as_secs_f64()
    );
    assert!(ours_started.abs_diff(theirs_started).as_secs() < 60, "the runs did not start within a minute");
    let r = r.expect("our run");
    report_run("live run", &r);
    assert!(st.success(), "rpki-client failed ({st}), see {}", live.join("stderr").display());
    let theirs_json = std::fs::read(rc_out.join("json")).expect("rpki-client wrote no json");
    std::fs::write(dir.join("live-ours.json"), &r.json).expect("write ours");

    let (ours, theirs) = (payloads(&r.json), payloads(&theirs_json));
    let count = |s: &BTreeSet<Payload>| {
        let v = s.iter().filter(|p| matches!(p, Payload::Vrp { .. })).count();
        (v, s.len() - v)
    };
    eprintln!("live: ours {:?} (VRPs, ASPAs), theirs {:?}", count(&ours), count(&theirs));
    let only_ours: Vec<&Payload> = ours.difference(&theirs).collect();
    let only_theirs: Vec<&Payload> = theirs.difference(&ours).collect();
    eprintln!("live: {} only in ours, {} only in rpki-client's", only_ours.len(), only_theirs.len());
    if only_ours.is_empty() && only_theirs.is_empty() {
        return;
    }
    let t = Instant::now();
    let caches = [cache.as_path(), rc_cache.as_path()];
    let (ix_o, ix_t) = std::thread::scope(|s| {
        let a = s.spawn(|| index(caches[0]));
        let b = s.spawn(|| index(caches[1]));
        (a.join().expect("index"), b.join().expect("index"))
    });
    eprintln!("live: indexed both caches in {:.1} s", t.elapsed().as_secs_f64());
    let mut unexplained = 0;
    for (side, list) in [("ours only", &only_ours), ("rpki-client only", &only_theirs)] {
        for p in list.iter() {
            let (ok, why) = explain(p, caches, [&ix_o, &ix_t]);
            unexplained += usize::from(!ok);
            eprint!("{side}: {p}{}\n{why}", if ok { "" } else { "  ** UNEXPLAINED **" });
        }
    }
    assert_eq!(unexplained, 0, "differences not explained by a manifest change between the runs");
}
