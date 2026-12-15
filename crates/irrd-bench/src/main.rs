//! Storage engine benchmark over real dumps. One engine per process, so that peak RSS and
//! /proc/self/io attribute cleanly. Usage:
//!   irrd-bench <rocksdb|redb> <dir> <cache_mb> SOURCE=path.gz [SOURCE=path.gz ...]
use anyhow::{Context, Result};
use irrd_core::{ObjectClass, Prefix};
use irrd_rpsl::{parse_object, LookupAttr, Paragraphs};
use irrd_storage::*;
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn proc_io_write_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/io")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("write_bytes: ").and_then(|v| v.parse().ok())))
        .unwrap_or(0)
}

fn vm(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| l.strip_prefix(field).and_then(|v| v.trim().trim_end_matches(" kB").trim().parse().ok()))
        })
        .unwrap_or(0)
}

fn dir_size(p: &Path) -> u64 {
    std::fs::read_dir(p).map_or(0, |d| {
        d.flatten()
            .map(|e| match e.metadata() {
                Ok(m) if m.is_dir() => dir_size(&e.path()),
                Ok(m) => m.len(),
                _ => 0,
            })
            .sum()
    })
}

fn open(engine: &str, dir: &Path, cache_mb: usize) -> Result<Arc<Store>> {
    let kv: Arc<dyn Kv> = match engine {
        "rocksdb" => Arc::new(rocks::Rocks::open(dir, rocks::RocksConfig { block_cache_mb: cache_mb, write_buffer_mb: 64 })?),
        "redb" => Arc::new(redb_backend::Redb::open(dir, cache_mb)?),
        e => anyhow::bail!("unknown engine {e}"),
    };
    Ok(Arc::new(Store::open(kv)?))
}

fn percentiles(mut us: Vec<f64>) -> serde_json::Value {
    us.sort_by(|a, b| a.total_cmp(b));
    let q = |p: f64| us[((us.len() - 1) as f64 * p) as usize];
    json!({"n": us.len(), "p50_us": q(0.5), "p95_us": q(0.95), "p99_us": q(0.99), "max_us": q(1.0)})
}

fn time_each<T>(items: &[T], mut f: impl FnMut(&T) -> Result<()>) -> Result<serde_json::Value> {
    let mut us = Vec::with_capacity(items.len());
    for it in items {
        let t = Instant::now();
        f(it)?;
        us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    Ok(percentiles(us))
}

/// Deterministic sample: every `step`th element.
struct Samples {
    route_pks: Vec<(String, String)>,
    prefixes: Vec<(String, Prefix)>,
    prefixes6: Vec<(String, Prefix)>,
    any_pks: Vec<(String, ObjectClass, String)>,
    as_sets: Vec<(String, String)>,
    asn_counts: HashMap<(String, u32), u32>,
    route_texts: Vec<String>,
}

fn import(store: &Arc<Store>, source: &str, path: &str, s: &mut Samples) -> Result<serde_json::Value> {
    let file = std::fs::File::open(path).with_context(|| path.to_string())?;
    let compressed = file.metadata()?.len();
    let dec = flate2::read::MultiGzDecoder::new(BufReader::with_capacity(1 << 20, file));
    let mut paras = Paragraphs::new(BufReader::with_capacity(1 << 20, dec), 16 << 20, true);
    let t = Instant::now();
    let io0 = proc_io_write_bytes();
    let mut w = store.begin_import(source, 8 << 20)?;
    let (mut errors, mut unknown, mut raw_bytes, mut i) = (0u64, 0u64, 0u64, 0u64);
    while let Some(text) = paras.next_paragraph()? {
        i += 1;
        match parse_object(&text, None) {
            Ok(o) if o.source.as_deref() == Some(source) => {
                raw_bytes += text.len() as u64;
                w.add(&text, &o)?;
                if i % 97 == 0 {
                    s.any_pks.push((source.into(), o.class, o.pk.clone()));
                }
                match o.class {
                    ObjectClass::Route | ObjectClass::Route6 => {
                        let p = o.prefix.unwrap();
                        *s.asn_counts.entry((source.into(), o.asn.unwrap().0)).or_default() += 1;
                        if i % 13 == 0 {
                            s.route_pks.push((source.into(), o.pk.clone()));
                            if p.v6 { s.prefixes6.push((source.into(), p)) } else { s.prefixes.push((source.into(), p)) }
                            if s.route_texts.len() < 300_000 {
                                s.route_texts.push(text);
                            }
                        }
                    }
                    ObjectClass::AsSet => s.as_sets.push((source.into(), o.pk.clone())),
                    _ => {}
                }
            }
            Ok(_) => errors += 1,
            Err(irrd_rpsl::ParseError::UnknownClass(_)) => unknown += 1,
            Err(_) => errors += 1,
        }
    }
    let objects = w.objects;
    let dups = w.duplicates;
    let load = t.elapsed();
    let st = w.finish(|st| st.serial = Some(1))?;
    let total = t.elapsed();
    let written = proc_io_write_bytes() - io0;
    Ok(json!({
        "source": source, "compressed_bytes": compressed, "objects": objects, "duplicates": dups,
        "parse_errors": errors, "unknown_class": unknown, "oversized": paras.oversized,
        "raw_text_bytes": raw_bytes,
        "load_secs": load.as_secs_f64(), "total_secs_with_flush": total.as_secs_f64(),
        "objects_per_sec": objects as f64 / total.as_secs_f64(),
        "io_write_bytes": written,
        "write_amp_vs_text": written as f64 / raw_bytes.max(1) as f64,
        "counts": st.counts,
    }))
}

/// IRRd's recursion: breadth-first over as-sets, collecting ASNs, with cycle protection.
fn expand(r: &Reader, source: &str, root: &str) -> Result<usize> {
    let mut seen = BTreeSet::new();
    let mut frontier = vec![root.to_string()];
    let mut asns = BTreeSet::new();
    while let Some(name) = frontier.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(set) = r.set(source, ObjectClass::AsSet, &name)? {
            for m in set.members {
                if let Ok(a) = irrd_core::parse_asn(&m, false) {
                    asns.insert(a);
                } else {
                    frontier.push(m);
                }
            }
        }
    }
    Ok(asns.len())
}

fn query_suite(store: &Store, s: &Samples, top_asns: &[(String, u32)], small_sets: &[(String, String)], big_sets: &[(String, String)]) -> Result<serde_json::Value> {
    let take = |n: usize, len: usize| (len / n).max(1);
    let routes: Vec<_> = s.route_pks.iter().step_by(take(20000, s.route_pks.len())).collect();
    let anys: Vec<_> = s.any_pks.iter().step_by(take(20000, s.any_pks.len())).collect();
    let pfx: Vec<_> = s.prefixes.iter().step_by(take(5000, s.prefixes.len())).collect();
    let pfx6: Vec<_> = s.prefixes6.iter().step_by(take(5000, s.prefixes6.len().max(1))).collect();
    let asn_all: Vec<_> = s.asn_counts.keys().step_by(take(5000, s.asn_counts.len())).collect();
    let mut sink = 0usize;
    let mut out = serde_json::Map::new();
    out.insert("exact_route_get".into(), time_each(&routes, |(src, pk)| {
        let r = store.reader()?;
        sink += r.get(src, ObjectClass::Route, pk)?.map_or(0, |o| o.text.len());
        sink += r.get(src, ObjectClass::Route6, pk)?.map_or(0, |o| o.text.len());
        Ok(())
    })?);
    out.insert("exact_any_class_get".into(), time_each(&anys, |(src, c, pk)| {
        sink += store.reader()?.get(src, *c, pk)?.map_or(0, |o| o.text.len());
        Ok(())
    })?);
    out.insert("origin_prefixes_random_asn".into(), time_each(&asn_all, |(src, a)| {
        store.reader()?.origin_prefixes(src, *a, Some(4), &mut |_| sink += 1)
    })?);
    out.insert("origin_prefixes_top100_asn".into(), time_each(top_asns, |(src, a)| {
        store.reader()?.origin_prefixes(src, *a, None, &mut |_| sink += 1)
    })?);
    out.insert("less_specific_v4".into(), time_each(&pfx, |(src, p)| {
        store.reader()?.ip_less_specific(src, p.range(), true, &mut |_, _, _| { sink += 1; true })
    })?);
    out.insert("less_specific_v6".into(), time_each(&pfx6, |(src, p)| {
        store.reader()?.ip_less_specific(src, p.range(), true, &mut |_, _, _| { sink += 1; true })
    })?);
    out.insert("more_specific_v4".into(), time_each(&pfx, |(src, p)| {
        store.reader()?.ip_more_specific(src, p.range(), &mut |_, _, _| { sink += 1; true })
    })?);
    out.insert("attr_mnt_by_first_100".into(), time_each(&anys[..anys.len().min(5000)], |(src, _, pk)| {
        let mut n = 0;
        store.reader()?.attr_lookup(src, LookupAttr::MntBy, pk, &mut |_, _| { n += 1; n < 100 })?;
        sink += n;
        Ok(())
    })?);
    out.insert("set_expand_small".into(), time_each(small_sets, |(src, name)| {
        sink += expand(&store.reader()?, src, name)?;
        Ok(())
    })?);
    out.insert("set_expand_largest_50".into(), time_each(big_sets, |(src, name)| {
        sink += expand(&store.reader()?, src, name)?;
        Ok(())
    })?);
    out.insert("sink".into(), json!(sink));
    Ok(out.into())
}

fn drop_caches() -> bool {
    std::process::Command::new("sh").args(["-c", "sync; echo 3 > /proc/sys/vm/drop_caches"]).status().map(|s| s.success()).unwrap_or(false)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let (engine, dir, cache_mb) = (&args[1], Path::new(&args[2]), args[3].parse::<usize>()?);
    std::fs::create_dir_all(dir)?;
    let store = open(engine, dir, cache_mb)?;
    let mut s = Samples {
        route_pks: vec![], prefixes: vec![], prefixes6: vec![], any_pks: vec![], as_sets: vec![],
        asn_counts: HashMap::new(), route_texts: vec![],
    };
    let mut report = serde_json::Map::new();
    report.insert("engine".into(), json!(engine));
    report.insert("cache_mb".into(), json!(cache_mb));

    let dumps: Vec<(&str, &str)> = args[4..].iter().map(|a| a.split_once('=').expect("SOURCE=path")).collect();
    let mut imports = vec![];
    for (src, path) in &dumps {
        let r = import(&store, src, path, &mut s)?;
        eprintln!("{r}");
        imports.push(r);
    }
    report.insert("imports".into(), json!(imports));
    report.insert("rss_after_import_kb".into(), json!(vm("VmRSS:")));
    report.insert("peak_rss_during_import_kb".into(), json!(vm("VmHWM:")));
    std::thread::sleep(Duration::from_secs(1));
    store.kv().flush()?;

    let mut top: Vec<_> = s.asn_counts.iter().map(|(k, v)| (*v, k.clone())).collect();
    top.sort_unstable_by_key(|x| std::cmp::Reverse(x.0));
    let top_asns: Vec<_> = top.iter().take(100).map(|(_, k)| k.clone()).collect();
    let mut sizes: Vec<(usize, (String, String))> = {
        let r = store.reader()?;
        s.as_sets.iter().map(|e| Ok((expand(&r, &e.0, &e.1)?, e.clone()))).collect::<Result<Vec<_>>>()?
    };
    sizes.sort_by_key(|x| x.0);
    let small: Vec<_> = sizes.iter().filter(|x| (1..=50).contains(&x.0)).step_by(5.max(sizes.len() / 5000)).map(|x| x.1.clone()).collect();
    let big: Vec<_> = sizes.iter().rev().take(50).map(|x| x.1.clone()).collect();
    report.insert("as_sets".into(), json!({"total": sizes.len(), "largest_expansion_asns": sizes.last().map(|x| x.0)}));

    report.insert("warm".into(), query_suite(&store, &s, &top_asns, &small, &big)?);
    report.insert("warm_repeat".into(), query_suite(&store, &s, &top_asns, &small, &big)?);
    report.insert("rss_after_queries_kb".into(), json!(vm("VmRSS:")));

    // NRTM-shaped writes: groups of 100 fsync'd upserts of real objects, with history on.
    let mut nrtm = serde_json::Map::new();
    for (name, group) in [("group_1_fsync", 1usize), ("group_100_fsync", 100), ("group_1000_fsync", 1000)] {
        let n = (group * 2000).min(s.route_texts.len()).min(200_000);
        let io0 = proc_io_write_bytes();
        let t = Instant::now();
        for chunk in s.route_texts[..n].chunks(group) {
            let src = parse_object(&chunk[0], None)?.source.unwrap();
            let ops = chunk.iter().filter_map(|tx| {
                let p = parse_object(tx, None).ok()?;
                (p.source.as_deref() == Some(&src)).then(|| TimedOp { op: Op::Upsert { text: tx.clone(), parsed: p }, serial: 1, received_at: Instant::now() })
            }).collect();
            store.apply(&src, ops, |st| st.serial = Some(2))?;
        }
        let e = t.elapsed().as_secs_f64();
        nrtm.insert(name.into(), json!({"ops": n, "secs": e, "ops_per_sec": n as f64 / e, "io_write_bytes": proc_io_write_bytes() - io0}));
        eprintln!("{name} {:.0} ops/s", n as f64 / e);
    }
    report.insert("nrtm_apply".into(), nrtm.into());

    // Zero-downtime reimport: queries on another thread during a second import of the first source.
    {
        let (src, path) = dumps[0];
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = {
            let (store, stop) = (store.clone(), stop.clone());
            let sample: Vec<_> = s.route_pks.iter().filter(|x| x.0 == src).step_by(50).cloned().collect();
            std::thread::spawn(move || -> Result<(Vec<f64>, u64)> {
                let mut us = vec![];
                let mut misses = 0;
                for (src, pk) in sample.iter().cycle() {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) { break; }
                    let t = Instant::now();
                    let r = store.reader()?;
                    if r.get(src, ObjectClass::Route, pk)?.is_none() && r.get(src, ObjectClass::Route6, pk)?.is_none() {
                        misses += 1;
                    }
                    us.push(t.elapsed().as_secs_f64() * 1e6);
                    if us.len() >= 2_000_000 { std::thread::sleep(Duration::from_millis(1)); }
                }
                Ok((us, misses))
            })
        };
        let mut s2 = Samples { route_pks: vec![], prefixes: vec![], prefixes6: vec![], any_pks: vec![], as_sets: vec![], asn_counts: HashMap::new(), route_texts: vec![] };
        let t = Instant::now();
        let r = import(&store, src, path, &mut s2)?;
        let secs = t.elapsed().as_secs_f64();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let (us, misses) = reader.join().unwrap()?;
        report.insert("reimport_under_query_load".into(), json!({
            "secs": secs, "objects_per_sec": r["objects_per_sec"], "lookup_misses": misses, "lookups": percentiles(us),
        }));
    }
    report.insert("disk_bytes_after_reimport".into(), json!(dir_size(dir)));
    report.insert("peak_rss_kb".into(), json!(vm("VmHWM:")));

    // Cold: fresh process-like state, empty block cache and OS page cache.
    drop(store);
    let can_drop = drop_caches();
    let t = Instant::now();
    let store = open(engine, dir, cache_mb)?;
    report.insert("open_secs".into(), json!(t.elapsed().as_secs_f64()));
    report.insert("cold_caches_dropped".into(), json!(can_drop));
    report.insert("cold".into(), query_suite(&store, &s, &top_asns, &small, &big)?);
    println!("{}", serde_json::to_string_pretty(&serde_json::Value::Object(report))?);
    Ok(())
}
