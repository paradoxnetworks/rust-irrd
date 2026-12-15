//! Closed-loop load generator for WHOIS and GraphQL. Each worker holds one persistent connection and
//! sends its next query when the last answer has been read, so it measures what a server sustains.
//!   irrd-loadgen whois host:port queries.txt --conns 32 --secs 20 [--setup '!sRADB']
//!   irrd-loadgen graphql http://host:port/graphql queries.txt --conns 32 --secs 20
//! `queries.txt` has one query per line: WHOIS text, or a GraphQL document for graphql mode.
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn whois_response(r: &mut BufReader<TcpStream>) -> Result<bool> {
    let mut line = String::new();
    if r.read_line(&mut line)? == 0 {
        bail!("connection closed");
    }
    match line.as_bytes().first() {
        Some(b'A') => {
            let n: usize = line[1..].trim().parse().context("bad A length")?;
            let mut body = vec![0u8; n];
            r.read_exact(&mut body)?;
            line.clear();
            r.read_line(&mut line)?; // the C line
            Ok(true)
        }
        Some(b'C' | b'D') => Ok(true),
        _ => Ok(false),
    }
}

struct Result_ {
    latencies_us: Vec<u32>,
    errors: u64,
}

fn whois_worker(addr: &str, setup: &[String], queries: &[String], start_at: usize, deadline: Instant) -> Result<Result_> {
    let connect = || -> Result<(TcpStream, BufReader<TcpStream>)> {
        let s = TcpStream::connect(addr)?;
        s.set_nodelay(true)?;
        s.set_read_timeout(Some(Duration::from_secs(120)))?;
        let mut w = s.try_clone()?;
        w.write_all(b"!!\n")?;
        let mut r = BufReader::with_capacity(1 << 16, s.try_clone()?);
        for q in setup {
            w.write_all(q.as_bytes())?;
            w.write_all(b"\n")?;
            whois_response(&mut r)?;
        }
        Ok((w, r))
    };
    let (mut w, mut r) = connect()?;
    let mut out = Result_ { latencies_us: Vec::new(), errors: 0 };
    let mut i = start_at;
    while Instant::now() < deadline {
        let q = &queries[i % queries.len()];
        i += 1;
        let t = Instant::now();
        let ok = w.write_all(q.as_bytes()).and_then(|_| w.write_all(b"\n")).is_ok() && whois_response(&mut r).unwrap_or(false);
        out.latencies_us.push(t.elapsed().as_micros() as u32);
        if !ok {
            out.errors += 1;
            (w, r) = connect()?;
        }
    }
    Ok(out)
}

fn graphql_worker(url: &str, queries: &[String], start_at: usize, deadline: Instant) -> Result<Result_> {
    let client = reqwest::blocking::Client::builder().timeout(Duration::from_secs(120)).build()?;
    let mut out = Result_ { latencies_us: Vec::new(), errors: 0 };
    let mut i = start_at;
    while Instant::now() < deadline {
        let body = json!({"query": queries[i % queries.len()]}).to_string();
        i += 1;
        let t = Instant::now();
        let ok = client
            .post(url)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .and_then(|r| r.error_for_status())
            .and_then(|r| r.bytes())
            .is_ok_and(|b| !b.windows(9).any(|w| w == b"\"errors\":"));
        out.latencies_us.push(t.elapsed().as_micros() as u32);
        if !ok {
            out.errors += 1;
        }
    }
    Ok(out)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let [_, mode, target, file, rest @ ..] = args.as_slice() else { bail!("usage: see the header of loadgen.rs") };
    let (mut conns, mut secs, mut setup) = (16usize, 15u64, vec![]);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let v = it.next().context("flag without value")?;
        match a.as_str() {
            "--conns" => conns = v.parse()?,
            "--secs" => secs = v.parse()?,
            "--setup" => setup.push(v.clone()),
            o => bail!("unknown flag {o}"),
        }
    }
    let queries: Arc<Vec<String>> = Arc::new(std::fs::read_to_string(file)?.lines().filter(|l| !l.is_empty()).map(str::to_string).collect());
    let began = Instant::now();
    let deadline = began + Duration::from_secs(secs);
    let handles: Vec<_> = (0..conns)
        .map(|n| {
            let (mode, target, setup, queries) = (mode.clone(), target.clone(), setup.clone(), queries.clone());
            let offset = n * queries.len() / conns.max(1);
            std::thread::spawn(move || match mode.as_str() {
                "whois" => whois_worker(&target, &setup, &queries, offset, deadline),
                _ => graphql_worker(&target, &queries, offset, deadline),
            })
        })
        .collect();
    let mut all = Vec::new();
    let mut errors = 0;
    for h in handles {
        let r = h.join().expect("worker panicked")?;
        all.extend(r.latencies_us);
        errors += r.errors;
    }
    let elapsed = began.elapsed().as_secs_f64();
    all.sort_unstable();
    let q = |p: f64| all.get(((all.len().saturating_sub(1)) as f64 * p) as usize).copied().unwrap_or(0) as f64 / 1000.0;
    println!("{}", json!({
        "queries": all.len(), "errors": errors, "conns": conns, "qps": all.len() as f64 / elapsed,
        "p50_ms": q(0.5), "p95_ms": q(0.95), "p99_ms": q(0.99), "max_ms": q(1.0),
    }));
    Ok(())
}
