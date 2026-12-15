//! Keeps recent throughput figures in memory for the dashboard's charts.
use crate::Shared;
use irrd_metrics as m;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::VecDeque;
use std::path::Path;
use std::time::{Duration, Instant};

pub const INTERVAL: Duration = Duration::from_secs(5);
/// One hour at 5-second resolution.
const CAPACITY: usize = 720;

#[derive(Clone, Copy, Debug, Serialize, Default)]
pub struct Sample {
    pub ts_ms: u64,
    pub whois_qps: f64,
    pub graphql_qps: f64,
    pub nrtm_ops_per_sec: f64,
    pub import_objects_per_sec: f64,
    pub commit_avg_ms: f64,
    pub whois_avg_ms: f64,
    pub rss_bytes: u64,
    pub disk_bytes: u64,
}

#[derive(Default)]
pub struct Samples(pub Mutex<VecDeque<Sample>>);

pub fn dir_size(p: &Path) -> u64 {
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

#[derive(Default, Clone, Copy)]
struct Totals {
    whois: u64,
    graphql: u64,
    nrtm: u64,
    imported: u64,
    commit_sum: f64,
    commit_n: u64,
    whois_sum: f64,
    whois_n: u64,
}

fn totals(s: &Shared) -> Totals {
    let (mut nrtm, mut imported) = (0, 0);
    if let Ok(all) = s.mirror.all_status() {
        for st in all {
            nrtm += st.updates_applied;
            imported += st.import.imported + st.import.last.map_or(0, |l| l.imported);
        }
    }
    let graphql = m::GRAPHQL_DURATION.get_sample_count();
    let mut commit_sum = 0.0;
    let mut commit_n = 0;
    for mf in m::REGISTRY.gather() {
        if mf.name() == "irrd_db_commit_duration_seconds" {
            for metric in mf.get_metric() {
                let h = metric.get_histogram();
                commit_sum += h.get_sample_sum();
                commit_n += h.get_sample_count();
            }
        }
    }
    Totals {
        whois: m::WHOIS_QUERIES.get(),
        graphql,
        nrtm,
        imported,
        commit_sum,
        commit_n,
        whois_sum: m::WHOIS_DURATION.get_sample_sum(),
        whois_n: m::WHOIS_DURATION.get_sample_count(),
    }
}

pub async fn run(state: Shared, cancel: tokio_util::sync::CancellationToken) {
    let mut last = {
        let s = state.clone();
        tokio::task::spawn_blocking(move || totals(&s)).await.unwrap_or_default()
    };
    let mut last_t = Instant::now();
    let mut disk = 0;
    let mut tick = 0u64;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(INTERVAL) => {}
        }
        let s = state.clone();
        let measure_disk = tick.is_multiple_of(12);
        tick += 1;
        let Ok((now, d)) = tokio::task::spawn_blocking(move || {
            let d = measure_disk.then(|| dir_size(&s.cfg.data_dir));
            (totals(&s), d)
        })
        .await
        else {
            continue;
        };
        if let Some(d) = d {
            disk = d;
            m::DB_DISK_BYTES.set(d as i64);
        }
        let dt = last_t.elapsed().as_secs_f64().max(0.001);
        last_t = Instant::now();
        let ratio = |sum: f64, n: u64, psum: f64, pn: u64| if n > pn { (sum - psum) / (n - pn) as f64 * 1000.0 } else { 0.0 };
        let sample = Sample {
            ts_ms: irrd_storage::now_ms(),
            whois_qps: now.whois.saturating_sub(last.whois) as f64 / dt,
            graphql_qps: now.graphql.saturating_sub(last.graphql) as f64 / dt,
            nrtm_ops_per_sec: now.nrtm.saturating_sub(last.nrtm) as f64 / dt,
            import_objects_per_sec: now.imported.saturating_sub(last.imported) as f64 / dt,
            commit_avg_ms: ratio(now.commit_sum, now.commit_n, last.commit_sum, last.commit_n),
            whois_avg_ms: ratio(now.whois_sum, now.whois_n, last.whois_sum, last.whois_n),
            rss_bytes: m::rss_bytes(),
            disk_bytes: disk,
        };
        last = now;
        let mut q = state.samples.0.lock();
        if q.len() >= CAPACITY {
            q.pop_front();
        }
        q.push_back(sample);
    }
}
