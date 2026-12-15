//! Prometheus metrics. Everything is registered in one process-wide registry.
use prometheus::{
    exponential_buckets, Encoder, Gauge, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec,
    IntGauge, IntGaugeVec, Opts, Registry, TextEncoder,
};
use std::sync::LazyLock;

pub static REGISTRY: LazyLock<Registry> = LazyLock::new(|| Registry::new_custom(Some("irrd".into()), None).unwrap());

fn reg<C: prometheus::core::Collector + Clone + 'static>(c: C) -> C {
    REGISTRY.register(Box::new(c.clone())).expect("metric names are unique");
    c
}

fn latency_buckets() -> Vec<f64> {
    exponential_buckets(0.00005, 2.0, 20).unwrap()
}

macro_rules! counter { ($n:ident, $name:literal, $help:literal) => {
    pub static $n: LazyLock<IntCounter> = LazyLock::new(|| reg(IntCounter::new($name, $help).unwrap()));
}}
macro_rules! counter_vec { ($n:ident, $name:literal, $help:literal, $l:expr) => {
    pub static $n: LazyLock<IntCounterVec> = LazyLock::new(|| reg(IntCounterVec::new(Opts::new($name, $help), $l).unwrap()));
}}
macro_rules! gauge { ($n:ident, $name:literal, $help:literal) => {
    pub static $n: LazyLock<IntGauge> = LazyLock::new(|| reg(IntGauge::new($name, $help).unwrap()));
}}
macro_rules! gauge_vec { ($n:ident, $name:literal, $help:literal, $l:expr) => {
    pub static $n: LazyLock<IntGaugeVec> = LazyLock::new(|| reg(IntGaugeVec::new(Opts::new($name, $help), $l).unwrap()));
}}

counter!(WHOIS_QUERIES, "whois_queries_total", "WHOIS queries answered");
counter_vec!(WHOIS_ERRORS, "whois_errors_total", "WHOIS queries answered with an error", &["kind"]);
gauge!(WHOIS_CONNECTIONS, "whois_connections_active", "Open WHOIS connections");
counter!(WHOIS_REJECTED, "whois_connections_rejected_total", "WHOIS connections refused at the connection limit");
counter!(WHOIS_SLOW, "whois_slow_connections_total", "WHOIS connections logged as slow (whois_slow_log_seconds)");
counter!(WHOIS_RATE_LIMITED, "whois_rate_limited_total", "WHOIS queries refused by the per-client rate limit");
counter!(WHOIS_WRITE_TIMEOUTS, "whois_write_timeouts_total", "WHOIS connections dropped because the client stopped reading its answer");
pub static WHOIS_DURATION: LazyLock<Histogram> = LazyLock::new(|| {
    reg(Histogram::with_opts(HistogramOpts::new("whois_query_duration_seconds", "WHOIS query duration").buckets(latency_buckets())).unwrap())
});

counter_vec!(GRAPHQL_REQUESTS, "graphql_requests_total", "GraphQL requests", &["status"]);
gauge!(ROAS, "rpki_roas", "ROAs in use for RPKI validation");
counter_vec!(ROA_IMPORTS, "rpki_roa_imports_total", "ROA imports by outcome", &["result"]);
// Native RPKI relying party (irrd-rpki).
counter_vec!(RPKI_REJECTED, "rpki_rejected_total", "RPKI objects, CAs and repositories rejected during validation", &["type", "reason"]);
gauge_vec!(RPKI_VRPS, "rpki_vrps", "Unique validated ROA payloads from the last RPKI run", &["ta"]);
gauge_vec!(RPKI_ASPAS, "rpki_aspas", "Validated ASPA payloads from the last RPKI run", &["ta"]);
gauge_vec!(RPKI_REPOS, "rpki_repos", "RPKI repositories in the last run by fetch method and outcome", &["method", "outcome"]);
gauge!(RPKI_RUN_SECONDS, "rpki_run_seconds", "Duration of the last RPKI run in seconds");
gauge!(RPKI_RUN_SUCCESS, "rpki_run_success", "1 if the last RPKI validator run completed and published, 0 if it failed (including Busy, a trust anchor unavailable, a panic, and a run refused for publishing much less than the set in use with repositories not synced)");
counter!(RPKI_PUBLISH_REFUSED, "rpki_publish_refused_total", "RPKI validator runs not published: repositories were not synced and the run had far fewer VRPs than the set in use, in total or for a trust anchor");
gauge!(RPKI_CACHE_BYTES, "rpki_cache_bytes", "Size of the RPKI repository cache on disk");
gauge!(RTR_CLIENTS, "rtr_clients", "Connected RTR clients");
gauge!(RTR_SERIAL, "rtr_serial", "Serial of the VRP set served over RTR");
// Receive-only BGP sessions (irrd-bgp), labelled with the [[bgp.neighbors]] name.
gauge_vec!(BGP_SESSION_UP, "bgp_session_up", "1 while the BGP session is established, else 0", &["session"]);
gauge_vec!(BGP_PREFIXES, "bgp_prefixes", "Prefixes in the RIB from the BGP session", &["session"]);
counter_vec!(BGP_UPDATES, "bgp_updates_total", "BGP UPDATE messages received", &["session"]);
counter_vec!(
    BGP_DROPPED,
    "bgp_dropped_total",
    "BGP data dropped: announced prefixes by reason (blackhole, treat_as_withdraw, path_too_long), and path attributes discarded under RFC 7606 (attribute_discard)",
    &["session", "reason"]
);
counter_vec!(
    BGP_LIMIT_CEASES,
    "bgp_limit_ceases_total",
    "BGP sessions ended with Cease for a limit: max_prefixes (6/1) or max_rib_mb, the memory budget (6/8)",
    &["session", "limit"]
);
counter!(BGP_REFUSED, "bgp_refused_connections_total", "BGP connections from addresses not in bgp.neighbors, closed unread");
gauge!(BGP_RIB_BYTES, "bgp_rib_bytes", "Estimated heap bytes of the BGP RIB");
counter_vec!(GRAPHQL_PARSE_CACHE, "graphql_parse_cache_total", "GraphQL parsed-query cache lookups", &["result"]);
pub static GRAPHQL_DURATION: LazyLock<Histogram> = LazyLock::new(|| {
    reg(Histogram::with_opts(HistogramOpts::new("graphql_request_duration_seconds", "GraphQL request duration").buckets(latency_buckets())).unwrap())
});

pub static SET_CACHE_HITS: LazyLock<IntGauge> = LazyLock::new(|| reg(IntGauge::new("set_cache_hits", "Set expansion cache hits since start").unwrap()));
pub static SET_CACHE_MISSES: LazyLock<IntGauge> = LazyLock::new(|| reg(IntGauge::new("set_cache_misses", "Set expansion cache misses since start").unwrap()));

gauge!(RESPONSE_BYTES_IN_FLIGHT, "response_bytes_in_flight", "Object text held by WHOIS and GraphQL answers in progress (limits.max_total_response_mb)");
gauge!(RESPONSE_BUDGET_REFUSALS, "response_budget_refusals", "Queries refused at limits.max_total_response_mb since start");

pub static DB_COMMIT_DURATION: LazyLock<HistogramVec> = LazyLock::new(|| {
    reg(HistogramVec::new(HistogramOpts::new("db_commit_duration_seconds", "Duration of durable commits of mirror changes").buckets(latency_buckets()), &["source"]).unwrap())
});

gauge_vec!(OBJECTS, "rpsl_objects", "Stored RPSL objects", &["source", "class"]);
gauge!(DB_DISK_BYTES, "db_disk_bytes", "Data directory size on disk");

counter_vec!(IMPORT_OBJECTS, "import_objects_total", "Objects imported from snapshots", &["source"]);
counter_vec!(IMPORT_ERRORS, "import_parse_errors_total", "Objects rejected while importing", &["source"]);
counter_vec!(IMPORT_RUNS, "import_runs_total", "Snapshot imports", &["source", "result"]);
gauge_vec!(IMPORT_RATE, "import_objects_per_second", "Throughput of the most recent import", &["source"]);

counter_vec!(NRTM_OPS, "nrtm_updates_total", "NRTM operations processed", &["source", "op", "status"]);
gauge_vec!(NRTM_LOCAL_SERIAL, "nrtm_local_serial", "Last committed serial or version", &["source"]);
gauge_vec!(NRTM_UPSTREAM_SERIAL, "nrtm_upstream_serial", "Last known upstream serial or version", &["source"]);
gauge_vec!(NRTM_LAG, "nrtm_replication_lag", "Upstream minus local serial or version", &["source"]);
counter_vec!(SYNC_ERRORS, "upstream_sync_errors_total", "Failed synchronisation attempts", &["source"]);
counter_vec!(SERIAL_GAPS, "nrtm_serial_gaps_total", "Serial gaps inside upstream NRTM streams", &["source"]);
gauge_vec!(LAST_SYNC, "last_successful_sync_timestamp_seconds", "Last successful synchronisation", &["source"]);
gauge_vec!(SYNC_STATE, "source_state", "1 for the current sync state of a source", &["source", "state"]);

counter!(EVENTS_DROPPED, "ui_events_dropped_total", "Live UI notifications dropped for slow clients");

pub static MEMORY_RSS: LazyLock<IntGauge> = LazyLock::new(|| reg(IntGauge::new("process_resident_memory_bytes", "Resident memory").unwrap()));
pub static UPTIME: LazyLock<Gauge> = LazyLock::new(|| reg(Gauge::new("uptime_seconds", "Daemon uptime").unwrap()));

/// Resident set size, from /proc. 0 where unavailable.
pub fn rss_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        .map_or(0, |pages| pages * 4096)
}

pub fn render() -> String {
    MEMORY_RSS.set(rss_bytes() as i64);
    let mut out = Vec::new();
    let _ = TextEncoder::new().encode(&REGISTRY.gather(), &mut out);
    String::from_utf8_lossy(&out).into_owned()
}
