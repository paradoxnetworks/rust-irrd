//! rust-irrd: a standalone IRR mirror daemon. No database server or other infrastructure needed.
mod config;

// Unprefixed, so RocksDB's C++ allocations go through it too. On 80 cores, default arenas retained 2.2 GB under
// GraphQL load; see docs/BENCHMARKS.md for the measurements behind the tuning below.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Read by jemalloc at startup; the MALLOC_CONF environment variable still overrides it.
#[export_name = "malloc_conf"]
pub static MALLOC_CONF: &[u8] = b"narenas:8,dirty_decay_ms:1000,muzzy_decay_ms:0\0";

use anyhow::{Context, Result};
use irrd_core::rpki_view::RpkiView;
use irrd_mirror::{Mirror, MirrorDefaults};
use irrd_query::{Engine, Limits, SourceInfo};
use irrd_storage::{rocks::RocksConfig, Store};
use irrd_web::{AppState, WebConfig};
use irrd_whois::WhoisConfig;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const USAGE: &str = "usage: rust-irrd [--config PATH] [--check-config]
  --config PATH    configuration file (default: /etc/rust-irrd/config.toml)
  --check-config   validate the configuration and exit
Settings can be overridden with RUST_IRRD__SECTION__KEY=value; see docs/CONFIGURATION.md.";

fn resolve(addr: &str) -> Result<SocketAddr> {
    addr.parse().with_context(|| format!("invalid listen address {addr}"))
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut path = "/etc/rust-irrd/config.toml".to_string();
    let mut check_only = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => path = args.next().context("--config needs a path")?,
            "--check-config" => check_only = true,
            "--version" | "-V" => {
                println!("rust-irrd {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => anyhow::bail!("unknown argument {other}\n{USAGE}"),
        }
    }
    let cfg = config::load(&path)?;
    if check_only {
        println!("configuration is valid: {} sources", cfg.sources.len());
        return Ok(());
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    if cfg.server.log_json {
        tracing_subscriber::fmt().with_env_filter(filter).json().init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    tokio::runtime::Builder::new_multi_thread().enable_all().max_blocking_threads(2 * cfg.performance.max_concurrent_queries.max(16) + 64).build()?.block_on(run(cfg, path))
}

/// Enabled sources in query order, and the engine's view of them, including the RPKI pseudo-source when
/// RPKI-aware. `rpki` is the RPKI configuration in effect, which only a restart changes.
fn source_lists(cfg: &config::Config, rpki: &config::Rpki) -> (Vec<irrd_mirror::SourceConfig>, Vec<SourceInfo>) {
    let mut ordered: Vec<_> = cfg.sources.iter().filter(|s| s.enabled).cloned().collect();
    ordered.sort_by(|a, b| (a.priority, &a.name).cmp(&(b.priority, &b.name)));
    let mut infos: Vec<(i32, SourceInfo)> = ordered
        .iter()
        .map(|s| {
            let info = SourceInfo {
                name: s.name.clone(),
                object_class_filter: s.object_class_filter.clone(),
                nrtm_configured: s.protocol() != irrd_mirror::NrtmProtocol::None,
                rpki_excluded: s.rpki_excluded,
                scopefilter_excluded: s.scopefilter_excluded,
                keep_journal: s.keep_journal && s.enabled,
                nrtm_access_list: s.nrtm_access_list.iter().filter_map(|p| irrd_core::Prefix::parse(p)).collect(),
            };
            (s.priority, info)
        })
        .collect();
    if rpki.enabled() {
        infos.push((rpki.priority, SourceInfo { name: irrd_core::rpki::PSEUDO_SOURCE.into(), ..Default::default() }));
    }
    infos.sort_by(|a, b| (a.0, &a.1.name).cmp(&(b.0, &b.1.name)));
    (ordered, infos.into_iter().map(|(_, i)| i).collect())
}

fn journaled(infos: &[SourceInfo]) -> std::collections::HashSet<String> {
    infos.iter().filter(|i| i.keep_journal).map(|i| i.name.clone()).collect()
}

fn vrp(r: &irrd_core::rpki::Roa) -> irrd_rtr::Vrp {
    irrd_rtr::Vrp { prefix: r.prefix, asn: r.asn, max_len: r.max_length }
}

/// Keep ROAs current as StayRTR does: those stored last time first, then a poll now and every
/// `roa_import_timer` (every 30 seconds until the first load works). Unchanged data costs nothing; a
/// failed poll keeps the previous ROAs until they are 24 hours old, counted from when their export was
/// built, or last fetched if it doesn't say. With the built-in validator a poll is a validator run, which
/// takes minutes the first time; its export is built when the run ends, so a failed run (or a panic) is
/// what lets the ROAs age. That holds for stored ROAs and for an upstream that keeps
/// serving the same export too. With `rtr_listen` set they are also served to routers over RTR.
async fn start_rpki(
    cfg: &config::Config,
    store: &Arc<Store>,
    engine: &Arc<Engine>,
    events: tokio::sync::broadcast::Sender<Arc<irrd_storage::UpdateEvent>>,
    shutdown: CancellationToken,
) -> Result<()> {
    use irrd_mirror::rpki::{self as rpki, Outcome, Poll};
    let source = match (&cfg.rpki.roa_source, &cfg.rpki.tal_dir) {
        (Some(url), _) => rpki::Source::Url(url.clone()),
        (None, Some(tals)) => {
            let mut v = irrd_rpki::Config::new(tals, cfg.rpki.cache_dir(&cfg.storage.path));
            v.limits = irrd_rpki::fetch::Limits::with_timeout(Duration::from_secs(cfg.rpki.validator_timeout_seconds));
            v.max_parallel = cfg.rpki.validator_max_parallel;
            rpki::Source::Validator(Box::new(v))
        }
        (None, None) => return Ok(()),
    };
    let rcfg = rpki::RpkiConfig {
        source,
        slurm_source: cfg.rpki.slurm_source.clone(),
        import_interval: Duration::from_secs(cfg.rpki.roa_import_timer),
        pseudo_irr_remarks: cfg.rpki.pseudo_irr_remarks.clone(),
        timeout: Duration::from_secs(cfg.rpki.timeout_seconds),
        max_bytes: cfg.rpki.max_mb << 20,
    };
    let batch_bytes = cfg.performance.import_batch_size * 1024;
    rpki::configured(&rcfg, &cfg.rpki.rtr_listen);
    // Aware from the start, as IRRd: until ROAs are known, every route is not_found.
    engine.set_roas(Arc::new(irrd_core::rpki::RoaSet::default()));
    // The explorer's view is only set once RPKI data is loaded: until then it shows none.
    let r = &cfg.rpki;
    let cache = irrd_rtr::Cache::new(irrd_rtr::Intervals { refresh: r.rtr_refresh, retry: r.rtr_retry, expire: r.rtr_expire });
    if !r.rtr_listen.is_empty() {
        let bound = irrd_rtr::serve(cache.clone(), &r.rtr_listen, r.rtr_max_clients, r.rtr_max_clients_per_client, shutdown.clone()).await.context("starting RTR server")?;
        tracing::info!(?bound, "RTR listening");
    }
    let (store, engine) = (store.clone(), engine.clone());
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = cancel.clone();
    let token = shutdown.clone();
    tokio::spawn(async move {
        token.cancelled().await;
        c.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    tokio::spawn(async move {
        // The time the ROAs in use count their age from, and whether that is their export's build time.
        let mut since: Option<i64> = None;
        let mut dated = false;
        // Whether the pseudo-objects in storage are the ROAs in use: not after a failed write.
        let mut stored_current = false;
        // Remove the pseudo-objects of ROAs that are no longer used. Until that works they are still answered.
        let clear_stored = || async {
            let (s, remarks, stop) = (store.clone(), rcfg.pseudo_irr_remarks.clone(), cancel.clone());
            match tokio::task::spawn_blocking(move || rpki::write_all(&s, &[], &remarks, batch_bytes, &stop)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::error!(error = %format!("{e:#}"), "clearing the stale RPKI pseudo-objects failed; they are still served"),
                Err(e) => tracing::error!(error = %e, "clearing the stale RPKI pseudo-objects failed; they are still served"),
            }
        };
        let s = store.clone();
        // What a validator run with failed fetches is compared with before it may replace the set in use.
        let mut restored = None;
        match tokio::task::spawn_blocking(move || rpki::stored_published(&s)).await {
            Ok(Ok((roas, at, _))) if !roas.is_empty() && rpki::stale(at) => {
                tracing::error!(roas = roas.len(), "stored ROA data is over 24 hours old; clearing it");
                clear_stored().await;
            }
            Ok(Ok((roas, at, published))) if !roas.is_empty() => {
                tracing::info!(roas = roas.len(), "ROAs restored from storage");
                restored = Some(published);
                rpki::record_count(roas.len());
                engine.set_roas(Arc::new(irrd_core::rpki::RoaSet::new(&roas)));
                // The store keeps no ASPAs or router keys: those come with the first poll.
                engine.set_rpki_view(Arc::new(RpkiView::roas_only(&roas)));
                cache.seed(roas.iter().map(vrp).collect());
                since = Some(at);
                stored_current = true;
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!(error = %format!("{e:#}"), "stored ROAs unreadable; waiting for an import"),
            Err(e) => tracing::warn!(error = %e, "reading stored ROAs failed"),
        }
        let mut feed = rpki::Feed::default();
        feed.set_published(restored);
        let mut loaded = false;
        loop {
            rpki::import_started();
            let (c, stop) = (rcfg.clone(), cancel.clone());
            // If the poll task fails, the feed it took is lost: start again from one that still knows the set
            // in use, so the check of validator runs against it stays armed.
            let fallback = feed.fresh();
            let (f, polled) = tokio::task::spawn_blocking(move || {
                let r = feed.poll(&c, &stop);
                (feed, r)
            })
            .await
            .unwrap_or_else(|e| (fallback, Err(anyhow::anyhow!("ROA poll task failed: {e}"))));
            feed = f;
            if shutdown.is_cancelled() {
                return;
            }
            let refused = polled.as_ref().err().and_then(|e| rpki::refusal(e)).cloned();
            match polled {
                Ok(Poll::Unchanged) => {
                    tracing::debug!("ROA export unchanged");
                    rpki::record(Outcome::Unchanged, rcfg.import_interval);
                    // An export that doesn't say when it was built is as old as its last fetch: this one.
                    if !dated && since.is_some() {
                        let now = rpki::now_unix();
                        since = Some(now);
                        // Only for the objects it describes: after a failed write the stored ones are older.
                        if stored_current {
                            let s = store.clone();
                            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || rpki::set_since(&s, now)).await {
                                tracing::warn!(error = %format!("{e:#}"), "storing the ROA fetch time failed");
                            }
                        }
                    }
                }
                Ok(Poll::Changed(export)) => {
                    let changes = cache.update(export.roas.iter().map(vrp).collect(), export.aspas.clone());
                    engine.set_roas(Arc::new(irrd_core::rpki::RoaSet::new(&export.roas)));
                    engine.set_rpki_view(Arc::new(RpkiView::new(&export.roas, &export.aspas, &export.aspa_expires, &export.router_keys)));
                    let added: std::collections::HashSet<_> = changes.added.iter().copied().collect();
                    let added: Vec<_> = export.roas.iter().filter(|r| added.contains(&vrp(r))).cloned().collect();
                    let removed: Vec<_> = changes
                        .removed
                        .iter()
                        .map(|v| irrd_core::rpki::Roa { prefix: v.prefix, asn: v.asn, max_length: v.max_len, trust_anchor: String::new(), expires: None })
                        .collect();
                    tracing::info!(
                        roas = export.roas.len(), aspas = export.aspas.len(), added = added.len(), removed = removed.len(),
                        aspas_changed = changes.aspas_changed, expired = export.expired, aspas_skipped = export.aspas_skipped,
                        router_keys = export.router_keys.len(), router_keys_expired = export.router_keys_expired,
                        rtr_serial = ?cache.serial(), "ROA export loaded"
                    );
                    let (n_roas, n_aspas) = (export.roas.len(), export.aspas.len());
                    dated = export.built_unix.is_some();
                    let at = export.built_unix.unwrap_or_else(rpki::now_unix);
                    since = Some(at);
                    loaded = true;
                    let (s, remarks, stop) = (store.clone(), rcfg.pseudo_irr_remarks.clone(), cancel.clone());
                    let serial = cache.serial().unwrap_or(0) as u64;
                    let written = tokio::task::spawn_blocking(move || {
                        let events = rpki::write_changes(&s, &export.roas, &added, &removed, serial, &remarks, batch_bytes, &stop)?;
                        // Only with the objects it describes: after a failed write the stored ones are older.
                        if let Err(e) = rpki::set_published(&s, at, &export.roas) {
                            tracing::warn!(error = %format!("{e:#}"), "storing the ROA build time failed");
                        }
                        Ok(events)
                    })
                        .await
                        .unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")));
                    // To Live Updates; history already has them.
                    for e in written.as_deref().unwrap_or_default() {
                        let _ = events.send(Arc::new(e.clone()));
                    }
                    stored_current = written.is_ok();
                    if let Err(e) = written {
                        // Validation and RTR already use the new set; the pseudo-objects catch up with
                        // the next change, or at the next restart's reload.
                        tracing::error!(error = %format!("{e:#}"), "writing RPKI pseudo-objects failed");
                    }
                    rpki::record(Outcome::Changed { roas: n_roas, aspas: n_aspas }, rcfg.import_interval);
                    rpki::update(|st| st.rtr_serial = cache.serial());
                }
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "ROA poll failed; previous ROAs stay in use");
                    rpki::record(Outcome::Failed(&e), rcfg.import_interval);
                    // StayRTR: data older than a day is worse than none.
                    if since.is_some_and(rpki::stale) {
                        tracing::error!("ROA data is over 24 hours old; clearing it");
                        cache.update(vec![], Default::default());
                        engine.set_roas(Arc::new(irrd_core::rpki::RoaSet::default()));
                        engine.clear_rpki_view();
                        clear_stored().await;
                        rpki::record(Outcome::Changed { roas: 0, aspas: 0 }, rcfg.import_interval);
                        rpki::update(|st| st.rtr_serial = cache.serial());
                        since = None;
                        // Whatever the upstream has next is news, the export just dropped included.
                        feed = rpki::Feed::default();
                    }
                }
            }
            // StayRTR retries every 30 seconds until the first load works. A refusal (HTTP 403, 429, 503) waits as
            // the upstream asked, or a full interval: retrying it every 30 seconds is how a mirror gets banned.
            let wait = match &refused {
                Some(r) => r.retry_after.unwrap_or(rcfg.import_interval).max(Duration::from_secs(30)),
                None if loaded => rcfg.import_interval,
                None => rcfg.first_load_retry(),
            };
            let next = std::time::SystemTime::now() + wait;
            let next_ms = next.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
            rpki::update(|st| st.next_import_ms = Some(next_ms));
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
            }
        }
    });
    Ok(())
}

/// SIGHUP: re-read the configuration and apply its sources. Everything else needs a restart; a changed
/// setting outside `[[sources]]` is reported, not applied. An invalid file changes nothing.
async fn reload(path: &str, running: &mut config::Config, engine: &Arc<Engine>, mirror: &Arc<Mirror>) {
    let new = match config::load(path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), "configuration reload failed; nothing changed");
            return;
        }
    };
    let (ordered, infos) = source_lists(&new, &running.rpki);
    // Before the workers restart, so that a source newly journaled records from its first operation.
    if let Err(e) = engine.store.set_journaled(journaled(&infos)) {
        tracing::error!(error = %format!("{e:#}"), "configuration reload failed while applying keep_journal; nothing changed");
        return;
    }
    let m = mirror.clone();
    let changes = match tokio::task::spawn_blocking(move || m.reconfigure(ordered)).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "configuration reload failed while applying sources");
            return;
        }
    };
    engine.set_sources(infos);
    let (mut a, mut b) = (running.clone(), new.clone());
    a.sources.clear();
    b.sources.clear();
    if a != b {
        tracing::warn!("configuration reload: settings outside [[sources]] changed; they take effect after a restart");
    }
    tracing::info!(added = ?changes.added, removed = ?changes.removed, changed = ?changes.changed, "configuration reloaded");
    // Keep the rest as running, so that later reloads still compare against what is in effect.
    running.sources = new.sources;
}

async fn run(cfg: config::Config, config_path: String) -> Result<()> {
    // First, before anything slow: SIGHUP's default action is to exit, and systemd may send a reload
    // right after start (seen when a deploy restarted the unit and then reloaded it).
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).context("installing SIGHUP handler")?;
    let data_dir = PathBuf::from(&cfg.storage.path);
    std::fs::create_dir_all(&data_dir).with_context(|| format!("creating {}", data_dir.display()))?;
    let opened = Instant::now();
    let mut store = Store::open_rocks(&data_dir, RocksConfig { block_cache_mb: cfg.storage.block_cache_mb, write_buffer_mb: cfg.storage.write_buffer_mb })?;
    store.history_enabled = cfg.history.enabled;
    let store = Arc::new(store);
    tracing::info!(path = %data_dir.display(), secs = opened.elapsed().as_secs_f64(), "storage opened");

    let (ordered, infos) = source_lists(&cfg, &cfg.rpki);
    store.set_journaled(journaled(&infos))?;
    let limits = Limits {
        max_set_depth: cfg.limits.max_set_depth,
        max_set_members: cfg.limits.max_set_members,
        max_query_time: Duration::from_secs(cfg.limits.max_query_seconds),
        max_response_bytes: cfg.limits.max_response_mb << 20,
        max_total_response_bytes: cfg.limits.max_total_response_mb << 20,
    };
    let engine = Arc::new(Engine::new(store.clone(), infos, limits, cfg.performance.query_cache_mb));
    engine.set_scope(Some(cfg.scopefilter.build()?));

    let m = &cfg.mirroring;
    let defaults = MirrorDefaults {
        poll_interval: Duration::from_secs(m.poll_interval_seconds),
        retry_interval: Duration::from_secs(m.retry_interval_seconds),
        max_backoff: Duration::from_secs(m.max_backoff_seconds),
        snapshot_refresh: Duration::from_secs(m.snapshot_refresh_interval_hours * 3600),
        min_reload_interval: Duration::from_secs(m.min_reload_interval_seconds),
        nrtm_timeout: Duration::from_secs(m.nrtm_timeout_seconds),
        import_threads: cfg.performance.import_threads,
        // Approximate: RPSL objects average under 1 KiB of text, plus index keys.
        import_batch_bytes: cfg.performance.import_batch_size * 1024,
        max_object_bytes: cfg.limits.max_object_mb << 20,
        group_size: cfg.performance.nrtm_group_size,
        agent: cfg.web.branding.node.clone(),
        ..Default::default()
    };
    let mirror = Mirror::new(store.clone(), ordered, defaults, m.enabled);

    let schema = if cfg.graphql.enabled {
        let limits = irrd_graphql::GraphqlLimits { max_depth: cfg.graphql.max_depth, max_complexity: cfg.graphql.max_complexity, max_concurrent: cfg.performance.max_concurrent_queries.max(1) };
        let introspection = irrd_graphql::GraphqlLimits { max_depth: limits.max_depth.max(irrd_graphql::INTROSPECTION_MAX_DEPTH), ..limits.clone() };
        let build = |l| irrd_graphql::build_schema(engine.clone(), l).map_err(|e| anyhow::anyhow!("building GraphQL schema: {e}"));
        Some(irrd_web::GraphqlSchemas { data: build(&limits)?, introspection: build(&introspection)? })
    } else {
        None
    };
    let shutdown = CancellationToken::new();
    let state = Arc::new(AppState {
        engine: engine.clone(),
        mirror: mirror.clone(),
        schema,
        cfg: WebConfig {
            admin_token: cfg.web.admin_token.clone(),
            allow_unauthenticated_admin: cfg.web.allow_unauthenticated_admin,
            graphql_token: cfg.graphql.auth_token.clone(),
            graphql_playground: cfg.graphql.playground,
            graphql_timeout: Duration::from_secs(cfg.graphql.request_timeout_seconds),
            graphql_max_request_bytes: cfg.graphql.max_request_kb * 1024,
            graphql_max_response_bytes: cfg.graphql.max_response_mb << 20,
            data_dir: data_dir.clone(),
            whois_listen: cfg.server.whois_listen.clone(),
            status_server_name: cfg.web.status_server_name.clone(),
            max_connections: cfg.server.http_max_connections,
            branding: {
                let b = &cfg.web.branding;
                let load = |p: &Option<String>| p.as_deref().map(irrd_web::Branding::load_logo).transpose();
                irrd_web::Branding {
                    name: b.name.clone(),
                    node: b.node.clone(),
                    powered_by_url: b.powered_by_url.clone(),
                    powered_by_name: b.powered_by_name.clone(),
                    powered_by_label: b.powered_by_label.clone(),
                    about: b.about.clone(),
                    logo: load(&b.logo).context("reading web.branding.logo")?,
                    logo_dark: load(&b.logo_dark).context("reading web.branding.logo_dark")?,
                }
            },
            ..Default::default()
        },
        started: Instant::now(),
        samples: Default::default(),
        prefix_lists: cfg.prefix_lists.enabled.then(|| {
            let p = &cfg.prefix_lists;
            let defaults = p.default_sources(&engine.source_names());
            if defaults.is_empty() {
                tracing::warn!("prefix lists have no default sources (none of the trusted ones is enabled): requests must name them");
            } else {
                tracing::info!(sources = %defaults.join(","), "prefix list default sources");
            }
            irrd_web::prefix_lists::PrefixLists::new(irrd_web::prefix_lists::PrefixListConfig {
                sources: defaults,
                match_parent: p.match_parent,
                allow_source_override: p.allow_source_override,
                cache: Duration::from_secs(p.cache_seconds),
            })
        }),
        shutdown: shutdown.clone(),
    });

    let whois_cfg = WhoisConfig {
        listen: cfg.server.whois_listen.iter().map(|a| resolve(a)).collect::<Result<_>>()?,
        max_connections: cfg.server.whois_max_connections,
        max_concurrent_queries: cfg.performance.max_concurrent_queries,
        max_connections_per_client: cfg.server.whois_max_connections_per_client,
        max_queries_per_client: cfg.server.whois_max_queries_per_client,
        idle_timeout_secs: cfg.server.whois_idle_timeout_seconds,
        rate_limit_qps: cfg.server.whois_rate_limit_qps,
        rate_limit_burst: cfg.server.whois_rate_limit_burst,
        max_query_bytes: cfg.server.whois_max_query_bytes,
        slow_log_secs: cfg.server.whois_slow_log_seconds,
        ..Default::default()
    };
    let bound = irrd_whois::serve(engine.clone(), whois_cfg, shutdown.clone()).await.context("starting whois server")?;
    tracing::info!(?bound, "whois listening");

    let listener = tokio::net::TcpListener::bind(resolve(&cfg.server.http_listen)?).await.context("binding http listener")?;
    tracing::info!(addr = %listener.local_addr()?, "http listening");
    let http = tokio::spawn(irrd_web::serve(listener, state.clone()));

    tokio::spawn(irrd_web::sampler::run(state.clone(), shutdown.clone()));
    // Bounded retention: no unbounded growth of operation history or of the NRTMv3 journal, which is kept
    // as long as history.
    {
        let (store, hist, cancel) = (store.clone(), cfg.history.clone(), shutdown.clone());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(300)) => {}
                }
                let s = store.clone();
                let (age, bytes) = (hist.max_age_hours * 3_600_000, hist.max_disk_mb << 20);
                let enabled = hist.enabled;
                let trim = move || {
                    s.trim_journal(age)?;
                    if enabled { s.trim_history(age, bytes) } else { Ok(0) }
                };
                match tokio::task::spawn_blocking(trim).await {
                    Ok(Err(e)) => tracing::warn!(error = %e, "history trim failed"),
                    Err(e) => tracing::warn!(error = %e, "history trim task failed"),
                    _ => {}
                }
            }
        });
    }

    start_rpki(&cfg, &store, &engine, mirror.events.clone(), shutdown.clone()).await?;
    // The receive-only BGP sessions the RPKI explorer shows routes from: off unless [bgp] listen is set.
    if !cfg.bgp.listen.is_empty() {
        engine.set_bgp(irrd_bgp::start(cfg.bgp.to_bgp(), shutdown.clone()).context("starting BGP listener")?);
    }
    // Start mirroring last, so that status endpoints are up during a long first import.
    mirror.start();
    let mut running = cfg.clone();
    let stop = wait_for_signal();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => break,
            _ = hup.recv() => {
                tracing::info!(path = %config_path, "SIGHUP: reloading configuration");
                reload(&config_path, &mut running, &engine, &mirror).await;
            }
        }
    }
    tracing::info!("shutting down");
    shutdown.cancel();
    // The BGP sessions send Cease (administrative shutdown) as they end; give them a moment to.
    if let Some(bgp) = engine.bgp() {
        let deadline = Instant::now() + Duration::from_secs(2);
        // `try_read`: a session's clear holds the lock a while, and this task must not wait for it on a worker
        // (a taken lock counts as still ending).
        let ending = || bgp.try_read().is_none_or(|rib| rib.sessions().iter().any(|s| s.state != irrd_bgp::rib::SessionState::Idle));
        while Instant::now() < deadline && ending() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let m2 = mirror.clone();
    let _ = tokio::task::spawn_blocking(move || m2.stop()).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), http).await;
    if let Err(e) = store.kv().flush() {
        tracing::warn!(error = %e, "final flush failed; the write-ahead log still protects committed data");
    }
    tracing::info!("stopped");
    Ok(())
}

async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("installing SIGTERM handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
