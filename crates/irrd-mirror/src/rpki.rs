//! ROA imports, polled as StayRTR polls: a conditional GET, a hash check so unchanged data costs no
//! work, and the 24-hour staleness check. ROAs become IRRd's pseudo-IRR route objects in source `RPKI`;
//! a change is written as the objects that changed, or as one atomic import generation when that is
//! simpler, so readers never see a partial set.
/// For the ROA poll loop: whether a failed poll was the upstream refusing us.
pub use irrd_import::refusal;
use anyhow::{Context, Result};
use irrd_core::rpki::{load_export, Roa, RoaExport, PSEUDO_SOURCE};
use irrd_core::ObjectClass;
use irrd_metrics as m;
use irrd_rpsl::parse_object;
use irrd_storage::{Op, Store, TimedOp};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Where the ROAs come from.
#[derive(Clone, Debug)]
pub enum Source {
    /// URL or path of a ROA export in the rpki-client/Routinator JSON format (`{"roas": [...]}`).
    Url(String),
    /// The built-in validator: each poll is a run that fetches the repositories and validates them.
    Validator(Box<irrd_rpki::Config>),
}

impl Source {
    /// What the dashboard shows in place of a URL for the validator.
    pub const VALIDATOR_LABEL: &'static str = "built-in validator";

    fn label(&self) -> String {
        match self {
            Source::Url(u) => u.clone(),
            Source::Validator(_) => Self::VALIDATOR_LABEL.into(),
        }
    }
}

impl PartialEq for Source {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Source::Url(a), Source::Url(b)) => a == b,
            (Source::Validator(a), Source::Validator(b)) => format!("{a:?}") == format!("{b:?}"),
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RpkiConfig {
    pub source: Source,
    /// Optional RFC 8416 SLURM file applied to the ROAs.
    pub slurm_source: Option<String>,
    pub import_interval: Duration,
    /// Remarks text of pseudo-IRR objects, with `{asn}` and `{prefix}` placeholders.
    pub pseudo_irr_remarks: String,
    pub timeout: Duration,
    /// Largest ROA or SLURM file accepted.
    pub max_bytes: u64,
}

/// StayRTR's `checktime`: an export built longer ago than this is refused, and data that old is dropped.
pub const STALE_AFTER: Duration = Duration::from_secs(24 * 3600);

/// Until the first load works, a failed download is retried after this (StayRTR's 30 seconds).
pub const DOWNLOAD_RETRY: Duration = Duration::from_secs(30);

/// Until the first load works, a failed validator run is retried after this: a run (a trust anchor unreachable,
/// another run on the cache) went to the network and the disk, so it is retried less often than the cheap
/// download.
pub const VALIDATOR_RETRY: Duration = Duration::from_secs(300);

impl RpkiConfig {
    /// The wait after a failed poll while no load has worked yet: [`DOWNLOAD_RETRY`] or [`VALIDATOR_RETRY`],
    /// at most the import interval.
    pub fn first_load_retry(&self) -> Duration {
        let retry = match self.source {
            Source::Validator(_) => VALIDATOR_RETRY,
            Source::Url(_) => DOWNLOAD_RETRY,
        };
        self.import_interval.min(retry)
    }
}

/// Changed pseudo-objects up to this many are written in place; more, or a store without RPKI data,
/// get a full atomic import.
const INCREMENTAL_MAX: usize = 50_000;

/// Gives up between chunks once `cancel` is set, so shutdown doesn't wait for a download, or once the
/// deadline has passed, so an upstream trickling bytes doesn't hold up the polls after this one.
struct Cancellable<'a, R>(R, &'a AtomicBool, Instant);

impl<R: Read> Read for Cancellable<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.1.load(Relaxed) {
            return Err(std::io::Error::other("cancelled"));
        }
        if Instant::now() >= self.2 {
            return Err(std::io::Error::other("the download took too long"));
        }
        self.0.read(buf)
    }
}

fn read_all(r: impl Read, url: &str, cfg: &RpkiConfig, cancel: &AtomicBool) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    // `timeout` bounds each read only. A file of at most `max_bytes` that takes ten times that is not arriving.
    let deadline = Instant::now() + cfg.timeout * 10;
    Cancellable(r, cancel, deadline).take(cfg.max_bytes + 1).read_to_end(&mut out).with_context(|| format!("reading {url}"))?;
    anyhow::ensure!(out.len() as u64 <= cfg.max_bytes, "{url} is larger than {} bytes", cfg.max_bytes);
    Ok(out)
}

/// The 24-hour rule: whether ROAs that count their age from `since` are too old to use.
pub fn stale(since: i64) -> bool {
    now_unix() - since > STALE_AFTER.as_secs() as i64
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// What runs the validator: [`irrd_rpki::run`], or a stand-in in tests.
pub type RunFn<'a> = &'a dyn Fn(&irrd_rpki::Config, i64, &AtomicBool) -> Result<irrd_rpki::Run, irrd_rpki::fetch::Error>;

/// One validator run, for [`Feed::poll`]: the run, whose JSON is the output as rpki-client writes it.
///
/// The wall clock is read once, here, and is the run's validation time; the JSON's `buildtime` is that
/// plus the run's duration, the run's end. `run` is [`irrd_rpki::run`] (a parameter for the tests). It
/// blocks for minutes, so callers are on a blocking thread, and `cancel` interrupts it. A panic in it is
/// contained: it is an error like any other, and the previous ROAs stay in use (the 24-hour rule applies).
/// A failed run (also `Busy` and `TrustAnchors`) sets `irrd_rpki_run_success` to 0 and publishes nothing; a
/// completed one is the caller's to accept ([`accepted`]) or refuse.
pub fn validate(
    cfg: &irrd_rpki::Config,
    cancel: &AtomicBool,
    run: impl FnOnce(&irrd_rpki::Config, i64, &AtomicBool) -> Result<irrd_rpki::Run, irrd_rpki::fetch::Error>,
) -> Result<irrd_rpki::Run> {
    let now = now_unix();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(cfg, now, cancel)));
    match result {
        Ok(Ok(r)) => {
            tracing::info!(
                secs = r.elapsed.as_secs_f64(), vrps = r.output_stats.unique_vrps, repositories = r.output_stats.repositories,
                unsynced_repositories = r.fetch.unsynced_repositories(), cache_bytes = r.cache_bytes, "RPKI validator run finished"
            );
            Ok(r)
        }
        Ok(Err(e)) => {
            m::RPKI_RUN_SUCCESS.set(0);
            Err(anyhow::anyhow!("RPKI validator run failed: {e}"))
        }
        Err(p) => {
            m::RPKI_RUN_SUCCESS.set(0);
            let why = p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
            tracing::error!(panic = %why, "RPKI validator run panicked");
            Err(anyhow::anyhow!("RPKI validator run panicked: {why}"))
        }
    }
}

/// A completed run whose output is used: its metrics are published, its summary kept and
/// `irrd_rpki_run_success` is 1.
fn accepted(r: &irrd_rpki::Run, polled: &Poll) {
    r.publish_metrics();
    let router_keys = match polled {
        Poll::Changed(e) => {
            let mut n: BTreeMap<String, usize> = BTreeMap::new();
            for k in &e.router_keys {
                *n.entry(k.ta.clone()).or_default() += 1;
            }
            Some(n)
        }
        // The same output as the run before: its router keys are the summary's now as well.
        Poll::Unchanged => None,
    };
    let mut summary = SUMMARY.lock();
    let kept: BTreeMap<String, usize> = match (&router_keys, &*summary) {
        (None, Some(s)) => s.tas.iter().map(|t| (t.0.clone(), t.3)).collect(),
        _ => BTreeMap::new(),
    };
    *summary = Some(Arc::new(ValidatorSummary::of(r, router_keys.as_ref().unwrap_or(&kept))));
    m::RPKI_RUN_SUCCESS.set(1);
}

/// What the last accepted validator run did, for the RPKI explorer's summary. A refused run does not touch it.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct ValidatorSummary {
    /// Unix time in milliseconds when the run was accepted.
    pub finished_ms: u64,
    pub elapsed_secs: f64,
    /// (TAL, VRPs, ASPAs, BGPsec router keys) of each trust anchor.
    pub tas: Vec<(String, i64, i64, usize)>,
    /// Repositories by `method/outcome` (`rrdp/ok`).
    pub repos_by_outcome: BTreeMap<String, u64>,
    /// The repositories whose outcome is not `ok`.
    pub repos_not_synced: Vec<irrd_rpki::fetch::RepoOutcome>,
    /// Rejected objects by type and reason.
    pub rejected: BTreeMap<String, BTreeMap<String, u64>>,
}

impl ValidatorSummary {
    /// The summary of `r`; `router_keys` counts the BGPsec router keys by trust anchor.
    fn of(r: &irrd_rpki::Run, router_keys: &BTreeMap<String, usize>) -> ValidatorSummary {
        let mut tas: Vec<(String, i64, i64, usize)> =
            r.ta_counts().iter().map(|(t, v, a)| (t.clone(), *v, *a, router_keys.get(t).copied().unwrap_or(0))).collect();
        for (t, n) in router_keys {
            if !tas.iter().any(|x| &x.0 == t) {
                tas.push((t.clone(), 0, 0, *n));
            }
        }
        ValidatorSummary {
            finished_ms: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64),
            elapsed_secs: r.elapsed.as_secs_f64(),
            tas,
            repos_by_outcome: r.fetch.by_method_outcome.iter().map(|(&(m, o), &n)| (format!("{m}/{o}"), n)).collect(),
            repos_not_synced: r.fetch.repos.iter().filter(|o| o.outcome != "ok").cloned().collect(),
            rejected: r.output_stats.rejected.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        }
    }
}

/// The last accepted validator run's summary (`None` before the first).
pub static SUMMARY: parking_lot::Mutex<Option<Arc<ValidatorSummary>>> = parking_lot::Mutex::new(None);

/// What the published ROA set holds: in total, and by trust anchor (empty when not known, as for ROAs
/// restored from a store written before the counts were kept); and the Unix time it counts its age from
/// for the 24-hour rule (its export's build time, or its fetch), if known.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Published {
    pub total: usize,
    pub by_ta: std::collections::BTreeMap<String, usize>,
    pub since: Option<i64>,
}

impl Published {
    pub fn of(roas: &[Roa], since: Option<i64>) -> Published {
        let mut by_ta = std::collections::BTreeMap::new();
        for r in roas {
            *by_ta.entry(r.trust_anchor.clone()).or_default() += 1;
        }
        Published { total: roas.len(), by_ta, since }
    }
}

/// A validator run with repositories not synced is not published if it has more than this share (percent) fewer VRPs
/// than the set in use. Repositories that fail to sync are served from the cache, which on a cold start (or
/// for a repository never fetched) is empty, so their VRPs are missing. The global set does not normally
/// shrink by a tenth between two runs; one large repository missing does.
pub const REFUSE_DROP_PERCENT: usize = 10;

/// ...or if a trust anchor that had VRPs in the set in use keeps fewer than this share (percent) of them:
/// one RIR's repositories failing would otherwise hide under the total of the others.
pub const REFUSE_TA_KEPT_PERCENT: usize = 50;

/// Why a validator run's set must not replace `published`, if it must not: only when `unsynced_repositories`
/// is not zero (with every repository synced a drop is real), and only when something was published.
/// [`refusal_would_go_stale`] decides whether such a run is refused all the same.
fn refuse_partial(published: Option<&Published>, new: &Published, unsynced_repositories: u64) -> Option<String> {
    let old = published?;
    if unsynced_repositories == 0 {
        return None;
    }
    let mut why = Vec::new();
    if new.total * 100 < old.total * (100 - REFUSE_DROP_PERCENT) {
        why.push(format!(
            "{} VRPs against {} in use ({}% fewer, more than {REFUSE_DROP_PERCENT}%)",
            new.total,
            old.total,
            (old.total - new.total) * 100 / old.total
        ));
    }
    let collapsed: Vec<String> = old
        .by_ta
        .iter()
        // An export may leave the trust anchor empty: no trust anchor to compare.
        .filter(|&(ta, &had)| had > 0 && !ta.is_empty())
        .filter_map(|(ta, &had)| {
            let now = new.by_ta.get(ta).copied().unwrap_or(0);
            (now * 100 < had * REFUSE_TA_KEPT_PERCENT).then(|| format!("{ta} {had} -> {now}"))
        })
        .collect();
    if !collapsed.is_empty() {
        why.push(format!("trust anchors below {REFUSE_TA_KEPT_PERCENT}% of their VRPs in use: {}", collapsed.join(", ")));
    }
    (!why.is_empty()).then(|| {
        format!(
            "RPKI validator run not published: {unsynced_repositories} repositories not synced (failed, or not fetched past the deadline or the per-TAL limit), and the run has {}; the ROAs in use stay",
            why.join("; ")
        )
    })
}

/// Whether the set in use, counting its age from `since`, would be past the 24-hour rule by the time the run
/// after this one can replace it: `next_run` is the most that takes (the import interval, then the run's
/// time limit). Refusing then would leave no ROAs at all once the set is dropped, which is worse than a
/// partial set, so the run is published instead. Each refusal therefore leaves a later run that ends while
/// the set in use is still fresh: the guard never lets it go stale.
fn refusal_would_go_stale(since: Option<i64>, now: i64, next_run: Duration) -> bool {
    since.is_some_and(|since| now - since + next_run.as_secs() as i64 >= STALE_AFTER.as_secs() as i64)
}

/// The check of a validator run before it may replace the set in use.
struct Guard {
    unsynced_repositories: u64,
    /// The longest the next run can take to replace the set: import interval plus run time limit.
    next_run: Duration,
}

/// What a poll found.
pub enum Poll {
    /// 304, or the same bytes as last time.
    Unchanged,
    Changed(RoaExport),
}

/// StayRTR's fetch state for the ROA source.
#[derive(Default)]
pub struct Feed {
    etag: Option<String>,
    last_modified: Option<String>,
    hash: Option<[u8; 32]>,
    /// Build time of the export `hash` is of, if it says; no later than its first fetch.
    built: Option<i64>,
    /// The ROA set in use, which a validator run with repositories not synced must not replace with a much smaller
    /// one: set by each poll that returns [`Poll::Changed`], and at startup from storage.
    published: Option<Published>,
}

impl Feed {
    /// The upstream still has the export loaded last time. That is no news, unless it has aged past the
    /// 24-hour rule since: a validator that stopped keeps serving its last file.
    fn unchanged(&self) -> Result<Poll> {
        if let Some(built) = self.built {
            anyhow::ensure!(!stale(built), "ROA export is stale: built {}h ago", (now_unix() - built) / 3600);
        }
        Ok(Poll::Unchanged)
    }

    /// A feed that has forgotten the upstream (its validators and the hash of the last export, as after a
    /// failed poll task), for the same ROA set in use.
    pub fn fresh(&self) -> Feed {
        Feed { published: self.published.clone(), ..Feed::default() }
    }

    /// The ROA set in use when there was one before this feed's first poll (restored from storage).
    pub fn set_published(&mut self, p: Option<Published>) {
        self.published = p;
    }

    /// Fetch the export and parse it if it changed. Validators and hash are kept only after a
    /// successful parse, so a bad file is fetched and reported again next time.
    pub fn poll(&mut self, cfg: &RpkiConfig, cancel: &AtomicBool) -> Result<Poll> {
        self.poll_with(cfg, cancel, &irrd_rpki::run)
    }

    /// [`Feed::poll`], with the validator run as a parameter (tests).
    pub fn poll_with(&mut self, cfg: &RpkiConfig, cancel: &AtomicBool, run: RunFn<'_>) -> Result<Poll> {
        let slurm = match &cfg.slurm_source {
            Some(u) => Some(read_all(irrd_import::open_raw(u, cfg.timeout)?, u, cfg, cancel)?),
            None => None,
        };
        if let Source::Validator(v) = &cfg.source {
            let mut r = validate(v, cancel, run)?;
            let json = std::mem::take(&mut r.json);
            // The run's hard limit; without one, rpki-client's default stands in.
            let limit = v.limits.timeout.unwrap_or(irrd_rpki::fetch::DEFAULT_TIMEOUT);
            let guard = Guard { unsynced_repositories: r.fetch.unsynced_repositories(), next_run: cfg.import_interval + limit };
            let polled = self.load(json, slurm, None, None, Some(guard));
            match &polled {
                Ok(p) => accepted(&r, p),
                Err(_) => m::RPKI_RUN_SUCCESS.set(0),
            }
            return polled;
        }
        let (json, etag, last_modified) = match &cfg.source {
            Source::Validator(_) => unreachable!("handled above"),
            Source::Url(url) => {
                // With SLURM the hash covers both files, so the export is always fetched in full.
                let (etag, lm) = if slurm.is_some() { (None, None) } else { (self.etag.as_deref(), self.last_modified.as_deref()) };
                let fetched = irrd_import::open_conditional(url, cfg.timeout, etag, lm);
                let (body, etag, last_modified) = match fetched {
                    Ok(irrd_import::Conditional::NotModified) => return self.unchanged(),
                    Ok(irrd_import::Conditional::Body { body, etag, last_modified }) => (body, etag, last_modified),
                    Err(e) => {
                        // StayRTR forgets the validators after a failed request.
                        (self.etag, self.last_modified) = (None, None);
                        return Err(e);
                    }
                };
                (read_all(body, url, cfg, cancel)?, etag, last_modified)
            }
        };
        self.load(json, slurm, etag, last_modified, None)
    }

    /// Parse `json` (with `slurm`) unless it is what was loaded last. `guard` is for a validator run, `None`
    /// for a downloaded export.
    fn load(
        &mut self,
        json: Vec<u8>,
        slurm: Option<Vec<u8>>,
        etag: Option<String>,
        last_modified: Option<String>,
        guard: Option<Guard>,
    ) -> Result<Poll> {
        let mut h = Sha256::new();
        h.update(&json);
        if let Some(s) = &slurm {
            h.update(s);
        }
        let hash: [u8; 32] = h.finalize().into();
        if self.hash == Some(hash) {
            (self.etag, self.last_modified) = (etag, last_modified);
            return self.unchanged();
        }
        let now = now_unix();
        let mut export = load_export(&json, slurm.as_deref(), now).map_err(anyhow::Error::msg)?;
        // A build time ahead of our clock would keep the export from ever going stale: it counts from
        // this fetch instead.
        if let Some(built) = export.built_unix.filter(|built| *built > now) {
            tracing::warn!(ahead_secs = built - now, "the ROA export's build time is in the future; counting its age from now");
            export.built_unix = Some(now);
        }
        if let Some(built) = export.built_unix {
            anyhow::ensure!(!stale(built), "ROA export is stale: built {}h ago", (now_unix() - built) / 3600);
        }
        // Nothing of a refused run is kept (hash, build time, set in use): the next run is compared with the
        // same set, and that set keeps aging towards the 24-hour rule.
        // As the poll loop counts the set's age: from the build time, else from now.
        let new = Published::of(&export.roas, Some(export.built_unix.unwrap_or(now)));
        if let Some(g) = &guard {
            if let Some(why) = refuse_partial(self.published.as_ref(), &new, g.unsynced_repositories) {
                let since = self.published.as_ref().and_then(|p| p.since);
                let (vrps, published) = (new.total, self.published.as_ref().map(|p| p.total));
                let published_by_ta = self.published.as_ref().map(|p| &p.by_ta);
                let unsynced_repositories = g.unsynced_repositories;
                if refusal_would_go_stale(since, now, g.next_run) {
                    tracing::warn!(
                        unsynced_repositories, vrps, published, by_ta = ?new.by_ta, ?published_by_ta,
                        age_secs = since.map(|s| now - s), "{why}; published all the same: the set in use would be over 24 hours old before the next run could replace it"
                    );
                } else {
                    m::RPKI_PUBLISH_REFUSED.inc();
                    tracing::error!(unsynced_repositories, vrps, published, by_ta = ?new.by_ta, ?published_by_ta, "{why}");
                    anyhow::bail!(why);
                }
            }
        }
        (self.etag, self.last_modified, self.hash, self.built) = (etag, last_modified, Some(hash), export.built_unix);
        self.published = Some(new);
        Ok(Poll::Changed(export))
    }
}

/// Replace source `RPKI` with pseudo-objects for `all`, atomically.
pub fn write_all(store: &Arc<Store>, all: &[Roa], remarks: &str, batch_bytes: usize, cancel: &AtomicBool) -> Result<()> {
    let started = Instant::now();
    let mut w = store.begin_import(PSEUDO_SOURCE, batch_bytes)?;
    let written = (|| -> Result<()> {
        for roa in all {
            anyhow::ensure!(!cancel.load(Relaxed), "cancelled");
            let (text, parsed) = pseudo_object(roa, remarks)?;
            w.add(&text, &parsed)?;
        }
        Ok(())
    })();
    match written {
        Ok(()) => {
            w.finish(|_| {})?;
        }
        Err(e) => {
            let _ = w.abort();
            return Err(e);
        }
    }
    tracing::info!(roas = all.len(), secs = started.elapsed().as_secs_f64(), "RPKI pseudo-objects written");
    Ok(())
}

/// Bring source `RPKI` from its stored state to `all`, given what was added and removed: in place when
/// that is small, else (or if that fails) as a full atomic import. In place, each change is an event
/// in history and Live Updates, numbered with `serial` (the RTR serial); a full import has none, as a
/// snapshot import.
#[allow(clippy::too_many_arguments)]
pub fn write_changes(
    store: &Arc<Store>,
    all: &[Roa],
    added: &[Roa],
    removed: &[Roa],
    serial: u64,
    remarks: &str,
    batch_bytes: usize,
    cancel: &AtomicBool,
) -> Result<Vec<irrd_storage::UpdateEvent>> {
    let has_data = store.reader()?.generation(PSEUDO_SOURCE)?.is_some();
    if !has_data || added.len() + removed.len() > INCREMENTAL_MAX {
        return write_all(store, all, remarks, batch_bytes, cancel).map(|_| vec![]);
    }
    let at = Instant::now();
    let mut ops = Vec::with_capacity(added.len() + removed.len());
    for r in removed {
        let class = if r.prefix.v6 { ObjectClass::Route6 } else { ObjectClass::Route };
        ops.push(TimedOp { op: Op::Delete { class, pk: r.pseudo_pk().to_uppercase() }, serial, received_at: at });
    }
    // The origin index is keyed by origin and prefix only, which pseudo-objects differing in max length
    // share: deleting one drops the entry the others need. Rewriting a survivor, later in the same
    // batch, puts it back.
    let gone: std::collections::HashSet<_> = removed.iter().map(|r| (r.prefix, r.asn)).collect();
    let mut siblings = std::collections::HashSet::new();
    let survivors = all.iter().filter(|r| gone.contains(&(r.prefix, r.asn)) && siblings.insert((r.prefix, r.asn)));
    for r in added.iter().chain(survivors) {
        let (text, parsed) = pseudo_object(r, remarks)?;
        ops.push(TimedOp { op: Op::Upsert { text, parsed }, serial, received_at: at });
    }
    // One atomic write: readers see the old set or the new one.
    match store.apply(PSEUDO_SOURCE, ops, |_| {}) {
        Ok(events) => {
            tracing::info!(added = added.len(), removed = removed.len(), "RPKI pseudo-objects updated");
            Ok(events)
        }
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "updating RPKI pseudo-objects in place failed; rewriting them all");
            write_all(store, all, remarks, batch_bytes, cancel).map(|_| vec![])
        }
    }
}

/// IRRd's pseudo-IRR object for a ROA, parsed. The parser keys it by prefix, origin and max length.
pub fn pseudo_object(roa: &Roa, remarks: &str) -> Result<(String, irrd_rpsl::ParsedObject)> {
    let text = roa.pseudo_text(remarks);
    let parsed = parse_object(&text, Some(PSEUDO_SOURCE)).map_err(|e| anyhow::anyhow!("pseudo-IRR object for {}: {e}", roa.pseudo_pk()))?;
    Ok((text, parsed))
}

/// The ROAs held in storage from the last import, rebuilt from the pseudo-object keys. Lets a restart
/// validate at once, without waiting for a download. Trust anchors aren't needed for validation. With
/// them, the time they count their age from (see [`set_since`]); a store written before that was kept
/// has the time its pseudo-objects were last written, which is when their export was fetched.
pub fn stored(store: &Store) -> Result<(Vec<Roa>, i64)> {
    stored_published(store).map(|(roas, since, _)| (roas, since))
}

/// [`stored`], and what is published: the count of ROAs by trust anchor is known if the store kept it
/// ([`set_published`]).
pub fn stored_published(store: &Store) -> Result<(Vec<Roa>, i64, Published)> {
    let r = store.reader()?;
    let st = r.state(PSEUDO_SOURCE)?;
    let since = st.roas_since.unwrap_or((st.last_update_ms / 1000) as i64);
    let mut out = Vec::new();
    let mut bad = 0usize;
    for class in [ObjectClass::Route, ObjectClass::Route6] {
        r.class_scan(PSEUDO_SOURCE, class, &mut |pk| {
            match Roa::from_pseudo_pk(pk) {
                Some((prefix, asn, max_length)) => out.push(Roa { prefix, asn, max_length, trust_anchor: String::new(), expires: None }),
                None => bad += 1,
            }
            true
        })?;
    }
    anyhow::ensure!(bad == 0, "{bad} stored RPKI objects have unreadable keys");
    let by_ta = st.roas_by_ta.unwrap_or_default().into_iter().map(|(ta, n)| (ta, n as usize)).collect();
    let published = Published { total: out.len(), by_ta, since: Some(since) };
    Ok((out, since, published))
}

/// Keep, across restarts, the time the stored ROAs count their age from: when their export was built,
/// or when it was last fetched if it doesn't say.
pub fn set_since(store: &Store, since: i64) -> Result<()> {
    store.update_state(PSEUDO_SOURCE, |st| st.roas_since = Some(since)).map(|_| ())
}

/// [`set_since`] for a newly written set, with its count of ROAs by trust anchor (see [`Published`]).
pub fn set_published(store: &Store, since: i64, roas: &[Roa]) -> Result<()> {
    let by_ta = Published::of(roas, None).by_ta.into_iter().map(|(ta, n)| (ta, n as u64)).collect();
    store
        .update_state(PSEUDO_SOURCE, |st| {
            st.roas_since = Some(since);
            st.roas_by_ta = Some(by_ta);
        })
        .map(|_| ())
}

/// What the dashboard shows for the RPKI pseudo-source. `None` in `STATUS` when RPKI isn't configured.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct RpkiStatus {
    /// The export's URL, or "built-in validator".
    pub roa_source: String,
    /// The built-in validator is the source: `last_success_ms` is then the last run's end.
    pub validator: bool,
    pub slurm_source: Option<String>,
    pub import_interval_seconds: u64,
    /// ROAs in use for validation.
    pub roas: usize,
    /// Customer ASes with an ASPA, served over RTR version 2.
    pub aspas: usize,
    pub importing: bool,
    pub import_started_ms: Option<u64>,
    /// Last poll that worked, changed or not.
    pub last_success_ms: Option<u64>,
    /// Last poll that brought new data.
    pub last_change_ms: Option<u64>,
    pub last_duration_secs: Option<f64>,
    pub last_error: Option<String>,
    pub last_error_ms: Option<u64>,
    pub next_import_ms: Option<u64>,
    /// RTR server: listening addresses (empty when off), serial served, connected routers.
    pub rtr_listen: Vec<String>,
    pub rtr_serial: Option<u32>,
    pub rtr_clients: i64,
}

pub static STATUS: parking_lot::Mutex<Option<RpkiStatus>> = parking_lot::Mutex::new(None);

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// RPKI is configured: start showing it.
pub fn configured(cfg: &RpkiConfig, rtr_listen: &[String]) {
    *STATUS.lock() = Some(RpkiStatus {
        roa_source: cfg.source.label(),
        validator: matches!(cfg.source, Source::Validator(_)),
        slurm_source: cfg.slurm_source.clone(),
        import_interval_seconds: cfg.import_interval.as_secs(),
        rtr_listen: rtr_listen.to_vec(),
        ..Default::default()
    });
}

pub fn update(f: impl FnOnce(&mut RpkiStatus)) {
    if let Some(s) = STATUS.lock().as_mut() {
        f(s);
    }
}

pub fn import_started() {
    update(|s| {
        s.importing = true;
        s.import_started_ms = Some(now_ms());
        s.next_import_ms = None;
    });
}

/// How a poll ended.
pub enum Outcome<'a> {
    Unchanged,
    Changed { roas: usize, aspas: usize },
    Failed(&'a anyhow::Error),
}

/// Record a poll in metrics and the dashboard status. `next` is when the following one runs.
pub fn record(outcome: Outcome, next: Duration) {
    let label = match outcome {
        Outcome::Unchanged => "unchanged",
        Outcome::Changed { .. } => "ok",
        Outcome::Failed(_) => "error",
    };
    m::ROA_IMPORTS.with_label_values(&[label]).inc();
    let now = now_ms();
    update(|s| {
        s.importing = false;
        s.next_import_ms = Some(now + next.as_millis() as u64);
        s.last_duration_secs = s.import_started_ms.map(|t| now.saturating_sub(t) as f64 / 1000.0);
        match outcome {
            Outcome::Failed(e) => {
                s.last_error = Some(format!("{e:#}"));
                s.last_error_ms = Some(now);
            }
            Outcome::Unchanged => {
                s.last_success_ms = Some(now);
                s.last_error = None;
            }
            Outcome::Changed { roas, aspas } => {
                m::ROAS.set(roas as i64);
                (s.roas, s.aspas) = (roas, aspas);
                s.last_success_ms = Some(now);
                s.last_change_ms = Some(now);
                s.last_error = None;
            }
        }
    });
}

/// ROAs restored from storage at startup.
pub fn record_count(n: usize) {
    m::ROAS.set(n as i64);
    update(|s| s.roas = n);
}

#[cfg(test)]
mod tests {
    use super::*;
    use irrd_core::rpki::DEFAULT_PSEUDO_IRR_REMARKS;
    use irrd_storage::rocks::RocksConfig;

    fn cfg(path: &std::path::Path) -> RpkiConfig {
        RpkiConfig {
            source: Source::Url(path.to_str().unwrap().into()),
            slurm_source: None,
            import_interval: Duration::from_secs(3600),
            pseudo_irr_remarks: DEFAULT_PSEUDO_IRR_REMARKS.into(),
            timeout: Duration::from_secs(5),
            max_bytes: 1 << 20,
        }
    }

    #[test]
    fn first_load_retry_by_source() {
        let url = cfg(std::path::Path::new("x"));
        assert_eq!(url.first_load_retry(), DOWNLOAD_RETRY);
        let v = RpkiConfig { source: Source::Validator(Box::new(irrd_rpki::Config::new("t", "c"))), ..url.clone() };
        assert_eq!(v.first_load_retry(), VALIDATOR_RETRY);
        let short = RpkiConfig { import_interval: Duration::from_secs(10), ..v };
        assert_eq!(short.first_load_retry(), Duration::from_secs(10), "never longer than the interval");
    }

    #[test]
    fn a_trickling_download_hits_the_deadline() {
        /// One byte per 20 ms, without end.
        struct Trickle;
        impl Read for Trickle {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(20));
                buf[0] = b' ';
                Ok(1)
            }
        }
        let c = RpkiConfig { timeout: Duration::from_millis(30), max_bytes: 200, ..cfg(std::path::Path::new("x")) };
        let e = read_all(Trickle, "u", &c, &AtomicBool::new(false)).unwrap_err();
        assert!(format!("{e:#}").contains("took too long"), "{e:#}");
        // Within the deadline it is the size limit that applies, as before.
        let c = RpkiConfig { timeout: Duration::from_secs(5), max_bytes: 10, ..c };
        let e = read_all(Trickle, "u", &c, &AtomicBool::new(false)).unwrap_err();
        assert!(e.to_string().contains("larger than 10 bytes"), "{e:#}");
    }

    fn store(d: &tempfile::TempDir) -> Arc<Store> {
        Arc::new(Store::open_rocks(&d.path().join("db"), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap())
    }

    fn roa(p: &str, asn: u32, ml: u8) -> Roa {
        Roa { prefix: irrd_core::Prefix::parse(p).unwrap(), asn, max_length: ml, trust_anchor: "ta".into(), expires: None }
    }

    fn keys(store: &Store) -> Vec<(String, u32, u8)> {
        let mut v: Vec<_> = stored(store).unwrap().0.iter().map(|r| (r.prefix.to_string(), r.asn, r.max_length)).collect();
        v.sort();
        v
    }

    static NO: AtomicBool = AtomicBool::new(false);

    #[test]
    fn poll_skips_unchanged_and_rejects_bad_or_stale_exports() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("roas.json");
        let c = cfg(&file);
        let mut feed = Feed::default();
        std::fs::write(&file, r#"{"roas": [{"asn": 1, "prefix": "10.0.0.0/8", "maxLength": 8, "ta": "x"}], "aspas": [{"customer_asid": 1, "providers": [2]}]}"#).unwrap();
        let Poll::Changed(e) = feed.poll(&c, &NO).unwrap() else { panic!("first poll loads") };
        assert_eq!((e.roas.len(), e.aspas.len()), (1, 1));
        assert!(matches!(feed.poll(&c, &NO).unwrap(), Poll::Unchanged), "same bytes");

        // A bad file is an error every time, not "unchanged" the second time.
        std::fs::write(&file, r#"{"roas": [{"asn": 1, "prefix": "10.0.0.1/8", "maxLength": 8, "ta": "x"}]}"#).unwrap();
        assert!(feed.poll(&c, &NO).is_err());
        assert!(feed.poll(&c, &NO).is_err());

        let built = |secs_ago: i64| {
            let t = now_unix() - secs_ago;
            format!(r#"{{"metadata": {{"generated": {t}}}, "roas": [{{"asn": 2, "prefix": "10.0.0.0/8", "maxLength": 8, "ta": "x"}}]}}"#)
        };
        std::fs::write(&file, built(25 * 3600)).unwrap();
        let Err(e) = feed.poll(&c, &NO) else { panic!("stale export accepted") };
        assert!(e.to_string().contains("stale"), "StayRTR's 24-hour check: {e}");
        std::fs::write(&file, built(60)).unwrap();
        assert!(matches!(feed.poll(&c, &NO).unwrap(), Poll::Changed(_)));
        assert!(feed.poll(&cfg(&d.path().join("missing.json")), &NO).is_err());
    }

    #[test]
    fn an_unchanged_export_goes_stale_too() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("roas.json");
        let c = cfg(&file);
        let roas = r#""roas": [{"asn": 2, "prefix": "10.0.0.0/8", "maxLength": 8, "ta": "x"}]"#;
        let mut feed = Feed::default();
        std::fs::write(&file, format!(r#"{{"metadata": {{"generated": {}}}, {roas}}}"#, now_unix() - 3600)).unwrap();
        assert!(matches!(feed.poll(&c, &NO).unwrap(), Poll::Changed(_)));
        assert!(matches!(feed.poll(&c, &NO).unwrap(), Poll::Unchanged));
        // A day on, the validator has stopped and its last file is still there.
        feed.built = Some(now_unix() - STALE_AFTER.as_secs() as i64 - 60);
        for _ in 0..2 {
            let Err(e) = feed.poll(&c, &NO) else { panic!("the same export, now over 24 hours old, passed as unchanged") };
            assert!(e.to_string().contains("stale: built 24h ago"), "{e}");
        }
        // An export that doesn't say when it was built has no age to check: it counts from its fetch.
        std::fs::write(&file, format!("{{{roas}}}")).unwrap();
        assert!(matches!(feed.poll(&c, &NO).unwrap(), Poll::Changed(_)));
        assert!(matches!(feed.poll(&c, &NO).unwrap(), Poll::Unchanged));
    }

    /// The production case of a stopped validator: its web server answers 304 for the file it last wrote.
    #[test]
    fn an_export_answered_with_304_goes_stale_too() {
        use std::io::{BufRead, BufReader, Write};
        let body = format!(r#"{{"metadata": {{"generated": {}}}, "roas": [{{"asn": 2, "prefix": "10.0.0.0/8", "maxLength": 8, "ta": "x"}}]}}"#, now_unix() - 3600);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/roas.json", l.local_addr().unwrap());
        let conditional = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = conditional.clone();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut matches = false;
                let mut line = String::new();
                while r.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                    matches |= line.to_ascii_lowercase().replace(' ', "") == "if-none-match:\"v1\"\r\n";
                    line.clear();
                }
                let mut c = c;
                let _ = if matches {
                    seen.fetch_add(1, Relaxed);
                    write!(c, "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n")
                } else {
                    write!(c, "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                };
            }
        });
        let c = RpkiConfig { source: Source::Url(url), ..cfg(std::path::Path::new("x")) };
        let mut feed = Feed::default();
        assert!(matches!(feed.poll(&c, &NO).unwrap(), Poll::Changed(_)));
        assert!(matches!(feed.poll(&c, &NO).unwrap(), Poll::Unchanged));
        assert_eq!(conditional.load(Relaxed), 1, "the second poll was answered with 304");
        feed.built = Some(now_unix() - STALE_AFTER.as_secs() as i64 - 60);
        let Err(e) = feed.poll(&c, &NO) else { panic!("a 304 for an export now over 24 hours old passed as unchanged") };
        assert!(e.to_string().contains("stale: built 24h ago"), "{e}");
        assert_eq!(conditional.load(Relaxed), 2, "and that was a 304 as well");
    }

    /// A failed or panicking validator run is an error that sets the failure metric; nothing is
    /// published (plan Review Focus 2), and the clock is read once, before the run.
    /// Tests that read the process-wide run metrics take this, so that they do not see each other's runs.
    static RUN_METRICS: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    fn validator_cfg() -> RpkiConfig {
        RpkiConfig { source: Source::Validator(Box::new(irrd_rpki::Config::new("t", "c"))), ..cfg(std::path::Path::new("x")) }
    }

    /// rpki-client's JSON with `n` ROAs from each trust anchor, all distinct, built `age` seconds ago.
    fn vrps_json(counts: &[(&str, usize)], age: i64) -> Vec<u8> {
        let mut roas = Vec::new();
        let mut i = 0usize;
        for &(ta, n) in counts {
            for _ in 0..n {
                roas.push(format!(r#"{{"asn": 65000, "prefix": "10.{}.{}.0/24", "maxLength": 24, "ta": "{ta}"}}"#, i / 256, i % 256));
                i += 1;
            }
        }
        format!(r#"{{"metadata": {{"generated": {}}}, "roas": [{}]}}"#, now_unix() - age, roas.join(",")).into_bytes()
    }

    /// A completed run that produced `json`, with `failed` repositories served from the cache.
    fn completed(json: Vec<u8>, failed: u64) -> impl Fn(&irrd_rpki::Config, i64, &AtomicBool) -> Result<irrd_rpki::Run, irrd_rpki::fetch::Error> {
        move |_, _, _| {
            let mut fetch = irrd_rpki::fetch::FetchStats::default();
            fetch.by_method_outcome.insert(("rrdp", "ok"), 10);
            if failed > 0 {
                fetch.by_method_outcome.insert(("rrdp", "failed"), failed);
            }
            for i in 0..10 {
                fetch.repos.push(irrd_rpki::fetch::RepoOutcome { uri: format!("https://ok{i}/"), method: "rrdp", outcome: "ok", reason: None });
            }
            for i in 0..failed {
                let reason = Some("connection refused".to_string());
                fetch.repos.push(irrd_rpki::fetch::RepoOutcome { uri: format!("https://down{i}/"), method: "rrdp", outcome: "failed", reason });
            }
            Ok(irrd_rpki::Run::for_tests(json.clone(), fetch))
        }
    }

    #[test]
    fn accepted_run_sets_summary() {
        let _g = RUN_METRICS.lock();
        let mut feed = Feed::default();
        // Two router keys of ripe, in the run's JSON.
        let mut json = vrps_json(&[("ripe", 100), ("arin", 100)], 60);
        json.truncate(json.len() - 1);
        json.extend_from_slice(
            br#", "bgpsec_keys": [{"asn": 65000, "ski": "AB", "pubkey": "MFkw", "ta": "ripe"}, {"asn": 65001, "ski": "CD", "pubkey": "MFkx", "ta": "ripe"}]}"#,
        );
        let run = |json: Vec<u8>, failed: u64| move |c: &irrd_rpki::Config, t: i64, x: &AtomicBool| completed(json.clone(), failed)(c, t, x);
        let json_again = json.clone();
        feed.poll_with(&validator_cfg(), &NO, &run(json, 2)).unwrap();
        let first = SUMMARY.lock().clone().expect("an accepted run sets the summary");
        assert_eq!(first.repos_by_outcome["rrdp/ok"], 10);
        assert_eq!(first.repos_by_outcome["rrdp/failed"], 2);
        assert_eq!(first.repos_not_synced.len(), 2);
        assert!(first.repos_not_synced.iter().all(|r| r.outcome == "failed" && r.reason.is_some()));
        assert!(first.finished_ms > 0);
        let ripe = first.tas.iter().find(|t| t.0 == "ripe").expect("ripe");
        assert_eq!(ripe.3, 2, "router keys of the run's TA: {:?}", first.tas);
        // (a test run carries no per-TA counts of its own, so a TA without router keys is not listed)
        assert_eq!(first.tas.len(), 1, "{:?}", first.tas);
        let j = serde_json::to_value(&*first).unwrap();
        assert_eq!(j["repos_by_outcome"]["rrdp/failed"], 2);

        // The same output again is unchanged: the summary is the new run's, with the router keys kept.
        let json = json_again;
        assert!(matches!(feed.poll_with(&validator_cfg(), &NO, &run(json, 0)), Ok(Poll::Unchanged)));
        let second = SUMMARY.lock().clone().unwrap();
        assert!(!Arc::ptr_eq(&first, &second) && second.repos_not_synced.is_empty());
        assert_eq!(second.tas.iter().find(|t| t.0 == "ripe").map(|t| t.3), Some(2));

        // A refused run leaves the summary as it was.
        let before = SUMMARY.lock().clone().unwrap();
        let Err(_) = poll_run(&mut feed, &[("ripe", 10), ("arin", 100)], 5) else { panic!("partial set published") };
        assert!(Arc::ptr_eq(&before, SUMMARY.lock().as_ref().unwrap()), "a refused run changed the summary");
    }

    fn poll_run(feed: &mut Feed, counts: &[(&str, usize)], failed: u64) -> Result<Poll> {
        feed.poll_with(&validator_cfg(), &NO, &completed(vrps_json(counts, 60), failed))
    }

    fn changed(p: Result<Poll>) -> usize {
        match p {
            Ok(Poll::Changed(e)) => e.roas.len(),
            Ok(Poll::Unchanged) => panic!("unchanged"),
            Err(e) => panic!("{e:#}"),
        }
    }

    #[test]
    fn a_run_with_failed_fetches_and_a_drop_is_not_published() {
        let _g = RUN_METRICS.lock();
        let mut feed = Feed::default();
        assert_eq!(changed(poll_run(&mut feed, &[("ripe", 100), ("arin", 100)], 0)), 200);
        // Failed fetches, and 7.5% fewer: within the thresholds, published.
        assert_eq!(changed(poll_run(&mut feed, &[("ripe", 85), ("arin", 100)], 3)), 185);
        assert_eq!(m::RPKI_RUN_SUCCESS.get(), 1);
        // Failed fetches, and 15% fewer than the set in use (185): refused.
        let (refused, hash, built) = (m::RPKI_PUBLISH_REFUSED.get(), feed.hash, feed.built);
        let Err(e) = poll_run(&mut feed, &[("ripe", 57), ("arin", 100)], 2) else { panic!("partial set published") };
        let e = format!("{e:#}");
        assert!(e.contains("2 repositories not synced") && e.contains("157 VRPs") && e.contains("185"), "{e}");
        assert_eq!(m::RPKI_RUN_SUCCESS.get(), 0);
        assert_eq!(m::RPKI_PUBLISH_REFUSED.get(), refused + 1);
        // Nothing of the refused run is kept: the set in use is still the one compared with, and its age
        // still counts from its own build time.
        assert_eq!((feed.hash, feed.built), (hash, built));
        assert_eq!(feed.published.as_ref().map(|p| p.total), Some(185));
        // The next run, complete again, is published.
        assert_eq!(changed(poll_run(&mut feed, &[("ripe", 90), ("arin", 100)], 0)), 190);
        assert_eq!(m::RPKI_RUN_SUCCESS.get(), 1);
    }

    #[test]
    fn a_run_without_failed_fetches_is_published_whatever_it_drops() {
        let _g = RUN_METRICS.lock();
        let mut feed = Feed::default();
        changed(poll_run(&mut feed, &[("ripe", 100), ("arin", 100)], 0));
        // A real drop: every repository synced.
        assert_eq!(changed(poll_run(&mut feed, &[("ripe", 10)], 0)), 10);
        assert_eq!(m::RPKI_RUN_SUCCESS.get(), 1);
    }

    #[test]
    fn a_first_run_is_published_whatever_failed() {
        let _g = RUN_METRICS.lock();
        let mut feed = Feed::default();
        assert_eq!(changed(poll_run(&mut feed, &[("ripe", 5)], 40)), 5);
        // A set restored from storage counts as published, its trust anchors unknown or known.
        let mut feed = Feed::default();
        feed.set_published(Some(Published { total: 200, by_ta: Default::default(), since: Some(now_unix()) }));
        assert!(poll_run(&mut feed, &[("ripe", 150)], 1).is_err(), "25% below the restored set");
        assert_eq!(changed(poll_run(&mut feed, &[("ripe", 190)], 1)), 190);
    }

    #[test]
    fn a_trust_anchor_that_collapses_is_refused() {
        let _g = RUN_METRICS.lock();
        let mut feed = Feed::default();
        changed(poll_run(&mut feed, &[("ripe", 1000), ("arin", 100)], 0));
        // 5% fewer in total, but ARIN keeps less than half of its VRPs while a repository failed.
        let Err(e) = poll_run(&mut feed, &[("ripe", 1000), ("arin", 40)], 1) else { panic!("collapsed trust anchor published") };
        let e = format!("{e:#}");
        assert!(e.contains("arin 100 -> 40") && !e.contains("ripe 1000"), "{e}");
        // Gone entirely counts too.
        let Err(e) = poll_run(&mut feed, &[("ripe", 1050)], 1) else { panic!("vanished trust anchor published") };
        assert!(format!("{e:#}").contains("arin 100 -> 0"), "{e:#}");
        // Half exactly is kept; without failed fetches, any collapse is published.
        assert_eq!(changed(poll_run(&mut feed, &[("ripe", 1000), ("arin", 50)], 1)), 1050);
        assert_eq!(changed(poll_run(&mut feed, &[("ripe", 1000), ("arin", 1)], 0)), 1001);
        // A set in use whose trust anchors are not named (an export with empty `ta`): the total only.
        feed.set_published(Some(Published { total: 1000, by_ta: [(String::new(), 1000)].into(), since: Some(now_unix()) }));
        assert_eq!(changed(poll_run(&mut feed, &[("ripe", 950)], 1)), 950);
    }

    #[test]
    fn a_refused_run_does_not_restart_the_24_hour_clock() {
        let _g = RUN_METRICS.lock();
        let mut feed = Feed::default();
        let c = validator_cfg();
        // The set in use was built 20 hours ago: the next run (an hour's wait and at most an hour's run) is
        // still in time.
        let old = vrps_json(&[("ripe", 100)], 20 * 3600);
        changed(feed.poll_with(&c, &NO, &completed(old.clone(), 0)));
        let built = feed.built.unwrap();
        // A fresh but partial run after failed fetches: refused, and the set keeps its age.
        assert!(poll_run(&mut feed, &[("ripe", 10)], 1).is_err());
        assert_eq!(feed.built, Some(built));
        // Four hours and more on, the same old output again is stale, not "unchanged".
        feed.built = Some(built - 4 * 3600 - 60);
        let Err(e) = feed.poll_with(&c, &NO, &completed(old, 0)) else { panic!("stale set kept") };
        assert!(e.to_string().contains("stale"), "{e:#}");
    }

    #[test]
    fn repeated_refusals_end_in_a_publish_before_the_set_goes_stale() {
        let _g = RUN_METRICS.lock();
        let mut feed = Feed::default();
        changed(poll_run(&mut feed, &[("ripe", 100), ("arin", 100)], 0));
        let age = |feed: &mut Feed, secs: i64| feed.published.as_mut().unwrap().since = Some(now_unix() - secs);
        // Import interval 1 h, run limit 1 h (validator_cfg): a set in use younger than 22 h can wait for the
        // next run, so a partial run after failed fetches is refused...
        for secs in [3600, 12 * 3600, 21 * 3600] {
            age(&mut feed, secs);
            assert!(poll_run(&mut feed, &[("ripe", 100)], 3).is_err(), "refused at {secs} s");
        }
        // ...but once the next run could end after the 24 hours, refusing would end in no ROAs at all: the
        // partial set is published (with a warning), and becomes the set in use.
        age(&mut feed, 22 * 3600 + 60);
        let refused = m::RPKI_PUBLISH_REFUSED.get();
        assert_eq!(changed(poll_run(&mut feed, &[("ripe", 100)], 3)), 100);
        assert_eq!(m::RPKI_PUBLISH_REFUSED.get(), refused);
        assert_eq!(m::RPKI_RUN_SUCCESS.get(), 1);
        assert_eq!(feed.published.as_ref().map(|p| p.total), Some(100));
        // A longer interval or run limit moves that point earlier.
        let mut feed = Feed::default();
        changed(poll_run(&mut feed, &[("ripe", 100), ("arin", 100)], 0));
        age(&mut feed, 12 * 3600);
        let slow = RpkiConfig { import_interval: Duration::from_secs(12 * 3600), ..validator_cfg() };
        assert_eq!(changed(feed.poll_with(&slow, &NO, &completed(vrps_json(&[("ripe", 100)], 60), 3))), 100);
    }

    #[test]
    fn a_fresh_feed_keeps_the_set_in_use() {
        let _g = RUN_METRICS.lock();
        let mut feed = Feed::default();
        changed(poll_run(&mut feed, &[("ripe", 100), ("arin", 100)], 0));
        // After a failed poll task the upstream is forgotten, but not what is published: the guard stays.
        let mut feed = feed.fresh();
        assert_eq!((feed.hash, feed.built), (None, None));
        assert_eq!(feed.published.as_ref().map(|p| p.total), Some(200));
        assert!(poll_run(&mut feed, &[("ripe", 100)], 1).is_err());
    }

    #[test]
    fn stored_roas_come_with_the_count_by_trust_anchor() {
        let d = tempfile::tempdir().unwrap();
        let store = store(&d);
        let all = [roa("10.0.0.0/8", 1, 8), roa("192.0.2.0/24", 2, 24), Roa { trust_anchor: "arin".into(), ..roa("198.51.100.0/24", 3, 24) }];
        write_all(&store, &all, DEFAULT_PSEUDO_IRR_REMARKS, 1 << 16, &NO).unwrap();
        // A store written before the counts were kept: the total only.
        let (_, since, p) = stored_published(&store).unwrap();
        assert_eq!(p, Published { total: 3, by_ta: Default::default(), since: Some(since) });
        let at = now_unix() - 60;
        set_published(&store, at, &all).unwrap();
        drop(store);
        let store = self::store(&d);
        let (roas, since, p) = stored_published(&store).unwrap();
        assert_eq!((roas.len(), since), (3, at));
        assert_eq!(p, Published { total: 3, by_ta: [("arin".to_string(), 1), ("ta".to_string(), 2)].into(), since: Some(at) });
        assert!(!serde_json::to_string(&irrd_storage::SourceState::default()).unwrap().contains("roas_by_ta"));
    }

    #[test]
    fn a_validator_run_that_fails_or_panics_is_an_error_and_counts() {
        let _g = RUN_METRICS.lock();
        use irrd_rpki::fetch::Error;
        let c = irrd_rpki::Config::new("/nonexistent/tals", "/nonexistent/cache");
        m::RPKI_RUN_SUCCESS.set(1);
        let before = now_unix();
        let mut seen = 0;
        let e = validate(&c, &NO, |_, now, _| {
            seen = now;
            Err(Error::Busy("/nonexistent/cache".into()))
        })
        .unwrap_err();
        assert!(seen >= before && seen <= now_unix(), "now is read at the start: {seen}");
        assert!(e.to_string().contains("another run is using the cache"), "{e}");
        assert_eq!(m::RPKI_RUN_SUCCESS.get(), 0);

        m::RPKI_RUN_SUCCESS.set(1);
        let e = validate(&c, &NO, |_, _, _| Err(Error::TrustAnchors(vec!["ripe.tal".into()]))).unwrap_err();
        assert!(e.to_string().contains("ripe.tal"), "{e}");
        assert_eq!(m::RPKI_RUN_SUCCESS.get(), 0);

        m::RPKI_RUN_SUCCESS.set(1);
        let e = validate(&c, &NO, |_, _, _| panic!("walk blew up")).unwrap_err();
        assert!(e.to_string().contains("panicked: walk blew up"), "{e}");
        assert_eq!(m::RPKI_RUN_SUCCESS.get(), 0);
    }

    /// A build time ahead of the clock (the validator's, or ours) must not put off the 24-hour rule.
    #[test]
    fn a_build_time_in_the_future_counts_from_the_fetch() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("roas.json");
        let ahead = now_unix() + 30 * 24 * 3600;
        std::fs::write(&file, format!(r#"{{"metadata": {{"generated": {ahead}}}, "roas": [{{"asn": 2, "prefix": "10.0.0.0/8", "maxLength": 8, "ta": "x"}}]}}"#)).unwrap();
        let mut feed = Feed::default();
        let before = now_unix();
        let Poll::Changed(e) = feed.poll(&cfg(&file), &NO).unwrap() else { panic!("first poll loads") };
        let built = e.built_unix.unwrap();
        assert!((before..=now_unix()).contains(&built), "{built}, not {ahead}");
        assert_eq!(feed.built, Some(built));
    }

    #[test]
    fn stored_roas_come_with_their_age() {
        let d = tempfile::tempdir().unwrap();
        let store = store(&d);
        assert!(stored(&store).unwrap().0.is_empty());
        // A store written before the time was kept: the time of the write stands in, with no migration.
        let before = now_unix();
        write_all(&store, &[roa("10.0.0.0/8", 1, 8)], DEFAULT_PSEUDO_IRR_REMARKS, 1 << 16, &NO).unwrap();
        assert_eq!(store.source_state(PSEUDO_SOURCE).unwrap().roas_since, None);
        let (roas, since) = stored(&store).unwrap();
        assert_eq!(roas.len(), 1);
        assert!((before..=now_unix()).contains(&since) && !stale(since), "{since}");
        // The build time survives a restart and later writes, and tells stale from fresh.
        let old = now_unix() - STALE_AFTER.as_secs() as i64 - 1;
        set_since(&store, old).unwrap();
        let all = [roa("10.0.0.0/8", 1, 8), roa("192.0.2.0/24", 2, 24)];
        write_changes(&store, &all, &all[1..], &[], 1, DEFAULT_PSEUDO_IRR_REMARKS, 1 << 16, &NO).unwrap();
        drop(store);
        let store = self::store(&d);
        let (roas, since) = stored(&store).unwrap();
        assert_eq!((roas.len(), since), (2, old));
        assert!(stale(since) && !stale(old + 3600));
        // Other sources' state is stored as it was.
        assert!(!serde_json::to_string(&irrd_storage::SourceState::default()).unwrap().contains("roas_since"));
    }

    #[test]
    fn changes_are_written_in_place_and_indexes_follow() {
        let d = tempfile::tempdir().unwrap();
        let store = store(&d);
        let r = "1.1.1.0/24";
        let host = roa("5.1.81.139/32", 202010, 32);
        let all = vec![roa(r, 13335, 24), roa(r, 13335, 25), roa("2001:db8::/32", 65000, 48), host.clone(), roa("2001:db8::1/128", 1, 128)];
        // No data yet: a full import.
        assert!(write_changes(&store, &all, &all, &[], 0, DEFAULT_PSEUDO_IRR_REMARKS, 1 << 16, &NO).unwrap().is_empty(), "full import: no events");
        let rd = store.reader().unwrap();
        let o = rd.get(PSEUDO_SOURCE, ObjectClass::Route, "5.1.81.139AS202010/ML32").unwrap().expect("host ROA stored");
        assert!(o.text.starts_with("route:          5.1.81.139\n"), "IRRd's text: {}", o.text);
        assert!(rd.get(PSEUDO_SOURCE, ObjectClass::Route, "1.1.1.0/24AS13335/ML25").unwrap().is_some(), "same prefix and origin, own key");
        drop(rd);
        assert_eq!(keys(&store).len(), 5);

        // In place: the host ROA and one /24 go, one arrives. Indexes must follow, including for the
        // bare-address object.
        let new = roa("192.0.2.0/24", 64500, 24);
        let after: Vec<Roa> = vec![roa(r, 13335, 24), roa("2001:db8::/32", 65000, 48), roa("2001:db8::1/128", 1, 128), new.clone()];
        let ev = write_changes(&store, &after, &[new], &[host, roa(r, 13335, 25)], 7, DEFAULT_PSEUDO_IRR_REMARKS, 1 << 16, &NO).unwrap();
        let mut seen: Vec<_> = ev.iter().map(|e| (e.op.as_str(), e.pk.as_deref().unwrap_or(""), e.serial)).collect();
        seen.sort();
        assert_eq!(seen, [
            ("ADD", "1.1.1.0/24AS13335/ML24", 7),
            ("ADD", "192.0.2.0/24AS64500/ML24", 7),
            ("DEL", "1.1.1.0/24AS13335/ML25", 7),
            ("DEL", "5.1.81.139AS202010/ML32", 7),
        ], "events numbered with the RTR serial");
        assert_eq!(keys(&store), [
            ("1.1.1.0/24".to_string(), 13335, 24),
            ("192.0.2.0/24".to_string(), 64500, 24),
            ("2001:db8::/32".to_string(), 65000, 48),
            ("2001:db8::1/128".to_string(), 1, 128),
        ]);
        let rd = store.reader().unwrap();
        let mut found = vec![];
        rd.ip_exact(PSEUDO_SOURCE, irrd_core::Prefix::parse("5.1.81.139/32").unwrap().range(), &mut |_, pk| {
            found.push(pk.to_string());
            true
        })
        .unwrap();
        assert!(found.is_empty(), "prefix index entry gone: {found:?}");
        let mut origins = vec![];
        rd.origin_prefixes(PSEUDO_SOURCE, 13335, None, &mut |p| origins.push(p.to_string())).unwrap();
        assert_eq!(origins, ["1.1.1.0/24"]);
        rd.origin_prefixes(PSEUDO_SOURCE, 64500, None, &mut |p| origins.push(p.to_string())).unwrap();
        assert_eq!(origins, ["1.1.1.0/24", "192.0.2.0/24"], "added object indexed");

        // Cancelled during a full rewrite: nothing changes.
        assert!(write_all(&store, &[roa("10.0.0.0/8", 3, 8)], DEFAULT_PSEUDO_IRR_REMARKS, 1 << 16, &AtomicBool::new(true)).is_err());
        assert_eq!(keys(&store).len(), 4);
    }

    #[test]
    fn dashboard_status_follows_polls() {
        let c = cfg(std::path::Path::new("/nonexistent"));
        configured(&c, &["[::]:8282".into()]);
        import_started();
        assert!(STATUS.lock().as_ref().unwrap().importing);
        record(Outcome::Changed { roas: 1, aspas: 2 }, Duration::from_secs(60));
        let s = STATUS.lock().clone().unwrap();
        assert!(!s.importing && (s.roas, s.aspas) == (1, 2) && s.last_change_ms.is_some() && s.next_import_ms.is_some() && s.last_error.is_none());
        record(Outcome::Failed(&anyhow::anyhow!("feed down")), Duration::from_secs(60));
        let s = STATUS.lock().clone().unwrap();
        assert_eq!((s.roas, s.last_error.as_deref()), (1, Some("feed down")), "failure keeps the ROA count");
        record(Outcome::Unchanged, Duration::from_secs(60));
        assert!(STATUS.lock().as_ref().unwrap().last_error.is_none());
    }
}
