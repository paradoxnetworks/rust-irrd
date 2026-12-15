//! One run of the relying party: fetch, validate, commit, output. A port of rpki-client 9.7's run:
//! `main.c` (`main`'s loop and its timeouts, the end of the run), and the fetch half of `repo.c`
//! (`ta_lookup`, `ta_get`, `ta_fetch`, `repo_lookup`, `rsync_get`, `rrdp_get`, `rsync_finish`,
//! `rrdp_finish`, `http_finish`, `repo_done`, `repo_check_timeout`, `repo_abort`, `repo_fail`).
//!
//! Validation and fetching interleave as in rpki-client: the walk ([`crate::validate`]) asks for a
//! repository when it first meets it (`repo_lookup`), the sync starts at once, and the entities of that
//! repository wait in its queue (`repo_queued`) while the walk goes on with others; when the sync is over
//! (`repo_done`) they are processed (`entityq_flush`). Each repository is synced once per run; transports
//! are shared as in rpki-client (one RRDP sync per notification URI, one rsync per module URI).
//!
//! Transport choice and fallback (`repo_lookup`, `repo_done`): RRDP if the CA names a notification URI,
//! rsync otherwise and whenever RRDP fails (unless fetching stopped, `nofetch`); a repository whose rsync
//! fails is validated from its valid tree, the last good copy. A trust anchor's URIs are tried in TAL order
//! (`ta_fetch`); when all fail, the cached certificate is used.
//!
//! Timeouts (`main.c`, `repo.c`; [`Limits`]):
//! - every repository has an alarm, `repo_timeout` after it was looked up (`repo_alloc`) and again after a
//!   fallback (`repo_fail`); when it rings, the sync is aborted (`repo_abort`) and handled as a failure;
//! - the deadline, `timeout - repo_timeout / 2` after the start: from then on nothing is fetched
//!   (`nofetch`), every sync still running is aborted, and repositories come from the cache;
//! - the hard timeout, `timeout` after the start (`alarm(timeout)`, "excessive runtime"): the run fails.
//!
//! These are enforced through the `cancel` flag every sync checks between reads, so a server that sends a
//! byte just inside the per-read I/O timeout cannot hold a sync longer than its repository's alarm.
//!
//! Threading (rpki-client runs a process per transport): syncs run on `max_parallel` worker threads; the
//! walk, the bookkeeping above and the commit run on the calling thread. A worker runs one sync at a time
//! from a FIFO queue. See [`DEFAULT_MAX_PARALLEL`] for the bound.
//!
//! Failure semantics (the design's): a run in which a trust anchor certificate is unavailable both live and
//! cached (absent, or the cached file cannot be read: an I/O error, not a regular file) fails ([`Error::TrustAnchors`]) and changes nothing in the valid tree: `commit_valid` would delete
//! that TAL's tree. Every other completed run commits and publishes, even when every fetch failed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::durable::sync_dir;
use crate::output::{self, RunInfo};
use crate::rrdp::{self, http::Fetched, Http};
use crate::rsync;
use crate::validate::{
    self, commit_valid, lstat, publish_ta_counts, CommitStats, Fresh, Lstat, Output, Source, Stats, TrustAnchor,
    Withdrawn, TALSZ_MAX,
};

/// Worker threads for syncs. rpki-client bounds its transports separately: 16 rsync processes
/// (`extern.h` `MAX_RSYNC_REQUESTS`), 64 HTTP connections (`MAX_HTTP_REQUESTS`) and 32 RRDP sessions
/// (`rrdp.c` `MAX_SESSIONS`). One pool at the smallest of these: a sync is disk-bound as much as
/// network-bound here (every object is a file write, made durable by one `syncfs` before the repository's
/// commit point, and a delta sync hard-links the whole repository first), so more threads mostly add disk
/// contention; 16 still overlaps the slow repositories.
pub const DEFAULT_MAX_PARALLEL: usize = 16;

/// The file that marks a directory as the validator's cache (ruling R24). The commit deletes everything in
/// the cache that the run did not use, so a run refuses a non-empty directory without this file: it may be
/// anything (the IRR database, a home directory) given as the cache by mistake. A run creates it in an
/// empty or missing directory; the cleanup keeps it.
pub const CACHE_MARKER: &str = ".irrd-rpki-cache";

/// `main.c` `timeout`: the default of `-s`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// `extern.h` `MAX_REPO_PER_TAL`.
pub const MAX_REPO_PER_TAL: usize = 1000;

/// How often the waiting walk looks at the alarms and the cancel flag (rpki-client's `poll` timeout is the
/// next alarm; this also bounds how late a cancel is seen).
const TICK: Duration = Duration::from_millis(50);

/// What bounds a run. [`Limits::default`] is rpki-client 9.7's.
#[derive(Clone, Debug)]
pub struct Limits {
    /// `main.c` `timeout` (`-s`): the hard limit of a run; `None` for none (`-s 0`).
    pub timeout: Option<Duration>,
    /// `main.c` `repo_timeout`: how long one repository may sync (`timeout / 4`, a day with no timeout).
    pub repo_timeout: Duration,
    /// `extern.h` `MAX_REPO_PER_TAL`: past this many repositories under one TAL, fetching stops.
    pub max_repo_per_tal: usize,
    pub rrdp: rrdp::Limits,
    pub rsync: rsync::Limits,
}

impl Limits {
    /// The limits of `rpki-client -s <timeout>` (`main.c`: `repo_timeout = timeout / 4` in whole seconds;
    /// with 0, no timeout and `repo_timeout` of a day).
    pub fn with_timeout(timeout: Duration) -> Limits {
        let secs = timeout.as_secs();
        let (timeout, repo_timeout) =
            if secs == 0 { (None, Duration::from_secs(24 * 60 * 60)) } else { (Some(Duration::from_secs(secs)), Duration::from_secs(secs / 4)) };
        Limits {
            timeout,
            repo_timeout,
            max_repo_per_tal: MAX_REPO_PER_TAL,
            rrdp: rrdp::Limits::default(),
            rsync: rsync::Limits::default(),
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Limits::with_timeout(DEFAULT_TIMEOUT)
    }
}

/// A run's configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// The `*.tal` files of this directory are the TALs (`main.c` `tal_load_default`; names starting with
    /// `.` are not, as `fnmatch(.., FNM_PERIOD)`), in name order.
    pub tal_dir: PathBuf,
    /// The repository cache (rpki-client's `-d`), created if missing.
    pub cache_dir: PathBuf,
    pub limits: Limits,
    /// Syncs at once (at least 1).
    pub max_parallel: usize,
}

impl Config {
    pub fn new(tal_dir: impl Into<PathBuf>, cache_dir: impl Into<PathBuf>) -> Config {
        Config {
            tal_dir: tal_dir.into(),
            cache_dir: cache_dir.into(),
            limits: Limits::default(),
            max_parallel: DEFAULT_MAX_PARALLEL,
        }
    }
}

/// What the syncs of a run did. The transport counters are rpki-client's (`struct stats`: `rsync_repos`,
/// `rsync_fails`, `rrdp_repos`, `rrdp_fails`, `http_repos`), and `http_fails` counts trust anchor HTTPS
/// failures, which rpki-client does not count.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FetchStats {
    pub rsync_repos: u64,
    pub rsync_fails: u64,
    pub rrdp_repos: u64,
    pub rrdp_fails: u64,
    pub http_repos: u64,
    pub http_fails: u64,
    /// Syncs that panicked (each also counted as a failure of its transport).
    pub panics: u64,
    /// Repositories of the run (trust anchors included) by the method that last served them
    /// (`repo_proto`: `https`, `rsync`, `rrdp`, or `none` when fetching had stopped) and the outcome (`ok`
    /// as `repo_synced`, `failed` when the cache was used instead, `cache` when nothing was fetched).
    pub by_method_outcome: BTreeMap<(&'static str, &'static str), u64>,
    /// Each repository counted in `by_method_outcome`, with the same method and outcome.
    pub repos: Vec<RepoOutcome>,
}

/// One repository's outcome in a run (the entry of `by_method_outcome` it is counted in).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RepoOutcome {
    pub uri: String,
    pub method: &'static str,
    pub outcome: &'static str,
    /// Why the sync failed (the error as logged, cut to 200 characters), or why nothing was fetched; `None`
    /// for `ok`.
    pub reason: Option<String>,
}

impl FetchStats {
    /// Repositories the run did not sync, so that it used their cached copy (empty on a cold start): every
    /// outcome but `ok`, that is `failed` (the sync failed) and `cache` (not fetched at all: past the run's
    /// deadline or `MAX_REPO_PER_TAL`). A transport that failed over to another that worked (RRDP to rsync)
    /// is not counted.
    pub fn unsynced_repositories(&self) -> u64 {
        self.by_method_outcome.iter().filter(|((_, outcome), _)| *outcome != "ok").map(|(_, n)| n).sum()
    }
}

/// The result of a completed run.
#[derive(Clone, Debug)]
pub struct Run {
    /// rpki-client's JSON output ([`output::json_with`]).
    pub json: Vec<u8>,
    pub output_stats: Stats,
    pub elapsed: Duration,
    pub fetch: FetchStats,
    /// What the commit did to the cache.
    pub cachedir: CommitStats,
    /// Bytes of the files in the cache after the commit.
    pub cache_bytes: u64,
    /// (TAL, VRPs, ASPAs).
    ta_counts: Vec<(String, i64, i64)>,
}

impl Run {
    /// (TAL, VRPs, ASPAs), in TAL name order.
    pub fn ta_counts(&self) -> &[(String, i64, i64)] {
        &self.ta_counts
    }

    /// A run with this output and these fetch counters, for tests of what callers do with a run.
    #[cfg(any(test, feature = "test-util"))]
    pub fn for_tests(json: Vec<u8>, fetch: FetchStats) -> Run {
        Run {
            json,
            output_stats: Stats::default(),
            elapsed: Duration::ZERO,
            fetch,
            cachedir: CommitStats::default(),
            cache_bytes: 0,
            ta_counts: Vec::new(),
        }
    }

    /// Set the run's metrics: `irrd_rpki_repos{method,outcome}`, `irrd_rpki_run_seconds`,
    /// `irrd_rpki_cache_bytes`, `irrd_rpki_vrps{ta}`, `irrd_rpki_aspas{ta}`. The caller does it once it
    /// accepts the run's output.
    pub fn publish_metrics(&self) {
        irrd_metrics::RPKI_REPOS.reset();
        for (&(method, outcome), &n) in &self.fetch.by_method_outcome {
            irrd_metrics::RPKI_REPOS.with_label_values(&[method, outcome]).set(n as i64);
        }
        irrd_metrics::RPKI_RUN_SECONDS.set(self.elapsed.as_secs() as i64);
        irrd_metrics::RPKI_CACHE_BYTES.set(i64::try_from(self.cache_bytes).unwrap_or(i64::MAX));
        publish_ta_counts(&self.ta_counts);
    }
}

/// Why a run produced no output. Nothing was committed to the cache's valid tree in any of these cases.
#[derive(Debug)]
pub enum Error {
    /// The configuration cannot be run (`max_parallel` of 0).
    Config(String),
    /// No `*.tal` file in the TAL directory (`main.c`: "no TAL files found").
    NoTals(PathBuf),
    /// More than [`TALSZ_MAX`] TALs.
    TooManyTals(usize),
    /// A TAL or its constraints file could not be loaded.
    Tal { file: String, reason: String },
    /// Another run on the same cache is in progress in this process.
    Busy(PathBuf),
    /// `cancel` was set.
    Cancelled,
    /// The hard timeout passed (`main.c`: "excessive runtime").
    Timeout(Duration),
    /// These TALs' trust anchor certificates were unavailable both live and cached. An invalid trust anchor
    /// is not an error: that TAL contributes nothing and the others carry on.
    TrustAnchors(Vec<String>),
    /// The cache could not be read or written.
    Io(String),
    /// The cache directory is not empty and has no [`CACHE_MARKER`]: not known to be a dedicated cache.
    NotACache(PathBuf),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(s) => write!(f, "configuration: {s}"),
            Error::NoTals(d) => write!(f, "no TAL files found in {}", d.display()),
            Error::TooManyTals(n) => write!(f, "too many TALs ({n}, at most {TALSZ_MAX})"),
            Error::Tal { file, reason } => write!(f, "{file}: {reason}"),
            Error::Busy(d) => write!(f, "{}: another run is using the cache", d.display()),
            Error::Cancelled => f.write_str("cancelled"),
            Error::Timeout(t) => write!(f, "excessive runtime ({} seconds), giving up", t.as_secs()),
            Error::TrustAnchors(t) => write!(f, "trust anchor certificate unavailable: {}", t.join(", ")),
            Error::Io(s) => write!(f, "cache: {s}"),
            Error::NotACache(d) => write!(
                f,
                "{}: not empty and no {CACHE_MARKER} file in it; refusing to use it as the RPKI cache, as everything \
                 in the cache that a run does not use is deleted. If this directory really is a dedicated RPKI \
                 cache, create an empty {CACHE_MARKER} file in it",
                d.display()
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<validate::Error> for Error {
    fn from(e: validate::Error) -> Error {
        match e {
            validate::Error::Cancelled => Error::Cancelled,
            validate::Error::TooManyTals(n) => Error::TooManyTals(n),
            validate::Error::Tal { file, reason } => Error::Tal { file, reason },
        }
    }
}

/// One run with the production HTTPS client: fetch every repository reachable from the TALs in
/// `cfg.tal_dir`, validate at `now` (POSIX seconds), commit, and render rpki-client's JSON.
///
/// `now` is the validation time; the JSON's `buildtime` is `now` plus the run's elapsed time. The calling
/// thread does the walk; `cfg.max_parallel` threads do the syncs. Cancelling (`cancel`) stops the run
/// within about a read of every sync in progress, with [`Error::Cancelled`].
pub fn run(cfg: &Config, now: i64, cancel: &AtomicBool) -> Result<Run, Error> {
    let http = Http::new().map_err(|e| Error::Config(e.to_string()))?;
    run_inner(cfg, &http, now, cancel)
}

/// [`run`] with another HTTP client (tests: [`Http::https_as_plain_for_tests`]).
#[cfg(any(test, feature = "test-util"))]
pub fn run_with_http(cfg: &Config, http: &Http, now: i64, cancel: &AtomicBool) -> Result<Run, Error> {
    run_inner(cfg, http, now, cancel)
}

/// Sets the flag when dropped, also while unwinding.
struct SetOnDrop<'a>(&'a AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn run_inner(cfg: &Config, http: &Http, now: i64, cancel: &AtomicBool) -> Result<Run, Error> {
    let start = Instant::now();
    if cfg.max_parallel == 0 {
        return Err(Error::Config("max_parallel must be at least 1".into()));
    }
    let tas = load_tals(&cfg.tal_dir)?;
    std::fs::create_dir_all(&cfg.cache_dir).map_err(|e| Error::Io(format!("{}: {e}", cfg.cache_dir.display())))?;
    let _lock = CacheLock::take(&cfg.cache_dir)?;
    let cache = cfg.cache_dir.as_path();
    check_marker(cache)?;
    let mut limits = cfg.limits.clone();
    // The RRDP state's reset time: the run's time, not a second clock read.
    limits.rrdp.now = limits.rrdp.now.or(Some(now));
    let limits = &limits;
    let hard = limits.timeout.map(|t| start + t);
    // main.c: deadline = getmonotime() + timeout - repo_timeout / 2.
    let deadline = limits.timeout.map(|t| start + t.saturating_sub(limits.repo_timeout / 2));

    let run_cancel = AtomicBool::new(false);
    let finished = AtomicBool::new(false);
    let (job_tx, job_rx) = mpsc::channel::<Job>();
    let job_rx = Mutex::new(job_rx);
    let (out, fetch) = std::thread::scope(|s| {
        let (run_cancel, finished, job_rx) = (&run_cancel, &finished, &job_rx);
        // If the walk or the fetcher panics, the watchdog must still stop, or the scope (which joins every
        // thread before it re-raises the panic) would wait for it forever. Declared before the fetcher, so
        // the fetcher's own drop (which aborts every sync and lets the workers go) runs first.
        let _finished = SetOnDrop(finished);
        // The hard timeout and the caller's cancel, seen while the walk is busy too.
        s.spawn(move || {
            while !finished.load(Ordering::Relaxed) {
                if cancel.load(Ordering::Relaxed) || hard.is_some_and(|h| Instant::now() >= h) {
                    run_cancel.store(true, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let (done_tx, done_rx) = mpsc::channel::<JobDone>();
        for _ in 0..cfg.max_parallel {
            let done_tx = done_tx.clone();
            s.spawn(move || worker(job_rx, &done_tx, cache, http, limits));
        }
        drop(done_tx);
        let mut f = Fetcher::new(cache, &tas, limits, job_tx, done_rx, run_cancel, deadline);
        let out = validate::validate_with(cache, &tas, now, run_cancel, Box::new(&mut f));
        let (fetch, withdrawn) = f.shutdown();
        (out.map(|mut o| {
            o.withdrawn = withdrawn;
            o
        }), fetch)
    });
    let out = match out {
        Ok(o) => o,
        Err(validate::Error::Cancelled) if !cancel.load(Ordering::Relaxed) => {
            let t = limits.timeout.unwrap_or_default();
            tracing::error!("RPKI: excessive runtime ({} seconds), giving up", t.as_secs());
            return Err(Error::Timeout(t));
        }
        Err(e) => return Err(e.into()),
    };
    // A trust anchor that is there but invalid only takes its own TAL out (rpki-client; logged and counted
    // by the walk). One unavailable both live and cached fails the run: the commit would delete that TAL's
    // whole cache (design, ruling R20).
    if !out.stats.unavailable_tas.is_empty() {
        tracing::error!(tals = ?out.stats.unavailable_tas, "RPKI: trust anchor unavailable live and cached; nothing published");
        return Err(Error::TrustAnchors(out.stats.unavailable_tas.clone()));
    }
    for t in &out.stats.failed_tas {
        tracing::warn!(tal = %t, "RPKI: trust anchor invalid; this TAL contributes nothing");
    }
    finish(cache, out, fetch, start, now)
}

/// `main.c` after the loop: `repo_cleanup`, the times, the output.
fn finish(cache: &Path, out: Output, fetch: FetchStats, start: Instant, now: i64) -> Result<Run, Error> {
    let cachedir = commit_valid(cache, &out).map_err(|e| Error::Io(format!("{}: {e}", cache.display())))?;
    let elapsed = start.elapsed();
    let info = RunInfo { elapsed_secs: elapsed.as_secs(), cachedir: cachedir.clone() };
    let build_time = now.saturating_add(i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX));
    let json = output::json_with(&out, build_time, &info);
    let cache_bytes = du(cache);
    tracing::info!(
        vrps = out.vrps.len(),
        aspas = out.aspas.len(),
        seconds = elapsed.as_secs(),
        new_files = cachedir.new_files,
        del_files = cachedir.del_files,
        del_dirs = cachedir.del_dirs,
        extra_files = cachedir.extra_files,
        del_extra_files = cachedir.del_extra_files,
        invalid_withdrawn = cachedir.invalid_withdrawn,
        "RPKI: run complete"
    );
    Ok(Run { json, ta_counts: out.ta_counts(), output_stats: out.stats, elapsed, fetch, cachedir, cache_bytes })
}

/// The TALs of `dir`, in name order (`tal_load_default` takes `readdir` order; sorting makes runs
/// repeatable).
fn load_tals(dir: &Path) -> Result<Vec<TrustAnchor>, Error> {
    let rd = std::fs::read_dir(dir).map_err(|e| Error::Io(format!("{}: {e}", dir.display())))?;
    let mut names = vec![];
    for e in rd {
        let e = e.map_err(|e| Error::Io(format!("{}: {e}", dir.display())))?;
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with('.') && name.ends_with(".tal") {
            names.push(name);
        }
    }
    names.sort();
    if names.is_empty() {
        return Err(Error::NoTals(dir.to_path_buf()));
    }
    if names.len() > TALSZ_MAX {
        return Err(Error::TooManyTals(names.len()));
    }
    names.iter().map(|n| TrustAnchor::load(&dir.join(n)).map_err(Error::from)).collect()
}

/// Ruling R24: the cache must be marked as one ([`CACHE_MARKER`], a regular file), or be empty, in which case
/// it is marked now, durably, before anything else is written to it.
fn check_marker(cache: &Path) -> Result<(), Error> {
    let io = |e: std::io::Error| Error::Io(format!("{}: {e}", cache.display()));
    match lstat(cache, CACHE_MARKER).map_err(io)? {
        Lstat::Found(m) if m.is_file() => return Ok(()),
        Lstat::NoEnt => {}
        Lstat::Found(_) | Lstat::Symlink => return Err(Error::NotACache(cache.to_path_buf())),
    }
    if std::fs::read_dir(cache).map_err(io)?.next().is_some() {
        return Err(Error::NotACache(cache.to_path_buf()));
    }
    let mut f = std::fs::File::create_new(cache.join(CACHE_MARKER)).map_err(io)?;
    let text = "This directory is irrd's RPKI cache: everything in it that a validator run does not use is deleted.\n";
    crate::durable::write_durable(&mut f, text.as_bytes()).map_err(io)?;
    sync_dir(cache).map_err(io)
}

/// One run per cache directory in this process: two would sync into the same fresh trees and commit each
/// other's files away.
struct CacheLock(PathBuf);

static RUNNING: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

impl CacheLock {
    fn take(cache: &Path) -> Result<CacheLock, Error> {
        let p = std::fs::canonicalize(cache).map_err(|e| Error::Io(format!("{}: {e}", cache.display())))?;
        let mut r = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        if !r.insert(p.clone()) {
            return Err(Error::Busy(p));
        }
        Ok(CacheLock(p))
    }
}

impl Drop for CacheLock {
    fn drop(&mut self) {
        RUNNING.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
    }
}

/// Bytes of the regular files below `root`, symlinks not followed. What cannot be read is logged and left
/// out of the sum.
fn du(root: &Path) -> u64 {
    let mut total = 0;
    let mut dirs = vec![root.to_path_buf()];
    while let Some(d) = dirs.pop() {
        let rd = match std::fs::read_dir(&d) {
            Ok(rd) => rd,
            Err(e) => {
                tracing::warn!("RPKI: cache size: cannot read {}: {e}", d.display());
                continue;
            }
        };
        for e in rd {
            let e = match e {
                Ok(e) => e,
                Err(err) => {
                    tracing::warn!("RPKI: cache size: cannot read {}: {err}", d.display());
                    continue;
                }
            };
            match e.file_type() {
                Ok(t) if t.is_dir() => dirs.push(e.path()),
                Ok(t) if t.is_file() => match e.metadata() {
                    Ok(m) => total += m.len(),
                    Err(err) => tracing::warn!("RPKI: cache size: cannot stat {}: {err}", e.path().display()),
                },
                Ok(_) => {}
                Err(err) => tracing::warn!("RPKI: cache size: cannot stat {}: {err}", e.path().display()),
            }
        }
    }
    total
}

// ---------------------------------------------------------------------------------------------------
// Jobs: one sync on a worker thread

type JobId = u64;

enum JobKind {
    /// `http_fetch` of a trust anchor certificate into `<dir>/<file>`.
    TaHttps { uri: String, dir: PathBuf, file: String },
    /// `rsync_fetch(id, uri, basedir, NULL)` of a trust anchor certificate URI.
    TaRsync { uri: String, dest: PathBuf },
    /// `rrdp_fetch` of a notification URI.
    Rrdp { notify: String },
    /// `rsync_fetch(id, repouri, basedir, validdir)`: `--compare-dest` with the valid tree (`rsync.c`).
    Rsync { uri: String, dest: PathBuf, compare: PathBuf },
}

struct Job {
    id: JobId,
    kind: JobKind,
    cancel: Arc<AtomicBool>,
}

struct JobDone {
    id: JobId,
    /// What the sync did, or why it failed.
    result: Result<String, String>,
    /// The sync panicked (`result` says so too).
    panicked: bool,
    /// An RRDP sync's withdrawn URIs ([`rrdp::sync_tracked`]); empty for anything else and on failure.
    withdrawn: BTreeSet<String>,
}

fn worker(jobs: &Mutex<Receiver<Job>>, done: &Sender<JobDone>, cache: &Path, http: &Http, limits: &Limits) {
    loop {
        // The guard is dropped at the end of this statement: one idle worker waits on the channel, the
        // others on the lock, and none holds it while it syncs.
        let job = jobs.lock().unwrap_or_else(|e| e.into_inner()).recv();
        let Ok(job) = job else { return };
        // A panic in a sync (a bug that a repository's data reaches) fails that repository, which then
        // falls back like any failed sync; the worker and the run go on.
        let mut withdrawn = BTreeSet::new();
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_job(&job, cache, http, limits, &mut withdrawn)
        }));
        let (result, panicked) = match run {
            Ok(r) => (r, false),
            Err(p) => {
                let msg = p
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic".into());
                (Err(format!("sync panicked: {msg}")), true)
            }
        };
        if result.is_err() {
            withdrawn.clear();
        }
        if done.send(JobDone { id: job.id, result, panicked, withdrawn }).is_err() {
            return;
        }
    }
}

/// Where [`test_hooks::panic_at`] can make a run panic.
#[cfg(any(test, feature = "test-util"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanicSite {
    /// In a worker, at the start of a sync of a URI containing the needle.
    Sync,
    /// In the walk's thread, when the fetcher looks up a repository whose URI contains the needle.
    Lookup,
}

/// Panic injection for the tests of the run's panic handling. Not in production builds.
#[cfg(any(test, feature = "test-util"))]
pub mod test_hooks {
    use super::PanicSite;
    use std::sync::Mutex;

    static HOOKS: Mutex<Vec<(PanicSite, String)>> = Mutex::new(Vec::new());

    /// Panic at `site` for every URI that contains `needle` (tests pick a needle unique to them, such as
    /// a port, as tests of one binary run at once).
    pub fn panic_at(site: PanicSite, needle: &str) {
        HOOKS.lock().unwrap_or_else(|e| e.into_inner()).push((site, needle.to_string()));
    }

    pub(super) fn check(site: PanicSite, uri: &str) {
        let hit = HOOKS.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|(s, n)| *s == site && uri.contains(n.as_str()));
        if hit {
            panic!("injected test panic at {site:?} for {uri}");
        }
    }
}

fn run_job(
    job: &Job,
    cache: &Path,
    http: &Http,
    limits: &Limits,
    withdrawn: &mut BTreeSet<String>,
) -> Result<String, String> {
    #[cfg(any(test, feature = "test-util"))]
    {
        let uri = match &job.kind {
            JobKind::TaHttps { uri, .. } | JobKind::TaRsync { uri, .. } | JobKind::Rsync { uri, .. } => uri,
            JobKind::Rrdp { notify } => notify,
        };
        test_hooks::check(PanicSite::Sync, uri);
    }
    let cancel = &*job.cancel;
    let skipped = |uri: &str, r: &rsync::Report| {
        for (name, why) in &r.skipped {
            tracing::warn!(uri, file = %name, %why, "RPKI: rsync entry not fetched");
        }
    };
    match &job.kind {
        JobKind::Rrdp { notify } => match rrdp::sync_tracked(notify, cache, http, &limits.rrdp, cancel, withdrawn) {
            Ok(o) => Ok(format!("{o:?}")),
            Err(e) => Err(e.to_string()),
        },
        JobKind::Rsync { uri, dest, compare } => {
            match rsync::sync_with(uri, dest, Some(compare), &limits.rsync, cancel) {
                Ok(r) => {
                    skipped(uri, &r);
                    Ok(format!("{} files", r.changed))
                }
                Err(e) => Err(e.to_string()),
            }
        }
        JobKind::TaRsync { uri, dest } => match rsync::sync_with(uri, dest, None, &limits.rsync, cancel) {
            Ok(r) => {
                skipped(uri, &r);
                Ok(format!("{} files", r.changed))
            }
            Err(e) => Err(e.to_string()),
        },
        JobKind::TaHttps { uri, dir, file } => fetch_ta_https(job.id, uri, dir, file, http, limits, cancel),
    }
}

/// `ta_fetch`'s HTTP branch and `http_finish`: the body is streamed to a file of its own in the TA's fresh
/// tree, fsynced, and renamed to `<file>` only when complete (rpki-client writes `<file>` itself and unlinks
/// it on failure; a failed or aborted fetch here leaves nothing at `<file>`).
///
/// The body is capped at `MAX_FILE_SIZE` (`extern.h`), the most the walk loads of a certificate, instead of
/// rpki-client's `MAX_CONTENTLEN` (2 GiB) for any HTTP body. Deliberate divergence: an oversized certificate
/// fails this URI and the next one is tried; rpki-client would download it and then fail it as invalid.
fn fetch_ta_https(
    id: JobId,
    uri: &str,
    dir: &Path,
    file: &str,
    http: &Http,
    limits: &Limits,
    cancel: &AtomicBool,
) -> Result<String, String> {
    let max = limits.rrdp.max_body.min(crate::cert::MAX_FILE_SIZE as u64);
    let Fetched::Body(mut body, _) = http.get(uri, None, max, cancel).map_err(|e| e.to_string())? else {
        return Err(format!("{uri}: unexpected 304"));
    };
    let part = dir.join(format!(".{file}.{id}"));
    let mut write = || -> std::io::Result<u64> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&part)?;
        let n = std::io::copy(&mut body, &mut f)?;
        f.sync_all()?;
        Ok(n)
    };
    let n = match write() {
        Ok(n) => n,
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            return Err(format!("{uri}: {e}"));
        }
    };
    if cancel.load(Ordering::Relaxed) {
        let _ = std::fs::remove_file(&part);
        return Err("cancelled".into());
    }
    std::fs::rename(&part, dir.join(file))
        .and_then(|()| sync_dir(dir))
        .map_err(|e| format!("{}: {e}", dir.join(file).display()))?;
    Ok(format!("{n} bytes"))
}

// ---------------------------------------------------------------------------------------------------
// The fetcher: repo.c's repository state

/// `enum repo_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Loading,
    Done,
    Failed,
}

/// `struct tarepo`.
struct TaRepo {
    name: String,
    uris: Vec<String>,
    uriidx: usize,
    /// `.ta/<tal>`.
    basedir: String,
    /// The certificate's file name (`ta_filename`).
    file: String,
    state: State,
    job: Option<JobId>,
    /// The last sync failure, as logged (cut when reported).
    why: String,
}

/// `struct rsyncrepo`.
struct RsyncRepo {
    repouri: String,
    /// `.rsync/host/module`.
    basedir: String,
    state: State,
    job: Option<JobId>,
    /// The last sync failure, as logged (cut when reported).
    why: String,
}

/// `struct rrdprepo`.
struct RrdpRepo {
    notifyuri: String,
    /// `.rrdp/<hash>`.
    basedir: String,
    state: State,
    job: Option<JobId>,
    /// The last sync failure, as logged (cut when reported).
    why: String,
    /// `rr->deleted`: the URIs the sync withdrew, for the commit.
    deleted: BTreeSet<String>,
}

/// A transport, as `repo_done`'s `vp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Via {
    Ta(usize),
    Rsync(usize),
    Rrdp(usize),
}

/// `struct repo`.
struct Repo {
    /// The walk's index of the repository.
    walk: usize,
    /// `rp->basedir`: `host/module`, or `ta/<tal>`.
    valid: String,
    repouri: String,
    ta: Option<usize>,
    rsync: Option<usize>,
    rrdp: Option<usize>,
    alarm: Instant,
    flushed: bool,
}

struct Fetcher<'a> {
    cache: &'a Path,
    tas: &'a [TrustAnchor],
    limits: &'a Limits,
    jobs: Option<Sender<Job>>,
    results: Receiver<JobDone>,
    run_cancel: &'a AtomicBool,
    next_job: JobId,
    /// Cancel flags of the jobs not yet reported back.
    active: HashMap<JobId, Arc<AtomicBool>>,
    tarepos: Vec<TaRepo>,
    rsyncrepos: Vec<RsyncRepo>,
    rrdprepos: Vec<RrdpRepo>,
    repos: Vec<Repo>,
    /// `nofetch`: fetching stopped (deadline, or `MAX_REPO_PER_TAL`).
    nofetch: bool,
    deadline: Option<Instant>,
    talrepocnt: Vec<usize>,
    /// Flushed repositories not yet handed to the walk.
    done: Vec<(usize, Fresh)>,
    /// Jobs that will never report back (no worker took them): failed on the next poll.
    lost: Vec<JobId>,
    last_check: Instant,
    stats: FetchStats,
}

impl<'a> Fetcher<'a> {
    fn new(
        cache: &'a Path,
        tas: &'a [TrustAnchor],
        limits: &'a Limits,
        jobs: Sender<Job>,
        results: Receiver<JobDone>,
        run_cancel: &'a AtomicBool,
        deadline: Option<Instant>,
    ) -> Fetcher<'a> {
        Fetcher {
            cache,
            tas,
            limits,
            jobs: Some(jobs),
            results,
            run_cancel,
            next_job: 0,
            active: HashMap::new(),
            tarepos: vec![],
            rsyncrepos: vec![],
            rrdprepos: vec![],
            repos: vec![],
            nofetch: false,
            deadline,
            talrepocnt: vec![0; tas.len()],
            done: vec![],
            lost: vec![],
            last_check: Instant::now(),
            stats: FetchStats::default(),
        }
    }

    /// Abort every sync still running and stop the workers once they are idle (see `Drop`). Also returns
    /// the RRDP withdrawals for the commit: per RRDP repository synced, the URIs it withdrew and the
    /// repository URIs it serves (`rrdp_uri_valid`).
    fn shutdown(mut self) -> (FetchStats, Vec<Withdrawn>) {
        let mut w = vec![];
        for (i, rr) in self.rrdprepos.iter_mut().enumerate() {
            if rr.state != State::Done || rr.deleted.is_empty() {
                continue;
            }
            let repouris = self.repos.iter().filter(|rp| rp.rrdp == Some(i)).map(|rp| rp.repouri.clone()).collect();
            w.push(Withdrawn { rrdp: rr.basedir.clone(), repouris, uris: std::mem::take(&mut rr.deleted) });
        }
        (std::mem::take(&mut self.stats), w)
    }

    fn submit(&mut self, kind: JobKind) -> JobId {
        self.next_job += 1;
        let id = self.next_job;
        let cancel = Arc::new(AtomicBool::new(false));
        self.active.insert(id, cancel.clone());
        let sent = self.jobs.as_ref().is_some_and(|j| j.send(Job { id, kind, cancel }).is_ok());
        if !sent {
            // No worker left (they only exit when the run ends): reported as a failed sync on the next poll.
            self.active.remove(&id);
            self.lost.push(id);
        }
        id
    }

    fn abort_job(&mut self, job: Option<JobId>) {
        if let Some(c) = job.and_then(|j| self.active.get(&j)) {
            c.store(true, Ordering::Relaxed);
        }
    }

    /// `repo_state`.
    fn repo_state(&self, i: usize) -> State {
        let rp = &self.repos[i];
        if let Some(t) = rp.ta {
            return self.tarepos[t].state;
        }
        if let Some(r) = rp.rsync {
            return self.rsyncrepos[r].state;
        }
        if let Some(r) = rp.rrdp {
            return self.rrdprepos[r].state;
        }
        State::Done
    }

    /// `repo_basedir(rp, 0)`, `rp->rrdp`, `repo_is_rrdp`.
    fn fresh(&self, i: usize) -> Fresh {
        let rp = &self.repos[i];
        let temp = if let Some(t) = rp.ta {
            Some(self.tarepos[t].basedir.clone())
        } else if let Some(r) = rp.rsync {
            Some(self.rsyncrepos[r].basedir.clone())
        } else {
            rp.rrdp.map(|r| format!("{}/{}", self.rrdprepos[r].basedir, rp.valid))
        };
        let rrdp = rp.rrdp.map(|r| &self.rrdprepos[r]);
        Fresh {
            temp,
            rrdp: rrdp.map(|r| r.basedir.clone()),
            rrdp_done: rrdp.is_some_and(|r| r.state == State::Done),
        }
    }

    /// `repo_proto` and `repo_synced`, for the metrics.
    fn method_outcome(&self, i: usize) -> (&'static str, &'static str) {
        let rp = &self.repos[i];
        let method = if let Some(t) = rp.ta {
            let tr = &self.tarepos[t];
            match tr.uris.get(tr.uriidx) {
                Some(u) if is_rsync(u) => "rsync",
                _ => "https",
            }
        } else if rp.rrdp.is_some() {
            "rrdp"
        } else if rp.rsync.is_some() {
            "rsync"
        } else {
            return ("none", "cache");
        };
        (method, if self.repo_state(i) == State::Done { "ok" } else { "failed" })
    }

    /// Why repository `i` did not sync, for [`RepoOutcome::reason`]: the last failure as logged, cut to 200
    /// characters.
    fn repo_reason(&self, i: usize, method: &str, outcome: &str) -> Option<String> {
        if outcome == "ok" {
            return None;
        }
        let rp = &self.repos[i];
        let why = if method == "none" {
            "not fetched: past the run's deadline or the repository limit"
        } else if let Some(t) = rp.ta {
            &self.tarepos[t].why
        } else if let Some(r) = rp.rsync {
            &self.rsyncrepos[r].why
        } else if let Some(r) = rp.rrdp {
            &self.rrdprepos[r].why
        } else {
            ""
        };
        Some(why.chars().take(200).collect())
    }

    /// `entityq_flush`: hand the repository to the walk (once).
    fn flush(&mut self, i: usize) {
        if self.repos[i].flushed {
            return;
        }
        self.repos[i].flushed = true;
        let (method, outcome) = self.method_outcome(i);
        *self.stats.by_method_outcome.entry((method, outcome)).or_default() += 1;
        let reason = self.repo_reason(i, method, outcome);
        self.stats.repos.push(RepoOutcome { uri: self.repos[i].repouri.clone(), method, outcome, reason });
        let f = self.fresh(i);
        self.done.push((self.repos[i].walk, f));
    }

    /// The walk's repository `walk`, if it was flushed during the current call.
    fn take_done(&mut self, walk: usize) -> Option<Fresh> {
        let p = self.done.iter().position(|(w, _)| *w == walk)?;
        Some(self.done.remove(p).1)
    }

    /// `repo_alloc`.
    fn repo_alloc(&mut self, walk: usize, valid: &str, repouri: &str) -> usize {
        self.repos.push(Repo {
            walk,
            valid: valid.to_string(),
            repouri: repouri.to_string(),
            ta: None,
            rsync: None,
            rrdp: None,
            alarm: Instant::now() + self.limits.repo_timeout,
            flushed: false,
        });
        self.repos.len() - 1
    }

    /// `repo_done`.
    fn repo_done(&mut self, via: Via, ok: bool) {
        for i in 0..self.repos.len() {
            let rp = &self.repos[i];
            let uses = match via {
                Via::Ta(t) => rp.ta == Some(t),
                Via::Rsync(r) => rp.rsync == Some(r),
                Via::Rrdp(r) => rp.rrdp == Some(r),
            };
            if !uses {
                continue;
            }
            // For RRDP, fall back to rsync.
            if matches!(via, Via::Rrdp(_)) && !ok && !self.nofetch {
                let (uri, valid) = (rp.repouri.clone(), rp.valid.clone());
                self.repos[i].rrdp = None;
                let r = self.rsync_get(&uri, &valid);
                self.repos[i].rsync = Some(r);
                if self.repo_state(i) == State::Loading {
                    continue;
                }
            }
            self.flush(i);
        }
    }

    // ---- trust anchors ----

    /// `ta_lookup` and `ta_get`.
    fn ta_lookup(&mut self, walk: usize, talid: usize, name: &str) -> Option<Fresh> {
        let tal = &self.tas[talid].tal;
        let valid = format!("ta/{name}");
        let i = self.repo_alloc(walk, &valid, &tal.uris[0]);
        if let Err(e) = mkpath(self.cache, &valid) {
            tracing::warn!("RPKI: mkpath {valid}: {e}");
        }
        let basedir = format!(".ta/{name}");
        let file = tal.uris[0].rsplit('/').next().unwrap_or("").to_string();
        self.tarepos.push(TaRepo {
            name: name.to_string(),
            uris: tal.uris.clone(),
            uriidx: 0,
            basedir: basedir.clone(),
            file,
            state: State::Loading,
            job: None,
            why: String::new(),
        });
        let t = self.tarepos.len() - 1;
        if let Err(e) = mkpath(self.cache, &basedir) {
            tracing::warn!("RPKI: mkpath {basedir}: {e}");
            self.tarepos[t].state = State::Failed;
            self.tarepos[t].why = format!("mkpath {basedir}: {e}");
            self.repo_done(Via::Ta(t), false);
        } else {
            self.ta_fetch(t);
        }
        self.repos[i].ta = Some(t);
        if self.repo_state(i) != State::Loading {
            self.flush(i);
        }
        self.take_done(walk)
    }

    /// `ta_fetch`: the next URI, or the cache when none is left.
    fn ta_fetch(&mut self, t: usize) {
        let tr = &self.tarepos[t];
        let Some(uri) = tr.uris.get(tr.uriidx).cloned() else {
            tracing::warn!("RPKI: ta/{}: fallback to cache", tr.name);
            self.tarepos[t].state = State::Failed;
            self.tarepos[t].job = None;
            self.repo_done(Via::Ta(t), false);
            return;
        };
        tracing::info!("RPKI: ta/{}: pulling from {uri}", tr.name);
        let dir = self.cache.join(&tr.basedir);
        let kind = if is_rsync(&uri) {
            JobKind::TaRsync { uri, dest: dir }
        } else {
            JobKind::TaHttps { uri, dir, file: tr.file.clone() }
        };
        let id = self.submit(kind);
        self.tarepos[t].job = Some(id);
    }

    /// `rsync_finish` / `http_finish` for a trust anchor.
    fn ta_finish(&mut self, t: usize, result: Result<String, String>) {
        if self.tarepos[t].state != State::Loading {
            return;
        }
        let tr = &self.tarepos[t];
        let rsync = tr.uris.get(tr.uriidx).is_some_and(|u| is_rsync(u));
        match result {
            Ok(what) => {
                tracing::info!("RPKI: ta/{}: loaded from network ({what})", tr.name);
                if rsync {
                    self.stats.rsync_repos += 1;
                } else {
                    self.stats.http_repos += 1;
                }
                self.tarepos[t].state = State::Done;
                self.tarepos[t].job = None;
                self.repo_done(Via::Ta(t), true);
            }
            Err(why) if rsync => {
                tracing::warn!("RPKI: ta/{}: load from network failed: {why}", tr.name);
                self.stats.rsync_fails += 1;
                self.tarepos[t].why = why;
                self.tarepos[t].uriidx += 1;
                self.ta_fetch(t);
            }
            Err(why) => self.ta_http_failed(t, &why),
        }
    }

    /// `http_finish` with `HTTP_FAILED` for a trust anchor (also `repo_fail`'s way to fail one).
    fn ta_http_failed(&mut self, t: usize, why: &str) {
        if self.tarepos[t].state != State::Loading {
            return;
        }
        let tr = &self.tarepos[t];
        remove_contents(self.cache, &tr.basedir);
        tracing::warn!("RPKI: ta/{}: load from network failed: {why}", tr.name);
        self.stats.http_fails += 1;
        self.tarepos[t].why = why.to_string();
        self.tarepos[t].uriidx += 1;
        self.ta_fetch(t);
    }

    // ---- repositories ----

    /// `repo_lookup` for a repository the walk has not seen (it matched `repouri` and `notify` already).
    fn repo_lookup(&mut self, walk: usize, talid: usize, base: &str, valid: &str, notify: Option<&str>) -> Option<Fresh> {
        #[cfg(any(test, feature = "test-util"))]
        test_hooks::check(PanicSite::Lookup, base);
        let i = self.repo_alloc(walk, valid, base);
        self.talrepocnt[talid] += 1;
        if self.talrepocnt[talid] >= self.limits.max_repo_per_tal {
            if self.talrepocnt[talid] == self.limits.max_repo_per_tal {
                tracing::warn!("RPKI: too many repositories under {}", self.tas[talid].file);
            }
            self.nofetch = true;
        }
        if self.nofetch {
            tracing::info!("RPKI: {valid}: using cache");
            self.flush(i);
            return self.take_done(walk);
        }
        if let Err(e) = mkpath(self.cache, valid) {
            tracing::warn!("RPKI: mkpath {valid}: {e}");
        }
        if let Some(n) = notify {
            self.repos[i].rrdp = self.rrdp_get(n);
        }
        if self.repos[i].rrdp.is_none() {
            let r = self.rsync_get(base, valid);
            self.repos[i].rsync = Some(r);
        }
        if self.repo_state(i) != State::Loading {
            self.flush(i);
        }
        self.take_done(walk)
    }

    /// `rsync_get`: the rsync transport of module `uri`, started if new.
    fn rsync_get(&mut self, uri: &str, valid: &str) -> usize {
        if let Some(r) = self.rsyncrepos.iter().position(|r| r.repouri == uri) {
            return r;
        }
        let basedir = format!(".rsync/{valid}");
        self.rsyncrepos.push(RsyncRepo { repouri: uri.to_string(), basedir: basedir.clone(), state: State::Loading, job: None, why: String::new() });
        let r = self.rsyncrepos.len() - 1;
        if let Err(e) = mkpath(self.cache, &basedir) {
            self.rsync_finish(r, Err(format!("mkpath {basedir}: {e}")));
            return r;
        }
        tracing::info!("RPKI: {basedir}: pulling from {uri}");
        let id = self.submit(JobKind::Rsync {
            uri: uri.to_string(),
            dest: self.cache.join(&basedir),
            compare: self.cache.join(valid),
        });
        self.rsyncrepos[r].job = Some(id);
        r
    }

    /// `rsync_finish` for a repository.
    fn rsync_finish(&mut self, r: usize, result: Result<String, String>) {
        let rr = &mut self.rsyncrepos[r];
        if rr.state != State::Loading {
            return;
        }
        rr.job = None;
        let ok = result.is_ok();
        match result {
            Ok(what) => {
                tracing::info!("RPKI: {}: loaded from network ({what})", rr.basedir);
                self.stats.rsync_repos += 1;
                rr.state = State::Done;
            }
            Err(why) => {
                tracing::warn!("RPKI: {}: load from network failed, fallback to cache: {why}", rr.basedir);
                self.stats.rsync_fails += 1;
                rr.why = why;
                rr.state = State::Failed;
                // Clear the rsync repo since it failed.
                let dir = rr.basedir.clone();
                remove_contents(self.cache, &dir);
            }
        }
        self.repo_done(Via::Rsync(r), ok);
    }

    /// `rrdp_get`: the RRDP transport of `notify`, started if new; `None` if it already failed this run.
    fn rrdp_get(&mut self, notify: &str) -> Option<usize> {
        if let Some(r) = self.rrdprepos.iter().position(|r| r.notifyuri == notify) {
            return (self.rrdprepos[r].state != State::Failed).then_some(r);
        }
        let hash: String = ring::digest::digest(&ring::digest::SHA256, notify.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        self.rrdprepos.push(RrdpRepo {
            notifyuri: notify.to_string(),
            basedir: format!(".rrdp/{hash}"),
            state: State::Loading,
            job: None,
            why: String::new(),
            deleted: BTreeSet::new(),
        });
        let r = self.rrdprepos.len() - 1;
        let id = self.submit(JobKind::Rrdp { notify: notify.to_string() });
        self.rrdprepos[r].job = Some(id);
        tracing::info!("RPKI: {notify}: pulling from network");
        Some(r)
    }

    /// `rrdp_finish`. On failure the repository is left as the RRDP sync left it (as it was: the sync is
    /// atomic) instead of being cleared as in rpki-client; it is not this repository's fresh tree any more
    /// (`rp->rrdp` is cleared by the fallback), so the cleanup removes it unless another repository synced it.
    fn rrdp_finish(&mut self, r: usize, result: Result<String, String>, withdrawn: BTreeSet<String>) {
        let rr = &mut self.rrdprepos[r];
        if rr.state != State::Loading {
            return;
        }
        rr.job = None;
        let ok = result.is_ok();
        match result {
            Ok(what) => {
                tracing::info!("RPKI: {}: loaded from network ({what})", rr.notifyuri);
                self.stats.rrdp_repos += 1;
                rr.state = State::Done;
                rr.deleted = withdrawn;
            }
            Err(why) => {
                let to = if self.nofetch { "cache" } else { "rsync" };
                tracing::warn!("RPKI: {}: load from network failed, fallback to {to}: {why}", rr.notifyuri);
                self.stats.rrdp_fails += 1;
                rr.why = why;
                rr.state = State::Failed;
            }
        }
        self.repo_done(Via::Rrdp(r), ok);
    }

    // ---- results and timeouts ----

    fn handle(&mut self, d: JobDone) {
        self.active.remove(&d.id);
        if d.panicked {
            tracing::error!(id = d.id, "RPKI: a sync panicked; its repository is handled as failed");
            self.stats.panics += 1;
        }
        // A late result of an aborted sync is ignored ("repository changed state already").
        if let Some(t) = self.tarepos.iter().position(|t| t.job == Some(d.id)) {
            self.tarepos[t].job = None;
            self.ta_finish(t, d.result);
        } else if let Some(r) = self.rsyncrepos.iter().position(|r| r.job == Some(d.id)) {
            self.rsync_finish(r, d.result);
        } else if let Some(r) = self.rrdprepos.iter().position(|r| r.job == Some(d.id)) {
            self.rrdp_finish(r, d.result, d.withdrawn);
        }
    }

    /// `repo_check_timeout`; returns when it next needs to run.
    fn check_timeout(&mut self) -> Instant {
        let real_now = Instant::now();
        let mut now = real_now;
        let mut next = real_now + TICK;
        if let Some(d) = self.deadline {
            if d <= now {
                tracing::warn!("RPKI: deadline reached, giving up on repository sync");
                self.nofetch = true;
                self.deadline = None;
                // Far enough ahead that every pending repository fails.
                now += self.limits.repo_timeout;
            } else {
                next = next.min(d);
            }
        }
        for i in 0..self.repos.len() {
            if self.repo_state(i) != State::Loading {
                continue;
            }
            if self.repos[i].alarm <= now {
                self.repo_abort(i);
            } else {
                next = next.min(self.repos[i].alarm);
            }
        }
        self.last_check = real_now;
        next
    }

    /// `repo_abort`.
    fn repo_abort(&mut self, i: usize) {
        self.repos[i].alarm = Instant::now() + self.limits.repo_timeout;
        let rp = &self.repos[i];
        if let Some(r) = rp.rsync {
            tracing::warn!("RPKI: {}: synchronisation timeout", rp.repouri);
            self.abort_job(self.rsyncrepos[r].job);
        } else if let Some(r) = rp.rrdp {
            tracing::warn!("RPKI: {}: synchronisation timeout", self.rrdprepos[r].notifyuri);
            self.abort_job(self.rrdprepos[r].job);
        }
        self.repo_fail(i);
    }

    /// `repo_fail`.
    fn repo_fail(&mut self, i: usize) {
        // Reset the alarm since the code may fall back to rsync.
        self.repos[i].alarm = Instant::now() + self.limits.repo_timeout;
        let rp = &self.repos[i];
        if let Some(t) = rp.ta {
            // Deliberate divergence from rpki-client: the trust anchor's sync is aborted too (rpki-client
            // moves on to the next URI and leaves it running), so it cannot write where the next one does.
            let job = self.tarepos[t].job.take();
            self.abort_job(job);
            self.ta_http_failed(t, "synchronisation timeout");
        } else if let Some(r) = rp.rsync {
            self.rsync_finish(r, Err("synchronisation timeout".into()));
        } else if let Some(r) = rp.rrdp {
            self.rrdp_finish(r, Err("synchronisation timeout".into()), BTreeSet::new());
        }
    }
}

/// Every sync still running is aborted and the job queue closed, so the workers end and the run's thread
/// scope can be joined. Also on a panic in the walk or the fetcher, which would otherwise hang the run.
impl Drop for Fetcher<'_> {
    fn drop(&mut self) {
        for c in self.active.values() {
            c.store(true, Ordering::Relaxed);
        }
        self.jobs = None;
    }
}

impl Source for Fetcher<'_> {
    fn ta(&mut self, repo: usize, talid: usize, name: &str) -> Option<Fresh> {
        self.ta_lookup(repo, talid, name)
    }

    fn repo(&mut self, repo: usize, talid: usize, base: &str, valid: &str, notify: Option<&str>) -> Option<Fresh> {
        self.repo_lookup(repo, talid, base, valid, notify)
    }

    /// The main loop's `poll`: results of finished syncs, then the alarms (`repo_check_timeout`).
    fn poll(&mut self, block: bool) -> Vec<(usize, Fresh)> {
        loop {
            for id in std::mem::take(&mut self.lost) {
                self.handle(JobDone {
                    id,
                    result: Err("no sync worker".into()),
                    panicked: false,
                    withdrawn: BTreeSet::new(),
                });
            }
            while let Ok(d) = self.results.try_recv() {
                self.handle(d);
            }
            let next = if block || self.last_check.elapsed() >= TICK { Some(self.check_timeout()) } else { None };
            if !self.done.is_empty() || !block {
                return std::mem::take(&mut self.done);
            }
            if self.run_cancel.load(Ordering::Relaxed) {
                for c in self.active.values() {
                    c.store(true, Ordering::Relaxed);
                }
                return vec![];
            }
            let wait = next.map_or(TICK, |n| n.saturating_duration_since(Instant::now())).clamp(Duration::from_millis(1), TICK);
            match self.results.recv_timeout(wait) {
                Ok(d) => self.handle(d),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    // Every worker is gone: nothing still active will report back.
                    self.lost.extend(self.active.keys().copied());
                    self.active.clear();
                }
            }
        }
    }
}

fn is_rsync(uri: &str) -> bool {
    uri.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("rsync://"))
}

/// `mkpath` below the cache, refusing a symlink anywhere in the path (the cache never holds one; one there
/// would carry a sync's writes elsewhere).
fn mkpath(cache: &Path, rel: &str) -> std::io::Result<()> {
    // Checked before anything is created, so a symlinked component never gets directories made through it.
    let check = |when_absent_ok: bool| match lstat(cache, rel)? {
        Lstat::Found(m) if m.is_dir() => Ok(()),
        Lstat::NoEnt if when_absent_ok => Ok(()),
        Lstat::Symlink => Err(std::io::Error::other("symlink in cache path")),
        Lstat::NoEnt => Err(std::io::Error::other("not created")),
        Lstat::Found(_) => Err(std::io::Error::other("not a directory")),
    };
    check(true)?;
    std::fs::create_dir_all(cache.join(rel))?;
    check(false)
}

/// `repo.c` `remove_contents`: everything below `rel` but `rel` itself and a `.state` directly in it.
/// Symlinks are removed, never followed. What cannot be read or removed is logged.
fn remove_contents(cache: &Path, rel: &str) {
    match lstat(cache, rel) {
        Ok(Lstat::Found(m)) if m.is_dir() => {}
        Ok(Lstat::NoEnt) => return,
        Ok(_) => {
            tracing::warn!("RPKI: {rel}: not cleared: symlink or not a directory");
            return;
        }
        Err(e) => {
            tracing::warn!("RPKI: {rel}: not cleared: {e}");
            return;
        }
    }
    let base = cache.join(rel);
    let rd = match std::fs::read_dir(&base) {
        Ok(rd) => rd,
        Err(e) => {
            tracing::warn!("RPKI: cannot read {}: {e}", base.display());
            return;
        }
    };
    for e in rd {
        let e = match e {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!("RPKI: cannot read {}: {err}", base.display());
                continue;
            }
        };
        if e.file_name() == ".state" {
            continue;
        }
        let p = e.path();
        let r = match e.file_type() {
            Ok(t) if t.is_dir() => std::fs::remove_dir_all(&p),
            _ => std::fs::remove_file(&p),
        };
        if let Err(err) = r {
            tracing::warn!("RPKI: unlink {}: {err}", p.display());
        }
    }
}
