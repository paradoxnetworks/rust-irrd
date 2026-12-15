//! Snapshot import: open local or remote dumps, decompress and parse as a stream, stage into a new
//! storage generation, verify, then activate atomically.
use anyhow::{bail, Context, Result};
use irrd_rpsl::{parse_object, Paragraphs, ParseError, ParsedObject};
use irrd_storage::{ImportWriter, SourceState, Store};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const USER_AGENT: &str = concat!("rust-irrd/", env!("CARGO_PKG_VERSION"));

/// Most parse errors kept for inspection per import; all are counted.
const ERROR_SAMPLES: usize = 50;
/// The longest error sample kept, in characters. A sample quotes the dump (a `source:` value, a key), and
/// the samples are logged, held in memory, saved with the sync history and served by the API.
const SAMPLE_CHARS: usize = 500;
/// Most distinct unknown class names counted by name, and the longest name kept, in characters: the dump
/// chooses both. Further names are counted together under `OTHER_CLASSES`.
const UNKNOWN_CLASSES: usize = 100;
const CLASS_CHARS: usize = 64;
const OTHER_CLASSES: &str = "(other)";

/// `s`, cut to `max` characters when longer, the last of them ` ...`: applying it again changes nothing.
fn cut(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        None => s.to_string(),
        Some(_) => s.chars().take(max - 4).chain(" ...".chars()).collect(),
    }
}

/// Count `n` objects of unknown class `class`, by name while the map and the name are small enough.
fn count_unknown(map: &mut BTreeMap<String, u64>, class: &str, n: u64) {
    let mut key = cut(class, CLASS_CHARS);
    let named = map.len() - map.contains_key(OTHER_CLASSES) as usize;
    if named >= UNKNOWN_CLASSES && !map.contains_key(&key) {
        key = OTHER_CLASSES.to_string();
    }
    *map.entry(key).or_insert(0) += n;
}

#[derive(Clone, Debug)]
pub struct ImportOptions {
    pub source: String,
    pub batch_bytes: usize,
    pub threads: usize,
    pub class_filter: Option<HashSet<String>>,
    pub max_object_bytes: usize,
    /// Refuse activation below this many objects: a truncated dump must not replace good data.
    pub min_objects: u64,
    /// Refuse activation if the object count falls by more than this percentage against the active dataset.
    /// Not set: no limit, as IRRd 4. Whatever it is, a dump with a file that holds no valid object is refused
    /// while the source has data, unless this is 100 or more: a source may then be emptied.
    pub max_shrink_percent: Option<f64>,
    /// Longest wait for the upstream at a time: for a connection, a reply or more data.
    pub timeout: Duration,
    /// Give up on an import that runs longer than this. `timeout` only bounds each read, so without it an
    /// upstream trickling bytes holds the import, and the source's updates, open for good.
    pub max_duration: Duration,
    /// Give up beyond this many bytes of decompressed dump over all files, before an endless or exploding
    /// stream fills the disk.
    pub max_bytes: u64,
}

impl ImportOptions {
    pub fn new(source: &str) -> Self {
        ImportOptions {
            source: source.to_string(),
            batch_bytes: 8 << 20,
            threads: 4,
            class_filter: None,
            max_object_bytes: 16 << 20,
            min_objects: 0,
            max_shrink_percent: None,
            timeout: Duration::from_secs(120),
            // Far beyond the real thing: the largest dumps are a few GB and take minutes to an hour or two.
            max_duration: Duration::from_secs(24 * 3600),
            max_bytes: 64 << 30,
        }
    }
}

impl ImportOptions {
    /// Whether a snapshot may empty the source: only when the operator said any shrink is fine.
    fn may_empty(&self) -> bool {
        self.max_shrink_percent.is_some_and(|p| p >= 100.0)
    }
}

/// Live counters, readable while the import runs.
#[derive(Default)]
pub struct Progress {
    pub bytes: AtomicU64,
    pub parsed: AtomicU64,
    pub imported: AtomicU64,
    pub skipped: AtomicU64,
    pub errors: AtomicU64,
    pub cancel: AtomicBool,
    pub unknown_classes: Mutex<BTreeMap<String, u64>>,
    pub error_samples: Mutex<Vec<String>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ImportStats {
    pub bytes: u64,
    pub parsed: u64,
    pub imported: u64,
    pub skipped: u64,
    pub errors: u64,
    pub duplicates: u64,
    pub unknown_classes: BTreeMap<String, u64>,
    pub error_samples: Vec<String>,
    pub elapsed_secs: f64,
    pub objects_per_sec: f64,
}

impl ImportStats {
    /// With the text a dump chose held to the limits of an import made now: for statistics saved by a
    /// version that kept it whole.
    pub fn bounded(mut self) -> Self {
        for s in &mut self.error_samples {
            *s = cut(s, SAMPLE_CHARS);
        }
        let mut classes = BTreeMap::new();
        for (class, n) in &self.unknown_classes {
            count_unknown(&mut classes, class, *n);
        }
        self.unknown_classes = classes;
        self
    }
}

/// Counts bytes and hashes them as they pass. Gives up between reads once the import is cancelled or
/// past its deadline.
pub struct Tap<R> {
    inner: R,
    hasher: Arc<Mutex<Sha256>>,
    progress: Arc<Progress>,
    deadline: Instant,
}

impl<R> Tap<R> {
    /// A tap with a hasher of its own, which it also returns: the hash of what has passed so far.
    pub fn new(inner: R, progress: Arc<Progress>, deadline: Instant) -> (Self, Arc<Mutex<Sha256>>) {
        let hasher = Arc::new(Mutex::new(Sha256::new()));
        (Tap { inner, hasher: hasher.clone(), progress, deadline }, hasher)
    }
}

impl<R: Read> Read for Tap<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.progress.cancel.load(Relaxed) {
            return Err(std::io::Error::other("import cancelled"));
        }
        if Instant::now() >= self.deadline {
            return Err(std::io::Error::other("snapshot download is past the import's deadline"));
        }
        let n = self.inner.read(buf)?;
        self.hasher.lock().update(&buf[..n]);
        self.progress.bytes.fetch_add(n as u64, Relaxed);
        Ok(n)
    }
}

/// The upstream refused or throttled us: HTTP 403, 429 or 503. Wait before asking again (at least
/// `retry_after`, when it said), rather than retry soon: retrying a refusal is how a mirror gets banned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub status: u16,
    pub retry_after: Option<Duration>,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused by the upstream (HTTP {})", self.status)?;
        match self.retry_after {
            Some(d) => write!(f, ", asked to wait {} s", d.as_secs()),
            None => Ok(()),
        }
    }
}

impl std::error::Error for Refused {}

/// The refusal behind an error, if one is: callers back off for longer on these.
pub fn refusal(e: &anyhow::Error) -> Option<&Refused> {
    e.chain().find_map(|c| c.downcast_ref::<Refused>())
}

/// `error_for_status`, but a refusal is its own error, with the upstream's `Retry-After`.
fn check_status(resp: reqwest::blocking::Response, url: &str) -> Result<reqwest::blocking::Response> {
    let status = resp.status().as_u16();
    if matches!(status, 403 | 429 | 503) {
        // ponytail: Retry-After in seconds only; an HTTP-date one reads as absent, and the caller's longer default applies.
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        return Err(anyhow::Error::new(Refused { status, retry_after }).context(format!("GET {url}")));
    }
    resp.error_for_status().with_context(|| format!("GET {url}"))
}

pub fn http_client(timeout: Duration) -> Result<reqwest::blocking::Client> {
    // `timeout` bounds each read on the blocking client, so large downloads may take as long as they progress.
    Ok(reqwest::blocking::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(30))
        .https_only(false)
        .build()?)
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// An FTP control or data connection on which no connect, read or write waits longer than `timeout`.
fn ftp_socket(addr: std::net::SocketAddr, timeout: Duration) -> std::io::Result<std::net::TcpStream> {
    let s = std::net::TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT.min(timeout))?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    Ok(s)
}

fn open_ftp(url: &str, timeout: Duration) -> Result<Box<dyn Read + Send>> {
    let rest = url.strip_prefix("ftp://").context("not an ftp URL")?;
    let (host, path) = rest.split_once('/').context("ftp URL has no path")?;
    let addr = if host.contains(':') { host.to_string() } else { format!("{host}:21") };
    // Each address in turn, as `TcpStream::connect` does.
    let mut control = Err(std::io::Error::other("the name has no address"));
    for a in std::net::ToSocketAddrs::to_socket_addrs(&addr).context("ftp connect")? {
        control = ftp_socket(a, timeout);
        if control.is_ok() {
            break;
        }
    }
    let control = control.context("ftp connect")?;
    let hang_up = HangUp(control.try_clone().context("ftp connect")?);
    // The whole exchange runs on a thread of its own, the control connection too: suppaftp reads a reply
    // for as long as the server keeps adding lines to it, each within the socket's timeout, and only the
    // waits below bound that. (suppaftp's stream is not Send either, and the import side has to be.)
    let (tx, rx) = std::sync::mpsc::sync_channel::<std::io::Result<Vec<u8>>>(16);
    let (started_tx, started) = std::sync::mpsc::channel::<Result<()>>();
    let path = path.to_string();
    std::thread::Builder::new().name("ftp-download".into()).spawn(move || {
        let mut started_tx = Some(started_tx);
        let run = (|| -> Result<()> {
            let mut ftp = suppaftp::FtpStream::connect_with_stream(control)
                .context("ftp connect")?
                .passive_stream_builder(move |a| ftp_socket(a, timeout).map_err(suppaftp::FtpError::ConnectionError));
            ftp.login("anonymous", "rust-irrd@").context("ftp login")?;
            // As curl does by default: EPSV over IPv6, where PASV can't describe an address, and over IPv4 a PASV
            // data connection to the control connection's host, ignoring the address in the reply (often a private
            // one behind NAT).
            if ftp.get_ref().peer_addr().context("ftp peer address")?.is_ipv6() {
                ftp.set_mode(suppaftp::Mode::ExtendedPassive);
            } else {
                ftp.set_passive_nat_workaround(true);
            }
            ftp.transfer_type(suppaftp::types::FileType::Binary)?;
            let mut s = ftp.retr_as_stream(&path).context("ftp retrieve")?;
            if let Some(t) = started_tx.take() {
                let _ = t.send(Ok(()));
            }
            loop {
                let mut buf = vec![0u8; 256 * 1024];
                let n = s.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                buf.truncate(n);
                if tx.send(Ok(buf)).is_err() {
                    return Ok(());
                }
            }
            ftp.finalize_retr_stream(s)?;
            Ok(())
        })();
        if let Err(e) = run {
            let _ = match started_tx {
                Some(t) => t.send(Err(e)).is_ok(),
                None => tx.send(Err(std::io::Error::other(format!("{e:#}")))).is_ok(),
            };
        }
    })?;
    // Every honest step is within `timeout`; a server that is still talking after twice that, without a
    // transfer under way, is cut off: dropping `hang_up` fails the thread's read.
    let wait = timeout.saturating_mul(2);
    match started.recv_timeout(wait) {
        Ok(r) => r?,
        Err(_) => bail!("ftp connect: no transfer started within {} s", wait.as_secs_f32()),
    }
    Ok(Box::new(ChannelReader { rx, buf: vec![], pos: 0, wait, _hang_up: hang_up }))
}

/// Shuts the FTP control connection when dropped, so that the download thread, which may be reading
/// from it without end, fails and ends with whoever was waiting for it.
struct HangUp(std::net::TcpStream);

impl Drop for HangUp {
    fn drop(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

struct ChannelReader {
    rx: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    buf: Vec<u8>,
    pos: usize,
    /// Longest wait for the thread: its own reads time out sooner, except in a reply that never ends.
    wait: Duration,
    _hang_up: HangUp,
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.buf.len() {
            match self.rx.recv_timeout(self.wait) {
                Ok(Ok(b)) => {
                    self.buf = b;
                    self.pos = 0;
                }
                Ok(Err(e)) => return Err(e),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
                Err(e) => return Err(std::io::Error::other(e)),
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Open a raw, still-compressed byte stream. Schemes: `http(s)://`, `ftp://`, `file://` or a plain path.
pub fn open_raw(url: &str, timeout: Duration) -> Result<Box<dyn Read + Send>> {
    if url.starts_with("http://") || url.starts_with("https://") {
        let resp = http_client(timeout)?.get(url).send().with_context(|| format!("GET {url}"))?;
        Ok(Box::new(check_status(resp, url)?))
    } else if url.starts_with("ftp://") {
        open_ftp(url, timeout)
    } else if let Some(u) = url.strip_prefix("file://") {
        Ok(Box::new(std::fs::File::open(u).with_context(|| url.to_string())?))
    } else if url.contains("://") {
        bail!("unsupported URL scheme: {url}")
    } else {
        Ok(Box::new(std::fs::File::open(url).with_context(|| url.to_string())?))
    }
}

/// A conditional GET's outcome.
pub enum Conditional {
    NotModified,
    Body { body: Box<dyn Read + Send>, etag: Option<String>, last_modified: Option<String> },
}

/// GET with `If-None-Match` / `If-Modified-Since` from the previous answer, as StayRTR fetches. Other
/// schemes always return the body.
pub fn open_conditional(url: &str, timeout: Duration, etag: Option<&str>, last_modified: Option<&str>) -> Result<Conditional> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Ok(Conditional::Body { body: open_raw(url, timeout)?, etag: None, last_modified: None });
    }
    let mut req = http_client(timeout)?.get(url);
    if let Some(e) = etag {
        req = req.header(reqwest::header::IF_NONE_MATCH, e);
    }
    if let Some(l) = last_modified {
        req = req.header(reqwest::header::IF_MODIFIED_SINCE, l);
    }
    let resp = req.send().with_context(|| format!("GET {url}"))?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(Conditional::NotModified);
    }
    let resp = check_status(resp, url)?;
    let header = |h| resp.headers().get(h).and_then(|v| v.to_str().ok()).map(str::to_string);
    let (etag, last_modified) = (header(reqwest::header::ETAG), header(reqwest::header::LAST_MODIFIED));
    Ok(Conditional::Body { body: Box::new(resp), etag, last_modified })
}

/// Fetch a small text resource, such as a CURRENTSERIAL file, reading at most `limit` bytes.
pub fn fetch_small(url: &str, limit: u64, timeout: Duration) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    open_raw(url, timeout)?.take(limit + 1).read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        bail!("{url} exceeds the {limit} byte limit");
    }
    Ok(out)
}

/// Wrap a raw stream with the decompressor matching its magic bytes.
pub fn decompress<'a, R: Read + Send + 'a>(raw: R) -> Result<Box<dyn BufRead + Send + 'a>> {
    let mut buffered = BufReader::with_capacity(1 << 20, raw);
    let magic = buffered.fill_buf()?;
    Ok(if magic.starts_with(&[0x1f, 0x8b]) {
        Box::new(BufReader::with_capacity(1 << 20, flate2::bufread::MultiGzDecoder::new(buffered)))
    } else if magic.starts_with(b"BZh") {
        Box::new(BufReader::with_capacity(1 << 20, bzip2::bufread::MultiBzDecoder::new(buffered)))
    } else {
        Box::new(buffered)
    })
}

/// Fails once more than `max` bytes of decompressed dump have been consumed, counted in `used` over all
/// files. The check is here, under the paragraph splitter, because the splitter only returns at the end of
/// a paragraph: a stream that never ends one, or holds comments only, would never be checked above it.
struct Capped<'a, R> {
    inner: R,
    used: &'a mut u64,
    max: u64,
    source: &'a str,
}

impl<R: BufRead> Read for Capped<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.fill_buf()?.read(buf)?;
        self.consume(n);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for Capped<'_, R> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if *self.used > self.max {
            return Err(std::io::Error::other(format!("snapshot for {} exceeds the {} byte limit", self.source, self.max)));
        }
        self.inner.fill_buf()
    }

    fn consume(&mut self, n: usize) {
        *self.used += n as u64;
        self.inner.consume(n);
    }
}

/// One import in progress over any stream of object texts.
pub struct Staged {
    store: Arc<Store>,
    writer: ImportWriter,
    opts: ImportOptions,
    progress: Arc<Progress>,
    started: Instant,
    /// Objects pushed and not yet parsed, and their size.
    chunk: Vec<String>,
    chunk_bytes: usize,
    /// Objects that parsed and belong to this source, kept or dropped by the class filter.
    valid: u64,
}

/// A parsed chunk element: `Ok` with the object, or the reason it can't be stored.
type ParseResult = Result<ParsedObject, ParseError>;

impl Staged {
    pub fn begin(store: &Arc<Store>, opts: ImportOptions, progress: Arc<Progress>) -> Result<Self> {
        let writer = store.begin_import(&opts.source, opts.batch_bytes)?;
        Ok(Staged { store: store.clone(), writer, opts, progress, started: Instant::now(), chunk: Vec::with_capacity(4096), chunk_bytes: 0, valid: 0 })
    }

    /// Add one object. Objects are parsed and written a chunk at a time, and a chunk is bounded in bytes as
    /// well as in objects: 4096 objects of `max_object_bytes` each would otherwise all be held, and parsed,
    /// at once. `flush` after the last one.
    pub fn push(&mut self, text: String) -> Result<()> {
        self.chunk_bytes += text.len();
        self.chunk.push(text);
        if self.chunk.len() == 4096 || self.chunk_bytes >= self.opts.batch_bytes {
            self.flush()?;
        }
        Ok(())
    }

    /// Parse and write what `push` still holds.
    pub fn flush(&mut self) -> Result<()> {
        let mut chunk = std::mem::take(&mut self.chunk);
        self.chunk_bytes = 0;
        let res = self.add_chunk(&chunk);
        chunk.clear();
        self.chunk = chunk;
        res
    }

    /// Add objects in order. Parsing fans out over threads; writing stays ordered so the last duplicate wins.
    fn add_chunk(&mut self, texts: &[String]) -> Result<()> {
        let threads = self.opts.threads.max(1);
        let parsed: Vec<ParseResult> = if threads == 1 || texts.len() < 64 {
            texts.iter().map(|t| parse_object(t, None)).collect()
        } else {
            let size = texts.len().div_ceil(threads);
            std::thread::scope(|s| {
                let handles: Vec<_> = texts
                    .chunks(size)
                    .map(|c| s.spawn(move || c.iter().map(|t| parse_object(t, None)).collect::<Vec<_>>()))
                    .collect();
                handles.into_iter().flat_map(|h| h.join().expect("parser does not panic")).collect()
            })
        };
        for (text, result) in texts.iter().zip(parsed) {
            self.progress.parsed.fetch_add(1, Relaxed);
            match result {
                Ok(o) if o.source.as_deref() != Some(&self.opts.source) => self.record_error(
                    format!("Invalid source {} for object {}, expected {}", o.source.unwrap_or_default(), o.pk, self.opts.source),
                ),
                Ok(o) => {
                    self.valid += 1;
                    if self.opts.class_filter.as_ref().is_some_and(|f| !f.contains(o.class.name())) {
                        self.progress.skipped.fetch_add(1, Relaxed);
                        continue;
                    }
                    self.writer.add(text, &o)?;
                    self.progress.imported.fetch_add(1, Relaxed);
                }
                Err(ParseError::UnknownClass(c)) => {
                    // Legacy IRRd artifacts (irrd4#232) are not objects at all.
                    if !c.starts_with("*xx") {
                        self.progress.skipped.fetch_add(1, Relaxed);
                        count_unknown(&mut self.progress.unknown_classes.lock(), &c, 1);
                    }
                }
                Err(e) => {
                    let head: String = text.chars().take(120).collect();
                    self.record_error(format!("{e}: {head}"));
                }
            }
        }
        if self.progress.cancel.load(Relaxed) {
            bail!("import cancelled");
        }
        Ok(())
    }

    fn record_error(&self, msg: String) {
        let msg = cut(&msg, SAMPLE_CHARS);
        self.progress.errors.fetch_add(1, Relaxed);
        irrd_metrics::IMPORT_ERRORS.with_label_values(&[&self.opts.source]).inc();
        tracing::warn!(source = %self.opts.source, "object rejected in import: {msg}");
        let mut samples = self.progress.error_samples.lock();
        if samples.len() < ERROR_SAMPLES {
            samples.push(msg);
        }
    }

    /// Verify, then atomically switch queries to the new data and write `update`'s checkpoint with it.
    pub fn activate(mut self, update: impl FnOnce(&mut SourceState)) -> Result<ImportStats> {
        let flushed = self.flush();
        let imported = self.progress.imported.load(Relaxed);
        if let Err(e) = flushed.and_then(|()| self.verify(imported)) {
            self.writer.abort()?;
            return Err(e);
        }
        let duplicates = self.writer.duplicates;
        self.writer.finish(update)?;
        let elapsed = self.started.elapsed().as_secs_f64();
        let p = &self.progress;
        let stats = ImportStats {
            bytes: p.bytes.load(Relaxed),
            parsed: p.parsed.load(Relaxed),
            imported: imported - duplicates,
            skipped: p.skipped.load(Relaxed),
            errors: p.errors.load(Relaxed),
            duplicates,
            unknown_classes: p.unknown_classes.lock().clone(),
            error_samples: p.error_samples.lock().clone(),
            elapsed_secs: elapsed,
            objects_per_sec: imported as f64 / elapsed.max(1e-9),
        };
        let m = &self.opts.source;
        irrd_metrics::IMPORT_OBJECTS.with_label_values(&[m]).inc_by(stats.imported);
        irrd_metrics::IMPORT_RATE.with_label_values(&[m]).set(stats.objects_per_sec as i64);
        Ok(stats)
    }

    fn verify(&self, imported: u64) -> Result<()> {
        let o = &self.opts;
        if imported < o.min_objects {
            bail!("snapshot has {imported} objects, fewer than the configured minimum {}", o.min_objects);
        }
        if let Some(pct) = o.max_shrink_percent.filter(|p| *p < 100.0) {
            let current: u64 = self.store.source_state(&o.source)?.counts.values().sum();
            let floor = current as f64 * (1.0 - pct / 100.0);
            if (imported as f64) < floor {
                bail!(
                    "snapshot has {imported} objects against {current} active, a drop over {pct}%: refusing to activate \
                     (snapshot_max_shrink_percent = 100 allows it)"
                );
            }
        }
        Ok(())
    }

    pub fn abort(self) -> Result<()> {
        self.writer.abort()
    }
}

/// Import one or more RPSL dumps as the complete new content of a source.
/// Queries keep using the old dataset throughout; on any error it stays active and the staged data goes.
pub fn import_files(
    store: &Arc<Store>,
    urls: &[String],
    opts: ImportOptions,
    progress: Arc<Progress>,
    update: impl FnOnce(&mut SourceState),
) -> Result<ImportStats> {
    if urls.is_empty() {
        bail!("no snapshot URL configured for {}", opts.source);
    }
    let mut staged = Staged::begin(store, opts.clone(), progress.clone())?;
    let hasher = Arc::new(Mutex::new(Sha256::new()));
    let deadline = staged.started + opts.max_duration;
    let mut read = 0u64;
    let run = (|| -> Result<()> {
        for url in urls {
            tracing::info!(source = %opts.source, %url, "reading snapshot");
            let raw = open_raw(url, opts.timeout)?;
            let tap = Tap { inner: raw, hasher: hasher.clone(), progress: progress.clone(), deadline };
            let capped = Capped { inner: decompress(tap)?, used: &mut read, max: opts.max_bytes, source: &opts.source };
            let mut paras = Paragraphs::new(capped, opts.max_object_bytes, true);
            let valid = staged.valid;
            while let Some(p) = paras.next_paragraph()? {
                staged.push(p)?;
            }
            staged.flush()?;
            if paras.oversized > 0 {
                let msg = format!("{} objects in {url} exceed the {} byte object limit", paras.oversized, opts.max_object_bytes);
                progress.errors.fetch_add(paras.oversized, Relaxed);
                progress.error_samples.lock().push(cut(&msg, SAMPLE_CHARS));
                tracing::warn!(source = %opts.source, "{msg}");
            }
            // A dump is not authenticated, and an upstream answering 200 with an empty body, an error page
            // or another source's dump yields no object of this source at all. IRRd 4 drops the objects
            // that file used to hold; here the data in use stays, unless the shrink limit is set to 100.
            // Each file is checked: the others of a split dump may hide the loss from the limit. (A
            // source with no data yet does activate empty, as in IRRd 4.)
            if staged.valid == valid && !opts.may_empty() {
                let current: u64 = store.source_state(&opts.source)?.counts.values().sum();
                if current > 0 {
                    bail!(
                        "snapshot file {url} has no valid object of {}, against {current} active: refusing to activate \
                         (snapshot_max_shrink_percent = 100 allows it)",
                        opts.source
                    );
                }
            }
        }
        Ok(())
    })();
    match run {
        Ok(()) => staged.activate(update),
        Err(e) => {
            staged.abort()?;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use irrd_core::ObjectClass;
    use irrd_storage::rocks::RocksConfig;
    use std::io::Write;

    /// Answers each of `replies` to one HTTP request, in order, on a local port.
    fn http_replies(replies: &'static [&'static str]) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for r in replies {
                let (mut c, _) = l.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = std::io::Read::read(&mut c, &mut buf);
                let _ = std::io::Write::write_all(&mut c, r.as_bytes());
            }
        });
        format!("http://{addr}/x")
    }

    #[test]
    fn refusals_carry_retry_after() {
        let url = http_replies(&[
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        ]);
        let t = Duration::from_secs(10);
        let e = open_raw(&url, t).err().unwrap();
        assert_eq!(refusal(&e), Some(&Refused { status: 429, retry_after: Some(Duration::from_secs(120)) }), "{e:#}");
        let e = fetch_small(&url, 64, t).unwrap_err();
        assert_eq!(refusal(&e), Some(&Refused { status: 503, retry_after: None }), "{e:#}");
        let e = open_conditional(&url, t, None, None).err().unwrap();
        assert!(refusal(&e).is_none(), "a 404 is not a refusal: {e:#}");
    }

    /// Runs `f` on its own thread and fails, rather than hang the test run, when it is not back in 20 s.
    fn bounded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(f()));
        rx.recv_timeout(Duration::from_secs(20)).expect("still blocked after 20 s: no timeout applies")
    }

    /// A one-shot FTP server serving `data` for any RETR. With `stall` it then keeps the data connection
    /// open without sending more.
    fn ftp_server(data: &'static [u8], stall: bool) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(b"220 ready\r\n").unwrap();
            let mut lines = BufReader::new(c.try_clone().unwrap()).lines();
            let mut data_listener = None;
            while let Some(Ok(line)) = lines.next() {
                let reply = match line.split(' ').next().unwrap() {
                    "USER" => "331 password\r\n".to_string(),
                    "PASS" => "230 in\r\n".to_string(),
                    "TYPE" => "200 ok\r\n".to_string(),
                    "PASV" => {
                        let dl = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                        let port = dl.local_addr().unwrap().port();
                        data_listener = Some(dl);
                        format!("227 Entering Passive Mode (127,0,0,1,{},{}).\r\n", port >> 8, port & 255)
                    }
                    "RETR" => {
                        c.write_all(b"150 sending\r\n").unwrap();
                        let (mut d, _) = data_listener.take().unwrap().accept().unwrap();
                        d.write_all(data).unwrap();
                        if stall {
                            std::thread::sleep(Duration::from_secs(60));
                        }
                        drop(d);
                        "226 done\r\n".to_string()
                    }
                    other => panic!("unexpected FTP command {other}"),
                };
                if c.write_all(reply.as_bytes()).is_err() {
                    break;
                }
            }
        });
        format!("ftp://{addr}/dump")
    }

    #[test]
    fn ftp_fetches_a_file() {
        let url = ftp_server(b"12345\n", false);
        assert_eq!(bounded(move || fetch_small(&url, 64, Duration::from_secs(5))).unwrap(), b"12345\n");
    }

    #[test]
    fn ftp_server_without_a_banner_times_out() {
        // Accepts (the listen backlog does) and never says 220.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ftp://{}/dump", l.local_addr().unwrap());
        let t = Instant::now();
        let e = bounded(move || open_raw(&url, Duration::from_millis(300)).err().map(|e| format!("{e:#}")));
        assert!(e.is_some_and(|e| e.contains("ftp connect")), "a silent server is an error");
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        drop(l);
    }

    #[test]
    fn ftp_server_that_never_ends_a_reply_is_cut_off() {
        // Every line arrives well within the timeout, and the reply never ends: at the banner, and at the
        // answer to the login.
        for after_banner in [false, true] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("ftp://{}/dump", l.local_addr().unwrap());
            let (gone_tx, gone) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                if after_banner {
                    c.write_all(b"220 ready\r\n").unwrap();
                    let _ = c.read(&mut [0u8; 256]);
                }
                while c.write_all(b"220-wait\r\n").is_ok() {
                    std::thread::sleep(Duration::from_millis(50));
                }
                let _ = gone_tx.send(());
            });
            let t = Instant::now();
            let e = bounded(move || open_raw(&url, Duration::from_millis(300)).err().map(|e| format!("{e:#}")));
            assert!(e.as_ref().is_some_and(|e| e.contains("no transfer started")), "{e:?}");
            assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
            // The connection is closed with it, so the thread reading the reply ends too.
            gone.recv_timeout(Duration::from_secs(5)).expect("the control connection is shut");
        }
    }

    #[test]
    fn ftp_stalled_data_connection_times_out() {
        let url = ftp_server(b"partial", true);
        let t = Instant::now();
        let r = bounded(move || fetch_small(&url, 64, Duration::from_millis(300)));
        assert!(r.is_err(), "a stalled transfer is an error, not a short file: {r:?}");
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    }

    fn store(d: &std::path::Path) -> Arc<Store> {
        Arc::new(Store::open_rocks(d, RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap())
    }

    const DUMP: &str = "# comment header\n\nroute: 192.0.2.0/24\norigin: AS1\nsource: T\n\nas-set: AS-A\nmembers: AS1\nsource: T\n\n\
        route: not-a-prefix\norigin: AS1\nsource: T\n\npoem: POEM-X\nsource: T\n\n*xx-foo: legacy\n\n\
        route: 198.51.100.0/24\norigin: AS1\nsource: OTHER\n\ngarbage without colon\n\naut-num: AS1\nsource: T\n";

    fn write(path: &std::path::Path, data: &[u8]) -> String {
        std::fs::write(path, data).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn check_result(s: &Arc<Store>, stats: &ImportStats) {
        assert_eq!(stats.imported, 3);
        assert_eq!(stats.errors, 3, "bad prefix, wrong source, garbage: {:?}", stats.error_samples);
        assert_eq!(stats.unknown_classes["poem"], 1);
        assert_eq!(stats.skipped, 1);
        let r = s.reader().unwrap();
        assert!(r.get("T", ObjectClass::AsSet, "AS-A").unwrap().is_some());
    }

    #[test]
    fn plain_gzip_bzip2_and_multipart() {
        let d = tempfile::tempdir().unwrap();
        let s = store(&d.path().join("db"));
        let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(DUMP.as_bytes()).unwrap();
        let mut bz = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bz.write_all(DUMP.as_bytes()).unwrap();
        for (name, data) in [("p.db", DUMP.as_bytes().to_vec()), ("g.db.gz", gz.finish().unwrap()), ("b.db.bz2", bz.finish().unwrap())] {
            let url = write(&d.path().join(name), &data);
            let stats = import_files(&s, &[url], ImportOptions::new("T"), Default::default(), |st| st.serial = Some(5)).unwrap();
            check_result(&s, &stats);
            assert_eq!(s.source_state("T").unwrap().serial, Some(5));
        }
        // Split dumps: several files form one dataset.
        let a = write(&d.path().join("a"), b"as-set: AS-A\nsource: T\n");
        let b = write(&d.path().join("b"), b"as-set: AS-B\nsource: T\n");
        let stats = import_files(&s, &[format!("file://{a}"), b], ImportOptions::new("T"), Default::default(), |_| {}).unwrap();
        assert_eq!(stats.imported, 2);
        assert_eq!(s.source_state("T").unwrap().counts.values().sum::<u64>(), 2);
    }

    #[test]
    fn oversized_and_endless_snapshots_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let s = store(&d.path().join("db"));
        let good = write(&d.path().join("good"), b"as-set: AS-A\nsource: T\n");
        import_files(&s, std::slice::from_ref(&good), ImportOptions::new("T"), Default::default(), |_| {}).unwrap();
        let live = |s: &Arc<Store>| s.source_state("T").unwrap().counts.values().sum::<u64>() == 1;

        // The byte limit counts decompressed bytes, over all files.
        let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::best());
        for i in 0..2000 {
            write!(gz, "as-set: AS-B{i}\nsource: T\n\n").unwrap();
        }
        let bomb = write(&d.path().join("bomb.gz"), &gz.finish().unwrap());
        let opts = ImportOptions { max_bytes: 10_000, ..ImportOptions::new("T") };
        let e = import_files(&s, &[bomb], opts, Default::default(), |_| {}).unwrap_err();
        assert!(e.to_string().contains("exceeds the 10000 byte limit"), "{e:#}");
        let opts = ImportOptions { max_bytes: 30, ..ImportOptions::new("T") };
        let e = import_files(&s, &[good.clone(), good], opts, Default::default(), |_| {}).unwrap_err();
        assert!(e.to_string().contains("exceeds the 30 byte limit"), "{e:#}");
        assert!(live(&s));
        // Streams that never end a paragraph, so never return one: one endless object (dropped as oversized,
        // line by line), one endless line, and comments only.
        for line in ["remarks: x\n".to_string(), "x".repeat(100), "# comment\n".to_string()] {
            let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::best());
            for _ in 0..5000 {
                gz.write_all(line.as_bytes()).unwrap();
            }
            let bomb = write(&d.path().join("endless.gz"), &gz.finish().unwrap());
            let opts = ImportOptions { max_bytes: 10_000, max_object_bytes: 1000, ..ImportOptions::new("T") };
            let p = Arc::new(Progress::default());
            let e = import_files(&s, &[bomb], opts, p.clone(), |_| {}).unwrap_err();
            assert!(e.to_string().contains("exceeds the 10000 byte limit"), "{line:?}: {e:#}");
            assert!(live(&s));
        }

        // An upstream that trickles: every read is well within `timeout`, the whole is not.
        let trickle = || {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/x", l.local_addr().unwrap());
            std::thread::spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                let _ = c.read(&mut [0u8; 4096]);
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
                for _ in 0..200 {
                    if c.write_all(b"as-set: AS-C\nsource: T\n\n").is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
            url
        };
        let url = trickle();
        let opts = ImportOptions { max_duration: Duration::from_millis(300), timeout: Duration::from_secs(5), ..ImportOptions::new("T") };
        let t = Instant::now();
        let e = bounded({
            let s = s.clone();
            move || import_files(&s, &[url], opts, Default::default(), |_| {}).unwrap_err()
        });
        assert!(format!("{e:#}").contains("deadline"), "{e:#}");
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert!(live(&s));

        // The same upstream, and the import is cancelled while it waits in a read: it ends at the next one.
        let p = Arc::new(Progress::default());
        let cancel = p.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            cancel.cancel.store(true, Relaxed);
        });
        let opts = ImportOptions { timeout: Duration::from_secs(5), ..ImportOptions::new("T") };
        let url = trickle();
        let t = Instant::now();
        let e = bounded({
            let s = s.clone();
            move || import_files(&s, &[url], opts, p, |_| {}).unwrap_err()
        });
        assert!(format!("{e:#}").contains("import cancelled"), "{e:#}");
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert!(live(&s));
    }

    #[test]
    fn chunk_is_bounded_in_bytes() {
        let d = tempfile::tempdir().unwrap();
        let s = store(&d.path().join("db"));
        // 100 objects of 1 KiB, and the byte limit ends the import at the 51st: by then all but the last
        // 4 KiB of chunk must have been handed on, not held for a 4096-object chunk that never fills.
        let mut dump = String::new();
        for i in 0..100 {
            dump.push_str(&format!("as-set: AS-C{i:02}\nremarks: {}\nsource: T\n\n", "x".repeat(990)));
        }
        let url = write(&d.path().join("d"), dump.as_bytes());
        let opts = ImportOptions { batch_bytes: 4096, max_bytes: 51_000, ..ImportOptions::new("T") };
        let p = Arc::new(Progress::default());
        let e = import_files(&s, std::slice::from_ref(&url), opts, p.clone(), |_| {}).unwrap_err();
        assert!(e.to_string().contains("byte limit"), "{e:#}");
        assert!((44..=50).contains(&p.parsed.load(Relaxed)), "{}", p.parsed.load(Relaxed));
        // Nothing is lost at the chunk boundaries.
        let opts = ImportOptions { batch_bytes: 4096, ..ImportOptions::new("T") };
        assert_eq!(import_files(&s, &[url], opts, Default::default(), |_| {}).unwrap().imported, 100);
    }

    #[test]
    fn snapshot_without_objects_does_not_replace_data() {
        let d = tempfile::tempdir().unwrap();
        let s = store(&d.path().join("db"));
        let run = |name: &str, data: &[u8], serial: u64| {
            let url = write(&d.path().join(name), data);
            import_files(&s, &[url], ImportOptions::new("T"), Default::default(), |st| st.serial = Some(serial))
        };
        // A source with no data yet takes an empty dump, as in IRRd 4.
        assert_eq!(run("empty", b"", 0).unwrap().imported, 0);
        run("good", b"as-set: AS-A\nsource: T\n", 1).unwrap();
        // An empty body, an error page, another source's dump: none of them empties a source in use.
        let cases: [(&str, &[u8]); 3] = [
            ("empty", b""),
            ("html", b"<html>\n<head><title>502 Bad Gateway</title></head>\n\n<body>try later</body>\n</html>\n"),
            ("other", b"as-set: AS-B\nsource: OTHER\n"),
        ];
        for (name, data) in cases {
            let e = run(name, data, 9).unwrap_err();
            assert!(e.to_string().contains("has no valid object of T, against 1 active"), "{name}: {e:#}");
            assert!(s.reader().unwrap().get("T", ObjectClass::AsSet, "AS-A").unwrap().is_some(), "{name}");
            assert_eq!(s.source_state("T").unwrap().serial, Some(1), "{name}: checkpoint unchanged");
        }
        // A small source is still a source.
        assert_eq!(run("small", b"as-set: AS-Z\nsource: T\n", 2).unwrap().imported, 1);
    }

    #[test]
    fn empty_file_of_a_split_dump_and_a_large_drop_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let s = store(&d.path().join("db"));
        let routes: String = (0..200).map(|i| format!("route: 10.{i}.0.0/16\norigin: AS1\nsource: T\n\n")).collect();
        let sets = write(&d.path().join("sets"), b"as-set: AS-A\nsource: T\n");
        let routes_url = write(&d.path().join("routes"), routes.as_bytes());
        let run = |urls: &[&String], o: ImportOptions| {
            let urls: Vec<String> = urls.iter().map(|u| u.to_string()).collect();
            import_files(&s, &urls, o, Default::default(), |st| st.serial = Some(st.serial.unwrap_or(0) + 1))
        };
        let active = || s.source_state("T").unwrap().counts.values().sum::<u64>();
        let new = || ImportOptions::new("T");
        assert_eq!(run(&[&sets, &routes_url], new()).unwrap().imported, 201);

        // One file of the two is an error page: the other one's objects do not make it a dump.
        let page = write(&d.path().join("page"), b"<html>\n<body>502 Bad Gateway</body>\n</html>\n");
        let e = run(&[&sets, &page], new()).unwrap_err();
        assert!(e.to_string().contains("/page has no valid object of T, against 201 active"), "{e:#}");
        // One file is cut short after its first object: no file is empty, so only a shrink limit sees the loss
        // of 199 of 201. There is none unless set, as in IRRd 4.
        let half = || ImportOptions { max_shrink_percent: Some(50.0), ..new() };
        let short = write(&d.path().join("short"), routes.split_inclusive("\n\n").next().unwrap().as_bytes());
        let e = run(&[&sets, &short], half()).unwrap_err();
        assert!(e.to_string().contains("2 objects against 201 active, a drop over 50%"), "{e:#}");
        // A class filter that keeps nothing of a file does not make that file empty; the drop is still one.
        let only_sets = || ImportOptions { class_filter: Some(HashSet::from(["as-set".to_string()])), ..half() };
        let e = run(&[&sets, &routes_url], only_sets()).unwrap_err();
        assert!(e.to_string().contains("1 objects against 201 active, a drop over 50%"), "{e:#}");
        assert_eq!((active(), s.source_state("T").unwrap().serial), (201, Some(1)), "nothing was activated");

        // Without a limit a source may shrink: the narrowed filter applies.
        let narrowed = ImportOptions { max_shrink_percent: None, ..only_sets() };
        assert_eq!(run(&[&sets, &routes_url], narrowed).unwrap().imported, 1);
        // But an empty file is still refused, until a limit of 100 says the source may be emptied.
        let any = |o: ImportOptions| ImportOptions { max_shrink_percent: Some(100.0), ..o };
        assert_eq!(run(&[&sets, &routes_url], any(only_sets())).unwrap().imported, 1);
        assert_eq!(active(), 1);
        let none = write(&d.path().join("none"), b"");
        assert!(run(&[&none], new()).is_err());
        assert_eq!(run(&[&none], any(new())).unwrap().imported, 0);
        assert_eq!((active(), s.source_state("T").unwrap().serial), (0, Some(4)));
    }

    #[test]
    fn text_from_the_dump_in_the_statistics_is_bounded() {
        let d = tempfile::tempdir().unwrap();
        let s = store(&d.path().join("db"));
        // 60 objects of another source with a long name, 300 unknown classes with long names, one good object.
        let mut dump = String::from("as-set: AS-A\nsource: T\n\n");
        for i in 0..60 {
            dump.push_str(&format!("as-set: AS-E{i}\nsource: {}\n\n", "S".repeat(5000)));
        }
        for i in 0..300 {
            dump.push_str(&format!("c{i:03}{}: a\nsource: T\n\n", "x".repeat(200)));
        }
        let url = write(&d.path().join("d"), dump.as_bytes());
        let p = Arc::new(Progress::default());
        let stats = import_files(&s, &[url], ImportOptions::new("T"), p.clone(), |_| {}).unwrap();
        assert_eq!((stats.imported, stats.errors, stats.skipped), (1, 60, 300), "all are counted");
        assert_eq!(stats.error_samples.len(), ERROR_SAMPLES);
        for e in &stats.error_samples {
            assert!(e.starts_with("Invalid source SSS") && e.ends_with("SSS ...") && e.chars().count() == SAMPLE_CHARS, "{e}");
        }
        assert_eq!(stats.unknown_classes.len(), UNKNOWN_CLASSES + 1);
        assert!(stats.unknown_classes.keys().all(|k| k.chars().count() <= CLASS_CHARS));
        assert_eq!((stats.unknown_classes.keys().filter(|k| k.starts_with("c0") && k.ends_with("x ...")).count(), stats.unknown_classes[OTHER_CLASSES]), (100, 200));
        assert_eq!(stats.unknown_classes.values().sum::<u64>(), 300);

        // Statistics saved before there were limits are cut to them, and those within them stay as they are.
        let again = stats.clone().bounded();
        assert_eq!((&again.error_samples, &again.unknown_classes), (&stats.error_samples, &stats.unknown_classes));
        let old = ImportStats {
            error_samples: vec!["\u{e9}".repeat(10_000), "short".into()],
            unknown_classes: (0..500).map(|i| (format!("c{i:03}{}", "x".repeat(200)), 2)).collect(),
            ..Default::default()
        }
        .bounded();
        assert_eq!((old.error_samples[0].chars().count(), old.error_samples[1].as_str()), (SAMPLE_CHARS, "short"));
        assert_eq!((old.unknown_classes.len(), old.unknown_classes[OTHER_CLASSES]), (UNKNOWN_CLASSES + 1, 800));
    }

    #[test]
    fn parallel_parsing_keeps_order_for_duplicates() {
        let d = tempfile::tempdir().unwrap();
        let s = store(&d.path().join("db"));
        let mut dump = String::new();
        for i in 0..5000 {
            dump.push_str(&format!("route: 10.{}.{}.0/24\norigin: AS1\nsource: T\n\n", i / 256, i % 256));
        }
        dump.push_str("route: 10.0.0.0/24\norigin: AS1\ndescr: last\nsource: T\n\n");
        let url = write(&d.path().join("d"), dump.as_bytes());
        let opts = ImportOptions { threads: 8, ..ImportOptions::new("T") };
        let stats = import_files(&s, &[url], opts, Default::default(), |_| {}).unwrap();
        assert_eq!((stats.imported, stats.duplicates), (5000, 1));
        let o = s.reader().unwrap().get("T", ObjectClass::Route, "10.0.0.0/24AS1").unwrap().unwrap();
        assert!(o.text.contains("last"));
    }

    #[test]
    fn failures_leave_active_dataset_untouched() {
        let d = tempfile::tempdir().unwrap();
        let s = store(&d.path().join("db"));
        let good = write(&d.path().join("good"), b"as-set: AS-A\nsource: T\n\nas-set: AS-B\nsource: T\n");
        import_files(&s, &[good], ImportOptions::new("T"), Default::default(), |st| st.serial = Some(1)).unwrap();
        let live = |s: &Arc<Store>| s.reader().unwrap().get("T", ObjectClass::AsSet, "AS-A").unwrap().is_some();
        // Missing file
        assert!(import_files(&s, &["/nonexistent".into()], ImportOptions::new("T"), Default::default(), |_| {}).is_err());
        assert!(live(&s));
        // Truncated gzip: decompression fails midway.
        let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        for i in 0..2000 {
            gz.write_all(format!("as-set: AS-X{i}\nsource: T\n\n").as_bytes()).unwrap();
        }
        let mut data = gz.finish().unwrap();
        data.truncate(data.len() / 2);
        let bad = write(&d.path().join("bad.gz"), &data);
        assert!(import_files(&s, &[bad], ImportOptions::new("T"), Default::default(), |st| st.serial = Some(99)).is_err());
        assert!(live(&s));
        assert_eq!(s.source_state("T").unwrap().serial, Some(1), "checkpoint unchanged");
        assert!(s.reader().unwrap().get("T", ObjectClass::AsSet, "AS-X0").unwrap().is_none(), "staged data invisible");
        // Below minimum / suspicious shrink.
        let small = write(&d.path().join("small"), b"as-set: AS-Z\nsource: T\n");
        let o = ImportOptions { min_objects: 2, ..ImportOptions::new("T") };
        assert!(import_files(&s, std::slice::from_ref(&small), o, Default::default(), |_| {}).is_err());
        let o = ImportOptions { max_shrink_percent: Some(25.0), ..ImportOptions::new("T") };
        assert!(import_files(&s, std::slice::from_ref(&small), o, Default::default(), |_| {}).is_err());
        assert!(live(&s));
        // Cancellation.
        let p = Arc::new(Progress::default());
        p.cancel.store(true, Relaxed);
        let g = write(&d.path().join("g2"), b"as-set: AS-Q\nsource: T\n");
        assert!(import_files(&s, &[g], ImportOptions::new("T"), p, |_| {}).is_err());
        assert!(live(&s));
        assert_eq!(s.source_state("T").unwrap().counts.values().sum::<u64>(), 2);
    }

    #[test]
    fn class_filter_and_progress() {
        let d = tempfile::tempdir().unwrap();
        let s = store(&d.path().join("db"));
        let url = write(&d.path().join("f"), DUMP.as_bytes());
        let o = ImportOptions { class_filter: Some(HashSet::from(["route".to_string()])), ..ImportOptions::new("T") };
        let p = Arc::new(Progress::default());
        let stats = import_files(&s, &[url], o, p.clone(), |_| {}).unwrap();
        assert_eq!(stats.imported, 1);
        assert_eq!(p.imported.load(Relaxed), 1);
        assert_eq!(p.bytes.load(Relaxed), DUMP.len() as u64);
        assert!(p.parsed.load(Relaxed) >= 7);
    }

    #[test]
    fn http_download() {
        use std::io::{BufRead as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2).flatten() {
                let mut r = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                let (status, body) = if line.contains("/ok") { ("200 OK", "as-set: AS-H\nsource: T\n") } else { ("404 Not Found", "nope") };
                let mut w = stream;
                write!(w, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let d = tempfile::tempdir().unwrap();
        let s = store(&d.path().join("db"));
        let stats = import_files(&s, &[format!("http://127.0.0.1:{port}/ok")], ImportOptions::new("T"), Default::default(), |_| {}).unwrap();
        assert_eq!(stats.imported, 1);
        assert!(import_files(&s, &[format!("http://127.0.0.1:{port}/missing")], ImportOptions::new("T"), Default::default(), |_| {}).is_err());
    }
}
