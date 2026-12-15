//! RRDP (RFC 8182) synchronisation into the on-disk cache the validation walk reads: a port of
//! rpki-client 9.7's `rrdp.c`, `rrdp_notification.c`, `rrdp_snapshot.c`, `rrdp_delta.c`, `rrdp_util.c`
//! and the RRDP half of `repo.c`.
//!
//! Layout: `<cache>/.rrdp/<SHA-256 of the notification URI, upper-case hex>/<host>/<path of the rsync
//! URI>`, with the session state in `<cache>/.rrdp/<hash>/.state` ([`state`]). This is where
//! `validate::walk` looks (`repo_lookup`).
//!
//! Atomicity (ours; rpki-client edits the directory in place and wipes it when a sync fails): every
//! sync builds the new tree in `<hash>.staging` (a hard-link copy of the current one for deltas, empty
//! for a snapshot), writes the new state file into it as its last step, then swaps it in with two
//! renames. A failure at any point deletes the staging directory and leaves the repository exactly as it
//! was. A staging directory (or a `<hash>.old` from the swap) that a crash left behind is dealt with at
//! the start of the next sync.

pub mod http;
pub mod state;
pub mod xml;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use crate::b64;
use crate::durable::{self, write_durable, FsFlush, SyncFs};
use crate::uri::{cache_path, valid_uri};
use crate::validate::{lstat, Lstat};

pub use http::Http;
use http::{valid_origin, BodyError, Fetched};
use state::{strtonum, State, MAX_RRDP_DELTAS, STATE_FILE};
use xml::{Element, Event, XmlError, XmlLimits};

/// `rrdp.h` `RRDP_XMLNS`.
const RRDP_XMLNS: &str = "http://www.ripe.net/rpki/rrdp";
/// `rrdp.h` `MAX_VERSION`.
const MAX_VERSION: i64 = 1;
const RSYNC_PROTO: &str = "rsync://";
/// The host of rsync URIs that would land in the trust anchors' namespace (`validate::walk::TA_DIR`).
const TA_HOST: &str = "ta";

/// What bounds a sync. [`Limits::default`] is rpki-client's.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Bytes of one HTTP body (`http.c` `MAX_CONTENTLEN`, 2 GiB).
    pub max_body: u64,
    /// Deltas applied in one run, and listed per repository (`extern.h` `MAX_RRDP_DELTAS`).
    pub max_deltas: usize,
    /// Decoded size of one published object (`extern.h` `MAX_FILE_SIZE`).
    pub max_file_size: usize,
    /// `extern.h` `MIN_FILE_SIZE`, compared with the upper bound of the decoded size as `rrdp_util.c`
    /// `publish_done` does.
    pub min_file_size: usize,
    /// Delta entries one notification may carry before it is refused (ours: rpki-client keeps whatever
    /// the notification lists above its minimum serial, without bound).
    pub max_notification_deltas: usize,
    pub xml: XmlLimits,
    /// The time for `.state` reinitialisation (`None`: the system clock). The only clock read in a sync.
    pub now: Option<i64>,
    /// `rrdp_session_parse`'s random early reinitialisation (a snapshot instead of deltas, now and then).
    pub random_reinit: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_body: http::MAX_CONTENT_LENGTH,
            max_deltas: MAX_RRDP_DELTAS,
            max_file_size: crate::cert::MAX_FILE_SIZE,
            min_file_size: 100,
            max_notification_deltas: 100_000,
            xml: XmlLimits::default(),
            now: None,
            random_reinit: true,
        }
    }
}

/// How a successful sync brought the repository up to date.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RrdpOutcome {
    /// Nothing to do: `304 Not Modified`, or the notification's serial is not ahead of ours.
    Unchanged,
    /// This many deltas were applied.
    Delta(usize),
    Snapshot,
}

/// Why a sync failed. The repository is as it was before the call in every case.
#[derive(Debug)]
pub enum Error {
    Cancelled,
    /// The notification URI is not a usable `https://host/path` URI.
    NotifyUri(String),
    /// Transport, TLS, redirects, status code, `Content-Length`.
    Http(String),
    /// A body longer than [`Limits::max_body`].
    TooLarge(u64),
    /// The document is not well-formed XML (or is outside the accepted subset, e.g. a DOCTYPE).
    Xml(String, XmlError),
    /// Well-formed XML that is not the RRDP document it should be, or contradicts the notification.
    Schema(String),
    /// The SHA-256 of a snapshot or delta is not the one the notification gave.
    Digest(String),
    /// A publish or withdraw that cannot be applied: bad URI, hash mismatch, duplicate, path conflict.
    Publish(String),
    /// A local file system failure.
    Io(String),
    /// The delta update failed and so did the snapshot it falls back to (`rrdp.c` `rrdp_failed`).
    AfterDeltaFailure { delta: Box<Error>, snapshot: Box<Error> },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Cancelled => f.write_str("cancelled"),
            Error::NotifyUri(s) => write!(f, "bad notification URI: {s}"),
            Error::Http(s) => write!(f, "HTTP: {s}"),
            Error::TooLarge(n) => write!(f, "body exceeds the limit of {n} bytes"),
            Error::Xml(uri, e) => write!(f, "{uri}: {e}"),
            Error::Schema(s) => write!(f, "RRDP document: {s}"),
            Error::Digest(s) => write!(f, "bad message digest: {s}"),
            Error::Publish(s) => write!(f, "publish/withdraw: {s}"),
            Error::Io(s) => write!(f, "I/O: {s}"),
            Error::AfterDeltaFailure { delta, snapshot } => {
                write!(f, "delta sync failed ({delta}); snapshot fallback failed ({snapshot})")
            }
        }
    }
}

impl std::error::Error for Error {}

fn io_err(what: impl fmt::Display, e: std::io::Error) -> Error {
    Error::Io(format!("{what}: {e}"))
}

// ---------------------------------------------------------------------------------------------------
// Encoding helpers

fn sha256(d: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, d).as_ref().try_into().expect("SHA-256 is 32 bytes")
}

/// `encoding.c` `hex_encode`: upper-case.
fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02X}")).collect()
}

/// `encoding.c` `hex_decode` for a SHA-256: exactly 64 hex digits. (rpki-client also accepts a shorter
/// even-length string and leaves the rest of the hash uninitialised; that is refused here.)
fn hex_decode32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// `validate.c` `valid_uuid`: a version 4 UUID of variant 1 in the 8-4-4-4-12 form.
fn valid_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b.iter().enumerate().all(|(n, &c)| match n {
        8 | 13 | 18 | 23 => c == b'-',
        14 => c == b'4',
        19 => matches!(c, b'8' | b'9' | b'a' | b'A' | b'b' | b'B'),
        _ => c.is_ascii_hexdigit(),
    })
}

fn xml_err(doc: &str, e: XmlError) -> Error {
    match e.io.as_ref().and_then(|io| io.get_ref()).and_then(|i| i.downcast_ref::<BodyError>()) {
        Some(BodyError::TooLarge(n)) => Error::TooLarge(*n),
        Some(BodyError::Cancelled) => Error::Cancelled,
        None => match &e.io {
            Some(io) => Error::Http(format!("{doc}: read failed: {io}")),
            None => Error::Xml(doc.to_string(), e),
        },
    }
}

/// Run `on` for every event until the document ends.
fn drive<R: Read>(
    doc: &str,
    r: &mut xml::Reader<R>,
    mut on: impl FnMut(Event) -> Result<(), Error>,
) -> Result<(), Error> {
    loop {
        match r.next_event().map_err(|e| xml_err(doc, e))? {
            Event::Eof => return Ok(()),
            ev => on(ev)?,
        }
    }
}

/// A reader that hashes what passes through it (`rrdp.c` `rrdp_data_handler`: `SHA256_Update` on every
/// byte, checked when the body ends).
struct HashReader<R> {
    inner: R,
    ctx: ring::digest::Context,
}

impl<R: Read> HashReader<R> {
    fn new(inner: R) -> Self {
        HashReader { inner, ctx: ring::digest::Context::new(&ring::digest::SHA256) }
    }

    fn finish(self) -> [u8; 32] {
        self.ctx.finish().as_ref().try_into().expect("SHA-256 is 32 bytes")
    }
}

impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.ctx.update(&buf[..n]);
        Ok(n)
    }
}

/// Attribute scanning shared by the three documents: `f` returns `true` for an attribute it consumed.
fn scan_attrs(
    el: &Element,
    what: &str,
    mut f: impl FnMut(&str, &str) -> bool,
) -> Result<(), Error> {
    for (n, v) in &el.attrs {
        if !f(n, v) {
            return Err(Error::Schema(format!("non conforming attribute '{n}' found in {what} elem")));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------
// Notification (`rrdp_notification.c`)

#[derive(Clone, Debug, PartialEq, Eq)]
struct DeltaItem {
    uri: String,
    hash: [u8; 32],
    serial: i64,
}

#[derive(Debug, Default)]
struct Notification {
    session_id: String,
    serial: i64,
    snapshot_uri: String,
    snapshot_hash: [u8; 32],
    /// The deltas the notification lists above `min_serial`, by serial.
    deltas: Vec<DeltaItem>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NScope {
    Start,
    Notification,
    Snapshot,
    PostSnapshot,
    Delta,
    End,
}

/// `rrdp_notification.c` `notification_xml_elem_start` / `_end` and the `start_*`/`end_*` handlers.
fn parse_notification<R: Read>(
    r: &mut xml::Reader<R>,
    notify_uri: &str,
    repo: &State,
    http: &Http,
    limits: &Limits,
) -> Result<Notification, Error> {
    let fail = |m: &str| Error::Schema(format!("notification: {m}"));
    let mut nx = Notification::default();
    let mut scope = NScope::Start;
    let mut version = 0i64;
    // `new_notification_xml`: the first delta line of the stored state.
    let mut min_serial = repo.delta(0).map(|(s, _)| s).unwrap_or(0);
    let mut queue: BTreeMap<i64, DeltaItem> = BTreeMap::new();
    let uri_ok = |u: &str| valid_uri(u, "") && http.accepts(u) && valid_origin(u, notify_uri);

    drive("notification", r, |ev| {
        match ev {
            Event::Start(el) => match el.name.as_str() {
                "notification" => {
                    if scope != NScope::Start {
                        return Err(fail("entered notification elem unexpectedly"));
                    }
                    let (mut xmlns, mut session) = (false, None);
                    scan_attrs(&el, "notification", |n, v| match n {
                        "xmlns" if v == RRDP_XMLNS && !xmlns => {
                            xmlns = true;
                            true
                        }
                        "session_id" if valid_uuid(v) && session.is_none() => {
                            session = Some(v.to_string());
                            true
                        }
                        "version" if version == 0 => match strtonum(v, 1, MAX_VERSION) {
                            Some(x) => {
                                version = x;
                                true
                            }
                            None => false,
                        },
                        "serial" if nx.serial == 0 => match strtonum(v, 1, i64::MAX) {
                            Some(x) => {
                                nx.serial = x;
                                true
                            }
                            None => false,
                        },
                        _ => false,
                    })?;
                    match session {
                        Some(s) if xmlns && version != 0 && nx.serial != 0 => nx.session_id = s,
                        _ => return Err(fail("incomplete notification attributes")),
                    }
                    // Limit deltas to the ones which matter for us.
                    if min_serial == 0 && nx.serial > limits.max_deltas as i64 {
                        min_serial = nx.serial - limits.max_deltas as i64;
                    }
                    scope = NScope::Notification;
                }
                "snapshot" => {
                    if scope != NScope::Notification {
                        return Err(fail("entered snapshot elem unexpectedly"));
                    }
                    let (mut uri, mut hash) = (None, None);
                    scan_attrs(&el, "snapshot", |n, v| match n {
                        "uri" if uri.is_none() && uri_ok(v) => {
                            uri = Some(v.to_string());
                            true
                        }
                        "hash" if hash.is_none() => match hex_decode32(v) {
                            Some(h) => {
                                hash = Some(h);
                                true
                            }
                            None => false,
                        },
                        _ => false,
                    })?;
                    let (Some(u), Some(h)) = (uri, hash) else {
                        return Err(fail("incomplete snapshot attributes"));
                    };
                    nx.snapshot_uri = u;
                    nx.snapshot_hash = h;
                    scope = NScope::Snapshot;
                }
                "delta" => {
                    if scope != NScope::PostSnapshot {
                        return Err(fail("entered delta elem unexpectedly"));
                    }
                    let (mut uri, mut hash, mut serial) = (None, None, 0i64);
                    scan_attrs(&el, "delta", |n, v| match n {
                        "uri" if uri.is_none() && uri_ok(v) => {
                            uri = Some(v.to_string());
                            true
                        }
                        "hash" if hash.is_none() => match hex_decode32(v) {
                            Some(h) => {
                                hash = Some(h);
                                true
                            }
                            None => false,
                        },
                        "serial" if serial == 0 => match strtonum(v, 1, i64::MAX) {
                            Some(x) => {
                                serial = x;
                                true
                            }
                            None => false,
                        },
                        _ => false,
                    })?;
                    let (Some(uri), Some(hash), true) = (uri, hash, serial != 0) else {
                        return Err(fail("incomplete delta attributes"));
                    };
                    // Delta serial must be smaller or equal to the notification serial.
                    if nx.serial < serial {
                        return Err(fail("bad delta serial"));
                    }
                    // optimisation, add only deltas that could be interesting
                    if min_serial < serial {
                        if queue.len() >= limits.max_notification_deltas {
                            return Err(fail("too many delta elements"));
                        }
                        let item = DeltaItem { uri, hash, serial };
                        if queue.insert(serial, item).is_some() {
                            return Err(fail("duplicate delta serial"));
                        }
                    }
                    scope = NScope::Delta;
                }
                _ => return Err(fail("unexpected elem found")),
            },
            Event::End(name) => match name.as_str() {
                "notification" => {
                    if scope != NScope::PostSnapshot {
                        return Err(fail("exited notification elem unexpectedly"));
                    }
                    scope = NScope::End;
                    // check that there are no holes in the list
                    let mut prev = 0;
                    for s in queue.keys() {
                        if prev != 0 && prev + 1 != *s {
                            return Err(fail("delta list has holes"));
                        }
                        prev = *s;
                    }
                }
                "snapshot" => {
                    if scope != NScope::Snapshot {
                        return Err(fail("exited snapshot elem unexpectedly"));
                    }
                    scope = NScope::PostSnapshot;
                }
                "delta" => {
                    if scope != NScope::Delta {
                        return Err(fail("exited delta elem unexpectedly"));
                    }
                    scope = NScope::PostSnapshot;
                }
                _ => return Err(fail("unexpected elem exit found")),
            },
            // The handlers ignore character data in the notification.
            Event::Text(_) | Event::Eof => {}
        }
        Ok(())
    })?;
    if scope != NScope::End {
        return Err(fail("document ended early"));
    }
    nx.deltas = queue.into_values().collect();
    Ok(nx)
}

#[derive(Debug, PartialEq, Eq)]
enum Task {
    Unchanged,
    Snapshot,
    Delta,
}

/// `notification_collect_deltas`: the delta lines of the new state.
fn collect_deltas(nx: &Notification, max_deltas: usize) -> Vec<String> {
    let max = max_deltas as i64;
    let keep_serial = if nx.serial > max { nx.serial - max + 1 } else { 0 };
    nx.deltas.iter().filter(|d| d.serial >= keep_serial).map(|d| format!("{} {}", d.serial, hex(&d.hash))).collect()
}

/// `notification_check_deltas`: compare the deltas listed with those stored in the state, and drop the
/// ones already applied. `false` when a delta changed since we saw it.
fn check_deltas(nx: &mut Notification, repo: &State) -> bool {
    let mut exp_idx = 0;
    let next = |idx: &mut usize| {
        let r = repo.delta(*idx);
        *idx += 1;
        r
    };
    let mut exp = next(&mut exp_idx);
    let new_serial = repo.serial.saturating_add(1);
    let mut kept = Vec::with_capacity(nx.deltas.len());
    for d in std::mem::take(&mut nx.deltas) {
        while let Some((es, _)) = exp {
            if es < d.serial {
                exp = next(&mut exp_idx);
            } else {
                break;
            }
        }
        if let Some((es, eh)) = exp {
            if es == d.serial {
                if hex(&d.hash) != eh {
                    tracing::warn!(
                        "{}#{}: unexpected delta mutation (expected {eh}, got {})",
                        nx.session_id,
                        es,
                        hex(&d.hash)
                    );
                    return false;
                }
                exp = next(&mut exp_idx);
            }
        }
        // is this delta needed?
        if d.serial >= new_serial {
            kept.push(d);
        }
    }
    nx.deltas = kept;
    true
}

/// `rrdp_notification.c` `notification_done`: snapshot, deltas or nothing. `nx.deltas` is left holding
/// exactly the deltas to apply, starting at `repo.serial + 1`.
fn notification_done(nx: &mut Notification, repo: &State, max_deltas: usize, notify_uri: &str) -> Task {
    // check the that the session_id was valid and still the same
    if repo.session_id.as_deref() != Some(nx.session_id.as_str()) {
        return Task::Snapshot;
    }
    // if repository serial is 0 fall back to snapshot
    if repo.serial == 0 {
        return Task::Snapshot;
    }
    // check that all needed deltas are available and valid
    if !check_deltas(nx, repo) {
        return Task::Snapshot;
    }
    if repo.serial > nx.serial {
        tracing::warn!("{notify_uri}: serial number decreased from {} to {}", repo.serial, nx.serial);
    }
    // if our serial is equal or plus 2, the repo is up to date
    if repo.serial >= nx.serial && repo.serial - nx.serial <= 2 {
        return Task::Unchanged;
    }
    // it makes no sense to process too many deltas
    if nx.serial - repo.serial > max_deltas as i64 {
        return Task::Snapshot;
    }
    // no deltas queued
    let Some(first) = nx.deltas.first() else {
        return Task::Snapshot;
    };
    // first possible delta is no match
    if repo.serial + 1 != first.serial {
        return Task::Snapshot;
    }
    // Ours: rpki-client asserts that the last delta is the notification's serial (`notification_delta_done`);
    // a list that stops short is taken as a reason for the snapshot instead.
    if nx.deltas.last().map(|d| d.serial) != Some(nx.serial) {
        return Task::Snapshot;
    }
    Task::Delta
}

// ---------------------------------------------------------------------------------------------------
// Publish and withdraw (`rrdp_util.c`, `repo.c` `rrdp_handle_file`)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PubKind {
    /// `publish` without a hash (always, in a snapshot).
    Add,
    /// `publish` with the hash of the file it replaces.
    Upd,
    /// `withdraw`.
    Del,
}

/// One `publish` or `withdraw` element being read (`struct publish_xml`).
struct Pending {
    kind: PubKind,
    uri: String,
    hash: Option<[u8; 32]>,
    /// The base64 text so far, without line feeds.
    text: Vec<u8>,
}

impl Pending {
    /// `publish_add_content`: line feeds are skipped (rpki-client skips the one-byte chunks `"\n"`; expat
    /// delivers every line feed as such a chunk), and the text may not grow past what could decode to
    /// more than `MAX_FILE_SIZE`.
    fn add(&mut self, t: &str, max_file_size: usize) -> Result<(), Error> {
        self.text.extend(t.bytes().filter(|&b| b != b'\n'));
        if decode_len(self.text.len()) > max_file_size {
            return Err(Error::Schema(format!("element for {} too big", self.uri)));
        }
        Ok(())
    }

    /// `publish_done`: decode the data, then apply it to `staging`.
    fn done(self, staging: &Staging, limits: &Limits) -> Result<(), Error> {
        let bad = |m: &str| Error::Schema(format!("bad publish/withdraw elem for {}: {m}", self.uri));
        let data = match self.kind {
            PubKind::Add | PubKind::Upd => {
                if decode_len(self.text.len()) < limits.min_file_size {
                    return Err(bad("data too small"));
                }
                b64::decode(&self.text).map_err(|()| bad("bad base64"))?
            }
            PubKind::Del => {
                if !self.text.is_empty() {
                    return Err(bad("withdraw with content"));
                }
                Vec::new()
            }
        };
        staging.apply(self.kind, &self.uri, self.hash.as_ref(), &data)
    }
}

/// `encoding.c` `base64_decode_len`: the decoded size EVP would reserve for `n` input bytes.
fn decode_len(n: usize) -> usize {
    n.div_ceil(4) * 3 + 1
}

// ---------------------------------------------------------------------------------------------------
// Snapshot and delta documents (`rrdp_snapshot.c`, `rrdp_delta.c`)

/// The attributes of the root element of a snapshot or delta: `xmlns`, `version`, `session_id` and `serial`,
/// which must match what the notification promised.
fn check_root(el: &Element, doc: &str, session: &str, serial: i64) -> Result<(), Error> {
    let fail = |m: &str| Error::Schema(format!("{doc}: {m}"));
    let (mut xmlns, mut version, mut sess, mut ser) = (false, 0i64, None, 0i64);
    scan_attrs(el, doc, |n, v| match n {
        "xmlns" if v == RRDP_XMLNS && !xmlns => {
            xmlns = true;
            true
        }
        "version" if version == 0 => match strtonum(v, 1, MAX_VERSION) {
            Some(x) => {
                version = x;
                true
            }
            None => false,
        },
        "session_id" if valid_uuid(v) && sess.is_none() => {
            sess = Some(v.to_string());
            true
        }
        "serial" if ser == 0 => match strtonum(v, 1, i64::MAX) {
            Some(x) => {
                ser = x;
                true
            }
            None => false,
        },
        _ => false,
    })?;
    let Some(sess) = sess else {
        return Err(fail("incomplete attributes"));
    };
    if !(xmlns && version != 0 && ser != 0) {
        return Err(fail("incomplete attributes"));
    }
    if sess != session {
        return Err(fail("session_id mismatch"));
    }
    if ser != serial {
        return Err(fail("serial mismatch"));
    }
    Ok(())
}

/// A `publish` start tag in a snapshot (`rrdp_snapshot.c` `start_publish_elem`): `uri`, and a bogus
/// `xmlns` is ignored.
fn snapshot_publish(el: &Element) -> Result<Pending, Error> {
    let mut uri = None;
    scan_attrs(el, "publish", |n, v| match n {
        "uri" if uri.is_none() && valid_uri(v, RSYNC_PROTO) => {
            uri = Some(v.to_string());
            true
        }
        "xmlns" => true,
        _ => false,
    })?;
    let uri = uri.ok_or_else(|| Error::Schema("snapshot: incomplete publish attributes".into()))?;
    Ok(Pending { kind: PubKind::Add, uri, hash: None, text: Vec::new() })
}

/// A `publish` or `withdraw` start tag in a delta (`rrdp_delta.c` `start_publish_withdraw_elem`).
fn delta_publish(el: &Element, withdraw: bool) -> Result<Pending, Error> {
    let (mut uri, mut hash) = (None, None);
    scan_attrs(el, "publish/withdraw", |n, v| match n {
        "uri" if uri.is_none() && valid_uri(v, RSYNC_PROTO) => {
            uri = Some(v.to_string());
            true
        }
        "hash" if hash.is_none() => match hex_decode32(v) {
            Some(h) => {
                hash = Some(h);
                true
            }
            None => false,
        },
        _ => false,
    })?;
    let uri = uri.ok_or_else(|| Error::Schema("delta: incomplete publish/withdraw attributes".into()))?;
    if withdraw && hash.is_none() {
        return Err(Error::Schema("delta: incomplete withdraw attributes".into()));
    }
    let kind = if withdraw {
        PubKind::Del
    } else if hash.is_some() {
        PubKind::Upd
    } else {
        PubKind::Add
    };
    Ok(Pending { kind, uri, hash, text: Vec::new() })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DScope {
    None,
    /// In `<snapshot>` or `<delta>` (a delta that has had no element yet is "empty").
    Root,
    Publish,
    End,
}

/// Apply a snapshot document to `staging`. Returns the number of objects published.
fn apply_snapshot<R: Read>(
    r: &mut xml::Reader<R>,
    staging: &Staging,
    session: &str,
    serial: i64,
    limits: &Limits,
) -> Result<usize, Error> {
    let fail = |m: &str| Error::Schema(format!("snapshot: {m}"));
    let (mut scope, mut cur, mut n) = (DScope::None, None::<Pending>, 0usize);
    drive("snapshot", r, |ev| {
        match ev {
            Event::Start(el) => match el.name.as_str() {
                "snapshot" => {
                    if scope != DScope::None {
                        return Err(fail("entered snapshot elem unexpectedly"));
                    }
                    check_root(&el, "snapshot", session, serial)?;
                    scope = DScope::Root;
                }
                "publish" => {
                    if scope != DScope::Root {
                        return Err(fail("entered publish elem unexpectedly"));
                    }
                    cur = Some(snapshot_publish(&el)?);
                    scope = DScope::Publish;
                }
                _ => return Err(fail("unexpected elem found")),
            },
            Event::End(name) => match name.as_str() {
                "snapshot" => {
                    if scope != DScope::Root {
                        return Err(fail("exited snapshot elem unexpectedly"));
                    }
                    scope = DScope::End;
                }
                "publish" => {
                    if scope != DScope::Publish {
                        return Err(fail("exited publish elem unexpectedly"));
                    }
                    cur.take().expect("publish in progress").done(staging, limits)?;
                    n += 1;
                    scope = DScope::Root;
                }
                _ => return Err(fail("unexpected elem exit found")),
            },
            Event::Text(t) => {
                if scope == DScope::Publish {
                    cur.as_mut().expect("publish in progress").add(&t, limits.max_file_size)?;
                }
            }
            Event::Eof => {}
        }
        Ok(())
    })?;
    if scope != DScope::End {
        return Err(fail("document ended early"));
    }
    Ok(n)
}

/// Apply one delta document to `staging`.
fn apply_delta<R: Read>(
    r: &mut xml::Reader<R>,
    staging: &Staging,
    session: &str,
    serial: i64,
    limits: &Limits,
) -> Result<usize, Error> {
    let fail = |m: &str| Error::Schema(format!("delta: {m}"));
    let (mut scope, mut cur, mut n) = (DScope::None, None::<Pending>, 0usize);
    drive("delta", r, |ev| {
        match ev {
            Event::Start(el) => match el.name.as_str() {
                "delta" => {
                    if scope != DScope::None {
                        return Err(fail("entered delta elem unexpectedly"));
                    }
                    check_root(&el, "delta", session, serial)?;
                    scope = DScope::Root;
                }
                name @ ("publish" | "withdraw") => {
                    if scope != DScope::Root {
                        return Err(fail("entered publish/withdraw elem unexpectedly"));
                    }
                    cur = Some(delta_publish(&el, name == "withdraw")?);
                    scope = DScope::Publish;
                }
                _ => return Err(fail("unexpected elem found")),
            },
            Event::End(name) => match name.as_str() {
                "delta" => {
                    if scope == DScope::Root && n == 0 {
                        return Err(fail("empty delta"));
                    }
                    if scope != DScope::Root {
                        return Err(fail("exited delta elem unexpectedly"));
                    }
                    scope = DScope::End;
                }
                "publish" | "withdraw" => {
                    if scope != DScope::Publish {
                        return Err(fail("exited publish/withdraw elem unexpectedly"));
                    }
                    let p = cur.take().expect("publish in progress");
                    // `<publish>` closed by `</withdraw>` is not well-formed, so the tokenizer has
                    // already refused it.
                    p.done(staging, limits)?;
                    n += 1;
                    scope = DScope::Root;
                }
                _ => return Err(fail("unexpected elem exit found")),
            },
            Event::Text(t) => {
                if scope == DScope::Publish {
                    cur.as_mut().expect("publish in progress").add(&t, limits.max_file_size)?;
                }
            }
            Event::Eof => {}
        }
        Ok(())
    })?;
    if scope != DScope::End {
        return Err(fail("document ended early"));
    }
    Ok(n)
}

// ---------------------------------------------------------------------------------------------------
// The staging tree

/// A repository tree under construction.
struct Staging {
    root: PathBuf,
    /// The cache root, whose valid tree (`<cache>/<host>/<path>`) holds the files a run moved out of the
    /// RRDP tree: `rrdp_filename(rr, uri, 1)`. `None` in tests of the staging tree alone.
    valid: Option<PathBuf>,
    /// URIs withdrawn so far in this sync (`rr->deleted`). A withdrawn file stays where it is until the
    /// run's commit removes it ([`sync_tracked`]).
    deleted: RefCell<BTreeSet<String>>,
    /// The flush of the file system that holds the tree, opened before anything is written to it: objects
    /// are not fsynced one by one, [`Staging::write_state`] flushes them all before the state.
    fs: Box<dyn FsFlush>,
}

impl Staging {
    /// A staging tree at `root`, whose parent exists. The file system flush is opened on the parent, before
    /// `root` is created or anything written below it.
    fn at(root: &Path, fs: Box<dyn FsFlush>) -> Staging {
        Staging { root: root.to_path_buf(), valid: None, deleted: RefCell::default(), fs }
    }

    fn open_fs(root: &Path) -> Result<Box<dyn FsFlush>, Error> {
        let parent = root.parent().expect("a staging tree has a parent");
        Ok(Box::new(SyncFs::open(parent).map_err(|e| io_err(parent.display(), e))?))
    }

    /// Look up the files a delta replaces or withdraws in the valid tree under `cache` too.
    fn with_valid(mut self, cache: &Path) -> Staging {
        self.valid = Some(cache.to_path_buf());
        self
    }

    /// Continue the withdrawals of an earlier attempt of the same sync (a failed delta's survive into the
    /// snapshot, as `rrdp_clear` leaves `rr->deleted` alone).
    fn with_deleted(self, deleted: BTreeSet<String>) -> Staging {
        *self.deleted.borrow_mut() = deleted;
        self
    }

    /// An empty staging tree (a snapshot starts from nothing: `rrdp_clear_repo`).
    fn empty(root: &Path) -> Result<Staging, Error> {
        let fs = Staging::open_fs(root)?;
        std::fs::create_dir(root).map_err(|e| io_err(root.display(), e))?;
        Ok(Staging::at(root, fs))
    }

    /// A copy of `repo`, hard-linked file by file so that it costs no data. Files are never modified in
    /// place (a changed file is removed and created anew), so the links cannot alter `repo`. Anything
    /// but directories and regular files in `repo` is an error: it holds none of ours.
    fn copy_of(repo: &Path, root: &Path) -> Result<Staging, Error> {
        Staging::copy_with(repo, root, &|s, d| std::fs::hard_link(s, d))
    }

    /// [`Staging::copy_of`] with the linking step as a parameter (a test makes it fail to force the copy).
    fn copy_with(repo: &Path, root: &Path, link: &dyn Fn(&Path, &Path) -> std::io::Result<()>) -> Result<Staging, Error> {
        fn walk(from: &Path, to: &Path, link: &dyn Fn(&Path, &Path) -> std::io::Result<()>) -> Result<(), Error> {
            std::fs::create_dir(to).map_err(|e| io_err(to.display(), e))?;
            for e in std::fs::read_dir(from).map_err(|e| io_err(from.display(), e))? {
                let e = e.map_err(|e| io_err(from.display(), e))?;
                let src = e.path();
                let ft = e.file_type().map_err(|x| io_err(src.display(), x))?;
                let dst = to.join(e.file_name());
                if ft.is_dir() {
                    walk(&src, &dst, link)?;
                } else if ft.is_file() {
                    if link(&src, &dst).is_err() {
                        // A real copy, written back with the staged objects by the flush before the
                        // state.
                        copy_new(&src, &dst)?;
                    }
                } else {
                    return Err(Error::Io(format!("{}: neither a directory nor a regular file", src.display())));
                }
            }
            Ok(())
        }
        let fs = Staging::open_fs(root)?;
        walk(repo, root, link)?;
        Ok(Staging::at(root, fs))
    }

    /// The valid tree's copy of `rest` (`host/path`), if there is a valid tree and it has the file.
    fn valid_file(&self, rest: &str, bad: &dyn Fn(&str) -> Error) -> Result<Option<Vec<u8>>, Error> {
        let Some(cache) = &self.valid else { return Ok(None) };
        match lstat(cache, rest) {
            Ok(Lstat::NoEnt) => Ok(None),
            Ok(Lstat::Symlink) => Err(bad("path contains a symbolic link")),
            Ok(Lstat::Found(md)) if md.is_file() => {
                let p = cache.join(rest);
                std::fs::read(&p).map(Some).map_err(|e| io_err(p.display(), e))
            }
            // A directory, or a file in the middle of the path: no file to check against.
            Ok(Lstat::Found(_)) => Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => Ok(None),
            Err(e) => Err(io_err(cache.join(rest).display(), e)),
        }
    }

    /// `repo.c` `rrdp_handle_file`: check the hash of the file a delta replaces or removes, then write
    /// the new content or record the withdrawal. `uri` is an rsync URI that passed `valid_uri`.
    ///
    /// A withdrawn file is not removed here: like rpki-client, the run may still use it (a manifest that
    /// lists it), and its commit removes it from the RRDP and, if unused, the valid tree
    /// (`repo_cleanup_rrdp`). A withdrawn URI cannot be updated or withdrawn again, but can be published
    /// again (no duplicate check then: `O_EXCL` only for a URI not withdrawn).
    fn apply(&self, kind: PubKind, uri: &str, hash: Option<&[u8; 32]>, data: &[u8]) -> Result<(), Error> {
        let bad = |m: &str| Error::Publish(format!("{uri}: {m}"));
        let rest = &uri[RSYNC_PROTO.len()..];
        if rest.split('/').next().is_some_and(|h| h.eq_ignore_ascii_case(TA_HOST)) {
            return Err(bad("repository host \"ta\" is reserved for trust anchors"));
        }
        let path = cache_path(&self.root, uri).ok_or_else(|| bad("URI unusable as a cache path"))?;
        let existing = match lstat(&self.root, rest) {
            Ok(Lstat::NoEnt) => None,
            Ok(Lstat::Symlink) => return Err(bad("path contains a symbolic link")),
            Ok(Lstat::Found(md)) if md.is_file() => Some(md),
            Ok(Lstat::Found(_)) => return Err(bad("names a directory")),
            Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => {
                return Err(bad("path conflicts with an existing file"));
            }
            Err(e) => return Err(io_err(path.display(), e)),
        };
        match kind {
            PubKind::Add => {}
            PubKind::Upd | PubKind::Del => {
                if self.deleted.borrow().contains(uri) {
                    return Err(bad("already deleted"));
                }
                let want = hash.expect("update and withdraw carry a hash");
                // The RRDP tree first, then the valid tree, where a run's commit moved every file it
                // validated (`rrdp_filename(rr, uri, try)` for try 0 and 1).
                let have = match existing {
                    Some(_) => std::fs::read(&path).map_err(|e| io_err(path.display(), e))?,
                    None => self
                        .valid_file(rest, &bad)?
                        .ok_or_else(|| bad("file to replace or withdraw does not exist"))?,
                };
                if sha256(&have) != *want {
                    return Err(bad("bad file digest"));
                }
            }
        }
        if kind == PubKind::Del {
            self.deleted.borrow_mut().insert(uri.to_string());
            return Ok(());
        }
        // Published again after a withdraw (`filepath_put(&rr->deleted, fp)`).
        let was_deleted = self.deleted.borrow_mut().remove(uri);
        if kind == PubKind::Add && existing.is_some() && !was_deleted {
            return Err(bad("duplicate publish element"));
        }
        if existing.is_some() {
            // Never write through the hard link into the live repository.
            std::fs::remove_file(&path).map_err(|e| io_err(path.display(), e))?;
        }
        let parent = path.parent().expect("a cache path has a parent");
        std::fs::create_dir_all(parent).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotADirectory | std::io::ErrorKind::AlreadyExists => {
                bad("path conflicts with an existing file")
            }
            _ => io_err(parent.display(), e),
        })?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| io_err(path.display(), e))?;
        // No fsync: `write_state` flushes the file system once, before the state that refers to this.
        std::io::Write::write_all(&mut f, data).map_err(|e| io_err(path.display(), e))
    }

    /// Write the state file: last step before the swap.
    fn write_state(&self, st: &State) -> Result<(), Error> {
        // One flush of the file system makes every object written to the tree (data, mtime and the
        // directory entries naming it) durable, so the state can never be durable before the data it
        // describes. A write-back error since the tree was started fails the sync here.
        self.fs.flush().map_err(|e| io_err(format!("sync file system of {}", self.root.display()), e))?;
        let tmp = self.root.join(format!("{STATE_FILE}.tmp"));
        let mut f = std::fs::File::create(&tmp).map_err(|e| io_err(tmp.display(), e))?;
        write_durable(&mut f, st.render().as_bytes()).map_err(|e| io_err(tmp.display(), e))?;
        std::fs::rename(&tmp, self.root.join(STATE_FILE)).map_err(|e| io_err(tmp.display(), e))?;
        sync_dir(&self.root)
    }
}

/// Copy a file (not synced: the flush before the state covers it). `dst` must not exist. Failures name the
/// step.
fn copy_new(src: &Path, dst: &Path) -> Result<(), Error> {
    let mut from = std::fs::File::open(src).map_err(|e| io_err(format!("copy {}", src.display()), e))?;
    let mut to = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| io_err(format!("copy to {}", dst.display()), e))?;
    std::io::copy(&mut from, &mut to).map(drop).map_err(|e| io_err(format!("copy to {}", dst.display()), e))
}

/// fsync a directory (makes the entries created, renamed or removed in it durable).
fn sync_dir(d: &Path) -> Result<(), Error> {
    durable::sync_dir(d).map_err(|e| io_err(format!("sync {}", d.display()), e))
}

/// Removes a directory tree when dropped, unless it was disarmed.
struct Cleanup(Option<PathBuf>);

impl Cleanup {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            remove_tree(&p);
        }
    }
}

/// Remove a file, symlink or directory tree, ignoring a missing path. Failures are logged.
fn remove_tree(p: &Path) {
    match std::fs::symlink_metadata(p) {
        Ok(md) if md.is_dir() => {
            if let Err(e) = std::fs::remove_dir_all(p) {
                tracing::warn!("{}: cannot remove: {e}", p.display());
            }
        }
        Ok(_) => {
            if let Err(e) = std::fs::remove_file(p) {
                tracing::warn!("{}: cannot remove: {e}", p.display());
            }
        }
        Err(_) => {}
    }
}

fn exists(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

// ---------------------------------------------------------------------------------------------------
// The sync

struct Paths {
    repo: PathBuf,
    staging: PathBuf,
    old: PathBuf,
}

/// Undo what a crash may have left: a `<hash>.old` is the repository when the swap stopped between its
/// two renames (and garbage when the repository exists), a `<hash>.staging` is always garbage.
fn recover(p: &Paths) -> Result<(), Error> {
    if exists(&p.old) {
        if exists(&p.repo) {
            remove_tree(&p.old);
        } else {
            std::fs::rename(&p.old, &p.repo).map_err(|e| io_err(p.old.display(), e))?;
        }
    }
    remove_tree(&p.staging);
    Ok(())
}

fn system_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// `rrdp_session_parse`: the stored state, or a fresh one (with `last_reset` = now) when there is none or
/// it must be reset.
fn load_state(repo: &Path, now: i64, limits: &Limits) -> State {
    let fresh = State { last_reset: now, ..State::default() };
    let file = repo.join(STATE_FILE);
    let text = match std::fs::read(&file) {
        Ok(b) => match String::from_utf8(b) {
            Ok(t) => t,
            Err(_) => {
                tracing::warn!("{}: state file is not text, reinitializing", file.display());
                return fresh;
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return fresh,
        Err(e) => {
            tracing::warn!("{}: cannot read the state file: {e}", file.display());
            return fresh;
        }
    };
    let st = match State::parse(&text) {
        Ok(s) => s,
        Err(why) => {
            tracing::warn!("{}: {why}, reinitializing", file.display());
            return fresh;
        }
    };
    let draw = |n: u32| {
        if !limits.random_reinit {
            return u32::MAX;
        }
        let mut b = [0u8; 4];
        match ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b) {
            Ok(()) => u32::from_le_bytes(b) % n,
            Err(_) => 0,
        }
    };
    if st.needs_reinit(now, draw) {
        tracing::warn!("{}: reinitializing", file.display());
        return fresh;
    }
    st
}

/// Fetch a snapshot or delta, run `f` on it and check the digest of the whole body.
fn fetch_checked<T>(
    http: &Http,
    uri: &str,
    want: &[u8; 32],
    limits: &Limits,
    cancel: &AtomicBool,
    f: impl FnOnce(&mut xml::Reader<HashReader<http::Body<'_>>>) -> Result<T, Error>,
) -> Result<T, Error> {
    let Fetched::Body(body, _) = http.get(uri, None, limits.max_body, cancel)? else {
        return Err(Error::Http(format!("{uri}: unexpected 304")));
    };
    let mut reader = xml::Reader::new(HashReader::new(body), limits.xml);
    let out = f(&mut reader)?;
    // The document is complete and the tokenizer has read to the end of the body.
    let got = reader.into_inner().finish();
    if got != *want {
        return Err(Error::Digest(format!("{uri}: expected {}, got {}", hex(want), hex(&got))));
    }
    Ok(out)
}

/// Is `uri` usable as the notification URI: fetchable, valid, with a host and a path.
fn check_notify_uri(uri: &str, http: &Http) -> Result<(), Error> {
    if !valid_uri(uri, "") {
        return Err(Error::NotifyUri(format!("{uri}: not a valid URI")));
    }
    if !http.accepts(uri) {
        return Err(Error::NotifyUri(format!("{uri}: only https:// URIs are fetched")));
    }
    if !valid_origin(uri, uri) {
        return Err(Error::NotifyUri(format!("{uri}: no host and path")));
    }
    Ok(())
}

/// Bring the repository of `notify_uri` below `<cache>/.rrdp/` up to date, as rpki-client's RRDP process
/// does, without ever leaving it half updated: on `Err` the repository is as it was.
///
/// 1. The notification is fetched (`If-Modified-Since` from the stored state). 304, or a serial that is
///    equal to ours or at most 2 behind ours, is [`RrdpOutcome::Unchanged`].
/// 2. A new session, serial 0, a changed delta, a gap in the deltas or more than
///    [`Limits::max_deltas`] to go takes the snapshot; else the deltas are applied in order.
/// 3. A delta failure takes the snapshot too (`rrdp_failed`); a snapshot failure is final.
pub fn sync(
    notify_uri: &str,
    cache: &Path,
    http: &Http,
    limits: &Limits,
    cancel: &AtomicBool,
) -> Result<RrdpOutcome, Error> {
    sync_tracked(notify_uri, cache, http, limits, cancel, &mut BTreeSet::new())
}

/// [`sync`], which also sets `withdrawn` to the URIs this sync withdrew and did not publish again
/// (`rr->deleted`; empty when the sync fails, as `rrdp_finish` frees it). The withdrawn files are still in
/// the repository's RRDP tree (or only in the valid tree): the run's commit removes them
/// (`repo_cleanup_rrdp`).
pub fn sync_tracked(
    notify_uri: &str,
    cache: &Path,
    http: &Http,
    limits: &Limits,
    cancel: &AtomicBool,
    withdrawn: &mut BTreeSet<String>,
) -> Result<RrdpOutcome, Error> {
    withdrawn.clear();
    let r = sync_inner(notify_uri, cache, http, limits, cancel, withdrawn);
    if r.is_err() {
        withdrawn.clear();
    }
    r
}

fn sync_inner(
    notify_uri: &str,
    cache: &Path,
    http: &Http,
    limits: &Limits,
    cancel: &AtomicBool,
    deleted: &mut BTreeSet<String>,
) -> Result<RrdpOutcome, Error> {
    check_notify_uri(notify_uri, http)?;
    let name = hex(&sha256(notify_uri.as_bytes()));
    let rrdp_dir = cache.join(".rrdp");
    std::fs::create_dir_all(&rrdp_dir).map_err(|e| io_err(rrdp_dir.display(), e))?;
    if matches!(lstat(cache, ".rrdp"), Ok(Lstat::Symlink)) {
        return Err(Error::Io(format!("{} is a symbolic link", rrdp_dir.display())));
    }
    let paths = Paths {
        repo: rrdp_dir.join(&name),
        staging: rrdp_dir.join(format!("{name}.staging")),
        old: rrdp_dir.join(format!("{name}.old")),
    };
    recover(&paths)?;
    if matches!(lstat(cache, &format!(".rrdp/{name}")), Ok(Lstat::Symlink)) {
        return Err(Error::Io(format!("{} is a symbolic link", paths.repo.display())));
    }
    let now = limits.now.unwrap_or_else(system_now);
    let mut repo = load_state(&paths.repo, now, limits);
    if !paths.repo.is_dir() {
        // Files we have no record of: nothing to apply deltas to.
        repo = State { last_reset: repo.last_reset, ..State::default() };
    }

    // The notification.
    let ims = repo.last_mod.as_deref().filter(|_| repo.session_id.is_some());
    let (mut nx, last_mod) = match http.get(notify_uri, ims, limits.max_body, cancel)? {
        Fetched::NotModified => return Ok(RrdpOutcome::Unchanged),
        Fetched::Body(body, last_mod) => {
            let mut r = xml::Reader::new(body, limits.xml);
            (parse_notification(&mut r, notify_uri, &repo, http, limits)?, last_mod)
        }
    };
    let collected = collect_deltas(&nx, limits.max_deltas);
    let task = notification_done(&mut nx, &repo, limits.max_deltas, notify_uri);
    let new_state = State {
        session_id: Some(nx.session_id.clone()),
        serial: nx.serial,
        last_reset: repo.last_reset,
        last_mod,
        deltas: collected,
    };

    let mut delta_failure = None;
    if task == Task::Unchanged {
        return Ok(RrdpOutcome::Unchanged);
    }
    if task == Task::Delta {
        match sync_deltas(&nx, &repo, cache, &paths, &new_state, http, limits, cancel, deleted) {
            Ok(n) => return Ok(RrdpOutcome::Delta(n)),
            Err(Error::Cancelled) => return Err(Error::Cancelled),
            Err(e) => {
                tracing::warn!("{notify_uri}: delta sync failed, fallback to snapshot: {e}");
                delta_failure = Some(e);
            }
        }
    }
    match sync_snapshot(&nx, &paths, &new_state, http, limits, cancel, deleted) {
        Ok(()) => Ok(RrdpOutcome::Snapshot),
        Err(Error::Cancelled) => Err(Error::Cancelled),
        Err(e) => match delta_failure {
            Some(d) => Err(Error::AfterDeltaFailure { delta: Box::new(d), snapshot: Box::new(e) }),
            None => Err(e),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn sync_deltas(
    nx: &Notification,
    repo: &State,
    cache: &Path,
    paths: &Paths,
    new_state: &State,
    http: &Http,
    limits: &Limits,
    cancel: &AtomicBool,
    deleted: &mut BTreeSet<String>,
) -> Result<usize, Error> {
    let mut guard = Cleanup(Some(paths.staging.clone()));
    let staging = Staging::copy_of(&paths.repo, &paths.staging)?.with_valid(cache).with_deleted(std::mem::take(deleted));
    let mut serial = repo.serial;
    let r = (|| {
        for d in &nx.deltas {
            // `notification_get_next`: bump the serial, then use the first delta.
            serial += 1;
            debug_assert_eq!(d.serial, serial);
            tracing::debug!("fetching delta {} ({})", d.serial, d.uri);
            fetch_checked(http, &d.uri, &d.hash, limits, cancel, |r| {
                apply_delta(r, &staging, &nx.session_id, serial, limits)
            })?;
        }
        staging.write_state(new_state)?;
        commit(paths)
    })();
    // The withdrawals so far stand even if a delta failed (rpki-client has seen them).
    *deleted = staging.deleted.take();
    r?;
    guard.disarm();
    Ok(nx.deltas.len())
}

fn sync_snapshot(
    nx: &Notification,
    paths: &Paths,
    new_state: &State,
    http: &Http,
    limits: &Limits,
    cancel: &AtomicBool,
    deleted: &mut BTreeSet<String>,
) -> Result<(), Error> {
    let mut guard = Cleanup(Some(paths.staging.clone()));
    remove_tree(&paths.staging);
    let staging = Staging::empty(&paths.staging)?.with_deleted(std::mem::take(deleted));
    tracing::debug!("fetching snapshot {}", nx.snapshot_uri);
    let r = fetch_checked(http, &nx.snapshot_uri, &nx.snapshot_hash, limits, cancel, |r| {
        apply_snapshot(r, &staging, &nx.session_id, nx.serial, limits)
    })
    .and_then(|_| staging.write_state(new_state))
    .and_then(|()| commit(paths));
    *deleted = staging.deleted.take();
    r?;
    guard.disarm();
    Ok(())
}

/// Swap the staging tree in. Rename cannot replace a non-empty directory, so the old tree is moved aside
/// first; `recover` puts it back if a crash lands between the two renames.
fn commit(p: &Paths) -> Result<(), Error> {
    let parent = p.repo.parent().expect("repository has a parent");
    if exists(&p.repo) {
        std::fs::rename(&p.repo, &p.old).map_err(|e| io_err(p.repo.display(), e))?;
        sync_dir(parent)?;
        if let Err(e) = std::fs::rename(&p.staging, &p.repo) {
            let _ = std::fs::rename(&p.old, &p.repo);
            return Err(io_err(p.staging.display(), e));
        }
        sync_dir(parent)?;
        remove_tree(&p.old);
    } else {
        std::fs::rename(&p.staging, &p.repo).map_err(|e| io_err(p.staging.display(), e))?;
        sync_dir(parent)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
