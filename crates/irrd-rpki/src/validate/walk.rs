//! The walk: rpki-client 9.7's entity queue (`main.c` `entityq_add`, `queue_add_from_tal`,
//! `queue_add_from_cert`, `queue_add_from_mft`, `entity_process`) with the parser side (`parser.c`
//! `parse_entity`, `proc_parser_root_cert`, `proc_parser_cert`, `proc_parser_mft`, `proc_parser_mft_pre`,
//! `proc_parser_mft_check`, `parse_load_crl_from_mft`, `proc_parser_roa`, `proc_parser_aspa`,
//! `proc_parser_tak`) run in the same process, one entity at a time.
//!
//! rpki-client runs the parser in worker threads, so its processing order varies between runs; here it is
//! breadth-first in manifest order. Only tie-breaks depend on the order (which file of two with the same path
//! is "already visited", which TAL a duplicate VRP of equal expiry is attributed to), as in rpki-client.
//!
// ponytail: sequential. The RIPE fixture (23,482 certificates, 23,476 manifests looked up, 36 MB hashed; listed
// files are read twice, hashed then parsed) walks in 2.0 s (release) / 7.1 s (debug) on one core; rpki-client
// needs 17 s with its threads. Parallelise across
// CAs (std::thread::scope over the queue) if a full five-TAL run gets past a minute.

use super::{lstat, vrp_cmp, AspaOut, Brk, Error, Lstat, NonFuncCa, Output, RepoDirs, Stats, TrustAnchor, Vrp};
use crate::aspa::{self, Aspa, MAX_ASPA_PROVIDERS};
use crate::cert::{self, names_equal, Cert, Purpose, MAX_FILE_SIZE};
use crate::cms;
use crate::crl::{self, Crl};
use crate::mft::{self, file_type, Mft, Rtype};
use crate::resources::{AsRes, IpRes, Resources};
use crate::roa;
use crate::uri::valid_uri;
use irrd_core::Prefix;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{self, AtomicBool};
use std::sync::Arc;

/// `extern.h` `MAX_CERT_DEPTH`: a CA at this depth below its trust anchor is not added to the tree.
pub(crate) const MAX_CERT_DEPTH: usize = 12;
/// `extern.h` `CERTID_MAX`: at most this many CA certificates per run.
const CERTID_MAX: u64 = 1_000_000;
/// `cert.c`: `int certid = TALSZ_MAX;` CA certificate ids start above the TAL ids.
const CERTID_START: u64 = super::TALSZ_MAX as u64;
/// `extern.h` `MAX_AS_SIZE`. Bounds the BGPsec router keys of one certificate (see `brk_room`).
const MAX_AS_SIZE: u64 = 200_000;
/// BGPsec router keys one CA may contribute to a run (see `brk_room`). The whole RPKI has a few hundred.
const MAX_BRKS_PER_CA: u64 = 10_000;
/// BGPsec router keys in one run (see `brk_room`).
const MAX_BRKS: u64 = 1_000_000;
/// The rsync host whose valid-tree directory would be the trust anchors' (`<cache>/ta/`).
const TA_DIR: &str = "ta";

const RSYNC_PROTO: &str = "rsync://";

/// `extern.h` `enum location`: the fresh tree (`DIR_TEMP`) or the valid tree (`DIR_VALID`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loc {
    Temp,
    Valid,
}

/// `extern.h` `struct auth`: a validated CA or trust anchor certificate.
struct Auth {
    cert: Cert,
    /// The certificate's resources with inheritance resolved through its issuers.
    res: Resources,
    issuer: Option<usize>,
    depth: usize,
    /// `x509_any_inherits`: some resource family of the certificate as written inherits.
    any_inherits: bool,
    talid: usize,
    certid: u64,
    /// `auth_insert` succeeded. A CA certificate past the depth or count limit is still a valid certificate in
    /// rpki-client (`proc_parser_cert` ignores `auth_insert`'s result) but is not in the tree, so nothing it
    /// issued can be found (`find_issuer`: "unknown cert").
    in_tree: bool,
    /// Path of the certificate in the valid tree (`cert->path`).
    path: String,
}

/// A CRL loaded with a manifest; the signature is checked once with the issuing CA's key.
struct LoadedCrl {
    crl: Crl,
    sig_ok: bool,
}

/// `repo.c` `struct repo`.
struct Repo {
    dirs: RepoDirs,
    /// `repo_state(rp) == REPO_LOADING`: the source is still syncing it.
    loading: bool,
    /// Entities waiting for the sync (`rp->queue`, `repo_queued`).
    pending: Vec<Entity>,
}

/// A repository's fresh tree once it is usable: `repo_basedir(rp, 0)`, `rp->rrdp->basedir` and
/// `repo_is_rrdp(rp)`. Paths are cache-relative.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fresh {
    pub(crate) temp: Option<String>,
    pub(crate) rrdp: Option<String>,
    pub(crate) rrdp_done: bool,
}

/// Where the walk's repositories come from: `repo.c` `ta_lookup` and `repo_lookup`, which start a sync, and
/// the main loop's `repo_done` -> `entityq_flush` once it is over. [`CacheAsIs`] reads the cache as it is;
/// `fetch` syncs each repository as the walk discovers it.
pub(crate) trait Source {
    /// `ta_lookup` for TAL `talid` (named `name`), whose repository is the walk's `repo`. `Some` when the
    /// repository is usable now, `None` while it loads.
    fn ta(&mut self, repo: usize, talid: usize, name: &str) -> Option<Fresh>;
    /// `repo_lookup` for a new repository: `base` is `rsync://<valid>`, the module URI.
    fn repo(&mut self, repo: usize, talid: usize, base: &str, valid: &str, notify: Option<&str>) -> Option<Fresh>;
    /// The repositories that finished loading since the last call, each once. With `block`, wait for at
    /// least one, unless the run's cancel flag is set (then this may return none).
    fn poll(&mut self, block: bool) -> Vec<(usize, Fresh)>;
}

impl<S: Source + ?Sized> Source for &mut S {
    fn ta(&mut self, repo: usize, talid: usize, name: &str) -> Option<Fresh> {
        (**self).ta(repo, talid, name)
    }
    fn repo(&mut self, repo: usize, talid: usize, base: &str, valid: &str, notify: Option<&str>) -> Option<Fresh> {
        (**self).repo(repo, talid, base, valid, notify)
    }
    fn poll(&mut self, block: bool) -> Vec<(usize, Fresh)> {
        (**self).poll(block)
    }
}

/// The cache as it is (no fetch).
///
/// Without `fresh` this is rpki-client's `-n` (`noop`): `ta_lookup` and `repo_lookup` return before
/// `ta_get`, `rrdp_get` and `rsync_get`, so `repo_basedir(rp, 0)` is NULL ("only valid repo available") and
/// only the valid tree is read. A listed file of an unknown type that the valid tree lacks then fails the
/// manifest: `proc_parser_mft_check` counts one ENOENT, not the two that let it skip the file.
///
/// With `fresh` (tests only: the trees a sync would have left), the TA's fresh tree is `.ta/<tal>`; a
/// repository's is `.rsync/host/module` if present, else `.rrdp/<SHA-256 of the notify URI, upper-case
/// hex>/host/module` if present (`repo_basedir` prefers rsync).
struct CacheAsIs<'a> {
    cache: &'a Path,
    fresh: bool,
}

impl Source for CacheAsIs<'_> {
    fn ta(&mut self, _repo: usize, _talid: usize, name: &str) -> Option<Fresh> {
        if !self.fresh {
            return Some(Fresh::default());
        }
        Some(Fresh { temp: Some(format!(".ta/{name}")), rrdp: None, rrdp_done: false })
    }

    fn repo(&mut self, _repo: usize, _talid: usize, _base: &str, valid: &str, notify: Option<&str>) -> Option<Fresh> {
        if !self.fresh {
            return Some(Fresh::default());
        }
        let is_dir = |rel: &str| matches!(lstat(self.cache, rel), Ok(Lstat::Found(m)) if m.is_dir());
        let rsync = format!(".rsync/{valid}");
        let rrdp = notify.map(|n| format!(".rrdp/{}", hex(&sha256(n.as_bytes()))));
        let (temp, rrdp_done) = if is_dir(&rsync) {
            (Some(rsync), false)
        } else {
            match &rrdp {
                Some(r) if is_dir(r) => (Some(format!("{r}/{valid}")), true),
                _ => (None, false),
            }
        };
        Some(Fresh { temp, rrdp, rrdp_done })
    }

    fn poll(&mut self, _block: bool) -> Vec<(usize, Fresh)> {
        vec![]
    }
}

struct MftEnt {
    /// The CA whose manifest this is (`entp->certid`).
    auth: usize,
    repo: usize,
    /// Directory of the manifest relative to the repository base, `""` for the base itself (`entp->path`).
    dir: String,
    file: String,
}

struct FileEnt {
    /// The CA that issued the manifest listing the file.
    auth: usize,
    repo: usize,
    dir: String,
    file: String,
    rtype: Rtype,
    loc: Loc,
    /// The manifest's AKI (`entp->mftaki`).
    mftaki: Option<[u8; 20]>,
    /// The file's SHA-256 on the manifest. The contents are read again when the file is processed and must
    /// still match (only one file's contents are in memory at a time).
    hash: [u8; 32],
}

enum Entity {
    /// A TAL and its trust anchor repository (`None` when the TAL cannot name one in the cache).
    Ta(usize, Option<usize>),
    Mft(MftEnt),
    File(FileEnt),
}

/// A manifest that passed `proc_parser_mft_pre`.
struct MftCand {
    mft: Mft,
    file: String,
    hash: [u8; 32],
    crl: Option<(LoadedCrl, String)>,
    gap: bool,
}

/// Where `proc_parser_mft_check` found a manifest entry with the listed hash.
type Listed = Loc;

#[derive(PartialEq, Eq)]
struct VrpKey(Prefix, u8, u32);

impl Ord for VrpKey {
    fn cmp(&self, o: &Self) -> Ordering {
        vrp_cmp((&self.0, self.1, self.2), (&o.0, o.1, o.2))
    }
}

impl PartialOrd for VrpKey {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

/// `extern.h` `struct vap`.
struct Vap {
    providers: Vec<u32>,
    expires: i64,
    talid: usize,
    overflowed: bool,
}

/// (AS, SKI, base64 key) of a router key, ordered as `brkcmp`.
type BrkKey = (u32, [u8; 20], Arc<str>);

/// Result of reading a file for parsing (`encoding.c` `load_file`).
enum Load {
    NoEnt,
    /// There, but no bytes could be had from it: an I/O error on `lstat` or `read`, a symlink, or not a
    /// regular file. For a trust anchor this is "unavailable" like [`Load::NoEnt`] (ruling R20); elsewhere it
    /// is a failure like [`Load::Fail`].
    Unreadable(&'static str),
    /// Read, but its contents are unusable.
    Fail(&'static str),
    Data(Vec<u8>),
}

/// Why a trust anchor certificate was not loaded.
#[derive(Clone, Copy)]
enum TaErr {
    /// Absent (`None`) or unreadable.
    Missing(Option<&'static str>),
    Invalid(&'static str),
}

impl TaErr {
    fn reason(self) -> Option<&'static str> {
        match self {
            TaErr::Missing(r) => r,
            TaErr::Invalid(r) => Some(r),
        }
    }
}

/// Result of hashing a file (`validate.c` `valid_filehash`).
enum Hashed {
    NoEnt,
    Fail,
    Ok([u8; 32]),
}

struct Walk<'a> {
    cache: &'a Path,
    tas: &'a [TrustAnchor],
    now: i64,
    auths: Vec<Auth>,
    /// `crls` tree of `parser.c`, keyed as `crlcmp`: (AKI, the manifest's signedObject URI).
    crls: HashMap<([u8; 20], String), LoadedCrl>,
    repos: Vec<Repo>,
    repo_index: HashMap<(String, Option<String>), usize>,
    next_certid: u64,
    visited: BTreeMap<String, u8>,
    ncas: BTreeMap<u64, NonFuncCa>,
    vrps: BTreeMap<VrpKey, (i64, usize)>,
    vaps: BTreeMap<u32, Vap>,
    /// (AS, SKI, key) of each router key; the key is shared by the entries of one certificate.
    brks: BTreeMap<BrkKey, (i64, usize)>,
    /// Router keys per issuing CA (auth index), for `brk_room`.
    brks_per_ca: HashMap<usize, u64>,
    /// `MAX_BRKS` and `MAX_BRKS_PER_CA`; fields so the unit tests can lower them.
    brk_max: (u64, u64),
    stats: Stats,
    queue: VecDeque<Entity>,
    src: Box<dyn Source + 'a>,
    /// Repositories still loading.
    loading: usize,
}

/// The walk over the cache as it is; `fresh`: see [`CacheAsIs`].
pub(super) fn run(cache: &Path, tas: &[TrustAnchor], now: i64, cancel: &AtomicBool, fresh: bool) -> Result<Output, Error> {
    run_with(cache, tas, now, cancel, Box::new(CacheAsIs { cache, fresh }))
}

/// The walk with its repositories from `src` (`main.c`'s loop: an entity waits in its repository's queue
/// while the repository loads, and the walk waits for a repository when nothing else is left to do).
pub(crate) fn run_with<'a>(
    cache: &'a Path,
    tas: &'a [TrustAnchor],
    now: i64,
    cancel: &AtomicBool,
    src: Box<dyn Source + 'a>,
) -> Result<Output, Error> {
    let mut w = Walk::new(cache, tas, now);
    w.src = src;
    // main.c: one RTYPE_TAL entity per TAL; entity_process counts it (st->tals++) and queues the TA
    // (queue_add_from_tal, which looks up the TA's repository first).
    w.stats.tals = tas.len() as u64;
    w.stats.talfiles = tas.iter().map(|t| t.file.clone()).collect();
    for talid in 0..tas.len() {
        w.queue_add_from_tal(talid);
    }
    loop {
        if cancel.load(atomic::Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        if w.loading > 0 {
            let block = w.queue.is_empty();
            for (repo, fresh) in w.src.poll(block) {
                w.loaded(repo, fresh);
            }
        }
        let Some(e) = w.queue.pop_front() else {
            if w.loading > 0 {
                continue;
            }
            break;
        };
        match e {
            Entity::Ta(talid, repo) => w.process_ta(talid, repo),
            Entity::Mft(m) => w.process_mft(m),
            Entity::File(f) => w.process_file(f),
        }
    }
    if cancel.load(atomic::Ordering::Relaxed) {
        return Err(Error::Cancelled);
    }
    Ok(w.finish())
}

/// A path component built from repository data: non-empty, not starting with `.` (so not `.` or `..`),
/// no `/` or `\`, printable ASCII only. Everything joined below the cache goes through this.
fn component_ok(c: &str) -> bool {
    !c.is_empty() && !c.starts_with('.') && c.bytes().all(|b| b.is_ascii_graphic() && b != b'/' && b != b'\\')
}

/// A relative directory of one or more components, each [`component_ok`].
fn rel_dir_ok(d: &str) -> bool {
    d.split('/').all(component_ok)
}

/// `rsync.c` `rsync_base_uri`: `rsync://host/module` of an rsync URI.
fn rsync_base_uri(uri: &str) -> Option<&str> {
    let scheme = uri.get(..RSYNC_PROTO.len())?;
    if !scheme.eq_ignore_ascii_case(RSYNC_PROTO) {
        return None;
    }
    let host = &uri[RSYNC_PROTO.len()..];
    let m = host.find('/')?;
    if m == 0 {
        return None;
    }
    let module = &host[m + 1..];
    if module.is_empty() {
        return None;
    }
    match module.find('/') {
        None => Some(uri),
        Some(0) => None,
        Some(i) => Some(&uri[..RSYNC_PROTO.len() + m + 1 + i]),
    }
}

/// `encoding.c` `hex_encode`: upper-case hex.
fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02X}")).collect()
}

fn sha256(d: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, d).as_ref().try_into().expect("SHA-256 is 32 bytes")
}

/// `x509.c` `x509_any_inherits`.
fn any_inherits(r: &Resources) -> bool {
    r.ip4 == IpRes::Inherit || r.ip6 == IpRes::Inherit || r.asn == AsRes::Inherit
}

/// `parser.c` `proc_parser_ta_cmp`: >0 prefers the fresh certificate, otherwise the cached one.
fn ta_cmp(fresh: Option<&Cert>, cached: Option<&Cert>) -> i32 {
    let (Some(c1), Some(c2)) = (fresh, cached) else {
        return if fresh.is_none() { -1 } else { 1 };
    };
    match (c1.not_before.cmp(&c2.not_before), c2.not_after.cmp(&c1.not_after)) {
        (Ordering::Less, _) => -1,
        (Ordering::Greater, _) => 1,
        (_, Ordering::Less) => -1,
        (_, Ordering::Greater) => 1,
        // X509_cmp: any difference prefers the freshly fetched one.
        _ => i32::from(c1.der != c2.der),
    }
}

impl<'a> Walk<'a> {
    fn new(cache: &'a Path, tas: &'a [TrustAnchor], now: i64) -> Self {
        Walk {
            cache,
            tas,
            now,
            auths: vec![],
            crls: HashMap::new(),
            repos: vec![],
            repo_index: HashMap::new(),
            next_certid: CERTID_START,
            visited: BTreeMap::new(),
            ncas: BTreeMap::new(),
            vrps: BTreeMap::new(),
            vaps: BTreeMap::new(),
            brks: BTreeMap::new(),
            brks_per_ca: HashMap::new(),
            brk_max: (MAX_BRKS, MAX_BRKS_PER_CA),
            stats: Stats::default(),
            queue: VecDeque::new(),
            src: Box::new(CacheAsIs { cache, fresh: true }),
            loading: 0,
        }
    }

    // ---- repositories ----

    /// `repo_alloc`: a new repository, loading until the source says where its fresh tree is.
    fn add_repo(&mut self, valid: String, fresh: impl FnOnce(&mut Self, usize) -> Option<Fresh>) -> usize {
        self.stats.repositories += 1;
        let dirs = RepoDirs { valid, temp: None, rrdp: None, rrdp_done: false };
        self.repos.push(Repo { dirs, loading: true, pending: vec![] });
        let i = self.repos.len() - 1;
        self.loading += 1;
        if let Some(f) = fresh(self, i) {
            self.loaded(i, f);
        }
        i
    }

    /// `repo_done` -> `entityq_flush`: the repository is usable; its waiting entities join the queue.
    fn loaded(&mut self, repo: usize, f: Fresh) {
        let r = &mut self.repos[repo];
        if !r.loading {
            return;
        }
        r.loading = false;
        r.dirs.temp = f.temp;
        r.dirs.rrdp = f.rrdp;
        r.dirs.rrdp_done = f.rrdp_done;
        let pending = std::mem::take(&mut r.pending);
        self.loading -= 1;
        self.queue.extend(pending);
    }

    /// `entityq_add`: to the queue, or to the repository's queue while it loads (`repo_queued`).
    fn entityq_add(&mut self, e: Entity, repo: usize) {
        let r = &mut self.repos[repo];
        if r.loading {
            r.pending.push(e);
        } else {
            self.queue.push_back(e);
        }
    }

    // ---- files ----

    /// `encoding.c` `load_file`: a regular file, not empty and at most `MAX_FILE_SIZE` bytes. A symlink in
    /// any component of the path is refused: the cache is ours and never holds one.
    fn load(&self, rel: &str) -> Load {
        let p = self.cache.join(rel);
        let md = match lstat(self.cache, rel) {
            Ok(Lstat::Found(m)) => m,
            Ok(Lstat::NoEnt) => return Load::NoEnt,
            Ok(Lstat::Symlink) => return Load::Unreadable("symlink in cache path"),
            Err(_) => return Load::Unreadable("file could not be read"),
        };
        if !md.is_file() {
            return Load::Unreadable("not a regular file");
        }
        if md.len() == 0 || md.len() > MAX_FILE_SIZE as u64 {
            return Load::Fail("file empty or too large");
        }
        match std::fs::read(&p) {
            Ok(d) if !d.is_empty() && d.len() <= MAX_FILE_SIZE => Load::Data(d),
            Ok(_) => Load::Fail("file empty or too large"),
            Err(_) => Load::Unreadable("file could not be read"),
        }
    }

    /// `validate.c` `valid_filehash` on `open(path)`, in pieces; a symlink in the path is refused.
    fn hash_file(&self, rel: &str) -> Hashed {
        match lstat(self.cache, rel) {
            Ok(Lstat::Found(m)) if m.is_file() => {}
            Ok(Lstat::NoEnt) => return Hashed::NoEnt,
            _ => return Hashed::Fail,
        }
        let Ok(mut f) = std::fs::File::open(self.cache.join(rel)) else {
            return Hashed::Fail;
        };
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buf = [0u8; 8192];
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => ctx.update(&buf[..n]),
                Err(_) => return Hashed::Fail,
            }
        }
        Hashed::Ok(ctx.finish().as_ref().try_into().expect("SHA-256 is 32 bytes"))
    }

    /// The contents of a listed file for parsing: `load_file`, then the manifest hash again. The file was
    /// hash-checked by `mft_check` but not kept; if it changed since, it is refused.
    fn load_listed(&self, rel: &str, hash: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        match self.load(rel) {
            Load::Data(d) if sha256(&d) == *hash => Ok(d),
            Load::Data(_) | Load::NoEnt => Err("file changed since manifest check"),
            Load::Fail(why) | Load::Unreadable(why) => Err(why),
        }
    }

    /// `parser.c` `parse_filepath`: `<base>/<dir>/<file>` in the fresh or valid tree.
    fn filepath(&self, repo: usize, dir: &str, file: &str, loc: Loc) -> Option<String> {
        let d = &self.repos[repo].dirs;
        let base = match loc {
            Loc::Valid => &d.valid,
            Loc::Temp => d.temp.as_ref()?,
        };
        Some(if dir.is_empty() { format!("{base}/{file}") } else { format!("{base}/{dir}/{file}") })
    }

    // ---- main.c bookkeeping ----

    /// `repo.c` `filepath_valid`: visited and valid under this TAL.
    fn visited(&self, file: &str, talid: usize) -> bool {
        self.visited.get(file).is_some_and(|m| m & (1 << talid) != 0)
    }

    /// `repo.c` `filepath_add`.
    fn visit(&mut self, file: &str, talid: usize, ok: bool) {
        let m = self.visited.entry(file.to_string()).or_default();
        if ok {
            *m |= 1 << talid;
        }
    }

    /// `main.c` `entity_process`: "File already visited".
    fn already_visited(&self, file: &str, talid: usize) -> bool {
        if self.visited(file, talid) {
            tracing::warn!(file, "RPKI: file already visited");
            return true;
        }
        false
    }

    fn ta_name(&self, talid: usize) -> &str {
        &self.tas[talid].tal.name
    }

    /// `main.c` `queue_add_from_tal`: `ta_lookup` (`repo_alloc`: valid tree `ta/<tal>`, fresh tree
    /// `.ta/<tal>`), then the TAL's entity on that repository.
    fn queue_add_from_tal(&mut self, talid: usize) {
        let name = self.ta_name(talid).to_string();
        let file = self.ta_file(talid);
        if !component_ok(&name) || !component_ok(&file) {
            self.queue.push_back(Entity::Ta(talid, None));
            return;
        }
        let repo = self.add_repo(format!("ta/{name}"), |w, i| w.src.ta(i, talid, &name));
        self.entityq_add(Entity::Ta(talid, Some(repo)), repo);
    }

    /// The trust anchor's file name: the last component of the first URI (`queue_add_from_tal`).
    fn ta_file(&self, talid: usize) -> String {
        self.tas[talid].tal.uris[0].rsplit('/').next().unwrap_or("").to_string()
    }

    /// `repo.c` `repo_lookup`: the repository of `rsync://host/module` with its notify URI, from the source,
    /// which syncs it (or reads the cache as it is). rpki-client reads the fresh tree of the transport it
    /// used: `.rsync/host/module` after an rsync fetch (also the RRDP fallback), else
    /// `.rrdp/<SHA-256 of the notify URI, upper-case hex>/host/module` (`repo_basedir`, `rrdp_filename`,
    /// `hash_dir`).
    ///
    /// Deliberate divergence from rpki-client: the host `ta` is refused. Its valid tree would be
    /// `<cache>/ta/<module>`, the trust anchors' directory (`ta/<tal>`), and a module named after a TAL
    /// would put repository files beside, or over, that TAL's trust anchor certificate.
    fn repo_lookup(&mut self, talid: usize, base: &str, notify: Option<&str>) -> Result<usize, &'static str> {
        let key = (base.to_string(), notify.map(str::to_string));
        if let Some(&i) = self.repo_index.get(&key) {
            return Ok(i);
        }
        // repo_dir(uri, NULL, 0): skip "proto://".
        let valid = &base[RSYNC_PROTO.len()..];
        if !rel_dir_ok(valid) {
            return Err("repository URI unusable as a cache path");
        }
        if valid.split('/').next() == Some(TA_DIR) {
            return Err("repository host \"ta\" is reserved for trust anchors");
        }
        let i = self.add_repo(valid.to_string(), |w, i| w.src.repo(i, talid, base, valid, notify));
        self.repo_index.insert(key, i);
        Ok(i)
    }

    // ---- validation helpers ----

    /// `parser.c` `find_issuer`.
    fn find_issuer(&self, auth: usize, aki: Option<[u8; 20]>, mftaki: Option<[u8; 20]>) -> Result<usize, &'static str> {
        let a = &self.auths[auth];
        if !a.in_tree {
            return Err("RFC 6487: unknown cert");
        }
        let aki = aki.ok_or("missing AKI")?;
        if mftaki.is_some_and(|m| m != aki) {
            return Err("AKI doesn't match Manifest AKI");
        }
        if aki != a.cert.ski {
            return Err("AKI doesn't match issuer SKI");
        }
        Ok(auth)
    }

    /// `crl.c` `crl_get`: the CRL loaded with the CA's own manifest.
    fn crl_get(&self, a: usize) -> Option<&LoadedCrl> {
        let c = &self.auths[a].cert;
        self.crls.get(&(c.ski, c.mft_uri.clone()?))
    }

    /// `validate.c` `valid_x509`: what `X509_verify_cert` checks with rpki-client's flags (`CRL_CHECK`,
    /// `PARTIAL_CHAIN` with the first non-inheriting ancestor as the trust root, `POLICY_CHECK`,
    /// `EXPLICIT_POLICY`, `INHIBIT_MAP`, depth `MAX_CERT_DEPTH`), in libcrypto's order (OpenSSL 3
    /// `verify_chain`: issuer lookup, `check_revocation` of the leaf, `internal_verify` from the root down,
    /// RFC 3779 path validation). The ancestors' signatures, policies and resources were checked when they
    /// were added, at the same `now`, so only their times are re-checked here, as `internal_verify` does.
    /// Times compare as `X509_cmp_time` (`<=`): valid when `notBefore <= now < notAfter`, a CRL when
    /// `thisUpdate <= now < nextUpdate`. Returns the leaf's resources with inheritance resolved.
    ///
    /// Policy: `cert::parse` admits exactly one certificate policy, the RPKI one (RFC 6484), on every
    /// certificate, and no policy mappings or policy constraints extension is processed, so the explicit
    /// policy check always passes and is not repeated here. Name constraints of the chain's certificates
    /// apply to the leaf (`check_name_constraints`, see `cert::check_name_constraints`).
    fn valid_x509(&self, leaf: &Cert, a: usize, crl: Option<&LoadedCrl>) -> Result<Resources, &'static str> {
        let issuer = &self.auths[a];
        // X509_check_issued: subject/issuer name match (the AKI was matched by find_issuer).
        if !names_equal(&leaf.issuer, &issuer.cert.subject) {
            return Err("unable to get local issuer certificate");
        }
        // check_revocation / get_crl_sk: a CRL whose issuer name is the certificate's issuer name.
        let crl = crl
            .filter(|c| names_equal(&c.crl.issuer, &leaf.issuer))
            .ok_or("unable to get certificate CRL")?;
        if crl.crl.this_update > self.now {
            return Err("CRL is not yet valid");
        }
        if crl.crl.next_update <= self.now {
            return Err("CRL has expired");
        }
        if !crl.sig_ok {
            return Err("CRL signature failure");
        }
        if crl.crl.is_revoked(&leaf.serial) {
            return Err("certificate revoked");
        }
        // internal_verify: times of the chain from the trust root down.
        let mut chain = vec![];
        let mut cur = Some(a);
        while let Some(i) = cur {
            chain.push(i);
            if !self.auths[i].any_inherits {
                break;
            }
            cur = self.auths[i].issuer;
        }
        for &i in chain.iter().rev() {
            self.check_time(&self.auths[i].cert)?;
        }
        leaf.verify(&issuer.cert.spki).map_err(|_| "certificate signature failure")?;
        self.check_time(leaf)?;
        // check_name_constraints: from the top of the chain (build_chain's root) down.
        for &i in chain.iter().rev() {
            if let Some(nc) = &self.auths[i].cert.name_constraints {
                cert::check_name_constraints(leaf, nc)?;
            }
        }
        // X509v3_addr_validate_path / X509v3_asid_validate_path.
        leaf.res.resolve(&issuer.res).map_err(|_| "RFC 3779 resource not subset of parent's resources")
    }

    /// libcrypto `ossl_x509_check_cert_time`.
    fn check_time(&self, c: &Cert) -> Result<(), &'static str> {
        if c.not_before > self.now {
            return Err("certificate is not yet valid");
        }
        if c.not_after <= self.now {
            return Err("certificate has expired");
        }
        Ok(())
    }

    /// `constraints.c` `constraints_validate` for the TAL the object is under.
    fn constraints_ok(&self, talid: usize, uri: &str, res: &Resources) -> Result<(), &'static str> {
        let Some(c) = &self.tas[talid].constraints else {
            return Ok(());
        };
        c.permits(res).map_err(|v| {
            tracing::warn!(uri, resource = %v, "RPKI: resource violates trust anchor constraints");
            "violates trust anchor constraints"
        })
    }

    /// `x509.c` `x509_find_expires`.
    fn find_expires(&self, not_after: i64, a: usize) -> i64 {
        let mut expires = not_after;
        let mut cur = Some(a);
        while let Some(i) = cur {
            expires = expires.min(self.auths[i].cert.not_after);
            if let Some(c) = self.crl_get(i) {
                expires = expires.min(c.crl.next_update);
            }
            cur = self.auths[i].issuer;
        }
        expires
    }

    /// `cert.c` `auth_insert`. Always adds the certificate to the arena; `in_tree` says whether rpki-client
    /// would have it in its tree.
    fn auth_insert(&mut self, file: &str, cert: Cert, res: Resources, issuer: Option<usize>, talid: usize) -> usize {
        let mut in_tree = true;
        let (certid, depth) = match issuer {
            None => (talid as u64, 0),
            Some(i) => {
                self.next_certid += 1;
                if self.next_certid > CERTID_MAX {
                    if self.next_certid == CERTID_MAX + 1 {
                        tracing::warn!(file, "RPKI: too many certificates in store");
                    }
                    self.stats.reject("cer", file, "too many certificates in store");
                    in_tree = false;
                }
                (self.next_certid, self.auths[i].depth + 1)
            }
        };
        if in_tree && depth >= MAX_CERT_DEPTH {
            self.stats.reject("cer", file, "maximum certificate chain depth exhausted");
            in_tree = false;
        }
        let path = file.to_string();
        let any_inherits = any_inherits(&cert.res);
        self.auths.push(Auth { cert, res, issuer, depth, any_inherits, talid, certid, in_tree, path });
        self.auths.len() - 1
    }

    // ---- trust anchors ----

    /// `parser.c` `proc_parser_root_cert` and the RTYPE_CER branch of `entity_process`.
    fn process_ta(&mut self, talid: usize, repo: Option<usize>) {
        let name = self.ta_name(talid).to_string();
        let file = self.ta_file(talid);
        let Some(repo) = repo else {
            self.stats.certificates += 1;
            self.stats.invalid_certificates += 1;
            let tal_file = self.tas[talid].file.clone();
            self.stats.reject("ta", &tal_file, "TAL name or URI unusable as a cache path");
            self.stats.failed_tas.push(name);
            return;
        };
        let file2 = self.filepath(repo, "", &file, Loc::Valid).expect("valid tree");
        let file1 = self.filepath(repo, "", &file, Loc::Temp);
        // Err(TaErr::Missing): no certificate to look at (absent or unreadable); Err(TaErr::Invalid): there
        // but invalid.
        let load = |w: &Self, f: &str| -> Result<Cert, TaErr> {
            match w.load(f) {
                Load::NoEnt => Err(TaErr::Missing(None)),
                Load::Unreadable(why) => Err(TaErr::Missing(Some(why))),
                Load::Fail(why) => Err(TaErr::Invalid(why)),
                Load::Data(d) => cert::parse_ta(&d, &w.tas[talid].tal.spki, w.now).map_err(|r| TaErr::Invalid(r.reason)),
            }
        };
        let c2 = load(self, &file2);
        let c1 = file1.as_deref().map_or(Err(TaErr::Missing(None)), |f| load(self, f));
        let cmp = ta_cmp(c1.as_ref().ok(), c2.as_ref().ok());
        let (file, chosen, other_err) = if cmp > 0 {
            (file1.expect("the fresh certificate was loaded"), c1, None)
        } else {
            if cmp < 0 && c1.is_ok() && c2.is_ok() {
                tracing::warn!(file = %file2, "RPKI: cached TA is newer");
            }
            (file2.clone(), c2, c1.err())
        };
        if self.already_visited(&file, talid) {
            return;
        }
        self.stats.certificates += 1;
        match chosen {
            Err(e) => {
                self.stats.invalid_certificates += 1;
                // Neither the fresh nor the cached file could be had (absent, or an I/O error reading it):
                // unavailable live and cached. Anything else is a certificate that is there but invalid
                // (expired, wrong TAL key, bad signature, ...).
                let other_missing = !matches!(other_err, Some(TaErr::Invalid(_)));
                if matches!(e, TaErr::Missing(_)) && other_missing {
                    self.stats.unavailable_tas.push(name.clone());
                }
                let reason = e.reason().or(other_err.and_then(TaErr::reason)).unwrap_or("trust anchor certificate not found");
                self.stats.reject("ta", &file, reason);
                self.stats.failed_tas.push(name);
                self.visit(&file, talid, false);
            }
            Ok(c) => {
                let res = c.res.clone();
                // cert2->path / cert1->path are both the valid-tree path.
                let a = self.auth_insert(&file2, c, res, None, talid);
                self.visit(&file, talid, true);
                self.queue_add_from_cert(a);
            }
        }
    }

    /// `main.c` `queue_add_from_cert`: queue the CA's manifest.
    fn queue_add_from_cert(&mut self, a: usize) {
        let au = &self.auths[a];
        let (Some(repo_uri), Some(mft_uri)) = (au.cert.repo_uri.clone(), au.cert.mft_uri.clone()) else {
            // cert::parse requires both on a CA certificate.
            self.stats.reject("cer", &au.path.clone(), "CA certificate without caRepository or rpkiManifest");
            return;
        };
        let notify = au.cert.notify_uri.clone();
        let talid = au.talid;
        let path = au.path.clone();
        let Some(base) = rsync_base_uri(&repo_uri).map(str::to_string) else {
            self.stats.reject("cer", &path, "bad caRepository URI");
            return;
        };
        let repo = match self.repo_lookup(talid, &base, notify.as_deref()) {
            Ok(r) => r,
            Err(why) => {
                self.stats.reject("repo", &base, why);
                return;
            }
        };
        // "URI outside of repository": the manifest must be below rsync://host/module/.
        if !(mft_uri.starts_with(&base) && mft_uri.as_bytes().get(base.len()) == Some(&b'/')) {
            self.stats.reject("cer", &path, "manifest URI outside of repository");
            return;
        }
        let rest = &mft_uri[base.len() + 1..];
        let (dir, file) = rest.rsplit_once('/').unwrap_or(("", rest));
        if !(component_ok(file) && (dir.is_empty() || rel_dir_ok(dir)) && valid_uri(&mft_uri, RSYNC_PROTO)) {
            self.stats.reject("cer", &path, "manifest URI unusable as a cache path");
            return;
        }
        let au = &self.auths[a];
        self.ncas.insert(
            au.certid,
            NonFuncCa {
                location: au.path.clone(),
                ta: self.tas[au.talid].tal.name.clone(),
                ca_repository: repo_uri,
                rpki_manifest: mft_uri.clone(),
                ski: au.cert.ski,
            },
        );
        self.entityq_add(Entity::Mft(MftEnt { auth: a, repo, dir: dir.to_string(), file: file.to_string() }), repo);
    }

    // ---- manifests ----

    /// `parser.c` `parse_load_crl_from_mft`.
    fn load_crl(&self, e: &MftEnt, mft: &Mft, loc: Loc) -> Option<(Crl, String)> {
        let f = self.filepath(e.repo, &e.dir, &mft.crl, loc)?;
        let d = match self.load(&f) {
            Load::Data(d) => d,
            Load::NoEnt => return None,
            Load::Fail(why) | Load::Unreadable(why) => {
                tracing::warn!(file = %f, why, "RPKI: cannot load CRL");
                return None;
            }
        };
        if sha256(&d) != mft.crl_hash {
            return None;
        }
        let crl = match crl::parse(&d) {
            Ok(c) => c,
            Err(r) => {
                tracing::warn!(file = %f, reason = %r, "RPKI: CRL rejected");
                return None;
            }
        };
        if Some(crl.aki) != mft.ee.aki {
            tracing::warn!(file = %f, "RPKI: CRL AKI doesn't match Manifest AKI");
            return None;
        }
        Some((crl, f))
    }

    /// `parser.c` `proc_parser_mft_pre`. `Err(None)` when there is no file to look at.
    fn mft_pre(
        &self,
        e: &MftEnt,
        file: Option<String>,
        cached: Option<&MftCand>,
    ) -> Result<MftCand, Option<&'static str>> {
        let file = file.ok_or(None)?;
        let fail = |why: &'static str| {
            tracing::warn!(file = %file, why, "RPKI: manifest candidate rejected");
            Some(why)
        };
        let der = match self.load(&file) {
            Load::Data(d) => d,
            Load::NoEnt => return Err(None),
            Load::Fail(why) | Load::Unreadable(why) => return Err(fail(why)),
        };
        let talid = self.auths[e.auth].talid;
        let mft = mft::parse(&der).map_err(|r| fail(r.reason))?;
        // cms.c (cert_ee_sia via cert_parse_ee_cert) and constraints_validate.
        cms::check_ee_sia_location(&mft.ee, &file).map_err(|r| fail(r.reason))?;
        self.constraints_ok(talid, &file, &mft.ee.res).map_err(fail)?;
        let hash = sha256(&der);
        let crl = self.load_crl(e, &mft, Loc::Temp).or_else(|| self.load_crl(e, &mft, Loc::Valid));
        let a = self.find_issuer(e.auth, mft.ee.aki, None).map_err(fail)?;
        let crl = crl.map(|(c, f)| (LoadedCrl { sig_ok: c.verify_signed_by(&self.auths[a].cert.spki), crl: c }, f));
        self.valid_x509(&mft.ee, a, crl.as_ref().map(|c| &c.0)).map_err(fail)?;
        if self.now < mft.this_update {
            return Err(fail("manifest not yet valid"));
        }
        if self.now > mft.next_update {
            return Err(fail("manifest expired"));
        }
        let mut gap = false;
        if let Some(c) = cached {
            // mft.c mft_compare_issued / mft_compare_seqnum (numbers are minimal big-endian magnitudes, so
            // length then bytes is numeric order, as the hex string comparison).
            let issued = mft.this_update.cmp(&c.mft.this_update);
            let seq = mft.number.len().cmp(&c.mft.number.len()).then(mft.number.cmp(&c.mft.number));
            if issued == Ordering::Less {
                return Err(fail("unexpected manifest issuance date"));
            }
            if seq == Ordering::Less {
                return Err(fail("unexpected manifest number"));
            }
            if issued == Ordering::Greater && seq == Ordering::Equal {
                return Err(fail("manifest issued at two dates with the same manifest number"));
            }
            if issued == Ordering::Equal && seq == Ordering::Greater {
                return Err(fail("two manifest numbers with the same issuance date"));
            }
            if issued == Ordering::Equal && seq == Ordering::Equal && hash != c.hash {
                return Err(fail("misissuance, issuance date and manifest number were recycled"));
            }
            // mft_seqnum_gap_present: the difference is not exactly one.
            if seq == Ordering::Greater && !is_successor(&mft.number, &c.mft.number) {
                tracing::warn!(file = %file, "RPKI: manifest number gap");
                gap = true;
            }
        }
        Ok(MftCand { mft, file, hash, crl, gap })
    }

    /// `parser.c` `proc_parser_mft_check`: every listed file is present with its hash, in the fresh tree or
    /// else the valid tree. A missing file of a type rpki-client does not process is skipped only when both
    /// trees were looked at and neither has it, as there.
    fn mft_check(&self, e: &MftEnt, c: &MftCand) -> (bool, Vec<Option<Listed>>) {
        let mut ok = true;
        let mut out = Vec::with_capacity(c.mft.files.len());
        for (name, hash) in &c.mft.files {
            let mut noent = 0;
            let mut found = None;
            for loc in [Loc::Temp, Loc::Valid] {
                let Some(path) = self.filepath(e.repo, &e.dir, name, loc) else {
                    continue;
                };
                // valid_mft_filename admits "." (one dot); it names the directory, which open() accepts and
                // read() fails on: never a match, never ENOENT.
                if name == "." {
                    continue;
                }
                match self.hash_file(&path) {
                    Hashed::NoEnt => noent += 1,
                    Hashed::Fail => {}
                    Hashed::Ok(h) if h == *hash => {
                        found = Some(loc);
                        break;
                    }
                    Hashed::Ok(_) => {}
                }
            }
            if found.is_none() && !(file_type(name).is_none() && noent == 2) {
                tracing::warn!(manifest = %c.file, file = %name, "RPKI: bad message digest");
                ok = false;
            }
            out.push(found);
        }
        (ok, out)
    }

    /// `parser.c` `proc_parser_mft` and the RTYPE_CRL / RTYPE_MFT branches of `entity_process`.
    fn process_mft(&mut self, e: MftEnt) {
        let talid = self.auths[e.auth].talid;
        let file2 = self.filepath(e.repo, &e.dir, &e.file, Loc::Valid).expect("valid tree");
        let file1 = self.filepath(e.repo, &e.dir, &e.file, Loc::Temp);
        let r2 = self.mft_pre(&e, Some(file2.clone()), None);
        let r1 = self.mft_pre(&e, file1.clone(), r2.as_ref().ok());

        let c1 = r1.as_ref().ok().map(|c| self.mft_check(&e, c));
        let (file, cand, listed, err) = match (r1, c1) {
            (Ok(c), Some((true, listed))) => (c.file.clone(), Some(c), listed, None),
            (r1, _) => {
                if r1.is_ok() && r2.is_ok() {
                    tracing::warn!(file = %file2, "RPKI: failed fetch, continuing with the cached manifest");
                }
                let e1 = r1.err().flatten();
                match r2 {
                    Ok(c2) => {
                        let (ok, listed) = self.mft_check(&e, &c2);
                        if ok {
                            (file2, Some(c2), listed, None)
                        } else {
                            // The manifest is unusable, but its CRL is still reported (crl2file).
                            (file2, Some(c2), vec![], Some("bad message digest"))
                        }
                    }
                    Err(e2) => (file2, None, vec![], Some(e2.or(e1).unwrap_or("no valid manifest available"))),
                }
            }
        };

        // The CRL message is queued before the manifest's (parse_entity), so it is accounted first.
        let mut cand = cand;
        let crl = cand.as_mut().and_then(|c| c.crl.take());
        if let Some((crl, crlfile)) = crl {
            if !self.already_visited(&crlfile, talid) {
                self.stats.crls += 1;
                self.visit(&crlfile, talid, true);
            }
            // proc_parser_mft: only a usable manifest inserts its CRL (crl_insert keeps an existing one).
            if err.is_none() {
                let c = cand.as_ref().expect("usable manifest");
                if let Some(sia) = c.mft.ee.signed_object_uri.clone() {
                    self.crls.entry((crl.crl.aki, sia)).or_insert(crl);
                }
            }
        }

        if self.already_visited(&file, talid) {
            return;
        }
        self.stats.manifests += 1;
        if let Some(why) = err {
            self.stats.failed_manifests += 1;
            self.stats.reject("mft", &file, why);
            self.visit(&file, talid, false);
            return;
        }
        let c = cand.expect("usable manifest");
        if c.gap {
            self.stats.manifest_seqnum_gaps += 1;
        }
        // queue_add_from_mft: everything but unknown files and the CRL.
        let mftaki = c.mft.ee.aki;
        for ((name, hash), found) in c.mft.files.into_iter().zip(listed) {
            let Some(rtype) = file_type(&name) else {
                self.stats.mft_unknown_files += 1;
                continue;
            };
            if rtype == Rtype::Crl {
                continue;
            }
            let found = found.expect("mft_check found every listed file of a known type");
            self.queue.push_back(Entity::File(FileEnt {
                auth: e.auth,
                repo: e.repo,
                dir: e.dir.clone(),
                file: name,
                rtype,
                loc: found,
                mftaki,
                hash,
            }));
        }
        // cert_remove_nca.
        self.ncas.remove(&self.auths[e.auth].certid);
        self.visit(&file, talid, true);
    }

    // ---- listed objects ----

    fn process_file(&mut self, f: FileEnt) {
        let talid = self.auths[f.auth].talid;
        let path = self.filepath(f.repo, &f.dir, &f.file, f.loc).expect("located by mft_check");
        if self.already_visited(&path, talid) {
            return;
        }
        match f.rtype {
            Rtype::Cer => self.process_cert(&f, &path, talid),
            Rtype::Roa => self.process_roa(&f, &path, talid),
            Rtype::Aspa => self.process_aspa(&f, &path, talid),
            Rtype::Spl => {
                // parse_entity: SPLs are only parsed with -x ("skipped"); entity_process records them as not ok.
                self.stats.skip("spl", &path, "signed prefix lists are experimental in rpki-client 9.7");
                self.visit(&path, talid, false);
            }
            Rtype::Tak => {
                // entity_process counts every TAK (repo_stat_inc STYPE_OK) and records it as ok; its contents
                // never reach the output. There is no TAK parser here.
                self.stats.taks += 1;
                self.stats.skip("tak", &path, "trust anchor keys are not validated");
                self.visit(&path, talid, true);
            }
            // file_type admits nothing else; CRLs are not queued.
            _ => {}
        }
    }

    /// `parser.c` `proc_parser_cert` and the RTYPE_CER branch of `entity_process`.
    fn process_cert(&mut self, f: &FileEnt, path: &str, talid: usize) {
        let r = (|| {
            let der = self.load_listed(path, &f.hash)?;
            let c = cert::parse(&der).map_err(|r| r.reason)?;
            if !matches!(c.purpose, Purpose::Ca | Purpose::BgpsecRouter) {
                return Err("certificate purpose not allowed in a manifest");
            }
            let a = self.find_issuer(f.auth, c.aki, f.mftaki)?;
            // valid_x509 and valid_cert ("RFC 6487: uncovered resource").
            let res = self.valid_x509(&c, a, self.crl_get(a))?;
            if c.purpose == Purpose::BgpsecRouter {
                self.constraints_ok(talid, path, &c.res)?;
                self.brk_room(a, &c)?;
            }
            Ok((c, a, res))
        })();
        self.stats.certificates += 1;
        let (c, a, res) = match r {
            Ok(x) => x,
            Err(why) => {
                self.stats.invalid_certificates += 1;
                self.stats.reject("cer", path, why);
                self.visit(path, talid, false);
                return;
            }
        };
        self.visit(path, talid, true);
        if c.purpose == Purpose::BgpsecRouter {
            // repo_stat_inc STYPE_BGPSEC: counted as a key, not as a certificate.
            self.stats.certificates -= 1;
            self.stats.bgpsec_pubkeys += 1;
            self.insert_brks(&c, a, talid);
            return;
        }
        let valid_path = self.filepath(f.repo, &f.dir, &f.file, Loc::Valid).expect("valid tree");
        let i = self.auth_insert(&valid_path, c, res, Some(a), talid);
        self.queue_add_from_cert(i);
    }

    /// The router keys `cert_insert_brks` would add for `c`, issued by CA `a`, within the bounds.
    ///
    /// Deliberate divergence from rpki-client (`cert_insert_brks` expands without bound): one key per AS
    /// number is kept in memory, so the walk refuses
    /// - a certificate with more than `MAX_AS_SIZE` AS numbers. `cert::parse` admits one AS per router
    ///   certificate (`cert_has_one_as`), so this guard only matters if that rule is ever relaxed;
    /// - a CA's router keys past `MAX_BRKS_PER_CA`, so one CA cannot use up the run's budget;
    /// - router keys past `MAX_BRKS` in the run, so many CAs together cannot exhaust memory.
    fn brk_room(&self, a: usize, c: &Cert) -> Result<(), &'static str> {
        let n = match &c.res.asn {
            AsRes::Ranges(r) => r.iter().map(|&(lo, hi)| u64::from(hi - lo) + 1).sum::<u64>(),
            AsRes::Inherit => 0,
        };
        // Deliberate divergence from rpki-client (cert_insert_brks expands without bound): per certificate.
        if n > MAX_AS_SIZE {
            return Err("too many AS numbers in BGPsec router certificate");
        }
        // Deliberate divergence from rpki-client (cert_insert_brks expands without bound): per CA.
        if self.brks_per_ca.get(&a).copied().unwrap_or(0) + n > self.brk_max.1 {
            return Err("too many BGPsec router keys from one CA");
        }
        // Deliberate divergence from rpki-client (cert_insert_brks expands without bound): per run.
        if self.brks.len() as u64 + n > self.brk_max.0 {
            return Err("too many BGPsec router keys in the run");
        }
        Ok(())
    }

    /// `cert.c` `cert_insert_brks` / `insert_brk` for a router certificate issued by CA `a`; `brk_room`
    /// has allowed it. The base64 key is made once and shared.
    fn insert_brks(&mut self, c: &Cert, a: usize, talid: usize) {
        let AsRes::Ranges(ranges) = &c.res.asn else {
            tracing::warn!("RPKI: invalid AS identifier type");
            return;
        };
        let pubkey: Arc<str> = crate::b64::encode(&c.spki).into();
        let mut n = 0;
        for &(lo, hi) in ranges {
            for asid in lo..=hi {
                n += 1;
                let v = self.brks.entry((asid, c.ski, pubkey.clone())).or_insert((c.not_after, talid));
                if v.0 < c.not_after {
                    *v = (c.not_after, talid);
                }
            }
        }
        *self.brks_per_ca.entry(a).or_default() += n;
    }

    /// Steps shared by ROAs and ASPAs: `cert_parse_ee_cert` (SIA location, constraints), `find_issuer`,
    /// `valid_x509`, `x509_find_expires`.
    fn check_ee(&self, f: &FileEnt, path: &str, talid: usize, ee: &Cert) -> Result<(usize, i64), &'static str> {
        cms::check_ee_sia_location(ee, path).map_err(|r| r.reason)?;
        self.constraints_ok(talid, path, &ee.res)?;
        let a = self.find_issuer(f.auth, ee.aki, f.mftaki)?;
        self.valid_x509(ee, a, self.crl_get(a))?;
        Ok((a, self.find_expires(ee.not_after, a)))
    }

    /// `parser.c` `proc_parser_roa` and the RTYPE_ROA branch of `entity_process`.
    fn process_roa(&mut self, f: &FileEnt, path: &str, talid: usize) {
        let r = (|| {
            let der = self.load_listed(path, &f.hash)?;
            let roa = roa::parse(&der).map_err(|r| r.reason)?;
            let (_, expires) = self.check_ee(f, path, talid, &roa.ee)?;
            Ok((roa, expires))
        })();
        self.stats.roas += 1;
        let (roa, expires) = match r {
            Ok(x) => x,
            Err(why) => {
                self.stats.failed_roas += 1;
                self.stats.reject("roa", path, why);
                self.visit(path, talid, false);
                return;
            }
        };
        self.visit(path, talid, true);
        if !roa.valid {
            self.stats.invalid_roas += 1;
            self.stats.reject("roa", path, "RFC 9582: uncovered IP");
            return;
        }
        // roa.c roa_insert_vrps.
        for (prefix, max_len) in roa.ips {
            self.stats.vrps += 1;
            let v = self.vrps.entry(VrpKey(prefix, max_len, roa.asid)).or_insert((expires, talid));
            if v.0 < expires {
                *v = (expires, talid);
            }
        }
    }

    /// `parser.c` `proc_parser_aspa` and the RTYPE_ASPA branch of `entity_process`.
    fn process_aspa(&mut self, f: &FileEnt, path: &str, talid: usize) {
        let r = (|| {
            let der = self.load_listed(path, &f.hash)?;
            let aspa = aspa::parse(&der).map_err(|r| r.reason)?;
            let (_, expires) = self.check_ee(f, path, talid, &aspa.ee)?;
            Ok((aspa, expires))
        })();
        self.stats.aspas += 1;
        let (aspa, expires) = match r {
            Ok(x) => x,
            Err(why) => {
                self.stats.failed_aspas += 1;
                self.stats.reject("aspa", path, why);
                self.visit(path, talid, false);
                return;
            }
        };
        self.visit(path, talid, true);
        if !aspa.valid {
            self.stats.invalid_aspas += 1;
            self.stats.reject("aspa", path, "ASPA: uncovered Customer ASID");
            return;
        }
        self.insert_vap(&aspa, path, expires, talid);
    }

    /// `aspa.c` `aspa_insert_vaps`.
    fn insert_vap(&mut self, aspa: &Aspa, path: &str, expires: i64, talid: usize) {
        let v = self
            .vaps
            .entry(aspa.customer)
            .or_insert(Vap { providers: vec![], expires, talid, overflowed: false });
        if v.overflowed {
            return;
        }
        if v.expires > expires {
            v.expires = expires;
            v.talid = talid;
        }
        self.stats.vaps += 1;
        for &p in &aspa.providers {
            if let Err(i) = v.providers.binary_search(&p) {
                v.providers.insert(i, p);
                self.stats.vap_providers += 1;
            }
        }
        if v.providers.len() >= MAX_ASPA_PROVIDERS {
            v.overflowed = true;
            v.providers = vec![];
            self.stats.vaps_overflowed += 1;
            tracing::warn!(file = path, customer = aspa.customer, "RPKI: too many providers for ASPA customer");
        }
    }

    fn finish(self) -> Output {
        let name = |t: usize| self.tas[t].tal.name.clone();
        let mut stats = self.stats;
        stats.nonfunctional_cas = self.ncas.len() as u64;
        stats.unique_vrps = self.vrps.len() as u64;
        stats.unique_vaps = self.vaps.len() as u64;
        Output {
            vrps: self
                .vrps
                .iter()
                .map(|(k, &(expires, t))| Vrp { prefix: k.0, max_len: k.1, asn: k.2, ta: name(t), expires })
                .collect(),
            aspas: self
                .vaps
                .iter()
                .filter(|(_, v)| !v.overflowed)
                .map(|(&customer, v)| AspaOut {
                    customer,
                    providers: v.providers.clone(),
                    ta: name(v.talid),
                    expires: v.expires,
                })
                .collect(),
            brks: self
                .brks
                .iter()
                .map(|((asid, ski, pk), &(expires, t))| Brk {
                    asid: *asid,
                    ski: *ski,
                    pubkey_b64: pk.clone(),
                    ta: name(t),
                    expires,
                })
                .collect(),
            nonfunc_cas: self.ncas.into_values().collect(),
            stats,
            ta_names: self.tas.iter().map(|t| t.tal.name.clone()).collect(),
            visited: self.visited,
            repos: self.repos.into_iter().map(|r| r.dirs).collect(),
            withdrawn: vec![],
        }
    }
}

/// `mft.c` `mft_seqnum_gap_present` is `a - b != 1`; is `a == b + 1` (minimal big-endian magnitudes)?
fn is_successor(a: &[u8], b: &[u8]) -> bool {
    let mut n = b.to_vec();
    let mut i = n.len();
    loop {
        if i == 0 {
            n.insert(0, 1);
            break;
        }
        i -= 1;
        if n[i] == 0xff {
            n[i] = 0;
        } else {
            n[i] += 1;
            break;
        }
    }
    // [0] + 1 = [1]; a leading zero only remains for b == [0].
    while n.len() > 1 && n[0] == 0 {
        n.remove(0);
    }
    n == a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsync_base_uri_as_rpki_client() {
        assert_eq!(rsync_base_uri("rsync://h/m"), Some("rsync://h/m"));
        assert_eq!(rsync_base_uri("rsync://h/m/"), Some("rsync://h/m"));
        assert_eq!(rsync_base_uri("RSYNC://h/m/a/b"), Some("RSYNC://h/m"));
        assert_eq!(rsync_base_uri("rsync://h"), None);
        assert_eq!(rsync_base_uri("rsync:///m"), None);
        assert_eq!(rsync_base_uri("rsync://h/"), None);
        assert_eq!(rsync_base_uri("rsync://h//x"), None);
        assert_eq!(rsync_base_uri("https://h/m"), None);
    }

    #[test]
    fn components() {
        for ok in ["a", "rpki.ripe.net", "h:873", "x_y-z.cer"] {
            assert!(component_ok(ok), "{ok}");
        }
        for bad in ["", ".", "..", ".hidden", "a/b", "a\\b", "a b", "a\0b"] {
            assert!(!component_ok(bad), "{bad:?}");
        }
        assert!(rel_dir_ok("a/b/c"));
        assert!(!rel_dir_ok("a//c"));
        assert!(!rel_dir_ok("a/../c"));
    }

    #[test]
    fn successor() {
        assert!(is_successor(&[1], &[0]));
        assert!(is_successor(&[2], &[1]));
        assert!(is_successor(&[1, 0], &[0xff]));
        assert!(is_successor(&[1, 0, 0], &[0xff, 0xff]));
        assert!(!is_successor(&[3], &[1]));
        assert!(!is_successor(&[1], &[1]));
    }

    #[test]
    fn listed_file_rehashed_when_processed() {
        let tmp = tempfile::tempdir().unwrap();
        let w = Walk::new(tmp.path(), &[], 0);
        std::fs::write(tmp.path().join("x.roa"), b"checked").unwrap();
        let h = sha256(b"checked");
        assert_eq!(w.load_listed("x.roa", &h), Ok(b"checked".to_vec()));
        // Swapped after mft_check hashed it.
        std::fs::write(tmp.path().join("x.roa"), b"swapped").unwrap();
        assert_eq!(w.load_listed("x.roa", &h), Err("file changed since manifest check"));
        std::fs::remove_file(tmp.path().join("x.roa")).unwrap();
        assert_eq!(w.load_listed("x.roa", &h), Err("file changed since manifest check"));
    }

    #[test]
    fn brk_caps() {
        let tmp = tempfile::tempdir().unwrap();
        let mut w = Walk::new(tmp.path(), &[], 0);
        let router = cert::parse(include_bytes!("../../tests/data/objects/bgpsec-router.cer")).unwrap();
        assert_eq!(w.brk_room(0, &router), Ok(()));

        // Per certificate (unreachable through cert::parse, which admits one AS).
        let mut wide = router.clone();
        wide.res.asn = AsRes::Ranges(vec![(1, MAX_AS_SIZE as u32 + 1)]);
        assert_eq!(w.brk_room(0, &wide), Err("too many AS numbers in BGPsec router certificate"));

        // Per CA, then per run.
        w.brk_max = (3, 2);
        let mut two = router.clone();
        two.res.asn = AsRes::Ranges(vec![(1, 2)]);
        w.insert_brks(&two, 0, 0);
        assert_eq!(w.brks.len(), 2);
        assert_eq!(w.brk_room(0, &router), Err("too many BGPsec router keys from one CA"));
        assert_eq!(w.brk_room(1, &router), Ok(()));
        w.insert_brks(&router, 1, 0);
        assert_eq!(w.brk_room(2, &router), Err("too many BGPsec router keys in the run"));

        // One base64 key per certificate, shared by its entries.
        let keys: Vec<_> = w.brks.keys().filter(|k| k.1 == two.ski).map(|k| k.2.clone()).collect();
        assert!(Arc::ptr_eq(&keys[0], &keys[1]));
    }

    #[test]
    fn ta_preference() {
        let ta = cert::parse(include_bytes!("../../tests/data/objects/ripe-ta.cer")).unwrap();
        let mut newer = ta.clone();
        newer.not_before += 1;
        let mut narrower = ta.clone();
        narrower.not_after -= 1;
        let mut other = ta.clone();
        other.der.push(0);
        assert_eq!(ta_cmp(None, Some(&ta)), -1);
        assert_eq!(ta_cmp(None, None), -1);
        assert_eq!(ta_cmp(Some(&ta), None), 1);
        assert_eq!(ta_cmp(Some(&newer), Some(&ta)), 1);
        assert_eq!(ta_cmp(Some(&ta), Some(&newer)), -1);
        assert_eq!(ta_cmp(Some(&narrower), Some(&ta)), 1);
        assert_eq!(ta_cmp(Some(&ta), Some(&ta)), 0);
        assert_eq!(ta_cmp(Some(&other), Some(&ta)), 1);
    }
}
