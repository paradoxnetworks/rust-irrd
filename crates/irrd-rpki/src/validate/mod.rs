//! The validation walk over a repository cache: a port of rpki-client 9.7's top-down validation
//! (`main.c` entity queue and `entity_process`, `parser.c` `proc_parser_*`, `validate.c`, the parts of
//! `cert.c`, `roa.c`, `aspa.c`, `x509.c` that build the output trees) and of `repo.c`'s move-to-valid and
//! cleanup ([`commit_valid`]).
//!
//! [`validate_cache`] is a pure, read-only walk: it reads the cache, never writes it, and never reads the
//! clock (`now` is a parameter). Like `rpki-client -n`, it reads only the valid tree. [`commit_valid`]
//! applies the result of a fetching run to the cache afterwards.
//!
//! Layout (rpki-client 9.7 `repo.c`; see `tests/data/README.md`): the valid tree is `<cache>/<host>/<path>`
//! and `<cache>/ta/<tal>/<file>.cer`; freshly fetched files are under `<cache>/.rsync/<host>/<path>`,
//! `<cache>/.rrdp/<sha256 hex of the notify URI>/<host>/<path>` and `<cache>/.ta/<tal>/`.

mod commit;
mod stats;
mod walk;

pub use commit::{commit_valid, CommitStats};
pub use stats::Stats;
pub(crate) use walk::{Fresh, Source};

use crate::constraints::Constraints;
use crate::tal::{self, Tal};
use irrd_core::Prefix;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::atomic::AtomicBool;

/// What is at a relative path below the cache root, found without following symlinks.
pub(crate) enum Lstat {
    NoEnt,
    /// Some component of the path, not only the last, is a symlink. The cache is ours and never holds one;
    /// a symlink fetched from a repository could point anywhere.
    Symlink,
    Found(std::fs::Metadata),
}

/// `lstat` every component of `rel` (`/`-separated) below `cache`. Errors other than "not found" (including
/// a non-directory in the middle of the path) are returned.
pub(crate) fn lstat(cache: &Path, rel: &str) -> std::io::Result<Lstat> {
    let mut p = cache.to_path_buf();
    let mut md = None;
    for c in rel.split('/').filter(|c| !c.is_empty()) {
        p.push(c);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => return Ok(Lstat::Symlink),
            Ok(m) => md = Some(m),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Lstat::NoEnt),
            Err(e) => return Err(e),
        }
    }
    md.map(Lstat::Found).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty path"))
}

/// `extern.h` `TALSZ_MAX`: at most this many TALs per run.
pub const TALSZ_MAX: usize = 8;

/// A TAL with the constraints file next to it (`constraints.c` `constraints_load`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAnchor {
    /// The TAL file as the caller names it (rpki-client prints it in JSON `talfiles`).
    pub file: String,
    pub tal: Tal,
    pub constraints: Option<Constraints>,
}

impl TrustAnchor {
    /// Read and parse the TAL at `path` and its `.constraints` file, if any (`tal.c` `tal_parse`,
    /// `constraints.c` `constraints_load_talid`).
    pub fn load(path: &Path) -> Result<TrustAnchor, Error> {
        let file = path.to_string_lossy().into_owned();
        let bad = |reason: String| Error::Tal { file: file.clone(), reason };
        let data = std::fs::read(path).map_err(|e| bad(e.to_string()))?;
        let tal = tal::parse(&file, &data).map_err(|r| bad(r.to_string()))?;
        let constraints = Constraints::load(path).map_err(|e| bad(e.to_string()))?;
        Ok(TrustAnchor { file, tal, constraints })
    }
}

/// Why a run produced no output.
#[derive(Debug)]
pub enum Error {
    /// `cancel` was set.
    Cancelled,
    /// More than [`TALSZ_MAX`] TALs (`main.c`: "too many tal files").
    TooManyTals(usize),
    /// A TAL or its constraints file could not be loaded.
    Tal { file: String, reason: String },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Cancelled => f.write_str("cancelled"),
            Error::TooManyTals(n) => write!(f, "too many TALs ({n}, at most {TALSZ_MAX})"),
            Error::Tal { file, reason } => write!(f, "{file}: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

/// A Validated ROA Payload. `expires` is the earliest `notAfter` / CRL `nextUpdate` on its chain
/// (`x509.c` `x509_find_expires`); of duplicates the latest expiry wins (`roa.c` `roa_insert_vrps`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vrp {
    pub prefix: Prefix,
    pub asn: u32,
    pub max_len: u8,
    /// The TAL name (`Tal::name`).
    pub ta: String,
    pub expires: i64,
}

/// A Validated ASPA Payload: all ASPAs of one customer AS merged (`aspa.c` `aspa_insert_vaps`; the earliest
/// expiry wins). Providers are sorted ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AspaOut {
    pub customer: u32,
    pub providers: Vec<u32>,
    pub ta: String,
    pub expires: i64,
}

/// A BGPsec router key (`cert.c` `insert_brk`): one per AS number of a router certificate. `expires` is the
/// certificate's own `notAfter`, as rpki-client sets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Brk {
    pub asid: u32,
    pub ski: [u8; 20],
    /// Base64 of the router certificate's SubjectPublicKeyInfo, shared by the keys of one certificate.
    pub pubkey_b64: std::sync::Arc<str>,
    pub ta: String,
    pub expires: i64,
}

/// A CA certificate that validated but has no usable manifest (`cert.c` `cert_insert_nca`; JSON `nonfunc_cas`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonFuncCa {
    /// The certificate's path in the valid tree.
    pub location: String,
    pub ta: String,
    pub ca_repository: String,
    pub rpki_manifest: String,
    pub ski: [u8; 20],
}

/// The result of [`validate_cache`]. The lists are in rpki-client's output order (its red-black tree
/// comparators `vrpcmp`, `vapcmp`, `brkcmp`, `ncacmp`).
#[derive(Clone, Debug, Default)]
pub struct Output {
    pub vrps: Vec<Vrp>,
    pub aspas: Vec<AspaOut>,
    pub brks: Vec<Brk>,
    pub nonfunc_cas: Vec<NonFuncCa>,
    pub stats: Stats,
    /// The TAL names, in TAL order.
    pub(crate) ta_names: Vec<String>,
    /// Every file the walk visited, cache-relative, with the TALs (bit per TAL index) under which it was
    /// valid: rpki-client's `fpt` filepath tree, which drives [`commit_valid`].
    pub(crate) visited: BTreeMap<String, u8>,
    /// The repositories of the run, for [`commit_valid`]'s cleanup.
    pub(crate) repos: Vec<RepoDirs>,
    /// What the run's RRDP syncs withdrew, for [`commit_valid`] (`rr->deleted`); empty without fetching.
    pub(crate) withdrawn: Vec<Withdrawn>,
}

/// The URIs one RRDP repository's sync withdrew (`struct rrdprepo` `deleted`).
#[derive(Clone, Debug, Default)]
pub(crate) struct Withdrawn {
    /// `.rrdp/<hash>`.
    pub(crate) rrdp: String,
    /// The URIs of the repositories it serves (`rp->repouri` where `rp->rrdp == rr`).
    pub(crate) repouris: Vec<String>,
    /// The withdrawn rsync URIs.
    pub(crate) uris: BTreeSet<String>,
}

/// The directories of one repository (`repo.c` `struct repo`).
#[derive(Clone, Debug)]
pub(crate) struct RepoDirs {
    /// The valid-tree base, `host/module` or `ta/<tal>` (`rp->basedir`).
    pub(crate) valid: String,
    /// The fresh-tree base the walk read, if any.
    pub(crate) temp: Option<String>,
    /// `.rrdp/<hash>` of a repository with a notify URI (`rp->rrdp`, `repo_rrdp_bypath`).
    pub(crate) rrdp: Option<String>,
    /// The fresh tree was the RRDP one (`repo_is_rrdp`: RRDP state `REPO_DONE`).
    pub(crate) rrdp_done: bool,
}

impl Output {
    /// Set the `irrd_rpki_vrps{ta}` and `irrd_rpki_aspas{ta}` gauges from this run (the caller does it once
    /// the run's result is accepted).
    pub fn publish_metrics(&self) {
        publish_ta_counts(&self.ta_counts());
    }

    /// (TAL name, VRPs, ASPAs) for every TAL of the run, in name order.
    pub(crate) fn ta_counts(&self) -> Vec<(String, i64, i64)> {
        let mut n: BTreeMap<&str, (i64, i64)> = self.ta_names.iter().map(|t| (t.as_str(), (0, 0))).collect();
        for v in &self.vrps {
            n.entry(&v.ta).or_default().0 += 1;
        }
        for a in &self.aspas {
            n.entry(&a.ta).or_default().1 += 1;
        }
        n.into_iter().map(|(t, (v, a))| (t.to_string(), v, a)).collect()
    }
}

/// Set the `irrd_rpki_vrps{ta}` and `irrd_rpki_aspas{ta}` gauges to `counts` ([`Output::ta_counts`]).
pub(crate) fn publish_ta_counts(counts: &[(String, i64, i64)]) {
    irrd_metrics::RPKI_VRPS.reset();
    irrd_metrics::RPKI_ASPAS.reset();
    for (ta, v, a) in counts {
        irrd_metrics::RPKI_VRPS.with_label_values(&[ta]).set(*v);
        irrd_metrics::RPKI_ASPAS.with_label_values(&[ta]).set(*a);
    }
}

/// Validate everything reachable from `tals` in the cache at `cache`, at time `now` (POSIX seconds).
///
/// Read-only; see the module documentation. This is `rpki-client -n`: only the valid tree is read (the fresh
/// trees `.rsync`, `.rrdp` and `.ta` are not, as `repo_basedir(rp, 0)` is NULL without a sync). Rejected
/// objects are counted in `Output::stats` and logged; the run itself only fails when cancelled or
/// misconfigured. `cancel` is checked between objects.
pub fn validate_cache(cache: &Path, tals: &[TrustAnchor], now: i64, cancel: &AtomicBool) -> Result<Output, Error> {
    if tals.len() > TALSZ_MAX {
        return Err(Error::TooManyTals(tals.len()));
    }
    walk::run(cache, tals, now, cancel, false)
}

/// [`validate_cache`], but with the fresh trees read as a run reads what its syncs left there: the TA's
/// `.ta/<tal>`, a repository's `.rsync/<host>/<module>` if present, else its `.rrdp/<hash>/<host>/<module>`.
/// Tests only: it lets the walk's fresh-versus-valid choices and [`commit_valid`] be tested without a fetch.
#[cfg(any(test, feature = "test-util"))]
pub fn validate_cache_with_fresh_trees(
    cache: &Path,
    tals: &[TrustAnchor],
    now: i64,
    cancel: &AtomicBool,
) -> Result<Output, Error> {
    if tals.len() > TALSZ_MAX {
        return Err(Error::TooManyTals(tals.len()));
    }
    walk::run(cache, tals, now, cancel, true)
}

/// [`validate_cache`] with the repositories from `src`, which syncs each one as the walk discovers it.
pub(crate) fn validate_with<'a>(
    cache: &'a Path,
    tals: &'a [TrustAnchor],
    now: i64,
    cancel: &AtomicBool,
    src: Box<dyn Source + 'a>,
) -> Result<Output, Error> {
    if tals.len() > TALSZ_MAX {
        return Err(Error::TooManyTals(tals.len()));
    }
    walk::run_with(cache, tals, now, cancel, src)
}

/// `roa.c` `vrpcmp`: IPv4 first, then address, then the longer prefix first, then the larger maxLength
/// first, then the AS.
pub(crate) fn vrp_cmp(a: (&Prefix, u8, u32), b: (&Prefix, u8, u32)) -> Ordering {
    let (pa, ma, asa) = a;
    let (pb, mb, asb) = b;
    pa.v6
        .cmp(&pb.v6)
        .then(pa.net.cmp(&pb.net))
        .then(pb.len.cmp(&pa.len))
        .then(mb.cmp(&ma))
        .then(asa.cmp(&asb))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        Prefix::parse(s).unwrap()
    }

    #[test]
    fn vrp_order_is_rpki_clients() {
        let mut v = vec![
            (p("2001:db8::/32"), 48, 1),
            (p("10.0.0.0/8"), 8, 2),
            (p("10.0.0.0/16"), 16, 1),
            (p("10.0.0.0/8"), 24, 1),
            (p("9.0.0.0/8"), 8, 1),
            (p("10.0.0.0/8"), 8, 1),
        ];
        v.sort_by(|a, b| vrp_cmp((&a.0, a.1, a.2), (&b.0, b.1, b.2)));
        let want = vec![
            (p("9.0.0.0/8"), 8, 1),
            (p("10.0.0.0/16"), 16, 1),
            (p("10.0.0.0/8"), 24, 1),
            (p("10.0.0.0/8"), 8, 1),
            (p("10.0.0.0/8"), 8, 2),
            (p("2001:db8::/32"), 48, 1),
        ];
        assert_eq!(v, want);
    }

    #[test]
    fn publish_metrics_sets_per_ta_gauges() {
        let vrp = |ta: &str| Vrp { prefix: p("10.0.0.0/8"), asn: 1, max_len: 8, ta: ta.into(), expires: 0 };
        let out = Output {
            vrps: vec![vrp("unit-a"), vrp("unit-a"), vrp("unit-b")],
            aspas: vec![AspaOut { customer: 1, providers: vec![2], ta: "unit-b".into(), expires: 0 }],
            ta_names: vec!["unit-a".into(), "unit-b".into(), "unit-c".into()],
            ..Output::default()
        };
        out.publish_metrics();
        let vrps = |ta: &str| irrd_metrics::RPKI_VRPS.with_label_values(&[ta]).get();
        let aspas = |ta: &str| irrd_metrics::RPKI_ASPAS.with_label_values(&[ta]).get();
        assert_eq!((vrps("unit-a"), vrps("unit-b"), vrps("unit-c")), (2, 1, 0));
        assert_eq!((aspas("unit-a"), aspas("unit-b")), (0, 1));
    }
}
