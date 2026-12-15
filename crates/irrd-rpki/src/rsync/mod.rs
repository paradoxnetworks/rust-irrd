//! Native rsync client: the receiving side of the rsync daemon protocol (TCP 873, no SSH), protocol
//! version 27, ported from openrsync (what rpki-client runs on OpenBSD) instead of executing `rsync` as
//! rpki-client 9.7 does on other systems (`rsync.c` `exec_rsync`).
//!
//! A sync behaves as rpki-client's invocation
//! `rsync -rtO --no-motd --min-size=100 --max-size=8000000 --contimeout=15 --timeout=30 --include=*/
//! --include=*.cer --include=*.crl --include=*.mft --include=*.roa --include=*.asa --include=*.tak
//! --include=*.spl --exclude=* [--compare-dest <valid dir>] rsync://host/module <dest>`:
//! - the include/exclude rules go to the server as openrsync sends them (`+ */` … `- *`), so the server lists
//!   the same files it lists for the binary;
//! - `-r -t` go to the server as the rsync binary sends them (`--server --sender -tr . module/`); `-O`,
//!   `--min-size`, `--max-size` and `--compare-dest` are the receiver's business and applied here, in the
//!   generator, as rsync does;
//! - rpki-client does not pass `--delete`: files that are gone on the server stay (rpki-client's cleanup
//!   removes what no manifest lists), and so they stay here.
//!
//! The server is not trusted. Every length and count from the wire is bounded before anything is
//! allocated; every path of the file list is checked (no absolute path, no empty, `.` or `..` component, a
//! parent that is a directory of the list, names in rpki-client's file name characters); nothing is followed
//! or created through a symlink, and symlinks, devices and special files of the list are never created (the
//! arguments do not ask for them; rsync and openrsync skip them the same way). `dest` changes only after the
//! whole session succeeded (see [`recv`]).
//!
//! Module layout: [`proto`] (connection, handshake, multiplexing), [`flist`] (file list), [`recv`]
//! (generator, receiver, staging and commit), [`hash`] (MD4 and the rolling checksum).

mod flist;
mod hash;
mod proto;
mod recv;

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::uri::valid_uri;

/// The staging directory below `dest`. Its name is outside rpki-client's file name characters, so no entry
/// of a file list can have it (such names are skipped).
const STAGING: &str = ".~tmp~";

/// rpki-client 9.7 `rsync.c`'s filter arguments, in order, as openrsync's `send_rules` writes them.
const RULES: &[&str] = &["+ */", "+ *.cer", "+ *.crl", "+ *.mft", "+ *.roa", "+ *.asa", "+ *.tak", "+ *.spl", "- *"];

/// What bounds a sync. [`Limits::default`] is rpki-client 9.7's where it has a bound.
#[derive(Clone, Debug)]
pub struct Limits {
    /// `--min-size=MIN_FILE_SIZE` (`extern.h`): smaller files are not fetched.
    pub min_file_size: u64,
    /// `--max-size=MAX_FILE_SIZE` (`extern.h`): larger listed files are not fetched; a transfer that grows
    /// past it aborts the sync.
    pub max_file_size: u64,
    /// `--contimeout=MAX_CONN_TIMEOUT` (`extern.h`), per address.
    pub conn_timeout: Duration,
    /// `--timeout=MAX_IO_TIMEOUT` (`extern.h`): the longest wait for any byte from the server.
    pub io_timeout: Duration,
    /// Entries in one file list (ours: rpki-client and rsync have no bound; openrsync stops at `INT_MAX`).
    pub max_entries: usize,
    /// Memory the file list may take, counted from the decoded entries (each name twice, plus a fixed
    /// per-entry overhead: `flist::entry_cost`), not from wire bytes, which name compression makes far smaller
    /// (ours). A RIPE-sized list, about 70,000 entries of 60-byte names, is charged about 30 MB.
    pub max_flist_bytes: u64,
    /// Bytes read from the server in one session (ours, the same 2 GiB `http.c` allows an RRDP body).
    pub max_total_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            min_file_size: 100,
            max_file_size: crate::cert::MAX_FILE_SIZE as u64,
            conn_timeout: Duration::from_secs(15),
            io_timeout: Duration::from_secs(30),
            max_entries: 1_000_000,
            max_flist_bytes: 256 * 1024 * 1024,
            max_total_bytes: crate::rrdp::http::MAX_CONTENT_LENGTH,
        }
    }
}

/// Why an entry of the file list was not fetched. The sync still succeeds, as with rsync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// A symbolic link: `-rtO` has no `-l` (rsync: "skipping non-regular file").
    Symlink,
    /// A device, FIFO or socket: no `-D` either.
    Special,
    /// A mode of no known file type (mode 0 from `FLIST_MODE_SAME` on the first entry among them): rsync's
    /// generator skips it as a non-regular file, openrsync's uploader passes over it.
    UnknownType,
    /// A name outside rpki-client's file name characters (`valid_filename`), or below such a directory.
    BadName,
    /// `--min-size`.
    UnderMinSize,
    /// `--max-size`.
    OverMaxSize,
}

impl fmt::Display for Skip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Skip::Symlink => "symbolic link refused (not followed, not created)",
            Skip::Special => "device or special file refused",
            Skip::UnknownType => "unknown file type refused",
            Skip::BadName => "file name outside the accepted characters",
            Skip::UnderMinSize => "under the minimum file size",
            Skip::OverMaxSize => "over the maximum file size",
        })
    }
}

/// What a successful sync did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Files written into `dest`.
    pub changed: usize,
    /// Entries not fetched, in file-list order, with the reason.
    pub skipped: Vec<(String, Skip)>,
    /// Bytes the server sent as data, and bytes copied from local copies (the delta's matches).
    pub literal_bytes: u64,
    pub matched_bytes: u64,
}

/// Why a sync failed. `dest` holds what it held before the call in every case.
#[derive(Debug)]
pub enum Error {
    Cancelled,
    /// The module URI is not a usable `rsync://host[:port]/module[/path]`.
    Uri(String),
    /// No address of the host accepted a connection.
    Connect(String),
    /// No data from the server within `io_timeout` (or a write that long blocked).
    Timeout(String),
    /// The connection failed or closed early.
    Net(String),
    /// The daemon refused or did not speak the daemon protocol (`@ERROR`, version, authentication).
    Daemon(String),
    /// Malformed data from the server: multiplex tags, lengths, indexes, sum headers, tokens.
    Protocol(String),
    /// The server reported an error.
    Remote(String),
    /// An unsafe or inconsistent path in the file list.
    Path(String),
    /// The local destination cannot take the update safely (a symlink, a non-empty directory in the way).
    Local(String),
    /// A limit was exceeded: file list, a file's data, the session.
    TooLarge(String),
    /// A file's whole-file MD4 did not match, also after the redo with full block checksums.
    Checksum(String),
    /// A local file system failure.
    Io(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Cancelled => f.write_str("cancelled"),
            Error::Uri(s) => write!(f, "bad rsync URI: {s}"),
            Error::Connect(s) => write!(f, "connect: {s}"),
            Error::Timeout(s) => write!(f, "timeout: {s}"),
            Error::Net(s) => write!(f, "connection: {s}"),
            Error::Daemon(s) => write!(f, "rsync daemon: {s}"),
            Error::Protocol(s) => write!(f, "protocol error: {s}"),
            Error::Remote(s) => write!(f, "server error: {s}"),
            Error::Path(s) => write!(f, "unsafe file list: {s}"),
            Error::Local(s) => write!(f, "destination: {s}"),
            Error::TooLarge(s) => write!(f, "limit exceeded: {s}"),
            Error::Checksum(s) => write!(f, "checksum: {s}"),
            Error::Io(s) => write!(f, "I/O: {s}"),
        }
    }
}

impl std::error::Error for Error {}

/// The parts of `rsync://host[:port]/module[/path]`: host, port, module, and the path argument the rsync
/// client sends (`module/` for a bare module, as the binary does).
fn parse_uri(uri: &str) -> Result<(String, u16, String, String), Error> {
    const SCHEME: &str = "rsync://";
    let bad = |m: &str| Error::Uri(format!("{uri}: {m}"));
    if !valid_uri(uri, SCHEME) || uri.contains('\\') {
        return Err(bad("not a valid rsync URI"));
    }
    let rest = &uri[SCHEME.len()..];
    let (hostport, path) = rest.split_once('/').ok_or_else(|| bad("missing rsync module"))?;
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, p) = v6.split_once(']').ok_or_else(|| bad("bad host"))?;
        (h, p.strip_prefix(':'))
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    if host.is_empty() {
        return Err(bad("zero-length rsync host"));
    }
    let port = match port {
        None => 873,
        Some(p) => p.parse::<u16>().ok().filter(|&p| p != 0).ok_or_else(|| bad("bad port"))?,
    };
    let path = path.strip_suffix('/').unwrap_or(path);
    if path.is_empty() {
        return Err(bad("zero-length rsync module"));
    }
    if path.split('/').any(str::is_empty) {
        return Err(bad("empty path component"));
    }
    let module = path.split('/').next().expect("non-empty");
    let arg = if path == module { format!("{module}/") } else { path.to_string() };
    Ok((host.to_string(), port, module.to_string(), arg))
}

/// Remove a staging directory a crash left behind.
fn remove_staging(dest: &Path) -> Result<(), Error> {
    let p = dest.join(STAGING);
    match std::fs::symlink_metadata(&p) {
        Ok(md) if md.is_dir() => std::fs::remove_dir_all(&p),
        Ok(_) => std::fs::remove_file(&p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => Err(e),
    }
    .map_err(|e| Error::Io(format!("{}: {e}", p.display())))
}

/// [`sync_with`] without `--compare-dest`; the number of files written.
pub fn sync(module_uri: &str, dest: &Path, limits: &Limits, cancel: &AtomicBool) -> Result<usize, Error> {
    sync_with(module_uri, dest, None, limits, cancel).map(|r| r.changed)
}

/// Bring `dest` up to date with `module_uri` as rpki-client's `rsync` invocation does, with
/// `--compare-dest compare` when given (rpki-client passes its valid tree of the repository): a file missing
/// in `dest` but up to date in `compare` is not fetched, and an outdated one there is the basis of the delta.
///
/// Writes below `dest` only (created if missing). On error `dest` is as it was (a staging directory below it
/// is removed); on success every file written and every directory entry is durable.
pub fn sync_with(
    module_uri: &str,
    dest: &Path,
    compare: Option<&Path>,
    limits: &Limits,
    cancel: &AtomicBool,
) -> Result<Report, Error> {
    let (host, port, module, arg) = parse_uri(module_uri)?;
    if cancel.load(Ordering::Relaxed) {
        return Err(Error::Cancelled);
    }
    std::fs::create_dir_all(dest).map_err(|e| Error::Io(format!("{}: {e}", dest.display())))?;
    remove_staging(dest)?;
    let stream = proto::connect(&host, port, limits)?;
    let mut conn = proto::Conn::new(stream, limits, cancel)?;
    let r = session(&mut conn, &module, &arg, dest, compare, limits, cancel);
    conn.shutdown();
    if r.is_err() {
        if let Err(e) = remove_staging(dest) {
            tracing::warn!("rsync: {e}");
        }
    } else {
        remove_staging(dest)?;
        crate::durable::sync_dir(dest).map_err(|e| Error::Io(format!("sync {}: {e}", dest.display())))?;
    }
    r
}

fn session(
    conn: &mut proto::Conn<'_>,
    module: &str,
    arg: &str,
    dest: &Path,
    compare: Option<&Path>,
    limits: &Limits,
    cancel: &AtomicBool,
) -> Result<Report, Error> {
    // the arguments the rsync binary sends for -rt (the rest is receiver-side)
    let seed = conn.handshake(module, &["--server", "--sender", "-tr", ".", arg])?;
    // send_rules: [flist-rule-len] [flist-rule] ..., 0
    let mut rules = Vec::new();
    for r in RULES {
        rules.extend_from_slice(&(r.len() as i32).to_le_bytes());
        rules.extend_from_slice(r.as_bytes());
    }
    rules.extend_from_slice(&0i32.to_le_bytes());
    conn.write_all(&rules)?;
    conn.mplex = true;
    let list = flist::recv(conn, limits)?;
    if list.is_empty() {
        // both rsync's client and server exit on an empty list
        return Ok(Report::default());
    }
    recv::run(conn, &list, seed, dest, compare, limits, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uris() {
        let p = |u: &str| parse_uri(u).map(|(h, p, m, a)| format!("{h} {p} {m} {a}"));
        assert_eq!(p("rsync://h/m").unwrap(), "h 873 m m/");
        assert_eq!(p("RSYNC://h/m/").unwrap(), "h 873 m m/");
        assert_eq!(p("rsync://h:8873/m/a/b").unwrap(), "h 8873 m m/a/b");
        assert_eq!(p("rsync://[::1]:10/m").unwrap(), "::1 10 m m/");
        for bad in ["rsync://h", "rsync://h/", "rsync:///m", "rsync://h:0/m", "rsync://h:/m", "rsync://h//m", "rsync://h/m//a", "rsync://h/m\\a"] {
            assert!(matches!(parse_uri(bad), Err(Error::Uri(_))), "{bad}");
        }
    }
}
