//! The transfer: what openrsync's `uploader.c` (the generator: which files to ask for, with the block sums of
//! the local copy, `init_blkset` / `init_blk`), `downloader.c` (the receiver: index, sum header echo, token
//! stream, whole-file MD4, redo) and `receiver.c` (the two phases) do, plus rsync's generator rules that
//! rpki-client's arguments switch on: `--min-size` / `--max-size`, the quick check of `-t` (same size and
//! mtime: up to date), `--compare-dest`.
//!
//! The generator runs on its own thread and writes every request of a phase while this thread reads the
//! answers, so neither side can block the other on a full socket buffer (openrsync polls both directions
//! instead).
//!
//! Nothing in `dest` changes until the whole session succeeded: each file is reconstructed in memory (at
//! most `max_file_size` bytes), checked against its MD4, written in the staging directory `dest/.~tmp~` with
//! its mtime, and only then, after one flush of the file system (`syncfs`, in place of an fsync per file),
//! are the directories created and the files renamed into place, and the file system flushed again so that
//! the new directory entries are durable. A failed session removes the staging directory.

use std::collections::VecDeque;
use std::io::{BufWriter, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use super::flist::{Entry, Kind};
use super::hash::{block_sum, file_sum, rolling};
use super::proto::{write_err, Conn};
use super::{Error, Limits, Report, Skip, STAGING};
use crate::durable::{FsFlush, SyncFs};
use crate::validate::{lstat, Lstat};

/// openrsync `BLOCK_SIZE_MIN` (rsync `BLOCK_SIZE`).
const BLOCK_SIZE_MIN: u64 = 700;
/// openrsync `CSUM_LENGTH_PHASE1` / `CSUM_LENGTH_PHASE2`.
const CSUM_PHASE1: usize = 2;
const CSUM_PHASE2: usize = 16;
/// rsync `CHUNK_SIZE` (openrsync `MAX_CHUNK`): the largest literal run a sender writes in one token.
const CHUNK_SIZE: usize = 32 * 1024;

fn local(path: &str, m: impl std::fmt::Display) -> Error {
    Error::Local(format!("{path}: {m}"))
}

fn io(what: impl std::fmt::Display, e: std::io::Error) -> Error {
    Error::Io(format!("{what}: {e}"))
}

/// The local file a delta is built against.
#[derive(Clone, Debug)]
struct Basis {
    path: PathBuf,
    len: u64,
}

/// A file to ask for.
#[derive(Clone, Debug)]
struct Req {
    /// Index in the (sorted) file list.
    idx: usize,
    basis: Option<Basis>,
}

/// The sum header (`[block-cont-count]`, length, checksum length, remainder) for a basis of `len` bytes:
/// openrsync `init_blkset`. No basis is rsync's `null_sum`, all zero.
fn sum_header(basis: Option<&Basis>, csum: usize) -> [i32; 4] {
    let Some(b) = basis.filter(|b| b.len > 0) else {
        return [0; 4];
    };
    let len = if b.len >= BLOCK_SIZE_MIN * BLOCK_SIZE_MIN {
        let mut l = b.len.isqrt();
        if l * l < b.len {
            l += 1;
        }
        l.div_ceil(8) * 8
    } else {
        BLOCK_SIZE_MIN
    };
    let rem = b.len % len;
    let count = b.len / len + u64::from(rem != 0);
    // a basis is at most max_file_size bytes (an i32 in the protocol): these fit
    [count as i32, len as i32, csum as i32, rem as i32]
}

/// Read a basis file, which must still have the size the plan saw.
fn read_basis(b: &Basis) -> Result<Vec<u8>, Error> {
    let f = std::fs::File::open(&b.path).map_err(|e| io(b.path.display(), e))?;
    let mut data = Vec::with_capacity(b.len as usize);
    f.take(b.len + 1).read_to_end(&mut data).map_err(|e| io(b.path.display(), e))?;
    if data.len() as u64 != b.len {
        return Err(Error::Local(format!("{}: changed during the sync", b.path.display())));
    }
    Ok(data)
}

/// The generator's writes for one phase: every request, then `-1`.
fn write_requests(
    w: TcpStream,
    reqs: &[Req],
    csum: usize,
    seed: i32,
    cancel: &AtomicBool,
) -> Result<(), Error> {
    let mut w = BufWriter::with_capacity(64 * 1024, w);
    let wr = |w: &mut BufWriter<TcpStream>, b: &[u8]| w.write_all(b).map_err(|e| write_err(&e));
    for r in reqs {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let h = sum_header(r.basis.as_ref(), csum);
        wr(&mut w, &(r.idx as i32).to_le_bytes())?;
        for x in h {
            wr(&mut w, &x.to_le_bytes())?;
        }
        if h[0] > 0 {
            let b = r.basis.as_ref().expect("a header with blocks has a basis");
            let data = read_basis(b)?;
            for blk in data.chunks(h[1] as usize) {
                wr(&mut w, &rolling(blk).to_le_bytes())?;
                wr(&mut w, &block_sum(blk, seed)[..csum])?;
            }
        }
    }
    wr(&mut w, &(-1i32).to_le_bytes())?;
    w.flush().map_err(|e| write_err(&e))
}

/// Files written to the staging directory, waiting for the commit.
struct Staging {
    dir: PathBuf,
    files: Vec<(usize, PathBuf)>,
}

impl Staging {
    fn put(&mut self, idx: usize, data: &[u8], mtime: u32) -> Result<(), Error> {
        let p = self.dir.join(self.files.len().to_string());
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&p).map_err(|e| io(p.display(), e))?;
        f.write_all(data)
            .and_then(|()| f.set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(mtime))))
            .map_err(|e| io(p.display(), e))?;
        self.files.push((idx, p));
        Ok(())
    }
}

struct Session<'c, 'a> {
    conn: &'c mut Conn<'a>,
    list: &'c [Entry],
    seed: i32,
    max_file_size: u64,
    cancel: &'c AtomicBool,
    staging: Staging,
    report: Report,
}

impl Session<'_, '_> {
    /// One phase: the generator writes `reqs` (and `-1`) while the answers are read until the sender's `-1`.
    /// Returns the requests whose whole-file checksum did not match.
    fn phase(&mut self, reqs: Vec<Req>, csum: usize) -> Result<Vec<Req>, Error> {
        let w = self.conn.writer()?;
        let stop = self.conn.writer()?;
        let (seed, cancel, all) = (self.seed, self.cancel, &reqs);
        std::thread::scope(|s| {
            let gen = s.spawn(move || {
                let r = write_requests(w, all, csum, seed, cancel);
                if r.is_err() {
                    // unblock the reader: the session is over
                    let _ = stop.shutdown(Shutdown::Both);
                }
                r
            });
            let r = self.answers(&reqs, csum);
            if r.is_err() {
                self.conn.shutdown();
            }
            let g = match gen.join() {
                Ok(g) => g,
                Err(p) => std::panic::resume_unwind(p),
            };
            match (r, g) {
                // a local failure of the generator explains the broken connection the reader saw
                (Err(Error::Net(_) | Error::Timeout(_)), Err(ge)) if !matches!(ge, Error::Net(_)) => Err(ge),
                (Err(e), _) => Err(e),
                (Ok(_), Err(ge)) => Err(ge),
                (Ok(redo), Ok(())) => Ok(redo),
            }
        })
    }

    fn answers(&mut self, reqs: &[Req], csum: usize) -> Result<Vec<Req>, Error> {
        let mut pending: VecDeque<&Req> = reqs.iter().collect();
        let mut redo = Vec::new();
        loop {
            let idx = self.conn.read_i32()?;
            if idx == -1 {
                break;
            }
            let Some(req) = pending.pop_front() else {
                return Err(Error::Protocol(format!("file index {idx} was not requested")));
            };
            if idx < 0 || idx as usize != req.idx {
                return Err(Error::Protocol(format!("file index {idx} out of order (expected {})", req.idx)));
            }
            if self.file(req, csum)? {
                continue;
            }
            if csum == CSUM_PHASE2 {
                return Err(Error::Checksum(format!("{}: whole-file MD4 mismatch after a redo", self.list[req.idx].path)));
            }
            tracing::debug!("{}: hash does not match, will redo", self.list[req.idx].path);
            redo.push(req.clone());
        }
        if let Some(r) = pending.front() {
            return Err(Error::Protocol(format!("phase ended without {}", self.list[r.idx].path)));
        }
        Ok(redo)
    }

    /// One file: the echoed sum header, the token stream, the MD4. True if it matched (and was staged).
    fn file(&mut self, req: &Req, csum: usize) -> Result<bool, Error> {
        let e = &self.list[req.idx];
        let want = sum_header(req.basis.as_ref(), csum);
        let got = [self.conn.read_i32()?, self.conn.read_i32()?, self.conn.read_i32()?, self.conn.read_i32()?];
        if got != want {
            return Err(Error::Protocol(format!("{}: sum header {got:?} differs from the request {want:?}", e.path)));
        }
        let basis = match (&req.basis, want[0] > 0) {
            (Some(b), true) => read_basis(b)?,
            _ => Vec::new(),
        };
        let (count, blen) = (want[0] as usize, want[1] as usize);
        let mut out: Vec<u8> = Vec::new();
        let mut md = file_sum(self.seed);
        let too_large = |n: usize| -> Result<(), Error> {
            if n as u64 > self.max_file_size {
                return Err(Error::TooLarge(format!("{}: more than {} bytes", e.path, self.max_file_size)));
            }
            Ok(())
        };
        loop {
            let tok = self.conn.read_i32()?;
            if tok == 0 {
                break;
            }
            if tok > 0 {
                let n = tok as usize;
                if n > CHUNK_SIZE {
                    return Err(Error::Protocol(format!("{}: literal run of {n} bytes", e.path)));
                }
                too_large(out.len() + n)?;
                let at = out.len();
                out.resize(at + n, 0);
                self.conn.read(&mut out[at..])?;
                md.update(&out[at..]);
                self.report.literal_bytes += n as u64;
            } else {
                // -(token + 1), widened: i32::MIN has no negation
                let b = (-(i64::from(tok) + 1)) as usize;
                if b >= count {
                    return Err(Error::Protocol(format!("{}: block {b} of {count}", e.path)));
                }
                let from = b * blen;
                let blk = &basis[from..(from + blen).min(basis.len())];
                too_large(out.len() + blk.len())?;
                out.extend_from_slice(blk);
                md.update(blk);
                self.report.matched_bytes += blk.len() as u64;
            }
        }
        let mut sum = [0u8; 16];
        self.conn.read(&mut sum)?;
        if sum != md.finish() {
            return Ok(false);
        }
        self.staging.put(req.idx, &out, e.mtime)?;
        Ok(true)
    }
}

/// Is the local file up to date with the entry (rsync's quick check under `-t`)?
fn same(md: &std::fs::Metadata, e: &Entry) -> bool {
    use std::os::unix::fs::MetadataExt;
    md.len() == e.size && md.mtime() == i64::from(e.mtime)
}

/// rsync `recv_generator` for one regular file: skip, or ask for it with which basis. `None`: nothing to do.
fn plan_file(
    dest: &Path,
    compare: Option<&Path>,
    e: &Entry,
    limits: &Limits,
    report: &mut Report,
) -> Result<Option<Option<Basis>>, Error> {
    if e.size > limits.max_file_size || e.size < limits.min_file_size {
        let why = if e.size > limits.max_file_size { Skip::OverMaxSize } else { Skip::UnderMinSize };
        tracing::warn!("rsync: {}: {} bytes: {why}", e.path, e.size);
        report.skipped.push((e.path.clone(), why));
        return Ok(None);
    }
    // a larger local copy is no basis (the sum header's fields are ints): the file comes whole
    let usable = |md: &std::fs::Metadata, p: PathBuf| {
        (md.len() <= limits.max_file_size.min(i32::MAX as u64)).then_some(Basis { path: p, len: md.len() })
    };
    match lstat(dest, &e.path) {
        Ok(Lstat::Symlink) => return Err(local(&e.path, "symbolic link in the destination path")),
        Ok(Lstat::Found(md)) if md.is_file() => {
            if same(&md, e) {
                return Ok(None);
            }
            return Ok(Some(usable(&md, dest.join(&e.path))));
        }
        Ok(Lstat::Found(md)) if md.is_dir() => {
            // rsync without --force (or --delete) can remove an empty directory only
            let mut d = std::fs::read_dir(dest.join(&e.path)).map_err(|x| io(&e.path, x))?;
            if d.next().is_some() {
                return Err(local(&e.path, "a non-empty directory is in the way of a file"));
            }
        }
        Ok(Lstat::Found(_)) => return Err(local(&e.path, "a special file is in the way")),
        Ok(Lstat::NoEnt) => {}
        // a file where the list has a parent directory: replaced by the commit
        Err(x) if x.kind() == std::io::ErrorKind::NotADirectory => {}
        Err(x) => return Err(io(&e.path, x)),
    }
    // --compare-dest: the file missing here may be up to date there, or a basis
    if let Some(c) = compare {
        if let Ok(Lstat::Found(md)) = lstat(c, &e.path) {
            if md.is_file() {
                if same(&md, e) {
                    return Ok(None);
                }
                return Ok(Some(usable(&md, c.join(&e.path))));
            }
        }
    }
    Ok(Some(None))
}

/// A directory of the list: what is in its place must be a directory or something rsync may replace.
fn plan_dir(dest: &Path, e: &Entry) -> Result<(), Error> {
    match lstat(dest, &e.path) {
        Ok(Lstat::Symlink) => Err(local(&e.path, "symbolic link in the destination path")),
        Ok(Lstat::Found(md)) if md.is_dir() || md.is_file() => Ok(()),
        Ok(Lstat::Found(_)) => Err(local(&e.path, "a special file is in the way")),
        Ok(Lstat::NoEnt) => Ok(()),
        Err(x) if x.kind() == std::io::ErrorKind::NotADirectory => Ok(()),
        Err(x) => Err(io(&e.path, x)),
    }
}

/// Run the transfer for `list` (the file list is already read) and commit it into `dest`.
pub(crate) fn run(
    conn: &mut Conn<'_>,
    list: &[Entry],
    seed: i32,
    dest: &Path,
    compare: Option<&Path>,
    limits: &Limits,
    cancel: &AtomicBool,
) -> Result<Report, Error> {
    let mut report = Report::default();
    let mut reqs = Vec::new();
    for (idx, e) in list.iter().enumerate() {
        match &e.kind {
            Kind::Dir if e.path == "." => {}
            Kind::Dir => plan_dir(dest, e)?,
            Kind::File => {
                if let Some(basis) = plan_file(dest, compare, e, limits, &mut report)? {
                    reqs.push(Req { idx, basis });
                }
            }
            Kind::Skipped(why) => {
                tracing::warn!("rsync: {}: {why}", e.path);
                report.skipped.push((e.path.clone(), *why));
            }
        }
    }
    // Opened before anything is written: the flush reports the write-back errors from here on.
    let fs = SyncFs::open(dest).map_err(|e| io(dest.display(), e))?;
    let dir = dest.join(STAGING);
    std::fs::create_dir(&dir).map_err(|e| io(dir.display(), e))?;
    let mut s = Session {
        conn,
        list,
        seed,
        max_file_size: limits.max_file_size,
        cancel,
        staging: Staging { dir, files: Vec::new() },
        report,
    };
    let redo = s.phase(reqs, CSUM_PHASE1)?;
    s.phase(redo, CSUM_PHASE2)?;
    // report(): the sender's statistics (total read, total written, total size)
    for what in ["total read", "total written", "total size"] {
        s.conn.read_long(what)?;
    }
    // read_final_goodbye (protocol >= 24)
    s.conn.write_all(&(-1i32).to_le_bytes())?;
    let Session { staging, mut report, .. } = s;
    report.changed = staging.files.len();
    commit(dest, list, &staging, &fs)?;
    Ok(report)
}

/// Flush the staged files, create the list's directories, rename the staged files into place, flush again.
fn commit(dest: &Path, list: &[Entry], staging: &Staging, fs: &dyn FsFlush) -> Result<(), Error> {
    let flush = |when: &str| fs.flush().map_err(|x| io(format!("sync file system of {} {when}", dest.display()), x));
    // The data is durable before a name in `dest` points at it (the files were not fsynced one by one).
    flush("before the renames")?;
    for e in list.iter().filter(|e| e.kind == Kind::Dir && e.path != ".") {
        let p = dest.join(&e.path);
        match lstat(dest, &e.path) {
            Ok(Lstat::Found(md)) if md.is_dir() => continue,
            Ok(Lstat::Found(md)) if md.is_file() => {
                std::fs::remove_file(&p).map_err(|x| io(p.display(), x))?;
            }
            Ok(Lstat::NoEnt) => {}
            Ok(_) => return Err(local(&e.path, "not a directory")),
            Err(x) => return Err(io(p.display(), x)),
        }
        std::fs::create_dir(&p).map_err(|x| io(p.display(), x))?;
    }
    for (idx, tmp) in &staging.files {
        let e = &list[*idx];
        let p = dest.join(&e.path);
        match lstat(dest, &e.path) {
            Ok(Lstat::Found(md)) if md.is_dir() => std::fs::remove_dir(&p).map_err(|x| io(p.display(), x))?,
            Ok(Lstat::Symlink) => return Err(local(&e.path, "symbolic link in the destination path")),
            Ok(_) => {}
            Err(x) => return Err(io(p.display(), x)),
        }
        std::fs::rename(tmp, &p).map_err(|x| io(p.display(), x))?;
    }
    // The directories created and the renames: durable when the sync reports success.
    flush("after the renames")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file system flush that records, at each call, whether `probe` existed then; fails if told to.
    struct Flushes {
        probe: PathBuf,
        calls: std::cell::RefCell<Vec<bool>>,
        fail: bool,
    }

    impl FsFlush for Flushes {
        fn flush(&self) -> std::io::Result<()> {
            self.calls.borrow_mut().push(self.probe.exists());
            if self.fail {
                return Err(std::io::Error::other("flush failed"));
            }
            Ok(())
        }
    }

    fn staged(dest: &Path) -> (Vec<Entry>, Staging) {
        let e = |path: &str, size, kind| Entry { path: path.into(), size, mtime: 1_700_000_000, kind };
        let list = vec![e(".", 0, Kind::Dir), e("a", 0, Kind::Dir), e("a/x.cer", 3, Kind::File)];
        let dir = dest.join(STAGING);
        std::fs::create_dir(&dir).unwrap();
        let mut st = Staging { dir, files: Vec::new() };
        st.put(2, b"abc", 1_700_000_000).unwrap();
        (list, st)
    }

    #[test]
    fn staged_files_flushed_before_they_are_renamed_into_place() {
        // one flush before the renames (the staged data is durable before a name in dest points at it), one
        // after (the new directory entries are durable when the sync reports success)
        let d = tempfile::tempdir().unwrap();
        let (list, st) = staged(d.path());
        let fs = Flushes { probe: d.path().join("a/x.cer"), calls: Default::default(), fail: false };
        commit(d.path(), &list, &st, &fs).unwrap();
        assert_eq!(*fs.calls.borrow(), [false, true]);
        assert_eq!(std::fs::read(d.path().join("a/x.cer")).unwrap(), b"abc");

        // a failed flush (a late write-back error) fails the sync with nothing renamed into place
        let d = tempfile::tempdir().unwrap();
        let (list, st) = staged(d.path());
        let fs = Flushes { probe: d.path().join("a/x.cer"), calls: Default::default(), fail: true };
        let e = commit(d.path(), &list, &st, &fs).unwrap_err();
        assert!(e.to_string().contains("flush failed"), "{e}");
        assert_eq!(*fs.calls.borrow(), [false]);
        assert!(!d.path().join("a").exists());
    }

    fn b(len: u64) -> Basis {
        Basis { path: PathBuf::new(), len }
    }

    #[test]
    fn block_sizes_as_openrsync_init_blkset() {
        assert_eq!(sum_header(None, 2), [0, 0, 0, 0]);
        assert_eq!(sum_header(Some(&b(0)), 2), [0, 0, 0, 0]);
        assert_eq!(sum_header(Some(&b(600)), 2), [1, 700, 2, 600]);
        assert_eq!(sum_header(Some(&b(700)), 16), [1, 700, 16, 0]);
        assert_eq!(sum_header(Some(&b(2000)), 2), [3, 700, 2, 600]);
        assert_eq!(sum_header(Some(&b(489_999)), 2), [700, 700, 2, 699]);
        // from 700 * 700 bytes: the rounded-up square root, rounded up to a multiple of 8
        assert_eq!(sum_header(Some(&b(490_000)), 2), [697, 704, 2, 16]);
        assert_eq!(sum_header(Some(&b(1_000_000)), 2), [1000, 1000, 2, 0]);
        assert_eq!(sum_header(Some(&b(1_000_001)), 2), [993, 1008, 2, 65]);
        assert_eq!(sum_header(Some(&b(8_000_000)), 2), [2825, 2832, 2, 2432]);
    }
}
