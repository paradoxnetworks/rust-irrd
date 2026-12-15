//! The file list: openrsync `flist.c` `flist_recv` / `flist_recv_name` for protocol 27 without `-o -g -D
//! -l -H -c` (rpki-client's `-rtO`), then the checks a path must pass before it may touch the file system.
//!
//! Wire format of one entry: a flags byte (0 ends the list); with `FLIST_NAME_SAME` a byte of how much of the
//! previous name is reused; the rest of the name's length (a byte, or an int with `FLIST_NAME_LONG`) and its
//! bytes; the size (`read_longint`); the mtime (an unsigned int) unless `FLIST_TIME_SAME`; the mode (an
//! unsigned int) unless `FLIST_MODE_SAME`. The list is followed by the sender's `io_error` int.
//!
//! The list is sorted as protocols before 29 require (`flist_cmp`: `strcmp` of the paths); file indexes on
//! the wire refer to the sorted list.

use std::collections::HashSet;

use super::proto::Conn;
use super::{Error, Limits, Skip};
use crate::uri::valid_filename_bytes;

const FLIST_NAME_SAME: u8 = 0x20;
const FLIST_NAME_LONG: u8 = 0x40;
const FLIST_TIME_SAME: u8 = 0x80;
const FLIST_MODE_SAME: u8 = 0x02;
/// openrsync refuses names of `PATH_MAX` bytes or more.
const PATH_MAX: usize = 4096;

const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFBLK: u32 = 0o060_000;
const S_IFIFO: u32 = 0o010_000;
const S_IFSOCK: u32 = 0o140_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Dir,
    File,
    /// Not created: the reason.
    Skipped(Skip),
}

#[derive(Clone, Debug)]
pub(crate) struct Entry {
    /// `/`-separated, relative, every component a valid file name (unless skipped for its name).
    pub(crate) path: String,
    pub(crate) size: u64,
    pub(crate) mtime: u32,
    pub(crate) kind: Kind,
}

struct Raw {
    path: Vec<u8>,
    size: u64,
    mtime: u32,
    mode: u32,
}

/// Fixed memory per entry, beyond its name, worst case:
/// - `Raw` (40 bytes) twice: `Vec<Raw>` grows by doubling, up to twice the entries in capacity;
/// - `Entry` (56 bytes) once: the checked list is allocated with its exact length;
/// - 80 bytes for the check `HashSet`s (a 16-byte key and a control byte per slot, at most 7/8 full, up to
///   twice the needed capacity after growth; an entry is in one set, two sets may each have grown);
/// - [`MAX_SHOWN`] bytes: the display string kept instead of the name of a refused entry;
/// - 32 bytes of allocator overhead for the two name buffers.
///
/// The sort is unstable, so it allocates nothing.
pub(crate) const ENTRY_OVERHEAD: u64 = 2 * 40 + 56 + 80 + MAX_SHOWN as u64 + 32;

/// The longest display string kept for an entry whose name is refused (escaped bytes, truncated).
pub(crate) const MAX_SHOWN: usize = 64;

/// What one entry with a name of `len` bytes costs in memory: the name is held at most twice (the received
/// bytes with an exact capacity, then the checked `String` of a valid, ASCII, name; a refused name keeps only
/// its bounded display string), plus [`ENTRY_OVERHEAD`].
pub(crate) fn entry_cost(len: usize) -> u64 {
    2 * len as u64 + ENTRY_OVERHEAD
}

/// Receive, sort and check the file list. Indexes into the result are the server's file indexes.
pub(crate) fn recv(conn: &mut Conn<'_>, limits: &Limits) -> Result<Vec<Entry>, Error> {
    let mut list: Vec<Raw> = Vec::new();
    let mut last: Vec<u8> = Vec::new();
    // Memory charged for the list: decoded, not wire, bytes (FLIST_NAME_SAME makes a long name cost a few
    // bytes on the wire).
    let mut charged: u64 = 0;
    // The previous entry's mtime and mode, for FLIST_TIME_SAME and FLIST_MODE_SAME. Both start at 0, as the
    // `static time_t modtime` and `static mode_t mode` of rsync's flist.c (receive_file_entry, and
    // send_file_entry on the sender's side): a first entry with mtime 0 is sent with the "same time" flag and
    // no time. RIPE's module root "." has mtime 0. openrsync (flist_recv) also uses 0 when there is no
    // previous entry, with a warning. We log the time case at debug level only: RIPE's list starts that way on
    // every sync. The mode case gives mode 0, an unknown file type, which `kind_of` reports as skipped.
    let (mut prev_mtime, mut prev_mode) = (0u32, 0u32);
    loop {
        let flags = conn.read_u8()?;
        if flags == 0 {
            break;
        }
        if list.len() == limits.max_entries {
            return Err(Error::TooLarge(format!("file list over {} entries", limits.max_entries)));
        }
        let path = recv_name(conn, flags, &last)?;
        charged += entry_cost(path.len());
        if charged > limits.max_flist_bytes {
            return Err(Error::TooLarge(format!(
                "file list over {} bytes of memory (decoded names)",
                limits.max_flist_bytes
            )));
        }
        last.clone_from(&path);
        let size = conn.read_long("file size")?;
        let first = list.is_empty();
        if flags & FLIST_TIME_SAME == 0 {
            prev_mtime = conn.read_i32()? as u32;
        } else if first {
            let shown = display(&path);
            tracing::debug!("rsync: {shown}: same time without a previous entry: mtime 0");
        }
        if flags & FLIST_MODE_SAME == 0 {
            prev_mode = conn.read_i32()? as u32;
        } else if first {
            let shown = display(&path);
            tracing::warn!("rsync: {shown}: same mode without a previous entry: mode 0");
        }
        list.push(Raw { path, size, mtime: prev_mtime, mode: prev_mode });
    }
    // Read: [io-error-value].
    let io_error = conn.read_i32()?;
    if io_error != 0 {
        // rsync and openrsync carry on and exit non-zero; rpki-client then treats the sync as failed.
        return Err(Error::Remote(format!("server reported I/O errors while listing files ({io_error})")));
    }
    check(list)
}

/// `flist_recv_name`, with the previous-name reuse bounded by the previous name.
fn recv_name(conn: &mut Conn<'_>, flags: u8, last: &[u8]) -> Result<Vec<u8>, Error> {
    let partial = if flags & FLIST_NAME_SAME != 0 { usize::from(conn.read_u8()?) } else { 0 };
    if partial > last.len() {
        return Err(Error::Protocol(format!("name reuses {partial} bytes of a previous name of {}", last.len())));
    }
    let len = if flags & FLIST_NAME_LONG != 0 {
        let n = conn.read_i32()?;
        usize::try_from(n).map_err(|_| Error::Protocol(format!("negative name length {n}")))?
    } else {
        usize::from(conn.read_u8()?)
    };
    let total = partial + len.min(PATH_MAX);
    if total == 0 {
        return Err(Error::Path("zero-length name".into()));
    }
    if total >= PATH_MAX {
        return Err(Error::Protocol("name too long".into()));
    }
    // exact capacity: the budget charges `total` bytes for this buffer
    let mut path = Vec::with_capacity(total);
    path.extend_from_slice(&last[..partial]);
    path.resize(total, 0);
    conn.read(&mut path[partial..])?;
    debug_assert_eq!(path.capacity(), total);
    Ok(path)
}

/// A name from the server for messages and reports: bytes escaped (`escape_ascii`), at most [`MAX_SHOWN`]
/// bytes, ending in `...` when cut.
fn display(p: &[u8]) -> String {
    let mut s = String::new();
    for c in p.escape_ascii() {
        if s.len() == MAX_SHOWN - 3 {
            s.push_str("...");
            return s;
        }
        s.push(c as char);
    }
    s
}

/// The file type of `mode`. A type that is none of the known ones (mode 0 among them) is skipped, as rsync's
/// generator (recv_generator: "skipping non-regular file") and openrsync's uploader (no `pre_*` for it) do; the
/// skip is logged and reported with the others.
fn kind_of(mode: u32) -> Kind {
    match mode & S_IFMT {
        S_IFDIR => Kind::Dir,
        S_IFREG => Kind::File,
        S_IFLNK => Kind::Skipped(Skip::Symlink),
        S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK => Kind::Skipped(Skip::Special),
        _ => Kind::Skipped(Skip::UnknownType),
    }
}

/// The security checks of `flist_recv_name` (absolute and backtracking paths), stricter: no empty, `.` or
/// `..` component anywhere (the root `.` alone excepted), no duplicate, every parent a directory earlier in
/// the list. Names outside rpki-client's file name characters (`valid_filename`) are skipped, with what is
/// below them: nothing could ever refer to them.
fn check(mut list: Vec<Raw>) -> Result<Vec<Entry>, Error> {
    // unstable: no scratch buffer (a stable sort allocates half the list); duplicates are refused, so the
    // order is total
    list.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    if let Some(w) = list.windows(2).find(|w| w[0].path == w[1].path) {
        return Err(Error::Path(format!("duplicate name in the file list: {}", display(&w[0].path))));
    }
    let mut dirs: HashSet<&[u8]> = HashSet::new();
    let mut refused: HashSet<&[u8]> = HashSet::new();
    let mut out = Vec::with_capacity(list.len());
    for r in &list {
        let p = &r.path[..];
        let shown = || display(p);
        let mut kind = kind_of(r.mode);
        if p == b"." {
            if kind != Kind::Dir {
                return Err(Error::Path("\".\" is not a directory".into()));
            }
            out.push(Entry { path: ".".into(), size: r.size, mtime: r.mtime, kind });
            continue;
        }
        if p[0] == b'/' {
            return Err(Error::Path(format!("absolute path in the file list: {}", shown())));
        }
        if p.split(|&b| b == b'/').any(|c| c.is_empty() || c == b"." || c == b"..") {
            return Err(Error::Path(format!("empty, \".\" or \"..\" component in the file list: {}", shown())));
        }
        let (parent, name) = match p.iter().rposition(|&b| b == b'/') {
            Some(i) => (Some(&p[..i]), &p[i + 1..]),
            None => (None, p),
        };
        if let Some(parent) = parent {
            if refused.contains(parent) {
                kind = Kind::Skipped(Skip::BadName);
            } else if !dirs.contains(parent) {
                return Err(Error::Path(format!("parent of {} is not a directory of the file list", shown())));
            }
        }
        if !valid_filename_bytes(name) {
            kind = Kind::Skipped(Skip::BadName);
        }
        match kind {
            Kind::Dir => {
                dirs.insert(p);
            }
            // a refused directory takes what is below it along; a symlink or a special file has nothing below
            Kind::Skipped(Skip::BadName) if r.mode & S_IFMT == S_IFDIR => {
                refused.insert(p);
            }
            Kind::Skipped(_) | Kind::File => {}
        }
        // A name that is not refused is valid all along its path, so ASCII: kept whole. A refused one keeps a
        // bounded display string only.
        let path = match kind {
            Kind::Skipped(Skip::BadName) => shown(),
            _ => String::from_utf8(p.to_vec()).map_err(|_| Error::Path("non-ASCII name not refused".into()))?,
        };
        out.push(Entry { path, size: r.size, mtime: r.mtime, kind });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(p: &str, mode: u32) -> Raw {
        Raw { path: p.as_bytes().to_vec(), size: 0, mtime: 0, mode }
    }

    #[test]
    fn sorted_as_strcmp() {
        let l = check(vec![raw("b.cer", S_IFREG), raw(".", S_IFDIR), raw("-a.cer", S_IFREG), raw("a", S_IFDIR), raw("a/x.cer", S_IFREG), raw("a.cer", S_IFREG)]).unwrap();
        let p: Vec<&str> = l.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(p, ["-a.cer", ".", "a", "a.cer", "a/x.cer", "b.cer"]);
    }

    #[test]
    fn root_dot_must_be_a_directory() {
        assert!(matches!(check(vec![raw(".", S_IFREG)]), Err(Error::Path(_))));
    }

    #[test]
    fn skipped_symlink_is_not_a_parent() {
        let e = check(vec![raw("l", S_IFLNK), raw("l/x.cer", S_IFREG)]).unwrap_err();
        assert!(matches!(e, Error::Path(ref m) if m.contains("parent")), "{e}");
    }

    #[test]
    fn budget_fits_a_ripe_sized_list() {
        let budget = Limits::default().max_flist_bytes;
        // RIPE's repository: about 70,000 entries, names of about 60 bytes
        assert!(70_000 * entry_cost(60) < budget / 4);
        // what the entry cap alone would allow with long names does not fit
        assert!(Limits::default().max_entries as u64 * entry_cost(255) > budget);
    }

    #[test]
    fn display_is_bounded() {
        assert_eq!(display(b"sp ace.cer"), "sp ace.cer");
        assert_eq!(display(&[b'a', 0xff]), "a\\xff");
        // 255 invalid bytes: a lossy copy would be 765 bytes, the display is at most MAX_SHOWN
        let d = display(&[0xff; 255]);
        assert_eq!(d.len(), MAX_SHOWN);
        assert!(d.ends_with("..."));
        assert!(d.capacity() <= MAX_SHOWN);
    }

    #[test]
    fn refused_names_keep_only_the_display() {
        let mut r = raw("x", S_IFREG);
        r.path = vec![0xff; 255];
        let l = check(vec![r]).unwrap();
        assert_eq!(l[0].kind, Kind::Skipped(Skip::BadName));
        assert!(l[0].path.capacity() <= MAX_SHOWN);
    }

    #[test]
    fn non_utf8_names_are_skipped() {
        let mut r = raw("x", S_IFREG);
        r.path = vec![b'a', 0xff, b'.', b'c'];
        let l = check(vec![r]).unwrap();
        assert_eq!(l[0].kind, Kind::Skipped(Skip::BadName));
    }
}
