//! Durable writes shared by the fetchers (RRDP and rsync).
//!
//! Objects are written without an fsync each. Before a commit point (the RRDP state file, the rsync
//! renames into place), one `syncfs` of the cache's file system ([`SyncFs`]) makes every object written so
//! far, and every directory entry naming one, durable. The commit point itself (the state file) is written
//! and fsynced ([`write_durable`]), and the directory entry renamed or created for it fsynced ([`sync_dir`]).
//!
//! An fsync per object cost 0.5 to 7 ms on production disks, so 50,000 objects took up to six minutes and
//! made cold starts exceed the per-repository timeout; one `syncfs` writes the same data back in one pass.

use std::io::Write;
use std::path::Path;

/// What `write_durable` needs of a file.
pub(crate) trait Durable: Write {
    fn sync(&mut self) -> std::io::Result<()>;
}

impl Durable for std::fs::File {
    fn sync(&mut self) -> std::io::Result<()> {
        self.sync_all()
    }
}

/// Write everything and fsync, so that a late write-back error (disk full on XFS or NFS) fails the sync
/// now instead of leaving a truncated object behind a durable state file.
pub(crate) fn write_durable(f: &mut impl Durable, data: &[u8]) -> std::io::Result<()> {
    f.write_all(data)?;
    f.sync()
}

/// fsync a directory (makes the entries created, renamed or removed in it durable).
pub(crate) fn sync_dir(d: &Path) -> std::io::Result<()> {
    std::fs::File::open(d).and_then(|f| f.sync_all())
}

/// The flush of a whole file system before a commit point (a seam: tests see when it happens).
pub(crate) trait FsFlush {
    fn flush(&self) -> std::io::Result<()>;
}

/// `syncfs(2)` of the file system holding a directory: all of its dirty data and metadata, written back and
/// on stable storage when it returns.
///
/// Open it before writing what it must cover: since Linux 5.8, `syncfs` reports a write-back error (disk
/// full on XFS or NFS, an I/O error) that happened on the file system after the descriptor was opened, so a
/// late error fails the sync instead of leaving a truncated object behind a durable state file.
pub(crate) struct SyncFs(std::fs::File);

impl SyncFs {
    pub(crate) fn open(dir: &Path) -> std::io::Result<SyncFs> {
        std::fs::File::open(dir).map(SyncFs)
    }
}

impl FsFlush for SyncFs {
    fn flush(&self) -> std::io::Result<()> {
        rustix::fs::syncfs(&self.0).map_err(std::io::Error::from)
    }
}
