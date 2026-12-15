//! The small key-value contract the store needs: tables, consistent snapshots,
//! atomic batches, ordered range scans and cheap range deletes.
use anyhow::Result;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Table {
    Obj,
    Cls,
    Origin,
    Ip,
    Attr,
    Set,
    Meta,
    Hist,
    /// NRTMv3 journal: `SOURCE \0 serial` to a `JournalEntry`.
    Jrnl,
}

impl Table {
    pub const ALL: [Table; 9] =
        [Table::Obj, Table::Cls, Table::Origin, Table::Ip, Table::Attr, Table::Set, Table::Meta, Table::Hist, Table::Jrnl];
    pub fn name(self) -> &'static str {
        match self {
            Table::Obj => "obj",
            Table::Cls => "cls",
            Table::Origin => "origin",
            Table::Ip => "ip",
            Table::Attr => "attr",
            Table::Set => "set",
            Table::Meta => "meta",
            Table::Hist => "hist",
            Table::Jrnl => "jrnl",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Durability {
    /// fsync'd before returning.
    Sync,
    /// Survives only after a later `flush`; crash loses it. Bulk imports only, whose data
    /// is unreachable until activation.
    Deferred,
}

#[derive(Copy, Clone)]
pub(crate) enum OpKind {
    Put,
    Del,
}

/// A write batch laid out in one arena, so that building one costs one or two allocations.
#[derive(Default)]
pub struct Batch {
    pub(crate) buf: Vec<u8>,
    pub(crate) ops: Vec<(Table, OpKind, u32, u32, u32)>,
}

impl Batch {
    pub fn put(&mut self, t: Table, k: &[u8], v: &[u8]) {
        let s = self.buf.len() as u32;
        self.buf.extend_from_slice(k);
        self.buf.extend_from_slice(v);
        self.ops.push((t, OpKind::Put, s, k.len() as u32, v.len() as u32));
    }
    pub fn del(&mut self, t: Table, k: &[u8]) {
        let s = self.buf.len() as u32;
        self.buf.extend_from_slice(k);
        self.ops.push((t, OpKind::Del, s, k.len() as u32, 0));
    }
    pub fn size_bytes(&self) -> usize {
        self.buf.len()
    }
    pub fn len(&self) -> usize {
        self.ops.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
    pub(crate) fn iter(&self) -> impl Iterator<Item = (Table, OpKind, &[u8], &[u8])> {
        self.ops.iter().map(|&(t, kind, s, kl, vl)| {
            let (s, kl, vl) = (s as usize, kl as usize, vl as usize);
            (t, kind, &self.buf[s..s + kl], &self.buf[s + kl..s + kl + vl])
        })
    }
}

/// A consistent point-in-time view.
pub trait KvRead {
    fn get(&self, t: Table, k: &[u8]) -> Result<Option<Vec<u8>>>;
    /// Visit keys in `[start, end)` in order, until the visitor returns false.
    fn scan(&self, t: Table, start: &[u8], end: &[u8], f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()>;
    /// Visit keys in `[start, end)` from high to low, until the visitor returns false.
    fn scan_rev(&self, t: Table, start: &[u8], end: &[u8], f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()>;
    /// Visit every key in each range, in order. Ranges are `[start, end)`, ascending and not overlapping.
    /// Set expansion issues tens of thousands of short scans; a backend should reuse one cursor for them.
    fn scan_many(&self, t: Table, ranges: &[(Vec<u8>, Vec<u8>)], f: &mut dyn FnMut(&[u8], &[u8])) -> Result<()> {
        for (start, end) in ranges {
            self.scan(t, start, end, &mut |k, v| {
                f(k, v);
                true
            })?;
        }
        Ok(())
    }
}

pub trait Kv: Send + Sync + 'static {
    fn read(&self) -> Result<Box<dyn KvRead + '_>>;
    fn write(&self, b: &Batch, d: Durability) -> Result<()>;
    fn delete_range(&self, t: Table, start: &[u8], end: &[u8]) -> Result<()>;
    /// Make all `Deferred` writes durable.
    fn flush(&self) -> Result<()>;
    /// Approximate on-disk bytes of the rows of one table with keys in `[start, end)`, for retention.
    /// Rows outside the range don't count, deleted but not yet cleaned up or not. None if the engine
    /// can't tell.
    fn range_size(&self, t: Table, start: &[u8], end: &[u8]) -> Option<u64>;
    /// Give back the disk space of what `delete_range` removed in `[start, end)` now, for an engine
    /// that would otherwise do so at some later cleanup.
    fn reclaim_range(&self, t: Table, start: &[u8], end: &[u8]) -> Result<()>;
    fn name(&self) -> &'static str;
}
