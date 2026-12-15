use crate::kv::*;
use anyhow::{Context, Result};
use rocksdb::{
    BlockBasedOptions, Cache, ColumnFamily, ColumnFamilyDescriptor, DBCompressionType, DBWithThreadMode, Direction,
    IteratorMode, Options, ReadOptions, SingleThreaded, SnapshotWithThreadMode, WriteBatch, WriteOptions,
};
use std::path::Path;

// Single-threaded mode only means column families are created and dropped through `&mut`; we create them all
// at open and never again. Reads and writes stay concurrent, and handle lookups take no lock.
type Db = DBWithThreadMode<SingleThreaded>;

pub struct Rocks {
    db: Db,
}

pub struct RocksConfig {
    pub block_cache_mb: usize,
    pub write_buffer_mb: usize,
}

impl Default for RocksConfig {
    fn default() -> Self {
        RocksConfig { block_cache_mb: 256, write_buffer_mb: 64 }
    }
}

fn cf_options(t: Table, cache: &Cache, cfg: &RocksConfig) -> Options {
    let mut block = BlockBasedOptions::default();
    block.set_block_cache(cache);
    block.set_cache_index_and_filter_blocks(true);
    block.set_pin_l0_filter_and_index_blocks_in_cache(true);
    block.set_format_version(5);
    let mut o = Options::default();
    match t {
        Table::Obj | Table::Hist => block.set_block_size(16 * 1024),
        _ => block.set_block_size(8 * 1024),
    }
    // Bloom filters serve the point reads: object fetches and less-specific probes use exact keys or seeks.
    if matches!(t, Table::Obj | Table::Set | Table::Meta) {
        block.set_bloom_filter(10.0, false);
    }
    o.set_block_based_table_factory(&block);
    o.set_write_buffer_size(cfg.write_buffer_mb * 1024 * 1024);
    o.set_max_write_buffer_number(4);
    o.set_level_compaction_dynamic_level_bytes(true);
    o.set_compression_type(DBCompressionType::Lz4);
    o.set_bottommost_compression_type(DBCompressionType::Zstd);
    o
}

impl Rocks {
    pub fn open(path: &Path, cfg: RocksConfig) -> Result<Self> {
        let cache = Cache::new_lru_cache(cfg.block_cache_mb * 1024 * 1024);
        let mut o = Options::default();
        o.create_if_missing(true);
        o.create_missing_column_families(true);
        o.set_max_background_jobs(std::thread::available_parallelism().map_or(4, |n| n.get().min(8) as i32));
        o.set_bytes_per_sync(1024 * 1024);
        o.set_max_total_wal_size(512 * 1024 * 1024);
        o.set_keep_log_file_num(3);
        o.set_max_open_files(2048);
        let cfs = Table::ALL.iter().map(|t| ColumnFamilyDescriptor::new(t.name(), cf_options(*t, &cache, &cfg)));
        let db = Db::open_cf_descriptors(&o, path, cfs).with_context(|| format!("opening {}", path.display()))?;
        Ok(Rocks { db })
    }

    fn cf(&self, t: Table) -> &ColumnFamily {
        self.db.cf_handle(t.name()).expect("all column families are created on open")
    }
}

struct RocksRead<'a> {
    db: &'a Rocks,
    snap: SnapshotWithThreadMode<'a, Db>,
}

impl RocksRead<'_> {
    fn scan_dir(
        &self,
        t: Table,
        start: &[u8],
        end: &[u8],
        rev: bool,
        f: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<()> {
        let mut ro = ReadOptions::default();
        ro.set_iterate_lower_bound(start.to_vec());
        ro.set_iterate_upper_bound(end.to_vec());
        let mode = if rev { IteratorMode::End } else { IteratorMode::From(start, Direction::Forward) };
        for item in self.snap.iterator_cf_opt(self.db.cf(t), ro, mode) {
            let (k, v) = item?;
            if !f(&k, &v) {
                break;
            }
        }
        Ok(())
    }
}

impl KvRead for RocksRead<'_> {
    fn get(&self, t: Table, k: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.snap.get_cf(self.db.cf(t), k)?)
    }
    fn scan(&self, t: Table, start: &[u8], end: &[u8], f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()> {
        self.scan_dir(t, start, end, false, f)
    }
    fn scan_rev(&self, t: Table, start: &[u8], end: &[u8], f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()> {
        self.scan_dir(t, start, end, true, f)
    }
    /// One iterator for all ranges: creating one per range dominated large set expansions. It seeks only when
    /// it must: when the next range starts more than a few keys ahead. A set covering most ASNs then reads the
    /// index nearly straight through, and ranges with no keys cost nothing once the cursor is past them.
    fn scan_many(&self, t: Table, ranges: &[(Vec<u8>, Vec<u8>)], f: &mut dyn FnMut(&[u8], &[u8])) -> Result<()> {
        const STEPS_BEFORE_SEEK: usize = 8;
        let (Some(first), Some(last)) = (ranges.first(), ranges.last()) else { return Ok(()) };
        let mut ro = ReadOptions::default();
        ro.set_iterate_lower_bound(first.0.clone());
        ro.set_iterate_upper_bound(last.1.clone());
        let mut it = self.snap.raw_iterator_cf_opt(self.db.cf(t), ro);
        it.seek(&first.0);
        for (start, end) in ranges {
            let mut steps = 0;
            loop {
                let Some((k, _)) = it.item() else {
                    // Past the last key: no later range has any.
                    it.status()?;
                    return Ok(());
                };
                if k >= start.as_slice() {
                    break;
                }
                if steps == STEPS_BEFORE_SEEK {
                    it.seek(start);
                    break;
                }
                it.next();
                steps += 1;
            }
            while let Some((k, v)) = it.item() {
                if k >= end.as_slice() {
                    break;
                }
                f(k, v);
                it.next();
            }
            it.status()?;
        }
        Ok(())
    }
}

impl Kv for Rocks {
    fn read(&self) -> Result<Box<dyn KvRead + '_>> {
        Ok(Box::new(RocksRead { db: self, snap: self.db.snapshot() }))
    }

    fn write(&self, b: &Batch, d: Durability) -> Result<()> {
        let mut wb = WriteBatch::default();
        let cfs: Vec<_> = Table::ALL.iter().map(|t| self.cf(*t)).collect();
        for (t, kind, k, v) in b.iter() {
            let cf = cfs[t as usize];
            match kind {
                OpKind::Put => wb.put_cf(cf, k, v),
                OpKind::Del => wb.delete_cf(cf, k),
            }
        }
        let mut wo = WriteOptions::default();
        match d {
            Durability::Sync => wo.set_sync(true),
            Durability::Deferred => wo.disable_wal(true),
        }
        Ok(self.db.write_opt(wb, &wo)?)
    }

    fn delete_range(&self, t: Table, start: &[u8], end: &[u8]) -> Result<()> {
        let cf = self.cf(t);
        let mut wb = WriteBatch::default();
        wb.delete_range_cf(cf, start, end);
        let mut wo = WriteOptions::default();
        wo.set_sync(true);
        self.db.write_opt(wb, &wo)?;
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        let cfs: Vec<&ColumnFamily> = Table::ALL.iter().map(|t| self.cf(*t)).collect();
        self.db.flush_cfs_opt(&cfs, &rocksdb::FlushOptions::default())?;
        Ok(())
    }

    /// From the SST files' indexes, for the key range only. A whole-table figure such as
    /// `live-sst-files-size` would not do for retention: it still counts range-deleted rows until the
    /// tombstone has been compacted through the files that hold them, which no compaction can do while
    /// a snapshot (any reader) older than the delete is open.
    fn range_size(&self, t: Table, start: &[u8], end: &[u8]) -> Option<u64> {
        self.db.get_approximate_sizes_cf(self.cf(t), &[rocksdb::Range::new(start, end)]).first().copied()
    }

    /// Range-deleted rows stay on disk until the tombstone has been compacted through the files that
    /// hold them, which on a quiet table can take hours.
    fn reclaim_range(&self, t: Table, start: &[u8], end: &[u8]) -> Result<()> {
        let mut co = rocksdb::CompactOptions::default();
        co.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::Force);
        self.db.compact_range_cf_opt(self.cf(t), Some(start), Some(end), &co);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "rocksdb"
    }
}
