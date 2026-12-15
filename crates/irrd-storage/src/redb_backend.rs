use crate::kv::*;
use anyhow::Result;
use redb::{Database, TableDefinition};
use std::path::Path;

const TABLES: [TableDefinition<&[u8], &[u8]>; 9] = [
    TableDefinition::new("obj"),
    TableDefinition::new("cls"),
    TableDefinition::new("origin"),
    TableDefinition::new("ip"),
    TableDefinition::new("attr"),
    TableDefinition::new("set"),
    TableDefinition::new("meta"),
    TableDefinition::new("hist"),
    TableDefinition::new("jrnl"),
];

pub struct Redb {
    db: Database,
}

impl Redb {
    pub fn open(path: &Path, cache_mb: usize) -> Result<Self> {
        std::fs::create_dir_all(path)?;
        let db = Database::builder().set_cache_size(cache_mb * 1024 * 1024).create(path.join("redb.db"))?;
        let tx = db.begin_write()?;
        for t in TABLES {
            tx.open_table(t)?;
        }
        tx.commit()?;
        Ok(Redb { db })
    }
}

struct RedbRead {
    tx: redb::ReadTransaction,
}

impl KvRead for RedbRead {
    fn get(&self, t: Table, k: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.tx.open_table(TABLES[t as usize])?.get(k)?.map(|v| v.value().to_vec()))
    }
    fn scan(&self, t: Table, start: &[u8], end: &[u8], f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()> {
        let table = self.tx.open_table(TABLES[t as usize])?;
        for item in table.range(start..end)? {
            let (k, v) = item?;
            if !f(k.value(), v.value()) {
                break;
            }
        }
        Ok(())
    }
    fn scan_rev(&self, t: Table, start: &[u8], end: &[u8], f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()> {
        let table = self.tx.open_table(TABLES[t as usize])?;
        for item in table.range(start..end)?.rev() {
            let (k, v) = item?;
            if !f(k.value(), v.value()) {
                break;
            }
        }
        Ok(())
    }
}

impl Kv for Redb {
    fn read(&self) -> Result<Box<dyn KvRead + '_>> {
        Ok(Box::new(RedbRead { tx: self.db.begin_read()? }))
    }

    fn write(&self, b: &Batch, d: Durability) -> Result<()> {
        let mut tx = self.db.begin_write()?;
        tx.set_durability(match d {
            Durability::Sync => redb::Durability::Immediate,
            Durability::Deferred => redb::Durability::None,
        });
        {
            let mut tables = Vec::with_capacity(8);
            for t in TABLES {
                tables.push(tx.open_table(t)?);
            }
            for (t, kind, k, v) in b.iter() {
                match kind {
                    OpKind::Put => {
                        tables[t as usize].insert(k, v)?;
                    }
                    OpKind::Del => {
                        tables[t as usize].remove(k)?;
                    }
                }
            }
        }
        Ok(tx.commit()?)
    }

    fn delete_range(&self, t: Table, start: &[u8], end: &[u8]) -> Result<()> {
        // redb has no range tombstone: this rewrites pages in one write transaction, blocking all writers.
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(TABLES[t as usize])?;
            table.retain_in(start..end, |_, _| false)?;
        }
        Ok(tx.commit()?)
    }

    fn flush(&self) -> Result<()> {
        // An empty Immediate commit persists preceding Durability::None commits.
        let tx = self.db.begin_write()?;
        Ok(tx.commit()?)
    }

    fn range_size(&self, _t: Table, _start: &[u8], _end: &[u8]) -> Option<u64> {
        None
    }

    /// Nothing to do: redb reuses the pages of deleted rows by itself.
    fn reclaim_range(&self, _t: Table, _start: &[u8], _end: &[u8]) -> Result<()> {
        Ok(())
    }

    fn name(&self) -> &'static str {
        "redb"
    }
}
