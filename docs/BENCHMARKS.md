# Benchmarks

All numbers measured on 2026-11-03 with the tools in this repository. Nothing here is projected.

**Machine.** KVM guest, 80 vCPU Intel Xeon Gold 6230 @ 2.1 GHz, 125 GB RAM, one virtual disk (QEMU, backed by
the host's storage: not bare NVMe, and the host may cache), ext4 on LVM, Linux 7.0. Other work ran on the
machine at the same time, so treat small differences as noise.

**Data.** Real dumps fetched that day: RIPE `ripe.db.gz` (7,551,447 objects, 6.2 GB of text, 376 MB gzipped)
and RADB `radb.db.gz` (1,372,384 objects, 426 MB of text). Queries are sampled from the dumps with a fixed seed
(`benches/make_queries.py`).

Reproduce: `cargo build --release -p irrd-bench`, then
`irrd-bench <rocksdb|redb> <dir> <cache_mb> RIPE=ripe.db.gz RADB=radb.db.gz` and
`irrd-loadgen whois|graphql <target> <queries> --conns 32 --secs 15`. Raw output is in `docs/bench/`.

## Storage engine choice: RocksDB

Same store code, same key layout, same 256 MB cache; only the `Kv` backend differs.

| RADB (1.37M objects) | RocksDB | redb |
|---|---|---|
| Snapshot import | **96,300 obj/s** | 31,100 obj/s |
| Bytes written / text bytes | **0.52** | 6.5 |
| Disk after one re-import | **353 MB** | 73,737 MB |
| Re-import under query load | **14.5 s** | 421 s |
| NRTM apply, fsync per 100 ops | **18,600 ops/s** | 5,200 ops/s |
| NRTM apply, fsync per op | 804 ops/s | 763 ops/s |
| Warm exact lookup p50 / p95 | 20 / 32 µs | **4 / 10 µs** |
| Warm less-specific v4 p95 | 117 µs | **51 µs** |
| Cold exact lookup p95 | **252 µs** | 532 µs |
| Cold origin lookup, top-100 ASNs p95 | **7.0 ms** | 44.6 ms |

On RIPE plus RADB, redb wrote 247 GB to import RIPE (write amplification 40) and had reached 173 GB on disk
during the re-import step when the run was stopped to protect the disk. RocksDB: 5 GB written, 2.2 GB on disk.
redb's B-tree pages are uncompressed and copy-on-write, and range deletion rewrites pages; RocksDB compresses
with LZ4/Zstd and drops whole generations with a range tombstone.

redb is faster for warm point reads, but every read here already finishes well inside the targets, while redb's
disk use and write amplification rule it out at IRR scale. `redb` stays as a build feature only so this
benchmark can be repeated. PostgreSQL was not benchmarked as a backend: the project rules out depending on it.
It does appear below, as part of the IRRd reference.

## RocksDB on RIPE + RADB (8.9M objects)

| Measure | Result |
|---|---|
| RIPE import, single stream incl. gunzip | 59,700 obj/s (126 s) |
| RADB import | 102,000 obj/s |
| Peak RSS during import | 0.9 GB |
| Disk after re-import | 2.2 GB |
| Open time | 0.06 s |
| Lookups during a full re-import of RIPE | 2.1M lookups, 0 misses, p95 21 µs, max 9.3 ms |

| Storage-level latency, µs | warm p50 | warm p95 | cold p95 |
|---|---|---|---|
| Exact object get | 18 | 28 | 349 |
| Origin prefixes, random ASN | 7 | 26 | 35 |
| Origin prefixes, 100 largest ASNs | 626 | 3,926 | 4,129 |
| Less-specific v4 / v6 | 93 / 160 | 161 / 249 | 1,634 / 849 |
| More-specific v4 | 13 | 26 | 28 |
| Small AS-SET expansion (1–50 ASNs) | 4 | 25 | 277 |
| 50 largest AS-SET expansions (up to 62,740 ASNs) | 101,807 | 123,879 | 108,863 |

Cold means the process was restarted with an empty block cache after `echo 3 > /proc/sys/vm/drop_caches`. On
this VM the host may still cache, so cold figures are probably optimistic for a real cold disk.

## Against IRRd 4.5.4

Reference: `benches/irrd-reference/`. Docker, IRRd 4.5.4 from PyPI, PostgreSQL 16 (`shared_buffers=4GB`),
Redis 7, the same RADB dump from a local file, IRRd's defaults otherwise (8 HTTP workers, 64 WHOIS processes).
rust-irrd: default configuration. Same host, same queries, 32 concurrent persistent clients, 15 s per row.
GraphQL to IRRd goes to `/graphql/`: its `/graphql` answers with a redirect, which would have cost it a round trip.

| RADB only | rust-irrd | IRRd 4.5.4 |
|---|---|---|
| Snapshot import | **15.6 s** (87,000 obj/s) | 17 min 41 s |
| Disk | **89 MB** | 1,650 MB (PostgreSQL) |
| Memory, idle after load | **0.26 GB** | 9.6 GB (6.7 GB IRRd + 2.9 GB PostgreSQL + 0.06 GB Redis) |
| Memory, peak under load | **1.0 GB** | not measured separately |

| Query (32 clients) | rust-irrd q/s | p95 | IRRd q/s | p95 |
|---|---|---|---|---|
| `!m` exact object | **117,750** | 0.64 ms | 13,940 | 2.77 ms |
| `!g` ASN prefixes | **115,900** | 0.55 ms | 58,050 | 0.82 ms |
| `!i…,1` small AS-SET | **112,540** | 0.72 ms | 22,630 | 1.14 ms |
| Mixed WHOIS | **116,500** | 0.57 ms | 19,390 | 2.81 ms |
| GraphQL `rpslObjects` by key | **86,380** | 0.45 ms | 1,130 | 40.8 ms |
| GraphQL `asnPrefixes` | **70,950** | 0.57 ms | 2,530 | 16.8 ms |
| GraphQL `recursiveSetMembers` | **66,430** | 0.59 ms | 1,170 | 47.7 ms |

Both servers' load generator ran on the same machine and shared its CPUs. These figures compare throughput at
saturation; latency at lower load is lower for both. One run each.

The GraphQL rows were re-measured after two changes, same machine and data, IRRd figures unchanged. Before them:
76,240 / 62,230 / 34,060 q/s. The changes: async-graphql's dynamic schema resolved each item of a `[String!]` list
as its own future, which dominated set queries with large member lists. A vendored patch
(`vendor/async-graphql`, marked "rust-irrd patch") returns scalar lists in one step, with byte-identical output.
And primary-key `rpslObjects` queries of up to 16 keys now run inline instead of on the blocking pool.

A parsed-query cache came later (keyed by query text, 4 MB of text, queries over 16 KB not cached; validation
still runs per request; `irrd_graphql_parse_cache_total` counts hits and misses). With it, `rpslObjects` by key
went from 89,500 to 103,100 q/s, p99 0.49 → 0.44 ms. The query file holds 5,000 distinct queries and loops, so that
run is nearly all hits: real clients gain this only when they repeat query text, as clients using variables do.
The table above predates the cache.

Faster primary-key reads came after that, A/B tested against the build before them on the same data: `rpslObjects`
by key 94,300–99,000 → 105,500–106,900 q/s over two runs each, and WHOIS unchanged (121k q/s either way). The
changes: point reads when the object class is known instead of a range scan, the source generation read once per
snapshot instead of once per lookup, and RocksDB column-family handles without a lock per access. 900 GraphQL and
600 WHOIS responses were byte-identical between the two builds.

## Design targets

| Target | Measured | |
|---|---|---|
| Exact lookup p95 < 2 ms | 0.64 ms at 117k q/s via WHOIS; 28 µs in storage | met |
| ASN prefix lookup p95 < 5 ms | 0.55 ms at 116k q/s | met |
| Small AS-SET expansion p95 < 10 ms | 0.72 ms at 113k q/s | met |
| Typical WHOIS p95 < 10 ms | 0.57 ms | met |
| Typical GraphQL p95 < 20 ms | 0.54–0.86 ms | met |
| NRTM: thousands of updates/s | 18,600/s at the default 1,000-op commits (NRTMv3); 800/s if each op were fsync'd alone | met as configured |
| Import ≥ 50,000 obj/s | 59,700 (RIPE), 87,000–102,000 (RADB) | met, on this VM's disk |

## Memory: allocator tuning

With glibc's allocator, RSS reached 3.9 GB under load on the RADB dataset and stayed there. It was flat across
repeated runs (not a leak) and lived in dozens of 64 MB per-thread arenas. Measured on the GraphQL set workload:

| Allocator | RSS under load | RSS idle 25 s later | q/s |
|---|---|---|---|
| jemalloc, defaults | 2.25 GB | 1.77 GB | 33,700 |
| jemalloc, query cache 8 MB | 2.36 GB | 1.94 GB | 25,500 |
| jemalloc `narenas:8` | 0.86 GB | 0.15 GB | 34,500 |
| jemalloc `narenas:8,dirty_decay_ms:1000,muzzy_decay_ms:0` (shipped) | 0.49 GB | 0.11 GB | 33,800 |

The shipped setting is compiled in, and the `MALLOC_CONF` environment variable overrides it. A live daemon
mirroring RIPE and RADB (8.9M objects) sat at 60 MB RSS after resuming, and its data directory was 833 MB.

## Microbenchmarks (Criterion)

`cargo bench -p irrd-rpsl`: parsing a route object takes 1.66 µs; an as-set 1.76 µs; splitting a dump into
paragraphs runs at 500 MB/s.
