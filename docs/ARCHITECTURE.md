# Architecture

One process, one data directory, one config file. No PostgreSQL, Redis or any other service.

```
 upstream IRRs ──NRTMv3 / NRTMv4 / dumps──▶ irrd-mirror (1 thread per source)
                                                │ parse: irrd-rpsl, irrd-import, irrd-nrtm
                                                ▼ atomic batch: data + indexes + checkpoint + history
 WHOIS :43 ──▶ irrd-whois ─┐              irrd-storage ── RocksDB (embedded)
 GraphQL   ──▶ irrd-graphql├▶ irrd-query ──▶ snapshot reads
 Dashboard ──▶ irrd-web ───┘                    ▲
        ▲  SSE: bounded broadcast, after commit │  (lossy: a slow browser never delays a commit)
        └───────────────────────────────────────┘
```

| Crate | Role |
|---|---|
| `irrd-core` | Object classes, AS numbers, prefixes and ranges; the bgpq4 port behind the prefix lists |
| `irrd-rpsl` | Streaming paragraph reader, lenient parser, password hash masking, generated attribute tables |
| `irrd-storage` | Key encoding, generations, atomic apply, history. `Kv` trait over RocksDB (and redb, for the benchmark) |
| `irrd-query` | Port of IRRd's `QueryResolver`: set expansion, route search, limits, cache |
| `irrd-whois` | Port of IRRd's `WhoisQueryParser` and response framing, Tokio server |
| `irrd-graphql` | IRRd's schema, built dynamically from the attribute tables |
| `irrd-import` | Local/HTTP/FTP sources, gzip/bzip2, staging and verified activation |
| `irrd-nrtm` | NRTMv3 stream client, NRTMv4 client (`draft-ietf-grow-nrtm-v4-11`) |
| `irrd-mirror` | Per-source worker and the sync state machine |
| `irrd-web` | HTTP routes, dashboard API, SSE, metrics, embedded UI |
| `irrd-metrics` | Prometheus registry |
| `irrd-rpki` | RPKI relying party, a port of rpki-client: RRDP and rsync fetch, validation, VRP and ASPA output |
| `irrd-rtr` | RPKI-to-Router server (RFC 6810, RFC 8210, 8210bis) for the loaded VRPs and ASPAs |
| `irrd-bgp` | Receive-only BGP speaker and RIB, feeding the RPKI explorer |
| `irrd-bench` | Storage benchmark and load generator |

## Storage layout

Every data key begins with a 4-byte big-endian **generation**. Each source points at one generation (`meta: gen/<SOURCE>`).

| Table | Key | Value | Serves |
|---|---|---|---|
| `obj` | `gen pk 0x00 class` | updated-ms (8), original text | `!m`, any-class PK scan |
| `cls` | `gen class pk` | | listing by class |
| `origin` | `gen asn(4) v6(1) net(4/16) len(1)` | | `!g`, `!6`, `!a`, covering: reads no object |
| `ip` | `gen v6 net len class pk` | first+last (32) only for non-CIDR | `!r`, `-x/-l/-L/-M` |
| `attr` | `gen attr value 0x00 class pk` | | `-i`, `!o`, `member-of`, GraphQL lookups, name words |
| `set` | `gen class pk` | members, 0x01, mbrs-by-ref | set expansion without parsing object text |
| `meta` | `gen/<S>`, `state/<S>`, `schema`, `next_gen`, `next_seq` | | checkpoints |
| `hist` | `seq(8)` | event JSON | Live Updates, separate from the object store |

**Prefix index.** Each object is indexed under the smallest CIDR block covering its address range; for a route that *is* its prefix. Less-specific search probes each covering length, at most 33 or 129 seeks. More-specific search is one range scan, because anything inside a CIDR block has its cover inside that block too. Non-CIDR inetnums fit the same index, filtered on the stored exact range. No in-memory trie was needed: warm p95 is under 0.3 ms.

**Structured data.** Text is stored once. Indexed fields live in the index tables, and full attributes are re-parsed from text when asked for (a few microseconds). A structured copy stored beside the text was ruled out: it would duplicate every object. Old index entries are found by re-parsing old text, so a change to what the parser extracts must bump `SCHEMA_VERSION`: the daemon then refuses the old data directory rather than leaving stale entries behind.

## Consistency

- **Atomic mirror commits.** Objects, index changes, class counts, serial or version, and history go in one fsync'd batch. A crash leaves all or none. `tests/daemon.rs` proves this with SIGKILL against the real binary.
- **Atomic snapshot switch.** Imports fill a new, unreachable generation, then flush, verify, and change the pointer in one write. Readers resolve the pointer *inside their snapshot*, so they can't see a mix, and a reader that started earlier keeps its complete old view. Orphans from crashed imports are removed at startup.
- **No global lock.** Readers take a snapshot and no lock. Writers lock per source. Imports hold the source lock only for the final switch.
- **Cache.** Set expansions are cached under keys including an epoch that is bumped after any commit which could change a result (sets, `member-of` objects; for route-sets also routes). Stale entries become unreachable and age out. This is simpler than reverse-dependency tracking, and route churn doesn't evict as-set expansions.
- **Limits fail, never truncate.** Set depth, member count, time and response size return an error. A silently partial expansion would produce a wrong router filter.

## Sync state machine

`starting → importing → catching-up → synchronised`; on failure `degraded` (serving, last sync failed) or `offline` (repeated connection failures, or no data); plus operator-set `paused` and `disabled`. Metrics, dashboard and API read this one state. It only advances after commit.

| Condition | Response |
|---|---|
| NRTMv3 journal gone or our serial too old for the upstream, upstream reset, stream starts past our serial | Persist `force_reload`, reload from snapshot (rate limited) |
| Out-of-order or malformed stream | Reject; valid committed prefix stays. After 3 rejected attempts, reload |
| Connection lost mid-stream | Keep committed prefix, resume at the next serial |
| Serial gap inside a stream | Count, warn, history. Reload if `reload_on_serial_gap`. Default is warn: real streams have gaps (RADB had 29 in the first hour), and IRRd accepts them |
| Unparseable object in valid stream | Recorded as `Rejected` in history and logs, mirroring continues (NRTMv4 draft 9.2) |
| NRTMv4 bad signature, hash, or structure | File rejected, nothing loaded; later deltas are never applied past a rejected one |
| NRTMv4 new session or delta gap | Reinitialise from snapshot |

## Security

- Password hashes are masked on all query output, including history and the dashboard.
- NRTMv4 accepts only ES256; signature algorithm can't be chosen by the attacker. File URLs must be relative. Key rotation is one-way.
- Operator actions are off until `web.admin_token` is set. **The dashboard's read endpoints and `/metrics` have no authentication**; put them behind a proxy if exposed.
- Bounded: object size, query line length, delta size, responses, connection count, event buffers.
- `unsafe`: none in this workspace (dependencies aside).
