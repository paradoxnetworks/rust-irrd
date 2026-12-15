# Operations

## Install

```
# Single binary (linux x86_64 / arm64)
(cd web && npm ci && npm run build)
cargo build --release -p rust-irrd          # needs clang, cmake
install target/release/rust-irrd /usr/local/bin/
install -D -m 640 config/example.toml /etc/rust-irrd/config.toml
useradd -r -d /var/lib/rust-irrd irrd
install -m 644 deploy/rust-irrd.service /etc/systemd/system/
systemctl enable --now rust-irrd

# Or containers
cd deploy && cp ../config/example.toml config.toml && docker compose up -d

# Or the published image (linux/amd64 and linux/arm64, built from the binaries CI tested)
docker run -d -p 43:4343 -p 127.0.0.1:8080:8080 -v ./config.toml:/etc/rust-irrd/config.toml:ro \
  -v irrd-data:/var/lib/rust-irrd ghcr.io/paradoxnetworks/rust-irrd:latest
```

CI builds and tests both x86_64 and ARM64. The ARM64 binary has not been run in production.

## Health

- `GET /healthz`: 200 while the process runs.
- `GET /readyz`: 503 until each enabled `required` source has data. It stays 200 if an upstream fails later, since data is still being served. Alert on `irrd_source_state{state="offline"}`, `irrd_nrtm_replication_lag` and `irrd_last_successful_sync_timestamp_seconds` instead.
- `GET /metrics`: Prometheus.

## Restarts and crashes

SIGTERM stops listeners, drains connections for up to 10 seconds, cancels running imports and flushes. After any stop, including power loss, mirroring resumes from the committed checkpoint. An interrupted import restarts from the beginning; the previous dataset serves queries meanwhile.

## Backup and restore

All data here is a mirror, so the simplest restore is **an empty directory**: the daemon re-imports (about 2 minutes for RIPE, under 1 for RADB on the reference machine) and resumes NRTM.

To keep history or avoid the download, copy the directory while stopped:

```
systemctl stop rust-irrd
tar -C /var/lib -czf rust-irrd-backup.tgz rust-irrd
systemctl start rust-irrd
```

Restore by unpacking in place, stopped. Operator pause/disable flags and NRTMv4 learned keys are in that directory too. Note that deleting the directory forgets a rotated NRTMv4 key: update `nrtm4_public_key` if the configured key has been retired.

## Upgrades

Stop, replace the binary, start. If a release changes the storage schema, the daemon refuses to open the old directory and says so: move the directory aside and let it re-import. It never migrates or reads a mismatched layout silently. Keep the old directory until the new one reports `synchronised`.

## Changing sources without a restart

Edit `[[sources]]` in the configuration file, then send SIGHUP: `systemctl reload rust-irrd` (the unit checks the
file first), `kill -HUP <pid>`, or `docker kill -s HUP <container>`.

- The file is re-read and validated. If it is invalid, nothing changes and the error is logged.
- Sources whose settings are identical keep running untouched.
- Added sources start, as on startup. A changed source (any setting) is stopped between operations and started
  again with the new settings; a running import of it is cancelled and its staged data discarded.
- A removed or disabled source stops being mirrored and queried. Its data stays on disk, and adding it back
  resumes from where it was. A changed `object_class_filter` applies to new updates only; force a reimport
  (below) to apply it to existing data.
- Everything outside `[[sources]]` (listeners, storage, limits, mirroring defaults, tokens, …) needs a restart.
  A reload that changes those logs a warning saying so, and applies only the sources.
- The log line `configuration reloaded` lists what was added, removed and changed.

Open WHOIS connections keep the default source list they started with.

## Forcing a reload

Dashboard → Sources → source → Reimport, or:

```
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/sources/RADB/reload
```

## RPKI validator

With `rpki.tal_dir` set the daemon validates the RPKI repositories itself (see "The built-in validator" in
CONFIGURATION.md).

- **First run:** minutes, with an empty cache. The dashboard's RPKI panel shows "running" with
  the start time; `irrd_rpki_run_seconds` has the last run's duration. Until the first run completes, stored
  ROAs are served; a fresh install has none, so every route is `not_found` until then.
- **Cache:** `<storage.path>/rpki-cache` by default, see `irrd_rpki_cache_bytes` for its size. Keep it across
  restarts and upgrades. It is safe to delete when the daemon is stopped; the next run refetches everything.
  Give each daemon its own cache. Runs in one process never overlap (a second fails with "another run is
  using the cache"), but the cache is not locked across processes.
- **Alert on:** `irrd_rpki_run_success == 0` for longer than a few intervals (runs are failing, and the ROAs
  expire after 24 hours), and a sudden fall of `irrd_rpki_vrps` or a rise of `irrd_rpki_repos{outcome="failed"}`.
  `irrd_rpki_rejected_total` by `type` and `reason` says what the validator is throwing away. A rise of
  `irrd_rpki_publish_refused_total` means runs with repositories not synced (failed, or not fetched past the
  run's deadline or the per-TAL limit) came out much smaller than the set in use (more than 10% fewer VRPs, or
  a trust anchor below half of its VRPs) and were not published: the previous set is still served and still
  ages. The log line "RPKI validator run not published" (also the dashboard's last error) names the count of
  repositories not synced and the trust anchors. Find them in the logs ("fallback to cache", "synchronisation
  timeout", "deadline reached", "too many repositories"). If the cause does not clear, the set in use is
  never left to go stale: once it would be over 24 hours old before the next run could replace it (its age
  plus the import interval plus the run time limit), the run is published as it is, with a warning ("published
  all the same"). That holds while runs keep completing: runs that fail outright (timeout, panic) publish
  nothing, and a set that reaches 24 hours is dropped as before. With no run time limit
  (`validator_timeout_seconds = 0`) the margin assumes one hour per run.
- **Switching from an export URL to the validator:** deploy this version while still on the export URL and
  let one export load, so that the stored set carries its count by trust anchor; then switch. A cold-cache
  first run that misses repositories is then refused against the export's set, by total and by trust anchor.
- **Logs:** a skipped object or CA, a repository that fell back to rsync or to its cache, and a panic in a run
  are logged with the URI and the reason.
- **Measured (2026-12-04, a development VM, five RIR TALs, default 16 workers):**

  | | Cold (empty cache) | Warm (next runs) |
  |---|---|---|
  | Run time | 29 min (1717 s) | 22–24 min (1335 s, 1455 s) |
  | Peak memory (RSS) | 0.63 GB | 0.82–0.84 GB |
  | fsync calls / summed fsync time | 727,539 / 404 s | 208,072–280,016 / 61–109 s |

  The cold-run column was measured before two later changes (RRDP deltas and withdrawn files in the
  valid tree), so it may not match the current code; it was not re-measured.

  A warm run published 1,043,328 VRPs (1,058,400 before de-duplication), 4,465 ASPAs and 3 BGPsec router keys
  from 124 repositories. The cache held 1.0 GB of files and took 2.6 GB on disk (about 330,000 small files
  and their directories). The cold run reached only 97 repositories (763,576 VRPs) because 81 manifests had
  expired CRLs at the time. On the same machine, rpki-client 9.7 took 7 minutes for a warm run, and its
  `-n` re-validation of our cache took 4 minutes against our 10. These runs fsynced every object (one fsync
  per written file, about 0.7 ms each there); the fsync figures in the table are from that code, see the
  next item.
- **Disk writes:** objects are written without an fsync each. Before each commit point (the state file of
  an RRDP repository, the renames of an rsync sync into place) one `syncfs(2)` writes back the cache's file
  system, data and directory entries; then the state file itself is written and fsynced. A crash therefore
  never leaves a durable state file pointing at objects that are not on disk. A write-back error (disk
  full, I/O error) is reported by that `syncfs` and fails the repository's sync (on Linux 5.8 or later:
  older kernels' `syncfs` does not report them). `syncfs` also writes back
  whatever else is dirty on the same file system, so a cache on a disk shared with heavy writers makes each
  flush slower. Why: the per-object fsync cost 0.5 ms on fast production disks but 5.6–7.2 ms on slow ones
  (`dd oflag=dsync`), where applying the RIPE and ARIN RRDP snapshots on a cold start passed the 900 s
  per-repository timeout. Measured on a development VM (1.76 ms per `dd oflag=dsync` write, ext4), applying a
  synthetic 50,000-object snapshot up to its durable state file took 77.8 s with an fsync per object and
  1.9–2.1 s with the one `syncfs` (`cargo test -p irrd-rpki --lib bench_snapshot_apply -- --ignored
  --nocapture` with `RPKI_BENCH_DIR` set to a directory on the disk to measure).

## BGP receiver

With `[bgp] listen` set (see docs/CONFIGURATION.md), the collectors' sessions feed the RPKI explorer. Metrics,
each labelled `session` with the neighbour's name:

- `irrd_bgp_session_up`: 1 while established, else 0. Every configured neighbour is listed from the start, so
  **alert on `irrd_bgp_session_up == 0`** (for a few minutes: a collector restart takes one down briefly). The
  explorer shows no routes from a session that is down.
- `irrd_bgp_prefixes`: the session's prefixes in the RIB; 0 after it ends.
- `irrd_bgp_updates_total`: UPDATE messages received.
- `irrd_bgp_dropped_total{session,reason}`: what was not stored (`blackhole`, `treat_as_withdraw`,
  `path_too_long`, in prefixes; `attribute_discard`, in attributes). If the collectors' export policy strips blackhole
  routes, a rising `blackhole` count means that policy changed. The log names the session and the reason.
- `irrd_bgp_refused_connections_total` (no label): connections from addresses not in `[[bgp.neighbors]]`,
  closed unread. A steady rise is a scanner or a collector with a new address.
- `irrd_bgp_limit_ceases_total{session,limit}`: sessions ended with Cease for a limit: `max_prefixes`
  (6/1) or `max_rib_mb`, the memory budget (6/8). Any rise wants a look: a collector leaked a table it
  should not send, or the budget is too small for the sessions configured.
- `irrd_bgp_rib_bytes` (no label): the RIB's estimated heap, kept current; updated after each UPDATE and when
  a session ends.

**Memory:** the budget is `[bgp] max_rib_mb`, 600 MB by default, for all sessions on a node, and it is
enforced: when an UPDATE takes `irrd_bgp_rib_bytes` past it, the session with the largest share of the RIB (routes and
the paths they use) ends with Cease 6/8 and its routes go at once (see docs/CONFIGURATION.md). Two full tables (2.44 million routes, 300,000
distinct AS paths) measured 360 MB of resident memory (`irrd_bgp_rib_bytes` read 317 MB, about 12% under the
real figure; `cargo test -p irrd-bgp --release -- --ignored memory_budget_for_full_table`). AS paths are
shared between sessions, so a further session costs mostly its prefixes. `max_prefixes` (1.5 million per
session by default) caps a runaway session: past it the session ends with Cease and its routes go. Four
sessions at that cap would be over the budget, which is why the budget is checked as well: it also bounds
long, distinct AS paths, which `max_prefixes` does not. The estimate reads about 12% under resident memory,
so the default leaves room on a node with 4 GB free.

A session ending drops its routes at once, so a restart of the daemon or a collector empties the explorer's
routes for that session until the collector has sent its table again.

### Comparing a session with the collector

The receiver is checked against BIRD in CI on a generated table (4-byte and 2-byte sessions,
`cargo test -p irrd-bgp --test oracle`). Before relying on `[bgp]`, compare a real table too:
what the collector holds for its session to this node, against what this node stored for it.

1. On the collector, find the protocol of the session to this node (`birdc show protocols`), then dump what
   it exports to it, both families, as close in time to step 2 as possible:

   ```
   ( birdc show route all table master4 export <protocol>; birdc show route all table master6 export <protocol> ) > bird.txt
   ```

2. On the node, dump the same session from the RIB (admin token, as the operator actions; `<name>` is the
   `[[bgp.neighbors]]` name; a full table is some tens of MB of text):

   ```
   curl -sf -H "Authorization: Bearer $TOKEN" "http://localhost:8080/api/bgp/rib?session=<name>" > rib.txt
   ```

   One line per route, `<prefix>`, a tab, and the AS path as BIRD prints `BGP.as_path` (an AS_SET in braces),
   in prefix order.

3. Copy both files to a checkout and compare:

   ```
   BGP_ORACLE_BIRD=bird.txt BGP_ORACLE_RIB=rib.txt cargo test -p irrd-bgp --test oracle real_table_matches_bird -- --ignored --nocapture
   ```

   It prints how many routes are equal, the prefixes only BIRD or only this node has, and those whose paths
   differ, with examples. On an iBGP session the paths should be equal. Blackhole routes the collector
   exports would show as "only in BIRD" (the export policy strips them). Dumps taken a little apart differ by
   churn: rerun, or allow a few with `BGP_ORACLE_MAX_DIFFERENCES=<n>`.

## Sizing

See `docs/BENCHMARKS.md`. Peak memory during a RIPE import was about 0.9 GB (measured before the allocator tuning in BENCHMARKS.md, which lowered it on RADB from 0.9 to 0.4 GB). Serving RIPE and RADB idle took 60 MB; heavy query load on RADB peaked at 1.0 GB. Disk: about 2 GB for both, plus history (capped by `history.max_disk_mb`). During re-import, expect up to double the source's disk use.
