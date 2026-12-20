# Configuration

`config/example.toml` documents every setting. Check a file with `rust-irrd --config FILE --check-config`. Unknown keys are errors, so typos don't silently do nothing.

**Environment overrides** win over the file:

```
RUST_IRRD__SERVER__HTTP_LISTEN="127.0.0.1:8080"
RUST_IRRD__PERFORMANCE__QUERY_CACHE_MB=512
RUST_IRRD__SOURCES__RADB__ENABLED=false
RUST_IRRD__WEB__ADMIN_TOKEN=...      # keep secrets out of the file
RUST_LOG=irrd_mirror=debug,info      # log filter
```

## HTTP limits

The HTTP listener (`server.http_listen`) serves at most `server.http_max_connections` connections at once
(10000); further ones are closed, and logged at most once per 10 s. Keep it, together with
`whois_max_connections` and `rpki.rtr_max_clients`, under the process's file descriptor limit. A connection
is closed when the headers of a request do not arrive within 30 s (this also ends idle keep-alive
connections), and when the client takes not one byte of a response for 120 s. A GraphQL request body must
arrive within 30 s (408 otherwise). Responses have no time limit of their own: live event streams and long
answers stay open. `/api/events/stream` serves at most 256 streams at once, and at most half of
`http_max_connections`; further requests get 503.

## WHOIS limits

None of these changes an answer. The WHOIS listeners (`server.whois_listen`) serve at most
`server.whois_max_connections` connections at once (10000), and at most
`server.whois_max_connections_per_client` of them (1000) to one client: an IPv4 address, or an IPv6 /64.
Further connections are closed without a reply, counted in `whois_connections_rejected_total`, and for the
per-client limit logged at most once per 10 s. Of one client's queries, `server.whois_max_queries_per_client`
(250) are answered at once; its further ones wait for those, as all queries do at
`performance.max_concurrent_queries`. Clients that share an address (NAT, a fleet of bgpq4 hosts) share
these limits: raise them, or set them to 0 for no per-client limit, when all clients arrive from one address,
as behind a TCP proxy.

A client has `whois_idle_timeout_seconds` to take each 64 KiB of an answer, and the whole answer at 64 KiB/s
or in 10 minutes, whichever is faster (plus that timeout): an answer of more than 38 MB has to be taken
faster than 64 KiB/s, the largest (`limits.max_response_mb`, 512 MB) at 7 Mbit/s. A client slower than that
is disconnected (`whois_write_timeouts_total`); its answer would count against
`limits.max_total_response_mb` for as long as it is held.

Of `limits.max_total_response_mb`, the answers in progress to one client may hold one
`limits.max_response_mb` together. A query beyond that is answered `F Too many large answers to this client
are in progress at once. Retry later.`; a single query is never refused by this. It applies per client as
above, and not at all when `whois_max_queries_per_client` is 0.

## Sources

| Setting | Meaning |
|---|---|
| `name` | Upper case. Must match the `source:` attribute in the data |
| `priority` | Lower is searched first; ties by name. Decides which source wins for duplicate set names |
| `snapshot_url` | One URL or a list for split dumps. `https://`, `http://`, `ftp://`, `file://`, or a path. gzip and bzip2 are detected from content |
| | A snapshot import (also an NRTMv4 snapshot) is abandoned, and the data in use kept, when it takes longer than 24 hours or holds more than 64 GiB once decompressed. An FTP server has twice the source's timeout to start the transfer |
| `snapshot_serial_url` | File holding the dump's serial. Required for NRTMv3 with a snapshot |
| `nrtm_protocol` | `v3`, `v4` or `none` |
| `nrtm_host`, `nrtm_port` | NRTMv3 upstream. Every address of the name is tried in turn |
| `nrtm_host_name` | Shown in place of `nrtm_host` on the dashboard, status pages and errors, which then never show `nrtm_host`: e.g. a hub's name when `nrtm_host` is its address |
| `nrtm_fallback` | `host:port` tried only when no address of `nrtm_host` connects: the upstream, when `nrtm_host` is a mirror serving its journal |
| `nrtm4_notification_url`, `nrtm4_public_key` | NRTMv4. The key is the initial trust anchor, PEM or JWK; obtain it out of band |
| `poll_interval_seconds`, `retry_interval_seconds`, `max_backoff_seconds` | Per-source overrides. Polling defaults to 300 s, as IRRd's `import_timer`; NRTMv4 is clamped to at least 60 s, as the draft requires. A refusal from an upstream (`%% ERROR: Access denied`, HTTP 403, 429, 503) waits for its `Retry-After`, else `max_backoff_seconds`, and never triggers a reload |
| `snapshot_refresh_interval_hours` | Re-import schedule for `none` sources |
| `object_class_filter` | Keep only these classes, for snapshots and updates alike |
| `snapshot_min_objects`, `snapshot_max_shrink_percent` | Refuse suspicious snapshots: active data stays. Neither is set by default. Whatever they are, while the source has data a snapshot is refused when one of its files holds no valid object of the source (an empty body, an error page, another source's dump); IRRd 4 would empty the source. Set `snapshot_max_shrink_percent = 100` to let a snapshot empty a source, for example when the upstream retired it |
| `reload_on_serial_gap` | Reload instead of warn on a gap inside a stream |
| `required` | Readiness waits for this source's first import (default true) |
| `scopefilter_excluded` | Never apply the scope filter to this source (IRRd's setting of the same name) |
| `rpki_excluded` | Never RPKI-validate this source: its routes are all `not_found` and never hidden (IRRd's setting of the same name) |
| `keep_journal` | Journal the NRTMv3 operations applied and serve them to `-g`, so that other mirrors can follow this one (IRRd's setting of the same name). NRTMv3 sources only. See [Serving NRTMv3](#serving-nrtmv3) |
| `nrtm_access_list` | Addresses or prefixes allowed `-g` for this source, e.g. `["192.0.2.0/24", "2001:db8::/32"]`. Empty (the default) allows nobody, as IRRd |

NRTMv3 access usually requires the upstream to allow your address; the `-q sources` query shows `N` where it doesn't. RIPE's NRTMv4 feed needs no access list.

RIPE's NRTMv4 feed and its NRTMv3 stream don't carry the same text. Both replace personal data (`DUMY-RIPE`
contacts, the "THIS OBJECT IS MODIFIED" remarks block), as RIPE's FTP dumps do. NRTMv4 also replaces an object's
free-text `remarks:` with a single `remarks: Dummified`; NRTMv3 and the dumps keep them. Seen on 2026-11-03 on
AS52025, in NRTMv4 delta 925239; RIPE's documentation doesn't mention it. To mirror the remarks, use NRTMv3
(`whois.ripe.net:4444`, access list required) with the FTP dump as snapshot. NRTMv3 has no signatures.

## Serving NRTMv3

A source with `keep_journal = true` keeps a journal of the operations it applies, with the upstream's serials,
and serves it with IRRd's `-g SOURCE:3:FIRST-LAST` (and version 1), to clients in `nrtm_access_list`. Replies,
errors and `-q sources` are IRRd 4's. As in IRRd, a full import of the source empties its journal: a mirror asking
for older serials gets `Serials X - Y do not exist` and reloads from its snapshot. Operations dropped by the
class filter aren't journaled, so a downstream mirror sees serial gaps, which NRTMv3 allows. Password hashes are
never served. The journal is kept as long as `history.max_age_hours`, always keeping the newest entry.

The point is fan-in: one or two nodes mirror an upstream, and the rest mirror from them, so the upstream sees one
or two clients instead of every node. Because the serials are the upstream's, a downstream node can switch
between a journaling node and the upstream itself without a reload. On the downstream node set `nrtm_host` to the
journaling node, `nrtm_fallback` to the upstream, and keep the upstream's `snapshot_url`.

```toml
# On the hub
[[sources]]
name = "RADB"
# ... as usual, nrtm_protocol = "v3"
keep_journal = true
nrtm_access_list = ["192.0.2.0/24", "2001:db8::/32"]

# On the others: same source, NRTM from the hub, and from the upstream while the hub is down
nrtm_host = "hub.example.net"
nrtm_fallback = "nrtm.radb.net:43"
```

## Prefix lists

`[prefix_lists]` serves router prefix lists over HTTP at go-irr's URLs: `GET /{vendor}/{v4|v6}/{AS or as-set}`,
for example `/arista/v4/AS-EXAMPLE` or `/juniper/v6/AS65000:AS-CUST` (`_` may stand for `:`). Vendors:
`arista`, `eos` (entries only), `juniper` (route-filter policy), `bird`, `routeros6`, `routeros7`, `ios-xr`,
`ext-acl` (Cisco extended ACL, IPv4), `cisco`, `json`, and bgpq4's other outputs: `junos-prefix-list` (`-J`),
`junos-route-filter-list` (`-J -z`), `nokia` (`-N`), `nokia-mdcli` (`-n`), `srlinux` (`-n2`), `huawei` (`-U`),
`huawei-xpl` (`-u`), `openbgpd` (`-B`), `openbgpd-prefix-set` (`-B -E`). `?name=` names the list (default `NN`); `?sources=`
picks sources, as does a fourth path segment for clients that cannot send a query string (Arista EOS `source` URLs):
`/eos/v4/AS-EXAMPLE/RPKI,RIPE,RADB`; `?aggregate=false` leaves adjacent prefixes unmerged (bgpq4 without `-A`; go-irr always aggregates).
Junos prefix-lists get neither `-A` nor `-R`, which bgpq4 refuses for them. The dashboard's Prefix Lists page builds the same URLs.

AS-path filters take `as-path-in` (bgpq4 `-f ASN`) or `as-path-out` (`-G ASN`) in place of the family:
`/cisco/as-path-in/AS-EXAMPLE?asn=65000`. The ASes are the target AS, or the set's members as `!i set,1` lists
them; `?asn=` is bgpq4's argument and defaults to the target when it is an AS. Vendors bgpq4 refuses (`arista`/`eos`,
RouterOS, SR Linux; `bird` and `json` with `-G`) answer 400 with bgpq4's message.

Generation is native: a port of bgpq4 1.12 (`irrd_core::bgpq4`) with go-irr's options, `-A -m 24 -R 24`
(IPv6: 48), Junos as route-filters. Prefixes come from this server's data as bgpq4 would fetch them (`!g`/`!6`
for an AS, `!a` for a set), so RPKI-invalid and out-of-scope routes are left out. Tests compare the output
with the real bgpq4, byte for byte.

| Setting | Meaning |
|---|---|
| `enabled` | On by default |
| `sources` | Sources used when a request names none. Unset (default): the trusted ones, RPKI and the RIRs (RIPE, ARIN, APNIC, AFRINIC, LACNIC) that are enabled, where registrations are checked against the holder of the address space. `[]`: every source. A list: those, in query order. With no default sources, a request must pass `?sources=` |
| `match_parent` | go-irr's MATCH_PARENT: allow more-specifics up to /24 and /48 (bgpq4 `-R`). On |
| `allow_source_override` | Accept `?sources=` (checked against this server's sources). On; go-irr's default is off |
| `cache_seconds` | How long a generated list is reused (300; go-irr caches for an hour) |

As in bgpq4, an AS target that is AS_TRANS, private or documentation (23456, 64496-65551, 4200000000+)
gives an empty list; members of a set are expanded server-side and are not checked this way.

## Scope filter

`[scopefilter]` is IRRd's scope filter. Route, route6 and aut-num objects whose prefix overlaps one of
`prefixes`, or whose AS (origin, or the aut-num itself) is in `asns`, are out of scope. They are hidden
exactly as RPKI-invalid routes are: always from `!g`, `!6`, `!a` and set expansion; from `!m`, `!r`, `!o`
and RIPE-style queries unless the connection sent `!fno-scope-filter`; from GraphQL `rpslObjects` unless
`scopeFilterStatus` asks for them. A source with `scopefilter_excluded = true` is never filtered.

```toml
[scopefilter]
prefixes = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
asns = [23456, "64496-64511"]   # numbers, or "start-end" ranges
```

`[scopefilter]` changes take a restart; `scopefilter_excluded` reloads with the sources.

## RPKI

`[rpki]` turns on RPKI-aware mode, as IRRd's `rpki` settings. Off unless `roa_source` or `tal_dir` is set, and
exactly one of them: a configuration with both is refused.

| Setting | Meaning |
|---|---|
| `roa_source` | ROA export in the rpki-client/Routinator JSON format (`{"roas": [{"asn", "prefix", "maxLength", "ta"}]}`), by URL or path. IRRd's default is `https://rpki.gin.ntt.net/api/export.json` |
| `tal_dir` | Directory of `.tal` files (trust anchor locators). Turns on the **built-in validator**: rust-irrd fetches the RPKI repositories itself (RRDP, falling back to rsync) and validates them, a port of rpki-client 9.7, instead of downloading an export. See "The built-in validator" below. `roa_import_timer` is the interval between runs |
| `cache_dir` | The validator's repository cache, a directory of its own: **everything in it that a run does not use is deleted**. Default: `rpki-cache` under `storage.path`. Needs `tal_dir`. See "The cache directory" below |
| `validator_timeout_seconds` | The hard limit of one validator run (3600; 0: none). One repository may take a quarter of it. Needs `tal_dir`. See below |
| `validator_max_parallel` | Repositories synced at once (16). Needs `tal_dir` |
| `slurm_source` | RFC 8416 SLURM file: prefix filters and prefix assertions, applied as IRRd does |
| `roa_import_timer` | Seconds between ROA polls (3600, IRRd's default; StayRTR polls every 600) |
| `pseudo_irr_remarks` | `remarks:` of the pseudo-IRR objects, with `{asn}` and `{prefix}` filled in. Defaults to IRRd's text |
| `priority` | Place of the `RPKI` pseudo-source in default query order, as a source `priority`. Last by default, as IRRd without `sources_default` |
| `timeout_seconds`, `max_mb` | Download limits for the ROA and SLURM files (300 s, 1024 MB). The timeout is for each wait for the server; the whole file must arrive within ten times that |
| `rtr_listen` | Addresses to serve the ROAs and ASPAs on over RTR, e.g. `["[::]:8282"]` (StayRTR's port). Empty (default): no RTR server |
| `rtr_max_clients` | Routers served at once over all `rtr_listen` addresses (1000). Further connections are closed and logged |
| `rtr_max_clients_per_client` | Of those, the most from one IPv4 address or IPv6 /64 (100), so that one host cannot take every place. Routers that share an address (NAT) or a /64 share it. 0: no limit of its own |
| `rtr_refresh`, `rtr_retry`, `rtr_expire` | Timers sent to routers, seconds (3600, 600, 7200, as StayRTR; RFC 8210 section 6 ranges are enforced) |

### The built-in validator

With `tal_dir`, each poll is a validator run: it loads the trust anchors named by the TALs, syncs every
repository below them once (RRDP if the CA has a notification URI and it works, else rsync; different
repositories at once), validates everything from the cache and publishes the result, as `rpki-client -j` would
for the same cache and time. Everything downstream is the same as with `roa_source`: SLURM, the 24-hour
staleness rule, the `RPKI` pseudo-source, RTR. The TALs are yours to supply: a directory of `.tal` files, such as
`config/tals` in this repository (the five RIR TALs).

- **First run:** with an empty cache it fetches every repository and takes minutes. Until it finishes, ROAs stored by an earlier run, or from a
  `roa_source`, keep being served. Later runs only fetch what changed.
- **The cache directory:** at the end of every run the validator deletes everything in its cache that the
  run did not use, as rpki-client does, so `cache_dir` must be a directory for the cache alone. The configuration
  is refused when `cache_dir` is `storage.path` or contains it (a subdirectory of `storage.path`, like the
  default, is fine), or when it is `tal_dir`, contains it or is inside it; symlinks are followed where the paths
  exist. A run also refuses a directory that is not empty and has no `.irrd-rpki-cache` file in it, and touches
  nothing there. The validator creates that marker when it starts on an empty or missing directory, and never
  deletes it. To use a directory that already holds a cache (one moved from another host, say), create an empty
  `.irrd-rpki-cache` file in it, but only if the directory really holds nothing else.
- **Cache size:** the cache holds a copy of every repository, plus the previous state beside it
  (`irrd_rpki_cache_bytes` has the size). Put it on a disk with room, and keep it between restarts: a cold
  cache means a long first run.
- **Failures:** an invalid object or CA is skipped, logged with its URI and reason, and counted. A repository
  that fails over both RRDP and rsync is validated from its last good copy in the cache, as rpki-client does,
  so a partial outage shrinks the set only where rpki-client's would. A run that completes publishes and
  restarts the 24-hour clock, because the export's build time is the run's end, with one exception (ours, the
  validator's output is unchanged): a run in which any repository was not synced (its sync failed, or it was
  not fetched at all past the run's deadline or the per-TAL repository limit, and was served from the cache,
  which on a cold start is empty) is not published if it has more than 10% fewer VRPs than the set in
  use, or if a trust anchor that had VRPs in that set keeps fewer than half of them. The set in use stays,
  whatever produced it (an export URL before the switch to the validator, or an earlier run). It keeps its
  age (a refused run does not restart the 24-hour clock), the run counts as failed
  (`irrd_rpki_run_success` 0, `irrd_rpki_publish_refused_total` + 1), and the error, naming the failed
  repository count and the trust anchors with their counts, is logged and shown as the last error on the
  dashboard. A run with every repository synced is published whatever it drops (the drop is real), and so is
  any run when nothing is in use yet. A run is also published, with a warning, when refusing it would let
  the set in use go stale: when that set would be over 24 hours old by the time the next run can replace it
  (its age plus `roa_import_timer` plus `validator_timeout_seconds`, by default 22 hours), since no ROAs at
  all is worse than a partial set. This needs a later run to complete: runs that fail outright publish
  nothing, and a set that reaches 24 hours is still dropped. The comparison by trust anchor needs the
  count by trust anchor of the set in use, which is kept in storage with the set; after a restart into this
  version from a store written by an older one, only the total is compared until the next set is published.
  A run that does not complete
  publishes nothing and the previous ROAs stay in use until they are 24 hours old: no TAL file found, a cache
  directory that is not empty and not marked as the cache (see above), a trust anchor certificate unavailable
  both live and cached (absent, or unreadable) (a cold start without network never replaces stored ROAs
  with an empty set), another run on the same cache, the hard timeout, shutdown, or a panic (logged and counted
  as a failed run).
- **Timeouts and limits**, rpki-client's defaults (`main.c`, `extern.h`) unless noted:

  | Limit | Default |
  |---|---|
  | Run, hard limit (`validator_timeout_seconds`, rpki-client `-s`) | 3600 s. Fetching stops at the deadline, 3150 s (the limit minus half a repository timeout), and the rest is validated from the cache |
  | One repository (a quarter of the run limit) | 900 s |
  | Repositories fetched under one TAL | 1000, then the rest comes from the cache |
  | Syncs at once (`validator_max_parallel`) (ours) | 16 (rpki-client bounds each transport instead: 16 rsync, 64 HTTP, 32 RRDP) |
  | rsync: connect, per wait for data | 15 s, 30 s |
  | rsync: file size accepted | 100 B to 8,000,000 B (larger transfers abort the sync) |
  | rsync: file list (ours, rsync has none) | 1,000,000 entries, 256 MiB of memory, 2 GiB read in a session |
  | RRDP: body of one HTTP response | 2 GiB |
  | RRDP: deltas applied or listed per repository | 300 (more: the snapshot is fetched) |
  | RRDP: published object | 100 B to 8,000,000 B |
  | RRDP: delta entries in one notification (ours) | 100,000 |

- **Metrics:** `irrd_rpki_run_success` (1 or 0: the last run completed and published),
  `irrd_rpki_publish_refused_total` (completed runs not published, see Failures; the run metrics below are not
  updated by such a run), `irrd_rpki_run_seconds`,
  `irrd_rpki_vrps{ta}`, `irrd_rpki_aspas{ta}`, `irrd_rpki_repos{method,outcome}` (repositories of the last run
  by transport and result), `irrd_rpki_rejected_total{type,reason}` and `irrd_rpki_cache_bytes`, besides the
  ones every source has (`irrd_rpki_roas`, `irrd_rpki_roa_imports_total{result}`). The dashboard shows
  "built-in validator" and the last run's time in place of the export URL.

What it does, following IRRd:

- **Validation:** each route and route6 is `valid` (a covering ROA has its origin, not AS0, and allows its
  length), `invalid` (covering ROAs exist but none matches) or `not_found`. Status is computed from the current
  ROAs at query time, so it is always current with the last import.
- **Hidden by default:** invalid routes are left out of `!g`, `!6`, `!a`, set expansion and GraphQL prefix
  queries, always. They are also left out of `!m`, `!r`, `!o` and RIPE-style queries, unless the connection sent
  `!fno-rpki-filter`, and of GraphQL `rpslObjects` unless `rpkiStatus` asks for them.
- **Output:** WHOIS adds `rpki-ov-state:  valid|invalid|not_found` to routes; GraphQL has `rpkiStatus`,
  `rpkiMaxLength`, and `databaseStatus.rpkiRovFilter`.
- **Pseudo-source `RPKI`:** one route object per ROA, keyed `<prefix>AS<asn>/ML<max length>`, queryable like any
  source. A source may not be called `RPKI` while RPKI is on.
- **Polling, as StayRTR:** a conditional GET (`If-None-Match`, `If-Modified-Since`), then a SHA-256 of the
  content, so an unchanged export costs no further work. Until the first load works, it retries every 30
  seconds. VRPs and ASPAs whose `expires` has passed are left out, and duplicates are dropped. An export built
  more than 24 hours ago (`metadata.generated` or `buildtime`) is refused; when the data in use passes that
  age and polls keep failing, it is cleared, so stale ROAs never mark routes invalid. That includes an
  upstream that keeps serving the same old export, and ROAs kept from before a restart. An export that
  doesn't say when it was built counts from when it was last fetched; one that gives a time in the future,
  from when it was first fetched.
- **Loads** are all or nothing: a bad ROA fails the whole load, as in IRRd, and the previous ROAs stay in
  use. A change updates validation and RTR at once; the `RPKI` pseudo-objects that changed are then written
  in one atomic batch (a full atomic rewrite when more than 50,000 changed). After a restart, the stored
  ROAs are in use at once.
- **Metrics:** `irrd_rpki_roas`, `irrd_rpki_roa_imports_total{result="ok|unchanged|error"}`, `irrd_rtr_clients`,
  `irrd_rtr_serial`.

### RTR server

With `rtr_listen` set, the daemon is its own RPKI-to-Router cache, replacing StayRTR. It speaks versions 0
(RFC 6810), 1 (RFC 8210) and 2 (draft-ietf-sidrops-8210bis-28), chosen by the router's first query.

- **As StayRTR:** the serial starts at 0 with the first load and rises by one per change; the changes since
  each of the last three serials are kept, and an older serial gets a Cache Reset. Session IDs are random
  per version and per start. Changes are pushed with Serial Notify. With no data yet, queries get No Data
  Available. BGPsec router keys are not served (StayRTR's `-disable.bgpsec`).
- **ASPA (version 2 only):** one ASPA PDU per customer AS, its providers being the union of its ASPAs,
  ascending and without duplicates; AS0 is dropped when real providers are listed. StayRTR 0.6.4 has no ASPA,
  so this follows the draft directly. Versions 0 and 1 get ROAs only.
- **Ordering:** PDUs follow 8210bis section 11.2 for every version (IPv4, IPv6, ASPA; announcements before
  withdrawals).
- **Limits:** none of them changes a PDU; a session over a limit is closed and the reason logged. At most
  `rtr_max_clients` sessions, and `rtr_max_clients_per_client` from one address. The first PDU must arrive within 30 s. A session with no PDU for 26 hours is
  closed (the longest Refresh Interval of RFC 8210, 86400 s, plus the longest Retry Interval, 7200 s). A
  router that takes not one byte of an answer for 120 s is closed, and so is one that has not taken the
  whole answer after 15 minutes.
- **Checked against StayRTR 0.6.4** by a test that loads the same VRP sets into both and compares the answers
  to Reset and Serial Queries in versions 0 and 1. Where they differ:
  - Order within a response: StayRTR sorts by an older draft (8210bis-10: longest prefix first, both
    families mixed), so the PDUs are compared as a set.
  - Error Reports: StayRTR ends the text with a NUL byte and leaves out the PDU the error is about; this
    daemon sends the text as it is and includes the PDU (RFC 8210 section 5.11).
  - A router two or three serials behind: StayRTR 0.6.4 answers with an empty or wrong set of changes (a gap
    in its list of kept changes); this daemon sends the changes.
  - Versions: StayRTR 0.6.4 refuses version 2; a version change mid-session gets its Unsupported Protocol
    Version (4), and here Unexpected Protocol Version (8), as 8210bis says.
- **Not provided:** TLS and SSH transports, connection limits. RTR is plain unauthenticated TCP: firewall
  it to your routers.

Not implemented: IRRd's emails to owners of newly invalid authoritative objects (there are no authoritative
sources here). SLURM ASPA filters and assertions are not applied. A change to `[rpki]` takes a restart; `rpki_excluded`
reloads with the sources.

## BGP receiver

`[bgp]` takes full tables from route collectors over BGP, for the RPKI explorer's routes. It is receive-only
and passive: the collectors connect, and it never announces a route (it has no UPDATE encoder). Off unless
`listen` is set.

```toml
[bgp]
listen = ["[::]:1179"]          # not 179: that stays with a BGP daemon on the same host
local_as = 65000
router_id = "192.0.2.1"
# hold_time = 90                # seconds offered; a session uses the smaller of this and the collector's
# max_prefixes = 1500000        # per session; one more ends it (Cease 6/1) and drops its routes
# max_rib_mb = 600              # memory budget, all sessions together; see below
# blackhole_communities = ["64500:666"]   # besides 65535:666: routes carrying one are not stored

[[bgp.neighbors]]
name = "collector-1"            # the session's name in the explorer, the logs and the metrics
address = "2001:db8::1"
remote_as = 64500
```

- **Who may connect:** only the `[[bgp.neighbors]]` addresses (an IPv4-mapped IPv6 address counts as the IPv4
  one). Any other connection is closed before a byte is read, logged (at most once a minute) and counted in
  `irrd_bgp_refused_connections_total`. A second connection from a neighbour whose session is running is
  refused with Cease 6/7 (connection collision). On a collector, configure the session to export its
  full table and import nothing; a collector at another site connects multihop.
- **Session:** as OpenBGPD, the receiver sends its OPEN as soon as it has accepted the connection, and
  refuses a collector whose OPEN has a different AS than `remote_as` (NOTIFICATION 2/2). It offers IPv4 and IPv6 unicast (RFC 4760) and
  4-byte ASNs (RFC 6793); a collector announcing no family gets IPv4 unicast, and a prefix of a family the
  session did not negotiate resets it. No route refresh, ADD-PATH or graceful restart: a ROUTE-REFRESH message
  resets the session (1/3). A KEEPALIVE goes out every third of the hold time; when the hold timer expires the
  session ends (4/0). On shutdown an established session gets Cease 6/2.
- **Hold time 0:** a collector that offers hold time 0 is accepted, as OpenBGPD does (RFC 4271 allows it),
  and the session then runs with no hold timer and no KEEPALIVEs. A collector that dies silently (no FIN, no
  RST) then keeps its routes in the explorer until the TCP connection itself fails, and until then its
  reconnects are refused as collisions (Cease 6/7). BIRD offers 240 seconds unless told otherwise, so leave
  the collectors' `hold time` at its default.
- **Limits:** `max_prefixes` caps one session: one prefix more ends it with Cease 6/1, its routes dropped
  in the same step; that check comes first, so such an UPDATE never ends another session for the budget. `max_rib_mb` caps
  all sessions together: the RIB's estimated heap (`irrd_bgp_rib_bytes`, kept current as routes come and go;
  1 MB is 2^20 bytes), checked after each UPDATE. When an UPDATE takes it past the budget, the session with the
  largest share of the RIB (its routes and the AS paths they use, a path two sessions share counting for
  both) is ended if its share is larger than the sender's: in the same step that applied the UPDATE, its
  routes are dropped and it is set idle, and then it gets Cease 6/8 (out of resources). If the RIB is still
  over the budget, or no other session has a larger share, the sender goes the same way. The other sessions
  keep their routes, and the RIB never stays over the budget. So a collector that leaks an oversized table,
  or many long distinct paths, loses its own session rather than getting a smaller, well-behaved one ended. Both ends are logged and
  counted in `irrd_bgp_limit_ceases_total{session,limit}` (`max_prefixes`, `max_rib_mb`). Two full tables
  take about 320 MB (see docs/OPERATIONS.md), so the default 600 leaves room for a third session, not four:
  `max_prefixes` alone would let four sessions hold 6 million routes, and paths are not limited by it.
- **When a session ends,** for whatever reason (an internal error included), its routes are dropped at once (in one step: the explorer never
  shows a session half cleared) and its UPDATE count starts again at 0 with the next connection.
- **What is not stored, and counted** in `irrd_bgp_dropped_total{session,reason}` (in prefixes, except
  `attribute_discard`, in attributes) and logged with the session's name, at most one line per reason per
  session per minute with the number suppressed: routes with the blackhole community 65535:666 (RFC 7999) or
  one listed in `blackhole_communities` (a network's own, as `"ASN:value"`; none by default), counted as `blackhole`; RFC 7606 treat-as-withdraw
  (`treat_as_withdraw`); AS paths over 255 ASes (`path_too_long`); malformed attributes the update stands
  without (`attribute_discard`). Malformed messages otherwise end the session with the NOTIFICATION RFC 4271
  and RFC 7606 call for.
- **Checked:** `local_as` and `router_id` must be set and `neighbors` must not be empty when `listen` is;
  neighbour names and addresses must be unique; `hold_time` is at least 3 seconds (the receiver never offers
  0 itself; a collector's 0 is accepted, see above); `max_prefixes` and `max_rib_mb` are at least 1; each of `blackhole_communities` is `"ASN:value"`, both 0 to 65535.

A change to `[bgp]` takes a restart, as every setting outside `[[sources]]`: a SIGHUP reload logs that it
changed and leaves the running sessions as they are.
