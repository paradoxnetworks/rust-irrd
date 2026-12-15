# Compatibility with IRRd

Two harnesses send identical queries to rust-irrd and to IRRd, then compare the answers.

- `tests/compat/compare.py`: WHOIS. Queries drawn with a fixed seed from a dump: `!g !6 !a !i !m !r -x -l -L`,
  free text, and the protocol surface (errors, bad input, limits).
- `tests/compat/compare_graphql.py`: GraphQL. `rpslObjects` by key, address, ASN and maintainer; nested
  references; set queries; `asnPrefixes`; `databaseStatus`; errors.

| Reference | Data | Result |
|---|---|---|
| IRRd 4.5.4, local, same RADB dump | identical | WHOIS **748/748** identical; GraphQL **196/199** |
| IRRd 4.4.2 at whois.radb.net, live | each side's own live mirror | WHOIS **163/163** identical (3 not compared: the server throttled us) |

Real `bgpq4` and `bgpq3` produce prefix lists, as-path lists and Juniper output from rust-irrd.

The built-in generator (`irrd_core::bgpq4`) is compared byte for byte with bgpq4 1.12 in its tests: prefix lists in
18 outputs (with and without `-A` and `-R`, empty and named), and `-f`/`-G` as-path filters for every vendor, including
the ones bgpq4 refuses. Not ported: `-F` (user format), `-t` (as-sets), `-H` (Junos as-lists), `-s`, `-r`, and the
Nokia and SR Linux `-E` filter lists.

## Normalisation

The harnesses compare after:

1. **Object text:** attribute names are lowercased and whitespace after the colon is collapsed. IRRd stores
   re-rendered text, padded to 16 columns; rust-irrd keeps the bytes it received. Values and
   attribute order are identical.
2. **`rpki-ov-state:`** lines were dropped in these runs, which predate RPKI support. The RPKI behaviour is
   covered by tests ported from IRRd's semantics and by the byte-for-byte pseudo-object check against
   whois.radb.net, not by a harness run.
3. **Set ordering:** for `!g`, `!6`, `!a`, `!i` and lists of objects. Neither server promises an order.
4. **The inverse-search error** lists attributes in an order that varies from run to run in IRRd.

## Differences

| Behaviour | Classification |
|---|---|
| Route preference: absent. `routePreferenceStatus` is always `visible`; filters on other values return nothing; `!fno-route-preference-filter` answers as IRRd and does nothing | Unsupported feature |
| Scope filter status is computed at query time, like RPKI status; IRRd stores it per object | Deliberate; same results |
| `/v1/status/`: fields this daemon doesn't keep (exports, NRTMv4 server) read `None`; the remote section shows the upstream serial from the last sync instead of querying the NRTM host live | Deliberate: the page stays cheap |
| RPKI status is computed at query time from the current ROAs; IRRd stores it per object and updates it after each ROA import. Same results once IRRd's update has run | Deliberate |
| `!fno-rpki-filter` doesn't apply to routes found through `mbrs-by-ref` in route-set expansion: those are always filtered. IRRd 4.5.4's resolver applies the connection's setting there; IRRd's main branch (4.6-dev) takes set members from its preload store, which always filters, as here | Deliberate: as IRRd main; expansions are cached across connections |
| RPKI-invalid notification emails | Unsupported feature (no authoritative sources) |
| ROA exports are polled as StayRTR does: expired VRPs left out, exports over 24 hours old refused and such data cleared, max length beyond the address size rejected. IRRd imports whatever the file holds | Deliberate: one ROA set feeds both validation and RTR |
| NRTMv3 serving (`-g`) only for NRTMv3-mirrored sources, whose journal keeps the upstream's serials. IRRd also journals NRTMv4 and snapshot sources, with serials of its own. Settings `nrtm_access_list_unfiltered`, `nrtm_query_serial_range_limit`, `nrtm_query_serial_days_limit`, `nrtm_response_header` and object dummification aren't supported; the access list is a list of prefixes, not a named `access_lists` entry | Partial: what fan-in between mirrors needs |
| Authoritative sources: refused with an error | Unsupported feature |
| GraphQL `journal` field: an error, since no local journal is kept. The dashboard's history is a different store with different retention | Unsupported feature |
| Source aliases (`source_aliases`) | Unsupported feature |
| Free-text search of person/role names matches whole words via an index; IRRd matches any substring by scanning | Deliberate |
| Lenient parsing: invalid non-key attributes (e.g. an odd `mnt-by`) don't reject the object; IRRd rejects it. `members` split on whitespace as well as commas | Deliberate superset: more mirrored objects, never fewer |
| ASDOT (`AS1.10`) accepted in data and queries; IRRd gates it behind a setting | Deliberate |
| `!v` answers `IRRd -- version 4.5.0-compatible rust-irrd 0.1.0`, so that version-sniffing clients keep working | Deliberate |
| `recursiveSetMembers` on a set with no members: `[]`. IRRd 4.5.4 returns `[""]` | Deliberate: IRRd quirk |
| `rpslObjects` with no selective argument: `Your query must be more specific.` IRRd 4.5.4 returns `Internal server error` for a query without any argument | Deliberate: clearer error |
| Set expansion over a configured limit fails with an error; IRRd has no limits | Deliberate |
| `!j`: journal flag `N` and range `0-<serial>` for every source | Matches IRRd for a mirror without local journal |

## Fixed through these harnesses

- Route-set members kept their original case, and IPv6 prefixes canonical lowercase, as IRRd reports them;
  rust-irrd had upper-cased them. (8 of the first 748 WHOIS comparisons.)
- GraphQL `auth` follows IRRd's `RPSLAuthField`: only hashed passwords (masked) and key references; values
  such as `MAIL-FROM` are omitted, and an attribute with no remaining values is `null`.

## Not compared

The harnesses covered RADB only. RIPE data was not compared against IRRd, as the reference IRRd import of
RADB alone took 18 minutes. The NRTMv4 client has been tested against RIPE's live server and a scripted
server, but not against IRRd's NRTMv4 server.
