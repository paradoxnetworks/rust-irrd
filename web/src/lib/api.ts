import { load, save } from "./storage";
import type { PathElem, PathHop } from "./rpki";

export type SyncState = "starting" | "synchronised" | "catching-up" | "importing" | "degraded" | "offline" | "paused" | "disabled";
export type EventStatus = "Applied" | "NotFound" | "Filtered" | "Rejected";

export interface SourceSummary {
  name: string;
  state: SyncState;
  lag: number | null;
  objects: number;
  local_serial: number | null;
  upstream_serial: number | null;
  last_success_ms: number | null;
  last_error: string | null;
  protocol: string;
}

export interface RpkiStatus {
  /** The export URL, or "built-in validator". */
  roa_source: string;
  validator: boolean;
  slurm_source: string | null;
  import_interval_seconds: number;
  roas: number;
  aspas: number;
  importing: boolean;
  import_started_ms: number | null;
  last_success_ms: number | null;
  last_duration_secs: number | null;
  last_error: string | null;
  last_error_ms: number | null;
  next_import_ms: number | null;
  last_change_ms: number | null;
  rtr_listen: string[];
  rtr_serial: number | null;
  rtr_clients: number;
}

export interface Overview {
  /** Null when RPKI isn't configured. */
  rpki: RpkiStatus | null;
  total_objects: number;
  routes: number;
  routes6: number;
  as_sets: number;
  by_class: Record<string, number>;
  sources_total: number;
  sources_enabled: number;
  sources_synchronised: number;
  sources_behind_or_error: number;
  states: Partial<Record<SyncState, number>>;
  nrtm_updates_applied: number;
  whois_qps: number;
  graphql_qps: number;
  whois_connections: number;
  disk_bytes: number;
  rss_bytes: number;
  uptime_seconds: number;
  cache_hit_ratio: number;
  version: string;
  admin_requires_token: boolean;
  admin_enabled: boolean;
  sources: SourceSummary[];
}

export interface Sample {
  ts_ms: number;
  whois_qps: number;
  graphql_qps: number;
  nrtm_ops_per_sec: number;
  import_objects_per_sec: number;
  commit_avg_ms: number;
  whois_avg_ms: number;
  rss_bytes: number;
  disk_bytes: number;
}

export interface Timeseries {
  interval_seconds: number;
  samples: Sample[];
}

export interface ImportStats {
  bytes: number;
  parsed: number;
  imported: number;
  skipped: number;
  errors: number;
  duplicates: number;
  unknown_classes: Record<string, number>;
  error_samples: string[];
  elapsed_secs: number;
  objects_per_sec: number;
}

export interface ImportStatus {
  running: boolean;
  bytes: number;
  parsed: number;
  imported: number;
  skipped: number;
  errors: number;
  elapsed_secs: number;
  objects_per_sec: number;
  last: ImportStats | null;
}

export interface SourceStatus {
  name: string;
  enabled: boolean;
  state: SyncState;
  protocol: string;
  upstream: string;
  priority: number;
  required: boolean;
  paused: boolean;
  last_success_ms: number | null;
  next_attempt_ms: number | null;
  local_serial: number | null;
  upstream_serial: number | null;
  lag: number | null;
  objects: number;
  counts: Record<string, number>;
  updates_applied: number;
  updates_per_sec: number;
  serial_gaps: number;
  rejected_ops: number;
  last_error: string | null;
  last_error_ms: number | null;
  consecutive_errors: number;
  has_data: boolean;
  /** The last NRTMv3 sync came from config.nrtm_fallback rather than nrtm_host. */
  via_fallback: boolean | null;
  /** Why, when via_fallback: the hub was unreachable, or its journal didn't reach back far enough. */
  fallback_reason: string | null;
  import: ImportStatus;
  nrtm4_session: string | null;
  /** Present when this node keeps an NRTMv3 journal of the source for other mirrors. */
  fan_in?: { journal: { oldest: number; newest: number } | null; followers: Follower[] };
  config: {
    snapshot_url: string[];
    snapshot_serial_url: string | null;
    nrtm_host: string | null;
    nrtm_port: number;
    nrtm_fallback: string | null;
    keep_journal: boolean;
    nrtm4_notification_url: string | null;
    object_class_filter: string[] | null;
    poll_interval_seconds: number;
    retry_interval_seconds: number;
    max_backoff_seconds: number;
  };
}

/** A client mirroring a source from this node with -g. */
export interface Follower {
  /** Node name a rust-irrd follower sends with -V. Addresses are never exposed. */
  agent: string | null;
  /** The serial it has once it applies the last answer. */
  serial: number;
  last_seen_ms: number;
}

export interface SyncRecord {
  /** Where an NRTMv3 sync went: a hub serving its journal, or the upstream itself. */
  from?: { hub: boolean; host: string } | null;
  ts_ms: number;
  kind: string;
  ok: boolean;
  message: string;
  duration_ms: number;
  ops: number;
  last_event_seq: number | null;
}

export interface EventRow {
  seq: number;
  ts_ms: number;
  source: string;
  serial: number;
  op: string;
  class: string | null;
  pk: string | null;
  origin_asn: number | null;
  latency_us: number;
  status: EventStatus;
  error: string | null;
  has_prev: boolean;
}

export interface EventPage {
  events: EventRow[];
  next_before_seq: number | null;
  scan_limit_reached: boolean;
}

export interface ChangedAttribute {
  attribute: string;
  removed: string[];
  added: string[];
}

export interface EventDetail {
  event: Omit<EventRow, "has_prev"> & { text: string | null; prev_text: string | null };
  correlated: EventRow | null;
  before: string | null;
  after: string | null;
  kind: "modify" | "add" | "delete" | "none";
  changed_attributes: ChangedAttribute[];
}

export interface ObjectView {
  source: string;
  class: string;
  pk: string;
  updated_ms: number;
  text: string;
  /** Route objects in prefix searches only: null with the BGP receiver off. */
  bgp?: SeenInBgp | null;
}

export interface ObjectDetail {
  object: ObjectView;
  attributes: { name: string; value: string; normalised: string }[];
}

/** Every answer carries `node`, the node that answered (its BGP column is that node's view). */
export type SearchResult = { node: string | null } & (
  | {
      kind: "asn";
      query: string;
      asn: number;
      objects: ObjectView[];
      objects_total: number;
      prefixes_v4: string[];
      prefixes_v6: string[];
      prefixes_v4_total: number;
      prefixes_v6_total: number;
    }
  | {
      kind: "prefix";
      query: string;
      prefix: string;
      exact: ObjectView[];
      exact_total: number;
      less_specific: ObjectView[];
      less_specific_total: number;
      more_specific: ObjectView[];
      more_specific_total: number;
    }
  | {
      kind: "set";
      query: string;
      name: string;
      sources_with_set: string[];
      direct_members: string[];
      objects: ObjectView[];
      objects_total: number;
    }
  | { kind: "objects"; query: string; objects: ObjectView[]; objects_total: number }
);

export interface MembersResult {
  name: string;
  total: number;
  members?: string[];
  prefixes?: string[];
}

/** A ROA as the validator outputs it (one prefix, origin and max length). */
export interface RpkiRoa {
  prefix: string;
  asn: number;
  max_length: number;
  ta: string | null;
  /** Unix seconds; null when the export has none. */
  expires: number | null;
}

export interface RpkiRouterKey {
  ski: string;
  pubkey: string;
  ta: string | null;
  expires: number | null;
}

export interface RpkiIrrRoute {
  source: string;
  pk: string;
  origin?: number | null;
  prefix?: string;
  /** A RovState name; null when the route key could not be parsed. */
  state: string | null;
}

export interface BgpSession {
  name: string;
  /** idle, connect, open_sent, open_confirm or established; a session not established has no routes. */
  state: string;
  prefixes: number;
}

/** Present on an invalid route only: every covering ROA (cut at 10), since none of them validates it, and their total. */
export interface RpkiConflicts {
  conflicts?: RpkiRoa[];
  conflicts_total?: number;
}

/** One route, merged across the sessions that carry the same prefix and path. */
export interface BgpRoute extends RpkiConflicts {
  prefix: string;
  /** Null when the path ends in an AS_SET. */
  origin: number | null;
  /** As BGP sent it: an AS_SET is an array. */
  path: PathElem[];
  /** The sessions carrying this prefix with this path, by name. */
  sessions: string[];
  /** A RovState name, or "unknown" without RPKI data. */
  state: string;
  /** Empty without RPKI data. */
  hops: PathHop[];
  /** Prefix lookups only. */
  relation?: "exact" | "covering" | "more_specific";
}

/** What the BGP sessions carry for a route object's prefix: `seen` when its own origin announces it. */
export interface SeenInBgp {
  seen: boolean;
  origins: { asn: number | null; state: string }[];
}

/** The filters the answer applied: they cut the lists and their totals, never `summary`. */
export interface RpkiFilter {
  family: 4 | 6 | null;
  /** valid, invalid or not_found. */
  state: string | null;
}

/** One row of an AS's prefix table: a prefix it originates in BGP, or the prefix of one of its ROAs. */
export interface RpkiAsPrefix extends RpkiConflicts {
  prefix: string;
  /** Null with the BGP view off, or when a cut scan (`summary.truncated`) did not reach it: unknown, not "no". For a
   *  ROA-only row (no session), true when a route of this AS falls within the ROA. */
  announced: boolean | null;
  /** The sessions carrying exactly this prefix from this AS. */
  sessions: string[];
  /** This AS's ROAs covering the prefix. */
  roas: RpkiRoa[];
  /** As announced by this AS; for a row it does not announce, what it would be. */
  state: string;
}

/** Over the whole set, whatever the filters. Null fields: that part (RPKI, BGP, or both) is not loaded. */
export interface RpkiAsSummary {
  announced: { prefixes: number; valid: number; invalid: number; not_found: number; unknown: number } | null;
  roas: number | null;
  /** Null also when the scan was cut: a ROA it did not see used may still be. */
  roas_not_announced: number | null;
  announced_without_roa: number | null;
  aspa: { providers: number } | null;
  customers: number | null;
  router_keys: number | null;
  irr_invalid: number;
  /** The BGP scan stopped early (the deadline or the scan bound): the tallies are lower bounds, and a prefix it did
   *  not reach is neither announced nor not announced. */
  truncated: boolean;
}

export interface RpkiAsnLookup {
  kind: "asn";
  /** False before the validator's first run since restart: ASPAs and router keys unknown, not absent. Null without RPKI data. */
  aspa_loaded: boolean | null;
  query: string;
  asn: number;
  node: string | null;
  filter: RpkiFilter;
  summary: RpkiAsSummary;
  prefixes: RpkiAsPrefix[];
  prefixes_total: number;
  rpki: {
    aspa: { providers: number[]; expires: number | null } | null;
    customers: number[];
    customers_total: number;
    router_keys: RpkiRouterKey[];
  } | null;
  /** `routes_truncated`: the scan stopped early, so the totals and the summary's tallies are lower bounds. */
  bgp: { sessions: BgpSession[]; routes: BgpRoute[]; routes_total: number; routes_truncated: boolean } | null;
  irr_invalid: RpkiIrrRoute[];
  irr_invalid_total: number;
  irr_truncated: boolean;
}

/** The decisive line of a prefix lookup: one per origin of the most specific route carrying the prefix. */
export interface RpkiRouteLine extends RpkiConflicts {
  prefix: string;
  origin: number | null;
  state: string;
  /** The ROA that makes it valid; null otherwise. */
  roa: RpkiRoa | null;
}

export interface RpkiPrefixLookup {
  kind: "prefix";
  /** False before the validator's first run since restart: ASPAs and router keys unknown, not absent. Null without RPKI data. */
  aspa_loaded: boolean | null;
  query: string;
  prefix: string;
  /** The query had no length: "1.1.1.1 (as /32)". */
  input_was_address: boolean;
  node: string | null;
  filter: RpkiFilter;
  summary: {
    /** Null with the BGP view off; empty when no route (other than a default route) carries the prefix. */
    routes: RpkiRouteLine[] | null;
    /** A default route covers the prefix, whatever the filters cut from `bgp.routes`. Null with the BGP view off. */
    default_route: boolean | null;
    more_specific_routes: number | null;
    roas_covering: number | null;
    more_specific_roas: number | null;
    irr_routes: number;
  };
  rpki: { covering: RpkiRoa[]; more_specific: RpkiRoa[]; more_specific_total: number; more_specific_truncated: boolean } | null;
  /** `more_specific_truncated`: a state-filtered scan stopped early, so its total is a lower bound. */
  bgp: {
    sessions: BgpSession[];
    routes: BgpRoute[];
    routes_total: number;
    more_specific: BgpRoute[];
    more_specific_total: number;
    more_specific_truncated: boolean;
  } | null;
  irr: RpkiIrrRoute[];
  irr_total: number;
  /** The IRR scan was cut at the query limits: the totals count only what was found before. */
  irr_truncated: boolean;
}

/** The BGP parts are null when the node's BGP receiver is off, the RPKI parts when no RPKI data is loaded. */
export type RpkiLookup = RpkiPrefixLookup | RpkiAsnLookup;

export interface RpkiRepoOutcome {
  uri: string;
  method: string;
  outcome: string;
  reason: string | null;
}

export interface RpkiRunSummary {
  finished_ms: number;
  elapsed_secs: number;
  /** [TAL, ROAs, ASPAs, router keys] */
  tas: [string, number, number, number][];
  repos_by_outcome: Record<string, number>;
  repos_not_synced: RpkiRepoOutcome[];
  repos_not_synced_total: number;
  rejected: Record<string, Record<string, number>>;
}

export interface RpkiSummary {
  node: string | null;
  validator: boolean;
  summary: RpkiRunSummary | null;
  counts: { vrps: number; aspas: number; router_keys: number };
  bgp: { sessions: BgpSession[] } | null;
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    /** The daemon itself could not be reached, as opposed to it answering with an error. */
    readonly unreachable = false,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, init);
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError("The daemon did not respond.", 0, true);
  }
  const text = await res.text();
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    /* Reported below: the daemon always answers its API in JSON. */
  }
  if (!res.ok) {
    const message = (body as { error?: string } | null)?.error;
    // No JSON error body means an intermediary answered, such as a reverse proxy with its upstream down.
    if (!message) throw new ApiError(`The daemon did not respond (HTTP ${res.status}).`, res.status, true);
    throw new ApiError(message, res.status);
  }
  if (body === null) throw new ApiError("The daemon sent a response that could not be read.", res.status, true);
  return body as T;
}

function qs(params: Record<string, string | number | boolean | undefined | null>) {
  const s = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") s.set(k, String(v));
  const t = s.toString();
  return t ? `?${t}` : "";
}

const seg = encodeURIComponent;

export interface Branding {
  name: string | null;
  node: string | null;
  powered_by_url: string | null;
  powered_by_name: string | null;
  powered_by_label: string | null;
  about: string | null;
  logo: string | null;
  logo_dark: string | null;
}

export interface PrefixListInfo {
  enabled: boolean;
  vendors: string[];
  sources: string[];
  allow_source_override: boolean;
  cache_seconds: number;
}

export const api = {
  branding: () => request<Branding>("/api/branding"),
  prefixListInfo: () => request<PrefixListInfo>("/api/prefix-lists"),
  overview: () => request<Overview>("/api/overview"),
  timeseries: () => request<Timeseries>("/api/timeseries"),
  sources: () => request<SourceStatus[]>("/api/sources"),
  source: (name: string) => request<SourceStatus>(`/api/sources/${seg(name)}`),
  sourceHistory: (name: string) => request<SyncRecord[]>(`/api/sources/${seg(name)}/history`),
  events: (params: Record<string, string | number | undefined>, signal?: AbortSignal) => request<EventPage>(`/api/events${qs(params)}`, { signal }),
  event: (seq: number) => request<EventDetail>(`/api/events/${seq}`),
  search: (q: string, sources: string | undefined, limit: number) => request<SearchResult>(`/api/search${qs({ q, sources, limit })}`),
  rpkiLookup: (q: string, limit?: number, family?: string, state?: string) => request<RpkiLookup>(`/api/rpki/lookup${qs({ q, limit, family, state })}`),
  rpkiSummary: (limit?: number) => request<RpkiSummary>(`/api/rpki/summary${qs({ limit })}`),
  object: (source: string, cls: string, pk: string) => request<ObjectDetail>(`/api/object/${seg(source)}/${seg(cls)}/${seg(pk)}`),
  members: (name: string, params: { recursive?: boolean; prefixes?: boolean; ip_version?: number; sources?: string }) =>
    request<MembersResult>(`/api/set/${seg(name)}/members${qs(params)}`),
  reverse: (attr: string, value: string, limit = 200) => request<{ objects: ObjectView[]; objects_total: number }>(`/api/reverse${qs({ attr, value, limit })}`),
  action: (name: string, action: SourceAction, token: string | null) =>
    request<{ ok: boolean }>(`/api/sources/${seg(name)}/${action}`, {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    }),
};

export type SourceAction = "sync" | "reload" | "pause" | "resume" | "enable" | "disable";

const TOKEN_KEY = "irrd.adminToken";
const tokenListeners = new Set<() => void>();
export const adminToken = {
  get: () => load(TOKEN_KEY),
  set: (t: string | null) => {
    save(TOKEN_KEY, t);
    tokenListeners.forEach((f) => f());
  },
  subscribe: (f: () => void) => {
    tokenListeners.add(f);
    return () => void tokenListeners.delete(f);
  },
};

export function isUnreachable(e: unknown) {
  return e instanceof ApiError && e.unreachable;
}
