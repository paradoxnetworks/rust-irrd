import type { BgpSession, RpkiAsPrefix, RpkiLookup, RpkiRoa } from "./api";
import { num } from "./format";

export type RovTone = "good" | "bad" | "muted";

/** The validation state the API names, as text and a tone. An unknown name is shown as it came, not hidden. */
export function rovLabel(state: string): { text: string; tone: RovTone } {
  switch (state) {
    case "valid":
      return { text: "valid", tone: "good" };
    case "invalid_asn":
      return { text: "invalid (ASN)", tone: "bad" };
    case "invalid_length":
      return { text: "invalid (length)", tone: "bad" };
    case "not_found":
      return { text: "not found", tone: "muted" };
    default:
      return { text: state, tone: "muted" };
  }
}

/** What the ASPAs say about one AS path hop, in both directions (null: that AS has no ASPA). */
export interface HopMark {
  a_lists_b: boolean | null;
  b_lists_a: boolean | null;
}

/** A hop's mark, read left to right: `up`, the right AS is the left one's provider (the left AS's ASPA lists it);
 *  `down`, the left AS is the right one's provider; `both`, each lists the other; `not_listed`, an ASPA there lists
 *  neither; `none`, neither AS has an ASPA. Neutral: a hop is information, not an error. */
export type HopKind = "up" | "down" | "both" | "not_listed" | "none";

export function hopKind(m: HopMark): HopKind {
  if (m.a_lists_b && m.b_lists_a) return "both";
  if (m.a_lists_b) return "up";
  if (m.b_lists_a) return "down";
  if (m.a_lists_b === null && m.b_lists_a === null) return "none";
  return "not_listed";
}

/** The tooltip of a hop: what each AS's ASPA says about the other, the left AS (nearer the collector) first. */
export function hopTitle(m: HopMark, a: number, b: number): string {
  if (m.a_lists_b === null && m.b_lists_a === null) return `Neither AS${a} nor AS${b} has an ASPA.`;
  const says = (lists: boolean | null, x: number, y: number) =>
    lists === null ? `AS${x} has no ASPA.` : lists ? `AS${x}'s ASPA lists AS${y} as a provider.` : `AS${x}'s ASPA does not list AS${y}.`;
  return `${says(m.a_lists_b, a, b)} ${says(m.b_lists_a, b, a)}`;
}

/** One hop's ASPA marks, as the API sends them: `from` is the AS nearer the collector, `to` the one nearer the origin. */
export interface PathHop extends HopMark {
  from: number;
  to: number;
}

/** An AS path element: an AS of an AS_SEQUENCE, or an AS_SET as an array. */
export type PathElem = number | number[];

export type PathItem =
  | { kind: "as"; asn: number; text: string; repeat: number }
  | { kind: "set"; ases: number[]; text: string }
  | { kind: "hop"; mark: HopKind; title: string };

/** A path as shown: prepends collapsed into one AS with a repeat count, a set as `{a b}`, and between two ASes
 *  the mark of their hop. No hop goes into or out of a set, and a hop the API did not mark (no RPKI data) has none. */
export function pathHops(path: PathElem[], hops: PathHop[]): PathItem[] {
  const out: PathItem[] = [];
  for (const e of path) {
    const last = out[out.length - 1];
    if (Array.isArray(e)) {
      out.push({ kind: "set", ases: e, text: `{${e.join(" ")}}` });
      continue;
    }
    if (last?.kind === "as" && last.asn === e) {
      last.repeat++;
      continue;
    }
    if (last?.kind === "as") {
      const h = hops.find((x) => x.from === last.asn && x.to === e);
      if (h) out.push({ kind: "hop", mark: hopKind(h), title: hopTitle(h, last.asn, e) });
    }
    out.push({ kind: "as", asn: e, text: String(e), repeat: 1 });
  }
  return out;
}

/** An AS number in any of the forms the API reads (`as 52025`, `52025`) becomes `AS52025`; anything else is only trimmed. */
export function normaliseQuery(s: string): string {
  const t = s.trim();
  const m = /^(?:as\s*)?(\d+)$/i.exec(t);
  return m ? `AS${m[1]}` : t;
}

/** What the RPKI summary says about whether there is anything to show: the validator has not finished its first run,
 *  there is no data (not configured, or an export not loaded yet), or the page can show the data it has. */
/** ASPAs and router keys before the validator's first run since restart: unknown, never "none". */
export const ASPA_NOT_LOADED = "not loaded yet (the validator has not finished its first run since restart)";

export function rpkiState(s: { validator: boolean; summary: unknown | null; counts: { vrps: number; aspas: number; router_keys: number } }): "first_run" | "no_data" | "ready" {
  if (s.validator && s.summary == null) return "first_run";
  if (!s.validator && s.counts.vrps + s.counts.aspas + s.counts.router_keys === 0) return "no_data";
  return "ready";
}

const plural = (n: number, one: string, many = `${one}s`) => (n === 1 ? one : many);

export const isInvalid = (state: string | null | undefined) => state === "invalid_asn" || state === "invalid_length";

/** A ROA in one phrase: `192.0.2.0/24 max /24 (ripe)`. */
export const roaText = (r: RpkiRoa) => `${r.prefix} max /${r.max_length}${r.ta ? ` (${r.ta})` : ""}`;

const asText = (asn: number | null) => (asn == null ? "an AS_SET" : `AS${asn}`);

/** Why an invalid route is invalid, from its conflicting ROAs: for a length error the ROA of its own origin, else
 *  the first; the others are counted, never dropped. */
export function invalidReason(prefix: string, origin: number | null, state: string, conflicts: RpkiRoa[] | undefined, total: number | undefined, countOthers = true): string {
  const list = conflicts ?? [];
  const own = list.find((x) => x.asn === origin);
  const pick = state === "invalid_length" && own ? own : list[0];
  if (!pick) return state === "invalid_length" ? "longer than its ROA allows" : "no covering ROA names its origin";
  const len = prefix.split("/")[1];
  const why =
    pick.asn === 0
      ? `ROA ${roaText(pick)} is an AS0 ROA: no origin may announce it`
      : pick.asn === origin
        ? `ROA ${roaText(pick)} authorises ${asText(origin)} only up to /${pick.max_length}, not /${len}`
        : `ROA ${roaText(pick)} authorises AS${pick.asn}, not ${asText(origin)}`;
  const others = (total ?? list.length) - 1;
  return others > 0 && countOthers ? `${why} (and ${num(others)} other ${plural(others, "ROA")})` : why;
}

/** A piece of the verdict: text, or a figure that jumps to the section with that id. */
export type VerdictPart = string | { text: string; to: string };
export interface VerdictLine {
  tone: "good" | "bad" | "muted";
  parts: VerdictPart[];
}

const fig = (text: string, to: string, link = true): VerdictPart => (link ? { text, to } : text);

/** The query as it was looked up: an address says which prefix it stands for. */
export function queryLabel(r: { query: string; prefix: string; input_was_address: boolean }): string {
  return r.input_was_address ? `${r.query} (as /${r.prefix.split("/")[1]})` : r.prefix;
}

/** The verdict at the top of a lookup, in plain sentences built from `summary`: the first line is the answer,
 *  the next the figures behind it. Lower bounds (a cut scan) say "at least". */
export function verdict(r: RpkiLookup): VerdictLine[] {
  return r.kind === "asn" ? asVerdict(r) : prefixVerdict(r);
}

export function verdictText(r: RpkiLookup): string[] {
  return verdict(r).map((l) => l.parts.map((p) => (typeof p === "string" ? p : p.text)).join(""));
}

const IRR_UNCHECKED = "IRR route objects: not fully checked (the search stopped at the query limits).";

/** Why BGP can't answer: the view is off, or no collector is up (an empty RIB proves nothing). Null: it can. */
export function bgpBlind(bgp: { sessions: BgpSession[] } | null): string | null {
  if (!bgp) return "the BGP view is off";
  if (!bgp.sessions.some((s) => s.state === "established")) return "no route collector is up";
  return null;
}

function asVerdict(r: Extract<RpkiLookup, { kind: "asn" }>): VerdictLine[] {
  const s = r.summary;
  const blind = bgpBlind(r.bgp);
  // With no collector up the tallies are all zero, which is not an answer.
  const a = blind ? null : s.announced;
  const cut = s.truncated || !!r.bgp?.routes_truncated;
  const al = cut ? "at least " : "";
  const announcedPart = (): VerdictPart[] => {
    if (!a) return [r.bgp ? `Announced: can't be checked (${blind}).` : "Announced: unknown (BGP view off)."];
    if (a.prefixes === 0) return [cut ? "Announced: not counted (the scan stopped early)." : "Announces no prefix in BGP."];
    const head: VerdictPart[] = [`Announces ${al}`, fig(`${num(a.prefixes)} ${plural(a.prefixes, "prefix", "prefixes")}`, "prefixes"), cut ? " (the scan stopped early)" : ""];
    if (!r.rpki) return [...head, ", not validated."];
    return [
      ...head,
      `: ${al}${num(a.valid)} valid · ${al}`,
      fig(`${num(a.invalid)} invalid`, "problems", a.invalid > 0),
      ` · ${al}${num(a.not_found)} not found`,
      a.unknown ? ` · ${al}${num(a.unknown)} unknown` : "",
      ".",
    ];
  };
  if (!r.rpki) return [{ tone: "muted", parts: ["No RPKI data on this node: nothing could be validated."] }, { tone: "muted", parts: announcedPart() }];

  // `irr_truncated` on an AS means the IRR search never finished: zero failures then says nothing.
  const irrChecked = !r.irr_truncated;
  const irrFails: VerdictPart[] =
    s.irr_invalid > 0 ? [fig(`${num(s.irr_invalid)} IRR ${plural(s.irr_invalid, "route")}`, "problems"), ` ${plural(s.irr_invalid, "fails", "fail")} RPKI.`] : [];
  const irrPart: VerdictPart[] = !irrChecked ? [IRR_UNCHECKED] : s.irr_invalid > 0 ? irrFails : ["No IRR route fails RPKI."];
  // A cut scan found no invalid prefix among those it reached: it says nothing of the rest.
  const cutClean = a && cut && a.invalid === 0 ? (a.prefixes === 0 ? "No announced prefix was checked: the scan stopped early." : `No invalid prefix among the ${num(a.prefixes)} scanned (the scan stopped early).`) : null;
  const head: VerdictLine = { tone: "muted", parts: [] };
  if (a && a.invalid > 0) {
    head.tone = "bad";
    head.parts.push(fig(`${cut ? "At least " : ""}${num(a.invalid)} announced ${plural(a.invalid, "prefix", "prefixes")}`, "problems"), ` ${plural(a.invalid, "is", "are")} RPKI-invalid.`);
    if (s.irr_invalid > 0 || !irrChecked) head.parts.push(" ", ...irrPart);
  } else if (s.irr_invalid > 0) {
    head.tone = "bad";
    head.parts.push(...irrFails);
    if (a) head.parts.push(" ", cutClean ?? "No announced prefix is invalid.");
  } else if (!a) {
    const bgpPart = `Announcements can't be checked: ${blind}.`;
    head.parts.push(...(irrChecked ? [...irrPart, " ", bgpPart] : [bgpPart, " ", ...irrPart]));
  } else if (cutClean) {
    head.parts.push(cutClean, " ", ...irrPart);
  } else if (!irrChecked) {
    head.parts.push(a.prefixes === 0 ? "This AS announces no prefix in BGP. " : "No announced prefix is invalid. ", IRR_UNCHECKED);
  } else if (a.prefixes === 0) {
    head.parts.push("Nothing is invalid: this AS announces no prefix in BGP, and no IRR route of it fails RPKI.");
  } else if (a.not_found > 0) {
    head.parts.push(`Nothing is invalid. ${cut ? "At least " : ""}${num(a.not_found)} announced ${plural(a.not_found, "prefix has", "prefixes have")} no ROA.`);
  } else {
    head.tone = "good";
    head.parts.push(`Nothing is invalid: every announced prefix${cut ? " scanned" : ""} is valid.`);
  }

  const d: VerdictPart[] = [...announcedPart()];
  if (s.roas != null) {
    if (s.roas === 0) d.push(" No ROA.");
    else {
      d.push(" ", fig(`${num(s.roas)} ${plural(s.roas, "ROA")}`, "prefixes"));
      const rna = blind || cut ? null : s.roas_not_announced;
      if (rna == null) d.push(".");
      else if (rna === 0) d.push(s.roas === 1 ? ", announced." : ", all announced.");
      else d.push(` (${num(rna)} not announced).`);
    }
  }
  if (r.aspa_loaded === false) d.push(` ASPA: ${ASPA_NOT_LOADED}.`);
  else if (s.aspa == null) d.push(" No ASPA.");
  else if (s.aspa.providers === 0) d.push(" ASPA: ", fig("no provider (AS0)", "aspa"), ".");
  else d.push(" ASPA: ", fig(`${num(s.aspa.providers)} ${plural(s.aspa.providers, "provider")}`, "aspa"), ".");
  if (s.customers) d.push(" ", fig(`${num(s.customers)} ${plural(s.customers, "AS", "ASes")}`, "aspa-customers"), ` ${plural(s.customers, "lists", "list")} AS${r.asn} as a provider.`);
  if (s.router_keys) d.push(" ", fig(`${num(s.router_keys)} router ${plural(s.router_keys, "key")}`, "router-keys"), ".");
  if (s.irr_invalid > 0) d.push(" ", ...irrFails);
  return [head, { tone: "muted", parts: d }];
}

function prefixVerdict(r: Extract<RpkiLookup, { kind: "prefix" }>): VerdictLine[] {
  const s = r.summary;
  const label = r.input_was_address ? r.query : r.prefix;
  const lines: VerdictLine[] = [];
  const blind = r.bgp ? bgpBlind(r.bgp) : null;
  if (s.routes == null) lines.push({ tone: "muted", parts: [`${label} in BGP: unknown (BGP view off).`] });
  else if (blind) lines.push({ tone: "muted", parts: [`${label} in BGP: can't be checked: ${blind}.`] });
  else if (s.routes.length === 0) {
    // From the summary: the filters may have cut the default route from `bgp.routes`.
    lines.push({ tone: "muted", parts: [`No route in BGP carries ${label}.${s.default_route ? " Only a default route covers it." : ""}`] });
  } else
    // One line per origin, the invalid ones first: a valid origin never leads while another is invalid.
    for (const l of [...s.routes].sort((x, y) => Number(isInvalid(y.state)) - Number(isInvalid(x.state)))) {
      const why =
        l.state === "valid"
          ? l.roa ? `valid by ROA ${roaText(l.roa)}` : "valid"
          : isInvalid(l.state)
            ? `invalid: ${invalidReason(l.prefix, l.origin, l.state, l.conflicts, l.conflicts_total)}`
            : l.state === "not_found"
              ? "not found: no ROA covers it"
              : l.state === "unknown"
                ? "not checked (no RPKI data)"
                : l.state;
      lines.push({ tone: l.state === "valid" ? "good" : isInvalid(l.state) ? "bad" : "muted", parts: [`${l.prefix} from ${asText(l.origin)}: `, fig(why, isInvalid(l.state) ? "problems" : "routes"), "."] });
    }
  const n = (v: number | null, one: string, many: string, to: string): VerdictPart[] => (v == null ? [] : [fig(`${num(v)} ${plural(v, one, many)}`, to, v > 0)]);
  const counts = [
    s.roas_covering == null ? ["no RPKI data"] : n(s.roas_covering, "covering ROA", "covering ROAs", "roas"),
    n(s.more_specific_roas, "more-specific ROA", "more-specific ROAs", "roas"),
    blind ? [] : n(s.more_specific_routes, "more-specific route", "more-specific routes", "more-specific"),
    n(s.irr_routes, "IRR route object", "IRR route objects", "irr").map((x) => (r.irr_truncated ? (typeof x === "string" ? `at least ${x}` : { ...x, text: `at least ${x.text}` }) : x)),
  ].filter((x) => x.length);
  const d: VerdictPart[] = [];
  counts.forEach((c, i) => d.push(...(i ? [" · "] : []), ...c));
  d.push(".");
  lines.push({ tone: "muted", parts: d });
  return lines;
}

/** Whether a row of an AS's prefix table is announced, as far as this node can tell: `unknown` (never "no") when BGP
 *  can't answer or a cut scan did not reach the row; `carried` at exactly this prefix; `in_use` by routes inside it. */
export type AnnouncedStatus = { kind: "carried" | "in_use" | "no" } | { kind: "unknown"; why: string };

export function announcedStatus(p: Pick<RpkiAsPrefix, "announced" | "sessions">, bgp: { sessions: BgpSession[] } | null): AnnouncedStatus {
  const blind = bgpBlind(bgp);
  if (blind) return { kind: "unknown", why: blind };
  if (p.announced == null) return { kind: "unknown", why: "the scan stopped early" };
  if (!p.announced) return { kind: "no" };
  return { kind: p.sessions.length ? "carried" : "in_use" };
}

/** The toast after copying `unique` prefixes from the first `rows` rows of `total`; `atLeast`: the total is a lower bound. */
export function copiedText(unique: number, rows: number, total: number, atLeast: boolean): string {
  if (total > rows) return `Copied ${num(unique)} prefixes: the first ${num(rows)} rows of ${atLeast ? "at least " : ""}${num(total)}`;
  const copied = `Copied ${num(unique)} ${plural(unique, "prefix", "prefixes")}`;
  return atLeast ? `${copied} (the scan stopped early: there may be more)` : copied;
}

/** The AS Problems footer: invalid prefixes the filters or the page left out; `cut`: a lower bound. */
export function moreInvalidText(n: number, cut: boolean): string {
  return `${cut ? "At least " : ""}${num(n)} more invalid ${plural(n, "prefix is", "prefixes are")} outside this view.`;
}

/** A list shown folded: the first `n`, and how many more an "all" control would show. */
export function foldList<T>(items: T[], n: number, open = false): { shown: T[]; hidden: number } {
  if (open || items.length <= n) return { shown: items, hidden: 0 };
  return { shown: items.slice(0, n), hidden: items.length - n };
}

export const documentTitle = (q: string, brand: string) => (q ? `${q} · RPKI · ${brand}` : `RPKI · ${brand}`);

/** The BGP sessions of a lookup in words: those up together, each one down by name with its state. */
export function collectorsLine(sessions: BgpSession[]): string {
  if (!sessions.length) return "no route collector has connected yet";
  const up = sessions.filter((s) => s.state === "established").map((s) => s.name);
  const down = sessions.filter((s) => s.state !== "established").map((s) => `${s.name}: down (${s.state})`);
  const parts = [...(up.length ? [`${up.join(", ")}: up`] : []), ...down];
  return `route ${plural(up.length || sessions.length, "collector")} ${parts.join("; ")}`;
}
