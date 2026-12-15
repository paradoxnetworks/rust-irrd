import { useEffect, useState, type FormEvent, type MouseEvent, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { AlertTriangle, ArrowDownRight, ArrowUpDown, ArrowUpRight, CheckCircle2, ChevronRight, Copy, Dot, Info, Minus, Search, X, type LucideIcon } from "lucide-react";
import { toast } from "sonner";
import { recentSearches, rememberSearch } from "@/components/command-palette";
import { Empty, ErrorState, Fields, Panel, RovBadge } from "@/components/common";
import { DataTable } from "@/components/data-table";
import { objectPath } from "@/components/object-list";
import { Page } from "@/components/shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import {
  api,
  type BgpRoute,
  type BgpSession,
  type RpkiAsnLookup,
  type RpkiAsPrefix,
  type RpkiIrrRoute,
  type RpkiLookup,
  type RpkiPrefixLookup,
  type RpkiRoa,
  type RpkiRouterKey,
  type RpkiSummary,
} from "@/lib/api";
import { ago, duration, num } from "@/lib/format";
import { useBranding } from "@/lib/hooks";
import {
  announcedStatus,
  bgpBlind,
  collectorsLine,
  copiedText,
  documentTitle,
  foldList,
  invalidReason,
  isInvalid,
  moreInvalidText,
  normaliseQuery,
  pathHops,
  queryLabel,
  roaText,
  rpkiState,
  verdict,
  ASPA_NOT_LOADED,
  type AnnouncedStatus,
  type HopKind,
  type PathElem,
  type PathHop,
  type VerdictLine,
} from "@/lib/rpki";
import { cn } from "@/lib/utils";

const EXAMPLES = ["AS15169", "8.8.8.0/24", "2001:4860::/32"];
const LIMIT = 200;
/** Link lists longer than this show their first FOLD and a "show all" control. */
const FOLD = 12;
const GUIDE = "/guide#rpki-explorer";

const rpkiHref = (q: string) => `/rpki?q=${encodeURIComponent(q)}`;
const linkCls = "underline-offset-2 hover:underline";
const Count = ({ n, cut }: { n: number; cut?: boolean }) => (
  <span className="tnum font-normal text-muted-foreground">{cut ? `at least ${num(n)}` : num(n)}</span>
);
const expiry = (secs: number | null) =>
  secs == null ? <span className="text-muted-foreground">–</span> : <span title={new Date(secs * 1000).toISOString()}>{new Date(secs * 1000).toISOString().slice(0, 10)}</span>;
const PrefixLink = ({ p }: { p: string }) => <Link className={cn("font-mono text-xs whitespace-nowrap", linkCls)} to={rpkiHref(p)}>{p}</Link>;
const AsLink = ({ asn }: { asn: number | null }) =>
  asn == null ? <span className="text-xs text-muted-foreground" title="The path ends in an AS_SET: no single origin">AS_SET</span> : <Link className={cn("font-mono text-xs", linkCls)} to={rpkiHref(`AS${asn}`)}>AS{asn}</Link>;
const Note = ({ children }: { children: ReactNode }) => <p className="border-t px-3 py-1.5 text-xs text-muted-foreground">{children}</p>;

/** Scrolls the page's own scroller to a section, without putting a fragment in the URL. */
function jump(e: MouseEvent, id: string) {
  const el = document.getElementById(id);
  if (!el) return;
  e.preventDefault();
  el.scrollIntoView({ behavior: "smooth", block: "start" });
}

type Family = "" | "4" | "6";
type StateFilter = "" | "invalid" | "not_found" | "valid";

export default function Rpki() {
  const [params, setParams] = useSearchParams();
  const q = params.get("q")?.trim() ?? "";
  const family = (["4", "6"].includes(params.get("family") ?? "") ? params.get("family") : "") as Family;
  const state = (["invalid", "not_found", "valid"].includes(params.get("state") ?? "") ? params.get("state") : "") as StateFilter;
  const [text, setText] = useState(q);
  useEffect(() => setText(q), [q]);
  const brand = useBranding().name;
  useEffect(() => {
    document.title = documentTitle(q, brand);
  }, [q, brand]);

  const lookup = useQuery({
    queryKey: ["rpki-lookup", q, family, state],
    queryFn: () => api.rpkiLookup(q, LIMIT, family, state),
    enabled: !!q,
    staleTime: 30_000,
    // A filter change keeps the last answer on screen until the new one arrives; a new query does not.
    placeholderData: (prev, prevQuery) => (prevQuery?.queryKey[1] === q ? keepPreviousData(prev) : undefined),
  });
  useEffect(() => {
    if (q && lookup.isSuccess) rememberSearch(q);
  }, [q, lookup.isSuccess]);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const t = normaliseQuery(text);
    // A new query starts unfiltered: a filter chosen for one network says nothing about the next.
    setParams(t ? { q: t } : {});
  };
  const setFilter = (patch: Partial<Record<"family" | "state", string>>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    setParams(next, { replace: true });
  };

  return (
    <Page className="space-y-3 p-3">
      <h1 className="wide text-lg font-semibold">RPKI</h1>
      <form onSubmit={submit} role="search" className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-0 flex-1 basis-64">
          <Input data-page-search aria-label="Look up in RPKI" className="pr-7 font-mono" value={text} onChange={(e) => setText(e.target.value)} placeholder="AS number, prefix or address" />
          {text && (
            <button type="button" aria-label="Clear search" onClick={() => setText("")} className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground">
              <X className="size-3.5" />
            </button>
          )}
        </div>
        <Button type="submit"><Search /> Look up</Button>
      </form>

      {!q && <Overview />}
      {q && lookup.isPending && <div className="space-y-3" aria-label="Looking up"><Skeleton className="h-20" /><Skeleton className="h-48" /></div>}
      {q && lookup.isError && <Panel><ErrorState error={lookup.error} retry={() => lookup.refetch()} /></Panel>}
      {q && lookup.data && (
        <div className={cn("space-y-3 transition-opacity", lookup.isPlaceholderData && "opacity-60")} aria-busy={lookup.isPlaceholderData}>
          <Result r={lookup.data} family={family} state={state} setFilter={setFilter} />
        </div>
      )}
    </Page>
  );
}

/* ---------- Heading, verdict, filters ---------- */

function Heading({ title, r }: { title: string; r: RpkiLookup }) {
  return (
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
      <h2 className="font-mono text-base font-semibold">{title}</h2>
      {r.node && <span className="text-xs text-muted-foreground">Answered by {r.node}</span>}
      <span className="text-xs text-muted-foreground">{r.bgp ? collectorsLine(r.bgp.sessions) : "BGP view off"}</span>
      <Link to={GUIDE} className={cn("ml-auto inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground", linkCls)}>
        <Info className="size-3" aria-hidden /> How to read this page
      </Link>
    </div>
  );
}

const TONE_ICON: Record<VerdictLine["tone"], { icon: LucideIcon; cls: string } | null> = {
  good: { icon: CheckCircle2, cls: "text-good" },
  bad: { icon: AlertTriangle, cls: "text-bad" },
  muted: null,
};

/** The answer first: one sentence per decisive fact, then the figures, each a jump to its section. */
function Verdict({ r }: { r: RpkiLookup }) {
  const lines = verdict(r);
  const details = lines[lines.length - 1];
  const heads = lines.slice(0, -1);
  return (
    <Panel bodyClassName="space-y-1.5 px-3 py-2.5">
      {heads.map((l, i) => {
        const t = TONE_ICON[l.tone];
        return (
          <p key={i} className="flex items-start gap-2 text-sm font-medium">
            {t ? <t.icon className={cn("mt-0.5 size-4 shrink-0", t.cls)} aria-hidden /> : <span className="size-4 shrink-0" aria-hidden />}
            <span className="min-w-0 break-words"><Parts parts={l.parts} /></span>
          </p>
        );
      })}
      <p className="pl-6 text-sm text-muted-foreground"><Parts parts={details.parts} /></p>
    </Panel>
  );
}

function Parts({ parts }: { parts: VerdictLine["parts"] }) {
  return (
    <>
      {parts.map((p, i) =>
        typeof p === "string" ? (
          <span key={i}>{p}</span>
        ) : (
          <a key={i} href={`#${p.to}`} onClick={(e) => jump(e, p.to)} className="tnum text-foreground underline decoration-border underline-offset-2 hover:decoration-current">
            {p.text}
          </a>
        ),
      )}
    </>
  );
}

function Segmented<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: [T, string][]; onChange: (v: T) => void }) {
  return (
    <div role="group" aria-label={label} className="flex items-center gap-1">
      <span className="mr-1 text-xs text-muted-foreground">{label}</span>
      {options.map(([v, t]) => (
        <button key={v || "all"} type="button" aria-pressed={v === value} onClick={() => onChange(v)} className={cn("h-6 rounded-sm px-2 text-xs font-medium hover:bg-accent max-md:h-8", v === value ? "bg-secondary" : "text-muted-foreground")}>
          {t}
        </button>
      ))}
    </div>
  );
}

/** `atLeast`: a cut scan, so `total` is a lower bound. */
function copyPrefixes(list: string[], total: number, atLeast: boolean) {
  const uniq = [...new Set(list)];
  navigator.clipboard.writeText(uniq.join("\n") + "\n").then(
    () => toast.success(copiedText(uniq.length, list.length, total, atLeast)),
    () => toast.error("Copying failed: select and copy by hand"),
  );
}

interface FilterProps {
  family: Family;
  state: StateFilter;
  setFilter: (patch: Partial<Record<"family" | "state", string>>) => void;
}

function FilterBar({ family, state, setFilter, copy }: FilterProps & { copy: { list: string[]; total: number; atLeast: boolean } }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
      <Segmented<Family> label="Family" value={family} onChange={(v) => setFilter({ family: v })} options={[["", "All"], ["4", "IPv4"], ["6", "IPv6"]]} />
      <Segmented<StateFilter> label="State" value={state} onChange={(v) => setFilter({ state: v })} options={[["", "All"], ["invalid", "Invalid"], ["not_found", "Not found"], ["valid", "Valid"]]} />
      {(family || state) && <span className="text-xs text-muted-foreground">Filters cut the tables below, not the verdict.</span>}
      <Button size="sm" variant="outline" className="ml-auto" disabled={!copy.list.length} onClick={() => copyPrefixes(copy.list, copy.total, copy.atLeast)}>
        <Copy /> Copy prefixes
      </Button>
    </div>
  );
}

/* ---------- Shared pieces ---------- */

/** A section with nothing in it: one line, so a long page of empty panels does not bury the ones that matter. */
const EmptyLine = ({ id, title, children }: { id?: string; title: string; children: ReactNode }) => (
  <p id={id} className="scroll-mt-3 rounded-lg border bg-card px-3 py-2 text-sm">
    <span className="font-semibold">{title}</span>: <span className="text-muted-foreground">{children}</span>
  </p>
);

const HOP_ICON: Record<HopKind, LucideIcon> = { up: ArrowUpRight, down: ArrowDownRight, both: ArrowUpDown, not_listed: Minus, none: Dot };
const HOP_LEGEND: [HopKind, string][] = [
  ["up", "next AS is a provider"],
  ["down", "next AS is a customer"],
  ["both", "each lists the other"],
  ["not_listed", "not in the ASPA"],
  ["none", "no ASPA"],
];

/** Neutral on purpose: a hop mark is information, never a verdict. Absence ("no ASPA") is the quietest. */
function HopMark({ kind, title }: { kind: HopKind; title?: string }) {
  const Icon = HOP_ICON[kind];
  return (
    <span role="img" aria-label={title ?? kind} title={title} className={cn("inline-flex shrink-0 text-muted-foreground", kind === "none" && "opacity-50")}>
      <Icon className="size-3.5" aria-hidden />
    </span>
  );
}

/** The ASPA legend, read left to right along a path; it sits in the header of the table that uses it. */
const HopLegend = () => (
  <span className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-xs font-normal text-muted-foreground">
    <Link to={GUIDE} className={linkCls}>ASPA</Link>
    {HOP_LEGEND.map(([k, t]) => (
      <span key={k} className="inline-flex items-center gap-0.5 whitespace-nowrap"><HopMark kind={k} />{t}</span>
    ))}
  </span>
);

/** In place of the legend while ASPAs are not loaded: the paths carry no marks then. */
const AspaNotLoaded = () => <span className="text-xs font-normal text-muted-foreground" title={`ASPA ${ASPA_NOT_LOADED}`}>ASPA marks: not loaded yet</span>;

/** One path on one line, scrolling sideways inside its cell when it is long. */
function PathView({ path, hops }: { path: PathElem[]; hops: PathHop[] }) {
  return (
    <div className="max-w-[min(34rem,55vw)] overflow-x-auto">
      <span className="inline-flex items-center gap-x-1 font-mono text-xs whitespace-nowrap">
        {pathHops(path, hops).map((x, i) =>
          x.kind === "as" ? (
            <span key={i}>
              <Link className={linkCls} to={rpkiHref(`AS${x.asn}`)}>{x.text}</Link>
              {x.repeat > 1 && <span className="text-muted-foreground" title={`Prepended: ${x.repeat} times in the path`}>×{x.repeat}</span>}
            </span>
          ) : x.kind === "set" ? (
            <span key={i} className="text-muted-foreground" title="An AS_SET: no order, so no hop marks">{x.text}</span>
          ) : (
            <HopMark key={i} kind={x.mark} title={x.title} />
          ),
        )}
      </span>
    </div>
  );
}

const Collectors = ({ names }: { names: string[] }) =>
  names.length ? <span className="font-mono text-xs whitespace-nowrap">{names.join(", ")}</span> : <span className="text-muted-foreground">–</span>;

const RoaList = ({ roas }: { roas: RpkiRoa[] }) =>
  roas.length ? (
    <span className="flex flex-col font-mono text-xs whitespace-nowrap">{roas.map((x) => <span key={`${x.prefix}|${x.max_length}|${x.ta}`}>{roaText(x)}</span>)}</span>
  ) : (
    <span className="text-muted-foreground">–</span>
  );

function downNote(sessions: BgpSession[]) {
  const down = sessions.filter((s) => s.state !== "established").map((s) => s.name);
  if (!down.length) return null;
  return <Note>{down.join(", ")} {down.length > 1 ? "are" : "is"} down: {down.length > 1 ? "their" : "its"} routes are not shown.</Note>;
}

function shownNote(shown: number, total: number, cut?: boolean) {
  if (!cut && total <= shown) return null;
  return (
    <Note>
      Showing {num(shown)} of {cut ? "at least " : ""}{num(total)}.{cut ? " The search stopped at the query limits, so this is not the full list." : ""}
    </Note>
  );
}

/** A list of AS links, folded after FOLD; `total` counts ASes the answer did not include. */
function AsLinks({ list, total }: { list: number[]; total: number }) {
  const [open, setOpen] = useState(false);
  const { shown, hidden } = foldList(list, FOLD, open);
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {shown.map((a) => (
        <Link key={a} to={rpkiHref(`AS${a}`)} className="rounded-sm border px-1.5 py-0.5 font-mono text-xs hover:bg-accent">AS{a}</Link>
      ))}
      {hidden > 0 && (
        <button type="button" onClick={() => setOpen(true)} className="rounded-sm px-1.5 py-0.5 text-xs text-muted-foreground underline underline-offset-2 hover:text-foreground">
          show all {num(list.length)}
        </button>
      )}
      {open && total > list.length && <span className="text-xs text-muted-foreground">{num(total - list.length)} more not loaded</span>}
    </div>
  );
}

const routeKey = (r: BgpRoute) => `${r.prefix}|${JSON.stringify(r.path)}|${r.sessions.join(",")}`;

function routeColumns({ origin, relation }: { origin: boolean; relation: boolean }): ColumnDef<BgpRoute>[] {
  return [
    {
      header: "Prefix",
      accessorKey: "prefix",
      cell: (c) => (
        <span className="inline-flex items-baseline gap-1.5">
          <PrefixLink p={c.row.original.prefix} />
          {relation && c.row.original.relation && <span className="text-xs text-muted-foreground">{c.row.original.relation === "exact" ? "exact" : "covering"}</span>}
        </span>
      ),
    },
    { header: "State", accessorKey: "state", cell: (c) => <RovBadge state={c.row.original.state} /> },
    ...(origin ? [{ header: "Origin", accessorKey: "origin", cell: (c) => <AsLink asn={c.row.original.origin} /> } as ColumnDef<BgpRoute>] : []),
    { header: "AS path", id: "path", enableSorting: false, cell: (c) => <PathView path={c.row.original.path} hops={c.row.original.hops} /> },
    { header: "Collectors", id: "sessions", accessorFn: (r) => r.sessions.join(","), cell: (c) => <Collectors names={c.row.original.sessions} /> },
  ];
}

/* ---------- Problems ---------- */

interface Problem {
  key: string;
  prefix: string;
  origin: number | null;
  state: string;
  where: ReactNode;
  why: ReactNode;
}

function routeProblem(prefix: string, origin: number | null, state: string, c: { conflicts?: RpkiRoa[]; conflicts_total?: number }, where: ReactNode, key: string): Problem {
  const list = c.conflicts ?? [];
  const total = c.conflicts_total ?? list.length;
  return {
    key,
    prefix,
    origin,
    state,
    where,
    why: (
      <div className="space-y-0.5">
        {/* With the covering ROAs listed below, the sentence names only the decisive one. */}
        <p>{invalidReason(prefix, origin, state, list, total, list.length <= 1)}</p>
        {list.length > 1 && (
          <p className="text-xs text-muted-foreground">
            Covering ROAs: <span className="font-mono">{list.slice(0, 3).map((x) => `${roaText(x)} AS${x.asn}`).join(" · ")}</span>
            {total > 3 && <> · <Link className={linkCls} to={rpkiHref(prefix)}>{num(total - 3)} more</Link></>}
          </p>
        )}
      </div>
    ),
  };
}

function irrProblem(x: RpkiIrrRoute): Problem {
  const prefix = x.prefix ?? x.pk.replace(/AS\d+$/i, "");
  return {
    key: `irr|${x.source}|${x.pk}`,
    prefix,
    origin: x.origin ?? null,
    state: x.state ?? "unknown",
    where: (
      <span className="text-xs">
        IRR route object <Link className={cn("font-mono", linkCls)} to={objectPath({ source: x.source, class: x.pk.includes(":") ? "route6" : "route", pk: x.pk })}>{x.source}</Link>
      </span>
    ),
    why: (
      <span>
        {x.state === "invalid_length" ? "Longer than its origin's ROAs allow" : "No covering ROA names its origin"}: <Link className={linkCls} to={rpkiHref(prefix)}>the ROAs for {prefix}</Link>
      </span>
    ),
  };
}


function Problems({ rows, footer }: { rows: Problem[]; footer?: ReactNode }) {
  if (!rows.length && !footer) return null;
  return (
    <Panel title={<span id="problems" className="scroll-mt-3">Problems <Count n={rows.length} /></span>}>
      {/* A list, not a table: the reason is the point, and on a phone it must not sit off-screen. */}
      {rows.length > 0 && (
        <ul className="divide-y">
          {rows.map((x) => (
            <li key={x.key} className="space-y-0.5 px-3 py-2 text-sm">
              <p className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
                <PrefixLink p={x.prefix} />
                <RovBadge state={x.state} />
                <span className="text-xs text-muted-foreground">from <AsLink asn={x.origin} /></span>
                <span className="text-xs text-muted-foreground">{x.where}</span>
              </p>
              {x.why}
            </li>
          ))}
        </ul>
      )}
      {footer && <Note>{footer}</Note>}
    </Panel>
  );
}

/* ---------- Results ---------- */

function Result({ r, ...f }: { r: RpkiLookup } & FilterProps) {
  return r.kind === "prefix" ? <PrefixResult r={r} {...f} /> : <AsnResult r={r} {...f} />;
}

function AsnResult({ r, ...f }: { r: RpkiAsnLookup } & FilterProps) {
  const k = r.rpki;
  const s = r.summary;
  const cut = s.truncated || !!r.bgp?.routes_truncated;
  const blind = bgpBlind(r.bgp);
  // Only a row known to be announced is a problem: an unknown one's state is what it would be.
  const invalid = r.prefixes.filter((x) => isInvalid(x.state) && x.announced === true);
  const sessionsOf = (p: RpkiAsPrefix) => (p.sessions.length ? <>BGP{" "}<Collectors names={p.sessions} /></> : "BGP");
  const problems = [
    ...invalid.map((x) => routeProblem(x.prefix, r.asn, x.state, x, <span className="text-xs">{sessionsOf(x)}</span>, `bgp|${x.prefix}`)),
    ...r.irr_invalid.filter((x) => isInvalid(x.state)).map(irrProblem),
  ];
  const allInvalid = s.announced?.invalid ?? 0;
  const footer: ReactNode[] = [];
  if (allInvalid > invalid.length)
    footer.push(
      f.state === "invalid" ? (
        <span key="b">Showing {num(invalid.length)} of {cut ? "at least " : ""}{num(allInvalid)} invalid prefixes. </span>
      ) : (
        <span key="b">
          {moreInvalidText(allInvalid - invalid.length, cut)}{" "}
          <button type="button" className="underline underline-offset-2 hover:text-foreground" onClick={() => f.setFilter({ family: "", state: "invalid" })}>Show only invalid</button>.{" "}
        </span>
      ),
    );
  if (r.irr_truncated) footer.push(<span key="i">IRR route objects: not fully checked (the search stopped at the query limits).</span>);
  else if (r.irr_invalid_total > r.irr_invalid.length) footer.push(<span key="i">IRR: showing {num(r.irr_invalid.length)} of {num(r.irr_invalid_total)} failing route objects.</span>);
  const routes = r.bgp?.routes ?? [];

  return (
    <>
      <Heading title={`AS${r.asn}`} r={r} />
      <Verdict r={r} />
      <FilterBar {...f} copy={{ list: r.prefixes.map((x) => x.prefix), total: r.prefixes_total, atLeast: cut }} />
      <Problems rows={problems} footer={footer.length ? footer : undefined} />

      {r.prefixes.length || r.prefixes_total ? (
        <Panel title={<span id="prefixes" className="scroll-mt-3">Prefixes <Count n={r.prefixes_total} cut={cut} /></span>}>
          <DataTable data={r.prefixes} columns={prefixColumns(!!k, r.bgp)} rowKey={(x) => x.prefix} rowClass={(x) => (announcedStatus(x, r.bgp).kind === "no" ? "text-muted-foreground" : undefined)} />
          {shownNote(r.prefixes.length, r.prefixes_total, cut)}
        </Panel>
      ) : (
        <EmptyLine id="prefixes" title="Prefixes">{f.family || f.state
            ? "none match the filters"
            : !r.bgp
              ? "no ROA (BGP view off)"
              : blind
                ? `no ROA; announcements can't be checked (${blind})`
                : cut
                  ? "no ROA, and the scan stopped before any route"
                  : "this AS announces nothing and has no ROA"}</EmptyLine>
      )}

      {!r.bgp ? (
        <EmptyLine id="bgp-paths" title="BGP paths">unknown (BGP view off)</EmptyLine>
      ) : routes.length ? (
        <Panel title={<span id="bgp-paths" className="scroll-mt-3">BGP paths <Count n={r.bgp.routes_total} cut={cut} /></span>} actions={r.aspa_loaded === false ? <AspaNotLoaded /> : routes.some((x) => x.hops.length) && <HopLegend />}>
          <DataTable data={routes} columns={routeColumns({ origin: false, relation: false })} rowKey={routeKey} />
          {shownNote(routes.length, r.bgp.routes_total, cut)}
          {downNote(r.bgp.sessions)}
        </Panel>
      ) : (
        <EmptyLine id="bgp-paths" title="BGP paths">{bgpBlind(r.bgp) ? `can't be checked: ${bgpBlind(r.bgp)}` : f.family || f.state ? "none match the filters" : `no route has AS${r.asn} as its origin`}</EmptyLine>
      )}

      {!k ? (
        <NoRpki />
      ) : (
        <>
          {k.aspa ? (
            <Panel title={<span id="aspa" className="scroll-mt-3">ASPA <Count n={k.aspa.providers.length} /></span>} bodyClassName="space-y-2 p-3 text-sm">
              <p className="text-muted-foreground">
                {k.aspa.providers.length
                  ? `AS${r.asn}'s ASPA names ${num(k.aspa.providers.length)} ${k.aspa.providers.length === 1 ? "provider" : "providers"}`
                  : `AS${r.asn}'s ASPA names no provider (AS0): it has no upstream`}
                {k.aspa.expires != null && <>, expires {expiry(k.aspa.expires)}</>}.
              </p>
              {k.aspa.providers.length > 0 && <AsLinks list={k.aspa.providers} total={k.aspa.providers.length} />}
            </Panel>
          ) : (
            <EmptyLine id="aspa" title="ASPA">{r.aspa_loaded === false ? ASPA_NOT_LOADED : `AS${r.asn} has none`}</EmptyLine>
          )}
          {k.customers_total ? (
            <Panel title={<span id="aspa-customers" className="scroll-mt-3">ASPA customers <Count n={k.customers_total} /></span>} bodyClassName="space-y-2 p-3 text-sm">
              <p className="text-muted-foreground">ASes whose ASPA names AS{r.asn} as a provider.</p>
              <AsLinks list={k.customers} total={k.customers_total} />
            </Panel>
          ) : (
            <EmptyLine id="aspa-customers" title="ASPA customers">{r.aspa_loaded === false ? ASPA_NOT_LOADED : `none (no ASPA names AS${r.asn} as a provider)`}</EmptyLine>
          )}
          {k.router_keys.length ? (
            <Panel title={<span id="router-keys" className="scroll-mt-3">Router keys <Count n={k.router_keys.length} /></span>}>
              <DataTable data={k.router_keys} columns={keyColumns} rowKey={(x) => x.ski} />
            </Panel>
          ) : (
            <EmptyLine id="router-keys" title="Router keys">{r.aspa_loaded === false ? ASPA_NOT_LOADED : "none"}</EmptyLine>
          )}
        </>
      )}
    </>
  );
}

function announcedCell(p: RpkiAsPrefix, a: AnnouncedStatus): ReactNode {
  if (a.kind === "unknown") return <span className="text-muted-foreground">unknown ({a.why})</span>;
  if (a.kind === "no") return <span className="text-muted-foreground">no</span>;
  if (a.kind === "in_use") return <span title="No route has exactly this prefix, but routes of this AS inside it use this ROA">in use (more-specifics)</span>;
  return <Collectors names={p.sessions} />;
}

const ANNOUNCED_ORDER: Record<AnnouncedStatus["kind"], number> = { carried: 0, in_use: 0, no: 1, unknown: 2 };

function prefixColumns(rpki: boolean, bgp: RpkiAsnLookup["bgp"]): ColumnDef<RpkiAsPrefix>[] {
  const status = (p: RpkiAsPrefix) => announcedStatus(p, bgp);
  return [
    { header: "Prefix", accessorKey: "prefix", cell: (c) => <PrefixLink p={c.row.original.prefix} /> },
    {
      header: "State",
      accessorKey: "state",
      cell: (c) => {
        const p = c.row.original;
        const a = status(p);
        if (a.kind === "carried") return <RovBadge state={p.state} />;
        // Nothing is announced at exactly this prefix (or BGP can't tell): nothing here was validated.
        const why = a.kind === "unknown" ? `Not known to be announced: ${a.why}` : a.kind === "in_use" ? "Not announced as such: the routes inside it have their own rows" : "Not announced: nothing to validate";
        return <span className="text-muted-foreground" title={why}>—</span>;
      },
    },
    { header: "Announced (collectors)", id: "announced", accessorFn: (p) => ANNOUNCED_ORDER[status(p).kind], cell: (c) => announcedCell(c.row.original, status(c.row.original)) },
    { header: "ROA (max length, trust anchor)", id: "roas", enableSorting: false, cell: (c) => <RoaList roas={c.row.original.roas} /> },
    {
      header: "Note",
      id: "note",
      enableSorting: false,
      cell: (c) => {
        const p = c.row.original;
        const a = status(p);
        if (a.kind === "no") return <span className="text-xs">ROA not announced</span>;
        // With the BGP view off the Announced column says so on every row; no note repeats it.
        if (a.kind === "unknown") return bgp ? <span className="text-xs text-muted-foreground">can't be checked</span> : null;
        if (isInvalid(p.state)) return <a href="#problems" onClick={(e) => jump(e, "problems")} className={cn("text-xs text-bad", linkCls)}>see Problems</a>;
        if (rpki && p.announced && !p.roas.length) return <span className="text-xs text-muted-foreground">no ROA</span>;
        return null;
      },
    },
  ];
}

const keyColumns: ColumnDef<RpkiRouterKey>[] = [
  { header: "SKI", accessorKey: "ski", cell: (c) => <span className="font-mono text-xs break-all">{c.row.original.ski}</span> },
  { header: "Trust anchor", accessorKey: "ta", cell: (c) => c.row.original.ta ?? "–" },
  { header: "Expires", accessorKey: "expires", cell: (c) => expiry(c.row.original.expires) },
];

interface RoaRow extends RpkiRoa {
  relation: "covering" | "more-specific";
  decides: string | null;
}

function PrefixResult({ r, ...f }: { r: RpkiPrefixLookup } & FilterProps) {
  const b = r.bgp;
  const k = r.rpki;
  const routes = b ? [...b.routes].sort((x, y) => Number(y.relation === "exact") - Number(x.relation === "exact")) : [];
  const more = b?.more_specific ?? [];
  const problems = [
    ...[...routes, ...more]
      .filter((x) => isInvalid(x.state))
      .map((x) => routeProblem(x.prefix, x.origin, x.state, x, <span className="text-xs">BGP{" "}<Collectors names={x.sessions} /></span>, `bgp|${routeKey(x)}`)),
    ...r.irr.filter((x) => isInvalid(x.state)).map(irrProblem),
  ];

  // Where each covering ROA stands in the verdict: the one that validates a route, or one that rejects it.
  const decides = (x: RpkiRoa): string | null => {
    const same = (y: RpkiRoa) => y.prefix === x.prefix && y.asn === x.asn && y.max_length === x.max_length && y.ta === x.ta;
    for (const l of r.summary.routes ?? []) {
      const who = l.origin == null ? "the AS_SET route" : `AS${l.origin}`;
      if (l.roa && same(l.roa)) return `validates ${who}`;
      if (l.conflicts?.some(same)) return `does not validate ${who}`;
    }
    return null;
  };
  const roaRows: RoaRow[] = k ? [...k.covering.map((x) => ({ ...x, relation: "covering" as const, decides: decides(x) })), ...k.more_specific.map((x) => ({ ...x, relation: "more-specific" as const, decides: null }))] : [];
  // `covering` is cut at the limit; the summary has the full count. A family filter keeps all of them or none.
  const coveringTotal = k ? (r.filter.family != null && !k.covering.length ? 0 : (r.summary.roas_covering ?? k.covering.length)) : 0;
  const showFilters = (r.summary.more_specific_routes ?? 0) > 0 || (r.summary.more_specific_roas ?? 0) > 0;
  const hasHops = [...routes, ...more].some((x) => x.hops.length);
  const copy = { list: [...routes, ...more].map((x) => x.prefix), total: (b?.routes_total ?? 0) + (b?.more_specific_total ?? 0), atLeast: !!b?.more_specific_truncated };

  return (
    <>
      <Heading title={queryLabel(r)} r={r} />
      <Verdict r={r} />
      {showFilters && <FilterBar {...f} copy={copy} />}
      <Problems rows={problems} />

      {!b ? (
        <EmptyLine id="routes" title="Routes">unknown (BGP view off)</EmptyLine>
      ) : routes.length ? (
        <Panel title={<span id="routes" className="scroll-mt-3">Routes <Count n={b.routes_total} /></span>} actions={r.aspa_loaded === false ? <AspaNotLoaded /> : hasHops && <HopLegend />}>
          <DataTable data={routes} columns={routeColumns({ origin: true, relation: true })} rowKey={routeKey} rowClass={(x) => (x.prefix.endsWith("/0") ? "text-muted-foreground opacity-70" : undefined)} />
          {shownNote(routes.length, b.routes_total)}
          {downNote(b.sessions)}
        </Panel>
      ) : (
        <EmptyLine id="routes" title="Routes">{bgpBlind(b) ? `can't be checked: ${bgpBlind(b)}` : f.family || f.state ? "none match the filters" : "no route in BGP carries this prefix"}</EmptyLine>
      )}

      {b &&
        (more.length ? (
          <Panel title={<span id="more-specific" className="scroll-mt-3">More-specific routes <Count n={b.more_specific_total} cut={b.more_specific_truncated} /></span>} actions={hasHops && !routes.some((x) => x.hops.length) && <HopLegend />}>
            <DataTable data={more} columns={routeColumns({ origin: true, relation: false })} rowKey={routeKey} />
            {shownNote(more.length, b.more_specific_total, b.more_specific_truncated)}
            {b.more_specific_total > more.length && f.state !== "invalid" && (
              <Note>
                Problems lists the invalid routes among these {num(more.length)} only.{" "}
                <button type="button" className="underline underline-offset-2 hover:text-foreground" onClick={() => f.setFilter({ state: "invalid" })}>Show only invalid</button> to search all {num(b.more_specific_total)}.
              </Note>
            )}
          </Panel>
        ) : (
          <EmptyLine id="more-specific" title="More-specific routes">{b.more_specific_truncated ? "none found before the scan stopped" : f.family || f.state ? "none match the filters" : "none"}</EmptyLine>
        ))}

      {!k ? (
        <NoRpki />
      ) : roaRows.length ? (
        <Panel title={<span id="roas" className="scroll-mt-3">ROAs <Count n={coveringTotal + k.more_specific_total} /></span>}>
          <DataTable data={roaRows} columns={roaColumns} rowKey={(x) => `${x.relation}|${x.prefix}|${x.asn}|${x.max_length}|${x.ta}`} />
          {coveringTotal > k.covering.length && <Note>Showing {num(k.covering.length)} of {num(coveringTotal)} covering ROAs.</Note>}
          {k.more_specific_total > k.more_specific.length && <Note>Showing {num(k.more_specific.length)} of {num(k.more_specific_total)} more-specific ROAs.</Note>}
        </Panel>
      ) : (
        <EmptyLine id="roas" title="ROAs">{f.family ? "none match the filters" : "no ROA covers this prefix or a more specific one"}</EmptyLine>
      )}

      {r.irr.length ? (
        <Panel title={<span id="irr" className="scroll-mt-3">IRR route objects <Count n={r.irr_total} cut={r.irr_truncated} /></span>}>
          <DataTable data={r.irr} columns={irrColumns} rowKey={(x) => `${x.source}|${x.pk}`} />
          {shownNote(r.irr.length, r.irr_total, r.irr_truncated)}
        </Panel>
      ) : (
        <EmptyLine id="irr" title="IRR route objects">{r.irr_truncated ? "none found before the search stopped at the query limits" : f.family || f.state ? "none match the filters" : "none for this prefix or a more specific one"}</EmptyLine>
      )}
    </>
  );
}

const roaColumns: ColumnDef<RoaRow>[] = [
  { header: "Prefix", accessorKey: "prefix", cell: (c) => <PrefixLink p={c.row.original.prefix} /> },
  { header: "Covers", accessorKey: "relation", cell: (c) => <span className="text-xs text-muted-foreground">{c.row.original.relation}</span> },
  { header: "Origin", accessorKey: "asn", cell: (c) => <AsLink asn={c.row.original.asn} /> },
  { header: "Max length", accessorKey: "max_length", meta: { right: true }, cell: (c) => `/${c.row.original.max_length}` },
  { header: "Trust anchor", accessorKey: "ta", cell: (c) => c.row.original.ta ?? "–" },
  { header: "Expires", accessorKey: "expires", cell: (c) => expiry(c.row.original.expires) },
  { header: "In the verdict", id: "decides", accessorFn: (x) => x.decides ?? "", cell: (c) => <span className="text-xs whitespace-nowrap text-muted-foreground">{c.row.original.decides ?? ""}</span> },
];

const irrColumns: ColumnDef<RpkiIrrRoute>[] = [
  { header: "Route", accessorKey: "pk", cell: (c) => { const x = c.row.original; return <Link className={cn("font-mono text-xs", linkCls)} to={objectPath({ source: x.source, class: x.pk.includes(":") ? "route6" : "route", pk: x.pk })}>{x.prefix ?? x.pk.replace(/AS\d+$/i, "")}</Link>; } },
  { header: "State", accessorKey: "state", cell: (c) => <RovBadge state={c.row.original.state} /> },
  { header: "Origin", accessorKey: "origin", cell: (c) => (c.row.original.origin == null ? "–" : <AsLink asn={c.row.original.origin} />) },
  { header: "Source", accessorKey: "source" },
];

/* ---------- No RPKI, and the empty page ---------- */

/** Why there is no RPKI view, from the summary: `validator` tells a node without RPKI from one still on its first run. */
function NoRpki() {
  const s = useQuery({ queryKey: ["rpki-summary"], queryFn: () => api.rpkiSummary(), staleTime: 5_000 });
  if (s.isError) return <Panel><ErrorState error={s.error} retry={() => s.refetch()} /></Panel>;
  if (!s.data) return <Skeleton className="h-24" />;
  return <Panel><Unavailable s={s.data} /></Panel>;
}

function Unavailable({ s }: { s: RpkiSummary }) {
  switch (rpkiState(s)) {
    case "first_run":
      return <Empty title="The first validator run has not finished">The validator is fetching the RPKI repositories. This page fills in once the first run is accepted.</Empty>;
    case "no_data":
      return <Empty title="No RPKI data on this node">RPKI is not configured, or its export has not loaded yet. Set up the <code className="font-mono">[rpki]</code> section to load ROAs, from the built-in validator or an export.</Empty>;
    case "ready":
      return <Empty title="No RPKI objects are loaded">The last run produced no ROAs, ASPAs or router keys.</Empty>;
  }
}

/** Minutes are precise enough for a status line. */
const ranAgo = (ms: number) => {
  const m = Math.round((Date.now() - ms) / 60_000);
  return m < 1 ? "just now" : m < 60 ? `${m} min ago` : ago(ms);
};

/** The empty page: what to look up, and one line on what the node holds; the validator's details stay folded. */
function Overview() {
  const s = useQuery({ queryKey: ["rpki-summary"], queryFn: () => api.rpkiSummary(), staleTime: 5_000 });
  const [health, setHealth] = useState(false);
  const recent = recentSearches();
  const chip = (x: string) => (
    <Link key={x} to={rpkiHref(x)} className="rounded-sm border px-2 py-1 font-mono text-xs hover:bg-accent">{x}</Link>
  );
  const d = s.data;
  const run = d?.summary;
  const openHealth = (e: MouseEvent) => {
    e.preventDefault();
    setHealth(true);
    requestAnimationFrame(() => document.getElementById("validator-health")?.scrollIntoView({ behavior: "smooth", block: "start" }));
  };
  return (
    <div className="space-y-3">
      <div className="space-y-2">
        <p className="max-w-prose text-sm text-muted-foreground">
          Look up an AS, a prefix or an address: the page says whether its routes are RPKI-valid, which ROA decides it, and what to fix.{" "}
          <Link to={GUIDE} className="underline underline-offset-2 hover:text-foreground">How to read it</Link>
        </p>
        <div className="flex flex-wrap items-center gap-2"><span className="text-xs text-muted-foreground">Examples</span>{EXAMPLES.map(chip)}</div>
        {recent.length > 0 && <div className="flex flex-wrap items-center gap-2"><span className="text-xs text-muted-foreground">Recent</span>{recent.map(chip)}</div>}
      </div>
      {s.isPending && <Skeleton className="h-9" />}
      {s.isError && <Panel><ErrorState error={s.error} retry={() => s.refetch()} /></Panel>}
      {d && rpkiState(d) !== "ready" && <Panel><Unavailable s={d} /></Panel>}
      {d && rpkiState(d) === "ready" && (
        <>
          <p className="tnum flex flex-wrap gap-x-2 gap-y-0.5 border-t pt-3 text-sm text-muted-foreground">
            <span>{num(d.counts.vrps)} ROAs</span>·<span>{num(d.counts.aspas)} ASPAs</span>·<span>{num(d.counts.router_keys)} router keys</span>·
            {run ? <span title={new Date(run.finished_ms).toISOString()}>validator ran {ranAgo(run.finished_ms)}</span> : <span>loaded from an export</span>}
            {run && run.repos_not_synced_total > 0 && (
              <>
                ·
                <a href="#validator-health" onClick={openHealth} className="text-warn underline-offset-2 hover:underline">
                  {num(run.repos_not_synced_total)} {run.repos_not_synced_total === 1 ? "repository" : "repositories"} not synced →
                </a>
              </>
            )}
            {d.bgp && <>·<span>{collectorsLine(d.bgp.sessions)}</span></>}
            {d.node && <>·<span>answered by {d.node}</span></>}
          </p>
          {run && (
            <section id="validator-health" className="scroll-mt-3">
              <button type="button" aria-expanded={health} onClick={() => setHealth((v) => !v)} className="inline-flex items-center gap-1 text-sm font-semibold hover:text-foreground">
                <ChevronRight className={cn("size-4 text-muted-foreground transition-transform", health && "rotate-90")} aria-hidden /> Validator health
              </button>
              {health && <div className="mt-3 space-y-3"><RunSummary run={run} /></div>}
            </section>
          )}
        </>
      )}
    </div>
  );
}

function RunSummary({ run }: { run: NonNullable<RpkiSummary["summary"]> }) {
  const taRows = run.tas.map(([ta, roas, aspas, keys]) => ({ ta, roas, aspas, keys }));
  const taColumns: ColumnDef<(typeof taRows)[number]>[] = [
    { header: "Trust anchor", accessorKey: "ta" },
    { header: "ROAs", accessorKey: "roas", cell: (c) => num(c.row.original.roas), meta: { right: true } },
    { header: "ASPAs", accessorKey: "aspas", cell: (c) => num(c.row.original.aspas), meta: { right: true } },
    { header: "Router keys", accessorKey: "keys", cell: (c) => num(c.row.original.keys), meta: { right: true } },
  ];
  const outcomes = Object.entries(run.repos_by_outcome).map(([k, n]) => ({ k, n }));
  const rejected = Object.entries(run.rejected).flatMap(([type, reasons]) => Object.entries(reasons).map(([reason, n]) => ({ type, reason, n })));
  const notSynced = run.repos_not_synced;
  return (
    <>
      <Panel title="Last accepted validator run" bodyClassName="p-3 text-sm">
        <Fields items={[["Finished", <span title={new Date(run.finished_ms).toISOString()}>{ago(run.finished_ms)}</span>], ["Took", duration(run.elapsed_secs)]]} />
      </Panel>
      <Panel title="Trust anchors">
        <DataTable data={taRows} columns={taColumns} rowKey={(r) => r.ta} initialSort={[{ id: "roas", desc: true }]} empty={<p className="px-3 py-3 text-sm text-muted-foreground">No trust anchor reported.</p>} />
      </Panel>
      <Panel title="Repositories by outcome">
        <DataTable
          data={outcomes}
          columns={[{ header: "Method / outcome", accessorKey: "k" }, { header: "Repositories", accessorKey: "n", cell: (c) => num(c.row.original.n), meta: { right: true } }] as ColumnDef<{ k: string; n: number }>[]}
          rowKey={(r) => r.k}
          initialSort={[{ id: "n", desc: true }]}
          empty={<p className="px-3 py-3 text-sm text-muted-foreground">No repository was fetched.</p>}
        />
      </Panel>
      <Panel title={<>Repositories not synced <Count n={run.repos_not_synced_total} /></>}>
        <DataTable
          data={notSynced}
          columns={[
            { header: "Repository", accessorKey: "uri", cell: (c) => <span className="font-mono text-xs break-all">{c.row.original.uri}</span> },
            { header: "Method", accessorKey: "method" },
            { header: "Reason", accessorKey: "reason", cell: (c) => <span className="break-words">{c.row.original.reason ?? c.row.original.outcome}</span> },
          ] as ColumnDef<(typeof notSynced)[number]>[]}
          rowKey={(r) => `${r.method}|${r.uri}`}
          empty={<p className="px-3 py-3 text-sm text-muted-foreground">Every repository synced.</p>}
        />
        {run.repos_not_synced_total > notSynced.length && <Note>{num(run.repos_not_synced_total - notSynced.length)} more not shown.</Note>}
      </Panel>
      <Panel title="Rejected objects">
        <DataTable
          data={rejected}
          columns={[
            { header: "Type", accessorKey: "type" },
            { header: "Reason", accessorKey: "reason" },
            { header: "Objects", accessorKey: "n", cell: (c) => num(c.row.original.n), meta: { right: true } },
          ] as ColumnDef<(typeof rejected)[number]>[]}
          rowKey={(r) => `${r.type}|${r.reason}`}
          initialSort={[{ id: "n", desc: true }]}
          empty={<p className="px-3 py-3 text-sm text-muted-foreground">No object was rejected.</p>}
        />
      </Panel>
    </>
  );
}
