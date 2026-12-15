import { useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Clock, Search } from "lucide-react";
import { ClassBars } from "@/components/class-bars";
import { ErrorState, Panel, StateBadge } from "@/components/common";
import { Page } from "@/components/shell";
import { RpkiPanel, rpkiState } from "@/components/rpki-panel";
import { SourcesTable } from "@/components/sources-table";
import { compactFmt, TimeChart, type Series } from "@/components/time-chart";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { EXAMPLES } from "./explorer";
import { api, type Overview as O, type Sample, type SyncState } from "@/lib/api";
import { ago, bytes, duration, ms, num, rate } from "@/lib/format";
import { useOverview, useSources } from "@/lib/hooks";
import { cn } from "@/lib/utils";

const FILL = "flex flex-col overflow-hidden";
const PAIR = "grid divide-y sm:grid-cols-2 sm:divide-x sm:divide-y-0";

const RANGES = [
  { label: "5 min", ms: 5 * 60_000 },
  { label: "15 min", ms: 15 * 60_000 },
  { label: "1 hour", ms: 60 * 60_000 },
];

const QUERIES: Series[] = [
  { key: "whois_qps", label: "WHOIS", color: "var(--chart-1)" },
  { key: "graphql_qps", label: "GraphQL", color: "var(--chart-2)" },
];
const WHOIS_LAT: Series[] = [{ key: "whois_avg_ms", label: "WHOIS average", color: "var(--chart-1)", zeroIsNoData: true }];
const NRTM: Series[] = [{ key: "nrtm_ops_per_sec", label: "NRTM operations", color: "var(--chart-1)" }];
const IMPORT: Series[] = [{ key: "import_objects_per_sec", label: "Snapshot objects", color: "var(--chart-1)" }];
const COMMIT: Series[] = [{ key: "commit_avg_ms", label: "Commit average", color: "var(--chart-1)", zeroIsNoData: true }];
const DISK: Series[] = [{ key: "disk_bytes", label: "Database on disk", color: "var(--chart-1)" }];
const RSS: Series[] = [{ key: "rss_bytes", label: "Process memory", color: "var(--chart-1)" }];

export default function Overview() {
  const q = useOverview();
  const ts = useQuery({ queryKey: ["timeseries"], queryFn: api.timeseries, refetchInterval: 5000 });
  const sources = useSources();
  const o = q.data;

  if (!o && q.isError) return <Page><ErrorState error={q.error} retry={() => q.refetch()} className="h-full" /></Page>;

  return (
    <Page className="space-y-3 p-3">
      <header className="space-y-1">
        <h1 className="wide text-lg font-semibold">Overview</h1>
        {o && <Freshness o={o} />}
      </header>
      <Lookup />
      <Panel title="Source health" actions={o && <StateSummary states={o.states} />}>
        {sources.data ? <SourcesTable sources={sources.data} /> : <Skeleton className="m-3 h-16" />}
      </Panel>
      {o?.rpki && <RpkiPanel rpki={o.rpki} />}
      {o ? <Figures o={o} /> : <Skeleton className="h-44" />}
      {o && (
        <Panel title="Objects by class" bodyClassName="p-3">
          <ClassBars counts={o.by_class} />
        </Panel>
      )}
      <Charts samples={ts.data?.samples} error={ts.isError} interval={ts.data?.interval_seconds} />
      {o && <Service o={o} samples={ts.data?.samples.length ?? null} />}
    </Page>
  );
}

/** One line answering "can I trust what this server says right now?". */
function Freshness({ o }: { o: O }) {
  const newest = Math.max(0, ...o.sources.map((s) => s.last_success_ms ?? 0)) || null;
  const behind = o.sources_behind_or_error;
  const rpki = o.rpki && rpkiState(o.rpki);
  // Green only when every enabled mirror is current; still starting or importing is not an error, but not done.
  const all = o.sources_synchronised >= o.sources_enabled;
  const Icon = behind ? AlertTriangle : all ? CheckCircle2 : Clock;
  return (
    <p className="tnum flex flex-wrap items-center gap-x-2 text-sm text-muted-foreground">
      <span className={cn("inline-flex items-center gap-1", behind ? "text-bad" : all ? "text-good" : "text-foreground")}>
        <Icon className="size-3.5" aria-hidden />
        {behind ? `${num(behind)} of ${num(o.sources_enabled)} mirrors behind or in error` : `${num(o.sources_synchronised)} of ${num(o.sources_enabled)} mirrors synchronised`}
      </span>
      {rpki && <span>· RPKI {rpki}, {num(o.rpki!.roas)} ROAs</span>}
      {newest && <span>· last successful update {ago(newest)}</span>}
    </p>
  );
}

/** The thing most visitors came for: the same search as the IRR Explorer. */
function Lookup() {
  const nav = useNavigate();
  const [text, setText] = useState("");
  const host = window.location.hostname || "localhost";
  return (
    <form
      role="search"
      className="space-y-2"
      onSubmit={(e) => {
        e.preventDefault();
        const t = text.trim();
        if (t) nav(`/explorer?q=${encodeURIComponent(t)}`);
      }}
    >
      <div className="flex gap-2">
        <Input data-page-search aria-label="Look up in the registry" className="h-10 font-mono placeholder:font-sans" value={text} onChange={(e) => setText(e.target.value)} placeholder="AS number, prefix, AS-SET, route-set or maintainer" />
        <Button type="submit" className="h-10"><Search /> Look up</Button>
      </div>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
        <span>Try</span>
        {EXAMPLES.map((s) => (
          <Link key={s} to={`/explorer?q=${encodeURIComponent(s)}`} className="rounded-sm border px-2 py-0.5 font-mono hover:bg-accent hover:text-foreground">{s}</Link>
        ))}
        <span className="ml-auto">
          or <code className="font-mono text-foreground">whois -h {host}</code> · <Link to="/prefix-lists" className="underline underline-offset-2 hover:text-foreground">build a prefix list</Link> · <Link to="/guide" className="underline underline-offset-2 hover:text-foreground">usage guide</Link>
        </span>
      </div>
    </form>
  );
}

function StateSummary({ states }: { states: Partial<Record<SyncState, number>> }) {
  return (
    <div className="flex flex-wrap gap-x-3 text-xs">
      {(Object.entries(states) as [SyncState, number][]).map(([s, n]) => (
        <span key={s} className="inline-flex items-center gap-1 tnum">
          {n} <StateBadge state={s} />
        </span>
      ))}
    </div>
  );
}

function Figure({ label, value, hint, tone, to }: { label: string; value: ReactNode; hint?: ReactNode; tone?: "bad" | "good"; to?: string }) {
  const body = (
    <>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className={cn("wide tnum mt-0.5 flex items-center gap-1.5 text-xl leading-tight font-medium", tone === "bad" && "text-bad", tone === "good" && "text-good")}>
        {tone === "bad" && <AlertTriangle className="size-4" aria-hidden />}
        {tone === "good" && <CheckCircle2 className="size-4" aria-hidden />}
        {value}
      </dd>
      {hint && <dd className="tnum text-xs text-muted-foreground">{hint}</dd>}
    </>
  );
  return to ? <Link to={to} className="block px-3 py-2 hover:bg-[var(--row-hover)]">{body}</Link> : <div className="px-3 py-2">{body}</div>;
}

function Figures({ o }: { o: O }) {
  return (
    <div className="grid gap-3 lg:grid-cols-2">
      <Panel title="Registry data" className={FILL} bodyClassName="flex-1">
        <dl className="grid h-full auto-rows-fr grid-cols-2 [&>*]:border-r [&>*]:border-b">
          <Figure label="RPSL objects" value={num(o.total_objects)} />
          <Figure label="AS-SETs" value={num(o.as_sets)} />
          <Figure label="route objects" value={num(o.routes)} />
          <Figure label="route6 objects" value={num(o.routes6)} />
        </dl>
      </Panel>
      <Panel title="Mirroring" className={FILL} bodyClassName="flex-1">
        <dl className="grid h-full auto-rows-fr grid-cols-2 [&>*]:border-r [&>*]:border-b">
          <Figure label="Sources enabled" value={`${o.sources_enabled} of ${o.sources_total}`} to="/sources" />
          <Figure label="Sources synchronised" value={`${num(o.sources_synchronised)} of ${num(o.sources_enabled)}`} to="/sources" />
          <Figure label="Behind or in error" value={num(o.sources_behind_or_error)} tone={o.sources_behind_or_error > 0 ? "bad" : undefined} to="/sources" />
          <Figure label="NRTM updates applied" value={num(o.nrtm_updates_applied)} hint="since this daemon started" to="/live?mode=history" />
        </dl>
      </Panel>
    </div>
  );
}

/** The daemon itself, below the registry data: for whoever runs it. */
function Service({ o, samples }: { o: O; samples: number | null }) {
  const noSamples = samples === 0;
  const pending = "–";
  const noSampleHint = noSamples ? "no samples yet" : undefined;
  return (
    <Panel title="Service">
      <dl className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 [&>*]:border-r [&>*]:border-b">
        <Figure label="WHOIS queries/s" value={noSamples ? pending : rate(o.whois_qps)} hint={noSampleHint ?? `${num(o.whois_connections)} connections`} />
        <Figure label="GraphQL queries/s" value={noSamples ? pending : rate(o.graphql_qps)} hint={noSampleHint} />
        <Figure label="Set cache hit ratio" value={`${(o.cache_hit_ratio * 100).toFixed(1)}%`} />
        <Figure label="Database on disk" value={noSamples ? pending : bytes(o.disk_bytes)} hint={noSampleHint} />
        <Figure label="Process memory" value={bytes(o.rss_bytes)} />
        <Figure label="Uptime" value={duration(o.uptime_seconds)} hint={`irrd ${o.version}`} />
      </dl>
    </Panel>
  );
}

function Charts({ samples, error, interval }: { samples?: Sample[]; error: boolean; interval?: number }) {
  const [range, setRange] = useState(RANGES[1]);
  const latestTs = samples?.[samples.length - 1]?.ts_ms;
  const { from, to } = useMemo(() => {
    const end = latestTs ?? Date.now();
    return { from: end - range.ms, to: end };
  }, [latestTs, range]);

  const common = { samples: samples ?? [], from, to };
  const body =
    samples === undefined ? (
      <Skeleton className="m-3 h-40" />
    ) : samples.length === 0 ? (
      <p className="p-6 text-center text-sm text-muted-foreground">No samples yet. The daemon takes one every {interval ?? 5} seconds and keeps the last hour in memory.</p>
    ) : null;

  return (
    <section aria-label="Time series" className="space-y-3">
      <div className="flex items-center gap-1" role="group" aria-label="Chart period">
        <span className="mr-1 text-xs text-muted-foreground">Period</span>
        {RANGES.map((r) => (
          <button key={r.label} type="button" aria-pressed={r === range} onClick={() => setRange(r)} className={cn("h-6 rounded-sm px-2 text-xs font-medium hover:bg-accent max-md:h-8", r === range ? "bg-secondary" : "text-muted-foreground")}>
            {r.label}
          </button>
        ))}
        {error && <span className="ml-2 text-xs text-bad">Chart data is out of date: the last request failed.</span>}
      </div>
      {body ? (
        <Panel>{body}</Panel>
      ) : (
        <div className="grid gap-3 xl:grid-cols-2">
          <Panel title="Query throughput" bodyClassName={PAIR}>
            <TimeChart title="Queries per second" series={QUERIES} format={rate} {...common} />
            <TimeChart title="WHOIS response time" series={WHOIS_LAT} format={ms} emptyNote="No WHOIS queries answered in this period." {...common} />
          </Panel>
          <Panel title="Ingestion rates" bodyClassName={PAIR}>
            <TimeChart title="NRTM operations per second" series={NRTM} format={rate} {...common} />
            <TimeChart title="Snapshot objects per second" series={IMPORT} format={compactFmt} {...common} />
          </Panel>
          <Panel title="Database performance" className="xl:col-span-2" bodyClassName="grid divide-y md:grid-cols-3 md:divide-x md:divide-y-0">
            <TimeChart title="Commit time" series={COMMIT} format={ms} emptyNote="No commits in this period." {...common} />
            <TimeChart title="Database on disk" series={DISK} format={bytes} {...common} />
            <TimeChart title="Process memory" series={RSS} format={bytes} {...common} />
          </Panel>
        </div>
      )}
    </section>
  );
}
