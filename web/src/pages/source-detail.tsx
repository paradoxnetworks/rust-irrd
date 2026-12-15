import { useMemo, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { CheckCircle2, ChevronLeft, History, XCircle } from "lucide-react";
import { AdminNotice, SourceControls } from "@/components/admin";
import { Empty, ErrorState, Fields, Panel, StateBadge } from "@/components/common";
import { DataTable } from "@/components/data-table";
import { ClassBars } from "@/components/class-bars";
import { isNrtm3, MirrorPath } from "@/components/mirror-path";
import { Page } from "@/components/shell";
import { protocolName } from "@/components/sources-table";
import { Skeleton } from "@/components/ui/skeleton";
import { api, ApiError, type ImportStats, type SourceStatus, type SyncRecord } from "@/lib/api";
import { ago, bytes, duration, ms, num, rate, stamp } from "@/lib/format";
import { useTick, useUtc } from "@/lib/hooks";

const mono = (v: ReactNode) => <span className="font-mono text-xs [overflow-wrap:anywhere]">{v}</span>;

export default function SourceDetail() {
  const { name = "" } = useParams();
  const { utc } = useUtc();
  useTick();
  const q = useQuery({ queryKey: ["source", name], queryFn: () => api.source(name), refetchInterval: 2000 });
  const s = q.data;

  if (q.isError && !s) {
    return (
      <Page>
        <BackLink />
        {q.error instanceof ApiError && q.error.status === 404 ? <Empty title={`No source named ${name}`}>The daemon's configuration has no source with this name.</Empty> : <ErrorState error={q.error} retry={() => q.refetch()} />}
      </Page>
    );
  }
  if (!s) {
    return (
      <Page className="space-y-3 p-3">
        <Skeleton className="h-10" />
        <Skeleton className="h-64" />
      </Page>
    );
  }
  const when = (t: number | null) => (t ? <span title={stamp(t, utc)}>{ago(t)}</span> : "never");

  return (
    <Page className="space-y-3 p-3">
      <BackLink />
      <header className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <h1 className="wide text-lg font-semibold">{s.name}</h1>
        <StateBadge state={s.state} className="text-base" />
      </header>
      <SourceControls source={s} />
      <AdminNotice />
      {s.last_error && (
        <section role="alert" className="rounded-lg border border-bad/50 bg-del-bg p-3">
          <h2 className="text-sm font-semibold">Last error, {when(s.last_error_ms)}</h2>
          <p className="mt-1 font-mono text-xs [overflow-wrap:anywhere]">{s.last_error}</p>
          <p className="mt-1 text-xs text-muted-foreground">{num(s.consecutive_errors)} consecutive errors. {s.next_attempt_ms ? <>Next attempt {ago(s.next_attempt_ms)}.</> : null}</p>
        </section>
      )}

      {isNrtm3(s) && (
        <Panel title="Mirroring path" bodyClassName="p-3">
          <MirrorPath s={s} />
        </Panel>
      )}

      <div className="grid gap-3 lg:grid-cols-2">
        <Panel title="Synchronisation" bodyClassName="p-3">
          <Fields
            items={[
              ["Enabled", s.enabled ? "Yes" : "No"],
              ["Paused", s.paused ? "Yes" : "No"],
              ["Required for readiness", s.required ? "Yes" : "No"],
              ["Protocol", protocolName(s.protocol)],
              ["Upstream", mono(s.upstream)],
              ["Last successful update", when(s.last_success_ms)],
              ["Next attempt", s.next_attempt_ms ? ago(s.next_attempt_ms) : "none scheduled"],
              ["Local serial", mono(s.local_serial ?? "–")],
              ["Upstream serial", mono(s.upstream_serial ?? "–")],
              ["Lag", num(s.lag)],
              ["Objects stored", num(s.objects)],
              ["Updates applied", num(s.updates_applied)],
              ["Updates per second", rate(s.updates_per_sec)],
              ["Serial gaps", <>{num(s.serial_gaps)}{s.serial_gaps > 0 && <span className="text-muted-foreground"> · normal: the upstream filters operations out of its stream</span>}</>],
              ["Rejected operations", <span className={s.rejected_ops ? "text-warn" : undefined}>{num(s.rejected_ops)}</span>],
              ["Priority", num(s.priority)],
              ...(s.nrtm4_session ? ([["NRTMv4 session", mono(s.nrtm4_session)]] as [string, ReactNode][]) : []),
            ]}
          />
        </Panel>
        <div className="space-y-3">
          <ImportPanel s={s} />
          <Panel title="Objects by class" bodyClassName="p-3">
            {Object.keys(s.counts).length ? <ClassBars counts={s.counts} /> : <Empty title="No objects stored yet" className="py-4">{s.import.running ? "Counts appear when the import finishes." : undefined}</Empty>}
          </Panel>
        </div>
      </div>
      <SyncHistory name={s.name} />
      <ConfigPanel s={s} />
    </Page>
  );
}

function BackLink() {
  return (
    <Link to="/sources" className="inline-flex items-center gap-0.5 text-xs text-muted-foreground hover:text-foreground">
      <ChevronLeft className="size-3.5" aria-hidden /> All sources
    </Link>
  );
}

function ImportPanel({ s }: { s: SourceStatus }) {
  const i = s.import;
  return (
    <Panel title="Snapshot import" actions={i.running ? <span className="live-dot text-xs font-medium text-import">Running</span> : undefined} bodyClassName="p-3 space-y-3">
      {i.running ? (
        <>
          {/* The daemon does not report the snapshot size, so this is activity, not a percentage. */}
          <div className="h-1.5 overflow-hidden rounded-full bg-muted" role="progressbar" aria-label="Import in progress" aria-valuetext={`${num(i.parsed)} objects parsed`}>
            <div className="indeterminate h-full w-2/5 rounded-full bg-[var(--state-import)]" />
          </div>
          <Fields
            items={[
              ["Downloaded and read", bytes(i.bytes)],
              ["Parsed", num(i.parsed)],
              ["Imported", num(i.imported)],
              ["Skipped", num(i.skipped)],
              ["Errors", num(i.errors)],
              ["Elapsed", duration(i.elapsed_secs)],
              ["Objects per second", num(Math.round(i.objects_per_sec))],
            ]}
          />
        </>
      ) : i.last ? (
        <LastImport last={i.last} />
      ) : (
        <p className="text-muted-foreground">No snapshot imported since this daemon started.</p>
      )}
    </Panel>
  );
}

function LastImport({ last }: { last: ImportStats }) {
  const unknown = Object.entries(last.unknown_classes);
  return (
    <>
      <Fields
        items={[
          ["Last import size", bytes(last.bytes)],
          ["Parsed", num(last.parsed)],
          ["Imported", num(last.imported)],
          ["Skipped", num(last.skipped)],
          ["Duplicates", num(last.duplicates)],
          ["Errors", num(last.errors)],
          ["Took", duration(last.elapsed_secs)],
          ["Objects per second", num(Math.round(last.objects_per_sec))],
          ...(unknown.length ? ([["Unknown classes", mono(unknown.map(([k, v]) => `${k} (${v})`).join(", "))]] as [string, ReactNode][]) : []),
        ]}
      />
      {last.error_samples.length > 0 && (
        <details>
          <summary className="cursor-pointer text-xs font-medium">Sample import errors ({last.error_samples.length})</summary>
          <ul className="mt-1 space-y-1 font-mono text-xs [overflow-wrap:anywhere]">
            {last.error_samples.map((e, i) => <li key={i}>{e}</li>)}
          </ul>
        </details>
      )}
    </>
  );
}

function SyncHistory({ name }: { name: string }) {
  const { utc } = useUtc();
  const q = useQuery({ queryKey: ["source", name, "history"], queryFn: () => api.sourceHistory(name), refetchInterval: 5000 });
  const columns = useMemo<ColumnDef<SyncRecord, any>[]>(
    () => [
      { accessorKey: "ts_ms", header: "Time", cell: (c) => <span className="whitespace-nowrap">{stamp(c.getValue(), utc)}</span> },
      { accessorKey: "ok", header: "Result", cell: (c) => (c.getValue() ? <span className="inline-flex items-center gap-1 text-good"><CheckCircle2 className="size-3.5" aria-hidden /> OK</span> : <span className="inline-flex items-center gap-1 text-bad"><XCircle className="size-3.5" aria-hidden /> Failed</span>) },
      { accessorKey: "kind", header: "Kind" },
      {
        id: "from",
        header: "From",
        enableSorting: false,
        cell: ({ row: { original: r } }) =>
          r.from ? (
            <span className="whitespace-nowrap">
              <span className={r.from.hub ? "text-primary" : "text-muted-foreground"}>{r.from.hub ? "hub" : "upstream"}</span>{" "}
              <span className="font-mono text-xs">{r.from.host}</span>
            </span>
          ) : null,
      },
      { accessorKey: "message", header: "Message", enableSorting: false, cell: (c) => <span className="block max-w-xl min-w-48 break-words">{c.getValue()}</span> },
      { accessorKey: "ops", header: "Operations", meta: { right: true }, cell: (c) => num(c.getValue()) },
      { accessorKey: "duration_ms", header: "Took", meta: { right: true }, cell: (c) => ms(c.getValue()) },
      {
        id: "events",
        header: "Events",
        enableSorting: false,
        cell: ({ row: { original: r } }) =>
          r.last_event_seq !== null ? (
            <Link
              className="inline-flex items-center gap-1 whitespace-nowrap underline underline-offset-2"
              to={`/live?mode=history&source=${encodeURIComponent(name)}&before_seq=${r.last_event_seq + 1}&ctx=${encodeURIComponent(`${r.ok ? "Sync" : "Sync error"} on ${name}: ${r.message}`)}`}
              title="This source's updates, newest first, from the moment this was recorded"
            >
              <History className="size-3.5" aria-hidden /> {r.ok ? "Updates before this" : "What arrived before this error"}
            </Link>
          ) : (
            <span className="text-muted-foreground">none retained</span>
          ),
      },
    ],
    [name, utc],
  );
  return (
    <Panel title="Sync history">
      {q.isPending && <Skeleton className="m-3 h-20" />}
      {q.isError && !q.data && <ErrorState error={q.error} retry={() => q.refetch()} />}
      {q.data && <DataTable data={q.data} columns={columns} rowKey={(r) => `${r.ts_ms}-${r.kind}-${r.message}`} rowClass={(r) => (r.ok ? undefined : "bg-del-bg")} empty={<Empty title="No synchronisation recorded yet" />} />}
    </Panel>
  );
}

function ConfigPanel({ s }: { s: SourceStatus }) {
  const c = s.config;
  return (
    <Panel title="Configuration" bodyClassName="p-3">
      <Fields
        items={[
          ["Snapshot URLs", c.snapshot_url.length ? mono(c.snapshot_url.join(", ")) : "none"],
          ["Snapshot serial URL", c.snapshot_serial_url ? mono(c.snapshot_serial_url) : "none"],
          ["NRTM host", c.nrtm_host ? mono(`${c.nrtm_host}:${c.nrtm_port}`) : "none"],
          ["NRTMv4 notification URL", c.nrtm4_notification_url ? mono(c.nrtm4_notification_url) : "none"],
          ["Object class filter", c.object_class_filter ? mono(c.object_class_filter.join(", ")) : "all classes"],
          ["Poll interval", duration(c.poll_interval_seconds)],
          ["Retry interval", duration(c.retry_interval_seconds)],
          ["Maximum backoff", duration(c.max_backoff_seconds)],
        ]}
      />
    </Panel>
  );
}
