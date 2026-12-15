import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, ExternalLink, History, X } from "lucide-react";
import { api, ApiError, type EventRow } from "@/lib/api";
import { latency, stamp, STATUS_LABEL } from "@/lib/format";
import { useMediaQuery, useUtc } from "@/lib/hooks";
import { cn } from "@/lib/utils";
import { DiffView } from "./diff-view";
import { Empty, ErrorState, Fields, OpBadge } from "./common";
import { RpslView } from "./rpsl-view";
import { Button } from "./ui/button";
import { Skeleton } from "./ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "./ui/tabs";

const KIND_TEXT = {
  modify: "Modification",
  add: "New object",
  delete: "Deletion",
  none: "No object text retained",
} as const;

export function EventInspector({ seq, onClose, onSelect }: { seq: number; onClose: () => void; onSelect: (seq: number) => void }) {
  const { utc } = useUtc();
  const wide = useMediaQuery("(min-width: 900px)");
  const [mode, setMode] = useState<"split" | "inline">("split");
  const q = useQuery({
    queryKey: ["event", seq],
    queryFn: () => api.event(seq),
    staleTime: Infinity,
    retry: (n, e) => !(e instanceof ApiError && e.status === 404) && n < 2,
  });
  const d = q.data;
  const e = d?.event;
  const diffMode = wide ? mode : "inline";
  const defaultTab = d?.kind === "modify" ? "diff" : d?.after ? "new" : "previous";

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header className="flex items-start gap-2 border-b px-3 py-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            {e && <OpBadge op={e.op} />}
            <h2 className="text-sm font-semibold">{d ? KIND_TEXT[d.kind] : `Event ${seq}`}</h2>
            {e?.class && <span className="text-muted-foreground">{e.class}</span>}
          </div>
          {e?.pk && <p className="mt-0.5 font-mono text-sm font-medium [overflow-wrap:anywhere]">{e.pk}</p>}
        </div>
        <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close inspection panel" title="Close (Esc)">
          <X />
        </Button>
      </header>
      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3">
        {q.isPending && (
          <div className="space-y-2" aria-label="Loading event">
            <Skeleton className="h-16" />
            <Skeleton className="h-48" />
          </div>
        )}
        {q.isError &&
          (q.error instanceof ApiError && q.error.status === 404 ? (
            <Empty title="This event is no longer retained">The daemon has trimmed it from its history.</Empty>
          ) : (
            <ErrorState error={q.error} retry={() => q.refetch()} />
          ))}
        {d && e && (
          <>
            <Fields
              items={[
                ["Source", <Link className="underline underline-offset-2" to={`/sources/${encodeURIComponent(e.source)}`}>{e.source}</Link>],
                ["Serial or version", <span className="font-mono">{e.serial}</span>],
                ["Timestamp", stamp(e.ts_ms, utc, true)],
                ["Processing latency", latency(e.latency_us)],
                ["Status", STATUS_LABEL[e.status] ?? e.status],
                ["Event sequence", <span className="font-mono">{e.seq}</span>],
                ...(e.origin_asn !== null ? ([["Origin", <Link className="font-mono underline underline-offset-2" to={`/explorer?q=AS${e.origin_asn}`}>AS{e.origin_asn}</Link>]] as [string, React.ReactNode][]) : []),
              ]}
            />
            {e.error && (
              <p role="alert" className="rounded-md border border-bad/40 bg-del-bg p-2 font-mono text-xs [overflow-wrap:anywhere]">
                {e.error}
              </p>
            )}

            {d.correlated && <Correlated me={e} other={d.correlated} onSelect={onSelect} />}

            {d.kind !== "none" && (
              <Tabs key={`${seq}-${d.kind}`} defaultValue={defaultTab}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <TabsList>
                    {d.kind === "modify" && <TabsTrigger value="diff">Diff</TabsTrigger>}
                    {d.after && <TabsTrigger value="new">New version</TabsTrigger>}
                    {d.before && <TabsTrigger value="previous">Previous version</TabsTrigger>}
                  </TabsList>
                  {d.kind === "modify" && wide && (
                    <div className="flex items-center gap-1 text-xs" role="group" aria-label="Diff layout">
                      <Button size="sm" variant={mode === "split" ? "secondary" : "ghost"} aria-pressed={mode === "split"} onClick={() => setMode("split")}>
                        Side by side
                      </Button>
                      <Button size="sm" variant={mode === "inline" ? "secondary" : "ghost"} aria-pressed={mode === "inline"} onClick={() => setMode("inline")}>
                        Inline
                      </Button>
                    </div>
                  )}
                </div>
                {d.kind === "modify" && (
                  <TabsContent value="diff" className="mt-2 space-y-3">
                    {d.before === d.after ? (
                      <p className="rounded-md border p-2 text-muted-foreground">The upstream re-sent this object with identical text.</p>
                    ) : (
                      <DiffView before={d.before!} after={d.after!} mode={diffMode} />
                    )}
                    {d.changed_attributes.length > 0 && <ChangedAttributes attrs={d.changed_attributes} />}
                  </TabsContent>
                )}
                {d.after && (
                  <TabsContent value="new" className="mt-2 rounded-md border">
                    <RpslView text={d.after} />
                  </TabsContent>
                )}
                {d.before && (
                  <TabsContent value="previous" className="mt-2 rounded-md border">
                    <RpslView text={d.before} />
                  </TabsContent>
                )}
              </Tabs>
            )}
            {d.kind === "add" && <p className="text-xs text-muted-foreground">No previous version: the object did not exist before this update.</p>}
            {d.kind === "none" && <Empty title="No object text for this event">{e.status === "NotFound" ? "The upstream deleted an object this mirror did not hold." : "The daemon kept no text for this operation."}</Empty>}

            {e.pk && e.class && (
              <div className="flex flex-wrap gap-2">
                <Button asChild variant="outline" size="sm">
                  <Link to={`/explorer/object/${encodeURIComponent(e.source)}/${encodeURIComponent(e.class)}/${encodeURIComponent(e.pk)}`}>
                    <ExternalLink /> Open current object
                  </Link>
                </Button>
                <Button asChild variant="outline" size="sm">
                  <Link to={`/live?mode=history&source=${encodeURIComponent(e.source)}&class=${encodeURIComponent(e.class)}&pk=${encodeURIComponent(e.pk)}`}>
                    <History /> All changes to this object
                  </Link>
                </Button>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

function Correlated({ me, other, onSelect }: { me: { op: string; serial: number; seq: number }; other: EventRow; onSelect: (seq: number) => void }) {
  const [first, second] = me.op === "DEL" ? [me, other] : [other, me];
  const row = (e: { op: string; serial: number; seq: number }) => (
    <button
      type="button"
      onClick={() => onSelect(e.seq)}
      disabled={e.seq === me.seq}
      className={cn("inline-flex items-center gap-1.5 rounded-sm px-1 py-0.5", e.seq !== me.seq && "underline-offset-2 hover:bg-accent hover:underline")}
    >
      <OpBadge op={e.op} />
      <span className="font-mono text-xs">serial {e.serial}</span>
      {e.seq === me.seq && <span className="text-xs text-muted-foreground">(this event)</span>}
    </button>
  );
  return (
    <div className="rounded-md border p-2">
      <p className="mb-1 text-xs text-muted-foreground">Upstream sent this modification as two operations. The diff compares across both.</p>
      <div className="flex flex-wrap items-center gap-1">
        {row(first)}
        <ArrowRight className="size-3.5 text-muted-foreground" aria-hidden />
        {row(second)}
      </div>
    </div>
  );
}

function ChangedAttributes({ attrs }: { attrs: { attribute: string; removed: string[]; added: string[] }[] }) {
  return (
    <div>
      <h3 className="mb-1 text-xs font-semibold">Changed attributes</h3>
      <table className="w-full border-collapse text-xs">
        <tbody>
          {attrs.map((a) => (
            <tr key={a.attribute} className="border-t align-top">
              <th scope="row" className="w-28 py-1 pr-2 text-left font-mono font-normal text-attr">{a.attribute}</th>
              <td className="py-1 font-mono [overflow-wrap:anywhere]"><div className="max-h-48 overflow-y-auto">
                {a.removed.map((v, i) => (
                  <div key={`r${i}`} className="text-del"><span aria-label="removed">− </span>{v}</div>
                ))}
                {a.added.map((v, i) => (
                  <div key={`a${i}`} className="text-add"><span aria-label="added">+ </span>{v}</div>
                ))}
              </div></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
