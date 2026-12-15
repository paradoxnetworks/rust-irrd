import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ChevronLeft, History, Search } from "lucide-react";
import { Empty, ErrorState, Panel } from "@/components/common";
import { ObjectList } from "@/components/object-list";
import { RpslView } from "@/components/rpsl-view";
import { SetMembers } from "@/components/set-members";
import { Page } from "@/components/shell";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { api, ApiError } from "@/lib/api";
import { ago, stamp } from "@/lib/format";
import { useUtc } from "@/lib/hooks";
import { REVERSE_ATTRS } from "@/lib/rpsl";

export default function ObjectPage() {
  const { source = "", cls = "", pk = "" } = useParams();
  const { utc } = useUtc();
  const q = useQuery({ queryKey: ["object", source, cls, pk], queryFn: () => api.object(source, cls, pk), staleTime: 15_000 });
  const history = `/live?mode=history&source=${encodeURIComponent(source)}&class=${encodeURIComponent(cls)}&pk=${encodeURIComponent(pk)}`;

  return (
    <Page className="space-y-3 p-3">
      <Link to={`/explorer?q=${encodeURIComponent(pk)}`} className="inline-flex items-center gap-0.5 text-xs text-muted-foreground hover:text-foreground">
        <ChevronLeft className="size-3.5" aria-hidden /> Search for {pk}
      </Link>
      <header>
        <h1 className="font-mono text-base font-semibold [overflow-wrap:anywhere]">{pk}</h1>
        <p className="text-xs text-muted-foreground">
          {cls} in {source.toUpperCase()}
          {q.data && <span title={stamp(q.data.object.updated_ms, utc)}>, changed in this mirror {ago(q.data.object.updated_ms)}</span>}
        </p>
      </header>
      {q.isPending && <Skeleton className="h-64" />}
      {q.isError &&
        (q.error instanceof ApiError && q.error.status === 404 ? (
          <Panel>
            <Empty title="This object is not in the mirror">
              It may have been deleted, or the source may still be importing.
              <div className="mt-3 flex justify-center gap-2">
                <Button asChild variant="outline" size="sm"><Link to={history}><History /> Its update history</Link></Button>
                <Button asChild variant="outline" size="sm"><Link to={`/explorer?q=${encodeURIComponent(pk)}`}><Search /> Search all sources</Link></Button>
              </div>
            </Empty>
          </Panel>
        ) : (
          <Panel><ErrorState error={q.error} retry={() => q.refetch()} /></Panel>
        ))}
      {q.data && (
        <>
          <Panel title="RPSL" actions={<Button asChild variant="ghost" size="sm"><Link to={history}><History /> Change history</Link></Button>}>
            <RpslView text={q.data.object.text} />
          </Panel>
          {cls === "aut-num" && (
            <p><Link className="underline underline-offset-2" to={`/explorer?q=${encodeURIComponent(pk)}`}>Show prefixes originated by {pk}</Link></p>
          )}
          {(cls === "as-set" || cls === "route-set") && <SetMembers key={pk} name={pk} sources={source.toUpperCase()} />}
          {REVERSE_ATTRS[cls] && <ReverseRefs attrs={REVERSE_ATTRS[cls]} value={pk} />}
        </>
      )}
    </Page>
  );
}

function ReverseRefs({ attrs, value }: { attrs: string[]; value: string }) {
  // The daemon reads every match before applying a limit, and a large maintainer has millions: wait for a click.
  const [attr, setAttr] = useState<string | null>(null);
  const q = useQuery({ queryKey: ["reverse", attr, value], queryFn: () => api.reverse(attr!, value), staleTime: 30_000, enabled: attr !== null });
  return (
    <Panel
      title="Objects that refer to this one"
      actions={
        <div className="flex gap-1" role="group" aria-label="Refer by attribute">
          {attrs.map((a) => (
            <Button key={a} size="sm" variant={a === attr ? "secondary" : "ghost"} aria-pressed={a === attr} onClick={() => setAttr(a)} className="font-mono">{a}</Button>
          ))}
        </div>
      }
    >
      {attr === null && <p className="px-3 py-2 text-sm text-muted-foreground">Choose an attribute to list the objects that name {value} in it.</p>}
      {attr !== null && q.isPending && <div className="space-y-1 p-3"><Skeleton className="h-16" /><p className="text-xs text-muted-foreground">Looking up. This takes longer for widely used objects.</p></div>}
      {attr !== null && q.isError && <ErrorState error={q.error} retry={() => q.refetch()} />}
      {attr !== null && q.data && <ObjectList objects={q.data.objects} total={q.data.objects_total} emptyText={`No object names this one in ${attr}.`} />}
    </Panel>
  );
}
