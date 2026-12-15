import { AdminNotice } from "@/components/admin";
import { ErrorState, Panel } from "@/components/common";
import { Page } from "@/components/shell";
import { MirrorPaths } from "@/components/mirror-path";
import { RpkiPanel } from "@/components/rpki-panel";
import { SourcesTable } from "@/components/sources-table";
import { Skeleton } from "@/components/ui/skeleton";
import { useOverview, useSources } from "@/lib/hooks";

export default function Sources() {
  const q = useSources();
  const rpki = useOverview().data?.rpki;
  return (
    <Page className="space-y-3 p-3">
      <h1 className="wide text-lg font-semibold">Sources</h1>
      <AdminNotice />
      <Panel>
        {q.isPending && <Skeleton className="m-3 h-24" />}
        {q.isError && !q.data && <ErrorState error={q.error} retry={() => q.refetch()} />}
        {q.data && <SourcesTable sources={q.data} detailed />}
      </Panel>
      {q.data && <MirrorPaths sources={q.data} />}
      {rpki && <RpkiPanel rpki={rpki} detailed />}
      {q.data && <p className="text-xs text-muted-foreground">Select a source for its sync history and configuration.</p>}
    </Page>
  );
}
