import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { ColumnDef } from "@tanstack/react-table";
import type { SourceStatus } from "@/lib/api";
import { ago, compact, num, rate } from "@/lib/format";
import { useMediaQuery } from "@/lib/hooks";
import { Empty, StateBadge } from "./common";
import { DataTable } from "./data-table";

const nameLink = (name: string) => (
  <Link to={`/sources/${encodeURIComponent(name)}`} className="font-semibold underline-offset-2 hover:underline">
    {name}
  </Link>
);

/** Import counters, since the API reports no total to compute a percentage from. */
export function importLine(s: SourceStatus) {
  return `${compact(s.import.parsed)} parsed, ${compact(Math.round(s.import.objects_per_sec))} per second`;
}

/** "none" is a source refreshed from periodic snapshots, without NRTM. */
export const protocolName = (p: string) => (p === "v3" ? "NRTMv3" : p === "v4" ? "NRTMv4" : p === "none" ? "snapshot" : p);

/** Worth a look even while the state is synchronised. Serial gaps are not: upstreams filter their streams. */
function warnings(s: SourceStatus) {
  return s.rejected_ops ? `${num(s.rejected_ops)} rejected operation${s.rejected_ops === 1 ? "" : "s"}` : "";
}

function Detail({ s }: { s: SourceStatus }) {
  if (s.import.running) return <span className="text-import">{importLine(s)}</span>;
  if (s.last_error) return <span className="block max-w-72 truncate text-bad" title={s.last_error}>{s.last_error}</span>;
  const w = warnings(s);
  return w ? <Link to={`/sources/${encodeURIComponent(s.name)}`} className="text-warn underline-offset-2 hover:underline">{w}</Link> : null;
}

export function SourcesTable({ sources, detailed }: { sources: SourceStatus[]; detailed?: boolean }) {
  const phone = useMediaQuery("(max-width: 767px)");
  const columns = useMemo<ColumnDef<SourceStatus, any>[]>(
    () => [
      { accessorKey: "name", header: "Source", cell: (c) => nameLink(c.getValue()) },
      { accessorKey: "state", header: "State", cell: (c) => <StateBadge state={c.getValue()} /> },
      { accessorKey: "protocol", header: "Protocol", cell: (c) => protocolName(c.getValue()) },
      ...(detailed ? [{ accessorKey: "upstream", header: "Upstream", cell: (c: any) => <span className="block max-w-56 truncate font-mono text-xs" title={c.getValue()}>{c.getValue()}</span> } as ColumnDef<SourceStatus, any>] : []),
      { accessorKey: "lag", header: "Lag", meta: { right: true }, sortUndefined: "last", cell: (c) => num(c.getValue()) },
      { accessorKey: "local_serial", header: "Local serial", meta: { right: true }, cell: (c) => <span className="font-mono text-xs">{c.getValue() ?? "–"}</span> },
      { accessorKey: "upstream_serial", header: "Upstream serial", meta: { right: true }, cell: (c) => <span className="font-mono text-xs">{c.getValue() ?? "–"}</span> },
      { accessorKey: "objects", header: "Objects", meta: { right: true }, cell: (c) => num(c.getValue()) },
      ...(detailed ? [{ accessorKey: "updates_per_sec", header: "Updates/s", meta: { right: true }, cell: (c: any) => rate(c.getValue()) } as ColumnDef<SourceStatus, any>] : []),
      { accessorKey: "last_success_ms", header: "Last success", cell: (c) => <span title={c.getValue() ? new Date(c.getValue()).toISOString() : undefined}>{ago(c.getValue())}</span> },
      {
        id: "detail",
        header: "Detail",
        enableSorting: false,
        cell: ({ row: { original: s } }) => <Detail s={s} />,
      },
    ],
    [detailed],
  );

  if (phone) {
    return (
      <ul className="divide-y">
        {sources.map((s) => (
          <li key={s.name} className="px-3 py-2">
            <div className="flex items-center justify-between gap-2">
              {nameLink(s.name)}
              <StateBadge state={s.state} />
            </div>
            <div className="tnum mt-1 grid grid-cols-2 gap-x-3 text-xs text-muted-foreground">
              <span>{protocolName(s.protocol)}</span>
              <span>Lag {num(s.lag)}</span>
              <span>Serial {s.local_serial ?? "–"}</span>
              <span>{num(s.objects)} objects</span>
              <span className="col-span-2">Last success {ago(s.last_success_ms)}</span>
            </div>
            {s.import.running && <p className="mt-1 text-xs text-import">{importLine(s)}</p>}
            {s.last_error && <p className="mt-1 text-xs break-words text-bad">{s.last_error}</p>}
            {!s.last_error && warnings(s) && <p className="mt-1 text-xs text-warn">{warnings(s)}</p>}
          </li>
        ))}
      </ul>
    );
  }
  return <DataTable data={sources} columns={columns} rowKey={(s) => s.name} empty={<Empty title="No sources configured" />} />;
}
