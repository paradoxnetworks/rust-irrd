import { memo, useEffect, useMemo, type RefObject } from "react";
import { flexRender, getCoreRowModel, useReactTable, type ColumnDef, type VisibilityState } from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import type { EventRow } from "@/lib/api";
import type { LiveEvent } from "@/lib/live-store";
import { clock, day, latency, STATUS_LABEL } from "@/lib/format";
import { useMediaQuery, useUtc } from "@/lib/hooks";
import { cn } from "@/lib/utils";
import { OpBadge } from "./common";

export const ROW_H = 26;
export const ROW_H_PHONE = 62;

export const COLUMN_NAMES: Record<string, string> = {
  ts: "Time",
  source: "Source",
  serial: "Serial",
  op: "Op",
  class: "Class",
  pk: "Primary key",
  origin: "Origin",
  latency: "Latency",
  status: "Status",
};

const WIDTHS: Record<string, string> = {
  ts: "minmax(6.9rem, max-content)",
  source: "4rem",
  serial: "5.5rem",
  op: "2.75rem",
  class: "5.75rem",
  pk: "minmax(8rem, 1fr)",
  origin: "6rem",
  latency: "4.5rem",
  status: "4.75rem",
};

function StatusText({ e }: { e: EventRow }) {
  return <span title={e.error ?? undefined} className={cn(e.status === "Rejected" && "font-medium text-bad", (e.status === "NotFound" || e.status === "Filtered") && "text-warn", e.status === "Applied" && "text-muted-foreground")}>{STATUS_LABEL[e.status] ?? e.status}</span>;
}

function useColumns(utc: boolean, withDate: boolean) {
  return useMemo<ColumnDef<EventRow>[]>(
    () => [
      { id: "ts", header: "Time", cell: ({ row: { original: e } }) => <span className="font-mono text-xs" title={`${day(e.ts_ms, utc)} ${clock(e.ts_ms, utc, true)}`}>{withDate && <span className="text-muted-foreground">{day(e.ts_ms, utc).slice(5)} </span>}{clock(e.ts_ms, utc, true)}</span> },
      { id: "source", header: "Source", cell: ({ row: { original: e } }) => <span className="font-medium">{e.source}</span> },
      { id: "serial", header: () => <span className="block text-right">Serial</span>, cell: ({ row: { original: e } }) => <span className="block text-right font-mono text-xs">{e.serial}</span> },
      { id: "op", header: "Op", cell: ({ row: { original: e } }) => <OpBadge op={e.op} /> },
      { id: "class", header: "Class", cell: ({ row: { original: e } }) => <span className="truncate">{e.class ?? "–"}</span> },
      { id: "pk", header: "Primary key", cell: ({ row: { original: e } }) => <span className="block truncate font-mono text-xs" title={e.pk ?? undefined}>{e.pk ?? "–"}</span> },
      { id: "origin", header: () => <span className="block text-right">Origin</span>, cell: ({ row: { original: e } }) => <span className="block truncate text-right font-mono text-xs">{e.origin_asn !== null ? `AS${e.origin_asn}` : ""}</span> },
      { id: "latency", header: () => <span className="block text-right">Latency</span>, cell: ({ row: { original: e } }) => <span className="tnum block text-right text-xs">{latency(e.latency_us)}</span> },
      { id: "status", header: "Status", cell: ({ row: { original: e } }) => <StatusText e={e} /> },
    ],
    [utc, withDate],
  );
}

const PhoneRow = memo(function PhoneRow({ e, utc, withDate }: { e: EventRow; utc: boolean; withDate: boolean }) {
  return (
    <div className="flex h-full flex-col justify-center gap-0.5 px-3">
      <div className="flex items-center gap-2 text-xs">
        <OpBadge op={e.op} />
        <span className="font-medium">{e.source}</span>
        <span className="truncate text-muted-foreground">{e.class ?? "–"}</span>
        <span className="ml-auto font-mono whitespace-nowrap text-muted-foreground">{withDate && `${day(e.ts_ms, utc).slice(5)} `}{clock(e.ts_ms, utc)}</span>
      </div>
      <div className="truncate font-mono text-xs font-medium">{e.pk ?? "–"}</div>
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <span className="font-mono">{e.serial}</span>
        {e.origin_asn !== null && <span className="font-mono">AS{e.origin_asn}</span>}
        <span className="tnum">{latency(e.latency_us)}</span>
        <span className="ml-auto"><StatusText e={e} /></span>
      </div>
    </div>
  );
});

/**
 * Virtualised event rows. Only the visible window reaches TanStack Table: building a row model for the
 * whole 20 000-entry buffer on every flush would be the most expensive thing on the page.
 */
export function EventTable({ count, getRow, scrollRef, selected, cursor, onOpen, visibility, withDate, onScroll, ariaLabel, compact, animate }: {
  count: number;
  getRow: (i: number) => LiveEvent | undefined;
  scrollRef: RefObject<HTMLDivElement | null>;
  selected: number | null;
  cursor: number | null;
  onOpen: (seq: number) => void;
  visibility: VisibilityState;
  withDate: boolean;
  onScroll?: () => void;
  ariaLabel: string;
  /** The inspection panel is open and already shows these fields; give the primary key the room. */
  compact?: boolean;
  /** Mark arriving rows. Off at high rates, where it would only make the whole table flash. */
  animate?: boolean;
}) {
  const { utc } = useUtc();
  const phone = useMediaQuery("(max-width: 767px)");
  const rowH = phone ? ROW_H_PHONE : ROW_H;
  const virt = useVirtualizer({ count, getScrollElement: () => scrollRef.current, estimateSize: () => rowH, overscan: 12 });
  useEffect(() => virt.measure(), [rowH, virt]);
  const items = virt.getVirtualItems();
  const windowRows = useMemo(() => items.map((v) => getRow(v.index)).filter((e): e is LiveEvent => !!e), [items, getRow]);
  const columns = useColumns(utc, withDate);
  const table = useReactTable<EventRow>({
    data: windowRows,
    columns,
    state: { columnVisibility: compact ? { ...visibility, serial: false, origin: false, latency: false, status: false } : visibility },
    getCoreRowModel: getCoreRowModel(),
    getRowId: (e) => String(e.seq),
  });
  const template = table.getVisibleLeafColumns().map((c) => WIDTHS[c.id]).join(" ");
  const gridStyle = withDate ? template.replace(WIDTHS.ts, "9.5rem") : template.replace(WIDTHS.ts, "6.9rem");
  const rows = table.getRowModel().rows;
  const now = Date.now();

  return (
    <div ref={scrollRef} onScroll={onScroll} className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden [overflow-anchor:none]" role="table" aria-label={ariaLabel} aria-rowcount={count}>
      {!phone && (
        <div role="rowgroup" className="sticky top-0 z-10 border-b bg-card">
          {table.getHeaderGroups().map((g) => (
            <div key={g.id} role="row" className="grid h-6 items-center gap-x-2 px-3 text-xs font-medium text-muted-foreground" style={{ gridTemplateColumns: gridStyle }}>
              {g.headers.map((h) => (
                <div key={h.id} role="columnheader">{flexRender(h.column.columnDef.header, h.getContext())}</div>
              ))}
            </div>
          ))}
        </div>
      )}
      <div role="rowgroup" className="relative" style={{ height: virt.getTotalSize(), contain: "strict", width: "100%" }}>
        {items.map((v, i) => {
          const r = rows[i];
          if (!r) return null;
          const e = r.original as LiveEvent;
          const isNew = animate && e._at !== undefined && now - e._at < 900;
          return (
            <div
              key={e.seq}
              role="row"
              aria-rowindex={v.index + 1}
              aria-selected={e.seq === selected}
              tabIndex={e.seq === cursor || (cursor === null && v.index === 0) ? 0 : -1}
              data-seq={e.seq}
              onClick={() => onOpen(e.seq)}
              onKeyDown={(ev) => {
                if (ev.key === "Enter") onOpen(e.seq);
              }}
              className={cn(
                "absolute inset-x-0 top-0 cursor-pointer border-b border-border/60 hover:bg-[var(--row-hover)]",
                e.seq === selected && "bg-[var(--row-selected)] hover:bg-[var(--row-selected)]",
                e.seq === cursor && e.seq !== selected && "outline-1 -outline-offset-1 outline-ring",
                e.status === "Rejected" && e.seq !== selected && "bg-del-bg",
                isNew && "row-new",
                !phone && "grid items-center gap-x-2 px-3 text-xs",
              )}
              style={{ height: rowH, transform: `translateY(${v.start}px)`, gridTemplateColumns: phone ? undefined : gridStyle }}
            >
              {phone ? (
                <PhoneRow e={e} utc={utc} withDate={withDate} />
              ) : (
                r.getVisibleCells().map((c) => (
                  <div key={c.id} role="cell" className="min-w-0 truncate">{flexRender(c.column.columnDef.cell, c.getContext())}</div>
                ))
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
