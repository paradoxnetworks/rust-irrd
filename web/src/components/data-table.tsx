import { useState, type ReactNode } from "react";
import { flexRender, getCoreRowModel, getSortedRowModel, useReactTable, type ColumnDef, type SortingState } from "@tanstack/react-table";
import { ArrowDown, ArrowUp } from "lucide-react";
import { cn } from "@/lib/utils";

/** TanStack Table with sortable headers. Wide tables scroll inside their own box, never the page. */
export function DataTable<T>({ data, columns, rowKey, initialSort = [], empty, rowClass }: { data: T[]; columns: ColumnDef<T, any>[]; rowKey: (row: T) => string; initialSort?: SortingState; empty?: ReactNode; rowClass?: (row: T) => string | undefined }) {
  const [sorting, setSorting] = useState<SortingState>(initialSort);
  const table = useReactTable({ data, columns, state: { sorting }, onSortingChange: setSorting, getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel(), getRowId: rowKey });
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-sm">
        <thead>
          {table.getHeaderGroups().map((g) => (
            <tr key={g.id} className="border-b">
              {g.headers.map((h) => {
                const sorted = h.column.getIsSorted();
                const align = (h.column.columnDef.meta as { right?: boolean } | undefined)?.right;
                return (
                  <th key={h.id} scope="col" aria-sort={sorted ? (sorted === "asc" ? "ascending" : "descending") : undefined} className={cn("px-3 py-1.5 text-xs font-medium whitespace-nowrap text-muted-foreground", align ? "text-right" : "text-left")}>
                    {h.column.getCanSort() ? (
                      <button type="button" className="inline-flex items-center gap-1 hover:text-foreground" onClick={h.column.getToggleSortingHandler()}>
                        {flexRender(h.column.columnDef.header, h.getContext())}
                        {sorted === "asc" && <ArrowUp className="size-3" aria-hidden />}
                        {sorted === "desc" && <ArrowDown className="size-3" aria-hidden />}
                      </button>
                    ) : (
                      flexRender(h.column.columnDef.header, h.getContext())
                    )}
                  </th>
                );
              })}
            </tr>
          ))}
        </thead>
        <tbody>
          {table.getRowModel().rows.map((r) => (
            <tr key={r.id} className={cn("border-b last:border-b-0 hover:bg-[var(--row-hover)]", rowClass?.(r.original))}>
              {r.getVisibleCells().map((c) => (
                <td key={c.id} className={cn("tnum px-3 py-1.5", (c.column.columnDef.meta as { right?: boolean } | undefined)?.right && "text-right")}>
                  {flexRender(c.column.columnDef.cell, c.getContext())}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {data.length === 0 && empty}
    </div>
  );
}
