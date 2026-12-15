import { useMemo, useState } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Table2 } from "lucide-react";
import type { Sample } from "@/lib/api";
import { clock, compact } from "@/lib/format";
import { useUtc } from "@/lib/hooks";
import { cn } from "@/lib/utils";

export interface Series {
  key: keyof Sample;
  label: string;
  color: string;
  /** The daemon records 0 for an interval with no observations. For an average, that is not a measurement. */
  zeroIsNoData?: boolean;
}

export function TimeChart({ title, samples, series, format, from, to, sparseNote, emptyNote }: { title: string; samples: Sample[]; series: Series[]; format: (n: number) => string; from: number; to: number; sparseNote?: string; emptyNote?: string }) {
  const { utc } = useUtc();
  const [asTable, setAsTable] = useState(false);
  const data = useMemo(
    () =>
      samples
        .filter((s) => s.ts_ms >= from)
        .map((s) => {
          const row: Record<string, number | null> = { ts: s.ts_ms };
          for (const c of series) row[c.key] = c.zeroIsNoData && s[c.key] === 0 ? null : s[c.key];
          return row;
        }),
    [samples, series, from],
  );
  const latest = data[data.length - 1];
  const hasValue = data.some((r) => series.some((c) => r[c.key] !== null));

  return (
    <figure className="min-w-0 px-3 py-2">
      <figcaption className="flex flex-wrap items-center justify-between gap-x-3">
        <h3 className="text-sm font-medium">{title}</h3>
        <div className="flex items-center gap-3 text-xs text-muted-foreground">
          {series.length > 1 && series.map((c) => (
            <span key={c.key} className="inline-flex items-center gap-1">
              <i className="inline-block h-0.5 w-3 rounded" style={{ background: c.color }} /> {c.label}
            </span>
          ))}
          {series.length === 1 && latest && latest[series[0].key] !== null && <span className="tnum text-foreground">{format(latest[series[0].key]!)}</span>}
          <button type="button" onClick={() => setAsTable((v) => !v)} aria-pressed={asTable} aria-label={`Show ${title} as a table`} title="Table view" className={cn("rounded-sm p-0.5 hover:bg-accent hover:text-foreground", asTable && "bg-secondary text-foreground")}>
            <Table2 className="size-3.5" />
          </button>
        </div>
      </figcaption>
      {asTable ? (
        <div className="mt-1 h-36 overflow-y-auto">
          <table className="w-full text-xs tnum">
            <thead><tr className="text-muted-foreground"><th className="text-left font-medium">Time</th>{series.map((c) => <th key={c.key} className="text-right font-medium">{c.label}</th>)}</tr></thead>
            <tbody>
              {[...data].reverse().slice(0, 120).map((r) => (
                <tr key={r.ts}><td>{clock(r.ts!, utc)}</td>{series.map((c) => <td key={c.key} className="text-right">{r[c.key] === null ? "no data" : format(r[c.key]!)}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : !hasValue ? (
        <div className="flex h-36 items-center justify-center px-4 text-center text-xs text-muted-foreground">{emptyNote ?? "No samples in this period."}</div>
      ) : (
        <div className="mt-1 h-36" role="img" aria-label={`${title}, ${data.length} samples`}>
          <ResponsiveContainer width="100%" height="100%" minWidth={0} initialDimension={{ width: 320, height: 144 }}>
            <LineChart data={data} syncId="overview" margin={{ top: 6, right: 8, bottom: 0, left: 0 }}>
              <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
              <XAxis dataKey="ts" type="number" scale="time" domain={[from, to]} allowDataOverflow tickFormatter={(v) => clock(v, utc).slice(0, 5)} tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} tickLine={false} axisLine={{ stroke: "var(--border)" }} minTickGap={48} />
              <YAxis width={60} tickFormatter={(v) => format(v)} tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} tickLine={false} axisLine={false} domain={[0, "auto"]} tickCount={4} />
              <Tooltip
                isAnimationActive={false}
                cursor={{ stroke: "var(--input)" }}
                content={({ active, payload, label }) =>
                  active && payload?.length ? (
                    <div className="rounded-md border bg-popover px-2 py-1 text-xs tnum shadow-md">
                      <div className="text-muted-foreground">{clock(Number(label), utc)}</div>
                      {series.map((c) => {
                        const v = payload[0].payload[c.key] as number | null;
                        return (
                          <div key={c.key} className="flex items-center gap-1.5">
                            <i className="inline-block h-0.5 w-2.5" style={{ background: c.color }} />
                            {c.label}: <strong className="font-medium">{v === null ? "no data" : format(v)}</strong>
                          </div>
                        );
                      })}
                    </div>
                  ) : null
                }
              />
              {series.map((c) => (
                <Line key={c.key} dataKey={c.key} name={c.label} stroke={c.color} strokeWidth={2} type="linear" isAnimationActive={false} connectNulls={false} dot={c.zeroIsNoData ? { r: 2, fill: c.color, stroke: c.color } : false} activeDot={{ r: 4, stroke: "var(--card)", strokeWidth: 2 }} />
              ))}
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
      {sparseNote && hasValue && <p className="mt-0.5 text-xs text-muted-foreground">{sparseNote}</p>}
    </figure>
  );
}

export const compactFmt = (n: number) => compact(Math.round(n));
