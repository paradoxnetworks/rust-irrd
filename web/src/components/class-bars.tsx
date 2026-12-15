import { num } from "@/lib/format";

/** Sorted bars with the value printed on each row, so the table is its own accessible view. */
export function ClassBars({ counts }: { counts: Record<string, number> }) {
  const rows = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  const max = rows[0]?.[1] ?? 1;
  return (
    <table className="w-full text-xs">
      <tbody>
        {rows.map(([k, v]) => (
          <tr key={k} className="group">
            <th scope="row" className="w-24 py-[2px] pr-2 text-left font-mono font-normal">{k}</th>
            <td className="py-[2px]">
              <div className="h-2 min-w-[2px] rounded-r-[3px] bg-[var(--chart-1)]" style={{ width: `${Math.max((v / max) * 100, 0.4)}%` }} />
            </td>
            <td className="tnum w-20 py-[2px] pl-2 text-right">{num(v)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
