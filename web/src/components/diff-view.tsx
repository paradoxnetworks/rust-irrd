import { useMemo, useState, type ReactNode } from "react";
import { diffLines, diffWordsWithSpace } from "diff";
import { ChevronsUpDown } from "lucide-react";
import { highlight } from "@/lib/rpsl";
import { cn } from "@/lib/utils";
import { RpslSegment } from "./rpsl-view";

type Row =
  | { t: "same"; a: string; an: number; bn: number }
  | { t: "change"; a: string | null; b: string | null; an: number | null; bn: number | null };

function toRows(before: string, after: string): Row[] {
  const parts = diffLines(before.replace(/\n?$/, "\n"), after.replace(/\n?$/, "\n"));
  const rows: Row[] = [];
  let an = 1;
  let bn = 1;
  const lines = (s: string) => s.replace(/\n$/, "").split("\n");
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    if (!p.added && !p.removed) {
      for (const l of lines(p.value)) rows.push({ t: "same", a: l, an: an++, bn: bn++ });
      continue;
    }
    // A removal followed by an addition pairs up line by line, so edits read as edits.
    const removed = p.removed ? lines(p.value) : [];
    const next = p.removed ? parts[i + 1] : undefined;
    const added = p.added ? lines(p.value) : next?.added ? lines(next.value) : [];
    if (p.removed && next?.added) i++;
    for (let k = 0; k < Math.max(removed.length, added.length); k++) {
      const a = removed[k] ?? null;
      const b = added[k] ?? null;
      rows.push({ t: "change", a, b, an: a !== null ? an++ : null, bn: b !== null ? bn++ : null });
    }
  }
  return rows;
}

/** Highlight one line, marking the words that differ when given the other side of the edit. */
function Line({ text, other, side }: { text: string; other: string | null; side: "a" | "b" }): ReactNode {
  const parsed = useMemo(() => highlight(text)[0], [text]);
  const marks = useMemo(() => {
    if (other === null) return null;
    const out: { text: string; mark: boolean }[] = [];
    for (const d of side === "a" ? diffWordsWithSpace(text, other) : diffWordsWithSpace(other, text)) {
      if (side === "a" ? d.added : d.removed) continue;
      out.push({ text: d.value, mark: side === "a" ? !!d.removed : !!d.added });
    }
    return out;
  }, [text, other, side]);
  if (marks && marks.some((m) => m.mark)) {
    // Attribute name stays styled; the value carries word marks instead of links.
    const name = parsed?.segments[0]?.kind === "attr" ? parsed.segments[0].text : "";
    let consumed = 0;
    return (
      <>
        {marks.map((m, i) => {
          const from = consumed;
          consumed += m.text.length;
          const inName = from < name.length;
          const cut = inName ? Math.min(name.length - from, m.text.length) : 0;
          return (
            <span key={i} className={cn(m.mark && (side === "a" ? "rounded-sm bg-del-strong" : "rounded-sm bg-add-strong"))}>
              {cut > 0 && <span className="text-attr">{m.text.slice(0, cut)}</span>}
              {m.text.slice(cut)}
            </span>
          );
        })}
      </>
    );
  }
  return <>{parsed?.segments.map((s, i) => <RpslSegment key={i} s={s} />)}</>;
}

const cell = "whitespace-pre-wrap [overflow-wrap:anywhere] px-1.5 align-top";
const num = "w-8 select-none pr-1 text-right align-top text-muted-foreground/80 tnum";
const sign = "w-3 select-none text-center align-top font-medium";

function Removed({ row }: { row: Extract<Row, { t: "change" }> }) {
  return (
    <>
      <td className={cn(num, "bg-del-bg")}>{row.an}</td>
      <td className={cn(sign, "bg-del-bg text-del")} aria-label="removed">−</td>
      <td className={cn(cell, "bg-del-bg")}>
        <Line text={row.a!} other={row.b} side="a" />
      </td>
    </>
  );
}
function Added({ row }: { row: Extract<Row, { t: "change" }> }) {
  return (
    <>
      <td className={cn(num, "bg-add-bg")}>{row.bn}</td>
      <td className={cn(sign, "bg-add-bg text-add")} aria-label="added">+</td>
      <td className={cn(cell, "bg-add-bg")}>
        <Line text={row.b!} other={row.a} side="b" />
      </td>
    </>
  );
}
const Blank = () => <td colSpan={3} className="bg-muted/60" />;

const CONTEXT = 3;

export function DiffView({ before, after, mode }: { before: string; after: string; mode: "inline" | "split" }) {
  const rows = useMemo(() => toRows(before, after), [before, after]);
  const [expanded, setExpanded] = useState(false);

  // Long stretches of unchanged text collapse to keep the edit in view.
  const display = useMemo(() => {
    if (expanded) return rows.map((r) => ({ r }));
    const near = rows.map(() => false);
    rows.forEach((r, i) => {
      if (r.t === "change") for (let k = Math.max(0, i - CONTEXT); k <= Math.min(rows.length - 1, i + CONTEXT); k++) near[k] = true;
    });
    const out: ({ r: Row } | { hidden: number })[] = [];
    for (let i = 0; i < rows.length; ) {
      if (near[i]) out.push({ r: rows[i++] });
      else {
        let j = i;
        while (j < rows.length && !near[j]) j++;
        if (j - i <= 2) for (; i < j; i++) out.push({ r: rows[i] });
        else {
          out.push({ hidden: j - i });
          i = j;
        }
      }
    }
    return out;
  }, [rows, expanded]);

  const span = mode === "split" ? 6 : 3;
  return (
    <div className="overflow-x-auto rounded-md border font-mono text-xs leading-[1.55]">
      <table className="w-full table-fixed border-collapse">
        <colgroup>
          {(mode === "split" ? [0, 1] : [0]).map((k) => [<col key={`${k}a`} className="w-9" />, <col key={`${k}b`} className="w-4" />, <col key={`${k}c`} />])}
        </colgroup>
        <tbody>
          {display.map((d, i) => {
            if ("hidden" in d) {
              return (
                <tr key={i}>
                  <td colSpan={span} className="bg-muted">
                    <button type="button" onClick={() => setExpanded(true)} className="flex w-full items-center justify-center gap-1.5 py-0.5 font-sans text-muted-foreground hover:text-foreground">
                      <ChevronsUpDown className="size-3" aria-hidden /> Show {d.hidden} unchanged lines
                    </button>
                  </td>
                </tr>
              );
            }
            const r = d.r;
            if (r.t === "same") {
              const text = (
                <td className={cell}>
                  <Line text={r.a} other={null} side="a" />
                </td>
              );
              return mode === "split" ? (
                <tr key={i}>
                  <td className={num}>{r.an}</td>
                  <td />
                  {text}
                  <td className={num}>{r.bn}</td>
                  <td />
                  {text}
                </tr>
              ) : (
                <tr key={i}>
                  <td className={num}>{r.bn}</td>
                  <td />
                  {text}
                </tr>
              );
            }
            if (mode === "split") {
              return (
                <tr key={i}>
                  {r.a !== null ? <Removed row={r} /> : <Blank />}
                  {r.b !== null ? <Added row={r} /> : <Blank />}
                </tr>
              );
            }
            return [
              r.a !== null && (
                <tr key={`${i}a`}>
                  <Removed row={r} />
                </tr>
              ),
              r.b !== null && (
                <tr key={`${i}b`}>
                  <Added row={r} />
                </tr>
              ),
            ];
          })}
        </tbody>
      </table>
    </div>
  );
}
