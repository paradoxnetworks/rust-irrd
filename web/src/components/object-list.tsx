import { useState } from "react";
import { Link } from "react-router-dom";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { ObjectView, SeenInBgp } from "@/lib/api";
import { ago, num } from "@/lib/format";
import { RovBadge } from "./common";
import { RpslView } from "./rpsl-view";

export const objectPath = (o: { source: string; class: string; pk: string }) => `/explorer/object/${encodeURIComponent(o.source)}/${encodeURIComponent(o.class)}/${encodeURIComponent(o.pk)}`;

/** A route object's prefix in BGP: each origin announcing it with the RPKI state of that announcement, or "not seen". */
function BgpBadge({ b }: { b: SeenInBgp }) {
  const shown = b.origins.slice(0, 2);
  return (
    <span className="flex shrink-0 items-baseline gap-1.5 text-xs" title={b.seen ? "Announced in BGP by this object's origin" : b.origins.length ? "Announced in BGP by another origin than this object's" : "No BGP session carries this prefix"}>
      <span className="text-muted-foreground">BGP</span>
      {shown.length === 0 && <span className="text-muted-foreground">not seen</span>}
      {shown.map((o) => (
        <span key={o.asn ?? "set"} className="whitespace-nowrap">
          <span className="font-mono">{o.asn == null ? "AS_SET" : `AS${o.asn}`}</span> <RovBadge state={o.state} />
        </span>
      ))}
      {b.origins.length > shown.length && <span className="text-muted-foreground">+{b.origins.length - shown.length}</span>}
    </span>
  );
}

function Item({ o, open: initial }: { o: ObjectView; open: boolean }) {
  const [open, setOpen] = useState(initial);
  return (
    <li>
      <div className="flex items-center gap-1 px-1 hover:bg-[var(--row-hover)]">
        <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open} aria-label={`${open ? "Collapse" : "Expand"} ${o.pk}`} className="rounded-sm p-1.5 text-muted-foreground hover:text-foreground">
          {open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
        </button>
        <span className="w-20 shrink-0 truncate text-xs text-muted-foreground">{o.class}</span>
        <Link to={objectPath(o)} className="min-w-0 flex-1 truncate py-1 font-mono text-xs font-medium underline-offset-2 hover:underline" title={o.pk}>
          {o.pk}
        </Link>
        {o.bgp && <BgpBadge b={o.bgp} />}
        <span className="shrink-0 text-xs font-medium">{o.source}</span>
        <span className="tnum hidden w-28 shrink-0 text-right text-xs text-muted-foreground sm:inline" title="Last changed in this mirror">{ago(o.updated_ms)}</span>
      </div>
      {open && <RpslView text={o.text} className="border-y bg-background/50" />}
    </li>
  );
}

export function ObjectList({ objects, total, emptyText, openFirst = 0 }: { objects: ObjectView[]; total: number; emptyText?: string; openFirst?: number }) {
  if (!objects.length) return <p className="px-3 py-3 text-sm text-muted-foreground">{emptyText ?? "No objects."}</p>;
  return (
    <>
      <ul className="divide-y">
        {objects.map((o, i) => (
          <Item key={`${o.source}/${o.class}/${o.pk}`} o={o} open={i < openFirst} />
        ))}
      </ul>
      {total > objects.length && <p className="border-t px-3 py-1.5 text-xs text-muted-foreground">Showing the first {num(objects.length)} of {num(total)}.</p>}
    </>
  );
}
