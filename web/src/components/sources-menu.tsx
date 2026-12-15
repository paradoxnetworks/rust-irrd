import { Link } from "react-router-dom";
import { ChevronDown } from "lucide-react";
import type { Overview, SyncState } from "@/lib/api";
import { ago } from "@/lib/format";
import { StateBadge } from "./common";
import { rpkiState } from "./rpki-panel";
import { Popover, PopoverContent, PopoverTrigger } from "./ui/popover";

/** Worst first: the summary shows the state that most needs attention. */
const SEVERITY: SyncState[] = ["offline", "degraded", "catching-up", "importing", "starting", "paused", "disabled", "synchronised"];

/** One button for all sources in the top bar, with the full list in a dropdown. */
export function SourcesMenu({ o }: { o: Overview }) {
  // The icon covers RPKI too; the count is mirrors only, as on the Overview, so the two never disagree.
  const states: SyncState[] = [...o.sources.map((s) => s.state), ...(o.rpki ? [rpkiState(o.rpki)] : [])];
  const worst = SEVERITY.find((s) => states.includes(s)) ?? "starting";
  const fine = o.sources.filter((s) => s.state === "synchronised").length;
  const total = o.sources.length;
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button type="button" className="inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-xs hover:bg-accent" aria-label={`Sources: ${fine} of ${total} mirrors synchronised${o.rpki ? `, RPKI ${rpkiState(o.rpki)}` : ""}; show all`}>
          <StateBadge state={worst} iconOnly />
          <span className="font-medium">Sources</span>
          <span className="tnum hidden text-muted-foreground sm:inline">
            {fine}/{total}
          </span>
          <ChevronDown className="size-3.5 text-muted-foreground" aria-hidden />
        </button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-72 p-1">
        <ul className="max-h-[70vh] overflow-y-auto">
          {o.sources.map((s) => (
            <li key={s.name}>
              <Link to={`/sources/${encodeURIComponent(s.name)}`} className="flex items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-xs hover:bg-accent">
                <span className="font-medium">{s.name}</span>
                <span className="flex items-center gap-2">
                  <span className="tnum text-muted-foreground">{ago(s.last_success_ms)}</span>
                  <StateBadge state={s.state} />
                </span>
              </Link>
            </li>
          ))}
          {o.rpki && (
            <li className="mt-1 border-t pt-1">
              <Link to="/sources" className="flex items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-xs hover:bg-accent">
                <span className="font-medium">RPKI</span>
                <span className="flex items-center gap-2">
                  <span className="tnum text-muted-foreground">{ago(o.rpki.last_success_ms)}</span>
                  <StateBadge state={rpkiState(o.rpki)} />
                </span>
              </Link>
            </li>
          )}
        </ul>
      </PopoverContent>
    </Popover>
  );
}
