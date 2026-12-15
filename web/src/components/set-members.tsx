import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { num } from "@/lib/format";
import { cn } from "@/lib/utils";
import { ErrorState, Panel } from "./common";
import { CopyButton } from "./rpsl-view";
import { Button } from "./ui/button";
import { Skeleton } from "./ui/skeleton";

const RENDER_CAP = 5000;

export function TokenCloud({ items, total }: { items: string[]; total: number }) {
  return (
    <>
      <ul className="flex max-h-96 flex-wrap gap-x-3 gap-y-0.5 overflow-y-auto p-3 font-mono text-xs">
        {items.slice(0, RENDER_CAP).map((m) => (
          <li key={m}>
            <Link to={`/explorer?q=${encodeURIComponent(m)}`} className="underline decoration-muted-foreground/50 underline-offset-2 hover:text-primary">{m}</Link>
          </li>
        ))}
      </ul>
      {(total > items.length || items.length > RENDER_CAP) && (
        <p className="border-t px-3 py-1.5 text-xs text-muted-foreground">Showing the first {num(Math.min(items.length, RENDER_CAP))} of {num(total)}. Copy takes all {num(items.length)} loaded.</p>
      )}
    </>
  );
}

type Mode = "direct" | "recursive" | "prefixes";

/** Direct members come with the page; recursive and prefix expansion are costly, so they wait for a click. */
export function SetMembers({ name, direct, sources }: { name: string; direct?: string[]; sources?: string }) {
  const [mode, setMode] = useState<Mode>("direct");
  const [ip, setIp] = useState<4 | 6 | undefined>(undefined);
  const q = useQuery({
    queryKey: ["members", name, mode, ip, sources],
    queryFn: () => api.members(name, mode === "prefixes" ? { prefixes: true, ip_version: ip, sources } : { recursive: mode === "recursive", sources }),
    enabled: mode !== "direct" || direct === undefined,
    staleTime: 60_000,
  });
  const items = mode === "direct" && direct ? direct : ((mode === "prefixes" ? q.data?.prefixes : q.data?.members) ?? []);
  const total = mode === "direct" && direct ? direct.length : (q.data?.total ?? 0);
  const loading = mode !== "direct" && q.isPending;
  const noun = mode === "prefixes" ? "prefixes" : "members";
  return (
    <Panel
      title={<>{mode === "direct" ? "Direct members" : mode === "recursive" ? "Members, expanded recursively" : "Prefixes"} {!loading && !q.isError && <span className="tnum font-normal text-muted-foreground">{num(total)}</span>}</>}
      actions={
        <div className="flex flex-wrap items-center gap-1">
          {(["direct", "recursive", "prefixes"] as Mode[]).map((m) => (
            <Button key={m} size="sm" variant={mode === m ? "secondary" : "ghost"} aria-pressed={mode === m} onClick={() => setMode(m)}>
              {m === "direct" ? "Direct" : m === "recursive" ? "Expand recursively" : "Expand to prefixes"}
            </Button>
          ))}
          {mode === "prefixes" && (
            <span className="ml-1 flex gap-0.5" role="group" aria-label="Address family">
              {([undefined, 4, 6] as const).map((v) => (
                <button key={v ?? "all"} type="button" aria-pressed={ip === v} onClick={() => setIp(v)} className={cn("h-7 rounded-sm px-1.5 text-xs max-md:h-9", ip === v ? "bg-secondary font-medium" : "text-muted-foreground hover:bg-accent")}>
                  {v ? `IPv${v}` : "All"}
                </button>
              ))}
            </span>
          )}
          <CopyButton text={items.join("\n")} label={`Copy ${noun}`} />
        </div>
      }
    >
      {loading && <div className="space-y-2 p-3" aria-label="Expanding"><Skeleton className="h-16" /><p className="text-xs text-muted-foreground">Expanding {name}. Large sets can take a while.</p></div>}
      {q.isError && mode !== "direct" && <ErrorState error={q.error} retry={() => q.refetch()} />}
      {!loading && !(q.isError && mode !== "direct") && (items.length ? <TokenCloud items={items} total={total} /> : <p className="px-3 py-3 text-sm text-muted-foreground">No {noun} found.</p>)}
    </Panel>
  );
}
