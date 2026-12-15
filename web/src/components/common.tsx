import type { ReactNode } from "react";
import { AlertTriangle, ArrowDownUp, CheckCircle2, CircleSlash, Clock, Download, PauseCircle, PlugZap, RefreshCw, ServerOff, type LucideIcon } from "lucide-react";
import { isUnreachable, type SyncState } from "@/lib/api";
import { rovLabel } from "@/lib/rpki";
import { cn } from "@/lib/utils";
import { Button } from "./ui/button";

const STATES: Record<SyncState, { icon: LucideIcon; cls: string }> = {
  synchronised: { icon: CheckCircle2, cls: "text-good" },
  "catching-up": { icon: ArrowDownUp, cls: "text-info" },
  importing: { icon: Download, cls: "text-import" },
  degraded: { icon: AlertTriangle, cls: "text-warn" },
  offline: { icon: PlugZap, cls: "text-bad" },
  paused: { icon: PauseCircle, cls: "text-idle" },
  disabled: { icon: CircleSlash, cls: "text-idle" },
  starting: { icon: Clock, cls: "text-idle" },
};

/** Shows the backend's state name verbatim. Nothing in the UI derives a different one. */
export function StateBadge({ state, className, iconOnly }: { state: SyncState; className?: string; iconOnly?: boolean }) {
  const s = STATES[state] ?? STATES.starting;
  const Icon = s.icon;
  return (
    <span className={cn("inline-flex items-center gap-1 font-medium whitespace-nowrap", s.cls, className)}>
      <Icon className="size-3.5 shrink-0" aria-hidden />
      {iconOnly ? <span className="sr-only">{state}</span> : state}
    </span>
  );
}

const ROV_TONE = { good: "text-good", bad: "text-bad", muted: "text-muted-foreground" } as const;

/** An RPKI validation state (a RovState name); null when the route key could not be read. */
export function RovBadge({ state, className }: { state: string | null; className?: string }) {
  if (state == null) return <span className={cn("text-muted-foreground", className)} title="The route key could not be read">unknown</span>;
  const l = rovLabel(state);
  return <span className={cn("font-medium whitespace-nowrap", ROV_TONE[l.tone], className)}>{l.text}</span>;
}

export function OpBadge({ op }: { op: string }) {
  const del = op === "DEL";
  return (
    <span className={cn("inline-block w-9 rounded-sm text-center font-mono text-xs font-medium", del ? "bg-del-bg text-del" : "bg-add-bg text-add")}>{op}</span>
  );
}

export function Empty({ title, children, className }: { title: string; children?: ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-col items-center justify-center gap-1 px-4 py-10 text-center", className)}>
      <p className="text-sm font-medium">{title}</p>
      {children && <div className="max-w-md text-sm text-muted-foreground">{children}</div>}
    </div>
  );
}

export function ErrorState({ error, retry, className }: { error: unknown; retry?: () => void; className?: string }) {
  const down = isUnreachable(error);
  return (
    <div role="alert" className={cn("flex flex-col items-center justify-center gap-2 px-4 py-10 text-center", className)}>
      {down ? <ServerOff className="size-5 text-bad" aria-hidden /> : <AlertTriangle className="size-5 text-warn" aria-hidden />}
      <p className="text-sm font-medium">{down ? "Daemon unreachable" : "The daemon rejected this request"}</p>
      <p className="max-w-md text-sm break-words text-muted-foreground">
        {down ? "Check that irrd is running and that its web listener is reachable from this browser." : error instanceof Error ? error.message : String(error)}
      </p>
      {retry && (
        <Button variant="outline" size="sm" onClick={retry}>
          <RefreshCw /> Try again
        </Button>
      )}
    </div>
  );
}

export function Panel({ title, actions, children, className, bodyClassName }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClassName?: string }) {
  return (
    <section className={cn("rounded-lg border bg-card", className)}>
      {(title || actions) && (
        <header className="flex min-h-9 flex-wrap items-center justify-between gap-2 border-b px-3 py-1.5">
          <h2 className="text-sm font-semibold">{title}</h2>
          {actions}
        </header>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

/** Label and value pairs, for detail views. */
export function Fields({ items, className }: { items: [string, ReactNode][]; className?: string }) {
  return (
    <dl className={cn("grid grid-cols-[minmax(7rem,max-content)_1fr] gap-x-4 gap-y-1", className)}>
      {items.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted-foreground">{k}</dt>
          <dd className="tnum min-w-0 break-words">{v}</dd>
        </div>
      ))}
    </dl>
  );
}
