import type { RpkiStatus, SyncState } from "@/lib/api";
import { ago, duration, num } from "@/lib/format";
import { Fields, Panel, StateBadge } from "./common";

/** Mapped onto the mirror states so it reads like the source table. */
export function rpkiState(r: RpkiStatus): SyncState {
  if (r.importing) return "importing";
  if (r.last_error) return r.roas > 0 ? "degraded" : "offline";
  return r.last_success_ms ? "synchronised" : "starting";
}

/** The RPKI pseudo-source: ROA imports, not NRTM, so it has its own panel rather than a source-table row. */
export function RpkiPanel({ rpki, detailed }: { rpki: RpkiStatus; detailed?: boolean }) {
  const r = rpki;
  const lastImport = r.last_success_ms ? (
    <span title={new Date(r.last_success_ms).toISOString()}>
      {ago(r.last_success_ms)}
      {r.last_duration_secs != null && <span className="text-muted-foreground"> · took {duration(r.last_duration_secs)}</span>}
    </span>
  ) : (
    "never"
  );
  return (
    <Panel title="RPKI" actions={<StateBadge state={rpkiState(r)} />} bodyClassName="space-y-2 p-3 text-sm">
      <Fields
        items={[
          ["ROAs in use", num(r.roas)],
          ["ASPAs", num(r.aspas)],
          [r.validator ? "Last run" : "Last poll", lastImport],
          ["Last change", ago(r.last_change_ms)],
          ["RTR", r.rtr_listen.length ? <span>serial {r.rtr_serial ?? "–"} · {r.rtr_clients ? `${num(r.rtr_clients)} router${r.rtr_clients === 1 ? "" : "s"} connected` : "listening, no routers connected"}</span> : "off"],
          [r.validator ? "Next run" : "Next poll", r.importing ? <span className="text-import">running, started {ago(r.import_started_ms)}</span> : r.next_import_ms ? ago(r.next_import_ms) : "–"],
          ...(detailed
            ? ([
                ["ROA source", <span className="font-mono text-xs break-all">{r.roa_source}</span>],
                ["SLURM", r.slurm_source ? <span className="font-mono text-xs break-all">{r.slurm_source}</span> : "none"],
                ["Interval", duration(r.import_interval_seconds)],
                ["RTR listening", r.rtr_listen.length ? <span className="font-mono text-xs">{r.rtr_listen.join(", ")}</span> : "off"],
              ] as [string, React.ReactNode][])
            : []),
        ]}
      />
      {r.last_error && (
        <p className="break-words text-bad" title={r.last_error_ms ? new Date(r.last_error_ms).toISOString() : undefined}>
          {r.validator ? "Last run failed" : "Last poll failed"} {ago(r.last_error_ms)}{r.roas > 0 ? ", previous ROAs still in use" : ""}: {r.last_error}
        </p>
      )}
    </Panel>
  );
}
