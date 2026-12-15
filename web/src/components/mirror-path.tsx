import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Panel, StateBadge } from "@/components/common";
import type { Follower, SourceStatus, SyncState } from "@/lib/api";
import { ago, num } from "@/lib/format";
import { useBranding } from "@/lib/hooks";
import { cn } from "@/lib/utils";

/** hub: mirrors the upstream and serves its journal; follower: mirrors a hub, the upstream only as fallback. */
type Role = "hub" | "follower" | "direct";

const roleOf = (s: SourceStatus): Role => (s.config.keep_journal ? "hub" : s.config.nrtm_fallback ? "follower" : "direct");

const TONE: Partial<Record<SyncState, string>> = {
  synchronised: "text-good",
  "catching-up": "text-info",
  importing: "text-import",
  degraded: "text-warn",
  offline: "text-bad",
};
const toneOf = (s: SourceStatus) => TONE[s.state] ?? "text-idle";
/** Data moves on a link only while the source is being kept current. */
const flowing = (s: SourceStatus) => s.state === "synchronised" || s.state === "catching-up";

/** Poll intervals as people say them: 5 s, 10 min, 1 h. */
const interval = (sec: number) => (sec < 60 ? `${sec} s` : sec < 3600 ? `${Math.round(sec / 60)} min` : `${+(sec / 3600).toFixed(1)} h`);

/** A host name's first label (fmt.irr.fyi: fmt); an address stays whole. */
const shortName = (host: string) => (/^[\d.]+$|:/.test(host) ? host : host.split(".")[0]);

/** `host:port` without the port. */
const hostOf = (hostPort: string) => hostPort.replace(/:\d+$/, "");

export function isNrtm3(s: SourceStatus) {
  return s.enabled && s.protocol === "v3";
}

function Stop({ title, sub, here, className }: { title: ReactNode; sub?: ReactNode; here?: boolean; className?: string }) {
  return (
    <div className={cn("min-w-0 max-w-56 rounded-md border px-2 py-1 leading-tight", here ? "border-primary/60 bg-primary/8" : "bg-background", className)}>
      <div className="truncate text-xs font-medium">{title}</div>
      {sub && <div className="truncate font-mono text-[0.6875rem] text-muted-foreground">{sub}</div>}
    </div>
  );
}

/** Counts the times `v` went up since mount: a new count replays a link's pulse once. */
function useRises(v: number | null | undefined) {
  const prev = useRef(v);
  const [n, setN] = useState(0);
  useEffect(() => {
    if (v != null && prev.current != null && v > prev.current) setN((x) => x + 1);
    prev.current = v;
  }, [v]);
  return n;
}

/** `pulse` > 0: data just went along this link; a change of value plays the pulse once more. */
function Wire({ tone, live, pulse = 0, dashed, label, delay = 0, className }: { tone: string; live: boolean; pulse?: number; dashed?: boolean; label?: ReactNode; delay?: number; className?: string }) {
  return (
    <div className={cn("flex min-w-6 flex-col justify-center gap-0.5", className)}>
      {label && <span className={cn("truncate text-center text-[0.6875rem] leading-none text-muted-foreground", !dashed && "max-md:hidden")}>{label}</span>}
      <span className={cn("flow-link", live ? tone : "text-idle", dashed && "is-dashed")} style={{ "--flow-delay": `${delay}s` } as CSSProperties}>
        {live && pulse > 0 && <i key={pulse} />}
      </span>
    </div>
  );
}

function FollowerChip({ f, newest, staleAfterMs }: { f: Follower; newest: number | null; staleAfterMs: number }) {
  const behind = newest === null ? null : Math.max(0, newest - f.serial);
  const stale = Date.now() - f.last_seen_ms > staleAfterMs;
  return (
    <li
      className={cn("flex min-w-0 items-baseline gap-1.5 rounded-md border bg-background px-2 py-1 text-xs", stale && "border-dashed opacity-70")}
      title={`${f.agent ?? "A mirror without a name"}: at serial ${f.serial}, last pulled ${new Date(f.last_seen_ms).toISOString()}`}
    >
      <span className={cn("size-1.5 shrink-0 self-center rounded-full", stale ? "bg-idle" : behind ? "bg-info" : "bg-good")} aria-hidden />
      <span className="truncate font-medium">{f.agent ?? <span className="text-muted-foreground">unnamed mirror</span>}</span>
      <span className="tnum ml-auto shrink-0 text-muted-foreground">
        {behind === null ? "" : behind === 0 ? "in step" : `${num(behind)} behind`} · {ago(f.last_seen_ms)}
      </span>
    </li>
  );
}

/** How one source reaches this node: upstream, maybe a hub, and, on a hub, who follows it. */
export function MirrorPath({ s }: { s: SourceStatus }) {
  const node = useBranding().node || "This node";
  const role = roleOf(s);
  const tone = toneOf(s);
  const live = flowing(s);
  const synced = useRises(s.local_serial);
  const fellow = useRises(Math.max(0, ...(s.fan_in?.followers ?? []).map((f) => f.serial)));
  const here = <Stop here title={node} sub={s.local_serial !== null ? `serial ${s.local_serial}` : "no data yet"} />;
  const every = `every ${interval(s.config.poll_interval_seconds)}`;

  if (role === "follower") {
    const fallback = s.via_fallback === true;
    return (
      <div className="grid grid-cols-[minmax(0,auto)_minmax(1.5rem,1fr)_minmax(0,auto)_minmax(1.5rem,1fr)_minmax(0,auto)] items-center gap-x-1.5 gap-y-1">
        <Stop title={hostOf(s.config.nrtm_fallback ?? "")} sub="upstream" />
        <Wire tone={tone} live={live && !fallback} pulse={fallback ? 0 : synced} />
        <Stop title={shortName(hostOf(s.upstream))} sub="hub" className={fallback ? "opacity-60" : undefined} />
        <Wire tone={tone} live={live && !fallback} pulse={fallback ? 0 : synced} delay={1.3} label={`journal, ${every}`} />
        {here}
        <Wire
          className="col-span-3 col-start-2"
          tone="text-warn"
          live={live && fallback}
          pulse={fallback ? synced : 0}
          dashed
          label={fallback ? <span className="text-warn">from the upstream last time: {s.fallback_reason ?? "the hub couldn't serve it"}</span> : "fallback, if the hub can't serve"}
        />
      </div>
    );
  }

  const followers = s.fan_in?.followers ?? [];
  const journal = s.fan_in?.journal ?? null;
  const staleAfter = (s.config.poll_interval_seconds * 2 + 120) * 1000;
  return (
    <div className="grid grid-cols-[minmax(0,auto)_minmax(1.5rem,1fr)_minmax(0,auto)_minmax(1.5rem,1fr)_minmax(0,auto)] items-center gap-x-1.5 gap-y-1">
      <Stop title={hostOf(s.upstream)} sub="upstream" />
      <Wire tone={tone} live={live} pulse={synced} label={every} />
      {role === "hub" ? (
        <>
          <Stop here title={<>{node} <span className="font-normal text-primary">· hub</span></>} sub={journal ? `journal ${journal.oldest}–${journal.newest}` : "journal empty"} />
          <Wire tone={tone} live={live && followers.length > 0} pulse={fellow} label={`${followers.length} following`} />
          {followers.length ? (
            <ul className="col-span-5 flex flex-col gap-1 md:col-span-1">
              {followers.map((f, i) => (
                <FollowerChip key={`${f.agent}-${i}`} f={f} newest={journal?.newest ?? null} staleAfterMs={staleAfter} />
              ))}
            </ul>
          ) : (
            <p className="text-xs text-muted-foreground">No mirror has pulled in the last day.</p>
          )}
        </>
      ) : (
        here
      )}
    </div>
  );
}

/** Every NRTMv3 source's path, and how many upstreams this node talks to itself. */
export function MirrorPaths({ sources }: { sources: SourceStatus[] }) {
  const v3 = sources.filter(isNrtm3);
  if (!v3.some((s) => roleOf(s) !== "direct")) return null;
  const direct = v3.filter((s) => roleOf(s) !== "follower" || s.via_fallback).length;
  const hubbed = v3.filter((s) => roleOf(s) === "hub").length;
  return (
    <Panel
      title="Mirroring paths"
      actions={
        <span className="text-xs text-muted-foreground">
          Polls {direct} of {v3.length} NRTMv3 upstreams itself{hubbed ? `, hub for ${hubbed}` : ""}
        </span>
      }
      bodyClassName="divide-y"
    >
      {v3.map((s) => (
        <div key={s.name} className="grid gap-x-3 gap-y-1.5 px-3 py-2.5 md:grid-cols-[7rem_minmax(0,1fr)] md:items-center">
          <div className="flex items-center gap-2 md:flex-col md:items-start md:gap-0.5">
            <Link to={`/sources/${encodeURIComponent(s.name)}`} className="font-medium underline-offset-2 hover:underline">
              {s.name}
            </Link>
            <StateBadge state={s.state} className="text-xs" />
          </div>
          <MirrorPath s={s} />
        </div>
      ))}
    </Panel>
  );
}
