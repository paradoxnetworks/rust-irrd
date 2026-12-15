import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useInfiniteQuery, useQueries } from "@tanstack/react-query";
import { toast } from "sonner";
import { AlertTriangle, ArrowUpToLine, Columns3, Eraser, Filter, History, Pause, Play, Radio, RefreshCw, RotateCw, Waypoints, X } from "lucide-react";
import { Empty, ErrorState } from "@/components/common";
import { EventFilters, FILTER_KEYS, RANGES } from "@/components/event-filters";
import { EventInspector } from "@/components/event-inspector";
import { COLUMN_NAMES, EventTable, ROW_H, ROW_H_PHONE } from "@/components/event-table";
import { SignalStrip } from "@/components/signal-strip";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, SheetContent, DialogTitle } from "@/components/ui/dialog";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Switch } from "@/components/ui/switch";
import { api, type EventRow } from "@/lib/api";
import type { EventFilter } from "@/lib/filter";
import { ago, num, rate, stamp } from "@/lib/format";
import { useKeys, useMediaQuery, useOverview, useUtc } from "@/lib/hooks";
import { BUFFER_CAP, liveStore, type LiveEvent } from "@/lib/live-store";
import { load, save } from "@/lib/storage";
import { cn } from "@/lib/utils";

const PAGE = 500;
/** History rows held in the browser before asking the operator to narrow the filters. */
const HISTORY_CAP = 50_000;

function filterFrom(params: URLSearchParams): EventFilter {
  const v = (k: string) => params.get(k) || undefined;
  const range = v("range");
  const n = (k: string) => {
    const x = Number(params.get(k));
    return params.get(k) && Number.isFinite(x) ? x : undefined;
  };
  return {
    source: v("source"),
    class: v("class"),
    op: v("op"),
    status: v("status"),
    asn: v("asn"),
    prefix: v("prefix"),
    set: v("set"),
    pk: v("pk"),
    q: v("q"),
    since_ms: range && RANGES[range] ? Date.now() - RANGES[range] : n("since_ms"),
    until_ms: range ? undefined : n("until_ms"),
  };
}

function loadColumns(): Record<string, boolean> {
  try {
    const v = JSON.parse(load("irrd.liveColumns") ?? "{}");
    return v && typeof v === "object" ? v : {};
  } catch {
    return {};
  }
}

export default function Live() {
  const [params, setParams] = useSearchParams();
  const mode = params.get("mode") === "history" ? "history" : "live";
  const selected = params.get("event") ? Number(params.get("event")) : null;
  const [showFilters, setShowFilters] = useState(() => matchMedia("(min-width: 768px)").matches);
  const [columns, setColumns] = useState(loadColumns);
  const docked = useMediaQuery("(min-width: 1100px)");

  const update = useCallback(
    (changes: Record<string, string | null>, push = false) => {
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(changes)) {
            if (v) next.set(k, v);
            else next.delete(k);
          }
          return next;
        },
        { replace: !push },
      );
    },
    [setParams],
  );

  const filterKey = FILTER_KEYS.map((k) => params.get(k) ?? "").join("\u0001");
  const open = useCallback((seq: number) => update({ event: String(seq) }), [update]);
  const close = useCallback(() => update({ event: null }), [update]);
  const anyFilter = FILTER_KEYS.some((k) => params.get(k));
  const activeCount = FILTER_KEYS.filter((k) => params.get(k) && k !== "until_ms").length;

  const inspector = selected !== null && Number.isFinite(selected) && <EventInspector seq={selected} onClose={close} onSelect={open} />;

  return (
    <div className="flex h-full min-h-0">
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b bg-card px-3 py-1.5">
          <h1 className="wide text-base font-semibold">Live Updates</h1>
          <div className="flex rounded-md border border-input p-0.5" role="group" aria-label="View">
            <ModeButton active={mode === "live"} onClick={() => update({ mode: null, before_seq: null, ctx: null })}><Radio /> Live</ModeButton>
            <ModeButton active={mode === "history"} onClick={() => update({ mode: "history" })}><History /> History</ModeButton>
          </div>
          <Button variant="outline" size="sm" onClick={() => setShowFilters((v) => !v)} aria-expanded={showFilters}>
            <Filter /> Filters{activeCount > 0 && <span className="rounded-sm bg-primary px-1 text-primary-foreground tnum">{activeCount}</span>}
          </Button>
          <ColumnMenu columns={columns} setColumns={(c) => { setColumns(c); save("irrd.liveColumns", JSON.stringify(c)); }} />
        </header>
        {showFilters && (
          <div className="@container border-b bg-card px-3 py-2">
            <EventFilters params={params} set={(k, v) => update({ [k]: v })} setMany={update} />
          </div>
        )}
        {mode === "live" ? (
          <LivePane
            params={params}
            filterKey={filterKey}
            selected={selected}
            open={open}
            close={close}
            columns={columns}
            anyFilter={anyFilter}
            toHistory={() => update({ mode: "history" })}
            toggleFilters={() => setShowFilters((v) => !v)}
          />
        ) : (
          <HistoryPane
            params={params}
            filterKey={filterKey}
            selected={selected}
            open={open}
            close={close}
            columns={columns}
            update={update}
            anyFilter={anyFilter}
            toLive={() => update({ mode: null, before_seq: null, ctx: null })}
            toggleFilters={() => setShowFilters((v) => !v)}
          />
        )}
      </div>
      {inspector && docked && <aside aria-label="Event inspection" className="w-[min(46%,50rem)] min-w-[26rem] shrink-0 border-l bg-card">{inspector}</aside>}
      {!docked && (
        <Dialog open={!!inspector} onOpenChange={(v) => !v && close()}>
          <SheetContent aria-describedby={undefined}>
            <DialogTitle className="sr-only">Event inspection</DialogTitle>
            {inspector}
          </SheetContent>
        </Dialog>
      )}
    </div>
  );
}

function ModeButton({ active, children, onClick }: { active: boolean; children: ReactNode; onClick: () => void }) {
  return (
    <button type="button" aria-pressed={active} onClick={onClick} className={cn("inline-flex h-6 items-center gap-1 rounded-sm px-2 text-xs font-medium max-md:h-8 [&_svg]:size-3.5", active ? "bg-secondary" : "text-muted-foreground hover:text-foreground")}>
      {children}
    </button>
  );
}

function ColumnMenu({ columns, setColumns }: { columns: Record<string, boolean>; setColumns: (c: Record<string, boolean>) => void }) {
  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="sm" className="max-md:hidden"><Columns3 /> Columns</Button>
      </PopoverTrigger>
      <PopoverContent className="w-40 p-1">
        {Object.entries(COLUMN_NAMES).map(([id, name]) => (
          <label key={id} className="flex cursor-pointer items-center gap-2 rounded-sm px-1.5 py-1 text-xs hover:bg-accent">
            <Checkbox checked={columns[id] !== false} disabled={id === "pk"} onCheckedChange={(c) => setColumns({ ...columns, [id]: !!c })} /> {name}
          </label>
        ))}
      </PopoverContent>
    </Popover>
  );
}

// ---------- live ----------

function StreamStatus() {
  const s = liveStore.status;
  if (s === "live") return <span className="inline-flex items-center gap-1.5 font-medium text-good"><i className="live-dot inline-block size-2 rounded-full bg-[var(--state-good)]" aria-hidden /> Connected</span>;
  if (s === "reconnecting") {
    const wait = liveStore.retryAt ? Math.max(0, Math.ceil((liveStore.retryAt - Date.now()) / 1000)) : 0;
    return (
      <span className="inline-flex items-center gap-1.5 font-medium text-bad">
        <RotateCw className="size-3.5" aria-hidden /> Stream lost, retry {liveStore.attempts} in {wait} s
        <button type="button" className="underline underline-offset-2" onClick={liveStore.retryNow}>Retry now</button>
      </span>
    );
  }
  if (s === "suspended") return <span className="text-muted-foreground">Suspended while this tab is hidden</span>;
  return <span className="text-muted-foreground">Connecting to the stream</span>;
}

function LivePane({ params, filterKey, selected, open, close, columns, anyFilter, toHistory, toggleFilters }: { params: URLSearchParams; filterKey: string; selected: number | null; open: (s: number) => void; close: () => void; columns: Record<string, boolean>; anyFilter: boolean; toHistory: () => void; toggleFilters: () => void }) {
  const version = useSyncExternalStore(liveStore.subscribe, liveStore.getVersion);
  const scroller = useRef<HTMLDivElement>(null);
  const [follow, setFollow] = useState(true);
  const [missed, setMissed] = useState(0);
  const [cursor, setCursor] = useState<number | null>(null);
  const phone = useMediaQuery("(max-width: 767px)");
  const rowH = phone ? ROW_H_PHONE : ROW_H;
  const seen = useRef({ added: 0, epoch: -1 });
  const autoStopped = useRef(false);
  const store = liveStore;

  useEffect(() => store.start(), [store]);

  useEffect(() => {
    store.setFilter(filterFrom(params));
    if (!params.get("range")) return;
    // A rolling window keeps rolling while nothing else changes.
    const t = setInterval(() => store.setFilter(filterFrom(params)), 30_000);
    return () => clearInterval(t);
    // params is read through filterKey so unrelated URL changes (the open event) do not refilter.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterKey, store]);

  // New rows go in at the top. Hold what's on screen still unless following.
  useLayoutEffect(() => {
    const el = scroller.current;
    if (!el) return;
    const prev = seen.current;
    const added = store.viewEpoch === prev.epoch ? store.viewAdded - prev.added : 0;
    seen.current = { added: store.viewAdded, epoch: store.viewEpoch };
    if (follow) {
      if (el.scrollTop !== 0) el.scrollTop = 0;
    } else if (added > 0) {
      el.scrollTop += added * rowH;
      setMissed((m) => m + added);
    }
  }, [version, follow, rowH, store]);

  const onScroll = useCallback(() => {
    const el = scroller.current;
    if (!el) return;
    if (el.scrollTop > rowH * 2) {
      setFollow((f) => {
        if (f) autoStopped.current = true;
        return false;
      });
    } else if (el.scrollTop === 0 && autoStopped.current) {
      autoStopped.current = false;
      setFollow(true);
      setMissed(0);
    }
  }, [rowH]);

  const jumpToLatest = () => {
    autoStopped.current = false;
    setFollow(true);
    setMissed(0);
    if (scroller.current) scroller.current.scrollTop = 0;
  };

  const view = store.view;
  const count = view.length;
  const getRow = useCallback((i: number): LiveEvent | undefined => store.view[store.view.length - 1 - i], [store]);
  // getRow reads the store directly; the version in the key makes the visible window refresh.
  const getRowVersioned = useMemo(() => (i: number) => getRow(i), [getRow, version]); // eslint-disable-line react-hooks/exhaustive-deps

  const move = (delta: number) => {
    if (!count) return;
    const idx = cursor === null ? -1 : findDesc(view, cursor);
    const next = Math.max(0, Math.min(count - 1, idx + delta));
    const e = getRow(next);
    if (!e) return;
    setCursor(e.seq);
    if (selected !== null) open(e.seq);
    const el = scroller.current;
    if (el) {
      const top = next * rowH;
      if (next > 0 && follow) {
        autoStopped.current = true;
        setFollow(false);
      }
      if (top < el.scrollTop) el.scrollTop = top;
      else if (top + rowH * 2 > el.scrollTop + el.clientHeight) el.scrollTop = top + rowH * 2 - el.clientHeight;
    }
  };

  useKeys({
    " ": () => store.setPaused(!store.paused),
    a: () => (follow ? (setFollow(false), (autoStopped.current = false)) : jumpToLatest()),
    c: () => store.clear(),
    h: toHistory,
    f: toggleFilters,
    j: () => move(1),
    k: () => move(-1),
    Enter: () => cursor !== null && open(cursor),
    Escape: () => selected !== null && close(),
  });

  const rates = store.rates();
  const dropped = store.droppedUnacknowledged;

  return (
    <>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b bg-card px-3 py-1 text-xs">
        <span aria-live="polite"><StreamStatus /></span>
        <span className="tnum" title="Mean over the last 10 seconds">
          <strong className="font-semibold">{rate(rates.all)}</strong> events/s
          {anyFilter && <span className="text-muted-foreground"> ({rate(rates.view)} matching)</span>}
        </span>
        <span className="tnum text-muted-foreground" title={`The browser keeps the newest ${num(BUFFER_CAP)} events`}>
          {num(count)} shown{anyFilter && ` of ${num(store.buffer.length)}`} in buffer
        </span>
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          <Button size="sm" variant={store.paused ? "default" : "outline"} onClick={() => store.setPaused(!store.paused)} title="Space">
            {store.paused ? <><Play /> Resume{store.held.length > 0 && <span className="tnum"> ({num(store.held.length)} held)</span>}</> : <><Pause /> Pause</>}
          </Button>
          <label className="flex items-center gap-1.5 px-1 select-none" title="a">
            <Switch checked={follow} onCheckedChange={(v) => (v ? jumpToLatest() : (setFollow(false), (autoStopped.current = false)))} aria-label="Auto-scroll" />
            Auto-scroll
          </label>
          <Button size="sm" variant="ghost" onClick={() => store.clear()} title="c"><Eraser /> Clear</Button>
        </div>
      </div>

      {store.paused && (
        <p role="status" className="border-b bg-secondary px-3 py-1 text-xs">
          Paused. The stream is still connected and new events are held{store.heldDiscarded > 0 ? `; the oldest ${num(store.heldDiscarded)} were discarded to stay within ${num(BUFFER_CAP)}` : ""}.
        </p>
      )}
      {dropped > 0 && (
        <div role="alert" className="flex flex-wrap items-center gap-2 border-b border-warn/50 bg-del-bg px-3 py-1 text-xs">
          <AlertTriangle className="size-3.5 shrink-0 text-warn" aria-hidden />
          <span>
            <strong className="font-semibold tnum">{num(dropped)}</strong> notifications dropped by the server because this view could not keep up{store.droppedAt && <>, most recently {ago(store.droppedAt)}</>}. The updates themselves were applied and stay in history.
          </span>
          <span className="ml-auto flex gap-1">
            <Button size="sm" variant="outline" disabled={store.recovering} onClick={() => void store.recoverDropped().then(() => toast.success(`Loaded ${num(store.recovered ?? 0)} missed events from history`), (e) => toast.error(e instanceof Error ? e.message : "Loading from history failed"))}><RefreshCw /> {store.recovering ? "Loading" : "Load from history"}</Button>
            <Button size="sm" variant="ghost" onClick={() => store.dismissDropped()}>Dismiss</Button>
          </span>
        </div>
      )}
      {store.gap && (
        <div role="status" className="flex flex-wrap items-center gap-2 border-b bg-secondary px-3 py-1 text-xs">
          <Waypoints className="size-3.5 shrink-0" aria-hidden />
          <span>More events arrived during the outage than could be loaded here. Sequences {store.gap.after + 1} to {store.gap.before - 1} are in history.</span>
          <Link className="underline underline-offset-2" to={`/live?mode=history&before_seq=${store.gap.before}`}>Open in history</Link>
        </div>
      )}
      <SignalStrip version={version} />

      <div className="relative flex min-h-0 flex-1 flex-col">
        {count > 0 ? (
          <EventTable
            count={count}
            getRow={getRowVersioned}
            scrollRef={scroller}
            selected={selected}
            cursor={cursor}
            onOpen={(s) => { setCursor(s); open(s); }}
            visibility={columns}
            withDate={false}
            onScroll={onScroll}
            ariaLabel="Live update events, newest first"
            animate={rates.all < 20}
            compact={selected !== null}
          />
        ) : (
          <LiveEmpty anyFilter={anyFilter} buffered={store.buffer.length} toHistory={toHistory} />
        )}
        {!follow && missed > 0 && (
          <button type="button" onClick={jumpToLatest} className="absolute top-8 left-1/2 z-20 inline-flex -translate-x-1/2 items-center gap-1.5 rounded-full border bg-popover px-3 py-1 text-xs font-medium shadow-md hover:bg-accent">
            <ArrowUpToLine className="size-3.5" aria-hidden /> <span className="tnum">{num(missed)}</span> new, jump to latest
          </button>
        )}
      </div>
    </>
  );
}

/** Index in newest-first order, given a view stored ascending by seq. */
function findDesc(view: LiveEvent[], seq: number) {
  let lo = 0;
  let hi = view.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (view[mid].seq === seq) return view.length - 1 - mid;
    if (view[mid].seq < seq) lo = mid + 1;
    else hi = mid - 1;
  }
  return -1;
}

function LiveEmpty({ anyFilter, buffered, toHistory }: { anyFilter: boolean; buffered: number; toHistory: () => void }) {
  const status = liveStore.status;
  if (status === "reconnecting") {
    return <ErrorState error={new Error("The live stream is down")} className="flex-1" retry={liveStore.retryNow} />;
  }
  if (anyFilter && buffered > 0) {
    return (
      <Empty title="No buffered events match these filters" className="flex-1">
        <p>New matching events appear here as they arrive. {num(buffered)} events are in the buffer.</p>
        <Button variant="outline" size="sm" className="mt-2" onClick={toHistory}><History /> Search history with these filters</Button>
      </Empty>
    );
  }
  return (
    <Empty title={status === "live" ? "Waiting for the next update" : "Connecting to the live stream"} className="flex-1">
      {status === "live" && "Events appear here as soon as a source applies them."}
    </Empty>
  );
}

// ---------- history ----------

function HistoryPane({ params, filterKey, selected, open, close, columns, update, anyFilter, toLive, toggleFilters }: { params: URLSearchParams; filterKey: string; selected: number | null; open: (s: number) => void; close: () => void; columns: Record<string, boolean>; update: (c: Record<string, string | null>, push?: boolean) => void; anyFilter: boolean; toLive: () => void; toggleFilters: () => void }) {
  const scroller = useRef<HTMLDivElement>(null);
  const beforeSeq = params.get("before_seq") ? Number(params.get("before_seq")) : undefined;
  const ctx = params.get("ctx");
  const [refreshedAt, setRefreshedAt] = useState(Date.now());
  const [cursor, setCursor] = useState<number | null>(null);
  const phone = useMediaQuery("(max-width: 767px)");
  const rowH = phone ? ROW_H_PHONE : ROW_H;
  const { utc } = useUtc();

  const q = useInfiniteQuery({
    queryKey: ["history", filterKey, beforeSeq, refreshedAt],
    initialPageParam: beforeSeq,
    queryFn: ({ pageParam, signal }) => {
      const f = filterFrom(params);
      return api.events({ ...f, before_seq: pageParam, limit: PAGE } as Record<string, string | number | undefined>, signal);
    },
    getNextPageParam: (last) => {
      if (last.next_before_seq === null) return undefined;
      // A short page means the scan ended, unless it stopped at the daemon's scan limit.
      if (last.events.length < PAGE && !last.scan_limit_reached) return undefined;
      return last.next_before_seq;
    },
    staleTime: Infinity,
  });

  const rows = useMemo<EventRow[]>(() => q.data?.pages.flatMap((p) => p.events) ?? [], [q.data]);
  const lastPage = q.data?.pages[q.data.pages.length - 1];
  const scanStopped = !!lastPage?.scan_limit_reached && q.hasNextPage;
  const atCap = rows.length >= HISTORY_CAP;
  const getRow = useCallback((i: number) => rows[i], [rows]);

  const onScroll = () => {
    const el = scroller.current;
    if (!el || !q.hasNextPage || q.isFetchingNextPage || scanStopped || atCap) return;
    if (el.scrollTop + el.clientHeight > el.scrollHeight - rowH * 60) void q.fetchNextPage();
  };

  // A filter that matches sparsely may give a page too short to scroll: keep loading until it can.
  useEffect(() => {
    const el = scroller.current;
    if (el && q.hasNextPage && !q.isFetching && !scanStopped && !atCap && el.scrollHeight <= el.clientHeight + rowH * 4) void q.fetchNextPage();
  }, [rows.length, q.hasNextPage, q.isFetching, scanStopped, atCap, rowH]); // eslint-disable-line react-hooks/exhaustive-deps

  const move = (delta: number) => {
    if (!rows.length) return;
    const idx = cursor === null ? -1 : rows.findIndex((e) => e.seq === cursor);
    const next = Math.max(0, Math.min(rows.length - 1, idx + delta));
    setCursor(rows[next].seq);
    if (selected !== null) open(rows[next].seq);
    const el = scroller.current;
    if (el) {
      const top = next * rowH;
      if (top < el.scrollTop) el.scrollTop = top;
      else if (top + rowH * 2 > el.scrollTop + el.clientHeight) el.scrollTop = top + rowH * 2 - el.clientHeight;
    }
  };

  useKeys({
    h: toLive,
    f: toggleFilters,
    j: () => move(1),
    k: () => move(-1),
    Enter: () => cursor !== null && open(cursor),
    Escape: () => selected !== null && close(),
    r: () => setRefreshedAt(Date.now()),
  });

  return (
    <>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b bg-card px-3 py-1 text-xs">
        <QueryChips update={update} />
        <span className="ml-auto flex items-center gap-2">
          <span className="tnum text-muted-foreground" aria-live="polite">
            {q.isPending ? "Searching retained history" : `${num(rows.length)} events loaded`}
            {q.isFetchingNextPage && ", loading more"}
          </span>
          <Button size="sm" variant="ghost" onClick={() => setRefreshedAt(Date.now())} title="Run again from the newest event (r)"><RefreshCw /> Refresh</Button>
        </span>
      </div>
      {beforeSeq !== undefined && (
        <div className="flex flex-wrap items-center gap-2 border-b bg-secondary px-3 py-1 text-xs">
          <History className="size-3.5 shrink-0" aria-hidden />
          <span className="min-w-0 break-words">
            {ctx ? <>Updates up to the moment of: <strong className="font-medium">{ctx}</strong></> : <>Showing events before sequence {beforeSeq}.</>}
          </span>
          <button type="button" className="ml-auto inline-flex items-center gap-1 underline underline-offset-2" onClick={() => update({ before_seq: null, ctx: null })}><X className="size-3" aria-hidden /> Back to newest</button>
        </div>
      )}
      <div className="relative flex min-h-0 flex-1 flex-col">
        {q.isError && !rows.length ? (
          <ErrorState error={q.error} retry={() => q.refetch()} className="flex-1" />
        ) : !q.isPending && !rows.length && !q.hasNextPage ? (
          <Empty title={anyFilter ? "No retained events match these filters" : "No events retained yet"} className="flex-1">
            {anyFilter ? "Widen the time range or remove a filter." : "Events are recorded as sources apply updates. A snapshot import adds none."}
          </Empty>
        ) : (
          <EventTable
            count={rows.length}
            getRow={getRow}
            scrollRef={scroller}
            selected={selected}
            cursor={cursor}
            onOpen={(s) => { setCursor(s); open(s); }}
            visibility={columns}
            withDate
            onScroll={onScroll}
            ariaLabel="Retained update events, newest first"
            compact={selected !== null}
          />
        )}
        {!q.isPending && (
          <HistoryFoot rows={rows} scanStopped={scanStopped} atCap={atCap} more={q.hasNextPage} fetching={q.isFetchingNextPage} fetchMore={() => void q.fetchNextPage()} failed={q.isFetchNextPageError} utc={utc} />
        )}
      </div>
    </>
  );
}

function HistoryFoot({ rows, scanStopped, atCap, more, fetching, fetchMore, failed, utc }: { rows: EventRow[]; scanStopped: boolean; atCap: boolean; more: boolean; fetching: boolean; fetchMore: () => void; failed: boolean; utc: boolean }) {
  const oldest = rows[rows.length - 1];
  let text: ReactNode = null;
  let action: ReactNode = null;
  if (failed) {
    text = "Loading more failed.";
    action = <Button size="sm" variant="outline" onClick={fetchMore}>Try again</Button>;
  } else if (scanStopped) {
    text = "The daemon stopped at its scan limit before finding more matches.";
    action = <Button size="sm" variant="outline" disabled={fetching} onClick={fetchMore}>Scan older events</Button>;
  } else if (atCap) {
    text = `Stopped at ${num(HISTORY_CAP)} rows. Narrow the filters to go further back.`;
  } else if (!more && rows.length) {
    text = <>Start of retained history for these filters{oldest && <>: {stamp(oldest.ts_ms, utc)}</>}.</>;
  }
  if (!text) return null;
  return (
    <div className="flex flex-wrap items-center gap-2 border-t bg-card px-3 py-1 text-xs text-muted-foreground">
      <span>{text}</span>
      {action}
    </div>
  );
}

const QUERY_BASE = Object.fromEntries(FILTER_KEYS.map((k) => [k, null])) as Record<string, string | null>;

function QueryChips({ update }: { update: (c: Record<string, string | null>, push?: boolean) => void }) {
  const o = useOverview().data;
  const apply = (c: Record<string, string>) => update({ ...QUERY_BASE, before_seq: null, ctx: null, ...c }, true);
  const chip = "rounded-sm border px-1.5 py-0.5 hover:bg-accent max-md:py-1.5";
  return (
    <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Common questions">
      {o?.sources.map((s) => (
        <button key={s.name} type="button" className={chip} onClick={() => apply({ source: s.name, range: "1h" })}>{s.name}, last hour</button>
      ))}
      <button type="button" className={chip} onClick={() => apply({ class: "route,route6", op: "DEL", range: "24h" })}>Routes deleted, 24 hours</button>
      <button type="button" className={chip} onClick={() => apply({ class: "as-set" })}>AS-SET updates</button>
      <button type="button" className={chip} onClick={() => apply({ status: "Rejected" })}>Rejected updates</button>
      <SyncErrorsChip className={chip} />
    </div>
  );
}

function SyncErrorsChip({ className }: { className: string }) {
  const o = useOverview().data;
  const [isOpen, setOpen] = useState(false);
  const { utc } = useUtc();
  const names = o?.sources.map((s) => s.name) ?? [];
  const results = useQueries({
    queries: names.map((n) => ({ queryKey: ["source", n, "history"], queryFn: () => api.sourceHistory(n), enabled: isOpen, staleTime: 5000 })),
  });
  const failures = results
    .flatMap((r, i) => (r.data ?? []).filter((x) => !x.ok).map((x) => ({ ...x, source: names[i] })))
    .sort((a, b) => b.ts_ms - a.ts_ms)
    .slice(0, 20);
  const loading = results.some((r) => r.isPending);
  return (
    <Popover open={isOpen} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button type="button" className={className}>Before a sync error</button>
      </PopoverTrigger>
      <PopoverContent className="w-96 max-w-[calc(100vw-2rem)] p-1 text-xs">
        {loading && <p className="p-2 text-muted-foreground">Loading sync history</p>}
        {!loading && failures.length === 0 && <p className="p-2 text-muted-foreground">No failed syncs in the history the daemon retains.</p>}
        {failures.map((f) => (
          <Link
            key={`${f.source}-${f.ts_ms}`}
            onClick={() => setOpen(false)}
            className={cn("block rounded-sm px-2 py-1 hover:bg-accent", f.last_event_seq === null && "pointer-events-none opacity-60")}
            to={f.last_event_seq === null ? "#" : `/live?mode=history&before_seq=${f.last_event_seq + 1}&ctx=${encodeURIComponent(`Sync error on ${f.source}: ${f.message}`)}`}
          >
            <span className="font-medium">{f.source}</span> <span className="text-muted-foreground">{stamp(f.ts_ms, utc)}</span>
            <span className="block truncate" title={f.message}>{f.message}</span>
          </Link>
        ))}
      </PopoverContent>
    </Popover>
  );
}
