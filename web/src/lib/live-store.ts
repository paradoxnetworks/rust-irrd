import { api, type EventRow } from "./api";
import { compileFilter, type EventFilter } from "./filter";

export type StreamStatus = "idle" | "connecting" | "live" | "reconnecting" | "suspended";

/** Events kept in the browser. At 200 bytes each this stays near 10 MB however long the page stays open. */
export const BUFFER_CAP = 20_000;
const FLUSH_MS = 200;
/** The daemon sends a keep-alive comment every 15 s; silence for this long means the connection is dead. */
const WATCHDOG_MS = 40_000;
const SUSPEND_HIDDEN_MS = 60_000;
const BACKFILL_PAGE = 2000;
const BACKFILL_PAGES = 3;
const STRIP_SECONDS = 300;

export interface LiveEvent extends EventRow {
  /** Arrival time, set for events that came over the stream and not from history. */
  _at?: number;
}

export interface Bucket {
  add: number;
  del: number;
}

const NO_FILTER = () => true;

/**
 * The live feed, held outside React so that stream volume never drives render volume.
 * Components re-read it at most once per flush.
 */
class LiveStore {
  /** Ascending by seq. Rows render newest first by indexing from the end. */
  buffer: LiveEvent[] = [];
  view: LiveEvent[] = [];
  /** Total rows ever added to `view` since the last rebuild; lets the table hold its scroll position. */
  viewAdded = 0;
  viewEpoch = 0;
  held: LiveEvent[] = [];
  heldDiscarded = 0;
  paused = false;
  status: StreamStatus = "idle";
  retryAt: number | null = null;
  attempts = 0;
  connectedAt: number | null = null;
  received = 0;
  droppedTotal = 0;
  droppedAt: number | null = null;
  droppedAcknowledged = 0;
  recovering = false;
  recovered: number | null = null;
  /** The reconnect gap was too large to load; older events between these seqs are only in history. */
  gap: { after: number; before: number } | null = null;
  buckets = new Map<number, Bucket>();
  version = 0;

  private pending: LiveEvent[] = [];
  private listeners = new Set<() => void>();
  private predicate: (e: EventRow) => boolean = NO_FILTER;
  private highWater = 0;
  private clearedTo = 0;
  private dropFloor = 0;
  private flushTimer: ReturnType<typeof setTimeout> | null = null;
  private retryTimer: ReturnType<typeof setTimeout> | null = null;
  private hideTimer: ReturnType<typeof setTimeout> | null = null;
  private watchdog: ReturnType<typeof setTimeout> | null = null;
  private abort: AbortController | null = null;
  private rateAll = new Map<number, number>();
  private rateView = new Map<number, number>();
  private started = false;

  subscribe = (fn: () => void) => {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  };
  getVersion = () => this.version;

  private notify() {
    this.version++;
    for (const l of this.listeners) l();
  }

  start() {
    if (this.started) return;
    this.started = true;
    document.addEventListener("visibilitychange", this.onVisibility);
    window.addEventListener("online", this.retryNow);
    // Tick so the rate counter decays to zero after a burst, with no new events to trigger it.
    setInterval(() => {
      if (this.rateAll.size || this.buckets.size) this.notify();
    }, 1000);
    this.connect();
  }

  // ---------- connection ----------

  retryNow = () => {
    if (this.status === "reconnecting") this.connect();
  };

  private onVisibility = () => {
    // Browsers allow six HTTP/1.1 connections per host: tabs left in the background must not use them up.
    if (document.hidden) {
      this.hideTimer = setTimeout(() => {
        this.status = "suspended";
        this.abort?.abort();
        this.notify();
      }, SUSPEND_HIDDEN_MS);
    } else {
      if (this.hideTimer) clearTimeout(this.hideTimer);
      if (this.status === "suspended") this.connect();
    }
  };

  private armWatchdog() {
    if (this.watchdog) clearTimeout(this.watchdog);
    this.watchdog = setTimeout(() => this.abort?.abort(), WATCHDOG_MS);
  }

  private async connect() {
    if (this.retryTimer) clearTimeout(this.retryTimer);
    this.abort?.abort();
    const abort = new AbortController();
    this.abort = abort;
    this.retryAt = null;
    if (this.status !== "reconnecting") this.status = "connecting";
    this.notify();
    // A proxy may hold the response open until the first event, which can be a minute away: never make the first paint wait for it.
    if (this.highWater === 0) void this.backfill();
    try {
      this.armWatchdog();
      const res = await fetch("/api/events/stream", { signal: abort.signal, headers: { Accept: "text/event-stream" }, cache: "no-store" });
      const type = res.headers.get("content-type") ?? "";
      if (!res.ok || !res.body || !type.startsWith("text/event-stream")) throw new Error(`HTTP ${res.status}`);
      this.status = "live";
      this.attempts = 0;
      this.connectedAt = Date.now();
      this.notify();
      if (this.highWater !== 0) void this.backfill();
      await this.read(res.body, abort);
    } catch {
      /* Handled below: every way out of the read loop leads to a retry. */
    }
    if (this.watchdog) clearTimeout(this.watchdog);
    if (this.abort !== abort || (this.status as StreamStatus) === "suspended") return;
    this.scheduleRetry();
  }

  private scheduleRetry() {
    this.attempts++;
    const delay = Math.min(30_000, 1000 * 2 ** (this.attempts - 1)) * (0.75 + Math.random() * 0.5);
    this.status = "reconnecting";
    this.retryAt = Date.now() + delay;
    this.retryTimer = setTimeout(() => this.connect(), delay);
    this.notify();
  }

  private async read(body: ReadableStream<Uint8Array>, abort: AbortController) {
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let text = "";
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done || abort.signal.aborted) return;
        this.armWatchdog();
        text += decoder.decode(value, { stream: true });
        let end: number;
        while ((end = text.indexOf("\n\n")) >= 0) {
          this.onFrame(text.slice(0, end));
          text = text.slice(end + 2);
        }
      }
    } finally {
      void reader.cancel().catch(() => {});
    }
  }

  private onFrame(frame: string) {
    let name = "";
    let data = "";
    for (const line of frame.split("\n")) {
      if (line.startsWith("event:")) name = line.slice(6).trim();
      else if (line.startsWith("data:")) data += line.slice(line[5] === " " ? 6 : 5);
    }
    if (name !== "updates" || !data) return;
    let parsed: { events: EventRow[]; dropped: number };
    try {
      parsed = JSON.parse(data);
    } catch {
      return;
    }
    if (parsed.dropped > 0) {
      if (this.droppedTotal === this.droppedAcknowledged) this.dropFloor = this.highWater;
      this.droppedTotal += parsed.dropped;
      this.droppedAt = Date.now();
      this.recovered = null;
    }
    const now = Date.now();
    const sec = Math.floor(now / 1000);
    for (const e of parsed.events) (e as LiveEvent)._at = now;
    this.rateAll.set(sec, (this.rateAll.get(sec) ?? 0) + parsed.events.length);
    this.received += parsed.events.length;
    for (const e of parsed.events) this.pending.push(e);
    this.scheduleFlush();
  }

  // ---------- history merging ----------

  /** Fill in what happened before the stream opened, or while it was down. */
  private async backfill() {
    const from = this.highWater;
    try {
      if (from === 0) {
        const page = await api.events({ limit: 500 });
        this.mergeHistory(page.events);
        return;
      }
      const got: EventRow[] = [];
      let before: number | undefined;
      for (let i = 0; i < BACKFILL_PAGES; i++) {
        const page = await api.events({ limit: BACKFILL_PAGE, before_seq: before });
        if (i === 0 && page.events.length && page.events[0].seq < from) {
          // The history is older than what we saw: the daemon came back with a different database.
          this.highWater = 0;
          this.clearedTo = 0;
          this.buffer = [];
          this.mergeHistory(page.events);
          return;
        }
        for (const e of page.events) if (e.seq > from) got.push(e);
        const reached = !page.next_before_seq || page.next_before_seq <= from + 1 || page.events.some((e) => e.seq <= from);
        if (reached) {
          this.gap = null;
          break;
        }
        before = page.next_before_seq ?? undefined;
        if (i === BACKFILL_PAGES - 1) this.gap = { after: from, before: page.next_before_seq ?? from };
      }
      this.mergeHistory(got);
    } catch {
      /* The stream still runs. The next reconnect, or the history view, covers this. */
    }
  }

  /** Fetch from history what the server told us it dropped from the stream. */
  async recoverDropped() {
    this.recovering = true;
    this.notify();
    const from = this.dropFloor;
    const have = new Set(this.buffer.map((e) => e.seq));
    const got: EventRow[] = [];
    try {
      let before: number | undefined;
      for (let i = 0; i < BACKFILL_PAGES * 2; i++) {
        const page = await api.events({ limit: BACKFILL_PAGE, before_seq: before });
        for (const e of page.events) if (e.seq > from && !have.has(e.seq)) got.push(e);
        if (!page.next_before_seq || page.next_before_seq <= from) break;
        before = page.next_before_seq;
      }
      this.mergeHistory(got);
      this.recovered = got.length;
      this.droppedAcknowledged = this.droppedTotal;
    } finally {
      this.recovering = false;
      this.notify();
    }
  }

  dismissDropped() {
    this.droppedAcknowledged = this.droppedTotal;
    this.notify();
  }

  private mergeHistory(events: EventRow[]) {
    if (!events.length) return;
    if (this.paused) {
      this.hold(events);
      this.notify();
    } else {
      this.merge(events);
      this.rebuildView();
      this.notify();
    }
  }

  private merge(events: LiveEvent[]) {
    const seen = new Set(this.buffer.map((e) => e.seq));
    const fresh = events.filter((e) => e.seq > this.clearedTo && !seen.has(e.seq));
    this.buffer = this.buffer.concat(fresh).sort((a, b) => a.seq - b.seq);
    if (this.buffer.length > BUFFER_CAP) this.buffer = this.buffer.slice(-BUFFER_CAP);
    const last = this.buffer[this.buffer.length - 1];
    if (last && last.seq > this.highWater) this.highWater = last.seq;
  }

  private hold(events: LiveEvent[]) {
    for (const e of events) this.held.push(e);
    if (this.held.length > BUFFER_CAP) {
      this.heldDiscarded += this.held.length - BUFFER_CAP;
      this.held = this.held.slice(-BUFFER_CAP);
    }
  }

  // ---------- batching ----------

  private scheduleFlush() {
    if (this.flushTimer) return;
    this.flushTimer = setTimeout(() => {
      this.flushTimer = null;
      this.flush();
    }, FLUSH_MS);
  }

  private flush() {
    const batch = this.pending;
    this.pending = [];
    if (batch.length) {
      if (this.paused) this.hold(batch);
      else this.append(batch);
    }
    this.notify();
  }

  private append(batch: LiveEvent[]) {
    let ordered = true;
    let prev = this.highWater;
    for (const e of batch) {
      if (e.seq <= prev) ordered = false;
      prev = e.seq;
    }
    if (!ordered) {
      // Overlaps a history fetch. Rare, so it can take the slow path.
      this.merge(batch);
      this.rebuildView();
      return;
    }
    const sec = Math.floor(Date.now() / 1000);
    let matched = 0;
    for (const e of batch) {
      this.buffer.push(e);
      if (this.predicate(e)) {
        this.view.push(e);
        this.addBucket(e);
        matched++;
      }
    }
    this.highWater = prev;
    this.viewAdded += matched;
    if (matched) this.rateView.set(sec, (this.rateView.get(sec) ?? 0) + matched);
    // Amortised trim: slicing on every batch would copy 20k entries several times a second.
    if (this.buffer.length > BUFFER_CAP * 1.1) this.buffer = this.buffer.slice(-BUFFER_CAP);
    if (this.view.length > BUFFER_CAP * 1.1) this.view = this.view.slice(-BUFFER_CAP);
    this.pruneBuckets();
  }

  private addBucket(e: EventRow) {
    const s = Math.floor(e.ts_ms / 1000);
    let b = this.buckets.get(s);
    if (!b) this.buckets.set(s, (b = { add: 0, del: 0 }));
    if (e.op === "DEL") b.del++;
    else b.add++;
  }

  private pruneBuckets() {
    const floor = Math.floor(Date.now() / 1000) - STRIP_SECONDS - 1;
    for (const k of this.buckets.keys()) {
      if (k >= floor) break;
      this.buckets.delete(k);
    }
  }

  private rebuildView() {
    this.view = this.predicate === NO_FILTER ? this.buffer.slice() : this.buffer.filter(this.predicate);
    this.viewAdded = 0;
    this.viewEpoch++;
    const entries = new Map<number, Bucket>();
    const floor = Math.floor(Date.now() / 1000) - STRIP_SECONDS;
    for (const e of this.view) {
      const s = Math.floor(e.ts_ms / 1000);
      if (s < floor) continue;
      let b = entries.get(s);
      if (!b) entries.set(s, (b = { add: 0, del: 0 }));
      if (e.op === "DEL") b.del++;
      else b.add++;
    }
    this.buckets = entries;
  }

  // ---------- operator controls ----------

  setFilter(f: EventFilter) {
    const any = Object.values(f).some((v) => v !== undefined && v !== "");
    this.predicate = any ? compileFilter(f) : NO_FILTER;
    this.rateView.clear();
    this.rebuildView();
    this.notify();
  }

  setPaused(p: boolean) {
    if (p === this.paused) return;
    this.paused = p;
    if (!p && this.held.length) {
      this.merge(this.held);
      this.held = [];
      this.heldDiscarded = 0;
      this.rebuildView();
    }
    this.notify();
  }

  clear() {
    this.clearedTo = Math.max(this.highWater, ...this.pending.map((e) => e.seq), 0);
    this.highWater = this.clearedTo;
    this.buffer = [];
    this.view = [];
    this.pending = [];
    this.held = [];
    this.heldDiscarded = 0;
    this.buckets = new Map();
    this.gap = null;
    this.viewEpoch++;
    this.viewAdded = 0;
    this.notify();
  }

  /** Mean events per second over the last ten whole seconds. */
  rates() {
    const now = Math.floor(Date.now() / 1000);
    const sum = (m: Map<number, number>) => {
      let t = 0;
      for (const [k, v] of m) {
        if (k < now - 10) m.delete(k);
        else if (k < now) t += v;
      }
      return t / 10;
    };
    return { all: sum(this.rateAll), view: sum(this.rateView) };
  }

  get droppedUnacknowledged() {
    return this.droppedTotal - this.droppedAcknowledged;
  }
}

export const liveStore = new LiveStore();
export const STRIP_WINDOW = STRIP_SECONDS;
