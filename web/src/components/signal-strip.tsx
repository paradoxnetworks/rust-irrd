import { useEffect, useRef, useState } from "react";
import { liveStore, STRIP_WINDOW } from "@/lib/live-store";
import { clock, num } from "@/lib/format";
import { useTheme, useUtc } from "@/lib/hooks";

/**
 * The signal trace: one column per second, ADDs above the line and DELs below, like a seismograph.
 * Canvas rather than SVG because it redraws on every flush while the stream is busy.
 * Counts are of events in the browser buffer that match the current filters.
 */
export function SignalStrip({ version }: { version: number }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [hover, setHover] = useState<{ x: number; sec: number } | null>(null);
  const { resolved } = useTheme();
  const { utc } = useUtc();

  useEffect(() => {
    const el = box.current!;
    const ro = new ResizeObserver(() => setWidth(el.clientWidth));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const H = 56;
  const seconds = Math.min(STRIP_WINDOW, Math.max(60, Math.floor(width / 3)));
  const now = Math.floor(Date.now() / 1000);

  useEffect(() => {
    const c = canvas.current;
    if (!c || !width) return;
    const dpr = devicePixelRatio || 1;
    if (c.width !== width * dpr || c.height !== H * dpr) {
      c.width = width * dpr;
      c.height = H * dpr;
    }
    const g = c.getContext("2d")!;
    const css = getComputedStyle(document.documentElement);
    const add = css.getPropertyValue("--chart-1");
    const del = css.getPropertyValue("--chart-2");
    const line = css.getPropertyValue("--input");
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, width, H);
    let peak = 1;
    for (let s = now - seconds; s <= now; s++) {
      const b = liveStore.buckets.get(s);
      if (b) peak = Math.max(peak, b.add, b.del);
    }
    const mid = H / 2;
    const half = mid - 2;
    const barW = width / seconds;
    const w = Math.max(1, barW - (barW > 3 ? 1 : 0));
    // Square-root scale: a single ADD stays visible next to a burst of thousands.
    const scale = (n: number) => Math.max(1.5, (Math.sqrt(n) / Math.sqrt(peak)) * half);
    for (let s = now - seconds; s <= now; s++) {
      const b = liveStore.buckets.get(s);
      if (!b) continue;
      const x = ((s - (now - seconds)) / seconds) * width;
      if (b.add) {
        g.fillStyle = add;
        const h = scale(b.add);
        g.fillRect(x, mid - h - 0.5, w, h);
      }
      if (b.del) {
        g.fillStyle = del;
        const h = scale(b.del);
        g.fillRect(x, mid + 0.5, w, h);
      }
    }
    g.fillStyle = line;
    g.fillRect(0, mid - 0.5, width, 1);
  }, [version, width, resolved, now, seconds]);

  const b = hover ? liveStore.buckets.get(hover.sec) : undefined;
  let totalAdd = 0;
  let totalDel = 0;
  for (const v of liveStore.buckets.values()) {
    totalAdd += v.add;
    totalDel += v.del;
  }
  const label = seconds >= 120 ? `${Math.round(seconds / 60)} min` : `${seconds} s`;

  return (
    <div className="border-b bg-card px-3 pt-1.5 pb-1">
      <div className="mb-0.5 flex flex-wrap items-center justify-between gap-x-3 text-xs text-muted-foreground">
        <span>Events per second, last {label} (square-root scale)</span>
        <span className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1"><i className="inline-block size-2 rounded-[2px] bg-[var(--chart-1)]" /> ADD above</span>
          <span className="inline-flex items-center gap-1"><i className="inline-block size-2 rounded-[2px] bg-[var(--chart-2)]" /> DEL below</span>
        </span>
      </div>
      <div
        ref={box}
        className="relative"
        style={{ height: H }}
        role="img"
        aria-label={`Live event trace: ${totalAdd} ADD and ${totalDel} DEL events in the last ${STRIP_WINDOW / 60} minutes among buffered events that match the filters.`}
        onMouseMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          const x = e.clientX - r.left;
          setHover({ x, sec: now - seconds + Math.floor((x / r.width) * seconds) });
        }}
        onMouseLeave={() => setHover(null)}
      >
        <canvas ref={canvas} className="block" style={{ width: "100%", height: H }} />
        {hover && (
          <div
            className="pointer-events-none absolute top-0 z-10 rounded-md border bg-popover px-2 py-1 text-xs whitespace-nowrap shadow-md tnum"
            style={hover.x > width / 2 ? { right: width - hover.x + 8 } : { left: hover.x + 8 }}
          >
            <div className="text-muted-foreground">{clock(hover.sec * 1000, utc)}</div>
            <div>{num(b?.add ?? 0)} ADD</div>
            <div>{num(b?.del ?? 0)} DEL</div>
          </div>
        )}
      </div>
    </div>
  );
}
