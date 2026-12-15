const int = new Intl.NumberFormat("en-GB");

export const num = (n: number | null | undefined) => (n === null || n === undefined ? "–" : int.format(n));

export function compact(n: number) {
  if (Math.abs(n) >= 1e9) return `${(n / 1e9).toFixed(2)} B`;
  if (Math.abs(n) >= 1e6) return `${(n / 1e6).toFixed(2)} M`;
  if (Math.abs(n) >= 1e4) return `${(n / 1e3).toFixed(1)} k`;
  return int.format(n);
}

export function rate(n: number) {
  if (n === 0) return "0";
  if (n >= 1000) return int.format(Math.round(n));
  if (n >= 10) return n.toFixed(1);
  return n.toFixed(2);
}

export function bytes(n: number) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

export function duration(seconds: number) {
  const s = Math.floor(seconds);
  if (s < 60) return `${s} s`;
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d) return `${d} d ${h} h`;
  if (h) return `${h} h ${m} min`;
  return `${m} min ${s % 60} s`;
}

export function ms(n: number) {
  if (n < 1) return `${(n * 1000).toFixed(0)} µs`;
  if (n < 1000) return `${n.toFixed(n < 10 ? 2 : 1)} ms`;
  return `${(n / 1000).toFixed(2)} s`;
}

export const latency = (us: number) => ms(us / 1000);

export function ago(tsMs: number | null | undefined, now = Date.now()) {
  if (!tsMs) return "never";
  const s = Math.round((now - tsMs) / 1000);
  if (s < 0) return `in ${duration(-s)}`;
  if (s < 2) return "just now";
  return `${duration(s)} ago`;
}

const p2 = (n: number) => (n < 10 ? `0${n}` : `${n}`);
const p3 = (n: number) => (n < 10 ? `00${n}` : n < 100 ? `0${n}` : `${n}`);

/** Hand-rolled because the live table formats timestamps on every batch; Intl is far slower. */
export function clock(ts: number, utc: boolean, withMs = false) {
  const d = new Date(ts);
  const t = utc
    ? `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`
    : `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
  return withMs ? `${t}.${p3(utc ? d.getUTCMilliseconds() : d.getMilliseconds())}` : t;
}

export function day(ts: number, utc: boolean) {
  const d = new Date(ts);
  return utc
    ? `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())}`
    : `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
}

export const stamp = (ts: number, utc: boolean, withMs = false) => `${day(ts, utc)} ${clock(ts, utc, withMs)}${utc ? " UTC" : ""}`;

export const STATUS_LABEL: Record<string, string> = { Applied: "Applied", NotFound: "Not found", Filtered: "Filtered", Rejected: "Rejected" };
