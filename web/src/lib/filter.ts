import type { EventRow } from "./api";

/** The same fields /api/events accepts. */
export interface EventFilter {
  source?: string;
  class?: string;
  op?: string;
  status?: string;
  asn?: string;
  prefix?: string;
  set?: string;
  pk?: string;
  q?: string;
  since_ms?: number;
  until_ms?: number;
}

interface Range {
  v6: boolean;
  first: bigint;
  last: bigint;
}

function parseV4(s: string): bigint | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || (p.length > 1 && p[0] === "0") || Number(p) > 255) return null;
    n = (n << 8n) | BigInt(p);
  }
  return n;
}

function parseV6(s: string): bigint | null {
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return null;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const words = (h: string): number[] | null => {
    if (h === "") return [];
    const out: number[] = [];
    const parts = h.split(":");
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (p.includes(".")) {
        if (i !== parts.length - 1) return null;
        const v4 = parseV4(p);
        if (v4 === null) return null;
        out.push(Number(v4 >> 16n), Number(v4 & 0xffffn));
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return null;
        out.push(parseInt(p, 16));
      }
    }
    return out;
  };
  const head = words(halves[0]);
  const tail = halves.length === 2 ? words(halves[1]) : [];
  if (!head || !tail) return null;
  const count = head.length + tail.length;
  if (halves.length === 1 ? count !== 8 : count > 7) return null;
  const all = [...head, ...new Array(8 - count).fill(0), ...tail];
  return all.reduce((acc, w) => (acc << 16n) | BigInt(w), 0n);
}

/** Prefix::parse: `a.b.c.d/len`, `a:b::/len` or a bare address. Host bits set means not a prefix. */
export function parsePrefix(input: string): Range | null {
  const s = input.trim();
  const slash = s.indexOf("/");
  const ip = slash < 0 ? s : s.slice(0, slash);
  const lenText = slash < 0 ? null : s.slice(slash + 1);
  if (lenText !== null && !/^\d+$/.test(lenText)) return null;
  const v6 = ip.includes(":");
  const net = v6 ? parseV6(ip) : parseV4(ip);
  if (net === null) return null;
  const bits = v6 ? 128 : 32;
  const len = lenText === null ? bits : Number(lenText);
  if (len > bits) return null;
  const host = (1n << BigInt(bits - len)) - 1n;
  if ((net & host) !== 0n) return null;
  return { v6, first: net, last: net | host };
}

/** parse_asn(value, permit_plain = true). */
export function parseAsn(value: string): number | null {
  const v = value.trim();
  const digits = v.slice(0, 2).toLowerCase() === "as" ? v.slice(2) : v;
  const dot = digits.indexOf(".");
  if (dot >= 0) {
    const [hi, lo] = [digits.slice(0, dot), digits.slice(dot + 1)];
    if (!/^\d+$/.test(hi) || !/^\d+$/.test(lo) || Number(hi) > 65535 || Number(lo) > 65535) return null;
    return Number(hi) * 65536 + Number(lo);
  }
  if (!/^\d+$/.test(digits) || Number(digits) > 4294967295) return null;
  return Number(digits);
}

/** The address part of a route-class primary key: `192.0.2.0/24AS65000` to a prefix. */
function pkPrefix(pk: string): Range | null {
  const at = pk.lastIndexOf("AS");
  return parsePrefix(at < 0 ? pk : pk.slice(0, at));
}

/**
 * A client-side copy of `matches()` in crates/irrd-web/src/api.rs. Keep the two in step.
 * Compiled once per filter, because it runs against every live event.
 */
export function compileFilter(f: EventFilter): (e: EventRow) => boolean {
  const upper = (s?: string) => (s ? s.toUpperCase() : "");
  const sources = f.source ? f.source.split(",").map((s) => s.toUpperCase()) : null;
  const classes = f.class ? f.class.split(",") : null;
  const op = upper(f.op);
  const status = upper(f.status);
  const wantAsn = f.asn ? parseAsn(f.asn) : undefined;
  const prefixRaw = f.prefix ?? "";
  const prefixUp = prefixRaw.toUpperCase();
  const want = prefixRaw ? parsePrefix(prefixRaw) : null;
  const set = upper(f.set);
  const pkWant = upper(f.pk);
  const q = f.q ?? "";
  const qUp = q.toUpperCase();
  const { since_ms: since, until_ms: until } = f;

  return (e) => {
    const pkUp = (e.pk ?? "").toUpperCase();
    if (sources && !sources.includes(e.source.toUpperCase())) return false;
    if (classes && !classes.some((c) => c === e.class)) return false;
    if (op && op !== e.op.toUpperCase()) return false;
    if (status && status !== e.status.toUpperCase()) return false;
    if (wantAsn !== undefined && (wantAsn === null || e.origin_asn !== wantAsn)) return false;
    if (prefixRaw) {
      const have = want ? pkPrefix(e.pk ?? "") : null;
      if (want && have && want.v6 === have.v6) {
        const inside = have.first >= want.first && have.last <= want.last;
        const outside = want.first >= have.first && want.last <= have.last;
        if (!inside && !outside) return false;
      } else if (!pkUp.includes(prefixUp)) return false;
    }
    if (set && !((e.class === "as-set" || e.class === "route-set") && pkUp.includes(set))) return false;
    if (pkWant && !pkUp.includes(pkWant)) return false;
    if (qUp) {
      const any =
        pkUp.includes(qUp) ||
        e.source.toUpperCase().includes(qUp) ||
        (e.class ?? "").toUpperCase().includes(qUp) ||
        (e.error ?? "").toUpperCase().includes(qUp) ||
        String(e.serial) === q;
      if (!any) return false;
    }
    if (since !== undefined && e.ts_ms < since) return false;
    if (until !== undefined && e.ts_ms > until) return false;
    return true;
  };
}
