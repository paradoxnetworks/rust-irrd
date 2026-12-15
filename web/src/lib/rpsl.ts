export type Segment = { text: string; href?: string; kind?: "attr" | "comment" | "link" };

const explore = (q: string) => `/explorer?q=${encodeURIComponent(q)}`;
const objectHref = (source: string, cls: string, pk: string) => `/explorer/object/${encodeURIComponent(source)}/${encodeURIComponent(cls)}/${encodeURIComponent(pk)}`;

const MNTNER = new Set(["mnt-by", "mnt-lower", "mnt-routes", "mnt-ref", "mnt-irt", "mnt-domains", "mnt-nfy-ref"]);
const HANDLE = new Set(["admin-c", "tech-c", "zone-c", "abuse-c"]);
const LIST = new Set(["members", "mp-members", "member-of", "mbrs-by-ref", "origin", "as-set", "route-set", "aut-num", "route", "route6", "rtr-set", "peering-set", "filter-set", "mntner", "person", "role", "nic-hdl"]);
/** Policy text: only the things that are plainly object names become links. */
const POLICY = new Set(["import", "export", "mp-import", "mp-export", "default", "mp-default", "filter", "mp-filter", "peering", "mp-peering", "local-as"]);
const POLICY_TOKEN = /\b(AS\d+(?:\.\d+)?|(?:AS\d+:)*(?:AS|RS|FLTR|PRNG|RTRS)-[A-Za-z0-9_:.-]*[A-Za-z0-9])\b/gi;
const SKIP_VALUE = /^(ANY|AND|OR|NOT|PEERAS|REFINE|EXCEPT)$/i;

function linkTokens(value: string, re: RegExp, href: (t: string) => string): Segment[] {
  const out: Segment[] = [];
  let at = 0;
  for (const m of value.matchAll(re)) {
    const t = m[0];
    if (SKIP_VALUE.test(t)) continue;
    if (m.index > at) out.push({ text: value.slice(at, m.index) });
    out.push({ text: t, href: href(t), kind: "link" });
    at = m.index + t.length;
  }
  if (at < value.length) out.push({ text: value.slice(at) });
  return out;
}

function valueSegments(attr: string, value: string, source: string | null): Segment[] {
  if (MNTNER.has(attr)) return linkTokens(value, /[^\s,]+/g, (t) => (source ? objectHref(source, "mntner", t) : explore(t)));
  if (HANDLE.has(attr) || LIST.has(attr)) return linkTokens(value, /[^\s,]+/g, explore);
  if (POLICY.has(attr)) return linkTokens(value, POLICY_TOKEN, explore);
  if (attr === "source" && source) return [{ text: value, href: `/sources/${encodeURIComponent(value.trim())}`, kind: "link" }];
  return value ? [{ text: value }] : [];
}

function sourceOf(text: string): string | null {
  const m = /^source:\s*([^\s#]+)/im.exec(text);
  return m ? m[1].toUpperCase() : null;
}

export interface RpslLine {
  segments: Segment[];
  /** Offset of each segment within the raw line is implied by order: concatenating `text` gives the line. */
  raw: string;
}

/** Split an object into lines of styled, partly linked segments. Concatenated text always equals the input. */
export function highlight(text: string): RpslLine[] {
  const source = sourceOf(text);
  let attr = "";
  return text
    .replace(/\n$/, "")
    .split("\n")
    .map((raw) => {
      const segments: Segment[] = [];
      let body = raw;
      let comment = "";
      const hash = raw.indexOf("#");
      if (hash >= 0) {
        body = raw.slice(0, hash);
        comment = raw.slice(hash);
      }
      const m = /^([A-Za-z0-9_-]+:)(\s*)(.*)$/.exec(body);
      if (m) {
        attr = m[1].slice(0, -1).toLowerCase();
        segments.push({ text: m[1], kind: "attr" });
        if (m[2]) segments.push({ text: m[2] });
        segments.push(...valueSegments(attr, m[3], source));
      } else if (/^[\s+]/.test(body) && attr) {
        const lead = /^[\s+]*/.exec(body)![0];
        segments.push({ text: lead });
        segments.push(...valueSegments(attr, body.slice(lead.length), source));
      } else if (body) {
        segments.push({ text: body });
      }
      if (comment) segments.push({ text: comment, kind: "comment" });
      return { segments, raw };
    });
}

/** Attributes the daemon's /api/reverse accepts that can point at an object of this class. */
export const REVERSE_ATTRS: Record<string, string[]> = {
  mntner: ["mnt-by"],
  person: ["admin-c", "tech-c", "zone-c"],
  role: ["admin-c", "tech-c", "zone-c"],
  "aut-num": ["origin", "members"],
  "as-set": ["members", "member-of"],
  "route-set": ["members", "member-of"],
  route: ["member-of"],
  route6: ["member-of"],
  "rtr-set": ["members"],
  "inet-rtr": ["members"],
};
