import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { Check, Copy, Download } from "lucide-react";
import { toast } from "sonner";
import { Empty, Panel } from "@/components/common";
import { Page } from "@/components/shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { load, save } from "@/lib/storage";

const LABELS: Record<string, string> = {
  arista: "Arista EOS",
  eos: "Arista EOS (entries only)",
  juniper: "Junos route-filter policy",
  bird: "BIRD",
  routeros6: "RouterOS 6",
  routeros7: "RouterOS 7",
  "ios-xr": "Cisco IOS XR",
  "ext-acl": "Cisco extended ACL (IPv4)",
  cisco: "Cisco IOS",
  json: "JSON",
  "junos-prefix-list": "Junos prefix-list",
  "junos-route-filter-list": "Junos route-filter-list",
  nokia: "Nokia SR OS (classic CLI)",
  "nokia-mdcli": "Nokia SR OS (MD-CLI)",
  srlinux: "Nokia SR Linux",
  huawei: "Huawei",
  "huawei-xpl": "Huawei XPL",
  openbgpd: "OpenBGPD",
  "openbgpd-prefix-set": "OpenBGPD prefix-set",
};

/** What to generate: a prefix list per family, or bgpq4's as-path filters (-f / -G). */
const KINDS = [
  ["v4", "IPv4"],
  ["v6", "IPv6"],
  ["as-path-in", "AS-path in"],
  ["as-path-out", "AS-path out"],
] as const;
type Kind = (typeof KINDS)[number][0];
const isAsPath = (k: string) => k === "as-path-in" || k === "as-path-out";
/** bgpq4 can't aggregate Junos prefix-lists or as-paths. */
const canAggregate = (vendor: string, k: string) => vendor !== "junos-prefix-list" && !isAsPath(k);

function copy(text: string, what: string) {
  navigator.clipboard.writeText(text).then(
    () => toast.success(`${what} copied`),
    () => toast.error("Copying failed: select and copy by hand"),
  );
}

/** A value with a one-click copy button. */
function CopyField({ label, value, hint }: { label: string; value: string; hint?: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-1">
      <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
        <span>{label}</span>
        {hint && <span className="hidden truncate sm:inline">{hint}</span>}
      </div>
      <div className="flex items-stretch gap-1">
        <pre className="min-w-0 flex-1 overflow-x-auto rounded-md border bg-muted/50 px-2.5 py-1.5 font-mono text-xs leading-relaxed whitespace-pre">{value}</pre>
        <Button
          variant="outline"
          size="sm"
          className="h-auto shrink-0"
          aria-label={`Copy ${label.toLowerCase()}`}
          onClick={() => {
            copy(value, label);
            setDone(true);
            setTimeout(() => setDone(false), 1500);
          }}
        >
          {done ? <Check /> : <Copy />}
        </Button>
      </div>
      {hint && <span className="text-xs text-muted-foreground sm:hidden">{hint}</span>}
    </div>
  );
}

/** How to load the list on the router itself, where the platform can fetch it. */
function deviceCommand(vendor: string, kind: Kind, name: string, urlFor: (vendor: string) => string): { command: string; hint: string } | null {
  const fam = kind === "v4" ? "ip" : "ipv6";
  switch (vendor) {
    case "arista":
    case "eos":
      if (isAsPath(kind)) return null;
      return {
        command: `${fam} prefix-list ${name} source ${urlFor("eos").replace(/([?&])name=[^&]*&?/, "$1").replace(/[?&]$/, "")}\nrefresh ${fam} prefix-list ${name}`,
        hint: "EOS fetches the entries-only list itself (add vrf NAME to download through a management VRF); refresh to update it",
      };
    case "cisco":
    case "ext-acl":
      return { command: `copy ${urlFor(vendor)} running-config`, hint: "IOS / IOS XE, from exec mode" };
    case "ios-xr":
      return { command: `configure\nload ${urlFor(vendor)}\ncommit`, hint: "IOS XR, then commit" };
    case "juniper":
    case "junos-prefix-list":
    case "junos-route-filter-list":
      return { command: `configure\nload replace ${urlFor(vendor)}\ncommit`, hint: "Junos; the output carries its own replace: tag" };
    case "routeros6":
    case "routeros7":
      return { command: `/tool fetch url="${urlFor(vendor)}" dst-path=${name}.rsc\n/import file-name=${name}.rsc`, hint: "RouterOS downloads the script, then runs it" };
    case "bird":
      return {
        command: `curl -fsS '${urlFor(vendor)}' -o /etc/bird/${name}.conf && birdc configure`,
        hint: `with include "/etc/bird/${name}.conf"; in bird.conf`,
      };
    case "openbgpd":
    case "openbgpd-prefix-set":
      return {
        command: `ftp -o /etc/bgpd/${name}.conf '${urlFor(vendor)}' && bgpctl reload`,
        hint: `with include "/etc/bgpd/${name}.conf" in bgpd.conf`,
      };
    default:
      return null;
  }
}

/*
 * Every value can come from a shared link and ends up in commands people paste into a shell or a router,
 * so each is held to the server's own syntax; nothing else is ever placed in a command.
 */
const VENDORS = Object.keys(LABELS);
const TARGET_RE = /^AS[A-Z0-9:_-]{1,48}$/;
const NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const SOURCES_RE = /^[A-Za-z0-9-]+(,[A-Za-z0-9-]+)*$/;
const ASN_RE = /^(AS)?[0-9]{1,10}$/;
const isSet = (t: string) => t.startsWith("AS-") || /^AS[0-9]+[:_]AS-/.test(t);

/** The form if every field is valid, else what is wrong. */
function check(f: Form): { ok: Form } | { error: string } {
  const target = f.target.trim().toUpperCase();
  const name = f.name.trim();
  const sources = f.sources.replace(/\s+/g, "").toUpperCase();
  const asn = f.asn.trim().toUpperCase();
  if (!TARGET_RE.test(target)) return { error: "Enter an AS number (AS65000) or an as-set (AS-EXAMPLE, AS65000:AS-EXAMPLE)." };
  if (!VENDORS.includes(f.vendor)) return { error: "Choose a router." };
  if (!KINDS.some(([k]) => k === f.af)) return { error: "Choose IPv4, IPv6 or an AS-path filter." };
  if (asn && !ASN_RE.test(asn)) return { error: "The AS for an AS-path filter is a number, e.g. AS65000." };
  if (isAsPath(f.af) && !asn && isSet(target)) return { error: "An AS-path filter for an as-set needs the AS it is for (the peer's AS)." };
  if (name && !NAME_RE.test(name)) return { error: "List names may use letters, digits, '_', '-' and '.', up to 64 characters." };
  if (sources && !SOURCES_RE.test(sources)) return { error: "Sources are names separated by commas, e.g. RIPE,RADB." };
  return { ok: { ...f, target, name, sources, asn: isAsPath(f.af) ? asn : "" } };
}

type Form = { target: string; vendor: string; af: Kind; name: string; sources: string; aggregate: boolean; asn: string };

/** Prefix lists: the same URL a router script would fetch, and its output. */
export default function PrefixLists() {
  const info = useQuery({ queryKey: ["prefix-list-info"], queryFn: api.prefixListInfo, staleTime: Infinity });
  const [params, setParams] = useSearchParams();
  // A link with ?target=... opens with that form, already generated; otherwise the last form used here.
  const [form, setForm] = useState<Form>(() => {
    const blank: Form = { target: "", vendor: "arista", af: "v4", name: "", sources: "", aggregate: true, asn: "" };
    if (params.get("target")) {
      const linked: Form = {
        target: params.get("target") ?? "",
        vendor: params.get("vendor") ?? blank.vendor,
        af: (params.get("af") ?? "v4") as Kind,
        name: params.get("name") ?? "",
        sources: params.get("sources") ?? "",
        aggregate: params.get("aggregate") !== "false",
        asn: params.get("asn") ?? "",
      };
      // A link with anything invalid opens an empty form rather than a prepared command.
      const c = check(linked);
      return "ok" in c ? c.ok : blank;
    }
    try {
      const saved = { ...blank, ...JSON.parse(load("prefix-list-form") ?? "{}") };
      const c = check(saved);
      return "ok" in c ? c.ok : { ...blank, target: "" };
    } catch {
      return blank;
    }
  });
  const [problem, setProblem] = useState<string | null>(null);
  /** The server path for a checked form; every segment encoded. */
  const urlOf = (f: Form) => {
    const c = check(f);
    if (!("ok" in c)) return null;
    const v = c.ok;
    const q = new URLSearchParams();
    if (v.name) q.set("name", v.name);
    if (v.sources) q.set("sources", v.sources);
    if (v.asn) q.set("asn", v.asn);
    if (!v.aggregate && canAggregate(v.vendor, v.af)) q.set("aggregate", "false");
    const qs = q.toString();
    // ':' written as '_' (the server reads both): router downloaders such as EOS's re-encode a %3A and
    // ask for %253A. With '_' the path needs no escaping at all.
    const target = v.target.replace(/:/g, "_");
    return `/${encodeURIComponent(v.vendor)}/${encodeURIComponent(v.af)}/${encodeURIComponent(target)}${qs ? `?${qs}` : ""}`;
  };
  const [url, setUrl] = useState<string | null>(() => (params.get("target") && form.target ? urlOf(form) : null));
  const out = useQuery({
    queryKey: ["prefix-list", url],
    queryFn: async () => {
      const r = await fetch(url!);
      const text = await r.text();
      if (!r.ok) throw new Error(text.trim() || `HTTP ${r.status}`);
      return text;
    },
    enabled: !!url,
    retry: false,
  });
  const set = <K extends keyof Form>(k: K, v: Form[K]) => setForm((f) => ({ ...f, [k]: v }));
  // Which sources define the generated set: the same name in several registries is common, and the
  // first of the chosen sources that has it is the one used (IRRd's rule).
  const genTarget = url ? (params.get("target") ?? "").toUpperCase() : "";
  const holders = useQuery({
    queryKey: ["set-holders", genTarget],
    queryFn: () => api.search(genTarget, undefined, 1),
    enabled: !!genTarget && isSet(genTarget),
    staleTime: 60_000,
  });
  const chosen = (params.get("sources") || (info.data?.sources ?? []).join(",")).split(",").filter(Boolean);
  const withSet = holders.data?.kind === "set" ? holders.data.sources_with_set : [];
  const used = chosen.find((s) => withSet.includes(s));
  const elsewhere = withSet.filter((s) => s !== used);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const c = check(form);
    if (!("ok" in c)) {
      setProblem(c.error);
      return;
    }
    setProblem(null);
    const v = c.ok;
    save("prefix-list-form", JSON.stringify(v));
    // Keep the page's own address shareable.
    const p: Record<string, string> = { target: v.target, vendor: v.vendor, af: v.af };
    if (v.name) p.name = v.name;
    if (v.sources) p.sources = v.sources;
    if (v.asn) p.asn = v.asn;
    if (!v.aggregate) p.aggregate = "false";
    setParams(p, { replace: true });
    setUrl(urlOf(v));
  };

  if (info.data && !info.data.enabled) {
    return (
      <Page>
        <Empty title="Prefix lists are turned off on this server" className="h-full">
          Set <code className="font-mono">[prefix_lists] enabled = true</code> in the configuration.
        </Empty>
      </Page>
    );
  }
  const full = url ? `${window.location.origin}${url}` : null;
  // Commands use the list name of the generated (checked) URL, never the raw field.
  const listName = (url && new URL(url, window.location.origin).searchParams.get("name")) || "NN";
  // The same request for another output, e.g. the entries-only form EOS loads itself.
  // Vendor and family of what was generated (already checked), not of the form as it is being edited.
  const [, genVendor = "", genAf = ""] = url ? new URL(url, window.location.origin).pathname.split("/") : [];
  const urlFor = (vendor: string) => (full ? full.replace(`/${genVendor}/`, `/${encodeURIComponent(vendor)}/`) : "");
  const device = full && KINDS.some(([k]) => k === genAf) ? deviceCommand(genVendor, genAf as Kind, listName, urlFor) : null;
  const lines = out.data ? out.data.split("\n").length - 1 : 0;

  return (
    <Page className="space-y-3 p-3">
      <h1 className="wide text-lg font-semibold">Prefix lists</h1>
      <Panel bodyClassName="p-3">
        <form onSubmit={submit} className="grid gap-3 sm:grid-cols-2 lg:grid-cols-[minmax(12rem,2fr)_minmax(12rem,1.5fr)_auto_minmax(8rem,1fr)_auto]">
          <label className="grid gap-1 text-xs text-muted-foreground">
            AS or as-set
            <Input value={form.target} onChange={(e) => set("target", e.target.value)} placeholder="AS64496 or AS-EXAMPLE" autoFocus spellCheck={false} className="font-mono" />
          </label>
          <label className="grid gap-1 text-xs text-muted-foreground">
            Router
            <select value={form.vendor} onChange={(e) => set("vendor", e.target.value)} className="h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground">
              {(info.data?.vendors ?? Object.keys(LABELS)).map((v) => (
                <option key={v} value={v}>
                  {LABELS[v] ?? v}
                </option>
              ))}
            </select>
          </label>
          <label className="grid gap-1 text-xs text-muted-foreground">
            Filter
            <select value={form.af} onChange={(e) => set("af", e.target.value as Kind)} className="h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground" title="AS-path in: routes received from the AS (bgpq4 -f). AS-path out: paths that end in the ASes (bgpq4 -G).">
              {KINDS.map(([k, label]) => (
                <option key={k} value={k}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label className="grid gap-1 text-xs text-muted-foreground">
            List name <span className="sr-only">(optional)</span>
            <Input value={form.name} onChange={(e) => set("name", e.target.value)} placeholder="NN" spellCheck={false} className="font-mono" />
          </label>
          <div className="flex items-end gap-3">
            <label
              className="flex h-9 items-center gap-2 text-sm whitespace-nowrap aria-disabled:opacity-50"
              aria-disabled={!canAggregate(form.vendor, form.af)}
              title={canAggregate(form.vendor, form.af) ? "Merge adjacent prefixes into ranges (bgpq4 -A)" : "bgpq4 doesn't aggregate this output"}
            >
              <input
                type="checkbox"
                checked={form.aggregate && canAggregate(form.vendor, form.af)}
                disabled={!canAggregate(form.vendor, form.af)}
                onChange={(e) => set("aggregate", e.target.checked)}
                className="size-4 accent-primary"
              />
              Aggregate
            </label>
            <Button type="submit" className="w-full sm:w-auto">Generate</Button>
          </div>
          {isAsPath(form.af) && (
            <label className="grid gap-1 text-xs text-muted-foreground sm:col-span-2 lg:col-span-5">
              The AS the filter is for (the peer; optional when the target is an AS)
              <Input value={form.asn} onChange={(e) => set("asn", e.target.value)} placeholder="AS65000" spellCheck={false} className="font-mono" />
            </label>
          )}
          {info.data?.allow_source_override && (
            <label className="grid gap-1 text-xs text-muted-foreground sm:col-span-2 lg:col-span-5">
              Sources (optional, comma-separated; default: {info.data.sources.join(", ") || "none, choose some"})
              <Input value={form.sources} onChange={(e) => set("sources", e.target.value)} placeholder="RIPE,RADB" spellCheck={false} className="font-mono" />
            </label>
          )}
        </form>
        {problem && (
          <p role="alert" className="mt-2 text-sm text-bad">
            {problem}
          </p>
        )}
      </Panel>

      {full && withSet.length > 0 && (!used || elsewhere.length > 0) && (
        <p role="note" className="rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-sm">
          {used ? (
            <>
              <span className="font-mono">{genTarget}</span> is also defined in {elsewhere.join(", ")}. This list uses {used}&apos;s, the first of your sources that has it.
            </>
          ) : (
            <>
              <span className="font-mono">{genTarget}</span> isn&apos;t in the sources used ({chosen.join(", ")}). It is defined in {withSet.join(", ")}
              {info.data?.allow_source_override ? <>: name a source to use it, e.g. <span className="font-mono">{withSet[0]}</span>.</> : "."}
            </>
          )}
        </p>
      )}

      {full && (
        <Panel title="Use it" bodyClassName="grid grid-cols-[minmax(0,1fr)] gap-3 p-3">
          <CopyField label="URL" value={full} hint="always current: fetch it again to update" />
          <CopyField label="Fetch with curl" value={`curl -fsS '${full}'`} />
          {device && <CopyField label="Load on the router" value={device.command} hint={device.hint} />}
        </Panel>
      )}

      {full && (
        <Panel
          title={out.data ? `${lines} line${lines === 1 ? "" : "s"}` : "Output"}
          actions={
            out.data && (
              <div className="flex gap-1">
                <Button variant="ghost" size="sm" onClick={() => copy(out.data!, "Prefix list")}>
                  <Copy /> Copy
                </Button>
                <Button variant="ghost" size="sm" asChild>
                  <a href={url!} download={`${form.target.trim().toUpperCase()}-${form.af}-${form.vendor}.txt`}>
                    <Download /> Download
                  </a>
                </Button>
              </div>
            )
          }
          bodyClassName="space-y-2 p-3"
        >
          {out.isPending && <Skeleton className="h-40" />}
          {out.isError && <p className="text-sm text-bad">{(out.error as Error).message}</p>}
          {out.data && <pre className="max-h-[60vh] overflow-auto rounded-md border bg-muted/50 p-3 font-mono text-xs leading-relaxed">{out.data}</pre>}
        </Panel>
      )}

      <p className="max-w-prose text-xs text-muted-foreground">
        In bgpq4's output formats: aggregated unless you untick it, prefixes up to /24 or /48, more-specifics allowed to that length. Invalid RPKI and out-of-scope routes are
        left out. AS-path filters cover the AS, or every AS in the set. Results are cached for {Math.round((info.data?.cache_seconds ?? 300) / 60)} minutes.
      </p>
    </Page>
  );
}
