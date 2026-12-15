import { useEffect, useRef, useState } from "react";
import { ChevronDown, X } from "lucide-react";
import { useOverview } from "@/lib/hooks";
import { useUtc } from "@/lib/hooks";
import { parseAsn, parsePrefix } from "@/lib/filter";
import { cn } from "@/lib/utils";
import { Button } from "./ui/button";
import { Checkbox } from "./ui/checkbox";
import { Input } from "./ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "./ui/popover";

export const RANGES: Record<string, number> = { "15m": 15 * 60_000, "1h": 3_600_000, "6h": 6 * 3_600_000, "24h": 24 * 3_600_000, "7d": 7 * 24 * 3_600_000 };
export const FILTER_KEYS = ["source", "class", "op", "status", "asn", "prefix", "set", "pk", "q", "range", "since_ms", "until_ms"] as const;

function TextFilter({ label, value, onCommit, placeholder, invalid, hint, search, className }: { label: string; value: string; onCommit: (v: string) => void; placeholder?: string; invalid?: (v: string) => boolean; hint?: string; search?: boolean; className?: string }) {
  const [draft, setDraft] = useState(value);
  const commit = useRef(onCommit);
  commit.current = onCommit;
  useEffect(() => setDraft(value), [value]);
  useEffect(() => {
    if (draft === value) return;
    const t = setTimeout(() => commit.current(draft), 250);
    return () => clearTimeout(t);
  }, [draft, value]);
  const bad = !!draft && !!invalid?.(draft.trim());
  return (
    <label className={cn("flex min-w-0 flex-col gap-0.5", className)}>
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className="relative block">
        <Input
          {...(search ? { "data-page-search": "" } : {})}
          value={draft}
          placeholder={placeholder}
          aria-invalid={bad}
          title={bad ? hint : undefined}
          className={cn("h-7 pr-6 font-mono text-xs max-md:h-9", bad && "border-warn")}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") commit.current(draft);
          }}
        />
        {draft && (
          <button type="button" aria-label={`Clear ${label}`} className="absolute top-1/2 right-1 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground" onClick={() => { setDraft(""); commit.current(""); }}>
            <X className="size-3" />
          </button>
        )}
      </span>
      {bad && <span className="text-xs text-warn">{hint}</span>}
    </label>
  );
}

function MultiSelect({ label, options, value, onChange }: { label: string; options: string[]; value: string; onChange: (v: string) => void }) {
  const chosen = value ? value.split(",") : [];
  const text = chosen.length === 0 ? "All" : chosen.length === 1 ? chosen[0] : `${chosen.length} selected`;
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <span className="text-xs text-muted-foreground" id={`ms-${label}`}>{label}</span>
      <Popover>
        <PopoverTrigger asChild>
          <button type="button" aria-labelledby={`ms-${label}`} className="flex h-7 w-full items-center justify-between gap-1 rounded-md border border-input bg-card px-2 text-xs max-md:h-9">
            <span className="truncate">{text}</span>
            <ChevronDown className="size-3 shrink-0 text-muted-foreground" aria-hidden />
          </button>
        </PopoverTrigger>
        <PopoverContent className="max-h-72 w-48 overflow-y-auto p-1">
          {options.length === 0 && <p className="p-2 text-xs text-muted-foreground">Nothing to choose yet.</p>}
          {options.map((o) => (
            <label key={o} className="flex cursor-pointer items-center gap-2 rounded-sm px-1.5 py-1 text-xs hover:bg-accent max-md:py-2">
              <Checkbox
                checked={chosen.includes(o)}
                onCheckedChange={(c) => onChange((c ? [...chosen, o] : chosen.filter((x) => x !== o)).join(","))}
              />
              {o}
            </label>
          ))}
        </PopoverContent>
      </Popover>
    </div>
  );
}

const fromInput = (v: string, utc: boolean) => {
  if (!v) return "";
  const t = new Date(utc ? `${v}Z` : v).getTime();
  return Number.isNaN(t) ? "" : String(t);
};

function toInput(ms: string, utc: boolean) {
  if (!ms) return "";
  const n = Number(ms);
  const d = utc ? new Date(n) : new Date(n - new Date(n).getTimezoneOffset() * 60_000);
  return d.toISOString().slice(0, 19);
}

export function EventFilters({ params, set, setMany }: { params: URLSearchParams; set: (k: string, v: string) => void; setMany: (m: Record<string, string>) => void }) {
  const o = useOverview().data;
  const { utc } = useUtc();
  const v = (k: string) => params.get(k) ?? "";
  const classes = o ? Object.keys(o.by_class).sort() : [];
  const sources = o ? [...o.sources.map((s) => s.name), ...(o.rpki ? ["RPKI"] : [])] : [];
  const range = v("range") || (v("since_ms") || v("until_ms") ? "custom" : "");
  const small = "h-7 w-full rounded-md border border-input bg-card px-1.5 text-xs max-md:h-9";

  return (
    <div className="grid grid-cols-2 gap-x-2 gap-y-1.5 @lg:grid-cols-3 @3xl:grid-cols-6 @[110rem]:grid-cols-12">
      <TextFilter label="Search" search value={v("q")} onCommit={(x) => set("q", x)} placeholder="Key, source, class, error or serial" className="col-span-2 @lg:col-span-3 @3xl:col-span-2" />
      <MultiSelect label="Source" options={sources} value={v("source")} onChange={(x) => set("source", x)} />
      <MultiSelect label="Class" options={classes} value={v("class")} onChange={(x) => set("class", x)} />
      <div className="flex min-w-0 flex-col gap-0.5">
        <span className="text-xs text-muted-foreground">Operation</span>
        <div className="flex h-7 rounded-md border border-input max-md:h-9" role="group" aria-label="Operation">
          {["", "ADD", "DEL"].map((x) => (
            <button key={x} type="button" aria-pressed={v("op") === x} onClick={() => set("op", x)} className={cn("flex-1 text-xs first:rounded-l-md last:rounded-r-md", v("op") === x ? "bg-secondary font-medium" : "text-muted-foreground hover:bg-accent")}>
              {x || "All"}
            </button>
          ))}
        </div>
      </div>
      <label className="flex min-w-0 flex-col gap-0.5">
        <span className="text-xs text-muted-foreground">Status</span>
        <select className={small} value={v("status")} onChange={(e) => set("status", e.target.value)}>
          <option value="">All</option>
          <option value="Applied">Applied</option>
          <option value="NotFound">Not found</option>
          <option value="Filtered">Filtered</option>
          <option value="Rejected">Rejected</option>
        </select>
      </label>
      <TextFilter label="Origin ASN" value={v("asn")} onCommit={(x) => set("asn", x)} placeholder="AS52025" invalid={(x) => parseAsn(x) === null} hint="Not an AS number, so nothing can match." />
      <TextFilter label="Prefix" value={v("prefix")} onCommit={(x) => set("prefix", x)} placeholder="192.0.2.0/24" invalid={(x) => x.includes("/") && parsePrefix(x) === null} hint="Not a valid prefix; matching it as text." />
      <TextFilter label="AS-SET or route-set" value={v("set")} onCommit={(x) => set("set", x)} placeholder="AS-EXAMPLE" />
      <TextFilter label="Primary key" value={v("pk")} onCommit={(x) => set("pk", x)} placeholder="contains" />
      <label className="flex min-w-0 flex-col gap-0.5">
        <span className="text-xs text-muted-foreground">Time range</span>
        <select
          className={small}
          value={range}
          onChange={(e) => {
            const x = e.target.value;
            if (x === "custom") setMany({ range: "", since_ms: String(Date.now() - 3_600_000), until_ms: "" });
            else setMany({ range: x, since_ms: "", until_ms: "" });
          }}
        >
          <option value="">Any time</option>
          <option value="15m">Last 15 minutes</option>
          <option value="1h">Last hour</option>
          <option value="6h">Last 6 hours</option>
          <option value="24h">Last 24 hours</option>
          <option value="7d">Last 7 days</option>
          <option value="custom">Custom</option>
        </select>
      </label>
      {range === "custom" && (
        <>
          <label className="flex min-w-0 flex-col gap-0.5">
            <span className="text-xs text-muted-foreground">From ({utc ? "UTC" : "local"})</span>
            <input type="datetime-local" step={1} className={small} value={toInput(v("since_ms"), utc)} onChange={(e) => set("since_ms", fromInput(e.target.value, utc))} />
          </label>
          <label className="flex min-w-0 flex-col gap-0.5">
            <span className="text-xs text-muted-foreground">To ({utc ? "UTC" : "local"})</span>
            <input type="datetime-local" step={1} className={small} value={toInput(v("until_ms"), utc)} onChange={(e) => set("until_ms", fromInput(e.target.value, utc))} />
          </label>
        </>
      )}
      {FILTER_KEYS.some((k) => v(k)) && (
        <div className="flex items-end">
          <Button variant="ghost" size="sm" className="h-7 max-md:h-9" onClick={() => setMany(Object.fromEntries(FILTER_KEYS.map((k) => [k, ""])))}>
            <X /> Clear filters
          </Button>
        </div>
      )}
    </div>
  );
}
