import { useEffect, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Search, X } from "lucide-react";
import { recentSearches, rememberSearch } from "@/components/command-palette";
import { Empty, ErrorState, Panel } from "@/components/common";
import { ObjectList } from "@/components/object-list";
import { CopyButton } from "@/components/rpsl-view";
import { TokenCloud, SetMembers } from "@/components/set-members";
import { Page } from "@/components/shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { api, type SearchResult } from "@/lib/api";
import { num } from "@/lib/format";
import { useOverview } from "@/lib/hooks";
import { cn } from "@/lib/utils";

export const EXAMPLES = ["AS15169", "8.8.8.0/24", "2001:4860::/32"];
const LIMIT = 1000;

export default function Explorer() {
  const [params, setParams] = useSearchParams();
  const q = params.get("q")?.trim() ?? "";
  const sources = params.get("sources") ?? "";
  const [text, setText] = useState(q);
  const overview = useOverview().data;
  const names = overview?.sources.map((s) => s.name) ?? [];
  const chosen = sources ? sources.split(",") : [];

  useEffect(() => setText(q), [q]);

  const search = useQuery({ queryKey: ["search", q, sources], queryFn: () => api.search(q, sources || undefined, LIMIT), enabled: !!q, staleTime: 30_000 });

  useEffect(() => {
    if (q && search.isSuccess) rememberSearch(q);
  }, [q, search.isSuccess]);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const t = text.trim();
    const next = new URLSearchParams(params);
    if (t) next.set("q", t);
    else next.delete("q");
    setParams(next);
  };
  const toggleSource = (n: string) => {
    const set = new Set(chosen);
    if (set.has(n)) set.delete(n);
    else set.add(n);
    const next = new URLSearchParams(params);
    if (set.size) next.set("sources", [...set].join(","));
    else next.delete("sources");
    setParams(next, { replace: true });
  };

  return (
    <Page className="space-y-3 p-3">
      <h1 className="wide text-lg font-semibold">IRR Explorer</h1>
      <form onSubmit={submit} role="search" className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-0 flex-1 basis-64">
          <Input data-page-search aria-label="Search the registry" className="pr-7 font-mono" value={text} onChange={(e) => setText(e.target.value)} placeholder="AS number, prefix, AS-SET, route-set, maintainer or primary key" />
          {text && (
            <button type="button" aria-label="Clear search" onClick={() => setText("")} className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground">
              <X className="size-3.5" />
            </button>
          )}
        </div>
        <Button type="submit"><Search /> Search</Button>
        <div className="flex items-center gap-1" role="group" aria-label="Limit to sources">
          {names.map((n) => (
            <button key={n} type="button" aria-pressed={chosen.includes(n)} onClick={() => toggleSource(n)} className={cn("h-7 rounded-sm border px-2 text-xs font-medium max-md:h-9", chosen.includes(n) ? "border-primary bg-secondary" : "border-transparent text-muted-foreground hover:bg-accent")}>
              {n}
            </button>
          ))}
          {names.length > 0 && <span className="ml-1 text-xs text-muted-foreground">{chosen.length ? "selected only" : "all sources"}</span>}
        </div>
      </form>

      {!q && <Landing />}
      {q && search.isPending && <div className="space-y-3" aria-label="Searching"><Skeleton className="h-24" /><Skeleton className="h-48" /></div>}
      {q && search.isError && <Panel><ErrorState error={search.error} retry={() => search.refetch()} /></Panel>}
      {q && search.data && <Result r={search.data} sources={sources || undefined} />}
    </Page>
  );
}

function Landing() {
  const recent = recentSearches();
  const chip = (s: string) => (
    <Link key={s} to={`/explorer?q=${encodeURIComponent(s)}`} className="rounded-sm border px-2 py-1 font-mono text-xs hover:bg-accent">{s}</Link>
  );
  return (
    <Panel bodyClassName="p-4 space-y-3">
      <p className="max-w-prose text-sm text-muted-foreground">Look up what the mirrored registries say about a network. An AS number lists its originated prefixes; a prefix shows exact, less specific and more specific routes; a set name lists its members.</p>
      <div className="flex flex-wrap items-center gap-2"><span className="text-xs text-muted-foreground">Examples</span>{EXAMPLES.map(chip)}</div>
      {recent.length > 0 && <div className="flex flex-wrap items-center gap-2"><span className="text-xs text-muted-foreground">Recent</span>{recent.map(chip)}</div>}
    </Panel>
  );
}

function Result({ r, sources }: { r: SearchResult; sources?: string }) {
  switch (r.kind) {
    case "asn":
      return <AsnResult r={r} />;
    case "prefix": {
      // The BGP column is the answering node's own sessions: say whose.
      const bgp = r.node && [r.exact, r.less_specific, r.more_specific].some((l) => l.some((o) => o.bgp));
      return (
        <div className="space-y-3">
          {bgp && <p className="text-xs text-muted-foreground">BGP routes as seen by node {r.node}</p>}
          <Panel title={<>Exact matches for <span className="font-mono">{r.prefix}</span> <Count n={r.exact_total} /></>}>
            <ObjectList objects={r.exact} total={r.exact_total} openFirst={3} emptyText="Nothing is registered for exactly this prefix." />
          </Panel>
          <Panel title={<>Less specific <Count n={r.less_specific_total} /></>}>
            <ObjectList objects={r.less_specific} total={r.less_specific_total} emptyText="No covering objects." />
          </Panel>
          <Panel title={<>More specific <Count n={r.more_specific_total} /></>}>
            <ObjectList objects={r.more_specific} total={r.more_specific_total} emptyText="No more specific routes." />
          </Panel>
        </div>
      );
    }
    case "set":
      return (
        <div className="space-y-3">
          <div className="flex flex-wrap items-baseline gap-x-3">
            <h2 className="font-mono text-base font-semibold">{r.name}</h2>
            <span className="text-xs text-muted-foreground">Found in {r.sources_with_set.join(", ")}</span>
          </div>
          <SetMembers key={r.name} name={r.name} direct={r.direct_members} sources={sources} />
          <Panel title={<>Objects <Count n={r.objects_total} /></>}>
            <ObjectList objects={r.objects} total={r.objects_total} openFirst={1} />
          </Panel>
        </div>
      );
    case "objects":
      return r.objects.length ? (
        <Panel title={<>Objects matching <span className="font-mono">{r.query}</span> <Count n={r.objects_total} /></>}>
          <ObjectList objects={r.objects} total={r.objects_total} openFirst={r.objects.length === 1 ? 1 : 0} />
        </Panel>
      ) : (
        <Panel>
          <Empty title={`Nothing found for ${r.query}`}>Search matches whole primary keys and maintainers. Check the spelling, or that the source holding it has finished importing.</Empty>
        </Panel>
      );
  }
}

const Count = ({ n }: { n: number }) => <span className="tnum font-normal text-muted-foreground">{num(n)}</span>;

function AsnResult({ r }: { r: Extract<SearchResult, { kind: "asn" }> }) {
  const [family, setFamily] = useState<4 | 6>(r.prefixes_v4_total === 0 && r.prefixes_v6_total > 0 ? 6 : 4);
  const list = family === 4 ? r.prefixes_v4 : r.prefixes_v6;
  const total = family === 4 ? r.prefixes_v4_total : r.prefixes_v6_total;
  return (
    <div className="space-y-3">
      <h2 className="font-mono text-base font-semibold">AS{r.asn}</h2>
      <Panel
        title={<>Originated prefixes <Count n={r.prefixes_v4_total + r.prefixes_v6_total} /></>}
        actions={
          <div className="flex items-center gap-1" role="group" aria-label="Address family">
            <Button size="sm" variant={family === 4 ? "secondary" : "ghost"} aria-pressed={family === 4} onClick={() => setFamily(4)}>IPv4 <span className="tnum">{num(r.prefixes_v4_total)}</span></Button>
            <Button size="sm" variant={family === 6 ? "secondary" : "ghost"} aria-pressed={family === 6} onClick={() => setFamily(6)}>IPv6 <span className="tnum">{num(r.prefixes_v6_total)}</span></Button>
            <CopyButton text={list.join("\n")} label="Copy prefixes" />
          </div>
        }
      >
        {list.length ? <TokenCloud items={list} total={total} /> : <p className="px-3 py-3 text-sm text-muted-foreground">No route objects with this origin for IPv{family}.</p>}
      </Panel>
      <Panel title={<>Objects <Count n={r.objects_total} /></>}>
        <ObjectList objects={r.objects} total={r.objects_total} openFirst={2} emptyText="No aut-num or as-block object covers this AS number in the selected sources." />
      </Panel>
    </div>
  );
}
