import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Clock, Gauge, HardDrive, Keyboard, Moon, Radio, Search, BookOpen, Info, ListFilter, ShieldCheck, Telescope } from "lucide-react";
import { useOverview, useTheme, useUtc } from "@/lib/hooks";
import { load, save } from "@/lib/storage";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "./ui/command";
import { Dialog, DialogContent, DialogTitle } from "./ui/dialog";
import { StateBadge } from "./common";
import { normaliseQuery } from "@/lib/rpki";

const RECENT_KEY = "irrd.recentSearches";

export function recentSearches(): string[] {
  try {
    const v = JSON.parse(load(RECENT_KEY) ?? "[]");
    return Array.isArray(v) ? v.filter((x) => typeof x === "string").slice(0, 8) : [];
  } catch {
    return [];
  }
}

export function rememberSearch(q: string) {
  save(RECENT_KEY, JSON.stringify([q, ...recentSearches().filter((x) => x !== q)].slice(0, 8)));
}

export function CommandPalette({ open, onOpenChange, onHelp }: { open: boolean; onOpenChange: (v: boolean) => void; onHelp: () => void }) {
  const [text, setText] = useState("");
  const nav = useNavigate();
  const o = useOverview().data;
  const { toggle } = useTheme();
  const { toggle: toggleUtc } = useUtc();
  const go = (f: () => void) => () => {
    onOpenChange(false);
    setText("");
    f();
  };
  const t = text.trim();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent hideClose className="overflow-hidden p-0">
        <DialogTitle className="sr-only">Command palette</DialogTitle>
        <Command loop filter={(value, search) => (value.startsWith("query:") ? 1 : value.toLowerCase().includes(search.toLowerCase()) ? 1 : 0)}>
          <CommandInput placeholder="AS52025, 192.0.2.0/24, AS-EXAMPLE, or a page" value={text} onValueChange={setText} />
          <CommandList>
            <CommandEmpty>Nothing matches.</CommandEmpty>
            {t && (
              <CommandGroup heading="Search">
                <CommandItem value={`query:explore:${t}`} onSelect={go(() => nav(`/explorer?q=${encodeURIComponent(t)}`))}>
                  <Telescope /> Look up <strong className="font-mono font-medium">{t}</strong> in IRR Explorer
                </CommandItem>
                <CommandItem value={`query:rpki:${t}`} onSelect={go(() => nav(`/rpki?q=${encodeURIComponent(normaliseQuery(t))}`))}>
                  <ShieldCheck /> Look up <strong className="font-mono font-medium">{t}</strong> in RPKI
                </CommandItem>
                <CommandItem value={`query:live:${t}`} onSelect={go(() => nav(`/live?q=${encodeURIComponent(t)}`))}>
                  <Radio /> Filter Live Updates by <strong className="font-mono font-medium">{t}</strong>
                </CommandItem>
                <CommandItem value={`query:history:${t}`} onSelect={go(() => nav(`/live?mode=history&q=${encodeURIComponent(t)}`))}>
                  <Clock /> Search update history for <strong className="font-mono font-medium">{t}</strong>
                </CommandItem>
              </CommandGroup>
            )}
            <CommandGroup heading="Go to">
              <CommandItem value="Overview" onSelect={go(() => nav("/"))}><Gauge /> Overview</CommandItem>
              <CommandItem value="Live Updates" onSelect={go(() => nav("/live"))}><Radio /> Live Updates</CommandItem>
              <CommandItem value="Update history" onSelect={go(() => nav("/live?mode=history"))}><Clock /> Update history</CommandItem>
              <CommandItem value="Sources" onSelect={go(() => nav("/sources"))}><HardDrive /> Sources</CommandItem>
              <CommandItem value="IRR Explorer" onSelect={go(() => nav("/explorer"))}><Telescope /> IRR Explorer</CommandItem>
              <CommandItem value="RPKI" onSelect={go(() => nav("/rpki"))}><ShieldCheck /> RPKI</CommandItem>
              <CommandItem value="Prefix Lists" onSelect={go(() => nav("/prefix-lists"))}><ListFilter /> Prefix Lists</CommandItem>
              <CommandItem value="Usage Guide" onSelect={go(() => nav("/guide"))}><BookOpen /> Usage Guide</CommandItem>
              <CommandItem value="About" onSelect={go(() => nav("/about"))}><Info /> About</CommandItem>
              {o?.sources.map((s) => (
                <CommandItem key={s.name} value={`Source ${s.name}`} onSelect={go(() => nav(`/sources/${encodeURIComponent(s.name)}`))}>
                  <HardDrive /> {s.name} <StateBadge state={s.state} className="ml-auto text-xs" />
                </CommandItem>
              ))}
            </CommandGroup>
            {!t && recentSearches().length > 0 && (
              <CommandGroup heading="Recent searches">
                {recentSearches().map((r) => (
                  <CommandItem key={r} value={`Recent ${r}`} onSelect={go(() => nav(`/explorer?q=${encodeURIComponent(r)}`))}>
                    <Search /> <span className="font-mono">{r}</span>
                  </CommandItem>
                ))}
              </CommandGroup>
            )}
            <CommandGroup heading="Actions">
              <CommandItem value="Switch theme" onSelect={go(toggle)}><Moon /> Switch theme</CommandItem>
              <CommandItem value="Switch UTC and local time" onSelect={go(toggleUtc)}><Clock /> Switch UTC and local time</CommandItem>
              <CommandItem value="Keyboard shortcuts" onSelect={go(onHelp)}><Keyboard /> Keyboard shortcuts</CommandItem>
            </CommandGroup>
          </CommandList>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
