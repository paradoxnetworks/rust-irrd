import { Suspense, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { Activity, BookOpen, ListFilter, Clock, Gauge, HardDrive, Info, Keyboard, Moon, Radio, Search, ServerOff, ShieldCheck, Sun, Telescope } from "lucide-react";
import { useBranding, useOverview, useTheme, useUtc, isTyping } from "@/lib/hooks";
import { SourcesMenu } from "./sources-menu";
import { isUnreachable } from "@/lib/api";
import { ago, duration } from "@/lib/format";
import { cn } from "@/lib/utils";
import { CommandPalette } from "./command-palette";
import { HelpOverlay } from "./help-overlay";
import { Button } from "./ui/button";
import { Skeleton } from "./ui/skeleton";
import { Tooltip } from "./ui/tooltip";

const NAV = [
  { to: "/", label: "Overview", icon: Gauge, end: true },
  { to: "/live", label: "Live Updates", short: "Live", icon: Radio },
  { to: "/sources", label: "Sources", icon: HardDrive },
  { to: "/explorer", label: "IRR Explorer", short: "Explorer", icon: Telescope },
  { to: "/rpki", label: "RPKI", icon: ShieldCheck },
  { to: "/prefix-lists", label: "Prefix Lists", short: "Lists", icon: ListFilter },
  // bottom: under the rail's main items. About has no slot in the six-wide mobile bar; the guide links to it.
  { to: "/guide", label: "Usage Guide", short: "Guide", icon: BookOpen, bottom: true },
  { to: "/about", label: "About", icon: Info, bottom: true, desktopOnly: true },
];

const ROUTES: Record<string, string> = { o: "/", l: "/live", s: "/sources", e: "/explorer", r: "/rpki", p: "/prefix-lists", h: "/guide" };

export function Shell() {
  const [palette, setPalette] = useState(false);
  const [help, setHelp] = useState(false);
  const nav = useNavigate();
  const { toggle: toggleTheme } = useTheme();
  const { toggle: toggleUtc } = useUtc();
  const chord = useRef(0);
  const loc = useLocation();
  const brand = useBranding().name;

  // A layout effect, so a page that names itself after its content (RPKI: the query) sets the title after this.
  useLayoutEffect(() => {
    const page = NAV.find((n) => (n.end ? loc.pathname === n.to : loc.pathname.startsWith(n.to)));
    document.title = page ? `${page.label} · ${brand}` : brand;
  }, [loc.pathname, brand]);

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((v) => !v);
        return;
      }
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === "Escape" && isTyping(e)) {
        (e.target as HTMLElement).blur();
        return;
      }
      if (isTyping(e) || document.querySelector('[role="dialog"],[role="alertdialog"]')) return;
      if (e.key === "/") {
        e.preventDefault();
        const target = document.querySelector<HTMLInputElement>("[data-page-search]");
        if (target && target.offsetParent !== null) {
          target.focus();
          target.select();
        } else setPalette(true);
      } else if (e.key === "?") {
        e.preventDefault();
        setHelp(true);
      } else if (e.key === "g") {
        chord.current = Date.now();
      } else if (Date.now() - chord.current < 1200 && ROUTES[e.key]) {
        chord.current = 0;
        e.preventDefault();
        nav(ROUTES[e.key]);
      } else if (e.key === "t") {
        toggleTheme();
      } else if (e.key === "u") {
        toggleUtc();
      }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [nav, toggleTheme, toggleUtc]);

  return (
    <div className="flex h-dvh min-h-0 flex-col md:flex-row">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:bg-card focus:p-2">
        Skip to content
      </a>
      <Rail />
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <StatusStrip onPalette={() => setPalette(true)} onHelp={() => setHelp(true)} />
        <DaemonBanner />
        <main id="main" className="min-h-0 flex-1 overflow-hidden" tabIndex={-1}>
          <Suspense fallback={<div className="p-4"><Skeleton className="h-40" /></div>}>
            <Outlet />
          </Suspense>
        </main>
      </div>
      <BottomNav />
      <CommandPalette open={palette} onOpenChange={setPalette} onHelp={() => setHelp(true)} />
      <HelpOverlay open={help} onOpenChange={setHelp} />
    </div>
  );
}

function Rail() {
  const { name } = useBranding();
  return (
    <nav aria-label="Main" className="hidden w-14 shrink-0 flex-col border-r bg-card md:flex xl:w-44">
      <Link to="/" className="flex h-11 items-center gap-2 border-b px-3 xl:px-3.5" aria-label={`${name} overview`}>
        <Activity className="size-5 shrink-0 text-primary" aria-hidden />
        <span className="wide hidden truncate text-sm font-semibold xl:inline">{name}</span>
      </Link>
      <RailItems items={NAV.filter((n) => !n.bottom)} />
      <div className="mt-auto border-t">
        <RailItems items={NAV.filter((n) => n.bottom)} />
        <RailFooter />
      </div>
    </nav>
  );
}

function RailItems({ items }: { items: typeof NAV }) {
  return (
    <div className="flex flex-col gap-0.5 p-1.5">
      {items.map((n) => (
        <Tooltip key={n.to} content={n.label} side="right" className="xl:hidden">
          <span className="block">
            <NavLink
              to={n.to}
              end={n.end}
              aria-label={n.label}
              className={({ isActive }) => cn("flex h-9 items-center justify-center gap-2.5 rounded-md px-2 text-sm font-medium text-muted-foreground hover:bg-accent hover:text-foreground xl:justify-start", isActive && "bg-secondary text-foreground")}
            >
              <n.icon className="size-4 shrink-0" aria-hidden />
              <span className="hidden xl:inline">{n.label}</span>
            </NavLink>
          </span>
        </Tooltip>
      ))}
    </div>
  );
}

function RailFooter() {
  const o = useOverview().data;
  return (
    <div className="border-t">
      <PoweredBy className="hidden px-3 py-2 xl:flex" />
      {o && (
        <div className="hidden px-3 pb-2 text-xs text-muted-foreground xl:block">
          <NodeName />
          <div className="tnum">rust-irrd {o.version}</div>
          <div className="tnum">Up {duration(o.uptime_seconds)}</div>
        </div>
      )}
    </div>
  );
}

/** Which server answered: the dashboard is anycast. */
export function NodeName({ className }: { className?: string }) {
  const { node } = useBranding();
  if (!node) return null;
  return (
    <div className={className}>
      Node: <span className="font-mono text-foreground">{node}</span>
    </div>
  );
}

/** "Powered by" credit with the configured logo, when there is one. */
export function PoweredBy({ className }: { className?: string }) {
  const b = useBranding();
  const { resolved } = useTheme();
  if (!b.powered_by_url) return null;
  const logo = resolved === "dark" ? b.logo_dark : b.logo;
  const label = b.powered_by_name || new URL(b.powered_by_url).hostname;
  return (
    <a href={b.powered_by_url} target="_blank" rel="noopener" className={cn("flex-col gap-1 text-xs text-muted-foreground hover:text-foreground", className)}>
      <span>{b.powered_by_label || "Powered by"}</span>
      {logo ? <img src={logo} alt={label} className="h-5 w-auto max-w-full self-start" /> : <span className="font-medium text-foreground">{label}</span>}
    </a>
  );
}

function BottomNav() {
  return (
    <nav aria-label="Main" className="grid shrink-0 grid-cols-7 border-t bg-card pb-[env(safe-area-inset-bottom)] md:hidden">
      {NAV.filter((n) => !n.desktopOnly).map((n) => (
        <NavLink
          key={n.to}
          to={n.to}
          end={n.end}
          className={({ isActive }) => cn("flex h-12 flex-col items-center justify-center gap-0.5 text-xs text-muted-foreground", isActive && "bg-secondary font-medium text-foreground")}
        >
          <n.icon className="size-4" aria-hidden />
          {n.short ?? n.label}
        </NavLink>
      ))}
    </nav>
  );
}

function StatusStrip({ onPalette, onHelp }: { onPalette: () => void; onHelp: () => void }) {
  const o = useOverview().data;
  const { resolved, toggle } = useTheme();
  const { utc, toggle: toggleUtc } = useUtc();
  return (
    <header className="flex h-11 shrink-0 items-center gap-2 border-b bg-card px-2 md:px-3">
      <button
        type="button"
        onClick={onPalette}
        className="flex h-8 min-w-0 flex-1 items-center gap-2 rounded-md border border-input bg-background px-2 text-sm text-muted-foreground hover:bg-accent md:max-w-xs"
      >
        <Search className="size-3.5 shrink-0" aria-hidden />
        <span className="truncate">Search or jump to</span>
        <kbd className="ml-auto hidden rounded-sm border px-1 font-mono text-[11px] md:inline">/</kbd>
      </button>
      <div className="ml-auto flex shrink-0 items-center gap-2">
        <NodeName className="hidden text-xs text-muted-foreground sm:block xl:hidden" />
        {o && <SourcesMenu o={o} />}
      </div>
      <div className="flex shrink-0 items-center">
        <Tooltip content={`Showing times in ${utc ? "UTC" : "local time"}. Press u to switch.`}>
          <Button variant="ghost" size="sm" onClick={toggleUtc} aria-label={`Times shown in ${utc ? "UTC" : "local time"}; switch`} className="tnum w-14">
            <Clock /> {utc ? "UTC" : "Local"}
          </Button>
        </Tooltip>
        <Tooltip content={`Switch to ${resolved === "dark" ? "light" : "dark"} theme (t)`}>
          <Button variant="ghost" size="icon" onClick={toggle} aria-label={`Switch to ${resolved === "dark" ? "light" : "dark"} theme`}>
            {resolved === "dark" ? <Sun /> : <Moon />}
          </Button>
        </Tooltip>
        <Tooltip content="rust-irrd source on GitHub">
          <Button variant="ghost" size="icon" asChild>
            <a href="https://github.com/paradoxnetworks/rust-irrd" target="_blank" rel="noopener" aria-label="rust-irrd source on GitHub">
              {/* GitHub's mark: lucide-react has no brand icons */}
              <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden>
                <path d="M8 0c4.42 0 8 3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-1.02-.08-2.12 0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-2.2-.82-2.2-.82-.44 1.1-.16 1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61.55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.94 0 .67.01 1.3.01 1.49 0 .21-.15.45-.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z" />
              </svg>
            </a>
          </Button>
        </Tooltip>
        <Tooltip content="Keyboard shortcuts (?)">
          <Button variant="ghost" size="icon" onClick={onHelp} aria-label="Keyboard shortcuts" className="max-md:hidden">
            <Keyboard />
          </Button>
        </Tooltip>
      </div>
    </header>
  );
}

function DaemonBanner() {
  const q = useOverview();
  const qc = useQueryClient();
  if (!q.isError || !isUnreachable(q.error)) return null;
  return (
    <div role="alert" className="flex flex-wrap items-center gap-2 border-b border-bad/50 bg-del-bg px-3 py-1.5 text-sm">
      <ServerOff className="size-4 shrink-0 text-bad" aria-hidden />
      <strong className="font-semibold">Daemon unreachable.</strong>
      <span className="text-muted-foreground">
        {q.dataUpdatedAt ? `Figures on screen are from ${ago(q.dataUpdatedAt)}.` : "No data has been received yet."} Retrying every 5 seconds.
      </span>
      <Button variant="outline" size="sm" className="ml-auto" onClick={() => void qc.invalidateQueries()}>
        Retry now
      </Button>
    </div>
  );
}

export function Page({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn("h-full overflow-y-auto", className)}>{children}</div>;
}

