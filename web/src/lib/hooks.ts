import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "./api";
import { load, save } from "./storage";

export function useMediaQuery(query: string) {
  return useSyncExternalStore(
    (cb) => {
      const m = matchMedia(query);
      m.addEventListener("change", cb);
      return () => m.removeEventListener("change", cb);
    },
    () => matchMedia(query).matches,
  );
}

export function useOverview() {
  return useQuery({ queryKey: ["overview"], queryFn: api.overview, refetchInterval: 5000 });
}

/** Name and credit from the configuration; fixed while the daemon runs. */
export function useBranding() {
  const b = useQuery({ queryKey: ["branding"], queryFn: api.branding, staleTime: Infinity, retry: 2 }).data;
  return { ...b, name: b?.name || "rust-irrd" };
}

export function useSources() {
  return useQuery({ queryKey: ["sources"], queryFn: api.sources, refetchInterval: 3000 });
}

export function useDebounced<T>(value: T, delay = 250): T {
  const [v, set] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => set(value), delay);
    return () => clearTimeout(t);
  }, [value, delay]);
  return v;
}

/** A re-render every second, for "12 s ago" labels. */
export function useTick(ms = 1000) {
  const [, set] = useState(0);
  useEffect(() => {
    const t = setInterval(() => set((n) => n + 1), ms);
    return () => clearInterval(t);
  }, [ms]);
}

// ---------- preferences ----------

type Theme = "system" | "light" | "dark";
const themeListeners = new Set<() => void>();
let themePref = (load("irrd.theme") as Theme | null) ?? "system";
const systemDark = () => matchMedia("(prefers-color-scheme: dark)").matches;

function applyTheme() {
  document.documentElement.dataset.theme = themePref === "dark" || (themePref === "system" && systemDark()) ? "dark" : "light";
  for (const l of themeListeners) l();
}

if (typeof window !== "undefined") matchMedia("(prefers-color-scheme: dark)").addEventListener("change", applyTheme);

export function useTheme() {
  const theme = useSyncExternalStore(
    (cb) => {
      themeListeners.add(cb);
      return () => themeListeners.delete(cb);
    },
    () => themePref,
  );
  const resolved = useSyncExternalStore(
    (cb) => {
      themeListeners.add(cb);
      return () => themeListeners.delete(cb);
    },
    () => document.documentElement.dataset.theme as "dark" | "light",
  );
  const toggle = useCallback(() => {
    themePref = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    save("irrd.theme", themePref);
    applyTheme();
  }, []);
  return { theme, resolved, toggle };
}

const utcListeners = new Set<() => void>();
let utcPref = load("irrd.utc") !== "0";

export function useUtc() {
  const utc = useSyncExternalStore(
    (cb) => {
      utcListeners.add(cb);
      return () => utcListeners.delete(cb);
    },
    () => utcPref,
  );
  const toggle = useCallback(() => {
    utcPref = !utcPref;
    save("irrd.utc", utcPref ? "1" : "0");
    for (const l of utcListeners) l();
  }, []);
  return { utc, toggle };
}

// ---------- keyboard ----------

export function isTyping(e: KeyboardEvent) {
  const t = e.target as HTMLElement | null;
  if (!t) return false;
  return t.isContentEditable || t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT";
}

/** Single-key page shortcuts. Ignored while typing or with a dialog open. */
export function useKeys(map: Record<string, () => void>, enabled = true) {
  const latest = useRef(map);
  latest.current = map;
  useEffect(() => {
    if (!enabled) return;
    const h = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || isTyping(e) || e.defaultPrevented) return;
      if (document.querySelector('[role="dialog"],[role="alertdialog"]') && e.key !== "Escape") return;
      const f = latest.current[e.key];
      if (f) {
        e.preventDefault();
        f();
      }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [enabled]);
}
