import { useState, useSyncExternalStore } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Pause, Play, Power, PowerOff, RefreshCw, RotateCcw } from "lucide-react";
import { toast } from "sonner";
import { adminToken, api, ApiError, type SourceAction, type SourceStatus } from "@/lib/api";
import { useOverview } from "@/lib/hooks";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogTitle } from "./ui/alert-dialog";
import { Button } from "./ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "./ui/dialog";
import { Input } from "./ui/input";

const DONE: Record<SourceAction, string> = {
  sync: "Sync requested",
  reload: "Full snapshot reimport requested",
  pause: "Mirroring paused",
  resume: "Mirroring resumed",
  enable: "Mirroring enabled",
  disable: "Mirroring disabled",
};

const useToken = () => useSyncExternalStore(adminToken.subscribe, adminToken.get);

/** Whether this viewer operates the daemon: operator actions are on, and need no token or one is saved here. */
export function useOperator() {
  const o = useOverview().data;
  const token = useToken();
  return !!o?.admin_enabled && (!o.admin_requires_token || !!token);
}

/** Sits on the Sources pages. Says nothing to the public: only operators see the state of operator actions. */
export function AdminNotice() {
  const o = useOverview().data;
  const has = useToken();
  if (!o?.admin_enabled) return null;
  if (!o.admin_requires_token) {
    return <p className="max-w-prose rounded-md border border-warn/50 px-3 py-2 text-sm">This daemon accepts operator actions from anyone who can reach it, without a token.</p>;
  }
  if (!has) return null;
  return (
    <p className="flex items-center gap-2 text-xs text-muted-foreground">
      <KeyRound className="size-3.5" aria-hidden /> Admin token saved in this browser.
      <button
        type="button"
        className="underline underline-offset-2 hover:text-foreground"
        onClick={() => {
          adminToken.set(null);
          toast("Admin token removed from this browser");
        }}
      >
        Forget token
      </button>
    </p>
  );
}

/** Operator actions on a source. Hidden when the daemon has none; behind a sign-in link until a token is entered. */
export function SourceControls({ source, compact }: { source: SourceStatus; compact?: boolean }) {
  const o = useOverview().data;
  const token = useToken();
  const qc = useQueryClient();
  const [confirm, setConfirm] = useState<"reload" | "disable" | null>(null);
  // "sign-in": the token dialog opened from the sign-in link, with no action waiting on it.
  const [tokenFor, setTokenFor] = useState<SourceAction | "sign-in" | null>(null);
  const [rejected, setRejected] = useState(false);
  const [draft, setDraft] = useState("");

  const run = useMutation({
    mutationFn: (action: SourceAction) => api.action(source.name, action, adminToken.get()),
    onSuccess: (_, action) => {
      toast.success(`${DONE[action]} for ${source.name}`);
      void qc.invalidateQueries({ queryKey: ["sources"] });
      void qc.invalidateQueries({ queryKey: ["source", source.name] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e, action) => {
      if (e instanceof ApiError && e.status === 401) {
        adminToken.set(null);
        setRejected(true);
        setDraft("");
        setTokenFor(action);
      } else {
        toast.error(e instanceof Error ? e.message : String(e));
      }
    },
  });

  const start = (action: SourceAction) => {
    if (o?.admin_requires_token && !token) {
      setRejected(false);
      setDraft("");
      setTokenFor(action);
      return;
    }
    run.mutate(action);
  };

  if (!o?.admin_enabled) return null;
  const locked = o.admin_requires_token && !token;
  const size = compact ? "sm" : "default";
  const off = run.isPending;

  return (
    <div className="flex flex-wrap gap-1.5">
      {locked ? (
        <button
          type="button"
          className="inline-flex items-center gap-1.5 text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
          onClick={() => {
            setRejected(false);
            setDraft("");
            setTokenFor("sign-in");
          }}
        >
          <KeyRound className="size-3.5" aria-hidden /> Operator sign-in
        </button>
      ) : (
        <>
          <Button size={size} variant="outline" disabled={off} onClick={() => start("sync")}>
            <RefreshCw /> Sync now
          </Button>
          {source.paused ? (
            <Button size={size} variant="outline" disabled={off} onClick={() => start("resume")}>
              <Play /> Resume
            </Button>
          ) : (
            <Button size={size} variant="outline" disabled={off} onClick={() => start("pause")}>
              <Pause /> Pause
            </Button>
          )}
          {source.enabled ? (
            <Button size={size} variant="outline" disabled={off} onClick={() => setConfirm("disable")}>
              <PowerOff /> Disable
            </Button>
          ) : (
            <Button size={size} variant="outline" disabled={off} onClick={() => start("enable")}>
              <Power /> Enable
            </Button>
          )}
          <Button size={size} variant="outline" disabled={off} onClick={() => setConfirm("reload")}>
            <RotateCcw /> Reimport snapshot
          </Button>
        </>
      )}

      <AlertDialog open={confirm !== null} onOpenChange={(v) => !v && setConfirm(null)}>
        <AlertDialogContent>
          <AlertDialogTitle>{confirm === "reload" ? `Reimport the full ${source.name} snapshot?` : `Disable mirroring of ${source.name}?`}</AlertDialogTitle>
          <AlertDialogDescription>
            {confirm === "reload"
              ? `The daemon downloads the whole snapshot from upstream again and rebuilds ${source.name}, which currently holds ${source.objects.toLocaleString("en-GB")} objects. This is slow and loads the upstream.`
              : `The daemon stops updating ${source.name} until someone enables it again. Queries keep answering from the data already stored, which will age.`}
          </AlertDialogDescription>
          <div className="mt-4 flex justify-end gap-2">
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (confirm) start(confirm);
                setConfirm(null);
              }}
            >
              {confirm === "reload" ? "Reimport snapshot" : "Disable mirroring"}
            </AlertDialogAction>
          </div>
        </AlertDialogContent>
      </AlertDialog>

      <Dialog open={tokenFor !== null} onOpenChange={(v) => !v && setTokenFor(null)}>
        <DialogContent>
          <DialogTitle>{rejected ? "The daemon rejected that token" : "Enter the admin token"}</DialogTitle>
          <DialogDescription className="mt-1">
            Operator actions need the value of <code className="font-mono text-xs">web.admin_token</code> from the daemon's configuration. It is kept in this browser's local storage and sent only to this daemon.
          </DialogDescription>
          <form
            className="mt-3 flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              const t = draft.trim();
              if (!t || !tokenFor) return;
              adminToken.set(t);
              const action = tokenFor;
              setTokenFor(null);
              if (action !== "sign-in") run.mutate(action);
            }}
          >
            <Input autoFocus type="password" autoComplete="off" aria-label="Admin token" value={draft} onChange={(e) => setDraft(e.target.value)} placeholder="Admin token" />
            <Button type="submit" disabled={!draft.trim()}>
              {tokenFor === "sign-in" ? "Sign in" : "Save and continue"}
            </Button>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
