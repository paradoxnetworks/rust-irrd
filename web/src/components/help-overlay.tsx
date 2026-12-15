import { Dialog, DialogContent, DialogTitle } from "./ui/dialog";

const GROUPS: [string, [string[], string][]][] = [
  ["Anywhere", [
    [["/"], "Focus this page's search, or open the palette"],
    [["Ctrl", "K"], "Open the command palette"],
    [["g", "o"], "Go to Overview"],
    [["g", "l"], "Go to Live Updates"],
    [["g", "s"], "Go to Sources"],
    [["g", "e"], "Go to IRR Explorer"],
    [["g", "r"], "Go to RPKI"],
    [["g", "p"], "Go to Prefix Lists"],
    [["g", "h"], "Go to the usage guide"],
    [["t"], "Switch theme"],
    [["u"], "Switch UTC and local time"],
    [["?"], "Show this list"],
    [["Esc"], "Close a panel, or leave a text field"],
  ]],
  ["Live Updates", [
    [["Space"], "Pause or resume"],
    [["a"], "Turn auto-scroll on or off"],
    [["c"], "Clear the view"],
    [["h"], "Switch between live and history"],
    [["f"], "Show or hide filters"],
    [["j"], "Select the next older event"],
    [["k"], "Select the next newer event"],
    [["Enter"], "Open the selected event"],
  ]],
];

export function HelpOverlay({ open, onOpenChange }: { open: boolean; onOpenChange: (v: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[80vh] max-w-2xl overflow-y-auto">
        <DialogTitle>Keyboard shortcuts</DialogTitle>
        <div className="mt-3 grid gap-5 sm:grid-cols-2">
          {GROUPS.map(([name, keys]) => (
            <section key={name}>
              <h3 className="mb-1.5 text-sm font-semibold">{name}</h3>
              <dl className="space-y-1">
                {keys.map(([k, what]) => (
                  <div key={what} className="flex items-baseline justify-between gap-3">
                    <dt className="order-2 flex shrink-0 gap-1">
                      {k.map((x) => (
                        <kbd key={x} className="rounded-sm border bg-muted px-1.5 font-mono text-xs">{x}</kbd>
                      ))}
                    </dt>
                    <dd className="text-sm text-muted-foreground">{what}</dd>
                  </div>
                ))}
              </dl>
            </section>
          ))}
        </div>
      </DialogContent>
    </Dialog>
  );
}
