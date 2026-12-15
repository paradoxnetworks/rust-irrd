import { memo, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Check, Copy } from "lucide-react";
import { highlight, type Segment } from "@/lib/rpsl";
import { cn } from "@/lib/utils";
import { Button } from "./ui/button";

export function RpslSegment({ s }: { s: Segment }) {
  if (s.href) {
    return (
      <Link to={s.href} className="underline decoration-muted-foreground/50 underline-offset-2 hover:text-primary hover:decoration-current">
        {s.text}
      </Link>
    );
  }
  if (s.kind === "attr") return <span className="text-attr">{s.text}</span>;
  if (s.kind === "comment") return <span className="text-muted-foreground italic">{s.text}</span>;
  return <>{s.text}</>;
}

export const RpslView = memo(function RpslView({ text, className }: { text: string; className?: string }) {
  const lines = useMemo(() => highlight(text), [text]);
  return (
    <div className={cn("group relative", className)}>
      <CopyButton text={text} label="Copy object" className="absolute top-1 right-1 opacity-0 group-hover:opacity-100 focus-visible:opacity-100 max-md:opacity-100" />
      <pre className="overflow-x-auto p-2 font-mono text-xs leading-[1.55]">
        <code>
          {lines.map((l, i) => (
            <div key={i} className="min-h-[1.55em] whitespace-pre-wrap [overflow-wrap:anywhere]">
              {l.segments.map((s, j) => (
                <RpslSegment key={j} s={s} />
              ))}
            </div>
          ))}
        </code>
      </pre>
    </div>
  );
});

export function CopyButton({ text, label, className }: { text: string; label: string; className?: string }) {
  const [done, setDone] = useState(false);
  return (
    <Button
      variant="ghost"
      size="sm"
      className={className}
      aria-label={label}
      title={label}
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => {
          setDone(true);
          setTimeout(() => setDone(false), 1200);
        });
      }}
    >
      {done ? <Check /> : <Copy />}
    </Button>
  );
}
