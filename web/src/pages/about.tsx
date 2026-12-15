import { Link } from "react-router-dom";
import { Fields, Panel } from "@/components/common";
import { NodeName, Page, PoweredBy } from "@/components/shell";
import { useBranding, useOverview } from "@/lib/hooks";
import { num } from "@/lib/format";

const prose = "space-y-3 p-3 text-sm leading-relaxed [&_p]:max-w-prose";

/** What this service is: the operator's web.branding.about text and live facts. How to use it is the Usage Guide's job. */
export default function About() {
  const b = useBranding();
  const o = useOverview().data;
  const [lead, ...rest] = (b.about ?? "").split(/\n\s*\n/).map((p) => p.trim()).filter(Boolean);
  const mirrors = o?.sources.map((s) => s.name) ?? [];

  return (
    <Page className="space-y-3 p-3">
      <header className="space-y-2 pb-1">
        <h1 className="wide text-lg font-semibold">About {b.name}</h1>
        {lead && <p className="max-w-prose text-base leading-relaxed text-balance">{lead}</p>}
      </header>

      <div className="grid items-start gap-3 lg:grid-cols-[3fr_2fr]">
        <div className="space-y-3">
          {rest.length > 0 && (
            <Panel title={`How ${b.name} runs`} bodyClassName={prose}>
              {rest.map((p, i) => (
                <p key={i}>{p}</p>
              ))}
            </Panel>
          )}

          <Panel title="The software" bodyClassName={prose}>
            <p>
              rust-irrd{o ? ` ${o.version}` : ""} is an Internet Routing Registry daemon written in Rust and compatible with IRRd. It mirrors registries over NRTM and
              snapshots, validates routes against RPKI, and builds prefix lists itself rather than calling out to other tools.
            </p>
            <nav aria-label="Get started" className="flex flex-wrap gap-x-4 gap-y-1">
              <Link className="underline underline-offset-2" to="/explorer">Look something up</Link>
              <Link className="underline underline-offset-2" to="/prefix-lists">Build a prefix list</Link>
              <Link className="underline underline-offset-2" to="/guide">How to query it</Link>
            </nav>
          </Panel>
        </div>

        <div className="space-y-3">
          <Panel title="Right now" bodyClassName="p-3 text-sm">
            {o ? (
              <Fields
                items={[
                  ["Registries", <span>{mirrors.length} mirrored: <span className="text-muted-foreground">{mirrors.join(", ")}</span></span>],
                  ["RPSL objects", <span className="tnum">{num(o.total_objects)}</span>],
                  ...(o.rpki ? ([["RPKI", <span className="tnum">{num(o.rpki.roas)} ROAs, {num(o.rpki.aspas)} ASPAs</span>]] as [string, React.ReactNode][]) : []),
                  ...(b.node ? ([["Answered by", <span>node <span className="font-mono">{b.node}</span></span>]] as [string, React.ReactNode][]) : []),
                ]}
              />
            ) : (
              <p className="text-muted-foreground">Loading…</p>
            )}
          </Panel>
        </div>
      </div>

      <div className="flex flex-wrap items-end justify-between gap-3 pt-2 text-xs text-muted-foreground">
        <PoweredBy className="flex items-start" />
        <NodeName />
      </div>
    </Page>
  );
}
