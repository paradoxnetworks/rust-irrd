import { useEffect, type ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";
import { Panel } from "@/components/common";
import { useOperator } from "@/components/admin";
import { NodeName, Page, PoweredBy } from "@/components/shell";
import { useBranding, useOverview } from "@/lib/hooks";

function Code({ children }: { children: string }) {
  return <pre className="overflow-x-auto rounded-md border bg-muted/50 px-3 py-2 font-mono text-xs leading-relaxed">{children}</pre>;
}

function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <Panel title={<span id={id}>{title}</span>} bodyClassName="space-y-3 p-3 text-sm leading-relaxed [&_p]:max-w-prose">
      {children}
    </Panel>
  );
}

function Table({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 sm:grid-cols-[minmax(11rem,max-content)_1fr]">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="font-mono text-xs break-all sm:pt-0.5">{k}</dt>
          <dd className="mb-1 text-muted-foreground sm:mb-0">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

const SECTIONS = [
  ["whois", "WHOIS queries"],
  ["graphql", "GraphQL"],
  ["prefix-lists", "Prefix lists"],
  ["rpki", "RPKI and RTR"],
  ["rpki-explorer", "RPKI explorer"],
  ["dashboard", "This dashboard"],
  ["operations", "Running the daemon"],
] as const;

/** Sections about running the daemon, not using it: only operators see them, as with the admin controls. */
const OPERATOR_ONLY = new Set<string>(["operations"]);

/** How to use the daemon, with examples filled in for the host this page was loaded from. */
export default function Guide() {
  const rpki = useOverview().data?.rpki;
  const brand = useBranding().name;
  const host = window.location.hostname || "localhost";
  const web = window.location.origin;
  const rtrPort = rpki?.rtr_listen[0]?.split(":").pop() ?? "8282";
  const operator = useOperator();
  // A link from another page (the RPKI page's "How to read this page") lands on its section.
  const hash = useLocation().hash;
  useEffect(() => {
    if (hash) document.getElementById(hash.slice(1))?.scrollIntoView({ block: "start" });
  }, [hash]);

  return (
    <Page className="space-y-3 p-3">
      <h1 className="wide text-lg font-semibold">Using {brand}</h1>
      <nav aria-label="Sections" className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
        {SECTIONS.filter(([id]) => operator || !OPERATOR_ONLY.has(id)).map(([id, t]) => (
          <a key={id} href={`#${id}`} className="text-muted-foreground underline-offset-2 hover:text-foreground hover:underline">
            {t}
          </a>
        ))}
        <Link to="/about" className="text-muted-foreground underline-offset-2 hover:text-foreground hover:underline">About {brand}</Link>
      </nav>

      <Section id="whois" title="WHOIS queries">
        <p>
          The daemon answers IRRd's query language on port 43, so bgpq4, IRRToolSet and other IRR tools work unchanged. Commands start with
          <code className="mx-1 font-mono">!</code>; anything else is a RIPE-style query.
        </p>
        <Code>{`whois -h ${host} '!gAS13335'        # IPv4 prefixes originated by AS13335
whois -h ${host} -- '-s RADB -T route -i origin AS13335'
bgpq4 -h ${host} -4 -l PL-EXAMPLE AS-EXAMPLE`}</Code>
        <Table
          rows={[
            ["!gAS65000 / !6AS65000", "IPv4 / IPv6 prefixes with that origin."],
            ["!iAS-SET  !iAS-SET,1", "Members of an as-set or route-set; ,1 expands recursively."],
            ["!aAS-SET  !a4 / !a6", "All prefixes of a set's members, optionally one address family."],
            ["!r192.0.2.0/24[,o|l|L|M]", "Route objects: exact; ,o origins only; ,l one level less specific; ,L all less specific; ,M more specific."],
            ["!mroute,192.0.2.0/24AS65000", "One object by class and primary key."],
            ["!oMNT-EXAMPLE", "Objects maintained by a mntner."],
            ["!sRADB,RIPE  !s-lc", "Choose sources for this connection; list the current choice."],
            ["!j-*", "Mirror status and serials of every source."],
            ["!!", "Keep the connection open for more queries."],
            ["!fno-rpki-filter", "Show RPKI-invalid routes in !m, !r, !o and RIPE-style queries on this connection."],
          ]}
        />
      </Section>

      <Section id="graphql" title="GraphQL">
        <p>
          IRRd's GraphQL API is at <code className="font-mono">{web}/graphql</code>. Open it in a browser for the GraphiQL editor, or POST queries:
        </p>
        <Code>{`curl -s ${web}/graphql -H 'content-type: application/json' \\
  -d '{"query":"{ asnPrefixes(asns: [13335], ipVersion: 4) { asn prefixes } }"}'`}</Code>
        <Table
          rows={[
            ["rpslObjects(...)", "Search objects by class, key, attributes, prefix, origin or RPKI status. Without rpkiStatus, invalid routes are left out."],
            ["asnPrefixes / asSetPrefixes", "Prefixes per origin AS or per as-set."],
            ["recursiveSetMembers", "Recursive set expansion."],
            ["databaseStatus", "Per-source mirror status."],
          ]}
        />
      </Section>

      <Section id="prefix-lists" title="Prefix lists">
        <p>
          Router prefix lists in bgpq4's formats, at <code className="font-mono">/{"{vendor}"}/{"{v4|v6}"}/{"{AS or as-set}"}</code>. Vendors: arista, eos,
          juniper, junos-prefix-list, junos-route-filter-list, bird, routeros6, routeros7, ios-xr, ext-acl, cisco, nokia, nokia-mdcli, srlinux, huawei, huawei-xpl, openbgpd,
          openbgpd-prefix-set, json. Add <code className="font-mono">?name=</code> to name the list, <code className="font-mono">?aggregate=false</code> for one entry per prefix
          (Junos prefix-lists are never aggregated: bgpq4 can't). The <Link className="underline" to="/prefix-lists">Prefix Lists</Link> page builds them for you.
        </p>
        <p>
          AS-path filters use <code className="font-mono">as-path-in</code> (bgpq4 -f: routes received from <code className="font-mono">?asn=</code> that originate in the target's ASes)
          or <code className="font-mono">as-path-out</code> (bgpq4 -G) in place of the family. For an AS target, <code className="font-mono">?asn=</code> defaults to the AS itself.
        </p>
        <Code>{`curl -s ${web}/arista/v4/AS-EXAMPLE?name=CUST-EXAMPLE
curl -s ${web}/juniper/v6/AS65000_AS-CUST
curl -s ${web}/bird/v4/AS13335
curl -s '${web}/cisco/as-path-in/AS-EXAMPLE?asn=65000&name=FROM-65000'`}</Code>
      </Section>

      <Section id="rpki" title="RPKI and RTR">
        <p>
          ROAs {rpki?.validator ? "come from the built-in validator, which fetches and validates the RPKI repositories itself," : <>are loaded from {rpki ? <code className="font-mono break-all">{rpki.roa_source}</code> : "the configured ROA export"}</>}
          {rpki ? ` every ${Math.round(rpki.import_interval_seconds / 60)} minutes` : ""}. A route is <b>valid</b> when a covering ROA matches its
          origin and length, <b>invalid</b> when covering ROAs exist but none matches, and <b>not_found</b> otherwise. Invalid routes are always left out of
          prefix lists (!g, !6, !a, set expansion) and are hidden elsewhere unless asked for. ROAs also appear as objects in the <code className="font-mono">RPKI</code> source.
        </p>
        {rpki?.rtr_listen.length ? (
          <>
            <p>
              The same data is served to routers over RTR on port {rtrPort}, replacing a separate StayRTR. Routers speaking RTR version 2 also receive ASPAs;
              versions 0 and 1 get ROAs only. The connection is unauthenticated TCP, so allow only your routers to reach it. Example for BIRD 2:
            </p>
            <Code>{`roa4 table rpki4;
roa6 table rpki6;

protocol rpki rust_irrd {
  roa4 { table rpki4; };
  roa6 { table rpki6; };
  remote "${host}" port ${rtrPort};
}`}</Code>
          </>
        ) : (
          <p>To serve this data to routers over RTR, set <code className="font-mono">rtr_listen</code> in the <code className="font-mono">[rpki]</code> section.</p>
        )}
      </Section>

      <Section id="rpki-explorer" title="RPKI explorer">
        <p>
          The <Link className="underline" to="/rpki">RPKI</Link> page answers one question about a network: are its routes RPKI-valid, and if not, which ROA
          says so. Search an AS number, a prefix or an address (an address is looked up as its /32 or /128). The answer comes first, in one or two
          sentences: for an AS, how many of the prefixes it announces are valid, invalid or not found, its ROAs and how many of them are not announced,
          its ASPA, and the IRR route objects that fail RPKI; for a prefix, the route that carries it and the ROA that makes it valid, or the ROA that
          makes it invalid. Every figure jumps to its section. When nothing is wrong, the page says so.
        </p>
        <p>
          <b>Problems</b> come next, only when there are any: each invalid route and each invalid IRR route object, with the ROAs that conflict with it.
          A route is <b>invalid (ASN)</b> when no covering ROA names its origin and <b>invalid (length)</b> when one does but the prefix is longer than
          that ROA&apos;s maximum length; <b>not found</b> means no ROA covers it at all (RFC 6811). Each ROA is one prefix, origin AS and maximum length,
          as the validator outputs it.
        </p>
        <p>
          <b>For an AS</b>, the Prefixes table has one row per prefix it announces or holds a ROA for: its state, the route collectors that carry it,
          and its ROAs. A ROA row marked <b>in use (more-specifics)</b> has no route for exactly that prefix, but routes of the AS inside it use the ROA;
          <b> ROA not announced</b> means no route uses it. BGP paths lists each distinct path once, with the collectors that carry it.{" "}
          <b>For a prefix</b>, Routes lists the exact route first, then the less specific routes that cover it (a default route is greyed out), then the
          more-specific routes, the ROAs that cover the prefix or sit inside it, and the IRR route objects registered for it.
        </p>
        <p>
          <b>Filters.</b> IPv4 / IPv6 and a state filter (invalid, not found, valid) cut the tables, and stay in the page&apos;s address so a filtered
          view can be shared; they never change the verdict, which always counts everything. Copy prefixes copies the prefixes of the table as filtered.
          Lists are cut at 200 rows and say how many there are; where a search had to stop early it says <b>at least</b>.
        </p>
        <p>
          <b>Route collectors.</b> Where the node takes full tables from its sites&apos; route collectors (named rc01, rc02 and so on), the routes come
          from them. Each node shows its own sites&apos; view, the page says which node answered and which collectors are up, and a collector that is down
          contributes no routes. With the BGP view off, the page says announcements are unknown rather than guessing.
        </p>
        <p>
          <b>ASPA hop marks.</b> Between two ASes of a path, read left to right (the left AS is nearer the collector, the right one nearer the origin),
          a mark shows what their ASPAs say about that hop: an arrow up, the left AS&apos;s ASPA lists the right one as a provider; an arrow down, the
          right AS&apos;s ASPA lists the left one; both arrows, each lists the other; a dash, an ASPA there lists neither; a faint dot, neither AS has
          an ASPA. Hover a mark for the sentence. The marks are information, in neutral colours: they are not a verdict on the path. Prepends collapse
          into one AS, and no mark is shown into or out of an AS_SET. The legend sits in the header of each table of paths.
        </p>
        <p>
          <b>With no search</b>, the page shows one line on what the node holds (ROAs, ASPAs, router keys, when the validator last ran, and repositories it
          could not sync); Validator health opens the details: trust anchors, repositories by outcome, those not synced, and rejected objects.
        </p>
        <p>
          <b>Seen in BGP in the IRR Explorer.</b> In a prefix search, each route object gets a BGP column: whether its origin announces exactly that
          prefix in this node&apos;s BGP sessions, and which origins do, each with its RPKI state. The Explorer says which node&apos;s view it shows.
        </p>
      </Section>

      <Section id="dashboard" title="This dashboard">
        <Table
          rows={[
            ["Overview", <>Health of every source, RPKI, query and ingestion rates, and objects by class. <Link className="underline" to="/">Open</Link></>],
            ["Live Updates", <>Every NRTM and import change as it lands, with filters and history. <Link className="underline" to="/live">Open</Link></>],
            ["Sources", <>Each mirror's state, serials and errors; select one for its history and settings. <Link className="underline" to="/sources">Open</Link></>],
            ["IRR Explorer", <>Search for an AS, prefix, set or object and see what each source says. <Link className="underline" to="/explorer">Open</Link></>],
            ["?", "Keyboard shortcuts. Ctrl+K opens the command palette from anywhere."],
          ]}
        />
        {operator && <p>Operator actions on a source (sync now, reload, pause, disable) need the admin token configured as web.admin_token.</p>}
      </Section>

      {operator && (
        <Section id="operations" title="Running the daemon">
          <Table
            rows={[
              ["systemctl reload rust-irrd", "Re-read the configuration and apply [[sources]] changes without a restart. Other sections need a restart."],
              ["rust-irrd --check-config", "Validate a configuration file without starting."],
              [`${web}/metrics`, "Prometheus metrics: sync lag, query rates, ROA polls, RTR clients and serial."],
              [`${web}/healthz  /readyz`, "Liveness, and readiness once required sources have data."],
            ]}
          />
        </Section>
      )}
      <div className="flex flex-wrap items-end justify-between gap-3 pt-2 text-xs text-muted-foreground">
        <PoweredBy className="flex items-start" />
        <NodeName />
      </div>
    </Page>
  );
}
