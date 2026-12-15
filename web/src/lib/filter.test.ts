import { describe, expect, it } from "vitest";
import type { EventRow } from "./api";
import { compileFilter, parseAsn, parsePrefix, type EventFilter } from "./filter";

const ev = (over: Partial<EventRow>): EventRow => ({
  seq: 1,
  ts_ms: 1000,
  source: "T",
  serial: 12,
  op: "ADD",
  class: "route",
  pk: "192.0.2.0/24AS65000",
  origin_asn: 65000,
  latency_us: 1,
  status: "Applied",
  error: null,
  has_prev: false,
  ...over,
});

const route = ev({ serial: 10 });
const setAdd = ev({ serial: 11, class: "as-set", pk: "AS-Z", origin_asn: null });
const setDel = ev({ serial: 12, class: "as-set", pk: "AS-Z", origin_asn: null, op: "DEL" });
const setAdd2 = ev({ serial: 13, class: "as-set", pk: "AS-Z", origin_asn: null });
const all = [route, setAdd, setDel, setAdd2];

describe("matches() mirror", () => {
  // The same table as event_history_filters_and_diff in crates/irrd-web/src/tests.rs.
  const table: [EventFilter, number][] = [
    [{ op: "DEL" }, 1],
    [{ op: "del" }, 1],
    [{ class: "route" }, 1],
    [{ class: "as-set" }, 3],
    [{ class: "as-set,route" }, 4],
    [{ class: "AS-SET" }, 0],
    [{ source: "T" }, 4],
    [{ source: "t,x" }, 4],
    [{ source: "X" }, 0],
    [{ asn: "AS65000" }, 1],
    [{ asn: "65000" }, 1],
    [{ asn: "1" }, 0],
    [{ asn: "bogus" }, 0],
    [{ prefix: "192.0.2.0/25" }, 1],
    [{ prefix: "192.0.0.0/16" }, 1],
    [{ prefix: "198.51.100.0/24" }, 0],
    [{ prefix: "AS-Z" }, 3],
    [{ set: "AS-Z" }, 3],
    [{ set: "as-z" }, 3],
    [{ pk: "as-z" }, 3],
    [{ q: "as-z" }, 3],
    [{ q: "12" }, 1],
    [{ status: "applied" }, 4],
    [{ status: "Rejected" }, 0],
    [{ since_ms: 9999999999999 }, 0],
    [{ until_ms: 1 }, 0],
    [{ since_ms: 1000, until_ms: 1000 }, 4],
  ];
  for (const [filter, want] of table) {
    it(JSON.stringify(filter), () => expect(all.filter(compileFilter(filter)).length).toBe(want));
  }

  it("matches IPv6 by containment, not across families", () => {
    const v6 = ev({ class: "route6", pk: "2001:db8::/32AS1" });
    expect(compileFilter({ prefix: "2001:db8:1::/48" })(v6)).toBe(true);
    expect(compileFilter({ prefix: "2001:db9::/32" })(v6)).toBe(false);
    expect(compileFilter({ prefix: "0.0.0.0/0" })(v6)).toBe(false);
  });

  it("searches rejection messages", () => {
    expect(compileFilter({ q: "bad attr" })(ev({ error: "BAD ATTR", pk: null, class: null }))).toBe(true);
  });
});

describe("parsers", () => {
  it("parses ASNs as parse_asn does", () => {
    expect(parseAsn("as65000")).toBe(65000);
    expect(parseAsn("1.10")).toBe(65546);
    expect(parseAsn("AS")).toBe(null);
    expect(parseAsn("99999999999")).toBe(null);
  });
  it("rejects prefixes with host bits set", () => {
    expect(parsePrefix("192.0.2.1/24")).toBe(null);
    expect(parsePrefix("192.0.2.1")).not.toBe(null);
    expect(parsePrefix("::/0")).not.toBe(null);
    expect(parsePrefix("::ffff:192.0.2.0/120")).not.toBe(null);
    expect(parsePrefix("1:2:3")).toBe(null);
  });
});
