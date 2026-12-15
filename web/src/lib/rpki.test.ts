import { describe, expect, it } from "vitest";
import type { BgpSession, RpkiAsnLookup, RpkiPrefixLookup, RpkiSummary } from "./api";
import { announcedStatus, collectorsLine, copiedText, documentTitle, foldList, hopKind, hopTitle, invalidReason, moreInvalidText, normaliseQuery, pathHops, rovLabel, rpkiState, verdict, verdictText } from "./rpki";

describe("rovLabel", () => {
  it("names each state and its tone", () => {
    expect(rovLabel("valid")).toEqual({ text: "valid", tone: "good" });
    expect(rovLabel("invalid_asn")).toEqual({ text: "invalid (ASN)", tone: "bad" });
    expect(rovLabel("invalid_length")).toEqual({ text: "invalid (length)", tone: "bad" });
    expect(rovLabel("not_found").tone).toBe("muted");
  });
  it("shows an unknown state as it came, muted", () => {
    expect(rovLabel("odd")).toEqual({ text: "odd", tone: "muted" });
  });
});

describe("hopKind", () => {
  it("reads both directions, a listing first, absence apart from a miss", () => {
    expect(hopKind({ a_lists_b: true, b_lists_a: null })).toBe("up");
    expect(hopKind({ a_lists_b: true, b_lists_a: false })).toBe("up");
    expect(hopKind({ a_lists_b: null, b_lists_a: true })).toBe("down");
    expect(hopKind({ a_lists_b: false, b_lists_a: true })).toBe("down");
    expect(hopKind({ a_lists_b: true, b_lists_a: true })).toBe("both");
    expect(hopKind({ a_lists_b: false, b_lists_a: null })).toBe("not_listed");
    expect(hopKind({ a_lists_b: false, b_lists_a: false })).toBe("not_listed");
    expect(hopKind({ a_lists_b: null, b_lists_a: null })).toBe("none");
  });
});

describe("hopTitle", () => {
  it("says what each AS's ASPA says about the other, left AS first", () => {
    expect(hopTitle({ a_lists_b: true, b_lists_a: null }, 52025, 6939)).toBe("AS52025's ASPA lists AS6939 as a provider. AS6939 has no ASPA.");
    expect(hopTitle({ a_lists_b: false, b_lists_a: null }, 52025, 6939)).toBe("AS52025's ASPA does not list AS6939. AS6939 has no ASPA.");
    expect(hopTitle({ a_lists_b: null, b_lists_a: true }, 65002, 65000)).toBe("AS65002 has no ASPA. AS65000's ASPA lists AS65002 as a provider.");
    expect(hopTitle({ a_lists_b: null, b_lists_a: false }, 65002, 65000)).toBe("AS65002 has no ASPA. AS65000's ASPA does not list AS65002.");
    expect(hopTitle({ a_lists_b: true, b_lists_a: true }, 1, 2)).toBe("AS1's ASPA lists AS2 as a provider. AS2's ASPA lists AS1 as a provider.");
    expect(hopTitle({ a_lists_b: true, b_lists_a: false }, 1, 2)).toBe("AS1's ASPA lists AS2 as a provider. AS2's ASPA does not list AS1.");
    expect(hopTitle({ a_lists_b: false, b_lists_a: true }, 1, 2)).toBe("AS1's ASPA does not list AS2. AS2's ASPA lists AS1 as a provider.");
    expect(hopTitle({ a_lists_b: false, b_lists_a: false }, 1, 2)).toBe("AS1's ASPA does not list AS2. AS2's ASPA does not list AS1.");
    expect(hopTitle({ a_lists_b: null, b_lists_a: null }, 1, 2)).toBe("Neither AS1 nor AS2 has an ASPA.");
  });
});

describe("normaliseQuery", () => {
  it("writes an AS number the way the API reads it", () => {
    expect(normaliseQuery(" as 52025 ")).toBe("AS52025");
    expect(normaliseQuery("52025")).toBe("AS52025");
  });
  it("leaves prefixes and addresses alone", () => {
    expect(normaliseQuery(" 192.0.2.0/24 ")).toBe("192.0.2.0/24");
    expect(normaliseQuery("2001:db8::/32")).toBe("2001:db8::/32");
  });
});

describe("rpkiState", () => {
  const run = {} as NonNullable<RpkiSummary["summary"]>;
  const sum = (validator: boolean, summary: RpkiSummary["summary"], n: number): Pick<RpkiSummary, "validator" | "summary" | "counts"> => ({
    validator,
    summary,
    counts: { vrps: n, aspas: 0, router_keys: 0 },
  });
  it("is first_run only for a validator with no accepted run", () => {
    expect(rpkiState(sum(true, null, 0))).toBe("first_run");
    expect(rpkiState(sum(true, null, 5))).toBe("first_run");
  });
  it("is no_data without a validator and without data", () => {
    expect(rpkiState(sum(false, null, 0))).toBe("no_data");
  });
  it("is ready otherwise, zero counts included", () => {
    expect(rpkiState(sum(true, run, 0))).toBe("ready");
    expect(rpkiState(sum(true, run, 5))).toBe("ready");
    expect(rpkiState(sum(false, null, 3))).toBe("ready");
  });
});

describe("pathHops", () => {
  it("collapses prepends into one AS and one hop mark", () => {
    expect(pathHops([65002, 65002, 65000], [{ from: 65002, to: 65000, a_lists_b: null, b_lists_a: true }])).toEqual([
      { kind: "as", asn: 65002, text: "65002", repeat: 2 },
      { kind: "hop", mark: "down", title: "AS65002 has no ASPA. AS65000's ASPA lists AS65002 as a provider." },
      { kind: "as", asn: 65000, text: "65000", repeat: 1 },
    ]);
  });
  it("shows a set as {a b}, with no hop into or out of it", () => {
    expect(pathHops([65002, [65010, 65011], 65000], [])).toEqual([
      { kind: "as", asn: 65002, text: "65002", repeat: 1 },
      { kind: "set", ases: [65010, 65011], text: "{65010 65011}" },
      { kind: "as", asn: 65000, text: "65000", repeat: 1 },
    ]);
  });
  it("leaves a hop the API did not mark (no RPKI data) without a mark", () => {
    expect(pathHops([65003, 65000], [])).toEqual([
      { kind: "as", asn: 65003, text: "65003", repeat: 1 },
      { kind: "as", asn: 65000, text: "65000", repeat: 1 },
    ]);
  });
});

const roa = (prefix: string, asn: number, max_length: number, ta: string | null = "ripe") => ({ prefix, asn, max_length, ta, expires: null });
const up = (name: string): BgpSession => ({ name, state: "established", prefixes: 5 });

function asLookup(over: Partial<RpkiAsnLookup["summary"]> = {}, bgp: RpkiAsnLookup["bgp"] | "off" = null): RpkiAsnLookup {
  return {
    kind: "asn",
    aspa_loaded: true,
    query: "AS52025",
    asn: 52025,
    node: "lhr",
    filter: { family: null, state: null },
    summary: {
      announced: { prefixes: 79, valid: 79, invalid: 0, not_found: 0, unknown: 0 },
      roas: 89,
      roas_not_announced: 10,
      announced_without_roa: 0,
      aspa: { providers: 35 },
      customers: 97,
      router_keys: 0,
      irr_invalid: 0,
      truncated: false,
      ...over,
    },
    prefixes: [],
    prefixes_total: 0,
    rpki: { aspa: null, customers: [], customers_total: 0, router_keys: [] },
    bgp: bgp === "off" ? null : (bgp ?? { sessions: [up("rc01")], routes: [], routes_total: 0, routes_truncated: false }),
    irr_invalid: [],
    irr_invalid_total: 0,
    irr_truncated: false,
  };
}

describe("verdictText for an AS", () => {
  it("says ASPA is not loaded yet rather than none, before the first validator run", () => {
    const r = { ...asLookup({ aspa: null, customers: null, router_keys: null }), aspa_loaded: false };
    const [, details] = verdictText(r);
    expect(details).toContain("ASPA: not loaded yet");
    expect(details).not.toMatch(/No ASPA|list AS52025 as a provider|router key/);
  });
  it("says plainly when everything is fine", () => {
    expect(verdictText(asLookup())).toEqual([
      "Nothing is invalid: every announced prefix is valid.",
      "Announces 79 prefixes: 79 valid · 0 invalid · 0 not found. 89 ROAs (10 not announced). ASPA: 35 providers. 97 ASes list AS52025 as a provider.",
    ]);
  });
  it("leads with the invalids and the IRR routes that fail", () => {
    const r = asLookup({ announced: { prefixes: 3, valid: 1, invalid: 1, not_found: 1, unknown: 0 }, roas: 2, roas_not_announced: 0, aspa: null, customers: 1, router_keys: 1, irr_invalid: 1 });
    expect(verdictText(r)).toEqual([
      "1 announced prefix is RPKI-invalid. 1 IRR route fails RPKI.",
      "Announces 3 prefixes: 1 valid · 1 invalid · 1 not found. 2 ROAs, all announced. No ASPA. 1 AS lists AS52025 as a provider. 1 router key. 1 IRR route fails RPKI.",
    ]);
  });
  it("says at least when the route scan was cut", () => {
    const r = asLookup({ announced: { prefixes: 5000, valid: 4990, invalid: 10, not_found: 0, unknown: 0 } }, { sessions: [up("rc01")], routes: [], routes_total: 9000, routes_truncated: true });
    expect(verdictText(r)[0]).toBe("At least 10 announced prefixes are RPKI-invalid.");
    expect(verdictText(r)[1]).toMatch(/^Announces at least 5,000 prefixes \(the scan stopped early\): at least 4,990 valid · at least 10 invalid · at least 0 not found\. /);
  });
  it("does not claim anything about BGP with the BGP view off", () => {
    const r = asLookup({ announced: null, roas_not_announced: null, announced_without_roa: null }, "off");
    expect(verdictText(r)).toEqual([
      "No IRR route fails RPKI. Announcements can't be checked: the BGP view is off.",
      "Announced: unknown (BGP view off). 89 ROAs. ASPA: 35 providers. 97 ASes list AS52025 as a provider.",
    ]);
  });
  it("says so when there is no RPKI data", () => {
    const r = asLookup({ announced: { prefixes: 2, valid: 0, invalid: 0, not_found: 0, unknown: 2 }, roas: null, roas_not_announced: null, announced_without_roa: null, aspa: null, customers: null, router_keys: null });
    r.rpki = null;
    expect(verdictText(r)).toEqual(["No RPKI data on this node: nothing could be validated.", "Announces 2 prefixes, not validated."]);
  });
  it("never says no IRR route fails when the IRR search stopped at the query limits", () => {
    const ok = asLookup();
    ok.irr_truncated = true;
    const t = verdictText(ok);
    expect(t[0]).toBe("No announced prefix is invalid. IRR route objects: not fully checked (the search stopped at the query limits).");
    expect(verdict(ok)[0].tone).toBe("muted");
    expect(t.join(" ")).not.toMatch(/Nothing is invalid|No IRR route fails/);
    const bad = asLookup({ announced: { prefixes: 3, valid: 2, invalid: 1, not_found: 0, unknown: 0 } });
    bad.irr_truncated = true;
    expect(verdictText(bad)[0]).toBe("1 announced prefix is RPKI-invalid. IRR route objects: not fully checked (the search stopped at the query limits).");
    const off = asLookup({ announced: null, roas_not_announced: null, announced_without_roa: null }, "off");
    off.irr_truncated = true;
    expect(verdictText(off)[0]).toBe("Announcements can't be checked: the BGP view is off. IRR route objects: not fully checked (the search stopped at the query limits).");
  });
  it("makes no route claim when no route collector is up", () => {
    const r = asLookup({ announced: { prefixes: 0, valid: 0, invalid: 0, not_found: 0, unknown: 0 }, roas_not_announced: 89 }, { sessions: [{ name: "rc01", state: "idle", prefixes: 0 }], routes: [], routes_total: 0, routes_truncated: false });
    expect(verdictText(r)).toEqual([
      "No IRR route fails RPKI. Announcements can't be checked: no route collector is up.",
      "Announced: can't be checked (no route collector is up). 89 ROAs. ASPA: 35 providers. 97 ASes list AS52025 as a provider.",
    ]);
  });
  describe("when the scan was cut", () => {
    const cutBgp = { sessions: [up("rc01")], routes: [], routes_total: 40, routes_truncated: true };
    const cut = (a: { prefixes: number; valid: number; not_found: number }, over: Partial<RpkiAsnLookup["summary"]> = {}) =>
      asLookup({ announced: { ...a, invalid: 0, unknown: 0 }, roas_not_announced: null, truncated: true, ...over }, cutBgp);
    const never = /Nothing is invalid|No announced prefix is invalid|announces no prefix|Announces no prefix|not announced\)|all announced/;
    it("says how many it scanned, never that nothing is invalid", () => {
      const r = cut({ prefixes: 40, valid: 40, not_found: 0 });
      expect(verdictText(r)).toEqual([
        "No invalid prefix among the 40 scanned (the scan stopped early). No IRR route fails RPKI.",
        "Announces at least 40 prefixes (the scan stopped early): at least 40 valid · at least 0 invalid · at least 0 not found. 89 ROAs. ASPA: 35 providers. 97 ASes list AS52025 as a provider.",
      ]);
      expect(verdict(r)[0].tone).toBe("muted");
      expect(verdictText(r).join(" ")).not.toMatch(never);
    });
    it("claims nothing about BGP when it scanned no prefix", () => {
      const r = cut({ prefixes: 0, valid: 0, not_found: 0 });
      expect(verdictText(r)).toEqual([
        "No announced prefix was checked: the scan stopped early. No IRR route fails RPKI.",
        "Announced: not counted (the scan stopped early). 89 ROAs. ASPA: 35 providers. 97 ASes list AS52025 as a provider.",
      ]);
      expect(verdict(r)[0].tone).toBe("muted");
      expect(verdictText(r).join(" ")).not.toMatch(never);
    });
    it("keeps the IRR failures and the IRR limit, and ignores a ROA count the scan can't back", () => {
      const r = cut({ prefixes: 40, valid: 40, not_found: 0 }, { irr_invalid: 2, roas_not_announced: 7 });
      expect(verdictText(r)[0]).toBe("2 IRR routes fail RPKI. No invalid prefix among the 40 scanned (the scan stopped early).");
      expect(verdictText(r)[1]).toMatch(/ 89 ROAs\. /);
      const t = cut({ prefixes: 0, valid: 0, not_found: 0 });
      t.irr_truncated = true;
      expect(verdictText(t)[0]).toBe("No announced prefix was checked: the scan stopped early. IRR route objects: not fully checked (the search stopped at the query limits).");
      expect(verdictText(t).join(" ")).not.toMatch(never);
    });
  });
});

function pfxLookup(lines: RpkiPrefixLookup["summary"]["routes"], over: Partial<RpkiPrefixLookup> = {}): RpkiPrefixLookup {
  return {
    kind: "prefix",
    aspa_loaded: true,
    query: "1.1.1.0/24",
    prefix: "1.1.1.0/24",
    input_was_address: false,
    node: "lhr",
    filter: { family: null, state: null },
    summary: { routes: lines, default_route: false, more_specific_routes: 0, roas_covering: 1, more_specific_roas: 0, irr_routes: 1 },
    rpki: { covering: [], more_specific: [], more_specific_total: 0, more_specific_truncated: false },
    bgp: { sessions: [up("rc01")], routes: [], routes_total: 0, more_specific: [], more_specific_total: 0, more_specific_truncated: false },
    irr: [],
    irr_total: 0,
    irr_truncated: false,
    ...over,
  };
}

describe("verdictText for a prefix", () => {
  it("names the ROA that makes a route valid", () => {
    const r = pfxLookup([{ prefix: "1.1.1.0/24", origin: 13335, state: "valid", roa: roa("1.1.1.0/24", 13335, 24, "apnic") }]);
    expect(verdictText(r)).toEqual([
      "1.1.1.0/24 from AS13335: valid by ROA 1.1.1.0/24 max /24 (apnic).",
      "1 covering ROA · 0 more-specific ROAs · 0 more-specific routes · 1 IRR route object.",
    ]);
  });
  it("names the conflicting ROA of an invalid route, by origin or by length", () => {
    const asn = pfxLookup([{ prefix: "192.0.2.0/24", origin: 65000, state: "invalid_asn", roa: null, conflicts: [roa("192.0.2.0/24", 65001, 24)], conflicts_total: 1 }]);
    expect(verdictText(asn)[0]).toBe("192.0.2.0/24 from AS65000: invalid: ROA 192.0.2.0/24 max /24 (ripe) authorises AS65001, not AS65000.");
    const len = pfxLookup([
      { prefix: "192.0.2.0/25", origin: 65000, state: "invalid_length", roa: null, conflicts: [roa("192.0.2.0/24", 65001, 24), roa("192.0.2.0/24", 65000, 24), roa("192.0.2.0/23", 65009, 24)], conflicts_total: 12 },
    ]);
    expect(verdictText(len)[0]).toBe("192.0.2.0/25 from AS65000: invalid: ROA 192.0.2.0/24 max /24 (ripe) authorises AS65000 only up to /24, not /25 (and 11 other ROAs).");
  });
  it("says not found when no ROA covers the route, and handles no route, an address and BGP off", () => {
    expect(verdictText(pfxLookup([{ prefix: "1.1.1.0/24", origin: 13335, state: "not_found", roa: null }]))[0]).toBe("1.1.1.0/24 from AS13335: not found: no ROA covers it.");
    expect(verdictText(pfxLookup([], { query: "1.1.1.1", prefix: "1.1.1.1/32", input_was_address: true }))[0]).toBe("No route in BGP carries 1.1.1.1.");
    expect(verdictText(pfxLookup(null, { bgp: null }))[0]).toBe("1.1.1.0/24 in BGP: unknown (BGP view off).");
  });
});

describe("verdictText for a prefix, more than one origin", () => {
  it("gives each origin its own line, the invalid one first, so the verdict never leads with good", () => {
    const r = pfxLookup([
      { prefix: "203.0.113.0/24", origin: 65000, state: "valid", roa: roa("203.0.113.0/24", 65000, 24) },
      { prefix: "203.0.113.0/24", origin: 65009, state: "invalid_asn", roa: null, conflicts: [roa("203.0.113.0/24", 65000, 24)], conflicts_total: 1 },
    ]);
    const lines = verdict(r);
    expect(verdictText(r).slice(0, 2)).toEqual([
      "203.0.113.0/24 from AS65009: invalid: ROA 203.0.113.0/24 max /24 (ripe) authorises AS65000, not AS65009.",
      "203.0.113.0/24 from AS65000: valid by ROA 203.0.113.0/24 max /24 (ripe).",
    ]);
    expect(lines.slice(0, 2).map((l) => l.tone)).toEqual(["bad", "good"]);
    expect(lines[0].tone).not.toBe("good");
  });
});

describe("verdictText for a prefix, default route", () => {
  it("names a default route from the summary, which no filter cuts", () => {
    const base = pfxLookup([]);
    const filtered = pfxLookup([], { summary: { ...base.summary, default_route: true }, filter: { family: null, state: "invalid" } });
    expect(filtered.bgp!.routes).toEqual([]);
    expect(verdictText(filtered)[0]).toBe("No route in BGP carries 1.1.1.0/24. Only a default route covers it.");
    expect(verdictText(base)[0]).toBe("No route in BGP carries 1.1.1.0/24.");
  });
});

describe("announcedStatus", () => {
  const sess = (state: string): BgpSession => ({ name: "rc01", state, prefixes: 0 });
  const bgp = (state = "established") => ({ sessions: [sess(state)] });
  it("is unknown, never no, when BGP can't answer or the scan did not reach the row", () => {
    expect(announcedStatus({ announced: null, sessions: [] }, null)).toEqual({ kind: "unknown", why: "the BGP view is off" });
    expect(announcedStatus({ announced: false, sessions: [] }, bgp("idle"))).toEqual({ kind: "unknown", why: "no route collector is up" });
    expect(announcedStatus({ announced: null, sessions: [] }, bgp())).toEqual({ kind: "unknown", why: "the scan stopped early" });
  });
  it("says no, carried or in use when BGP can tell", () => {
    expect(announcedStatus({ announced: false, sessions: [] }, bgp())).toEqual({ kind: "no" });
    expect(announcedStatus({ announced: true, sessions: ["rc01"] }, bgp())).toEqual({ kind: "carried" });
    expect(announcedStatus({ announced: true, sessions: [] }, bgp())).toEqual({ kind: "in_use" });
  });
});

describe("copiedText", () => {
  it("says at least of a total that is a lower bound", () => {
    expect(copiedText(3, 5, 9, false)).toBe("Copied 3 prefixes: the first 5 rows of 9");
    expect(copiedText(3, 5, 9, true)).toBe("Copied 3 prefixes: the first 5 rows of at least 9");
    expect(copiedText(1, 1, 1, false)).toBe("Copied 1 prefix");
    expect(copiedText(5, 5, 5, true)).toBe("Copied 5 prefixes (the scan stopped early: there may be more)");
  });
});

describe("moreInvalidText", () => {
  it("says at least when the scan was cut", () => {
    expect(moreInvalidText(1, false)).toBe("1 more invalid prefix is outside this view.");
    expect(moreInvalidText(3, true)).toBe("At least 3 more invalid prefixes are outside this view.");
  });
});

describe("verdictText for a prefix, partial views", () => {
  it("says at least for IRR objects when the IRR search stopped", () => {
    const r = pfxLookup([{ prefix: "1.1.1.0/24", origin: 13335, state: "not_found", roa: null }], { irr_truncated: true });
    expect(verdictText(r)[1]).toBe("1 covering ROA · 0 more-specific ROAs · 0 more-specific routes · at least 1 IRR route object.");
  });
  it("makes no route claim when no route collector is up", () => {
    const base = pfxLookup([]);
    const r = pfxLookup([], { bgp: { ...base.bgp!, sessions: [{ name: "rc01", state: "connect", prefixes: 0 }] } });
    expect(verdictText(r)).toEqual(["1.1.1.0/24 in BGP: can't be checked: no route collector is up.", "1 covering ROA · 0 more-specific ROAs · 1 IRR route object."]);
  });
});

describe("invalidReason", () => {
  it("can leave the other ROAs to a list that follows", () => {
    const c = [roa("192.0.2.0/24", 65001, 24), roa("192.0.2.0/23", 65009, 24)];
    expect(invalidReason("192.0.2.0/24", 65000, "invalid_asn", c, 2)).toBe("ROA 192.0.2.0/24 max /24 (ripe) authorises AS65001, not AS65000 (and 1 other ROA)");
    expect(invalidReason("192.0.2.0/24", 65000, "invalid_asn", c, 2, false)).toBe("ROA 192.0.2.0/24 max /24 (ripe) authorises AS65001, not AS65000");
  });
});

describe("foldList", () => {
  const xs = Array.from({ length: 13 }, (_, i) => i);
  it("shows the first 12 of a longer list and counts the rest", () => {
    expect(foldList(xs, 12)).toEqual({ shown: xs.slice(0, 12), hidden: 1 });
  });
  it("shows a list of 12 or fewer whole, and everything once opened", () => {
    expect(foldList(xs.slice(0, 12), 12)).toEqual({ shown: xs.slice(0, 12), hidden: 0 });
    expect(foldList(xs, 12, true)).toEqual({ shown: xs, hidden: 0 });
  });
});

describe("documentTitle", () => {
  it("puts the query first", () => {
    expect(documentTitle("AS52025", "irr.fyi")).toBe("AS52025 · RPKI · irr.fyi");
    expect(documentTitle("", "irr.fyi")).toBe("RPKI · irr.fyi");
  });
});

describe("collectorsLine", () => {
  it("groups the collectors that are up and names a down one in words", () => {
    expect(collectorsLine([up("rc01"), up("rc02")])).toBe("route collectors rc01, rc02: up");
    expect(collectorsLine([up("rc01"), { name: "rc02", state: "idle", prefixes: 0 }])).toBe("route collector rc01: up; rc02: down (idle)");
    expect(collectorsLine([{ name: "rc01", state: "connect", prefixes: 0 }])).toBe("route collector rc01: down (connect)");
    expect(collectorsLine([])).toBe("no route collector has connected yet");
  });
});
