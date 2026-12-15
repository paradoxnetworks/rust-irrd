#!/usr/bin/env python3
"""Compare GraphQL answers from rust-irrd and a reference IRRd on identical queries.

    compare_graphql.py --ref http://127.0.0.1:18090/graphql --new http://127.0.0.1:18081/graphql --dump radb.db.gz --source RADB
Lists are compared as multisets, since neither server promises an order. Exits 1 on any difference.
"""
import argparse, gzip, json, random, re, sys, urllib.request


def post(url, q):
    req = urllib.request.Request(url, json.dumps({"query": q}).encode(), {"Content-Type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(req, timeout=120))
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode()[:400]}


TEXT_ATTR = re.compile(r"^([A-Za-z0-9_-]+):[ \t]*")


def norm(v, key=""):
    if key == "updated" or key == "lastUpdate" or key == "rpslDataUpdated":
        return "<time>"
    if key == "objectText" and isinstance(v, str):
        # IRRd re-renders object text with padded attribute names; rust-irrd keeps it verbatim.
        return "\n".join(TEXT_ATTR.sub(lambda m: m.group(1).lower() + ": ", l.rstrip()) for l in v.strip().split("\n"))
    if isinstance(v, dict):
        return {k: norm(x, k) for k, x in v.items()}
    if isinstance(v, list):
        return sorted((norm(x) for x in v), key=lambda x: json.dumps(x, sort_keys=True))
    return v


def sample(dump, source, n):
    rnd = random.Random(20261103)
    routes, sets, mnts = [], [], []
    with gzip.open(dump, "rt", encoding="utf-8", errors="replace") as f:
        cur = {}
        for line in f:
            if line == "\n":
                if "route" in cur and "origin" in cur:
                    routes.append((cur["route"], cur["origin"]))
                if "as-set" in cur:
                    sets.append(cur["as-set"])
                if "mntner" in cur:
                    mnts.append(cur["mntner"])
                cur = {}
                continue
            m = re.match(r"^([a-z0-9-]+):\s*(.*?)\s*(#.*)?$", line)
            if m and m.group(1) not in cur:
                cur[m.group(1)] = m.group(2)
    fields = "rpslPk objectClass source mntBy objectText"
    q = []
    for p, o in rnd.sample(sorted(routes), n):
        q += [
            f'{{ rpslObjects(rpslPk: ["{p}{o}"]) {{ {fields} ... on RPSLRoute {{ prefix prefixLength asn ipFirst ipLast origin route descr memberOf rpkiStatus routePreferenceStatus }} }} }}',
            f'{{ rpslObjects(ipExact: "{p}", objectClass: ["route"]) {{ rpslPk }} }}',
            f'{{ rpslObjects(ipLessSpecific: "{p}", objectClass: ["route"]) {{ rpslPk }} }}',
            f'{{ rpslObjects(ipLessSpecificOneLevel: "{p}", objectClass: ["route"]) {{ rpslPk }} }}',
            f'{{ rpslObjects(asn: [{o[2:]}], objectClass: ["route"], recordLimit: 100000) {{ rpslPk }} }}',
            f'{{ asnPrefixes(asns: [{o[2:]}]) {{ asn prefixes }} }}',
            f'{{ asnPrefixes(asns: [{o[2:]}], ipVersion: 4, sources: ["{source}"]) {{ asn prefixes }} }}',
        ]
    for s in rnd.sample(sorted(sets), n):
        q += [
            f'{{ rpslObjects(rpslPk: ["{s}"], objectClass: ["as-set"]) {{ {fields} ... on RPSLAsSet {{ members mbrsByRef adminC techC membersObjs {{ rpslPk }} mntByObjs {{ rpslPk }} }} }} }}',
            f'{{ recursiveSetMembers(setNames: ["{s}"]) {{ rpslPk rootSource members }} }}',
            f'{{ recursiveSetMembers(setNames: ["{s}"], depth: 1) {{ rpslPk rootSource members }} }}',
            f'{{ asSetPrefixes(setNames: ["{s}"], ipVersion: 6) {{ rpslPk prefixes }} }}',
        ]
    for s in rnd.sample(sorted(mnts), n):
        q += [
            f'{{ rpslObjects(rpslPk: ["{s}"], objectClass: ["mntner"]) {{ {fields} ... on RPSLMntner {{ auth updTo adminC adminCObjs {{ __typename ... on RPSLPerson {{ rpslPk nicHdl }} ... on RPSLRole {{ rpslPk role }} }} }} }} }}',
            f'{{ rpslObjects(mntBy: ["{s}"], objectClass: ["route"], recordLimit: 100000) {{ rpslPk }} }}',
        ]
    q += ['{ rpslObjects(objectClass: ["route"]) { rpslPk } }', '{ rpslObjects { rpslPk } }',
          '{ asnPrefixes(asns: [4294967295]) { asn prefixes } }', f'{{ databaseStatus(sources: ["{source}"]) {{ source source_type authoritative synchronisedSerials serialNewestMirror }} }}']
    return q


def main():
    a = argparse.ArgumentParser()
    for x in ("--ref", "--new", "--dump", "--source"):
        a.add_argument(x, required=True)
    a.add_argument("--n", type=int, default=15)
    a.add_argument("--out")
    args = a.parse_args()
    queries = sample(args.dump, args.source, args.n)
    diffs = []
    for q in queries:
        r, n = post(args.ref, q), post(args.new, q)
        rr = norm(r.get("data")), [e.get("message") for e in r.get("errors", [])]
        nn = norm(n.get("data")), [e.get("message") for e in n.get("errors", [])]
        if rr != nn:
            diffs.append({"query": q, "ref": r, "new": n})
    print(f"{len(queries) - len(diffs)}/{len(queries)} identical after normalisation")
    for d in diffs[:25]:
        print("---", d["query"][:150], "\n  ref:", json.dumps(d["ref"])[:420], "\n  new:", json.dumps(d["new"])[:420])
    if args.out:
        json.dump({"total": len(queries), "different": diffs}, open(args.out, "w"), indent=1)
    sys.exit(1 if diffs else 0)


main()
