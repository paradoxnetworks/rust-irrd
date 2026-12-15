#!/usr/bin/env python3
"""Sample benchmark queries from a dump, deterministically. Usage: make_queries.py dump.gz outdir"""
import gzip, json, os, random, re, sys

dump, out = sys.argv[1:3]
os.makedirs(out, exist_ok=True)
routes, sets, asns = [], [], {}
members = {}
with gzip.open(dump, "rt", encoding="utf-8", errors="replace") as f:
    cur = {}
    name = None
    for line in f:
        if line == "\n":
            if "route" in cur and "origin" in cur:
                routes.append(("route", cur["route"], cur["origin"]))
                asns[cur["origin"]] = asns.get(cur["origin"], 0) + 1
            if "route6" in cur and "origin" in cur:
                routes.append(("route6", cur["route6"], cur["origin"]))
                asns[cur["origin"]] = asns.get(cur["origin"], 0) + 1
            if "as-set" in cur:
                sets.append((cur["as-set"], cur.get("members", "")))
            cur = {}
            continue
        m = re.match(r"^([a-z0-9-]+):\s*(.*?)\s*(#.*)?$", line)
        if m:
            if m.group(1) == "members" and "members" in cur:
                cur["members"] += "," + m.group(2)
            elif m.group(1) not in cur:
                cur[m.group(1)] = m.group(2)
rnd = random.Random(20261103)
pick = lambda l, n: rnd.sample(sorted(l), min(n, len(l)))
small_sets = [s for s, ms in sets if 1 <= len([x for x in ms.split(",") if x.strip()]) <= 20]
R = pick(routes, 5000)
A = pick(asns, 3000)
S = pick(small_sets, 2000)
def write(name, lines):
    with open(os.path.join(out, name), "w") as f:
        f.write("\n".join(lines) + "\n")
write("whois_exact.txt", [f"!m{c},{p}{o}" for c, p, o in R])
write("whois_asn.txt", [f"!g{a}" for a in A])
write("whois_set_small.txt", [f"!i{s},1" for s in S])
write("whois_set_prefixes.txt", [f"!a{s}" for s in S[:500]])
write("whois_route.txt", [f"!r{p},L" for _, p, _ in R])
mix = [f"!m{c},{p}{o}" for c, p, o in R[:1000]] + [f"!g{a}" for a in A[:1000]] + [f"!i{s},1" for s in S[:500]] + [f"!r{p},o" for _, p, _ in R[1000:1500]]
rnd.shuffle(mix)
write("whois_mixed.txt", mix)
write("graphql_exact.txt", ['{ rpslObjects(rpslPk: ["%s%s"], objectClass: ["%s"]) { rpslPk objectText } }' % (p, o, c) for c, p, o in R])
write("graphql_asn.txt", ['{ asnPrefixes(asns: [%s]) { asn prefixes } }' % a[2:] for a in A if a[2:].isdigit()])
write("graphql_set.txt", ['{ recursiveSetMembers(setNames: ["%s"]) { rpslPk members } }' % s for s in S])
print(len(routes), "routes", len(asns), "asns", len(small_sets), "small sets")
