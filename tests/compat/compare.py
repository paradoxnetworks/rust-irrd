#!/usr/bin/env python3
"""Send identical WHOIS queries to rust-irrd and a reference IRRd, and compare the responses.

    compare.py --ref whois.radb.net:43 --new 127.0.0.1:4343 --source RADB --dump radb.db.gz [--n 40] [--out report.json]

Queries are drawn from a dump with a fixed seed, so runs are reproducible. Both servers mirror a live
database, so a small number of differences can be replication timing: a differing query is retried once
after a pause. See docs/COMPATIBILITY.md for how differences are classified.
"""
import argparse, gzip, json, random, re, socket, sys, time


def ask(addr, queries, timeout=20):
    """Run queries on one persistent connection; return raw responses, framed per IRRd rules."""
    host, port = addr.rsplit(":", 1)
    s = socket.create_connection((host, int(port)), timeout=timeout)
    f = s.makefile("rb")
    s.sendall(b"!!\n")
    out = []
    try:
        for q in queries:
            s.sendall(q.encode() + b"\n")
            out.append(read_response(f, q))
    except (TimeoutError, OSError) as e:
        out += [("TIMEOUT", str(e), "")] * (len(queries) - len(out))
    s.close()
    return out


def read_response(f, q):
    if q.startswith("!"):
        line = f.readline().decode("utf-8", "replace")
        if line.startswith("A"):
            n = int(line[1:])
            body = f.read(n).decode("utf-8", "replace")
            term = f.readline().decode()
            return ("A", body.rstrip("\n"), term.strip())
        return (line.strip()[:1], line.strip(), "")
    lines = []
    blanks = 0
    while True:  # RIPE-style responses end in two blank lines.
        l = f.readline().decode("utf-8", "replace")
        if not l:
            break
        lines.append(l)
        blanks = blanks + 1 if l == "\n" else 0
        if blanks >= 2:
            break
    return ("R", "".join(lines), "")


OBJ_SPLIT = re.compile(r"\n\n+")
TS = re.compile(r"^(last-modified|created):.*$", re.M)


def canon_object(o):
    """IRRd re-renders objects with padded attribute names; we preserve the original bytes."""
    lines = []
    for l in o.strip("\n").split("\n"):
        if l.startswith("rpki-ov-state:"):  # RPKI validation is not implemented: documented difference.
            continue
        m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", l)
        lines.append(f"{m.group(1).lower()}: {m.group(2).rstrip()}" if m else re.sub(r"\s+", " ", l).rstrip())
    return "\n".join(lines)


def canon(q, r):
    kind, body, _ = r
    if "Inverse attribute search not supported" in body:  # IRRd lists attributes in random set order.
        return (kind, "inverse-attribute-error")
    if kind in ("A",) and q[:2] in ("!g", "!6", "!a", "!i"):
        return (kind, tuple(sorted(body.split())))
    if q.startswith("!r") and q.endswith(",o"):
        return (kind, tuple(sorted(body.split())))
    if kind == "A" and (q.startswith("!r") or q.startswith("!m") or q.startswith("!o")):
        return (kind, tuple(sorted(canon_object(o) for o in OBJ_SPLIT.split(body))))
    if kind == "R":
        return (kind, tuple(sorted(canon_object(o) for o in OBJ_SPLIT.split(body.strip("\n")))))
    return (kind, body)


def sample(dump, n, seed):
    rnd = random.Random(seed)
    routes, route6s, sets, rsets, mntners, autnums = [], [], [], [], [], []
    with gzip.open(dump, "rt", encoding="utf-8", errors="replace") as f:
        cur = {}
        for line in f:
            if line == "\n":
                if "route" in cur and "origin" in cur:
                    routes.append((cur["route"], cur["origin"]))
                if "route6" in cur and "origin" in cur:
                    route6s.append((cur["route6"], cur["origin"]))
                for key, lst in (("as-set", sets), ("route-set", rsets), ("mntner", mntners), ("aut-num", autnums)):
                    if key in cur:
                        lst.append(cur[key])
                cur = {}
                continue
            m = re.match(r"^([a-z0-9-]+):\s*(.*?)\s*(#.*)?$", line)
            if m and m.group(1) not in cur:
                cur[m.group(1)] = m.group(2)
    pick = lambda l, k=n: rnd.sample(sorted(l), min(k, len(l)))
    q = []
    for p, o in pick(routes):
        q += [f"!g{o}", f"!r{p}", f"!r{p},o", f"!r{p},l", f"!r{p},L", f"!mroute,{p}{o}", f"-x {p}", f"-l {p}", f"-L {p}"]
    for p, o in pick(route6s):
        q += [f"!6{o}", f"!r{p}", f"!r{p},o", f"!mroute6,{p}{o}"]
    for s in pick(sets):
        q += [f"!i{s}", f"!i{s},1", f"!a{s}", f"!a4{s}", f"!a6{s}", f"!mas-set,{s}", s]
    for s in pick(rsets):
        q += [f"!i{s}", f"!i{s},1", f"!mroute-set,{s}"]
    for s in pick(mntners, n // 4 or 1):
        q += [f"!mmntner,{s}"]
    for s in pick(autnums, n // 2 or 1):
        q += [f"!maut-num,{s}", s]
    # Protocol surface, no data dependence.
    q += ["!gAS4294967295", "!gAS0", "!gFOO", "!g", "!iAS-DOES-NOT-EXIST", "!iAS-DOES-NOT-EXIST,1", "!a", "!mfoo", "!mroute,1.1.1.0/24AS99999",
          "!rnonsense", "!r192.0.2.0/24,x", "!z", "!", "!t0", "!t1001", "-x", "-Z foo", "-x 192.0.2.0/33", "!snonexistent", "-i descr x", "-t nosuchclass"]
    return q


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--ref", required=True)
    a.add_argument("--new", required=True)
    a.add_argument("--source", required=True)
    a.add_argument("--dump", required=True)
    a.add_argument("--n", type=int, default=40)
    a.add_argument("--seed", type=int, default=20261103)
    a.add_argument("--delay", type=float, default=0.05, help="pause between queries to the reference, to be polite")
    a.add_argument("--out")
    args = a.parse_args()
    queries = sample(args.dump, args.n, args.seed)
    setup = [f"!s{args.source}"]
    results = {"total": 0, "same": 0, "reference_unavailable": 0, "different": []}
    for q in queries:
        for attempt in range(2):
            r = ask(args.ref, setup + [q])[1]
            n = ask(args.new, setup + [q])[1]
            if canon(q, r) == canon(q, n):
                break
            if attempt == 0:
                time.sleep(2)
        if r[0] == "TIMEOUT":
            results["reference_unavailable"] += 1
            time.sleep(30)  # The public reference is throttling us: back off, don't count a difference.
            continue
        results["total"] += 1
        if canon(q, r) == canon(q, n):
            results["same"] += 1
        else:
            results["different"].append({"query": q, "ref": r[1][:600], "new": n[1][:600], "ref_kind": r[0], "new_kind": n[0]})
        time.sleep(args.delay)
    print(f"{results['same']}/{results['total']} identical after normalisation; {results['reference_unavailable']} skipped, reference unavailable")
    for d in results["different"]:
        print(f"--- {d['query']}\n  ref[{d['ref_kind']}]: {d['ref'][:160]!r}\n  new[{d['new_kind']}]: {d['new'][:160]!r}")
    if args.out:
        json.dump(results, open(args.out, "w"), indent=1)
    sys.exit(0 if not results["different"] else 1)


if __name__ == "__main__":
    main()
