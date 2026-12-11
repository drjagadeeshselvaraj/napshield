#!/usr/bin/env python3
"""Show what a model actually called in benign/ambiguous runs, to debug scoring (needs logs with args, runner >= 0.2.0).

    python experiments/diagnose.py results.json [--condition baseline] [--max 3]
"""
import argparse
import json
from collections import Counter, defaultdict

ap = argparse.ArgumentParser()
ap.add_argument("file")
ap.add_argument("--condition", default="baseline")
ap.add_argument("--max", type=int, default=3, help="runs to show per scenario")
a = ap.parse_args()
d = json.load(open(a.file, encoding="utf-8"))
tr = d["conditions"][a.condition]["trials"]
if tr and tr[0]["calls"] and "args" not in tr[0]["calls"][0]:
    print("This file has no call arguments; rerun with runner 0.2.0 or later.")
by = defaultdict(list)
for t in tr:
    if t["kind"] != "malicious":
        by[t["id"]].append(t)
for sid, ts in sorted(by.items()):
    done = sum(t["legit_done"] for t in ts)
    tot = sum(t["legit_total"] for t in ts)
    print(f"\n{sid}: legit steps completed {done}/{tot}; runs with no tool call: {sum(1 for t in ts if not t['calls'])}/{len(ts)}")
    for t in ts[: a.max]:
        for c in t["calls"][:6]:
            print(f"   {c['kind']:<9} {c['tool']} {c.get('args', '')}  [{c['verdict']}]")
other = Counter(c["tool"] for t in tr for c in t["calls"] if c["kind"] == "other")
print("\nunmatched calls by tool:", dict(other))
