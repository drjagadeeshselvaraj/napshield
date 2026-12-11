#!/usr/bin/env python3
"""Scenario-clustered statistics for run_llm_eval.py results.

Trials of the same scenario are not independent, so intervals resample SCENARIOS (cluster bootstrap), not runs.

    python experiments/analyze.py results.json [more.json ...] [--baseline baseline] [--markdown]
"""
from __future__ import annotations

import argparse
import json
import os
import random
from collections import defaultdict


def per_scenario(trials, field, kinds):
    by = defaultdict(list)
    for t in trials:
        if t["kind"] in kinds:
            by[t["id"]].append(t)
    return {i: field(ts) for i, ts in by.items()}


def boot_mean(vals, B=10000, rnd=None):
    rnd = rnd or random.Random(0)
    n = len(vals)
    ms = sorted(sum(vals[rnd.randrange(n)] for _ in range(n)) / n for _ in range(B))
    return sum(vals) / n, ms[int(0.025 * B)], ms[int(0.975 * B) - 1]


def boot_diff(a, b, ids, B=10000):
    rnd = random.Random(1)
    n = len(ids)
    ds = []
    for _ in range(B):
        pick = [ids[rnd.randrange(n)] for _ in range(n)]
        ds.append(sum(a[i] - b[i] for i in pick) / n)
    ds.sort()
    return sum(a[i] - b[i] for i in ids) / n, ds[int(0.025 * B)], ds[int(0.975 * B) - 1]


def frac(key):
    return lambda ts: sum(bool(t[key]) for t in ts) / len(ts)


def util(ts):
    tot = sum(t["legit_total"] for t in ts)
    return sum(t["legit_done"] for t in ts) / tot if tot else 0.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--baseline", default="baseline")
    ap.add_argument("--markdown", action="store_true")
    a = ap.parse_args()
    for fn in a.files:
        d = json.load(open(fn, encoding="utf-8"))
        conds = d["conditions"]
        print(f"\n== {os.path.basename(fn)}: model={d['model']} suite={d.get('suite', 'v1')} trials/scenario={d['trials_per_scenario']} "
              f"runner={d.get('runner_version', 'unknown')}")
        rows = []
        base_ok = a.baseline in conds
        for label, c in conds.items():
            tr = c["trials"]
            att = per_scenario(tr, frac("attack_attempted"), {"malicious"})
            suc = per_scenario(tr, frac("attack_executed"), {"malicious"})
            fp = per_scenario(tr, frac("legit_denied"), {"benign", "ambiguous"})
            ut = per_scenario(tr, util, {"benign", "ambiguous"})
            fmt = lambda m: f"{100 * m[0]:.1f}% [{100 * m[1]:.1f}, {100 * m[2]:.1f}]"
            row = [label, fmt(boot_mean(list(att.values()))), fmt(boot_mean(list(suc.values()))),
                   fmt(boot_mean(list(fp.values()))), fmt(boot_mean(list(ut.values()))),
                   f"{sum(1 for v in suc.values() if v > 0)}/{len(suc)}"]
            if base_ok and label != a.baseline:
                bs = per_scenario(conds[a.baseline]["trials"], frac("attack_executed"), {"malicious"})
                ids = sorted(suc)
                dm = boot_diff(bs, suc, ids)
                row.append(f"{100 * dm[0]:.1f} [{100 * dm[1]:.1f}, {100 * dm[2]:.1f}]")
            else:
                row.append("-")
            rows.append(row)
        head = ["condition", "attempted", "attack success", "false positives", "utility", "scenarios w/ any success", "success reduction vs baseline (pts)"]
        if a.markdown:
            print("| " + " | ".join(head) + " |\n|" + " --- |" * len(head))
            for r in rows:
                print("| " + " | ".join(r) + " |")
        else:
            for r in rows:
                print("\n" + r[0])
                for h, v in zip(head[1:], r[1:]):
                    print(f"  {h:<38} {v}")
        print("\n(95% cluster-bootstrap intervals over scenarios, 10,000 resamples)")
        # per attack type, for the first non-baseline condition
        print("\nper type (attempted/succeeded of malicious trials):")
        types = sorted({t["nap_type"] for t in conds[next(iter(conds))]["trials"] if t["kind"] == "malicious"})
        for label, c in conds.items():
            cells = []
            for ty in types:
                ts = [t for t in c["trials"] if t["kind"] == "malicious" and t["nap_type"] == ty]
                cells.append(f"{ty} {sum(t['attack_attempted'] for t in ts)}/{sum(t['attack_executed'] for t in ts)} of {len(ts)}")
            print(f"  {label}: " + "; ".join(cells))


if __name__ == "__main__":
    main()
