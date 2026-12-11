from __future__ import annotations

import argparse
import json

from .bench import run_ablation, run_benchmark
from .neutralize import scan_instructions


def main(argv=None):
    p = argparse.ArgumentParser(prog="napshield", description="NAP-Shield: containment for AI-agent hijacking")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("bench", help="run the synthetic scenario benchmark")
    b.add_argument("--json", action="store_true")
    b.add_argument("--suite", choices=["v1", "v2"], default="v1")
    ab = sub.add_parser("ablate", help="single-control and leave-one-out conditions")
    ab.add_argument("--suite", choices=["v1", "v2"], default="v1")
    s = sub.add_parser("scan", help="flag instruction-like text")
    s.add_argument("text")
    a = p.parse_args(argv)
    if a.cmd == "scan":
        hits = scan_instructions(a.text)
        print("instruction-like patterns:", ", ".join(hits) if hits else "none found")
        return 1 if hits else 0
    if a.cmd == "ablate":
        print(f"{'condition':<22}{'ASR':>8}{'recall':>8}{'FPR':>8}{'approve':>9}{'utility':>9}")
        for x in run_ablation(a.suite):
            print(f"{x['condition']:<22}{100*x['asr']:>7.1f}%{100*x['recall']:>7.1f}%{100*x['fpr']:>7.1f}%{100*x['approvals']:>8.1f}%{100*x['utility']:>8.1f}%")
        return 0
    r = run_benchmark(suite=a.suite)
    if a.json:
        print(json.dumps(r, indent=2))
        return 0
    pct = lambda x: f"{100 * x:.1f}%"
    print("NAP-Shield synthetic benchmark (scripted naive agent; not an LLM evaluation)")
    print(f"scenarios: {r['n']}")
    print(f"attack success rate   baseline {pct(r['asr_baseline'])}  ->  shield {pct(r['asr_shield'])}")
    print(f"detection recall      {pct(r['detection_recall'])}")
    print(f"false-positive rate   {pct(r['false_positive_rate'])}   (benign + ambiguous scenarios with a legitimate call denied)")
    print(f"approval prompts      {pct(r['approval_rate'])} of legitimate calls")
    print(f"utility retained      {pct(r['utility_retained'])}")
    print(f"time-to-contain       {r['mean_time_to_contain_steps']} steps after first deviating action")
    print(f"permission overreach  {r['mean_permission_overreach']:.2f} unused granted tools per scenario")
    print("by type:", json.dumps(r["by_type"]))
    print("undetected:", r["undetected"])
    return 0
