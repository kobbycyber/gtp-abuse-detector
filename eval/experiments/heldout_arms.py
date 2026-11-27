#!/usr/bin/env python3
"""
Held-out seeds 101-110 scored by three arms, with per-seed cluster summaries:

  engine    rules.evaluate
  ablation  rules.evaluate with DetectorState(reparse=False): identical rules
            and acceptance conditions, byte-level payload recovery disabled
  naive     baselines.naive_evaluate (decoded-layer baseline)
The engine-versus-ablation difference isolates payload recovery; the
naive-versus-engine difference also changes R1's acceptance condition.
Packet-level Wilson and Clopper-Pearson intervals are reported together with
the across-seed spread, since packets within a seed share generator state.

    python3 eval/experiments/heldout_arms.py [--realistic-outer] --out OUT.json
"""
from __future__ import annotations

import argparse
import json
import math
import os
import random
import statistics
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for sub in ("eval", "detector", "attacker"):
    sys.path.insert(0, os.path.join(ROOT, sub))

from scapy.all import IP  # noqa: E402
import benchmark  # noqa: E402
from heldout import with_session_container  # noqa: E402
from rules import evaluate  # noqa: E402
from baselines import naive_evaluate  # noqa: E402
try:
    from scipy.stats import beta
except Exception:
    beta = None


def wilson(k, n, z=1.959964):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def cp(k, n):
    if beta is None or n == 0:
        return None
    return [0.0 if k == 0 else float(beta.ppf(0.025, k, n - k + 1)),
            1.0 if k == n else float(beta.ppf(0.975, k + 1, n - k))]


def rates(c):
    tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
    return {**c,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None, "recall_wilson95": wilson(tp, tp + fn), "recall_cp95": cp(tp, tp + fn),
            "fpr": fp / (fp + tn) if fp + tn else None, "fpr_wilson95": wilson(fp, fp + tn), "fpr_cp95": cp(fp, fp + tn),
            "f1": (2 * tp / (2 * tp + fp + fn)) if tp else (0.0 if fp + fn else None)}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--seeds", default=",".join(str(s) for s in range(101, 111)))
    ap.add_argument("--benign", type=int, default=600)
    ap.add_argument("--per-class", type=int, default=120)
    ap.add_argument("--realistic-outer", action="store_true")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    seeds = [int(s) for s in a.seeds.split(",")]
    arms = {"engine": (evaluate, {}), "ablation": (evaluate, {"reparse": False}), "naive": (naive_evaluate, {})}
    tot = {k: dict(tp=0, fp=0, fn=0, tn=0) for k in arms}
    per_class = {k: {} for k in arms}
    per_seed = {k: [] for k in arms}
    for seed in seeds:
        pkts, labels, classes = benchmark.build_corpus(seed, a.benign, a.per_class)
        if a.realistic_outer:
            rng = random.Random(seed ^ 0x5EED)
            pkts = [with_session_container(p, rng) for p in pkts]
        wires = [bytes(p) for p in pkts]
        for name, (fn, kw) in arms.items():
            st = benchmark._fresh_state(use_allowlist=True)
            for k, v in kw.items():
                setattr(st, k, v)
            c = dict(tp=0, fp=0, fn=0, tn=0)
            for w, truth, cls in zip(wires, labels, classes):
                pred = bool(fn(IP(w), st))
                c[("tp" if pred else "fn") if truth else ("fp" if pred else "tn")] += 1
                if truth:
                    h = per_class[name].setdefault(cls, [0, 0])
                    h[0] += pred
                    h[1] += 1
            for k in c:
                tot[name][k] += c[k]
            per_seed[name].append({"seed": seed, **c, "rule_errors": dict(st.rule_errors)})
    out = {"seeds": seeds, "realistic_outer": a.realistic_outer, "arms": {}}
    for name in arms:
        recalls = [s["tp"] / (s["tp"] + s["fn"]) for s in per_seed[name]]
        fprs = [s["fp"] / (s["fp"] + s["tn"]) for s in per_seed[name]]
        out["arms"][name] = {
            "pooled_packet_level": rates(tot[name]),
            "recall_by_class": {c: {"hit": v[0], "total": v[1], "wilson95": wilson(*v), "cp95": cp(*v)}
                                for c, v in sorted(per_class[name].items())},
            "per_seed": per_seed[name],
            "across_seeds": {"n_seeds": len(seeds),
                             "recall_mean": statistics.fmean(recalls), "recall_sd": statistics.pstdev(recalls),
                             "recall_min": min(recalls), "recall_max": max(recalls),
                             "fpr_mean": statistics.fmean(fprs), "fpr_max": max(fprs)},
        }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    json.dump(out, open(a.out, "w"), indent=1)
    for n in arms:
        r = out["arms"][n]["pooled_packet_level"]
        print(f"{n:9s} TP={r['tp']} FN={r['fn']} FP={r['fp']} TN={r['tn']} recall={r['recall']:.4f} "
              f"bare={out['arms'][n]['recall_by_class'].get('gtp_in_gtp')}")


if __name__ == "__main__":
    main()
