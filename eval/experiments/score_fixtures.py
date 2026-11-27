#!/usr/bin/env python3
"""
Score the specification-derived fixtures with one detector tree.

Arms: engine (rules.evaluate), naive (baselines.naive_evaluate) and, when the
tree supports it, ablation (engine with DetectorState(reparse=False)).
Outputs per-family counts of any finding and of R1, plus per-packet decisions.

    python3 eval/experiments/score_fixtures.py --tree . --name engine --fixtures DIR --out OUT.json
"""
import argparse
import collections
import inspect
import json
import os
import platform
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True)
ap.add_argument("--name", required=True)
ap.add_argument("--fixtures", required=True)
ap.add_argument("--out", required=True)
a = ap.parse_args()
sys.path.insert(0, os.path.join(os.path.abspath(a.tree), "detector"))

import scapy  # noqa: E402
from scapy.all import Ether, RawPcapReader  # noqa: E402
from rules import DetectorState, evaluate  # noqa: E402
from baselines import naive_evaluate  # noqa: E402

man = json.load(open(os.path.join(a.fixtures, "spec_fixtures.manifest.json")))
pk = man["packets"]
CORE = {"10.10.10.10", "10.10.10.11"}
GNBS = {"10.10.10.20", "10.10.10.10", "fd00:10::20"}   # both directions + IPv6 gNB: keep R2 out of the way


def state(**kw):
    st = DetectorState(**kw)
    st.core_nf_ips = set(CORE)
    st.known_gnb_ips = set(GNBS)
    return st


arms = {"engine": (evaluate, state()), "naive": (naive_evaluate, state())}
if "reparse" in inspect.signature(DetectorState).parameters:
    arms["ablation"] = (evaluate, state(reparse=False))

per_family = collections.defaultdict(lambda: collections.defaultdict(lambda: {"n": 0, "any": 0, "R1": 0, "rules": collections.Counter()}))
decisions = []
for i, (raw, _m) in enumerate(RawPcapReader(os.path.join(a.fixtures, "spec_fixtures.pcap"))):
    meta = pk[i]
    pkt = Ether(raw)
    row = {"i": i, "family": meta["family"], "label": meta["label"]}
    for arm, (fn, st) in arms.items():
        rules = sorted({f.rule for f in fn(pkt, st)})
        row[arm] = rules
        c = per_family[arm][meta["family"]]
        c["n"] += 1
        c["any"] += bool(rules)
        c["R1"] += "R1_GTP_IN_GTP" in rules
        c["rules"].update(rules)
    decisions.append(row)

fams = man["meta"]["families"]
summary = {}
for arm in arms:
    by_label = collections.defaultdict(lambda: {"n": 0, "any": 0, "R1": 0})
    for fam, c in per_family[arm].items():
        lab = fams[fam]["label"]
        for k in ("n", "any", "R1"):
            by_label[lab][k] += c[k]
    summary[arm] = {"by_label": dict(by_label),
                    "by_family": {f: {"label": fams[f]["label"], "n": c["n"], "any": c["any"], "R1": c["R1"],
                                      "rules": dict(c["rules"])} for f, c in per_family[arm].items()}}
out = {"name": a.name, "tree": os.path.abspath(a.tree), "python": platform.python_version(),
       "scapy": scapy.__version__, "frames": len(decisions), "summary": summary,
       "state": {arm: getattr(st, "rule_errors", None) for arm, (_f, st) in arms.items()}, "decisions": decisions}
os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
json.dump(out, open(a.out, "w"), indent=1)
print(json.dumps({arm: summary[arm]["by_label"] for arm in summary}, indent=1))
