#!/usr/bin/env python3
"""
Dump the ordered finding stream for one synthetic corpus, one JSON list
[rule, src, dst, teid, detail] per finding, so streams produced under
different Scapy releases can be compared byte for byte. Corpora: the seed-1337
development corpus (eval/benchmark.py build_corpus(1337, 600, 120)) and
held-out seed 101 with or without the PDU Session Container outer
(eval/heldout.py). Each stream holds 840 findings.

    python3 eval/experiments/xversion_dump.py --tree . --corpus dev1337 > dev1337.jsonl
    python3 eval/experiments/xversion_dump.py --tree . --corpus held101_ext > held101_ext.jsonl
"""
import argparse
import json
import os
import random
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True, help="repository tree providing detector/, attacker/, eval/")
ap.add_argument("--corpus", choices=["dev1337", "held101_ext", "held101_plain"], required=True)
a = ap.parse_args()
for sub in ("eval", "detector", "attacker"):
    sys.path.insert(0, os.path.join(os.path.abspath(a.tree), sub))

from scapy.all import IP  # noqa: E402
import benchmark  # noqa: E402
from rules import evaluate  # noqa: E402

if a.corpus == "dev1337":
    pkts, _l, _c = benchmark.build_corpus(1337, 600, 120)
else:
    pkts, _l, _c = benchmark.build_corpus(101, 600, 120)
    if a.corpus == "held101_ext":
        import heldout  # noqa: E402
        rng = random.Random(101 ^ 0x5EED)
        pkts = [heldout.with_session_container(p, rng) for p in pkts]
st = benchmark._fresh_state(use_allowlist=True)
for p in pkts:
    for f in evaluate(IP(bytes(p)), st):
        print(json.dumps([f.rule, f.src, f.dst, f.teid, f.detail]))
