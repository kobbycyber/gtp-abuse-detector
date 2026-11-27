#!/usr/bin/env python3
"""
False-positive collision rates of the engine on Unstructured-like T-PDUs.

Monte Carlo over two benign payload models carried in an ordinary G-PDU:
  uniform     uniformly random octets, length 16-300
  gtp_prefix  first octet 0x30-0x3F and a valid GTP-U message type, then
              random octets (the adversarial case attacker/benign_traffic.py
              uses for its 'unstructured' category)
Every sample is scored by the full engine of the chosen tree, so all four
rules are measured, not only the R1 gate. Reports per-rule rates with
Wilson and Clopper-Pearson 95% intervals and first-order analytic estimates.
--lenient-inner-ip scores the engine without its structural inner-IP check.

    python3 eval/experiments/gate_collision.py --tree TREE --n 1000000 --out OUT.json
"""
import argparse
import json
import math
import os
import random
import sys
import time

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True)
ap.add_argument("--n", type=int, default=1_000_000, help="samples per payload model")
ap.add_argument("--seed", type=int, default=4049)
ap.add_argument("--out", required=True)
ap.add_argument("--lenient-inner-ip", action="store_true", help="disable the structural inner-IP check")
a = ap.parse_args()
sys.path.insert(0, os.path.join(os.path.abspath(a.tree), "detector"))

from scapy.all import IP, UDP, Raw  # noqa: E402
from scapy.contrib.gtp import GTP_U_Header  # noqa: E402
from rules import DetectorState, evaluate  # noqa: E402
try:
    from scipy.stats import beta
except Exception:  # scipy is optional
    beta = None

TYPES = [1, 2, 26, 31, 253, 254, 255]
def wilson(k, n, z=1.959964):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def cp(k, n):
    if beta is None:
        return None
    lo = 0.0 if k == 0 else float(beta.ppf(0.025, k, n - k + 1))
    hi = 1.0 if k == n else float(beta.ppf(0.975, k + 1, n - k))
    return [lo, hi]


def packet(tpdu):
    return IP(bytes(IP(src="10.10.10.20", dst="10.10.10.10") / UDP(sport=2152, dport=2152) /
                    GTP_U_Header(gtp_type=0xFF, teid=0x1234) / Raw(tpdu)))


def run(model, n, rng):
    st = DetectorState()
    if a.lenient_inner_ip:
        st.strict_inner_ip = False
    st.core_nf_ips = {"10.10.10.10", "10.10.10.11"}
    st.known_gnb_ips = {"10.10.10.20"}
    hits, any_hit, examples = {}, 0, []
    for _ in range(n):
        ln = rng.randint(16, 300)
        if model == "uniform":
            tp = rng.randbytes(ln)
        else:
            tp = bytes([0x30 | rng.randint(0, 15), rng.choice(TYPES)]) + rng.randbytes(ln - 2)
        found = evaluate(packet(tp), st)
        if found:
            any_hit += 1
            for r in {f.rule for f in found}:
                hits[r] = hits.get(r, 0) + 1
            if len(examples) < 10:
                examples.append({"rules": sorted({f.rule for f in found}), "tpdu_head": tp[:24].hex()})
    return {"n": n, "any": any_hit, "any_wilson95": wilson(any_hit, n), "any_cp95": cp(any_hit, n),
            "by_rule": {r: {"k": k, "rate": k / n, "wilson95": wilson(k, n), "cp95": cp(k, n)} for r, k in sorted(hits.items())},
            "rule_errors": dict(getattr(st, "rule_errors", {})), "examples": examples}


rng = random.Random(a.seed)
t0 = time.time()
res = {"seed": a.seed, "strict_inner_ip": not a.lenient_inner_ip,
       "analytic_first_order": {
           "uniform_R3_ipv4_sctp": (1 / 16) * (1 / 256),
           "uniform_R3_ipv6_nh132_if_supported": (1 / 16) * (1 / 256),
           "uniform_R1_gate": (1 / 16) * (len(TYPES) / 256) * (5 / 65536) * (2 / 16),
           "gtp_prefix_R1_gate_given_valid_prefix": (5 / 65536) * (2 / 16),
           "note": "Order-of-magnitude estimates: they ignore option/extension flags, the G-PDU 20-octet minimum and Scapy-specific decode paths."},
       "uniform": run("uniform", a.n, rng), "gtp_prefix": run("gtp_prefix", a.n, rng)}
res["seconds"] = round(time.time() - t0, 1)
os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
json.dump(res, open(a.out, "w"), indent=1)
print(json.dumps({k: (v if k in ("seconds",) else {kk: vv for kk, vv in v.items() if kk in ("any", "by_rule")} if isinstance(v, dict) and "any" in v else None)
                  for k, v in res.items() if k in ("uniform", "gtp_prefix", "seconds")}, indent=1))
