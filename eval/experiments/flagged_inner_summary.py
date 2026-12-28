#!/usr/bin/env python3
"""
Summarise the inner packets of the frames that the detector flagged in one
5G-CGAD scenario: inner IP protocol, UDP destination port and addresses.

Reads the per-packet file written by external_5gcgad.py (--flagged) and the
scenario's capture files.

    python3 eval/experiments/flagged_inner_summary.py \
        --flagged OUT/5gcgad_ddos.flagged.jsonl --pcaps DATA/ddos_attack \
        --out OUT/5gcgad_ddos_flagged_inner.json
"""
import argparse
import collections
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "detector"))

from scapy.all import RawPcapReader, Ether, IP, UDP  # noqa: E402
from scapy.layers.l2 import CookedLinux  # noqa: E402
from scapy.contrib.gtp import GTP_U_Header  # noqa: E402
from rules import _gtpu_payload  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--flagged", required=True)
ap.add_argument("--pcaps", required=True, help="directory searched recursively for the capture files")
ap.add_argument("--arm", default="engine")
ap.add_argument("--out", required=True)
a = ap.parse_args()

want = collections.defaultdict(dict)
for line in open(a.flagged):
    d = json.loads(line)
    if d[a.arm]:
        want[d["file"]][d["j"]] = d[a.arm]
paths = {f: os.path.join(dp, f) for dp, _, fs in os.walk(a.pcaps) for f in fs}
rows = collections.Counter()
for f, js in sorted(want.items()):
    reader = RawPcapReader(paths[f])
    lt = reader.linktype
    for j, (raw, _m) in enumerate(reader):
        if j not in js:
            continue
        p = CookedLinux(raw) if lt == 113 else Ether(raw)
        inner = IP(_gtpu_payload(bytes(p[GTP_U_Header])))
        key = {"rules": ",".join(js[j]), "proto": int(inner.proto), "src": inner.src, "dst": inner.dst,
               "udp_dport": int(inner[UDP].dport) if inner.haslayer(UDP) else None}
        rows[json.dumps(key, sort_keys=True)] += 1
out = {"flagged_frames": sum(len(v) for v in want.values()), "files": {f: len(v) for f, v in sorted(want.items())},
       "inner": [dict(json.loads(k), packets=v) for k, v in rows.most_common()]}
json.dump(out, open(a.out, "w"), indent=1)
print(json.dumps(out))
