#!/usr/bin/env python3
"""
Explain the 5G-CGAD encapsulation packets that the baseline's R1 flags and the
engine's R1 does not.

For every such frame (from the per-packet file written by external_5gcgad.py)
the nested GTP-U message is taken from the IP-wrapped T-PDU and its own T-PDU
is checked the way the engine's structural inner-IP check does: IPv4 header
checksum, total length within the bytes the nested message carries, and at
most four trailing octets.

    python3 eval/experiments/encapsulation_length_check.py \
        --flagged OUT/5gcgad_encapsulation.flagged.jsonl \
        --pcaps DATA/gtp_encapsulation/raw/ --out OUT/5gcgad_encapsulation_r1_length_check.json
"""
import argparse
import collections
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "detector"))

from scapy.all import RawPcapReader, Ether, IP, UDP  # noqa: E402
from scapy.contrib.gtp import GTP_U_Header  # noqa: E402
from rules import _gtpu_payload, _ip_checksum_ok  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--flagged", required=True)
ap.add_argument("--pcaps", required=True, help="directory holding the capture files named in --flagged")
ap.add_argument("--out", required=True)
a = ap.parse_args()

want = collections.defaultdict(set)
for line in open(a.flagged):
    d = json.loads(line)
    if "R1_GTP_IN_GTP" in d["naive"] and "R1_GTP_IN_GTP" not in d["engine"]:
        want[d["file"]].add(d["j"])

reasons, ex = collections.Counter(), None
for f, js in want.items():
    for j, (raw, _m) in enumerate(RawPcapReader(os.path.join(a.pcaps, f))):
        if j not in js:
            continue
        p = Ether(raw)
        nested = bytes(IP(_gtpu_payload(bytes(p[GTP_U_Header])))[UDP].payload)   # nested GTP-U message
        inner = _gtpu_payload(nested)                                             # innermost T-PDU
        r = []
        if not inner:
            r.append("empty_inner")
        elif inner[0] >> 4 != 4:
            r.append(f"nibble_{inner[0] >> 4}")
        else:
            ihl = (inner[0] & 15) * 4
            tot = (inner[2] << 8) | inner[3]
            if not _ip_checksum_ok(inner[:ihl]):
                r.append("bad_ipv4_checksum")
            if tot > len(inner):
                r.append("total_len_gt_available")
            if len(inner) - tot > 4:
                r.append(f"trailing_{len(inner) - tot}")
        reasons[tuple(r)] += 1
        if ex is None:
            whole = nested[8:]
            ex = {"file": f, "frame_index": j, "nested_gtpu_length_field": (nested[2] << 8) | nested[3],
                  "nested_message_bytes_captured": len(nested), "inner_ipv4_total_length": (whole[2] << 8) | whole[3]}

out = {"scenario": "gtp_encapsulation", "packets_engine_without_r1_but_baseline_r1": sum(len(v) for v in want.values()),
       "files": sorted(want), "reasons": {"+".join(k) or "none": v for k, v in reasons.items()}, "example": ex,
       "interpretation": "nested GTP-U Length shorter than the inner IPv4 total length; a conformant endpoint truncates the inner datagram"}
json.dump(out, open(a.out, "w"), indent=1)
print(json.dumps(out))
