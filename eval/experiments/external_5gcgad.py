#!/usr/bin/env python3
"""
Evaluation on the external 5G-CGAD packet captures.

One Scapy dissection per frame is shared by three arms with separate state:
  engine    the detector (rules.evaluate)
  ablation  the same engine with byte-level payload recovery disabled
  naive     the decoded-layer baseline (baselines.naive_evaluate)
It also records a structural census of every GTP-U T-PDU (IPv4, IPv6,
bare-nested GTP-U passing the header gate, GTP-like prefix, IP-wrapped GTP-U,
empty, other) and writes one JSONL record for every frame that any arm flags,
so per-packet overlap between methods can be computed.

    python3 eval/experiments/external_5gcgad.py --label attack --core-ips 10.42.0.64,10.42.0.208 \
        --source 'DATA/intra_upf_dos_attack/**/*.pcap' --out OUT/intraupf.json --flagged OUT/intraupf.flagged.jsonl
"""
from __future__ import annotations

import argparse
import collections
import glob
import hashlib
import json
import os
import platform
import sys
import tarfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "detector"))

import scapy  # noqa: E402
from scapy.all import Ether, IP, IPv6, UDP, RawPcapReader  # noqa: E402
from scapy.contrib.gtp import GTP_U_Header  # noqa: E402
from scapy.layers.l2 import CookedLinux  # noqa: E402

from baselines import naive_evaluate  # noqa: E402
from rules import DetectorState, evaluate, _gtpu_payload, _looks_like_gtp  # noqa: E402


def wilson(k, n, z=1.959964):
    import math
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, c - h), min(1.0, c + h))


def frames(source, recursive=False, seen=None):
    """Without recursive=True, '**' matches one directory level, which is the
    layout of the unpacked deposit. Every matched member is recorded in `seen`."""
    def from_reader(name, reader):
        if seen is not None:
            seen.append(name)
        lt = getattr(reader, "linktype", 1)
        for j, (raw, _m) in enumerate(reader):
            yield name, j, raw, lt
    if source.endswith((".tar.xz", ".tar.gz", ".tar")):
        with tarfile.open(source, "r|*") as tar:
            for member in tar:
                if member.isfile() and member.name.endswith((".pcap", ".pcapng", ".cap")):
                    yield from from_reader(member.name, RawPcapReader(tar.extractfile(member)))
        return
    for path in sorted(glob.glob(source, recursive=recursive)):
        yield from from_reader(path, RawPcapReader(path))


def decode(raw, lt):
    return CookedLinux(raw) if lt == 113 else Ether(raw)


def census_key(pkt):
    """Structural class of the outer T-PDU, from the outer header's own bytes."""
    gtp = pkt[GTP_U_Header]
    hdr = bytes(gtp)
    mt = hdr[1] if len(hdr) > 1 else None
    exts = []
    if len(hdr) >= 12 and hdr[0] & 0x04:
        off, nxt, end = 12, hdr[11], min(len(hdr), 8 + ((hdr[2] << 8) | hdr[3]))
        while nxt and off < end and hdr[off] and off + hdr[off] * 4 <= end:
            exts.append(nxt)
            ln = hdr[off] * 4
            nxt, off = hdr[off + ln - 1], off + ln
    tp = _gtpu_payload(hdr)
    if mt != 0xFF:
        form = f"msg_{mt}"
    elif not tp:
        form = "empty"
    elif tp[0] >> 4 == 4:
        form = "ipv4"
        # raw-byte check for an IP-wrapped GTP-U datagram (UDP 2152 + GTPv1 header)
        ihl = (tp[0] & 0x0F) * 4
        if len(tp) >= ihl + 9 and tp[9] == 17:
            sp, dp = (tp[ihl] << 8) | tp[ihl + 1], (tp[ihl + 2] << 8) | tp[ihl + 3]
            if 2152 in (sp, dp):
                pl = tp[ihl + 8:]
                form = "ip_wrapped_gtpu" if pl and pl[0] >> 5 == 1 else "ipv4_udp2152_nongtp"
    elif tp[0] >> 4 == 6:
        form = "ipv6"
    elif _looks_like_gtp(tp):
        form = "bare_gtp_gate"
    elif tp[0] >> 4 == 3:
        form = "gtp_like_prefix"
    else:
        form = "other"
    return form, tuple(exts), isinstance(gtp.underlayer.underlayer, IPv6) if gtp.underlayer else False


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--source", action="append", required=True)
    ap.add_argument("--label", choices=["attack", "benign"], required=True)
    ap.add_argument("--core-ips", default="")
    ap.add_argument("--gnb-ips", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--flagged", required=True, help="JSONL of frames flagged by any arm")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--recursive", action="store_true", help="recursive '**' glob (default: one directory level)")
    a = ap.parse_args()
    members = []

    def mk(reparse=True):
        st = DetectorState(reparse=reparse)
        st.core_nf_ips = {x for x in a.core_ips.split(",") if x}
        st.known_gnb_ips = {x for x in a.gnb_ips.split(",") if x}
        return st

    arms = {"engine": (evaluate, mk()), "ablation": (evaluate, mk(False)), "naive": (naive_evaluate, mk())}
    flagged = collections.Counter()
    rule_hits = {k: collections.Counter() for k in arms}
    overlap = collections.Counter()
    census = collections.Counter()
    ext_use = collections.Counter()
    v6_outer = 0
    per_file = collections.Counter()
    nframes = gtpu = errors = skipped = 0
    t0 = time.time()
    with open(a.flagged, "w") as fl:
        for src in a.source:
            for name, j, raw, lt in frames(src, a.recursive, members):
                nframes += 1
                if a.limit and nframes > a.limit:
                    break
                # Every frame Scapy decodes as GTP-U has UDP port 2152 (0x0868)
                # in its header bytes; frames without that pair are skipped
                # before dissection (they cannot carry GTP-U; counted
                # separately).
                if b"\x08\x68" not in raw:
                    skipped += 1
                    continue
                try:
                    pkt = decode(raw, lt)
                    if not pkt.haslayer(GTP_U_Header):
                        continue
                except Exception:
                    errors += 1
                    continue
                gtpu += 1
                per_file[os.path.basename(name)] += 1
                try:
                    form, exts, v6 = census_key(pkt)
                except Exception:
                    form, exts, v6 = "census_error", (), False
                census[form] += 1
                ext_use[",".join(f"0x{e:02x}" for e in exts) or "none"] += 1
                v6_outer += v6
                res = {}
                for arm, (fn, st) in arms.items():
                    found = fn(pkt, st)
                    res[arm] = sorted({f.rule for f in found})
                    if found:
                        flagged[arm] += 1
                        for f in found:
                            rule_hits[arm][f.rule] += 1
                key = tuple(bool(res[k]) for k in arms)
                overlap[key] += 1
                if any(key):
                    fl.write(json.dumps({"file": os.path.basename(name), "j": j, "g": nframes,
                                         "h": hashlib.sha256(raw).hexdigest()[:16], "form": form, **res}) + "\n")
                if nframes % 500000 == 0:
                    print(f"[{time.time() - t0:7.0f}s] {nframes} frames {gtpu} GTP-U {dict(flagged)}",
                          file=sys.stderr, flush=True)
    names = list(arms)
    out = {
        "sources": a.source, "label": a.label,
        "config": {"core_ips": a.core_ips, "gnb_ips": a.gnb_ips or "(none: strict R2)"},
        "frames": nframes, "gtpu_packets": gtpu, "decode_errors": errors, "prefilter_skipped_frames": skipped,
        "files": len(per_file),
        "members_read": len(members), "members": members,
        "flagged": {k: flagged[k] for k in names},
        "flagged_fraction": {k: (flagged[k] / gtpu if gtpu else None) for k in names},
        "flagged_wilson95": {k: wilson(flagged[k], gtpu) for k in names},
        "rule_hits": {k: dict(v) for k, v in rule_hits.items()},
        "overlap_engine_ablation_naive": {"".join("1" if b else "0" for b in k): v for k, v in sorted(overlap.items())},
        "census_tpdu_form": dict(census), "census_outer_extension_chains": dict(ext_use.most_common(20)),
        "outer_ipv6_transport": v6_outer,
        "state": {k: st.stats() for k, (_fn, st) in arms.items()},
        "seconds": round(time.time() - t0, 1),
        "env": {"python": platform.python_version(), "scapy": scapy.__version__, "host": platform.node()},
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w") as fh:
        json.dump(out, fh, indent=2)
    print(json.dumps({k: v for k, v in out.items() if k not in ("census_outer_extension_chains",)}, indent=1))


if __name__ == "__main__":
    main()
