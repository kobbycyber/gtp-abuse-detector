#!/usr/bin/env python3
"""
Join the stages of one live run: generated corpus
and labels -> sent -> captured at N3 (sensor view) -> live detector decisions
-> UPF output (ogstun, N6, lab segment). Packets are keyed by the SHA-256
prefix of the outer IP datagram (detector/gtpu_detector.py packet_digest).

    python3 eval/experiments/live_join.py --run RUN_DIR --mode n3 > summary.json
"""
import argparse
import collections
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "detector"))

from scapy.all import IP, IPv6, UDP, ARP, ICMP, PcapReader  # noqa: E402
from scapy.contrib.gtp import GTP_U_Header  # noqa: E402
from gtpu_detector import packet_digest  # noqa: E402
from rules import _gtpu_payload  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--run", required=True)
ap.add_argument("--mode", required=True)
a = ap.parse_args()
R = a.run


def path(n):
    return os.path.join(R, n)


def read(n):
    return [p for p in PcapReader(path(n))] if os.path.exists(path(n)) else []


def cls_of(p):
    """Generator class, recovered from structure (attacker/generate_attacks.py)."""
    if p[IP].src == "10.10.10.66":
        return "teid_spoof"
    tp = _gtpu_payload(bytes(p[GTP_U_Header]))
    if tp and tp[0] >> 4 == 3:
        return "gtp_in_gtp"
    inner = IP(tp)
    if inner.proto == 132:
        return "ngap_smuggle"
    if inner.haslayer(UDP) and inner[UDP].dport == 8805:
        return "pfcp_smuggle"
    if inner.dst == "10.10.10.11":
        return "inner_to_core"
    return "benign"


def tcpdump_stats(n):
    try:
        t = open(path(n)).read()
    except OSError:
        return None
    g = lambda pat: int(m.group(1)) if (m := re.search(pat, t)) else None
    return {"captured": g(r"(\d+) packets? captured"), "received_by_filter": g(r"(\d+) packets? received by filter"),
            "dropped_by_kernel": g(r"(\d+) packets? dropped by kernel")}


corpus = read("corpus.pcap")
labels = json.load(open(path("corpus.labels.json")))
assert len(corpus) == len(labels), "corpus/labels misaligned"
c_hash = [packet_digest(p) for p in corpus]
c_cls = [cls_of(p) for p in corpus]
c_tpdu = [hashlib.sha256(_gtpu_payload(bytes(p[GTP_U_Header]))).hexdigest()[:16] for p in corpus]
corpus_set = set(c_hash)
out = {"run": os.path.basename(R), "mode": a.mode, "teid": open(path("teid.txt")).read().strip()}
out["corpus"] = {"packets": len(corpus), "malicious": sum(labels), "benign": len(labels) - sum(labels),
                 "by_class": dict(collections.Counter(c_cls)),
                 "distinct_datagrams": len(corpus_set),
                 "distinct_by_class": {k: len({h for h, c in zip(c_hash, c_cls) if c == k}) for k in set(c_cls)}}

# ---- sent ---------------------------------------------------------------------
sent = None
if os.path.exists(path("sent.jsonl")):
    sent = [json.loads(l)["h"] for l in open(path("sent.jsonl"))]
    out["sent"] = {"packets": len(sent), "sequence_equals_corpus": sent == c_hash}

# ---- captured at N3 ---------------------------------------------------------------
n3 = read("n3.pcap")
n3_hash = [packet_digest(p) for p in n3]
seq = [h for h in n3_hash if h in corpus_set]
bg = [p for p, h in zip(n3, n3_hash) if h not in corpus_set]
bg_up = sum(1 for p in bg if p.haslayer(IP) and p[IP].dst == "10.10.10.10")
out["n3_capture"] = {"frames": len(n3), "tcpdump": tcpdump_stats("n3.tcpdump.err"),
                     "corpus_packets_captured": len(seq), "corpus_sequence_equals_generated": seq == c_hash,
                     "background_gtpu": len(bg), "background_uplink_to_upf": bg_up,
                     "background_downlink": len(bg) - bg_up}
cnt_c, cnt_seen = collections.Counter(c_hash), collections.Counter(seq)
out["n3_capture"]["missing_by_hash"] = {h: cnt_c[h] - cnt_seen.get(h, 0) for h in cnt_c if cnt_c[h] != cnt_seen.get(h, 0)}

# ---- live decisions -------------------------------------------------------------------
def confusion(decisions, lab, cls):
    m = dict(tp=0, fp=0, fn=0, tn=0)
    per = collections.defaultdict(lambda: [0, 0])
    for d, y, c in zip(decisions, lab, cls):
        m[("tp" if d else "fn") if y else ("fp" if d else "tn")] += 1
        per[c][0] += d
        per[c][1] += 1
    return m, {k: {"flagged": v[0], "total": v[1]} for k, v in per.items()}


live = [json.loads(l) for l in open(path("live_perpacket.jsonl"))] if os.path.exists(path("live_perpacket.jsonl")) else []
off = [json.loads(l) for l in open(path("offline_perpacket.jsonl"))] if os.path.exists(path("offline_perpacket.jsonl")) else []
if live:
    lc = [r for r in live if r["h"] in corpus_set]
    bgl = [r for r in live if r["h"] not in corpus_set]
    out["live_detector"] = {"packets_logged": len(live), "corpus_packets": len(lc),
                            "corpus_sequence_equals_generated": [r["h"] for r in lc] == c_hash,
                            "background_packets": len(bgl), "background_flagged": sum(r["flagged"] for r in bgl),
                            "background_rules": dict(collections.Counter(x for r in bgl for x in r["rules"]))}
    if [r["h"] for r in lc] == c_hash:
        m, per = confusion([r["flagged"] for r in lc], labels, c_cls)
        out["live_detector"]["confusion_vs_labels"] = m
        out["live_detector"]["by_class"] = per
        if off:
            agree = sum(1 for x, y in zip(lc, off) if x["flagged"] == y["flagged"] and x["rules"] == y["rules"])
            out["live_detector"]["per_packet_agreement_with_offline"] = {"agree": agree, "of": len(off)}
if off:
    m, per = confusion([r["flagged"] for r in off], labels, c_cls)
    out["offline_corpus"] = {"confusion": m, "by_class": per}
for n in ("live_metrics.json", "offline_metrics.json", "n3_offline_metrics.json"):
    if os.path.exists(path(n)):
        out.setdefault("reports", {})[n] = json.load(open(path(n)))

# ordered finding streams, live versus an offline pass over the same corpus
def stream(n):
    return [{k: v for k, v in json.loads(l).items() if k != "ts"} for l in open(path(n)) if l.strip()] if os.path.exists(path(n)) else None
live_s, off_s = stream("findings.jsonl"), stream("offline_findings.jsonl")
out["finding_streams"] = {"live": len(live_s) if live_s is not None else None,
                          "offline": len(off_s) if off_s is not None else None,
                          "live_equals_offline": (live_s == off_s) if off_s is not None and live_s is not None else None}

# ---- UPF output ---------------------------------------------------------------------
og = read("ogstun.pcap")
og_hash = collections.Counter(hashlib.sha256(bytes(p)).hexdigest()[:16] for p in og)
exp = collections.Counter()
for t, c in zip(c_tpdu, c_cls):
    exp[(c, t)] += 1
# Identical T-PDUs (e.g. benign and re-sourced packets carry the same inner
# datagram) cannot be told apart after decapsulation, so report per T-PDU.
upf = {}
for t in set(c_tpdu):
    classes = {c for c, tt in exp if tt == t}
    seen = og_hash.get(t, 0)
    key = "+".join(sorted(classes))
    upf.setdefault("by_tpdu", {})[t] = {"classes": key, "generated": sum(exp[(c, t)] for c in classes), "seen_on_ogstun": seen}
def stats(n):
    try:
        j = json.load(open(path(n)))[0]["stats64"]
        return {"rx": j["rx"], "tx": j["tx"]}
    except Exception:
        return None
b, e = stats("ogstun_stats_before.json"), stats("ogstun_stats_after.json")
upf["ogstun_counter_delta"] = ({d: {k: e[d][k] - b[d][k] for k in e[d]} for d in ("rx", "tx")} if b and e else None)
upf["ogstun_frames"] = len(og)
upf["ogstun_tcpdump"] = tcpdump_stats("ogstun.tcpdump.err")
icmp = collections.Counter()
for p in og:
    if p.haslayer(ICMP):
        icmp[(p[IP].src, p[IP].dst, int(p[ICMP].type), int(p[ICMP].code))] += 1
upf["ogstun_icmp"] = {f"{s}>{d} type={t} code={c}": n for (s, d, t, c), n in icmp.most_common(20)}
lab = read("lab_other.pcap")
arp = collections.Counter(p[ARP].pdst for p in lab if p.haslayer(ARP) and p[ARP].op == 1)
upf["lab_segment_arp_requests"] = dict(arp)
upf["lab_segment_ip_from_ue_pool_or_nat"] = sum(1 for p in lab if p.haslayer(IP) and not p.haslayer(GTP_U_Header)
                                                and p[IP].dst in ("10.10.10.11",))
n6 = read("n6.pcap")
upf["n6_frames"] = len(n6)
upf["n6_dst"] = dict(collections.Counter(p[IP].dst for p in n6 if p.haslayer(IP)).most_common(10))
try:
    upf["upf_log_lines"] = sum(1 for _ in open(path("upf_log_delta.txt")))
    upf["upf_log_error_lines"] = [l.strip() for l in open(path("upf_log_delta.txt")) if re.search(r"ERROR|WARNING|error", l)][:30]
except OSError:
    pass
out["upf_observation"] = upf

# ---- isolation evidence -------------------------------------------------------------------
trap = read("host_uplink_lab_trap.pcap")
out["isolation"] = {"host_uplink_frames_with_lab_addresses": len(trap),
                    "egress_guard_after": open(path("egress_counters_after.txt")).read() if os.path.exists(path("egress_counters_after.txt")) else None}
print(json.dumps(out, indent=1, default=str))
