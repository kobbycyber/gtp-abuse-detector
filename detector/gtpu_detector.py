#!/usr/bin/env python3
"""
Passive GTP-U tunnel-abuse detector.

Modes:
  live    sniff an interface (default N3) and flag abuse in real time
  pcap    replay a capture file offline (reproducible)

Both modes share the same rule engine (rules.py) and metrics (metrics.py),
so live and offline numbers are directly comparable.

Examples:
  python gtpu_detector.py live --iface eth1 --core-ips 10.10.10.10
  python gtpu_detector.py pcap --file /captures/mixed.pcap --labels /captures/mixed.labels.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import signal
import sys
import threading
import time

from scapy.all import sniff, rdpcap, PcapReader, IP, IPv6
from scapy.contrib.gtp import GTP_U_Header  # noqa: F401  (registers layer)

from rules import DetectorState, evaluate
from metrics import Scoreboard


def build_state(args) -> DetectorState:
    st = DetectorState()
    if args.core_ips:
        st.core_nf_ips = set(args.core_ips.split(","))
    if getattr(args, "gnb_ips", None):
        st.known_gnb_ips = set(args.gnb_ips.split(","))
    if args.ue_prefix:
        st.ue_pool_prefix = args.ue_prefix
    if getattr(args, "max_teid_state", None):
        st.max_teid_entries = args.max_teid_state
    if getattr(args, "teid_idle_timeout", None) is not None:
        st.teid_idle_timeout = args.teid_idle_timeout
    if getattr(args, "no_reparse", False):
        st.reparse = False
    if getattr(args, "lenient_inner_ip", False):
        st.strict_inner_ip = False
    return st


def packet_digest(pkt) -> str:
    """SHA-256 (first 16 hex digits) of the outermost IP datagram.

    Link-layer framing and any trailer beyond the IP length are excluded, so a
    frame sniffed live and the same datagram written by the generator to an
    IP-rooted pcap hash identically; this is the join key between sent,
    captured and scored packets.
    """
    for cls in (IP, IPv6):
        if pkt.haslayer(cls):
            net = pkt[cls]
            wire = bytes(net)
            n = int(net.len) if cls is IP and net.len else (40 + int(net.plen) if cls is IPv6 else len(wire))
            return hashlib.sha256(wire[:n]).hexdigest()[:16]
    return hashlib.sha256(bytes(pkt)).hexdigest()[:16]


class PerPacketLog:
    """Optional JSONL with one decision record per packet."""

    def __init__(self, path):
        self.fh = open(path, "w", encoding="utf-8") if path else None

    def write(self, idx, pkt, findings, label=None):
        if self.fh is None:
            return
        rec = {"i": idx, "h": packet_digest(pkt), "flagged": bool(findings),
               "rules": sorted({f.rule for f in findings})}
        if label is not None:
            rec["label"] = label
        self.fh.write(json.dumps(rec) + "\n")

    def close(self):
        if self.fh is not None:
            self.fh.close()


def handle_packet(pkt, state: DetectorState, board: Scoreboard, emit) -> list:
    board.packets_seen += 1
    if pkt.haslayer(GTP_U_Header):
        board.gtpu_packets += 1
    t0 = time.perf_counter()
    findings = evaluate(pkt, state)
    board.latency.record(time.perf_counter() - t0)
    board.add_findings(findings)
    for f in findings:
        emit(f)
    return findings


def make_emitter(json_lines: bool):
    def emit(f):
        if json_lines:
            print(json.dumps(f.as_dict()), flush=True)
        else:
            sev = f.severity.upper()
            teid = hex(f.teid) if f.teid is not None else "-"
            print(f"[{sev:8}] {f.rule:18} src={f.src:15} teid={teid:12} {f.detail}",
                  flush=True)
    return emit


def _sigterm_to_interrupt(signum, frame):
    # docker stop sends SIGTERM; turn it into the same clean shutdown as
    # Ctrl-C so the final report and --metrics-out are written when the
    # container is stopped.
    raise KeyboardInterrupt


def run_live(args):
    state = build_state(args)
    board = Scoreboard()
    board.latency.max_samples = args.latency_samples
    emit = make_emitter(args.json)
    perpkt = PerPacketLog(args.per_packet_out)
    signal.signal(signal.SIGTERM, _sigterm_to_interrupt)
    bpf = f"udp port {args.port}"
    print(f"[*] Sniffing {args.iface} filter='{bpf}'  (Ctrl-C to stop)",
          file=sys.stderr)

    # A periodic stats line on stdout, separate from per-finding lines, so a
    # downstream consumer (e.g. viz/server.py) can show "still alive, N
    # packets seen" between findings rather than only at shutdown, when the
    # final summary block below is printed to stderr.
    stop_heartbeat = threading.Event()

    def heartbeat():
        while not stop_heartbeat.wait(2.0):
            if args.json:
                print(json.dumps({
                    "type": "heartbeat",
                    "packets_seen": board.packets_seen,
                    "gtpu_packets": board.gtpu_packets,
                    "ts": round(time.time(), 6),
                }), flush=True)

    hb_thread = threading.Thread(target=heartbeat, daemon=True)
    hb_thread.start()

    def cb(pkt):
        idx = board.packets_seen
        findings = handle_packet(pkt, state, board, emit)
        perpkt.write(idx, pkt, findings)

    try:
        sniff(iface=args.iface, filter=bpf, prn=cb, store=False)
    except KeyboardInterrupt:
        pass
    finally:
        stop_heartbeat.set()
        perpkt.close()
        board.extra = state.stats()
        print(json.dumps(board.report(labelled=False), indent=2), file=sys.stderr)
        if args.metrics_out:
            board.dump(args.metrics_out)


def run_pcap(args):
    state = build_state(args)
    board = Scoreboard()
    emit = make_emitter(args.json)

    labels = None
    if args.labels:
        try:
            with open(args.labels, encoding="utf-8") as fh:
                labels = json.load(fh)
        except (OSError, ValueError) as exc:
            raise SystemExit(f"Cannot read the labels file: {exc}") from exc
        if not isinstance(labels, list) or any(type(label) is not bool for label in labels):
            raise SystemExit("Labels must be a JSON list of booleans.")

    perpkt = PerPacketLog(args.per_packet_out)
    with PcapReader(args.file) as packets:
        for pkt in packets:
            idx = board.packets_seen
            if labels is not None and idx >= len(labels):
                raise SystemExit(f"PCAP contains more packets than the {len(labels)} labels supplied.")
            findings = handle_packet(pkt, state, board, emit)
            perpkt.write(idx, pkt, findings, None if labels is None else labels[idx])
            if labels is not None:
                board.score(predicted_malicious=bool(findings), truth_malicious=labels[idx])
    perpkt.close()

    if labels is not None and board.packets_seen != len(labels):
        raise SystemExit(
            f"PCAP packet count ({board.packets_seen}) differs from the supplied label count ({len(labels)})."
        )

    board.extra = state.stats()
    report = board.report(labelled=labels is not None)
    print(json.dumps(report, indent=2))
    if args.metrics_out:
        board.dump(args.metrics_out, labelled=labels is not None)


def main():
    p = argparse.ArgumentParser(description="Passive GTP-U tunnel-abuse detector")
    sub = p.add_subparsers(dest="mode", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--core-ips", help="comma-separated core NF IPs (UPF,SMF,AMF)")
    common.add_argument("--gnb-ips", help="comma-separated known gNB IPs (suppresses R2 on legit handovers)")
    common.add_argument("--ue-prefix", default="10.45.", help="UE pool prefix")
    common.add_argument("--json", action="store_true", help="emit JSON lines")
    common.add_argument("--metrics-out", help="write metrics JSON to this path")
    common.add_argument("--per-packet-out", help="write one JSON decision record per packet ")
    common.add_argument("--max-teid-state", type=int, help="cap on R2 associations (LRU eviction)")
    common.add_argument("--teid-idle-timeout", type=float, help="forget an R2 association after N idle seconds")
    common.add_argument("--no-reparse", action="store_true",
                        help="controlled ablation: disable byte-level payload recovery")
    common.add_argument("--lenient-inner-ip", action="store_true",
                        help="lenient mode: trust the IP version nibble without structural checks")

    lv = sub.add_parser("live", parents=[common])
    lv.add_argument("--iface", default="eth1")
    lv.add_argument("--port", type=int, default=2152)
    lv.add_argument("--latency-samples", type=int, default=200000,
                    help="reservoir size for live latency percentiles (mean/max stay exact)")

    pc = sub.add_parser("pcap", parents=[common])
    pc.add_argument("--file", required=True)
    pc.add_argument("--labels", help="JSON list with one boolean ground-truth label per packet")

    args = p.parse_args()
    if args.mode == "live":
        run_live(args)
    else:
        run_pcap(args)


if __name__ == "__main__":
    main()
