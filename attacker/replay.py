#!/usr/bin/env python3
"""Send an IP-rooted pcap at L3 and log what was sent  --  ISOLATED LAB ONLY.

Writes one JSON record per transmitted packet (index, SHA-256 prefix of the
IP datagram, send time) so sent, captured and scored packets can be joined.
Refuses destinations outside the private lab ranges.
"""
import argparse
import hashlib
import ipaddress
import json
import time

from scapy.all import IP, IPv6, PcapReader, conf

LAB_NETS = [ipaddress.ip_network(n) for n in ("10.10.10.0/24", "10.10.20.0/24")]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--iface", default="eth0")
    ap.add_argument("--pps", type=float, default=200.0, help="target send rate")
    ap.add_argument("--log", required=True, help="JSONL sent-packet log")
    a = ap.parse_args()
    sock = conf.L3socket(iface=a.iface)
    gap = 1.0 / a.pps if a.pps > 0 else 0.0
    n = 0
    t_next = time.perf_counter()
    with open(a.log, "w") as log, PcapReader(a.pcap) as reader:
        for pkt in reader:
            net = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6]
            if not any(ipaddress.ip_address(net.dst) in lab for lab in LAB_NETS):
                raise SystemExit(f"refusing non-lab destination {net.dst}")
            wire = bytes(net)
            sock.send(net.__class__(wire))
            log.write(json.dumps({"i": n, "h": hashlib.sha256(wire).hexdigest()[:16],
                                  "t": round(time.time(), 6)}) + "\n")
            n += 1
            t_next += gap
            delay = t_next - time.perf_counter()
            if delay > 0:
                time.sleep(delay)
    sock.close()
    print(json.dumps({"sent": n, "pcap": a.pcap, "pps": a.pps}))


if __name__ == "__main__":
    main()
