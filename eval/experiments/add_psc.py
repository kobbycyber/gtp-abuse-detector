#!/usr/bin/env python3
"""Add an uplink PDU Session Container (TS 38.415, PDU type 1) with a fixed QFI
to the outer GTP-U header of every packet in an IP-rooted pcap, as a gNB does
on N3. Inner packets and order are unchanged.

    python3 eval/experiments/add_psc.py IN.pcap OUT.pcap --qfi 1
"""
import argparse

from scapy.all import IP, UDP, PcapReader, wrpcap
from scapy.contrib.gtp import GTP_U_Header, GTPPDUSessionContainer

ap = argparse.ArgumentParser()
ap.add_argument("inp")
ap.add_argument("out")
ap.add_argument("--qfi", type=int, default=1)
a = ap.parse_args()
out = []
for p in PcapReader(a.inp):
    gtp = p[GTP_U_Header]
    hdr = bytes(gtp)
    assert hdr[0] & 0x07 == 0, "expects outer headers without optional fields"
    payload = hdr[8:8 + ((hdr[2] << 8) | hdr[3])]
    outer = p.copy()
    outer[UDP].remove_payload()
    del outer[UDP].len, outer[UDP].chksum, outer[IP].len, outer[IP].chksum
    new = outer / GTP_U_Header(gtp_type=gtp.gtp_type, teid=gtp.teid, E=1, next_ex=0x85) / \
        GTPPDUSessionContainer(type=1, QFI=a.qfi) / payload
    out.append(IP(bytes(new)))
wrpcap(a.out, out)
print(len(out), "packets with UL PDU Session Container, QFI", a.qfi)
