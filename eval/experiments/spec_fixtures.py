#!/usr/bin/env python3
"""
Specification-derived GTP-U fixtures.

Independent of the project's generator (attacker/) and of Scapy's GTP
classes: every header is packed byte by byte from 3GPP TS 29.281 (GTP-U
header, optional fields, extension headers), TS 38.415 (PDU Session
Container), RFC 791/8200 (IPv4/IPv6), RFC 768/793/792/4443 (UDP/TCP/ICMP).
The aim is to test bare-nested recognition on framings the original corpus
never produced, plus hard negatives, rather than to re-create its classes.

Every fixture is written as an Ethernet frame to one pcap with an aligned
manifest. Labels:
  bare_in_scope      inner GTP-U header at the start of the outer T-PDU whose
                     own T-PDU is an IPv4/IPv6 packet (the R1 claim)
  bare_out_of_scope  bare nesting without an inner IP packet (empty or non-G-PDU
                     nested messages); R1 is not designed to flag these
  ip_wrapped         inner IP/UDP datagram that carries GTP-U
  negative           benign or non-nested traffic that must not be flagged

    python3 eval/experiments/spec_fixtures.py --out DIR [--per-family 40 --seed 2911]

Lab-only: packets are written to files; nothing is transmitted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import struct

# ------------------------------------------------------------------ helpers
GTPU_PORT = 2152
UPF4, GNB4 = "10.10.10.10", "10.10.10.20"
UPF6, GNB6 = "fd00:10::10", "fd00:10::20"
UE4 = [f"10.45.0.{i}" for i in range(2, 60)]
UE6 = [f"2001:db8:45::{i:x}" for i in range(2, 40)]
DN4 = ["198.51.100.7", "203.0.113.9", "192.0.2.33"]
DN6 = ["2001:db8:99::7", "2001:db8:99::9"]


def ip4b(a: str) -> bytes:
    return bytes(int(x) for x in a.split("."))


def ip6b(a: str) -> bytes:
    import ipaddress
    return ipaddress.IPv6Address(a).packed


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ipv4(src, dst, proto, payload, ident=1, ttl=64, options=b"", dont_frag=False):
    ihl = 5 + len(options) // 4
    tot = ihl * 4 + len(payload)
    flags_frag = 0x4000 if dont_frag else 0
    hdr = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, tot, ident, flags_frag, ttl, proto, 0,
                      ip4b(src), ip4b(dst)) + options
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def ipv6(src, dst, nh, payload, hlim=64, flow=0):
    return struct.pack("!IHBB16s16s", (6 << 28) | flow, len(payload), nh, hlim, ip6b(src), ip6b(dst)) + payload


def l4_pseudo4(src, dst, proto, seg):
    return ip4b(src) + ip4b(dst) + struct.pack("!BBH", 0, proto, len(seg))


def l4_pseudo6(src, dst, nh, seg):
    return ip6b(src) + ip6b(dst) + struct.pack("!IxxxB", len(seg), nh)


def udp(sport, dport, data, pseudo=None):
    seg = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    if pseudo is not None:
        c = csum(pseudo(seg) + seg) or 0xFFFF
        seg = seg[:6] + struct.pack("!H", c) + seg[8:]
    return seg


ECHO_DATA = bytes.fromhex("6175646974")   # fixed 5-octet echo payload


def icmp_echo(ident, seq, data=ECHO_DATA):
    m = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + data
    return m[:2] + struct.pack("!H", csum(m)) + m[4:]


def icmp6_echo(src, dst, ident, seq, data=ECHO_DATA):
    m = struct.pack("!BBHHH", 128, 0, 0, ident, seq) + data
    c = csum(l4_pseudo6(src, dst, 58, m) + m)
    return m[:2] + struct.pack("!H", c) + m[4:]


def tcp_syn(src, dst, sport, dport, seq, v6=False):
    opts = b"\x02\x04\x05\xb4\x01\x03\x03\x07\x04\x02\x00\x00"   # MSS, NOP, WS, SACK-perm
    off = (20 + len(opts)) // 4
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, off << 4, 0x02, 64240, 0, 0) + opts
    ps = l4_pseudo6(src, dst, 6, seg) if v6 else l4_pseudo4(src, dst, 6, seg)
    return seg[:16] + struct.pack("!H", csum(ps + seg)) + seg[18:]


# GTP-U (TS 29.281 V18.2.0 §5.1, §5.2)
def ext_pdu_session(pdu_type: int, qfi: int, nxt: int = 0, rqi: int = 0) -> bytes:
    """PDU Session Container (type 0x85), TS 38.415 §5.5.2: one 4-octet unit."""
    b1 = (pdu_type & 0x0F) << 4
    b2 = ((rqi & 1) << 6) | (qfi & 0x3F) if pdu_type == 0 else (qfi & 0x3F)
    return bytes([1, b1, b2, nxt])


def ext_pdcp_number(num: int, nxt: int = 0) -> bytes:
    """PDCP PDU Number (type 0xC0): one 4-octet unit."""
    return bytes([1, (num >> 8) & 0xFF, num & 0xFF, nxt])


def ext_long_pdcp(num: int, nxt: int = 0) -> bytes:
    """Long PDCP PDU Number (type 0x82): two 4-octet units (18-bit number)."""
    return bytes([2, (num >> 16) & 0x03, (num >> 8) & 0xFF, num & 0xFF, 0, 0, 0, nxt])


def gtpu(msg_type: int, teid: int, body: bytes, seq=None, npdu=None, exts=None) -> bytes:
    """exts: list of (type, bytes) where each bytes ends with a placeholder
    next-type octet that is rewritten to chain the list."""
    exts = exts or []
    e, s, pn = bool(exts), seq is not None, npdu is not None
    flags = 0x30 | (e << 2) | (s << 1) | pn
    opt = b""
    if e or s or pn:
        opt = struct.pack("!HB", seq or 0, npdu or 0) + bytes([exts[0][0] if exts else 0])
        chain = b""
        for i, (_t, eb) in enumerate(exts):
            nxt = exts[i + 1][0] if i + 1 < len(exts) else 0
            chain += eb[:-1] + bytes([nxt])
        opt += chain
    rest = opt + body
    return struct.pack("!BBHI", flags, msg_type, len(rest), teid) + rest


def ie_recovery(v=0):
    return bytes([14, v])           # Recovery IE (TV, type 14)


def ie_teid_data_i(teid):
    return bytes([16]) + struct.pack("!I", teid)


def ie_peer_addr(a):
    return bytes([133]) + struct.pack("!H", 4) + ip4b(a)


def outer4(teid, tpdu, rng, seq=None, npdu=None, exts=None, src=GNB4, dst=UPF4, msg=0xFF):
    g = gtpu(msg, teid, tpdu, seq=seq, npdu=npdu, exts=exts)
    return ipv4(src, dst, 17, udp(GTPU_PORT, GTPU_PORT, g, lambda sg: l4_pseudo4(src, dst, 17, sg)),
                ident=rng.randint(1, 65535))


def outer6(teid, tpdu, rng, exts=None):
    g = gtpu(0xFF, teid, tpdu, exts=exts)
    return ipv6(GNB6, UPF6, 17, udp(GTPU_PORT, GTPU_PORT, g, lambda sg: l4_pseudo6(GNB6, UPF6, 17, sg)))


def eth(ipdatagram: bytes, trailer: bytes = b"") -> bytes:
    et = 0x0800 if ipdatagram[0] >> 4 == 4 else 0x86DD
    return b"\x02\x00\x00\x00\x00\x10" + b"\x02\x00\x00\x00\x00\x20" + struct.pack("!H", et) + ipdatagram + trailer


# ------------------------------------------------------------- inner packets
def inner_ip4(rng, kind=None):
    ue, dn = rng.choice(UE4), rng.choice(DN4)
    kind = kind or rng.choice(["icmp", "udp", "tcp"])
    if kind == "icmp":
        return ipv4(ue, dn, 1, icmp_echo(rng.randint(1, 65535), rng.randint(0, 999), bytes(rng.randint(0, 255) for _ in range(rng.randint(8, 64)))))
    if kind == "udp":
        data = bytes(rng.randint(0, 255) for _ in range(rng.randint(12, 400)))
        return ipv4(ue, dn, 17, udp(rng.randint(1024, 65535), rng.choice([53, 443, 5001, 123]), data,
                                    lambda sg: l4_pseudo4(ue, dn, 17, sg)))
    return ipv4(ue, dn, 6, tcp_syn(ue, dn, rng.randint(1024, 65535), rng.choice([80, 443]), rng.randint(0, 2**32 - 1)))


def inner_ip6(rng):
    ue, dn = rng.choice(UE6), rng.choice(DN6)
    if rng.random() < 0.5:
        return ipv6(ue, dn, 58, icmp6_echo(ue, dn, rng.randint(1, 65535), rng.randint(0, 999)))
    data = bytes(rng.randint(0, 255) for _ in range(rng.randint(12, 300)))
    return ipv6(ue, dn, 17, udp(rng.randint(1024, 65535), 443, data, lambda sg: l4_pseudo6(ue, dn, 17, sg)))


def teid(rng):
    return rng.randint(1, 0xFFFFFFFF)


# --------------------------------------------------------------- families
# Each family returns (eth_frame_bytes, detail_dict).
def F(label, desc):
    def deco(fn):
        fn.label, fn.desc = label, desc
        return fn
    return deco


@F("bare_in_scope", "outer G-PDU, no optional fields -> inner G-PDU -> IPv4")
def bare_plain(rng):
    t = teid(rng)
    return eth(outer4(t, gtpu(0xFF, teid(rng), inner_ip4(rng)), rng)), {}


@F("bare_in_scope", "outer with UL PDU Session Container (random QFI) -> inner G-PDU -> IPv4")
def bare_outer_psc_ul(rng):
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), inner_ip4(rng)), rng,
                      exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))])), {}


@F("bare_in_scope", "outer with DL PDU Session Container (RQI set) -> inner G-PDU -> IPv4")
def bare_outer_psc_dl(rng):
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), inner_ip4(rng)), rng, src=UPF4, dst=GNB4,
                      exts=[(0x85, ext_pdu_session(0, rng.randint(1, 63), rqi=1))])), {}


@F("bare_in_scope", "outer with sequence number (S) only -> inner G-PDU -> IPv4")
def bare_outer_seq(rng):
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), inner_ip4(rng)), rng, seq=rng.randint(0, 65535))), {}


@F("bare_in_scope", "outer with N-PDU number (PN) only -> inner G-PDU -> IPv4")
def bare_outer_pn(rng):
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), inner_ip4(rng)), rng, npdu=rng.randint(0, 255))), {}


@F("bare_in_scope", "outer with chained extension headers (PSC + Long PDCP number) -> inner G-PDU -> IPv4")
def bare_outer_chain(rng):
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), inner_ip4(rng)), rng, seq=rng.randint(0, 65535),
                      exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63))),
                            (0x82, ext_long_pdcp(rng.randint(0, 2**18 - 1)))])), {}


@F("bare_in_scope", "outer plain -> inner G-PDU with its own PDU Session Container -> IPv4")
def bare_inner_psc(rng):
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), inner_ip4(rng),
                                      exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))]), rng)), {}


@F("bare_in_scope", "outer PSC -> inner G-PDU with S and PN -> IPv4")
def bare_inner_seq_pn(rng):
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), inner_ip4(rng), seq=rng.randint(0, 65535),
                                      npdu=rng.randint(0, 255)), rng,
                      exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))])), {}


@F("bare_in_scope", "outer PSC -> inner G-PDU -> IPv6 (ICMPv6 or UDP)")
def bare_inner_ipv6(rng):
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), inner_ip6(rng)), rng,
                      exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))])), {}


@F("bare_in_scope", "IPv6 N3 transport with PSC -> inner G-PDU -> IPv4")
def bare_outer_ipv6(rng):
    return eth(outer6(teid(rng), gtpu(0xFF, teid(rng), inner_ip4(rng)), rng,
                      exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))])), {}


@F("bare_in_scope", "outer plain -> inner G-PDU -> IPv4 with large payload (1,200-1,400 octets)")
def bare_large(rng):
    ue, dn = rng.choice(UE4), rng.choice(DN4)
    data = bytes(rng.randint(0, 255) for _ in range(rng.randint(1200, 1400)))
    ip = ipv4(ue, dn, 17, udp(40000, 443, data, lambda sg: l4_pseudo4(ue, dn, 17, sg)))
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), ip), rng)), {}


@F("bare_in_scope", "outer plain -> inner G-PDU -> IPv4 carrying IP options")
def bare_inner_ip_options(rng):
    ue, dn = rng.choice(UE4), rng.choice(DN4)
    ip = ipv4(ue, dn, 1, icmp_echo(7, rng.randint(0, 99)), options=b"\x94\x04\x00\x00")
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), ip), rng)), {}


@F("bare_in_scope", "two levels: outer -> G-PDU -> G-PDU -> IPv4")
def bare_depth2(rng):
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), gtpu(0xFF, teid(rng), inner_ip4(rng))), rng)), {}


@F("bare_in_scope", "outer PSC + 5-30 octet Ethernet trailer beyond the outer GTP message")
def bare_eth_trailer(rng):
    frame = outer4(teid(rng), gtpu(0xFF, teid(rng), inner_ip4(rng)), rng,
                   exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))])
    return eth(frame, trailer=bytes(rng.randint(5, 30))), {}


@F("bare_in_scope", "outer plain -> inner G-PDU -> IPv4, then 5-40 junk octets inside the outer T-PDU")
def bare_inner_junk(rng):
    tpdu = gtpu(0xFF, teid(rng), inner_ip4(rng)) + bytes(rng.randint(0, 255) for _ in range(rng.randint(5, 40)))
    return eth(outer4(teid(rng), tpdu, rng)), {}


@F("bare_out_of_scope", "outer G-PDU -> inner G-PDU with empty T-PDU (zero Length)")
def bare_empty(rng):
    return eth(outer4(teid(rng), gtpu(0xFF, teid(rng), b""), rng)), {}


@F("bare_out_of_scope", "outer G-PDU -> nested Echo Request / Echo Response / End Marker")
def bare_signalling(rng):
    t = rng.choice([0x01, 0x02, 0xFE])
    body = ie_recovery() if t == 0x02 else b""
    return eth(outer4(teid(rng), gtpu(t, 0 if t in (1, 2) else teid(rng), body, seq=rng.randint(0, 65535)), rng)), {"nested_type": t}


@F("bare_out_of_scope", "outer G-PDU -> nested Error Indication with TEID Data I and peer address IEs")
def bare_error_ind(rng):
    body = ie_teid_data_i(teid(rng)) + ie_peer_addr(GNB4)
    return eth(outer4(teid(rng), gtpu(0x1A, 0, body, seq=rng.randint(0, 65535)), rng)), {}


@F("ip_wrapped", "outer PSC -> inner IPv4/UDP 2152 -> GTP-U -> IPv4")
def wrapped_2152(rng):
    ue = rng.choice(UE4)
    g = gtpu(0xFF, teid(rng), inner_ip4(rng))
    ip = ipv4(ue, UPF4, 17, udp(2152, 2152, g, lambda sg: l4_pseudo4(ue, UPF4, 17, sg)))
    return eth(outer4(teid(rng), ip, rng, exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))])), {}


@F("ip_wrapped", "outer PSC -> inner IPv4/UDP to a non-standard port -> GTP-U -> IPv4")
def wrapped_other_port(rng):
    ue = rng.choice(UE4)
    g = gtpu(0xFF, teid(rng), inner_ip4(rng))
    port = rng.choice([2153, 4789, 32152])
    ip = ipv4(ue, UPF4, 17, udp(40000, port, g, lambda sg: l4_pseudo4(ue, UPF4, 17, sg)))
    return eth(outer4(teid(rng), ip, rng, exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))])), {"port": port}


@F("negative", "ordinary IPv4 G-PDU with UL PDU Session Container")
def neg_ip4(rng):
    return eth(outer4(teid(rng), inner_ip4(rng), rng, exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))])), {}


@F("negative", "ordinary IPv6 G-PDU with S, PN and PDU Session Container")
def neg_ip6(rng):
    return eth(outer4(teid(rng), inner_ip6(rng), rng, seq=rng.randint(0, 65535), npdu=rng.randint(0, 255),
                      exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))])), {}


@F("negative", "Unstructured T-PDU: random octets")
def neg_unstructured_random(rng):
    return eth(outer4(teid(rng), bytes(rng.randint(0, 255) for _ in range(rng.randint(8, 300))), rng)), {}


@F("negative", "Unstructured T-PDU that begins like a GTP-U header (0x30-0x3F, valid type) without consistent length")
def neg_unstructured_gtp_prefix(rng):
    body = bytes([0x30 | rng.randint(0, 15), rng.choice([1, 2, 26, 31, 253, 254, 255])]) + \
        bytes(rng.randint(0, 255) for _ in range(rng.randint(14, 200)))
    return eth(outer4(teid(rng), body, rng)), {}


@F("negative", "Unstructured T-PDU with a self-consistent GTP-U-like header whose body is not IP")
def neg_unstructured_consistent(rng):
    payload = bytes([rng.choice([0x00, 0x11, 0x7F, 0x80, 0xA5, 0xFF])]) + bytes(rng.randint(0, 255) for _ in range(rng.randint(20, 120)))
    fake = struct.pack("!BBHI", 0x30, 0xFF, len(payload), teid(rng)) + payload
    return eth(outer4(teid(rng), fake, rng)), {}


@F("negative", "Ethernet PDU session: Ethernet frame T-PDU whose destination MAC starts 0x30-0x3F")
def neg_ethernet_pdu(rng):
    dst = bytes([0x30 | rng.choice([0, 2, 4, 6, 8, 10, 12, 14]), rng.choice([1, 2, 26, 255])]) + bytes(rng.randint(0, 255) for _ in range(4))
    frame = dst + b"\x02\x00\x00\x00\x00\x99" + b"\x08\x00" + inner_ip4(rng)
    return eth(outer4(teid(rng), frame, rng, exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))])), {}


@F("negative", "IPv4 UDP datagram whose application payload begins with a GTP-U header (not at T-PDU start)")
def neg_gtp_in_app_payload(rng):
    ue, dn = rng.choice(UE4), rng.choice(DN4)
    g = gtpu(0xFF, teid(rng), inner_ip4(rng))
    ip = ipv4(ue, dn, 17, udp(rng.randint(1024, 65535), 443, g, lambda sg: l4_pseudo4(ue, dn, 17, sg)))
    return eth(outer4(teid(rng), ip, rng)), {}


@F("negative", "outer Echo Request / Echo Response / End Marker (no T-PDU)")
def neg_signalling(rng):
    t = rng.choice([0x01, 0x02, 0xFE])
    body = ie_recovery() if t == 0x02 else b""
    return eth(outer4(0 if t in (1, 2) else teid(rng), body, rng, msg=t, seq=rng.randint(0, 65535))), {"type": t}


@F("negative", "G-PDU with extension header only (no T-PDU), as permitted for QoS monitoring")
def neg_psc_only(rng):
    return eth(outer4(teid(rng), b"", rng, exts=[(0x85, ext_pdu_session(1, rng.randint(1, 63)))])), {}


FAMILIES = [
    bare_plain, bare_outer_psc_ul, bare_outer_psc_dl, bare_outer_seq, bare_outer_pn, bare_outer_chain,
    bare_inner_psc, bare_inner_seq_pn, bare_inner_ipv6, bare_outer_ipv6, bare_large, bare_inner_ip_options,
    bare_depth2, bare_eth_trailer, bare_inner_junk,
    bare_empty, bare_signalling, bare_error_ind,
    wrapped_2152, wrapped_other_port,
    neg_ip4, neg_ip6, neg_unstructured_random, neg_unstructured_gtp_prefix, neg_unstructured_consistent,
    neg_ethernet_pdu, neg_gtp_in_app_payload, neg_signalling, neg_psc_only,
]


def write_pcap(path, frames):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, f in enumerate(frames):
            ts = 1_800_000_000 + i
            fh.write(struct.pack("<IIII", ts, 0, len(f), len(f)) + f)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--per-family", type=int, default=40)
    ap.add_argument("--seed", type=int, default=2911)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rng = random.Random(a.seed)
    frames, manifest = [], []
    for fam in FAMILIES:
        for k in range(a.per_family):
            f, detail = fam(rng)
            manifest.append({"i": len(frames), "family": fam.__name__, "label": fam.label,
                             "k": k, "sha256": hashlib.sha256(f).hexdigest(), **detail})
            frames.append(f)
    write_pcap(os.path.join(a.out, "spec_fixtures.pcap"), frames)
    meta = {"seed": a.seed, "per_family": a.per_family, "frames": len(frames),
            "families": {fam.__name__: {"label": fam.label, "description": fam.desc} for fam in FAMILIES}}
    with open(os.path.join(a.out, "spec_fixtures.manifest.json"), "w") as fh:
        json.dump({"meta": meta, "packets": manifest}, fh, indent=1)
    print(json.dumps({"frames": len(frames), "families": len(FAMILIES), "out": a.out}))


if __name__ == "__main__":
    main()
