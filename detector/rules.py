"""
GTP-U tunnel-abuse detection rules.

Each rule is a pure function: it takes a parsed Scapy packet plus a shared
DetectorState and returns a list of Finding objects (possibly empty). Keeping
rules pure and stateless-where-possible makes them unit-testable against
synthetic packets without a live core, which is what lets us report detection
rate / FPR / latency without a live core.

Covered abuse classes:
  R1  GTP-in-GTP        - a GTP-U header nested inside the inner payload
  R2  TEID spoofing     - same TEID observed from a new source IP
  R3  CP smuggling      - control-plane protocol (PFCP/NGAP/GTP-C/SCTP)
                          encapsulated inside a GTP-U user-plane tunnel
  R4  Inner-to-core     - inner IP destination targets a core NF address
                          (UPF/SMF/AMF) instead of the external data network
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Optional
import ipaddress
import time

from scapy.all import IP, IPv6, UDP, TCP, ICMP, Packet, Raw
from scapy.contrib.gtp import GTP_U_Header, GTPHeader

# GTP-U message types (3GPP TS 29.281 V18.2.0, Table 6.1-1): Echo Request (1),
# Echo Response (2), Error Indication (26), Supported Extension Headers
# Notification (31), Tunnel Status (253), End Marker (254), G-PDU (255).
_GTP_MSG_TYPES = {0x01, 0x02, 0x1a, 0x1f, 0xfd, 0xfe, 0xff}

# IPv6 extension headers that can precede the upper-layer protocol.
_IPV6_EXT_NH = {0, 43, 44, 50, 51, 60, 135, 139, 140}

# Scapy classes that are GTP-U extension headers rather than payload. They do
# not share a base class, so they are matched by name.
_GTP_EXT_LAYERS = {
    "GTPPDUSessionContainer", "GTP_ExtensionHeader",
    "GTP_UDPPort_ExtensionHeader", "GTP_PDCP_PDU_ExtensionHeader",
}


def _gtpu_payload(raw: bytes) -> bytes:
    """Bytes carried by a GTP-U header, after its extension-header chain.

    The header is 8 bytes, plus a 4-byte optional field when any of the E, S
    or PN flags is set. With E set, the last of those bytes is the type of the
    first extension header; each extension header starts with its length in
    4-byte units and ends with the type of the next one, 0 meaning none
    (TS 29.281, 5.2). Real N3 traffic carries a PDU Session Container this way
    on every G-PDU, so the payload cannot be found by skipping a fixed 8 or 12
    bytes. A chain that runs past the buffer yields no payload.

    The message ends where the header's Length field says it does (Length
    counts every octet after the mandatory eight, TS 29.281 5.1), so bytes
    after it -- an Ethernet trailer, capture padding, or anything an encoder
    appends -- are not part of the T-PDU; counting them would make the
    nested header's own length check fail and hide it from R1.
    A declared length beyond the captured bytes is bounded by the capture.
    """
    if len(raw) < 8:
        return b""
    flags = raw[0]
    end = min(len(raw), 8 + ((raw[2] << 8) | raw[3]))
    if not flags & 0x07:
        return raw[8:end]
    if end < 12:
        return b""
    off, nxt = 12, raw[11]
    while flags & 0x04 and nxt != 0:
        if off >= end or raw[off] == 0 or off + raw[off] * 4 > end:
            return b""
        length = raw[off] * 4
        nxt = raw[off + length - 1]
        off += length
    return raw[off:end]


def _looks_like_gtp(buf: bytes) -> bool:
    """Heuristic: do these raw bytes start with a *credible* GTPv1 header?

    First byte: version(3b)=001, PT(1b)=1  -> top nibble is 0x3.
    Second byte is the message type. This lets the detector see nested
    tunnels that Scapy's default GTP-U payload binding leaves undecoded (as Raw
    or PPP), because that binding only expects IPv4/IPv6 inside a G-PDU.

    Beyond the version/PT/type gate we also validate the 16-bit length field
    (bytes 2-3): for a real GTP header the total datagram is
    ``8 + length`` bytes. Random Unstructured-PDU-session bytes that merely
    happen to start 0x3X with a plausible message-type byte almost never
    satisfy this, which is what removes the false-positive class that the
    naive version of this heuristic produced on benign non-IP payloads.
    """
    if len(buf) < 8:
        return False
    if (buf[0] >> 5) != 0b001:          # not GTP version 1
        return False
    if not (buf[0] & 0x10):             # PT bit must be set for GTP (not GTP')
        return False
    if buf[1] not in _GTP_MSG_TYPES:
        return False
    declared = (buf[2] << 8) | buf[3]   # payload length after the mandatory 8B
    # The declared length must be consistent with the bytes actually present.
    # Allow trailing padding (<=4B) but reject headers that claim a length the
    # buffer cannot back, and reject a zero-length G-PDU (carries no inner pkt).
    total = 8 + declared
    if total > len(buf) or total < len(buf) - 4:
        return False
    if buf[1] in (0xff, 0xfe) and declared < 20:   # G-PDU must carry >=1 IP hdr
        return False
    return True


def _ip_checksum_ok(hdr: bytes) -> bool:
    s = 0
    for i in range(0, len(hdr) - 1, 2):
        s += (hdr[i] << 8) | hdr[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s == 0xFFFF


def _ip_consistent(buf: bytes) -> bool:
    """Is `buf` one structurally deliverable IP datagram?

    IPv4: header length of at least 20 octets, total length within the
    buffer (at most four trailing octets, as for the GTP gate) and a valid
    header checksum. IPv6: payload length consistent with the buffer. A
    receiving IP stack discards a datagram that fails these checks, so they
    remove random-content collisions without losing a deliverable inner
    packet; the version nibble alone is not enough.
    """
    if not buf:
        return False
    v = buf[0] >> 4
    if v == 4:
        ihl = (buf[0] & 0x0F) * 4
        if len(buf) < 20 or ihl < 20 or len(buf) < ihl:
            return False
        tot = (buf[2] << 8) | buf[3]
        if tot < ihl or tot > len(buf) or len(buf) - tot > 4:
            return False
        return _ip_checksum_ok(buf[:ihl])
    if v == 6:
        if len(buf) < 40:
            return False
        end = 40 + ((buf[4] << 8) | buf[5])
        return end <= len(buf) and len(buf) - end <= 4
    return False


def _carries_inner_ip(gtp, strict: bool = False) -> bool:
    """Inner IP plausibility check for a (re-parsed) nested GTP header.

    Accepts a decoded IPv4/IPv6 layer below the nested header, or bytes that
    begin with an IPv4 (nibble 4) or IPv6 (nibble 6) version field. This is a
    plausibility signal for an IP-bearing nested tunnel, not a validation of
    the inner packet and not evidence that it is routable or would be
    forwarded. Pure noise that passed the byte-level gate above usually fails
    it, which is what guards benign Unstructured payloads against R1.

    strict=True (the default) instead requires the nested header's
    own T-PDU to be one structurally deliverable IP datagram (_ip_consistent).
    """
    try:
        if strict:
            return _ip_consistent(_gtpu_payload(bytes(gtp)))
        if gtp.haslayer(IP) or gtp.haslayer(IPv6):
            return True
        payload = bytes(gtp.payload) if gtp.payload else b""
        return len(payload) >= 1 and (payload[0] >> 4) in (4, 6)
    except Exception:
        return False


PFCP_PORT = 8805      # N4  (SMF <-> UPF)
GTPC_PORT = 2123      # GTP-C control plane
GTPU_PORT = 2152      # GTP-U user plane (the outer tunnel itself)
SCTP_PROTO = 132      # NGAP/S1AP ride over SCTP


@dataclass
class Finding:
    rule: str          # e.g. "R1_GTP_IN_GTP"
    severity: str      # "critical" | "high" | "medium"
    src: str
    dst: str
    teid: Optional[int]
    detail: str
    ts: float = field(default_factory=time.time)

    def as_dict(self) -> dict:
        return {
            "type": "finding",
            "rule": self.rule, "severity": self.severity, "src": self.src,
            "dst": self.dst, "teid": self.teid, "detail": self.detail,
            "ts": round(self.ts, 6),
        }


def _norm_ip(ip: str) -> str:
    try:
        return ipaddress.ip_address(ip).compressed
    except ValueError:
        return ip


@dataclass
class DetectorState:
    """Cross-packet memory, bounded so it survives long captures."""
    # (receiving IP, teid) -> source IP first observed for that tunnel. This is
    # the monitor's observed association, not the negotiated TEID binding.
    # Kept in least-recently-used order and capped at max_teid_entries.
    teid_owner: "OrderedDict" = field(default_factory=OrderedDict)
    # set of IPs belonging to core network functions (UPF/SMF/AMF/...)
    core_nf_ips: set = field(default_factory=set)
    # UE address pool prefix (traffic to here is legitimate user data)
    ue_pool_prefix: str = "10.45."
    # Known legitimate gNB source IPs. When populated, a known gNB always takes
    # TEID ownership silently (a legitimate Xn/N2 handover, or the gNB
    # reclaiming a tunnel a rogue was seen on first), and R2 only flags a TEID
    # re-sourced from an IP OUTSIDE this pool -- i.e. an actual rogue endpoint.
    # Leave empty to keep the stricter "flag any owner change" mode.
    known_gnb_ips: set = field(default_factory=set)
    # Upper bound on R2 associations; the least recently used is evicted.
    max_teid_entries: int = 1_000_000
    # Optional idle expiry (seconds of packet time) after which an association
    # is forgotten and the next source re-binds silently. None = never expire.
    teid_idle_timeout: Optional[float] = None
    # False disables the byte-level payload recovery (controlled ablation that
    # keeps every other decision of the engine unchanged).
    reparse: bool = True
    # True requires an inner IP packet to be structurally deliverable before
    # R1, R3 or R4 treat it as IP (see _ip_consistent). False trusts the IP
    # version nibble alone (lenient mode, kept for comparison).
    strict_inner_ip: bool = True
    # Exceptions raised inside a rule, counted by rule name.
    rule_errors: dict = field(default_factory=dict)
    teid_evictions: int = 0
    teid_expired: int = 0
    teid_last_seen: dict = field(default_factory=dict)

    def is_core_ip(self, ip: str) -> bool:
        if ip in self.core_nf_ips:
            return True
        # IPv6 textual forms vary; compare canonical forms.
        if ":" in ip:
            return _norm_ip(ip) in {_norm_ip(x) for x in self.core_nf_ips}
        return False

    def is_known_gnb(self, ip: str) -> bool:
        return ip in self.known_gnb_ips

    def teid_bind(self, key, src: str, now: Optional[float]) -> None:
        self.teid_owner[key] = src
        self.teid_owner.move_to_end(key)
        if now is not None:
            self.teid_last_seen[key] = now
        while len(self.teid_owner) > self.max_teid_entries:
            old, _ = self.teid_owner.popitem(last=False)
            self.teid_last_seen.pop(old, None)
            self.teid_evictions += 1

    def teid_lookup(self, key, now: Optional[float]):
        owner = self.teid_owner.get(key)
        if owner is None:
            return None
        if self.teid_idle_timeout is not None and now is not None:
            last = self.teid_last_seen.get(key)
            if last is not None and now - last > self.teid_idle_timeout:
                del self.teid_owner[key]
                self.teid_last_seen.pop(key, None)
                self.teid_expired += 1
                return None
        self.teid_owner.move_to_end(key)
        if now is not None:
            self.teid_last_seen[key] = now
        return owner

    def stats(self) -> dict:
        return {"teid_entries": len(self.teid_owner), "teid_evictions": self.teid_evictions,
                "teid_expired": self.teid_expired, "rule_errors": dict(self.rule_errors)}


def _inner_of_gtpu(pkt: Packet, reparse: bool = True, strict: bool = False) -> Optional[Packet]:
    """Return the payload carried *inside* the outer GTP-U header, or None.

    Keeps a payload the dissector already decoded as IPv4, IPv6 or a GTP
    header. Anything else (Raw, PPP or another guessed class, or an extension
    header Scapy did not decode) is recovered from the header's own bytes and
    re-dissected, so the rules see tunnel-in-tunnel abuse that default
    dissection hides, with or without GTP-U extension headers.

    reparse=False stops after the decoded layers (controlled ablation).
    strict=True treats the T-PDU as IP only if it is one structurally
    deliverable datagram; otherwise it is returned as Raw.
    """
    if not pkt.haslayer(GTP_U_Header):
        return None
    gtp = pkt[GTP_U_Header]
    inner = gtp.payload
    # Step over the extension headers Scapy decoded (a PDU Session Container
    # on real N3 traffic) to the layer they carry.
    while inner and type(inner).__name__ in _GTP_EXT_LAYERS:
        inner = inner.payload
    if inner and isinstance(inner, (GTP_U_Header, GTPHeader)):
        return inner
    if inner and isinstance(inner, (IP, IPv6)):
        if not strict:
            return inner
        buf = _gtpu_payload(bytes(gtp))
        return inner if _ip_consistent(buf) else Raw(buf)
    if not reparse:
        if strict and inner:
            return Raw(bytes(inner))   # strict: a guessed non-IP layer (e.g. PPP) is opaque
        return inner if inner else None
    # Otherwise recover the exact payload bytes from the header itself, so an
    # extension header Scapy did not decode, or a payload it mis-guessed,
    # cannot hide what follows.
    buf = _gtpu_payload(bytes(gtp))
    if not buf:
        return None
    if buf[0] >> 4 in (4, 6) and (not strict or _ip_consistent(buf)):
        return IP(buf) if buf[0] >> 4 == 4 else IPv6(buf)
    if _looks_like_gtp(buf):
        try:
            return GTP_U_Header(buf)
        except Exception:
            pass
    if strict:
        # Scapy guesses PPP for other G-PDU payloads, and its PPP decoder (with
        # protocol-field compression) turns a leading 0x21 or 0x57 into an
        # unvalidated IPv4/IPv6 layer. Strict mode treats such T-PDUs as opaque,
        # which removes a random-payload path to R3.
        return Raw(buf)
    return inner if inner else Raw(buf)


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #
def outer_net(pkt: Packet):
    """The IPv4 or IPv6 header that carries the outer GTP-U datagram, or None.

    pkt[IP] would return the first IPv4 layer anywhere in the packet, which
    over IPv6 N3 transport is the subscriber's inner packet, not the tunnel's.
    """
    udp = pkt[GTP_U_Header].underlayer
    net = udp.underlayer if udp is not None else None
    return net if isinstance(net, (IP, IPv6)) else None


def _outer_addrs(pkt: Packet) -> tuple:
    """Tunnel endpoint addresses for a finding (outer header, IPv4 or IPv6).

    pkt[IP] would report the subscriber's inner IPv4 addresses over IPv6
    transport. With IPv4 transport the outer header is the first IPv4 layer.
    """
    net = outer_net(pkt)
    if net is not None:
        return net.src, net.dst
    if pkt.haslayer(IP):
        return pkt[IP].src, pkt[IP].dst
    return "?", "?"


def _ipv6_upper_nh(ip6) -> Optional[int]:
    """Upper-layer protocol number after any IPv6 extension headers."""
    layer, nh, hops = ip6, int(ip6.nh), 0
    while nh in _IPV6_EXT_NH and hops < 8:
        layer = layer.payload
        if not layer or not hasattr(layer, "nh"):
            return nh
        nh, hops = int(layer.nh), hops + 1
    return nh


def rule_gtp_in_gtp(pkt: Packet, state: DetectorState) -> list[Finding]:
    """R1: a GTP header appears nested inside the GTP-U payload."""
    inner = _inner_of_gtpu(pkt, state.reparse, state.strict_inner_ip)
    if inner is None:
        return []
    # Look for any GTP header (U or generic) nested below the outer one, and
    # apply the inner IP plausibility check to what the nested header carries.
    # The second condition rejects benign Unstructured-PDU bytes that merely
    # collide with the GTP byte pattern (see _looks_like_gtp / _carries_inner_ip).
    nested = None
    if inner.haslayer(GTP_U_Header):
        nested = inner[GTP_U_Header]
    elif inner.haslayer(GTPHeader):
        nested = inner[GTPHeader]
    if nested is not None and _carries_inner_ip(nested, state.strict_inner_ip):
        outer = pkt[GTP_U_Header]
        src, dst = _outer_addrs(pkt)
        return [Finding(
            rule="R1_GTP_IN_GTP", severity="critical", src=src, dst=dst,
            teid=int(outer.teid),
            detail="GTP header nested inside GTP-U payload (tunnel-in-tunnel).",
        )]
    return []


def rule_teid_spoof(pkt: Packet, state: DetectorState) -> list[Finding]:
    """R2: a TEID previously seen from IP A now arrives from IP B."""
    if not pkt.haslayer(GTP_U_Header):
        return []
    net = outer_net(pkt)
    if net is None:
        return []
    teid = int(pkt[GTP_U_Header].teid)
    src, dst = net.src, net.dst
    now = float(pkt.time) if state.teid_idle_timeout is not None else None
    # A TEID is unique only within the endpoint that receives it (TS 29.281),
    # so ownership is keyed on (receiving address, TEID). Keying on the TEID
    # alone conflated a UPF's uplink tunnel with a gNB's downlink tunnel that
    # happened to carry the same number.
    key = (dst, teid)
    owner = state.teid_lookup(key, now)
    if owner is None:
        state.teid_bind(key, src, now)
        return []
    if owner != src:
        # With the allowlist configured, a known gNB always takes ownership
        # and stays silent: that covers a legitimate Xn/N2 handover, and the
        # legitimate gNB reclaiming a tunnel a rogue happened to be seen on
        # first (for example after a detector restart).
        if state.known_gnb_ips and state.is_known_gnb(src):
            state.teid_bind(key, src, now)
            return []
        # Anything else is a conflict. Ownership is NOT transferred (first
        # source wins), so a rogue cannot take the TEID over. Transferring it
        # made the legitimate owner's next packet look like the spoof and hid a
        # repeated spoof from the same rogue; the live corpus, where spoofs and
        # legitimate packets interleave on one TEID, exposed both.
        return [Finding(
            rule="R2_TEID_SPOOF", severity="high",
            src=src, dst=dst, teid=teid,
            detail=f"TEID {hex(teid)} first bound to {owner}, now sourced from {src}.",
        )]
    return []


def rule_cp_smuggling(pkt: Packet, state: DetectorState) -> list[Finding]:
    """R3: control-plane transport indicator inside GTP-U user data.

    Matches the SCTP protocol number or a control-plane UDP destination port.
    It does not parse PFCP, NGAP or GTP-C messages, so a finding is a
    transport indicator, not proof of a control-plane message.
    """
    inner = _inner_of_gtpu(pkt, state.reparse, state.strict_inner_ip)
    if inner is None:
        return []
    proto = None
    # SCTP inside GTP-U (the NGAP/S1AP transport), IPv4 or IPv6 inner packet.
    if inner.haslayer(IP) and int(inner[IP].proto) == SCTP_PROTO:
        proto = "SCTP/NGAP"
    elif inner.haslayer(IPv6) and _ipv6_upper_nh(inner[IPv6]) == SCTP_PROTO:
        proto = "SCTP/NGAP"
    elif inner.haslayer(UDP):
        dport = int(inner[UDP].dport)
        if dport == PFCP_PORT:
            proto = "PFCP (N4)"
        elif dport == GTPC_PORT:
            proto = "GTP-C"
        elif dport == GTPU_PORT:
            proto = "GTP-U"  # also caught by R1, kept for defence-in-depth
    if proto:
        outer = pkt[GTP_U_Header]
        src, dst = _outer_addrs(pkt)
        return [Finding(
            rule="R3_CP_SMUGGLING", severity="critical", src=src, dst=dst,
            teid=int(outer.teid),
            detail=f"Control-plane payload ({proto}) encapsulated in GTP-U tunnel.",
        )]
    return []


def rule_inner_to_core(pkt: Packet, state: DetectorState) -> list[Finding]:
    """R4: inner IP destination is a configured core address.

    The destination address is a monitor indicator; delivery depends on
    routing and policy. IPv4 and IPv6 inner destinations are checked.
    """
    inner = _inner_of_gtpu(pkt, state.reparse, state.strict_inner_ip)
    if inner is None:
        return []
    if inner.haslayer(IP):
        inner_dst = inner[IP].dst
    elif inner.haslayer(IPv6):
        inner_dst = inner[IPv6].dst
    else:
        return []
    if state.is_core_ip(inner_dst):
        outer = pkt[GTP_U_Header]
        src, dst = _outer_addrs(pkt)
        return [Finding(
            rule="R4_INNER_TO_CORE", severity="high", src=src, dst=dst,
            teid=int(outer.teid),
            detail=f"Inner packet targets core NF {inner_dst} instead of data network.",
        )]
    return []


ALL_RULES = [
    rule_gtp_in_gtp,
    rule_teid_spoof,
    rule_cp_smuggling,
    rule_inner_to_core,
]


def evaluate(pkt: Packet, state: DetectorState) -> list[Finding]:
    """Run every rule over one packet; return the union of findings."""
    findings: list[Finding] = []
    for rule in ALL_RULES:
        try:
            findings.extend(rule(pkt, state))
        except Exception:
            # A malformed packet must never crash the detector, but the error
            # is counted so a silent rule failure is visible in reports.
            name = rule.__name__
            state.rule_errors[name] = state.rule_errors.get(name, 0) + 1
            continue
    return findings
