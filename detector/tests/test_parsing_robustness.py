"""
Parsing-robustness tests: message-type gate, Length-bounded payload
recovery, IPv6 attribution and coverage, bounded R2 state, counted rule
errors, the controlled ablation and the structural inner-IP check. Fixtures
are built in memory and round-tripped through bytes; nothing is transmitted.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))                       # detector/
sys.path.insert(0, os.path.join(HERE, "..", "..", "attacker"))  # attacker/

import pytest
from scapy.all import Ether, IP, IPv6, UDP, TCP, ICMP, Raw
from scapy.contrib.gtp import GTP_U_Header

import rules
from rules import DetectorState, evaluate, _looks_like_gtp
from baselines import naive_evaluate
from metrics import Scoreboard
import generate_attacks as ga

UPF, SMF, GNB, ATT = "10.10.10.10", "10.10.10.11", "10.10.10.20", "10.10.10.66"


def _state(**kw):
    st = DetectorState(**kw)
    st.core_nf_ips = {UPF, SMF}
    st.known_gnb_ips = {GNB, "10.10.10.21"}
    return st


def _outer(teid, src=GNB, dst=UPF):
    return IP(src=src, dst=dst) / UDP(sport=2152, dport=2152) / GTP_U_Header(gtp_type=0xFF, teid=teid)


def _hits(pkt, st):
    return {f.rule for f in evaluate(pkt, st)}


def _gtp_bytes(msg_type, body):
    return bytes([0x30, msg_type]) + len(body).to_bytes(2, "big") + b"\x00\x00\x00\x01" + body


# --- Message-type allowlist (TS 29.281 Table 6.1-1) ----------------------
@pytest.mark.parametrize("msg_type,expected", [
    (0x1F, True),   # Supported Extension Headers Notification (TS 29.281 Table 6.1-1)
    (0xFD, True),   # Tunnel Status
    (0x1B, False),  # reserved value
    (0xFF, True), (0xFE, True), (0x1A, True), (0x01, True), (0x02, True),
])
def test_gate_uses_ts29281_message_types(msg_type, expected):
    assert _looks_like_gtp(_gtp_bytes(msg_type, b"\x00" * 24)) is expected


# --- Outer Length field bounds the T-PDU ------------------------------------
@pytest.mark.parametrize("trailer", [0, 4, 5, 18, 64])
def test_bytes_after_outer_message_do_not_hide_bare_nesting(trailer):
    base = _outer(0x11) / GTP_U_Header(gtp_type=0xFF, teid=0x11) / \
        IP(src="10.45.0.2", dst="10.45.0.1") / ICMP()
    frame = Ether(bytes(Ether() / base) + b"\x00" * trailer)
    assert "R1_GTP_IN_GTP" in _hits(frame, _state())


def test_junk_inside_outer_tpdu_after_nested_message_is_a_blind_spot():
    """Documented limitation, not fixed: bytes after the nested message but
    inside the outer T-PDU fail the nested length-consistency gate (more than
    four trailing octets), so R1 stays silent. Locked in so a change in either
    direction is noticed; listed in attacker/evasions.py."""
    nested = bytes(GTP_U_Header(gtp_type=0xFF, teid=0x12) / IP(src="10.45.0.2", dst="10.45.0.1") / ICMP())
    pkt = IP(bytes(_outer(0x12) / Raw(nested + b"\x00" * 8)))
    assert "R1_GTP_IN_GTP" not in _hits(pkt, _state())


# --- IPv6 attribution and coverage ----------------------------------------
def _v6_outer(inner, teid=0x20):
    return IPv6(bytes(IPv6(src="fd00::20", dst="fd00::10") / UDP(sport=2152, dport=2152) /
                      GTP_U_Header(gtp_type=0xFF, teid=teid) / inner))


def test_findings_over_ipv6_transport_name_the_tunnel_endpoints():
    st = _state()
    for inner, rule in (
        (IP(src="10.45.0.2", dst=SMF) / TCP(dport=80), "R4_INNER_TO_CORE"),
        (IP(src="10.45.0.2", dst=UPF) / UDP(dport=8805) / Raw(b"\x21" * 16), "R3_CP_SMUGGLING"),
        (GTP_U_Header(gtp_type=0xFF, teid=1) / IP(src="10.45.0.2", dst="10.45.0.1") / ICMP(), "R1_GTP_IN_GTP"),
    ):
        found = [f for f in evaluate(_v6_outer(inner), st) if f.rule == rule]
        assert found, rule
        assert (found[0].src, found[0].dst) == ("fd00::20", "fd00::10"), rule


def test_ipv4_transport_attribution_unchanged():
    f = [x for x in evaluate(IP(bytes(ga.mk_inner_to_core(UPF, 0x30, GNB, SMF))), _state())
         if x.rule == "R4_INNER_TO_CORE"][0]
    assert (f.src, f.dst) == (GNB, UPF)


def test_inner_ipv6_sctp_and_core_destination():
    st = DetectorState()
    st.core_nf_ips = {"fd00:0:0::11"}            # non-canonical text form on purpose
    sctp = IP(bytes(_outer(0x31) / IPv6(src="2001:db8::2", dst="2001:db8::99", nh=132) / Raw(b"\x00" * 16)))
    assert "R3_CP_SMUGGLING" in _hits(sctp, st)
    to_core = IP(bytes(_outer(0x32) / IPv6(src="2001:db8::2", dst="fd00::11") / UDP(dport=443) / Raw(b"x" * 8)))
    assert "R4_INNER_TO_CORE" in _hits(to_core, st)
    benign = IP(bytes(_outer(0x33) / IPv6(src="2001:db8::2", dst="2606:4700:4700::1111") / UDP(dport=443) / Raw(b"x" * 8)))
    assert _hits(benign, st) == set()


# --- Negative result: ICMP-quoted headers do not trigger R3 ---------------
@pytest.mark.parametrize("quoted_port", [8805, 2123, 2152])
def test_icmp_error_quoting_control_port_is_not_r3(quoted_port):
    pkt = IP(bytes(_outer(0x40) / IP(src="10.45.0.2", dst="198.51.100.7") / ICMP(type=3, code=3) /
                   IP(src="198.51.100.7", dst="10.45.0.2") / UDP(sport=40000, dport=quoted_port)))
    assert _hits(pkt, _state()) == set()


# --- R2 state lifecycle -----------------------------------------------------
def test_teid_state_is_bounded_and_counts_evictions():
    st = _state(max_teid_entries=2)
    for teid in (1, 2, 3, 4):
        evaluate(IP(bytes(ga.mk_benign(UPF, teid, GNB))), st)
    assert len(st.teid_owner) == 2 and st.teid_evictions == 2
    assert st.stats()["teid_entries"] == 2


def test_teid_idle_timeout_rebinds_silently():
    st = DetectorState(teid_idle_timeout=10.0)
    first = IP(bytes(ga.mk_benign(UPF, 0x50, GNB)))
    first.time = 1000.0
    spoof_early = IP(bytes(ga.mk_teid_spoof(UPF, 0x50, ATT)))
    spoof_early.time = 1005.0
    assert evaluate(first, st) == []
    assert "R2_TEID_SPOOF" in _hits(spoof_early, st)        # within timeout
    st2 = DetectorState(teid_idle_timeout=10.0)
    a = IP(bytes(ga.mk_benign(UPF, 0x52, GNB)))
    a.time = 1000.0
    b = IP(bytes(ga.mk_teid_spoof(UPF, 0x52, ATT)))
    b.time = 1011.0
    assert evaluate(a, st2) == []
    assert evaluate(b, st2) == [] and st2.teid_expired == 1  # expired, re-bound


# --- Silent rule failures are counted ---------------------------------------
def test_rule_exceptions_are_counted(monkeypatch):
    def broken(pkt, state):
        raise ValueError("boom")
    monkeypatch.setattr(rules, "ALL_RULES", [broken] + rules.ALL_RULES[1:])
    st = _state()
    evaluate(IP(bytes(ga.mk_benign(UPF, 0x60, GNB))), st)
    assert st.rule_errors == {"broken": 1}


# --- Controlled ablation (single changed variable) ---------------------------
def test_reparse_ablation_changes_only_bare_nested_recovery():
    builders = {
        "bare": lambda: ga.mk_gtp_in_gtp(UPF, 0x70, GNB),
        "pfcp": lambda: ga.mk_pfcp_smuggle(UPF, 0x71, GNB),
        "ngap": lambda: ga.mk_ngap_smuggle(UPF, 0x72, GNB),
        "core": lambda: ga.mk_inner_to_core(UPF, 0x73, GNB, SMF),
        "ipwrapped": lambda: ga.outer(UPF, 0x74, GNB) / IP(src="10.45.0.2", dst="10.45.0.1") /
        UDP(sport=2152, dport=2152) / GTP_U_Header(gtp_type=0xFF, teid=0x75) / IP(dst="8.8.8.8") / ICMP(),
        "benign": lambda: ga.mk_benign(UPF, 0x76, GNB),
    }
    for name, build in builders.items():
        full = _hits(IP(bytes(build())), _state())
        abl = _hits(IP(bytes(build())), _state(reparse=False))
        if name == "bare":
            assert "R1_GTP_IN_GTP" in full and abl == set()
        else:
            assert full == abl, name


def test_naive_and_ablation_differ_on_r1_acceptance():
    """The naive baseline accepts any decoded nested GTP layer; the engine and
    its ablation also require inner IP plausibility. An IP-wrapped nested
    header that carries no inner IP shows the bundled difference."""
    pkt = IP(bytes(ga.outer(UPF, 0x80, GNB) / IP(src="10.45.0.2", dst="10.45.0.1") /
                   UDP(sport=2152, dport=2152) / GTP_U_Header(gtp_type=0xFF, teid=0x81) / Raw(b"\x99" * 24)))
    assert "R1_GTP_IN_GTP" in {f.rule for f in naive_evaluate(pkt, _state())}
    assert "R1_GTP_IN_GTP" not in _hits(pkt, _state(reparse=False))


# --- Undefined rates ----------------------------------------------------------
def test_undefined_rates_are_none_not_zero():
    b = Scoreboard()
    b.score(predicted_malicious=False, truth_malicious=False)
    c = b.classification()
    assert c["precision"] is None and c["recall"] is None and c["f1"] is None
    assert c["false_positive_rate"] == 0.0


# --- Structural inner-IP check ---------------------------------------------
def _gpdu(tpdu, teid=0x90):
    return IP(bytes(_outer(teid) / Raw(tpdu)))


def test_random_payload_with_ipv4_nibble_and_sctp_byte_is_not_r3():
    """Random Unstructured bytes that start with 0x45 and carry 132 in the
    protocol octet look like IPv4 SCTP to a check that trusts the version
    nibble (first-order rate 1/16 x 1/256 per random payload)."""
    junk = bytes([0x45, 0, 0, 0x30, 0, 0, 0, 0, 64, 132, 0x12, 0x34]) + bytes(range(36))
    assert "R3_CP_SMUGGLING" not in _hits(_gpdu(junk), _state())
    assert "R3_CP_SMUGGLING" in _hits(_gpdu(junk), _state(strict_inner_ip=False))


def test_deliverable_inner_packets_still_match():
    sctp = bytes(IP(src="10.45.0.2", dst=UPF, proto=132) / Raw(b"\x00" * 16))
    assert "R3_CP_SMUGGLING" in _hits(_gpdu(sctp), _state())
    v6 = bytes(IPv6(src="2001:db8::2", dst="2001:db8::9", nh=132) / Raw(b"\x00" * 16))
    assert "R3_CP_SMUGGLING" in _hits(_gpdu(v6), _state())
    core = bytes(IP(src="10.45.0.2", dst=SMF) / TCP(dport=80))
    assert "R4_INNER_TO_CORE" in _hits(_gpdu(core), _state())


def test_inner_ipv4_with_bad_checksum_or_length_is_not_ip():
    good = bytearray(bytes(IP(src="10.45.0.2", dst=UPF, proto=132) / Raw(b"\x00" * 16)))
    bad_sum = bytearray(good); bad_sum[10] ^= 0xFF
    bad_len = bytearray(good); bad_len[3] = (bad_len[3] + 40) & 0xFF
    for b in (bad_sum, bad_len):
        assert "R3_CP_SMUGGLING" not in _hits(_gpdu(bytes(b)), _state())
    bad_v6 = bytearray(bytes(IPv6(src="2001:db8::2", dst="2001:db8::9", nh=132) / Raw(b"\x00" * 16)))
    bad_v6[5] = (bad_v6[5] + 64) & 0xFF
    assert "R3_CP_SMUGGLING" not in _hits(_gpdu(bytes(bad_v6)), _state())


def test_strict_r1_requires_deliverable_nested_payload():
    inner = bytes(IP(src="10.45.0.2", dst="10.45.0.1") / ICMP())
    nested = bytes(GTP_U_Header(gtp_type=0xFF, teid=0x91) / Raw(inner))
    assert "R1_GTP_IN_GTP" in _hits(_gpdu(nested), _state())
    broken = bytearray(inner); broken[10] ^= 0xFF          # bad inner IPv4 checksum
    nested_bad = bytes(GTP_U_Header(gtp_type=0xFF, teid=0x92) / Raw(bytes(broken)))
    assert "R1_GTP_IN_GTP" not in _hits(_gpdu(nested_bad), _state())
    assert "R1_GTP_IN_GTP" in _hits(_gpdu(nested_bad), _state(strict_inner_ip=False))
    ppp = b"\x00\x21" + inner                          # PPP-framed IP: accepted only in lenient mode
    nested_ppp = bytes([0x30, 0xFF]) + len(ppp).to_bytes(2, "big") + b"\x00\x00\x00\x93" + ppp
    assert "R1_GTP_IN_GTP" not in _hits(_gpdu(nested_ppp), _state())
    assert "R1_GTP_IN_GTP" in _hits(_gpdu(nested_ppp), _state(strict_inner_ip=False))


def test_strict_mode_does_not_search_a_guessed_ppp_layer_for_ip():
    """Scapy decodes a G-PDU payload starting 0x21/0x57 as PPP with a
    compressed protocol field and then as IPv4/IPv6. The residual R3 collisions
    of the structural check came from that path."""
    inner = bytes(IP(src="10.45.0.2", dst="198.51.100.1", proto=132) / Raw(b"\x00" * 16))
    for lead in (b"\x21", b"\x00\x21"):
        pkt = _gpdu(lead + inner)
        assert "R3_CP_SMUGGLING" not in _hits(pkt, _state())
        assert "R3_CP_SMUGGLING" in _hits(pkt, _state(strict_inner_ip=False))
