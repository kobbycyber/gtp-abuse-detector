#!/usr/bin/env python3
"""Build the manuscript (DOCX) from the result files in results/.

Every number in the text and tables is read from results/ so that the paper
and the released data cannot disagree. Run paper/build_figures.py first;
convert the DOCX to PDF with LibreOffice (see paper/README.md).

    python3 paper/build_paper.py
"""
import csv
import json
import math
import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
FIG = ROOT / "paper" / "figures"
OUT = ROOT / "paper" / "manuscript.docx"
REPO_URL = "https://github.com/kobbycyber/gtp-abuse-detector"
MISSING = []


def J(rel):
    p = RES / rel
    if not p.exists():
        MISSING.append(rel)
        return None
    return json.loads(p.read_text())


# --------------------------------------------------------------------------- #
# Formatting helpers
# --------------------------------------------------------------------------- #
def n(x):
    return f"{x:,}"


def wilson(k, total, z=1.959964):
    if total == 0:
        return (0.0, 1.0)
    p = k / total
    den = 1 + z * z / total
    c = (p + z * z / (2 * total)) / den
    h = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / den
    return (max(0.0, c - h), min(1.0, c + h))


def ci(lo, hi, nd=4):
    f = lambda v: "0" if v < 10 ** -(nd + 2) else ("1.0" if v >= 1 - 10 ** -(nd + 2) else f"{v:.{nd}f}")
    return f"{f(lo)}–{f(hi)}"


SUP = str.maketrans("-0123456789", "⁻⁰¹²³⁴⁵⁶⁷⁸⁹")


def sci(x, nd=1):
    if x == 0:
        return "0"
    e = int(math.floor(math.log10(abs(x))))
    m = x / 10 ** e
    if round(m, nd) >= 10:
        m, e = m / 10, e + 1
    return f"{m:.{nd}f} × 10{str(e).translate(SUP)}"


def pct(x, nd=1):
    return f"{100 * x:.{nd}f}%"


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #
bench = J("offline/benchmark.json")
hp, he = J("offline/heldout_plain.json"), J("offline/heldout_ext.json")
ap, ae = J("offline/heldout_plain_arms.json")["arms"], J("offline/heldout_ext_arms.json")["arms"]
fxs = J("offline/fixtures/score_s270.json")
fx244 = J("offline/fixtures/score_s244.json")
fx = {a: v["by_label"] for a, v in fxs["summary"].items()}
fam = fxs["summary"]["engine"]["by_family"]
fxman = J("offline/fixtures/spec_fixtures.manifest.json")["meta"]
gc, gcl = J("offline/gate_collision.json"), J("offline/gate_collision_lenient.json")
xv = [l.split("\t") for l in (RES / "offline/xversion.tsv").read_text().splitlines() if l.strip()]
tests270 = (RES / "offline/tests/tests_scapy270.txt").read_text().strip().splitlines()[-1]
tests244 = (RES / "offline/tests/tests_scapy244.txt").read_text().strip().splitlines()[-1]
comp = J("comparators/summary.json")
ruleset_sha = (RES / "comparators/et_open_suricata.rules.sha256").read_text().split()[0]
alert_rules = int((RES / "comparators/et_open_enabled_alert_rules.txt").read_text().strip())
SCEN = ["benign", "encapsulation", "malformed", "bruteforce_gpdu", "bruteforce_multi", "intraupf", "ddos"]
ext = {s: J(f"external/5gcgad_{s}.json") for s in SCEN}
ext = {s: v for s, v in ext.items() if v is not None}
encdiag = J("external/5gcgad_encapsulation_r1_length_check.json")
deposit = J("external/5gcgad_deposit_verification.json")
RUNS = ["P1", "S1", "S2", "S3", "S4"]
live = {r: J(f"live/{r}/summary.json") for r in RUNS}
lat1, lat2 = J("timing/latency_run1.json"), J("timing/latency_run2.json")
sus = list(csv.DictReader(open(RES / "timing/sustained/results.tsv"), delimiter="\t"))

# ---- derived numbers ------------------------------------------------------------
cls = bench["classification"]
dev_att, dev_ben = cls["tp"] + cls["fn"], cls["tn"] + cls["fp"]
nseeds_dev = len(bench["config"]["seeds"])
assert bench["stability_across_seeds"]["recall"]["min"] == 1.0 and bench["stability_across_seeds"]["false_positive_rate"]["max"] == 0.0
rh = bench["rule_hits"]
dev_findings = sum(rh.values())
naive_dev = bench["baseline_naive"]["classification"]
noallow = bench["r2_ablation"]["without_gnb_allowlist"]
ev_rows = bench["evasion_suite"]["rows"]
assert all(r["consistent"] for r in ev_rows)
H = {k: hp["robust"][k] for k in ("tp", "fp", "fn", "tn")}
assert H == {k: he["robust"][k] for k in ("tp", "fp", "fn", "tn")}
ho_att, ho_ben = H["tp"] + H["fn"], H["tn"] + H["fp"]
atrisk = hp["robust_at_risk_benign"]
assert atrisk == he["robust_at_risk_benign"]
bare_ho = ap["engine"]["recall_by_class"]["gtp_in_gtp"]
for arms in (ap, ae):
    assert arms["ablation"]["pooled_packet_level"]["tp"] == arms["naive"]["pooled_packet_level"]["tp"]
    assert arms["ablation"]["recall_by_class"]["gtp_in_gtp"]["hit"] == 0 == arms["naive"]["recall_by_class"]["gtp_in_gtp"]["hit"]
abl_tp = ap["ablation"]["pooled_packet_level"]["tp"]
nseeds_ho = len(hp["seeds"])
xv_same = all(r[2].split("=")[1] == r[3].split("=")[1] for r in xv)
xv_find = sorted({r[1].split("=")[1] for r in xv})
assert fx244["summary"]["engine"]["by_label"] == fx["engine"], "fixture results differ across Scapy versions"
in_scope = [f for f, v in fam.items() if v["label"] == "bare_in_scope"]
full_fams = [f for f in in_scope if fam[f]["any"] == fam[f]["n"]]
zero_fams = [f for f in in_scope if fam[f]["any"] == 0]
assert sorted(zero_fams) == ["bare_depth2", "bare_inner_junk"] and len(full_fams) + len(zero_fams) == len(in_scope)
n_fam = len(fam)
per_fam = fxman["per_family"]
lab_fams = lambda lab: [f for f, v in fam.items() if v["label"] == lab]
N_COL = gc["uniform"]["n"]
assert gc["uniform"]["any"] == 0 and gc["gtp_prefix"]["any"] == 0
col_up = max(gc["uniform"]["any_wilson95"][1], gc["gtp_prefix"]["any_wilson95"][1])
len_r3 = gcl["uniform"]["by_rule"].get("R3_CP_SMUGGLING", {"k": 0})["k"]
len_r1 = gcl["gtp_prefix"]["by_rule"].get("R1_GTP_IN_GTP", {"k": 0})["k"]
len_err = max(gcl["uniform"]["rule_errors"].values()) if gcl["uniform"]["rule_errors"] else 0
first_order = gcl.get("analytic_first_order", gc["analytic_first_order"])["uniform_R3_ipv4_sctp"]

S = ["S1", "S2", "S3", "S4"]
live_tp = sum(live[r]["live_detector"]["confusion_vs_labels"]["tp"] for r in S)
live_fn = sum(live[r]["live_detector"]["confusion_vs_labels"]["fn"] for r in S)
live_fp = sum(live[r]["live_detector"]["confusion_vs_labels"]["fp"] for r in S)
live_tn = sum(live[r]["live_detector"]["confusion_vs_labels"]["tn"] for r in S)
live_bg = sum(live[r]["live_detector"]["background_packets"] for r in S)
live_bg_flag = sum(live[r]["live_detector"]["background_flagged"] for r in S)
live_agree = sum(live[r]["live_detector"]["per_packet_agreement_with_offline"]["agree"] for r in S)
live_of = sum(live[r]["live_detector"]["per_packet_agreement_with_offline"]["of"] for r in S)
live_sent = sum(live[r]["sent"]["packets"] for r in S)
live_drops = sum(live[r][k]["tcpdump"]["dropped_by_kernel"] for r in RUNS for k in ("n3_capture",))
live_drops += sum(live[r]["upf_observation"]["ogstun_tcpdump"]["dropped_by_kernel"] for r in RUNS)
uplink_leaks = sum(live[r]["isolation"]["host_uplink_frames_with_lab_addresses"] for r in RUNS)
assert live_fn == 0 and live_fp == 0 and live_bg_flag == 0 and uplink_leaks == 0 and live_drops == 0
assert all(live[r]["sent"]["sequence_equals_corpus"] and live[r]["n3_capture"]["corpus_sequence_equals_generated"] for r in RUNS)
upf = {}
for r in S:
    for v in live[r]["upf_observation"]["by_tpdu"].values():
        g = upf.setdefault(v["classes"], [0, 0])
        g[0] += v["generated"]
        g[1] += v["seen_on_ogstun"]
bare_gen, bare_seen = upf["gtp_in_gtp"]
assert bare_seen == 0 and all(v[0] == v[1] for k, v in upf.items() if k != "gtp_in_gtp")
by_cls_total = {}
for r in S:
    for c, v in live[r]["corpus"]["by_class"].items():
        by_cls_total[c] = by_cls_total.get(c, 0) + v
def upf_log(run):
    t = (RES / f"live/{run}/upf_log_delta.txt").read_text(errors="replace")
    return {"invalid_ip3": t.count("Invalid packet [IP version:3"), "error_indication": t.count("Send Error Indication")}


inv_ip3 = sum(upf_log(r)["invalid_ip3"] for r in S)
assert inv_ip3 > 0
p1 = live["P1"]
assert all(v["seen_on_ogstun"] == 0 for v in p1["upf_observation"]["by_tpdu"].values())
assert upf_log("P1")["error_indication"] > 0 and upf_log("P1")["invalid_ip3"] == 0
teid = live["S1"]["teid"]
s2_ag = live["S2"]["live_detector"]["per_packet_agreement_with_offline"]

lat = lat1
rates = [(int(r["rate"]), int(r["offered"]), int(r["processed"]), float(r["loss_frac"]), float(r["cpu_mean"]), int(r["vmhwm_kb"])) for r in sus]
lossfree = [r for r in rates if r[3] == 0]
lossy = [r for r in rates if r[3] > 0]
max_lossfree = max(r[0] for r in lossfree)
secs = rates[0][1] // rates[0][0]
sat_pps = [r[2] / secs for r in lossy]
peak_mib = max(r[5] for r in rates) / 1024
cpu_lossfree = [r for r in rates if r[0] == max_lossfree][0][4]

# ---- comparators ------------------------------------------------------------------
runs = comp["runs"]
bare_inputs = ["classes/bare_nested"] + [f"fixtures/{f}" for f in in_scope]
assert all(runs[k]["zeek_analyzer_failures"] == {"non-IP packet in GTPv1": 1} and not runs[k]["zeek_tunnel_types"] for k in bare_inputs)
assert all(runs[k]["suricata_alerts"] == 0 for k in runs)
assert all(runs[k]["tshark_4_2"].get("gtp_x1") == runs[k]["tshark_4_2"]["frames"] and runs[k]["tshark_new"].get("gtp_x1") == runs[k]["tshark_new"]["frames"] for k in bare_inputs)
nonip_negs = ["fixtures/neg_ethernet_pdu", "fixtures/neg_unstructured_random", "fixtures/neg_unstructured_gtp_prefix", "fixtures/neg_unstructured_consistent"]
assert all(runs[k]["zeek_analyzer_failures"] == {"non-IP packet in GTPv1": 1} for k in nonip_negs)
assert "GTP-in-GTP" in runs["classes/ip_wrapped_nested"]["zeek_analyzer_failures"] and "GTP-in-GTP" in runs["fixtures/wrapped_2152"]["zeek_analyzer_failures"]
assert runs["fixtures/wrapped_2152"]["tshark_4_2"].get("gtp_x2") == runs["fixtures/wrapped_2152"]["tshark_4_2"]["frames"]
rand_ip = sum(v for k, v in runs["fixtures/neg_unstructured_random"]["tshark_4_2"].items() if k.startswith("after_gtp=ip"))
sigs = re.search(r"(\d+) signatures processed", runs["classes/bare_nested"]["suricata_rules_line"]).group(1)
zeek_img = [l for l in comp["images"] if l.startswith("zeek/")][0].split("@sha256:")[1][:12]
suri_img = [l for l in comp["images"] if l.startswith("jasonish/")][0].split("@sha256:")[1][:12]

# ---- external ------------------------------------------------------------------------
def ext_flag(s, arm="engine"):
    return ext[s]["flagged"][arm]


scen_names = {"benign": "Benign", "encapsulation": "GTP encapsulation", "malformed": "Malformed GTP",
              "bruteforce_gpdu": "TEID brute force, G-PDU", "bruteforce_multi": "TEID brute force, several message types",
              "intraupf": "Intra-UPF denial of service", "ddos": "Distributed denial of service"}
n_scen = len(ext)
all_scen = n_scen == len(SCEN)
census_bare = sum(v.get("census_tpdu_form", {}).get("bare_gtp_gate", 0) for v in ext.values())
census_wrapped = {s: v.get("census_tpdu_form", {}).get("ip_wrapped_gtpu", 0) for s, v in ext.items()}
enc = ext.get("encapsulation")
psc_all = [{"benign": "benign", "encapsulation": "encapsulation", "intraupf": "intra-UPF"}[s] for s in ("benign", "encapsulation", "intraupf")
           if s in ext and ext[s].get("census_outer_extension_chains") == {"0x85": ext[s]["gtpu_packets"]}]
decode_errors = sum(v.get("decode_errors", 0) for v in ext.values())
rule_errs = sum(sum(st.get("rule_errors", {}).values()) for v in ext.values() for st in v["state"].values())

# --------------------------------------------------------------------------- #
# References (cited in order of first appearance)
# --------------------------------------------------------------------------- #
REFS = {
    "ts29281": "3GPP, General Packet Radio System (GPRS) Tunnelling Protocol User Plane (GTPv1-U), TS 29.281 V18.2.0 (Release 18), 3rd Generation Partnership Project, 2024.",
    "ts38415": "3GPP, NG-RAN; PDU session user plane protocol, TS 38.415 V18.1.0 (Release 18), 3rd Generation Partnership Project.",
    "ts33501": "3GPP, Security architecture and procedures for 5G System, TS 33.501 V18.6.0 (Release 18), 3rd Generation Partnership Project, 2024.",
    "ts23501": "3GPP, System architecture for the 5G System (5GS), TS 23.501 V18.7.0 (Release 18), 3rd Generation Partnership Project, 2024.",
    "gsma": "GSMA, FS.37 GTP-U Security, GSM Association, 2020.",
    "salim1": "S. I. Salim, Attacks on 5G infrastructure from users' devices, Trend Micro Research, 20 September 2023.",
    "salim2": "S. I. Salim, Attacks on 5G infrastructure from user devices: ASN.1 vulnerabilities in 5G cores, Trend Micro Research, 20 October 2023.",
    "salim3": "S. I. Salim, CTOne, Outside looking in: how a packet reflection vulnerability could allow attackers to infiltrate internal 5G networks, Trend Micro Research, 2023.",
    "shaik": "A. Shaik, R. Jaschek, J.-P. Seifert, Uncovering hidden paths in 5G: exploiting protocol tunneling and network boundary bridging, in: Proceedings of the 2025 ACM SIGSAC Conference on Computer and Communications Security (CCS), ACM, 2025, pp. 231–245. https://doi.org/10.1145/3719027.3765206.",
    "zhang": "Y. Zhang, T. Wan, Y. Yang, H. Duan, Y. Wang, J. Chen, Z. Wei, X. Li, Invade the walled garden: evaluating GTP security in cellular networks, in: 2025 IEEE Symposium on Security and Privacy (SP), IEEE, 2025, pp. 1159–1177. https://doi.org/10.1109/SP61157.2025.00028.",
    "park": "S. Park, D. Kim, Y. Park, H. Cho, D. Kim, S. Kwon, 5G security threat assessment in real networks, Sensors 21 (16) (2021) 5524. https://doi.org/10.3390/s21165524.",
    "juniper": "Juniper Networks, Monitoring GTP traffic: understanding GTP-U inspection, Junos OS documentation, 2025. https://www.juniper.net/documentation/us/en/software/junos/gtp-sctp/topics/topic-map/security-gprs-gtpu-traffic-monitoring.html.",
    "fortinet": "Fortinet, Encapsulated IP traffic filtering, FortiOS Carrier 7.4.1 documentation. https://docs.fortinet.com/document/fortigate/7.4.1/fortios-carrier/582044.",
    "paloalto": "Palo Alto Networks, Objects > Security Profiles > Mobile Network Protection, PAN-OS 11.1 web interface help. https://docs.paloaltonetworks.com/ngfw/help/11-1/objects/objects-security-profiles-mobile-network-protection.",
    "kang": "D. W. Kang, J. H. Oh, S. K. Kim, J. S. Cho, C. T. Im, System and method for preventing intrusion of abnormal GTP packet, US Patent 8,948,019 B2, 2015.",
    "scapy": "P. Biondi and the Scapy community, Scapy 2.4.4 and 2.7.0, GTP module (scapy/contrib/gtp.py). https://github.com/secdev/scapy.",
    "wireshark": "Wireshark Foundation, Wireshark 4.6.6, GTP and IP dissectors (epan/dissectors/packet-gtp.c, packet-ip.c). https://gitlab.com/wireshark/wireshark.",
    "zeek": "The Zeek Project, Zeek 8.2.2, GTPv1 packet analyzer (src/packet_analysis/protocol/gtpv1). https://github.com/zeek/zeek.",
    "suricata": "Open Information Security Foundation, Suricata 8.0.7. https://github.com/OISF/suricata/releases/tag/suricata-8.0.7.",
    "aiello": "S. T. Aiello, B. P. Rimal, F. T. Sheldon, Y. Wang, Investigating security vulnerabilities in 5G control and user planes: attack patterns and protection strategies, Journal of Cybersecurity and Privacy 6 (1) (2026) 37. https://doi.org/10.3390/jcp6010037.",
    "patil": "R. Patil, Z. Tian, M. Gurusamy, J. McCloud, 5G core network control plane: network security challenges and solution requirements, Computer Communications 229 (2025) 107982. https://doi.org/10.1016/j.comcom.2024.107982.",
    "harvanek": "M. Harvanek, J. Bolcek, J. Kufa, L. Polak, M. Simka, R. Marsalek, Survey on 5G physical layer security threats and countermeasures, Sensors 24 (17) (2024) 5523. https://doi.org/10.3390/s24175523.",
    "scalise": "P. Scalise, M. Boeding, M. Hempel, H. Sharif, J. Delloiacovo, J. Reed, A systematic survey on 5G and 6G security considerations, challenges, trends, and research areas, Future Internet 16 (3) (2024) 67. https://doi.org/10.3390/fi16030067.",
    "bannat": "F. Bannat Wala, M. Kiran, 5G network security practices: an overview and survey, arXiv:2401.14350, 2024. https://doi.org/10.48550/arXiv.2401.14350.",
    "salazar": "Z. Salazar, H. N. Nguyen, W. Mallouli, A. R. Cavalli, E. Montes de Oca, 5Greplay: a 5G network traffic fuzzer – application to attack injection, in: Proceedings of the 16th International Conference on Availability, Reliability and Security (ARES 2021), ACM, 2021, pp. 1–8. https://doi.org/10.1145/3465481.3470079.",
    "snort": "Cisco, GTP specific options, Snort 3 rule writing guide. https://docs.snort.org/rules/options/payload/gtp.",
    "abdul": "A. AbdulGhaffar, A. Matrawy, Mitigating nested GTP attacks: a closed-loop eBPF defense for 5G and beyond networks, arXiv:2611.29756, 2026.",
    "narasimha": "S. P. Narasimha, Line-rate GTP-U admission control at the edge of a cloud-native 5G core: an XDP-based design for Kubernetes-hosted user plane functions, arXiv:2610.02296, 2026.",
    "open5gs": "Open5GS contributors, Open5GS v2.8.0, open-source 5G core and EPC. https://github.com/open5gs/open5gs/releases/tag/v2.8.0.",
    "ueransim": "A. Güngör and contributors, UERANSIM v3.2.6, open-source 5G UE and RAN implementation. https://github.com/aligungr/UERANSIM/releases/tag/v3.2.6.",
    "barbosa": "M. Barbosa, M. Silva, E. Cavalcanti, K. Dias, Open-source 5G core platforms: a low-cost solution and performance evaluation, in: 2025 International Conference on Information Networking (ICOIN), IEEE, 2025, pp. 99–104. https://doi.org/10.1109/ICOIN63865.2025.10992769.",
    "pineda": "D. Pineda, R. Harrilal-Parchment, K. Akkaya, A. Ibrahim, A. Perez-Pons, Design and analysis of an open-source SDN-based 5G standalone testbed, in: IEEE INFOCOM 2023 – IEEE Conference on Computer Communications Workshops (INFOCOM WKSHPS), IEEE, 2023, pp. 1–6. https://doi.org/10.1109/INFOCOMWKSHPS57453.2023.10225862.",
    "rouili": "M. Rouili, N. Saha, M. Golkarifard, M. Zangooei, R. Boutaba, E. Onur, A. Saleh, Evaluating open-source 5G SA testbeds: unveiling performance disparities in RAN scenarios, in: NOMS 2024 – 2024 IEEE Network Operations and Management Symposium, IEEE, 2024, pp. 1–6. https://doi.org/10.1109/NOMS59830.2024.10575687.",
    "horstmann": "T. Horstmann, D. Brunke, T. Kremeyer, M. Wilmes, G. Schneider, J. Sturm, H. König, M. Rademacher, open5Gcube: a modular and usable framework for mobile network laboratories, in: 29th ITG-Symposium Mobile Communication – Technologies and Applications, 2025. arXiv:2505.14501.",
    "amponis2022": "G. Amponis, P. Radoglou-Grammatikis, T. Lagkas, W. Mallouli, A. Cavalli, D. Klonidis, E. Markakis, P. Sarigiannidis, Threatening the 5G core via PFCP DoS attacks: the case of blocking UAV communications, EURASIP Journal on Wireless Communications and Networking 2022 (1) (2022) 124. https://doi.org/10.1186/s13638-022-02204-5.",
    "amponis2023": "G. Amponis, P. Radoglou-Grammatikis, T. Lagkas, S. Ouzounidis, M. Zevgara, I. Moscholios, S. Goudos, P. Sarigiannidis, Generating full-stack 5G security datasets: IP-layer and core network persistent PDU session attacks, AEU – International Journal of Electronics and Communications 171 (2023) 154913. https://doi.org/10.1016/j.aeue.2023.154913.",
    "nidd": "Y. Siriwardhana, S. Samarakoon, P. Porambage, M. Liyanage, S.-Y. Chang, J. Kim, J. Kim, M. Ylianttila, Descriptor: 5G wireless network intrusion detection dataset (5G-NIDD), IEEE Data Descriptions 2 (2025) 358–369. https://doi.org/10.1109/IEEEDATA.2025.3592888.",
    "cgad": "S. P. Wengappuli Arachchige, 5G Core GTP-U Attack Dataset (5G-CGAD), Fairdata dataset, 2025, CC BY 4.0. https://doi.org/10.23729/fd-b9459ea4-88a7-35c2-992e-f178a294c12d.",
    "kim": "Y.-E. Kim, Y.-S. Kim, H. Kim, Effective feature selection methods to detect IoT DDoS attack in 5G core network, Sensors 22 (10) (2022) 3819. https://doi.org/10.3390/s22103819.",
    "lassoued": "N. Lassoued, I. Filali, R. Ejbali, Supervised machine learning-based intrusion detection for 5G networks: evaluation on the 5G-NIDD dataset, Computers 15 (6) (2026) 362. https://doi.org/10.3390/computers15060362.",
    "handley": "M. Handley, V. Paxson, C. Kreibich, Network intrusion detection: evasion, traffic normalization, and end-to-end protocol semantics, in: Proceedings of the 10th USENIX Security Symposium, USENIX Association, 2001.",
    "e212": "ITU-T, The international identification plan for public networks and subscriptions, Recommendation E.212 (06/2024), International Telecommunication Union, 2024.",
    "wilson": "E. B. Wilson, Probable inference, the law of succession, and statistical inference, Journal of the American Statistical Association 22 (158) (1927) 209–212. https://doi.org/10.1080/01621459.1927.10502953.",
}
ORDER = []
CITE = re.compile(r"\[@([A-Za-z0-9_@, ]+)\]")


def cite(text):
    def rep(m):
        keys = [k.strip().lstrip("@") for k in m.group(1).split(",")]
        nums = []
        for k in keys:
            if k not in REFS:
                raise KeyError(f"unknown reference {k}")
            if k not in ORDER:
                ORDER.append(k)
            nums.append(ORDER.index(k) + 1)
        nums = sorted(set(nums))
        out, i = [], 0
        while i < len(nums):
            j = i
            while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
                j += 1
            out.append(str(nums[i]) if j == i else (f"{nums[i]}, {nums[j]}" if j == i + 1 else f"{nums[i]}–{nums[j]}"))
            i = j + 1
        return "[" + ", ".join(out) + "]"
    return CITE.sub(rep, text)


# --------------------------------------------------------------------------- #
# Document helpers
# --------------------------------------------------------------------------- #
doc = Document()
sec = doc.sections[0]
sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
for side in ("left_margin", "right_margin"):
    setattr(sec, side, Cm(2.5))
sec.top_margin, sec.bottom_margin = Cm(2.5), Cm(2.5)
st = doc.styles["Normal"]
st.font.name = "Times New Roman"
st.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
st.font.size = Pt(11)
st.paragraph_format.space_after = Pt(6)
st.paragraph_format.line_spacing = 1.15
TEXT_W = Cm(16.0)

# line numbers for review, and page numbers
ln = OxmlElement("w:lnNumType")
ln.set(qn("w:countBy"), "1")
ln.set(qn("w:restart"), "continuous")
ln.set(qn("w:distance"), "283")
sec._sectPr.append(ln)
fp = sec.footer.paragraphs[0]
fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
for kind, text in (("begin", None), (None, "PAGE"), ("end", None)):
    r = fp.add_run()
    if kind:
        e = OxmlElement("w:fldChar")
        e.set(qn("w:fldCharType"), kind)
        r._r.append(e)
    else:
        e = OxmlElement("w:instrText")
        e.set(qn("xml:space"), "preserve")
        e.text = text
        r._r.append(e)
    r.font.size = Pt(9)

FIGNO, TABNO = [0], [0]
WORDS = [0]


def _runs(p, text, size=None, italic=False):
    # **bold** spans
    parts = re.split(r"(\*\*[^*]+\*\*)", text)
    for part in parts:
        if not part:
            continue
        if part.startswith("**"):
            r = p.add_run(part[2:-2])
            r.bold = True
        else:
            r = p.add_run(part)
            r.italic = italic
        if size:
            r.font.size = Pt(size)


def P(text, align=WD_ALIGN_PARAGRAPH.JUSTIFY, size=None, italic=False, after=None, keep=False, count=True):
    text = cite(text)
    if count:
        WORDS[0] += len(re.sub(r"\[[0-9, –]+\]", "", text).split())
    p = doc.add_paragraph()
    p.alignment = align
    _runs(p, text, size, italic)
    if after is not None:
        p.paragraph_format.space_after = Pt(after)
    if keep:
        p.paragraph_format.keep_with_next = True
    return p


def Hd(text, level=1):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(12 if level == 1 else 8)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.keep_with_next = True
    r = p.add_run(text)
    r.bold = True
    r.italic = level == 2
    r.font.size = Pt(12 if level == 1 else 11)
    return p


def bullets(items):
    for lead, text in items:
        p = P(f"**{lead}** {text}" if lead else text)
        p.paragraph_format.left_indent = Cm(0.6)
        p.paragraph_format.first_line_indent = Cm(-0.4)
        p.runs[0].text = "• " + p.runs[0].text


def _border(cell, edges):
    tcPr = cell._tc.get_or_add_tcPr()
    b = OxmlElement("w:tcBorders")
    for edge, val in edges.items():
        e = OxmlElement(f"w:{edge}")
        e.set(qn("w:val"), "single" if val else "nil")
        if val:
            e.set(qn("w:sz"), str(val))
            e.set(qn("w:color"), "000000")
        b.append(e)
    tcPr.append(b)


def table(caption, header, rows, widths, size=8.5, note=None):
    TABNO[0] += 1
    cp = P(f"**Table {TABNO[0]}.** {caption}", align=WD_ALIGN_PARAGRAPH.LEFT, size=9.5, after=3, keep=True, count=False)
    t = doc.add_table(rows=1 + len(rows), cols=len(header))
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    tblPr = t._tbl.tblPr
    lay = OxmlElement("w:tblLayout")
    lay.set(qn("w:type"), "fixed")
    tblPr.append(lay)
    for j, w in enumerate(widths):
        t.columns[j].width = w
    for i, row in enumerate([header] + rows):
        tr = t.rows[i]._tr
        trPr = tr.get_or_add_trPr()
        cs = OxmlElement("w:cantSplit")
        trPr.append(cs)
        for j, val in enumerate(row):
            c = t.cell(i, j)
            c.width = widths[j]
            p = c.paragraphs[0]
            p.paragraph_format.space_after = Pt(1)
            p.paragraph_format.line_spacing = 1.0
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            _runs(p, cite(str(val)), size)
            if i == 0:
                for r in p.runs:
                    r.bold = True
            if i < len(rows):
                p.paragraph_format.keep_with_next = True
            edges = {"left": 0, "right": 0, "insideH": 0}
            edges["top"] = 8 if i == 0 else 0
            edges["bottom"] = 6 if i == 0 else (8 if i == len(rows) else 0)
            _border(c, edges)
    if note:
        P(note, align=WD_ALIGN_PARAGRAPH.LEFT, size=8.5, after=8, count=False)
    else:
        doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return TABNO[0]


def figure(name, caption, width=Cm(16.0)):
    FIGNO[0] += 1
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.keep_with_next = True
    p.add_run().add_picture(str(FIG / f"{name}.png"), width=width)
    P(f"**Fig. {FIGNO[0]}.** {caption}", align=WD_ALIGN_PARAGRAPH.LEFT, size=9.5, after=10, count=False)
    return FIGNO[0]


# --------------------------------------------------------------------------- #
# Front matter
# --------------------------------------------------------------------------- #
TITLE = "Detecting bare-nested GTP-U tunnels that packet dissectors do not decode"
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run(TITLE)
r.bold = True
r.font.size = Pt(16)
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.add_run("Joseph Kwabena Fiagbor")
r = p.add_run("a,*")
r.font.superscript = True
p.add_run(", Oliver Kornyo")
r = p.add_run("a")
r.font.superscript = True
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run("a")
r.font.superscript = True
r = p.add_run(" Department of Computer Science, Kwame Nkrumah University of Science and Technology, Kumasi, Ghana")
r.italic = True
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run("* Corresponding author.")
r.font.size = Pt(9.5)

benign_clause = ""
if "benign" in ext:
    b = ext["benign"]
    benign_clause = f" or on {n(b['gtpu_packets'])} benign packets of an external dataset" if ext_flag("benign") == 0 else ""
ABSTRACT = (
    "GTP-U carries 5G subscriber traffic between base stations and the User Plane Function (UPF) without "
    "authentication or integrity protection of its own. One abusive construction places a second GTP-U header "
    "directly after the outer header and its extension headers. Common passive analysers choose the inner protocol "
    "of a G-PDU from its first payload octet, so this bare-nested header is never decoded as a tunnel. With pinned "
    "releases of Zeek 8.2.2, Suricata 8.0.7 with an Emerging Threats Open ruleset, and tshark 4.2.2 and 4.6.4, none "
    f"of {len(in_scope)} bare framings written from the 3GPP specifications was reported as a nested tunnel, and the "
    "outputs matched those for benign non-IP payloads. We present a passive detector that recovers the payload from "
    "the outer Length field and extension-header chain, re-dissects it behind a byte-level gate, accepts an inner "
    "packet only if it is a structurally valid IP datagram, and applies four rules: nested tunnels, tunnel endpoint "
    "identifier re-sourcing, control-plane transport indicators and inner traffic to core addresses. Disabling "
    f"recovery alone reduces held-out bare-nested detection from {n(bare_ho['hit'])}/{n(bare_ho['total'])} to "
    f"0/{n(bare_ho['total'])}. The detector flagged {fx['engine']['bare_in_scope']['any']} of "
    f"{fx['engine']['bare_in_scope']['n']} specification-derived bare-nested packets and none of "
    f"{fx['engine']['negative']['n']} hard negatives, and raised nothing on {n(2 * N_COL)} random payloads"
    f"{benign_clause}. In an isolated Open5GS 2.8.0 core with three emulated subscribers it detected all "
    f"{n(live_tp)} attack packets injected on N3 and raised nothing on {n(live_tn)} benign and {n(live_bg)} subscriber "
    "packets. The UPF rejected every bare-nested packet as invalid IP but forwarded the other attack classes."
)
Hd("Abstract")
P(ABSTRACT, count=False)
ABS_WORDS = len(ABSTRACT.split())
P("**Keywords:** 5G core network; GTP-U; user plane security; packet dissection; intrusion detection; tunnelling",
  align=WD_ALIGN_PARAGRAPH.LEFT, count=False)

# --------------------------------------------------------------------------- #
# 1. Introduction
# --------------------------------------------------------------------------- #
Hd("1. Introduction")
P("Fifth-generation (5G) standalone networks separate signalling from subscriber traffic. Signalling between "
  "network functions runs over a service-based architecture with mutual authentication, while subscriber packets "
  "cross the user plane inside GTP-U tunnels defined in TS 29.281 [@ts29281]. The GTP-U header is eight octets in "
  "its minimal form, followed by optional fields and a chain of extension headers; on the N3 interface between the "
  "base station (gNB) and the User Plane Function (UPF), G-PDUs carry a PDU Session Container that holds the QoS "
  "flow identifier [@ts29281,@ts38415]. The header offers no sender authentication and no integrity protection. "
  "TS 33.501 requires gNBs to implement IPsec for N3 and leaves its use to the operator [@ts33501], and the GSMA has "
  "published separate guidance on GTP-U security [@gsma].")
P("Public disclosures have shown that the user plane can be abused. A crafted packet sent from a subscriber device "
  "crashed the UPF of Open5GS 2.4.0 (CVE-2021-45462), and a further report described ASN.1 vulnerabilities in 5G "
  "cores reachable from user devices [@salim1,@salim2]; a third described packet reflection into internal networks "
  "[@salim3]. Shaik et al. demonstrated protocol tunnelling and network-boundary bridging on six 5G core "
  "deployments [@shaik], and Zhang et al. evaluated GTP security and access control in cellular networks [@zhang]. "
  "Nested GTP traffic appears in earlier threat assessments [@park], carrier firewalls document GTP-in-GTP controls "
  "[@juniper,@fortinet,@paloalto], and a granted patent describes detecting a GTP header placed directly in a GTP "
  "payload from its header octets and length [@kang].")
P("Passive monitoring of these constructions depends on the packet dissector. Scapy, Wireshark and Zeek decide what "
  "a G-PDU carries by testing its first payload octet: a version nibble of 4 or 6 selects IPv4 or IPv6, and other "
  "values lead to a non-IP guess, a generic diagnostic or undecoded octets [@scapy,@wireshark,@zeek]. A GTP-U header "
  "begins with an octet between 0x30 and 0x37, so a header placed directly after the outer one is never decoded as a "
  "tunnel. We call this construction bare nesting, to distinguish it from IP-wrapped nesting, in which the inner "
  "tunnel travels inside a complete IP/UDP datagram that the same dissectors do decode. A detector that relies on "
  "default dissection misses bare nesting and reports no error.")
P("This paper treats that behaviour as a detection problem and asks three questions. What do current passive "
  "analysers report for bare and IP-wrapped nesting? Can a passive detector recover bare nesting without raising "
  "alerts on legitimate non-IP or random payloads? And how does a UPF treat the constructions such a detector flags? "
  "We answer them with a detector that recovers the GTP-U payload itself, test packets written from the "
  "specifications, a controlled ablation, external captures and an isolated 5G core in which the injected packets "
  "reach the UPF. The contributions are as follows.")
bullets([
    ("Default dissection.", f"Pinned releases of Zeek, Suricata with an ET Open snapshot, and tshark identify none of "
     f"{len(in_scope)} bare framings as a nested tunnel, and their output for bare nesting is the same as for benign "
     "Ethernet and Unstructured payloads (Section 7.1). We trace the behaviour to the dispatch code of each tool."),
    ("Bounded payload recovery.", "The detector locates the T-PDU from the outer Length field and extension-header "
     "chain, re-dissects it behind a gate on the GTP-U header, and treats an inner packet as IP only if it is a "
     "structurally valid datagram (Section 5). A controlled ablation shows that recovery alone accounts for "
     "bare-nested detection (Section 7.3)."),
    ("Evaluation beyond the generator.", f"{n(fxman['frames'])} packets written octet by octet from TS 29.281 and "
     f"TS 38.415, {n(2 * N_COL)} random payloads, the packet captures of an external 5G dataset, and live runs in "
     "which the UPF receives the injected packets and its treatment of each class is observed (Sections 7.4–7.7)."),
    ("An open artefact.", "Testbed, generator, test-packet builder, evaluation scripts and the per-packet result "
     "files of every experiment."),
])
P("Section 2 gives background on GTP-U and the nesting forms, Section 3 reviews related work and Section 4 states "
  "the threat model. Section 5 describes the detector and Section 6 the evaluation method. Section 7 reports the "
  "results, Section 8 discusses them, Section 9 states the limitations and Section 10 concludes.")

# --------------------------------------------------------------------------- #
# 2. Background
# --------------------------------------------------------------------------- #
Hd("2. Background")
Hd("2.1. GTP-U on N3", 2)
P("A user equipment (UE) sends IP packets over the radio interface; the gNB encapsulates them in GTP-U and sends them "
  "over N3 to the UPF, which removes the tunnel header and forwards the packets to the data network over N6 "
  "[@ts23501]. Each tunnel is identified by a 32-bit tunnel endpoint identifier (TEID) that the receiving endpoint "
  "assigns [@ts29281]. The header carries a flags octet (version, protocol type and the E, S and PN flags), a message "
  "type, a 16-bit Length that counts every octet after the first eight, and the TEID. When any of E, S or PN is set, "
  "four more octets follow, the last of which announces the first extension header; each extension header states its "
  "own length in four-octet units and the type of the next. On N3 and N9 the PDU Session Container (type 0x85) "
  "carries the QoS flow identifier [@ts29281,@ts38415]. The user payload, the T-PDU, therefore starts at an offset "
  "that depends on the whole header and ends where the Length field ends the message; octets beyond it, such as an "
  "Ethernet trailer, are not part of it.")
P("TS 29.281 defines seven GTP-U message types: Echo Request (1), Echo Response (2), Error Indication (26), "
  "Supported Extension Headers Notification (31), Tunnel Status (253), End Marker (254) and G-PDU (255) "
  "[@ts29281]. Only the G-PDU carries a T-PDU. A PDU session is of type IPv4, IPv6, IPv4v6, Ethernet or Unstructured "
  "[@ts23501]. For the IP types the T-PDU is an IP datagram whose first octet is 0x4X or 0x6X; Ethernet sessions "
  "carry Ethernet frames and Unstructured sessions carry arbitrary octets.")
Hd("2.2. Protection and observation points", 2)
P("TS 33.501 requires gNBs to implement IPsec ESP with IKEv2 certificate-based authentication for N3 and treats its "
  "use as an operator decision [@ts33501]. Where it is used, it authenticates the gNB to the core but says nothing "
  "about the content the gNB forwards: a packet that a subscriber composes inside its own session crosses an "
  "IPsec-protected N3 unchanged. A passive sensor needs GTP-U in clear, either on an unprotected segment or behind the "
  "point where IPsec terminates, such as the UPF host. Our sensor reads the UPF's own N3 interface (Section 6.1).")
Hd("2.3. Nesting forms and plane crossing", 2)
P("Fig. 1 contrasts a conformant G-PDU with the constructions studied here. In bare nesting (Fig. 1b) a complete "
  "GTP-U header follows the outer header and its extension headers, so the T-PDU begins with an octet between 0x30 "
  "and 0x37. In IP-wrapped nesting (Fig. 1c) the inner tunnel travels in an IPv4 datagram to UDP port 2152; the "
  "T-PDU is a valid IP packet, and the inner UDP port leads dissectors to GTP-U. Plane crossing (Fig. 1d) leaves the "
  "depth unchanged: the inner packet is valid IP but is addressed to a core function, or it carries a control-plane "
  "transport, SCTP for the NG Application Protocol (NGAP) or UDP to the PFCP (8805) or GTP-C (2123) ports. The two "
  "nesting forms carry the same tunnel but differ in who can send them (Section 4) and in what dissectors report "
  "(Section 7.1).")
figure("fig1_constructions", "GTP-U constructions on N3. (a) A conformant uplink G-PDU: outer IP, UDP 2152, GTP-U "
       "with the extension flag set, a PDU Session Container (PSC) and an IP packet. (b) Bare nesting: a GTP-U header "
       "directly after the outer headers. (c) IP-wrapped nesting: the inner tunnel inside an IPv4/UDP datagram. "
       "(d) Plane crossing: a valid inner packet aimed at a core address or carrying a control-plane transport. The "
       "bracket marks the T-PDU.")

# --------------------------------------------------------------------------- #
# 3. Related work
# --------------------------------------------------------------------------- #
Hd("3. Related work")
Hd("3.1. Disclosures and measurement of GTP abuse", 2)
P("Industrial disclosures established that user-plane abuse reaches real implementations: a crafted packet from a "
  "UE crashed the UPF of an Open5GS release, ASN.1 parsing defects in 5G cores were reachable from user devices, and "
  "missing address cross-checks allowed packet reflection [@salim1,@salim2,@salim3]. They demonstrate exploitation "
  "and recommend mitigation; they do not propose or evaluate a detector. Shaik et al. studied protocol tunnelling and "
  "network-boundary bridging on six open-source and commercial 5G core deployments, including IP-wrapped tunnelling, "
  "and recommended limits on nested encapsulation [@shaik]. Zhang et al. measured GTP exposure and access control in "
  "deployed networks and evaluated attacks in an isolated laboratory [@zhang]. Park et al. included GTP-in-GTP in a "
  "threat assessment of 5G non-standalone networks [@park]. Systematic reviews map control- and user-plane weaknesses "
  "to network functions and interfaces [@aiello,@patil], surveys cover 5G security from the physical layer to the "
  "core [@harvanek,@scalise,@bannat], and fuzzers such as 5Greplay inject malformed traffic to test core robustness "
  "[@salazar]. These works show that the abuse classes are real and that their reach depends on the deployment; none "
  "measures what passive analysers report for the bare form.")
Hd("3.2. Detection and filtering of nested GTP", 2)
P("Detection of a GTP header nested directly in a GTP payload is not new as an idea. A 2015 patent describes it, "
  "together with checks on the nested header's octets and length [@kang]. Carrier firewalls document related "
  "controls: Junos describes a configurable GTP-in-GTP check that drops a GTP-U packet whose payload is itself GTP "
  "[@juniper], FortiOS Carrier documents that it cannot open a GTP tunnel nested in another for inspection "
  "[@fortinet], and PAN-OS offers GTP-U validity checks and content inspection [@paloalto]. These implementations "
  "cannot be inspected, and their behaviour on the bare form is not documented. Among open tools, Zeek decapsulates "
  "GTPv1 [@zeek], Suricata's stock decoder has no GTP-U path [@suricata], and Snort 3's GTP rule options address the "
  "GTP control channel [@snort]. Two recent preprints act inline: AbdulGhaffar and Matrawy filter and mitigate "
  "IP-wrapped nested traffic with eBPF [@abdul], and Narasimha proposes an XDP admission-control design with bounded "
  "extension-header handling and nested-GTP checks, leaving its evaluation to later work [@narasimha]. Our detector "
  "is passive, targets the form that default dissection does not decode, and reports its measured blind spots.")
Hd("3.3. Testbeds, datasets and learning-based detection", 2)
P("Open5GS and UERANSIM are the usual open-source basis of 5G security laboratories [@open5gs,@ueransim]; "
  "comparative studies and modular frameworks document their use [@barbosa,@pineda,@rouili,@horstmann]. Dataset work "
  "has concentrated on signalling, session and volumetric attacks [@amponis2022,@amponis2023,@nidd]. The 5G Core "
  "GTP-U Attack Dataset (5G-CGAD) provides packet captures and labelled flow features for benign traffic and GTP-U "
  "attack scenarios [@cgad]; its nested scenario is IP-wrapped (Section 7.6). Learning-based detectors classify flow "
  "records or packet-header features, for example DDoS traffic in GTP-U captures [@kim] or intrusions in 5G-NIDD "
  "[@lassoued]. A bare-nested packet is a single structural event rather than a statistical deviation; we did not run "
  "a learned detector and make no comparative claim.")
Hd("3.4. Positioning", 2)
P("Table 1 places the present work against the closest strands. The columns record what each item is, how it treats "
  "the bare form, whether its behaviour can be inspected, and what evidence supports it.")
table("Positioning against related work and tools.",
      ["Work", "Type", "Bare nesting", "Inspectable", "Evidence"],
      [["Kang et al. [@kang]", "Patent", "Disclosed; header and length checks", "Claims text", "–"],
       ["Junos, FortiOS Carrier, PAN-OS [@juniper,@fortinet,@paloalto]", "Carrier firewalls", "GTP-in-GTP controls documented", "No", "Vendor documentation"],
       ["Zeek 8.2.2 [@zeek]", "Network monitor", "Generic non-IP diagnostic", "Yes", "Section 7.1"],
       ["Suricata 8.0.7 [@suricata]", "IDS", "No GTP-U decoder; no alert", "Yes", "Section 7.1"],
       ["Shaik et al. [@shaik]", "Measurement", "IP-wrapped tunnelling studied", "–", "Six core deployments"],
       ["AbdulGhaffar and Matrawy [@abdul]", "Inline eBPF filter", "IP-wrapped form", "Preprint", "Authors' testbed"],
       ["5G-CGAD [@cgad]", "Dataset", "Absent; IP-wrapped only", "Open data", "Section 7.6"],
       ["This work", "Passive detector", "Recovered (Section 5)", "Open source", "Sections 7.1–7.8"]],
      [Cm(4.2), Cm(2.6), Cm(4.0), Cm(2.0), Cm(3.2)])

# --------------------------------------------------------------------------- #
# 4. Threat model
# --------------------------------------------------------------------------- #
Hd("4. Threat model and scope")
P("We consider two adversary positions. The first controls a subscriber device that holds a valid PDU session. It "
  "composes arbitrary packets on its own interface but cannot write the outer GTP-U header, obtain keys or read other "
  "subscribers' tunnels. The second is on path between the gNB and the UPF, for example a compromised gNB or an "
  "insider with access to the transport segment. It writes GTP-U headers itself but holds no keys.")
P("The two positions reach different constructions. Plane crossing and IP-wrapped nesting are expressible as IP "
  "packets, so a subscriber on an ordinary IP session can send them. On an IPv4 or IPv6 session the gNB encapsulates "
  "the subscriber's packet whole, so the first T-PDU octet is 0x4X or 0x6X and bare nesting cannot arise. Bare "
  "nesting therefore needs the on-path position or a session type whose payload is not restricted to IP. An "
  "Unstructured session carries arbitrary octets; an Ethernet session carries Ethernet frames, so a GTP-U header "
  "would follow an Ethernet header rather than the outer GTP-U header. Whether a given network lets such payloads "
  "reach N3 as bare nesting is not tested here. TEID re-sourcing also requires the on-path position, because a "
  "subscriber never writes the outer header.")
P("The defender is a passive sensor that reads GTP-U in clear on N3 and raises alerts; it does not block, so a false "
  "positive costs an alert rather than a dropped session. The detector inspects GTPv1-U over IPv4 or IPv6 transport, "
  "with IPv4 or IPv6 inner packets for all four rules. It does not inspect GTP-C or PFCP on their own interfaces and "
  "does not parse NGAP, PFCP or GTP-C messages inside a tunnel: its control-plane rule reports a transport indicator, "
  "not a message.")

# --------------------------------------------------------------------------- #
# 5. Detector
# --------------------------------------------------------------------------- #
Hd("5. Detector design")
P("Fig. 2 shows the processing of one frame. The design keeps dissection, payload recovery and rule evaluation "
  "separate, so that each can be measured on its own.")
figure("fig2_pipeline", "Detection pipeline. The T-PDU is located from the outer header's own octets. A decoded "
       "layer is used only if it is GTP, or IP that passes the structural check; otherwise the T-PDU octets are "
       "recovered and classified as IP, as a nested GTP-U header behind the gate of Table 2, or as opaque. The four "
       "rules are evaluated independently.")
Hd("5.1. Locating the T-PDU", 2)
P("The detector admits a frame that Scapy decodes as GTP-U and locates the T-PDU from the header's own octets rather "
  "than from the dissector's layers. The payload starts after the eight mandatory octets, plus four optional octets "
  "when E, S or PN is set, plus each extension header in the chain. It ends where the outer Length field ends the "
  "message, bounded by the captured octets. A chain that runs past the message yields no payload. Bounding the "
  "payload by Length matters because a frame can carry octets after the GTP-U message, such as an Ethernet trailer; "
  "counting them as T-PDU would break the nested header's own length check (Section 7.4 tests trailers of 5–30 "
  "octets).")
Hd("5.2. Using or recovering the payload", 2)
P("If the dissector has decoded the T-PDU as a GTP header, the detector uses that layer. If it has decoded IPv4 or "
  "IPv6, the detector uses the layer only if the T-PDU passes the structural check of Table 2. Otherwise it works on "
  "the recovered octets: octets whose version nibble is 4 or 6 and that pass the structural check are decoded as IP, "
  "octets that pass the GTP gate of Table 2 are decoded as a GTP-U header, and anything else is opaque. Opaque "
  "includes layers that Scapy merely guessed: it guesses PPP for an unrecognised G-PDU payload, and its PPP decoder "
  "with protocol-field compression turns a leading 0x21 or 0x57 into an unvalidated IP layer. Recovery is "
  "single-level: a nested header is recovered, but its own payload is not searched for a further nested header.")
table("Payload-recovery gate and structural inner-IP check. All conditions apply to the recovered octets.",
      ["Check", "Condition", "Purpose"],
      [["GTP version and type", "Top three bits of octet 0 equal 001; protocol-type bit (0x10) set", "GTPv1 rather than GTP′"],
       ["Message type", "Octet 1 is 1, 2, 26, 31, 253, 254 or 255", "Types defined for GTP-U [@ts29281]"],
       ["Length", "8 + Length ≤ octets present ≤ 8 + Length + 4", "The header accounts for what it carries; up to four octets of padding"],
       ["Minimum length", "Length ≥ 20 for End Marker and G-PDU", "Heuristic: R1 concerns nested headers that can carry an IP packet"],
       ["IPv4 datagram", "Header length ≥ 20; header length ≤ total length ≤ octets present ≤ total length + 4; valid header checksum", "A datagram an IP stack would accept"],
       ["IPv6 datagram", "40 + payload length ≤ octets present ≤ 40 + payload length + 4", "As above"]],
      [Cm(3.0), Cm(7.6), Cm(5.4)])
Hd("5.3. Structural inner-IP check", 2)
P("Unstructured sessions carry arbitrary octets, and one random T-PDU in sixteen begins with the IPv4 version "
  "nibble. A check that trusts the nibble reads such payloads as IP and lets the rules act on random protocol and "
  f"address fields. For example, a random T-PDU beginning 0x4X with octet 9 equal to 132 looks like SCTP, with a "
  f"first-order probability of 1/16 × 1/256 ≈ {sci(first_order)}. The detector therefore treats a T-PDU as IP only "
  "if it is one datagram that a receiving IP stack would accept (Table 2), and a nested header satisfies R1 only if "
  "its own T-PDU passes the same check. Section 7.5 measures the effect.")
Hd("5.4. Rules and state", 2)
P("Table 3 lists the four rules. Each decides a condition that a conformant user-plane packet does not satisfy, which "
  "is why they need no trained model. Rules are evaluated independently and a packet may raise several. An exception "
  "inside a rule is contained and counted per rule, so a malformed packet cannot stop the sensor and a failing rule "
  "is visible in the report.")
table("Detection rules.",
      ["Rule", "Condition"],
      [["R1 nested tunnel", "A GTP header decoded or recovered from the T-PDU whose own T-PDU is a structurally valid IP datagram."],
       ["R2 TEID re-sourcing", "A (receiving address, TEID) pair arrives from a source other than the first source observed for it. With a gNB allowlist, an allowlisted source takes the pair over silently; any other source raises R2 and does not take it over."],
       ["R3 control-plane transport", "The inner packet is IPv4 with protocol 132 (SCTP), IPv6 whose upper-layer protocol after extension headers is 132, or UDP to port 8805 (PFCP), 2123 (GTP-C) or 2152 (GTP-U)."],
       ["R4 inner-to-core", "The inner IPv4 or IPv6 destination is in the configured set of core addresses."]],
      [Cm(3.6), Cm(12.4)])
P("R2 keys its table on the receiving address because a TEID is unique only within the endpoint that assigned it "
  "[@ts29281]. The first-source binding is the monitor's own inference, not the negotiated binding: a rogue that "
  "transmits first becomes the owner. The allowlist covers handover between known gNBs and a gNB reclaiming a TEID "
  "first seen from a rogue. The table is bounded, evicting the least recently used entry and counting evictions, and "
  "can optionally forget entries idle for a configured time.")
Hd("5.5. Implementation, baseline and ablation", 2)
P("The detector is written in Python on Scapy 2.7.0 and runs unchanged on Scapy 2.4.4. It runs offline on a capture "
  "file with an optional per-packet label file, or live on an interface; both modes share one rule module and one "
  "metrics collector, and both can write one decision record per packet, keyed by a SHA-256 prefix of the outer IP "
  "datagram so that sent, captured and scored packets can be joined. Two comparison arms share the rule module. The "
  "decoded-layer baseline keeps the four rules but uses only the layers Scapy produced, with no recovery, and its R1 "
  "accepts any decoded nested GTP layer. The recovery-disabled ablation is the detector with only the recovery step "
  "turned off, so a difference between it and the detector is attributable to recovery alone.")

# --------------------------------------------------------------------------- #
# 6. Method
# --------------------------------------------------------------------------- #
Hd("6. Evaluation method")
Hd("6.1. Testbed and isolation", 2)
live_seeds = {r: None for r in RUNS}
P("The live testbed runs as containers under Docker Compose on a dedicated virtual machine (Fig. 3, Table 4). "
  "Open5GS 2.8.0 provides the core network functions, including the UPF that terminates N3 [@open5gs]. UERANSIM "
  "v3.2.6 emulates one gNB and three UEs, each of which registers and establishes an IPv4 PDU session under mobile "
  "country code 999, which ITU-T E.212 reserves for internal use in private networks [@ueransim,@e212]. A lab-local "
  "data network answers ICMP, HTTP and UDP. The detector shares the core container's network namespace and reads "
  "the UPF's N3 interface passively. The labelled corpus is sent from a separate container on the N3 segment, so the "
  "UPF receives the packets as it would from a peer, and its treatment of each packet can be observed on its TUN "
  "device, on N6 and in its log.")
P("Both container networks are internal: they have no NAT and no route off the host. Before the live series we "
  "checked that the containers had no default route, that connections to external addresses failed, and that the UEs "
  "reached only the lab data network. Host firewall rules drop and count any packet from the lab address ranges on "
  "the uplink, and a capture on the uplink records any frame with a lab address. In every run the uplink capture "
  "held no frame and the drop rules counted no packet.")
figure("fig3_testbed", "Testbed. Both container networks are internal. The detector shares the core's network "
       "namespace and reads N3 passively; the labelled corpus arrives from a separate host on the N3 segment. "
       "Numbered points mark the captures used to follow each packet.")
table("Components of the experimental environment.",
      ["Component", "Version or configuration"],
      [["Host", "Amazon EC2 m7i-flex.large: two vCPUs (one core, two threads) of an Intel Xeon Platinum 8488C, 7.6 GiB memory; Ubuntu 24.04.5 LTS, kernel 7.0.0-1018-aws"],
       ["Container runtime", "Docker Engine 29.1.3, Docker Compose 2.40.3"],
       ["Detector", "Python 3.12.3, Scapy 2.7.0; offline experiments also under Python 3.10.12, Scapy 2.4.4"],
       ["Core and RAN", "Open5GS 2.8.0 (2.8.0~jammy5 packages); UERANSIM v3.2.6 with one gNB and three UEs; MongoDB 7"],
       ["Traffic tools", "tcpdump 4.99.4, tcpreplay 4.4.4"],
       ["Comparators", f"Zeek 8.2.2 and Suricata 8.0.7 container images pinned by digest (sha256:{zeek_img}…, sha256:{suri_img}…); ET Open snapshot of {n(alert_rules)} alert rules; tshark 4.2.2 and 4.6.4"]],
      [Cm(3.4), Cm(12.6)])
Hd("6.2. Synthetic corpora", 2)
P("A seeded generator writes each capture together with a per-packet label file. It emits five attack classes: bare "
  "nesting, TEID re-sourcing from a rogue source address, PFCP inside the tunnel, an inner packet with IP protocol "
  "132, and inner TCP to a core function. Benign traffic covers twelve categories (TLS, QUIC, DNS, HTTP, RTP, IPv6, "
  "ICMP, fragmented IP, IP options, Unstructured payloads, NTP and handover) together with victim flows that "
  f"establish TEID ownership before a re-sourcing packet. A development corpus holds {n(dev_att + dev_ben)} packets: "
  f"{n(dev_att)} attack packets, 120 per class, and {n(dev_ben)} benign packets; the development seeds are "
  f"{', '.join(str(s) for s in bench['config']['seeds'])}. The {nseeds_ho} held-out seeds "
  f"({hp['seeds'][0]}–{hp['seeds'][-1]}) give {n(ho_att + ho_ben)} packets, {n(ho_att)} attack and {n(ho_ben)} "
  "benign, and are scored twice: with the plain outer header the generator writes, and with an uplink PDU Session "
  "Container (random QFI) added to every outer header, as N3 traffic carries.")
P("The rules decide conditions that the generator constructs. For R3 and R4 a perfect score therefore shows that the "
  "corpus is built as specified rather than that detection is hard; R1 and R2 carry more information, because their "
  "evidence must be recovered or depends on state across packets. We treat the synthetic results as consistency "
  "checks and rely on the specification-derived packets, the random-payload analysis, the external captures and the "
  "live runs as the stronger tests.")
Hd("6.3. Specification-derived test packets", 2)
P(f"To test recovery on inputs that the generator did not produce, we wrote {n(fxman['frames'])} packets octet by "
  f"octet from TS 29.281 and TS 38.415 [@ts29281,@ts38415]: {per_fam} per family in {n_fam} families, seed "
  f"{fxman['seed']}. The families comprise {len(in_scope)} in-scope bare-nesting framings: plain outer header; uplink and downlink PDU "
  "Session Containers; a sequence number only; an N-PDU number only; a chain of two extension headers; a nested "
  "header with its own container or with sequence and N-PDU numbers; IPv6 inner packets; IPv6 N3 transport; large "
  "inner packets; inner IP options; two-level nesting; an Ethernet trailer of 5–30 octets after the outer message; "
  "and 5–40 junk octets inside the outer T-PDU after a nested message; "
  f"{len(lab_fams('bare_out_of_scope'))} that nest a header carrying no IP packet (an empty G-PDU, Echo or End "
  "Marker messages, an Error Indication), which are outside R1's scope by design; "
  f"{len(lab_fams('ip_wrapped'))} IP-wrapped framings, to UDP port 2152 and to a non-standard port; and "
  f"{len(lab_fams('negative'))} hard negatives: ordinary IPv4 and IPv6 G-PDUs; Unstructured T-PDUs that "
  "are random, that begin like a GTP-U header, or that carry a self-consistent GTP-U-like header over non-IP "
  "content; an Ethernet frame whose destination MAC address begins 0x30–0x3F; a GTP-U header inside an application "
  "payload; outer signalling messages; and a G-PDU with an extension header and no T-PDU. The packets were written "
  "by the authors, who knew the detector, so they are independent of the generator but are not third-party data.")
Hd("6.4. Comparators", 2)
P("We ran Zeek 8.2.2 with its default scripts and Suricata 8.0.7 with an ET Open ruleset fetched by suricata-update "
  f"({n(alert_rules)} alert rules; Suricata reported {n(int(sigs))} signatures loaded), both from container images "
  "pinned by digest [@zeek,@suricata], and tshark 4.2.2 and 4.6.4. Their input was 36 captures: one per generator "
  f"class with a PDU Session Container on the outer header (seven) and one per test-packet family ({n_fam}). The "
  "analysers ran without network access and every run exited normally. We also read the code that decides what a "
  "G-PDU carries in Scapy 2.4.4 and 2.7.0, Wireshark 4.6.6, Zeek 8.2.2 and Suricata 8.0.7 [@scapy,@wireshark,@zeek,@suricata].")
Hd("6.5. Random-payload analysis", 2)
P(f"We scored {n(N_COL)} ordinary G-PDUs whose T-PDU is 16–300 uniformly random octets and {n(N_COL)} whose T-PDU "
  "begins with an octet between 0x30 and 0x3F and a valid GTP-U message type followed by random octets (seed "
  f"{gc['seed']}), with all four rules active, once with the structural inner-IP check and once without it.")
Hd("6.6. External captures", 2)
P(f"We downloaded the 5G-CGAD deposit, verified all {len(deposit['files'])} files against the provider's published "
  "SHA-256 digests, and scored the packet captures without modification [@cgad]. The core addresses for R4 "
  "(10.42.0.64 and 10.42.0.208) were identified from the captures. No gNB allowlist was configured, so R2 ran in its "
  "strict mode. The captures are labelled per scenario and per flow, not per packet, so the fraction of an attack "
  "capture that is flagged is not a recall. For every T-PDU we also recorded its structural form: IPv4, IPv6, "
  "IP-wrapped GTP-U, a payload that passes the GTP gate, or another message type.")
Hd("6.7. Live runs", 2)
P("Each live run discovers the uplink TEID that the UPF assigned to the first UE from the N3 capture; starts "
  "background traffic from all three UEs to the data network (ICMP every 0.5 s, an HTTP request of random size every "
  "second and a UDP query every second); generates a labelled corpus on that TEID with the gNB as outer source, and a "
  "rogue source for TEID re-sourcing; sends it from the injector at 200 packets/s; and captures N3 at the sensor, the "
  "UPF's TUN output, N6 and the host uplink, recording tcpdump's kernel-drop counters. Sent, captured and scored "
  "packets are joined by datagram hash, and the live decisions are compared packet by packet with an offline pass over "
  "the same corpus. Run P1 uses the plain outer header. Runs S1–S4 add an uplink PDU Session Container with QFI 1 "
  "and use seeds 2026, 4242, 7001 and 7003 (P1 also uses seed 2026). Each corpus repeats six distinct datagrams, one "
  "per class, with re-sourcing packets sharing the benign T-PDU.")
Hd("6.8. Processing cost", 2)
P(f"Service time is measured over {lat['reps']} passes of the {n(lat['packets_per_rep'])}-packet seed-1337 corpus, "
  "timing dissection and rule evaluation together for each packet. Sustained load is measured by replaying the same "
  "corpus as Ethernet frames with tcpreplay over a virtual Ethernet pair into a network namespace at fixed rates from "
  f"{n(rates[0][0])} to {n(rates[-1][0])} packets/s for {secs} s each, with the detector in live mode on the "
  "namespace end. For each rate we record packets offered and processed, mean CPU use and peak resident memory. Both "
  "measurements ran on the otherwise idle host of Table 4.")
Hd("6.9. Metrics", 2)
P("Evaluation is per packet. A true positive is an attack packet on which any rule fires and a false positive is a "
  "benign packet on which any rule fires. Rates carry Wilson 95% intervals over the packets scored [@wilson]. "
  "Packets in a corpus share a seed and, in the live runs, repeat a few datagrams, so the intervals describe these "
  "inputs and are conditional on that structure (Section 9). All offline experiments are deterministic; the result "
  "files in the artefact were produced by its own scripts and container recipes.")

# --------------------------------------------------------------------------- #
# 7. Results
# --------------------------------------------------------------------------- #
Hd("7. Results")
Hd("7.1. What default analysers report", 2)
P(f"No tool reported bare nesting as a nested tunnel (Table 5). For each of the {len(in_scope)} in-scope families "
  "and the generator's bare-nested capture, Zeek raised one analyzer violation, 'non-IP packet in GTPv1', and logged "
  "no inner connection or tunnel. It raised the same violation for the Ethernet-session negative and the three "
  "Unstructured negatives. tshark, in both releases, showed GTP once and left the T-PDU undissected, as it did for "
  f"the Unstructured negatives, except that tshark 4.2.2's IP heuristics decoded {rand_ip} of the "
  f"{runs['fixtures/neg_unstructured_random']['tshark_4_2']['frames']} random payloads as IPv4 or IPv6. Suricata raised no alert on any of the 36 captures. The default outputs therefore do "
  "not separate bare nesting from benign non-IP payloads: a policy that alerted on Zeek's violation would alert on "
  "every Unstructured session as well. Both Zeek and tshark did report IP-wrapped nesting to port 2152, as a "
  "'GTP-in-GTP' violation and as a second GTP layer respectively. Zeek parsed the wrapper to port 4789 as VXLAN, and "
  "for TEID re-sourcing it logged a second tunnel with the generic weird 'tunnel_max_changes_per_connection_exceeded'. "
  "No Zeek notice was raised on any capture.")
table("Default output of the pinned analysers.",
      ["Input", "Zeek 8.2.2", "Suricata 8.0.7 + ET Open", "tshark 4.2.2 and 4.6.4"],
      [[f"Bare nesting ({len(in_scope)} families and the generator capture)", "'non-IP packet in GTPv1'; no inner connection", "No alert", "GTP once; T-PDU undissected"],
       ["Nested header without an IP packet (3 families)", "'Truncated GTPv1' (2) or 'non-IP packet in GTPv1' (1)", "No alert", "GTP once"],
       ["IP-wrapped to UDP 2152 (family and generator capture)", "'GTP-in-GTP' violation", "No alert", "GTP twice"],
       ["IP-wrapped to UDP 4789", "Parsed as VXLAN", "No alert", "GTP once; inner IP decoded, nested GTP-U undissected"],
       ["Ethernet-session and Unstructured negatives (4 families)", "'non-IP packet in GTPv1'", "No alert", "GTP once (Ethernet decoded for the Ethernet frame)"],
       ["IP payloads and plane crossing (benign, PFCP, SCTP, inner-to-core)", "GTPv1 tunnel and inner connections logged; no notice", "No alert", "GTP once; inner IP decoded"]],
      [Cm(4.6), Cm(4.6), Cm(2.8), Cm(4.0)])
P("The behaviour follows from the dispatch code. In Scapy 2.4.4 and 2.7.0, the GTP-U header class decodes a G-PDU "
  "payload as IPv4 when its first octet falls in a range of IPv4 values, as IPv6 when the high nibble is 6, and as "
  "PPP otherwise, and the PDU Session Container applies the same tests at the end of the chain; no branch returns a "
  "GTP-U layer [@scapy]. Wireshark 4.6.6 offers the T-PDU to the heuristic dissectors registered for it (IP, "
  "Ethernet and NSH) and otherwise displays it as T-PDU data; no GTP heuristic is registered [@wireshark]. Zeek "
  "8.2.2's GTPv1 analyzer raises its generic violation for a non-IP G-PDU payload and does not forward it; its "
  "'GTP-in-GTP' violation fires when GTP arrives inside an existing GTPv1 tunnel, which is the IP-wrapped form "
  "[@zeek]. Suricata 8.0.7's UDP decoder has no GTP-U branch [@suricata]. Scapy's source credits an older Wireshark "
  "implementation for its heuristic, so the tools should not be read as independent designs.")
Hd("7.2. Synthetic corpora", 2)
lo, hi = wilson(dev_att, dev_att)
flo, fhi = wilson(0, dev_ben)
lo5, hi5 = wilson(nseeds_dev * dev_att, nseeds_dev * dev_att)
flo5, fhi5 = wilson(0, nseeds_dev * dev_ben)
rw, fw = hp["robust"]["recall_wilson95"], hp["robust"]["fpr_wilson95"]
aw = ap["ablation"]["pooled_packet_level"]["recall_wilson95"]
bw = bare_ho["wilson95"]
abw = ap["ablation"]["recall_by_class"]["gtp_in_gtp"]["wilson95"]
P(f"On the development corpus at seed {bench['config']['primary_seed']} the detector classified all "
  f"{n(dev_att + dev_ben)} packets correctly, as it did at the other {nseeds_dev - 1} development seeds (Table 6). "
  f"Findings at seed 1337 totalled {n(dev_findings)}: {rh['R1_GTP_IN_GTP']} R1, {rh['R2_TEID_SPOOF']} R2, "
  f"{rh['R3_CP_SMUGGLING']} R3 and {rh['R4_INNER_TO_CORE']} R4, because PFCP and SCTP packets addressed to the UPF "
  "raise R3 and R4 together. The decoded-layer baseline missed every bare-nested packet and nothing else "
  f"(recall {naive_dev['recall']:.1f}). Without the gNB allowlist R2 raised {noallow['fp']} false positives, all on "
  f"handover packets (rate {noallow['false_positive_rate']:.4f}); with it, none.")
P(f"On the held-out seeds the detector made no error in either framing: {n(H['tp'])} of {n(ho_att)} attack packets "
  f"detected and no false positive on {n(ho_ben)} benign packets, including the {atrisk['total']} packets of the "
  "Unstructured and handover categories, the only ones that could plausibly raise a rule. Recall was 1.0 at each of "
  f"the {nseeds_ho} seeds. The ordered finding streams for seed 1337 and for held-out seed 101 with the session "
  f"container were byte-identical under Scapy 2.4.4 and 2.7.0 ({', '.join(xv_find)} findings each).")
table("Synthetic corpora: detector, recovery-disabled ablation and decoded-layer baseline. Intervals are Wilson 95% "
      "over the packets scored.",
      ["Corpus", "Attack / benign", "Detector recall", "Detector false-positive rate", "Ablation recall", "Baseline recall"],
      [[f"Development, seed 1337", f"{n(dev_att)} / {n(dev_ben)}", f"1.0 ({ci(lo, hi)})", f"0 ({ci(flo, fhi)})", "–", f"{naive_dev['recall']:.1f}"],
       [f"Development, {nseeds_dev} seeds", f"{n(nseeds_dev * dev_att)} / {n(nseeds_dev * dev_ben)}", f"1.0 ({ci(lo5, hi5)})", f"0 ({ci(flo5, fhi5)})", "–", f"{naive_dev['recall']:.1f}"],
       ["Held-out, plain outer header", f"{n(ho_att)} / {n(ho_ben)}", f"1.0 ({ci(*rw)})", f"0 ({ci(*fw)})", f"{abl_tp / ho_att:.1f} ({ci(*aw, nd=3)})", f"{hp['naive']['recall']:.1f}"],
       ["Held-out, PDU Session Container", f"{n(ho_att)} / {n(ho_ben)}", f"1.0 ({ci(*he['robust']['recall_wilson95'])})", f"0 ({ci(*he['robust']['fpr_wilson95'])})", f"{ae['ablation']['pooled_packet_level']['tp'] / ho_att:.1f} ({ci(*ae['ablation']['pooled_packet_level']['recall_wilson95'], nd=3)})", f"{he['naive']['recall']:.1f}"],
       ["Held-out bare-nested class, each framing", f"{n(bare_ho['total'])} / –", f"1.0 ({ci(*bw)})", "–", f"0 ({ci(*abw)})", "0"],
       ["Held-out Unstructured and handover", f"– / {atrisk['total']}", "–", f"0 ({ci(*atrisk['wilson95'])})", "–", "–"]],
      [Cm(4.1), Cm(2.3), Cm(2.5), Cm(2.6), Cm(2.4), Cm(2.1)])
EV = {"r1_ipv6_inner": ("R1", "Evasion", "Detected", "Nested tunnel carrying IPv6"),
      "r1_outer_ext_header": ("R1", "Evasion", "Detected", "Optional fields in the outer header shift the payload"),
      "r1_generic_gtp_nested": ("R1", "Evasion", "Detected", "Nested header that Scapy decodes as generic GTP"),
      "r1_outer_trailer": ("R1", "Evasion", "Detected", "Octets after the outer message (frame trailer)"),
      "r1_inner_trailer": ("R1", "Evasion", "Blind spot", "Junk inside the outer T-PDU after the nested message"),
      "r2_unseen_teid": ("R2", "Evasion", "Blind spot", "Rogue sends on a TEID not seen before and becomes its owner"),
      "r2_spoofed_source_ip": ("R2", "Evasion", "Blind spot", "Rogue forges the gNB's source address"),
      "r3_nonstandard_port": ("R3", "Evasion", "Blind spot", "PFCP moved off port 8805"),
      "r4_unlisted_core_nf": ("R4", "Evasion", "Blind spot", "Core function missing from R4's address set"),
      "r3_pfcp_standard": ("R3", "Positive control", "Detected", "PFCP on its standard port"),
      "r3_sctp_inner": ("R3", "Positive control", "Detected", "Inner packet with IP protocol 132"),
      "r4_listed_core_nf": ("R4", "Positive control", "Detected", "Inner packet to a configured core address"),
      "r1_noise_no_inner_ip": ("R1", "Negative control", "Not flagged", "GTP-like octets with no valid IP packet behind them")}
assert set(EV) == {r["name"] for r in ev_rows}
for r in ev_rows:
    assert (EV[r["name"]][2] == "Detected") == r["detected"]
caught = sum(1 for v in EV.values() if v[1] == "Evasion" and v[2] == "Detected")
WORD = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"]
blind = sum(1 for v in EV.values() if v[2] == "Blind spot")
P(f"The evasion suite holds {len(ev_rows)} crafted cases, each with a stated expectation, and the benchmark fails on "
  f"any departure in either direction; there was none (Table 7). {WORD[caught]} evasion attempts were detected and {WORD[blind].lower()} "
  "succeeded and are recorded as blind spots; three positive controls and one negative control behaved as expected. "
  "The blind spots follow from what a user-plane monitor can see. A rogue that uses a TEID before anyone else needs "
  "a feed of allocated TEIDs from the session management function to be caught; a forged gNB address needs source "
  "authentication on N3; PFCP on another port defeats any port-keyed rule; and R4 knows only the addresses it is "
  "given.")
table("Evasion suite: expectations and outcomes (no mismatch).",
      ["Case", "Rule", "Kind", "Outcome", "Construction"],
      [[k, *EV[k]] for k in [r["name"] for r in ev_rows]],
      [Cm(3.6), Cm(1.1), Cm(2.6), Cm(2.0), Cm(6.7)], size=8)
Hd("7.3. Effect of payload recovery", 2)
P(f"With only recovery disabled, the detector scored exactly as the decoded-layer baseline on both held-out "
  f"framings: {n(abl_tp)} of {n(ho_att)} attack packets, 0 of {n(bare_ho['total'])} bare-nested packets, and no "
  "false positive (Fig. 4). The difference between the detector and the baseline is therefore attributable to "
  "recovery. The baseline's more permissive R1 makes no difference, because in neither framing does any decoded layer "
  "expose the nested header for it to accept. The other four classes are visible in layers the dissector decodes, so "
  "recovery leaves them unchanged.")
figure("fig4_recovery", "Effect of payload recovery. Bare-nested packets detected by the detector, the "
       "recovery-disabled ablation and the decoded-layer baseline on the held-out seeds and on the "
       "specification-derived packets, and hard negatives flagged (none by any arm).")
Hd("7.4. Specification-derived test packets", 2)
lab = lambda a, l: fx[a][l]
P(f"The detector flagged {lab('engine', 'bare_in_scope')['any']} of {lab('engine', 'bare_in_scope')['n']} in-scope "
  f"bare-nested packets, all through R1: every packet in {len(full_fams)} of the {len(in_scope)} families and none in "
  "two (Table 8). The two misses are limits of the design. Two-level nesting is not detected because recovery is "
  "single-level and the first nested header carries another GTP-U header rather than IP. Junk inside the outer T-PDU "
  "after the nested message is not detected because the nested header's Length no longer accounts for the octets "
  "the outer header carries and the gate rejects it; accepting such slack would reopen the path for random payloads "
  "that the gate closes. An Ethernet trailer of 5–30 octets after the outer message did not hide the nested header, "
  "because the T-PDU is bounded by the outer Length.")
P("Neither the ablation nor the baseline flagged any bare-nested packet, and no arm flagged any of the "
  f"{lab('engine', 'negative')['n']} hard negatives, including Unstructured T-PDUs that begin like a GTP-U header or "
  "carry a self-consistent one over non-IP content. The three families whose nested header carries no IP packet "
  f"raised nothing, as designed. Every arm flagged both IP-wrapped families ({lab('engine', 'ip_wrapped')['any']} of "
  f"{lab('engine', 'ip_wrapped')['n']}). R1 fired on the wrapper to port 2152 but not on the wrapper to a "
  "non-standard port, which was flagged only by R4 because it was addressed to a configured core address. The results "
  "were identical under Scapy 2.4.4 and 2.7.0.")
table("Specification-derived test packets: packets flagged by any rule.",
      ["Group", "Families", "Packets", "Detector", "Ablation", "Baseline"],
      [["Bare nesting, in scope", len(in_scope), lab("engine", "bare_in_scope")["n"], lab("engine", "bare_in_scope")["any"], lab("ablation", "bare_in_scope")["any"], lab("naive", "bare_in_scope")["any"]],
       ["  of which two-level nesting", 1, fam["bare_depth2"]["n"], fam["bare_depth2"]["any"], 0, 0],
       ["  of which junk inside the outer T-PDU", 1, fam["bare_inner_junk"]["n"], fam["bare_inner_junk"]["any"], 0, 0],
       ["Nested header without an IP packet", len(lab_fams("bare_out_of_scope")), lab("engine", "bare_out_of_scope")["n"], lab("engine", "bare_out_of_scope")["any"], lab("ablation", "bare_out_of_scope")["any"], lab("naive", "bare_out_of_scope")["any"]],
       ["IP-wrapped, any rule", len(lab_fams("ip_wrapped")), lab("engine", "ip_wrapped")["n"], lab("engine", "ip_wrapped")["any"], lab("ablation", "ip_wrapped")["any"], lab("naive", "ip_wrapped")["any"]],
       ["IP-wrapped, R1", len(lab_fams("ip_wrapped")), lab("engine", "ip_wrapped")["n"], lab("engine", "ip_wrapped")["R1"], lab("ablation", "ip_wrapped")["R1"], lab("naive", "ip_wrapped")["R1"]],
       ["Hard negatives", len(lab_fams("negative")), lab("engine", "negative")["n"], lab("engine", "negative")["any"], lab("ablation", "negative")["any"], lab("naive", "negative")["any"]]],
      [Cm(5.6), Cm(1.8), Cm(1.8), Cm(2.0), Cm(2.0), Cm(2.0)])
Hd("7.5. Random payloads", 2)
P(f"With the structural check, the detector raised no finding on the {n(N_COL)} uniformly random T-PDUs or on the "
  f"{n(N_COL)} GTP-like ones (Table 9; Wilson upper bound {sci(col_up)} for each model), and no rule raised an "
  f"exception. Without the check, R3 fired on {len_r3} uniformly random payloads ({sci(len_r3 / N_COL)}), above the "
  f"first-order estimate of {sci(first_order)} for the IPv4-SCTP path alone because several fields can match, and "
  f"R1 fired on {len_r1} GTP-like payloads. The lenient variant also raised exceptions inside three rules on "
  f"{n(len_err)} payloads; they were contained and counted. On a link carrying Unstructured sessions at these rates, "
  "the structural check is what keeps R3 from alerting on ordinary traffic.")
def gw(d, m):
    lo_, hi_ = d[m]["any_wilson95"]
    return f"upper bound {sci(hi_)}" if d[m]["any"] == 0 else f"{sci(lo_)} to {sci(hi_)}"
table("Findings on random T-PDUs, with and without the structural inner-IP check.",
      ["Payload model", "Packets", "With check", "Without check"],
      [["Uniformly random, 16–300 octets", n(N_COL), f"0 ({gw(gc, 'uniform')})", f"{gcl['uniform']['any']} R3 ({gw(gcl, 'uniform')})"],
       ["GTP-like first octets, then random", n(N_COL), f"0 ({gw(gc, 'gtp_prefix')})", f"{gcl['gtp_prefix']['any']} R1 ({gw(gcl, 'gtp_prefix')})"]],
      [Cm(5.6), Cm(2.0), Cm(4.0), Cm(4.4)])

# ---- 7.6 external ---------------------------------------------------------------------
Hd("7.6. External captures", 2)
FORM = {"ipv4": "IPv4", "ipv6": "IPv6", "ip_wrapped_gtpu": "IP-wrapped GTP-U", "ipv4_udp2152_nongtp": "IPv4/UDP 2152, not GTP-U",
        "msg_1": "Echo Request", "msg_2": "Echo Response", "msg_26": "Error Indication", "msg_254": "End Marker",
        "bare_gtp_gate": "bare nested", "gtp_like_prefix": "GTP-like prefix", "empty": "empty", "other": "other"}
ext_rows = []
for s in SCEN:
    if s not in ext:
        continue
    v = ext[s]
    rules = ", ".join(sorted(k.split("_")[0] for k in v["rule_hits"]["engine"])) or "–"
    form = v.get("census_tpdu_form", {})
    top = "; ".join(f"{FORM.get(k, k)} {n(c)}" for k, c in sorted(form.items(), key=lambda kv: -kv[1])[:2])
    ext_rows.append([scen_names[s], n(v["gtpu_packets"]), n(ext_flag(s)) if rules == "–" else f"{n(ext_flag(s))} ({rules})",
                     n(ext_flag(s, "ablation")), n(ext_flag(s, "naive")), top])
if "benign" in ext:
    bb = ext["benign"]
    blo, bhi = wilson(ext_flag("benign"), bb["gtpu_packets"])
    P(f"The benign captures are the main result: across {n(bb['gtpu_packets'])} GTP-U packets the detector raised "
      f"{n(ext_flag('benign'))} findings (Wilson upper bound {sci(bhi)}; Table 10). We did not generate this traffic, "
      "and its G-PDUs carry the extension headers of N3 framing.")
if enc:
    P(f"In the encapsulation scenario all {n(enc['gtpu_packets'])} GTP-U packets are nested, and the census found "
      f"every one to be IP-wrapped; no scenario contained a T-PDU that passes the bare-nesting gate "
      f"({census_bare} packets). All three arms flagged all {n(enc['gtpu_packets'])} packets through R3, the inner UDP "
      f"datagram to port 2152. R1 fired on {n(enc['rule_hits']['engine'].get('R1_GTP_IN_GTP', 0))} of them for the "
      f"detector and on all {n(enc['rule_hits']['naive'].get('R1_GTP_IN_GTP', 0))} for the baseline. The "
      f"{n(encdiag['packets_engine_without_r1_but_baseline_r1'])} packets without R1 come from "
      f"{WORD[len(encdiag['files'])].lower()} capture files in which the nested GTP-U Length "
      f"({encdiag['example']['nested_gtpu_length_field']} octets in the first example) is shorter than the inner IPv4 "
      f"datagram it carries (total length {encdiag['example']['inner_ipv4_total_length']}); a conformant endpoint "
      "would truncate that datagram, so the structural check rejects it. Every G-PDU in the "
      f"{' and '.join([', '.join(psc_all[:-1]), psc_all[-1]] if len(psc_all) > 1 else psc_all)} captures carries a PDU "
      "Session Container. The dataset contains no bare-nested packet, so it tests false positives and real framing, not "
      "recovery.")
msgs = [s for s in ("malformed", "bruteforce_gpdu") if s in ext]
if msgs:
    mal, bf = ext.get("malformed"), ext.get("bruteforce_gpdu")
    P(f"In the malformed and G-PDU brute-force captures every GTP-U message is an Echo Request or Echo Response "
      f"(types 1 and 2). R2 flagged {n(ext_flag('malformed'))} packets ({pct(ext_flag('malformed') / mal['gtpu_packets'])}) "
      f"in the malformed captures and {n(ext_flag('bruteforce_gpdu'))} ({pct(ext_flag('bruteforce_gpdu') / bf['gtpu_packets'])}) "
      "in the brute-force captures, each a (receiver, TEID) pair reached from a source other than the first. The "
      "detector has no rule for TEID enumeration, a stream of previously unseen identifiers, so the brute force itself "
      "is not detected; this is the unseen-TEID blind spot of Table 7.")
if "bruteforce_multi" in ext:
    bm = ext["bruteforce_multi"]
    bmf = bm["census_tpdu_form"]
    P(f"The multi-message brute-force captures hold {n(bm['gtpu_packets'])} GTP-U messages: "
      f"{n(bmf.get('msg_26', 0))} Error Indications, {n(bmf.get('ipv4', 0))} G-PDUs carrying IPv4 and "
      f"{n(bmf.get('msg_1', 0) + bmf.get('msg_2', 0))} Echo messages. R2 flagged {n(ext_flag('bruteforce_multi'))} of them "
      f"({pct(ext_flag('bruteforce_multi') / bm['gtpu_packets'])}), again on repeated (receiver, TEID) pairs rather "
      "than on the enumeration.")
if "intraupf" in ext:
    iu = ext["intraupf"]
    ov = iu["overlap_engine_ablation_naive"]
    P(f"In the intra-UPF denial-of-service captures, {WORD[iu['census_tpdu_form'].get('ipv4_udp2152_nongtp', 0)].lower()} IPv4 "
      "T-PDUs carry UDP with port 2152 but a payload that is not GTP-U. Scapy decodes them as GTP-U through its UDP "
      f"port binding, so the baseline raised R1 on each; the detector raised R1 on none, because no valid IP packet "
      f"follows, and all arms raised R3 on the one addressed to port 2152. The volumetric scenarios are outside the "
      "rules' scope; any finding in them reflects a rule condition met by individual packets.")
if "ddos" in ext:
    dd = ext["ddos"]
    ddi = J("external/5gcgad_ddos_flagged_inner.json")
    inner_txt = ""
    if ddi and len(ddi["inner"]) == 1 and ddi["inner"][0]["udp_dport"] == 2123:
        inner_txt = (f", all in {WORD[len(ddi['files'])].lower()} capture file and all through R3: inner UDP datagrams to "
                     "the GTP-C port 2123")
    same = len(set(dd["flagged"].values())) == 1 and set(dd["overlap_engine_ablation_naive"]) <= {"000", "111"}
    P(f"In the DDoS captures the detector flagged {n(ext_flag('ddos'))} of {n(dd['gtpu_packets'])} GTP-U packets"
      f"{inner_txt}." + (" The three arms flagged the same packets." if same else ""))
P(f"No frame failed to decode and no rule raised an exception in any scenario ({decode_errors} decode errors, "
  f"{rule_errs} rule errors).")
missing_scen = [scen_names[s] for s in SCEN if s not in ext]
table("Detector, ablation and baseline on the 5G-CGAD packet captures. Labels are per scenario, so the flagged "
      "fraction of an attack capture is not a recall. R2 in strict mode; core addresses 10.42.0.64 and 10.42.0.208.",
      ["Scenario", "GTP-U packets", "Detector flagged (rules)", "Ablation", "Baseline", "Most common T-PDU forms"],
      ext_rows, [Cm(3.6), Cm(2.0), Cm(2.8), Cm(1.6), Cm(1.6), Cm(4.4)], size=8,
      note=("Not scored: " + ", ".join(missing_scen) + ".") if missing_scen else None)

# ---- 7.7 live -------------------------------------------------------------------------
Hd("7.7. Live runs", 2)
P(f"Across runs S1–S4 the injector sent {n(live_sent)} packets, every one was captured at the sensor in the order "
  "generated, and tcpdump reported no kernel drop at any capture point. The live detector detected all "
  f"{n(live_tp)} attack packets and raised nothing on the {n(live_tn)} benign packets or on the {n(live_bg)} GTP-U "
  f"packets of the three UEs' own traffic (Table 11). Its per-packet decisions agreed with an offline pass over the "
  f"same corpus on {n(live_agree)} of {n(live_of)} packets. The two differences are the first two packets of S2, both "
  "TEID re-sourcing packets. An offline pass over the corpus alone starts with an empty table, so the rogue source "
  "became the owner and both were missed, the cold-start case of the unseen-TEID blind spot; the live detector had "
  "already seen the UE's own packets on that TEID from the gNB and flagged both.")
trow = []
for r in RUNS:
    v = live[r]
    cv = v["live_detector"]["confusion_vs_labels"]
    ag = v["live_detector"]["per_packet_agreement_with_offline"]
    trow.append([r, "None" if r == "P1" else "UL, QFI 1", f"{n(v['corpus']['malicious'])} / {n(v['corpus']['benign'])}",
                 n(cv["tp"]), n(cv["fn"]), n(cv["fp"]), f"{n(v['live_detector']['background_packets'])} (0)",
                 f"{n(ag['agree'])} / {n(ag['of'])}", n(v["n3_capture"]["tcpdump"]["dropped_by_kernel"])])
table("Live runs. UE packets are the GTP-U packets of the three emulated subscribers' own traffic during the run "
      "(findings in parentheses). Agreement compares live and offline per-packet decisions.",
      ["Run", "Session Container", "Attack / benign", "Detected", "Missed", "False positives", "UE packets", "Agreement", "Kernel drops"],
      trow, [Cm(1.1), Cm(2.1), Cm(2.0), Cm(1.6), Cm(1.4), Cm(1.6), Cm(2.0), Cm(2.2), Cm(1.6)], size=8)
P(f"The UPF's treatment differed by class (Table 12). It decapsulated and forwarded to its TUN device every "
  "TEID re-sourcing, SCTP, PFCP and inner-to-core packet, together with the benign packets. It forwarded none of the "
  f"{n(bare_gen)} bare-nested packets: its log recorded 'Invalid packet [IP version:3, …]' for them, that is, it read "
  "the first octet of the nested header (0x30) as an IP header with version 3. Without a PDU Session Container (run "
  "P1), the UPF answered the injected packets with Error Indications and forwarded none of them, while the detector "
  "scored them as in the other runs. The re-sourced packets, sent from an address that is not the gNB's, were "
  "accepted because the UPF does not check the source of a G-PDU against the gNB it negotiated the tunnel with.")
upf_rows = [["Benign and TEID re-sourcing (shared T-PDU)", f"{n(by_cls_total['benign'])} + {n(by_cls_total['teid_spoof'])}", n(upf["benign+teid_spoof"][1]), "Forwarded"],
            ["Bare nesting", n(bare_gen), n(bare_seen), "Rejected: invalid IP version 3"],
            ["Inner SCTP (protocol 132)", n(upf["ngap_smuggle"][0]), n(upf["ngap_smuggle"][1]), "Forwarded"],
            ["Inner UDP to PFCP port 8805", n(upf["pfcp_smuggle"][0]), n(upf["pfcp_smuggle"][1]), "Forwarded"],
            ["Inner TCP to a core address", n(upf["inner_to_core"][0]), n(upf["inner_to_core"][1]), "Forwarded"]]
table("Treatment by the Open5GS 2.8.0 UPF of the packets injected in runs S1–S4.",
      ["Class", "Sent", "Seen on the UPF's TUN device", "Treatment"],
      upf_rows, [Cm(5.6), Cm(2.4), Cm(3.4), Cm(4.6)])

# ---- 7.8 cost --------------------------------------------------------------------------
Hd("7.8. Processing cost", 2)
P(f"The mean service time per packet, dissection and rule evaluation together, was {lat1['mean_us']:.1f} µs over "
  f"{lat1['reps']} passes (standard deviation of the pass means {lat1['mean_of_runs_sd_us']:.1f} µs; median "
  f"{lat1['p50_us']:.1f} µs, 95th percentile {lat1['p95_us']:.1f} µs, 99th percentile {lat1['p99_us']:.1f} µs), or "
  f"about {n(round(lat1['pkts_per_s'], -2))} packets/s on one thread; a second run gave {lat2['mean_us']:.1f} µs. "
  f"Under sustained offered load the live detector processed every packet up to {n(max_lossfree)} packets/s, at "
  f"{cpu_lossfree:.0f}% mean CPU (Fig. 5). Above that it saturated at about "
  f"{n(round(sum(sat_pps) / len(sat_pps), -1))} packets/s, losing "
  f"{', '.join(pct(r[3]) for r in lossy[:-1])} and {pct(lossy[-1][3])} of the packets offered at "
  f"{', '.join(n(r[0]) for r in lossy[:-1])} and {n(lossy[-1][0])} packets/s. Peak resident memory stayed below "
  f"{math.ceil(peak_mib)} MiB. Live capacity is about half of what the offline service time implies, since the "
  "offline timing excludes packet capture, which the live path pays for. These figures describe a Python prototype "
  "on two virtual CPUs, not a production design.")
figure("fig5_load", "Sustained offered load. Packets processed per second by the live detector against packets offered "
       f"per second, {secs} s per rate, with mean CPU use and the fraction of packets lost.", width=Cm(12.5))

# --------------------------------------------------------------------------- #
# 8. Discussion
# --------------------------------------------------------------------------- #
Hd("8. Discussion")
Hd("8.1. A visibility gap, not a parsing defect", 2)
P("The tools we measured behave as designed: they decode what the first payload octet announces and report anything "
  "else generically. The consequence for monitoring is that bare nesting is indistinguishable, in their default "
  "output, from the non-IP payloads of Ethernet and Unstructured sessions. Recovering the T-PDU from the outer "
  "header's own octets closes that gap. The gate and the structural check keep the price low: on the inputs we "
  f"measured, including {n(2 * N_COL)} random payloads"
  + (f" and {n(ext['benign']['gtpu_packets'])} benign GTP-U packets from another testbed" if "benign" in ext and ext_flag("benign") == 0 else "")
  + ", recovery added detections and no false positives.")
Hd("8.2. What the UPF does with each construction", 2)
P("The live runs add a dimension that detector-only evaluations omit. Open5GS 2.8.0 discarded bare-nested packets "
  "as invalid IP, so in this implementation bare nesting is not a delivery path; it is evidence that someone on N3 "
  "is composing tunnel headers, or probing for parser defects of the kind disclosed for an earlier release "
  "[@salim1]. The constructions the UPF did forward are the ones that reach further: packets re-sourced from an "
  "address that is not the gNB's, inner SCTP and PFCP datagrams, and packets addressed to core functions all "
  "arrived on the UPF's TUN device. The bare case also illustrates the gap between a monitor's interpretation and an "
  "endpoint's that Handley et al. described for intrusion detection in general [@handley]: the same octets were a "
  "nested tunnel to the detector and a malformed IP packet to the UPF. Other UPF implementations may treat them "
  "differently, which is why a monitor should not assume what the endpoint will do.")
Hd("8.3. Operating the detector", 2)
P("Three settings matter in practice. R2 needs an accurate list of gNB addresses: without it, handover produced "
  "false positives in the development corpus, and with it a rogue that forges a listed address is not detected. R4 "
  "needs the core addresses that subscriber traffic must never reach; an omitted address silently disables the rule "
  "for that function. The bounded R2 table protects the sensor's memory, but a flood of new TEIDs can evict genuine "
  "entries, which is itself an evasion route; eviction counts are reported so that such pressure is visible. The "
  "detector is complementary to inline filters [@abdul,@narasimha]: a passive sensor cannot block, but it costs "
  "nothing on the forwarding path and its false positives do not drop sessions.")

# --------------------------------------------------------------------------- #
# 9. Limitations
# --------------------------------------------------------------------------- #
Hd("9. Limitations and threats to validity")
P("**Inputs.** The synthetic corpora and the specification-derived packets were written by the authors. The "
  "generator shares its class definitions with the rules, so the synthetic results are consistency checks; the "
  "specification-derived packets are independent of the generator but not of the authors' understanding of the "
  "protocol. We know of no public capture that contains bare nesting, and the external dataset's nested scenario is "
  "IP-wrapped, so recovery of the bare form has been measured only on packets we generated.")
P("**Dependence between packets.** Packets within a seed share generator state, and each live corpus repeats six "
  "distinct datagrams. Packet-level intervals are therefore conditional on these inputs and do not describe a "
  "population of networks or attackers.")
P("**Reachability.** Bare nesting needs an on-path position on N3 or a session type that does not restrict the "
  "payload to IP. Neither Ethernet nor Unstructured sessions were exercised, and whether a network lets such "
  "payloads reach N3 as bare nesting is untested.")
P("**Design limits.** Recovery is single-level, and junk after a nested message defeats the length gate; both were "
  "measured. An adversary who knows the gate could build other nested packets that pass a downstream parser but not "
  "the gate. R2 binds the first source it sees and has no notion of TEID enumeration; R3 is keyed on protocol "
  "numbers and ports; R4 depends on configuration.")
P("**Environment.** The live results come from one core implementation and one RAN emulator, with one gNB, three UEs "
  "on IPv4 sessions, no mobility and no roaming. The external captures come from another emulated testbed, not an "
  "operator network. Comparator outcomes are specific to the releases, default configurations and ruleset snapshot "
  "we ran; tuned rule sets and commercial products were not measured. Timing describes one host and a Python "
  "prototype.")

# --------------------------------------------------------------------------- #
# 10. Conclusion
# --------------------------------------------------------------------------- #
Hd("10. Conclusion")
P("A GTP-U header placed directly after the outer header is invisible to the default dissection of Scapy, Wireshark "
  "and Zeek, which choose a G-PDU's inner protocol from its first octet. Pinned releases of Zeek, Suricata and tshark "
  "reported none of the bare framings we wrote from the specifications as a nested tunnel, and their output could not "
  "be told apart from benign non-IP payloads. Recovering the T-PDU from the outer Length field and extension-header "
  "chain, behind a gate on the GTP-U header and a structural check on the inner packet, restores detection: recovery "
  "alone accounts for every bare-nested detection on the held-out seeds, the detector flagged "
  f"{lab('engine', 'bare_in_scope')['any']} of {lab('engine', 'bare_in_scope')['n']} specification-derived bare-nested "
  "packets with no false positive on hard negatives or random payloads, and two-level nesting and trailing junk "
  "remain measured blind spots. In an isolated Open5GS 2.8.0 core, the live detector matched every labelled packet "
  "while the UPF rejected bare nesting and forwarded the other attack classes.")
P("Four directions follow. Bare nesting should be sought in operator traffic, or produced on a testbed that supports "
  "Unstructured sessions, to test recovery on data we did not generate. A feed of allocated TEIDs from the session "
  "management function would close the unseen-TEID blind spot and support a rule for TEID enumeration. The UPF "
  "measurements should be repeated on other implementations. And the same reading of dissector dispatch applies to "
  "other tunnelling protocols that allow nesting.")

# --------------------------------------------------------------------------- #
# End matter
# --------------------------------------------------------------------------- #
Hd("Ethics and responsible use")
P("All experiments that involve generated attack traffic ran inside an isolated laboratory on a host under the "
  "authors' control. Both container networks were internal, host firewall rules dropped any lab-addressed packet on "
  "the uplink, and the uplink capture recorded no lab-addressed frame in any run; no generated traffic left the "
  "laboratory. The test network used mobile country code 999, which is reserved for internal use. The 5G-CGAD "
  "captures were used under their CC BY 4.0 licence and contain only emulated subscribers. The released sender "
  "refuses destinations outside private address ranges. Generating GTP-U abuse traffic against an operator's network "
  "without authorisation is unlawful in most jurisdictions; it was not done, attempted or intended in this work.")
Hd("Declaration of competing interest")
P("The authors declare that they have no known competing financial interests or personal relationships that could "
  "have appeared to influence the work reported in this paper.")
Hd("Declaration of generative AI and AI-assisted technologies in the writing process")
P("During the preparation of this work the authors used Claude Code (Anthropic) and Codex (OpenAI) to help write and "
  "test software, run the experiments, analyse the results and draft and edit the text. After using these tools, the "
  "authors reviewed and edited the content as needed and take full responsibility for the content of the "
  "publication.")
Hd("Data availability")
P(f"The detector, testbed, generator, test-packet builder, evaluation scripts and the result files of every "
  f"experiment reported here are available at {REPO_URL} under the MIT licence. The 5G-CGAD captures are available "
  "from the University of Oulu [@cgad].")

Hd("References")
unused = [k for k in REFS if k not in ORDER]
if unused:
    raise SystemExit(f"uncited references: {unused}")
for i, k in enumerate(ORDER, 1):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.left_indent = Cm(0.8)
    p.paragraph_format.first_line_indent = Cm(-0.8)
    p.paragraph_format.space_after = Pt(2)
    r = p.add_run(f"[{i}]\t{REFS[k]}")
    r.font.size = Pt(9.5)

# --------------------------------------------------------------------------- #
# Consistency checks on the finished text
# --------------------------------------------------------------------------- #
body = "\n".join(p.text for p in doc.paragraphs)
for kind, total in (("Table", TABNO[0]), ("Fig.", FIGNO[0])):
    seen = [int(m) for m in re.findall(rf"{re.escape(kind)} (\d+)", body)]
    assert seen and max(seen) <= total, (kind, max(seen), total)
    firsts = []
    for m in seen:
        if m not in firsts:
            firsts.append(m)
    assert firsts == sorted(firsts), (kind, firsts)
doc.core_properties.title = TITLE
doc.core_properties.author = "Joseph Kwabena Fiagbor and Oliver Kornyo"
doc.save(OUT)
print(json.dumps({"out": str(OUT), "tables": TABNO[0], "figures": FIGNO[0], "references": len(ORDER),
                  "abstract_words": ABS_WORDS, "body_words": WORDS[0], "external_scenarios": n_scen,
                  "missing": MISSING}, indent=1))
