# gtp-abuse-detector

Passive detection of GTP-U tunnel abuse in the 5G user plane, including **bare-nested GTP-U**: a second GTP-U header placed directly after the outer header, which the default dissection of Scapy, Wireshark and Zeek never decodes as a tunnel.

This repository holds the detector, an isolated Open5GS/UERANSIM testbed, the evaluation scripts, the result files of every experiment and the manuscript built from them:

> J. K. Fiagbor, O. Kornyo, *Detecting bare-nested GTP-U tunnels that packet dissectors do not decode* ([`paper/manuscript.pdf`](paper/manuscript.pdf)).

## How it works

The detector reads GTP-U on N3 and evaluates four rules on every packet:

| Rule | Condition |
|---|---|
| R1 nested tunnel | A GTP header decoded or recovered from the T-PDU whose own T-PDU is a structurally valid IP datagram |
| R2 TEID re-sourcing | A (receiving address, TEID) pair arrives from a source other than the first one seen; a gNB allowlist covers handover |
| R3 control-plane transport | Inner SCTP (IPv4 or IPv6), or inner UDP to 8805 (PFCP), 2123 (GTP-C) or 2152 (GTP-U) |
| R4 inner-to-core | Inner IPv4 or IPv6 destination in the configured set of core addresses |

The T-PDU is located from the outer header's own octets: past the optional fields and the extension-header chain (the PDU Session Container on N3), and bounded by the outer Length field. A layer the dissector decoded is used only if it is GTP, or IP that passes a structural check (header length, total length, checksum for IPv4; payload length for IPv6). Otherwise the octets are recovered and classified as IP, as a nested GTP-U header behind a byte-level gate (version, message type, self-consistent Length), or as opaque. See [`detector/rules.py`](detector/rules.py) and Section 5 of the paper.

## Layout

| Path | Contents |
|---|---|
| `detector/` | Rule engine (`rules.py`), offline/live CLI (`gtpu_detector.py`), metrics, decoded-layer baseline, unit tests |
| `attacker/` | Seeded corpus generator with per-packet labels, benign traffic model, evasion suite, lab-only N3 sender |
| `eval/` | Development benchmark, held-out seeds, timing, comparator captures; `eval/experiments/` holds the test-packet builder, three-arm scoring, random-payload analysis, external-capture evaluator, live-run join and summaries |
| `core/`, `ran/`, `dn/`, `docker-compose.yml`, `.env` | Isolated lab: Open5GS 2.8.0, UERANSIM v3.2.6, lab-local data network, detector in the core's namespace, N3 injector |
| `scripts/` | Host setup, lab bring-up with isolation checks, egress guard, live runs, offline pipeline, comparators, external data, timing |
| `results/` | Result files behind every number in the paper ([`results/README.md`](results/README.md)) |
| `paper/` | Manuscript, figures, their builders, highlights and cover letter |

## Quick start (offline: no 5G core, no root)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install scapy==2.7.0 pytest
make test                    # unit tests (64)
make eval                    # development benchmark -> eval/RESULTS.md
python3 detector/gtpu_detector.py pcap --file results/offline/fixtures/spec_fixtures.pcap --json | head
```

## Reproducing the paper

| Result (paper) | Command | Output | Time |
|---|---|---|---|
| Unit tests, benchmark, held-out seeds, ablation, cross-version streams, test packets, random payloads (Tables 6–9, Fig. 4) | `make offline` | `work/offline/` | 15–40 min |
| Zeek, Suricata, tshark (Table 5) | `make comparators` | `work/comparators/` | ~20 min, Docker |
| 5G-CGAD captures (Table 10) | `make fetch-data external` | `work/external/` | ~7 GB, several hours |
| Live runs and UPF treatment (Tables 11–12) | `make build lab-up live` | `work/lab/` | ~1 h with image builds |
| Service time and sustained load (Fig. 5) | `make timing` | `work/timing/` | ~10 min |
| Figures and manuscript | `make paper` | `paper/` | 1 min |

`scripts/host_setup.sh` prepares an Ubuntu 24.04 host with every tool used. The paper's live, external and timing results come from an Amazon EC2 m7i-flex.large instance (2 vCPUs, Ubuntu 24.04.5); the offline results are deterministic and give identical counts on x86-64 and arm64. Set `PY=` to the Python environment that has the pinned packages.

## Live lab and safety

The lab runs entirely on one host. Both Docker networks are `internal: true` (no NAT, no route off the host); subscriber traffic terminates at the lab-local data network; `scripts/egress_guard.sh` drops and counts any lab-addressed packet on the uplink, and `scripts/lab_up.sh` and `scripts/live_run.sh` record isolation evidence and abort if a check fails. The injector (`attacker/replay.py`) refuses destinations outside the private lab ranges.

The generator produces abusive GTP-U packets for evaluating detection in this isolated lab only. Do not point it at any network you do not own or are not explicitly authorised to test; doing so against an operator's network is unlawful in most jurisdictions.

## Licence

MIT (see [`LICENSE`](LICENSE)). The 5G-CGAD captures are distributed by the University of Oulu under CC BY 4.0 (doi:10.23729/fd-b9459ea4-88a7-35c2-992e-f178a294c12d) and are not included here.
