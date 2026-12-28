# gtp-abuse-detector

Passive detection of GTP-U tunnel abuse on the 5G N3 interface, with a focus on
**bare-nested GTP-U**: a second GTP-U header placed directly after the outer
header and its extensions, which the default dissection of Scapy, Wireshark,
Zeek, Suricata and Snort 3 does not decode as a tunnel.

This repository holds the rule engine, an isolated Open5GS/UERANSIM testbed, a
seeded labelled-corpus generator, the offline/live/comparator evaluation, and
the result files behind every reported number.

## How it works

The detector reads GTP-U on N3 and evaluates five rules per packet:

| Rule | Condition |
|------|-----------|
| R1 | A nested GTP-U header with a consistent length; **primary** if its own T-PDU is a structurally valid IP datagram, **low** otherwise (includes an empty nested G-PDU) |
| R2 | A non-zero TEID in a G-PDU or End Marker arrives at the same receiver from a new, unlisted source (a gNB allowlist covers handover) |
| R3 | The inner IP destination is a configured core address and the transport is SCTP, or UDP to 2123/2152/8805 |
| R4 | The inner IPv4/IPv6 destination is in the configured core-address set |
| R5 | A failed inner IPv4 header checksum, or a valid checksum with total length below header length (low-severity) |

The T-PDU is located from the outer header's own octets — past the optional
fields and the extension-header chain (the PDU Session Container on N3) and
bounded by the outer Length field. A dissector-decoded layer is trusted only if
it is GTP, or IP that passes a structural check; otherwise the octets are
recovered and classified behind a byte-level gate. See `detector/rules.py`.

## Layout

| Path | Contents |
|------|----------|
| `detector/` | Rule engine (`rules.py`), offline/live CLI (`gtpu_detector.py`), metrics, baselines, unit tests |
| `attacker/` | Seeded labelled-corpus generator, benign traffic model, evasion suite, lab-only N3 injector |
| `eval/` | Benchmark, held-out seeds, timing, comparator captures; `eval/experiments/` holds the test-packet builder, scoring, random-payload and external-capture evaluators |
| `core/`, `ran/`, `dn/`, `docker-compose.yml`, `.env` | Isolated lab: Open5GS 2.8.0, UERANSIM 3.2.6, lab-local data network, N3 injector |
| `scripts/` | Host setup, lab bring-up with isolation checks, egress guard, live/offline pipelines, comparators |
| `results/` | Result files behind every number ([`results/README.md`](results/README.md)) |

## Quick start (offline: no 5G core, no root)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install scapy==2.7.0 pytest
make test     # unit tests
make eval     # development benchmark -> eval/RESULTS.md
python3 detector/gtpu_detector.py pcap --file results/offline/fixtures/spec_fixtures.pcap --json | head
```

See **[TESTING.md](TESTING.md)** for the full command set (offline, comparators,
external dataset, isolated live lab, second-UPF interoperability, timing) and the
expected outputs.

## Isolated live lab and safety

The lab runs on one host. Both Docker networks are `internal: true` (no NAT, no
route off the host); subscriber traffic terminates at the lab-local data
network; `scripts/egress_guard.sh` drops and counts any lab-addressed packet on
the uplink, and `scripts/lab_up.sh` / `scripts/live_run.sh` record isolation
evidence and abort on failure. The injector (`attacker/replay.py`) refuses any
destination outside the private lab ranges.

The generator produces abusive GTP-U only for evaluating detection inside this
isolated lab. Do not point it at any network you do not own or are not
authorised to test; doing so against an operator is unlawful in most
jurisdictions.

## Licence

MIT (see [`LICENSE`](LICENSE)). The 5G-CGAD captures are distributed by the
University of Oulu under CC BY 4.0
(doi:10.23729/fd-b9459ea4-88a7-35c2-992e-f178a294c12d) and are not included here.
