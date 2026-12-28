# Testing guide

Every number in the paper is reproducible from this repository. Targets are in
the `Makefile`; set `PY=` to a Python with the pinned packages if needed.

## 0. Environment

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install scapy==2.7.0 pytest
```

The offline results are deterministic and give identical counts on x86-64 and
arm64. The live, external and timing results in the paper came from an Ubuntu
24.04 host.

## 1. Unit tests

```bash
make test        # cd detector && python -m pytest tests/ -q
```

## 2. Offline evaluation (no 5G core, no root)

```bash
make eval        # development benchmark (seeds 1337,1-4) -> eval/RESULTS.md
make offline     # every offline experiment -> work/offline
                 # benchmark, held-out seeds, ablation, cross-version (Scapy 2.4.4 via Docker),
                 # specification-derived test packets, random payloads
```

Spot-check a single decision:

```bash
python3 detector/gtpu_detector.py pcap \
  --file results/offline/fixtures/spec_fixtures.pcap --json | head
```

## 3. Default and configured comparators (Docker)

```bash
make comparators   # Zeek, Suricata and tshark on the class captures and test packets
```

## 4. External dataset — 5G-CGAD (~7 GB download)

```bash
make fetch-data external   # download + verify, then score -> work/external
```

## 5. Isolated live lab (Linux host, Docker >= 28.1, /dev/net/tun, sudo)

```bash
make build          # build lab images
make lab-up         # start the lab, record isolation evidence -> work/lab
make live           # the live runs -> work/lab/runs
make timing         # service time + sustained load -> work/timing
make lab-down ARGS=--clean
```

Each live run injects a seeded labelled corpus from a separate host on the N3
segment and records, per packet, what reached N3, the UPF tunnel interface and
N6, plus the live and offline detector decisions
(`eval/experiments/live_join.py`).

## 6. Second UPF (OpenAirInterface) interoperability

Open5GS requests generic outer-header removal (value 6) on the ordinary uplink
rule; the OAI user-space datapath requires the IPv4-specific value (0). With the
IPv4-specific setting OAI forwards ordinary IPv4 traffic (600/600 echoes); with
the generic setting it forwards none. A labelled bare-nesting injection into the
OAI user plane reaches N3 but is not placed on the tunnel interface — the same
result as Open5GS. The one-line SMF change and the run scripts are documented in
the release supplement.

## Expected high-level results

- Unit tests: all pass under Scapy 2.7.0 (and 2.4.4 in the Docker cross-check).
- Development benchmark: all seeded attacks detected; no benign false alert.
- Test packets: strict R1 finds the in-scope bare cases and flags no hard
  negative; the low rule adds the nested-header-without-IP cases.
- 5G-CGAD benign: no finding on 6,218,456 IPv4 G-PDUs.
