#!/usr/bin/env bash
# Sustained offered-load test of the live detector.
#
#   sudo -E scripts/sustained_load.sh OUT_DIR DETECTOR_DIR "250 500 1000 ..." [SECONDS]
#
# A veth pair with one end in a dedicated network namespace carries a replay
# of the seed-1337 corpus (Ethernet frames) at fixed packet rates. The detector
# runs in live mode on the namespace end. For each rate the script records
# packets offered (tcpreplay), packets processed (detector final report),
# loss, mean CPU (pidstat) and peak resident memory (VmHWM). Run on an
# otherwise idle host; traffic never leaves the veth pair.
set -u
set -m   # job control: background jobs must not ignore SIGINT (non-interactive shells ignore it otherwise)
OUT=$(realpath -m "$1"); DET=$(realpath "$2"); RATES=$3; SECS=${4:-30}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PY=${PY:-python3}
NS=gtpbench; mkdir -p "$OUT"
ip netns del $NS 2>/dev/null; ip link del veth-host 2>/dev/null
ip netns add $NS
ip link add veth-host type veth peer name veth-ns
ip link set veth-ns netns $NS
ip link set veth-host up; ip netns exec $NS ip link set veth-ns up; ip netns exec $NS ip link set lo up
# Corpus as Ethernet frames
"$PY" - "$ROOT" "$OUT/corpus_eth.pcap" <<'PY'
import os, sys
root, out = sys.argv[1:3]
for sub in ("eval", "detector", "attacker"):
    sys.path.insert(0, os.path.join(root, sub))
from scapy.all import Ether, wrpcap
import benchmark
pk, _l, _c = benchmark.build_corpus(1337, 600, 120)
wrpcap(out, [Ether(src="02:00:00:00:00:20", dst="02:00:00:00:00:10") / p for p in pk])
print(len(pk))
PY
N=$(ip netns exec $NS true; "$PY" -c "from scapy.all import rdpcap; print(len(rdpcap('$OUT/corpus_eth.pcap')))")
echo "rate	offered	processed	loss	loss_frac	cpu_mean	vmhwm_kb	tcpreplay_rate" > "$OUT/results.tsv"
for r in $RATES; do
  total=$(( r * SECS )); loops=$(( (total + N - 1) / N ))
  ip netns exec $NS "$PY" "$DET/gtpu_detector.py" live --iface veth-ns --port 2152 \
     --core-ips 10.10.10.10,10.10.10.11 --gnb-ips 10.10.10.20,10.10.10.21 \
     --json --metrics-out "$OUT/metrics_$r.json" > "$OUT/detector_$r.out" 2> "$OUT/detector_$r.err" &
  DPID=$!; sleep 4
  pidstat -h -u -p $DPID 1 > "$OUT/pidstat_$r.txt" 2>&1 &
  PS=$!
  tcpreplay -q -i veth-host --pps "$r" --loop "$loops" --limit "$total" "$OUT/corpus_eth.pcap" > "$OUT/tcpreplay_$r.txt" 2>&1
  sleep 5                                    # let the socket backlog drain
  hwm=$(awk '/VmHWM/{print $2}' /proc/$DPID/status)
  hb=$(grep '"type": "heartbeat"' "$OUT/detector_$r.out" | tail -1 | "$PY" -c "import json,sys; print(json.loads(sys.stdin.read() or '{}').get('packets_seen','NA'))")
  kill $PS 2>/dev/null; kill -INT $DPID
  for i in $(seq 1 20); do kill -0 $DPID 2>/dev/null || break; sleep 0.5; done
  kill -0 $DPID 2>/dev/null && { kill -KILL $DPID; echo "rate $r: detector killed after SIGINT timeout" >> "$OUT/notes.txt"; }
  wait $DPID 2>/dev/null
  proc=$("$PY" -c "import json; print(json.load(open('$OUT/metrics_$r.json'))['packets_seen'])" 2>/dev/null || echo "$hb")
  grep -v '"type": "finding"' "$OUT/detector_$r.out" > "$OUT/detector_$r.heartbeats" ; rm -f "$OUT/detector_$r.out"
  rate_line=$(grep -oE 'Rated: [0-9.]+ Bps, [0-9.]+ Mbps, [0-9.]+ pps' "$OUT/tcpreplay_$r.txt" | head -1)
  cpu=$(awk '!/^#/ && NF>8 {s+=$8; n++} END {if (n) printf "%.1f", s/n; else print "NA"}' "$OUT/pidstat_$r.txt")
  loss=$(( total - ${proc/NA/0} ))
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$r" "$total" "$proc" "$loss" "$(echo "scale=4; $loss / $total" | bc)" "$cpu" "$hwm" "$rate_line" | tee -a "$OUT/results.tsv"
done
ip netns del $NS; ip link del veth-host 2>/dev/null
lscpu > "$OUT/lscpu.txt"; "$PY" -c 'import sys,scapy;print(sys.version.split()[0],scapy.__version__)' > "$OUT/env.txt"
