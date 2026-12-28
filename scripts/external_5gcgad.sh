#!/usr/bin/env bash
# Score the 5G-CGAD packet captures with three arms (engine, recovery-disabled
# ablation, decoded-layer baseline), a structural census of every T-PDU and a
# per-packet record of each flagged frame.
#   scripts/external_5gcgad.sh DATA_DIR OUT_DIR [SCENARIO ...]
set -u
D=$1 OUT=$2; shift 2
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PY=${PY:-python3}
CORE=10.42.0.64,10.42.0.208           # core addresses identified from the captures (R4)
mkdir -p "$OUT/logs"
declare -A SRC=(
  [encapsulation]="$D/gtp_encapsulation/**/*.pcap"
  [malformed]="$D/gtp_malformed/**/*.pcap"
  [bruteforce_gpdu]="$D/brute_force_attack/pcap_files_g_pdu_messages/*.pcap"
  [bruteforce_multi]="$D/brute_force_attack/pcap_files_multi_gtp_u_messages/*.pcap"
  [intraupf]="$D/intra_upf_dos_attack/**/*.pcap"
  [ddos]="$D/ddos_attack/**/*.pcap"
  [benign]="$D/benign_traffic.tar.xz"
)
ORDER=${*:-intraupf encapsulation malformed bruteforce_gpdu benign ddos bruteforce_multi}
for s in $ORDER; do
  lab=attack; [ "$s" = benign ] && lab=benign
  t0=$(date -u +%FT%TZ)
  /usr/bin/time -v "$PY" "$ROOT/eval/experiments/external_5gcgad.py" --label $lab --core-ips $CORE \
    --source "${SRC[$s]}" --out "$OUT/5gcgad_$s.json" --flagged "$OUT/5gcgad_$s.flagged.jsonl" \
    > "$OUT/logs/$s.stdout" 2> "$OUT/logs/$s.stderr"
  echo "$t0 $s exit=$? end=$(date -u +%FT%TZ)" >> "$OUT/logs/runs.log"
done
echo "done $(date -u +%FT%TZ)" >> "$OUT/logs/runs.log"
