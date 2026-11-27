#!/usr/bin/env bash
# Service time and sustained offered load on an otherwise idle host.
#   scripts/timing.sh OUT_DIR "RATES" [SECONDS]
# Long-running evaluations (external captures, collision analysis) are paused
# with SIGSTOP for the duration and resumed afterwards; load is recorded before
# and after.
set -u
OUT=$(realpath -m "$1"); RATES=$2; SECS=${3:-30}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PY=${PY:-python3}
mkdir -p "$OUT"
PIDS=$(pgrep -f 'external_5gcgad[.]py|gate_collision[.]py' | tr '\n' ' ')
echo "paused: $PIDS" > "$OUT/paused.txt"
[ -n "$PIDS" ] && kill -STOP $PIDS
trap '[ -n "$PIDS" ] && kill -CONT $PIDS; echo "resumed $(date -u +%FT%TZ)" >> "$OUT/paused.txt"' EXIT
sleep 10
{ date -u +%FT%TZ; uptime; docker ps --format '{{.Names}}'; } > "$OUT/load_before.txt"
( cd "$ROOT" && "$PY" eval/latency.py --reps 5 --out "$OUT/latency.json" ) > "$OUT/latency.log" 2>&1
sudo -E PY="$PY" bash "$ROOT/scripts/sustained_load.sh" "$OUT/sustained" "$ROOT/detector" "$RATES" "$SECS" > "$OUT/sustained.log" 2>&1
sudo chown -R "$(id -u):$(id -g)" "$OUT"
{ date -u +%FT%TZ; uptime; } > "$OUT/load_after.txt"
