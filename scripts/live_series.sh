#!/usr/bin/env bash
# The live series reported in the paper: one run without and four with the UL
# PDU Session Container, each on the uplink TEID of a registered subscriber.
#   scripts/live_series.sh OUT_DIR      (after scripts/lab_up.sh)
set -u
OUTROOT=$(realpath -m "$1"); mkdir -p "$OUTROOT"
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
run() { bash scripts/live_run.sh "$@" >> "$OUTROOT/session.log" 2>&1; echo "$(date -u +%FT%TZ) $1 exit=$?" | tee -a "$OUTROOT/session.log"; }
echo "$(date -u +%FT%TZ) series start (P = plain outer header, S = UL PDU Session Container, QFI 1)" | tee -a "$OUTROOT/session.log"
PSC=0 run P1 2026 auto 400 100 "$OUTROOT"
PSC=1 run S1 2026 auto 400 100 "$OUTROOT"
PSC=1 run S2 4242 auto 600 200 "$OUTROOT"
PSC=1 run S3 7001 auto 400 100 "$OUTROOT"
PSC=1 run S4 7003 auto 400 100 "$OUTROOT"
echo "$(date -u +%FT%TZ) series done" | tee -a "$OUTROOT/session.log"
