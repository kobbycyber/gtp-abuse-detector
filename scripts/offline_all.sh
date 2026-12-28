#!/usr/bin/env bash
# Every offline experiment reported in the paper, for this tree.
#
#   scripts/offline_all.sh OUT_DIR
#
# Steps run under the repository's Python + Scapy 2.7.0 environment ($PY) and,
# where noted, under Ubuntu 22.04's packaged Python 3.10 + Scapy 2.4.4 in a
# container ($S244_IMAGE, built on first use). Each step records its command,
# exit status, duration and output. Nothing is sent on any network.
set -u
OUT=$(realpath -m "$1"); mkdir -p "$OUT/logs" "$OUT/xversion"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PY=${PY:-python3}
S244=${S244_IMAGE:-gtp-py310-scapy244}
LOG=$OUT/steps.tsv; : > "$LOG"
step() {  # step NAME CMD...
  local name=$1; shift
  local t0 s0 rc; t0=$(date -u +%FT%TZ); s0=$(date +%s.%N)
  "$@" > "$OUT/logs/$name.out" 2> "$OUT/logs/$name.err"; rc=$?
  printf '%s\t%s\t%s\t%.1f\t%s\n' "$name" "$rc" "$t0" "$(echo "$(date +%s.%N) - $s0" | bc)" "$*" >> "$LOG"
  echo "[$name] exit=$rc"
}
if ! docker image inspect "$S244" >/dev/null 2>&1; then
  printf 'FROM ubuntu:22.04\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 python3-scapy python3-pytest && rm -rf /var/lib/apt/lists/*\n' \
    | docker build -q -t "$S244" - > "$OUT/logs/build-s244.out" 2>&1
fi
D244() { docker run --rm --network none -v "$OUT":"$OUT" -v "$ROOT":"$ROOT":ro -w "$1" "$S244" "${@:2}"; }
{ "$PY" -c 'import platform,sys,scapy;print(platform.platform(),"python",sys.version.split()[0],"scapy",scapy.__version__)'
  D244 "$ROOT" python3 -c 'import platform,sys,scapy;print(platform.platform(),"python",sys.version.split()[0],"scapy",scapy.__version__)'; } > "$OUT/env.txt" 2>&1

# ---- unit tests -------------------------------------------------------------------
step tests_s270 bash -c "cd '$ROOT/detector' && PYTHONDONTWRITEBYTECODE=1 '$PY' -m pytest tests/ -q -p no:cacheprovider -rA"
step tests_s244 D244 "$ROOT/detector" sh -c 'PYTHONDONTWRITEBYTECODE=1 python3 -m pytest tests/ -q -p no:cacheprovider'

# ---- development benchmark and held-out seeds ---------------------------------------
step benchmark bash -c "cd '$ROOT' && '$PY' eval/benchmark.py --seeds 1337,1,2,3,4 --benign 600 --per-class 120 --metrics-out '$OUT/benchmark.json'"
step heldout_plain bash -c "cd '$ROOT' && '$PY' eval/heldout.py --out '$OUT/heldout_plain.json'"
step heldout_ext bash -c "cd '$ROOT' && '$PY' eval/heldout.py --realistic-outer --out '$OUT/heldout_ext.json'"
step arms_plain bash -c "cd '$ROOT' && '$PY' eval/experiments/heldout_arms.py --out '$OUT/heldout_plain_arms.json'"
step arms_ext bash -c "cd '$ROOT' && '$PY' eval/experiments/heldout_arms.py --realistic-outer --out '$OUT/heldout_ext_arms.json'"

# ---- finding streams under Scapy 2.7.0 and 2.4.4 ------------------------------------
: > "$OUT/xversion.tsv"
for c in dev1337 held101_ext; do
  step "xversion_${c}_s270" bash -c "'$PY' '$ROOT/eval/experiments/xversion_dump.py' --tree '$ROOT' --corpus $c > '$OUT/xversion/$c.scapy270.jsonl'"
  step "xversion_${c}_s244" D244 "$ROOT" sh -c "python3 '$ROOT/eval/experiments/xversion_dump.py' --tree '$ROOT' --corpus $c > '$OUT/xversion/$c.scapy244.jsonl'"
  printf '%s\tfindings=%s\tscapy270=%s\tscapy244=%s\n' "$c" "$(wc -l < "$OUT/xversion/$c.scapy270.jsonl" | tr -d ' ')" \
    "$(sha256sum < "$OUT/xversion/$c.scapy270.jsonl" | cut -c1-64)" "$(sha256sum < "$OUT/xversion/$c.scapy244.jsonl" | cut -c1-64)" >> "$OUT/xversion.tsv"
done

# ---- specification-derived fixtures ---------------------------------------------------
step fixtures_build "$PY" "$ROOT/eval/experiments/spec_fixtures.py" --out "$OUT/fixtures" --per-family 40 --seed 2911
step fixtures_s270 "$PY" "$ROOT/eval/experiments/score_fixtures.py" --tree "$ROOT" --name engine --fixtures "$OUT/fixtures" --out "$OUT/fixtures/score_s270.json"
step fixtures_s244 D244 "$ROOT" python3 "$ROOT/eval/experiments/score_fixtures.py" --tree "$ROOT" --name engine_s244 --fixtures "$OUT/fixtures" --out "$OUT/fixtures/score_s244.json"

# ---- random-payload collisions, with and without the structural inner-IP check --------
step collisions nice -n 5 "$PY" "$ROOT/eval/experiments/gate_collision.py" --tree "$ROOT" --n 500000 --out "$OUT/gate_collision.json" &
step collisions_lenient nice -n 5 "$PY" "$ROOT/eval/experiments/gate_collision.py" --tree "$ROOT" --n 500000 --lenient-inner-ip --out "$OUT/gate_collision_lenient.json" &
wait

( cd "$OUT" && find . -type f ! -name '*.pcap' -print0 | sort -z | xargs -0 sha256sum ) > "$OUT.sha256"
echo "done $(date -u +%FT%TZ)" >> "$OUT/logs/done.txt"
