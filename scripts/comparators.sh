#!/usr/bin/env bash
# Pinned comparator run: Zeek, Suricata with an ET Open snapshot, and tshark.
#
#   scripts/comparators.sh OUT_DIR FIXTURES_DIR
#
# Inputs: eval/comparator_pcaps.py captures (one per generator class, PDU
# Session Container outer) plus the specification-derived fixtures split per family.
# Records image digests, tool versions, ET Open ruleset hash, per-run exit
# status, and every log. Analysers run with --network none; only the ruleset
# download step uses the network.
set -u
OUT=$(realpath -m "$1"); FX=$(realpath "$2")
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
PY=${PY:-python3}
ZEEK_IMG=${ZEEK_IMG:-zeek/zeek:8.2.2}
SURI_IMG=${SURI_IMG:-jasonish/suricata:8.0.7}
mkdir -p "$OUT"/{pcaps,rules,runs} ; : > "$OUT/status.tsv"
st() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$OUT/status.tsv"; }

# ---- inputs -------------------------------------------------------------------
"$PY" eval/comparator_pcaps.py --out "$OUT/pcaps/classes" > "$OUT/pcaps/classes.log" 2>&1; st inputs_classes $? -
"$PY" - "$FX" "$OUT/pcaps/fixtures" <<'PY'
import json, os, struct, sys
fx, out = sys.argv[1:3]
os.makedirs(out, exist_ok=True)
man = json.load(open(os.path.join(fx, "spec_fixtures.manifest.json")))["packets"]
raw = open(os.path.join(fx, "spec_fixtures.pcap"), "rb").read()
off, i, fams = 24, 0, {}
while off < len(raw):
    ts, us, incl, orig = struct.unpack("<IIII", raw[off:off + 16])
    fams.setdefault(man[i]["family"], []).append(raw[off:off + 16 + incl])
    off += 16 + incl; i += 1
for fam, recs in fams.items():
    with open(os.path.join(out, fam + ".pcap"), "wb") as fh:
        fh.write(raw[:24]); fh.writelines(recs)
print(len(fams), "family captures")
PY
st inputs_fixtures $? -
( cd "$OUT/pcaps" && find . -name '*.pcap' -print0 | sort -z | xargs -0 sha256sum ) > "$OUT/pcaps.sha256"

# ---- images and versions ------------------------------------------------------
for img in "$ZEEK_IMG" "$SURI_IMG"; do
  docker pull -q "$img" > /dev/null 2>&1; st "pull $img" $? -
  echo "$img $(docker image inspect -f '{{index .RepoDigests 0}}' "$img" 2>/dev/null)" >> "$OUT/images.txt"
done
docker run --rm --network none "$ZEEK_IMG" zeek --version > "$OUT/zeek_version.txt" 2>&1
docker run --rm --network none --entrypoint suricata "$SURI_IMG" -V > "$OUT/suricata_version.txt" 2>&1
tshark --version 2>/dev/null | head -1 > "$OUT/tshark_version.txt"
if docker run --rm ubuntu:26.04 true 2>/dev/null; then
  printf 'FROM ubuntu:26.04\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark && rm -rf /var/lib/apt/lists/*\n' \
    | docker build -q -t gtp-tshark-new - > "$OUT/tshark_new_build.log" 2>&1; st build_tshark_new $? -
  docker run --rm --network none gtp-tshark-new tshark --version 2>/dev/null | head -1 >> "$OUT/tshark_version.txt"
  docker image inspect -f '{{.Id}}' gtp-tshark-new >> "$OUT/images.txt" 2>/dev/null
fi

# ---- ET Open ruleset snapshot ---------------------------------------------------
docker run --rm -v "$OUT/rules":/var/lib/suricata --entrypoint suricata-update "$SURI_IMG" --no-test > "$OUT/rules/update.log" 2>&1
st suricata_update $? -
sha256sum "$OUT/rules/rules/suricata.rules" > "$OUT/rules/suricata.rules.sha256" 2>/dev/null
grep -c '^alert' "$OUT/rules/rules/suricata.rules" > "$OUT/rules/enabled_alert_rules.txt" 2>/dev/null
grep -oE 'ET Open|emerging[^ ]*|version[^,]*' "$OUT/rules/update.log" | sort -u > "$OUT/rules/source_lines.txt"

# ---- runs ------------------------------------------------------------------------
for p in $(find "$OUT/pcaps" -name '*.pcap' | sort); do
  rel=${p#"$OUT/pcaps/"}; name=${rel%.pcap}; d="$OUT/runs/$name"; mkdir -p "$d/zeek" "$d/suricata"
  cp "$p" "$d/zeek/in.pcap"; cp "$p" "$d/suricata/in.pcap"
  docker run --rm --network none -v "$d/zeek":/d -w /d "$ZEEK_IMG" zeek -C -r in.pcap > "$d/zeek/stdout.txt" 2>&1
  st "zeek $name" $? -
  docker run --rm --network none -v "$d/suricata":/d -v "$OUT/rules":/var/lib/suricata --entrypoint suricata \
    "$SURI_IMG" -r /d/in.pcap -l /d -k none > "$d/suricata/stdout.txt" 2>&1
  st "suricata $name" $? -
  tshark -r "$p" -T fields -e frame.number -e frame.protocols -e gtp.message > "$d/tshark42.tsv" 2>"$d/tshark42.err"
  st "tshark42 $name" $? -
  if docker image inspect gtp-tshark-new >/dev/null 2>&1; then
    docker run --rm --network none -v "$p":/in.pcap:ro gtp-tshark-new \
      tshark -r /in.pcap -T fields -e frame.number -e frame.protocols -e gtp.message > "$d/tsharknew.tsv" 2>"$d/tsharknew.err"
    st "tsharknew $name" $? -
  fi
  rm -f "$d/zeek/in.pcap" "$d/suricata/in.pcap"
done
"$PY" eval/experiments/comparators_summary.py "$OUT" > "$OUT/summary.json" 2> "$OUT/summary.err"; st summary $? -
echo "done $(date -u +%FT%TZ)" >> "$OUT/status.tsv"
