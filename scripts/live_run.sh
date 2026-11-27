#!/usr/bin/env bash
# One labelled live run in the isolated lab, with stage-by-stage evidence.
#
#   scripts/live_run.sh TAG SEED TEID COUNT BENIGN OUTROOT
#   PSC=1 adds the UL PDU Session Container (QFI ${QFI:-1}) that N3 traffic carries.
#
# The labelled corpus is sent by a separate host on the N3 segment (`injector`),
# so the UPF receives the packets; the detector logs one decision per packet.
# TEID       hex value, or `auto` to use the uplink TEID of the subscriber
#            whose PDU address is 10.45.0.2, so the UPF accepts the packets.
#
# Evidence per run (OUTROOT/TAG): sent log, N3 capture (sensor view) with
# kernel drop counters, non-GTP lab capture, ogstun capture (UPF decapsulated
# output), N6 capture, host-uplink leak trap, detector live findings,
# per-packet decisions and final report, UPF log delta, offline rescoring.
set -u
TAG=$1 SEED=$2 TEID=$3 COUNT=$4 BENIGN=$5 OUTROOT=$6
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
PY=${PY:-python3}
DN_IP=10.10.20.100
R=$(realpath -m "$OUTROOT/$TAG"); mkdir -p "$R"
export DET_METRICS=/captures/$TAG/live_metrics.json DET_PERPKT=/captures/$TAG/live_perpacket.jsonl
VOL=$(docker volume inspect -f '{{.Mountpoint}}' gtp-abuse-detector_captures)
UPLINK=$(ip route show default | awk '{print $5; exit}')
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$R/run.log"; }
dc() { docker compose "$@"; }
# The ran and detector images have no procps (pkill); signal by scanning /proc.
kill_in() {  # kill_in SERVICE SIGNAL PATTERN...
  local svc=$1 sig=$2; shift 2
  dc exec -T "$svc" sh -c 'sig=$1; shift; for p in /proc/[0-9]*; do pid=${p#/proc/}; [ "$pid" = "$$" ] && continue
    c=$(tr "\0" " " < $p/cmdline 2>/dev/null); for pat in "$@"; do case "$c" in *"$pat"*) kill -$sig $pid 2>/dev/null;; esac; done; done' sh "$sig" "$@"
}

CORE_START=$(docker inspect -f '{{.State.StartedAt}}' "$(docker compose ps -q core)")
log "core container started at $CORE_START (must not change during the run)"
kill_in ran TERM bg_http bg_udp "ping -I" "curl -s" "nc -u"   # leftovers from an earlier run
log "run $TAG seed=$SEED teid=$TEID count=$COUNT benign=$BENIGN psc=${PSC:-0}"
# ---- isolation preconditions ------------------------------------------------
for n in gtp-abuse-detector_lab gtp-abuse-detector_n6; do
  [ "$(docker network inspect -f '{{.Internal}}' $n)" = true ] || { log "ABORT: $n is not internal"; exit 2; }
done
sudo iptables -C DOCKER-USER -j GTP_LAB_EGRESS 2>/dev/null || { log "ABORT: egress guard missing"; exit 2; }
sudo iptables -L GTP_LAB_EGRESS -v -n -x > "$R/egress_counters_before.txt"
sudo mkdir -p "$VOL/$TAG" && sudo chmod 777 "$VOL/$TAG"
sudo tcpdump -i "$UPLINK" -U -s 0 -w "$R/host_uplink_lab_trap.pcap" \
  'net 10.10.10.0/24 or net 10.10.20.0/24 or net 10.45.0.0/16' 2> "$R/host_uplink_lab_trap.err" &
TRAP=$!

# ---- detector and captures ----------------------------------------------------
dc up -d --no-deps --force-recreate detector >> "$R/run.log" 2>&1   # --no-deps: never restart the core (UPF sessions)
for i in $(seq 1 30); do dc logs detector 2>&1 | grep -q "Sniffing" && break; sleep 1; done
dc exec -T detector ip -4 -o addr show > "$R/core_netns_addrs.txt"
N3IF=$(awk '/10\.10\.10\.10\//{print $2}' "$R/core_netns_addrs.txt"); N6IF=$(awk '/10\.10\.20\.10\//{print $2}' "$R/core_netns_addrs.txt")
log "core netns: N3=$N3IF N6=$N6IF"
cap() { dc exec -d detector sh -c "tcpdump -i $1 -U -s 0 -w /captures/$TAG/$2.pcap $3 2> /captures/$TAG/$2.tcpdump.err"; }
cap "$N3IF" n3 "udp port 2152"
cap "$N3IF" lab_other "not udp port 2152"
cap ogstun ogstun ""
cap "$N6IF" n6 ""
sleep 2
CORE_C=$(dc ps -q core); T_LOG0=$(date -u +%FT%TZ)   # Open5GS 2.8.0 here logs to the container stream
dc exec -T core ip -s -j link show ogstun > "$R/ogstun_stats_before.json"

# ---- subscriber data path ------------------------------------------------------
UES=$(dc exec -T ran sh -c 'ls /sys/class/net | grep -c uesimtun' | tr -d '\r')
dc exec -T ran sh -c 'for d in /sys/class/net/uesimtun*; do n=$(basename $d); echo "$n $(ip -4 -o addr show $n | awk "{print \$4}")"; done' > "$R/ue_addrs.txt"
log "UEs with tunnels: $UES ($(tr '\n' ' ' < "$R/ue_addrs.txt"))"
for i in $(seq 0 $((UES - 1))); do
  echo "uesimtun$i ping: $(dc exec -T ran ping -I uesimtun$i -c2 -W3 $DN_IP | grep -o '[0-9]* received')" | tee -a "$R/datapath.txt"
  echo "uesimtun$i http: $(dc exec -T ran curl -s -o /dev/null -w '%{http_code} %{size_download}' --interface uesimtun$i http://$DN_IP/4096)" | tee -a "$R/datapath.txt"
done
if [ "$TEID" = auto ]; then
  sleep 1
  sudo cp "$VOL/$TAG/n3.pcap" "$R/n3_datapath_check.pcap"; sudo chown "$(id -u):$(id -g)" "$R/n3_datapath_check.pcap"
  TEID=$("$PY" - "$R/n3_datapath_check.pcap" "$ROOT/detector" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
from scapy.all import PcapReader, IP
from scapy.contrib.gtp import GTP_U_Header
from rules import _gtpu_payload
best = {}
for p in PcapReader(sys.argv[1]):
    if p.haslayer(GTP_U_Header) and p[IP].src == "10.10.10.20" and p[IP].dst == "10.10.10.10":
        inner = _gtpu_payload(bytes(p[GTP_U_Header]))   # skips the PDU Session Container
        if len(inner) >= 20 and inner[0] >> 4 == 4:
            best.setdefault(".".join(str(b) for b in inner[12:16]), int(p[GTP_U_Header].teid))
print(hex(best["10.45.0.2"]) if "10.45.0.2" in best else "none")
PY
)
  case "$TEID" in 0x*) ;; *) log "ABORT: TEID discovery failed"; exit 3;; esac
  log "auto TEID (uplink tunnel of 10.45.0.2): $TEID"
fi
echo "$TEID" > "$R/teid.txt"

# ---- background benign subscriber traffic (ICMP, HTTP, UDP) --------------------
for i in $(seq 0 $((UES - 1))); do
  ueip=$(awk -v n="uesimtun$i" '$1==n{split($2,a,"/"); print a[1]}' "$R/ue_addrs.txt")
  dc exec -T -d ran sh -c "ping -I uesimtun$i -i 0.5 $DN_IP > /tmp/bg_ping$i.log 2>&1"
  dc exec -T -d ran sh -c "echo 'while :; do curl -s -o /dev/null --interface uesimtun$i http://$DN_IP/\$((\$(od -An -N2 -tu2 /dev/urandom) % 20000 + 64)); sleep 1; done' > /tmp/bg_http$i.sh; sh /tmp/bg_http$i.sh"
  dc exec -T -d ran sh -c "echo 'while :; do echo q\$(date +%s%N) | /ueransim/build/nr-binder $ueip nc -u -w1 $DN_IP 53 >/dev/null 2>&1; sleep 1; done' > /tmp/bg_udp$i.sh; sh /tmp/bg_udp$i.sh"
done
sleep 3

# ---- labelled corpus ----------------------------------------------------------------
"$PY" "$ROOT/attacker/generate_attacks.py" --seed "$SEED" --teid "$TEID" --count "$COUNT" --benign "$BENIGN" \
  --upf 10.10.10.10 --smf 10.10.10.11 --gnb 10.10.10.20 --write "$R/corpus.pcap" --labels-out "$R/corpus.labels.json" > "$R/generate.log"
log "inject start"
if [ "${PSC:-0}" = 1 ]; then   # add the UL PDU Session Container that N3 traffic carries
  mv "$R/corpus.pcap" "$R/corpus_plain.pcap"
  "$PY" eval/experiments/add_psc.py "$R/corpus_plain.pcap" "$R/corpus.pcap" --qfi "${QFI:-1}" >> "$R/generate.log"
fi
sudo cp "$R/corpus.pcap" "$VOL/$TAG/corpus.pcap"
dc run --rm --no-deps injector replay.py --pcap /captures/$TAG/corpus.pcap --iface eth0 --pps "${PPS:-200}" \
   --log /captures/$TAG/sent.jsonl > "$R/injector.log" 2>&1
log "inject end rc=$?"
sleep 6

# ---- stop traffic, captures, detector ------------------------------------------------
kill_in ran TERM bg_http bg_udp "curl -s" "nc -u"; kill_in ran INT "ping -I"; sleep 1
dc exec -T ran sh -c 'for f in /tmp/bg_ping*.log; do echo "$f: $(tail -2 $f | head -1)"; done' > "$R/bg_ping.txt" 2>&1
sleep 2
kill_in detector INT "tcpdump -i"; sleep 3   # tcpdump writes its capture/drop counters on SIGINT
docker logs --since "$T_LOG0" "$CORE_C" > "$R/core_log_delta.txt" 2>&1
grep -iE "upf|gtp|tun" "$R/core_log_delta.txt" > "$R/upf_log_delta.txt" || true
dc exec -T core ip -s -j link show ogstun > "$R/ogstun_stats_after.json"
dc exec -T core sh -c 'open5gs-upfd -v 2>&1 | head -3; dpkg-query -W -f="\${Package} \${Version}\n" open5gs open5gs-upf 2>/dev/null' > "$R/open5gs_version.txt" 2>&1
dc stop -t 30 detector >> "$R/run.log" 2>&1
dc logs --no-log-prefix detector 2>&1 | grep '"type": "finding"' > "$R/findings.jsonl"
dc logs --no-log-prefix detector 2>&1 | grep -v '"type": "heartbeat"' | grep -v '"type": "finding"' > "$R/detector_stderr_tail.txt"
sudo kill -INT $TRAP; sleep 2
sudo iptables -L GTP_LAB_EGRESS -v -n -x > "$R/egress_counters_after.txt"
sudo cp -a "$VOL/$TAG/." "$R/"; sudo chown -R "$(id -u):$(id -g)" "$R"
dc up -d --no-deps detector >> "$R/run.log" 2>&1   # leave the sensor running for the next run

# ---- offline rescoring and joins ---------------------------------------------------------
"$PY" detector/gtpu_detector.py pcap --file "$R/corpus.pcap" --labels "$R/corpus.labels.json" \
  --core-ips 10.10.10.10,10.10.10.11 --gnb-ips 10.10.10.20,10.10.10.21 --json \
  --metrics-out "$R/offline_metrics.json" --per-packet-out "$R/offline_perpacket.jsonl" 2>/dev/null \
  | grep '"type": "finding"' > "$R/offline_findings.jsonl"
"$PY" detector/gtpu_detector.py pcap --file "$R/n3.pcap" --core-ips 10.10.10.10,10.10.10.11 --gnb-ips 10.10.10.20,10.10.10.21 \
  --json --metrics-out "$R/n3_offline_metrics.json" --per-packet-out "$R/n3_offline_perpacket.jsonl" 2>/dev/null \
  | grep '"type": "finding"' > "$R/n3_offline_findings.jsonl"
"$PY" eval/experiments/live_join.py --run "$R" --mode n3 > "$R/summary.json" 2> "$R/live_join.err"
[ "$(docker inspect -f '{{.State.StartedAt}}' "$(docker compose ps -q core)")" = "$CORE_START" ] && log "core not restarted: OK" || log "WARNING: core restarted during run"
log "done; summary at $R/summary.json"
