#!/usr/bin/env bash
# Bring up the isolated lab and record isolation evidence before any live run.
#   scripts/lab_up.sh OUT_DIR
set -u
OUT=$(realpath -m "$1"); mkdir -p "$OUT"
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
export UE_COUNT=${UE_COUNT:-3}
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$OUT/bringup.log"; }
dc() { docker compose "$@"; }
UPLINK=$(ip route show default | awk '{print $5; exit}')
sudo iptables -C DOCKER-USER -j GTP_LAB_EGRESS 2>/dev/null || sudo bash scripts/egress_guard.sh install
sudo tcpdump -i "$UPLINK" -U -s 0 -w "$OUT/host_uplink_lab_trap_bringup.pcap" \
  'net 10.10.10.0/24 or net 10.10.20.0/24 or net 10.45.0.0/16' 2> "$OUT/host_uplink_lab_trap_bringup.err" &
TRAP=$!
log "up mongo core (UE_COUNT=$UE_COUNT)"
dc up -d mongo core >> "$OUT/bringup.log" 2>&1
for i in $(seq 1 90); do dc logs core 2>&1 | grep -q "all NFs launched" && break; sleep 2; done
dc logs core 2>&1 | grep -E "WARNING|bound NGAP|registering|ogstun" | head -20 >> "$OUT/bringup.log"
sleep 5
log "up dn ran detector"
dc up -d dn ran detector >> "$OUT/bringup.log" 2>&1
sleep 10
if dc logs ran 2>&1 | grep -q "Connection refused"; then log "gNB raced the AMF; restarting ran once"; dc restart ran >> "$OUT/bringup.log" 2>&1; fi
for i in $(seq 1 60); do
  n=$(dc exec -T ran sh -c 'ls /sys/class/net | grep -c uesimtun' 2>/dev/null | tr -d '\r'); [ "${n:-0}" -ge "$UE_COUNT" ] && break; sleep 3
done
log "UE tunnels: ${n:-0}"
dc logs ran 2>&1 | grep -iE "NG Setup|PDU Session|TUN interface|error|fail" | tail -20 >> "$OUT/bringup.log"
dc ps > "$OUT/compose_ps.txt" 2>&1
for net in gtp-abuse-detector_lab gtp-abuse-detector_n6; do
  docker network inspect -f '{{.Name}} internal={{.Internal}} subnet={{range .IPAM.Config}}{{.Subnet}}{{end}} gateway={{range .IPAM.Config}}{{.Gateway}}{{end}}' $net >> "$OUT/isolation.txt"
done
{
  for s in core ran dn; do echo "== $s routes"; dc exec -T $s ip route 2>&1; done
  echo "== core: ping 8.8.8.8 (must fail)"; dc exec -T core ping -c1 -W2 8.8.8.8 2>&1 | tail -2
  echo "== core: TCP 1.1.1.1:443 (must fail)"; dc exec -T core bash -c 'timeout 3 bash -c "echo > /dev/tcp/1.1.1.1/443" && echo CONNECTED || echo "no connection"' 2>&1
  echo "== dn: ping 8.8.8.8 (must fail)"; dc exec -T dn sh -c 'python3 -c "import socket;s=socket.socket();s.settimeout(3);print(s.connect_ex((\"1.1.1.1\",443)))"' 2>&1
  echo "== UE via tunnel: ping 8.8.8.8 (must get no reply)"; dc exec -T ran ping -I uesimtun0 -c2 -W2 8.8.8.8 2>&1 | tail -2
  echo "== UE via tunnel: ping lab DN 10.10.20.100 (should reply)"; dc exec -T ran ping -I uesimtun0 -c2 -W3 10.10.20.100 2>&1 | tail -2
  echo "== UE via tunnel: HTTP lab DN"; dc exec -T ran curl -s -o /dev/null -w '%{http_code} %{size_download}\n' --interface uesimtun0 http://10.10.20.100/2048 2>&1
} >> "$OUT/isolation.txt" 2>&1
sleep 2; sudo kill -INT $TRAP; sleep 2
sudo iptables -L GTP_LAB_EGRESS -v -n -x >> "$OUT/isolation.txt"
echo "host uplink frames with lab addresses: $(sudo tcpdump -r "$OUT/host_uplink_lab_trap_bringup.pcap" 2>/dev/null | wc -l)" >> "$OUT/isolation.txt"
sudo chown -R "$(id -u):$(id -g)" "$OUT"
log "bring-up done"
