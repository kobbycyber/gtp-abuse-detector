#!/usr/bin/env bash
# Host-level egress guard for the isolated lab.
#
# Docker internal networks already have no NAT and no route off the host. As
# defence in depth this inserts DOCKER-USER rules that drop (and count) any
# forwarded packet from the lab ranges toward the host's uplink interface, and
# prints the isolation evidence: network mode, rule chain and counters.
#   sudo scripts/egress_guard.sh install|verify|counters
set -euo pipefail
UPLINK=${UPLINK:-$(ip route show default | awk '{print $5; exit}')}
NETS="10.10.10.0/24 10.10.20.0/24 10.45.0.0/16"
case "${1:-verify}" in
  install)
    iptables -N GTP_LAB_EGRESS 2>/dev/null || true
    iptables -F GTP_LAB_EGRESS
    for n in $NETS; do iptables -A GTP_LAB_EGRESS -s "$n" -o "$UPLINK" -j DROP; done
    iptables -C DOCKER-USER -j GTP_LAB_EGRESS 2>/dev/null || iptables -I DOCKER-USER 1 -j GTP_LAB_EGRESS
    for n in $NETS; do
      iptables -C OUTPUT -s "$n" -o "$UPLINK" -j DROP 2>/dev/null || iptables -I OUTPUT 1 -s "$n" -o "$UPLINK" -j DROP
    done
    echo "installed egress guard on uplink $UPLINK for $NETS"
    ;;
  counters)
    iptables -L GTP_LAB_EGRESS -v -n -x
    iptables -L OUTPUT -v -n -x | grep -E "10\.10\.|10\.45\." || true
    ;;
  verify)
    echo "uplink: $UPLINK"
    iptables -S DOCKER-USER; iptables -L GTP_LAB_EGRESS -v -n -x
    for net in $(docker network ls -q --filter label=com.docker.compose.project=gtp-abuse-detector); do
      docker network inspect -f '{{.Name}} internal={{.Internal}} subnet={{range .IPAM.Config}}{{.Subnet}}{{end}}' "$net"
    done
    ;;
esac
