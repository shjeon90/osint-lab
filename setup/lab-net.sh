#!/usr/bin/env bash
set -euo pipefail
ACTION="$1"; CFG="$2"
IPS=$(python3 -c "import json,sys;print(' '.join(json.load(open('$CFG'))['bind_ips']))")
DNS_IP=$(python3 -c "import json;print(json.load(open('$CFG'))['dns_ip'])")
if [ "$ACTION" = "up" ]; then
  ip link show lab0 >/dev/null 2>&1 || ip link add lab0 type dummy
  ip link set lab0 up
  for a in $IPS; do ip addr replace "$a/32" dev lab0; done
  # 분할 DNS: 아래 도메인의 질의만 lab0 의 DNS 서버(실습 DNS)로 보낸다. 나머지는 원래 DNS 를 쓴다.
  resolvectl dns lab0 "$DNS_IP"
  resolvectl domain lab0 '~example' '~113.0.203.in-addr.arpa' '~100.51.198.in-addr.arpa' '~2.0.192.in-addr.arpa'
  resolvectl default-route lab0 false 2>/dev/null || true
  resolvectl dnssec lab0 no 2>/dev/null || true
  resolvectl flush-caches || true
else
  ip link del lab0 2>/dev/null || true
fi
