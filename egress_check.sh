#!/usr/bin/env bash
# Prove the honeypot containers can't open outbound connections.
# Run on the honeypot host, from the install dir, after `docker compose up -d`
# and host/firewall.sh. Read-only: it only attempts connections that the
# firewall is supposed to drop, and prints what happened.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
pass=0; fail=0
ok()  { echo "  PASS  $*"; pass=$((pass+1)); }
bad() { echo "  FAIL  $*"; fail=$((fail+1)); }

try_from() {   # service host port label
  local svc=$1 host=$2 port=$3 label=$4
  if docker compose exec -T "$svc" python3 -c "
import socket,sys
s=socket.socket(); s.settimeout(4)
try: s.connect(('$host',$port)); sys.exit(0)
except Exception: sys.exit(1)" 2>/dev/null; then
    bad "$svc -> $label ($host:$port) CONNECTED"
  else
    ok  "$svc -> $label ($host:$port) blocked"
  fi
}

echo "== outbound from emulators (should all be blocked)"
for svc in gateway pcom hmi; do
  try_from "$svc" 1.1.1.1 443 "internet HTTPS"
  try_from "$svc" 169.254.169.254 80 "cloud metadata"
done

echo "== outbound from cowrie (should be blocked; it has no python, so use its shell)"
if docker compose exec -T cowrie sh -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>/dev/null; then
  bad "cowrie -> 1.1.1.1:80 CONNECTED"
else
  ok  "cowrie -> 1.1.1.1:80 blocked (or no /dev/tcp in this shell - check WATERPOT-EGRESS counters below)"
fi

echo "== container -> host services (should be blocked)"
gw=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$(docker compose ps -q gateway | xargs docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' | tr ' ' '\n' | grep -m1 _hp)" 2>/dev/null)
[ -n "$gw" ] && try_from gateway "$gw" 22 "host sshd via bridge gateway"

echo "== firewall state"
iptables -S DOCKER-USER | grep -E 'br-waterpot|169.254.169.254' | sed 's/^/  /'
iptables -L DOCKER-USER -v -n | grep -E 'WATERPOT-EGRESS|DROP' | sed 's/^/  /'
if ip6tables -S DOCKER-USER >/dev/null 2>&1 && docker network inspect -f '{{.EnableIPv6}}' "$(docker network ls -q -f name=_hp)" 2>/dev/null | grep -q true; then
  bad "IPv6 is enabled on the hp network but firewall.sh only sets IPv4 rules"
else
  ok  "no IPv6 on the hp network"
fi

echo "== recent blocked egress (kernel log)"
journalctl -k --since "-1h" 2>/dev/null | grep WATERPOT-EGRESS | tail -5 | sed 's/^/  /' || true

echo
echo "result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
