#!/usr/bin/env bash
# WATERPOT egress lock-down.
#
# Containers on the honeypot bridge (br-waterpot) may answer connections that
# came in from the internet, but may not open new connections anywhere.
# Nobody can use the honeypot to scan, pivot or call home, and Cowrie can't
# fetch the malware people try to download. That's the safe default. If you
# want samples later, allow egress for the cowrie container only, through a
# dedicated proxy.
#
# Run after `docker compose up -d` (the bridge must exist), and again after
# every Docker restart. host/waterpot-firewall.service does that for you.
set -euo pipefail
BR=br-waterpot

if ! ip link show "$BR" >/dev/null 2>&1; then
  echo "bridge $BR not found - start the stack first (docker compose up -d)" >&2
  exit 1
fi

# idempotent: remove our old rules
while iptables -C DOCKER-USER -i "$BR" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN 2>/dev/null; do
  iptables -D DOCKER-USER -i "$BR" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
done
while iptables -C DOCKER-USER -i "$BR" ! -o "$BR" -j DROP 2>/dev/null; do
  iptables -D DOCKER-USER -i "$BR" ! -o "$BR" -j DROP
done
while iptables -C DOCKER-USER -i "$BR" ! -o "$BR" -m limit --limit 6/min -j LOG --log-prefix "WATERPOT-EGRESS " 2>/dev/null; do
  iptables -D DOCKER-USER -i "$BR" ! -o "$BR" -m limit --limit 6/min -j LOG --log-prefix "WATERPOT-EGRESS "
done

# replies to inbound sessions are fine; everything new leaving the bridge is not
iptables -I DOCKER-USER 1 -i "$BR" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -I DOCKER-USER 2 -i "$BR" ! -o "$BR" -m limit --limit 6/min -j LOG --log-prefix "WATERPOT-EGRESS "
iptables -I DOCKER-USER 3 -i "$BR" ! -o "$BR" -j DROP

# block the containers from talking to the host itself (metadata, sshd, etc.)
if ! iptables -C INPUT -i "$BR" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; then
  iptables -I INPUT 1 -i "$BR" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -I INPUT 2 -i "$BR" -j DROP
fi

# cloud metadata service: never reachable from containers
iptables -C DOCKER-USER -d 169.254.169.254 -j DROP 2>/dev/null || \
  iptables -I DOCKER-USER 1 -d 169.254.169.254 -j DROP

echo "egress lock-down applied on $BR"
iptables -S DOCKER-USER
