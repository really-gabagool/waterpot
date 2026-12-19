#!/bin/sh
# Builds the BPF capture filter shared by zeek.sh and pcap.sh.
#
# On many VPS providers the public interface sits on a shared L2 segment, so
# the sensor also hears neighbours' broadcast/multicast (LLMNR, mDNS, ARP,
# printer discovery) and sometimes flooded unicast. That's someone else's
# traffic, it caused >14% capture loss, and it isn't ours to keep.
#
# Keep only unicast IP traffic to or from this host's public address(es), minus
# your management ports.
#   ZEEK_PUBLIC_IP   override auto-detected address(es), space separated
#   CAPTURE_EXCLUDE  BPF to drop (default: Tailscale + admin SSH)
#   CAPTURE_FILTER   full override; if set, used as-is
IFACE="${ZEEK_IFACE:-eth0}"
if [ -n "${CAPTURE_FILTER:-}" ]; then
  echo "$CAPTURE_FILTER"; exit 0
fi
IPS="${ZEEK_PUBLIC_IP:-$(ip -o addr show dev "$IFACE" scope global 2>/dev/null \
      | awk '{print $4}' | cut -d/ -f1 | tr '\n' ' ')}"
HOSTS=""
for ip in $IPS; do
  [ -z "$ip" ] && continue
  HOSTS="${HOSTS:+$HOSTS or }host $ip"
done
EXCL="${CAPTURE_EXCLUDE:-${PCAP_EXCLUDE:-port 41641 or port 52222}}"
F="not (ether broadcast or ether multicast)"
[ -n "$HOSTS" ] && F="$F and ($HOSTS)"
[ -n "$EXCL" ] && F="$F and not ($EXCL)"
echo "$F"
