#!/bin/sh
# Rolling full-packet capture: one file per hour, 168 files (7 days) kept.
# Same filter as Zeek: this host's unicast traffic only, management ports excluded.
set -e
IFACE="${ZEEK_IFACE:-eth0}"
FILTER="$(/usr/local/bin/filter.sh)"
echo "pcap: interface=$IFACE filter: $FILTER"
mkdir -p /pcap
exec tcpdump -i "$IFACE" -n -s 0 -G 3600 -W 168 -Z root \
  -w '/pcap/waterpot-%Y%m%d-%H%M.pcap' "$FILTER"
