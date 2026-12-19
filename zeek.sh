#!/bin/sh
# Run Zeek on the public interface, rotating logs hourly into /logs.
# Only this host's own unicast traffic is captured (see filter.sh).
set -e
IFACE="${ZEEK_IFACE:-eth0}"
FILTER="$(/usr/local/bin/filter.sh)"
echo "zeek: interface=$IFACE filter: $FILTER"
mkdir -p /logs && cd /logs
exec zeek -C -i "$IFACE" -f "$FILTER" local waterpot \
  "Log::default_rotation_interval=1hr" \
  "Log::default_logdir=/logs"
