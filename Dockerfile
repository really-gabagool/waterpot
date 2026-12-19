# Zeek + CISA ICSNPP protocol parsers (EtherNet/IP-CIP, S7comm, extended Modbus).
FROM zeek/zeek:lts

RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake make g++ git libpcap-dev libssl-dev \
      zlib1g-dev python3-dev tcpdump iproute2 \
 && zkg autoconfig --force \
 && zkg install --force --skiptests \
      https://github.com/cisagov/icsnpp-enip \
      https://github.com/cisagov/icsnpp-modbus \
      https://github.com/cisagov/icsnpp-s7comm \
 && apt-get purge -y cmake make g++ && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/* /root/.zkg/scratch /root/.zkg/testing

COPY local.zeek /usr/local/zeek/share/zeek/site/waterpot.zeek
COPY zeek.sh pcap.sh filter.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/zeek.sh /usr/local/bin/pcap.sh /usr/local/bin/filter.sh
ENTRYPOINT ["/usr/local/bin/zeek.sh"]
