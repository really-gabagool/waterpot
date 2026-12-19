# WATERPOT Zeek policy: JSON logs, ICS parsers, PCOM on 20256 tagged.
@load base/protocols/conn
@load base/protocols/modbus
@load policy/tuning/json-logs
@load packages

redef LogAscii::use_json = T;
redef ignore_checksums = T;

# Unitronics PCOM has no Zeek parser; flag its connections so they're
# easy to pull out of conn.log.
module WATERPOT;
export { redef enum Notice::Type += { PCOM_Session }; }

event connection_established(c: connection)
    {
    if ( c$id$resp_p == 20256/tcp )
        NOTICE([$note=PCOM_Session, $conn=c,
                $msg=fmt("PCOM session from %s", c$id$orig_h),
                $identifier=cat(c$id$orig_h), $suppress_for=10min]);
    }
