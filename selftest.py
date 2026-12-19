#!/usr/bin/env python3
"""Read-only external check of a WATERPOT deployment: shows what a scanner sees.

Run it from a DIFFERENT machine than the honeypot (from the VPS itself you'll
see docker-internal source IPs and skip the real network path):

    python3 tools/selftest.py <public-ip>

Only identification and read requests are sent; nothing is written to the
plant. Your own IP will show up in the honeypot logs, so filter it out (or
add it to an allowlist in your analysis).
"""
import socket
import ssl
import struct
import sys


def tcp(host, port, payload=b"", read=4096, timeout=5):
    s = socket.create_connection((host, port), timeout=timeout)
    if payload:
        s.sendall(payload)
    data = s.recv(read)
    s.close()
    return data


def pcom_id(host):
    body = b"00ID"
    frame = b"/" + body + f"{sum(body) % 256:02X}".encode() + b"\r"
    r = tcp(host, 20256, struct.pack("<HBBH", 0x1234, 0x65, 0, len(frame)) + frame)
    p = r[6:]
    return (f"model={p[6:12].decode()} hw={p[12:13].decode()} "
            f"os={p[13:16].decode()}.{p[16:19].decode()}.{p[19:21].decode()}")


def enip_identity(host, udp=False):
    req = struct.pack("<HHII8sI", 0x63, 0, 0, 0, b"selftest", 0)
    if udp:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(5)
        s.sendto(req, (host, 44818))
        r = s.recv(1024)
    else:
        r = tcp(host, 44818, req)
    i = 24 + 2 + 4 + 2 + 16
    vendor, dtype, pcode, maj, mnr, status, serial = struct.unpack_from("<HHHBBHI", r, i)
    n = r[i + 14]
    name = r[i + 15:i + 15 + n].decode()
    return f"{name} vendor={vendor} type={dtype} code={pcode} rev={maj}.{mnr} serial={serial:08x} status=0x{status:04x}"


def modbus_devid(host):
    pdu = bytes([0x2B, 0x0E, 0x01, 0x00])
    r = tcp(host, 502, struct.pack(">HHHB", 1, 0, len(pdu) + 1, 1) + pdu)
    objs, i, n = [], 7 + 7, r[7 + 6]
    for _ in range(n):
        ln = r[i + 1]
        objs.append(r[i + 2:i + 2 + ln].decode(errors="replace"))
        i += 2 + ln
    return " | ".join(objs)


def banner(host, port):
    return tcp(host, port, read=128).decode(errors="replace").strip()


def http_head(host, port, tls=False):
    s = socket.create_connection((host, port), timeout=5)
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s)
    s.sendall(b"HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    r = s.recv(1024).decode(errors="replace")
    s.close()
    server = next((ln for ln in r.splitlines() if ln.lower().startswith("server:")), "no Server header")
    return r.splitlines()[0] + " / " + server


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    checks = [
        ("20256 PCOM (V570)", lambda: pcom_id(host)),
        ("44818 ENIP tcp", lambda: enip_identity(host)),
        ("44818 ENIP udp", lambda: enip_identity(host, udp=True)),
        ("502 Modbus 43/14", lambda: modbus_devid(host)),
        ("5900 VNC", lambda: banner(host, 5900)),
        ("22 SSH", lambda: banner(host, 22)),
        ("80 HTTP", lambda: http_head(host, 80)),
        ("443 HTTPS", lambda: http_head(host, 443, tls=True)),
    ]
    bad = 0
    for name, fn in checks:
        try:
            print(f"[ OK ] {name:20s} {fn()}")
        except Exception as e:
            bad += 1
            print(f"[FAIL] {name:20s} {type(e).__name__}: {e}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
