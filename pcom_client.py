#!/usr/bin/env python3
"""Minimal Unitronics PCOM/TCP client for testing the honeypot.

  pcom_client.py HOST ID
  pcom_client.py HOST RW 0000 08          # read MI0..MI7
  pcom_client.py HOST SW 000A 01 0960     # write MI10 = 0x0960 (24.00 ft)
  pcom_client.py HOST CCS                 # stop PLC
  pcom_client.py HOST --binary-name       # binary Get PLC Name (0x0C)
"""
import random, socket, struct, sys

def ascii_frame(text, uid="00"):
    body = (uid + text).encode()
    return b"/" + body + f"{sum(body) % 256:02X}".encode() + b"\r"

def binary_frame(cmd, details=b"", n_req=0):
    h = bytearray(b"/_OPLC" + bytes([0x00, 0xFE, 0x01, 0, 0, 0, cmd, 0]) + b"\x00" * 10)
    struct.pack_into("<H", h, 18, n_req)
    struct.pack_into("<H", h, 20, len(details))
    struct.pack_into("<H", h, 22, (-sum(h[:22])) & 0xFFFF)
    return bytes(h) + details + struct.pack("<H", (-sum(details)) & 0xFFFF) + b"\\"

def send(host, payload, mode=0x65, port=20256):
    s = socket.create_connection((host, port), timeout=5)
    tid = random.randint(0, 0xFFFF)
    s.sendall(struct.pack("<HBBH", tid, mode, 0, len(payload)) + payload)
    hdr = s.recv(6)
    rtid, rmode, _, ln = struct.unpack("<HBBH", hdr)
    data = b""
    while len(data) < ln:
        data += s.recv(ln - len(data))
    s.close()
    assert rtid == tid and rmode == mode, "header mismatch"
    return data

if __name__ == "__main__":
    host, *args = sys.argv[1:]
    if args == ["--binary-name"]:
        r = send(host, binary_frame(0x0C), mode=0x66)
        print("cmd 0x%02x" % r[12], r[24:-3])
    else:
        print(send(host, ascii_frame("".join(args))).decode())
