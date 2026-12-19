"""Tiny TLS ClientHello parser for non-protocol traffic on the ICS ports.

Scanners often try TLS on every open port. Instead of storing kilobytes of raw
hex, record what identifies the client: SNI, ALPN, offered versions, and a
JA3 fingerprint (GREASE values removed, as in the reference implementation).
Pure parsing, no network access.
"""
from __future__ import annotations

import hashlib
import struct

GREASE = {0x0A0A + 0x1010 * i for i in range(16)}
PQ_GROUPS = {0x11EC: "X25519MLKEM768", 0x6399: "X25519Kyber768Draft00",
             0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}


def looks_like_tls(data: bytes) -> bool:
    return len(data) >= 6 and data[0] == 0x16 and data[1] == 0x03 and data[5] == 0x01


def parse_client_hello(data: bytes) -> dict | None:
    """Return a summary dict, or None if this isn't a parseable ClientHello."""
    try:
        if not looks_like_tls(data):
            return None
        rec_len = struct.unpack_from(">H", data, 3)[0]
        hs = data[5:5 + rec_len]
        p = 4                                   # handshake type(1) + length(3)
        legacy_ver = struct.unpack_from(">H", hs, p)[0]
        p += 2 + 32                             # version + random
        sid_len = hs[p]; p += 1 + sid_len
        cs_len = struct.unpack_from(">H", hs, p)[0]; p += 2
        ciphers = [struct.unpack_from(">H", hs, p + i)[0] for i in range(0, cs_len, 2)]
        p += cs_len
        comp_len = hs[p]; p += 1 + comp_len
        exts, groups, pfmts, sni, alpn, versions = [], [], [], None, [], []
        ech = False
        if p + 2 <= len(hs):
            ext_total = struct.unpack_from(">H", hs, p)[0]; p += 2
            end = min(len(hs), p + ext_total)
            while p + 4 <= end:
                et, el = struct.unpack_from(">HH", hs, p); p += 4
                ed = hs[p:p + el]; p += el
                exts.append(et)
                if et == 0x0000 and len(ed) > 5:             # server_name
                    n = struct.unpack_from(">H", ed, 3)[0]
                    sni = ed[5:5 + n].decode("ascii", "replace")
                elif et == 0x000A and len(ed) >= 2:          # supported_groups
                    groups = [struct.unpack_from(">H", ed, 2 + i)[0]
                              for i in range(0, struct.unpack_from(">H", ed, 0)[0], 2)]
                elif et == 0x000B and ed:                    # ec_point_formats
                    pfmts = list(ed[1:1 + ed[0]])
                elif et == 0x0010 and len(ed) >= 2:          # ALPN
                    q = 2
                    while q < len(ed):
                        n = ed[q]; alpn.append(ed[q + 1:q + 1 + n].decode("ascii", "replace")); q += 1 + n
                elif et == 0x002B and ed:                    # supported_versions
                    versions = [struct.unpack_from(">H", ed, 1 + i)[0] for i in range(0, ed[0], 2)]
                elif et == 0xFE0D:                           # encrypted_client_hello
                    ech = True
        ng = lambda xs: [x for x in xs if x not in GREASE]
        ja3 = ",".join([str(legacy_ver),
                        "-".join(map(str, ng(ciphers))),
                        "-".join(map(str, ng(exts))),
                        "-".join(map(str, ng(groups))),
                        "-".join(map(str, pfmts))])
        best = max(ng(versions) or [legacy_ver])
        return {
            "tls_version": {0x0304: "1.3", 0x0303: "1.2", 0x0302: "1.1", 0x0301: "1.0"}.get(best, hex(best)),
            "sni": sni,
            "alpn": alpn or None,
            "ciphers": len(ng(ciphers)),
            "extensions": len(ng(exts)),
            "grease": any(x in GREASE for x in ciphers + exts),
            "ech": ech,
            "pq_kex": [PQ_GROUPS[g] for g in groups if g in PQ_GROUPS] or None,
            "ja3": ja3,
            "ja3_md5": hashlib.md5(ja3.encode()).hexdigest(),
        }
    except Exception:
        return None


def describe_non_protocol(data: bytes) -> dict:
    """Detail fields for a non-protocol frame: TLS summary if it's a ClientHello,
    otherwise a short printable preview. Raw bytes are capped at 256."""
    out = {"raw": data[:256].hex() + (f"...(+{len(data) - 256}b)" if len(data) > 256 else "")}
    tls = parse_client_hello(data)
    if tls:
        out["kind"] = "tls_client_hello"
        out["tls"] = tls
        return out
    if data[:4] == b"SSH-":
        out["kind"] = "ssh_banner"
    elif data[:1] == b"\x04" and len(data) >= 9:
        out["kind"] = "socks4_probe"
    elif data[:1] == b"\x05" and len(data) <= 8:
        out["kind"] = "socks5_probe"
    elif data[:4] in (b"GET ", b"POST", b"HEAD", b"OPTI", b"PUT ", b"CONN"):
        out["kind"] = "http"
    out["text"] = data[:200].decode("latin1")
    return out
