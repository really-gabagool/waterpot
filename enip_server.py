"""Allen-Bradley CompactLogix 5370 emulator - EtherNet/IP + CIP on 44818.

Supports enough of the Logix 5000 CIP object model that common tooling
(pycomm3, Nmap enip-info, Metasploit/Nerva/Shodan-style probes, Studio 5000
online browse) gets real answers:

  Encapsulation : NOP, ListServices, ListIdentity (TCP+UDP), ListInterfaces,
                  RegisterSession, UnRegisterSession, SendRRData, SendUnitData
  Connection mgr: Forward Open, Large Forward Open, Forward Close, Unconnected Send
  Identity      : Get_Attributes_All, Get_Attribute_Single, Reset
  Logix         : Read/Write Tag (+Fragmented), Read-Modify-Write,
                  Multiple Service Packet, Get Instance Attribute List (tag upload),
                  controller name (class 0x64), wall clock get/set (class 0x8B)

Tags are backed by the shared plant model, so writing Cl2_Setpoint really
changes chlorine dosing and shows up on the HMI. Anything not understood is
answered with a proper CIP error and logged with full hex, which is where the
interesting traffic (program upload/download attempts, AOI tampering,
mode changes) will show up.
"""
from __future__ import annotations

import asyncio
import random
import socket
import struct
import time

from common.hp import ConnGuard, EventLog, State, hexdump, load_config, new_session, peer
from common.tlsfp import describe_non_protocol

DEVICE = "logix"

# CIP data types
BOOL, SINT, INT, DINT, REAL = 0xC1, 0xC2, 0xC3, 0xC4, 0xCA
FMT = {BOOL: "<B", SINT: "<b", INT: "<h", DINT: "<i", REAL: "<f"}
SIZE = {BOOL: 1, SINT: 1, INT: 2, DINT: 4, REAL: 4}

# General status codes
OK, PATH_SEG_ERR, PATH_UNKNOWN, PARTIAL, SVC_UNSUPPORTED, ATTR_UNSUPPORTED = 0, 4, 5, 6, 8, 0x14
NOT_ENOUGH_DATA, TOO_MUCH_DATA, GEN_ERR, PRIVILEGE = 0x13, 0x15, 0xFF, 0x0F

SERVICE_NAMES = {
    0x01: "get_attributes_all", 0x03: "get_attribute_list", 0x04: "set_attribute_list",
    0x05: "reset", 0x06: "stop", 0x07: "start", 0x0A: "multiple_service_packet",
    0x0E: "get_attribute_single", 0x10: "set_attribute_single", 0x4B: "execute_pccc",
    0x4C: "read_tag", 0x4D: "write_tag", 0x4E: "read_modify_write/forward_close",
    0x52: "read_tag_fragmented/unconnected_send", 0x53: "write_tag_fragmented",
    0x54: "forward_open", 0x55: "get_instance_attribute_list", 0x5B: "large_forward_open",
}
CLASS_NAMES = {0x01: "identity", 0x02: "message_router", 0x06: "connection_manager",
               0x64: "controller_name", 0x67: "pccc", 0x6B: "symbol", 0x6C: "template",
               0x8B: "wall_clock", 0x8E: "controller", 0xAC: "program", 0xF4: "port",
               0xF5: "tcpip", 0xF6: "ethernet_link"}

# ---------------------------------------------------------------------------
# Tag database. scope "" = controller, else program name.
#   name, type, plant_key (or None = memory-backed), scale, writable, dims, default
# ---------------------------------------------------------------------------
TAGS = [
    ("", "ElevTank_Level_Ft", REAL, "elev_level_ft", 1, False, 0, 0),
    ("", "GroundTank_Level_Ft", REAL, "ground_level_ft", 1, False, 0, 0),
    ("", "Booster_Flow_GPM", REAL, "booster_flow_gpm", 1, False, 0, 0),
    ("", "Discharge_PSI", REAL, "discharge_psi", 1, False, 0, 0),
    ("", "Suction_PSI", REAL, "suction_psi", 1, False, 0, 0),
    ("", "Cl2_Residual_mgL", REAL, "cl2_residual", 1, False, 0, 0),
    ("", "Cl2_Setpoint_mgL", REAL, "cl2_sp", 1, True, 0, 0),
    ("", "Cl2_Dose_Pct", REAL, "cl2_dose_pct", 1, False, 0, 0),
    ("", "Cl2_Mode", DINT, "cl2_mode", 1, True, 0, 0),
    ("", "Cl2_Manual_Pct", REAL, "cl2_manual_pct", 1, True, 0, 0),
    ("", "Cl2_HiAlarm_SP", REAL, "cl2_hi_alarm_sp", 1, True, 0, 0),
    ("", "Cl2_LoAlarm_SP", REAL, "cl2_lo_alarm_sp", 1, True, 0, 0),
    ("", "Cl2_Cylinder_Lbs", REAL, "cl2_tank_lbs", 1, False, 0, 0),
    ("", "Cl2_Leak_PPM", REAL, "cl2_leak_ppm", 1, False, 0, 0),
    ("", "Well4_Run", BOOL, "well_run", 1, False, 0, 0),
    ("", "Well4_Flow_GPM", REAL, "well_flow_gpm", 1, False, 0, 0),
    ("", "BP1_Run", BOOL, "bp1_run", 1, False, 0, 0),
    ("", "BP2_Run", BOOL, "bp2_run", 1, False, 0, 0),
    ("", "Station_Door_Open", BOOL, "door_open", 1, False, 0, 0),
    ("", "Alarm_Word", DINT, "alarm_word", 1, False, 0, 0),
    ("", "Alarm_Ack", BOOL, None, 1, True, 0, 0),
    ("", "HMI_Heartbeat", DINT, None, 1, True, 0, 0),
    ("", "BP_Starts", DINT, ("bp1_starts", "bp2_starts"), 1, False, 2, 0),
    ("", "Totalizer_Kgal", DINT, None, 1, True, 0, 48_211_907),
    ("MainProgram", "Cl2_PID_Kp", REAL, None, 1, True, 0, 4.0),
    ("MainProgram", "Cl2_PID_Ki", REAL, None, 1, True, 0, 0.35),
    ("MainProgram", "Cl2_PID_Out", REAL, "cl2_dose_pct", 1, False, 0, 0),
    ("MainProgram", "FlowPace_Ratio", REAL, None, 1, True, 0, 0.0185),
    ("Chlorination", "Analyzer_Raw", INT, "cl2_residual", 6553.5, False, 0, 0),
    ("Chlorination", "Analyzer_Fault", BOOL, None, 1, True, 0, 0),
]
SYSTEM_SYMBOLS = [  # (scope, name, symbol_type)
    ("", "Program:MainProgram", 0x1068), ("", "Program:Chlorination", 0x1068),
    ("", "Task:MainTask", 0x1070), ("", "Map:Local", 0x1069),
    ("MainProgram", "Routine:MainRoutine", 0x106D), ("MainProgram", "Routine:Cl2_PID", 0x106D),
    ("Chlorination", "Routine:MainRoutine", 0x106D),
]


class Tag:
    __slots__ = ("scope", "name", "typ", "key", "scale", "rw", "dims", "default", "iid")

    def __init__(self, scope, name, typ, key, scale, rw, dims, default, iid):
        self.scope, self.name, self.typ, self.key = scope, name, typ, key
        self.scale, self.rw, self.dims, self.default, self.iid = scale, rw, dims, default, iid

    @property
    def full(self):
        return f"Program:{self.scope}.{self.name}" if self.scope else self.name

    @property
    def count(self):
        return self.dims or 1

    @property
    def symbol_type(self):
        return self.typ | ((1 << 13) if self.dims else 0)


def build_db(cfg=None):
    # Seed from this sensor's Logix serial so instance IDs differ per deployment.
    serial = int(str((cfg or {}).get("enip", {}).get("serial", 0x5370)), 0)
    rnd = random.Random(serial or 0x5370)
    wn = str((cfg or {}).get("site", {}).get("well_no", 4))
    db, iid = [], 0x0F1A + rnd.randint(0, 0x200)
    for t in TAGS:
        t = (t[0], t[1].replace("Well4_", f"Well{wn}_"), *t[2:])
        iid += rnd.randint(3, 40)
        db.append(Tag(*t, iid))
    sys_entries, sid = [], 0x0100
    for scope, name, stype in SYSTEM_SYMBOLS:
        sid += rnd.randint(5, 60)
        sys_entries.append((scope, name, stype, sid))
    return db, sys_entries


# ---------------------------------------------------------------------------
# EPATH parsing
# ---------------------------------------------------------------------------
def parse_path(b: bytes):
    segs, i = [], 0
    try:
        while i < len(b):
            s = b[i]
            if s == 0x91:
                n = b[i + 1]
                segs.append(("sym", b[i + 2:i + 2 + n].decode("latin1")))
                i += 2 + n + (n & 1)
            elif s in (0x20, 0x24, 0x28, 0x30):
                segs.append(({0x20: "class", 0x24: "inst", 0x28: "elem", 0x30: "attr"}[s], b[i + 1]))
                i += 2
            elif s in (0x21, 0x25, 0x29, 0x31):
                segs.append(({0x21: "class", 0x25: "inst", 0x29: "elem", 0x31: "attr"}[s],
                             struct.unpack_from("<H", b, i + 2)[0]))
                i += 4
            elif s in (0x26, 0x2A):
                segs.append(("inst" if s == 0x26 else "elem", struct.unpack_from("<I", b, i + 2)[0]))
                i += 6
            elif s & 0xE0 == 0x00:  # port segment
                if s & 0x10:
                    n = b[i + 1]
                    segs.append(("port", (s & 0x0F, b[i + 2:i + 2 + n].decode("latin1"))))
                    i += 2 + n + (n & 1)
                else:
                    segs.append(("port", (s & 0x0F, b[i + 1])))
                    i += 2
            elif s == 0x34:  # electronic key
                segs.append(("key", b[i + 2:i + 10].hex()))
                i += 10
            else:
                segs.append(("raw", b[i:].hex()))
                break
    except (IndexError, struct.error):
        segs.append(("truncated", b[i:].hex()))
    return segs


def path_str(segs):
    out = []
    for k, v in segs:
        if k == "class":
            out.append(f"class 0x{v:02X}({CLASS_NAMES.get(v, '?')})")
        elif k in ("inst", "attr", "elem"):
            out.append(f"{k} {v}")
        elif k == "sym":
            out.append(v)
        else:
            out.append(f"{k}:{v}")
    return " / ".join(out)


def cip_reply(service, status=OK, data=b"", ext=b""):
    return bytes([service | 0x80, 0, status, len(ext) // 2]) + ext + data


class Logix:
    def __init__(self, cfg):
        self.cfg = cfg
        self.ec = cfg["enip"]
        self.st = State(cfg)
        self.log = EventLog(DEVICE, "enip", cfg["site"]["sensor_name"])
        self.guard = ConnGuard(cfg.get("limits", {}))
        self.db, self.sys = build_db(cfg)
        self.by_name = {t.full.lower(): t for t in self.db}
        self.by_iid = {(t.scope, t.iid): t for t in self.db}
        self.sessions: dict[int, dict] = {}
        self.conns: dict[int, dict] = {}

    # --- identity ------------------------------------------------------------
    def status_word(self):
        # KB 28917: byte0 0x60 = run, 0x70 = program; byte1 0x30 = remote
        run = self.st.get_i("logix_mode", 1) == 1
        return bytes([0x60 if run else 0x70, 0x30])

    def identity_body(self):
        e = self.ec
        name = e["product_name"].encode()
        return (struct.pack("<HHHBB", e["vendor_id"], e["device_type"], e["product_code"],
                            e["rev_major"], e["rev_minor"])
                + self.status_word() + struct.pack("<I", e["serial"]) + bytes([len(name)]) + name)

    def list_identity_item(self):
        ip = socket.inet_aton(self.ec.get("advertised_ip", "192.168.1.10"))
        body = (struct.pack("<H", 1) + struct.pack(">HH", 2, self.ec["port"]) + ip + b"\x00" * 8
                + self.identity_body() + b"\x03")
        return struct.pack("<HHH", 1, 0x0C, len(body)) + body

    # --- tag values ----------------------------------------------------------
    def tag_values(self, t: Tag) -> list:
        keys = t.key if isinstance(t.key, tuple) else [t.key] * t.count
        vals = []
        for i, k in enumerate(keys):
            if k is None:
                raw = self.st.get(f"logixmem:{t.full}:{i}")
                v = float(raw) if raw is not None else t.default
            else:
                v = self.st.get_f(k) * t.scale
            if t.typ == REAL:
                vals.append(float(v))
            elif t.typ == BOOL:
                vals.append(1 if v else 0)
            else:
                vals.append(int(round(v)))
        if t.name == "HMI_Heartbeat":
            vals = [int(time.time() * 2) & 0x7FFF]
        return vals

    def store(self, t: Tag, idx: int, v, src) -> dict:
        key = t.key[idx] if isinstance(t.key, tuple) else t.key
        if key is not None and t.rw:
            old, new = self.st.write(key, v / t.scale if t.scale != 1 else v, who=f"enip:{src[0]}")
            return {"tag": t.full, "index": idx, "plant_key": key, "old": old, "new": new}
        mk = f"logixmem:{t.full}:{idx}"
        old = self.st.get(mk, t.default)
        self.st.set_many({mk: v})
        return {"tag": t.full, "index": idx, "old": old, "new": v,
                "note": "read-only process value; accepted into controller memory" if key else None}

    def encode_vals(self, t, vals):
        return b"".join(struct.pack(FMT[t.typ], (0xFF if v else 0) if t.typ == BOOL else v)
                        for v in vals)

    def decode_vals(self, typ, data, n):
        sz = SIZE[typ]
        return [struct.unpack_from(FMT[typ], data, i * sz)[0] for i in range(n)
                if (i + 1) * sz <= len(data)]

    def resolve_tag(self, segs):
        """-> (Tag, element index) or (None, None)."""
        scope, tag, elem = "", None, 0
        it = list(segs)
        if it and it[0][0] == "sym" and it[0][1].lower().startswith("program:"):
            scope = it[0][1].split(":", 1)[1]
            it = it[1:]
        if it and it[0][0] == "sym":
            name = f"Program:{scope}.{it[0][1]}" if scope else it[0][1]
            tag = self.by_name.get(name.lower())
            it = it[1:]
        elif len(it) >= 2 and it[0] == ("class", 0x6B) and it[1][0] == "inst":
            tag = next((t for t in self.db if t.iid == it[1][1]
                        and t.scope.lower() == scope.lower()), None)
            it = it[2:]
        for k, v in it:
            if k == "elem":
                elem = v
            else:
                return None, None
        if tag is None or elem >= tag.count:
            return None, None
        return tag, elem

    # --- CIP request dispatch ----------------------------------------------
    def cip(self, req: bytes, ctx: dict, depth: int = 0) -> bytes:
        if len(req) < 2:
            return cip_reply(0, NOT_ENOUGH_DATA)
        svc, psize = req[0], req[1]
        path_b = req[2:2 + psize * 2]
        data = req[2 + psize * 2:]
        segs = parse_path(path_b)
        cls = next((v for k, v in segs if k == "class"), None)
        inst = next((v for k, v in segs if k == "inst"), None)
        src, session = ctx["src"], ctx["session"]
        ev = {"service": f"0x{svc:02X}", "service_name": SERVICE_NAMES.get(svc, "unknown"),
              "path": path_str(segs), "via": ctx.get("via")}

        # ---- Connection manager -------------------------------------------
        if cls == 0x06:
            if svc == 0x52:  # unconnected send
                try:
                    n = struct.unpack_from("<H", data, 2)[0]
                    inner = data[4:4 + n]
                    rp = data[4 + n + (n & 1):]
                    route = path_str(parse_path(rp[2:2 + rp[0] * 2])) if rp else ""
                except (struct.error, IndexError):
                    return cip_reply(svc, NOT_ENOUGH_DATA)
                return self.cip(inner, {**ctx, "via": f"unconnected_send[{route}]"}, depth + 1)
            if svc in (0x54, 0x5B):
                return self.forward_open(svc, data, ctx, ev)
            if svc == 0x4E:
                try:
                    serial, vendor, orig = struct.unpack_from("<HHI", data, 2)
                except struct.error:
                    return cip_reply(svc, NOT_ENOUGH_DATA)
                for cid, c in list(self.conns.items()):
                    if c["serial"] == serial and c["session"] == ctx["handle"]:
                        self.conns.pop(cid)
                self.log.event("forward_close", src=src, session=session, **ev)
                return cip_reply(svc, OK, struct.pack("<HHIBB", serial, vendor, orig, 0, 0))

        # ---- Message router: multiple service packet ----------------------
        if svc == 0x0A and cls == 0x02 and depth < 3:
            try:
                n = struct.unpack_from("<H", data, 0)[0]
                offs = list(struct.unpack_from(f"<{n}H", data, 2)) + [len(data)]
            except struct.error:
                return cip_reply(svc, NOT_ENOUGH_DATA)
            n = min(n, 200)
            replies = [self.cip(data[offs[i]:offs[i + 1]], {**ctx, "via": "multi_service"}, depth + 1)
                       for i in range(n)]
            hdr_len = 2 + 2 * n
            out_offs, pos = [], hdr_len
            for r in replies:
                out_offs.append(pos)
                pos += len(r)
            status = OK if all(r[2] in (OK, PARTIAL) for r in replies) else 0x1E
            return cip_reply(svc, status, struct.pack(f"<H{n}H", n, *out_offs) + b"".join(replies))

        # ---- Identity object -----------------------------------------------
        if cls == 0x01:
            if svc == 0x01:
                self.log.event("identity_read", src=src, session=session, **ev)
                return cip_reply(svc, OK, self.identity_body())
            if svc == 0x0E:
                attr = next((v for k, v in segs if k == "attr"), 0)
                body = self.identity_body()
                single = {1: body[0:2], 2: body[2:4], 3: body[4:6], 4: body[6:8], 5: body[8:10],
                          6: body[10:14], 7: body[14:]}.get(attr)
                self.log.event("identity_read", src=src, session=session, attribute=attr, **ev)
                return cip_reply(svc, OK, single) if single else cip_reply(svc, ATTR_UNSUPPORTED)
            if svc == 0x05:
                self.log.event("plc_reset", src=src, session=session, severity="critical",
                               reset_type=data[:1].hex(), **ev)
                self.st.reboot(DEVICE, down_s=40)
                ctx["drop"] = True
                return cip_reply(svc, OK)

        # ---- Controller name -------------------------------------------------
        if cls == 0x64 and svc == 0x01:
            name = self.ec.get("program_name", "Controller").encode()
            self.log.event("controller_name_read", src=src, session=session, **ev)
            return cip_reply(svc, OK, struct.pack("<H", len(name)) + name)

        # ---- Wall clock ------------------------------------------------------
        if cls == 0x8B and svc in (0x03, 0x04):
            try:
                n = struct.unpack_from("<H", data, 0)[0]
            except struct.error:
                return cip_reply(svc, NOT_ENOUGH_DATA)
            if svc == 0x03:
                attrs = struct.unpack_from(f"<{n}H", data, 2)
                body = struct.pack("<H", n)
                us = int((time.time() + self.st.get_f("logix_clock_offset")) * 1e6)
                for a in attrs:
                    if a == 6:
                        body += struct.pack("<HHQ", a, 0, us)
                    elif a == 11:  # DST adjust / tz info: report 0
                        body += struct.pack("<HHB", a, 0, 0)
                    else:
                        body += struct.pack("<HH", a, ATTR_UNSUPPORTED)
                self.log.event("clock_read", src=src, session=session, **ev)
                return cip_reply(svc, OK, body)
            try:
                a, us = struct.unpack_from("<HQ", data, 2)
                off = us / 1e6 - time.time()
                self.st.set_many({"logix_clock_offset": off})
            except struct.error:
                a, off = None, None
            self.log.event("clock_set", src=src, session=session, severity="warning",
                           attribute=a, offset_s=None if off is None else round(off), **ev)
            return cip_reply(svc, OK, struct.pack("<HHH", 1, a or 6, 0))

        # ---- Mode change (Start/Stop services) -----------------------------
        if svc in (0x06, 0x07) and cls in (0x01, 0x8E, 0x64, 0xAC, None):
            new = 1 if svc == 0x07 else 0
            old, _ = self.st.write("logix_mode", new, who=f"enip:{src[0]}")
            self.log.event("plc_mode_change", src=src, session=session, severity="critical",
                           mode="RUN" if new else "PROGRAM", previous=old, **ev)
            return cip_reply(svc, OK)

        # ---- Symbol class: tag listing --------------------------------------
        if svc == 0x55 and cls == 0x6B:
            return self.instance_attr_list(segs, data, ctx, ev)

        # ---- Tag services ----------------------------------------------------
        if svc in (0x4C, 0x52, 0x4D, 0x53, 0x4E) and cls != 0x06:
            return self.tag_service(svc, segs, data, ctx, ev)

        # ---- Anything else: log loud, answer like a real controller --------
        sev = "critical" if cls in (0x6C, 0x8E, 0xAC, 0x67, 0x68, 0x69, 0x6A) or svc in (0x4B, 0x10, 0x04) \
            else "notice"
        status = PATH_UNKNOWN if cls not in CLASS_NAMES else SVC_UNSUPPORTED
        self.log.event("unhandled_cip", src=src, session=session, severity=sev,
                       class_id=cls, instance=inst, data=hexdump(data, 2048),
                       answered_status=status, **ev)
        return cip_reply(svc, status)

    def forward_open(self, svc, data, ctx, ev):
        try:
            if svc == 0x54:
                (pt, to, ot_id, to_id, serial, vendor, orig, mult, _r1, _r2, _r3, ot_rpi,
                 ot_par, to_rpi, to_par, trig, psz) = struct.unpack_from("<BBIIHHIB3BIHIHBB", data, 0)
                cp = data[36:36 + psz * 2]
            else:
                (pt, to, ot_id, to_id, serial, vendor, orig, mult, _r1, _r2, _r3, ot_rpi,
                 ot_par, to_rpi, to_par, trig, psz) = struct.unpack_from("<BBIIHHIB3BIIIIBB", data, 0)
                cp = data[40:40 + psz * 2]
        except struct.error:
            return cip_reply(svc, NOT_ENOUGH_DATA)
        fp = {0x1009: "pycomm3 (default originator vendor 0x1009)",
              0x0001: "Rockwell software (RSLinx / Studio 5000) or a spoof of it"}.get(vendor)
        if vendor == 0x1009 and serial == 0x0427:
            fp = "pycomm3 (default vendor + connection serial)"
        new_id = random.getrandbits(32)
        self.conns[new_id] = {"session": ctx["handle"], "to_id": to_id, "serial": serial,
                              "src": ctx["src"], "seq": 0}
        self.log.event("forward_open", src=ctx["src"], session=ctx["session"],
                       large=svc == 0x5B, conn_serial=serial, vendor=vendor,
                       originator_serial=f"{orig:08x}", rpi_us=ot_rpi,
                       conn_path=path_str(parse_path(cp)), client_fingerprint=fp, **ev)
        return cip_reply(svc, OK, struct.pack("<IIHHIIIBB", new_id, to_id, serial, vendor,
                                              orig, ot_rpi, to_rpi, 0, 0))

    def instance_attr_list(self, segs, data, ctx, ev):
        scope = ""
        if segs and segs[0][0] == "sym" and segs[0][1].lower().startswith("program:"):
            scope = segs[0][1].split(":", 1)[1]
        start = next((v for k, v in segs if k == "inst"), 0)
        try:
            n = struct.unpack_from("<H", data, 0)[0]
            attrs = struct.unpack_from(f"<{n}H", data, 2)
        except struct.error:
            return cip_reply(0x55, NOT_ENOUGH_DATA)
        if scope and not any(s == "" and nm.lower() == f"program:{scope}".lower()
                             for s, nm, _, _ in self.sys):
            return cip_reply(0x55, PATH_UNKNOWN)
        entries = [(iid, nm, stype, 0, None) for s, nm, stype, iid in self.sys
                   if s.lower() == scope.lower()]
        entries += [(t.iid, t.name, t.symbol_type, t.dims, t) for t in self.db
                    if t.scope.lower() == scope.lower()]
        entries.sort()
        body, status = b"", OK
        for iid, nm, stype, dims, t in entries:
            if iid < start:
                continue
            rec = struct.pack("<I", iid)
            for a in attrs:
                if a == 1:
                    rec += struct.pack("<H", len(nm)) + nm.encode()
                elif a == 2:
                    rec += struct.pack("<H", stype)
                elif a == 3:
                    rec += struct.pack("<I", 0x0000_0000 if t is None else 0x2000 + iid * 4)
                elif a == 5:
                    rec += struct.pack("<I", 0x0010_0000 + iid * 16)
                elif a == 6:
                    rec += struct.pack("<I", (1 << 26) | 0x0C)
                elif a == 7:
                    rec += struct.pack("<H", SIZE.get(stype & 0xFF, 0))
                elif a == 8:
                    rec += struct.pack("<III", dims, 0, 0)
                elif a == 10:
                    rec += bytes([0 if (t is None or t.rw) else 2])
            if len(body) + len(rec) > 480:
                status = PARTIAL
                break
            body += rec
        self.log.event("tag_list", src=ctx["src"], session=ctx["session"], severity="notice",
                       scope=scope or "controller", start_instance=start, attributes=list(attrs),
                       partial=status == PARTIAL, **ev)
        return cip_reply(0x55, status, body)

    def tag_service(self, svc, segs, data, ctx, ev):
        src, session = ctx["src"], ctx["session"]
        tag, elem = self.resolve_tag(segs)
        if tag is None:
            self.log.event("tag_not_found", src=src, session=session, severity="notice", **ev)
            return cip_reply(svc, PATH_UNKNOWN, ext=b"\x00\x00")
        ev["tag"] = tag.full
        try:
            if svc in (0x4C, 0x52):
                count = struct.unpack_from("<H", data, 0)[0] or 1
                offset = struct.unpack_from("<I", data, 2)[0] if svc == 0x52 else 0
                if elem + count > tag.count:
                    return cip_reply(svc, PATH_SEG_ERR if count else NOT_ENOUGH_DATA)
                vals = self.tag_values(tag)[elem:elem + count]
                raw = self.encode_vals(tag, vals)[offset:]
                self.log.event("tag_read", src=src, session=session, element=elem,
                               count=count, value=vals if len(vals) > 1 else vals[0], **ev)
                return cip_reply(svc, OK, struct.pack("<H", tag.typ) + raw)

            if svc in (0x4D, 0x53):
                typ, count = struct.unpack_from("<HH", data, 0)
                off = 4
                if svc == 0x53:
                    offset = struct.unpack_from("<I", data, 4)[0]
                    off = 8
                    elem += offset // SIZE.get(typ & 0xFF, 1)
                if typ & 0xFF != tag.typ:
                    self.log.event("tag_write_type_mismatch", src=src, session=session,
                                   severity="warning", sent_type=f"0x{typ:04X}",
                                   data=hexdump(data), **ev)
                    return cip_reply(svc, GEN_ERR, ext=b"\x07\x21")
                vals = self.decode_vals(tag.typ, data[off:], count)
                changes = [self.store(tag, elem + i, v, src) for i, v in enumerate(vals)
                           if elem + i < tag.count]
                self.log.event("tag_write", src=src, session=session, severity="warning",
                               element=elem, values=vals, changes=changes, **ev)
                return cip_reply(svc, OK)

            if svc == 0x4E:  # read-modify-write (bit set/clear)
                sz = struct.unpack_from("<H", data, 0)[0]
                or_m = int.from_bytes(data[2:2 + sz], "little")
                and_m = int.from_bytes(data[2 + sz:2 + 2 * sz], "little")
                cur = int(self.tag_values(tag)[elem])
                new = (cur | or_m) & and_m
                if tag.typ == BOOL:
                    new = 1 if new else 0
                ch = self.store(tag, elem, new, src)
                self.log.event("tag_write", src=src, session=session, severity="warning",
                               element=elem, rmw={"or": hex(or_m), "and": hex(and_m)},
                               changes=[ch], **ev)
                return cip_reply(svc, OK)
        except (struct.error, IndexError):
            return cip_reply(svc, NOT_ENOUGH_DATA)
        return cip_reply(svc, SVC_UNSUPPORTED)

    # --- encapsulation -------------------------------------------------------
    def cpf_items(self, b: bytes):
        items, pos = [], 0
        n = struct.unpack_from("<H", b, 0)[0]
        pos = 2
        for _ in range(min(n, 8)):
            typ, ln = struct.unpack_from("<HH", b, pos)
            items.append((typ, b[pos + 4:pos + 4 + ln]))
            pos += 4 + ln
        return items

    def encap(self, cmd, session, data, ctx) -> tuple[int, int, bytes] | None:
        """Returns (status, session_handle, response_data) or None for no reply."""
        src = ctx["src"]
        if cmd == 0x0000:  # NOP
            return None
        if cmd == 0x0063:
            self.log.event("list_identity", src=src, session=ctx["session"], transport=ctx["transport"])
            return OK, 0, self.list_identity_item()
        if cmd == 0x0004:
            self.log.event("list_services", src=src, session=ctx["session"], transport=ctx["transport"])
            name = b"Communications\x00\x00"
            return OK, 0, struct.pack("<HHHHH", 1, 0x0100, 4 + len(name), 1, 0x0120) + name
        if cmd == 0x0064:
            self.log.event("list_interfaces", src=src, session=ctx["session"])
            return OK, 0, struct.pack("<H", 0)
        if cmd == 0x0065:
            ver = struct.unpack_from("<H", data, 0)[0] if len(data) >= 2 else 0
            if ver != 1:
                self.log.event("register_session_bad_version", src=src, session=ctx["session"],
                               severity="notice", version=ver)
                return 0x69, 0, data[:4]
            h = random.getrandbits(32) or 1
            self.sessions[h] = {"src": src}
            ctx["handle"] = h
            self.log.event("register_session", src=src, session=ctx["session"], handle=f"{h:08x}")
            return OK, h, data[:4]
        if cmd == 0x0066:
            self.log.event("unregister_session", src=src, session=ctx["session"])
            self.sessions.pop(session, None)
            ctx["drop"] = True
            return None
        if cmd in (0x006F, 0x0070):
            if session not in self.sessions:
                self.log.event("invalid_session", src=src, session=ctx["session"],
                               severity="notice", handle=f"{session:08x}")
                return 0x64, session, b""
            ctx["handle"] = session
            try:
                items = self.cpf_items(data[6:])
            except struct.error:
                return 0x03, session, b""
            if cmd == 0x006F:
                msg = next((d for t, d in items if t == 0x00B2), None)
                if msg is None:
                    return 0x03, session, b""
                resp = self.cip(msg, {**ctx, "via": "ucmm"})
                cpf = struct.pack("<IHH", 0, 0, 2) + struct.pack("<HH", 0, 0) + \
                    struct.pack("<HH", 0x00B2, len(resp)) + resp
                return OK, session, cpf
            addr = next((d for t, d in items if t == 0x00A1), b"\x00" * 4)
            msg = next((d for t, d in items if t == 0x00B1), b"\x00\x00")
            cid = struct.unpack("<I", addr[:4])[0]
            conn = self.conns.get(cid)
            seq = msg[:2]
            if conn is None:
                self.log.event("unknown_connection", src=src, session=ctx["session"],
                               severity="notice", conn_id=f"{cid:08x}")
                resp = cip_reply(msg[2] if len(msg) > 2 else 0, 0x01, ext=b"\x07\x01")
                to_id = 0
            else:
                resp = self.cip(msg[2:], {**ctx, "via": "connected"})
                to_id = conn["to_id"]
            body = seq + resp
            cpf = struct.pack("<IHH", 0, 0, 2) + struct.pack("<HHI", 0x00A1, 4, to_id) + \
                struct.pack("<HH", 0x00B1, len(body)) + body
            return OK, session, cpf
        self.log.event("unknown_encap_command", src=src, session=ctx["session"], severity="notice",
                       command=f"0x{cmd:04X}", data=hexdump(data))
        return 0x01, session, b""

    async def client(self, reader, writer):
        src = peer(writer)
        session = new_session()
        if self.st.is_down(DEVICE) or not self.guard.acquire(src[0]):
            writer.close()
            return
        t0, n = time.time(), 0
        ctx = {"src": src, "session": session, "transport": "tcp", "handle": 0}
        self.log.event("connect", src=src, dst_port=self.ec["port"], session=session)
        idle = self.cfg.get("limits", {}).get("idle_timeout_s", 180)
        maxb = self.cfg.get("limits", {}).get("max_frame_bytes", 65536)
        try:
            while True:
                hdr = await asyncio.wait_for(reader.readexactly(24), idle)
                cmd, ln, sess, status, sctx, opts = struct.unpack("<HHII8sI", hdr)
                if ln > maxb or (n == 0 and cmd not in (0, 4, 0x63, 0x64, 0x65, 0x66, 0x6F, 0x70)):
                    # Probably not EtherNet/IP (HTTP, TLS, banner grab...)
                    extra = b""
                    try:
                        extra = await asyncio.wait_for(reader.read(2048), 1.5)
                    except Exception:
                        pass
                    self.log.event("non_enip", src=src, session=session, severity="notice",
                                   **describe_non_protocol(hdr + extra))
                    break
                data = await asyncio.wait_for(reader.readexactly(ln), idle) if ln else b""
                n += 1
                r = self.encap(cmd, sess, data, ctx)
                if r is not None:
                    rstatus, rsess, rdata = r
                    await asyncio.sleep(random.uniform(0.002, 0.009))
                    writer.write(struct.pack("<HHII8sI", cmd, len(rdata), rsess, rstatus, sctx, 0) + rdata)
                    await writer.drain()
                if ctx.get("drop"):
                    break
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        except Exception as e:
            self.log.event("error", src=src, session=session, severity="notice", error=repr(e))
        finally:
            self.guard.release(src[0])
            h = ctx.get("handle")
            self.sessions.pop(h, None)
            for cid in [c for c, v in self.conns.items() if v["session"] == h]:
                self.conns.pop(cid, None)
            self.log.event("disconnect", src=src, session=session, frames=n,
                           duration_s=round(time.time() - t0, 2))
            try:
                writer.close()
            except Exception:
                pass


class UDPProto(asyncio.DatagramProtocol):
    def __init__(self, plc: Logix, port: int):
        self.plc, self.port = plc, port

    def connection_made(self, transport):
        self.t = transport

    def datagram_received(self, data, addr):
        src = (addr[0].removeprefix("::ffff:"), addr[1])
        if self.port != self.plc.ec["port"] or len(data) < 24:
            self.plc.log.event("udp_packet", src=src, dst_port=self.port, severity="notice",
                               raw=hexdump(data, 512))
            return
        cmd, ln, sess, status, sctx, opts = struct.unpack_from("<HHII8sI", data)
        if self.plc.st.is_down(DEVICE):
            return
        ctx = {"src": src, "session": new_session(), "transport": "udp", "handle": 0}
        if cmd in (0x0063, 0x0004, 0x0064):
            r = self.plc.encap(cmd, sess, data[24:24 + ln], ctx)
            rstatus, rsess, rdata = r
            self.t.sendto(struct.pack("<HHII8sI", cmd, len(rdata), 0, rstatus, sctx, 0) + rdata, addr)
        else:
            self.plc.log.event("udp_encap", src=src, dst_port=self.port, severity="notice",
                               command=f"0x{cmd:04X}", raw=hexdump(data, 512))


async def main():
    cfg = load_config()
    plc = Logix(cfg)
    port = cfg["enip"]["port"]
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(lambda: UDPProto(plc, port), local_addr=("0.0.0.0", port))
    await loop.create_datagram_endpoint(lambda: UDPProto(plc, 2222), local_addr=("0.0.0.0", 2222))
    srv = await asyncio.start_server(plc.client, host="0.0.0.0", port=port)
    plc.log.event("service_start", port=port)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
