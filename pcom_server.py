"""Unitronics Vision V570 emulator - PCOM/TCP on port 20256.

Implements the PCOM TCP envelope (6-byte header, ASCII 0x65 / binary 0x66)
and the ASCII command set from Unitronics' public PCOM spec:

  ID UG US RC SC CCR CCS CCE CCI
  read : RE RA RB GS RT RM RW RNL RND RNF GF RNH RNJ GT GP GX GY
  write: SA SB SS SW SNL SND SNF SF SNH SNJ

Operands are backed by the shared plant model, so reads return live process
values and writes to setpoints, modes or the run/stop state change the
process (visible on the HMI and to the other PLCs).

Binary mode (/_OPLC) frames are fully logged; Get PLC Name (0x0C) and read
operands (0x4D) are answered, other commands get a bare acknowledgement.
This is the protocol used to download projects (the 2023 CyberAv3ngers HMI
defacements), so every binary frame is kept as hex.
"""
from __future__ import annotations

import asyncio
import random
import struct
import time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from common.hp import ConnGuard, EventLog, State, hexdump, load_config, new_session, peer
from common.tlsfp import describe_non_protocol

DEVICE = "v570"
ASCII, BINARY = 0x65, 0x66

# ---------------------------------------------------------------------------
# Operand map: (operand, address) -> (plant key, scale, writable)
# Value on the wire = plant value * scale (rounded).
# ---------------------------------------------------------------------------
MAP = {
    ("I", 0): ("bp1_run", 1, False), ("I", 1): ("bp2_run", 1, False),
    ("I", 2): ("bp1_fault", 1, False), ("I", 3): ("bp2_fault", 1, False),
    ("I", 4): ("door_open", 1, False), ("I", 5): ("utility_power", 1, False),
    ("O", 0): ("bp1_run", 1, True), ("O", 1): ("bp2_run", 1, True),
    ("MI", 0): ("elev_level_ft", 100, False), ("MI", 1): ("ground_level_ft", 100, False),
    ("MI", 2): ("suction_psi", 100, False), ("MI", 3): ("discharge_psi", 100, False),
    ("MI", 4): ("booster_flow_gpm", 1, False),
    ("MI", 5): ("bp1_amps", 10, False), ("MI", 6): ("bp2_amps", 10, False),
    ("MI", 10): ("sp_lead_start_ft", 100, True), ("MI", 11): ("sp_lead_stop_ft", 100, True),
    ("MI", 12): ("sp_lag_start_ft", 100, True), ("MI", 13): ("sp_elev_hi_ft", 100, True),
    ("MI", 14): ("sp_elev_lo_ft", 100, True), ("MI", 15): ("sp_lo_suction_psi", 100, True),
    ("MI", 20): ("bp1_mode", 1, True), ("MI", 21): ("bp2_mode", 1, True),
    ("MI", 22): ("bp_lead", 1, True), ("MI", 30): ("alarm_word", 1, False),
    ("ML", 0): ("bp1_runtime_s", 1 / 3600, False), ("ML", 1): ("bp2_runtime_s", 1 / 3600, False),
    ("ML", 2): ("bp1_starts", 1, False), ("ML", 3): ("bp2_starts", 1, False),
    ("MB", 0): ("bp1_fault", 1, True), ("MB", 1): ("bp2_fault", 1, True),
}
# Setpoint sanity limits a real program would clamp to (engineering units)
CLAMP = {"bp1_mode": (0, 2), "bp2_mode": (0, 2), "bp_lead": (1, 2)}

# ASCII command -> (operand, kind, chars per item, is_write)
CMDS = {
    "RE": ("I", "bit", 1, False), "RA": ("O", "bit", 1, False),
    "RB": ("MB", "bit", 1, False), "GS": ("SB", "bit", 1, False),
    "RT": ("T", "bit", 1, False), "RM": ("C", "bit", 1, False),
    "RW": ("MI", "int", 4, False), "GF": ("SI", "int", 4, False),
    "RNL": ("ML", "int", 8, False), "RND": ("DW", "int", 8, False),
    "RNF": ("MF", "int", 8, False), "RNH": ("SL", "int", 8, False),
    "RNJ": ("SDW", "int", 8, False), "GT": ("TC", "int", 8, False),
    "GP": ("TP", "int", 8, False), "GX": ("CC", "int", 4, False),
    "GY": ("CP", "int", 4, False),
    "SA": ("O", "bit", 1, True), "SB": ("MB", "bit", 1, True), "SS": ("SB", "bit", 1, True),
    "SW": ("MI", "int", 4, True), "SF": ("SI", "int", 4, True),
    "SNL": ("ML", "int", 8, True), "SND": ("DW", "int", 8, True),
    "SNF": ("MF", "int", 8, True), "SNH": ("SL", "int", 8, True),
    "SNJ": ("SDW", "int", 8, True),
}
ADMIN = {"CCR": "run", "CCS": "stop", "CCE": "reset", "CCI": "init"}
ORDERED = sorted(list(CMDS) + list(ADMIN) + ["ID", "UG", "US", "RC", "SC"], key=len, reverse=True)

# Binary operand type codes (PCOM spec)
BIN_TYPES = {1: "MB", 2: "SB", 3: "MI", 4: "SI", 5: "ML", 6: "SL", 7: "MF", 8: "SF",
             9: "I", 10: "O", 11: "T", 12: "C", 16: "DW", 17: "SDW", 18: "CC", 19: "CP",
             20: "TC", 21: "TP"}
BIN_SIZE = {"MB": 1, "SB": 1, "I": 1, "O": 1, "T": 1, "C": 1, "MI": 2, "SI": 2, "CC": 2,
            "CP": 2, "ML": 4, "SL": 4, "MF": 4, "SF": 4, "DW": 4, "SDW": 4, "TC": 4, "TP": 4}


def cks_ascii(body: bytes) -> bytes:
    return f"{sum(body) % 256:02X}".encode()


def cks_bin(data: bytes) -> int:
    return (-sum(data)) & 0xFFFF


class V570:
    def __init__(self, cfg):
        self.cfg = cfg
        self.pc = cfg["pcom"]
        self.st = State(cfg)
        self.log = EventLog(DEVICE, "pcom", cfg["site"]["sensor_name"])
        self.guard = ConnGuard(cfg.get("limits", {}))
        self.tz = ZoneInfo(cfg["site"].get("timezone", "UTC"))
        self.unit_id = self.st.get("v570_unit_id", self.pc.get("unit_id", "00"))

    # --- operand memory ------------------------------------------------------
    def _mem_key(self, op, addr):
        return f"v570mem:{op}:{addr}"

    def _system_value(self, op, addr):
        """Plausible system operands (scan time, uptime, OS values)."""
        up = self.st.uptime_s(DEVICE)
        if op == "SI":
            return {0: 0, 1: random.randint(8, 14), 2: 0, 3: 1, 9: 0,
                    10: random.randint(9, 12), 30: 3, 31: 28}.get(addr)
        if op == "SL":
            return {0: up // 60, 1: up}.get(addr)
        if op == "SB":
            return {0: 0, 1: 0, 2: 1, 3: int(time.time()) % 2, 4: 1}.get(addr)
        return None

    def read_operand(self, op, addr) -> int:
        m = MAP.get((op, addr))
        if m:
            key, scale, _ = m
            return int(round(self.st.get_f(key) * scale))
        v = self._system_value(op, addr)
        if v is not None:
            return int(v)
        raw = self.st.get(self._mem_key(op, addr))
        return int(raw) if raw is not None else 0

    def write_operand(self, op, addr, value, src) -> dict:
        m = MAP.get((op, addr))
        if m and m[2]:
            key, scale, _ = m
            v = value / scale if scale != 1 else value
            if key in CLAMP:
                lo, hi = CLAMP[key]
                v = min(max(int(v), lo), hi)
            old, new = self.st.write(key, v, who=f"pcom:{src[0]}")
            return {"operand": f"{op}{addr}", "plant_key": key, "old": old, "new": new}
        self.st.set_many({self._mem_key(op, addr): value})
        return {"operand": f"{op}{addr}", "value": value, "mapped": bool(m)}

    # --- ASCII ---------------------------------------------------------------
    def handle_ascii(self, payload: bytes, src, session) -> bytes | None:
        if not (payload.startswith(b"/") and payload.endswith(b"\r")) or len(payload) < 7:
            self.log.event("malformed_ascii", src=src, session=session, severity="notice",
                           raw=hexdump(payload))
            return None
        body, cks = payload[1:-3], payload[-3:-1]
        if cks_ascii(body) != cks.upper():
            self.log.event("bad_checksum", src=src, session=session, severity="notice",
                           raw=payload.decode("latin1"))
            return None
        try:
            text = body.decode("ascii")
        except UnicodeDecodeError:
            return None
        uid, rest = text[:2], text[2:]
        cmd = next((c for c in ORDERED if rest.startswith(c)), None)
        args = rest[len(cmd):] if cmd else rest
        base = {"unit_id": uid, "command": cmd or rest[:3], "raw": payload.decode("latin1")}
        if uid not in ("00", self.unit_id):
            self.log.event("unit_id_probe", src=src, session=session, severity="info", **base)
            return None
        if cmd is None:
            self.log.event("unknown_command", src=src, session=session, severity="notice", **base)
            return None

        def reply(data: str) -> bytes:
            b = f"A{uid}{data}".encode()
            return b"/" + b + cks_ascii(b) + b"\r"

        if cmd == "ID":
            p = self.pc
            r = reply("ID" + p["model_code"] + p["hw_version"] + p["os_major"]
                      + p["os_minor"] + p["os_build"])
            # log exactly what a scanner received, so persona drift is visible
            self.log.event("identify", src=src, session=session,
                           reply=r.decode("latin1").strip(), **base)
            return r
        if cmd == "UG":
            self.log.event("get_unit_id", src=src, session=session, **base)
            return reply("UG" + self.unit_id)
        if cmd == "US":
            new = args[:2]
            self.log.event("set_unit_id", src=src, session=session, severity="warning",
                           old=self.unit_id, new=new, **base)
            if len(new) == 2:
                self.unit_id = new
                self.st.set_many({"v570_unit_id": new})
            return reply("US")
        if cmd == "RC":
            t = datetime.now(self.tz) + timedelta(seconds=self.st.get_f("v570_clock_offset"))
            dow = t.isoweekday() % 7 + 1
            self.log.event("read_clock", src=src, session=session, **base)
            return reply("RC" + f"{t.second:02d}{t.minute:02d}{t.hour:02d}{dow:02d}"
                                f"{t.day:02d}{t.month:02d}{t.year % 100:02d}")
        if cmd == "SC":
            detail = {"requested": args}
            try:
                ss, mm, hh, _, dd, mo, yy = (int(args[i:i + 2]) for i in range(0, 14, 2))
                want = datetime(2000 + yy, mo, dd, hh, mm, ss, tzinfo=self.tz)
                off = (want - datetime.now(self.tz)).total_seconds()
                self.st.set_many({"v570_clock_offset": off})
                detail["offset_s"] = round(off)
            except Exception:
                pass
            self.log.event("set_clock", src=src, session=session, severity="warning",
                           **detail, **base)
            return reply("SC")
        if cmd in ADMIN:
            action = ADMIN[cmd]
            sev = "critical"
            if action == "run":
                old, _ = self.st.write("v570_mode", 1, who=f"pcom:{src[0]}")
                sev = "warning"
            elif action == "stop":
                old, _ = self.st.write("v570_mode", 0, who=f"pcom:{src[0]}")
            else:
                old = self.st.get("v570_mode")
                self.st.reboot(DEVICE, down_s=30)
                self.st.set_many({"v570_mode": 1})
            self.log.event("plc_control", src=src, session=session, severity=sev,
                           action=action, previous_mode=old, **base)
            return reply("CC")

        op, kind, width, is_write = CMDS[cmd]
        try:
            addr = int(args[0:4], 16)
            count = int(args[4:6], 16)
        except ValueError:
            self.log.event("malformed_args", src=src, session=session, severity="notice", **base)
            return None
        count = max(1, min(count, 255))
        if not is_write:
            vals = [self.read_operand(op, addr + i) for i in range(count)]
            if kind == "bit":
                data = "".join("1" if v else "0" for v in vals)
            else:
                mask = (1 << (width * 4)) - 1
                data = "".join(f"{v & mask:0{width}X}" for v in vals)
            mapped = [f"{op}{addr + i}" for i in range(count) if (op, addr + i) in MAP]
            self.log.event("read", src=src, session=session,
                           severity="notice" if count > 16 else "info",
                           operand=op, address=addr, count=count, mapped=mapped, **base)
            return reply(cmd + data)

        data = args[6:]
        changes = []
        for i in range(count):
            chunk = data[i * width:(i + 1) * width]
            if len(chunk) < width:
                break
            v = int(chunk, 16)
            if kind == "int" and v >= 1 << (width * 4 - 1):
                v -= 1 << (width * 4)
            changes.append(self.write_operand(op, addr + i, v, src))
        self.log.event("write", src=src, session=session, severity="warning",
                       operand=op, address=addr, count=count, changes=changes, **base)
        return reply(cmd)

    # --- binary --------------------------------------------------------------
    def handle_binary(self, payload: bytes, src, session) -> bytes | None:
        if len(payload) < 27 or not payload.startswith(b"/_OPLC"):
            self.log.event("malformed_binary", src=src, session=session, severity="notice",
                           raw=hexdump(payload))
            return None
        hdr = payload[:24]
        cmd = hdr[12]
        dlen = struct.unpack_from("<H", hdr, 20)[0]
        details = payload[24:24 + dlen]
        name = {0x0C: "get_plc_name", 0x4D: "read_operands", 0x04: "read_datatable",
                0x44: "write_datatable", 0x01: "read_ram_ee", 0x41: "write_ram_ee",
                0x19: "plc_info"}.get(cmd, f"cmd_0x{cmd:02x}")
        if cmd in (0x0C, 0x4D, 0x04, 0x19, 0x01):
            sev = "notice"          # reads / identification
        elif cmd in (0x44, 0x41):
            sev = "warning"         # data-table / memory writes
        else:
            sev = "critical"        # anything else: download, flash, run/stop...
        self.log.event("binary_command", src=src, session=session, severity=sev,
                       command=name, cmd_byte=cmd, details_len=dlen,
                       header=hdr.hex(), details=hexdump(details))

        rdetails = b""
        if cmd == 0x0C:
            rdetails = self.pc.get("plc_name", "V570").encode() + b"\x00"
        elif cmd == 0x4D:
            n_req = struct.unpack_from("<H", hdr, 18)[0]
            off = 0
            for _ in range(max(0, min(n_req, 64))):
                if off + 6 > len(details):
                    break
                cnt, typ, _ff, first = struct.unpack_from("<HBBH", details, off)
                off += 6
                op = BIN_TYPES.get(typ & 0x7F, "MI")
                size = BIN_SIZE.get(op, 2)
                for i in range(min(cnt, 256)):
                    v = self.read_operand(op, first + i)
                    rdetails += (v & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
        elif cmd == 0x04:
            rdetails = b"\x00" * min(512, max(0, struct.unpack_from("<H", details, 0)[0]
                                              * struct.unpack_from("<H", details, 2)[0]
                                              if len(details) >= 4 else 0))

        rh = bytearray(hdr)
        rh[6], rh[7] = hdr[7], hdr[6]
        rh[12] = (cmd + 0x80) & 0xFF
        struct.pack_into("<H", rh, 20, len(rdetails))
        struct.pack_into("<H", rh, 22, cks_bin(bytes(rh[:22])))
        return bytes(rh) + rdetails + struct.pack("<H", cks_bin(rdetails)) + b"\\"

    # --- TCP -----------------------------------------------------------------
    async def client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        src = peer(writer)
        session = new_session()
        if self.st.is_down(DEVICE) or not self.guard.acquire(src[0]):
            writer.close()
            return
        t0, frames = time.time(), 0
        self.log.event("connect", src=src, dst_port=self.pc["port"], session=session)
        idle = self.cfg.get("limits", {}).get("idle_timeout_s", 180)
        maxb = self.cfg.get("limits", {}).get("max_frame_bytes", 65536)
        try:
            while True:
                hdr = await asyncio.wait_for(reader.readexactly(6), idle)
                tid, mode, _rsv, length = struct.unpack("<HBBH", hdr)
                if mode not in (ASCII, BINARY) or length > maxb:
                    rest = b""
                    try:
                        rest = await asyncio.wait_for(reader.read(2048), 2)
                    except Exception:
                        pass
                    self.log.event("non_pcom", src=src, session=session, severity="notice",
                                   **describe_non_protocol(hdr + rest))
                    break
                payload = await asyncio.wait_for(reader.readexactly(length), idle)
                frames += 1
                resp = (self.handle_ascii if mode == ASCII else self.handle_binary)(
                    payload, src, session)
                if resp is None:
                    continue
                await asyncio.sleep(random.uniform(0.004, 0.018))  # PLC scan jitter
                writer.write(struct.pack("<HBBH", tid, mode, 0, len(resp)) + resp)
                await writer.drain()
                if self.st.is_down(DEVICE):
                    break  # reset/init: drop link like a rebooting PLC
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        except Exception as e:
            self.log.event("error", src=src, session=session, severity="notice", error=repr(e))
        finally:
            self.guard.release(src[0])
            self.log.event("disconnect", src=src, session=session, frames=frames,
                           duration_s=round(time.time() - t0, 2))
            try:
                writer.close()
            except Exception:
                pass

    async def serve(self):
        srv = await asyncio.start_server(self.client, host="0.0.0.0", port=self.pc["port"])
        self.log.event("service_start", port=self.pc["port"])
        async with srv:
            await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(V570(load_config()).serve())
