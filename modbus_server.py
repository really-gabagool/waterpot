"""Schneider Modicon M221 emulator (Well 4 raw-water pump) - Modbus/TCP on 502.

Function codes: 1 2 3 4 5 6 15 16 23, 8 (diagnostics echo), 43/14 (device
identification). FC 90 (0x5A, Schneider UMAS / SoMachine programming) is
logged in full and refused, because that's how M221 logic is read and
written, so any FC 90 traffic is high-value.

Memory model: mapped addresses read and write the shared plant; everything
else in the valid M221 ranges is backed by persistent memory, so values an
attacker writes "stick" like they would on a real controller.
"""
from __future__ import annotations

import asyncio
import random
import struct
import time

from common.hp import ConnGuard, EventLog, State, hexdump, load_config, new_session, peer
from common.tlsfp import describe_non_protocol

DEVICE = "m221"

# table -> {address: (plant_key, scale, writable)}
HOLD = {
    0: ("well_mode", 1, True), 1: ("sp_well_start_ft", 100, True), 2: ("sp_well_stop_ft", 100, True),
    10: ("ground_level_ft", 100, False), 11: ("well_flow_gpm", 1, False),
    12: ("well_amps", 10, False), 13: ("well_dtw_ft", 10, False), 30: ("alarm_word", 1, False),
}
INPUT = {0: ("ground_level_ft", 100), 1: ("well_flow_gpm", 1), 2: ("well_amps", 10),
         3: ("well_dtw_ft", 10)}
COILS = {0: ("well_run", True), 1: ("door_open", False)}
DISCRETE = {0: "well_run", 3: "door_open", 4: "utility_power"}
LIMITS = {"coil": 1024, "discrete": 14, "hold": 8000, "input": 256}
CLAMP = {"well_mode": (0, 2)}


class M221:
    def __init__(self, cfg):
        self.cfg = cfg
        self.mc = cfg["modbus"]
        self.st = State(cfg)
        self.log = EventLog(DEVICE, "modbus", cfg["site"]["sensor_name"])
        self.guard = ConnGuard(cfg.get("limits", {}))
        self.units = set(self.mc.get("answer_unit_ids", [0, 1, 255]))

    # --- memory --------------------------------------------------------------
    def _mem(self, table, a):
        return f"m221mem:{table}:{a}"

    def read_hold(self, a):
        if a in HOLD:
            k, sc, _ = HOLD[a]
            return int(round(self.st.get_f(k) * sc)) & 0xFFFF
        if a in (20, 21):  # well runtime hours, 32-bit, low word first
            h = int(self.st.get_f("well_runtime_s") / 3600)
            return (h & 0xFFFF) if a == 20 else (h >> 16)
        if a == 50:  # seconds counter (%SW-ish heartbeat)
            return int(time.time()) & 0xFFFF
        return self.st.get_i(self._mem("hold", a), 0) & 0xFFFF

    def read_input(self, a):
        if a in INPUT:
            k, sc = INPUT[a]
            return int(round(self.st.get_f(k) * sc)) & 0xFFFF
        return self.st.get_i(self._mem("input", a), 0) & 0xFFFF

    def read_coil(self, a):
        if a in COILS:
            return 1 if self.st.get_b(COILS[a][0]) else 0
        return 1 if self.st.get_i(self._mem("coil", a), 0) else 0

    def read_discrete(self, a):
        if a in DISCRETE:
            return 1 if self.st.get_b(DISCRETE[a]) else 0
        return 0

    def write_hold(self, a, v, src):
        if a in HOLD and HOLD[a][2]:
            k, sc, _ = HOLD[a]
            val = v / sc if sc != 1 else v
            if k in CLAMP:
                val = min(max(int(val), CLAMP[k][0]), CLAMP[k][1])
            old, new = self.st.write(k, val, who=f"modbus:{src[0]}")
            return {"register": a, "plant_key": k, "old": old, "new": new}
        old = self.st.get(self._mem("hold", a), "0")
        self.st.set_many({self._mem("hold", a): v})
        return {"register": a, "old": old, "new": v, "mapped": a in HOLD}

    def write_coil(self, a, v, src):
        if a in COILS and COILS[a][1]:
            old, new = self.st.write(COILS[a][0], v, who=f"modbus:{src[0]}")
            return {"coil": a, "plant_key": COILS[a][0], "old": old, "new": new}
        old = self.st.get(self._mem("coil", a), "0")
        self.st.set_many({self._mem("coil", a): v})
        return {"coil": a, "old": old, "new": v}

    # --- PDU -----------------------------------------------------------------
    def device_id(self, code, obj):
        m = self.mc
        objs = {0: m["vendor_name"], 1: m["product_code"], 2: m["revision"],
                3: m.get("vendor_url", ""), 4: m.get("product_name", ""),
                5: m.get("model_name", ""), 6: m.get("app_name", "")}
        if code == 4:
            sel = [obj] if obj in objs else None
            if sel is None:
                return None
        else:
            hi = {1: 2, 2: 6, 3: 6}.get(code)
            if hi is None:
                return None
            sel = [i for i in range(obj if obj <= hi else 0, hi + 1)]
        body = b""
        for i in sel:
            v = objs[i].encode()
            body += bytes([i, len(v)]) + v
        return bytes([0x2B, 0x0E, code, 0x82, 0x00, 0x00, len(sel)]) + body

    def handle(self, unit, pdu: bytes, src, session) -> bytes | None:
        fc = pdu[0]
        ex = lambda code: bytes([fc | 0x80, code])  # noqa: E731
        base = {"unit_id": unit, "function": fc}
        try:
            if fc in (1, 2, 3, 4):
                addr, qty = struct.unpack_from(">HH", pdu, 1)
                table = {1: "coil", 2: "discrete", 3: "hold", 4: "input"}[fc]
                maxq = 2000 if fc in (1, 2) else 125
                if not 1 <= qty <= maxq:
                    self.log.event("read", src=src, session=session, severity="notice",
                                   table=table, address=addr, count=qty, result="illegal_value", **base)
                    return ex(3)
                if addr + qty > LIMITS[table]:
                    self.log.event("read", src=src, session=session, severity="notice",
                                   table=table, address=addr, count=qty, result="illegal_address", **base)
                    return ex(2)
                if fc in (1, 2):
                    rd = self.read_coil if fc == 1 else self.read_discrete
                    bits = [rd(addr + i) for i in range(qty)]
                    out = bytearray((qty + 7) // 8)
                    for i, b in enumerate(bits):
                        if b:
                            out[i // 8] |= 1 << (i % 8)
                    vals = bits
                    resp = bytes([fc, len(out)]) + bytes(out)
                else:
                    rd = self.read_hold if fc == 3 else self.read_input
                    vals = [rd(addr + i) for i in range(qty)]
                    resp = bytes([fc, qty * 2]) + struct.pack(f">{qty}H", *vals)
                self.log.event("read", src=src, session=session,
                               severity="notice" if qty > 20 else "info",
                               table=table, address=addr, count=qty,
                               values=vals if qty <= 16 else None, **base)
                return resp

            if fc == 5:
                addr, val = struct.unpack_from(">HH", pdu, 1)
                if val not in (0x0000, 0xFF00):
                    return ex(3)
                if addr >= LIMITS["coil"]:
                    return ex(2)
                ch = self.write_coil(addr, 1 if val else 0, src)
                self.log.event("write", src=src, session=session, severity="warning",
                               table="coil", changes=[ch], **base)
                return pdu[:5]
            if fc == 6:
                addr, val = struct.unpack_from(">HH", pdu, 1)
                if addr >= LIMITS["hold"]:
                    return ex(2)
                ch = self.write_hold(addr, val, src)
                self.log.event("write", src=src, session=session, severity="warning",
                               table="hold", changes=[ch], **base)
                return pdu[:5]
            if fc == 15:
                addr, qty, bc = struct.unpack_from(">HHB", pdu, 1)
                if addr + qty > LIMITS["coil"] or qty < 1 or qty > 1968:
                    return ex(2)
                data = pdu[6:6 + bc]
                ch = [self.write_coil(addr + i, (data[i // 8] >> (i % 8)) & 1, src)
                      for i in range(qty) if i // 8 < len(data)]
                self.log.event("write", src=src, session=session, severity="warning",
                               table="coil", changes=ch, **base)
                return struct.pack(">BHH", fc, addr, qty)
            if fc == 16:
                addr, qty, bc = struct.unpack_from(">HHB", pdu, 1)
                if addr + qty > LIMITS["hold"] or qty < 1 or qty > 123:
                    return ex(2)
                vals = struct.unpack_from(f">{qty}H", pdu, 6)
                ch = [self.write_hold(addr + i, v, src) for i, v in enumerate(vals)]
                self.log.event("write", src=src, session=session, severity="warning",
                               table="hold", changes=ch, **base)
                return struct.pack(">BHH", fc, addr, qty)
            if fc == 23:
                raddr, rqty, waddr, wqty, bc = struct.unpack_from(">HHHHB", pdu, 1)
                vals = struct.unpack_from(f">{wqty}H", pdu, 10)
                ch = [self.write_hold(waddr + i, v, src) for i, v in enumerate(vals)]
                rv = [self.read_hold(raddr + i) for i in range(min(rqty, 125))]
                self.log.event("read_write", src=src, session=session, severity="warning",
                               changes=ch, read_address=raddr, read_count=rqty, **base)
                return bytes([fc, len(rv) * 2]) + struct.pack(f">{len(rv)}H", *rv)
            if fc == 8:
                sub = struct.unpack_from(">H", pdu, 1)[0]
                self.log.event("diagnostics", src=src, session=session, severity="notice",
                               subfunction=sub, **base)
                return pdu if sub == 0 else ex(1)
            if fc == 0x2B and len(pdu) >= 4 and pdu[1] == 0x0E:
                code, obj = pdu[2], pdu[3]
                self.log.event("device_id", src=src, session=session, read_code=code,
                               object_id=obj, **base)
                r = self.device_id(code, obj)
                return r if r else ex(2)
            if fc == 0x5A:
                self.log.event("umas", src=src, session=session, severity="critical",
                               umas_function=f"0x{pdu[2]:02X}" if len(pdu) > 2 else None,
                               pdu=hexdump(pdu, 2048), **base)
                return ex(1)
        except struct.error:
            self.log.event("malformed", src=src, session=session, severity="notice",
                           pdu=hexdump(pdu), **base)
            return ex(3)
        self.log.event("unsupported_function", src=src, session=session, severity="notice",
                       pdu=hexdump(pdu), **base)
        return ex(1)

    async def client(self, reader, writer):
        src = peer(writer)
        session = new_session()
        if self.st.is_down(DEVICE) or not self.guard.acquire(src[0]):
            writer.close()
            return
        t0, n = time.time(), 0
        self.log.event("connect", src=src, dst_port=self.mc["port"], session=session)
        idle = self.cfg.get("limits", {}).get("idle_timeout_s", 180)
        try:
            while True:
                mbap = await asyncio.wait_for(reader.readexactly(7), idle)
                tid, proto, ln, unit = struct.unpack(">HHHB", mbap)
                if proto != 0 or not 2 <= ln <= 260:
                    extra = b""
                    try:
                        extra = await asyncio.wait_for(reader.read(2048), 1.5)
                    except Exception:
                        pass
                    self.log.event("non_modbus", src=src, session=session, severity="notice",
                                   **describe_non_protocol(mbap + extra))
                    break
                pdu = await asyncio.wait_for(reader.readexactly(ln - 1), idle)
                n += 1
                if unit not in self.units:
                    self.log.event("unit_id_probe", src=src, session=session, unit_id=unit,
                                   function=pdu[0] if pdu else None)
                    continue
                resp = self.handle(unit, pdu, src, session)
                if resp is None:
                    continue
                await asyncio.sleep(random.uniform(0.003, 0.012))
                writer.write(struct.pack(">HHHB", tid, 0, len(resp) + 1, unit) + resp)
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        except Exception as e:
            self.log.event("error", src=src, session=session, severity="notice", error=repr(e))
        finally:
            self.guard.release(src[0])
            self.log.event("disconnect", src=src, session=session, frames=n,
                           duration_s=round(time.time() - t0, 2))
            try:
                writer.close()
            except Exception:
                pass

    async def serve(self):
        srv = await asyncio.start_server(self.client, host="0.0.0.0", port=self.mc["port"])
        self.log.event("service_start", port=self.mc["port"])
        async with srv:
            await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(M221(load_config()).serve())
