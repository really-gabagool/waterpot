"""Station HMI exposed over VNC (RFB 3.3/3.7/3.8) on 5900.

Medium-interaction: real RFB handshake and VNC (DES challenge) auth, then a
live HMI framebuffer rendered from the plant model. Clicking the HMI's
buttons changes the process, which is logged as a critical event, and every
key press is logged and assembled into typed text.

Password intel: VNC never sends the password, only DES(challenge). Each
attempt's challenge/response is logged, and the response is checked against
hmi/vnc_wordlist.txt + accept_passwords so you see *which* password was
tried even when it fails. Unmatched attempts can be cracked offline later
(the challenge and response are both in the log).
"""
from __future__ import annotations

import asyncio
import os
import struct
import time

import numpy as np
from Crypto.Cipher import DES

from common.hp import ConnGuard, EventLog, State, load_config, new_session, peer
from hmi.screen import Screen

DEVICE = "hmi"
TILE = 64
WORDLIST = os.path.join(os.path.dirname(__file__), "vnc_wordlist.txt")


def vnc_key(pw: str) -> bytes:
    k = pw.encode("latin1", "ignore")[:8].ljust(8, b"\x00")
    return bytes(int(f"{b:08b}"[::-1], 2) for b in k)


def vnc_response(pw: str, challenge: bytes) -> bytes:
    return DES.new(vnc_key(pw), DES.MODE_ECB).encrypt(challenge)


def keysym_text(k: int) -> str:
    if 0x20 <= k <= 0x7E:
        return chr(k)
    return {0xFF0D: "<ENTER>", 0xFF08: "<BS>", 0xFF09: "<TAB>", 0xFF1B: "<ESC>",
            0xFFE3: "<CTRL>", 0xFFE4: "<CTRL>", 0xFFE9: "<ALT>", 0xFFEA: "<ALT>",
            0xFFEB: "<WIN>", 0xFFEC: "<WIN>", 0xFFE1: "", 0xFFE2: "", 0xFFFF: "<DEL>",
            0xFF51: "<LEFT>", 0xFF52: "<UP>", 0xFF53: "<RIGHT>", 0xFF54: "<DOWN>",
            }.get(k, f"<0x{k:04X}>")


class PixFmt:
    def __init__(self, raw: bytes | None = None):
        if raw is None:  # server default: 32bpp, depth 24, LE, true colour, RGB at 16/8/0
            raw = struct.pack(">BBBBHHHBBB3x", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
        self.raw = raw
        (self.bpp, self.depth, self.be, self.tc, self.rmax, self.gmax, self.bmax,
         self.rs, self.gs, self.bs) = struct.unpack(">BBBBHHHBBB3x", raw)

    def convert(self, rgb: np.ndarray) -> bytes:
        r = rgb[..., 0].astype(np.uint32) * self.rmax // 255
        g = rgb[..., 1].astype(np.uint32) * self.gmax // 255
        b = rgb[..., 2].astype(np.uint32) * self.bmax // 255
        px = (r << self.rs) | (g << self.gs) | (b << self.bs)
        dt = {8: "u1", 16: "u2", 32: "u4"}.get(self.bpp, "u4")
        order = ">" if self.be else "<"
        return px.astype(order + dt if dt != "u1" else "u1").tobytes()


class Framebuffer:
    """Renders at most once per second, shared by all clients."""

    def __init__(self, cfg, st):
        v = cfg["vnc"]
        self.screen = Screen(cfg, st, v.get("width", 1024), v.get("height", 768))
        self.w, self.h = self.screen.w, self.screen.h
        self.frame = np.asarray(self.screen.render(), dtype=np.uint8)
        self.ts = time.time()
        self.version = 0

    def refresh(self, force=False):
        if force or time.time() - self.ts >= 1.0:
            self.frame = np.asarray(self.screen.render(), dtype=np.uint8)
            self.ts = time.time()
            self.version += 1
        return self.frame


class HMI:
    def __init__(self, cfg):
        self.cfg, self.vc = cfg, cfg["vnc"]
        self.st = State(cfg)
        self.log = EventLog(DEVICE, "vnc", cfg["site"]["sensor_name"])
        self.guard = ConnGuard(cfg.get("limits", {}))
        self.fb = Framebuffer(cfg, self.st)
        words = set(self.vc.get("accept_passwords", []))
        try:
            with open(WORDLIST, encoding="latin1") as f:
                words |= {w.rstrip("\n") for w in f if w.strip()}
        except OSError:
            pass
        words.add("")
        self.words = sorted(words)

    def identify_password(self, challenge, response):
        for w in self.words:
            if vnc_response(w, challenge) == response:
                return w
        return None

    async def client(self, reader, writer):
        src = peer(writer)
        session = new_session()
        if not self.guard.acquire(src[0]):
            writer.close()
            return
        t0 = time.time()
        stats = {"keys": 0, "clicks": 0, "updates": 0, "authenticated": False}
        typed: list[str] = []
        self.log.event("connect", src=src, dst_port=self.vc["port"], session=session)
        idle = self.cfg.get("limits", {}).get("idle_timeout_s", 180)
        rd = lambda n: asyncio.wait_for(reader.readexactly(n), idle)  # noqa: E731
        try:
            writer.write(b"RFB 003.008\n")
            await writer.drain()
            cver = await rd(12)
            if not cver.startswith(b"RFB "):
                extra = b""
                try:
                    extra = await asyncio.wait_for(reader.read(1024), 1.5)
                except Exception:
                    pass
                self.log.event("non_rfb", src=src, session=session, severity="notice",
                               text=(cver + extra)[:200].decode("latin1"))
                return
            ver = cver.decode("latin1").strip()
            minor = 3 if ver < "RFB 003.007" else (7 if ver < "RFB 003.008" else 8)
            no_auth = bool(self.vc.get("no_auth"))
            if minor == 3:
                writer.write(struct.pack(">I", 1 if no_auth else 2))
                sec = 1 if no_auth else 2
            else:
                writer.write(bytes([1, 1 if no_auth else 2]))
                await writer.drain()
                sec = (await rd(1))[0]
            await writer.drain()
            self.log.event("handshake", src=src, session=session, client_version=ver,
                           security_type=sec)
            if sec == 2 and not no_auth:
                chal = os.urandom(16)
                writer.write(chal)
                await writer.drain()
                resp = await rd(16)
                guess = self.identify_password(chal, resp)
                ok = guess is not None and guess in self.vc.get("accept_passwords", [])
                self.log.event("auth_attempt", src=src, session=session,
                               severity="warning" if ok else "notice", success=ok,
                               password=guess, password_identified=guess is not None,
                               challenge=chal.hex(), response=resp.hex())
                if not ok:
                    writer.write(struct.pack(">I", 1))
                    if minor == 8:
                        msg = b"Authentication failed"
                        writer.write(struct.pack(">I", len(msg)) + msg)
                    await writer.drain()
                    return
                writer.write(struct.pack(">I", 0))
            elif sec == 1 and no_auth:
                if minor == 8:
                    writer.write(struct.pack(">I", 0))
                self.log.event("auth_none", src=src, session=session, severity="warning")
            else:
                self.log.event("bad_security_type", src=src, session=session,
                               severity="notice", requested=sec)
                return
            stats["authenticated"] = True
            await writer.drain()

            shared = (await rd(1))[0]
            pf = PixFmt()
            name = self.vc.get("desktop_name", "HMI").encode()
            writer.write(struct.pack(">HH", self.fb.w, self.fb.h) + pf.raw
                         + struct.pack(">I", len(name)) + name)
            await writer.drain()
            self.log.event("session_start", src=src, session=session, severity="warning",
                           shared=bool(shared))

            last = None  # last frame this client has
            buttons = 0
            while True:
                mt = (await rd(1))[0]
                if mt == 0:
                    pf = PixFmt((await rd(19))[3:19])
                    self.log.event("set_pixel_format", src=src, session=session, bpp=pf.bpp,
                                   depth=pf.depth, true_colour=bool(pf.tc))
                elif mt == 2:
                    _, n = struct.unpack(">BH", await rd(3))
                    encs = struct.unpack(f">{n}i", await rd(4 * n)) if n else ()
                    self.log.event("set_encodings", src=src, session=session,
                                   encodings=list(encs)[:32])
                elif mt == 3:
                    inc, x, y, w, h = struct.unpack(">BHHHH", await rd(9))
                    if inc and last is not None:
                        # wait (max 1s) for the screen to change
                        for _ in range(10):
                            frame = self.fb.refresh()
                            if not np.array_equal(frame, last):
                                break
                            await asyncio.sleep(0.1)
                    frame = self.fb.refresh()
                    rects = []
                    x1, y1 = min(x + w, self.fb.w), min(y + h, self.fb.h)
                    for ty in range(y - y % TILE, y1, TILE):
                        for tx in range(x - x % TILE, x1, TILE):
                            ax, ay = max(tx, x), max(ty, y)
                            bx, by = min(tx + TILE, x1), min(ty + TILE, y1)
                            if bx <= ax or by <= ay:
                                continue
                            tile = frame[ay:by, ax:bx]
                            if inc and last is not None and np.array_equal(tile, last[ay:by, ax:bx]):
                                continue
                            rects.append((ax, ay, bx - ax, by - ay, tile))
                    out = [struct.pack(">BxH", 0, len(rects))]
                    for ax, ay, rw, rh, tile in rects:
                        out.append(struct.pack(">HHHHi", ax, ay, rw, rh, 0))
                        out.append(pf.convert(tile))
                    writer.write(b"".join(out))
                    await writer.drain()
                    last = frame.copy()
                    stats["updates"] += 1
                elif mt == 4:
                    down, key = struct.unpack(">B2xI", await rd(7))
                    if down:
                        stats["keys"] += 1
                        typed.append(keysym_text(key))
                        if key == 0xFF0D or len(typed) >= 64:
                            self.log.event("keystrokes", src=src, session=session,
                                           severity="warning", text="".join(typed))
                            typed.clear()
                elif mt == 5:
                    mask, px, py = struct.unpack(">BHH", await rd(5))
                    if mask & 1 and not buttons & 1:
                        stats["clicks"] += 1
                        hit = self.fb.screen.hit(px, py)
                        if hit:
                            await self.hmi_action(hit, src, session, px, py)
                        else:
                            self.log.event("click", src=src, session=session, x=px, y=py)
                    buttons = mask
                elif mt == 6:
                    _, ln = struct.unpack(">3sI", await rd(7))
                    txt = await rd(min(ln, 65536))
                    self.log.event("clipboard", src=src, session=session, severity="warning",
                                   text=txt[:2000].decode("latin1"))
                else:
                    self.log.event("unknown_message", src=src, session=session,
                                   severity="notice", type=mt)
                    break
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        except Exception as e:
            self.log.event("error", src=src, session=session, severity="notice", error=repr(e))
        finally:
            if typed:
                self.log.event("keystrokes", src=src, session=session, severity="warning",
                               text="".join(typed))
            self.guard.release(src[0])
            self.log.event("disconnect", src=src, session=session,
                           duration_s=round(time.time() - t0, 2), **stats)
            try:
                writer.close()
            except Exception:
                pass

    async def hmi_action(self, hit, src, session, x, y):
        action, key, value = hit
        if action == "ack":
            self.st.set_many({"hmi_alarm_ack": 1})
            self.log.event("hmi_action", src=src, session=session, severity="warning",
                           action="alarm_ack", x=x, y=y)
            return
        if action == "step":
            new = round(self.st.get_f(key) + value, 2)
        else:
            new = value
        old, newv = self.st.write(key, new, who=f"hmi:{src[0]}")
        self.log.event("hmi_action", src=src, session=session, severity="critical",
                       action=action, plant_key=key, old=old, new=newv, x=x, y=y)
        self.fb.refresh(force=True)

    async def serve(self):
        srv = await asyncio.start_server(self.client, host="0.0.0.0", port=self.vc["port"])
        self.log.event("service_start", port=self.vc["port"])
        async with srv:
            await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(HMI(load_config()).serve())
