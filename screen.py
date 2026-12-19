"""Renders the station HMI screen from the shared plant state.

Classic water-utility SCADA look: grey background, process graphic,
red = running / green = stopped (the North American water convention),
alarm banner, operator event log. Buttons are real hit-boxes; the VNC
server turns clicks into plant writes.
"""
from __future__ import annotations

import json
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from PIL import Image, ImageDraw, ImageFont

BG = (192, 192, 192)
PANEL = (212, 212, 212)
DARK = (64, 64, 64)
BLUE = (40, 110, 200)
WATER = (70, 140, 220)
RUN = (210, 30, 30)
STOP = (20, 160, 60)
YELLOW = (250, 220, 40)
WHITE = (255, 255, 255)
BLACK = (0, 0, 0)

ALARM_TEXT = {
    0: "ELEVATED TANK HIGH LEVEL", 1: "ELEVATED TANK LOW LEVEL", 2: "BOOSTER LOW SUCTION PRESSURE",
    3: "BOOSTER PUMP 1 FAIL", 4: "BOOSTER PUMP 2 FAIL", 5: "CHLORINE RESIDUAL HIGH",
    6: "CHLORINE RESIDUAL LOW", 7: "CHLORINE GAS LEAK DETECTED", 8: "WELL 4 PUMP FAIL",
    9: "STATION ENTRY DOOR OPEN", 10: "PLC COMMUNICATION FAILURE", 11: "GROUND STORAGE LOW LEVEL",
}
KEY_LABEL = {
    "cl2_sp": "CL2 RESIDUAL SETPOINT", "cl2_mode": "CL2 FEED MODE", "cl2_manual_pct": "CL2 MANUAL OUTPUT",
    "bp1_mode": "BOOSTER PUMP 1 H-O-A", "bp2_mode": "BOOSTER PUMP 2 H-O-A", "bp_lead": "LEAD PUMP SELECT",
    "well_mode": "WELL 4 H-O-A", "sp_lead_start_ft": "LEAD PUMP START LEVEL",
    "sp_lead_stop_ft": "LEAD PUMP STOP LEVEL", "sp_lag_start_ft": "LAG PUMP START LEVEL",
    "v570_mode": "BOOSTER PLC RUN/STOP", "logix_mode": "CL2 PLC RUN/PROG", "m221_mode": "WELL PLC RUN/STOP",
    "sp_well_start_ft": "WELL START LEVEL", "sp_well_stop_ft": "WELL STOP LEVEL",
}


def _font(size, bold=False):
    names = ["DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf",
             "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold
             else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]
    for n in names:
        try:
            return ImageFont.truetype(n, size)
        except OSError:
            continue
    return ImageFont.load_default()


class Screen:
    def __init__(self, cfg, state, width=1024, height=768):
        self.cfg, self.st = cfg, state
        self.wn = str(cfg["site"].get("well_no", 4))
        self.alarm_text = {k: v.replace("WELL 4", f"WELL {self.wn}") for k, v in ALARM_TEXT.items()}
        self.key_label = {k: v.replace("WELL 4", f"WELL {self.wn}") for k, v in KEY_LABEL.items()}
        self.w, self.h = width, height
        self.tz = ZoneInfo(cfg["site"].get("timezone", "UTC"))
        self.f = {s: _font(s) for s in (11, 12, 13, 14, 16)}
        self.fb = {s: _font(s, True) for s in (11, 12, 13, 14, 16, 18)}
        self.buttons: list[tuple[tuple[int, int, int, int], str, str, object]] = []
        self.static = self._static_layer()

    # ------------------------------------------------------------------ static
    def _static_layer(self):
        im = Image.new("RGB", (self.w, self.h), BG)
        d = ImageDraw.Draw(im)
        s = self.cfg["site"]
        d.rectangle([0, 0, self.w, 34], fill=(0, 40, 100))
        d.text((10, 8), f"{s['utility'].upper()}  -  {s['station'].upper()}", font=self.fb[16], fill=WHITE)
        # panels
        d.rectangle([10, 44, 690, 520], fill=PANEL, outline=DARK)
        d.rectangle([700, 44, 1014, 300], fill=PANEL, outline=DARK)
        d.rectangle([700, 310, 1014, 520], fill=PANEL, outline=DARK)
        d.rectangle([10, 530, 1014, 640], fill=BLACK, outline=DARK)
        d.rectangle([10, 650, 1014, 738], fill=PANEL, outline=DARK)
        d.text((18, 50), "PROCESS OVERVIEW", font=self.fb[13], fill=DARK)
        d.text((708, 50), "CHLORINATION", font=self.fb[13], fill=DARK)
        d.text((708, 316), "SETPOINTS", font=self.fb[13], fill=DARK)
        d.text((18, 655), "OPERATOR EVENT LOG", font=self.fb[11], fill=DARK)
        # piping
        pipe = (90, 90, 90)
        d.line([110, 430, 110, 470, 230, 470], fill=pipe, width=6)        # well -> ground
        d.line([300, 440, 380, 440], fill=pipe, width=6)                   # ground -> header
        d.line([380, 380, 380, 480], fill=pipe, width=6)
        d.line([380, 380, 420, 380], fill=pipe, width=6)
        d.line([380, 480, 420, 480], fill=pipe, width=6)
        d.line([480, 380, 520, 380, 520, 480, 480, 480], fill=pipe, width=6)
        d.line([520, 430, 590, 430, 590, 330], fill=pipe, width=6)          # -> elevated
        d.line([560, 430, 560, 500, 680, 500], fill=pipe, width=6)          # -> distribution
        d.text((600, 482), "TO SYSTEM", font=self.f[11], fill=DARK)
        # labels
        d.text((84, 304), f"WELL {self.wn}", font=self.fb[12], fill=DARK)
        d.text((225, 300), "GROUND STORAGE", font=self.fb[12], fill=DARK)
        d.text((560, 70), "ELEVATED TANK", font=self.fb[12], fill=DARK)
        # tank outlines
        d.rectangle([230, 320, 300, 470], outline=BLACK, width=2)
        d.rectangle([555, 90, 625, 280], outline=BLACK, width=2)
        d.line([570, 280, 560, 330], fill=BLACK, width=3)
        d.line([610, 280, 620, 330], fill=BLACK, width=3)
        d.rectangle([90, 320, 130, 430], outline=BLACK, width=2)
        return im

    # ------------------------------------------------------------------ helpers
    def _btn(self, d, box, text, active, action, key, value):
        x0, y0, x1, y1 = box
        d.rectangle(box, fill=(250, 250, 180) if active else (230, 230, 230), outline=DARK)
        d.line([x0, y1, x1, y1, x1, y0], fill=(120, 120, 120), width=2)
        tw = d.textlength(text, font=self.fb[11])
        d.text((x0 + (x1 - x0 - tw) / 2, y0 + 4), text, font=self.fb[11], fill=BLACK)
        self.buttons.append((box, action, key, value))

    def _val(self, d, x, y, label, value, unit, w=150):
        d.text((x, y), label, font=self.f[11], fill=DARK)
        d.rectangle([x, y + 15, x + w, y + 35], fill=BLACK)
        d.text((x + 6, y + 18), f"{value} {unit}", font=self.fb[13], fill=(0, 255, 0))

    def _pump(self, d, cx, cy, running, label):
        r = 22
        d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=RUN if running else STOP, outline=BLACK, width=2)
        d.polygon([(cx - 8, cy - 12), (cx + 14, cy), (cx - 8, cy + 12)], fill=WHITE)
        d.text((cx - 14, cy + 26), label, font=self.fb[11], fill=DARK)

    # ------------------------------------------------------------------ render
    def render(self) -> Image.Image:
        s = self.st.all()
        g = lambda k, dflt=0.0: float(s.get(k, dflt))  # noqa: E731
        im = self.static.copy()
        d = ImageDraw.Draw(im)
        self.buttons = []
        now = datetime.now(self.tz)
        d.text((self.w - 200, 9), now.strftime("%m/%d/%Y  %H:%M:%S"), font=self.fb[14], fill=WHITE)

        # tanks
        gl, el = g("ground_level_ft"), g("elev_level_ft")
        gy = 470 - int(148 * min(max(gl, 0.0) / 20.0, 1))
        if gy < 468:  # an empty tank draws no water (and must not crash the HMI)
            d.rectangle([232, gy, 298, 468], fill=WATER)
        ey = 280 - int(188 * min(max(el, 0.0) / 40.0, 1))
        if ey < 278:
            d.rectangle([557, ey, 623, 278], fill=WATER)
        self._val(d, 210, 250, "LEVEL", f"{gl:5.2f}", "FT", 110)
        self._val(d, 440, 110, "LEVEL", f"{el:5.2f}", "FT", 105)
        self._val(d, 440, 160, "DISCH PRESS", f"{g('discharge_psi'):5.1f}", "PSI", 105)
        # well
        well = g("well_run") > 0
        d.rectangle([92, 322, 128, 428], fill=RUN if well else STOP)
        self._val(d, 20, 80, f"WELL {self.wn} FLOW", f"{g('well_flow_gpm'):6.0f}", "GPM", 130)
        self._val(d, 20, 130, f"WELL {self.wn} AMPS", f"{g('well_amps'):5.1f}", "A", 130)
        self._val(d, 20, 180, "DEPTH TO WATER", f"{g('well_dtw_ft'):5.1f}", "FT", 130)
        # pumps
        self._pump(d, 450, 380, g("bp1_run") > 0, "BP-1")
        self._pump(d, 450, 480, g("bp2_run") > 0, "BP-2")
        self._val(d, 210, 80, "BOOSTER FLOW", f"{g('booster_flow_gpm'):6.0f}", "GPM", 130)
        self._val(d, 210, 130, "SUCTION PRESS", f"{g('suction_psi'):5.1f}", "PSI", 130)
        self._val(d, 210, 180, "LEAD PUMP", f"BP-{int(g('bp_lead', 1))}", "", 130)

        # place H-O-A rows in the left panel, under the well readouts
        for i, (label, key) in enumerate((("BP-1", "bp1_mode"), ("BP-2", "bp2_mode"),
                                          (f"WELL {self.wn}", "well_mode"))):
            mode = int(g(key, 2))
            yy = 226 + i * 25
            d.text((14, yy + 4), label, font=self.fb[11], fill=DARK)
            for j, (txt, val) in enumerate((("HAND", 1), ("OFF", 0), ("AUTO", 2))):
                bx = 66 + j * 46
                self._btn(d, (bx, yy, bx + 42, yy + 22), txt, mode == val, "set", key, val)

        # chlorination panel
        res = g("cl2_residual")
        self._val(d, 715, 75, "CL2 RESIDUAL", f"{res:4.2f}", "MG/L", 135)
        self._val(d, 865, 75, "SETPOINT", f"{g('cl2_sp'):4.2f}", "MG/L", 135)
        self._val(d, 715, 125, "FEED RATE", f"{g('cl2_dose_pct'):5.1f}", "%", 135)
        self._val(d, 865, 125, "CYLINDER", f"{g('cl2_tank_lbs'):5.1f}", "LBS", 135)
        self._val(d, 715, 175, "LEAK DETECTOR", f"{g('cl2_leak_ppm'):4.2f}", "PPM", 135)
        cm = int(g("cl2_mode", 2))
        d.text((865, 175), "FEED MODE", font=self.f[11], fill=DARK)
        self._btn(d, (865, 192, 930, 214), "MANUAL", cm == 1, "set", "cl2_mode", 1)
        self._btn(d, (935, 192, 1000, 214), "AUTO", cm == 2, "set", "cl2_mode", 2)
        d.text((715, 230), "CL2 SETPOINT ADJUST", font=self.f[11], fill=DARK)
        self._btn(d, (715, 247, 770, 271), "- 0.1", False, "step", "cl2_sp", -0.1)
        self._btn(d, (775, 247, 830, 271), "+ 0.1", False, "step", "cl2_sp", 0.1)

        # setpoints panel
        rows = [("LEAD START", "sp_lead_start_ft", "FT", 0.5), ("LEAD STOP", "sp_lead_stop_ft", "FT", 0.5),
                ("LAG START", "sp_lag_start_ft", "FT", 0.5), ("WELL START", "sp_well_start_ft", "FT", 0.5),
                ("WELL STOP", "sp_well_stop_ft", "FT", 0.5)]
        for i, (lab, key, unit, step) in enumerate(rows):
            y = 340 + i * 34
            d.text((715, y + 5), lab, font=self.f[12], fill=DARK)
            d.rectangle([815, y, 905, y + 24], fill=BLACK)
            d.text((821, y + 4), f"{g(key):5.1f} {unit}", font=self.fb[13], fill=(0, 255, 0))
            self._btn(d, (912, y, 957, y + 24), "-", False, "step", key, -step)
            self._btn(d, (962, y, 1007, y + 24), "+", False, "step", key, step)

        # alarm banner
        aw = int(g("alarm_word"))
        active = [t for b, t in self.alarm_text.items() if aw & (1 << b)]
        acked = s.get("hmi_alarm_ack", "0") == "1"
        if not active:
            d.text((20, 540), "NO ACTIVE ALARMS", font=self.fb[14], fill=(0, 220, 0))
        for i, t in enumerate(active[:4]):
            col = YELLOW if acked else (RUN if int(time.time()) % 2 else YELLOW)
            d.text((20, 538 + i * 24), f"{now.strftime('%H:%M')}  ALM  {t}", font=self.fb[14], fill=col)
        self._btn(d, (900, 600, 1004, 630), "ALARM ACK", False, "ack", "hmi_alarm_ack", 1)

        # event log (operator changes)
        try:
            raw = self.st.r.lrange("plant:changes", 0, 2) if self.st.r is not None else []
        except Exception:
            raw = []
        for i, line in enumerate(raw):
            try:
                c = json.loads(line)
            except ValueError:
                continue
            ts = datetime.fromtimestamp(c["ts"], self.tz).strftime("%m/%d %H:%M:%S")
            lab = self.key_label.get(c["key"], c["key"].upper())
            via = "LOCAL HMI" if c.get("via", "").startswith("hmi") else "REMOTE"
            d.text((20, 672 + i * 20), f"{ts}   {lab}  {c.get('old')} -> {c.get('new')}   ({via})",
                   font=self.f[12], fill=BLACK)
        d.text((self.w - 240, 742), f"USER: OPERATOR    NODE: {self.cfg.get('vnc', {}).get('node_name', 'HMI-01')}", font=self.f[11], fill=DARK)
        return im

    def hit(self, x, y):
        for (x0, y0, x1, y1), action, key, value in self.buttons:
            if x0 <= x <= x1 and y0 <= y <= y1:
                return action, key, value
        return None
