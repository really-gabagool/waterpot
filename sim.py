"""Plant process model for the booster & chlorination station in config/site.toml.

One shared model that every emulator reads from and writes to, so the PLCs,
the HMI and SNMP all tell the same, slowly changing story.

  Well 4 (M221) --> ground storage tank --> booster pumps 1/2 (V570) --> elevated tank --> town demand
                                                 |
                                   chlorine gas feed (CompactLogix), flow-paced

Attacker writes (setpoints, modes, pump commands, PLC stop) take effect on
the next tick, and the consequences (tank draining, residual drifting,
alarms) show up on every interface. That makes the honeypot believable, and
it also lets you see exactly what an intruder was trying to do to the
process.

Run:  python -m plant.sim            (normal)
      python -m plant.sim --reset    (restore factory state, then run)
"""
from __future__ import annotations

import argparse
import math
import random
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from common.hp import State, load_config

ELEV_GAL_PER_FT = 7_500.0     # 300k gal elevated tank, 40 ft operating range
GROUND_GAL_PER_FT = 10_000.0  # 200k gal ground storage, 20 ft
ELEV_MAX, GROUND_MAX = 40.0, 20.0
ELEV_BASE_FT = 118.0          # tank floor height above pump station

DEFAULTS = {
    # elevated tank / booster pumps (Unitronics V570)
    "elev_level_ft": 27.4, "ground_level_ft": 13.1,
    "bp1_run": 0, "bp2_run": 0, "bp1_mode": 2, "bp2_mode": 2, "bp_lead": 1,
    "bp1_fault": 0, "bp2_fault": 0, "bp1_amps": 0.0, "bp2_amps": 0.0,
    "bp1_runtime_s": 21_604 * 3600.0, "bp2_runtime_s": 19_877 * 3600.0,
    "bp1_starts": 8_812, "bp2_starts": 8_402,
    "suction_psi": 10.6, "discharge_psi": 63.0, "booster_flow_gpm": 0.0,
    "sp_lead_start_ft": 24.0, "sp_lead_stop_ft": 33.0, "sp_lag_start_ft": 19.0,
    "sp_elev_hi_ft": 37.0, "sp_elev_lo_ft": 12.0, "sp_lo_suction_psi": 4.0,
    "v570_mode": 1,
    # chlorination (CompactLogix)
    "cl2_residual": 1.18, "cl2_sp": 1.20, "cl2_mode": 2, "cl2_manual_pct": 35.0,
    "cl2_dose_pct": 0.0, "cl2_tank_lbs": 96.0, "cl2_leak_ppm": 0.0,
    "cl2_hi_alarm_sp": 3.0, "cl2_lo_alarm_sp": 0.4, "logix_mode": 1,
    # Well 4 (M221)
    "well_run": 0, "well_mode": 2, "well_flow_gpm": 0.0, "well_amps": 0.0,
    "well_runtime_s": 30_410 * 3600.0, "well_dtw_ft": 61.0,
    "sp_well_start_ft": 9.0, "sp_well_stop_ft": 16.5, "m221_mode": 1,
    # station
    "door_open": 0, "bldg_temp_f": 61.0, "utility_power": 1, "alarm_word": 0,
    "demand_gpm": 260.0,
}

ALARM_BITS = {
    "elev_hi": 0, "elev_lo": 1, "lo_suction": 2, "bp1_fail": 3, "bp2_fail": 4,
    "cl2_hi": 5, "cl2_lo": 6, "cl2_leak": 7, "well_fail": 8, "door": 9,
    "plc_comm": 10, "ground_lo": 11,
}


def demand_gpm(now: datetime) -> float:
    h = now.hour + now.minute / 60.0
    morning = 210 * math.exp(-((h - 7.2) ** 2) / 2.2)
    evening = 150 * math.exp(-((h - 19.0) ** 2) / 3.0)
    night = -60 * math.exp(-((h - 3.0) ** 2) / 4.0)
    return max(60.0, 230 + morning + evening + night + random.gauss(0, 8))


def run(reset: bool = False, dt: float = 1.0):
    cfg = load_config()
    tz = ZoneInfo(cfg["site"].get("timezone", "UTC"))
    st = State(cfg)

    existing = st.all()
    init = {k: v for k, v in DEFAULTS.items() if reset or k not in existing}
    boot = time.time() - cfg["site"].get("initial_uptime_s", 0)
    for dev in ("v570", "logix", "m221", "hmi", "gateway"):
        if reset or f"{dev}_boot_ts" not in existing:
            # stagger boots a little so devices don't share an uptime
            init[f"{dev}_boot_ts"] = boot + random.randint(0, 86_400)
    if init:
        st.set_many(init)

    last_bp = {1: 0, 2: 0}
    while True:
        t0 = time.time()
        s = {k: v for k, v in st.all().items()}

        def f(k):
            try:
                return float(s.get(k, DEFAULTS.get(k, 0)))
            except ValueError:
                return float(DEFAULTS.get(k, 0))

        now = datetime.now(tz)
        out: dict = {}
        v570_ok = f("v570_mode") == 1 and f("v570_down_until") < t0
        logix_ok = f("logix_mode") == 1 and f("logix_down_until") < t0
        m221_ok = f("m221_mode") == 1 and f("m221_down_until") < t0

        elev, ground = f("elev_level_ft"), f("ground_level_ft")
        suction = 0.433 * ground + 4.9 + random.gauss(0, 0.05)

        # --- booster pump control (V570 logic) ---------------------------
        lead = 1 if int(f("bp_lead")) != 2 else 2
        lag = 2 if lead == 1 else 1
        want = {1: False, 2: False}
        if v570_ok:
            lead_on = f(f"bp{lead}_run") > 0
            if elev <= f("sp_lead_start_ft"):
                lead_on = True
            elif elev >= f("sp_lead_stop_ft"):
                lead_on = False
            lag_on = f(f"bp{lag}_run") > 0
            if elev <= f("sp_lag_start_ft"):
                lag_on = True
            elif elev >= f("sp_lead_start_ft"):
                lag_on = False
            auto = {lead: lead_on, lag: lag_on}
            for p in (1, 2):
                mode = int(f(f"bp{p}_mode"))
                want[p] = {0: False, 1: True}.get(mode, auto[p])
                if f(f"bp{p}_fault") or suction < f("sp_lo_suction_psi"):
                    want[p] = False
        n_run = sum(want.values())
        head_ft = ELEV_BASE_FT + elev - (suction / 0.433)
        per_pump = max(0.0, 520 - 1.35 * head_ft) if n_run else 0.0
        if n_run == 2:
            per_pump *= 0.86  # shared discharge header
        bflow = per_pump * n_run + (random.gauss(0, 3) if n_run else 0)
        for p in (1, 2):
            out[f"bp{p}_run"] = int(want[p])
            out[f"bp{p}_amps"] = round(41.5 + random.gauss(0, 0.6), 1) if want[p] else 0.0
            if want[p]:
                out[f"bp{p}_runtime_s"] = f(f"bp{p}_runtime_s") + dt
                if not last_bp[p]:
                    out[f"bp{p}_starts"] = int(f(f"bp{p}_starts")) + 1
            last_bp[p] = int(want[p])

        # --- Well 4 (M221 logic) -------------------------------------------
        wmode = int(f("well_mode"))
        well_on = f("well_run") > 0
        if ground <= f("sp_well_start_ft"):
            well_on = True
        elif ground >= f("sp_well_stop_ft"):
            well_on = False
        well_on = {0: False, 1: True}.get(wmode, well_on) and m221_ok
        wflow = (610 + random.gauss(0, 4)) if well_on else 0.0
        out["well_run"] = int(well_on)
        out["well_flow_gpm"] = round(wflow, 1)
        out["well_amps"] = round(58.2 + random.gauss(0, 0.7), 1) if well_on else 0.0
        out["well_dtw_ft"] = round((84.0 if well_on else 61.0) * 0.02 + f("well_dtw_ft") * 0.98, 2)
        if well_on:
            out["well_runtime_s"] = f("well_runtime_s") + dt

        # --- tanks ----------------------------------------------------------
        dem = demand_gpm(now)
        elev += (bflow - dem) / 60.0 * dt / ELEV_GAL_PER_FT
        ground += (wflow - bflow) / 60.0 * dt / GROUND_GAL_PER_FT
        elev = min(max(elev, 0.0), ELEV_MAX)
        ground = min(max(ground, 0.0), GROUND_MAX)
        out["elev_level_ft"] = round(elev, 3)
        out["ground_level_ft"] = round(ground, 3)
        out["demand_gpm"] = round(dem, 1)
        out["booster_flow_gpm"] = round(max(bflow, 0.0), 1)
        out["suction_psi"] = round(suction, 2)
        if n_run:
            disch = 0.433 * (ELEV_BASE_FT + elev) + 6.0 + random.gauss(0, 0.3)
        else:
            disch = 0.433 * (ELEV_BASE_FT + elev) * 0.97 + random.gauss(0, 0.2)
        out["discharge_psi"] = round(disch, 2)

        # --- chlorination (CompactLogix logic) ----------------------------
        res = f("cl2_residual")
        if logix_ok and bflow > 5 and f("cl2_tank_lbs") > 0.5:
            if int(f("cl2_mode")) == 2:
                err = f("cl2_sp") - res
                dose = min(100.0, max(0.0, f("cl2_dose_pct") + 4.0 * err * dt))
                dose = max(dose, 18.0)
            else:
                dose = min(100.0, max(0.0, f("cl2_manual_pct")))
        else:
            dose = 0.0
        target = dose / 100.0 * 3.6 if bflow > 5 else f("cl2_sp") * 0.88  # analyzer sees tank water
        tau = 90.0
        res += (target - res) * dt / tau + random.gauss(0, 0.002)
        out["cl2_residual"] = round(max(res, 0.0), 3)
        out["cl2_dose_pct"] = round(dose, 2)
        out["cl2_tank_lbs"] = round(max(0.0, f("cl2_tank_lbs") - dose * 0.0000025 * dt * bflow / 100), 3)
        out["cl2_leak_ppm"] = round(max(0.0, abs(random.gauss(0, 0.02))), 2)
        out["bldg_temp_f"] = round(61.0 + 2 * math.sin(time.time() / 5000) + random.gauss(0, 0.05), 1)

        # --- alarms ---------------------------------------------------------
        a = 0
        def bit(name, cond):
            nonlocal a
            if cond:
                a |= 1 << ALARM_BITS[name]
        bit("elev_hi", elev >= f("sp_elev_hi_ft"))
        bit("elev_lo", elev <= f("sp_elev_lo_ft"))
        bit("ground_lo", ground <= 3.0)
        bit("lo_suction", suction < f("sp_lo_suction_psi"))
        bit("bp1_fail", f("bp1_fault") > 0)
        bit("bp2_fail", f("bp2_fault") > 0)
        bit("cl2_hi", res >= f("cl2_hi_alarm_sp"))
        bit("cl2_lo", res <= f("cl2_lo_alarm_sp"))
        bit("door", f("door_open") > 0)
        bit("plc_comm", not (v570_ok and logix_ok and m221_ok))
        out["alarm_word"] = a
        out["sim_ts"] = round(t0, 3)

        st.set_many(out)
        time.sleep(max(0.0, dt - (time.time() - t0)))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--reset", action="store_true")
    ap.add_argument("--dt", type=float, default=1.0)
    a = ap.parse_args()
    run(a.reset, a.dt)
