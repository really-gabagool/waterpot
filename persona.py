#!/usr/bin/env python3
"""Give this sensor its own identity: a coherent, fictional station persona.

Every value a scanner can see (serials, names, hostnames, firmware, LAN
addressing, uptime) is randomized, but in a way that stays consistent across
devices. The router hostname, PLC names, controller program name, Modbus
application name and VNC desktop name all refer to the same station.

    tools/persona.py config/site.toml --sensor-name my-sensor
    tools/persona.py config/site.toml --sensor-name my-sensor --utility "Kettle Run Utility Authority"
    tools/persona.py config/site.toml --force      # regenerate an existing persona
    tools/persona.py config/site.toml --show       # print the current persona

Runs once per sensor. It refuses to overwrite a generated persona without
--force, because changing identity on a live sensor is itself a tell.
"""
import argparse
import json
import random
import re
import sys
import tomllib
from datetime import datetime, timezone

# Fictional names. Check that a name doesn't belong to a real utility before
# you publish anything that shows it.
UTILITIES = ["Wrenfield Water Authority", "Tamsin Valley Water District",
             "Corwell Township Municipal Water", "Ashbury Ridge Water Authority",
             "Kettle Run Utility Authority", "Brandle County Water & Sewer",
             "Ostrander Hills Water Authority", "Penmoor Borough Water Department"]
ROADS = [("Larch Rd", "LARCH_RD", "lr"), ("Quarry Rd", "QUARRY_RD", "qr"),
         ("Mill St", "MILL_ST", "ms"), ("Orchard Ln", "ORCHARD_LN", "ol"),
         ("Hilltop Ave", "HILLTOP_AVE", "ha"), ("Cedar Hill Rd", "CEDAR_HILL", "ch"),
         ("Tannery Rd", "TANNERY_RD", "tr"), ("North Fork Rd", "NORTH_FORK", "nf"),
         ("Station Rd", "STATION_RD", "sr"), ("Kiln Rd", "KILN_RD", "kr")]
WELL_NOS = [2, 3, 4, 5, 6, 7]
# CompactLogix 5370 firmware revisions Rockwell has actually published
LOGIX_REVS = [(30, 14), (31, 11), (32, 13), (33, 16), (34, 16)]
GW_FW = ["4.2.9 build 2207", "4.2.11 build 2318", "4.3.2 build 2402", "4.1.18 build 2133"]


def set_val(text: str, section: str, key: str, value) -> str:
    """Replace `key = ...` inside [section], keeping any trailing comment."""
    if isinstance(value, bool):
        rendered = "true" if value else "false"
    elif isinstance(value, str) and value.startswith("0x"):
        rendered = value
    elif isinstance(value, (int, float)):
        rendered = str(value)
    else:
        rendered = json.dumps(value)
    m = re.search(rf"(?ms)^\[{re.escape(section)}\]\s*\n(.*?)(?=^\[|\Z)", text)
    if not m:
        return text.rstrip("\n") + f"\n\n[{section}]\n{key} = {rendered}\n"
    body = m.group(1)
    line_rx = re.compile(rf"(?m)^({re.escape(key)}\s*=\s*)([^#\n]*?)(\s*#.*)?$")
    if line_rx.search(body):
        body = line_rx.sub(lambda mm: mm.group(1) + rendered + (mm.group(3) or ""), body, count=1)
    else:
        body = body.rstrip("\n") + f"\n{key} = {rendered}\n\n"
    return text[:m.start(1)] + body + text[m.end(1):]


def generate(sensor: str, utility: str | None, rnd: random.Random) -> list[tuple]:
    road, short, abbr = rnd.choice(ROADS)
    well = rnd.choice(WELL_NOS)
    bps = rnd.randint(1, 6)
    lan3 = rnd.choice([1, 2, 5, 10, 20, 30, 50, 100, 168, 200])
    lan = f"192.168.{lan3}"
    rev = rnd.choice(LOGIX_REVS)
    utility = utility or rnd.choice(UTILITIES)
    return [
        ("site", "sensor_name", sensor),
        ("site", "utility", utility),
        ("site", "station", f"{road} Booster & Chlorination Station"),
        ("site", "station_short", f"{short}_BPS"),
        ("site", "well_no", well),
        ("site", "initial_uptime_s", rnd.randint(18, 160) * 86_400 + rnd.randint(0, 86_399)),
        ("network", "lan_prefix", lan),
        ("pcom", "plc_name", f"BPS{bps}-V570"),
        ("enip", "serial", f"0x{rnd.getrandbits(32) | 0x00100000:08X}"),
        ("enip", "rev_major", rev[0]),
        ("enip", "rev_minor", rev[1]),
        ("enip", "program_name", f"{short.title()}_BPS{bps}"),
        ("enip", "advertised_ip", f"{lan}.20"),
        ("modbus", "app_name", f"{short.title()}_Well{well}"),
        ("vnc", "desktop_name", f"{abbr.upper()}-BPS{bps}-HMI"),
        ("vnc", "node_name", f"{abbr.upper()}-HMI-{rnd.randint(1, 3):02d}"),
        ("gateway", "hostname", f"{abbr}-bps{bps}-gw"),
        ("gateway", "firmware", rnd.choice(GW_FW)),
        ("persona", "generated", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
    ]


def sync_cowrie(config_path: str, hostname: str) -> None:
    """Keep Cowrie's hostname equal to the router page's hostname.

    cowrie/cowrie.env sits next to config/. deploy.sh copies a fresh template
    over it on every update, so this runs every time, not only on first
    generation.
    """
    import os
    env = os.path.join(os.path.dirname(os.path.abspath(config_path)), "..", "cowrie", "cowrie.env")
    if not os.path.exists(env):
        return
    text = open(env).read()
    line = f"COWRIE_HONEYPOT_HOSTNAME={hostname}"
    if re.search(r"(?m)^COWRIE_HONEYPOT_HOSTNAME=", text):
        new = re.sub(r"(?m)^COWRIE_HONEYPOT_HOSTNAME=.*$", line, text)
    else:
        new = text.rstrip("\n") + "\n" + line + "\n"
    if new != text:
        with open(env, "w") as f:
            f.write(new)
        print(f"  cowrie hostname -> {hostname}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("config")
    ap.add_argument("--sensor-name")
    ap.add_argument("--utility")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--seed", type=int, help="for testing only")
    a = ap.parse_args()

    text = open(a.config).read()
    cfg = tomllib.loads(text)
    if a.show:
        keys = [(s, k) for s, k, _ in generate("x", None, random.Random(0))]
        for s, k in keys:
            print(f"{s}.{k} = {cfg.get(s, {}).get(k)}")
        return
    if cfg.get("persona", {}).get("generated") and not a.force:
        print(f"persona already generated on {cfg['persona']['generated']} - keeping it "
              f"(use --force to regenerate)")
        sync_cowrie(a.config, cfg["gateway"]["hostname"])
        return
    rnd = random.Random(a.seed) if a.seed is not None else random.SystemRandom()
    sensor = a.sensor_name or cfg["site"]["sensor_name"]
    for section, key, value in generate(sensor, a.utility, rnd):
        text = set_val(text, section, key, value)
    new = tomllib.loads(text)  # must still parse
    with open(a.config, "w") as f:
        f.write(text)
    s, e = new["site"], new["enip"]
    print(f"persona: {s['utility']} / {s['station']}")
    print(f"  sensor {s['sensor_name']}  router {new['gateway']['hostname']}  LAN {new['network']['lan_prefix']}.0/24")
    print(f"  Logix serial {e['serial']:08x} rev {e['rev_major']}.{e['rev_minor']}  program {e['program_name']}")
    sync_cowrie(a.config, new["gateway"]["hostname"])


if __name__ == "__main__":
    sys.exit(main())
