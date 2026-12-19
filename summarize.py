#!/usr/bin/env python3
"""Turn WATERPOT logs into a quick intel summary + IOC CSV.

    python3 tools/summarize.py logs/                 # everything
    python3 tools/summarize.py logs/ --hours 24      # last day
    python3 tools/summarize.py logs/ --ioc iocs.csv  # also write IOC CSV
    python3 tools/summarize.py logs/ --exclude 203.0.113.7,198.51.100.0/24

Reads the emulators' JSON lines (v570/logix/m221/hmi/gateway.json and
rotations). Cowrie and Zeek have their own formats; analyze those with your usual tooling.

Classification:
  recon        connects / identification / reads only
  enumeration  tag uploads, operand sweeps, auth attempts
  interaction  writes, logins, clock changes
  impact       stop/reset/mode change, HMI manipulation, UMAS/binary programming
"""
import argparse
import collections
import csv
import glob
import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone

SEV = {"info": 0, "notice": 1, "warning": 2, "critical": 3}
CLASS = {0: "recon", 1: "enumeration", 2: "interaction", 3: "impact"}
SKIP = {"service_start", "disconnect"}


def load(d, since, excl):
    files = sorted(glob.glob(os.path.join(d, "*.json")) + glob.glob(os.path.join(d, "*.json.*")))
    for fn in files:
        with open(fn, errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                ip = r.get("src_ip")
                if not ip or r.get("event") in SKIP:
                    continue
                try:
                    a = ipaddress.ip_address(ip)
                    if any(a in n for n in excl):
                        continue
                except ValueError:
                    pass
                ts = datetime.fromisoformat(r["ts"].replace("Z", "+00:00"))
                if since and ts < since:
                    continue
                r["_ts"] = ts
                yield r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logdir")
    ap.add_argument("--hours", type=float)
    ap.add_argument("--ioc")
    ap.add_argument("--exclude", default="")
    a = ap.parse_args()
    since = datetime.now(timezone.utc) - timedelta(hours=a.hours) if a.hours else None
    excl = [ipaddress.ip_network(x.strip(), strict=False) for x in a.exclude.split(",") if x.strip()]
    excl.append(ipaddress.ip_network("172.30.50.0/24"))  # honeypot bridge = deploy self-test

    by_ip = collections.defaultdict(lambda: {"events": 0, "devices": set(), "sev": 0,
                                             "first": None, "last": None, "notes": set()})
    notable, creds, fps = [], collections.Counter(), collections.Counter()
    for r in load(a.logdir, since, excl):
        ip = r["src_ip"]
        s = by_ip[ip]
        s["events"] += 1
        s["devices"].add(r["device"])
        s["sev"] = max(s["sev"], SEV.get(r["severity"], 0))
        s["first"] = min(filter(None, [s["first"], r["_ts"]]))
        s["last"] = max(filter(None, [s["last"], r["_ts"]]))
        d = r.get("detail", {})
        if r["severity"] in ("warning", "critical"):
            notable.append(r)
        if r["event"] == "auth_attempt":
            creds[f"vnc:{d.get('password') if d.get('password_identified') else '<unknown - crack offline>'}"] += 1
        if r["event"] == "http_request" and d.get("login"):
            creds[f"web:{d['login']['username']}:{d['login']['password']}"] += 1
        if d.get("client_fingerprint"):
            fps[d["client_fingerprint"]] += 1
            s["notes"].add(d["client_fingerprint"])
        if d.get("tags"):
            s["notes"].update(d["tags"])
        if r["event"] == "handshake":
            s["notes"].add(f"vnc {d.get('client_version')}")

    print(f"\n== Sources ({len(by_ip)})")
    print(f"{'ip':40s} {'class':12s} {'events':>6s}  devices                          first -> last")
    for ip, s in sorted(by_ip.items(), key=lambda kv: (-kv[1]["sev"], -kv[1]["events"])):
        print(f"{ip:40s} {CLASS[s['sev']]:12s} {s['events']:6d}  {','.join(sorted(s['devices'])):32s} "
              f"{s['first']:%m-%d %H:%M} -> {s['last']:%m-%d %H:%M}"
              + (f"   [{'; '.join(sorted(s['notes']))}]" if s["notes"] else ""))

    print(f"\n== Writes / control / impact ({len(notable)})")
    for r in sorted(notable, key=lambda r: r["_ts"])[-60:]:
        d = r.get("detail", {})
        if r["event"] == "hmi_action" and d.get("plant_key"):
            what = f"HMI click {d['plant_key']}: {d.get('old')} -> {d.get('new')}"
        elif r["event"] == "auth_attempt":
            what = f"password={d.get('password')!r} success={d.get('success')}"
        else:
            what = d.get("changes") or d.get("action") or d.get("command") or d.get("text") \
                or d.get("path") or d.get("mode") or ""
        print(f"{r['_ts']:%m-%d %H:%M:%S} {r['severity']:8s} {r['src_ip']:16s} {r['device']:7s} "
              f"{r['event']:18s} {json.dumps(what, default=str)[:140]}")

    if creds:
        print("\n== Credentials tried")
        for c, n in creds.most_common(30):
            print(f"{n:5d}  {c}")
    if fps:
        print("\n== Client fingerprints")
        for c, n in fps.most_common():
            print(f"{n:5d}  {c}")

    if a.ioc:
        with open(a.ioc, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["indicator", "type", "first_seen", "last_seen", "classification",
                        "devices", "events", "notes"])
            for ip, s in by_ip.items():
                w.writerow([ip, "ipv4" if ":" not in ip else "ipv6", s["first"].isoformat(),
                            s["last"].isoformat(), CLASS[s["sev"]], ";".join(sorted(s["devices"])),
                            s["events"], ";".join(sorted(s["notes"]))])
        print(f"\nIOC CSV written: {a.ioc}")


if __name__ == "__main__":
    main()
