# WATERPOT: water-sector ICS honeypot

> **Private preview.** Read [NOTICE.md](NOTICE.md) before you deploy. Please don't
> redistribute this build or publish anything that identifies it.


A small water utility's booster and chlorination station, emulated on one VPS
(2 vCPU / 4 GB). It's modeled on the devices targeted in the 2023–2026
Iran-linked water campaigns: Unitronics Vision, Allen-Bradley/Rockwell
CompactLogix, Schneider Modicon, and an internet-exposed HMI.

```
 Internet ──► "Northbridge NB-4320 LTE router" (80/443 web UI, 22/23 Cowrie)
               │ port forwards (shown on the router's status page)
               ├─ 20256  Unitronics V570      booster pumps 1/2     PCOM ASCII+binary
               ├─ 44818  CompactLogix L33ER   chlorine gas feed     EtherNet/IP + CIP (tcp+udp)
               ├─   502  Modicon M221         Well 4 pump           Modbus/TCP (+ FC90 logged)
               └─  5900  Station HMI          live process graphic  VNC (RFB 3.3/3.7/3.8)
                              ▲
                  shared plant model (Redis) — one process simulation all devices read & write
```

**Why it holds up under inspection**

* **The devices tell one story.** Tank levels, pump states, chlorine residual and
  alarms come from one physics model. The PLC registers, CIP tags, HMI screen and
  router page all agree, and the values drift over the day with a realistic demand curve.
* **Attacks have consequences.** Stopping the V570 shuts the booster pumps off.
  Changing the chlorine setpoint over CIP moves the residual. Flipping Well 4 to OFF
  over Modbus drains the ground tank. All of it shows up on the HMI's alarm banner and
  operator event log, as it would for a real operator.
* **A Linux TCP stack is expected here.** One IP running Linux in front of several
  PLC ports is exactly what a real cellular router with port forwards looks like.
* **Real client tools work end to end.** Tested against pycomm3 (full Logix tag
  upload, reads, writes, clock), Nmap `enip-info` (TCP+UDP), `modbus-discover`,
  `vnc-info`, vncdotool, pymodbus, and a PCOM client that parses replies the same way
  public scanners do.

## Deploy (automated)

On a fresh Ubuntu 22.04/24.04 or Debian 12 VPS, logged in over SSH:

```bash
scp -r waterpot root@VPS:/root/            # or unzip it there
ssh root@VPS
cd /root/waterpot && sudo ./deploy.sh install --sensor-name <your-sensor-name>
```

What `install` does, in order:

1. **Preflight.** Checks the OS, RAM, disk and free ports, and detects the IP
   you're connected from (override with `--admin-ip`).
2. **Packages.** Installs Docker Engine + the Compose plugin from Docker's
   official repo if missing, plus ufw and jq.
3. **Files.** Copies everything to `/opt/waterpot`. An existing `site.toml`,
   `logs/` and `data/` are never overwritten.
4. **Persona.** `tools/persona.py` gives this sensor its own coherent, fictional
   station: utility, road name, PLC names, controller program, Modbus app name,
   VNC desktop, router hostname and firmware, Logix serial and a real published
   firmware revision, LAN subnet (the router page and the PLC's self-reported IP
   agree), and uptime. It runs once; re-runs keep the persona unless you pass
   `--new-persona`.
5. **Admin SSH moves from 22 to 52222** (`--ssh-port`) so Cowrie can have 22.
   It's lockout-safe:
   * It listens on both ports and arms a **10-minute auto-rollback**.
   * It asks you to log in on the new port from a second terminal, and
     **continues only when it sees that connection come from your admin IP**.
   * If nothing arrives, it restores the original SSH config by itself
     (including Ubuntu's ssh.socket activation).
   * If your provider has a cloud firewall (DigitalOcean, AWS…), allow the new
     port there first.
6. **Host firewall (ufw).** Denies incoming traffic except the admin port from
   your IP. A `tailscale0` interface is allowed automatically. The honeypot
   ports stay reachable because Docker publishes them past ufw.
7. **Docker daemon.** Merges in `userland-proxy: false`, so containers see real
   attacker IPs. Your other `daemon.json` settings are kept, with a backup.
8. **Directories, ownership and capture interface.** Your admin port is
   excluded from the pcap.
9. **Build and start.** The first build takes a few minutes while Zeek compiles
   the CISA ICS parsers.
10. **Egress lock-down.** Installed as a systemd unit, so it is re-applied after
    reboots.
11. **Self-test**, then a summary with your new SSH command and log locations.

Useful options: `--admin-ip 203.0.113.7,198.51.100.0/24`, `--utility "Kettle Run Utility Authority"`,
`--skip-ssh-move` (admin SSH already elsewhere, e.g. Tailscale-only), `--no-ufw`, `--yes`.

Day-2 commands:

```bash
sudo /opt/waterpot/deploy.sh status      # containers, egress lock, log sizes, persona, self-test
sudo /opt/waterpot/deploy.sh update      # after editing site.toml or code
sudo /opt/waterpot/deploy.sh uninstall   # stop + remove (keeps logs/ and data/)
/usr/local/sbin/waterpot-ssh-rollback    # put SSH back on 22 (after uninstall)
```

Then run `python3 tools/selftest.py <vps-ip>` from **another machine** to see
what scanners see.

Before you go public, verify `enip.product_code` against the 1769-L33ER EDS file
(`ProdCode=`) from Rockwell's site.

## Hardening and safety

* `host/firewall.sh`: the honeypot bridge can answer inbound connections but can't
  open new ones. That means no pivoting or scanning out, and no access to the host
  or the cloud metadata API. Blocked attempts are logged with the prefix `WATERPOT-EGRESS`.
* The plant/Redis network is `internal: true`, so it has no route anywhere.
* Every emulator container runs as uid 10001 with a read-only root, all
  capabilities dropped, `no-new-privileges`, and limits on PIDs and memory. Each
  service also caps connections (64 total and 6 per source IP by default).
* Cowrie can't download payloads (egress is blocked). If you want samples, give
  Cowrie alone a controlled egress path later.
* If you see what looks like a real campaign, report it to CISA
  (report@cisa.gov). Examples: logic downloads, AOI tampering, or IOCs that match
  advisory AA23-335A or the 2026 PLC advisory.

## Logs

All emulators write JSON lines to `logs/<device>.json`, rotated at 50 MB × 10:

```json
{"ts":"…Z","sensor":"<your-sensor>","device":"logix","proto":"enip","event":"tag_write",
 "severity":"warning","src_ip":"…","src_port":…,"session":"0d58aa6a0f53",
 "detail":{"tag":"Cl2_Setpoint_mgL","changes":[{"plant_key":"cl2_sp","old":"1.2","new":"2.5"}],
           "service":"0x4D","path":"class 0x6B(symbol) / inst 3976","via":"multi_service"}}
```

| severity | meaning |
|---|---|
| info | connect, identify, plain reads (recon) |
| notice | enumeration (tag upload, wide operand sweeps), auth attempts, odd protocol |
| warning | writes, clock changes, successful logins, HMI session |
| critical | PLC stop/reset/mode change, HMI clicks that change the process, UMAS/PCOM-binary programming, command injection |

Highlights worth watching for:

| file | key events |
|---|---|
| `v570.json` | `identify`, `read`/`write` (operand + plant key), `plc_control` (CCS/CCR/CCE/CCI), `binary_command` (full hex, i.e. VisiLogic download attempts) |
| `logix.json` | `list_identity`, `tag_list`, `tag_read`/`tag_write`, `forward_open` with **client_fingerprint** (pycomm3 is detectable), `plc_mode_change`, `plc_reset`, `clock_set`, `unhandled_cip` (full hex: program upload/download, template reads) |
| `m221.json` | `device_id`, `read`/`write`, `umas` (FC 90 = programming) |
| `hmi.json` | `auth_attempt` (password identified from a 100-word list, or challenge+response kept for offline cracking), `keystrokes`, `hmi_action`, `clipboard` |
| `gateway.json` | every HTTP request, login creds, tags such as `command_injection` / `luci` / `goform` |
| `cowrie/` | standard Cowrie JSON |
| `zeek/` | conn, modbus, enip/cip, s7comm (CISA ICSNPP), notice (PCOM sessions) |
| `pcap/` | hourly full-packet capture, 7-day ring |

`python3 tools/summarize.py logs/ --hours 24 --ioc iocs.csv --exclude <your-ip>`
groups activity by source (recon, enumeration, interaction, impact) and lists
every write or control action, the credentials tried, and client tool
fingerprints. With `--ioc`, it also writes an IOC CSV.

**Getting logs off the box:** pull them, don't push. Run `rsync` over Tailscale or
SSH from your analysis machine on a timer, so the honeypot never needs outbound access.

## Known tells (and what to do about them)

* **Datacenter ASN.** This is the big one and can't be fixed on a VPS. Some
  checkers weight it heavily. The same stack on a Pi behind a Teltonika + IoT SIM
  is the upgrade path; nothing here is tied to DigitalOcean.
* **Modbus unit IDs.** Only 0, 1 and 255 answer (`answer_unit_ids`). Sweeps time out
  on the rest. That's realistic for many devices, but it makes `modbus-discover
  aggressive=true` slow.
* **PCOM binary mode** answers Get PLC Name and Read Operands, and acknowledges
  everything else. A full VisiLogic download session will eventually look wrong.
  That's fine: by then you have the whole attempt in the log.
* **No S7 here.** To add one, run a Conpot S7-300 profile as
  another service on the `hp` network, port 102. Keep its identity in the same
  "station" story.

## Resource budget

Roughly 1.2–1.6 GB in steady state: Zeek is about 0.5–1 GB, Cowrie about 150 MB,
the HMI about 120 MB, each other emulator about 40–60 MB, and Redis under 20 MB.
Zeek is capped at 0.75 CPU.

## Layout

```
config/site.toml     persona (everything a scanner can see)
common/hp.py         logging, state, connection limits
plant/sim.py         process model
pcom/ enip/ modbus/  PLC emulators
hmi/                 VNC server + HMI renderer + password list
gateway/             router web UI
cowrie/              Cowrie persona + userdb
sensor/zeek/         Zeek + ICSNPP image, pcap ring
host/                daemon.json, firewall, systemd unit
tools/               persona, selftest, summarize, pcom_client
deploy.sh            install / status / update / uninstall
```

## Changes (Dec 13)

- **Capture filter (Zeek + pcap):** `sensor/zeek/filter.sh` builds one BPF filter for both:
  this host's unicast traffic only (`host <public IP>`, broadcast and multicast dropped),
  minus your management ports. This fixes the >14% capture loss and stops recording
  neighbours' LLMNR/mDNS and flooded traffic on shared VPS segments. The public IP is
  auto-detected from `ZEEK_IFACE`; set `ZEEK_PUBLIC_IP` or `CAPTURE_FILTER` in `.env` to
  override. Zeek's CPU limit is raised to 1.0.
- **PCOM `identify` events now log the exact reply** (`detail.reply`), so you can check
  what scanners see against a real V570 and spot persona drift.
- **Non-protocol traffic on 20256/44818/502** is summarised instead of dumped:
  `detail.kind` (`tls_client_hello`, `socks4_probe`, `socks5_probe`, `ssh_banner`, `http`),
  and for TLS: version, SNI, ALPN, ECH, post-quantum key exchange and a JA3 hash
  (`common/tlsfp.py`). Raw bytes are capped at 256.
- **`tools/egress_check.sh`:** run on the host to prove containers can't reach the
  internet, the metadata service or host services, and to show the WATERPOT-EGRESS counters.

Rebuild after pulling: `docker compose build && docker compose up -d && sudo host/firewall.sh`
