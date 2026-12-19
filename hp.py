"""Shared helpers for every WATERPOT emulator.

- load_config(): reads config/site.toml
- EventLog: JSON-lines event logger with rotation (one file per device)
- State: thin wrapper over Redis holding the shared plant model
- ConnGuard: per-IP / total connection limits so a flood can't take down the VPS
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import os
import socket
import sys
import threading
import time
import tomllib
import uuid
from datetime import datetime, timezone

CONFIG_PATH = os.environ.get("WATERPOT_CONFIG", "/etc/waterpot/site.toml")
LOG_DIR = os.environ.get("WATERPOT_LOG_DIR", "/logs")


def load_config(path: str | None = None) -> dict:
    with open(path or CONFIG_PATH, "rb") as f:
        return tomllib.load(f)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_session() -> str:
    return uuid.uuid4().hex[:12]


def hexdump(data: bytes, limit: int = 4096) -> str:
    if len(data) > limit:
        return data[:limit].hex() + f"...(+{len(data) - limit}b)"
    return data.hex()


# Severity guide used by every emulator:
#   info     connection, identification, plain reads (recon)
#   notice   enumeration (tag lists, operand sweeps), auth attempts
#   warning  writes, mode/clock changes, successful logins
#   critical stop/reset/download/logic or HMI manipulation
class EventLog:
    def __init__(self, device: str, proto: str, sensor: str):
        self.device = device
        self.proto = proto
        self.sensor = sensor
        os.makedirs(LOG_DIR, exist_ok=True)
        self._log = logging.getLogger(f"waterpot.{device}")
        self._log.setLevel(logging.INFO)
        self._log.propagate = False
        fh = logging.handlers.RotatingFileHandler(
            os.path.join(LOG_DIR, f"{device}.json"),
            maxBytes=int(os.environ.get("WATERPOT_LOG_MAX_BYTES", 50 * 1024 * 1024)),
            backupCount=int(os.environ.get("WATERPOT_LOG_BACKUPS", 10)),
        )
        fh.setFormatter(logging.Formatter("%(message)s"))
        self._log.addHandler(fh)
        if os.environ.get("WATERPOT_STDOUT", "1") == "1":
            sh = logging.StreamHandler(sys.stdout)
            sh.setFormatter(logging.Formatter("%(message)s"))
            self._log.addHandler(sh)
        self._lock = threading.Lock()

    def event(self, event: str, *, src=None, dst_port=None, session=None,
              severity: str = "info", **detail):
        rec = {
            "ts": now_iso(),
            "sensor": self.sensor,
            "device": self.device,
            "proto": self.proto,
            "event": event,
            "severity": severity,
        }
        if src:
            rec["src_ip"], rec["src_port"] = src[0], src[1]
        if dst_port is not None:
            rec["dst_port"] = dst_port
        if session:
            rec["session"] = session
        if detail:
            rec["detail"] = detail
        line = json.dumps(rec, default=str, separators=(",", ":"))
        with self._lock:
            self._log.info(line)
        return rec


class State:
    """Shared plant state in a Redis hash.

    Values are stored as strings; get_f/get_i/get_b convert. Writes made by
    attackers go through write() so the simulator sees them on its next tick.
    Falls back to an in-process dict if Redis is unreachable (for local tests).
    """

    KEY = "plant"

    def __init__(self, cfg: dict):
        self._mem: dict[str, str] | None = None
        try:
            import redis  # type: ignore
            r = redis.Redis(host=cfg.get("redis", {}).get("host", "state"),
                            port=cfg.get("redis", {}).get("port", 6379),
                            decode_responses=True, socket_timeout=2,
                            socket_connect_timeout=2)
            for _ in range(30):
                try:
                    r.ping()
                    break
                except Exception:
                    time.sleep(1)
            else:
                raise RuntimeError("redis unavailable")
            self.r = r
        except Exception as e:  # pragma: no cover - local dev fallback
            print(f"[state] redis unavailable ({e}); using in-memory state", file=sys.stderr)
            self.r = None
            self._mem = {}

    def all(self) -> dict[str, str]:
        if self.r is None:
            return dict(self._mem)
        return self.r.hgetall(self.KEY)

    def get(self, k: str, default=None):
        v = self._mem.get(k) if self.r is None else self.r.hget(self.KEY, k)
        return default if v is None else v

    def get_f(self, k: str, default: float = 0.0) -> float:
        try:
            return float(self.get(k, default))
        except (TypeError, ValueError):
            return default

    def get_i(self, k: str, default: int = 0) -> int:
        try:
            return int(float(self.get(k, default)))
        except (TypeError, ValueError):
            return default

    def get_b(self, k: str) -> bool:
        return self.get_i(k, 0) != 0

    def set_many(self, d: dict):
        d = {k: (int(v) if isinstance(v, bool) else v) for k, v in d.items()}
        if self.r is None:
            self._mem.update({k: str(v) for k, v in d.items()})
        else:
            self.r.hset(self.KEY, mapping=d)

    def write(self, k: str, v, who: str = "") -> tuple[str | None, str]:
        """Attacker-originated write. Returns (old, new) for logging."""
        old = self.get(k)
        if isinstance(v, bool):
            v = int(v)
        self.set_many({k: v})
        if self.r is not None:
            # A short ring buffer the HMI uses to show "operator" changes.
            self.r.lpush("plant:changes", json.dumps(
                {"ts": time.time(), "key": k, "old": old, "new": str(v), "via": who}))
            self.r.ltrim("plant:changes", 0, 49)
        return old, str(v)

    def uptime_s(self, device: str) -> int:
        boot = self.get_f(f"{device}_boot_ts", time.time())
        return int(time.time() - boot)

    def reboot(self, device: str, down_s: int = 45):
        now = time.time()
        self.set_many({f"{device}_boot_ts": now + down_s, f"{device}_down_until": now + down_s})

    def is_down(self, device: str) -> bool:
        return self.get_f(f"{device}_down_until", 0) > time.time()


class ConnGuard:
    def __init__(self, limits: dict):
        self.max_total = limits.get("max_conns_total", 64)
        self.max_ip = limits.get("max_conns_per_ip", 6)
        self.total = 0
        self.per_ip: dict[str, int] = {}
        self._lock = threading.Lock()

    def acquire(self, ip: str) -> bool:
        with self._lock:
            if self.total >= self.max_total or self.per_ip.get(ip, 0) >= self.max_ip:
                return False
            self.total += 1
            self.per_ip[ip] = self.per_ip.get(ip, 0) + 1
            return True

    def release(self, ip: str):
        with self._lock:
            self.total = max(0, self.total - 1)
            n = self.per_ip.get(ip, 1) - 1
            if n <= 0:
                self.per_ip.pop(ip, None)
            else:
                self.per_ip[ip] = n


def peer(writer) -> tuple[str, int]:
    p = writer.get_extra_info("peername") or ("0.0.0.0", 0)
    return p[0].removeprefix("::ffff:"), p[1]


def set_keepalive(writer):
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass
