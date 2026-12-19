"""Cellular router persona (fictional brand) on 80/443.

Everything is logged: method, path, query, headers, body, and any
credentials posted to the login form. Common router/IoT exploit paths
(/cgi-bin/*, /goform/*, /boaform/*, /HNAP1, /shell, LuCI...) are tagged so
the opportunistic botnet noise can be separated from people who are actually
interested in this site.

Logging in with a configured credential shows a status page whose
port-forward table points at the PLCs and HMI. That backs up the story
told by the open ICS ports, and anyone who gets that far is worth
watching.
"""
from __future__ import annotations

import html
import http.server
import os
import re
import secrets
import socketserver
import ssl
import subprocess
import threading
import time
from urllib.parse import parse_qs, unquote, unquote_plus, urlparse

from common.hp import EventLog, State, load_config

DEVICE = "gateway"
CFG = load_config()
GW = CFG["gateway"]
SITE = CFG["site"]
ST = State(CFG)
LOG = EventLog(DEVICE, "http", SITE["sensor_name"])
ACCEPT = {("admin", "admin"), ("admin", "1234")}
SESSIONS: dict[str, float] = {}

# Matched against the URL path only
PATH_PATTERNS = [
    (r"^/cgi-bin/", "cgi"), (r"^/goform/", "goform"), (r"^/boaform/", "boaform"),
    (r"(?i)^/hnap1", "hnap"), (r"(?i)^/shell", "shell"), (r"(?i)luci", "luci"),
    (r"(?i)setup\.cgi|apply\.cgi|formping|ping\.cgi|diagnostic", "cmd_injection_endpoint"),
    (r"(?i)(^|/)\.?env([.\-_/]|$)|\.git|\.svn|\.hg/|\.bzr|/cvs/|_darcs|credential|aws|\.ssh|"
     r"id_[rd]sa|\.npmrc|\.s3cfg|\.pgpass|\.my\.cnf|\.msmtprc|\.docker|kube|secrets?\.|"
     r"parameters\.yml|database\.yml|appsettings|web\.config|\.(sql|bak|old|backup|sqlite)$",
     "secrets_scan"),
    (r"(?i)actuator|phpinfo|phpmyadmin|/console|/solr|/jenkins|/manager/html|\.php$", "webapp_scan"),
    (r"(?i)xmlrpc\.php|wp-(login|admin|content|includes|json)", "wordpress"),
    (r"(?i)\.\./|%2e%2e", "path_traversal"),
]
# Strict patterns run on decoded path + query + body. They need a shell
# separator or a downloader followed by a target, so a plain file probe like
# "/tmp/.env" never matches.
PAYLOAD_PATTERNS = [
    (r"(?i)(;|&&|\|\|?|`|\$\()\s*(wget|curl|tftp|busybox|chmod|sh |bash|nc |cd /|rm |echo |id\b|uname)", "command_injection"),
    (r"(?i)\b(wget|curl|tftp)\s+(-\S+\s+)*(https?://|ftp://|\d+\.\d+\.\d+\.\d+)", "command_injection"),
    (r"(?i)/tmp/\S+\s*;|chmod\s+[0-7]{3}|busybox\s+\w+", "command_injection"),
    (r"(?i)\.\./|%2e%2e", "path_traversal"),
]

CSS = """body{font-family:Arial,Helvetica,sans-serif;background:#eef1f4;margin:0}
.top{background:#1d2b3a;color:#fff;padding:14px 22px;font-size:18px}
.top span{color:#7fb3e6;font-size:13px;margin-left:12px}
.box{width:360px;margin:80px auto;background:#fff;border:1px solid #c9d1d9;padding:26px 30px;border-radius:3px}
.box h2{margin:0 0 18px;font-size:17px;color:#1d2b3a}
input{width:100%;padding:8px;margin:6px 0 14px;border:1px solid #b8c2cc;box-sizing:border-box}
button{background:#2a6ebb;color:#fff;border:0;padding:9px 18px;cursor:pointer}
.err{color:#b00020;font-size:13px;margin-bottom:10px}.foot{text-align:center;color:#8895a3;font-size:11px;margin-top:20px}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{border:1px solid #d5dbe1;padding:6px 8px;text-align:left}
th{background:#f3f5f7}.wrap{max-width:880px;margin:24px auto;background:#fff;padding:20px 26px;border:1px solid #c9d1d9}"""


def page(title, body):
    return (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
            f"<meta name='viewport' content='width=device-width'><style>{CSS}</style></head>"
            f"<body><div class='top'>{html.escape(GW['brand'])}<span>{html.escape(GW['model'])}</span>"
            f"</div>{body}<div class='foot'>Firmware {html.escape(GW['firmware'])}</div></body></html>")


def login_page(err=""):
    e = f"<div class='err'>{html.escape(err)}</div>" if err else ""
    return page("Login", f"""<div class='box'><h2>Router Login</h2>{e}
<form method='post' action='/login'><label>Username</label><input name='username' autocomplete='off'>
<label>Password</label><input name='password' type='password'><button type='submit'>Login</button></form></div>""")


def status_page():
    up = ST.uptime_s("gateway")
    d, r = divmod(up, 86400)
    rssi = -71 - (int(time.time()) // 60) % 6
    lan = CFG.get("network", {}).get("lan_prefix", "192.168.10")
    rows = "".join(f"<tr><td>{n}</td><td>TCP{u}</td><td>{p}</td><td>{lan}.{h}</td><td>{p}</td><td>Enabled</td></tr>"
                   for n, p, h, u in (
                       ("BPS_V570", 20256, 10, ""), ("CL2_PLC", 44818, 20, "/UDP"),
                       (f"WELL{CFG['site'].get('well_no', 4)}_M221", 502, 30, ""), ("HMI_VNC", 5900, 50, "")))
    return page("Status", f"""<div class='wrap'><h3>Status</h3><table>
<tr><th>Hostname</th><td>{html.escape(GW['hostname'])}</td></tr>
<tr><th>Uptime</th><td>{d}d {r // 3600}h {(r % 3600) // 60}m</td></tr>
<tr><th>Mobile</th><td>{html.escape(GW['carrier'])} &nbsp; Connected &nbsp; RSSI {rssi} dBm</td></tr>
<tr><th>LAN</th><td>{lan}.1/24</td></tr></table>
<h3>Port Forwarding</h3><table><tr><th>Name</th><th>Protocol</th><th>WAN Port</th><th>LAN IP</th>
<th>LAN Port</th><th>Status</th></tr>{rows}</table></div>""")


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "lighttpd/1.4.59"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def version_string(self):
        return self.server_version

    def _tags(self, raw_path, body):
        u = urlparse(raw_path)
        path = unquote(u.path)
        # strict injection patterns also run on the path ("/cgi-bin/;wget+http://...")
        payload = unquote_plus(u.path) + " " + unquote_plus(u.query) + " " + unquote_plus(body)
        tags = {t for rx, t in PATH_PATTERNS if re.search(rx, path)}
        tags |= {t for rx, t in PAYLOAD_PATTERNS if re.search(rx, payload)}
        return sorted(tags)

    def _record(self, body=b"", extra=None):
        u = urlparse(self.path)
        text = body[:4096].decode("latin1")
        tags = self._tags(self.path, text)
        sev = "notice" if tags else "info"
        if extra and extra.get("login") or self._authed():
            sev = "warning"           # login attempts, and anyone browsing past the login
        if "command_injection" in tags:
            sev = "critical"
        LOG.event("http_request", src=self.client_address, dst_port=self.server.server_address[1],
                  severity=sev, method=self.command, path=u.path, query=u.query,
                  headers={k: v for k, v in self.headers.items()}, body=text or None,
                  tags=tags or None, tls=isinstance(self.connection, ssl.SSLSocket),
                  authenticated=self._authed() or None, **(extra or {}))

    def _send(self, code, content, ctype="text/html; charset=utf-8", headers=None):
        data = content.encode() if isinstance(content, str) else content
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _authed(self):
        c = self.headers.get("Cookie", "")
        m = re.search(r"sysauth=([0-9a-f]{32})", c)
        return bool(m and SESSIONS.get(m.group(1), 0) > time.time())

    def do_GET(self):
        self._record()
        p = urlparse(self.path).path
        if p in ("/", "/index.html", "/login"):
            if self._authed():
                return self._send(302, "", headers={"Location": "/status"})
            return self._send(200, login_page())
        if p == "/status" and self._authed():
            return self._send(200, status_page())
        if p == "/status":
            return self._send(302, "", headers={"Location": "/"})
        if p == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /\n", "text/plain")
        if p == "/favicon.ico":
            return self._send(404, "")
        return self._send(404, "<html><body><h1>404 - Not Found</h1></body></html>")

    do_HEAD = do_GET

    def do_POST(self):
        n = min(int(self.headers.get("Content-Length") or 0), 65536)
        body = self.rfile.read(n) if n else b""
        p = urlparse(self.path).path
        if p == "/login":
            q = parse_qs(body.decode("latin1"))
            user = q.get("username", [""])[0]
            pw = q.get("password", [""])[0]
            ok = (user, pw) in ACCEPT
            self._record(body, {"login": {"username": user, "password": pw, "success": ok}})
            time.sleep(0.6)
            if ok:
                tok = secrets.token_hex(16)
                SESSIONS[tok] = time.time() + 1800
                return self._send(302, "", headers={"Location": "/status",
                                                    "Set-Cookie": f"sysauth={tok}; path=/; HttpOnly"})
            return self._send(200, login_page("Invalid username or password."))
        self._record(body)
        return self._send(404, "<html><body><h1>404 - Not Found</h1></body></html>")

    def do_PUT(self):
        n = min(int(self.headers.get("Content-Length") or 0), 65536)
        self._record(self.rfile.read(n) if n else b"")
        self._send(405, "")

    do_DELETE = do_OPTIONS = do_PATCH = do_PUT


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        pass  # TLS garbage, resets, scanners hanging up: not worth a traceback


def ensure_cert(d="/data"):
    crt, key = os.path.join(d, "gw.crt"), os.path.join(d, "gw.key")
    if not (os.path.exists(crt) and os.path.exists(key)):
        os.makedirs(d, exist_ok=True)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
                        "-keyout", key, "-out", crt, "-subj",
                        f"/C=US/O={GW['brand']}/CN={GW['hostname']}"], check=True,
                       capture_output=True)
    return crt, key


def main():
    http_srv = Server(("0.0.0.0", GW.get("http_port", 80)), Handler)
    threads = [threading.Thread(target=http_srv.serve_forever, daemon=True)]
    try:
        crt, key = ensure_cert(os.environ.get("WATERPOT_DATA", "/data"))
        https_srv = Server(("0.0.0.0", GW.get("https_port", 443)), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True,
                                           do_handshake_on_connect=False)
        threads.append(threading.Thread(target=https_srv.serve_forever, daemon=True))
    except Exception as e:
        LOG.event("tls_disabled", severity="notice", error=repr(e))
    LOG.event("service_start", port=GW.get("http_port", 80))
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
