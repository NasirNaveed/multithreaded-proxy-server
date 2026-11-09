"""A small local web dashboard for the proxy (Step 6)."""
import hmac
import json
import logging
import os
import secrets
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from mtproxy.blocklist import valid_name
from mtproxy.proxy import close_politely

log = logging.getLogger("mtproxy")

WEB_DIR = Path(__file__).parent / "web"
FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/style.css": ("style.css", "text/css; charset=utf-8")}
MAX_POST = 1024


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows, address reuse would let another program share our port.
    allow_reuse_address = os.name != "nt"


class Handler(BaseHTTPRequestHandler):
    server_version = "mtproxy-dashboard"

    def log_message(self, *args):
        pass

    def _send(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; frame-ancestors 'none'; "
                         "base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, data):
        self._send(status, json.dumps(data).encode(), "application/json")

    def _host_ok(self):
        # Refuses requests that reach us through some other web site's name
        # (a trick called DNS rebinding).
        host = (self.headers.get("Host") or "").lower()
        return host in self.server.allowed_hosts

    def _origin_ok(self):
        origin = self.headers.get("Origin")
        return origin is None or origin.lower() in self.server.allowed_origins

    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "forbidden"})
        path = urlsplit(self.path).path
        if path == "/api/stats":
            return self._json(200, self.server.app.snapshot())
        entry = FILES.get(path)
        if entry is None:
            return self._json(404, {"error": "not found"})
        try:
            body = (WEB_DIR / entry[0]).read_bytes()
        except OSError:
            return self._json(404, {"error": "page files are missing"})
        if path == "/":
            body = body.replace(b"__TOKEN__", self.server.app.token.encode())
        self._send(200, body, entry[1])

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            size = -1
        if size < 0 or size > MAX_POST:
            self._json(413, {"error": "request too large"})
            return close_politely(self.connection)
        raw = self.rfile.read(size) if size else b""
        if not self._host_ok() or not self._origin_ok():
            return self._json(403, {"error": "forbidden"})
        token = (self.headers.get("X-Token") or "").encode()
        if not hmac.compare_digest(token, self.server.app.token.encode()):
            return self._json(403, {"error": "bad token"})
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            return self._json(400, {"error": "bad JSON"})
        if not isinstance(data, dict):
            return self._json(400, {"error": "bad JSON"})
        status, result = self.server.app.act(urlsplit(self.path).path, data)
        self._json(status, result)


class Dashboard:
    def __init__(self, proxy, port=8081, blocklist_path=None, token=None):
        self.proxy = proxy
        self.host = "127.0.0.1"
        self.port = port
        self.blocklist_path = blocklist_path
        self.token = token or secrets.token_urlsafe(16)
        self._http = None

    def start(self):
        self._http = Server((self.host, self.port), Handler)
        self.port = self._http.server_address[1]
        self._http.app = self
        names = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        self._http.allowed_hosts = names
        self._http.allowed_origins = {f"http://{name}" for name in names}

    def serve_forever(self):
        self._http.serve_forever(poll_interval=0.1)

    def shutdown(self):
        self._http.shutdown()
        self._http.server_close()

    def snapshot(self):
        proxy = self.proxy
        return {
            "stats": proxy.stats.snapshot(),
            "cache": proxy.cache.snapshot(),
            "blocklist": proxy.blocklist.names(),
            "config": {"proxy_port": proxy.port,
                       "max_clients": proxy.max_clients,
                       "allow_private": proxy.allow_private,
                       "connect_ports": sorted(proxy.connect_ports),
                       "timeout": proxy.timeout},
        }

    def _save_blocklist(self):
        if not self.blocklist_path:
            return False
        try:
            self.proxy.blocklist.save(self.blocklist_path)
            return True
        except OSError as err:
            log.warning("Could not save the blocklist: %s", err)
            return False

    def act(self, path, data):
        """Run a change asked for by the page; returns (status, answer)."""
        if path in ("/api/blocklist/add", "/api/blocklist/remove"):
            name = data.get("name")
            if not isinstance(name, str) or not valid_name(name):
                return 400, {"error": "Use a plain site name like example.com"}
            if path.endswith("/add"):
                self.proxy.blocklist.add(name)
                log.info("Dashboard: blocked %s", name.strip().lower())
            else:
                self.proxy.blocklist.remove(name)
                log.info("Dashboard: unblocked %s", name.strip().lower())
            saved = self._save_blocklist()
            return 200, {"blocklist": self.proxy.blocklist.names(),
                         "saved": saved}
        if path == "/api/cache/clear":
            self.proxy.cache.clear()
            log.info("Dashboard: cache cleared")
            return 200, {"cache": self.proxy.cache.snapshot()}
        return 404, {"error": "not found"}