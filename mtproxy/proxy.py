"""mtproxy core: a multithreaded HTTP/HTTPS forward proxy (Steps 2-5)."""
import argparse
import logging
import os
import select
import socket
import threading
import time
from logging.handlers import RotatingFileHandler
from urllib.parse import urlsplit

from mtproxy.blocklist import Blocklist
from mtproxy.cache import (ResponseCache, add_hit_headers, cache_key,
                           response_ttl)
from mtproxy.guard import is_public, resolve
from mtproxy.stats import Stats

log = logging.getLogger("mtproxy")

BUF = 65536
MAX_HEAD = 64 * 1024
MAX_BODY = 10 * 1024 * 1024
HOP_BY_HOP = {"connection", "proxy-connection", "keep-alive",
              "proxy-authenticate", "proxy-authorization",
              "te", "trailers", "upgrade"}
REASONS = {400: "Bad Request", 403: "Forbidden", 413: "Payload Too Large",
           501: "Not Implemented", 502: "Bad Gateway",
           503: "Service Unavailable", 504: "Gateway Timeout"}


class HttpError(Exception):
    """An error we report to the client as a proper HTTP response."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def send_error(sock, status, message):
    body = (f"<h1>{status} {REASONS.get(status, 'Error')}</h1>"
            f"<p>{message}</p>").encode()
    head = (f"HTTP/1.1 {status} {REASONS.get(status, 'Error')}\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n").encode()
    try:
        sock.sendall(head + body)
    except OSError:
        pass


def close_politely(sock, wait=2.0):
    """Say goodbye (FIN), then wait for the client to hang up.

    Closing a socket that still has unread data resets the connection, and
    the client can lose our reply (seen on Windows as WinError 10054).
    """
    try:
        sock.shutdown(socket.SHUT_WR)
        sock.settimeout(1.0)
        end = time.time() + wait
        while time.time() < end and sock.recv(BUF):
            pass
    except OSError:
        pass


def read_head(sock):
    """Read from the client until the end of the request headers."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(BUF)
        if not chunk:
            return None
        data += chunk
        if len(data) > MAX_HEAD:
            raise HttpError(400, "Request headers are too large")
    return data


def parse_head(data):
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/"):
        raise HttpError(400, "Malformed request line")
    method, target, version = parts
    headers = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep or not name.strip():
            raise HttpError(400, "Malformed header line")
        headers.append((name.strip(), value.strip()))
    return method.upper(), target, version, headers, rest


def get_header(headers, name):
    for key, value in headers:
        if key.lower() == name:
            return value
    return None


def split_target(target):
    """Turn an absolute URL (http://host:port/path) into host, port, path."""
    try:
        parts = urlsplit(target)
        port = parts.port or 80
    except ValueError:
        raise HttpError(400, "Invalid URL")
    if parts.scheme != "http" or not parts.hostname:
        raise HttpError(400, "Proxy requests need an absolute http:// URL")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return parts.hostname, port, path


def split_connect_target(target):
    """Turn 'host:port' (from a CONNECT request) into host and port."""
    host, sep, port_text = target.rpartition(":")
    host = host.strip("[]")
    if not sep or not host or not port_text.isdigit():
        raise HttpError(400, "CONNECT needs a target like host:443")
    port = int(port_text)
    if not 0 < port < 65536:
        raise HttpError(400, "Invalid port")
    return host, port


def read_body(sock, headers, rest):
    if "chunked" in (get_header(headers, "transfer-encoding") or "").lower():
        raise HttpError(501, "Chunked request bodies are not supported")
    raw = get_header(headers, "content-length")
    if raw is None:
        return b""
    try:
        length = int(raw)
    except ValueError:
        raise HttpError(400, "Bad Content-Length")
    if length < 0 or length > MAX_BODY:
        raise HttpError(413, "Request body is too large")
    body = rest
    while len(body) < length:
        chunk = sock.recv(min(BUF, length - len(body)))
        if not chunk:
            raise HttpError(400, "Incomplete request body")
        body += chunk
    return body[:length]


def build_request(method, host, port, path, headers, body):
    lines = [f"{method} {path} HTTP/1.1"]
    for name, value in headers:
        if name.lower() not in HOP_BY_HOP:
            lines.append(f"{name}: {value}")
    if get_header(headers, "host") is None:
        lines.append(f"Host: {host}" if port == 80 else f"Host: {host}:{port}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def parse_status(chunk):
    try:
        return int(chunk.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return 0


def setup_logging(log_file=None, level=logging.INFO):
    """Log to the screen and (optionally) to a rotating file."""
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    log.setLevel(level)
    log.propagate = False
    for handler in list(log.handlers):
        handler.close()
        log.removeHandler(handler)
    console = logging.StreamHandler()
    console.setFormatter(fmt)
    log.addHandler(console)
    if log_file:
        folder = os.path.dirname(os.path.abspath(log_file))
        os.makedirs(folder, exist_ok=True)
        file_handler = RotatingFileHandler(log_file, maxBytes=1_000_000,
                                           backupCount=3, encoding="utf-8")
        file_handler.setFormatter(fmt)
        log.addHandler(file_handler)


class ProxyServer:
    def __init__(self, host="127.0.0.1", port=8080, timeout=10.0,
                 connect_ports=(443,), tunnel_idle=120.0,
                 max_clients=200, stats=None, blocklist=None,
                 allow_private=False, cache=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.connect_ports = set(connect_ports)
        self.tunnel_idle = tunnel_idle
        self.max_clients = max_clients
        self.stats = stats or Stats()
        self.blocklist = blocklist or Blocklist()
        self.allow_private = allow_private
        self.cache = cache or ResponseCache()
        self._slots = threading.BoundedSemaphore(max_clients)
        self._reject_slots = threading.BoundedSemaphore(50)
        self._sock = None
        self._stop = threading.Event()

    def start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(100)
        sock.settimeout(0.5)
        self._sock = sock
        self.port = sock.getsockname()[1]

    def serve_forever(self):
        if self._sock is None:
            self.start()
        log.info("Proxy listening on %s:%s", self.host, self.port)
        while not self._stop.is_set():
            try:
                client, addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if not self._slots.acquire(blocking=False):
                self.stats.reject()
                log.warning("%s -> 503 too many connections (limit %s)",
                            addr[0], self.max_clients)
                if self._reject_slots.acquire(blocking=False):
                    threading.Thread(target=self._reject, args=(client,),
                                     daemon=True).start()
                else:
                    client.close()
                continue
            threading.Thread(target=self._serve, args=(client, addr),
                             daemon=True).start()
        self._sock.close()

    def shutdown(self):
        self._stop.set()

    def _reject(self, client):
        """Tell a client we are busy, without using one of the real slots."""
        try:
            client.settimeout(1.0)
            send_error(client, 503, "The proxy is busy, try again soon")
            close_politely(client)
        finally:
            client.close()
            self._reject_slots.release()

    def _serve(self, client, addr):
        self.stats.opened()
        try:
            self._handle(client, addr)
        finally:
            self.stats.closed()
            self._slots.release()

    def _handle(self, client, addr):
        kind, shown = "HTTP", "-"
        with client:
            client.settimeout(self.timeout)
            try:
                data = read_head(client)
                if data is None:
                    return
                method, target, _version, headers, rest = parse_head(data)
                shown = target
                if method == "CONNECT":
                    kind = "HTTPS"
                    host, port, up, down = self._connect(client, target, rest)
                    log.info("%s CONNECT %s:%s -> tunnel closed "
                             "(%s bytes up, %s down)",
                             addr[0], host, port, up, down)
                    self.stats.record(kind, f"{host}:{port}", 200,
                                      up, down, addr[0])
                    return
                host, port, path = split_target(target)
                shown = f"{host}:{port}{path}"
                body = read_body(client, headers, rest)
                status, down, state = self._forward(client, method, host,
                                                    port, path, headers, body)
                log.info("%s %s http://%s:%s%s -> %s%s",
                         addr[0], method, host, port, path, status,
                         f" [cache {state}]" if state else "")
                self.stats.record(kind, shown, status, len(body), down,
                                  addr[0], state)
            except HttpError as err:
                log.warning("%s -> %s %s", addr[0], err.status, err.message)
                self.stats.record(kind, shown, err.status, 0, 0, addr[0])
                send_error(client, err.status, err.message)
                close_politely(client)
            except OSError as err:
                log.debug("%s connection problem: %r", addr[0], err)

    def _open_origin(self, host, port):
        if self.blocklist.is_blocked(host):
            raise HttpError(403, f"{host} is on the proxy blocklist")
        try:
            addresses = resolve(host, port)
        except OSError as err:
            raise HttpError(502, f"Cannot reach {host}:{port} "
                                 f"({err.__class__.__name__})")
        if not self.allow_private and not all(is_public(a) for a in addresses):
            raise HttpError(403, f"{host} is a private or local address, "
                                 "blocked for safety")
        # Connect to the addresses we just checked, not to the name again,
        # so a lying DNS server cannot swap in a private address later.
        last_error = None
        for address in addresses[:3]:
            try:
                return socket.create_connection((address, port),
                                                timeout=self.timeout)
            except OSError as err:
                last_error = err
        if isinstance(last_error, TimeoutError):
            raise HttpError(504, f"Timed out connecting to {host}:{port}")
        raise HttpError(502, f"Cannot reach {host}:{port} "
                             f"({last_error.__class__.__name__})")

    def _connect(self, client, target, rest):
        """HTTPS: open a blind tunnel. We never look inside it."""
        host, port = split_connect_target(target)
        if port not in self.connect_ports:
            raise HttpError(403, f"CONNECT to port {port} is not allowed")
        with self._open_origin(host, port) as origin:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                origin.sendall(rest)
            up, down = self._tunnel(client, origin)
        return host, port, up, down

    def _tunnel(self, client, origin):
        """Copy bytes both ways until both sides are done or idle too long."""
        peer = {client: origin, origin: client}
        count = {client: 0, origin: 0}
        watching = [client, origin]
        while watching:
            ready, _, _ = select.select(watching, [], [], self.tunnel_idle)
            if not ready:
                break
            for sock in ready:
                data = sock.recv(BUF)
                if data:
                    peer[sock].sendall(data)
                    count[sock] += len(data)
                else:
                    watching.remove(sock)
                    try:
                        peer[sock].shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
        return count[client], count[origin]

    def _forward(self, client, method, host, port, path, headers, body):
        key = None
        if self.cache.enabled:
            key = cache_key(method, host, port, path, headers)
        if key is not None:
            hit = self.cache.get(key)
            if hit is not None:
                data = add_hit_headers(hit[0], hit[1])
                client.sendall(data)
                return 200, len(data), "HIT"
        origin = self._open_origin(host, port)
        with origin:
            origin.settimeout(self.timeout)
            origin.sendall(build_request(method, host, port, path,
                                         headers, body))
            status = None
            down = 0
            keep = bytearray() if key is not None else None
            complete = True
            try:
                while True:
                    chunk = origin.recv(BUF)
                    if not chunk:
                        break
                    if status is None:
                        status = parse_status(chunk)
                    client.sendall(chunk)
                    down += len(chunk)
                    if keep is not None:
                        keep += chunk
                        if len(keep) > self.cache.max_entry_bytes:
                            keep = None
            except TimeoutError:
                complete = False
                if status is None:
                    raise HttpError(504, f"{host}:{port} did not answer in time")
            if status is None:
                raise HttpError(502, "The server closed the connection "
                                     "without a response")
            if key is not None and complete and keep is not None:
                ttl = response_ttl(bytes(keep), self.cache.default_ttl)
                if ttl:
                    self.cache.put(key, bytes(keep), ttl)
            return status, down, "MISS" if key is not None else ""


def main():
    parser = argparse.ArgumentParser(description="mtproxy HTTP proxy")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--connect-ports", default="443",
                        help="ports allowed for HTTPS tunnels, e.g. 443,8443")
    parser.add_argument("--max-clients", type=int, default=200,
                        help="most connections served at the same time")
    parser.add_argument("--tunnel-idle", type=float, default=120.0,
                        help="seconds of silence before an HTTPS tunnel closes")
    parser.add_argument("--log-file", default=os.path.join("logs", "proxy.log"),
                        help="log file (use an empty string for no file)")
    parser.add_argument("--blocklist", default="blocklist.txt",
                        help="text file with one blocked site per line")
    parser.add_argument("--allow-private", action="store_true",
                        help="allow private/local addresses (risky)")
    parser.add_argument("--cache-size", type=int, default=100,
                        help="most cached responses (0 turns the cache off)")
    parser.add_argument("--cache-ttl", type=int, default=0,
                        help="seconds to keep responses that do not say "
                             "max-age (0 = only cache when the site allows)")
    args = parser.parse_args()
    setup_logging(args.log_file)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        log.warning("Listening on %s: other devices can use this proxy!",
                    args.host)
    ports = {int(p) for p in args.connect_ports.split(",") if p.strip()}
    if os.path.exists(args.blocklist):
        blocklist = Blocklist.from_file(args.blocklist)
    else:
        blocklist = Blocklist()
    log.info("Blocklist: %s entries (%s)", len(blocklist.names()),
             args.blocklist)
    if args.allow_private:
        log.warning("Private and local addresses are ALLOWED (--allow-private)")
    server = ProxyServer(args.host, args.port, args.timeout, ports,
                         args.tunnel_idle, args.max_clients,
                         blocklist=blocklist, allow_private=args.allow_private,
                         cache=ResponseCache(args.cache_size,
                                             default_ttl=args.cache_ttl))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Stopped (Ctrl+C)")
        server.shutdown()


if __name__ == "__main__":
    main()