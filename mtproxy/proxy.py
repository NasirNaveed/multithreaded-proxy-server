"""mtproxy core: a multithreaded HTTP/HTTPS forward proxy (Steps 2-3)."""
import argparse
import logging
import os
import select
import socket
import threading
from urllib.parse import urlsplit

log = logging.getLogger("mtproxy")

BUF = 65536
MAX_HEAD = 64 * 1024
MAX_BODY = 10 * 1024 * 1024
HOP_BY_HOP = {"connection", "proxy-connection", "keep-alive",
              "proxy-authenticate", "proxy-authorization",
              "te", "trailers", "upgrade"}
REASONS = {400: "Bad Request", 403: "Forbidden", 413: "Payload Too Large",
           501: "Not Implemented", 502: "Bad Gateway",
           504: "Gateway Timeout"}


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


class ProxyServer:
    def __init__(self, host="127.0.0.1", port=8080, timeout=10.0,
                 connect_ports=(443,), tunnel_idle=120.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.connect_ports = set(connect_ports)
        self.tunnel_idle = tunnel_idle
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
            threading.Thread(target=self._handle, args=(client, addr),
                             daemon=True).start()
        self._sock.close()

    def shutdown(self):
        self._stop.set()

    def _handle(self, client, addr):
        with client:
            client.settimeout(self.timeout)
            try:
                data = read_head(client)
                if data is None:
                    return
                method, target, _version, headers, rest = parse_head(data)
                if method == "CONNECT":
                    self._connect(client, addr, target, rest)
                    return
                host, port, path = split_target(target)
                body = read_body(client, headers, rest)
                status = self._forward(client, method, host, port,
                                       path, headers, body)
                log.info("%s %s http://%s:%s%s -> %s",
                         addr[0], method, host, port, path, status)
            except HttpError as err:
                log.warning("%s -> %s %s", addr[0], err.status, err.message)
                send_error(client, err.status, err.message)
            except OSError as err:
                log.debug("%s connection problem: %r", addr[0], err)

    def _open_origin(self, host, port):
        try:
            return socket.create_connection((host, port),
                                            timeout=self.timeout)
        except TimeoutError:
            raise HttpError(504, f"Timed out connecting to {host}:{port}")
        except OSError as err:
            raise HttpError(502, f"Cannot reach {host}:{port} "
                                 f"({err.__class__.__name__})")

    def _connect(self, client, addr, target, rest):
        """HTTPS: open a blind tunnel. We never look inside it."""
        host, port = split_connect_target(target)
        if port not in self.connect_ports:
            raise HttpError(403, f"CONNECT to port {port} is not allowed")
        with self._open_origin(host, port) as origin:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                origin.sendall(rest)
            up, down = self._tunnel(client, origin)
        log.info("%s CONNECT %s:%s -> tunnel closed (%s bytes up, %s down)",
                 addr[0], host, port, up, down)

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
        origin = self._open_origin(host, port)
        with origin:
            origin.settimeout(self.timeout)
            origin.sendall(build_request(method, host, port, path,
                                         headers, body))
            status = None
            try:
                while True:
                    chunk = origin.recv(BUF)
                    if not chunk:
                        break
                    if status is None:
                        status = parse_status(chunk)
                    client.sendall(chunk)
            except TimeoutError:
                if status is None:
                    raise HttpError(504, f"{host}:{port} did not answer in time")
            if status is None:
                raise HttpError(502, "The server closed the connection "
                                     "without a response")
            return status


def main():
    parser = argparse.ArgumentParser(description="mtproxy HTTP proxy")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--connect-ports", default="443",
                        help="ports allowed for HTTPS tunnels, e.g. 443,8443")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        log.warning("Listening on %s: other devices can use this proxy!",
                    args.host)
    ports = {int(p) for p in args.connect_ports.split(",") if p.strip()}
    server = ProxyServer(args.host, args.port, args.timeout, ports)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Stopped (Ctrl+C)")
        server.shutdown()


if __name__ == "__main__":
    main()