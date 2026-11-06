"""Steps 2-3 tests: the proxy against local fake servers."""
import http.client
import socket
import socketserver
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mtproxy.proxy import ProxyServer

BINARY = bytes(range(256)) * 8


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body, ctype="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.seen.append((self.path, dict(self.headers)))
        if self.path.startswith("/hello"):
            self._send(200, b"hello from origin")
        elif self.path == "/binary":
            self._send(200, BINARY, "application/octet-stream")
        elif self.path == "/slow":
            time.sleep(1.5)
            try:
                self._send(200, b"too late")
            except OSError:
                pass  # the proxy already gave up and hung up: expected
        else:
            self._send(404, b"nothing here")

    def do_POST(self):
        size = int(self.headers.get("Content-Length", 0))
        self._send(200, b"got:" + self.rfile.read(size))


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(4096)
            if not data:
                break
            self.request.sendall(data)


class ProxyCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        cls.origin.seen = []
        threading.Thread(target=cls.origin.serve_forever, daemon=True).start()
        cls.echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0),
                                                   EchoHandler)
        cls.echo.daemon_threads = True
        threading.Thread(target=cls.echo.serve_forever, daemon=True).start()
        cls.echo_port = cls.echo.server_address[1]
        cls.proxy = ProxyServer("127.0.0.1", 0, allow_private=True, timeout=0.5,
                                connect_ports={cls.echo_port})
        cls.proxy.start()
        threading.Thread(target=cls.proxy.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.origin.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.proxy.shutdown()
        cls.origin.shutdown()
        cls.echo.shutdown()

    def fetch(self, method, url, body=None, headers=None, port=None):
        conn = http.client.HTTPConnection("127.0.0.1", port or self.proxy.port,
                                          timeout=10)
        conn.request(method, url, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, resp, data

    def connect(self, target, port=None):
        sock = socket.create_connection(("127.0.0.1", port or self.proxy.port),
                                        timeout=5)
        sock.sendall(f"CONNECT {target} HTTP/1.1\r\n"
                     f"Host: {target}\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(4096)
            if not chunk:
                break
            head += chunk
        return sock, head

    def test_get_passes_status_and_body(self):
        status, _, data = self.fetch("GET", self.base + "/hello")
        self.assertEqual(status, 200)
        self.assertEqual(data, b"hello from origin")

    def test_binary_body_is_byte_exact(self):
        status, _, data = self.fetch("GET", self.base + "/binary")
        self.assertEqual(status, 200)
        self.assertEqual(data, BINARY)

    def test_origin_404_is_passed_through(self):
        status, _, data = self.fetch("GET", self.base + "/missing")
        self.assertEqual(status, 404)
        self.assertEqual(data, b"nothing here")

    def test_post_body_is_forwarded(self):
        status, _, data = self.fetch("POST", self.base + "/echo",
                                     body=b"abc=123")
        self.assertEqual(status, 200)
        self.assertEqual(data, b"got:abc=123")

    def test_origin_gets_clean_request(self):
        self.origin.seen.clear()
        self.fetch("GET", self.base + "/hello?x=1",
                   headers={"User-Agent": "TestBrowser/1.0",
                            "Proxy-Connection": "keep-alive"})
        path, headers = self.origin.seen[-1]
        self.assertEqual(path, "/hello?x=1")
        self.assertEqual(headers.get("User-Agent"), "TestBrowser/1.0")
        self.assertNotIn("Proxy-Connection", headers)

    def test_unreachable_origin_gives_502(self):
        # Windows can take about 2 seconds to report "connection refused",
        # so this test uses its own proxy with a longer timeout.
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
        probe.close()
        proxy = ProxyServer("127.0.0.1", 0, allow_private=True, timeout=5.0)
        proxy.start()
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            status, _, _ = self.fetch("GET", f"http://127.0.0.1:{free_port}/",
                                      port=proxy.port)
        finally:
            proxy.shutdown()
        self.assertEqual(status, 502)

    def test_slow_origin_gives_504(self):
        status, _, _ = self.fetch("GET", self.base + "/slow")
        self.assertEqual(status, 504)

    def test_relative_url_gives_400(self):
        status, _, _ = self.fetch("GET", "/hello")
        self.assertEqual(status, 400)

    def test_garbage_request_gives_400(self):
        with socket.create_connection(("127.0.0.1", self.proxy.port),
                                      timeout=5) as sock:
            sock.sendall(b"THIS IS NOT HTTP\r\n\r\n")
            self.assertTrue(sock.recv(4096).startswith(b"HTTP/1.1 400"))

    def test_connect_tunnel_relays_bytes(self):
        sock, head = self.connect(f"127.0.0.1:{self.echo_port}")
        with sock:
            self.assertTrue(head.startswith(b"HTTP/1.1 200"))
            sock.sendall(b"hello tunnel")
            self.assertEqual(sock.recv(4096), b"hello tunnel")

    def test_connect_tunnel_large_binary_is_exact(self):
        payload = bytes(range(256)) * 400
        sock, head = self.connect(f"127.0.0.1:{self.echo_port}")
        with sock:
            self.assertTrue(head.startswith(b"HTTP/1.1 200"))
            sender = threading.Thread(target=sock.sendall, args=(payload,))
            sender.start()
            got = b""
            while len(got) < len(payload):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                got += chunk
            sender.join()
            self.assertEqual(got, payload)

    def test_connect_early_data_is_forwarded(self):
        with socket.create_connection(("127.0.0.1", self.proxy.port),
                                      timeout=5) as sock:
            sock.sendall(f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\n"
                         f"Host: x\r\n\r\nearly".encode())
            got = b""
            while not got.endswith(b"early"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                got += chunk
            self.assertTrue(got.startswith(b"HTTP/1.1 200"))
            self.assertTrue(got.endswith(b"early"))

    def test_connect_to_disallowed_port_gives_403(self):
        sock, head = self.connect("127.0.0.1:25")
        sock.close()
        self.assertTrue(head.startswith(b"HTTP/1.1 403"))

    def test_connect_with_bad_target_gives_400(self):
        sock, head = self.connect("nonsense")
        sock.close()
        self.assertTrue(head.startswith(b"HTTP/1.1 400"))

    def test_connect_to_unreachable_host_gives_502(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
        probe.close()
        proxy = ProxyServer("127.0.0.1", 0, allow_private=True, timeout=5.0,
                            connect_ports={free_port})
        proxy.start()
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            sock, head = self.connect(f"127.0.0.1:{free_port}",
                                      port=proxy.port)
            sock.close()
        finally:
            proxy.shutdown()
        self.assertTrue(head.startswith(b"HTTP/1.1 502"))


if __name__ == "__main__":
    unittest.main()