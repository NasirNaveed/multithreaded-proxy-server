"""Step 4 tests: stats, connection limit, idle tunnels and the log file."""
import http.client
import logging
import os
import socket
import socketserver
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mtproxy.proxy import ProxyServer, log, setup_logging
from mtproxy.stats import Stats


class Hello(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"hello from origin"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(4096)
            if not data:
                break
            self.request.sendall(data)


def wait_for(check, seconds=3.0):
    end = time.time() + seconds
    while time.time() < end:
        if check():
            return True
        time.sleep(0.02)
    return check()


class StatsTests(unittest.TestCase):
    def test_record_counts_everything(self):
        stats = Stats()
        stats.record("HTTP", "a.com:80/", 200, 10, 100, "1.1.1.1")
        stats.record("HTTP", "a.com:80/x", 404, 0, 50, "1.1.1.1")
        stats.record("HTTPS", "b.com:443", 200, 5, 500, "2.2.2.2")
        snap = stats.snapshot()
        self.assertEqual(snap["total_requests"], 3)
        self.assertEqual(snap["bytes_up"], 15)
        self.assertEqual(snap["bytes_down"], 650)
        self.assertEqual(snap["by_kind"], {"HTTP": 2, "HTTPS": 1})
        self.assertEqual(snap["by_status"], {"200": 2, "404": 1})
        self.assertEqual(snap["recent"][-1]["target"], "b.com:443")

    def test_history_keeps_only_the_latest_events(self):
        stats = Stats(history=3)
        for i in range(5):
            stats.record("HTTP", f"site{i}", 200, 0, 0, "x")
        recent = stats.snapshot()["recent"]
        self.assertEqual([e["target"] for e in recent],
                         ["site2", "site3", "site4"])

    def test_active_and_peak(self):
        stats = Stats()
        stats.opened()
        stats.opened()
        stats.closed()
        snap = stats.snapshot()
        self.assertEqual(snap["active"], 1)
        self.assertEqual(snap["peak_active"], 2)

    def test_many_threads_do_not_lose_counts(self):
        stats = Stats()

        def work():
            for _ in range(500):
                stats.record("HTTP", "t", 200, 1, 2, "x")

        threads = [threading.Thread(target=work) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        snap = stats.snapshot()
        self.assertEqual(snap["total_requests"], 4000)
        self.assertEqual(snap["bytes_up"], 4000)
        self.assertEqual(snap["bytes_down"], 8000)


class ProxyBehaviourTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = ThreadingHTTPServer(("127.0.0.1", 0), Hello)
        threading.Thread(target=cls.origin.serve_forever, daemon=True).start()
        cls.echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0),
                                                   EchoHandler)
        cls.echo.daemon_threads = True
        threading.Thread(target=cls.echo.serve_forever, daemon=True).start()
        cls.echo_port = cls.echo.server_address[1]
        cls.url = f"http://127.0.0.1:{cls.origin.server_address[1]}/hello"

    @classmethod
    def tearDownClass(cls):
        cls.origin.shutdown()
        cls.echo.shutdown()

    def make_proxy(self, **options):
        options.setdefault("timeout", 2.0)
        options.setdefault("connect_ports", {self.echo_port})
        proxy = ProxyServer("127.0.0.1", 0, allow_private=True, **options)
        proxy.start()
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        self.addCleanup(proxy.shutdown)
        return proxy

    def open_tunnel(self, proxy):
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        sock.sendall(f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\n"
                     f"Host: x\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            head += sock.recv(4096)
        return sock, head

    def test_http_request_is_counted(self):
        proxy = self.make_proxy()
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
        conn.request("GET", self.url)
        self.assertEqual(conn.getresponse().read(), b"hello from origin")
        conn.close()
        self.assertTrue(wait_for(
            lambda: proxy.stats.snapshot()["total_requests"] == 1))
        snap = proxy.stats.snapshot()
        self.assertEqual(snap["by_status"], {"200": 1})
        self.assertEqual(snap["by_kind"], {"HTTP": 1})
        self.assertGreater(snap["bytes_down"], 17)
        self.assertTrue(snap["recent"][-1]["target"].endswith("/hello"))

    def test_https_tunnel_bytes_are_counted(self):
        proxy = self.make_proxy()
        sock, head = self.open_tunnel(proxy)
        self.assertTrue(head.startswith(b"HTTP/1.1 200"))
        sock.sendall(b"12345")
        self.assertEqual(sock.recv(10), b"12345")
        sock.close()
        self.assertTrue(wait_for(
            lambda: proxy.stats.snapshot()["total_requests"] == 1))
        snap = proxy.stats.snapshot()
        self.assertEqual(snap["by_kind"], {"HTTPS": 1})
        self.assertEqual(snap["bytes_up"], 5)
        self.assertEqual(snap["bytes_down"], 5)

    def test_error_is_counted_too(self):
        proxy = self.make_proxy()
        with socket.create_connection(("127.0.0.1", proxy.port),
                                      timeout=5) as sock:
            sock.sendall(b"CONNECT 127.0.0.1:25 HTTP/1.1\r\nHost: x\r\n\r\n")
            self.assertTrue(sock.recv(4096).startswith(b"HTTP/1.1 403"))
        self.assertTrue(wait_for(
            lambda: proxy.stats.snapshot()["by_status"].get("403") == 1))

    def test_connection_limit_gives_503_then_recovers(self):
        proxy = self.make_proxy(max_clients=1)
        first, head = self.open_tunnel(proxy)
        self.assertTrue(head.startswith(b"HTTP/1.1 200"))
        with socket.create_connection(("127.0.0.1", proxy.port),
                                      timeout=5) as second:
            second.sendall(f"GET {self.url} HTTP/1.1\r\n"
                           f"Host: x\r\n\r\n".encode())
            self.assertTrue(second.recv(4096).startswith(b"HTTP/1.1 503"))
        self.assertEqual(proxy.stats.snapshot()["rejected"], 1)
        first.close()

        def served():
            try:
                conn = http.client.HTTPConnection("127.0.0.1", proxy.port,
                                                  timeout=5)
                conn.request("GET", self.url)
                ok = conn.getresponse().status == 200
                conn.close()
                return ok
            except OSError:
                return False

        self.assertTrue(wait_for(served))

    def test_idle_tunnel_is_closed(self):
        proxy = self.make_proxy(tunnel_idle=0.4)
        sock, head = self.open_tunnel(proxy)
        sock.settimeout(5)
        try:
            data = sock.recv(10)
        except (ConnectionResetError, ConnectionAbortedError):
            data = b""
        sock.close()
        self.assertEqual(data, b"")


class LoggingTests(unittest.TestCase):
    def test_log_file_is_written(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "logs", "proxy.log")
            try:
                setup_logging(path)
                log.info("hello-log-test")
                for handler in log.handlers:
                    handler.flush()
                with open(path, encoding="utf-8") as handle:
                    self.assertIn("hello-log-test", handle.read())
            finally:
                for handler in list(log.handlers):
                    handler.close()
                    log.removeHandler(handler)
                log.propagate = True
                log.setLevel(logging.NOTSET)


if __name__ == "__main__":
    unittest.main()