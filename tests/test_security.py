"""Step 5a tests: the blocklist and the private-address guard."""
import http.client
import os
import socket
import socketserver
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mtproxy.blocklist import Blocklist
from mtproxy.guard import is_public
from mtproxy.proxy import ProxyServer


class Hello(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.seen.append(self.path)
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


class BlocklistTests(unittest.TestCase):
    def test_exact_and_subdomain_are_blocked(self):
        bl = Blocklist(["example.com"])
        self.assertTrue(bl.is_blocked("example.com"))
        self.assertTrue(bl.is_blocked("www.example.com"))
        self.assertTrue(bl.is_blocked("a.b.example.com"))

    def test_similar_names_are_not_blocked(self):
        bl = Blocklist(["example.com"])
        self.assertFalse(bl.is_blocked("notexample.com"))
        self.assertFalse(bl.is_blocked("example.org"))
        self.assertFalse(bl.is_blocked("com"))

    def test_case_and_trailing_dot_do_not_matter(self):
        bl = Blocklist(["Example.COM."])
        self.assertTrue(bl.is_blocked("WWW.EXAMPLE.com"))
        self.assertTrue(bl.is_blocked("example.com."))

    def test_ip_address_needs_an_exact_match(self):
        bl = Blocklist(["4", "1.2.3.4"])
        self.assertTrue(bl.is_blocked("1.2.3.4"))
        self.assertFalse(bl.is_blocked("9.9.9.4"))

    def test_add_remove_and_names(self):
        bl = Blocklist()
        bl.add("b.test")
        bl.add("A.test")
        self.assertEqual(bl.names(), ["a.test", "b.test"])
        bl.remove("a.test")
        self.assertEqual(bl.names(), ["b.test"])
        self.assertFalse(bl.is_blocked("a.test"))

    def test_file_with_comments_blank_lines_and_bom(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "blocklist.txt")
            with open(path, "w", encoding="utf-8-sig") as handle:
                handle.write("# my list\n\nAds.Example.com  # a note\n"
                             "tracker.test\n")
            self.assertEqual(Blocklist.from_file(path).names(),
                             ["ads.example.com", "tracker.test"])


class GuardTests(unittest.TestCase):
    def test_public_addresses(self):
        for address in ("8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"):
            self.assertTrue(is_public(address), address)

    def test_private_and_special_addresses(self):
        for address in ("127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1",
                        "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                        "::1", "::ffff:127.0.0.1", "fe80::1", "fc00::1"):
            self.assertFalse(is_public(address), address)


class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = ThreadingHTTPServer(("127.0.0.1", 0), Hello)
        cls.origin.seen = []
        threading.Thread(target=cls.origin.serve_forever, daemon=True).start()
        cls.echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0),
                                                   EchoHandler)
        cls.echo.daemon_threads = True
        threading.Thread(target=cls.echo.serve_forever, daemon=True).start()
        cls.origin_port = cls.origin.server_address[1]
        cls.echo_port = cls.echo.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.origin.shutdown()
        cls.echo.shutdown()

    def setUp(self):
        self.origin.seen.clear()

    def make_proxy(self, **options):
        options.setdefault("timeout", 2.0)
        options.setdefault("connect_ports", {self.echo_port})
        proxy = ProxyServer("127.0.0.1", 0, **options)
        proxy.start()
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        self.addCleanup(proxy.shutdown)
        return proxy

    def get(self, proxy, url):
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
        conn.request("GET", url)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, data

    def connect_reply(self, proxy, target):
        with socket.create_connection(("127.0.0.1", proxy.port),
                                      timeout=5) as sock:
            sock.sendall(f"CONNECT {target} HTTP/1.1\r\n"
                         f"Host: {target}\r\n\r\n".encode())
            return sock.recv(4096)

    def test_private_address_is_blocked_by_default(self):
        proxy = self.make_proxy()
        status, data = self.get(
            proxy, f"http://127.0.0.1:{self.origin_port}/hello")
        self.assertEqual(status, 403)
        self.assertIn(b"private", data)
        self.assertEqual(self.origin.seen, [])

    def test_allow_private_lets_it_through(self):
        proxy = self.make_proxy(allow_private=True)
        status, data = self.get(
            proxy, f"http://127.0.0.1:{self.origin_port}/hello")
        self.assertEqual(status, 200)
        self.assertEqual(data, b"hello from origin")

    def test_blocked_name_gets_403_before_any_lookup(self):
        proxy = self.make_proxy(blocklist=Blocklist(["blocked.test"]),
                                allow_private=True)
        status, data = self.get(proxy, "http://blocked.test:81/")
        self.assertEqual(status, 403)
        self.assertIn(b"blocklist", data)

    def test_subdomain_of_blocked_name_is_blocked(self):
        proxy = self.make_proxy(blocklist=Blocklist(["blocked.test"]),
                                allow_private=True)
        status, _ = self.get(proxy, "http://www.blocked.test:81/")
        self.assertEqual(status, 403)

    def test_blocked_name_over_connect(self):
        proxy = self.make_proxy(blocklist=Blocklist(["blocked.test"]),
                                allow_private=True, connect_ports={443})
        reply = self.connect_reply(proxy, "blocked.test:443")
        self.assertTrue(reply.startswith(b"HTTP/1.1 403"))

    def test_private_address_over_connect(self):
        proxy = self.make_proxy()
        reply = self.connect_reply(proxy, f"127.0.0.1:{self.echo_port}")
        self.assertTrue(reply.startswith(b"HTTP/1.1 403"))

    def test_allow_private_connect_works(self):
        proxy = self.make_proxy(allow_private=True)
        reply = self.connect_reply(proxy, f"127.0.0.1:{self.echo_port}")
        self.assertTrue(reply.startswith(b"HTTP/1.1 200"))

    def test_blocked_requests_are_counted(self):
        proxy = self.make_proxy(blocklist=Blocklist(["blocked.test"]))
        self.get(proxy, "http://blocked.test:81/")
        self.assertEqual(proxy.stats.snapshot()["by_status"], {"403": 1})


if __name__ == "__main__":
    unittest.main()