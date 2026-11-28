"""Step 7a tests: no passwords or tokens in logs and on the dashboard."""
import http.client
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mtproxy.cli import make_parser
from mtproxy.privacy import safe_target
from mtproxy.proxy import ProxyServer


def wait_for(check, seconds=3.0):
    end = time.time() + seconds
    while time.time() < end:
        if check():
            return True
        time.sleep(0.02)
    return check()


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class SafeTargetTests(unittest.TestCase):
    def test_query_is_hidden_but_its_existence_is_shown(self):
        self.assertEqual(safe_target("host:80/page?token=SECRET&a=1"),
                         "host:80/page?...")
        self.assertEqual(safe_target("/page?x=1"), "/page?...")

    def test_nothing_changes_without_a_query(self):
        for text in ("host:80/page", "host:443", "/", ""):
            self.assertEqual(safe_target(text), text)

    def test_keep_query_keeps_it(self):
        self.assertEqual(safe_target("host:80/p?a=1", keep_query=True),
                         "host:80/p?a=1")

    def test_password_in_the_address_is_always_removed(self):
        self.assertEqual(safe_target("http://user:pw@host:80/p"),
                         "http://host:80/p")
        self.assertEqual(safe_target("http://u:p@ss@host/x?t=1"),
                         "http://host/x?...")
        self.assertEqual(
            safe_target("http://user:pw@host/p?a=1", keep_query=True),
            "http://host/p?a=1")

    def test_an_at_sign_inside_the_query_is_not_a_password(self):
        self.assertEqual(safe_target("http://host/p?mail=a@b.com",
                                     keep_query=True),
                         "http://host/p?mail=a@b.com")


class CliTests(unittest.TestCase):
    def test_log_queries_option(self):
        self.assertFalse(make_parser().parse_args([]).log_queries)
        self.assertTrue(make_parser().parse_args(["--log-queries"]).log_queries)


class ProxyPrivacyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=cls.origin.serve_forever, daemon=True).start()
        cls.port = cls.origin.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.origin.shutdown()

    def make_proxy(self, **options):
        proxy = ProxyServer("127.0.0.1", 0, allow_private=True, timeout=2.0,
                            **options)
        proxy.start()
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        self.addCleanup(proxy.shutdown)
        return proxy

    def fetch(self, proxy, url):
        before = proxy.stats.snapshot()["total_requests"]
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
        conn.request("GET", url)
        conn.getresponse().read()
        conn.close()
        wait_for(lambda: proxy.stats.snapshot()["total_requests"] > before)

    def test_query_is_not_in_the_log_or_on_the_dashboard(self):
        proxy = self.make_proxy()
        with self.assertLogs("mtproxy", level="INFO") as captured:
            self.fetch(proxy, f"http://127.0.0.1:{self.port}/page?token=SECRET1")
        self.assertNotIn("SECRET1", "\n".join(captured.output))
        self.assertIn("/page?...", "\n".join(captured.output))
        target = proxy.stats.snapshot()["recent"][-1]["target"]
        self.assertEqual(target, f"127.0.0.1:{self.port}/page?...")

    def test_log_queries_turns_the_full_url_back_on(self):
        proxy = self.make_proxy(log_queries=True)
        with self.assertLogs("mtproxy", level="INFO") as captured:
            self.fetch(proxy, f"http://127.0.0.1:{self.port}/page?token=SECRET2")
        self.assertIn("SECRET2", "\n".join(captured.output))
        target = proxy.stats.snapshot()["recent"][-1]["target"]
        self.assertTrue(target.endswith("/page?token=SECRET2"))

    def test_password_in_the_url_is_never_shown(self):
        for options in ({}, {"log_queries": True}):
            proxy = self.make_proxy(**options)
            with self.assertLogs("mtproxy", level="INFO") as captured:
                self.fetch(
                    proxy, f"http://bob:HUNTER2@127.0.0.1:{self.port}/page")
            self.assertNotIn("HUNTER2", "\n".join(captured.output))
            self.assertNotIn("HUNTER2", str(proxy.stats.snapshot()))

    def test_a_broken_url_is_hidden_too(self):
        proxy = self.make_proxy()
        with self.assertLogs("mtproxy", level="WARNING") as captured:
            conn = http.client.HTTPConnection("127.0.0.1", proxy.port,
                                              timeout=5)
            conn.request("GET", "http://bob:HUNTER3@127.0.0.1:99999999/x?t=SECRET3")
            self.assertEqual(conn.getresponse().status, 400)
            conn.close()
            wait_for(lambda: proxy.stats.snapshot()["total_requests"] == 1)
        shown = str(proxy.stats.snapshot()) + "\n".join(captured.output)
        self.assertNotIn("HUNTER3", shown)
        self.assertNotIn("SECRET3", shown)


if __name__ == "__main__":
    unittest.main()