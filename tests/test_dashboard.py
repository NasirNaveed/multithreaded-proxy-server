"""Step 6a tests: the dashboard's JSON API and its safety checks."""
import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mtproxy.blocklist import Blocklist, valid_name
from mtproxy.cli import make_parser
from mtproxy.dashboard import Dashboard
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
        body = b"hello from origin"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "max-age=60")
        self.end_headers()
        self.wfile.write(body)


class NameTests(unittest.TestCase):
    def test_good_names(self):
        for name in ("example.com", "a-b.co.uk", "localhost", "1.2.3.4",
                     "::1", "WWW.Example.COM."):
            self.assertTrue(valid_name(name), name)

    def test_bad_names(self):
        for name in ("", " ", "a b", "a/b", "<script>", "a..b", ".a.com",
                     "-a.com", "http://a.com", "a.com/x", "x" * 300):
            self.assertFalse(valid_name(name), name)

    def test_save_and_load_round_trip(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "sub", "blocklist.txt")
            Blocklist(["b.test", "A.test"]).save(path)
            self.assertEqual(Blocklist.from_file(path).names(),
                             ["a.test", "b.test"])


class CliTests(unittest.TestCase):
    def test_defaults(self):
        args = make_parser().parse_args([])
        self.assertEqual(args.port, 8080)
        self.assertEqual(args.dashboard_port, 8081)
        self.assertFalse(args.no_dashboard)
        self.assertFalse(args.allow_private)
        self.assertEqual(args.connect_ports, "443")

    def test_options(self):
        args = make_parser().parse_args(
            ["--no-dashboard", "--dashboard-port", "9000",
             "--cache-size", "0", "--allow-private"])
        self.assertTrue(args.no_dashboard)
        self.assertEqual(args.dashboard_port, 9000)
        self.assertEqual(args.cache_size, 0)
        self.assertTrue(args.allow_private)


class DashboardApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=cls.origin.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.origin.server_address[1]}/page"

    @classmethod
    def tearDownClass(cls):
        cls.origin.shutdown()

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.list_path = os.path.join(self.folder.name, "blocklist.txt")
        self.proxy = ProxyServer("127.0.0.1", 0, allow_private=True,
                                 timeout=2.0)
        self.proxy.start()
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        self.addCleanup(self.proxy.shutdown)
        self.dash = Dashboard(self.proxy, port=0,
                              blocklist_path=self.list_path)
        self.dash.start()
        threading.Thread(target=self.dash.serve_forever, daemon=True).start()
        self.addCleanup(self.dash.shutdown)

    def call(self, method, path, data=None, token=None, headers=None,
             host=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.dash.port,
                                          timeout=5)
        conn.putrequest(method, path, skip_host=host is not None)
        if host is not None:
            conn.putheader("Host", host)
        body = raw if raw is not None else (
            json.dumps(data).encode() if data is not None else b"")
        if token is not None:
            conn.putheader("X-Token", token)
        for key, value in (headers or {}).items():
            conn.putheader(key, value)
        if method == "POST":
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body or None)
        resp = conn.getresponse()
        text = resp.read()
        conn.close()
        return resp.status, (json.loads(text) if text else None), resp

    def through_proxy(self, url):
        before = self.proxy.stats.snapshot()["total_requests"]
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy.port,
                                          timeout=5)
        conn.request("GET", url)
        resp = conn.getresponse()
        resp.read()
        conn.close()
        # The proxy stores a response after sending it; wait until it is done.
        wait_for(lambda: self.proxy.stats.snapshot()["total_requests"] > before)
        return resp.status

    def test_stats_endpoint_has_everything(self):
        status, data, resp = self.call("GET", "/api/stats")
        self.assertEqual(status, 200)
        self.assertEqual(set(data), {"stats", "cache", "blocklist", "config"})
        self.assertEqual(data["config"]["proxy_port"], self.proxy.port)
        self.assertEqual(data["blocklist"], [])
        self.assertEqual(resp.getheader("Cache-Control"), "no-store")
        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")

    def test_stats_follow_real_traffic(self):
        self.assertEqual(self.through_proxy(self.url), 200)
        self.assertEqual(self.through_proxy(self.url), 200)
        self.assertTrue(wait_for(lambda: self.call(
            "GET", "/api/stats")[1]["stats"]["total_requests"] == 2))
        data = self.call("GET", "/api/stats")[1]
        self.assertEqual(data["cache"]["hits"], 1)
        self.assertEqual(data["stats"]["recent"][-1]["cache"], "HIT")

    def test_dashboard_listens_on_localhost_only(self):
        self.assertEqual(self.dash.host, "127.0.0.1")
        self.assertEqual(self.dash._http.server_address[0], "127.0.0.1")

    def test_blocklist_change_needs_the_right_token(self):
        body = {"name": "blocked.test"}
        self.assertEqual(self.call("POST", "/api/blocklist/add", body)[0], 403)
        self.assertEqual(self.call("POST", "/api/blocklist/add", body,
                                   token="wrong")[0], 403)
        self.assertEqual(self.proxy.blocklist.names(), [])

    def test_added_name_is_blocked_at_once_and_can_be_removed(self):
        status, data, _ = self.call("POST", "/api/blocklist/add",
                                    {"name": " Blocked.TEST "},
                                    token=self.dash.token)
        self.assertEqual(status, 200)
        self.assertEqual(data["blocklist"], ["blocked.test"])
        self.assertTrue(data["saved"])
        self.assertEqual(self.through_proxy("http://blocked.test:81/"), 403)
        status, data, _ = self.call("POST", "/api/blocklist/remove",
                                    {"name": "blocked.test"},
                                    token=self.dash.token)
        self.assertEqual(data["blocklist"], [])

    def test_blocklist_is_saved_to_the_file(self):
        self.call("POST", "/api/blocklist/add", {"name": "saved.test"},
                  token=self.dash.token)
        self.assertEqual(Blocklist.from_file(self.list_path).names(),
                         ["saved.test"])

    def test_bad_names_are_refused(self):
        for name in ("", "a b", "<script>alert(1)</script>", "a/b", 123,
                     None):
            status, _, _ = self.call("POST", "/api/blocklist/add",
                                     {"name": name}, token=self.dash.token)
            self.assertEqual(status, 400, name)
        self.assertEqual(self.proxy.blocklist.names(), [])

    def test_wrong_host_name_is_refused(self):
        self.assertEqual(self.call(
            "GET", "/api/stats", host=f"evil.example:{self.dash.port}")[0],
            403)
        self.assertEqual(self.call(
            "POST", "/api/cache/clear", {}, token=self.dash.token,
            host="evil.example")[0], 403)

    def test_localhost_name_is_accepted(self):
        status, _, _ = self.call("GET", "/api/stats",
                                 host=f"localhost:{self.dash.port}")
        self.assertEqual(status, 200)

    def test_foreign_origin_is_refused(self):
        body = {"name": "x.test"}
        self.assertEqual(self.call(
            "POST", "/api/blocklist/add", body, token=self.dash.token,
            headers={"Origin": "http://evil.example"})[0], 403)
        own = f"http://127.0.0.1:{self.dash.port}"
        self.assertEqual(self.call(
            "POST", "/api/blocklist/add", body, token=self.dash.token,
            headers={"Origin": own})[0], 200)

    def test_cache_can_be_cleared(self):
        self.through_proxy(self.url)
        self.assertEqual(self.proxy.cache.snapshot()["entries"], 1)
        status, data, _ = self.call("POST", "/api/cache/clear", {},
                                    token=self.dash.token)
        self.assertEqual(status, 200)
        self.assertEqual(data["cache"]["entries"], 0)

    def test_too_big_request_is_refused(self):
        status, _, _ = self.call("POST", "/api/blocklist/add",
                                 raw=b"x" * 5000, token=self.dash.token)
        self.assertEqual(status, 413)

    def test_bad_json_is_refused(self):
        self.assertEqual(self.call("POST", "/api/blocklist/add",
                                   raw=b"{nope", token=self.dash.token)[0],
                         400)
        self.assertEqual(self.call("POST", "/api/blocklist/add",
                                   raw=b"[1, 2]", token=self.dash.token)[0],
                         400)

    def test_unknown_paths_give_404(self):
        self.assertEqual(self.call("GET", "/nope")[0], 404)
        self.assertEqual(self.call("GET", "/../proxy.py")[0], 404)
        self.assertEqual(self.call("POST", "/api/nope", {},
                                   token=self.dash.token)[0], 404)


if __name__ == "__main__":
    unittest.main()