"""Step 5b tests: the response cache."""
import http.client
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mtproxy.cache import (ResponseCache, add_hit_headers, cache_key,
                           response_ttl)
from mtproxy.proxy import ProxyServer


def wait_for(check, seconds=3.0):
    end = time.time() + seconds
    while time.time() < end:
        if check():
            return True
        time.sleep(0.02)
    return check()


def response(status="200 OK", body=b"hello", extra=(), length=True):
    lines = [f"HTTP/1.1 {status}"] + list(extra)
    if length:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class KeyTests(unittest.TestCase):
    def test_plain_get_has_a_key(self):
        key = cache_key("GET", "Example.COM", 80, "/a?b=1", [])
        self.assertEqual(key, ("example.com", 80, "/a?b=1", ""))

    def test_accept_encoding_is_part_of_the_key(self):
        one = cache_key("GET", "a.test", 80, "/", [("Accept-Encoding", "gzip")])
        two = cache_key("GET", "a.test", 80, "/", [])
        self.assertNotEqual(one, two)

    def test_requests_that_must_not_use_the_cache(self):
        self.assertIsNone(cache_key("POST", "a.test", 80, "/", []))
        for header in (("Authorization", "x"), ("Cookie", "a=b"),
                       ("Range", "bytes=0-1"), ("If-None-Match", "x"),
                       ("Cache-Control", "no-cache"),
                       ("Cache-Control", "max-age=0"),
                       ("Pragma", "no-cache")):
            self.assertIsNone(cache_key("GET", "a.test", 80, "/", [header]),
                              header)


class TtlTests(unittest.TestCase):
    def ttl(self, *extra, **options):
        default = options.pop("default", 0)
        return response_ttl(response(extra=extra, **options), default)

    def test_max_age_is_used(self):
        self.assertEqual(self.ttl("Cache-Control: max-age=60"), 60)

    def test_s_maxage_wins_over_max_age(self):
        self.assertEqual(
            self.ttl("Cache-Control: max-age=60, s-maxage=5, public"), 5)

    def test_no_freshness_information_means_no_caching(self):
        self.assertEqual(self.ttl(), 0)

    def test_default_ttl_is_used_only_when_allowed(self):
        self.assertEqual(self.ttl(default=30), 30)

    def test_responses_that_must_not_be_stored(self):
        for line in ("Cache-Control: no-store", "Cache-Control: no-cache",
                     "Cache-Control: private, max-age=60",
                     "Cache-Control: max-age=0", "Vary: Cookie",
                     "Vary: *"):
            self.assertEqual(self.ttl(line), 0, line)
        self.assertEqual(self.ttl("Set-Cookie: a=b",
                                  "Cache-Control: max-age=60"), 0)

    def test_vary_accept_encoding_is_fine(self):
        self.assertEqual(self.ttl("Cache-Control: max-age=60",
                                  "Vary: Accept-Encoding"), 60)

    def test_only_status_200_is_cached(self):
        raw = response("404 Not Found", extra=["Cache-Control: max-age=60"])
        self.assertEqual(response_ttl(raw), 0)

    def test_truncated_body_is_not_cached(self):
        raw = response(extra=["Cache-Control: max-age=60"])[:-2]
        self.assertEqual(response_ttl(raw), 0)

    def test_unknown_length_is_not_cached(self):
        raw = response(extra=["Cache-Control: max-age=60"], length=False)
        self.assertEqual(response_ttl(raw), 0)

    def test_chunked_needs_the_final_chunk(self):
        head = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                "Cache-Control: max-age=60\r\n\r\n").encode()
        done = head + b"5\r\nhello\r\n0\r\n\r\n"
        self.assertEqual(response_ttl(done), 60)
        self.assertEqual(response_ttl(done[:-5]), 0)

    def test_age_header_reduces_the_time(self):
        self.assertEqual(self.ttl("Cache-Control: max-age=60", "Age: 10"), 50)

    def test_hit_headers_are_added(self):
        raw = response(extra=["Cache-Control: max-age=60"])
        marked = add_hit_headers(raw, 7)
        self.assertIn(b"Age: 7\r\nX-Cache: HIT\r\n\r\nhello", marked)


class StoreTests(unittest.TestCase):
    def test_hit_and_miss_counters(self):
        cache = ResponseCache()
        self.assertIsNone(cache.get("k"))
        cache.put("k", b"data", 60)
        self.assertEqual(cache.get("k")[0], b"data")
        snap = cache.snapshot()
        self.assertEqual((snap["hits"], snap["misses"], snap["entries"]),
                         (1, 1, 1))

    def test_entries_expire(self):
        clock = FakeClock()
        cache = ResponseCache(clock=clock)
        cache.put("k", b"data", 10)
        clock.now += 9
        self.assertEqual(cache.get("k"), (b"data", 9))
        clock.now += 2
        self.assertIsNone(cache.get("k"))
        self.assertEqual(cache.snapshot()["entries"], 0)

    def test_oldest_unused_entry_is_removed_first(self):
        cache = ResponseCache(max_entries=2)
        cache.put("a", b"1", 60)
        cache.put("b", b"2", 60)
        cache.get("a")
        cache.put("c", b"3", 60)
        self.assertIsNotNone(cache.get("a"))
        self.assertIsNone(cache.get("b"))
        self.assertIsNotNone(cache.get("c"))

    def test_big_and_zero_ttl_entries_are_not_stored(self):
        cache = ResponseCache(max_entry_bytes=10)
        self.assertFalse(cache.put("big", b"x" * 11, 60))
        self.assertFalse(cache.put("zero", b"x", 0))
        self.assertEqual(cache.snapshot()["entries"], 0)

    def test_ttl_is_capped(self):
        clock = FakeClock()
        cache = ResponseCache(max_ttl=100, clock=clock)
        cache.put("k", b"x", 10 ** 9)
        clock.now += 101
        self.assertIsNone(cache.get("k"))

    def test_disabled_cache_stores_nothing(self):
        cache = ResponseCache(max_entries=0)
        self.assertFalse(cache.enabled)
        self.assertFalse(cache.put("k", b"x", 60))


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        counts = self.server.counts
        counts[self.path] = counts.get(self.path, 0) + 1
        number = counts[self.path]
        body = f"{self.path} #{number}".encode()
        if self.path == "/big":
            body = b"x" * 5000
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        if self.path in ("/fresh", "/big"):
            self.send_header("Cache-Control", "max-age=60")
        elif self.path == "/private":
            self.send_header("Cache-Control", "private, max-age=60")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.server.counts["POST"] = self.server.counts.get("POST", 0) + 1
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.send_header("Cache-Control", "max-age=60")
        self.end_headers()
        self.wfile.write(b"ok")


class CacheProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=cls.origin.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.origin.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.origin.shutdown()

    def setUp(self):
        self.origin.counts = {}

    def make_proxy(self, **options):
        options.setdefault("timeout", 2.0)
        proxy = ProxyServer("127.0.0.1", 0, allow_private=True, **options)
        proxy.start()
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        self.addCleanup(proxy.shutdown)
        return proxy

    def fetch(self, proxy, path, method="GET", headers=None, body=None):
        before = proxy.stats.snapshot()["total_requests"]
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
        conn.request(method, self.base + path, body=body,
                     headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        info = (resp.status, resp.getheader("X-Cache"), resp.getheader("Age"))
        conn.close()
        # The proxy stores a response after sending it. Wait until it has
        # finished, so the next request in a test can find the cache entry.
        wait_for(lambda: proxy.stats.snapshot()["total_requests"] > before)
        return data, info

    def test_second_request_is_served_from_the_cache(self):
        proxy = self.make_proxy()
        first, info1 = self.fetch(proxy, "/fresh")
        second, info2 = self.fetch(proxy, "/fresh")
        self.assertEqual(first, b"/fresh #1")
        self.assertEqual(second, b"/fresh #1")
        self.assertIsNone(info1[1])
        self.assertEqual(info2[0], 200)
        self.assertEqual(info2[1], "HIT")
        self.assertIsNotNone(info2[2])
        self.assertEqual(self.origin.counts["/fresh"], 1)

    def test_events_and_counters_show_hit_and_miss(self):
        proxy = self.make_proxy()
        self.fetch(proxy, "/fresh")
        self.fetch(proxy, "/fresh")
        self.assertTrue(wait_for(
            lambda: len(proxy.stats.snapshot()["recent"]) == 2))
        events = proxy.stats.snapshot()["recent"]
        self.assertEqual([e["cache"] for e in events], ["MISS", "HIT"])
        snap = proxy.cache.snapshot()
        self.assertEqual((snap["hits"], snap["misses"], snap["stores"]),
                         (1, 1, 1))

    def test_pages_without_max_age_are_not_cached(self):
        proxy = self.make_proxy()
        self.fetch(proxy, "/plain")
        data, _ = self.fetch(proxy, "/plain")
        self.assertEqual(data, b"/plain #2")

    def test_private_pages_are_not_cached(self):
        proxy = self.make_proxy()
        self.fetch(proxy, "/private")
        data, _ = self.fetch(proxy, "/private")
        self.assertEqual(data, b"/private #2")

    def test_browser_reload_skips_the_cache(self):
        proxy = self.make_proxy()
        self.fetch(proxy, "/fresh")
        data, info = self.fetch(proxy, "/fresh",
                                headers={"Cache-Control": "no-cache"})
        self.assertEqual(data, b"/fresh #2")
        self.assertIsNone(info[1])

    def test_post_is_never_cached(self):
        proxy = self.make_proxy()
        self.fetch(proxy, "/form", method="POST", body=b"a=1")
        self.fetch(proxy, "/form", method="POST", body=b"a=1")
        self.assertEqual(self.origin.counts["POST"], 2)

    def test_cache_can_be_turned_off(self):
        proxy = self.make_proxy(cache=ResponseCache(max_entries=0))
        self.fetch(proxy, "/fresh")
        data, _ = self.fetch(proxy, "/fresh")
        self.assertEqual(data, b"/fresh #2")

    def test_too_big_responses_are_not_cached(self):
        proxy = self.make_proxy(cache=ResponseCache(max_entry_bytes=1000))
        self.fetch(proxy, "/big")
        self.fetch(proxy, "/big")
        self.assertEqual(self.origin.counts["/big"], 2)

    def test_entry_expires_and_is_fetched_again(self):
        clock = FakeClock()
        proxy = self.make_proxy(cache=ResponseCache(clock=clock))
        self.fetch(proxy, "/fresh")
        clock.now += 61
        data, info = self.fetch(proxy, "/fresh")
        self.assertEqual(data, b"/fresh #2")
        self.assertIsNone(info[1])

    def test_default_ttl_can_cache_plain_pages(self):
        proxy = self.make_proxy(cache=ResponseCache(default_ttl=30))
        self.fetch(proxy, "/plain")
        data, info = self.fetch(proxy, "/plain")
        self.assertEqual(data, b"/plain #1")
        self.assertEqual(info[1], "HIT")


if __name__ == "__main__":
    unittest.main()