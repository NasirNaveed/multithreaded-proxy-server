"""Step 6b tests: the dashboard page files and how they are served."""
import http.client
import re
import threading
import unittest
from pathlib import Path

from mtproxy.dashboard import WEB_DIR, Dashboard
from mtproxy.proxy import ProxyServer

HTML = (WEB_DIR / "index.html").read_text(encoding="utf-8")
JS = (WEB_DIR / "app.js").read_text(encoding="utf-8")
CSS = (WEB_DIR / "style.css").read_text(encoding="utf-8")


class PageFileTests(unittest.TestCase):
    def test_every_id_used_by_the_script_exists_in_the_page(self):
        used = set(re.findall(r'\$\("([\w-]+)"\)', JS))
        used |= set(re.findall(r'setText\("([\w-]+)"', JS))
        self.assertGreater(len(used), 15)
        present = set(re.findall(r'\bid="([\w-]+)"', HTML))
        self.assertEqual(used - present, set())

    def test_script_never_builds_html_from_text(self):
        for word in ("innerHTML", "outerHTML", "insertAdjacentHTML",
                     "document.write", "eval(", "new Function"):
            self.assertNotIn(word, JS, word)

    def test_page_has_no_inline_script_style_or_handlers(self):
        scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", HTML, re.S)
        self.assertEqual(len(scripts), 1)
        self.assertEqual(scripts[0].strip(), "")
        self.assertIn('src="/app.js"', HTML)
        self.assertNotRegex(HTML, r"<style\b")
        self.assertNotRegex(HTML, r'\sstyle\s*=')
        self.assertNotRegex(HTML, r'\son\w+\s*=')

    def test_page_links_its_stylesheet_and_has_the_token_slot(self):
        self.assertIn('href="/style.css"', HTML)
        self.assertEqual(HTML.count("__TOKEN__"), 1)

    def test_files_are_plain_ascii(self):
        for name, text in (("html", HTML), ("js", JS), ("css", CSS)):
            self.assertTrue(text.isascii(), name)


class PageServingTests(unittest.TestCase):
    def setUp(self):
        self.proxy = ProxyServer("127.0.0.1", 0)
        self.proxy.start()
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        self.addCleanup(self.proxy.shutdown)
        self.dash = Dashboard(self.proxy, port=0)
        self.dash.start()
        threading.Thread(target=self.dash.serve_forever, daemon=True).start()
        self.addCleanup(self.dash.shutdown)

    def get(self, path):
        conn = http.client.HTTPConnection("127.0.0.1", self.dash.port,
                                          timeout=5)
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, body, resp

    def test_home_page_has_the_real_token(self):
        status, body, resp = self.get("/")
        self.assertEqual(status, 200)
        self.assertTrue(resp.getheader("Content-Type").startswith("text/html"))
        self.assertNotIn(b"__TOKEN__", body)
        self.assertIn(f'content="{self.dash.token}"'.encode(), body)

    def test_pages_are_served_with_safe_headers(self):
        for path in ("/", "/app.js", "/style.css"):
            status, _, resp = self.get(path)
            self.assertEqual(status, 200, path)
            self.assertEqual(resp.getheader("X-Content-Type-Options"),
                             "nosniff")
            self.assertIn("default-src 'self'",
                          resp.getheader("Content-Security-Policy"))
            self.assertEqual(resp.getheader("Cache-Control"), "no-store")

    def test_script_and_style_have_the_right_types(self):
        _, body, resp = self.get("/app.js")
        self.assertTrue(resp.getheader("Content-Type").startswith(
            "text/javascript"))
        self.assertEqual(body, (WEB_DIR / "app.js").read_bytes())
        _, body, resp = self.get("/style.css")
        self.assertTrue(resp.getheader("Content-Type").startswith("text/css"))
        self.assertEqual(body, (WEB_DIR / "style.css").read_bytes())

    def test_only_the_token_page_contains_the_token(self):
        _, js, _ = self.get("/app.js")
        _, css, _ = self.get("/style.css")
        self.assertNotIn(self.dash.token.encode(), js)
        self.assertNotIn(self.dash.token.encode(), css)

    def test_each_start_gets_a_new_token(self):
        other = Dashboard(self.proxy, port=0)
        self.assertNotEqual(other.token, self.dash.token)

    def test_no_other_file_can_be_read(self):
        for path in ("/index.html", "/../proxy.py", "/web/app.js", "/%2e%2e/proxy.py"):
            self.assertEqual(self.get(path)[0], 404, path)


if __name__ == "__main__":
    unittest.main()