"""A small, careful cache for plain-HTTP GET responses (Step 5b).

Rules are deliberately conservative: when in doubt, do not cache.
"""
import threading
import time
from collections import OrderedDict

SKIP_REQUEST_HEADERS = {"authorization", "cookie", "range", "if-none-match",
                        "if-modified-since", "if-match", "if-unmodified-since",
                        "if-range"}


def _header(headers, name):
    for key, value in headers:
        if key.lower() == name:
            return value
    return ""


def cache_key(method, host, port, path, headers):
    """Key for this request, or None if it must not use the cache."""
    if method != "GET":
        return None
    if {key.lower() for key, _ in headers} & SKIP_REQUEST_HEADERS:
        return None
    wish = (_header(headers, "cache-control") + " "
            + _header(headers, "pragma")).lower()
    if any(word in wish for word in ("no-cache", "no-store", "max-age=0")):
        return None
    return (host.lower(), port, path, _header(headers, "accept-encoding"))


def response_ttl(raw, default_ttl=0):
    """Seconds this raw response may be reused; 0 means do not cache."""
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        return 0
    lines = head.decode("latin-1").split("\r\n")
    status = lines[0].split(" ", 2)
    if len(status) < 2 or status[1] != "200":
        return 0
    fields = {}
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if colon:
            fields.setdefault(name.strip().lower(), []).append(value.strip())
    if "set-cookie" in fields:
        return 0
    vary = ",".join(fields.get("vary", [])).lower().split(",")
    if any(item.strip() not in ("", "accept-encoding") for item in vary):
        return 0
    if "content-length" in fields:
        try:
            if len(body) != int(fields["content-length"][0]):
                return 0
        except ValueError:
            return 0
    elif "chunked" in ",".join(fields.get("transfer-encoding", [])).lower():
        if not body.endswith(b"0\r\n\r\n"):
            return 0
    else:
        return 0  # unknown length: we cannot be sure the body is complete
    control = ",".join(fields.get("cache-control", [])).lower()
    words = [w.strip() for w in control.split(",") if w.strip()]
    for word in words:
        if word in ("no-store", "no-cache", "private") or word.startswith(
                ("no-cache=", "private=")):
            return 0
    ttl = None
    for wanted in ("s-maxage=", "max-age="):
        for word in words:
            if word.startswith(wanted):
                try:
                    ttl = int(word.split("=", 1)[1].strip('"'))
                except ValueError:
                    return 0
                break
        if ttl is not None:
            break
    if ttl is None:
        ttl = default_ttl
    if "age" in fields:
        try:
            ttl -= int(fields["age"][0])
        except ValueError:
            return 0
    return max(0, ttl)


def add_hit_headers(raw, age):
    """Mark a stored response as served from our cache."""
    head, sep, body = raw.partition(b"\r\n\r\n")
    extra = f"\r\nAge: {age}\r\nX-Cache: HIT".encode()
    return head + extra + sep + body


class ResponseCache:
    def __init__(self, max_entries=100, max_entry_bytes=500_000,
                 default_ttl=0, max_ttl=3600, clock=time.monotonic):
        self.max_entries = max_entries
        self.max_entry_bytes = max_entry_bytes
        self.default_ttl = default_ttl
        self.max_ttl = max_ttl
        self._clock = clock
        self._lock = threading.Lock()
        self._items = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.stores = 0

    @property
    def enabled(self):
        return self.max_entries > 0

    def get(self, key):
        """Return (raw response, age in seconds) or None."""
        now = self._clock()
        with self._lock:
            item = self._items.get(key)
            if item is not None and item[2] > now:
                self._items.move_to_end(key)
                self.hits += 1
                return item[0], int(now - item[1])
            if item is not None:
                del self._items[key]
            self.misses += 1
            return None

    def put(self, key, raw, ttl):
        ttl = min(ttl, self.max_ttl)
        if ttl <= 0 or len(raw) > self.max_entry_bytes or not self.enabled:
            return False
        now = self._clock()
        with self._lock:
            self._items[key] = (raw, now, now + ttl)
            self._items.move_to_end(key)
            while len(self._items) > self.max_entries:
                self._items.popitem(last=False)
            self.stores += 1
        return True

    def clear(self):
        with self._lock:
            self._items.clear()

    def snapshot(self):
        with self._lock:
            return {"enabled": self.enabled,
                    "entries": len(self._items),
                    "bytes": sum(len(i[0]) for i in self._items.values()),
                    "hits": self.hits, "misses": self.misses,
                    "stores": self.stores}