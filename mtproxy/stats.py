"""Thread-safe counters and a short event history (the dashboard reads this)."""
import threading
import time
from collections import deque


class Stats:
    def __init__(self, history=200):
        self._lock = threading.Lock()
        self.started = time.time()
        self.active = 0
        self.peak_active = 0
        self.total = 0
        self.rejected = 0
        self.bytes_up = 0
        self.bytes_down = 0
        self.by_kind = {}
        self.by_status = {}
        self.events = deque(maxlen=history)

    def opened(self):
        with self._lock:
            self.active += 1
            self.peak_active = max(self.peak_active, self.active)

    def closed(self):
        with self._lock:
            self.active -= 1

    def reject(self):
        with self._lock:
            self.rejected += 1

    def record(self, kind, target, status, up, down, client, cache=""):
        with self._lock:
            self.total += 1
            self.bytes_up += up
            self.bytes_down += down
            self.by_kind[kind] = self.by_kind.get(kind, 0) + 1
            key = str(status)
            self.by_status[key] = self.by_status.get(key, 0) + 1
            self.events.append({"time": time.strftime("%H:%M:%S"),
                                "client": client, "kind": kind,
                                "target": target, "status": status,
                                "up": up, "down": down,
                                "cache": cache})

    def snapshot(self, events=50):
        with self._lock:
            return {
                "uptime_seconds": int(time.time() - self.started),
                "active": self.active,
                "peak_active": self.peak_active,
                "total_requests": self.total,
                "rejected": self.rejected,
                "bytes_up": self.bytes_up,
                "bytes_down": self.bytes_down,
                "by_kind": dict(self.by_kind),
                "by_status": dict(self.by_status),
                "recent": list(self.events)[-events:],
            }