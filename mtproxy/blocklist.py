"""Blocked host names. Blocking example.com also blocks www.example.com."""
import ipaddress
import threading


def clean(name):
    return name.strip().lower().rstrip(".")


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


class Blocklist:
    def __init__(self, names=()):
        self._lock = threading.Lock()
        self._names = {clean(n) for n in names if clean(n)}

    @classmethod
    def from_file(cls, path):
        """One name per line; '#' starts a comment; blank lines are ignored."""
        names = []
        with open(path, encoding="utf-8-sig") as handle:
            for line in handle:
                line = line.split("#", 1)[0].strip()
                if line:
                    names.append(line)
        return cls(names)

    def add(self, name):
        with self._lock:
            self._names.add(clean(name))

    def remove(self, name):
        with self._lock:
            self._names.discard(clean(name))

    def names(self):
        with self._lock:
            return sorted(self._names)

    def is_blocked(self, host):
        host = clean(host)
        with self._lock:
            if is_ip(host):
                return host in self._names
            parts = host.split(".")
            return any(".".join(parts[i:]) in self._names
                       for i in range(len(parts)))