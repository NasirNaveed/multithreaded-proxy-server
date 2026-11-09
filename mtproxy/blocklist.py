"""Blocked host names. Blocking example.com also blocks www.example.com."""
import ipaddress
import os
import re
import threading

NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")


def clean(name):
    return name.strip().lower().rstrip(".")


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def valid_name(name):
    """True for a plain host name or IP address (no spaces, slashes, markup)."""
    name = clean(name)
    return (bool(NAME_RE.match(name)) and ".." not in name) or is_ip(name)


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

    def save(self, path):
        """Write the list to a file (comments in an older file are lost)."""
        names = self.names()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        temp = path + ".tmp"
        with open(temp, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("# mtproxy blocklist: one site per line\n")
            for name in names:
                handle.write(name + "\n")
        os.replace(temp, path)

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