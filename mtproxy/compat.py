"""Checks that this Python is new enough for mtproxy."""
import sys

MIN_PYTHON = (3, 10)


def check_python(version=None):
    """Stop with a clear message when Python is too old.

    Before Python 3.10 a socket timeout is not a TimeoutError, so the proxy's
    accept loop would stop by itself the first time it waits.
    """
    version = tuple((version or sys.version_info)[:2])
    if version < MIN_PYTHON:
        raise SystemExit("mtproxy needs Python %d.%d or newer (this is %d.%d)."
                         % (MIN_PYTHON + version))