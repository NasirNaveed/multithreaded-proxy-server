"""Lets you start mtproxy with:  python -m mtproxy"""
from mtproxy.compat import check_python

check_python()

from mtproxy.cli import main  # noqa: E402 (after the Python version check)

main()
