"""Step 7b tests: the Python version check and the 'no extra packages' claim."""
import ast
import socket
import sys
import unittest
from pathlib import Path

from mtproxy.compat import MIN_PYTHON, check_python

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "mtproxy"


class VersionCheckTests(unittest.TestCase):
    def test_new_enough_versions_pass(self):
        for version in ((3, 10, 0), (3, 12, 7), (3, 13, 5), (4, 0, 0)):
            check_python(version)

    def test_old_versions_stop_with_a_clear_message(self):
        for version in ((3, 9, 18), (3, 8, 0), (2, 7, 18)):
            with self.assertRaises(SystemExit) as caught:
                check_python(version)
            message = str(caught.exception)
            self.assertIn("3.10", message)
            self.assertIn(f"{version[0]}.{version[1]}", message)

    def test_this_python_passes(self):
        check_python()
        self.assertGreaterEqual(sys.version_info[:2], MIN_PYTHON)

    def test_the_reason_for_the_minimum_version_still_holds(self):
        # The proxy catches TimeoutError for socket timeouts. That only works
        # because socket.timeout is TimeoutError from Python 3.10 on.
        self.assertIs(socket.timeout, TimeoutError)

    def test_the_command_checks_python_before_importing_the_program(self):
        lines = (PACKAGE / "__main__.py").read_text(
            encoding="utf-8").splitlines()
        check = next(i for i, line in enumerate(lines)
                     if line.strip() == "check_python()")
        program = next(i for i, line in enumerate(lines)
                       if line.startswith("from mtproxy.cli import"))
        self.assertLess(check, program)


class NoExtraPackagesTests(unittest.TestCase):
    def imported_modules(self):
        found = set()
        for path in PACKAGE.glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    found |= {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    found.add(node.module.split(".")[0])
        return found

    def test_only_the_standard_library_is_used(self):
        outside = {name for name in self.imported_modules()
                   if name not in sys.stdlib_module_names
                   and name != "mtproxy"}
        self.assertEqual(outside, set())

    def test_requirements_file_lists_no_packages(self):
        text = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        packages = [line for line in text.splitlines()
                    if line.strip() and not line.strip().startswith("#")]
        self.assertEqual(packages, [])


class DocsTests(unittest.TestCase):
    def test_limitations_document_is_there_and_honest_about_the_basics(self):
        text = (ROOT / "docs" / "LIMITATIONS.md").read_text(encoding="utf-8")
        self.assertTrue(text.isascii())
        for phrase in ("Python 3.10", "No login", "not a security tool",
                       "path", "chunked"):
            self.assertIn(phrase, text, phrase)


if __name__ == "__main__":
    unittest.main()