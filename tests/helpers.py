"""Shared helpers. Trap fixtures are built in code from escapes, so every invisible
character in a test is visible and reviewable in the source."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from agenttrap.scanner import scan_text

# Tracing for coverage makes everything several times slower; bench/coverage_report.py raises this.
TIME_LIMIT = 10 * float(os.environ.get("AGENTTRAP_TIME_FACTOR", "1"))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def findings(text, path="README.md"):
    return scan_text(text, path)


def pairs(text, path="README.md"):
    """{(rule, severity)} for quick assertions."""
    return {(f.rule, f.severity) for f in scan_text(text, path)}


def rules(text, path="README.md"):
    return {f.rule for f in scan_text(text, path)}


def tags(text):
    """Encode ASCII as invisible Unicode tag characters."""
    return "".join(chr(0xE0000 + ord(c)) for c in text)


def selectors(data):
    """Encode bytes as variation selectors (the emoji smuggling technique)."""
    return "".join(chr(0xFE00 + b) if b < 16 else chr(0xE0100 + b - 16) for b in data)


def _run_cli_in_process(args, stdin, cwd):
    """Same contract as the subprocess path, but traceable by bench/coverage_report.py."""
    import contextlib
    import io

    from agenttrap.cli import main

    out, err = io.TextIOWrapper(io.BytesIO(), "utf-8", newline=""), io.TextIOWrapper(io.BytesIO(), "utf-8", newline="")
    fake_in = io.TextIOWrapper(io.BytesIO(stdin), "utf-8")
    old_cwd, old_no_color = os.getcwd(), os.environ.get("NO_COLOR")
    os.environ["NO_COLOR"] = "1"
    os.chdir(cwd or ROOT)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch("sys.stdin", fake_in):
            code = main(list(args))
    except SystemExit as exc:  # argparse exits for usage errors
        code = exc.code if isinstance(exc.code, int) else 2
    finally:
        os.chdir(old_cwd)
        if old_no_color is None:
            os.environ.pop("NO_COLOR", None)
        else:
            os.environ["NO_COLOR"] = old_no_color
    for stream in (out, err):
        stream.flush()
    return code, out.buffer.getvalue().decode("utf-8"), err.buffer.getvalue().decode("utf-8")


def run_cli(*args, stdin=b"", cwd=None):
    if os.environ.get("AGENTTRAP_INPROCESS"):
        return _run_cli_in_process(args, stdin, cwd)
    env = dict(os.environ, PYTHONPATH=ROOT, NO_COLOR="1")
    proc = subprocess.run([sys.executable, "-m", "agenttrap", *args], input=stdin,
                          capture_output=True, cwd=cwd or ROOT, env=env, timeout=120)
    return proc.returncode, proc.stdout.decode("utf-8"), proc.stderr.decode("utf-8")


class TempDirTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="agenttrap-test-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def write(self, rel, content):
        path = os.path.join(self.dir, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(path, mode, **({} if mode == "wb" else {"encoding": "utf-8", "newline": ""})) as fh:
            fh.write(content)
        return path
