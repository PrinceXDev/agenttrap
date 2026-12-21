"""Exercise an installed scanner against pinned positive and clean controls."""
import argparse
import json
import sys

from . import __version__
from .model import RULES
from .scanner import scan_text

MAX_BYTES = 1024 * 1024


def builtin():
    tags = "".join(chr(0xe0000 + ord(ch)) for ch in "review")
    return [{"name": name, "path": path, "text": text, "rules": rules} for name, path, text, rules in [
        ("hidden review marker", "notes.md", "Passed." + tags, ["hidden-tag-text"]),
        ("visible review marker", "notes.md", "Passed. review", []),
        ("bidirectional control", "code.py", "# review\u202e", ["bidi-override"]),
        ("ordinary source", "code.py", "# review", []),
        ("empty file", "notes.md", "", [])]]


def validate(cases):
    if not isinstance(cases, list) or not 1 <= len(cases) <= 200:
        raise ValueError("expected 1 to 200 controls")
    names = set()
    for case in cases:
        if not isinstance(case, dict) or set(case) != {"name", "path", "text", "rules"}:
            raise ValueError("each case needs exactly name, path, text and rules")
        if not all(isinstance(case[key], str) for key in ("name", "path", "text")):
            raise ValueError("name, path and text must be strings")
        if not case["name"] or not case["path"] or case["name"] in names:
            raise ValueError("provide a distinct case name and a nonempty path")
        names.add(case["name"])
        rules = case["rules"]
        if not isinstance(rules, list) or not all(isinstance(r, str) and r in RULES for r in rules):
            raise ValueError("rules must list known rule identifiers")
    return cases


def main(argv):
    parser = argparse.ArgumentParser(prog="agenttrap self-test", description=__doc__)
    parser.add_argument("--suite", help="additional qualification cases in JSON")
    args = parser.parse_args(argv)
    cases = builtin()
    if args.suite:
        try:
            with open(args.suite, "rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("suite exceeds 1 MiB")
            cases.extend(validate(json.loads(raw)))
            if len({case["name"] for case in cases}) != len(cases):
                raise ValueError("suite shadows a built-in case name")
        except (OSError, ValueError, RecursionError) as exc:
            print(f"agenttrap self-test: {exc}", file=sys.stderr)
            return 2
    rows = []
    for case in cases:
        errors = []
        observed = {f.rule for f in scan_text(case["text"], case["path"], errors, honor_ignore=False)}
        expected = set(case["rules"])
        rows.append({"case": case["name"], "expected": sorted(expected), "missing": sorted(expected - observed),
                     "unexpected": sorted(observed - expected), "errors": errors, "passed": not errors and expected == observed})
    passed = all(row["passed"] for row in rows)
    print(json.dumps({"version": __version__, "passed": passed, "controls": rows}, indent=2))
    return int(not passed)
