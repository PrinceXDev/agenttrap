"""Link literal local paths in finding evidence to committed tree entries."""
import argparse
import json
import posixpath
import re
import sys
from collections import Counter

from .model import SEVERITIES
from .release_review import assess
from .scanner import ScanError
from .verified import snapshot

TOKEN = re.compile(r"[\w./@+-]+")


def graph(report):
    paths = {item["path"] for item in report["files"]}
    counts = Counter(f["path"] for f in report["findings"])
    edges = set()
    for finding in report["findings"]:
        source = finding["path"]
        for token in TOKEN.findall(finding["snippet"]):
            if token.startswith("/") or "." not in token and "/" not in token:
                continue
            local = posixpath.normpath(posixpath.join(posixpath.dirname(source), token))
            possible = {local}
            if not token.startswith(("./", "../")):
                possible.add(posixpath.normpath(token))
            matches = possible & paths
            if len(matches) == 1:
                target = matches.pop()
                if source != target:
                    edges.add((source, finding["line"], finding["rule"], target))
    return {"schema": 1, "commit": report["commit"], "complete": report["complete"],
            "nodes": [dict(item, finding_count=counts[item["path"]]) for item in report["files"]],
            "edges": [dict(zip(("source", "line", "rule", "target"), edge)) for edge in sorted(edges)]}


def main(argv):
    parser = argparse.ArgumentParser(prog="agenttrap graph", description=__doc__)
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--ref", default="HEAD")
    parser.add_argument("--base", help="compare against an approved commit")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="high")
    args = parser.parse_args(argv)
    try:
        head = snapshot(args.repo, args.ref)
        result = graph(head)
        if args.base:
            base = snapshot(args.repo, args.base)
            result["review"] = assess(base, head, result["edges"], args.fail_on)
    except ScanError as exc:
        print(f"agenttrap graph: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    if args.base:
        return {"pass": 0, "block": 1, "incomplete": 2}[result["review"]["decision"]]
    return 0 if result["complete"] else 2
