"""Scan the immutable tracked contents of one local Git commit."""
import argparse
import json
import os
import subprocess
import sys

from . import __version__
from .scanner import DEFAULT_MAX_BYTES, IdentifierIndex, ScanError, ScanResult, decode_bytes, scan_text


def git(repo, *args):
    # Replacement refs can silently substitute different content for the same object ID.
    cmd = ["git", "--no-replace-objects", "-C", repo, *args]
    try:
        return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=dict(os.environ, GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0"),
                              timeout=60).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScanError("could not read local Git objects with " + args[0]) from exc


def snapshot(repo, ref):
    commit = git(repo, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip().decode("ascii")
    listing = git(repo, "ls-tree", "--full-tree", "-rlz", commit)
    result, index, files = ScanResult(), IdentifierIndex(), []
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        header, name = entry.split(b"\t", 1)
        mode, kind, oid, size = header.split()
        path = name.decode("utf-8", "surrogateescape")
        item = {"path": path, "object": oid.decode("ascii")}
        if kind != b"blob":
            status = "submodule"
        elif mode == b"120000":
            status = "symlink"
        elif int(size) > DEFAULT_MAX_BYTES:
            status = "too large"
        else:
            raw = git(repo, "cat-file", "blob", item["object"])
            content = decode_bytes(raw)
            if content is None:
                status = "binary"
            else:
                before = len(result.errors)
                result.findings.extend(scan_text(content, path, result.errors, index, honor_ignore=False))
                status = "scanned" if len(result.errors) == before else "rule error"
        files.append(dict(item, status=status))
    result.findings.extend(index.findings())
    result.sort()
    return {"schema": 1, "scanner_version": __version__, "commit": commit, "files": files,
            "complete": all(f["status"] == "scanned" for f in files),
            "errors": result.errors, "findings": [f.to_dict() for f in result.findings]}


def main(argv):
    parser = argparse.ArgumentParser(prog="agenttrap verified", description=__doc__)
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--ref", default="HEAD")
    args = parser.parse_args(argv)
    try:
        report = snapshot(args.repo, args.ref)
    except ScanError as exc:
        print(f"agenttrap verified: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    if not report["complete"]:
        return 2
    return int(any(f["severity"] == "high" for f in report["findings"]))
